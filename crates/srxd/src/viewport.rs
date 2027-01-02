//! Split-tier interactive browser viewport daemon RPC handlers (`0x0DA0..=0x0DA5`, `ADR-0037`).
//!
//! Keeps zero `L0 -> L4` dependency (`srxd` uses only `srx-proto`, `srx-policy`, `srx-kernel`,
//! and `srx-store`).

use crate::{DaemonError, DaemonRuntime};
use srx_kernel::{AuditCategory, AuditOutboxEntry, OutboxSeq};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, BrowserTakeoverPolicyContext, EgressTier, PolicyContext,
    PolicyRequest, PolicyVerdict, SandboxTier, TrustRank,
};
use srx_proto::{
    BrowserElementRefDto, CMD_VIEWPORT_FRAME_PULL, CMD_VIEWPORT_INPUT_SEND,
    CMD_VIEWPORT_SESSION_CLOSE, CMD_VIEWPORT_SESSION_OPEN, CMD_VIEWPORT_TAKEOVER_REQUEST,
    CMD_VIEWPORT_TAKEOVER_RESUME, MAX_VIEWPORT_INPUT_PAYLOAD_BYTES, SessionId, SurfaceKind,
    ViewportDirtyTileDto, ViewportFramePullReq, ViewportFramePullResp, ViewportInputSendReq,
    ViewportInputSendResp, ViewportSessionCloseReq, ViewportSessionCloseResp, ViewportSessionDto,
    ViewportSessionOpenReq, ViewportTakeoverReq, ViewportTakeoverResumeReq,
    ViewportTakeoverStateDto, ViewportTierDto,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

/// Maximum concurrent Tier A Chromium sessions per host (`ADR-0037`).
pub const MAX_TIER_A_SESSIONS: usize = 2;
/// Maximum concurrent first-party Html sessions per host (`ADR-0057`).
pub const MAX_HTML_SESSIONS: usize = 2;
/// Maximum concurrent Tier B `Mandrh` microVM sessions per host (`ADR-0037`).
pub const MAX_TIER_B_SESSIONS: usize = 2;
/// TTL for an unanswered `HumanTakeoverRequested` transition (`300 s`).
pub const TAKEOVER_REQUEST_TTL_NS: i64 = 300 * 1_000_000_000;
/// Idle reap timeout for interactive viewport sessions (`120 s`).
pub const VIEWPORT_IDLE_REAP_NS: i64 = 120 * 1_000_000_000;
/// Maximum viewport width or height (`4096`).
pub const MAX_VIEWPORT_DIM: u32 = 4096;
/// Maximum accepted Tier A PNG screenshot payload size (`2 MiB`).
const MAX_TIER_A_PNG_BYTES: usize = 2 * 1024 * 1024;
/// Maximum cached Tier A CDP `@eN` element references retained per session.
pub const MAX_TIER_A_ELEMENT_REFS: usize = 256;
/// Maximum UTF-8 bytes retained for a sanitized Tier A element handle (`@eN`).
const MAX_TIER_A_HANDLE_BYTES: usize = 64;
/// Maximum UTF-8 bytes retained for a sanitized Tier A ARIA role.
const MAX_TIER_A_ROLE_BYTES: usize = 64;
/// Maximum UTF-8 bytes retained for a sanitized Tier A accessible name.
const MAX_TIER_A_NAME_BYTES: usize = 256;
/// Maximum raw JSON items scanned per `TierAViewportFramePull`.
const MAX_TIER_A_SCAN_ITEMS: usize = MAX_TIER_A_ELEMENT_REFS * 4;
const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const CLIENT_INLINE_VIEWPORT_BODY_CAP: usize = srx_proto::INLINE_PAYLOAD_CAP - 1024;

/// Drops inline `png_bytes` when JSON-encoding the reply would exceed the Client plane inline cap.
fn cap_inline_viewport_reply(mut resp: ViewportFramePullResp) -> ViewportFramePullResp {
    if resp.png_bytes.is_some()
        && !serde_json::to_vec(&resp).is_ok_and(|b| b.len() <= CLIENT_INLINE_VIEWPORT_BODY_CAP)
    {
        resp.png_bytes = None;
    }
    resp
}

fn decode_html_viewport_png(payload: &serde_json::Value) -> Result<Option<Vec<u8>>, DaemonError> {
    let bytes = if let Some(raw) = payload
        .get("png_base64")
        .and_then(serde_json::Value::as_str)
    {
        decode_base64_std_bounded(raw, MAX_TIER_A_PNG_BYTES)?
    } else if let Some(raw) = payload.get("png_bytes") {
        if raw.is_array() {
            serde_json::from_value(raw.clone())
                .map_err(|e| DaemonError::Io(format!("Html viewport PNG decode failed: {e}")))?
        } else {
            return Ok(None);
        }
    } else {
        return Ok(None);
    };
    if bytes.len() < 33
        || bytes.len() > MAX_TIER_A_PNG_BYTES
        || !bytes.starts_with(&PNG_SIGNATURE)
        || bytes.get(12..16) != Some(b"IHDR")
    {
        return Err(DaemonError::Io(
            "Html viewport PNG frame invalid or exceeds 2 MiB".to_owned(),
        ));
    }
    Ok(Some(bytes))
}

fn decode_base64_std_bounded(input: &str, max_bytes: usize) -> Result<Vec<u8>, DaemonError> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(DaemonError::Io(
            "Html viewport PNG base64 length is invalid".to_owned(),
        ));
    }
    let estimated = (bytes.len() / 4) * 3;
    if estimated > max_bytes.saturating_add(2) {
        return Err(DaemonError::Io(
            "Html viewport PNG exceeds 2 MiB".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(estimated);
    let (chunks, _) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let pad = chunk.iter().filter(|b| **b == b'=').count();
        if pad > 2 {
            return Err(DaemonError::Io(
                "Html viewport PNG base64 padding is invalid".to_owned(),
            ));
        }
        let a = val(chunk[0])
            .ok_or_else(|| DaemonError::Io("Html viewport PNG base64 is invalid".to_owned()))?;
        let b = val(chunk[1])
            .ok_or_else(|| DaemonError::Io("Html viewport PNG base64 is invalid".to_owned()))?;
        let c = if chunk[2] == b'=' {
            0
        } else {
            val(chunk[2])
                .ok_or_else(|| DaemonError::Io("Html viewport PNG base64 is invalid".to_owned()))?
        };
        let d = if chunk[3] == b'=' {
            0
        } else {
            val(chunk[3])
                .ok_or_else(|| DaemonError::Io("Html viewport PNG base64 is invalid".to_owned()))?
        };
        out.push((a << 2) | (b >> 4));
        if pad < 2 {
            out.push((b << 4) | (c >> 2));
        }
        if pad < 1 {
            out.push((c << 6) | d);
        }
        if out.len() > max_bytes {
            return Err(DaemonError::Io(
                "Html viewport PNG exceeds 2 MiB".to_owned(),
            ));
        }
    }
    Ok(out)
}

fn is_valid_element_handle(handle: &str) -> bool {
    let Some(digits) = handle.strip_prefix("@e") else {
        return false;
    };
    !digits.is_empty() && !digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Parses `element_refs` from a `TierAViewportFramePull` JSON payload into bounded,
/// sanitized [`BrowserElementRefDto`] entries stamped with `frame_epoch`.
pub(crate) fn parse_tier_a_element_refs(
    raw: Option<&serde_json::Value>,
    frame_epoch: u64,
) -> Vec<BrowserElementRefDto> {
    let Some(items) = raw.and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len().min(MAX_TIER_A_ELEMENT_REFS));
    for item in items.iter().take(MAX_TIER_A_SCAN_ITEMS) {
        if out.len() >= MAX_TIER_A_ELEMENT_REFS {
            break;
        }
        let Some(raw_handle) = item.get("handle").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let handle = srx_proto::sanitize_discovery_text(raw_handle, MAX_TIER_A_HANDLE_BYTES)
            .trim()
            .to_owned();
        if !is_valid_element_handle(&handle) {
            continue;
        }
        let Some(raw_role) = item.get("role").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let role = srx_proto::sanitize_discovery_text(raw_role, MAX_TIER_A_ROLE_BYTES)
            .trim()
            .to_owned();
        if role.is_empty() {
            continue;
        }
        let accessible_name = item
            .get("accessible_name")
            .and_then(serde_json::Value::as_str)
            .map(|s| {
                srx_proto::sanitize_discovery_text(s, MAX_TIER_A_NAME_BYTES)
                    .trim()
                    .to_owned()
            })
            .unwrap_or_default();
        out.push(BrowserElementRefDto {
            handle,
            frame_epoch,
            role,
            accessible_name,
        });
    }
    out
}

const BLOCKED_VAULT_HOSTS: &[&str] = &[
    "1password.com",
    "bitwarden.com",
    "lastpass.com",
    "dashlane.com",
    "keepersecurity.com",
    "nordpass.com",
    "proton.me",
];

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn validate_session_id(raw: &str) -> Result<String, DaemonError> {
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(DaemonError::BadRequest(
            "viewport session_id must be 1..=64 ASCII [a-z0-9_-] bytes".to_owned(),
        ));
    }
    Ok(raw.to_owned())
}

fn extract_origin_host(origin: &str) -> &str {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let raw_host = if let Some(after_open) = authority.strip_prefix('[') {
        after_open.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    raw_host.trim_end_matches('.')
}

fn is_loopback_viewport_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost") || lower == "127.0.0.1" || lower == "::1"
}

fn normalize_origin_and_check_vault(url: &str) -> Result<String, DaemonError> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
    {
        return Err(DaemonError::BadRequest(
            "viewport URL is empty, oversized, or contains control/BiDi chars".to_owned(),
        ));
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(DaemonError::BadRequest(
            "viewport URL must use http:// or https://".to_owned(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(DaemonError::BadRequest(
            "viewport URL authority is empty or contains userinfo".to_owned(),
        ));
    }
    let host_only = extract_origin_host(trimmed).to_ascii_lowercase();
    if host_only.is_empty() {
        return Err(DaemonError::BadRequest(
            "viewport URL host is empty".to_owned(),
        ));
    }
    for blocked in BLOCKED_VAULT_HOSTS {
        if host_only == *blocked || host_only.ends_with(&format!(".{blocked}")) {
            return Err(DaemonError::Policy(format!(
                "vault domain '{host_only}' blocked in browser viewport"
            )));
        }
    }
    Ok(format!("{scheme}://{authority}").to_ascii_lowercase())
}

#[derive(Clone, Debug)]
struct ViewportSessionEntry {
    dto: ViewportSessionDto,
    last_activity_ns: i64,
    last_tier_b_tiles: Vec<crate::mandrh_viewport::MandrhDirtyTile>,
    last_tier_a_element_refs: Vec<BrowserElementRefDto>,
    last_tier_a_frame_epoch: u64,
}

/// Daemon-side registry managing Tier A allowlist, `Mandrh` Tier B readiness, and active sessions.
pub struct ViewportSessionRegistry {
    sessions: BTreeMap<String, ViewportSessionEntry>,
    html_allowlist: BTreeSet<String>,
    tier_a_allowlist: BTreeSet<String>,
    mandrh_available: bool,
    mandrh_attested: bool,
    mandrh_viewport_socket: Option<PathBuf>,
    mandrh_attest_tlv: Option<[u8; crate::mandrh_viewport::MANDRH_ATTEST_TLV_BYTES]>,
    next_mandrh_guest_port: u32,
    next_mandrh_seq: u32,
}

impl Default for ViewportSessionRegistry {
    fn default() -> Self {
        Self {
            sessions: BTreeMap::new(),
            html_allowlist: BTreeSet::new(),
            tier_a_allowlist: BTreeSet::new(),
            mandrh_available: false,
            mandrh_attested: false,
            mandrh_viewport_socket: None,
            mandrh_attest_tlv: None,
            next_mandrh_guest_port: 54_000,
            next_mandrh_seq: 1,
        }
    }
}

impl ViewportSessionRegistry {
    pub fn new() -> Self {
        let mut reg = Self::default();
        if let Ok(raw) = std::env::var("SRX_HTML_ALLOWLIST") {
            for token in raw.split(',') {
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(norm) = normalize_origin_and_check_vault(trimmed) {
                    reg.html_allowlist.insert(norm);
                }
            }
        }
        if let Ok(raw) = std::env::var("SRX_TIER_A_ALLOWLIST") {
            for token in raw.split(',') {
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(norm) = normalize_origin_and_check_vault(trimmed) {
                    reg.tier_a_allowlist.insert(norm);
                }
            }
        }
        if let Ok(sock_raw) = std::env::var("SRX_MANDRH_VIEWPORT_SOCK") {
            let trimmed = sock_raw.trim();
            if !trimmed.is_empty() {
                let sock_path = PathBuf::from(trimmed);
                if crate::mandrh_viewport::validate_mandrh_socket_path(&sock_path).is_ok() {
                    reg.mandrh_viewport_socket = Some(sock_path);
                    reg.mandrh_available = true;
                    if let Ok(tlv_hex) = std::env::var("SRX_MANDRH_ATTEST_TLV_HEX")
                        && let Ok(tlv) = crate::mandrh_viewport::parse_attest_tlv_hex(&tlv_hex)
                    {
                        reg.mandrh_attest_tlv = Some(tlv);
                        reg.mandrh_attested = true;
                    }
                }
            }
        }
        reg
    }

    pub(crate) fn html_allowlist_csv(&self) -> String {
        self.html_allowlist
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn set_html_allowlist(&mut self, origins: &[&str]) -> Result<(), DaemonError> {
        let mut next = BTreeSet::new();
        for raw in origins {
            next.insert(normalize_origin_and_check_vault(raw)?);
        }
        self.html_allowlist = next;
        Ok(())
    }

    pub fn set_tier_a_allowlist(&mut self, origins: &[&str]) -> Result<(), DaemonError> {
        let mut next = BTreeSet::new();
        for raw in origins {
            next.insert(normalize_origin_and_check_vault(raw)?);
        }
        self.tier_a_allowlist = next;
        Ok(())
    }

    pub fn set_mandrh_tier_b_status(&mut self, available: bool, attested: bool) {
        self.mandrh_available = available;
        self.mandrh_attested = attested;
    }

    fn alloc_mandrh_seq(&mut self) -> u32 {
        let seq = self.next_mandrh_seq;
        self.next_mandrh_seq = self.next_mandrh_seq.wrapping_add(1).max(1);
        seq
    }

    fn alloc_mandrh_guest_port(&mut self) -> u32 {
        let port = self.next_mandrh_guest_port;
        self.next_mandrh_guest_port = self.next_mandrh_guest_port.wrapping_add(1).max(54_000);
        port
    }

    fn reap_idle(&mut self, ts: i64) {
        let mut stale = Vec::new();
        for (sid, entry) in &mut self.sessions {
            let expired = entry.dto.state == ViewportTakeoverStateDto::Closed
                || ts.saturating_sub(entry.last_activity_ns) >= VIEWPORT_IDLE_REAP_NS;
            if expired {
                entry.last_tier_a_element_refs.clear();
                entry.last_tier_a_frame_epoch = 0;
                for tile in &mut entry.last_tier_b_tiles {
                    tile.qoi_bytes.fill(0);
                }
                entry.last_tier_b_tiles.clear();
                stale.push(sid.clone());
            }
        }
        for sid in stale {
            self.sessions.remove(&sid);
        }
    }

    /// Returns the most recently active cached Tier A `element_refs`, capped by `max_tokens`.
    pub(crate) fn latest_tier_a_element_refs(
        &mut self,
        ts: i64,
        max_tokens: u32,
    ) -> Option<(u64, Vec<BrowserElementRefDto>)> {
        self.reap_idle(ts);
        let budget = usize::try_from(max_tokens).unwrap_or(MAX_TIER_A_ELEMENT_REFS);
        let max_items = (budget / 8).clamp(1, MAX_TIER_A_ELEMENT_REFS);
        let entry = self
            .sessions
            .values()
            .filter(|e| {
                matches!(e.dto.tier, ViewportTierDto::Html | ViewportTierDto::TierA)
                    && !e.last_tier_a_element_refs.is_empty()
            })
            .max_by_key(|e| (e.last_activity_ns, e.last_tier_a_frame_epoch))?;
        let refs = entry
            .last_tier_a_element_refs
            .iter()
            .take(max_items)
            .cloned()
            .collect();
        Some((entry.last_tier_a_frame_epoch, refs))
    }

    fn count_tier(&self, tier: ViewportTierDto) -> usize {
        self.sessions
            .values()
            .filter(|s| s.dto.tier == tier)
            .count()
    }
}

impl DaemonRuntime {
    /// Configures normalized operator-allowlisted origins permitted for first-party `Html`.
    pub fn configure_browser_html_allowlist(&self, origins: &[&str]) -> Result<(), DaemonError> {
        let mut reg = self
            .viewport_sessions
            .lock()
            .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
        reg.set_html_allowlist(origins)
    }

    /// Configures normalized operator-allowlisted origins permitted for `TierA` Chromium `Interop`.
    pub fn configure_browser_tier_a_allowlist(&self, origins: &[&str]) -> Result<(), DaemonError> {
        let mut reg = self
            .viewport_sessions
            .lock()
            .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
        reg.set_tier_a_allowlist(origins)
    }

    /// Updates `Mandrh` `TierB` host availability and attestation status (fails closed by default).
    pub fn configure_browser_mandrh_tier_b(&self, available: bool, attested: bool) {
        if let Ok(mut reg) = self.viewport_sessions.lock() {
            reg.set_mandrh_tier_b_status(available, attested);
        }
    }

    /// Configures a live `mn viewport-serve` `AF_UNIX` endpoint and validated `EXT_TAG_MANDRH_ATTEST` TLV.
    pub fn configure_browser_mandrh_viewport_endpoint(
        &self,
        socket: Option<PathBuf>,
        attest_tlv: Option<[u8; crate::mandrh_viewport::MANDRH_ATTEST_TLV_BYTES]>,
    ) -> Result<(), DaemonError> {
        if let Some(ref sock) = socket {
            crate::mandrh_viewport::validate_mandrh_socket_path(sock)?;
        }
        if let Some(ref tlv) = attest_tlv {
            crate::mandrh_viewport::validate_mandrh_attest_tlv(tlv)?;
        }
        let mut reg = self
            .viewport_sessions
            .lock()
            .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
        reg.mandrh_available = socket.is_some();
        reg.mandrh_attested = socket.is_some() && attest_tlv.is_some();
        reg.mandrh_viewport_socket = socket;
        reg.mandrh_attest_tlv = attest_tlv;
        Ok(())
    }

    /// Returns cached live Tier A CDP `element_refs` from the active viewport session, if any.
    pub(crate) fn cached_tier_a_element_refs(
        &self,
        max_tokens: u32,
    ) -> Option<(u64, Vec<BrowserElementRefDto>)> {
        let mut reg = self.viewport_sessions.lock().ok()?;
        reg.latest_tier_a_element_refs(now_ns(), max_tokens)
    }

    fn enforce_viewport_policy(
        &self,
        tier: ViewportTierDto,
        origin_allowlisted: bool,
        takeover_active: bool,
        actor_role: Option<&str>,
        surface_kind: Option<SurfaceKind>,
        is_mutation: bool,
    ) -> Result<(), DaemonError> {
        let role = actor_role.unwrap_or("Operator");
        let surface = surface_kind.unwrap_or(SurfaceKind::DesktopGui);
        let req = PolicyRequest {
            principal_type: "Peer".to_owned(),
            principal_id: "viewport-caller".to_owned(),
            action: if is_mutation {
                "WriteFile".to_owned()
            } else {
                "ReadFile".to_owned()
            },
            resource_type: "File".to_owned(),
            resource_id: "viewport".to_owned(),
            context: PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: AutonomyMode::SupervisedWave,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: EgressTier::InternetRelay,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::OperatorSigned,
                action_risk: if is_mutation {
                    ActionRisk::LocalStateWrite
                } else {
                    ActionRisk::ReadOnly
                },
                human_approved: true,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: surface,
                peer_role: role.to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let bctx = BrowserTakeoverPolicyContext {
            tier: Some(tier.as_cedar_str().to_owned()),
            origin_allowlisted,
            takeover_active,
        };
        let decision = {
            let guard = self
                .policy
                .read()
                .map_err(|_| DaemonError::Policy("policy lock poisoned".to_owned()))?;
            guard
                .evaluate_with_browser_takeover_attrs(&req, &bctx, now_ns())
                .map_err(|e| DaemonError::Policy(e.to_string()))?
        };
        match decision.verdict {
            PolicyVerdict::Permit => Ok(()),
            PolicyVerdict::Forbid { rule_id } => Err(DaemonError::Policy(format!(
                "viewport policy denied ({rule_id})"
            ))),
            other => Err(DaemonError::Policy(format!(
                "viewport policy did not permit: {other:?}"
            ))),
        }
    }

    fn append_browser_audit(&self, op: &str, session_id: &str, tier: ViewportTierDto) {
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::PolicyDecision,
            actor: "srxd".to_owned(),
            payload_jcs: serde_json::json!({
                "op": op,
                "session_id": session_id,
                "tier": tier.as_cedar_str(),
            })
            .to_string(),
            created_ns: now_ns(),
        };
        let ext = serde_json::json!({
            "srx_browser_v1": {
                "op": op,
                "session_id": session_id,
                "tier": tier.as_cedar_str(),
            }
        })
        .to_string();
        if let Ok(audit) = self.audit_db.lock() {
            let _ = audit.append_event_with_ext(&entry, &ext);
        }
    }

    pub fn handle_viewport_session_open(
        &self,
        req: &ViewportSessionOpenReq,
    ) -> Result<ViewportSessionDto, DaemonError> {
        let sid = validate_session_id(&req.session_id)?;
        let origin = normalize_origin_and_check_vault(&req.url)?;
        let width = req.width.unwrap_or(1280);
        let height = req.height.unwrap_or(720);
        if width == 0 || height == 0 || width > MAX_VIEWPORT_DIM || height > MAX_VIEWPORT_DIM {
            return Err(DaemonError::BadRequest(format!(
                "viewport {width}x{height} outside 1..={MAX_VIEWPORT_DIM}"
            )));
        }
        let ts = now_ns();
        let host_only = extract_origin_host(&origin);
        let settings_allowlisted = self
            .ag_settings
            .lock()
            .map(|s| {
                !s.browser_allowlist.is_empty()
                    && crate::antigravity::is_host_allowlisted(host_only, &s.browser_allowlist)
            })
            .unwrap_or(false);
        let loopback_allowlisted = is_loopback_viewport_host(host_only);
        let (allowlisted, tier, mandrh_ok) = {
            let mut reg = self
                .viewport_sessions
                .lock()
                .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
            reg.reap_idle(ts);
            let html_allowlisted = reg.html_allowlist.contains(&origin);
            let tier_a_allowlisted = reg.tier_a_allowlist.contains(&origin)
                || loopback_allowlisted
                || settings_allowlisted;
            let allowlisted = html_allowlisted || tier_a_allowlisted;
            let tier = if html_allowlisted {
                ViewportTierDto::Html
            } else if tier_a_allowlisted {
                ViewportTierDto::TierA
            } else {
                ViewportTierDto::TierB
            };
            (
                allowlisted,
                tier,
                reg.mandrh_available && reg.mandrh_attested,
            )
        };
        self.enforce_viewport_policy(
            tier,
            allowlisted,
            false,
            req.actor_role.as_deref(),
            req.surface_kind,
            true,
        )?;
        // Fail closed for Tier B when Mandrh/KVM or attestation is absent (zero silent Tier A downgrade).
        if tier == ViewportTierDto::TierB && !mandrh_ok {
            return Err(DaemonError::Policy(
                "Tier B refused: Mandrh/KVM or attestation unavailable (no silent Tier A downgrade); set SRX_TIER_A_ALLOWLIST to allow an operator-trusted origin in Tier A Chromium"
                    .to_owned(),
            ));
        }
        let dto = ViewportSessionDto {
            session_id: sid.clone(),
            tier,
            origin,
            width,
            height,
            frame_seq: 0,
            state: ViewportTakeoverStateDto::AgentActive,
        };
        let (prev_entry, mandrh_open) = {
            let mut reg = self
                .viewport_sessions
                .lock()
                .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
            let cap = match tier {
                ViewportTierDto::Html => MAX_HTML_SESSIONS,
                ViewportTierDto::TierA => MAX_TIER_A_SESSIONS,
                ViewportTierDto::TierB => MAX_TIER_B_SESSIONS,
                ViewportTierDto::Static => MAX_TIER_A_SESSIONS,
            };
            if !reg.sessions.contains_key(&sid) && reg.count_tier(tier) >= cap {
                return Err(DaemonError::Policy(format!(
                    "{} session cap ({cap}) reached",
                    tier.as_cedar_str()
                )));
            }
            let prev = reg.sessions.insert(
                sid.clone(),
                ViewportSessionEntry {
                    dto: dto.clone(),
                    last_activity_ns: ts,
                    last_tier_b_tiles: Vec::new(),
                    last_tier_a_element_refs: Vec::new(),
                    last_tier_a_frame_epoch: 0,
                },
            );
            let mandrh = if tier == ViewportTierDto::TierB {
                match (reg.mandrh_viewport_socket.clone(), reg.mandrh_attest_tlv) {
                    (Some(sock), Some(tlv)) => Some((
                        sock,
                        reg.alloc_mandrh_seq(),
                        reg.alloc_mandrh_guest_port(),
                        tlv,
                    )),
                    _ => None,
                }
            } else {
                None
            };
            (prev, mandrh)
        };
        if tier == ViewportTierDto::Html {
            let ipc = serde_json::json!({
                "op": "HtmlSessionOpen",
                "session_id": sid,
                "url": req.url,
                "resolved_ips": [],
                "width": width,
                "height": height,
            });
            if let Err(err) = self.forward_webview_json(&ipc) {
                if let Ok(mut reg) = self.viewport_sessions.lock() {
                    if let Some(prev) = prev_entry {
                        reg.sessions.insert(sid, prev);
                    } else {
                        reg.sessions.remove(&sid);
                    }
                }
                return Err(err);
            }
        } else if tier == ViewportTierDto::TierA {
            let ipc = serde_json::json!({
                "op": "TierAViewportOpen",
                "session_id": sid,
                "url": req.url,
                "width": width,
                "height": height,
            });
            if let Err(err) = self.forward_webview_json(&ipc) {
                if let Ok(mut reg) = self.viewport_sessions.lock() {
                    if let Some(prev) = prev_entry {
                        reg.sessions.insert(sid, prev);
                    } else {
                        reg.sessions.remove(&sid);
                    }
                }
                return Err(err);
            }
        } else if let Some((sock, seq, guest_port, tlv)) = mandrh_open {
            let open_res = crate::mandrh_viewport::encode_open_payload(
                &sid,
                guest_port,
                &req.url,
                width.min(u16::MAX as u32) as u16,
                height.min(u16::MAX as u32) as u16,
                15,
                ts.max(0) as u64,
                &tlv,
            )
            .and_then(|payload| {
                crate::mandrh_viewport::call_mandrh_viewport_unix(
                    &sock,
                    seq,
                    CMD_VIEWPORT_SESSION_OPEN,
                    &payload,
                )
            });
            if let Err(err) = open_res {
                if let Ok(mut reg) = self.viewport_sessions.lock() {
                    if let Some(prev) = prev_entry {
                        reg.sessions.insert(sid, prev);
                    } else {
                        reg.sessions.remove(&sid);
                    }
                }
                return Err(err);
            }
        }
        self.append_browser_audit("viewport_open", &sid, tier);
        Ok(dto)
    }

    pub fn handle_viewport_frame_pull(
        &self,
        req: &ViewportFramePullReq,
    ) -> Result<ViewportFramePullResp, DaemonError> {
        Ok(cap_inline_viewport_reply(
            self.handle_viewport_frame_pull_raw(req)?,
        ))
    }

    pub(crate) fn handle_viewport_frame_pull_raw(
        &self,
        req: &ViewportFramePullReq,
    ) -> Result<ViewportFramePullResp, DaemonError> {
        let sid = validate_session_id(&req.session_id)?;
        let ts = now_ns();
        let (tier, takeover_active, vp_w, vp_h, mandrh_call) = {
            let mut reg = self
                .viewport_sessions
                .lock()
                .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
            reg.reap_idle(ts);
            let (t, ta, w, h) = {
                let entry = reg.sessions.get(&sid).ok_or_else(|| {
                    DaemonError::BadRequest(format!("viewport session '{sid}' not found"))
                })?;
                (
                    entry.dto.tier,
                    entry.dto.state == ViewportTakeoverStateDto::HumanTakeoverActive,
                    entry.dto.width,
                    entry.dto.height,
                )
            };
            let mc = if t == ViewportTierDto::TierB {
                reg.mandrh_viewport_socket
                    .clone()
                    .map(|sock| (sock, reg.alloc_mandrh_seq()))
            } else {
                None
            };
            (t, ta, w, h, mc)
        };
        self.enforce_viewport_policy(
            tier,
            matches!(tier, ViewportTierDto::Html | ViewportTierDto::TierA),
            takeover_active,
            req.actor_role.as_deref(),
            req.surface_kind,
            false,
        )?;
        let (dirty_rect_count, byte_len, tier_b_tiles, tier_a_png, mut tier_a_refs) = if tier
            == ViewportTierDto::Html
        {
            let ipc = serde_json::json!({
                "op": "HtmlSessionScreenshot",
                "session_id": sid,
            });
            match self.forward_webview_json(&ipc)? {
                Some(val) => {
                    let png_opt = decode_html_viewport_png(&val)?;
                    let parsed_refs = parse_tier_a_element_refs(val.get("element_refs"), 0);
                    let byte_len = png_opt.as_ref().map(|b| b.len() as u64).unwrap_or(0);
                    (
                        usize::from(png_opt.is_some()),
                        byte_len,
                        None,
                        png_opt,
                        parsed_refs,
                    )
                }
                None => (0, 0, None, None, Vec::new()),
            }
        } else if tier == ViewportTierDto::TierA {
            let ipc = serde_json::json!({
                "op": "TierAViewportFramePull",
                "session_id": sid,
            });
            match self.forward_webview_json(&ipc)? {
                Some(val) => {
                    let png_opt = match val.get("png_bytes") {
                        Some(raw_val) if !raw_val.is_null() => {
                            let bytes: Vec<u8> =
                                serde_json::from_value(raw_val.clone()).map_err(|e| {
                                    DaemonError::Io(format!(
                                        "Tier A viewport PNG decode failed: {e}"
                                    ))
                                })?;
                            if bytes.len() < 33
                                || bytes.len() > MAX_TIER_A_PNG_BYTES
                                || !bytes.starts_with(&PNG_SIGNATURE)
                                || &bytes[12..16] != b"IHDR"
                            {
                                return Err(DaemonError::Io(
                                    "Tier A viewport PNG frame invalid or exceeds 2 MiB".to_owned(),
                                ));
                            }
                            Some(bytes)
                        }
                        _ => None,
                    };
                    let parsed_refs = parse_tier_a_element_refs(val.get("element_refs"), 0);
                    (
                        val.get("dirty_rect_count")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0) as usize,
                        val.get("byte_len")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0),
                        None,
                        png_opt,
                        parsed_refs,
                    )
                }
                None => (0, 0, None, None, Vec::new()),
            }
        } else if let Some((sock, seq)) = mandrh_call {
            let payload = crate::mandrh_viewport::encode_pull_payload(&sid, ts.max(0) as u64)?;
            let reply = crate::mandrh_viewport::call_mandrh_viewport_unix(
                &sock,
                seq,
                CMD_VIEWPORT_FRAME_PULL,
                &payload,
            )?;
            let summary = crate::mandrh_viewport::decode_pull_reply_for_session(
                &reply,
                Some(&sid),
                vp_w,
                vp_h,
            )?;
            (
                summary.dirty_rect_count,
                summary.total_bytes,
                Some(summary.tiles),
                None,
                Vec::new(),
            )
        } else {
            (0, 0, None, None, Vec::new())
        };
        let mut reg = self
            .viewport_sessions
            .lock()
            .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
        let entry = reg.sessions.get_mut(&sid).ok_or_else(|| {
            DaemonError::BadRequest(format!("viewport session '{sid}' not found"))
        })?;
        // Preserve the last rendered Tier B tiles across idle polls so follow-up GET /browser/frame
        // still receives the latest surface frame after GET /browser drains the dirty queue.
        if let Some(tiles) = tier_b_tiles
            && !tiles.is_empty()
        {
            for prev in &mut entry.last_tier_b_tiles {
                prev.qoi_bytes.fill(0);
            }
            entry.last_tier_b_tiles = tiles;
        }
        entry.dto.frame_seq = entry.dto.frame_seq.saturating_add(1);
        entry.last_activity_ns = ts;
        if matches!(
            entry.dto.tier,
            ViewportTierDto::Html | ViewportTierDto::TierA
        ) && !tier_a_refs.is_empty()
        {
            let epoch = entry.dto.frame_seq;
            for item in &mut tier_a_refs {
                item.frame_epoch = epoch;
            }
            entry.last_tier_a_element_refs = tier_a_refs;
            entry.last_tier_a_frame_epoch = epoch;
        }
        let tiles: Vec<ViewportDirtyTileDto> = if entry.dto.tier == ViewportTierDto::TierB {
            entry
                .last_tier_b_tiles
                .iter()
                .map(|t| ViewportDirtyTileDto {
                    x: t.x,
                    y: t.y,
                    width: t.width,
                    height: t.height,
                    qoi_bytes: t.qoi_bytes.clone(),
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(ViewportFramePullResp {
            session: entry.dto.clone(),
            dirty_rect_count,
            byte_len,
            tiles,
            png_bytes: tier_a_png,
        })
    }

    pub fn handle_viewport_input_send(
        &self,
        req: &ViewportInputSendReq,
    ) -> Result<ViewportInputSendResp, DaemonError> {
        let sid = validate_session_id(&req.session_id)?;
        let kind_norm = req.kind.trim().to_ascii_lowercase();
        if !matches!(
            kind_norm.as_str(),
            "click" | "move" | "type" | "text" | "key" | "scroll" | "pinch"
        ) {
            return Err(DaemonError::BadRequest(format!(
                "unsupported viewport input kind '{}'",
                req.kind
            )));
        }
        if req.payload_json.len() > MAX_VIEWPORT_INPUT_PAYLOAD_BYTES
            || req
                .payload_json
                .chars()
                .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
        {
            return Err(DaemonError::BadRequest(
                "viewport input payload exceeds 4 KiB or contains control/BiDi chars".to_owned(),
            ));
        }
        let ts = now_ns();
        let (tier, takeover_active, mandrh_call) = {
            let mut reg = self
                .viewport_sessions
                .lock()
                .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
            reg.reap_idle(ts);
            let (t, ta) = {
                let entry = reg.sessions.get(&sid).ok_or_else(|| {
                    DaemonError::BadRequest(format!("viewport session '{sid}' not found"))
                })?;
                (
                    entry.dto.tier,
                    entry.dto.state == ViewportTakeoverStateDto::HumanTakeoverActive,
                )
            };
            let mc = if t == ViewportTierDto::TierB {
                reg.mandrh_viewport_socket
                    .clone()
                    .map(|sock| (sock, reg.alloc_mandrh_seq()))
            } else {
                None
            };
            (t, ta, mc)
        };
        self.enforce_viewport_policy(
            tier,
            matches!(tier, ViewportTierDto::Html | ViewportTierDto::TierA),
            takeover_active,
            req.actor_role.as_deref(),
            req.surface_kind,
            true,
        )?;
        if tier == ViewportTierDto::Html {
            return Err(DaemonError::Policy(
                "Html input stays off until a JavaScript grant".to_owned(),
            ));
        }
        if tier == ViewportTierDto::TierA {
            let ipc = serde_json::json!({
                "op": "TierAViewportInput",
                "session_id": sid,
                "kind": kind_norm,
                "payload_json": req.payload_json,
            });
            let _ = self.forward_webview_json(&ipc)?;
        } else if let Some((sock, seq)) = mandrh_call {
            let payload = crate::mandrh_viewport::encode_input_payload(
                &sid,
                takeover_active,
                &kind_norm,
                &req.payload_json,
                ts.max(0) as u64,
            )?;
            let _ = crate::mandrh_viewport::call_mandrh_viewport_unix(
                &sock,
                seq,
                CMD_VIEWPORT_INPUT_SEND,
                &payload,
            )?;
        }
        let mut reg = self
            .viewport_sessions
            .lock()
            .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
        let entry = reg.sessions.get_mut(&sid).ok_or_else(|| {
            DaemonError::BadRequest(format!("viewport session '{sid}' not found"))
        })?;
        entry.last_activity_ns = ts;
        Ok(ViewportInputSendResp {
            session: entry.dto.clone(),
            accepted_kind: kind_norm,
        })
    }

    pub fn handle_viewport_takeover_request(
        &self,
        req: &ViewportTakeoverReq,
    ) -> Result<ViewportSessionDto, DaemonError> {
        let sid = validate_session_id(&req.session_id)?;
        let ts = now_ns();
        let (tier, mandrh_call) = {
            let mut reg = self
                .viewport_sessions
                .lock()
                .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
            reg.reap_idle(ts);
            let t = reg
                .sessions
                .get(&sid)
                .ok_or_else(|| {
                    DaemonError::BadRequest(format!("viewport session '{sid}' not found"))
                })?
                .dto
                .tier;
            let mc = if t == ViewportTierDto::TierB {
                reg.mandrh_viewport_socket
                    .clone()
                    .map(|sock| (sock, reg.alloc_mandrh_seq()))
            } else {
                None
            };
            (t, mc)
        };
        self.enforce_viewport_policy(
            tier,
            matches!(tier, ViewportTierDto::Html | ViewportTierDto::TierA),
            req.accept,
            req.actor_role.as_deref(),
            req.surface_kind,
            true,
        )?;
        if tier == ViewportTierDto::Html {
            return Err(DaemonError::Policy(
                "Html takeover stays off until a JavaScript grant".to_owned(),
            ));
        }
        if let Some((sock, seq)) = mandrh_call {
            let payload = crate::mandrh_viewport::encode_takeover_payload(
                &sid,
                req.accept,
                ts.max(0) as u64,
            )?;
            let _ = crate::mandrh_viewport::call_mandrh_viewport_unix(
                &sock,
                seq,
                CMD_VIEWPORT_TAKEOVER_REQUEST,
                &payload,
            )?;
        }
        let dto = {
            let mut reg = self
                .viewport_sessions
                .lock()
                .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
            let entry = reg.sessions.get_mut(&sid).ok_or_else(|| {
                DaemonError::BadRequest(format!("viewport session '{sid}' not found"))
            })?;
            if req.accept {
                match entry.dto.state {
                    ViewportTakeoverStateDto::HumanTakeoverRequested { expires_ns, .. } => {
                        if ts > expires_ns {
                            entry.dto.state = ViewportTakeoverStateDto::AgentActive;
                            return Err(DaemonError::Policy(
                                "takeover request expired after 300 s TTL".to_owned(),
                            ));
                        }
                        entry.dto.state = ViewportTakeoverStateDto::HumanTakeoverActive;
                    }
                    _ => {
                        return Err(DaemonError::BadRequest(
                            "no pending HumanTakeoverRequested transition".to_owned(),
                        ));
                    }
                }
            } else {
                if entry.dto.state != ViewportTakeoverStateDto::AgentActive {
                    return Err(DaemonError::BadRequest(
                        "takeover can only be requested from AgentActive".to_owned(),
                    ));
                }
                entry.dto.state = ViewportTakeoverStateDto::HumanTakeoverRequested {
                    requested_ns: ts,
                    expires_ns: ts.saturating_add(TAKEOVER_REQUEST_TTL_NS),
                };
            }
            entry.last_activity_ns = ts;
            entry.dto.clone()
        };
        self.append_browser_audit(
            if req.accept {
                "viewport_takeover_accept"
            } else {
                "viewport_takeover_request"
            },
            &sid,
            tier,
        );
        Ok(dto)
    }

    pub fn handle_viewport_takeover_resume(
        &self,
        req: &ViewportTakeoverResumeReq,
    ) -> Result<ViewportSessionDto, DaemonError> {
        let sid = validate_session_id(&req.session_id)?;
        let ts = now_ns();
        let (tier, mandrh_call) = {
            let mut reg = self
                .viewport_sessions
                .lock()
                .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
            reg.reap_idle(ts);
            let t = reg
                .sessions
                .get(&sid)
                .ok_or_else(|| {
                    DaemonError::BadRequest(format!("viewport session '{sid}' not found"))
                })?
                .dto
                .tier;
            let mc = if t == ViewportTierDto::TierB {
                reg.mandrh_viewport_socket
                    .clone()
                    .map(|sock| (sock, reg.alloc_mandrh_seq()))
            } else {
                None
            };
            (t, mc)
        };
        self.enforce_viewport_policy(
            tier,
            matches!(tier, ViewportTierDto::Html | ViewportTierDto::TierA),
            false,
            req.actor_role.as_deref(),
            req.surface_kind,
            true,
        )?;
        if tier == ViewportTierDto::Html {
            return Err(DaemonError::Policy(
                "Html takeover stays off until a JavaScript grant".to_owned(),
            ));
        }
        if let Some((sock, seq)) = mandrh_call {
            let payload = crate::mandrh_viewport::encode_resume_payload(&sid, ts.max(0) as u64)?;
            let _ = crate::mandrh_viewport::call_mandrh_viewport_unix(
                &sock,
                seq,
                CMD_VIEWPORT_TAKEOVER_RESUME,
                &payload,
            )?;
        }
        let dto = {
            let mut reg = self
                .viewport_sessions
                .lock()
                .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
            let entry = reg.sessions.get_mut(&sid).ok_or_else(|| {
                DaemonError::BadRequest(format!("viewport session '{sid}' not found"))
            })?;
            match entry.dto.state {
                ViewportTakeoverStateDto::HumanTakeoverActive
                | ViewportTakeoverStateDto::HumanTakeoverRequested { .. } => {
                    entry.dto.state = ViewportTakeoverStateDto::AgentActive;
                }
                _ => {
                    return Err(DaemonError::BadRequest(
                        "cannot resume agent from current takeover state".to_owned(),
                    ));
                }
            }
            entry.last_activity_ns = ts;
            entry.dto.clone()
        };
        self.append_browser_audit("viewport_takeover_resume", &sid, tier);
        Ok(dto)
    }

    pub fn handle_viewport_session_close(
        &self,
        req: &ViewportSessionCloseReq,
    ) -> Result<ViewportSessionCloseResp, DaemonError> {
        let sid = validate_session_id(&req.session_id)?;
        let (removed, mandrh_call) = {
            let mut reg = self
                .viewport_sessions
                .lock()
                .map_err(|_| DaemonError::Io("viewport_sessions lock poisoned".to_owned()))?;
            let rem = reg.sessions.remove(&sid);
            let mc = if rem
                .as_ref()
                .is_some_and(|e| e.dto.tier == ViewportTierDto::TierB)
            {
                reg.mandrh_viewport_socket
                    .clone()
                    .map(|sock| (sock, reg.alloc_mandrh_seq()))
            } else {
                None
            };
            (rem, mc)
        };
        if let Some(mut entry) = removed {
            entry.last_tier_a_element_refs.clear();
            entry.last_tier_a_frame_epoch = 0;
            for tile in &mut entry.last_tier_b_tiles {
                tile.qoi_bytes.fill(0);
            }
            entry.last_tier_b_tiles.clear();
            if entry.dto.tier == ViewportTierDto::Html {
                let ipc = serde_json::json!({
                    "op": "HtmlSessionClose",
                    "session_id": sid,
                });
                let _ = self.forward_webview_json(&ipc);
            } else if entry.dto.tier == ViewportTierDto::TierA {
                let ipc = serde_json::json!({
                    "op": "TierAViewportClose",
                    "session_id": sid,
                });
                let _ = self.forward_webview_json(&ipc);
            } else if let Some((sock, seq)) = mandrh_call {
                let payload = crate::mandrh_viewport::encode_close_payload(&sid)?;
                let reply = crate::mandrh_viewport::call_mandrh_viewport_unix(
                    &sock,
                    seq,
                    CMD_VIEWPORT_SESSION_CLOSE,
                    &payload,
                )?;
                let _receipt = crate::mandrh_viewport::decode_close_reply(&reply)?;
            }
            self.append_browser_audit("viewport_close", &sid, entry.dto.tier);
            return Ok(ViewportSessionCloseResp {
                session_id: sid,
                closed: true,
            });
        }
        Ok(ViewportSessionCloseResp {
            session_id: sid,
            closed: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tier_a_element_refs_caps_at_256_and_sanitizes_fields() {
        assert!(parse_tier_a_element_refs(None, 1).is_empty());
        assert!(parse_tier_a_element_refs(Some(&serde_json::json!("bad")), 1).is_empty());

        let long_role = "b".repeat(120);
        let long_name = "é".repeat(200);
        let mixed = serde_json::json!([
            { "handle": "invalid", "role": "button", "accessible_name": "Skip" },
            { "handle": "@e0", "role": "button", "accessible_name": "Zero" },
            { "handle": "@e1", "role": "   ", "accessible_name": "EmptyRole" },
            {
                "handle": " \u{202E}@e1\u{200B} ",
                "role": "button\u{0007}\u{E0061}",
                "accessible_name": "Submit\u{202E}\u{FEFF}\u{0007} Now",
                "extra_ignored": true
            },
            {
                "handle": "@e2",
                "role": long_role,
                "accessible_name": long_name
            },
            { "handle": "@e3", "role": "link" }
        ]);
        let parsed = parse_tier_a_element_refs(Some(&mixed), 42);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].handle, "@e1");
        assert_eq!(parsed[0].role, "button");
        assert_eq!(parsed[0].accessible_name, "Submit Now");
        assert_eq!(parsed[0].frame_epoch, 42);
        assert_eq!(parsed[1].role.len(), MAX_TIER_A_ROLE_BYTES);
        assert!(parsed[1].accessible_name.len() <= MAX_TIER_A_NAME_BYTES);
        assert_eq!(parsed[1].accessible_name.len() % 'é'.len_utf8(), 0);
        assert_eq!(parsed[2].handle, "@e3");
        assert_eq!(parsed[2].accessible_name, "");

        let oversized: Vec<serde_json::Value> = (1..=320)
            .map(|i| {
                serde_json::json!({
                    "handle": format!("@e{i}"),
                    "role": "button",
                    "accessible_name": format!("Item {i}")
                })
            })
            .collect();
        let capped = parse_tier_a_element_refs(Some(&serde_json::Value::Array(oversized)), 9);
        assert_eq!(capped.len(), MAX_TIER_A_ELEMENT_REFS);
        assert_eq!(capped[0].handle, "@e1");
        assert_eq!(capped[255].handle, "@e256");
        assert!(capped.iter().all(|e| e.frame_epoch == 9));
    }

    #[test]
    fn tier_a_element_refs_reap_idle_clears_cache() {
        let mut reg = ViewportSessionRegistry::default();
        let base_ts = 1_000_000_000_000i64;
        reg.sessions.insert(
            "vp-a".to_owned(),
            ViewportSessionEntry {
                dto: ViewportSessionDto {
                    session_id: "vp-a".to_owned(),
                    tier: ViewportTierDto::TierA,
                    origin: "https://example.test".to_owned(),
                    width: 1280,
                    height: 720,
                    frame_seq: 3,
                    state: ViewportTakeoverStateDto::AgentActive,
                },
                last_activity_ns: base_ts,
                last_tier_b_tiles: Vec::new(),
                last_tier_a_element_refs: vec![BrowserElementRefDto {
                    handle: "@e1".to_owned(),
                    frame_epoch: 3,
                    role: "button".to_owned(),
                    accessible_name: "Save".to_owned(),
                }],
                last_tier_a_frame_epoch: 3,
            },
        );
        let active = reg
            .latest_tier_a_element_refs(base_ts + 1_000, 128)
            .unwrap_or_else(|| panic!("active session refs should be cached"));
        assert_eq!(active.0, 3);
        assert_eq!(active.1.len(), 1);
        assert!(
            reg.latest_tier_a_element_refs(base_ts + VIEWPORT_IDLE_REAP_NS, 128)
                .is_none()
        );
        assert!(reg.sessions.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn tier_a_frame_pull_bridges_element_refs_into_browser_snapshot_and_clears_on_close()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let short_id = &uuid::Uuid::now_v7().simple().to_string()[..12];
        let base = std::env::temp_dir().join(format!("srxd-w5a-{short_id}"));
        let state_dir = base.join("s");
        let ws_dir = base.join("w");
        std::fs::create_dir_all(&state_dir)?;
        std::fs::create_dir_all(&ws_dir)?;
        let sock_path = state_dir.join("srx-webview.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let server = std::thread::spawn(move || {
            let mut handled = 0usize;
            for _ in 0..32 {
                if handled >= 6 {
                    break;
                }
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut line = String::new();
                let Ok(cloned) = stream.try_clone() else {
                    break;
                };
                let mut reader = BufReader::new(cloned);
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim())
                    .unwrap_or_else(|e| panic!("valid request JSON: {e}"));
                let op = req.get("op").and_then(serde_json::Value::as_str);
                let resp = match op {
                    Some("TierAViewportOpen") => serde_json::json!({
                        "ok": true,
                        "payload": { "opened": true }
                    }),
                    Some("TierAViewportFramePull") => serde_json::json!({
                        "ok": true,
                        "payload": {
                            "session_id": "tier-a-1",
                            "dirty_rect_count": 1,
                            "byte_len": 0,
                            "element_refs": [
                                { "handle": "@e1", "frame_epoch": 99, "role": "button", "accessible_name": "Run\u{202E}" },
                                { "handle": "@e2", "frame_epoch": 99, "role": "textbox", "accessible_name": "Query" },
                                { "handle": "@e3", "frame_epoch": 99, "role": "link", "accessible_name": "Docs" }
                            ]
                        }
                    }),
                    Some("SnapshotRefs") => serde_json::json!({
                        "ok": true,
                        "payload": []
                    }),
                    Some("TierAViewportClose") => serde_json::json!({
                        "ok": true,
                        "payload": { "closed": true }
                    }),
                    other => panic!("unexpected op: {other:?}"),
                };
                let out = format!("{resp}\n");
                let _ = stream.write_all(out.as_bytes());
                let _ = stream.flush();
                handled += 1;
            }
        });

        let rt = DaemonRuntime::open(crate::DaemonConfig::zero_config(state_dir, ws_dir))?;
        rt.configure_browser_tier_a_allowlist(&["https://example.test"])?;

        let _opened = rt.handle_viewport_session_open(&ViewportSessionOpenReq {
            session_id: "tier-a-1".to_owned(),
            url: "https://example.test/app".to_owned(),
            width: Some(1280),
            height: Some(720),
            actor_role: None,
            surface_kind: None,
        })?;

        let pull1 = rt.handle_viewport_frame_pull(&ViewportFramePullReq {
            session_id: "tier-a-1".to_owned(),
            actor_role: None,
            surface_kind: None,
        })?;
        assert_eq!(pull1.session.frame_seq, 1);

        let snap1 = rt.handle_browser_snapshot(&srx_proto::BrowserSnapshotReq {
            profile: "default".to_owned(),
            max_tokens: 16,
        })?;
        assert_eq!(snap1.frame_epoch, 1);
        assert_eq!(snap1.trust_rank, srx_proto::TrustRank::UntrustedExternal);
        assert_eq!(snap1.elements.len(), 2);
        assert_eq!(snap1.elements[0].handle, "@e1");
        assert_eq!(snap1.elements[0].accessible_name, "Run");
        assert_eq!(snap1.elements[0].frame_epoch, 1);
        assert_eq!(snap1.elements[1].handle, "@e2");

        let pull2 = rt.handle_viewport_frame_pull(&ViewportFramePullReq {
            session_id: "tier-a-1".to_owned(),
            actor_role: None,
            surface_kind: None,
        })?;
        assert_eq!(pull2.session.frame_seq, 2);
        let snap2 = rt.handle_browser_snapshot(&srx_proto::BrowserSnapshotReq {
            profile: "default".to_owned(),
            max_tokens: 256,
        })?;
        assert_eq!(snap2.frame_epoch, 2);
        assert_eq!(snap2.elements.len(), 3);
        assert!(snap2.elements.iter().all(|e| e.frame_epoch == 2));

        let closed = rt.handle_viewport_session_close(&ViewportSessionCloseReq {
            session_id: "tier-a-1".to_owned(),
            actor_role: None,
            surface_kind: None,
        })?;
        assert!(closed.closed);

        server
            .join()
            .unwrap_or_else(|_| panic!("mock server thread"));
        let _ = std::fs::remove_file(&sock_path);

        let snap_after_close = rt.handle_browser_snapshot(&srx_proto::BrowserSnapshotReq {
            profile: "default".to_owned(),
            max_tokens: 256,
        })?;
        assert!(snap_after_close.elements.is_empty());
        assert_eq!(snap_after_close.frame_epoch, 1);

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn html_viewport_routes_allowlisted_origin_and_bridges_screenshot_refs()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let short_id = &uuid::Uuid::now_v7().simple().to_string()[..12];
        let base = std::env::temp_dir().join(format!("srxd-html-{short_id}"));
        let state_dir = base.join("s");
        let ws_dir = base.join("w");
        std::fs::create_dir_all(&state_dir)?;
        std::fs::create_dir_all(&ws_dir)?;
        let sock_path = state_dir.join("srx-webview.sock");
        let listener = UnixListener::bind(&sock_path)?;
        listener.set_nonblocking(true)?;

        let png = {
            let mut bytes = PNG_SIGNATURE.to_vec();
            bytes.extend_from_slice(&[0, 0, 0, 13]);
            bytes.extend_from_slice(b"IHDR");
            bytes.extend_from_slice(&[0u8; 17]);
            bytes
        };
        let png_for_server = png.clone();

        let server = std::thread::spawn(move || {
            let mut handled = 0usize;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while handled < 4 && std::time::Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let mut line = String::new();
                let Ok(cloned) = stream.try_clone() else {
                    break;
                };
                let mut reader = BufReader::new(cloned);
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim())
                    .unwrap_or_else(|e| panic!("valid request JSON: {e}"));
                let op = req.get("op").and_then(serde_json::Value::as_str);
                let resp = match op {
                    Some("HtmlSessionOpen") => serde_json::json!({
                        "ok": true,
                        "payload": { "opened": true }
                    }),
                    Some("HtmlSessionScreenshot") => serde_json::json!({
                        "ok": true,
                        "payload": {
                            "session_id": "html-1",
                            "png_bytes": png_for_server,
                            "element_refs": [
                                { "handle": "@e1", "frame_epoch": 99, "role": "heading", "accessible_name": "Docs" }
                            ]
                        }
                    }),
                    Some("SnapshotRefs") => serde_json::json!({
                        "ok": true,
                        "payload": []
                    }),
                    Some("HtmlSessionClose") => serde_json::json!({
                        "ok": true,
                        "payload": { "closed": true }
                    }),
                    other => panic!("unexpected op: {other:?}"),
                };
                let out = format!("{resp}\n");
                let _ = stream.write_all(out.as_bytes());
                let _ = stream.flush();
                handled += 1;
            }
        });

        let rt = DaemonRuntime::open(crate::DaemonConfig::zero_config(state_dir, ws_dir))?;
        rt.configure_browser_html_allowlist(&["https://docs.example.test"])?;

        let opened = rt.handle_viewport_session_open(&ViewportSessionOpenReq {
            session_id: "html-1".to_owned(),
            url: "https://docs.example.test/guide".to_owned(),
            width: Some(1280),
            height: Some(720),
            actor_role: None,
            surface_kind: None,
        })?;
        assert_eq!(opened.tier, ViewportTierDto::Html);

        let pulled = rt.handle_viewport_frame_pull(&ViewportFramePullReq {
            session_id: "html-1".to_owned(),
            actor_role: None,
            surface_kind: None,
        })?;
        assert_eq!(pulled.session.frame_seq, 1);
        assert_eq!(pulled.png_bytes.as_deref(), Some(png.as_slice()));
        assert_eq!(pulled.byte_len, png.len() as u64);

        let snap = rt.handle_browser_snapshot(&srx_proto::BrowserSnapshotReq {
            profile: "default".to_owned(),
            max_tokens: 16,
        })?;
        assert_eq!(snap.frame_epoch, 1);
        assert_eq!(snap.trust_rank, srx_proto::TrustRank::UntrustedExternal);
        assert_eq!(snap.elements.len(), 1);
        assert_eq!(snap.elements[0].handle, "@e1");
        assert_eq!(snap.elements[0].role, "heading");

        let input_err = rt.handle_viewport_input_send(&ViewportInputSendReq {
            session_id: "html-1".to_owned(),
            kind: "click".to_owned(),
            payload_json: "{}".to_owned(),
            actor_role: None,
            surface_kind: None,
        });
        assert!(matches!(input_err, Err(DaemonError::Policy(_))));

        let closed = rt.handle_viewport_session_close(&ViewportSessionCloseReq {
            session_id: "html-1".to_owned(),
            actor_role: None,
            surface_kind: None,
        })?;
        assert!(closed.closed);

        if server.join().is_err() {
            return Err("mock server thread".into());
        }
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn cap_inline_viewport_reply_keeps_small_and_drops_oversize_png() {
        let dto = ViewportSessionDto {
            session_id: "vp-cap".to_owned(),
            tier: ViewportTierDto::TierA,
            origin: "http://127.0.0.1:8080".to_owned(),
            width: 800,
            height: 600,
            frame_seq: 1,
            state: ViewportTakeoverStateDto::AgentActive,
        };
        let small = cap_inline_viewport_reply(ViewportFramePullResp {
            session: dto.clone(),
            dirty_rect_count: 1,
            byte_len: 64,
            tiles: Vec::new(),
            png_bytes: Some(vec![1u8; 64]),
        });
        assert_eq!(small.byte_len, 64);
        assert_eq!(small.png_bytes.as_deref().map(<[u8]>::len), Some(64));

        let large = cap_inline_viewport_reply(ViewportFramePullResp {
            session: dto,
            dirty_rect_count: 1,
            byte_len: 25_600,
            tiles: Vec::new(),
            png_bytes: Some(vec![200u8; 25_600]),
        });
        assert_eq!(large.byte_len, 25_600);
        assert_eq!(large.dirty_rect_count, 1);
        assert!(large.png_bytes.is_none());
        let encoded = serde_json::to_vec(&large).unwrap_or_default();
        assert!(encoded.len() <= srx_proto::INLINE_PAYLOAD_CAP - 1024);
    }

    #[test]
    fn extract_origin_host_and_loopback_viewport_allowlist_helpers() {
        assert_eq!(extract_origin_host("http://127.0.0.1:8080"), "127.0.0.1");
        assert_eq!(
            extract_origin_host("http://localhost:3000/app"),
            "localhost"
        );
        assert_eq!(extract_origin_host("http://[::1]:3773"), "::1");
        assert_eq!(
            extract_origin_host("https://docs.example.com:443/"),
            "docs.example.com"
        );
        assert_eq!(
            normalize_origin_and_check_vault("http://[::1]:3773/workspace").ok(),
            Some("http://[::1]:3773".to_owned())
        );
        assert!(is_loopback_viewport_host("127.0.0.1"));
        assert!(is_loopback_viewport_host("localhost"));
        assert!(is_loopback_viewport_host("feat-abc.localhost"));
        assert!(is_loopback_viewport_host("::1"));
        assert!(!is_loopback_viewport_host("example.com"));
        assert!(!is_loopback_viewport_host("notlocalhost"));
    }

    #[cfg(unix)]
    #[test]
    fn viewport_open_allows_loopback_and_settings_allowlist_but_fails_closed_for_unlisted_and_vault()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let short_id = &uuid::Uuid::now_v7().simple().to_string()[..12];
        let base = std::env::temp_dir().join(format!("srx-vpa-{short_id}"));
        let state_dir = base.join("s");
        let ws_dir = base.join("w");
        std::fs::create_dir_all(&state_dir)?;
        std::fs::create_dir_all(&ws_dir)?;
        let sock_path = state_dir.join("srx-webview.sock");
        let listener = UnixListener::bind(&sock_path)?;

        let server = std::thread::spawn(move || {
            let mut handled = 0usize;
            for _ in 0..32 {
                if handled >= 8 {
                    break;
                }
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let Ok(cloned) = stream.try_clone() else {
                    break;
                };
                let mut reader = BufReader::new(cloned);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value =
                    serde_json::from_str(line.trim()).unwrap_or(serde_json::Value::Null);
                let resp = match req.get("op").and_then(serde_json::Value::as_str) {
                    Some("TierAViewportOpen") => serde_json::json!({
                        "ok": true,
                        "payload": {
                            "session_id": req.get("session_id").cloned().unwrap_or_default(),
                            "origin": req.get("url").cloned().unwrap_or_default(),
                            "width": 1280,
                            "height": 720,
                            "transport": "cdp-pipe"
                        }
                    }),
                    Some("TierAViewportClose") => serde_json::json!({
                        "ok": true,
                        "payload": { "closed": true }
                    }),
                    other => panic!("unexpected op: {other:?}"),
                };
                let _ = stream.write_all(format!("{resp}\n").as_bytes());
                let _ = stream.flush();
                handled += 1;
            }
        });

        let rt = DaemonRuntime::open(crate::DaemonConfig::zero_config(state_dir, ws_dir))?;

        // 1. Empty browser_allowlist must NOT allow unlisted public origins.
        let unlisted_err = rt.handle_viewport_session_open(&ViewportSessionOpenReq {
            session_id: "unlisted-1".to_owned(),
            url: "https://untrusted.example.invalid/".to_owned(),
            width: Some(1280),
            height: Some(720),
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
        });
        assert!(
            matches!(unlisted_err, Err(DaemonError::Policy(ref m)) if m.contains("Tier B refused")),
            "expected Tier B refusal for unlisted origin, got: {unlisted_err:?}"
        );

        // 2. Loopback origins open directly in Tier A without SRX_TIER_A_ALLOWLIST.
        let lb_ip = rt.handle_viewport_session_open(&ViewportSessionOpenReq {
            session_id: "lb-ip".to_owned(),
            url: "http://127.0.0.1:8080/workspace".to_owned(),
            width: Some(1280),
            height: Some(720),
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
        })?;
        assert_eq!(lb_ip.tier, ViewportTierDto::TierA);
        let _ = rt.handle_viewport_session_close(&ViewportSessionCloseReq {
            session_id: "lb-ip".to_owned(),
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
        })?;

        let lb_host = rt.handle_viewport_session_open(&ViewportSessionOpenReq {
            session_id: "lb-host".to_owned(),
            url: "http://localhost:3000/".to_owned(),
            width: Some(1280),
            height: Some(720),
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
        })?;
        assert_eq!(lb_host.tier, ViewportTierDto::TierA);
        let _ = rt.handle_viewport_session_close(&ViewportSessionCloseReq {
            session_id: "lb-host".to_owned(),
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
        })?;

        // 3. Operator-trusted browser_allowlist routes exact and subdomain hosts to Tier A.
        rt.ag_settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .browser_allowlist = vec!["example.com".to_owned(), "1password.com".to_owned()];

        let exact = rt.handle_viewport_session_open(&ViewportSessionOpenReq {
            session_id: "allow-exact".to_owned(),
            url: "https://example.com/".to_owned(),
            width: Some(1280),
            height: Some(720),
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
        })?;
        assert_eq!(exact.tier, ViewportTierDto::TierA);
        let _ = rt.handle_viewport_session_close(&ViewportSessionCloseReq {
            session_id: "allow-exact".to_owned(),
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
        })?;

        let sub = rt.handle_viewport_session_open(&ViewportSessionOpenReq {
            session_id: "allow-sub".to_owned(),
            url: "https://docs.example.com/guide".to_owned(),
            width: Some(1280),
            height: Some(720),
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
        })?;
        assert_eq!(sub.tier, ViewportTierDto::TierA);
        let _ = rt.handle_viewport_session_close(&ViewportSessionCloseReq {
            session_id: "allow-sub".to_owned(),
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
        })?;

        // 4. Vault domains remain blocked even if present in browser_allowlist.
        let vault_err = rt.handle_viewport_session_open(&ViewportSessionOpenReq {
            session_id: "vault-1".to_owned(),
            url: "https://1password.com/".to_owned(),
            width: Some(1280),
            height: Some(720),
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::DesktopGui),
        });
        assert!(
            matches!(vault_err, Err(DaemonError::Policy(ref m)) if m.contains("vault domain")),
            "expected vault refusal, got: {vault_err:?}"
        );

        let _ = server.join();
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }
}
