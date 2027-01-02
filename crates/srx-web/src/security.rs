//! Security policy, CSP split, `PairingTicket` auth, SAS codes, and `ZeroizeOnDrop` sessions.

use crate::error::WebError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_icons::theme::{ThemeFamily, ThemeId};
use srx_kit::{UiDensity, WebGpuFailoverState};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{EgressTier, PairingTicket, PeerRole, SurfaceKind};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum `PairingTicket` and `/r/<slug>` TTL (`120 s` per `INV-SURF-07`).
pub const MAX_PAIRING_TTL_NS: i64 = 120 * 1_000_000_000;
/// Maximum active web session duration (`8 h`).
pub const MAX_SESSION_TTL_NS: i64 = 8 * 3600 * 1_000_000_000;
/// Rate-limit window for pairing claims (`60 s`).
pub const RATE_WINDOW_NS: i64 = 60 * 1_000_000_000;
/// Maximum pairing claim attempts per client IP per rate window.
pub const MAX_PAIRING_PER_IP: u32 = 16;
/// Maximum pending opaque `/r/<slug>` entries held in memory.
pub const MAX_SLUG_ENTRIES: usize = 256;
/// Maximum unexpired replay-tracked pairing nonces held in memory.
pub const MAX_USED_NONCES: usize = 4096;
/// Maximum active in-memory web sessions.
pub const MAX_ACTIVE_SESSIONS: usize = 256;
/// Maximum tracked client IP rate-limit buckets.
pub const MAX_IP_RATE_BUCKETS: usize = 4096;
/// Maximum in-memory audit events retained by `WebAuthState`.
pub const MAX_AUDIT_EVENTS: usize = 64;
/// Maximum concurrent pending `"Edit Before Approve"` slots (`ADR-0036`).
pub const MAX_PENDING_EDIT_SLOTS: usize = 64;
/// Maximum pending approval edit lifetime (`120 s`, `ADR-0036`).
pub const PENDING_EDIT_TTL_NS: i64 = 120 * 1_000_000_000;
/// Maximum decided approval request IDs retained for single-use CAS (`ADR-0036`).
pub const MAX_DECIDED_APPROVAL_REQUESTS: usize = 4_096;
pub use crate::csp::{
    DOCUMENT_CSP, EDITOR_DOCUMENT_CSP, MAX_RELAY_URL_BYTES, STATIC_NO_JS_CSP, validate_relay_url,
};

static ENTROPY_SEQ: AtomicU64 = AtomicU64::new(1);

/// Runtime configuration for `srx web serve` and `app.sharbh.dev`.
#[derive(Debug, Clone)]
pub struct WebSecurityConfig {
    pub bind: String,
    pub root_dir: Option<PathBuf>,
    pub workspace_dir: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub relay_urls: Vec<String>,
    pub egress: EgressTier,
    pub allow_remote: bool,
    pub surface_config_path: Option<PathBuf>,
}

impl Default for WebSecurityConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:3773".to_owned(),
            root_dir: None,
            workspace_dir: None,
            state_dir: None,
            relay_urls: Vec::new(),
            egress: EgressTier::AirgapLocal,
            allow_remote: false,
            surface_config_path: None,
        }
    }
}

fn is_valid_bind_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    host.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn parse_bind_host_port(bind: &str) -> Option<(&str, u16)> {
    if bind.is_empty()
        || bind != bind.trim()
        || bind
            .chars()
            .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
    {
        return None;
    }
    let (host, port_str) = if let Some(after_open) = bind.strip_prefix('[') {
        let (v6_str, trailing) = after_open.split_once(']')?;
        let port_str = trailing.strip_prefix(':')?;
        if v6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        (v6_str, port_str)
    } else {
        if bind.contains('[') || bind.contains(']') {
            return None;
        }
        let (h, p) = bind.rsplit_once(':')?;
        if h.is_empty() || h.contains(':') {
            return None;
        }
        if h.parse::<std::net::Ipv4Addr>().is_err() && !is_valid_bind_hostname(h) {
            return None;
        }
        (h, p)
    };
    if !(1..=5).contains(&port_str.len())
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || (port_str.len() > 1 && port_str.starts_with('0'))
    {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    Some((host, port))
}

/// Returns `true` when `bind` targets a loopback address (`127.0.0.1`, `::1`, or `localhost`).
pub fn is_loopback_bind(bind: &str) -> bool {
    let Some((host, _)) = parse_bind_host_port(bind) else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Validates the complete server configuration fail-closed before binding sockets.
pub fn validate_config(cfg: &WebSecurityConfig) -> Result<(), WebError> {
    if parse_bind_host_port(&cfg.bind).is_none() {
        return Err(WebError::BadRequest(format!(
            "Invalid bind address '{}'.",
            cfg.bind
        )));
    }
    if !is_loopback_bind(&cfg.bind) {
        return Err(WebError::Forbidden(format!(
            "Refusing non-loopback bind '{}'. LAN TLS stays on srx-pair.",
            cfg.bind
        )));
    }
    for url in &cfg.relay_urls {
        let _ = validate_relay_url(url, cfg.egress)?;
    }
    Ok(())
}

/// Returns the normative HTTP response headers for top-level HTML documents (`specs/surfaces.md` §6.8).
pub fn document_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Cross-Origin-Opener-Policy", "same-origin".to_owned()),
        ("Cross-Origin-Embedder-Policy", "require-corp".to_owned()),
        ("X-Frame-Options", "DENY".to_owned()),
        ("X-Content-Type-Options", "nosniff".to_owned()),
        ("Referrer-Policy", "no-referrer".to_owned()),
        (
            "Permissions-Policy",
            "camera=(self), microphone=(), geolocation=()".to_owned(),
        ),
        ("Cache-Control", "no-store".to_owned()),
        ("Content-Security-Policy", STATIC_NO_JS_CSP.to_owned()),
    ]
}

/// Returns the normative HTTP response headers for the `/editor` `wasm32` island document.
pub fn editor_document_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Cross-Origin-Opener-Policy", "same-origin".to_owned()),
        ("Cross-Origin-Embedder-Policy", "require-corp".to_owned()),
        ("X-Frame-Options", "DENY".to_owned()),
        ("X-Content-Type-Options", "nosniff".to_owned()),
        ("Referrer-Policy", "no-referrer".to_owned()),
        (
            "Permissions-Policy",
            "camera=(self), microphone=(), geolocation=()".to_owned(),
        ),
        ("Cache-Control", "no-store".to_owned()),
        ("Content-Security-Policy", EDITOR_DOCUMENT_CSP.to_owned()),
    ]
}

/// Returns the HTTP response headers for the Dedicated Worker script (`VER-SURF-67`).
///
/// Only the Worker response header extends `connect-src` with operator-pinned relay URLs.
pub fn worker_headers(cfg: &WebSecurityConfig) -> Result<Vec<(&'static str, String)>, WebError> {
    let csp = crate::csp::build_worker_csp(&cfg.relay_urls, cfg.egress)?;
    Ok(vec![
        ("Cross-Origin-Resource-Policy", "same-origin".to_owned()),
        ("X-Content-Type-Options", "nosniff".to_owned()),
        ("Cache-Control", "no-store".to_owned()),
        ("Content-Security-Policy", csp),
    ])
}

/// Canonical signing payload for a [`PairingTicket`].
pub fn pairing_ticket_signing_bytes(ticket: &PairingTicket) -> Vec<u8> {
    srx_proto::pairing_ticket_signing_bytes(ticket)
}

/// Returns a deterministic 6-digit visual SAS verification code (`"NNN-NNN"`).
pub fn compute_sas_code(ticket: &PairingTicket, session_salt: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.sas.v1");
    hasher.update(ticket.host_node_id);
    hasher.update(ticket.nonce);
    hasher.update(session_salt);
    let digest = hasher.finalize();
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03}-{:03}", num / 1_000, num % 1_000)
}

/// Derives fresh 32-byte key material from OS CSPRNG, `RandomState`, clock, and label.
pub fn derive_ephemeral_bytes(label: &[u8], counter: u64) -> [u8; 32] {
    let now = system_now_ns();
    let seq = ENTROPY_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(b"srx.web.entropy.v2");
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut os_bytes = [0u8; 32];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(&mut os_bytes).is_ok()
        {
            hasher.update(os_bytes);
        }
        os_bytes.zeroize();
    }
    for i in 0u64..4 {
        let mut rs = RandomState::new().build_hasher();
        rs.write_u64(i);
        rs.write_u64(seq);
        hasher.update(rs.finish().to_le_bytes());
    }
    hasher.update(label);
    hasher.update(now.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(counter.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da: [u8; 32] = Sha256::digest(a.as_bytes()).into();
    let db: [u8; 32] = Sha256::digest(b.as_bytes()).into();
    constant_time_eq_32(&da, &db)
}

fn is_valid_session_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Mints a short-lived Ed25519-signed [`PairingTicket`] (`1..=120 s` TTL).
pub fn mint_signed_ticket(
    signing_key: &SigningKey,
    ttl_secs: u64,
    now_ns: i64,
    relay_hint: Option<String>,
    seed_counter: u64,
) -> Result<PairingTicket, WebError> {
    if ttl_secs == 0 || ttl_secs > 120 {
        return Err(WebError::PairingTicketRejected(
            "TTL must be between 1 and 120 seconds.".to_owned(),
        ));
    }
    if relay_hint.as_deref().is_some_and(|hint| !hint.is_empty()) {
        return Err(WebError::PairingTicketRejected(
            "relay_hint must stay empty on the v0.1.0 pair path.".to_owned(),
        ));
    }
    let tid_full = derive_ephemeral_bytes(b"ticket_id", seed_counter);
    let mut ticket_id = [0u8; 16];
    ticket_id.copy_from_slice(&tid_full[..16]);
    let nonce = derive_ephemeral_bytes(b"nonce", seed_counter);
    let mut ticket = PairingTicket {
        ticket_version: srx_proto::PAIR_TICKET_VERSION,
        ticket_id,
        host_node_id: signing_key.verifying_key().to_bytes(),
        intended_surface: SurfaceKind::Web,
        max_role: PeerRole::Operator,
        lan_hint: Some("127.0.0.1".to_owned()),
        relay_hint: None,
        nonce,
        expires_ns: now_ns.saturating_add((ttl_secs as i64).saturating_mul(1_000_000_000)),
        cert_sha256: [0u8; 32],
        lan_url: String::new(),
        host_sig: [0u8; 64],
    };
    let msg = pairing_ticket_signing_bytes(&ticket);
    ticket.host_sig = signing_key.sign(&msg).to_bytes();
    Ok(ticket)
}

/// Canonical `HttpOnly; SameSite=Strict` cookie name carrying server-managed review sessions.
pub const REVIEW_SESSION_COOKIE_NAME: &str = "srx_session";
/// Maximum active single-use CSRF tokens stored in memory for review forms.
pub const MAX_REVIEW_CSRF_TOKENS: usize = 1_024;
/// Lifetime of one single-use review form CSRF token (`15` minutes).
pub const REVIEW_CSRF_TTL_NS: i64 = 15 * 60 * 1_000_000_000;

/// Extracts a valid `srx_session` cookie value from an HTTP `Cookie` header.
pub fn extract_session_cookie(headers: &BTreeMap<String, String>) -> Option<&str> {
    let raw = headers.get("cookie")?;
    for pair in raw.split(';') {
        let Some((k, v)) = pair.trim().split_once('=') else {
            continue;
        };
        if k.trim() == REVIEW_SESSION_COOKIE_NAME {
            let val = v.trim();
            if is_valid_session_token(val) {
                return Some(val);
            }
        }
    }
    None
}

/// Builds a strict `Set-Cookie` header value (`HttpOnly; SameSite=Strict; Path=/`).
pub fn build_session_set_cookie_header(token_hex: &str) -> Result<String, WebError> {
    if !is_valid_session_token(token_hex) {
        return Err(WebError::Unauthorized(
            "Invalid session token format.".to_owned(),
        ));
    }
    Ok(format!(
        "{REVIEW_SESSION_COOKIE_NAME}={token_hex}; HttpOnly; SameSite=Strict; Path=/"
    ))
}

/// Derives a deterministic 16-byte review session UUID for `approval_nonces`.
pub fn review_session_uuid(token_hex: &str) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.web.review.session/v1\0");
    hasher.update(token_hex.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Ephemeral in-memory session key zeroized immediately on drop (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct WebSessionKey(pub [u8; 32]);

fn default_ui_density() -> UiDensity {
    UiDensity::Normal
}

fn default_theme_slug() -> String {
    "sharbh-dark".to_owned()
}

fn default_morph_profile() -> String {
    "auto".to_owned()
}

/// Returns the canonical family slug for a built-in [`ThemeId`].
#[must_use]
pub const fn theme_family_slug(id: ThemeId) -> &'static str {
    match id.family() {
        Some(f) => f.slug(),
        None => "hc",
    }
}

/// Returns the canonical family slug for a unified [`srx_icons::community::ThemeRef`].
#[must_use]
pub const fn theme_ref_family_slug(theme_ref: srx_icons::community::ThemeRef) -> &'static str {
    match theme_ref {
        srx_icons::community::ThemeRef::Builtin(id) => theme_family_slug(id),
        srx_icons::community::ThemeRef::Community(id) => id.slug(),
    }
}

/// Validates a theme identifier strictly against the compiled `srx-icons` allowlist.
///
/// Accepts built-in Trinity/HC slugs, community OSS theme slugs, bare family slugs, or legacy aliases.
pub fn validate_theme_slug(
    raw: &str,
) -> Result<(srx_icons::community::ThemeRef, &'static str), WebError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(WebError::BadRequest("Invalid theme slug.".to_owned()));
    }
    if trimmed == "system" {
        return Ok((
            srx_icons::community::ThemeRef::Builtin(ThemeId::SharbhDark),
            "system",
        ));
    }
    if let Some(theme_ref) = srx_icons::community::ThemeRef::from_slug(trimmed) {
        return Ok((theme_ref, theme_ref.slug()));
    }
    if let Some(family) = ThemeFamily::from_slug(trimmed) {
        let id = family.dark_theme();
        return Ok((srx_icons::community::ThemeRef::Builtin(id), id.slug()));
    }
    if trimmed == "hc" {
        return Ok((
            srx_icons::community::ThemeRef::Builtin(ThemeId::HcDark),
            ThemeId::HcDark.slug(),
        ));
    }
    Err(WebError::BadRequest("Unknown theme slug.".to_owned()))
}

/// Parses a strict canonical [`UiDensity`] name (`"compact"`, `"normal"`, or `"comfortable"`).
pub fn parse_ui_density(raw: &str) -> Result<UiDensity, WebError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "compact" => Ok(UiDensity::Compact),
        "normal" => Ok(UiDensity::Normal),
        "comfortable" => Ok(UiDensity::Comfortable),
        _ => Err(WebError::BadRequest("Invalid UI density.".to_owned())),
    }
}

/// Validates an adaptive fidelity profile string (`"auto"`, `"f0"`..=`"f5"`, or canonical/legacy name).
pub fn validate_morph_profile(raw: &str) -> Result<String, WebError> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm == "auto" {
        return Ok(norm);
    }
    if let Some(p) = srx_proto::FidelityProfile::parse_str(&norm) {
        return Ok(p.short_code().to_ascii_lowercase());
    }
    Err(WebError::BadRequest("Invalid morph profile.".to_owned()))
}

/// In-memory authenticated web session (never stored in browser JS storage).
///
/// Zero-JS HTML `<form method="POST">` routes carry this opaque token inside a server-set
/// `HttpOnly; SameSite=Strict` cookie paired with single-use CSRF tokens.
pub struct WebSession {
    pub token_hex: String,
    pub sas_code: String,
    pub role: PeerRole,
    pub created_ns: i64,
    pub expires_ns: i64,
    pub key: WebSessionKey,
    pub gpu_state: WebGpuFailoverState,
    pub theme_family: String,
    pub theme_slug: String,
    pub cvd_safe: bool,
    pub ui_density: UiDensity,
    pub morph_profile: String,
}

impl Drop for WebSession {
    fn drop(&mut self) {
        self.token_hex.zeroize();
    }
}

/// Safe public summary returned after successful pairing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSessionSummary {
    pub session_token: String,
    pub sas_code: String,
    pub role: String,
    pub expires_ns: i64,
    pub gpu_backend: String,
    pub theme_family: String,
    #[serde(default = "default_theme_slug")]
    pub theme_slug: String,
    #[serde(default)]
    pub cvd_safe: bool,
    #[serde(default = "default_ui_density")]
    pub ui_density: UiDensity,
    #[serde(default = "default_morph_profile")]
    pub morph_profile: String,
}

impl From<&WebSession> for WebSessionSummary {
    fn from(s: &WebSession) -> Self {
        Self {
            session_token: s.token_hex.clone(),
            sas_code: s.sas_code.clone(),
            role: format!("{:?}", s.role),
            expires_ns: s.expires_ns,
            gpu_backend: format!("{:?}", s.gpu_state.backend),
            theme_family: s.theme_family.clone(),
            theme_slug: s.theme_slug.clone(),
            cvd_safe: s.cvd_safe,
            ui_density: s.ui_density,
            morph_profile: s.morph_profile.clone(),
        }
    }
}

/// Redacted in-memory audit event recorded for web workspace actions.
#[derive(Debug, Clone, Serialize)]
pub struct WebAuditEvent {
    pub ts_ns: i64,
    pub kind: String,
    pub actor_role: String,
    pub target: String,
    pub verdict: String,
}

/// Stateful single-use ticket, slug, rate-limit, audit ring, and session registry.
pub struct WebAuthState {
    host_key: SigningKey,
    used_nonces: BTreeMap<[u8; 32], i64>,
    ip_attempts: BTreeMap<String, (i64, u32)>,
    slugs: BTreeMap<String, (PairingTicket, i64)>,
    sessions: BTreeMap<String, WebSession>,
    audit_log: VecDeque<WebAuditEvent>,
    counter: u64,
    initial_ui_density: UiDensity,
    initial_morph_profile: String,
    pending_edits: PendingEditStore,
    review_csrf_tokens: BTreeMap<String, ([u8; 16], i64)>,
    pending_web_context: BTreeMap<String, Vec<String>>,
}

/// Staged two-step `0 B JS` `"Edit Before Approve"` preview slot (`ADR-0036`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalEdit {
    pub session_id: String,
    pub request_id: String,
    pub action_digest_hex: String,
    pub edited_patch: String,
    pub edited_patch_sha256_hex: String,
    pub requires_step_up: bool,
    pub expires_ns: i64,
}

/// Bounded in-memory pending-edit registry with atomic single-use `request_id` CAS (`ADR-0036`).
#[derive(Debug, Default)]
pub struct PendingEditStore {
    slots: BTreeMap<(String, String), PendingApprovalEdit>,
    slot_spaces: BTreeMap<(String, String), String>,
    decided_requests: BTreeSet<String>,
    decided_order: VecDeque<String>,
}

fn validate_pending_edit_token(raw: &str, field: &str, max_bytes: usize) -> Result<(), WebError> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw.len() > max_bytes
        || raw
            .chars()
            .any(|c| srx_proto::is_invisible_or_control(c) || c.is_whitespace())
    {
        return Err(WebError::BadRequest(format!(
            "Invalid {field}: must be non-empty, <= {max_bytes} bytes, and free of whitespace, control, or BiDi characters."
        )));
    }
    Ok(())
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl PendingEditStore {
    /// Stages a secret-scanned, BiDi-checked edit preview slot (`HTTP 422` zero-echo on secret).
    pub fn stage_preview(
        &mut self,
        session_id: &str,
        request_id: &str,
        action_digest_hex: &str,
        edited_patch: &str,
        requires_step_up: bool,
        now_ns: i64,
    ) -> Result<PendingApprovalEdit, WebError> {
        validate_pending_edit_token(session_id, "session_id", 256)?;
        validate_pending_edit_token(request_id, "request_id", 256)?;
        validate_pending_edit_token(action_digest_hex, "action_digest_hex", 256)?;
        if edited_patch.is_empty()
            || edited_patch.trim().is_empty()
            || edited_patch.len() > 16 * 1024
        {
            return Err(WebError::BadRequest(
                "edited_patch must be non-blank and between 1 and 16384 bytes.".to_owned(),
            ));
        }
        if self.decided_requests.contains(request_id) {
            return Err(WebError::Conflict(
                "Approval request was already decided.".to_owned(),
            ));
        }
        if edited_patch.chars().any(|c| {
            (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                || srx_proto::is_invisible_format(c)
        }) {
            return Err(WebError::UnprocessableEntity(
                "Edited patch contains forbidden control or BiDi characters.".to_owned(),
            ));
        }
        let matcher = LinearSecretMatcher::new();
        if matches!(
            matcher.scan(edited_patch.as_bytes()),
            srx_policy::ScrubStatus::SecretFound { .. }
        ) {
            return Err(WebError::UnprocessableEntity(
                "Edited patch contains a detected secret and was rejected.".to_owned(),
            ));
        }
        self.slots.retain(|_, slot| slot.expires_ns > now_ns);
        self.slot_spaces.retain(|k, _| self.slots.contains_key(k));
        let key = (session_id.to_owned(), request_id.to_owned());
        if !self.slots.contains_key(&key) && self.slots.len() >= MAX_PENDING_EDIT_SLOTS {
            return Err(WebError::TooManyRequests(
                "Pending approval edit slot cap (64) reached.".to_owned(),
            ));
        }
        let digest = Sha256::digest(edited_patch.as_bytes());
        let entry = PendingApprovalEdit {
            session_id: session_id.to_owned(),
            request_id: request_id.to_owned(),
            action_digest_hex: action_digest_hex.to_owned(),
            edited_patch: edited_patch.to_owned(),
            edited_patch_sha256_hex: hex_encode(&digest),
            requires_step_up,
            expires_ns: now_ns.saturating_add(PENDING_EDIT_TTL_NS),
        };
        self.slot_spaces.remove(&key);
        self.slots.insert(key, entry.clone());
        Ok(entry)
    }

    /// Stages a preview slot bound to a specific Team Space ID (`ADR-0036`).
    #[allow(clippy::too_many_arguments)]
    pub fn stage_preview_in_space(
        &mut self,
        session_id: &str,
        space_id: &str,
        request_id: &str,
        action_digest_hex: &str,
        edited_patch: &str,
        requires_step_up: bool,
        now_ns: i64,
    ) -> Result<PendingApprovalEdit, WebError> {
        validate_pending_edit_token(space_id, "space_id", 64)?;
        let entry = self.stage_preview(
            session_id,
            request_id,
            action_digest_hex,
            edited_patch,
            requires_step_up,
            now_ns,
        )?;
        self.slot_spaces.insert(
            (session_id.to_owned(), request_id.to_owned()),
            space_id.to_owned(),
        );
        Ok(entry)
    }

    /// Confirms a staged preview slot bound to `space_id`, rejecting cross-space replay without
    /// consuming the staged slot.
    pub fn confirm_edit_in_space(
        &mut self,
        session_id: &str,
        space_id: &str,
        request_id: &str,
        expected_digest_hex: &str,
        step_up_receipt_hex: Option<&str>,
        now_ns: i64,
    ) -> Result<PendingApprovalEdit, WebError> {
        validate_pending_edit_token(space_id, "space_id", 64)?;
        self.slots.retain(|_, slot| slot.expires_ns > now_ns);
        self.slot_spaces.retain(|k, _| self.slots.contains_key(k));
        let key = (session_id.to_owned(), request_id.to_owned());
        if self.slots.contains_key(&key)
            && self.slot_spaces.get(&key).map(String::as_str) != Some(space_id)
        {
            return Err(WebError::Forbidden(
                "Approval edit space_id does not match staged preview.".to_owned(),
            ));
        }
        self.confirm_edit(
            session_id,
            request_id,
            expected_digest_hex,
            step_up_receipt_hex,
            now_ns,
        )
    }

    /// Confirms a staged preview slot with constant-time digest check, step-up gate, and single-use CAS.
    pub fn confirm_edit(
        &mut self,
        session_id: &str,
        request_id: &str,
        expected_digest_hex: &str,
        step_up_receipt_hex: Option<&str>,
        now_ns: i64,
    ) -> Result<PendingApprovalEdit, WebError> {
        validate_pending_edit_token(session_id, "session_id", 256)?;
        validate_pending_edit_token(request_id, "request_id", 256)?;
        let expected_trimmed = expected_digest_hex.trim();
        validate_pending_edit_token(expected_trimmed, "expected_digest_hex", 256)?;
        if let Some(raw_receipt) = step_up_receipt_hex
            && (raw_receipt.len() > 4096
                || raw_receipt.chars().any(srx_proto::is_invisible_or_control))
        {
            return Err(WebError::BadRequest(
                "Invalid step_up_receipt_hex.".to_owned(),
            ));
        }
        self.slots.retain(|_, slot| slot.expires_ns > now_ns);
        self.slot_spaces.retain(|k, _| self.slots.contains_key(k));
        if self.decided_requests.contains(request_id) {
            return Err(WebError::Conflict(
                "Approval request was already decided.".to_owned(),
            ));
        }
        let key = (session_id.to_owned(), request_id.to_owned());
        let Some(slot) = self.slots.get(&key) else {
            return Err(WebError::BadRequest(
                "Pending approval edit preview is missing or expired.".to_owned(),
            ));
        };
        if !ct_eq_str(&slot.edited_patch_sha256_hex, expected_trimmed) {
            return Err(WebError::Conflict(
                "Confirmed edited_patch_sha256 does not match preview.".to_owned(),
            ));
        }
        if slot.requires_step_up && step_up_receipt_hex.is_none_or(|s| s.trim().is_empty()) {
            return Err(WebError::Forbidden(
                "ActionRisk::ExternalMutation requires out-of-band signed ApprovalReceipt step-up."
                    .to_owned(),
            ));
        }
        let confirmed = self
            .slots
            .remove(&key)
            .ok_or_else(|| WebError::Conflict("Approval request already consumed.".to_owned()))?;
        self.slot_spaces.remove(&key);
        self.slots.retain(|(_, req), _| req != request_id);
        self.slot_spaces.retain(|(_, req), _| req != request_id);
        while self.decided_requests.len() >= MAX_DECIDED_APPROVAL_REQUESTS {
            if let Some(oldest) = self.decided_order.pop_front() {
                self.decided_requests.remove(&oldest);
            } else {
                break;
            }
        }
        if self.decided_requests.insert(request_id.to_owned()) {
            self.decided_order.push_back(request_id.to_owned());
        }
        Ok(confirmed)
    }
}

impl Default for WebAuthState {
    fn default() -> Self {
        Self::new()
    }
}

impl WebAuthState {
    /// Creates a new auth state with an ephemeral Ed25519 host key.
    pub fn new() -> Self {
        let mut seed = derive_ephemeral_bytes(b"host_key", 0);
        let host_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self {
            host_key,
            used_nonces: BTreeMap::new(),
            ip_attempts: BTreeMap::new(),
            slugs: BTreeMap::new(),
            sessions: BTreeMap::new(),
            audit_log: VecDeque::new(),
            counter: 1,
            initial_ui_density: UiDensity::Normal,
            initial_morph_profile: "auto".to_owned(),
            pending_edits: PendingEditStore::default(),
            review_csrf_tokens: BTreeMap::new(),
            pending_web_context: BTreeMap::new(),
        }
    }

    /// Mints a single-use CSRF token bound to the caller's review session.
    pub fn mint_review_csrf_token(
        &mut self,
        token_hex: &str,
        now_ns: i64,
    ) -> Result<String, WebError> {
        if self.get_session(token_hex, now_ns).is_none() {
            return Err(WebError::Unauthorized(
                "Session expired or invalid.".to_owned(),
            ));
        }
        self.review_csrf_tokens.retain(|_, (_, exp)| *exp > now_ns);
        if self.review_csrf_tokens.len() >= MAX_REVIEW_CSRF_TOKENS
            && let Some(oldest) = self.review_csrf_tokens.keys().next().cloned()
        {
            self.review_csrf_tokens.remove(&oldest);
        }
        self.counter = self.counter.wrapping_add(1);
        let mut hasher = Sha256::new();
        hasher.update(b"srx.web.review.csrf/v1\0");
        hasher.update(self.host_key.verifying_key().as_bytes());
        hasher.update(token_hex.as_bytes());
        hasher.update(self.counter.to_le_bytes());
        hasher.update(now_ns.to_le_bytes());
        let digest = hasher.finalize();
        let csrf_hex = hex_encode(&digest);
        self.review_csrf_tokens.insert(
            csrf_hex.clone(),
            (
                review_session_uuid(token_hex),
                now_ns.saturating_add(REVIEW_CSRF_TTL_NS),
            ),
        );
        Ok(csrf_hex)
    }

    /// Consumes a single-use review CSRF token bound to `token_hex`, failing closed on replay.
    pub fn consume_review_csrf_token(
        &mut self,
        token_hex: &str,
        csrf_hex: &str,
        now_ns: i64,
    ) -> Result<[u8; 16], WebError> {
        self.review_csrf_tokens.retain(|_, (_, exp)| *exp > now_ns);
        let trimmed = csrf_hex.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(WebError::Forbidden(
                "Invalid or replayed review CSRF token.".to_owned(),
            ));
        }
        let expected_sess = review_session_uuid(token_hex);
        let Some((stored_sess, expires_ns)) = self.review_csrf_tokens.get(trimmed).copied() else {
            return Err(WebError::Forbidden(
                "Invalid or replayed review CSRF token.".to_owned(),
            ));
        };
        if expires_ns <= now_ns || stored_sess != expected_sess {
            return Err(WebError::Forbidden(
                "Invalid or replayed review CSRF token.".to_owned(),
            ));
        }
        self.review_csrf_tokens.remove(trimmed);
        Ok(stored_sess)
    }

    /// Stages a two-step `0 B JS` `"Edit Before Approve"` preview slot.
    pub fn stage_pending_edit(
        &mut self,
        session_id: &str,
        request_id: &str,
        action_digest_hex: &str,
        edited_patch: &str,
        requires_step_up: bool,
        now_ns: i64,
    ) -> Result<PendingApprovalEdit, WebError> {
        self.pending_edits.stage_preview(
            session_id,
            request_id,
            action_digest_hex,
            edited_patch,
            requires_step_up,
            now_ns,
        )
    }

    /// Stages a two-step `0 B JS` `"Edit Before Approve"` preview slot bound to `space_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_pending_edit_in_space(
        &mut self,
        session_id: &str,
        space_id: &str,
        request_id: &str,
        action_digest_hex: &str,
        edited_patch: &str,
        requires_step_up: bool,
        now_ns: i64,
    ) -> Result<PendingApprovalEdit, WebError> {
        self.pending_edits.stage_preview_in_space(
            session_id,
            space_id,
            request_id,
            action_digest_hex,
            edited_patch,
            requires_step_up,
            now_ns,
        )
    }

    /// Confirms a staged `"Edit Before Approve"` preview slot bound to `space_id`.
    pub fn confirm_pending_edit_in_space(
        &mut self,
        session_id: &str,
        space_id: &str,
        request_id: &str,
        expected_digest_hex: &str,
        step_up_receipt_hex: Option<&str>,
        now_ns: i64,
    ) -> Result<PendingApprovalEdit, WebError> {
        self.pending_edits.confirm_edit_in_space(
            session_id,
            space_id,
            request_id,
            expected_digest_hex,
            step_up_receipt_hex,
            now_ns,
        )
    }

    /// Confirms a staged `"Edit Before Approve"` preview slot with atomic single-use CAS.
    pub fn confirm_pending_edit(
        &mut self,
        session_id: &str,
        request_id: &str,
        expected_digest_hex: &str,
        step_up_receipt_hex: Option<&str>,
        now_ns: i64,
    ) -> Result<PendingApprovalEdit, WebError> {
        self.pending_edits.confirm_edit(
            session_id,
            request_id,
            expected_digest_hex,
            step_up_receipt_hex,
            now_ns,
        )
    }

    /// Seeds initial density and morph profile applied to newly created sessions.
    pub fn seed_surface_defaults(&mut self, density: UiDensity, morph_profile: String) {
        self.initial_ui_density = density;
        if let Ok(valid) = validate_morph_profile(&morph_profile) {
            self.initial_morph_profile = valid;
        }
    }

    /// Returns the hex-encoded host Ed25519 public key.
    pub fn host_node_id_hex(&self) -> String {
        hex_encode(&self.host_key.verifying_key().to_bytes())
    }

    /// Mints a short-lived signed [`PairingTicket`] owned by this host.
    pub fn mint_ticket(
        &mut self,
        ttl_secs: u64,
        relay_hint: Option<String>,
        now_ns: i64,
    ) -> Result<PairingTicket, WebError> {
        self.counter = self.counter.wrapping_add(1);
        mint_signed_ticket(&self.host_key, ttl_secs, now_ns, relay_hint, self.counter)
    }

    /// Registers an opaque single-use `/r/<slug>` handoff token (`<= 120 s` TTL).
    pub fn register_slug(
        &mut self,
        ticket: PairingTicket,
        now_ns: i64,
    ) -> Result<String, WebError> {
        self.slugs.retain(|_, (_, exp)| *exp > now_ns);
        if ticket.expires_ns <= now_ns
            || ticket.expires_ns.saturating_sub(now_ns) > MAX_PAIRING_TTL_NS
        {
            return Err(WebError::PairingTicketRejected(
                "Slug TTL must be positive and at most 120 seconds.".to_owned(),
            ));
        }
        if self.slugs.len() >= MAX_SLUG_ENTRIES {
            return Err(WebError::PairingTicketRejected(
                "Pending pairing slug capacity reached.".to_owned(),
            ));
        }
        self.counter = self.counter.wrapping_add(1);
        let raw = derive_ephemeral_bytes(b"slug", self.counter);
        let slug = hex_encode(&raw[..12]);
        let exp = ticket.expires_ns;
        self.slugs.insert(slug.clone(), (ticket, exp));
        Ok(slug)
    }

    /// Returns true when `slug` is a pairing slug that a client can still claim.
    pub fn has_slug(&self, slug: &str, now_ns: i64) -> bool {
        self.slugs.get(slug).is_some_and(|(_, exp)| *exp > now_ns)
    }

    /// Consumes a `/r/<slug>` entry once and verifies the underlying ticket.
    pub fn claim_slug(
        &mut self,
        slug: &str,
        client_ip: &str,
        now_ns: i64,
    ) -> Result<WebSessionSummary, WebError> {
        self.check_rate_limit(client_ip, now_ns)?;
        let Some((ticket, exp)) = self.slugs.remove(slug) else {
            return Err(WebError::PairingTicketRejected(
                "Unknown or already used pairing slug.".to_owned(),
            ));
        };
        if exp <= now_ns {
            return Err(WebError::PairingTicketRejected(
                "Pairing slug expired.".to_owned(),
            ));
        }
        self.claim_ticket_inner(&ticket, None, now_ns)
    }

    /// Validates a signed [`PairingTicket`] (`<= 120 s` TTL, rate limit, single-use nonce, SAS).
    pub fn claim_ticket(
        &mut self,
        ticket: &PairingTicket,
        client_ip: &str,
        expected_sas: Option<&str>,
        now_ns: i64,
    ) -> Result<WebSessionSummary, WebError> {
        self.check_rate_limit(client_ip, now_ns)?;
        self.claim_ticket_inner(ticket, expected_sas, now_ns)
    }

    fn claim_ticket_inner(
        &mut self,
        ticket: &PairingTicket,
        expected_sas: Option<&str>,
        now_ns: i64,
    ) -> Result<WebSessionSummary, WebError> {
        if ticket.expires_ns <= now_ns
            || ticket.expires_ns.saturating_sub(now_ns) > MAX_PAIRING_TTL_NS
        {
            return Err(WebError::PairingTicketRejected(
                "Ticket expired or TTL exceeds 120 seconds.".to_owned(),
            ));
        }
        if ticket.intended_surface != SurfaceKind::Web {
            return Err(WebError::PairingTicketRejected(
                "Ticket is not bound to the Web surface.".to_owned(),
            ));
        }
        if ticket.nonce == [0u8; 32] || ticket.ticket_id == [0u8; 16] {
            return Err(WebError::PairingTicketRejected(
                "Ticket nonce and ticket_id must be non-zero.".to_owned(),
            ));
        }
        if let Err(msg) = srx_proto::validate_pair_ticket_v2(ticket) {
            return Err(WebError::PairingTicketRejected(msg.to_owned()));
        }
        let expected_host_key = self.host_key.verifying_key().to_bytes();
        if !constant_time_eq_32(&ticket.host_node_id, &expected_host_key) {
            return Err(WebError::PairingTicketRejected(
                "Ticket host_node_id does not match this host.".to_owned(),
            ));
        }
        let pk = VerifyingKey::from_bytes(&ticket.host_node_id)
            .map_err(|_| WebError::PairingTicketRejected("Invalid host public key.".to_owned()))?;
        if pk.is_weak() {
            return Err(WebError::PairingTicketRejected(
                "Weak host public key.".to_owned(),
            ));
        }
        let sig = Signature::from_bytes(&ticket.host_sig);
        let msg = pairing_ticket_signing_bytes(ticket);
        pk.verify_strict(&msg, &sig)
            .map_err(|_| WebError::PairingTicketRejected("Invalid host signature.".to_owned()))?;

        self.used_nonces.retain(|_, exp| *exp > now_ns);
        if self.used_nonces.contains_key(&ticket.nonce) {
            return Err(WebError::PairingTicketRejected(
                "Ticket nonce was already used.".to_owned(),
            ));
        }
        if self.used_nonces.len() >= MAX_USED_NONCES {
            return Err(WebError::PairingTicketRejected(
                "Pairing nonce registry capacity reached.".to_owned(),
            ));
        }
        self.used_nonces.insert(ticket.nonce, ticket.expires_ns);

        self.counter = self.counter.wrapping_add(1);
        let salt = derive_ephemeral_bytes(b"sas_salt", self.counter);
        let sas_code = compute_sas_code(ticket, &salt);
        if let Some(expected) = expected_sas.map(str::trim).filter(|s| !s.is_empty())
            && !constant_time_str_eq(expected, &sas_code)
        {
            return Err(WebError::InnerE2eeHandshakeFailed(
                "SAS verification code mismatch.".to_owned(),
            ));
        }

        self.sessions.retain(|_, s| s.expires_ns > now_ns);
        if self.sessions.len() >= MAX_ACTIVE_SESSIONS {
            return Err(WebError::PairingTicketRejected(
                "Active web session capacity reached.".to_owned(),
            ));
        }

        let token_bytes = derive_ephemeral_bytes(b"session_token", self.counter);
        let token_hex = hex_encode(&token_bytes);
        let key_bytes = derive_ephemeral_bytes(b"session_key", self.counter);
        let session = WebSession {
            token_hex: token_hex.clone(),
            sas_code,
            role: ticket.max_role,
            created_ns: now_ns,
            expires_ns: now_ns.saturating_add(MAX_SESSION_TTL_NS),
            key: WebSessionKey(key_bytes),
            gpu_state: WebGpuFailoverState::new(false),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: self.initial_ui_density,
            morph_profile: self.initial_morph_profile.clone(),
        };
        let summary = WebSessionSummary::from(&session);
        self.sessions.insert(token_hex, session);
        Ok(summary)
    }

    #[cfg(test)]
    pub(crate) fn insert_test_kiosk_session(&mut self, now_ns: i64) -> String {
        self.counter = self.counter.wrapping_add(1);
        let token_bytes = derive_ephemeral_bytes(b"kiosk_test_token", self.counter);
        let token_hex = hex_encode(&token_bytes);
        let key_bytes = derive_ephemeral_bytes(b"kiosk_test_key", self.counter);
        let session = WebSession {
            token_hex: token_hex.clone(),
            sas_code: "000000".to_owned(),
            role: PeerRole::KioskViewer,
            created_ns: now_ns,
            expires_ns: now_ns.saturating_add(MAX_SESSION_TTL_NS),
            key: WebSessionKey(key_bytes),
            gpu_state: WebGpuFailoverState::new(false),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: self.initial_ui_density,
            morph_profile: self.initial_morph_profile.clone(),
        };
        self.sessions.insert(token_hex.clone(), session);
        token_hex
    }

    #[cfg(test)]
    pub(crate) fn insert_test_operator_session(&mut self, now_ns: i64) -> String {
        self.counter = self.counter.wrapping_add(1);
        let token_bytes = derive_ephemeral_bytes(b"operator_test_token", self.counter);
        let token_hex = hex_encode(&token_bytes);
        let key_bytes = derive_ephemeral_bytes(b"operator_test_key", self.counter);
        let session = WebSession {
            token_hex: token_hex.clone(),
            sas_code: "111111".to_owned(),
            role: PeerRole::Operator,
            created_ns: now_ns,
            expires_ns: now_ns.saturating_add(MAX_SESSION_TTL_NS),
            key: WebSessionKey(key_bytes),
            gpu_state: WebGpuFailoverState::new(false),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: self.initial_ui_density,
            morph_profile: self.initial_morph_profile.clone(),
        };
        self.sessions.insert(token_hex.clone(), session);
        token_hex
    }

    #[cfg(test)]
    pub(crate) fn insert_test_observer_session(&mut self, now_ns: i64) -> String {
        self.counter = self.counter.wrapping_add(1);
        let token_bytes = derive_ephemeral_bytes(b"observer_test_token", self.counter);
        let token_hex = hex_encode(&token_bytes);
        let key_bytes = derive_ephemeral_bytes(b"observer_test_key", self.counter);
        let session = WebSession {
            token_hex: token_hex.clone(),
            sas_code: "222222".to_owned(),
            role: PeerRole::Observer,
            created_ns: now_ns,
            expires_ns: now_ns.saturating_add(MAX_SESSION_TTL_NS),
            key: WebSessionKey(key_bytes),
            gpu_state: WebGpuFailoverState::new(false),
            theme_family: "sharbh".to_owned(),
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            ui_density: self.initial_ui_density,
            morph_profile: self.initial_morph_profile.clone(),
        };
        self.sessions.insert(token_hex.clone(), session);
        token_hex
    }

    /// Returns a session summary when `token` is active and unexpired.
    pub fn get_session(&mut self, token: &str, now_ns: i64) -> Option<WebSessionSummary> {
        if !is_valid_session_token(token) {
            return None;
        }
        let expired = self
            .sessions
            .get(token)
            .is_some_and(|s| s.expires_ns <= now_ns);
        if expired {
            let _ = self.sessions.remove(token);
            return None;
        }
        self.sessions.get(token).map(WebSessionSummary::from)
    }

    /// Updates server-side session appearance state without cookies or Web Storage.
    pub fn update_appearance(
        &mut self,
        token: &str,
        now_ns: i64,
        theme_slug: Option<&str>,
        cvd_safe: Option<bool>,
        ui_density: Option<UiDensity>,
        morph_profile: Option<&str>,
    ) -> Result<WebSessionSummary, WebError> {
        if !is_valid_session_token(token) {
            return Err(WebError::Unauthorized(
                "Invalid or expired session token.".to_owned(),
            ));
        }
        let expired = self
            .sessions
            .get(token)
            .is_some_and(|s| s.expires_ns <= now_ns);
        if expired {
            let _ = self.sessions.remove(token);
            return Err(WebError::Unauthorized(
                "Session expired or logged out.".to_owned(),
            ));
        }
        let validated_theme = match theme_slug {
            Some(raw) => Some(validate_theme_slug(raw)?),
            None => None,
        };
        let validated_morph = match morph_profile {
            Some(raw) => Some(validate_morph_profile(raw)?),
            None => None,
        };
        let session = self
            .sessions
            .get_mut(token)
            .ok_or_else(|| WebError::Unauthorized("Session expired or logged out.".to_owned()))?;
        if let Some((theme_ref, slug)) = validated_theme {
            session.theme_slug = slug.to_owned();
            session.theme_family = theme_ref_family_slug(theme_ref).to_owned();
        }
        if let Some(cvd) = cvd_safe {
            session.cvd_safe = cvd;
        }
        if let Some(density) = ui_density {
            session.ui_density = density;
        }
        if let Some(morph) = validated_morph {
            session.morph_profile = morph;
        }
        Ok(WebSessionSummary::from(&*session))
    }

    /// Removes and drops an active session, zeroizing [`WebSessionKey`] via `ZeroizeOnDrop`.
    pub fn logout(&mut self, token: &str) -> bool {
        if !is_valid_session_token(token) {
            return false;
        }
        self.sessions.remove(token).is_some()
    }

    /// Holds a framed browser selection until the next chat prompt of session `token`.
    ///
    /// Returns `false` for an unknown session or when the held content would pass
    /// [`srx_proto::MAX_PENDING_WEB_CONTEXT_BYTES`].
    pub fn queue_web_context(&mut self, token: &str, framed: String) -> bool {
        let sessions = &self.sessions;
        self.pending_web_context
            .retain(|held, _| sessions.contains_key(held));
        if !sessions.contains_key(token) {
            return false;
        }
        let held = self
            .pending_web_context
            .entry(token.to_owned())
            .or_default();
        let used: usize = held.iter().map(String::len).sum();
        if used.saturating_add(framed.len()) > srx_proto::MAX_PENDING_WEB_CONTEXT_BYTES {
            return false;
        }
        held.push(framed);
        true
    }

    /// Removes and returns the browser selections that wait for session `token`.
    pub fn take_web_context(&mut self, token: &str) -> Vec<String> {
        let held = self.pending_web_context.remove(token).unwrap_or_default();
        if self.sessions.contains_key(token) {
            held
        } else {
            Vec::new()
        }
    }

    /// Returns the number of active unexpired sessions after pruning expired ones.
    pub fn active_session_count(&mut self, now_ns: i64) -> usize {
        self.sessions.retain(|_, s| s.expires_ns > now_ns);
        self.sessions.len()
    }

    /// Revokes every active session, triggering `ZeroizeOnDrop` on all session keys.
    pub fn revoke_all(&mut self) -> usize {
        let count = self.sessions.len();
        self.sessions.clear();
        count
    }

    /// Revokes every active session when requested by an authenticated `Operator`.
    pub fn revoke_all_for_operator(&mut self, token: &str, now_ns: i64) -> Result<usize, WebError> {
        if !is_valid_session_token(token) {
            return Err(WebError::Unauthorized(
                "Invalid or expired session token.".to_owned(),
            ));
        }
        let role = self
            .sessions
            .get(token)
            .filter(|s| s.expires_ns > now_ns)
            .map(|s| s.role)
            .ok_or_else(|| WebError::Unauthorized("Session expired or logged out.".to_owned()))?;
        if role != PeerRole::Operator {
            return Err(WebError::Forbidden(
                "Only Operator sessions can revoke all sessions.".to_owned(),
            ));
        }
        Ok(self.revoke_all())
    }

    /// Mints a single-use `/r/<slug>` invite for an authenticated Operator session (`<= 120 s` TTL).
    pub fn mint_slug_for_session(
        &mut self,
        token: &str,
        role: PeerRole,
        ttl_secs: u64,
        now_ns: i64,
    ) -> Result<(String, i64), WebError> {
        if !is_valid_session_token(token) {
            return Err(WebError::Unauthorized(
                "Invalid or expired session token.".to_owned(),
            ));
        }
        let session_role = self
            .sessions
            .get(token)
            .filter(|s| s.expires_ns > now_ns)
            .map(|s| s.role)
            .ok_or_else(|| {
                WebError::Unauthorized("Invalid or expired session token.".to_owned())
            })?;
        if session_role != PeerRole::Operator {
            return Err(WebError::Forbidden(
                "Only Operator sessions can mint peer invites.".to_owned(),
            ));
        }
        let mut ticket = self.mint_ticket(ttl_secs, None, now_ns)?;
        if role != ticket.max_role {
            ticket.max_role = role;
            let msg = pairing_ticket_signing_bytes(&ticket);
            ticket.host_sig = self.host_key.sign(&msg).to_bytes();
        }
        let expires_ns = ticket.expires_ns;
        let slug = self.register_slug(ticket, now_ns)?;
        Ok((slug, expires_ns))
    }

    /// Reports a QR camera abort (`SRX-WEB-E05`) instructing manual paste fallback.
    pub fn handle_camera_abort(reason: &str) -> WebError {
        WebError::CameraAccessAborted(reason.to_owned())
    }

    /// Appends one secret-scrubbed event to the bounded in-memory audit ring.
    pub fn record_audit(
        &mut self,
        ts_ns: i64,
        kind: &str,
        actor_role: &str,
        target: &str,
        verdict: &str,
    ) {
        let scrub = |raw: &str| -> String {
            raw.chars()
                .filter(|&c| !srx_proto::is_invisible_or_control(c))
                .take(160)
                .collect()
        };
        let matcher = LinearSecretMatcher::new();
        let (redacted, _) = matcher.redact(target);
        if self.audit_log.len() >= MAX_AUDIT_EVENTS {
            self.audit_log.pop_front();
        }
        self.audit_log.push_back(WebAuditEvent {
            ts_ns,
            kind: scrub(kind),
            actor_role: scrub(actor_role),
            target: scrub(&redacted),
            verdict: scrub(verdict),
        });
    }

    /// Returns up to `limit` newest-first redacted audit events.
    pub fn recent_audit(&self, limit: usize) -> Vec<WebAuditEvent> {
        let cap = limit.min(MAX_AUDIT_EVENTS);
        self.audit_log.iter().rev().take(cap).cloned().collect()
    }

    fn check_rate_limit(&mut self, client_ip: &str, now_ns: i64) -> Result<(), WebError> {
        self.ip_attempts
            .retain(|_, (start, _)| now_ns.saturating_sub(*start) < RATE_WINDOW_NS);
        if !self.ip_attempts.contains_key(client_ip)
            && self.ip_attempts.len() >= MAX_IP_RATE_BUCKETS
        {
            return Err(WebError::PairingTicketRejected(
                "Pairing rate-limit table capacity reached.".to_owned(),
            ));
        }
        let entry = self
            .ip_attempts
            .entry(client_ip.to_owned())
            .or_insert((now_ns, 0));
        if now_ns.saturating_sub(entry.0) >= RATE_WINDOW_NS {
            *entry = (now_ns, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 > MAX_PAIRING_PER_IP {
            return Err(WebError::PairingTicketRejected(
                "Too many pairing attempts from this address. Wait 60 seconds.".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Returns current UNIX timestamp in nanoseconds clamped to `i64`.
pub fn system_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ticket_signed_for_non_web_surface() {
        let mut auth = WebAuthState::new();
        let now = system_now_ns();
        let mut ticket = auth
            .mint_ticket(60, None, now)
            .unwrap_or_else(|e| panic!("mint failed: {e}"));
        ticket.intended_surface = SurfaceKind::Cli;
        let msg = pairing_ticket_signing_bytes(&ticket);
        ticket.host_sig = auth.host_key.sign(&msg).to_bytes();
        let err = auth.claim_ticket(&ticket, "127.0.0.1", None, now).err();
        assert_eq!(err.as_ref().map(WebError::code), Some("SRX-WEB-E02"));
    }

    #[test]
    fn default_web_security_config_binds_loopback_port_3773() {
        let cfg = WebSecurityConfig::default();
        assert_eq!(cfg.bind, "127.0.0.1:3773");
        assert!(is_loopback_bind(&cfg.bind));
        assert!(validate_config(&cfg).is_ok());
    }

    #[test]
    fn extract_session_cookie_skips_valueless_and_empty_cookie_pairs() {
        let token = "ab".repeat(32);
        for raw in [
            format!("flag; srx_session={token}"),
            format!("a=1;; srx_session={token}"),
            format!("srx_session={token}; flag"),
        ] {
            let mut headers = BTreeMap::new();
            headers.insert("cookie".to_owned(), raw.clone());
            assert_eq!(
                extract_session_cookie(&headers),
                Some(token.as_str()),
                "expected srx_session token from cookie header {raw:?}"
            );
        }
    }

    #[test]
    fn pending_edit_store_enforces_secret_422_bidi_ttl_cap_step_up_and_cas() {
        let mut store = PendingEditStore::default();
        let now = 1_000_000_000i64;

        // Secret match rejected with HTTP 422 and zero secret echo.
        let secret = "ghp_1234567890abcdefghijklmnop";
        let Some(err) = store
            .stage_preview("s1", "r1", "aa", secret, false, now)
            .err()
        else {
            panic!("secret must fail");
        };
        assert_eq!(err.http_status(), 422);
        assert!(!err.to_string().contains(secret));

        // BiDi override rejected with HTTP 422.
        let Some(bidi) = store
            .stage_preview("s1", "r1", "aa", "ok\u{202E}bad", false, now)
            .err()
        else {
            panic!("bidi must fail");
        };
        assert_eq!(bidi.http_status(), 422);

        // ExternalMutation requires out-of-band signed ApprovalReceipt step-up.
        let staged = store
            .stage_preview("s1", "req-ext", "aa", "branch=release\n", true, now)
            .unwrap_or_else(|e| panic!("stage ext: {e}"));
        let Some(no_step_up) = store
            .confirm_edit(
                "s1",
                "req-ext",
                &staged.edited_patch_sha256_hex,
                None,
                now + 1,
            )
            .err()
        else {
            panic!("missing step-up must fail");
        };
        assert_eq!(no_step_up.http_status(), 403);
        let Some(bad_digest) = store
            .confirm_edit("s1", "req-ext", "0000", Some("deadbeef"), now + 1)
            .err()
        else {
            panic!("bad digest must fail");
        };
        assert_eq!(bad_digest.http_status(), 409);
        assert!(
            store
                .confirm_edit(
                    "s1",
                    "req-ext",
                    &staged.edited_patch_sha256_hex,
                    Some("signed-receipt"),
                    now + 1,
                )
                .is_ok()
        );
        // Atomic single-use CAS rejects second confirm.
        let Some(replay) = store
            .confirm_edit(
                "s1",
                "req-ext",
                &staged.edited_patch_sha256_hex,
                Some("signed-receipt"),
                now + 2,
            )
            .err()
        else {
            panic!("replay must fail");
        };
        assert_eq!(replay.http_status(), 409);

        // 120 s TTL expiration.
        let exp = store
            .stage_preview("s1", "req-exp", "bb", "ok\n", false, now)
            .unwrap_or_else(|e| panic!("stage exp: {e}"));
        assert!(
            store
                .confirm_edit(
                    "s1",
                    "req-exp",
                    &exp.edited_patch_sha256_hex,
                    None,
                    now + PENDING_EDIT_TTL_NS,
                )
                .is_err()
        );

        // 64-slot cap enforced.
        for i in 0..MAX_PENDING_EDIT_SLOTS {
            store
                .stage_preview("s1", &format!("cap-{i}"), "cc", "ok\n", false, now)
                .unwrap_or_else(|e| panic!("slot {i}: {e}"));
        }
        let Some(overflow) = store
            .stage_preview("s1", "cap-overflow", "cc", "ok\n", false, now)
            .err()
        else {
            panic!("overflow must fail");
        };
        assert_eq!(overflow.http_status(), 429);
    }

    #[test]
    fn pending_edit_store_enforces_fifo_eviction_cross_session_cleanup_and_token_hygiene() {
        let mut store = PendingEditStore::default();
        let now = 1_000_000_000i64;

        // Invalid tokens and whitespace-only patch rejected.
        assert!(
            store
                .stage_preview("bad\u{202E}s", "r1", "aa", "ok\n", false, now)
                .is_err()
        );
        assert!(
            store
                .stage_preview("s1", "bad\nr", "aa", "ok\n", false, now)
                .is_err()
        );
        assert!(
            store
                .stage_preview("s1", "r1", "aa\t", "ok\n", false, now)
                .is_err()
        );
        assert!(
            store
                .stage_preview("s1", "r1", "aa", "   \n\t", false, now)
                .is_err()
        );

        // Confirming in s1 clears s2's pending slot for the same request_id.
        let p1 = store
            .stage_preview("s1", "req-shared", "aa", "ok\n", false, now)
            .unwrap_or_else(|e| panic!("p1: {e}"));
        let _p2 = store
            .stage_preview("s2", "req-shared", "aa", "ok\n", false, now)
            .unwrap_or_else(|e| panic!("p2: {e}"));
        assert!(
            store
                .confirm_edit(
                    "s1",
                    "req-shared",
                    &p1.edited_patch_sha256_hex,
                    None,
                    now + 1
                )
                .is_ok()
        );
        assert!(
            store
                .confirm_edit(
                    "s2",
                    "req-shared",
                    &p1.edited_patch_sha256_hex,
                    None,
                    now + 2
                )
                .is_err()
        );

        // FIFO eviction: decide "req-z" first, then fill with lexicographically smaller IDs.
        let mut fifo = PendingEditStore::default();
        let first = fifo
            .stage_preview("s1", "req-z", "aa", "ok\n", false, now)
            .unwrap_or_else(|e| panic!("stage req-z: {e}"));
        fifo.confirm_edit("s1", "req-z", &first.edited_patch_sha256_hex, None, now)
            .unwrap_or_else(|e| panic!("confirm req-z: {e}"));
        for i in 0..MAX_DECIDED_APPROVAL_REQUESTS {
            let rid = format!("a-{i:04}");
            let st = fifo
                .stage_preview("s1", &rid, "aa", "ok\n", false, now)
                .unwrap_or_else(|e| panic!("stage {rid}: {e}"));
            fifo.confirm_edit("s1", &rid, &st.edited_patch_sha256_hex, None, now)
                .unwrap_or_else(|e| panic!("confirm {rid}: {e}"));
        }
        assert!(!fifo.decided_requests.contains("req-z"));
        assert!(fifo.decided_requests.contains("a-0001"));
    }

    #[test]
    fn pending_edit_store_blocks_cross_space_confirm_without_consuming_slot() {
        let mut store = PendingEditStore::default();
        let now = 2_000_000_000i64;
        let staged = store
            .stage_preview_in_space("s1", "team-alpha", "req-sp", "aa", "ok\n", false, now)
            .unwrap_or_else(|e| panic!("stage: {e}"));

        let Some(wrong_space) = store
            .confirm_edit_in_space(
                "s1",
                "team-beta",
                "req-sp",
                &staged.edited_patch_sha256_hex,
                None,
                now + 1,
            )
            .err()
        else {
            panic!("cross-space confirm must fail");
        };
        assert_eq!(wrong_space.http_status(), 403);

        // Slot preserved and succeeds for original space, then rejects replay.
        assert!(
            store
                .confirm_edit_in_space(
                    "s1",
                    "team-alpha",
                    "req-sp",
                    &staged.edited_patch_sha256_hex,
                    None,
                    now + 2,
                )
                .is_ok()
        );
        let Some(replay) = store
            .confirm_edit_in_space(
                "s1",
                "team-alpha",
                "req-sp",
                &staged.edited_patch_sha256_hex,
                None,
                now + 3,
            )
            .err()
        else {
            panic!("replay must fail");
        };
        assert_eq!(replay.http_status(), 409);
    }

    #[test]
    fn adr0034_web_security_record_audit_strips_fillers_and_tag_chars() {
        let mut auth = WebAuthState::default();
        auth.record_audit(
            1,
            "k\u{180E}1",
            "op\u{3164}r",
            "t\u{FFA0}\u{FFF9}\u{E0061}v",
            "ok\u{202E}!",
        );
        let events = auth.recent_audit(1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "k1");
        assert_eq!(events[0].actor_role, "opr");
        assert_eq!(events[0].target, "tv");
        assert_eq!(events[0].verdict, "ok!");
    }

    #[test]
    fn bind_address_and_ticket_relay_hint_reject_signed_ports_brackets_and_bidi() {
        for bad in [
            "127.0.0.1:+8443",
            "127.0.0.1:-1",
            "[[localhost]]:8443",
            "[[::1]]:8443",
            "127.0.0.1:08443",
            "127.0.0.1:8443\u{202E}",
            " 127.0.0.1:8443",
            "127.0.0.1:8443 ",
        ] {
            assert!(!is_loopback_bind(bad), "expected non-loopback for {bad:?}");
            let cfg = WebSecurityConfig {
                bind: bad.to_owned(),
                ..Default::default()
            };
            assert!(
                validate_config(&cfg).is_err(),
                "expected validate_config error for {bad:?}"
            );
        }
        for ok in [
            "127.0.0.1:3773",
            "127.0.0.1:0",
            "[::1]:8443",
            "localhost:3773",
        ] {
            assert!(is_loopback_bind(ok), "expected loopback for {ok:?}");
            let cfg = WebSecurityConfig {
                bind: ok.to_owned(),
                ..Default::default()
            };
            assert!(
                validate_config(&cfg).is_ok(),
                "expected validate_config ok for {ok:?}"
            );
        }

        let key = SigningKey::from_bytes(&[7u8; 32]);
        for bad_hint in [
            "https://relay.example.com/ws\n",
            "https://relay.example.com/a b",
            "https://relay.example.com/\u{202E}ws",
            "https://relay.example.com/\u{E0001}ws",
        ] {
            assert!(
                mint_signed_ticket(&key, 60, 1_000, Some(bad_hint.to_owned()), 1).is_err(),
                "expected relay_hint rejection for {bad_hint:?}"
            );
        }
        // v0.1.0 pair path rejects any non-empty relay_hint and accepts None or empty string.
        assert!(
            mint_signed_ticket(
                &key,
                60,
                1_000,
                Some("https://relay.example.com/ws".to_owned()),
                2
            )
            .is_err()
        );
        assert!(mint_signed_ticket(&key, 60, 1_000, None, 2).is_ok());
        assert!(mint_signed_ticket(&key, 60, 1_000, Some(String::new()), 3).is_ok());
    }
}

#[cfg(test)]
mod web_context_tests {
    use super::*;

    #[test]
    fn web_context_waits_for_the_next_prompt_of_its_own_session() {
        let mut auth = WebAuthState::new();
        let first = auth.insert_test_operator_session(0);
        let second = auth.insert_test_operator_session(0);

        assert!(auth.queue_web_context(&first, "frame".to_owned()));
        assert!(auth.take_web_context(&second).is_empty());
        assert_eq!(auth.take_web_context(&first), vec!["frame".to_owned()]);
        assert!(auth.take_web_context(&first).is_empty());
    }

    #[test]
    fn web_context_refuses_unknown_sessions_and_oversize_content() {
        let mut auth = WebAuthState::new();
        assert!(!auth.queue_web_context("no-such-token", "frame".to_owned()));

        let token = auth.insert_test_operator_session(0);
        assert!(!auth.queue_web_context(
            &token,
            "x".repeat(srx_proto::MAX_PENDING_WEB_CONTEXT_BYTES + 1)
        ));
        assert!(auth.queue_web_context(&token, "frame".to_owned()));
        assert!(auth.logout(&token));
        assert!(auth.take_web_context(&token).is_empty());
    }
}
