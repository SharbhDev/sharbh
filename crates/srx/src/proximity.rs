#![forbid(unsafe_code)]

//! Pure-Rust CLI for orthogonal BLE 5 proximity mesh sessions (`ADR-0018`).
//!
//! Keeps `srx` completely free of `proximity-ble`, `bao-tree`, `zbus`, `CoreBluetooth`, and `libdbus-sys`.

use clap::Subcommand;
use serde::{Deserialize, Serialize};
use srx_kernel::{AuditCategory, AuditOutboxEntry, BreakerConfig, OutboxSeq};
use srx_policy::{CedarPolicyEngine, PolicyContext, PolicyRequest, PolicyVerdict};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, ProximityPosture, SandboxTier, SessionId,
    SurfaceKind, TrustRank,
};
use srx_store::AuditStore;
use srx_sys::{ConfinedDir, NativeFs, OsFs};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const SESSION_FILE: &str = "proximity-session.json";
const AUDIT_DB_FILE: &str = "srx-audit.db";
const PROXIMITY_DEFAULT_MAX_BYTES: u64 = 64 * 1024;
const PROXIMITY_HARD_MAX_BYTES: u64 = 256 * 1024;
const PROXIMITY_MAX_TTL_SECS: u64 = 86_400;
const HASH_CHUNK_BYTES: usize = 64 * 1024;
const MAX_PROXIMITY_STATE_BYTES: u64 = 256 * 1024;
const MAX_PAIRED_PEERS: usize = 256;
/// Files in the state directory that hold operator policy. Only `srxd` verifies and applies them.
const OPERATOR_POLICY_FILES: [&str; 2] = ["org-overlays.json", "policy-bundles.json"];
const MAX_QUEUED_ITEMS: usize = 256;

/// Required plain-English pre-session disclosure (`ADR-0018`).
pub const PROXIMITY_DISCLOSURE: &str = "OS 0x2A00 Device Name may expose host name during foreground BLE session. Stopping srx-proximity stops Sharbh listeners only, not OS Bluetooth controller power.";

/// Subcommands under `srx proximity` (`ADR-0018`).
#[derive(Debug, Subcommand)]
pub enum ProximityCommand {
    /// Enable a session-TTL `PairedTeamDtn` proximity window.
    Enable {
        /// Session TTL (`<N>h`, `<N>m`, `<N>s`, or seconds; max `24h`).
        #[arg(long, default_value = "4h")]
        ttl: String,
        /// Active IP egress mode (`lan`, `internet`, or `airgap`).
        #[arg(long, default_value = "lan")]
        egress: String,
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Stop the active proximity session and clear active state.
    Disable {
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Show privacy-safe status for the foreground proximity session.
    Status {
        /// Optional wall-clock override in Unix nanoseconds (for TTL checks).
        #[arg(long)]
        now_unix_ns: Option<i64>,
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Register a pre-paired `Srx::Peer` Ed25519 identity.
    Pair {
        /// 64-char hex Ed25519 public key for the paired peer.
        #[arg(long)]
        peer_id: String,
        /// Local human label for the paired peer.
        #[arg(long)]
        label: String,
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Revoke a previously paired `Srx::Peer` Ed25519 identity.
    Unpair {
        /// 64-char hex Ed25519 public key for the paired peer to remove.
        #[arg(long)]
        peer_id: String,
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Queue a bounded payload (`<= 64 KiB` default, `<= 256 KiB` with `--confirm-large`).
    Enqueue {
        /// Path to regular input file.
        path: PathBuf,
        /// Change identifier used in `srx bundle export --change <id>` fallback hints.
        #[arg(long, default_value = "local")]
        change: String,
        /// Allow payloads between `64 KiB` and `256 KiB`.
        #[arg(long)]
        confirm_large: bool,
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Probe the optional out-of-process `srx-proximity` worker without enabling radio sessions.
    Probe {
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairedPeerRecord {
    node_id_hex: String,
    label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QueuedPayloadRecord {
    change_id: String,
    blake3_hex: String,
    byte_len: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedProximityState {
    active: bool,
    session_id: Option<String>,
    started_unix_ns: i64,
    ttl_secs: u64,
    paired_peers: Vec<PairedPeerRecord>,
    queued_items: Vec<QueuedPayloadRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct StatusView {
    active: bool,
    posture: ProximityPosture,
    session_id: Option<String>,
    remaining_ttl_secs: u64,
    paired_peers: usize,
    queued_payloads: usize,
    queued_bytes: u64,
    transport_mode: Option<String>,
    spool_queued: u32,
    spool_control: u32,
    spool_bulk: u32,
    spool_tombstones: u32,
    dtn_telemetry_wire_hex: String,
    badge: Option<String>,
    disclosure: String,
}

fn encode_status_dtn_telemetry_hex(
    active: bool,
    transport_mode: Option<&str>,
    spool_queued: u32,
    spool_control: u32,
    spool_bulk: u32,
    spool_tombstones: u32,
) -> String {
    let view = if active {
        srx_kit::ProximitySurfaceView::active(1, None).with_dtn_telemetry(
            transport_mode.map(str::to_owned),
            spool_queued,
            spool_control,
            spool_bulk,
            spool_tombstones,
        )
    } else {
        srx_kit::ProximitySurfaceView::disabled()
    };
    let wire = view
        .to_dtn_telemetry_wire()
        .unwrap_or([0u8; srx_kit::DTN_TELEMETRY_WIRE_BYTES]);
    let mut out = String::with_capacity(srx_kit::DTN_TELEMETRY_WIRE_BYTES * 2);
    for b in wire {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Parses `<N>h`, `<N>m`, `<N>s`, or bare seconds into `1..=86_400`.
pub fn parse_ttl_secs(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("TTL must not be empty".to_owned());
    }
    let parse_digits = |s: &str| -> Result<u64, String> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid TTL `{trimmed}`"));
        }
        s.parse::<u64>()
            .map_err(|_| format!("invalid TTL `{trimmed}`"))
    };
    let secs = if let Some(h) = trimmed.strip_suffix('h') {
        parse_digits(h)?
            .checked_mul(3_600)
            .ok_or_else(|| format!("TTL overflow `{trimmed}`"))?
    } else if let Some(m) = trimmed.strip_suffix('m') {
        parse_digits(m)?
            .checked_mul(60)
            .ok_or_else(|| format!("TTL overflow `{trimmed}`"))?
    } else if let Some(s) = trimmed.strip_suffix('s') {
        parse_digits(s)?
    } else {
        parse_digits(trimmed)?
    };
    if secs == 0 || secs > PROXIMITY_MAX_TTL_SECS {
        return Err(format!(
            "TTL {secs}s out of bounds (1..={PROXIMITY_MAX_TTL_SECS})"
        ));
    }
    Ok(secs)
}

fn is_windows_reserved_stem(id: &str) -> bool {
    let stem = id.split('.').next().unwrap_or(id).trim_end_matches(' ');
    let lower = stem.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "con"
            | "conin$"
            | "conout$"
            | "prn"
            | "aux"
            | "nul"
            | "com0"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt0"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

fn validate_change_id(raw: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.len() > 64
        || raw.starts_with('-')
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.contains("..")
        || is_windows_reserved_stem(raw)
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(
            "invalid --change identifier (expected 1..=64 ASCII [A-Za-z0-9._-] without leading '-', leading/trailing '.', '..', or reserved device names)"
                .to_owned(),
        );
    }
    Ok(())
}

fn is_local_unix_socket(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        meta.file_type().is_socket()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn resolve_checked_state_dir(override_dir: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(dir) = &override_dir {
        let raw = dir.to_string_lossy();
        if raw.trim().is_empty()
            || raw.trim_start().starts_with('-')
            || raw.chars().any(crate::audit::is_unsafe_path_char)
            || dir.components().any(|c| match c {
                std::path::Component::ParentDir => true,
                std::path::Component::Normal(seg) => {
                    seg.to_str().is_some_and(is_windows_reserved_stem)
                }
                _ => false,
            })
        {
            return Err("invalid --state-dir path".to_owned());
        }
        let _ = crate::audit::check_optional_state_dir(dir)?;
    }
    let dir = override_dir.unwrap_or_else(crate::default_state_dir);
    let _ = crate::audit::check_optional_state_dir(&dir)?;
    Ok(dir)
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1)
}

fn parse_egress(raw: &str) -> Result<EgressTier, String> {
    match raw.to_ascii_lowercase().as_str() {
        "airgap" | "airgaplocal" => Ok(EgressTier::AirgapLocal),
        "lan" | "lanvpnmesh" => Ok(EgressTier::LanVpnMesh),
        "internet" | "internetrelay" => Ok(EgressTier::InternetRelay),
        other => Err(format!(
            "invalid --egress `{other}` (use lan, internet, or airgap)"
        )),
    }
}

fn load_state(state_dir: &Path) -> Result<PersistedProximityState, String> {
    if !crate::audit::check_optional_state_dir(state_dir)? {
        return Ok(PersistedProximityState::default());
    }
    let path = state_dir.join(SESSION_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("proximity state file must be a regular non-symlink file".to_owned());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PersistedProximityState::default());
        }
        Err(e) => return Err(format!("stat proximity state: {e}")),
    }
    let root = ConfinedDir::open(state_dir).map_err(|e| e.to_string())?;
    let raw = NativeFs
        .read_capped_under(&root, SESSION_FILE, MAX_PROXIMITY_STATE_BYTES + 1)
        .map_err(|e| format!("read proximity state: {e}"))?;
    if raw.len() as u64 > MAX_PROXIMITY_STATE_BYTES {
        return Err("proximity state file exceeds 256 KiB limit".to_owned());
    }
    let parsed: PersistedProximityState =
        serde_json::from_slice(&raw).map_err(|e| format!("parse proximity state: {e}"))?;
    validate_persisted_state(&parsed)?;
    // A session that started before the operator policy existed is not permitted by it.
    Ok(PersistedProximityState {
        active: parsed.active && operator_policy_file(state_dir).is_none(),
        ..parsed
    })
}

/// Returns the first operator policy file in `state_dir`. An unreadable path counts as present.
fn operator_policy_file(state_dir: &Path) -> Option<&'static str> {
    OPERATOR_POLICY_FILES.into_iter().find(|name| {
        !matches!(
            fs::symlink_metadata(state_dir.join(name)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        )
    })
}

fn is_nonzero_hex_64(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) && raw.bytes().any(|b| b != b'0')
}

fn sanitize_single_line_text(raw: &str) -> String {
    srx_kit::sanitize_lane_b_display(raw)
        .chars()
        .filter(|c| !matches!(c, '\n' | '\r' | '\t'))
        .collect()
}

fn validate_persisted_state(state: &PersistedProximityState) -> Result<(), String> {
    if state.ttl_secs > PROXIMITY_MAX_TTL_SECS {
        return Err(format!(
            "persisted proximity ttl_secs {} exceeds {PROXIMITY_MAX_TTL_SECS}",
            state.ttl_secs
        ));
    }
    if state.paired_peers.len() > MAX_PAIRED_PEERS {
        return Err(format!(
            "persisted proximity paired_peers {} exceeds {MAX_PAIRED_PEERS}",
            state.paired_peers.len()
        ));
    }
    if state.queued_items.len() > MAX_QUEUED_ITEMS {
        return Err(format!(
            "persisted proximity queued_items {} exceeds {MAX_QUEUED_ITEMS}",
            state.queued_items.len()
        ));
    }
    for peer in &state.paired_peers {
        if !is_nonzero_hex_64(&peer.node_id_hex) {
            return Err("persisted paired peer has invalid node_id_hex".to_owned());
        }
        if peer.label.trim().is_empty()
            || peer.label.len() > 128
            || peer.label.chars().any(crate::audit::is_unsafe_path_char)
        {
            return Err("persisted paired peer has invalid label".to_owned());
        }
    }
    for item in &state.queued_items {
        validate_change_id(&item.change_id)?;
        if item.byte_len == 0 || item.byte_len > PROXIMITY_HARD_MAX_BYTES {
            return Err(format!(
                "persisted queued item byte_len {} outside 1..={PROXIMITY_HARD_MAX_BYTES}",
                item.byte_len
            ));
        }
        if !is_nonzero_hex_64(&item.blake3_hex) {
            return Err("persisted queued item has invalid blake3_hex".to_owned());
        }
    }
    Ok(())
}

fn save_state(state_dir: &Path, state: &PersistedProximityState) -> Result<(), String> {
    if !crate::audit::check_optional_state_dir(state_dir)? {
        let _ = srx_sys::ensure_private_dir(state_dir, "proximity state dir")
            .map_err(|e| format!("create state dir: {e}"))?;
    }
    let text = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    if text.len() as u64 > MAX_PROXIMITY_STATE_BYTES {
        return Err("proximity state exceeds 256 KiB limit".to_owned());
    }
    let root = ConfinedDir::open(state_dir).map_err(|e| e.to_string())?;
    NativeFs
        .write_atomic_under(&root, SESSION_FILE, text.as_bytes())
        .map_err(|e| format!("write proximity state: {e}"))
}

fn append_audit(state_dir: &Path, event: &str, bytes: u64, now: i64) {
    let _ = fs::create_dir_all(state_dir);
    let Ok(audit) = AuditStore::open(&state_dir.join(AUDIT_DB_FILE), BreakerConfig::default())
    else {
        return;
    };
    let payload = serde_json::json!({
        "event": event,
        "bytes_synced": bytes,
    })
    .to_string();
    let entry = AuditOutboxEntry {
        outbox_seq: OutboxSeq(0),
        event_id: Uuid::now_v7(),
        category: AuditCategory::ProximityDtn,
        actor: "srx-cli".to_owned(),
        payload_jcs: payload,
        created_ns: now,
    };
    let _ = audit.append_event_with_ext(&entry, "{}");
}

fn remaining_ttl(state: &PersistedProximityState, now: i64) -> u64 {
    if !state.active
        || now <= 0
        || state.started_unix_ns <= 0
        || now < state.started_unix_ns
        || state.ttl_secs == 0
        || state.ttl_secs > PROXIMITY_MAX_TTL_SECS
    {
        return 0;
    }
    let elapsed_secs = now.saturating_sub(state.started_unix_ns).max(0) as u64 / 1_000_000_000;
    state.ttl_secs.saturating_sub(elapsed_secs)
}

fn make_view(state: &PersistedProximityState, now: i64) -> StatusView {
    let rem = remaining_ttl(state, now);
    let active = state.active && rem > 0;
    let queued_bytes = state
        .queued_items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.byte_len));
    StatusView {
        active,
        posture: if active {
            ProximityPosture::PairedTeamDtn
        } else {
            ProximityPosture::Disabled
        },
        session_id: if active {
            state.session_id.clone()
        } else {
            None
        },
        remaining_ttl_secs: rem,
        paired_peers: state.paired_peers.len(),
        queued_payloads: state.queued_items.len(),
        queued_bytes,
        transport_mode: active.then(|| "gatt".to_owned()),
        spool_queued: 0,
        spool_control: 0,
        spool_bulk: 0,
        spool_tombstones: 0,
        dtn_telemetry_wire_hex: encode_status_dtn_telemetry_hex(
            active,
            active.then_some("gatt"),
            0,
            0,
            0,
            0,
        ),
        badge: active.then(|| "BLE:ACTIVE".to_owned()),
        disclosure: PROXIMITY_DISCLOSURE.to_owned(),
    }
}

fn hash_regular_file_nofollow(path: &Path) -> Result<(u64, String), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid file path: {}", path.display()))?;
    let root = ConfinedDir::open(parent).map_err(|e| e.to_string())?;
    let mut file: File = NativeFs
        .open_read_nofollow_under(&root, file_name)
        .map_err(|e| e.to_string())?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read `{}` failed: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
        if total > PROXIMITY_HARD_MAX_BYTES {
            return Ok((total, hasher.finalize().to_hex().to_string()));
        }
    }
    Ok((total, hasher.finalize().to_hex().to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct DaemonStatusDto {
    active: bool,
    posture: ProximityPosture,
    session_id: Option<String>,
    remaining_ttl_secs: u64,
    queued_payloads: usize,
    queued_bytes: u64,
    #[serde(default)]
    transport_mode: Option<String>,
    #[serde(default)]
    spool_queued: u32,
    #[serde(default)]
    spool_control: u32,
    #[serde(default)]
    spool_bulk: u32,
    #[serde(default)]
    spool_tombstones: u32,
    badge: Option<String>,
    disclosure: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct DaemonPairRespDto {
    paired: bool,
    session_id: String,
    #[allow(dead_code)]
    peer_short_fingerprint: String,
    remaining_ttl_secs: u64,
    #[allow(dead_code)]
    foreground_manual_only: bool,
    disclosure: String,
}

impl From<DaemonStatusDto> for StatusView {
    fn from(dto: DaemonStatusDto) -> Self {
        let cleaned_disclosure = sanitize_single_line_text(&dto.disclosure);
        let disclosure = if cleaned_disclosure.trim().is_empty() {
            PROXIMITY_DISCLOSURE.to_owned()
        } else {
            cleaned_disclosure
        };
        let valid_active = dto.active
            && dto.posture == ProximityPosture::PairedTeamDtn
            && dto.remaining_ttl_secs > 0
            && dto.remaining_ttl_secs <= PROXIMITY_MAX_TTL_SECS;
        if !valid_active {
            return Self {
                active: false,
                posture: ProximityPosture::Disabled,
                session_id: None,
                remaining_ttl_secs: 0,
                paired_peers: 0,
                queued_payloads: 0,
                queued_bytes: 0,
                transport_mode: None,
                spool_queued: 0,
                spool_control: 0,
                spool_bulk: 0,
                spool_tombstones: 0,
                dtn_telemetry_wire_hex: "00".repeat(srx_kit::DTN_TELEMETRY_WIRE_BYTES),
                badge: None,
                disclosure,
            };
        }
        let dtn_telemetry_wire_hex = encode_status_dtn_telemetry_hex(
            true,
            dto.transport_mode.as_deref(),
            dto.spool_queued,
            dto.spool_control,
            dto.spool_bulk,
            dto.spool_tombstones,
        );
        let session_id = dto.session_id.and_then(|raw| {
            let cleaned = sanitize_single_line_text(&raw);
            let trimmed = cleaned.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        });
        let badge = dto.badge.and_then(|raw| {
            let cleaned = sanitize_single_line_text(&raw);
            let trimmed = cleaned.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        });
        Self {
            active: true,
            posture: ProximityPosture::PairedTeamDtn,
            session_id,
            remaining_ttl_secs: dto.remaining_ttl_secs,
            paired_peers: 0,
            queued_payloads: dto.queued_payloads,
            queued_bytes: dto.queued_bytes,
            transport_mode: dto.transport_mode,
            spool_queued: dto.spool_queued,
            spool_control: dto.spool_control,
            spool_bulk: dto.spool_bulk,
            spool_tombstones: dto.spool_tombstones,
            dtn_telemetry_wire_hex,
            badge,
            disclosure,
        }
    }
}

#[cfg(unix)]
fn try_daemon_rpc<Req: Serialize, Resp: serde::de::DeserializeOwned>(
    state_dir: &Path,
    kind: u16,
    req: Option<&Req>,
) -> Option<Result<Resp, String>> {
    let sock = state_dir.join("client.sock");
    if !is_local_unix_socket(&sock) {
        return None;
    }
    let body = match req {
        Some(value) => match serde_json::to_vec(value) {
            Ok(b) => b,
            Err(e) => return Some(Err(format!("encode daemon request: {e}"))),
        },
        None => Vec::new(),
    };
    let mut client = match srx_proto::LocalRpcClient::connect(&sock, srx_proto::SocketPlane::Client)
    {
        Ok(c) => c,
        Err(e) => return Some(Err(format!("connect srxd client.sock: {e}"))),
    };
    let resp_bytes = match client.call_raw(kind, body) {
        Ok(b) => b,
        Err(e) => return Some(Err(format!("srxd RPC failed: {e}"))),
    };
    match serde_json::from_slice::<Resp>(&resp_bytes) {
        Ok(parsed) => Some(Ok(parsed)),
        Err(e) => Some(Err(format!("decode srxd response: {e}"))),
    }
}

#[cfg(not(unix))]
fn try_daemon_rpc<Req: Serialize, Resp: serde::de::DeserializeOwned>(
    _state_dir: &Path,
    _kind: u16,
    _req: Option<&Req>,
) -> Option<Result<Resp, String>> {
    None
}

fn format_status_summary_line(view: &StatusView) -> String {
    let badge = crate::audit::sanitize_terminal_text(view.badge.as_deref().unwrap_or("BLE:OFF"));
    if view.active {
        let mode = match view.transport_mode.as_deref() {
            Some("l2cap_coc") => "l2cap_coc",
            _ => "gatt",
        };
        format!(
            "[{badge}] active=true posture={:?} remaining_ttl_secs={} peers={} queued={} transport={mode} dtn_q={} ctrl={} bulk={} tomb={}",
            view.posture,
            view.remaining_ttl_secs,
            view.paired_peers,
            view.queued_payloads,
            view.spool_queued,
            view.spool_control,
            view.spool_bulk,
            view.spool_tombstones
        )
    } else {
        format!(
            "[{badge}] active=false posture={:?} remaining_ttl_secs={} peers={} queued={}",
            view.posture, view.remaining_ttl_secs, view.paired_peers, view.queued_payloads
        )
    }
}

fn print_view(view: &StatusView, json: bool) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(view) {
            Ok(rendered) => {
                println!("{rendered}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: failed to serialize status JSON: {e}");
                ExitCode::FAILURE
            }
        }
    } else {
        let disclosure = crate::audit::sanitize_terminal_text(&view.disclosure);
        println!("{}", format_status_summary_line(view));
        println!("  {disclosure}");
        ExitCode::SUCCESS
    }
}

fn cmd_probe(json: bool) -> ExitCode {
    const MAX_PROBE_STDOUT_BYTES: u64 = 64 * 1024;
    let bin = match std::env::var_os("SRX_PROXIMITY_BIN").filter(|v| !v.is_empty()) {
        Some(raw) => {
            let candidate = PathBuf::from(raw);
            if !srx_sys::is_safe_helper_file(&candidate) {
                eprintln!(
                    "error: SRX_PROXIMITY_BIN '{}' is missing, a symlink, or not a safe executable",
                    crate::audit::sanitize_terminal_text(&candidate.display().to_string())
                );
                return ExitCode::FAILURE;
            }
            candidate
        }
        None => match srx_sys::resolve_helper_bin("srx-proximity") {
            Some(path) => path,
            None => {
                if json {
                    let report = serde_json::json!({
                        "worker_available": false,
                        "disclosure": PROXIMITY_DISCLOSURE,
                        "hint": "cargo build -p srx-collab --features proximity-ble --bin srx-proximity",
                    });
                    if let Ok(text) = serde_json::to_string_pretty(&report) {
                        println!("{text}");
                    }
                } else {
                    println!(
                        "proximity worker unavailable (build with `cargo build -p srx-collab --features proximity-ble --bin srx-proximity`)"
                    );
                    println!("  {PROXIMITY_DISCLOSURE}");
                }
                return ExitCode::SUCCESS;
            }
        },
    };

    let mut child = match std::process::Command::new(&bin)
        .env_clear()
        .args(["--probe", "--json"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: spawn srx-proximity probe failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut raw_stdout = Vec::new();
    if let Some(stdout) = child.stdout.take()
        && let Err(e) = stdout
            .take(MAX_PROBE_STDOUT_BYTES + 1)
            .read_to_end(&mut raw_stdout)
    {
        let _ = child.wait();
        eprintln!("error: read srx-proximity probe stdout failed: {e}");
        return ExitCode::FAILURE;
    }
    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: wait srx-proximity probe failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !status.success() {
        eprintln!("error: srx-proximity --probe exited with status {status}");
        return ExitCode::FAILURE;
    }
    if raw_stdout.len() as u64 > MAX_PROBE_STDOUT_BYTES {
        eprintln!("error: srx-proximity --probe output exceeded 64 KiB cap");
        return ExitCode::FAILURE;
    }
    let mut parsed: serde_json::Value =
        match serde_json::from_slice::<serde_json::Value>(&raw_stdout) {
            Ok(v) if v.is_object() => v,
            _ => {
                eprintln!("error: srx-proximity --probe emitted invalid JSON");
                return ExitCode::FAILURE;
            }
        };
    parsed["worker_available"] = serde_json::Value::Bool(true);
    parsed["worker_path"] = serde_json::Value::String(bin.display().to_string());
    if json {
        match serde_json::to_string_pretty(&parsed) {
            Ok(text) => {
                println!("{text}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: serialize probe JSON: {e}");
                ExitCode::FAILURE
            }
        }
    } else {
        let backend = parsed["backend"].as_str().unwrap_or("unknown");
        let ready = parsed["live_session_ready"].as_bool().unwrap_or(false);
        println!(
            "proximity worker available: backend={} live_session_ready={ready}",
            crate::audit::sanitize_terminal_text(backend)
        );
        println!("  {PROXIMITY_DISCLOSURE}");
        ExitCode::SUCCESS
    }
}

/// Dispatches `srx proximity` subcommands.
pub fn cmd_proximity(cmd: ProximityCommand) -> ExitCode {
    match cmd {
        ProximityCommand::Probe { json } => cmd_probe(json),
        ProximityCommand::Enable {
            ttl,
            egress,
            state_dir,
            json,
        } => {
            let state_path = match resolve_checked_state_dir(state_dir) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let ttl_secs = match parse_ttl_secs(&ttl) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let egress_tier = match parse_egress(&egress) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let now = now_ns();
            let policy = match CedarPolicyEngine::new([0u8; 32]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: load policy: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let ctx = PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: AutonomyMode::PairXp,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::VerifiedArtifact,
                action_risk: ActionRisk::ExternalMutation,
                human_approved: true,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::Cli,
                peer_role: "operator".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            };
            let decision = match policy.evaluate_with_proximity_attrs(
                &PolicyRequest {
                    principal_type: "User".to_owned(),
                    principal_id: "operator".to_owned(),
                    action: "ProximitySync".to_owned(),
                    resource_type: "Repo".to_owned(),
                    resource_id: "proximity-session".to_owned(),
                    context: ctx,
                },
                ProximityPosture::PairedTeamDtn,
                now,
            ) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error: policy evaluation failed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if !matches!(decision.verdict, PolicyVerdict::Permit) {
                eprintln!(
                    "error: proximity enable denied by policy: {:?}",
                    decision.verdict
                );
                return ExitCode::FAILURE;
            }

            #[derive(Serialize)]
            struct EnableBody {
                ttl_secs: Option<u64>,
            }
            if let Some(res) = try_daemon_rpc::<EnableBody, DaemonStatusDto>(
                &state_path,
                srx_proto::rpc_kind::CMD_PROXIMITY_ENABLE,
                Some(&EnableBody {
                    ttl_secs: Some(ttl_secs),
                }),
            ) {
                return match res {
                    Ok(dto) => print_view(&dto.into(), json),
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                };
            }

            if let Some(file) = operator_policy_file(&state_path) {
                eprintln!(
                    "error: {file} holds operator policy that only srxd applies. \
                     Start srxd, then enable proximity again."
                );
                return ExitCode::FAILURE;
            }

            let mut state = match load_state(&state_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            state.active = true;
            state.session_id = Some(Uuid::now_v7().to_string());
            state.started_unix_ns = now;
            state.ttl_secs = ttl_secs;
            if let Err(e) = save_state(&state_path, &state) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            append_audit(&state_path, "proximity_enabled", 0, now);
            print_view(&make_view(&state, now), json)
        }
        ProximityCommand::Disable { state_dir, json } => {
            let state_path = match resolve_checked_state_dir(state_dir) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            #[derive(Serialize)]
            struct DisableBody<'a> {
                reason: Option<&'a str>,
            }
            if let Some(res) = try_daemon_rpc::<DisableBody<'_>, DaemonStatusDto>(
                &state_path,
                srx_proto::rpc_kind::CMD_PROXIMITY_DISABLE,
                Some(&DisableBody {
                    reason: Some("cli_disable"),
                }),
            ) {
                return match res {
                    Ok(dto) => print_view(&dto.into(), json),
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            let now = now_ns();
            let mut state = match load_state(&state_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            state.active = false;
            state.session_id = None;
            state.started_unix_ns = 0;
            state.ttl_secs = 0;
            if let Err(e) = save_state(&state_path, &state) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            append_audit(&state_path, "proximity_disabled", 0, now);
            print_view(&make_view(&state, now), json)
        }
        ProximityCommand::Status {
            now_unix_ns,
            state_dir,
            json,
        } => {
            let state_path = match resolve_checked_state_dir(state_dir) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if now_unix_ns.is_none()
                && let Some(res) = try_daemon_rpc::<serde_json::Value, DaemonStatusDto>(
                    &state_path,
                    srx_proto::rpc_kind::CMD_PROXIMITY_STATUS,
                    None,
                )
            {
                return match res {
                    Ok(dto) => print_view(&dto.into(), json),
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            if let Some(ts) = now_unix_ns
                && ts <= 0
            {
                eprintln!("error: --now-unix-ns must be positive");
                return ExitCode::FAILURE;
            }
            let now = now_unix_ns.unwrap_or_else(now_ns);
            let mut state = match load_state(&state_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if state.active && remaining_ttl(&state, now) == 0 {
                state.active = false;
                state.session_id = None;
                state.started_unix_ns = 0;
                state.ttl_secs = 0;
                let _ = save_state(&state_path, &state);
                append_audit(&state_path, "proximity_ttl_expired", 0, now);
            }
            print_view(&make_view(&state, now), json)
        }
        ProximityCommand::Pair {
            peer_id,
            label,
            state_dir,
            json,
        } => {
            if peer_id.len() != 64
                || !peer_id.bytes().all(|b| b.is_ascii_hexdigit())
                || !peer_id.bytes().any(|b| b != b'0')
            {
                eprintln!("error: --peer-id must be 64 non-zero ASCII hex chars");
                return ExitCode::FAILURE;
            }
            if label.is_empty()
                || label.len() > 64
                || label != label.trim()
                || label.starts_with('-')
                || label.chars().any(crate::audit::is_unsafe_path_char)
            {
                eprintln!("error: --label must be 1..=64 printable chars");
                return ExitCode::FAILURE;
            }
            let state_path = match resolve_checked_state_dir(state_dir) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let now = now_ns();
            let normalized = peer_id.to_ascii_lowercase();
            #[derive(Serialize)]
            struct PairBody<'a> {
                peer_short_fingerprint: &'a str,
                foreground_manual: bool,
            }
            if let Some(res) = try_daemon_rpc::<PairBody<'_>, DaemonPairRespDto>(
                &state_path,
                srx_proto::rpc_kind::CMD_PROXIMITY_PAIR,
                Some(&PairBody {
                    peer_short_fingerprint: &normalized[..16],
                    foreground_manual: true,
                }),
            ) {
                return match res {
                    Ok(resp) => print_view(
                        &StatusView {
                            active: resp.paired,
                            posture: if resp.paired {
                                ProximityPosture::PairedTeamDtn
                            } else {
                                ProximityPosture::Disabled
                            },
                            session_id: Some(resp.session_id),
                            remaining_ttl_secs: resp.remaining_ttl_secs,
                            paired_peers: usize::from(resp.paired),
                            queued_payloads: 0,
                            queued_bytes: 0,
                            transport_mode: resp.paired.then(|| "gatt".to_owned()),
                            spool_queued: 0,
                            spool_control: 0,
                            spool_bulk: 0,
                            spool_tombstones: 0,
                            dtn_telemetry_wire_hex: encode_status_dtn_telemetry_hex(
                                resp.paired,
                                resp.paired.then_some("gatt"),
                                0,
                                0,
                                0,
                                0,
                            ),
                            badge: resp.paired.then(|| "BLE:ACTIVE".to_owned()),
                            disclosure: resp.disclosure,
                        },
                        json,
                    ),
                    Err(e) => {
                        eprintln!("error: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            let mut state = match load_state(&state_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            state
                .paired_peers
                .retain(|p| !p.node_id_hex.eq_ignore_ascii_case(&normalized));
            if state.paired_peers.len() >= MAX_PAIRED_PEERS {
                eprintln!("error: paired peer limit ({MAX_PAIRED_PEERS}) exceeded");
                return ExitCode::FAILURE;
            }
            state.paired_peers.push(PairedPeerRecord {
                node_id_hex: normalized,
                label,
            });
            if let Err(e) = save_state(&state_path, &state) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            append_audit(&state_path, "proximity_peer_paired", 0, now);
            print_view(&make_view(&state, now), json)
        }
        ProximityCommand::Unpair {
            peer_id,
            state_dir,
            json,
        } => {
            if peer_id.len() != 64
                || !peer_id.bytes().all(|b| b.is_ascii_hexdigit())
                || !peer_id.bytes().any(|b| b != b'0')
            {
                eprintln!("error: --peer-id must be 64 non-zero ASCII hex chars");
                return ExitCode::from(2);
            }
            let state_path = match resolve_checked_state_dir(state_dir) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let normalized = peer_id.to_ascii_lowercase();
            let mut state = match load_state(&state_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let before = state.paired_peers.len();
            state
                .paired_peers
                .retain(|p| !p.node_id_hex.eq_ignore_ascii_case(&normalized));
            if state.paired_peers.len() == before {
                eprintln!("error: peer '{normalized}' is not paired");
                return ExitCode::from(2);
            }
            if let Err(e) = save_state(&state_path, &state) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            append_audit(&state_path, "proximity_peer_unpaired", 0, now_ns());
            if json {
                let payload = serde_json::json!({
                    "unpaired": true,
                    "peer_id": normalized,
                    "remaining_paired_peers": state.paired_peers.len(),
                });
                match serde_json::to_string_pretty(&payload) {
                    Ok(text) => println!("{text}"),
                    Err(e) => {
                        eprintln!("error: encode unpair JSON: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "unpaired {normalized} (remaining_paired_peers={})",
                    state.paired_peers.len()
                );
            }
            ExitCode::SUCCESS
        }
        ProximityCommand::Enqueue {
            path,
            change,
            confirm_large,
            state_dir,
            json,
        } => {
            if let Err(e) = validate_change_id(&change) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            let state_path = match resolve_checked_state_dir(state_dir) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let now = now_ns();
            if is_local_unix_socket(&state_path.join("client.sock")) {
                let (byte_len, _) = match hash_regular_file_nofollow(&path) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                #[derive(Serialize)]
                struct EnqueueBody<'a> {
                    byte_len: u64,
                    confirm_large: bool,
                    change_id: Option<&'a str>,
                }
                if let Some(res) = try_daemon_rpc::<EnqueueBody<'_>, DaemonStatusDto>(
                    &state_path,
                    srx_proto::rpc_kind::CMD_PROXIMITY_ENQUEUE,
                    Some(&EnqueueBody {
                        byte_len,
                        confirm_large,
                        change_id: Some(&change),
                    }),
                ) {
                    return match res {
                        Ok(dto) => print_view(&dto.into(), json),
                        Err(e) => {
                            eprintln!("error: {e}");
                            ExitCode::FAILURE
                        }
                    };
                }
            }
            let mut state = match load_state(&state_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if !state.active || remaining_ttl(&state, now) == 0 {
                eprintln!("error: proximity session is not active; run `srx proximity enable`");
                return ExitCode::FAILURE;
            }
            let (byte_len, blake3_hex) = match hash_regular_file_nofollow(&path) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if byte_len > PROXIMITY_HARD_MAX_BYTES {
                eprintln!(
                    "error: payload exceeds 256 KiB BLE GATT limit; run `srx bundle export --change {change}`"
                );
                return ExitCode::FAILURE;
            }
            if byte_len > PROXIMITY_DEFAULT_MAX_BYTES && !confirm_large {
                eprintln!(
                    "error: payload {byte_len} bytes exceeds 64 KiB default; pass --confirm-large to allow up to 256 KiB"
                );
                return ExitCode::FAILURE;
            }
            if state.queued_items.len() >= MAX_QUEUED_ITEMS {
                eprintln!("error: queued proximity item limit ({MAX_QUEUED_ITEMS}) exceeded");
                return ExitCode::FAILURE;
            }
            state.queued_items.push(QueuedPayloadRecord {
                change_id: change,
                blake3_hex,
                byte_len,
            });
            if let Err(e) = save_state(&state_path, &state) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            append_audit(&state_path, "proximity_payload_queued", byte_len, now);
            print_view(&make_view(&state, now), json)
        }
    }
}

#[cfg(all(test, unix))]
mod daemon_rpc_tests {
    use super::*;
    use srx_proto::{
        FrameFlags, KIND_CLIENT_HELLO, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope, SocketPlane,
        StreamSeqTracker, read_wire_frame, rpc_kind, write_wire_frame,
    };
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn try_daemon_rpc_returns_none_without_socket_and_decodes_live_status()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = PathBuf::from(format!(
            "/tmp/sp-{}-{}",
            std::process::id(),
            nanos % 1_000_000
        ));
        fs::create_dir_all(&dir)?;

        let absent: Option<Result<DaemonStatusDto, String>> =
            try_daemon_rpc::<serde_json::Value, DaemonStatusDto>(
                &dir,
                rpc_kind::CMD_PROXIMITY_STATUS,
                None,
            );
        assert!(absent.is_none());

        let sock = dir.join("client.sock");
        let listener = UnixListener::bind(&sock)?;
        let handle = thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut rx = StreamSeqTracker::new();
            let Ok((_h, hello)) = read_wire_frame(&mut stream, true, &mut rx) else {
                return;
            };
            if hello.kind != KIND_CLIENT_HELLO {
                return;
            }
            let mut sh_bytes = Vec::with_capacity(36);
            sh_bytes.extend_from_slice(&[1u8, 1u8]);
            sh_bytes.extend_from_slice(&[7u8; 32]);
            sh_bytes.extend_from_slice(&[0u8, 0u8]);
            let sh = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: KIND_SERVER_HELLO,
                body_bytes: sh_bytes,
                ext_bytes: Vec::new(),
            };
            if write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::empty(),
                0,
                &sh,
                true,
            )
            .is_err()
            {
                return;
            }
            if read_wire_frame(&mut stream, true, &mut rx).is_err() {
                return;
            }
            let Ok((_hdr, req)) = read_wire_frame(&mut stream, false, &mut rx) else {
                return;
            };
            if req.kind != rpc_kind::CMD_PROXIMITY_STATUS {
                return;
            }
            let body = serde_json::json!({
                "active": true,
                "posture": 1,
                "session_id": "sess-live-1",
                "remaining_ttl_secs": 300,
                "queued_payloads": 2,
                "queued_bytes": 4096,
                "badge": "BLE:ACTIVE",
                "disclosure": PROXIMITY_DISCLOSURE,
            });
            let Ok(body_bytes) = serde_json::to_vec(&body) else {
                return;
            };
            let resp = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: rpc_kind::CMD_PROXIMITY_STATUS,
                body_bytes,
                ext_bytes: Vec::new(),
            };
            let _ = write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::empty(),
                1,
                &resp,
                false,
            );
        });

        let live = try_daemon_rpc::<serde_json::Value, DaemonStatusDto>(
            &dir,
            rpc_kind::CMD_PROXIMITY_STATUS,
            None,
        );
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);

        let dto = live
            .ok_or_else(|| "expected Some(Ok(...)) from live socket".to_owned())?
            .map_err(|e| format!("rpc failed: {e}"))?;
        assert!(dto.active);
        assert_eq!(dto.posture, ProximityPosture::PairedTeamDtn);
        assert_eq!(dto.session_id.as_deref(), Some("sess-live-1"));
        assert_eq!(dto.remaining_ttl_secs, 300);
        assert_eq!(dto.badge.as_deref(), Some("BLE:ACTIVE"));
        Ok(())
    }

    #[test]
    fn hardens_ttl_change_id_state_symlinks_and_socket_checks()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(parse_ttl_secs("+4h").is_err());
        assert!(parse_ttl_secs("+60").is_err());
        assert!(parse_ttl_secs("4h").is_ok());

        assert!(validate_change_id("chg-01_a.b").is_ok());
        assert!(validate_change_id("chg;rm -rf /").is_err());
        assert!(validate_change_id("chg\u{202E}bad").is_err());
        assert!(validate_change_id("../escape").is_err());
        assert!(validate_change_id(".hidden").is_err());

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("srx-prox-sec-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;

        let outside = dir.join("outside.json");
        fs::write(&outside, b"{}")?;
        let sym_state = dir.join(SESSION_FILE);
        std::os::unix::fs::symlink(&outside, &sym_state)?;
        assert!(load_state(&dir).is_err());
        assert!(save_state(&dir, &PersistedProximityState::default()).is_err());
        let _ = fs::remove_file(&sym_state);

        // Oversized state rejected.
        let huge = vec![b' '; (MAX_PROXIMITY_STATE_BYTES + 16) as usize];
        fs::write(&sym_state, huge)?;
        assert!(load_state(&dir).is_err());
        let _ = fs::remove_file(&sym_state);

        // Symlink socket rejected by is_local_unix_socket.
        let sym_sock = dir.join("client.sock");
        std::os::unix::fs::symlink(&outside, &sym_sock)?;
        assert!(!is_local_unix_socket(&sym_sock));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn format_status_summary_includes_dtn_telemetry_only_when_active() {
        let inactive = StatusView {
            active: false,
            posture: ProximityPosture::Disabled,
            session_id: None,
            remaining_ttl_secs: 0,
            paired_peers: 0,
            queued_payloads: 0,
            queued_bytes: 0,
            transport_mode: None,
            spool_queued: 0,
            spool_control: 0,
            spool_bulk: 0,
            spool_tombstones: 0,
            dtn_telemetry_wire_hex: encode_status_dtn_telemetry_hex(false, None, 0, 0, 0, 0),
            badge: None,
            disclosure: PROXIMITY_DISCLOSURE.to_owned(),
        };
        let off = format_status_summary_line(&inactive);
        assert!(off.starts_with("[BLE:OFF] active=false"));
        assert!(!off.contains("dtn_q="));
        assert_eq!(inactive.dtn_telemetry_wire_hex, "00".repeat(17));

        let active = StatusView {
            active: true,
            posture: ProximityPosture::PairedTeamDtn,
            session_id: Some("sess-1".to_owned()),
            remaining_ttl_secs: 900,
            paired_peers: 1,
            queued_payloads: 2,
            queued_bytes: 1_024,
            transport_mode: Some("l2cap_coc".to_owned()),
            spool_queued: 5,
            spool_control: 2,
            spool_bulk: 3,
            spool_tombstones: 1,
            dtn_telemetry_wire_hex: encode_status_dtn_telemetry_hex(
                true,
                Some("l2cap_coc"),
                5,
                2,
                3,
                1,
            ),
            badge: Some("BLE:ACTIVE".to_owned()),
            disclosure: PROXIMITY_DISCLOSURE.to_owned(),
        };
        let on = format_status_summary_line(&active);
        assert!(on.contains("transport=l2cap_coc dtn_q=5 ctrl=2 bulk=3 tomb=1"));
        assert_eq!(
            active.dtn_telemetry_wire_hex,
            "0205000000020000000300000001000000"
        );
    }

    #[test]
    fn make_view_and_daemon_dto_serialize_dtn_telemetry_wire_hex_json() -> Result<(), String> {
        let enabled_state = PersistedProximityState {
            active: true,
            session_id: Some("sess-en".to_owned()),
            started_unix_ns: 1_000_000_000,
            ttl_secs: 3_600,
            paired_peers: Vec::new(),
            queued_items: Vec::new(),
        };
        let en_view = make_view(&enabled_state, 2_000_000_000);
        let en_json = serde_json::to_value(&en_view).map_err(|e| e.to_string())?;
        assert_eq!(en_json["active"], true);
        assert_eq!(en_json["badge"], "BLE:ACTIVE");
        assert_eq!(
            en_json["dtn_telemetry_wire_hex"],
            "0100000000000000000000000000000000"
        );

        let dis_view = make_view(&PersistedProximityState::default(), 2_000_000_000);
        let dis_json = serde_json::to_value(&dis_view).map_err(|e| e.to_string())?;
        assert_eq!(dis_json["active"], false);
        assert_eq!(dis_json["dtn_telemetry_wire_hex"], "00".repeat(17));

        let dto = DaemonStatusDto {
            active: true,
            posture: ProximityPosture::PairedTeamDtn,
            session_id: Some("sess-rpc".to_owned()),
            remaining_ttl_secs: 600,
            queued_payloads: 2,
            queued_bytes: 512,
            transport_mode: Some("l2cap_coc".to_owned()),
            spool_queued: 5,
            spool_control: 2,
            spool_bulk: 3,
            spool_tombstones: 1,
            badge: Some("BLE:ACTIVE".to_owned()),
            disclosure: PROXIMITY_DISCLOSURE.to_owned(),
        };
        let rpc_json = serde_json::to_value(StatusView::from(dto)).map_err(|e| e.to_string())?;
        assert_eq!(
            rpc_json["dtn_telemetry_wire_hex"],
            "0205000000020000000300000001000000"
        );
        Ok(())
    }

    #[test]
    fn hardens_reserved_change_ids_clock_ttl_status_arg_and_daemon_dto() {
        for bad in ["-flag", "CON", "nul.txt", "COM1", "lpt9.diff"] {
            assert!(
                validate_change_id(bad).is_err(),
                "expected rejection for change_id {bad:?}"
            );
        }
        assert!(validate_change_id("chg-123.ok").is_ok());

        let valid_state = PersistedProximityState {
            active: true,
            session_id: Some("sess-clk".to_owned()),
            started_unix_ns: 1_000_000_000,
            ttl_secs: 300,
            paired_peers: Vec::new(),
            queued_items: Vec::new(),
        };
        assert_eq!(remaining_ttl(&valid_state, 0), 0);
        assert_eq!(remaining_ttl(&valid_state, -5), 0);
        assert_eq!(
            remaining_ttl(
                &PersistedProximityState {
                    started_unix_ns: 0,
                    ..valid_state.clone()
                },
                2_000_000_000
            ),
            0
        );
        assert_eq!(
            remaining_ttl(
                &PersistedProximityState {
                    ttl_secs: 0,
                    ..valid_state.clone()
                },
                2_000_000_000
            ),
            0
        );
        assert_eq!(
            remaining_ttl(
                &PersistedProximityState {
                    ttl_secs: PROXIMITY_MAX_TTL_SECS + 1,
                    ..valid_state
                },
                2_000_000_000
            ),
            0
        );

        let zero_ttl_dto = DaemonStatusDto {
            active: true,
            posture: ProximityPosture::PairedTeamDtn,
            session_id: Some("s".to_owned()),
            remaining_ttl_secs: 0,
            queued_payloads: 1,
            queued_bytes: 16,
            transport_mode: Some("l2cap_coc".to_owned()),
            spool_queued: 1,
            spool_control: 1,
            spool_bulk: 0,
            spool_tombstones: 0,
            badge: Some("BLE:ACTIVE".to_owned()),
            disclosure: PROXIMITY_DISCLOSURE.to_owned(),
        };
        let dis_view = StatusView::from(zero_ttl_dto.clone());
        assert!(!dis_view.active);
        assert_eq!(dis_view.posture, ProximityPosture::Disabled);
        assert_eq!(dis_view.badge, None);
        assert_eq!(dis_view.transport_mode, None);
        assert_eq!(dis_view.dtn_telemetry_wire_hex, "00".repeat(17));

        let bad_posture_view = StatusView::from(DaemonStatusDto {
            posture: ProximityPosture::Disabled,
            remaining_ttl_secs: 60,
            ..zero_ttl_dto.clone()
        });
        assert!(!bad_posture_view.active);
        assert_eq!(bad_posture_view.badge, None);

        let dirty_badge_view = StatusView::from(DaemonStatusDto {
            remaining_ttl_secs: 60,
            badge: Some("\x1b[31mBLE\n:\rACTIVE\t\u{202E}".to_owned()),
            ..zero_ttl_dto
        });
        assert!(dirty_badge_view.active);
        assert_eq!(dirty_badge_view.badge.as_deref(), Some("BLE:ACTIVE"));

        for bad_now in [0, -1] {
            let code = cmd_proximity(ProximityCommand::Status {
                now_unix_ns: Some(bad_now),
                state_dir: None,
                json: false,
            });
            assert_eq!(code, ExitCode::FAILURE);
        }
    }

    #[test]
    fn hardens_clock_regression_persisted_state_and_daemon_dto_sanitization() -> Result<(), String>
    {
        let state = PersistedProximityState {
            active: true,
            session_id: Some("sess-49".to_owned()),
            started_unix_ns: 5_000_000_000,
            ttl_secs: 300,
            paired_peers: Vec::new(),
            queued_items: Vec::new(),
        };
        assert_eq!(remaining_ttl(&state, 4_999_999_999), 0);

        let over_ttl_dto = DaemonStatusDto {
            active: true,
            posture: ProximityPosture::PairedTeamDtn,
            session_id: Some("\x1b[31msess\u{202E}\n".to_owned()),
            remaining_ttl_secs: PROXIMITY_MAX_TTL_SECS + 1,
            queued_payloads: 3,
            queued_bytes: 128,
            transport_mode: Some("gatt".to_owned()),
            spool_queued: 3,
            spool_control: 1,
            spool_bulk: 2,
            spool_tombstones: 0,
            badge: Some("BLE:ACTIVE".to_owned()),
            disclosure: "\x1b[31m\u{202E}\n".to_owned(),
        };
        let over_view = StatusView::from(over_ttl_dto.clone());
        assert!(!over_view.active);
        assert_eq!(over_view.queued_payloads, 0);
        assert_eq!(over_view.queued_bytes, 0);
        assert_eq!(over_view.disclosure, PROXIMITY_DISCLOSURE);

        let clean_active = StatusView::from(DaemonStatusDto {
            remaining_ttl_secs: 120,
            disclosure: "\x1b[32mCustom\n notice\u{202E}".to_owned(),
            ..over_ttl_dto
        });
        assert!(clean_active.active);
        assert_eq!(clean_active.session_id.as_deref(), Some("sess"));
        assert_eq!(clean_active.disclosure, "Custom notice");

        let dir = std::env::temp_dir().join(format!(
            "srx-prox-wave49-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let good_hex = "ab".repeat(32);
        let zero_hex = "00".repeat(32);
        let bad_states = [
            PersistedProximityState {
                ttl_secs: PROXIMITY_MAX_TTL_SECS + 1,
                ..PersistedProximityState::default()
            },
            PersistedProximityState {
                paired_peers: vec![PairedPeerRecord {
                    node_id_hex: zero_hex.clone(),
                    label: "peer".to_owned(),
                }],
                ..PersistedProximityState::default()
            },
            PersistedProximityState {
                queued_items: vec![QueuedPayloadRecord {
                    change_id: "../evil".to_owned(),
                    blake3_hex: good_hex.clone(),
                    byte_len: 16,
                }],
                ..PersistedProximityState::default()
            },
            PersistedProximityState {
                queued_items: vec![QueuedPayloadRecord {
                    change_id: "chg-ok".to_owned(),
                    blake3_hex: zero_hex,
                    byte_len: 16,
                }],
                ..PersistedProximityState::default()
            },
        ];
        for bad in bad_states {
            let text = serde_json::to_string(&bad).map_err(|e| e.to_string())?;
            fs::write(dir.join(SESSION_FILE), text).map_err(|e| e.to_string())?;
            assert!(load_state(&dir).is_err(), "expected load_state rejection");
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn hardens_reserved_stems_and_state_dir_traversal() {
        for bad_id in ["CONIN$", "CONOUT$", "com0", "lpt0", "con .chg"] {
            assert!(
                validate_change_id(bad_id).is_err(),
                "expected validate_change_id rejection for {bad_id:?}"
            );
        }
        for bad_dir in ["   ", "-bad", "../escape", "CONIN$/state", "NUL"] {
            assert!(
                resolve_checked_state_dir(Some(PathBuf::from(bad_dir))).is_err(),
                "expected resolve_checked_state_dir rejection for {bad_dir:?}"
            );
        }
    }

    #[test]
    fn rejects_padded_dash_state_dir_and_whitespace_only_peer_or_daemon_fields() {
        for bad_dir in ["  -state", "\t--bad"] {
            assert!(
                resolve_checked_state_dir(Some(PathBuf::from(bad_dir))).is_err(),
                "expected padded dash rejection for {bad_dir:?}"
            );
        }

        let bad_peer_state = PersistedProximityState {
            paired_peers: vec![PairedPeerRecord {
                node_id_hex: "ab".repeat(32),
                label: "   ".to_owned(),
            }],
            ..PersistedProximityState::default()
        };
        assert!(validate_persisted_state(&bad_peer_state).is_err());

        let status = StatusView::from(DaemonStatusDto {
            active: true,
            posture: ProximityPosture::PairedTeamDtn,
            session_id: Some("   ".to_owned()),
            remaining_ttl_secs: 60,
            queued_payloads: 0,
            queued_bytes: 0,
            transport_mode: Some("gatt".to_owned()),
            spool_queued: 0,
            spool_control: 0,
            spool_bulk: 0,
            spool_tombstones: 0,
            badge: Some("   ".to_owned()),
            disclosure: "   ".to_owned(),
        });
        assert!(status.active);
        assert_eq!(status.session_id, None);
        assert_eq!(status.badge, None);
        assert_eq!(status.disclosure, PROXIMITY_DISCLOSURE);
    }
}
