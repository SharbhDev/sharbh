//! Mode audit records, `/goal` contracts, `/btw` outcomes, compaction reports, and snapshots.

use crate::LlmError;
use crate::{
    AgentError, AgentTurnEvent, BlobDigest, CacheRetention, CompactionGuard, GoalLoopGuard,
    InboxMessage, LoopThrashSnapshot, PreCompressSnapshot, TaintLane, ToolExecRecord,
    cas::FileTurnCheckpoint, prompt::cached_secret_matcher,
};
use serde::{Deserialize, Serialize};
use srx_kernel::{AuditCategory, AuditOutboxEntry, OutboxSeq};
use srx_policy::{AgentMode, SecretMatcher};
use srx_proto::{ContentDigest, SessionId, TrustRank};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current schema version for [`AgentSessionSnapshot`].
pub const SESSION_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
/// Maximum file size for a persisted session snapshot (`16 MiB`).
pub const MAX_SNAPSHOT_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum content digests retained per file for edit-revert checks (`V-AGT-25`).
pub const MAX_FILE_HISTORY_DIGESTS: usize = 16;
/// Maximum distinct file keys tracked for edit-revert checks (`V-AGT-25`).
pub const MAX_TRACKED_HISTORY_FILES: usize = 256;
/// Maximum tool calls parsed from one assistant turn.
pub const MAX_TOOL_CALLS_PER_TURN: usize = 16;
/// Maximum serialized byte size for `/btw` side-query context.
pub const MAX_BTW_CONTEXT_BYTES: usize = 512 * 1024;
/// Maximum queued messages retained inside [`SteerHandle`].
pub const MAX_PENDING_INBOX_MESSAGES: usize = 1_024;
/// Maximum JSON nesting depth traversed by `redact_json_value`.
const MAX_REDACT_JSON_DEPTH: usize = 64;
/// Read-only tool allowlist enforced alongside Cedar Invariant 9 in `Plan` and `Explore`.
pub const READ_ONLY_TOOLS: &[&str] = &["read_file", "list_dir", "grep_files", "read_cas_span"];

/// Authority that requests an [`AgentMode`] change (`FF-019`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModeTransitionAuthority {
    Operator,
    Agent,
}

/// Canonical audit record for one [`AgentMode`] change (`FF-019`, `K-INV-12`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeTransitionRecord {
    pub seq: u64,
    pub session_id: SessionId,
    pub from_mode: AgentMode,
    pub to_mode: AgentMode,
    pub authority: ModeTransitionAuthority,
    pub actor: String,
    pub reason: String,
    pub timestamp_ns: i64,
    pub payload_jcs: String,
}

/// One typed entry inside the runner session transcript (`FF-024`, `FF-026`, `V-AGT-13`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranscriptEntry {
    pub role: String,
    pub content: String,
    /// Pinned Zone 0 system prompt and policy rules. Compaction preserves these entries.
    pub pinned_zone0: bool,
    pub taint_lane: TaintLane,
    pub trust_rank: TrustRank,
    /// Always `Some` for `TaintLane::LaneC` entries. Content stays CAS-stub-only.
    pub cas_digest: Option<BlobDigest>,
}

/// Thread-safe handle for concurrent `Steer` and `Queue` injection (`V-AGT-07`).
#[derive(Clone, Debug, Default)]
pub struct SteerHandle {
    pending: Arc<Mutex<VecDeque<InboxMessage>>>,
}

impl SteerHandle {
    /// Queues one high-priority `Steer` interrupt for the next safe tool boundary.
    pub fn push_steer(&self, text: impl Into<String>) {
        if let Ok(mut guard) = self.pending.lock() {
            if guard.len() >= MAX_PENDING_INBOX_MESSAGES {
                let _ = guard.pop_back();
            }
            guard.push_front(InboxMessage {
                mode: crate::InboxMode::Steer,
                text: text.into(),
            });
        }
    }

    /// Queues one normal-priority `Queue` message.
    pub fn push_queue(&self, text: impl Into<String>) {
        if let Ok(mut guard) = self.pending.lock()
            && guard.len() < MAX_PENDING_INBOX_MESSAGES
        {
            guard.push_back(InboxMessage {
                mode: crate::InboxMode::Queue,
                text: text.into(),
            });
        }
    }

    /// Returns `true` when at least one `Steer` interrupt awaits ingestion.
    pub fn has_pending_steer(&self) -> bool {
        self.pending
            .lock()
            .map(|guard| guard.iter().any(|m| m.mode == crate::InboxMode::Steer))
            .unwrap_or(false)
    }

    /// Drains all pending `Steer` interrupts in FIFO order.
    pub fn drain_steer(&self) -> Vec<String> {
        let Ok(mut guard) = self.pending.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut keep = VecDeque::new();
        while let Some(msg) = guard.pop_front() {
            if msg.mode == crate::InboxMode::Steer {
                out.push(msg.text);
            } else {
                keep.push_back(msg);
            }
        }
        *guard = keep;
        out
    }
}

/// Explicit opt-in request for `/goal` autonomous execution (`FF-023`, `V-AGT-22`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalStartRequest {
    pub goal_prompt: String,
    /// Fail-closed gate. The caller must set `true` from explicit operator `/goal` input.
    pub explicit_user_opt_in: bool,
    pub initiated_by: String,
    /// Clamped to `1..=V01_GOAL_MAX_ROUNDS` (`10`).
    pub max_rounds: Option<u32>,
    /// Clamped to `1..=V01_GOAL_MAX_STALLS` (`3`).
    pub max_stalls: Option<u32>,
    /// Completion marker checked when a round emits zero tool calls. Default: `"GOAL_COMPLETE"`.
    pub completion_marker: Option<String>,
    /// Spend cap in micro-USD. Default: `BreakerConfig::default().task_usd_cap.0`.
    pub spend_cap_micros: Option<u64>,
}

/// Typed halt reason emitted by `AgentLoopRunner::run_goal` (`FF-023`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GoalHaltReason {
    RoundCapExceeded { max_rounds: u32 },
    StallCapExceeded { consecutive_stalls: u32 },
    PolicyDenied { tool: String, reason: String },
    LoopThrash { reason: String },
    BreakerTripped { reason: String },
    SpendCapExceeded { spent_micros: u64, cap_micros: u64 },
    CompactionSpiral { count: u8 },
    Cancelled,
    TransportError { detail: String },
}

/// Final structured outcome of `AgentLoopRunner::run_goal` (`FF-023`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalRunOutcome {
    pub completed: bool,
    pub rounds_executed: u32,
    pub consecutive_stalls: u32,
    pub total_tool_calls: u32,
    pub spent_usd_micros: u64,
    pub final_text: String,
    pub halt_reason: Option<GoalHaltReason>,
    pub events: Vec<AgentTurnEvent>,
}

/// Result of one ephemeral `/btw` side query (`FF-024`, `V-AGT-04`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtwOutcome {
    pub answer: String,
    pub cache_retention: CacheRetention,
    pub mutated_transcript: bool,
    pub tool_calls_executed: u32,
    pub transcript_len_before: usize,
    pub transcript_len_after: usize,
    pub taint_lane: TaintLane,
}

/// Result of one compaction pass (`FF-026`, `V-AGT-12`, `V-AGT-15`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionReport {
    pub pre_compress_snapshot: PreCompressSnapshot,
    pub tokens_before: u32,
    pub tokens_after: u32,
    pub dropped_entries: usize,
    pub preserved_zone0_entries: usize,
    pub taint_lane: TaintLane,
    pub cache_retention: CacheRetention,
    pub overflow_attempt: Option<u8>,
}

/// Integrity-checked durable session snapshot (`FF-023`, `V-AGT-20`, `V-AGT-25`, `K-INV-12`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSessionSnapshot {
    pub schema_version: u32,
    pub session_id: SessionId,
    pub agent_mode: AgentMode,
    pub transcript: Vec<TranscriptEntry>,
    pub taint_lane: TaintLane,
    pub taint_min_rank: TrustRank,
    pub goal_guard: GoalLoopGuard,
    pub thrash_guard: LoopThrashSnapshot,
    pub compaction_guard: CompactionGuard,
    pub file_content_history: BTreeMap<String, Vec<BlobDigest>>,
    pub stale_retries_by_file: BTreeMap<String, u8>,
    pub tool_journal: Vec<ToolExecRecord>,
    pub checkpoints: Vec<FileTurnCheckpoint>,
    pub mode_audit_log: Vec<ModeTransitionRecord>,
    pub spent_usd_micros: u64,
    pub run_counter: u64,
    pub goal_round: u32,
    pub next_audit_seq: u64,
    pub lane_c_digests: Vec<BlobDigest>,
    pub paused_on_restore: bool,
    pub snapshot_sha256: ContentDigest,
}

/// Returns `true` when `err` indicates provider context-window overflow.
pub fn is_context_overflow_error(err: &LlmError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    let explicit_overflow = msg.contains("context_length_exceeded")
        || msg.contains("maximum context length")
        || msg.contains("prompt is too long")
        || msg.contains("too many tokens")
        || msg.contains("context window");
    if explicit_overflow {
        return true;
    }
    let is_http_400 = msg.contains("http status 400") || msg.contains("http 400");
    let is_auth_or_header_400 = msg.contains("invalid token")
        || msg.contains("auth token")
        || msg.contains("bearer token")
        || msg.contains("api token")
        || msg.contains("content-length");
    is_http_400
        && !is_auth_or_header_400
        && (msg.contains("context")
            || msg.contains("token limit")
            || msg.contains("max_tokens")
            || msg.contains("input tokens")
            || msg.contains("tokens exceed")
            || msg.contains("too long")
            || msg.contains("maximum length")
            || msg.contains("context length"))
}

/// Formats bytes as lowercase hexadecimal text.
pub(crate) fn digest_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a fixed-length lowercase or uppercase hex string into a byte vector.
pub(crate) fn decode_hex(hex: &str, expected_bytes: usize) -> Option<Vec<u8>> {
    if hex.len() != expected_bytes * 2 || !hex.is_ascii() {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(expected_bytes);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Returns current Unix wall-clock time in nanoseconds, clamped to `i64::MAX`.
pub(crate) fn current_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1)
}

/// Generates a unique `SessionId` per runner with no extra crate dependencies.
pub(crate) fn generate_session_id() -> SessionId {
    static SID_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SID_SEQ.fetch_add(1, Ordering::Relaxed);
    let rs = RandomState::new();
    let mut h = rs.build_hasher();
    h.write_u64(seq);
    h.write_u32(std::process::id());
    h.write_i64(current_unix_ns());
    let rand_word = h.finish();
    let seed = format!(
        "srx-session:{rand_word:016x}:{}:{seq}:{}",
        std::process::id(),
        current_unix_ns()
    );
    let digest = crate::sha256_blob(seed.as_bytes()).0.0;
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    SessionId(id)
}

fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn strip_ansi_and_invisibles(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for nc in chars.by_ref() {
                        if nc == '\x07' || nc == '\u{009C}' || (prev_esc && nc == '\\') {
                            break;
                        }
                        prev_esc = nc == '\x1b';
                    }
                }
                _ => {}
            }
            continue;
        }
        if c == '\u{009B}' {
            for nc in chars.by_ref() {
                if ('@'..='~').contains(&nc) {
                    break;
                }
            }
            continue;
        }
        if is_invisible_format_char(c) {
            continue;
        }
        out.push(c);
    }
    out
}

fn redact_string_defeating_obfuscation(matcher: &dyn SecretMatcher, s: &str) -> String {
    let stripped = strip_ansi_and_invisibles(s);
    let (redacted_stripped, stripped_hits) = matcher.redact(&stripped);
    if stripped_hits > 0 && stripped != s {
        redacted_stripped
    } else {
        matcher.redact(s).0
    }
}

fn redact_json_value_bounded(val: &serde_json::Value, depth: usize) -> serde_json::Value {
    if depth >= MAX_REDACT_JSON_DEPTH {
        return serde_json::Value::String("[REDACTED:DEPTH]".to_owned());
    }
    let matcher = cached_secret_matcher();
    match val {
        serde_json::Value::String(s) => {
            serde_json::Value::String(redact_string_defeating_obfuscation(matcher, s))
        }
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| redact_json_value_bounded(item, depth + 1))
                .collect(),
        ),
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let rk = redact_string_defeating_obfuscation(matcher, k);
                out.insert(rk, redact_json_value_bounded(v, depth + 1));
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Recursively redacts all string keys and values inside a JSON value (`K-INV-12`).
pub(crate) fn redact_json_value(val: &serde_json::Value) -> serde_json::Value {
    redact_json_value_bounded(val, 0)
}

/// Builds a deterministic RFC 4122-shaped UUID string from the first 16 bytes of a digest without extra crates.
fn format_uuid_from_bytes(raw: &[u8; 32]) -> String {
    let mut b = [0u8; 16];
    b.copy_from_slice(&raw[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex = digest_hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Constructs an [`AuditOutboxEntry`] with no direct `uuid` crate dependency.
pub(crate) fn build_audit_outbox_entry(
    outbox_seq: u64,
    seed_digest: &[u8; 32],
    category: AuditCategory,
    actor: &str,
    payload_jcs: &str,
    created_ns: i64,
) -> Result<AuditOutboxEntry, AgentError> {
    let event_id = format_uuid_from_bytes(seed_digest);
    let raw = serde_json::json!({
        "outbox_seq": OutboxSeq(outbox_seq),
        "event_id": event_id,
        "category": category,
        "actor": actor,
        "payload_jcs": payload_jcs,
        "created_ns": created_ns,
    });
    serde_json::from_value(raw).map_err(|e| AgentError::PolicyDenied {
        reason: format!("audit entry build failed: {e}"),
    })
}

/// Writes `bytes` atomically through a sibling temporary file, `sync_all`, and rename.
pub(crate) fn atomic_write_file(
    path: &Path,
    bytes: &[u8],
    owner_only_0600: bool,
) -> Result<(), String> {
    use std::io::Write;
    use std::path::Component;
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_invisible_format_char(c))
    {
        return Err("write target path contains traversal, control, or invisible chars".to_owned());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "write target has no parent directory".to_owned())?;
    let pmeta = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("parent directory stat failed: {e}"))?;
    if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
        return Err("write target parent must be a real non-symlink directory".to_owned());
    }
    let existing_perms = match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("write target must be a regular non-symlink file".to_owned());
            }
            Some(meta.permissions())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("write target stat failed: {e}")),
    };
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let rs = RandomState::new();
    let mut h = rs.build_hasher();
    h.write_u64(seq);
    h.write_u32(pid);
    h.write_i64(current_unix_ns());
    let nonce = h.finish();
    let tmp = parent.join(format!(".srx-tmp-{pid}-{seq}-{nonce:016x}"));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        if owner_only_0600 {
            opts.mode(0o600);
        }
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("temporary file create failed: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("temporary file stat failed: {e}"))?;
    if !fmeta.file_type().is_file() {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err("temporary file is not a regular file".to_owned());
    }
    if owner_only_0600 {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("temporary file chmod 0600 failed: {e}"));
            }
        }
    } else if let Some(perms) = existing_perms {
        let _ = file.set_permissions(perms);
    }
    let write_res = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("temporary file write failed: {e}"));
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = std::fs::remove_file(&tmp);
        return Err("write target changed to symlink or non-file before rename".to_owned());
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("atomic rename failed: {e}"));
    }
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Computes canonical SHA-256 digest of `snap` with `snapshot_sha256` zeroed.
pub(crate) fn compute_snapshot_digest(
    snap: &AgentSessionSnapshot,
) -> Result<ContentDigest, AgentError> {
    let mut copy = snap.clone();
    copy.snapshot_sha256 = ContentDigest([0u8; 32]);
    let val = serde_json::to_value(&copy).map_err(|e| AgentError::PolicyDenied {
        reason: format!("snapshot value encode failed: {e}"),
    })?;
    let jcs = srx_kernel::to_jcs(&val).map_err(|e| AgentError::PolicyDenied {
        reason: format!("snapshot jcs failed: {e}"),
    })?;
    Ok(crate::sha256_blob(jcs.as_bytes()).0)
}

#[cfg(test)]
mod batch_ag_tests {
    use super::*;

    #[test]
    fn atomic_write_file_sets_0600_leaves_no_tmp_and_rejects_symlinks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-agent-goal-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        let target = dir.join("state.json");
        atomic_write_file(&target, b"{}", true)
            .unwrap_or_else(|e| panic!("atomic_write_file: {e}"));
        assert_eq!(std::fs::read(&target).ok().as_deref(), Some(&b"{}"[..]));

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("read_dir: {e}"))
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".srx-tmp-"))
            .collect();
        assert!(leftovers.is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let mode = std::fs::symlink_metadata(&target)
                .unwrap_or_else(|e| panic!("stat target: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let link_file = dir.join("link.json");
            symlink(&target, &link_file).unwrap_or_else(|e| panic!("symlink file: {e}"));
            assert!(atomic_write_file(&link_file, b"bad", true).is_err());

            let link_dir = dir.join("linkdir");
            symlink(&dir, &link_dir).unwrap_or_else(|e| panic!("symlink dir: {e}"));
            assert!(atomic_write_file(&link_dir.join("out.json"), b"bad", true).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn steer_handle_is_bounded_redact_handles_depth_and_ansi_and_overflow_avoids_auth_400() {
        let handle = SteerHandle::default();
        for i in 0..(MAX_PENDING_INBOX_MESSAGES + 32) {
            handle.push_queue(format!("q-{i}"));
        }
        handle.push_steer("urgent");
        let drained = handle.drain_steer();
        assert_eq!(drained, vec!["urgent".to_owned()]);

        let mut deep = serde_json::json!("leaf");
        for _ in 0..(MAX_REDACT_JSON_DEPTH + 8) {
            deep = serde_json::json!([deep]);
        }
        let redacted_deep = redact_json_value(&deep);
        assert!(redacted_deep.to_string().contains("[REDACTED:DEPTH]"));

        let obf = serde_json::json!({
            "tok": "ghp_\u{001B}[31m1234567890abcdef\u{200B}1234"
        });
        let redacted_obf = redact_json_value(&obf);
        assert!(!redacted_obf.to_string().contains("1234567890abcdef"));

        assert!(!is_context_overflow_error(&LlmError::TransportFailed {
            detail: "HTTP 400: invalid auth token".to_owned(),
        }));
        assert!(!is_context_overflow_error(&LlmError::TransportFailed {
            detail: "HTTP status 400: missing Content-Length header".to_owned(),
        }));
        assert!(is_context_overflow_error(&LlmError::TransportFailed {
            detail: "HTTP status 400: input tokens exceed model limit".to_owned(),
        }));
        assert!(atomic_write_file(Path::new("../escape.json"), b"{}", true).is_err());
    }
}
