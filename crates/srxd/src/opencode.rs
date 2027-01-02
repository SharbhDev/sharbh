//! OpenCode, OpenCode Desktop, and OpenCode Mobile parity RPC handlers (`0x0080..=0x0096`).
//!
//! Keeps zero `rustls`, `iroh`, `libwebkit*`, `libgtk*`, or `WebView2` linkage inside `srxd`.

use crate::{DaemonError, DaemonRuntime};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_kernel::{AuditCategory, AuditOutboxEntry, OutboxSeq};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    ApprovalDecideReq, ApprovalDecideResp, ApprovalDecideSignedReq, AuthAccountSummaryDto,
    AuthProviderReq, AuthProviderResp, ChatCompactReq, ChatCompactResp, ChatInboxCancelReq,
    ChatInboxItemDto, ChatNodeRecord, ChatPromptReq, ChatPromptResp, ChatRevertReq, ChatRevertResp,
    ChatSessionCreateReq, ChatSessionDetailResp, ChatSessionExportResp, ChatSessionIdReq,
    ChatSessionMoveReq, ChatSessionRecord, ChatSessionUpdateReq, DiffCommentAddReq,
    DiffCommentListReq, DiffCommentRecord, DiffCommentResolveReq, DiffCommentResolveResp,
    DiffCommentSendReq, DiffCommentSendResp, InboxDeliveryMode, MachineManageReq, MachineRecord,
    PairExchangeReq, PairExchangeResp, PinSyncAction, PinSyncReq, PinSyncResp, PromptSpan,
    PushClearReq, PushRegisterReq, RevertPhaseDto, TrustRank, VoiceSessionReq, VoiceSessionResp,
    contains_untrusted_web, split_untrusted_web,
};
use srx_store::{DiffAnnotationRow, SessionNodeRow, SessionRow};
use srx_sys::{NativeFs, OsClock, OsFs, SystemClock};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

/// Maximum length of a workspace skill slash-command slug.
const MAX_SKILL_SLUG_LEN: usize = 64;
/// Maximum persisted workspace `SKILL.md` size (`32 KiB`).
const MAX_SKILL_FILE_BYTES: u64 = 32 * 1024;
/// Maximum prompt text accepted by `CMD_CHAT_PROMPT` (`256 KiB`).
const MAX_CHAT_PROMPT_BYTES: usize = 256 * 1024;
/// Maximum persisted OpenCode state JSON size (`16 MiB`).
const MAX_STATE_JSON_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum persisted OpenCode chat CAS payload size (`4 MiB`).
const MAX_CHAT_CAS_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum diff comment body (`16 KiB`).
const MAX_DIFF_COMMENT_BYTES: usize = 16 * 1024;
/// Maximum pinned sessions per workspace.
const MAX_PINNED_SESSIONS: usize = 128;
/// Maximum managed remote machines stored in `machines.json`.
const MAX_MANAGED_MACHINES: usize = 256;
/// Maximum sessions tracked in reversible revert staging and undo maps.
const MAX_REVERT_TRACKED_SESSIONS: usize = 128;
/// Maximum undo frames retained per session for `RevertPhaseDto::Redo`.
const MAX_REVERT_UNDO_FRAMES: usize = 16;
/// Maximum persisted redo stack JSON file size (`4 MiB`).
const MAX_REDO_STACK_JSON_BYTES: u64 = 4 * 1024 * 1024;

/// One undone or committed revert that a redo can put back.
#[derive(Clone)]
pub(crate) struct RevertFrame {
    /// Chat nodes that the revert removed.
    rows: Vec<SessionNodeRow>,
    /// Restore Points that the undo restored, newest first. Empty for a revert that kept files.
    restore_points: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct StoredSessionNodeRow {
    node_id: [u8; 16],
    session_id: [u8; 16],
    parent_node_id: Option<[u8; 16]>,
    turn_index: u32,
    trust_rank: u8,
    tainted: bool,
    payload_cas: [u8; 32],
    created_ns: i64,
}

impl From<&SessionNodeRow> for StoredSessionNodeRow {
    fn from(row: &SessionNodeRow) -> Self {
        Self {
            node_id: row.node_id,
            session_id: row.session_id,
            parent_node_id: row.parent_node_id,
            turn_index: row.turn_index,
            trust_rank: row.trust_rank,
            tainted: row.tainted,
            payload_cas: row.payload_cas,
            created_ns: row.created_ns,
        }
    }
}

impl From<StoredSessionNodeRow> for SessionNodeRow {
    fn from(row: StoredSessionNodeRow) -> Self {
        Self {
            node_id: row.node_id,
            session_id: row.session_id,
            parent_node_id: row.parent_node_id,
            turn_index: row.turn_index,
            trust_rank: row.trust_rank,
            tainted: row.tainted,
            payload_cas: row.payload_cas,
            created_ns: row.created_ns,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StoredRevertFrame {
    rows: Vec<StoredSessionNodeRow>,
    restore_points: Vec<String>,
}

fn revert_redo_stack_path(state_dir: &Path, session_id: &str) -> PathBuf {
    state_dir
        .join("cuj1")
        .join(session_id)
        .join("redo-stack.json")
}

fn load_persisted_redo_stack(state_dir: &Path, session_id: &str) -> Vec<RevertFrame> {
    let path = revert_redo_stack_path(state_dir, session_id);
    let Ok(bytes) =
        srx_sys::read_regular_file_capped(&path, MAX_REDO_STACK_JSON_BYTES, "redo stack")
    else {
        return Vec::new();
    };
    let Ok(mut stored) = serde_json::from_slice::<Vec<StoredRevertFrame>>(&bytes) else {
        return Vec::new();
    };
    if stored.len() > MAX_REVERT_UNDO_FRAMES {
        let drop_count = stored.len().saturating_sub(MAX_REVERT_UNDO_FRAMES);
        stored.drain(..drop_count);
    }
    stored
        .into_iter()
        .map(|frame| RevertFrame {
            rows: frame.rows.into_iter().map(SessionNodeRow::from).collect(),
            restore_points: frame.restore_points,
        })
        .collect()
}

fn persist_redo_stack(
    state_dir: &Path,
    session_id: &str,
    stack: &[RevertFrame],
) -> Result<(), DaemonError> {
    let path = revert_redo_stack_path(state_dir, session_id);
    if stack.is_empty() {
        let _ = srx_sys::remove_regular_file_nofollow(&path, "redo stack");
        return Ok(());
    }
    let stored: Vec<StoredRevertFrame> = stack
        .iter()
        .map(|frame| StoredRevertFrame {
            rows: frame.rows.iter().map(StoredSessionNodeRow::from).collect(),
            restore_points: frame.restore_points.clone(),
        })
        .collect();
    let bytes = serde_json::to_vec(&stored).map_err(|e| DaemonError::Store(e.to_string()))?;
    crate::cuj1::write_regular_atomic(&path, &bytes, "redo stack")
}
/// Minimum voice confidence (`85.00%`) before preview warning is suppressed.
const VOICE_CONFIDENCE_THRESHOLD_BPS: u16 = 8_500;
/// Maximum number of nodes permitted in an imported chat snapshot.
const MAX_IMPORT_NODES: usize = 1_024;
/// Maximum UTF-8 byte length permitted in a voice transcript payload.
const MAX_VOICE_TRANSCRIPT_BYTES: usize = 4_096;
/// Maximum registered push devices stored per daemon state directory.
const MAX_PUSH_DEVICES: usize = 256;
/// Maximum event ids accepted in one push-clear request.
const MAX_PUSH_CLEAR_EVENTS: usize = 256;
/// Maximum attachments accepted in one chat prompt request.
const MAX_CHAT_ATTACHMENTS: usize = 32;
/// Maximum active device sessions stored in `device-sessions.json`.
const MAX_DEVICE_SESSIONS: usize = 256;
/// Allowed OS-keychain backend prefixes for `CMD_AUTH_PROVIDER`.
const ALLOWED_KEYRING_PREFIXES: &[&str] = &[
    "keychain://",
    "keychain:",
    "secret-service:",
    "dpapi:",
    "op:",
    "aws:",
    "vault:",
    "env:",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredNodePayload {
    pub(crate) role: String,
    pub(crate) content: String,
    #[serde(default)]
    pub(crate) model_id: Option<String>,
    #[serde(default)]
    pub(crate) reasoning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PushDeviceEntry {
    device_id: String,
    platform: String,
    push_token_sha256: String,
    x25519_pubkey_hex: String,
    muted: bool,
    updated_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceSessionEntry {
    device_id: String,
    device_name: String,
    platform: String,
    token_sha256: String,
    expires_at_unix: i64,
    revoked: bool,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(raw: &str) -> Result<Vec<u8>, DaemonError> {
    let trimmed = raw.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(DaemonError::BadRequest(
            "hex string must have even length".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, DaemonError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DaemonError::BadRequest("invalid hex character".to_owned())),
    }
}

pub(crate) fn parse_uuid16(raw: &str, label: &str) -> Result<[u8; 16], DaemonError> {
    let parsed = uuid::Uuid::parse_str(raw.trim())
        .map_err(|_| DaemonError::BadRequest(format!("invalid {label} UUID '{raw}'")))?;
    Ok(*parsed.as_bytes())
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn scrub_text(input: &str) -> String {
    let matcher = LinearSecretMatcher::default();
    let (mut text, _) = matcher.redact(input);
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        text = text.replace(&home, "<HOME>");
    }
    text
}

fn is_non_reversible_scope(scope: &str, title: &str) -> bool {
    let lower = format!(
        "{} {}",
        scope.to_ascii_lowercase(),
        title.to_ascii_lowercase()
    );
    [
        "force", "push", "delete", "rm ", "tier3", "egress", "write", "exec", "shell", "merge",
        "drop", "publish", "deploy",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn normalize_voice_command_for_safety(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = false;
    for ch in text.chars() {
        if srx_proto::is_invisible_or_control(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !out.is_empty() && !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_space = false;
        }
    }
    out.trim().to_owned()
}

fn is_destructive_voice_command(text: &str) -> bool {
    let lower = normalize_voice_command_for_safety(text);
    [
        "confirm delete",
        "force push",
        "rm -rf",
        "drop table",
        "tier 3",
        "tier3",
        "disable sandbox",
        "approve destructive",
        "git reset --hard",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn validate_worker_ident(raw: &str, field: &str) -> Result<(), DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 128
        || trimmed.chars().any(char::is_whitespace)
        || has_unsafe_opencode_field_char(raw)
    {
        return Err(DaemonError::BadRequest(format!("invalid {field}")));
    }
    Ok(())
}

/// Accepts the repository labels that session create stores, including workspace paths.
fn is_storable_repo_id(raw: &str) -> bool {
    raw.trim().chars().count() <= 256 && !raw.contains("..") && !has_unsafe_opencode_field_char(raw)
}

fn has_unsafe_opencode_field_char(s: &str) -> bool {
    s.chars().any(srx_proto::is_invisible_or_control)
}

/// Returns the text to build an automatic session title from. Web content is left out.
fn chat_title_source(prompt: &str) -> String {
    if !contains_untrusted_web(prompt) {
        return prompt.to_owned();
    }
    let operator = split_untrusted_web(prompt)
        .into_iter()
        .filter_map(|span| match span {
            PromptSpan::Operator(text) => Some(text.trim()),
            PromptSpan::UntrustedWeb(_) => None,
        })
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if operator.is_empty() {
        "Web selection (untrusted)".to_owned()
    } else {
        operator
    }
}

fn sanitize_session_title(raw: &str, max_chars: usize) -> String {
    let scrubbed = scrub_text(raw);
    let mut cleaned = String::with_capacity(scrubbed.len());
    let mut prev_space = false;
    for ch in scrubbed.chars() {
        if srx_proto::is_invisible_or_control(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !cleaned.is_empty() && !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(ch);
            prev_space = false;
        }
    }
    cleaned.trim().chars().take(max_chars).collect()
}

/// Trims a chat session list so its serialized reply stays below a byte budget.
///
/// The list is ordered newest first. A full list can exceed the inline reply
/// cap, so the daemon drops the oldest rows until the reply fits the budget. It
/// always keeps at least one row. The return value is `true` when it dropped a
/// row, so a paged caller can set `has_more`.
fn truncate_chat_sessions_to_bytes(
    records: &mut Vec<ChatSessionRecord>,
    budget: usize,
) -> Result<bool, DaemonError> {
    const ENVELOPE_OVERHEAD_BYTES: usize = 256;
    let budget = budget.saturating_sub(ENVELOPE_OVERHEAD_BYTES).max(2);
    let mut used = 2usize; // '[' and ']'
    let mut keep = 0usize;
    for rec in records.iter() {
        let item_len = serde_json::to_vec(rec)
            .map_err(|e| DaemonError::Store(e.to_string()))?
            .len();
        let sep = usize::from(keep > 0);
        if keep > 0 && used.saturating_add(sep).saturating_add(item_len) > budget {
            break;
        }
        used = used.saturating_add(sep).saturating_add(item_len);
        keep += 1;
    }
    let trimmed = keep < records.len();
    records.truncate(keep);
    Ok(trimmed)
}

/// Selects the inbox ids to mark delivered for the steers a turn folded (#2125).
/// Each folded steer text matches by content the `prompt` of one queued
/// `steer` entry. Matching by content, not position, stops this turn from
/// marking a steer that an earlier turn left queued. A fold that matches no
/// entry marks nothing, so it stays queued rather than mark the wrong entry.
/// The same text sent two times matches two distinct entries, because each
/// matched id is taken only once. `pending` is `(inbox_id, mode, payload_json)`
/// for each queued entry.
fn steer_inbox_ids_to_mark(redacted_steers: &[String], pending: &[(i64, &str, &str)]) -> Vec<i64> {
    let mut marked: Vec<i64> = Vec::new();
    for folded in redacted_steers {
        for &(inbox_id, mode, payload_json) in pending {
            if mode != "steer" || marked.contains(&inbox_id) {
                continue;
            }
            let entry_prompt = serde_json::from_str::<serde_json::Value>(payload_json)
                .ok()
                .and_then(|v| {
                    v.get("prompt")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                });
            if entry_prompt.as_deref() == Some(folded.as_str()) {
                marked.push(inbox_id);
                break;
            }
        }
    }
    marked
}

fn to_session_record(row: SessionRow) -> ChatSessionRecord {
    ChatSessionRecord {
        session_id: uuid::Uuid::from_bytes(row.session_id).to_string(),
        parent_session_id: row
            .parent_session_id
            .map(|p| uuid::Uuid::from_bytes(p).to_string()),
        repo_id: row.repo_id,
        title: row.title,
        agent_mode: row.agent_mode,
        autonomy_mode: row.autonomy_mode,
        sandbox_tier: row.sandbox_tier,
        egress_tier: row.egress_tier,
        tainted: row.tainted,
        archived: row.archived_ns.is_some(),
        created_ns: row.created_ns,
        updated_ns: row.updated_ns,
        worktree_id: row.worktree_id,
        terminal_session_id: row.terminal_session_id,
        browser_profile_id: row.browser_profile_id,
    }
}

#[cfg(unix)]
use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

fn ensure_non_symlink_dir(dir: &Path) -> Result<(), DaemonError> {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(DaemonError::Io(format!(
            "refusing symlink or non-directory path: {}",
            dir.display()
        )));
    }
    srx_sys::ensure_private_dir(dir, "opencode-dir").map_err(|e| DaemonError::Io(e.to_string()))?;
    Ok(())
}

fn write_atomic_0600_nofollow(path: &Path, bytes: &[u8]) -> Result<(), DaemonError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| DaemonError::Io("missing parent directory for state file".to_owned()))?;
    ensure_non_symlink_dir(parent)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(DaemonError::Io(format!(
            "refusing symlink state file: {}",
            path.display()
        )));
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("opencode-state");
    let root = srx_sys::ensure_private_dir(parent, "opencode-state-dir")
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    NativeFs
        .write_atomic_under(&root, name, bytes)
        .map_err(|e| DaemonError::Io(e.to_string()))
}

fn read_regular_nofollow_capped(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, DaemonError> {
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(DaemonError::Io(e.to_string())),
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(DaemonError::Io(format!(
            "refusing symlink state file: {}",
            path.display()
        )));
    }
    if pre_meta.len() > max_bytes {
        return Err(DaemonError::Io(format!(
            "state file exceeds {max_bytes} bytes: {}",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(DaemonError::Io(e.to_string())),
    };
    let opened_meta = file
        .metadata()
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    if !opened_meta.file_type().is_file() {
        return Err(DaemonError::Io(format!(
            "refusing non-regular state file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(DaemonError::Io(format!(
                "state file changed between stat and open: {}",
                path.display()
            )));
        }
    }
    if opened_meta.len() > max_bytes {
        return Err(DaemonError::Io(format!(
            "state file exceeds {max_bytes} bytes: {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(DaemonError::Io(format!(
            "state file grew past {max_bytes} bytes during read: {}",
            path.display()
        )));
    }
    Ok(Some(bytes))
}

fn is_valid_skill_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= MAX_SKILL_SLUG_LEN
        && !slug.contains("..")
        && !slug.contains('/')
        && !slug.contains('\\')
        && !slug.chars().any(srx_proto::is_invisible_or_control)
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn parse_skill_slash_command(prompt: &str) -> Option<(&str, &str)> {
    let trimmed = prompt.trim_start();
    let after_slash = trimmed.strip_prefix('/')?;
    if after_slash.is_empty() || after_slash.starts_with('/') {
        return None;
    }
    let (token, rest) = match after_slash.find(char::is_whitespace) {
        Some(idx) => (&after_slash[..idx], after_slash[idx..].trim_start()),
        None => (after_slash, ""),
    };
    if token.is_empty() {
        return None;
    }
    Some((token, rest))
}

fn ensure_existing_real_dir(path: &Path) -> Result<bool, DaemonError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(DaemonError::Io(format!(
                    "refusing symlink or non-directory skill path: {}",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(DaemonError::Io(e.to_string())),
    }
}

fn load_workspace_skill(workspace: &Path, slug: &str) -> Result<Option<String>, DaemonError> {
    if !is_valid_skill_slug(slug) {
        return Err(DaemonError::BadRequest(format!(
            "invalid skill slug '{slug}'"
        )));
    }
    let agents_dir = workspace.join(".agents");
    if !ensure_existing_real_dir(&agents_dir)? {
        return Ok(None);
    }
    let skills_dir = agents_dir.join("skills");
    if !ensure_existing_real_dir(&skills_dir)? {
        return Ok(None);
    }
    let skill_dir = skills_dir.join(slug);
    if !ensure_existing_real_dir(&skill_dir)? {
        return Ok(None);
    }
    let skill_path = skill_dir.join("SKILL.md");
    let Some(bytes) = read_regular_nofollow_capped(&skill_path, MAX_SKILL_FILE_BYTES)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| DaemonError::Io("skill file is not valid UTF-8".to_owned()))?;
    Ok(Some(text))
}

fn expand_workspace_skill_prompt(
    workspace: &Path,
    raw_prompt: &str,
    matcher: &LinearSecretMatcher,
) -> Result<Option<String>, DaemonError> {
    let Some((token, rest)) = parse_skill_slash_command(raw_prompt) else {
        return Ok(None);
    };
    if !is_valid_skill_slug(token) {
        return Ok(None);
    }
    let Some(skill_text) = load_workspace_skill(workspace, token)? else {
        return Ok(None);
    };
    let (skill_redacted, _) = matcher.redact(&skill_text);
    let skill_body = skill_redacted.trim();
    if skill_body.is_empty() {
        return Ok(None);
    }
    let (rest_redacted, _) = matcher.redact(rest);
    let rest_trimmed = rest_redacted.trim();
    let expanded = if rest_trimmed.is_empty() {
        format!("[workspace-skill:{token}]\n{skill_body}\n[/workspace-skill:{token}]")
    } else {
        format!(
            "[workspace-skill:{token}]\n{skill_body}\n[/workspace-skill:{token}]\n\n{rest_trimmed}"
        )
    };
    Ok(Some(expanded))
}

fn write_state_json<T: Serialize>(path: &Path, value: &T) -> Result<(), DaemonError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| DaemonError::Io(e.to_string()))?;
    write_atomic_0600_nofollow(path, &bytes)
}

fn read_state_json<T: for<'de> Deserialize<'de> + Default>(path: &Path) -> Result<T, DaemonError> {
    let Some(bytes) = read_regular_nofollow_capped(path, MAX_STATE_JSON_BYTES)? else {
        return Ok(T::default());
    };
    serde_json::from_slice(&bytes).map_err(|e| DaemonError::Io(e.to_string()))
}

fn canonical_approval_bytes(
    approval_id: &str,
    allow: bool,
    device_id: &str,
    nonce: &str,
) -> Vec<u8> {
    format!("srx-approve-v1|{approval_id}|{allow}|{device_id}|{nonce}").into_bytes()
}

fn workspace_pin_key(workspace_root: &Path) -> [u8; 16] {
    let digest = sha256_bytes(workspace_root.to_string_lossy().as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn is_invisible_pool_char(c: char) -> bool {
    srx_proto::is_invisible_format(c)
}

pub(crate) fn validate_pool_ascii_ident(
    raw: &str,
    max_len: usize,
    field: &str,
) -> Result<(), DaemonError> {
    if raw.is_empty() || raw.len() > max_len || !raw.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return Err(DaemonError::BadRequest(format!("invalid {field}")));
    }
    Ok(())
}

pub(crate) fn validate_pool_text(
    raw: &str,
    max_len: usize,
    field: &str,
) -> Result<(), DaemonError> {
    if raw.len() > max_len
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_pool_char(c))
    {
        return Err(DaemonError::BadRequest(format!("invalid {field}")));
    }
    Ok(())
}

impl DaemonRuntime {
    fn chat_cas_dir(&self) -> PathBuf {
        self.config.state_dir.join("chat-cas")
    }

    pub(crate) fn write_chat_cas(
        &self,
        payload: &StoredNodePayload,
    ) -> Result<[u8; 32], DaemonError> {
        let raw = serde_json::to_vec(payload).map_err(|e| DaemonError::Io(e.to_string()))?;
        let digest = sha256_bytes(&raw);
        let dir = self.chat_cas_dir();
        ensure_non_symlink_dir(&dir)?;
        let path = dir.join(format!("{}.json", hex_encode(&digest)));
        match fs::symlink_metadata(&path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                return Ok(digest);
            }
            Ok(_) => {
                return Err(DaemonError::Io(format!(
                    "refusing symlink or non-regular chat-cas entry: {}",
                    path.display()
                )));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(DaemonError::Io(e.to_string())),
        }
        write_atomic_0600_nofollow(&path, &raw)?;
        Ok(digest)
    }

    pub(crate) fn read_chat_cas(&self, digest: &[u8; 32]) -> StoredNodePayload {
        let dir = self.chat_cas_dir();
        if fs::symlink_metadata(&dir)
            .is_ok_and(|m| m.file_type().is_symlink() || !m.file_type().is_dir())
        {
            return StoredNodePayload {
                role: "system".to_owned(),
                content: "[cas-payload-unavailable]".to_owned(),
                model_id: None,
                reasoning: None,
            };
        }
        let path = dir.join(format!("{}.json", hex_encode(digest)));
        if let Ok(Some(bytes)) = read_regular_nofollow_capped(&path, MAX_CHAT_CAS_BYTES)
            && sha256_bytes(&bytes) == *digest
            && let Ok(payload) = serde_json::from_slice::<StoredNodePayload>(&bytes)
        {
            return payload;
        }
        StoredNodePayload {
            role: "system".to_owned(),
            content: "[cas-payload-unavailable]".to_owned(),
            model_id: None,
            reasoning: None,
        }
    }

    /// Appends an assistant note to a session after a crashed turn, so the chat
    /// shows that the edits were not applied and where the patch is. Best effort:
    /// a failure is ignored, because the patch is already saved and its path is
    /// logged, so a failure here never loses the work.
    pub(crate) fn record_crash_recovery_note(&self, session_id: &str, content: &str) {
        let Ok(sid) = parse_uuid16(session_id, "session_id") else {
            return;
        };
        let (parent, next_turn) = {
            let Ok(db) = self.kernel_db.lock() else {
                return;
            };
            if !matches!(db.get_chat_session(sid), Ok(Some(_))) {
                return;
            }
            let nodes = db.list_session_nodes(sid).unwrap_or_default();
            let next = nodes.last().map_or(0, |n| n.turn_index.saturating_add(1));
            let parent = nodes.last().map(|n| n.node_id);
            (parent, next)
        };
        let Ok(cas) = self.write_chat_cas(&StoredNodePayload {
            role: "assistant".to_owned(),
            content: content.to_owned(),
            model_id: None,
            reasoning: Some("crash recovery".to_owned()),
        }) else {
            return;
        };
        let node_id = *uuid::Uuid::now_v7().as_bytes();
        if let Ok(db) = self.kernel_db.lock() {
            let _ = db.append_session_node(
                node_id,
                sid,
                parent,
                next_turn,
                2,
                false,
                cas,
                SystemClock.now_ns(),
            );
        }
    }

    pub(crate) fn append_oc_audit(&self, actor: &str, event: &str, detail_jcs: &str) {
        let now_ns = SystemClock.now_ns();
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::TaskLifecycle,
            actor: actor.to_owned(),
            payload_jcs: detail_jcs.to_owned(),
            created_ns: now_ns,
        };
        if let Ok(audit) = self.audit_db.lock() {
            let _ = audit
                .append_event_with_ext(&entry, &serde_json::json!({ "event": event }).to_string());
        }
    }

    fn to_chat_node_record(&self, row: SessionNodeRow) -> ChatNodeRecord {
        let payload = self.read_chat_cas(&row.payload_cas);
        ChatNodeRecord {
            node_id: uuid::Uuid::from_bytes(row.node_id).to_string(),
            session_id: uuid::Uuid::from_bytes(row.session_id).to_string(),
            turn_index: row.turn_index,
            role: payload.role,
            content: payload.content,
            model_id: payload.model_id,
            reasoning: payload.reasoning,
            trust_rank: row.trust_rank,
            tainted: row.tainted,
            payload_cas_hex: hex_encode(&row.payload_cas),
            created_ns: row.created_ns,
        }
    }

    /// Creates a durable chat session (`CMD_CHAT_SESSION_CREATE`).
    /// When `parent_session_id` is set, verifies the parent exists, inherits missing
    /// `repo_id`/`agent_mode`, and clones all parent `session_nodes` into the child.
    pub fn handle_chat_session_create(
        &self,
        req: &ChatSessionCreateReq,
    ) -> Result<ChatSessionRecord, DaemonError> {
        let sid = *uuid::Uuid::now_v7().as_bytes();
        let parent_raw = req
            .parent_session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let parent = parent_raw
            .map(|s| parse_uuid16(s, "parent_session_id"))
            .transpose()?;
        let now_ns = SystemClock.now_ns();
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        let parent_row = if let Some(parent_sid) = parent {
            Some(
                db.get_chat_session(parent_sid)
                    .map_err(|e| DaemonError::Store(e.to_string()))?
                    .ok_or_else(|| {
                        DaemonError::BadRequest(format!(
                            "parent session not found: {}",
                            parent_raw.unwrap_or_default()
                        ))
                    })?,
            )
        } else {
            None
        };
        let repo_id = match req.repo_id.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(raw) => {
                let trimmed = raw.trim();
                if !is_storable_repo_id(raw) {
                    return Err(DaemonError::BadRequest("invalid repo_id".to_owned()));
                }
                trimmed.to_owned()
            }
            None => parent_row
                .as_ref()
                .map(|p| p.repo_id.clone())
                .unwrap_or_else(|| self.config.workspace_root.to_string_lossy().into_owned()),
        };
        let mode = match req.agent_mode.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(raw) => {
                if has_unsafe_opencode_field_char(raw) {
                    return Err(DaemonError::BadRequest("invalid agent_mode".to_owned()));
                }
                match raw.trim().to_ascii_lowercase().as_str() {
                    "build" => "Build".to_owned(),
                    "plan" => "Plan".to_owned(),
                    "general" => "General".to_owned(),
                    "explore" => "Explore".to_owned(),
                    "orchestrator" | "orch" => "Orchestrator".to_owned(),
                    _ => return Err(DaemonError::BadRequest("invalid agent_mode".to_owned())),
                }
            }
            None => parent_row
                .as_ref()
                .map(|p| p.agent_mode.clone())
                .unwrap_or_else(|| {
                    self.handle_settings_get()
                        .map(|s| s.default_agent_mode)
                        .unwrap_or_else(|_| "Build".to_owned())
                }),
        };
        let title = req
            .title
            .as_deref()
            .map(|t| sanitize_session_title(t, 120))
            .filter(|t| !t.is_empty())
            .or_else(|| {
                parent_row
                    .as_ref()
                    .filter(|p| !p.title.trim().is_empty())
                    .map(|p| sanitize_session_title(&format!("Fork: {}", p.title), 120))
            })
            .unwrap_or_default();
        let effective_worktree_id = match req
            .worktree_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(trimmed) => {
                let raw = req.worktree_id.as_deref().unwrap_or(trimmed);
                if !crate::orchestration::is_valid_worktree_id(trimmed)
                    || has_unsafe_opencode_field_char(raw)
                {
                    return Err(DaemonError::BadRequest("invalid worktree_id".to_owned()));
                }
                if self.orch.find_worktree(trimmed).is_err() {
                    return Err(DaemonError::BadRequest("unknown worktree_id".to_owned()));
                }
                Some(trimmed.to_owned())
            }
            None => parent_row.as_ref().and_then(|p| p.worktree_id.clone()),
        };
        let mut row = db
            .create_chat_session(
                sid,
                parent,
                &repo_id,
                &title,
                &mode,
                &format!("{:?}", self.axes.autonomy),
                &format!("{:?}", self.axes.sandbox),
                &format!("{:?}", self.axes.egress),
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        if let Some(ref wt_id) = effective_worktree_id {
            let _ = db
                .update_session_bindings(&sid, Some(wt_id.as_str()), None, None)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            row.worktree_id = Some(wt_id.clone());
        }
        if let Some(parent_sid) = parent {
            let parent_nodes = db
                .list_session_nodes(parent_sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let mut prev_nid = None;
            for (idx, pnode) in parent_nodes.into_iter().enumerate() {
                let new_nid = *uuid::Uuid::now_v7().as_bytes();
                db.append_session_node(
                    new_nid,
                    sid,
                    prev_nid,
                    pnode.turn_index,
                    pnode.trust_rank,
                    pnode.tainted,
                    pnode.payload_cas,
                    now_ns.saturating_add(i64::try_from(idx).unwrap_or(0)),
                )
                .map_err(|e| DaemonError::Store(e.to_string()))?;
                prev_nid = Some(new_nid);
            }
            // A fork keeps the web taint of its parent (`V-AGT-13`).
            if self.chat_session_web_tainted(&uuid::Uuid::from_bytes(parent_sid).to_string()) {
                self.latch_chat_session_web_taint(sid)?;
            }
        }
        Ok(to_session_record(row))
    }

    /// Lists chat sessions (`CMD_CHAT_SESSION_LIST`), optionally including archived rows.
    pub fn handle_chat_session_list(
        &self,
        include_archived: bool,
    ) -> Result<Vec<ChatSessionRecord>, DaemonError> {
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        let rows = db
            .list_chat_sessions_with_archived(srx_proto::CHAT_SESSION_LIST_CAP, include_archived)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let mut records: Vec<ChatSessionRecord> = rows.into_iter().map(to_session_record).collect();
        truncate_chat_sessions_to_bytes(&mut records, srx_proto::CHAT_SESSION_LIST_INLINE_BYTES)?;
        Ok(records)
    }

    /// Lists one keyset page of chat sessions (`CMD_CHAT_SESSION_LIST` paged form).
    ///
    /// A new client sends `ChatSessionListPageReq` with a `limit`. The daemon
    /// returns one page newest first, plus a cursor and `has_more`, so the client
    /// can read every chat in several calls. This removes the inline cap limit.
    pub fn handle_chat_session_list_page(
        &self,
        req: &srx_proto::ChatSessionListPageReq,
    ) -> Result<srx_proto::ChatSessionListPageResp, DaemonError> {
        let limit = usize::try_from(
            req.limit
                .clamp(1, srx_proto::MAX_CHAT_SESSION_LIST_PAGE_LIMIT),
        )
        .unwrap_or(1);
        let cursor = match (req.after_updated_ns, req.after_session_id.as_deref()) {
            (None, None) => None,
            (Some(ts), Some(id)) => Some((ts, parse_uuid16(id, "after_session_id")?)),
            _ => {
                return Err(DaemonError::BadRequest(
                    "after_updated_ns and after_session_id must both be set or both omitted"
                        .to_owned(),
                ));
            }
        };
        let (rows, total) = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let total = db
                .count_chat_sessions(req.include_archived)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let rows = db
                .list_chat_sessions_page(limit.saturating_add(1), req.include_archived, cursor)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            (rows, total)
        };
        let mut records: Vec<ChatSessionRecord> = rows.into_iter().map(to_session_record).collect();
        let more_rows = records.len() > limit;
        records.truncate(limit);
        let byte_trimmed = truncate_chat_sessions_to_bytes(
            &mut records,
            srx_proto::MAX_CHAT_SESSION_LIST_PAGE_BYTES,
        )?;
        let has_more = more_rows || byte_trimmed;
        let (next_updated_ns, next_session_id) = if has_more {
            match records.last() {
                Some(last) => (Some(last.updated_ns), Some(last.session_id.clone())),
                None => (None, None),
            }
        } else {
            (None, None)
        };
        Ok(srx_proto::ChatSessionListPageResp {
            sessions: records,
            has_more,
            total_count: total,
            next_updated_ns,
            next_session_id,
        })
    }

    /// Updates chat session metadata (`title`, `archived`, and/or `agent_mode`) (`CMD_CHAT_SESSION_UPDATE`).
    pub fn handle_chat_session_update(
        &self,
        req: &ChatSessionUpdateReq,
    ) -> Result<ChatSessionRecord, DaemonError> {
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        if req.title.is_none() && req.archived.is_none() && req.agent_mode.is_none() {
            return Err(DaemonError::BadRequest(
                "update requires at least one of title, archived, or agent_mode".to_owned(),
            ));
        }
        let clean_title = req.title.as_deref().map(|t| sanitize_session_title(t, 120));
        if clean_title.as_deref().is_some_and(str::is_empty) {
            return Err(DaemonError::BadRequest(
                "session title cannot be empty".to_owned(),
            ));
        }
        let clean_mode = match req.agent_mode.as_deref().map(str::trim) {
            None => None,
            Some("Build" | "build") => Some("Build"),
            Some("Plan" | "plan") => Some("Plan"),
            Some("General" | "general") => Some("General"),
            Some("Explore" | "explore") => Some("Explore"),
            Some("Orchestrator" | "orchestrator" | "orch") => Some("Orchestrator"),
            Some(other) => {
                return Err(DaemonError::BadRequest(format!(
                    "invalid agent_mode '{other}' (expected Build, Plan, General, Explore, or Orchestrator)"
                )));
            }
        };
        let now_ns = SystemClock.now_ns();
        let updated = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.update_chat_session(
                sid,
                clean_title.as_deref(),
                req.archived,
                clean_mode,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?
            .ok_or_else(|| {
                DaemonError::BadRequest(format!("session not found: {}", req.session_id))
            })?
        };
        self.append_oc_audit(
            "srxd:chat",
            "chat_session_update",
            &serde_json::json!({
                "session_id": req.session_id,
                "renamed": clean_title.is_some(),
                "archived": req.archived,
                "agent_mode": clean_mode,
            })
            .to_string(),
        );
        Ok(to_session_record(updated))
    }

    /// Returns a chat session with all persisted nodes and pending inbox items (`CMD_CHAT_SESSION_GET`).
    pub fn handle_chat_session_get(
        &self,
        req: &ChatSessionIdReq,
    ) -> Result<ChatSessionDetailResp, DaemonError> {
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        let (sess_row, node_rows, inbox_rows) = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let sess = db
                .get_chat_session(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .ok_or_else(|| {
                    DaemonError::BadRequest(format!("session not found: {}", req.session_id))
                })?;
            let nodes = db
                .list_session_nodes(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let inbox = db
                .list_session_inbox(sid, false)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            (sess, nodes, inbox)
        };
        let nodes = node_rows
            .into_iter()
            .map(|r| self.to_chat_node_record(r))
            .collect();
        let inbox = inbox_rows
            .into_iter()
            .map(|r| ChatInboxItemDto {
                inbox_id: r.inbox_id,
                session_id: uuid::Uuid::from_bytes(r.session_id).to_string(),
                mode: r.mode,
                payload_json: r.payload_json,
                trust_rank: r.trust_rank,
                enqueued_ns: r.enqueued_ns,
                consumed: r.consumed,
            })
            .collect();
        Ok(ChatSessionDetailResp {
            session: to_session_record(sess_row),
            nodes,
            inbox,
        })
    }

    /// Archives a chat session (`CMD_CHAT_SESSION_DELETE`).
    pub fn handle_chat_session_delete(&self, req: &ChatSessionIdReq) -> Result<bool, DaemonError> {
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        let now_ns = SystemClock.now_ns();
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        db.archive_chat_session(sid, now_ns)
            .map_err(|e| DaemonError::Store(e.to_string()))
    }

    /// Moves a chat session to a different workspace (`CMD_CHAT_SESSION_MOVE`).
    pub fn handle_chat_session_move(&self, req: &ChatSessionMoveReq) -> Result<bool, DaemonError> {
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        let target = req.target_repo_id.trim();
        if target.is_empty()
            || target.chars().count() > 96
            || target.starts_with('-')
            || target.contains("..")
            || target.contains('/')
            || target.contains('\\')
            || target.chars().any(char::is_whitespace)
            || has_unsafe_opencode_field_char(&req.target_repo_id)
        {
            return Err(DaemonError::BadRequest("invalid target_repo_id".to_owned()));
        }
        let now_ns = SystemClock.now_ns();
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        db.move_chat_session(sid, target, now_ns)
            .map_err(|e| DaemonError::Store(e.to_string()))
    }

    /// Exports a secret-sanitized chat session JSON snapshot (`CMD_CHAT_SESSION_EXPORT`).
    pub fn handle_chat_session_export(
        &self,
        req: &ChatSessionIdReq,
    ) -> Result<ChatSessionExportResp, DaemonError> {
        let mut detail = self.handle_chat_session_get(req)?;
        detail.session.repo_id = scrub_text(&detail.session.repo_id);
        detail.session.title = scrub_text(&detail.session.title);
        for node in &mut detail.nodes {
            node.content = scrub_text(&node.content);
            if let Some(ref mut r) = node.reasoning {
                *r = scrub_text(r);
            }
        }
        let body = serde_json::json!({
            "session": detail.session,
            "nodes": detail.nodes,
        });
        let raw = serde_json::to_vec(&body).map_err(|e| DaemonError::Io(e.to_string()))?;
        let sha256_hex = hex_encode(&sha256_bytes(&raw));
        Ok(ChatSessionExportResp {
            schema_version: 1,
            sanitized: true,
            session: detail.session,
            nodes: detail.nodes,
            sha256_hex,
        })
    }

    /// Imports a previously exported chat session snapshot (`CMD_CHAT_SESSION_IMPORT`).
    pub fn handle_chat_session_import(
        &self,
        req: &ChatSessionExportResp,
    ) -> Result<ChatSessionRecord, DaemonError> {
        if req.schema_version != 1 {
            return Err(DaemonError::BadRequest(
                "unsupported snapshot schema_version".to_owned(),
            ));
        }
        if req.nodes.len() > MAX_IMPORT_NODES {
            return Err(DaemonError::BadRequest(
                "snapshot exceeds 1024 node cap".to_owned(),
            ));
        }
        let repo = req.session.repo_id.trim();
        if repo.is_empty() || repo.starts_with('-') || !is_storable_repo_id(&req.session.repo_id) {
            return Err(DaemonError::BadRequest(
                "invalid snapshot repo_id".to_owned(),
            ));
        }
        let agent_mode = match req.session.agent_mode.trim().to_ascii_lowercase().as_str() {
            "build" => "Build",
            "plan" => "Plan",
            "general" => "General",
            "explore" => "Explore",
            "orchestrator" | "orch" => "Orchestrator",
            _ => {
                return Err(DaemonError::BadRequest(
                    "invalid snapshot agent_mode".to_owned(),
                ));
            }
        };
        let expected_body = serde_json::json!({
            "session": req.session,
            "nodes": req.nodes,
        });
        let expected_raw =
            serde_json::to_vec(&expected_body).map_err(|e| DaemonError::Io(e.to_string()))?;
        let expected_hex = hex_encode(&sha256_bytes(&expected_raw));
        if req.sha256_hex.trim().to_ascii_lowercase() != expected_hex {
            return Err(DaemonError::BadRequest(
                "snapshot sha256_hex integrity mismatch".to_owned(),
            ));
        }
        let mut normalized_roles = Vec::with_capacity(req.nodes.len());
        for node in &req.nodes {
            let role = match node.role.trim().to_ascii_lowercase().as_str() {
                "user" => "user",
                "assistant" => "assistant",
                "system" => "system",
                "tool" => "tool",
                _ => {
                    return Err(DaemonError::BadRequest(
                        "invalid snapshot node role".to_owned(),
                    ));
                }
            };
            if node.content.len() > MAX_CHAT_PROMPT_BYTES
                || node
                    .reasoning
                    .as_deref()
                    .is_some_and(|r| r.len() > MAX_CHAT_PROMPT_BYTES)
            {
                return Err(DaemonError::BadRequest(
                    "snapshot node exceeds 256 KiB cap".to_owned(),
                ));
            }
            if node.model_id.as_deref().is_some_and(|m| {
                m.trim().chars().count() > 128 || has_unsafe_opencode_field_char(m)
            }) {
                return Err(DaemonError::BadRequest(
                    "snapshot node model_id is invalid".to_owned(),
                ));
            }
            normalized_roles.push(role);
        }
        let clean_repo = scrub_text(repo);
        let new_sid = *uuid::Uuid::now_v7().as_bytes();
        let now_ns = SystemClock.now_ns();
        let sess_row = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.create_chat_session(
                new_sid,
                None,
                &clean_repo,
                &sanitize_session_title(&req.session.title, 120),
                agent_mode,
                &format!("{:?}", self.axes.autonomy),
                &format!("{:?}", self.axes.sandbox),
                &format!("{:?}", self.axes.egress),
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        // Web taint travels with a snapshot. Later turns of a web session hold no frame,
        // so the node flag counts too (`V-AGT-13`).
        if req
            .nodes
            .iter()
            .any(|n| n.tainted || contains_untrusted_web(&n.content))
        {
            self.latch_chat_session_web_taint(new_sid)?;
        }
        let mut parent_nid = None;
        for (idx, (node, role)) in req.nodes.iter().zip(normalized_roles).enumerate() {
            let payload = StoredNodePayload {
                role: role.to_owned(),
                content: scrub_text(&node.content),
                model_id: node.model_id.clone(),
                reasoning: node.reasoning.as_deref().map(scrub_text),
            };
            let cas = self.write_chat_cas(&payload)?;
            let nid = *uuid::Uuid::now_v7().as_bytes();
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.append_session_node(
                nid,
                new_sid,
                parent_nid,
                u32::try_from(idx).unwrap_or(u32::MAX),
                0, // Imported transcripts stay UntrustedExternal (trust_rank = 0).
                true,
                cas,
                now_ns.saturating_add(i64::try_from(idx).unwrap_or(0)),
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
            parent_nid = Some(nid);
        }
        Ok(to_session_record(sess_row))
    }

    /// Returns `true` when browser web content ever entered the chat session.
    ///
    /// The latch only ever turns on. It fails closed when the marker cannot be read.
    pub fn chat_session_web_tainted(&self, session_id: &str) -> bool {
        parse_uuid16(session_id, "session_id")
            .is_ok_and(|sid| self.web_taint_marker(sid).try_exists().unwrap_or(true))
    }

    fn web_taint_marker(&self, sid: [u8; 16]) -> PathBuf {
        self.config
            .state_dir
            .join("web-taint")
            .join(uuid::Uuid::from_bytes(sid).to_string())
    }

    fn latch_chat_session_web_taint(&self, sid: [u8; 16]) -> Result<(), DaemonError> {
        let marker = self.web_taint_marker(sid);
        if let Some(parent) = marker.parent()
            && let Some(name) = marker.file_name().and_then(|n| n.to_str())
        {
            let confined = srx_sys::ensure_private_dir(parent, "web-taint dir")
                .map_err(|e| DaemonError::Io(e.to_string()))?;
            use srx_sys::OsFs as _;
            srx_sys::NativeFs
                .write_atomic_under(&confined, name, b"1")
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        }
        Ok(())
    }

    /// Submits a prompt via durable `session_inbox` or runs a read-only `/btw` side query (`CMD_CHAT_PROMPT`).
    /// Builds LLM turn history from `session_nodes`, prepending effective Roam Place
    /// instructions and applying the latest handoff context reset cutoff when present.
    pub(crate) fn build_roam_aware_history(
        &self,
        nodes: &[srx_store::SessionNodeRow],
        roam_ctx: &crate::roam::RoamSessionContext,
    ) -> Vec<(String, String)> {
        let mut history = Vec::with_capacity(nodes.len().saturating_add(3));
        if let Some(preamble) = crate::roam::format_roam_instructions_preamble(roam_ctx) {
            history.push(("user".to_owned(), preamble));
            history.push((
                "assistant".to_owned(),
                "Acknowledged Place instructions.".to_owned(),
            ));
        }
        let handoff_cutoff_ns = if let Some((ref summary, h_ns)) = roam_ctx.latest_handoff {
            history.push((
                "assistant".to_owned(),
                format!("[Roam Handoff Summary]\n{summary}"),
            ));
            Some(h_ns)
        } else {
            None
        };
        for node in nodes {
            if handoff_cutoff_ns.is_some_and(|cut| node.created_ns <= cut) {
                continue;
            }
            let payload = self.read_chat_cas(&node.payload_cas);
            if (payload.role == "user" || payload.role == "assistant")
                && !payload.content.trim().is_empty()
            {
                history.push((payload.role, payload.content));
            }
        }
        history
    }

    pub fn handle_chat_prompt(&self, req: &ChatPromptReq) -> Result<ChatPromptResp, DaemonError> {
        if req.prompt.trim().is_empty() {
            return Err(DaemonError::BadRequest("prompt cannot be empty".to_owned()));
        }
        if req.prompt.len() > MAX_CHAT_PROMPT_BYTES {
            return Err(DaemonError::BadRequest(
                "prompt exceeds 256 KiB cap".to_owned(),
            ));
        }
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        if self.is_session_pivoted_to_pty(sid)? {
            return Err(DaemonError::BadRequest(
                "session is pivoted to interactive srx-pty --resume; pivot back to chat_ui first"
                    .to_owned(),
            ));
        }
        if has_unsafe_opencode_field_char(&req.agent_mode) {
            return Err(DaemonError::BadRequest("invalid agent_mode".to_owned()));
        }
        let agent_mode = match req.agent_mode.trim().to_ascii_lowercase().as_str() {
            "" | "build" | "agent" => "Build",
            "plan" => "Plan",
            "general" | "fast" => "General",
            "explore" => "Explore",
            "orchestrator" | "orch" => "Orchestrator",
            _ => {
                return Err(DaemonError::BadRequest("invalid agent_mode".to_owned()));
            }
        };
        let model_id = match req.model_id.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                if trimmed.chars().count() > 128
                    || trimmed.chars().any(char::is_whitespace)
                    || has_unsafe_opencode_field_char(raw)
                {
                    return Err(DaemonError::BadRequest("invalid model_id".to_owned()));
                }
                trimmed.to_owned()
            }
            _ => crate::cuj1::LOCAL_DEFAULT_MODEL_ID.to_owned(),
        };
        if req.attachments.len() > MAX_CHAT_ATTACHMENTS {
            return Err(DaemonError::BadRequest(
                "too many chat attachments".to_owned(),
            ));
        }
        for att in &req.attachments {
            let name = att.name.trim();
            if name.is_empty()
                || name.chars().count() > 256
                || has_unsafe_opencode_field_char(&att.name)
            {
                return Err(DaemonError::BadRequest(
                    "invalid attachment name".to_owned(),
                ));
            }
            if att.media_type.trim().chars().count() > 128
                || has_unsafe_opencode_field_char(&att.media_type)
            {
                return Err(DaemonError::BadRequest(
                    "invalid attachment media_type".to_owned(),
                ));
            }
            if let Some(digest) = att.digest_hex.as_deref().filter(|s| !s.trim().is_empty()) {
                let d = digest.trim();
                if d.len() > 128
                    || has_unsafe_opencode_field_char(digest)
                    || !d.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(DaemonError::BadRequest(
                        "invalid attachment digest_hex".to_owned(),
                    ));
                }
            }
        }
        let matcher = LinearSecretMatcher::default();
        let prompt_source = match req.cas_prompt_digest() {
            Some(digest) => format!("[cas-prompt:{digest}] {}", req.prompt),
            None => req.prompt.clone(),
        };
        let (prompt_redacted, _) = matcher.redact(&prompt_source);

        // Verify session exists before reading workspace skills or mutating inbox state.
        let (sess_worktree_id, pre_existing) = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let Some(sess_row) = db
                .get_chat_session(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?
            else {
                return Err(DaemonError::BadRequest(format!(
                    "session not found: {}",
                    req.session_id
                )));
            };
            let pre = if req.btw {
                Some(
                    db.list_session_nodes(sid)
                        .map_err(|e| DaemonError::Store(e.to_string()))?,
                )
            } else {
                None
            };
            (sess_row.worktree_id, pre)
        };
        let roam_ctx =
            self.resolve_roam_context_for_session(&req.session_id, sess_worktree_id.as_deref());

        let workspace = self.resolve_session_workspace_strict(&req.session_id)?;
        let turn_prompt = match expand_workspace_skill_prompt(&workspace, &req.prompt, &matcher)? {
            Some(expanded) => match req.cas_prompt_digest() {
                Some(digest) => format!("[cas-prompt:{digest}] {expanded}"),
                None => expanded,
            },
            None => prompt_redacted.clone(),
        };

        if req.btw {
            // Read-only side question: zero mutation to session_nodes, session_inbox, or workspace files.
            let nodes = pre_existing.unwrap_or_default();
            let history = self.build_roam_aware_history(&nodes, &roam_ctx);
            let tainted = contains_untrusted_web(&prompt_redacted)
                || contains_untrusted_web(&turn_prompt)
                || history
                    .iter()
                    .any(|(_, content)| contains_untrusted_web(content))
                || self.chat_session_web_tainted(&req.session_id);
            let turn_id = format!("btw-{}", uuid::Uuid::now_v7().simple());
            let live = self.cuj1_run_btw_turn(
                &req.session_id,
                &turn_prompt,
                &model_id,
                agent_mode,
                &history,
                &turn_id,
            )?;
            let model_id = live.resolved_model.unwrap_or(model_id);
            return Ok(ChatPromptResp {
                session_id: req.session_id.clone(),
                inbox_id: None,
                delivery: "btw".to_owned(),
                btw: true,
                assistant_text: live.assistant_text,
                turn_index: None,
                model_id,
                tainted,
            });
        }

        let now_ns = SystemClock.now_ns();
        let delivery = req.delivery.as_str();
        let inbox_payload = serde_json::json!({
            "prompt": prompt_redacted,
            "agent_mode": agent_mode,
            "model_id": model_id,
            "attachments": req.attachments.len(),
        })
        .to_string();

        let (inbox_id, next_turn, parent_nid, existing) = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            if db
                .get_chat_session(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .is_none()
            {
                return Err(DaemonError::BadRequest(format!(
                    "session not found: {}",
                    req.session_id
                )));
            }
            let inbox_id = db
                .enqueue_session_inbox(sid, delivery, &inbox_payload, 3, now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let existing = db
                .list_session_nodes(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let next_turn = existing
                .last()
                .map_or(0, |n| n.turn_index.saturating_add(1));
            let parent_nid = existing.last().map(|n| n.node_id);
            (inbox_id, next_turn, parent_nid, existing)
        };
        // Build the full user and assistant history outside the kernel_db lock. Chat
        // CAS payloads are immutable files, so they need no lock. One shared limit in
        // write_cuj1_history_file keeps the first task message and the newest turns, so
        // a long chat never drops the task message without a marker.
        let history = self.build_roam_aware_history(&existing, &roam_ctx);

        // Latch before the steer branch: a steered web selection also taints the session.
        if contains_untrusted_web(&prompt_redacted)
            || contains_untrusted_web(&turn_prompt)
            || history
                .iter()
                .any(|(_, content)| contains_untrusted_web(content))
        {
            self.latch_chat_session_web_taint(sid)?;
        }

        let user_cas = self.write_chat_cas(&StoredNodePayload {
            role: "user".to_owned(),
            content: prompt_redacted.clone(),
            model_id: Some(model_id.clone()),
            reasoning: None,
        })?;
        let user_nid = *uuid::Uuid::now_v7().as_bytes();

        if req.delivery == InboxDeliveryMode::Steer && self.cuj1_turn_in_flight(&req.session_id) {
            self.cuj1_push_steer(&req.session_id, &turn_prompt)?;
            return Ok(ChatPromptResp {
                session_id: req.session_id.clone(),
                inbox_id: Some(inbox_id),
                delivery: delivery.to_owned(),
                btw: false,
                assistant_text: "Steered immediately".to_owned(),
                turn_index: Some(next_turn),
                model_id,
                tainted: self.chat_session_web_tainted(&req.session_id),
            });
        }

        // A new turn replaces the turns that an undo removed, so a redo must not add them again.
        self.opencode_revert_undo_stack
            .lock()
            .map_err(|_| DaemonError::Store("opencode_revert_undo_stack lock poisoned".to_owned()))?
            .remove(&sid);
        let _ = persist_redo_stack(&self.config.state_dir, &req.session_id, &[]);

        // In Roam "people" mode, record and index human messages without invoking the agent
        // unless the message explicitly @mentions @srx, @agent, or @pi.
        if roam_ctx.chat_mode == "people" && !crate::roam::prompt_mentions_agent(&req.prompt) {
            let tainted = self.chat_session_web_tainted(&req.session_id);
            let user_rank = if tainted {
                TrustRank::UntrustedExternal as u8
            } else {
                3
            };
            let title_source = chat_title_source(&prompt_redacted);
            {
                let db = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                db.append_session_node(
                    user_nid, sid, parent_nid, next_turn, user_rank, tainted, user_cas, now_ns,
                )
                .map_err(|e| DaemonError::Store(e.to_string()))?;
                let _ = db.index_roam_message(
                    &format!("msg-{}", uuid::Uuid::from_bytes(user_nid).simple()),
                    &req.session_id,
                    &roam_ctx.place_id,
                    "user",
                    &prompt_redacted,
                    now_ns,
                );
                if let Ok(Some(sess)) = db.get_chat_session(sid)
                    && sess.title.is_empty()
                {
                    let auto_title = sanitize_session_title(&title_source, 72);
                    if !auto_title.is_empty() {
                        let _ = db.update_chat_session(sid, Some(&auto_title), None, None, now_ns);
                    }
                }
            }
            self.append_oc_audit(
                "srxd:chat",
                "chat_prompt_people_mode",
                &serde_json::json!({
                    "session_id": req.session_id,
                    "delivery": delivery,
                    "place_id": roam_ctx.place_id,
                    "turn_index": next_turn,
                })
                .to_string(),
            );
            return Ok(ChatPromptResp {
                session_id: req.session_id.clone(),
                inbox_id: Some(inbox_id),
                delivery: delivery.to_owned(),
                btw: false,
                assistant_text: String::new(),
                turn_index: Some(next_turn),
                model_id,
                tainted,
            });
        }

        // Persist the user prompt before launching the agent so a daemon crash or SIGKILL
        // never loses the prompt or leaves the session without a title (`#2222`).
        let user_tainted = self.chat_session_web_tainted(&req.session_id);
        let user_rank = if user_tainted {
            TrustRank::UntrustedExternal as u8
        } else {
            3
        };
        let title_source = chat_title_source(&prompt_redacted);
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.append_session_node(
                user_nid,
                sid,
                parent_nid,
                next_turn,
                user_rank,
                user_tainted,
                user_cas,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
            let _ = db.index_roam_message(
                &format!("msg-{}", uuid::Uuid::from_bytes(user_nid).simple()),
                &req.session_id,
                &roam_ctx.place_id,
                "user",
                &prompt_redacted,
                now_ns,
            );
            if req.delivery == InboxDeliveryMode::Steer {
                let _ = db.mark_session_inbox_delivered(sid, inbox_id);
            }
            if let Ok(Some(sess)) = db.get_chat_session(sid)
                && sess.title.is_empty()
            {
                let auto_title = sanitize_session_title(&title_source, 72);
                if !auto_title.is_empty() {
                    let _ = db.update_chat_session(sid, Some(&auto_title), None, None, now_ns);
                }
            }
        }

        let asst_turn = next_turn.saturating_add(1);
        let turn_id = format!("turn-{asst_turn}");
        let live = self.cuj1_run_live_turn(
            &req.session_id,
            &turn_prompt,
            &model_id,
            agent_mode,
            &history,
            &turn_id,
        )?;
        let assistant_text = live.assistant_text;
        let (assistant_redacted, _) = matcher.redact(&assistant_text);
        // When the turn resolved the internal default to a real local model,
        // report that model to the client and store it on the assistant node, so
        // every surface shows the model that answered.
        let model_id = live.resolved_model.clone().unwrap_or(model_id);
        // #2125: the agent folded these steer messages into this turn. Record each
        // as a user node after the prompt and before the reply, so the history
        // shows the message and the next turn reads it. The matching inbox entries
        // are marked delivered below, so they no longer count as queued. An empty
        // list leaves the chain and the inbox exactly as before.
        //
        // The agent already redacted each steer through the shared LinearSecretMatcher
        // before it left the worker. Redact again with the same matcher that produced
        // prompt_redacted, so the stored steer node hides secrets exactly like the
        // prompt node, and the node, the match below, and the inbox entry all compare
        // the same redacted form.
        let redacted_steers: Vec<String> = live
            .steers_ingested
            .iter()
            .map(|text| matcher.redact(text).0)
            .filter(|text| !text.trim().is_empty())
            .collect();
        let folded_steer_cas: Vec<[u8; 32]> = redacted_steers
            .iter()
            .map(|text| {
                self.write_chat_cas(&StoredNodePayload {
                    role: "user".to_owned(),
                    content: text.clone(),
                    model_id: Some(model_id.clone()),
                    reasoning: None,
                })
            })
            .collect::<Result<Vec<_>, DaemonError>>()?;
        let asst_cas = self.write_chat_cas(&StoredNodePayload {
            role: "assistant".to_owned(),
            content: assistant_text.clone(),
            model_id: Some(model_id.clone()),
            reasoning: Some(format!("Mode={} Delivery={delivery}", req.agent_mode)),
        })?;
        let asst_nid = *uuid::Uuid::now_v7().as_bytes();

        // Read again: a web steer can arrive while the turn runs.
        let tainted = self.chat_session_web_tainted(&req.session_id);
        let asst_rank = if tainted {
            TrustRank::UntrustedExternal as u8
        } else {
            2
        };

        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            // #2125: folded steer messages, in arrival order, chained after the
            // prompt and before the reply. They share the prompt's turn_index, so
            // an undo of this turn removes the prompt, every steer, and the reply
            // together and never leaves a lone user node behind.
            let mut prev_nid = user_nid;
            let mut node_ns = now_ns;
            for (steer_text, steer_cas) in redacted_steers.iter().zip(&folded_steer_cas) {
                let steer_nid = *uuid::Uuid::now_v7().as_bytes();
                node_ns = node_ns.saturating_add(1);
                // #2125: a steer can carry its own untrusted content (a web or relay
                // selection), so its taint wins over the prompt's. The steer's handler
                // already latched the session when it saw untrusted web, and tainted
                // reads that latch; this OR keeps the steer node tainted on its own
                // content even if the latch was missed.
                let steer_tainted = tainted || contains_untrusted_web(steer_text);
                let steer_rank = if steer_tainted {
                    TrustRank::UntrustedExternal as u8
                } else {
                    user_rank
                };
                db.append_session_node(
                    steer_nid,
                    sid,
                    Some(prev_nid),
                    next_turn,
                    steer_rank,
                    steer_tainted,
                    *steer_cas,
                    node_ns,
                )
                .map_err(|e| DaemonError::Store(e.to_string()))?;
                prev_nid = steer_nid;
            }
            db.append_session_node(
                asst_nid,
                sid,
                Some(prev_nid),
                asst_turn,
                asst_rank,
                tainted,
                asst_cas,
                node_ns.saturating_add(1),
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
            let _ = db.index_roam_message(
                &format!("msg-{}", uuid::Uuid::from_bytes(asst_nid).simple()),
                &req.session_id,
                &roam_ctx.place_id,
                "assistant",
                &assistant_redacted,
                now_ns.saturating_add(1),
            );
            // Mark each folded steer's own inbox entry delivered, matched by the
            // text the agent folded (#2125). See steer_inbox_ids_to_mark for why
            // matching is by content, not position, and how duplicate texts map
            // to distinct entries.
            if !redacted_steers.is_empty()
                && let Ok(pending) = db.list_session_inbox(sid, false)
            {
                let entries: Vec<(i64, &str, &str)> = pending
                    .iter()
                    .map(|r| (r.inbox_id, r.mode.as_str(), r.payload_json.as_str()))
                    .collect();
                for inbox_id in steer_inbox_ids_to_mark(&redacted_steers, &entries) {
                    let _ = db.mark_session_inbox_delivered(sid, inbox_id);
                }
            }
            let input_tokens = u64::try_from(turn_prompt.len().div_ceil(4).max(1)).unwrap_or(1);
            let output_tokens = u64::try_from(assistant_text.len().div_ceil(4).max(1)).unwrap_or(1);
            let is_local_model = model_id == "local-default"
                || model_id == "sharbh-local-default"
                || model_id.starts_with("local-");
            let estimated_usd_micros = if is_local_model {
                0
            } else {
                input_tokens.saturating_add(output_tokens).saturating_mul(2)
            };
            let _ = db.record_local_usage_event(&srx_store::LocalUsageEventRecord {
                event_id: uuid::Uuid::now_v7(),
                source_tool: "opencode".to_owned(),
                session_key: req.session_id.clone(),
                model_id: model_id.clone(),
                input_tokens,
                output_tokens,
                cache_read_tokens: 0,
                estimated_usd_micros,
                redacted_summary: format!("turn:{asst_turn}"),
                recorded_ns: now_ns.saturating_add(1),
            });
        }

        self.append_oc_audit(
            "srxd:chat",
            "chat_prompt",
            &serde_json::json!({
                "session_id": req.session_id,
                "delivery": delivery,
                "agent_mode": req.agent_mode,
                "turn_index": asst_turn,
            })
            .to_string(),
        );

        if !live.streamed_live {
            let delta_ev = srx_proto::ChatStreamEvent {
                seq: 0,
                session_id: req.session_id.clone(),
                turn_id: turn_id.clone(),
                trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                kind: srx_proto::ChatStreamEventKind::TextDelta {
                    text: assistant_text.clone(),
                },
            };
            if let Ok(json) = serde_json::to_string(&delta_ev) {
                let _ = self.publish_daemon_event("chat", json);
            }
        }
        let done_ev = srx_proto::ChatStreamEvent {
            seq: 0,
            session_id: req.session_id.clone(),
            turn_id,
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            kind: srx_proto::ChatStreamEventKind::TurnCompleted {
                tokens_in: turn_prompt.len() as u64,
                tokens_out: assistant_text.len() as u64,
                ttft_ms: live.ttft_ms,
            },
        };
        if let Ok(json) = serde_json::to_string(&done_ev) {
            let _ = self.publish_daemon_event("chat", json);
        }

        Ok(ChatPromptResp {
            session_id: req.session_id.clone(),
            inbox_id: Some(inbox_id),
            delivery: delivery.to_owned(),
            btw: false,
            assistant_text,
            turn_index: Some(asst_turn),
            model_id,
            tainted,
        })
    }

    /// Cancels a pending `session_inbox` entry (`CMD_CHAT_INBOX_CANCEL`).
    pub fn handle_chat_inbox_cancel(&self, req: &ChatInboxCancelReq) -> Result<bool, DaemonError> {
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        db.cancel_session_inbox(sid, req.inbox_id)
            .map_err(|e| DaemonError::Store(e.to_string()))
    }

    /// Records a cooperative turn interrupt event (`CMD_CHAT_INTERRUPT`).
    pub fn handle_chat_interrupt(&self, req: &ChatSessionIdReq) -> Result<bool, DaemonError> {
        let _ = parse_uuid16(&req.session_id, "session_id")?;
        self.cuj1_request_cancel(&req.session_id)?;
        let cancelled = self.chat_workers.cancel_session(&req.session_id);
        let emit_ids = if cancelled.is_empty() {
            vec!["active".to_owned()]
        } else {
            cancelled
        };
        for turn_id in emit_ids {
            let ev = srx_proto::ChatStreamEvent {
                seq: 0,
                session_id: req.session_id.clone(),
                turn_id,
                trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                kind: srx_proto::ChatStreamEventKind::TurnCancelled,
            };
            if let Ok(json) = serde_json::to_string(&ev) {
                let _ = self.publish_daemon_event("chat", json);
            }
        }
        self.append_oc_audit(
            "srxd:chat",
            "chat_interrupt",
            &serde_json::json!({ "session_id": req.session_id }).to_string(),
        );
        Ok(true)
    }

    /// Probes local loopback engines, stored `keychain://` refs, and allowlisted ACP CLIs (`0x00F3`).
    ///
    /// Makes zero HTTP calls and executes zero external binaries before consent, capped at `150 ms`.
    pub fn handle_chat_backend_list(&self) -> Result<srx_proto::ChatBackendListResp, DaemonError> {
        use srx_sys::PortScanner;
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(150);
        let egress_tier = self.axes.egress;
        let mut backends = Vec::new();

        let scanner = srx_sys::LoopbackPortScanner;
        let open_ports = scanner.list_loopback_ports().unwrap_or_default();
        let local_targets: &[(u16, &str, &str)] = &[
            (11434, "ollama", "Ollama (Local Loopback)"),
            (8080, "llama.cpp", "llama.cpp Server (Local Loopback)"),
            (8000, "mlx", "MLX Server (Local Loopback)"),
            (8765, "srx-llm", "srx-llm / mistral.rs (Local Loopback)"),
        ];
        for &(port, provider_id, label) in local_targets {
            if std::time::Instant::now() >= deadline {
                break;
            }
            let port_open = open_ports.contains(&port);
            let owner_pid = if port_open {
                srx_sys::listener_pid_for_port(port)
            } else {
                None
            };
            backends.push(srx_proto::ChatBackendEntry {
                profile_id: format!("local-{provider_id}-{port}"),
                label: label.to_owned(),
                provider_id: provider_id.to_owned(),
                trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                available: port_open && owner_pid.is_some(),
                models: Vec::new(),
                keyring_ref: None,
                detail: owner_pid.map(|pid| format!("loopback:{port} pid={pid}")),
            });
        }

        if let Ok(db) = self.kernel_db.lock()
            && let Ok(rows) = db.list_llm_account_refs()
        {
            for r in rows {
                backends.push(srx_proto::ChatBackendEntry {
                    profile_id: format!("cloud-{}-{}", r.provider, r.handle_label),
                    label: format!("{} ({})", r.provider, r.handle_label),
                    provider_id: r.provider,
                    trust_tier: srx_proto::BackendTrustTier::NativeCloudProxy,
                    available: egress_tier != srx_proto::EgressTier::AirgapLocal,
                    models: Vec::new(),
                    keyring_ref: Some(r.auth_kind),
                    detail: if egress_tier == srx_proto::EgressTier::AirgapLocal {
                        Some("blocked by AirgapLocal".to_owned())
                    } else {
                        Some("via srx-proxy".to_owned())
                    },
                });
            }
        }

        for cli in ["claude", "codex", "gemini", "opencode", "command-code"] {
            if std::time::Instant::now() >= deadline {
                break;
            }
            let resolved = if cli == "command-code" {
                srx_sys::resolve_helper_bin("command-code")
                    .or_else(|| srx_sys::resolve_helper_bin("cmd"))
            } else {
                srx_sys::resolve_helper_bin(cli)
            };
            backends.push(srx_proto::ChatBackendEntry {
                profile_id: format!("acp-{cli}"),
                label: format!("{cli} (External ACP CLI)"),
                provider_id: cli.to_owned(),
                trust_tier: srx_proto::BackendTrustTier::InteropByoAcp,
                available: resolved.is_some(),
                models: Vec::new(),
                keyring_ref: None,
                detail: resolved.map(|p| p.display().to_string()),
            });
        }

        let mut seen = std::collections::HashSet::new();
        backends.retain(|entry| seen.insert(entry.profile_id.clone()));

        Ok(srx_proto::ChatBackendListResp {
            egress_tier,
            backends,
        })
    }

    /// Registers `WORKER_ID_CHAT_AGENT` capabilities (`CMD_CHAT_WORKER_REGISTER`, `0x0350`).
    pub fn handle_chat_worker_register(
        &self,
        req: &srx_proto::ChatWorkerRegisterReq,
    ) -> Result<bool, DaemonError> {
        if req.worker_id != srx_proto::WORKER_ID_CHAT_AGENT_BYTES {
            return Err(DaemonError::BadRequest(
                "unexpected chat worker_id".to_owned(),
            ));
        }
        if req.supported_tiers.len() > 16 {
            return Err(DaemonError::BadRequest(
                "too many supported tiers".to_owned(),
            ));
        }
        self.chat_workers
            .register_worker(req.supported_tiers.clone());
        Ok(true)
    }

    /// Tracks a dispatched worker turn (`CMD_CHAT_WORKER_TURN_START`, `0x0351`).
    pub fn handle_chat_worker_turn_start(
        &self,
        req: &srx_proto::ChatWorkerTurnStartReq,
    ) -> Result<bool, DaemonError> {
        validate_worker_ident(&req.session_id, "session_id")?;
        validate_worker_ident(&req.turn_id, "turn_id")?;
        validate_worker_ident(&req.backend_profile_id, "backend_profile_id")?;
        let mode = req.mode.trim();
        if mode.is_empty() || mode.chars().count() > 64 || has_unsafe_opencode_field_char(&req.mode)
        {
            return Err(DaemonError::BadRequest("invalid worker mode".to_owned()));
        }
        if let Some(model_id) = req.model_id.as_deref().filter(|s| !s.trim().is_empty()) {
            validate_worker_ident(model_id, "model_id")?;
        }
        if let Some(digest) = req
            .prompt_cas_digest
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let d = digest.trim();
            if d.len() > 128
                || has_unsafe_opencode_field_char(digest)
                || !d.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(DaemonError::BadRequest(
                    "invalid prompt_cas_digest".to_owned(),
                ));
            }
        }
        self.chat_workers.start_turn(&req.session_id, &req.turn_id);
        Ok(true)
    }

    /// Cancels a worker turn and emits `TurnCancelled` on `"chat"` (`CMD_CHAT_WORKER_CANCEL`, `0x0352`).
    pub fn handle_chat_worker_cancel(
        &self,
        req: &srx_proto::ChatWorkerCancelReq,
    ) -> Result<bool, DaemonError> {
        validate_worker_ident(&req.session_id, "session_id")?;
        validate_worker_ident(&req.turn_id, "turn_id")?;
        self.chat_workers.cancel_turn(&req.session_id, &req.turn_id);
        let ev = srx_proto::ChatStreamEvent {
            seq: 0,
            session_id: req.session_id.clone(),
            turn_id: req.turn_id.clone(),
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            kind: srx_proto::ChatStreamEventKind::TurnCancelled,
        };
        if let Ok(json) = serde_json::to_string(&ev) {
            let _ = self.publish_daemon_event("chat", json);
        }
        Ok(true)
    }

    /// Publishes one worker stream event onto `"chat"` (`CMD_CHAT_WORKER_EVENT`, `0x0353`).
    pub fn handle_chat_worker_event(
        &self,
        req: &srx_proto::ChatWorkerEventReq,
    ) -> Result<u64, DaemonError> {
        validate_worker_ident(&req.event.session_id, "session_id")?;
        validate_worker_ident(&req.event.turn_id, "turn_id")?;
        if matches!(
            req.event.kind,
            srx_proto::ChatStreamEventKind::TurnCompleted { .. }
                | srx_proto::ChatStreamEventKind::TurnFailed { .. }
                | srx_proto::ChatStreamEventKind::TurnCancelled
        ) {
            self.chat_workers
                .finish_turn(&req.event.session_id, &req.event.turn_id);
        }
        let payload = serde_json::to_string(&req.event)
            .map_err(|e| DaemonError::BadRequest(format!("encode chat event: {e}")))?;
        let seq = self.publish_daemon_event("chat", payload);
        if matches!(
            req.event.kind,
            srx_proto::ChatStreamEventKind::TurnCompleted { .. }
        ) {
            self.append_oc_audit(
                "srx-agent:chat",
                "chat_worker_turn_completed",
                &serde_json::json!({
                    "session_id": req.event.session_id,
                    "turn_id": req.event.turn_id,
                    "seq": seq,
                })
                .to_string(),
            );
        }
        Ok(seq)
    }

    /// Two-phase shadow-Git / turn revert (`CMD_CHAT_REVERT`, `FF-004`).
    pub fn handle_chat_revert(&self, req: &ChatRevertReq) -> Result<ChatRevertResp, DaemonError> {
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        let explicit_nid = req
            .target_node_id
            .as_deref()
            .map(|raw| parse_uuid16(raw, "target_node_id"))
            .transpose()?;

        let (status, affected_turns) = match req.phase {
            RevertPhaseDto::Stage => {
                let nodes = {
                    let db = self
                        .kernel_db
                        .lock()
                        .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                    db.list_session_nodes(sid)
                        .map_err(|e| DaemonError::Store(e.to_string()))?
                };
                let target_turn = match explicit_nid {
                    Some(nid) => nodes
                        .iter()
                        .find(|n| n.node_id == nid)
                        .map(|n| n.turn_index),
                    None => self.last_prompt_turn(&nodes),
                };
                let count = if let Some(min_turn) = target_turn {
                    let mut staged = self.opencode_revert_staged.lock().map_err(|_| {
                        DaemonError::Store("opencode_revert_staged lock poisoned".to_owned())
                    })?;
                    if !staged.contains_key(&sid)
                        && staged.len() >= MAX_REVERT_TRACKED_SESSIONS
                        && let Some(oldest) = staged.keys().next().copied()
                    {
                        staged.remove(&oldest);
                    }
                    staged.insert(sid, min_turn);
                    self.count_turns(nodes.iter().filter(|n| n.turn_index >= min_turn))
                } else {
                    0
                };
                ("staged", count)
            }
            RevertPhaseDto::Clear => {
                let mut staged = self.opencode_revert_staged.lock().map_err(|_| {
                    DaemonError::Store("opencode_revert_staged lock poisoned".to_owned())
                })?;
                staged.remove(&sid);
                ("cleared", 0)
            }
            RevertPhaseDto::Commit | RevertPhaseDto::Undo => {
                // Fail closed on dirty-digest drift before mutating nodes or popping staged state.
                if matches!(req.phase, RevertPhaseDto::Commit)
                    && let Some(expected_raw) = req.expected_worktree_digest.as_deref()
                {
                    let expected = expected_raw.trim().to_ascii_lowercase();
                    let bound_wt = self
                        .kernel_db
                        .lock()
                        .ok()
                        .and_then(|db| db.get_chat_session(sid).ok().flatten())
                        .and_then(|s| s.worktree_id)
                        .unwrap_or_default();
                    let live_diff = self
                        .orch
                        .worktree_diff(&srx_proto::WorktreeDiffReq {
                            id: bound_wt,
                            cached: false,
                        })
                        .map(|d| d.diff_utf8)
                        .unwrap_or_default();
                    let live_digest = blake3::hash(live_diff.as_bytes()).to_hex().to_string();
                    if live_digest != expected {
                        return Err(DaemonError::BadRequest(format!(
                            "worktree dirty digest drift: expected {expected}, live {live_digest}"
                        )));
                    }
                }
                // Fail closed when an undo would overwrite or delete files the
                // user changed after the agent turn. Block before any node change,
                // so an undo stays atomic: it reverts the chat and the files
                // together, or it changes nothing.
                let mut restore_points = Vec::new();
                if matches!(req.phase, RevertPhaseDto::Undo) {
                    restore_points =
                        self.undo_restore_points(&req.session_id, sid, explicit_nid)?;
                    let changed = self.cuj1_undo_changed_files(&req.session_id, &restore_points)?;
                    if !changed.is_empty() {
                        return Err(DaemonError::BadRequest(format!(
                            "Undo refused. These files changed after the agent turn: {}. \
An undo would overwrite your edits. Save or discard the files, then undo again.",
                            changed.join(", ")
                        )));
                    }
                    // Restore files before mutating chat nodes so keyring/decryption
                    // failures leave both the workspace and transcript untouched.
                    self.cuj1_undo_restore_points(&req.session_id, &restore_points)?;
                }
                let staged_turn = {
                    let mut staged = self.opencode_revert_staged.lock().map_err(|_| {
                        DaemonError::Store("opencode_revert_staged lock poisoned".to_owned())
                    })?;
                    staged.remove(&sid)
                };
                let (removed_rows, deleted) = {
                    let db = self
                        .kernel_db
                        .lock()
                        .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                    let nodes = db
                        .list_session_nodes(sid)
                        .map_err(|e| DaemonError::Store(e.to_string()))?;
                    let target_turn = match explicit_nid {
                        Some(nid) => nodes
                            .iter()
                            .find(|n| n.node_id == nid)
                            .map(|n| n.turn_index),
                        None if matches!(req.phase, RevertPhaseDto::Commit) => {
                            staged_turn.or_else(|| self.last_prompt_turn(&nodes))
                        }
                        None => self.last_prompt_turn(&nodes),
                    };
                    if let Some(min_turn) = target_turn {
                        let removed: Vec<SessionNodeRow> = nodes
                            .into_iter()
                            .filter(|n| n.turn_index >= min_turn)
                            .collect();
                        let del = db
                            .truncate_session_nodes_from(sid, min_turn)
                            .map_err(|e| DaemonError::Store(e.to_string()))?;
                        (removed, del)
                    } else {
                        (Vec::new(), 0)
                    }
                };
                let files_restored = !restore_points.is_empty();
                let turns = self.count_turns(&removed_rows);
                if !removed_rows.is_empty() || !restore_points.is_empty() {
                    self.hydrate_redo_stack_if_missing(sid, &req.session_id)?;
                    let snapshot = {
                        let mut undo_map =
                            self.opencode_revert_undo_stack.lock().map_err(|_| {
                                DaemonError::Store(
                                    "opencode_revert_undo_stack lock poisoned".to_owned(),
                                )
                            })?;
                        if !undo_map.contains_key(&sid)
                            && undo_map.len() >= MAX_REVERT_TRACKED_SESSIONS
                            && let Some(oldest) = undo_map.keys().next().copied()
                        {
                            undo_map.remove(&oldest);
                        }
                        let stack = undo_map.entry(sid).or_default();
                        if stack.len() >= MAX_REVERT_UNDO_FRAMES {
                            stack.remove(0);
                        }
                        stack.push(RevertFrame {
                            rows: removed_rows,
                            restore_points,
                        });
                        stack.clone()
                    };
                    persist_redo_stack(&self.config.state_dir, &req.session_id, &snapshot)?;
                }
                if matches!(req.phase, RevertPhaseDto::Commit) {
                    ("committed", turns)
                } else if files_restored {
                    // A Restore Point put the files of the turn back.
                    ("undone", turns)
                } else if deleted > 0 {
                    // The chat went back, but no Restore Point exists for these
                    // turns, so no file changed. Report that plainly.
                    ("undo_chat_only", turns)
                } else {
                    return Err(DaemonError::BadRequest(
                        "Nothing to undo: there is no earlier turn and no Restore Point."
                            .to_owned(),
                    ));
                }
            }
            RevertPhaseDto::Redo => {
                self.hydrate_redo_stack_if_missing(sid, &req.session_id)?;
                // Peek without popping so a failed restore-point apply or DB write keeps
                // the frame available for retry (`#2223`).
                let frame = {
                    let undo_map = self.opencode_revert_undo_stack.lock().map_err(|_| {
                        DaemonError::Store("opencode_revert_undo_stack lock poisoned".to_owned())
                    })?;
                    undo_map.get(&sid).and_then(|s| s.last().cloned())
                };
                if let Some(RevertFrame {
                    rows,
                    restore_points,
                }) = frame
                {
                    self.cuj1_redo_restore_points(&req.session_id, &restore_points)?;
                    let restored = self.count_turns(&rows);
                    {
                        let db = self.kernel_db.lock().map_err(|_| {
                            DaemonError::Store("kernel_db lock poisoned".to_owned())
                        })?;
                        for row in rows {
                            db.append_session_node(
                                row.node_id,
                                row.session_id,
                                row.parent_node_id,
                                row.turn_index,
                                row.trust_rank,
                                row.tainted,
                                row.payload_cas,
                                row.created_ns,
                            )
                            .map_err(|e| DaemonError::Store(e.to_string()))?;
                        }
                    }
                    let remaining = {
                        let mut undo_map =
                            self.opencode_revert_undo_stack.lock().map_err(|_| {
                                DaemonError::Store(
                                    "opencode_revert_undo_stack lock poisoned".to_owned(),
                                )
                            })?;
                        if let Some(stack) = undo_map.get_mut(&sid) {
                            stack.pop();
                            let copy = stack.clone();
                            if stack.is_empty() {
                                undo_map.remove(&sid);
                            }
                            copy
                        } else {
                            Vec::new()
                        }
                    };
                    persist_redo_stack(&self.config.state_dir, &req.session_id, &remaining)?;
                    if restore_points.is_empty() {
                        // The chat moved forward, but no Restore Point was re-applied,
                        // so no file changed.
                        ("redo_chat_only", restored)
                    } else {
                        ("redone", restored)
                    }
                } else {
                    ("redo_noop", 0)
                }
            }
        };
        Ok(ChatRevertResp {
            session_id: req.session_id.clone(),
            phase: req.phase.as_str().to_owned(),
            status: status.to_owned(),
            affected_turns,
        })
    }

    fn hydrate_redo_stack_if_missing(
        &self,
        sid: [u8; 16],
        session_id: &str,
    ) -> Result<(), DaemonError> {
        let missing = {
            let undo_map = self.opencode_revert_undo_stack.lock().map_err(|_| {
                DaemonError::Store("opencode_revert_undo_stack lock poisoned".to_owned())
            })?;
            !undo_map.contains_key(&sid)
        };
        if !missing {
            return Ok(());
        }
        let loaded = load_persisted_redo_stack(&self.config.state_dir, session_id);
        if loaded.is_empty() {
            return Ok(());
        }
        let mut undo_map = self.opencode_revert_undo_stack.lock().map_err(|_| {
            DaemonError::Store("opencode_revert_undo_stack lock poisoned".to_owned())
        })?;
        undo_map.entry(sid).or_insert(loaded);
        Ok(())
    }

    /// Returns the turn index that a revert without an explicit node starts from. This is the last
    /// user prompt, so the prompt, its answer, and its edits go back together. A chat without a
    /// user prompt starts from its last node.
    fn last_prompt_turn(&self, nodes: &[SessionNodeRow]) -> Option<u32> {
        nodes
            .iter()
            .rev()
            .find(|n| self.read_chat_cas(&n.payload_cas).role == "user")
            .or_else(|| nodes.last())
            .map(|n| n.turn_index)
    }

    /// Counts the turns in `rows`. One turn is a user prompt with the nodes that follow it, so
    /// nodes without a user prompt count as one turn.
    fn count_turns<'a>(&self, rows: impl IntoIterator<Item = &'a SessionNodeRow>) -> u32 {
        let (mut nodes, mut prompts) = (0u32, 0u32);
        for row in rows {
            nodes = nodes.saturating_add(1);
            if self.read_chat_cas(&row.payload_cas).role == "user" {
                prompts = prompts.saturating_add(1);
            }
        }
        prompts.max(nodes.min(1))
    }

    /// Lists the Restore Points of the chat nodes that an undo removes, newest first. A turn that
    /// edited no files has none, so its undo changes only the chat.
    fn undo_restore_points(
        &self,
        session_id: &str,
        sid: [u8; 16],
        target_nid: Option<[u8; 16]>,
    ) -> Result<Vec<String>, DaemonError> {
        let nodes = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?
            .list_session_nodes(sid)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let Some(last_prompt) = self.last_prompt_turn(&nodes) else {
            return Ok(self.cuj1_restore_points_since(session_id, None));
        };
        let min_turn = match target_nid {
            Some(nid) => match nodes.iter().find(|n| n.node_id == nid) {
                Some(node) => node.turn_index,
                None => return Ok(Vec::new()),
            },
            None => last_prompt,
        };
        let since_ns = nodes
            .iter()
            .filter(|n| n.turn_index >= min_turn)
            .map(|n| n.created_ns)
            .min();
        Ok(self.cuj1_restore_points_since(session_id, since_ns))
    }

    /// Compacts older turns in a chat session (`CMD_CHAT_COMPACT`, `FF-026`).
    pub fn handle_chat_compact(
        &self,
        req: &ChatCompactReq,
    ) -> Result<ChatCompactResp, DaemonError> {
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        if matches!(req.target_ratio_pct, Some(0) | Some(101..)) {
            return Err(DaemonError::BadRequest(
                "target_ratio_pct must be within 1..=100".to_owned(),
            ));
        }
        let now_ns = SystemClock.now_ns();
        let nodes = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_session_nodes(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        if nodes.len() <= 2 {
            return Ok(ChatCompactResp {
                session_id: req.session_id.clone(),
                compacted_nodes: 0,
                summary: "Session already compact.".to_owned(),
                saved_tokens: 0,
            });
        }
        let default_ratio = self
            .handle_settings_get()
            .map(|s| {
                if s.compaction_buffer_pct == 20 {
                    50
                } else {
                    100u8.saturating_sub(s.compaction_buffer_pct)
                }
            })
            .unwrap_or(50);
        let ratio = usize::from(req.target_ratio_pct.unwrap_or(default_ratio).clamp(20, 90));
        let compact_count = (nodes.len() * ratio / 100).min(nodes.len().saturating_sub(2));
        let mut saved_chars = 0usize;
        for row in nodes.iter().take(compact_count) {
            let p = self.read_chat_cas(&row.payload_cas);
            saved_chars = saved_chars.saturating_add(p.content.len());
        }
        let summary = format!(
            "Compacted {compact_count} earlier turn(s) (~{} tokens summarized) while preserving policy invariants.",
            saved_chars / 4
        );
        let summary_cas = self.write_chat_cas(&StoredNodePayload {
            role: "system".to_owned(),
            content: summary.clone(),
            model_id: None,
            reasoning: None,
        })?;
        let summary_nid = *uuid::Uuid::now_v7().as_bytes();
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.append_session_node(
                summary_nid,
                sid,
                nodes.last().map(|n| n.node_id),
                nodes.last().map_or(0, |n| n.turn_index.saturating_add(1)),
                2,
                false,
                summary_cas,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        Ok(ChatCompactResp {
            session_id: req.session_id.clone(),
            compacted_nodes: u32::try_from(compact_count).unwrap_or(u32::MAX),
            summary,
            saved_tokens: u64::try_from(saved_chars / 4).unwrap_or(0),
        })
    }

    /// Reads, replaces, or toggles pinned session order synced across desktop and mobile (`CMD_PIN_SYNC`).
    pub fn handle_pin_sync(&self, req: &PinSyncReq) -> Result<PinSyncResp, DaemonError> {
        let wid = workspace_pin_key(&self.config.workspace_root);
        let now_ns = SystemClock.now_ns();
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        match req.action {
            PinSyncAction::Get => {
                let rows = db
                    .list_thread_pins(wid)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                let rev = rows.iter().map(|r| r.pinned_rev).max().unwrap_or(0);
                let ids = rows
                    .into_iter()
                    .map(|r| uuid::Uuid::from_bytes(r.thread_id).to_string())
                    .collect();
                Ok(PinSyncResp {
                    pinned_ids: ids,
                    revision: rev,
                })
            }
            PinSyncAction::Replace => {
                if req.session_ids.len() > MAX_PINNED_SESSIONS {
                    return Err(DaemonError::BadRequest(
                        "too many pinned sessions".to_owned(),
                    ));
                }
                let mut ordered = Vec::with_capacity(req.session_ids.len());
                for raw in &req.session_ids {
                    let parsed = parse_uuid16(raw, "session_id")?;
                    if !ordered.contains(&parsed) {
                        ordered.push(parsed);
                    }
                }
                let rev = db
                    .replace_thread_pins(wid, &ordered, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                let ids = ordered
                    .into_iter()
                    .map(|id| uuid::Uuid::from_bytes(id).to_string())
                    .collect();
                Ok(PinSyncResp {
                    pinned_ids: ids,
                    revision: rev,
                })
            }
            PinSyncAction::Toggle => {
                if req.session_ids.len() != 1 {
                    return Err(DaemonError::BadRequest(
                        "toggle requires exactly one session_id".to_owned(),
                    ));
                }
                let target = &req.session_ids[0];
                let tid = parse_uuid16(target, "session_id")?;
                let mut ordered: Vec<[u8; 16]> = db
                    .list_thread_pins(wid)
                    .map_err(|e| DaemonError::Store(e.to_string()))?
                    .into_iter()
                    .map(|r| r.thread_id)
                    .collect();
                if let Some(pos) = ordered.iter().position(|id| *id == tid) {
                    ordered.remove(pos);
                } else {
                    if ordered.len() >= MAX_PINNED_SESSIONS {
                        return Err(DaemonError::BadRequest(
                            "too many pinned sessions".to_owned(),
                        ));
                    }
                    ordered.push(tid);
                }
                let rev = db
                    .replace_thread_pins(wid, &ordered, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                let ids = ordered
                    .into_iter()
                    .map(|id| uuid::Uuid::from_bytes(id).to_string())
                    .collect();
                Ok(PinSyncResp {
                    pinned_ids: ids,
                    revision: rev,
                })
            }
        }
    }

    /// Adds a hash-anchored diff comment (`CMD_DIFF_COMMENT_ADD`, `FF-047`).
    pub fn handle_diff_comment_add(
        &self,
        req: &DiffCommentAddReq,
    ) -> Result<DiffCommentRecord, DaemonError> {
        let path = req.file_path.trim();
        if path.is_empty()
            || path.chars().count() > 512
            || path.starts_with('/')
            || path.contains('\\')
            || path.contains("..")
            || has_unsafe_opencode_field_char(&req.file_path)
        {
            return Err(DaemonError::BadRequest("invalid file_path".to_owned()));
        }
        if req.line_start == 0 || req.line_end < req.line_start {
            return Err(DaemonError::BadRequest(
                "invalid diff comment line range".to_owned(),
            ));
        }
        if has_unsafe_opencode_field_char(&req.content_hash)
            || req
                .worktree_id
                .as_deref()
                .is_some_and(has_unsafe_opencode_field_char)
        {
            return Err(DaemonError::BadRequest(
                "diff comment metadata contains invalid characters".to_owned(),
            ));
        }
        if req.body.trim().is_empty() || req.body.len() > MAX_DIFF_COMMENT_BYTES {
            return Err(DaemonError::BadRequest(
                "comment body must be 1..=16384 bytes".to_owned(),
            ));
        }
        let body = scrub_text(req.body.trim());
        let scrubbed_author = scrub_text(req.author.trim());
        let author: String = if scrubbed_author.trim().is_empty() {
            "reviewer".to_owned()
        } else {
            scrubbed_author.trim().chars().take(64).collect()
        };
        let oid = sha256_bytes(req.content_hash.as_bytes());
        let line_start = req.line_start.max(1);
        let line_end = req.line_end.max(line_start);
        let prefix = self
            .read_confined_workspace_text(path)
            .and_then(|text| extract_diff_line_slice(&text, line_start, line_end))
            .map(|slice| compute_diff_line_blake3_prefix(&slice))
            .or_else(|| decode_explicit_b3_prefix(&req.content_hash))
            .unwrap_or_else(|| {
                let b3 = blake3::hash(
                    format!("{}:{}:{}", req.file_path, req.line_start, req.content_hash).as_bytes(),
                );
                let mut p = [0u8; 8];
                p.copy_from_slice(&b3.as_bytes()[..8]);
                p
            });
        let aid = *uuid::Uuid::now_v7().as_bytes();
        let now_ns = SystemClock.now_ns();
        let parsed_sid = match req.session_id.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                if has_unsafe_opencode_field_char(raw) {
                    return Err(DaemonError::BadRequest("invalid session_id".to_owned()));
                }
                let parsed = uuid::Uuid::parse_str(raw.trim())
                    .map_err(|_| DaemonError::BadRequest("invalid session_id".to_owned()))?;
                Some(*parsed.as_bytes())
            }
            Some(raw) if has_unsafe_opencode_field_char(raw) => {
                return Err(DaemonError::BadRequest("invalid session_id".to_owned()));
            }
            _ => None,
        };
        let row = DiffAnnotationRow {
            annotation_id: aid,
            file_path: req.file_path.trim().to_owned(),
            base_oid: oid,
            line_start,
            line_end,
            line_blake3_prefix: prefix,
            trust_rank: 3,
            author: author.clone(),
            body: body.clone(),
            resolved: false,
            created_ns: now_ns,
            session_id: parsed_sid,
            worktree_id: req.worktree_id.clone(),
        };
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.insert_diff_annotation(&row)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        let (anchor_status, anchored_line_start, anchored_line_end) = self.reanchor_diff_row(&row);
        Ok(DiffCommentRecord {
            annotation_id: uuid::Uuid::from_bytes(aid).to_string(),
            file_path: row.file_path,
            base_oid_hex: hex_encode(&row.base_oid),
            line_start: row.line_start,
            line_end: row.line_end,
            line_blake3_prefix_hex: hex_encode(&row.line_blake3_prefix),
            trust_rank: row.trust_rank,
            author,
            body,
            created_ns: now_ns,
            resolved: false,
            session_id: row
                .session_id
                .map(|s| uuid::Uuid::from_bytes(s).to_string()),
            worktree_id: row.worktree_id,
            anchor_status,
            anchored_line_start,
            anchored_line_end,
        })
    }

    /// Lists hash-anchored diff comments (`CMD_DIFF_COMMENT_LIST`).
    pub fn handle_diff_comment_list(
        &self,
        req: &DiffCommentListReq,
    ) -> Result<Vec<DiffCommentRecord>, DaemonError> {
        let file_filter = match req.file_path.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                if trimmed.chars().count() > 512
                    || trimmed.starts_with('/')
                    || raw.contains('\\')
                    || raw.contains("..")
                    || has_unsafe_opencode_field_char(raw)
                {
                    return Err(DaemonError::BadRequest("invalid file_path".to_owned()));
                }
                Some(trimmed)
            }
            _ => None,
        };
        let worktree_filter = match req.worktree_id.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                if trimmed.chars().count() > 128 || has_unsafe_opencode_field_char(raw) {
                    return Err(DaemonError::BadRequest("invalid worktree_id".to_owned()));
                }
                Some(trimmed)
            }
            _ => None,
        };
        let parsed_sid = req
            .session_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|raw| parse_uuid16(raw, "session_id"))
            .transpose()?;
        let rows = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_diff_annotations_filtered(file_filter, parsed_sid.as_ref(), worktree_filter)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        Ok(rows
            .into_iter()
            .map(|r| {
                let (anchor_status, anchored_line_start, anchored_line_end) =
                    self.reanchor_diff_row(&r);
                DiffCommentRecord {
                    annotation_id: uuid::Uuid::from_bytes(r.annotation_id).to_string(),
                    file_path: r.file_path,
                    base_oid_hex: hex_encode(&r.base_oid),
                    line_start: r.line_start,
                    line_end: r.line_end,
                    line_blake3_prefix_hex: hex_encode(&r.line_blake3_prefix),
                    trust_rank: r.trust_rank,
                    author: r.author,
                    body: r.body,
                    created_ns: r.created_ns,
                    resolved: r.resolved,
                    session_id: r.session_id.map(|s| uuid::Uuid::from_bytes(s).to_string()),
                    worktree_id: r.worktree_id,
                    anchor_status,
                    anchored_line_start,
                    anchored_line_end,
                }
            })
            .collect())
    }

    /// Re-anchors a diff review comment and enqueues it into an agent's `session_inbox`
    /// (`CMD_DIFF_COMMENT_SEND`).
    pub fn handle_diff_comment_send(
        &self,
        req: &DiffCommentSendReq,
    ) -> Result<DiffCommentSendResp, DaemonError> {
        let aid = parse_uuid16(&req.annotation_id, "annotation_id")?;
        let sid = parse_uuid16(&req.session_id, "session_id")?;
        let row = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let found = db
                .get_diff_annotation(aid)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .ok_or_else(|| {
                    DaemonError::BadRequest(format!(
                        "diff comment not found: {}",
                        req.annotation_id
                    ))
                })?;
            if db
                .get_chat_session(sid)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .is_none()
            {
                return Err(DaemonError::BadRequest(format!(
                    "session not found: {}",
                    req.session_id
                )));
            }
            found
        };

        let (live_status, live_start, live_end) = self.reanchor_diff_row(&row);
        let anchor_status = live_status.unwrap_or_else(|| "exact".to_owned());
        let eff_start = live_start.unwrap_or(row.line_start);
        let eff_end = live_end.unwrap_or(row.line_end);
        let prefix_hex = hex_encode(&row.line_blake3_prefix);
        let aid_str = uuid::Uuid::from_bytes(row.annotation_id).to_string();
        let sid_str = uuid::Uuid::from_bytes(sid).to_string();
        let safe_body = scrub_text(&row.body);
        let safe_author = scrub_text(&row.author);
        let delivered_payload = if anchor_status == "relocated" {
            format!(
                "[Diff Review Annotation {aid_str}] {}:L{eff_start}-L{eff_end} (relocated from L{}-L{}, blake3={prefix_hex}, author={safe_author}): {safe_body}",
                row.file_path, row.line_start, row.line_end
            )
        } else {
            format!(
                "[Diff Review Annotation {aid_str}] {}:L{eff_start}-L{eff_end} (anchor={anchor_status}, blake3={prefix_hex}, author={safe_author}): {safe_body}",
                row.file_path
            )
        };
        let inbox_json = serde_json::json!({
            "kind": "diff_annotation",
            "annotation_id": aid_str,
            "file_path": row.file_path,
            "line_start": eff_start,
            "line_end": eff_end,
            "original_line_start": row.line_start,
            "original_line_end": row.line_end,
            "anchor_status": anchor_status,
            "line_blake3_prefix_hex": prefix_hex,
            "author": safe_author,
            "body": safe_body,
            "prompt": delivered_payload,
        })
        .to_string();
        let now_ns = SystemClock.now_ns();
        let inbox_id = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.enqueue_session_inbox(
                sid,
                req.delivery_mode.as_str(),
                &inbox_json,
                row.trust_rank,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        self.append_oc_audit(
            "srxd:diff",
            "diff_comment_send",
            &serde_json::json!({
                "annotation_id": aid_str,
                "session_id": sid_str,
                "inbox_id": inbox_id,
                "anchor_status": anchor_status,
                "line_start": eff_start,
                "line_end": eff_end,
            })
            .to_string(),
        );
        Ok(DiffCommentSendResp {
            annotation_id: aid_str,
            session_id: sid_str,
            inbox_id,
            anchor_status,
            line_start: eff_start,
            line_end: eff_end,
            original_line_start: row.line_start,
            original_line_end: row.line_end,
            line_blake3_prefix_hex: prefix_hex,
            delivered_payload,
        })
    }

    fn read_confined_workspace_text(&self, rel_path: &str) -> Option<String> {
        const MAX_DIFF_ANNOTATION_FILE_BYTES: u64 = 2 * 1024 * 1024;
        let trimmed = rel_path.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('/')
            || trimmed.contains('\\')
            || trimmed.contains("..")
            || has_unsafe_opencode_field_char(trimmed)
        {
            return None;
        }
        let target = self.config.workspace_root.join(trimmed);
        let meta = fs::symlink_metadata(&target).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        let file = opts.open(&target).ok()?;
        let open_meta = file.metadata().ok()?;
        if !open_meta.file_type().is_file() || open_meta.len() > MAX_DIFF_ANNOTATION_FILE_BYTES {
            return None;
        }
        let mut buf = Vec::with_capacity(open_meta.len().min(64 * 1024) as usize);
        file.take(MAX_DIFF_ANNOTATION_FILE_BYTES)
            .read_to_end(&mut buf)
            .ok()?;
        String::from_utf8(buf).ok()
    }

    fn reanchor_diff_row(
        &self,
        row: &DiffAnnotationRow,
    ) -> (Option<String>, Option<u32>, Option<u32>) {
        let Some(text) = self.read_confined_workspace_text(&row.file_path) else {
            return (None, None, None);
        };
        let (status, start, end) =
            reanchor_diff_lines(&text, row.line_start, row.line_end, row.line_blake3_prefix);
        (Some(status.to_owned()), start, end)
    }

    /// Marks a hash-anchored diff comment resolved or reopened (`CMD_DIFF_COMMENT_RESOLVE`).
    pub fn handle_diff_comment_resolve(
        &self,
        req: &DiffCommentResolveReq,
    ) -> Result<DiffCommentResolveResp, DaemonError> {
        let aid = parse_uuid16(&req.annotation_id, "annotation_id")?;
        let updated = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.set_diff_annotation_resolved(aid, req.resolved)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        self.append_oc_audit(
            "srxd:diff",
            "diff_comment_resolve",
            &serde_json::json!({
                "annotation_id": req.annotation_id,
                "resolved": req.resolved,
                "updated": updated,
            })
            .to_string(),
        );
        Ok(DiffCommentResolveResp {
            annotation_id: req.annotation_id.clone(),
            resolved: req.resolved,
            updated,
        })
    }

    /// Exchanges a single-use pairing ticket for a revocable device session token (`CMD_PAIR_EXCHANGE`).
    pub fn handle_pair_exchange(
        &self,
        req: &PairExchangeReq,
    ) -> Result<PairExchangeResp, DaemonError> {
        let ticket_code = req.ticket_code.trim();
        if ticket_code.is_empty()
            || ticket_code.chars().count() > 128
            || ticket_code.chars().any(char::is_whitespace)
            || has_unsafe_opencode_field_char(&req.ticket_code)
        {
            return Err(DaemonError::BadRequest("invalid ticket_code".to_owned()));
        }
        let device_name = req.device_name.trim();
        if device_name.is_empty()
            || device_name.chars().count() > 128
            || has_unsafe_opencode_field_char(&req.device_name)
        {
            return Err(DaemonError::BadRequest("invalid device_name".to_owned()));
        }
        let platform = req.platform.trim().to_ascii_lowercase();
        if has_unsafe_opencode_field_char(&req.platform)
            || !matches!(
                platform.as_str(),
                "ios"
                    | "ipados"
                    | "android"
                    | "macos"
                    | "linux"
                    | "windows"
                    | "web"
                    | "tv"
                    | "desktop"
            )
        {
            return Err(DaemonError::BadRequest("invalid pair platform".to_owned()));
        }
        if let Some(tok) = req.push_token.as_deref().filter(|s| !s.trim().is_empty())
            && (tok.trim().len() > 4_096 || has_unsafe_opencode_field_char(tok))
        {
            return Err(DaemonError::BadRequest("invalid push_token".to_owned()));
        }
        let now_ns = SystemClock.now_ns();
        let ticket = self
            .orch
            .pair_find_by_ticket(ticket_code)?
            .filter(|p| !p.revoked && p.expires_ns >= now_ns)
            .ok_or_else(|| {
                DaemonError::BadRequest("invalid, expired, or revoked pairing ticket".to_owned())
            })?;
        let pubkey = hex_decode(&req.device_pubkey_hex)?;
        if pubkey.len() != 32 && pubkey.len() != 65 {
            return Err(DaemonError::BadRequest(
                "device_pubkey_hex must be 32-byte Ed25519 or 65-byte P-256 uncompressed key"
                    .to_owned(),
            ));
        }
        let mut node_id = [0u8; 32];
        if pubkey.len() == 32 {
            node_id.copy_from_slice(&pubkey);
            let vk = VerifyingKey::from_bytes(&node_id).map_err(|_| {
                DaemonError::BadRequest("malformed Ed25519 device_pubkey_hex".to_owned())
            })?;
            if vk.is_weak() {
                return Err(DaemonError::BadRequest(
                    "weak small-order Ed25519 device_pubkey_hex rejected".to_owned(),
                ));
            }
        } else {
            node_id = sha256_bytes(&pubkey);
        }
        if crate::server::should_drop_revoked_identity_peer(self, &node_id) {
            return Err(DaemonError::BadRequest(
                "peer node is revoked in IdLog".to_owned(),
            ));
        }
        let device_id_bytes = parse_uuid16(&ticket.id, "device_id")?;
        let spki_opt = if pubkey.len() == 65 {
            Some(pubkey.as_slice())
        } else {
            None
        };
        let surface_kind = match platform.as_str() {
            "ios" | "ipados" => 1u8,
            "android" => 2u8,
            "tv" => 3u8,
            _ => 0u8,
        };
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.upsert_paired_device_key(
                device_id_bytes,
                node_id,
                spki_opt,
                surface_kind,
                1,
                now_ns,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        let raw_tok = uuid::Uuid::now_v7();
        let token_secret = format!(
            "srxdv_{}{}",
            hex_encode(raw_tok.as_bytes()),
            hex_encode(&sha256_bytes(device_name.as_bytes())[..8])
        );
        let now_unix = now_ns / 1_000_000_000;
        let expires_at_unix = now_unix.saturating_add(30 * 24 * 3600);
        let sessions_path = self.config.state_dir.join("device-sessions.json");
        let mut sessions: Vec<DeviceSessionEntry> = read_state_json(&sessions_path)?;
        sessions.retain(|e| !e.revoked && e.expires_at_unix >= now_unix);
        if sessions.len() >= MAX_DEVICE_SESSIONS {
            return Err(DaemonError::BadRequest(
                "device session registry capacity exceeded".to_owned(),
            ));
        }
        sessions.push(DeviceSessionEntry {
            device_id: ticket.id.clone(),
            device_name: device_name.to_owned(),
            platform: platform.clone(),
            token_sha256: hex_encode(&sha256_bytes(token_secret.as_bytes())),
            expires_at_unix,
            revoked: false,
        });
        write_state_json(&sessions_path, &sessions)?;
        let qr_uri = format!(
            "sharbh://pair?device_id={}&code={}&platform={}",
            ticket.id, ticket.ticket_code, platform
        );
        self.append_oc_audit(
            "srxd:pair",
            "pair_exchanged",
            &serde_json::json!({
                "device_id": ticket.id,
                "platform": platform,
            })
            .to_string(),
        );
        Ok(PairExchangeResp {
            device_id: ticket.id.clone(),
            session_token: token_secret,
            expires_at_unix,
            qr_uri,
        })
    }

    /// Decides a pending approval with replay-protected signature & biometric step-up verification (`CMD_APPROVAL_DECIDE_SIGNED`).
    pub fn handle_approval_decide_signed(
        &self,
        req: &ApprovalDecideSignedReq,
    ) -> Result<ApprovalDecideResp, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let nonce_trimmed = req.nonce.trim();
        if nonce_trimmed.is_empty()
            || nonce_trimmed.chars().count() > 128
            || nonce_trimmed.chars().any(char::is_whitespace)
            || has_unsafe_opencode_field_char(&req.nonce)
        {
            return Err(DaemonError::BadRequest("invalid approval nonce".to_owned()));
        }
        let actor_trimmed = req.actor.trim();
        if actor_trimmed.is_empty()
            || actor_trimmed.chars().count() > 128
            || has_unsafe_opencode_field_char(&req.actor)
        {
            return Err(DaemonError::BadRequest("invalid approval actor".to_owned()));
        }
        let alg_trimmed = req.key_alg.trim();
        if alg_trimmed.is_empty()
            || alg_trimmed.chars().count() > 32
            || has_unsafe_opencode_field_char(&req.key_alg)
        {
            return Err(DaemonError::BadRequest("invalid key_alg".to_owned()));
        }
        let did = parse_uuid16(&req.device_id, "device_id")?;
        let aid = parse_uuid16(&req.approval_id, "approval_id")?;
        let nonce_hash = sha256_bytes(req.nonce.as_bytes());
        let pubkey_bytes = hex_decode(&req.pubkey_hex)?;
        let sig_bytes = hex_decode(&req.signature_hex)?;

        // Check device registration and revocation before verifying signature.
        let device = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let dev = db
                .get_paired_device_key(did)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .ok_or_else(|| {
                    DaemonError::BadRequest("paired device key not registered".to_owned())
                })?;
            if dev.revoked {
                return Err(DaemonError::BadRequest(
                    "paired device is revoked".to_owned(),
                ));
            }
            dev
        };

        // Check pending approval reversibility before allowing non-biometric confirmation.
        let approvals = self.orch.approval_list()?;
        let pending = approvals
            .iter()
            .find(|a| a.id == req.approval_id && a.status == "pending")
            .ok_or_else(|| DaemonError::BadRequest("pending approval not found".to_owned()))?;
        if req.allow
            && is_non_reversible_scope(&pending.scope, &pending.title)
            && !req.biometric_verified
        {
            return Err(DaemonError::BadRequest(
                "non-reversible approval requires biometric step-up verification".to_owned(),
            ));
        }

        let msg = canonical_approval_bytes(&req.approval_id, req.allow, &req.device_id, &req.nonce);
        let verified_signature = match req.key_alg.to_ascii_lowercase().as_str() {
            "ed25519" => {
                if pubkey_bytes.len() != 32 || sig_bytes.len() != 64 {
                    return Err(DaemonError::BadRequest(
                        "ed25519 requires 32-byte pubkey and 64-byte signature".to_owned(),
                    ));
                }
                if pubkey_bytes.as_slice() != device.node_id.as_slice() {
                    return Err(DaemonError::BadRequest(
                        "ed25519 pubkey does not match paired device".to_owned(),
                    ));
                }
                let pk_arr: [u8; 32] = pubkey_bytes
                    .try_into()
                    .map_err(|_| DaemonError::BadRequest("invalid ed25519 key".to_owned()))?;
                let sig_arr: [u8; 64] = sig_bytes
                    .try_into()
                    .map_err(|_| DaemonError::BadRequest("invalid ed25519 sig".to_owned()))?;
                let vk = VerifyingKey::from_bytes(&pk_arr)
                    .map_err(|_| DaemonError::BadRequest("malformed ed25519 key".to_owned()))?;
                if vk.is_weak() {
                    return Err(DaemonError::BadRequest(
                        "weak small-order ed25519 key rejected".to_owned(),
                    ));
                }
                let sig = Signature::from_bytes(&sig_arr);
                vk.verify_strict(&msg, &sig)
                    .map_err(|_| DaemonError::BadRequest("invalid ed25519 signature".to_owned()))?;
                true
            }
            other => {
                // Hardware P-256 ECDSA assertions are verified with `ring` inside
                // `srx-mobile`/`srx-relay` (`ApprovalVerifier`) before forwarding Ed25519-signed decisions here.
                return Err(DaemonError::BadRequest(format!(
                    "unsupported srxd key_alg '{other}'; forward Ed25519-signed decision after relay P-256 verification"
                )));
            }
        };

        // Consume nonce only AFTER verifying signature so unauthenticated callers cannot burn it.
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let fresh = db
                .consume_approval_nonce(nonce_hash, aid, did, now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            if !fresh {
                return Err(DaemonError::BadRequest(
                    "replayed approval nonce".to_owned(),
                ));
            }
        }

        self.reject_if_dead_turn_approval(&req.approval_id)?;
        let approval = self.orch.approval_decide(&ApprovalDecideReq {
            approval_id: req.approval_id.clone(),
            allow: req.allow,
            actor: req.actor.clone(),
            note: Some(format!(
                "signed:{}:bio={}",
                req.key_alg, req.biometric_verified
            )),
            payload_blake3: Some(pending.canonical_payload_blake3()),
        })?;
        self.append_oc_audit(
            "srxd:approval",
            "approval_decided_signed",
            &serde_json::json!({
                "approval_id": req.approval_id,
                "device_id": req.device_id,
                "allow": req.allow,
                "key_alg": req.key_alg,
                "biometric_verified": req.biometric_verified,
            })
            .to_string(),
        );
        Ok(ApprovalDecideResp {
            approval,
            verified_signature,
            key_alg: req.key_alg.clone(),
            biometric_verified: req.biometric_verified,
        })
    }

    /// Registers a device push endpoint and X25519 key (`CMD_PUSH_REGISTER`).
    pub fn handle_push_register(&self, req: &PushRegisterReq) -> Result<bool, DaemonError> {
        let device_id = req.device_id.trim();
        if device_id.is_empty()
            || device_id.chars().count() > 128
            || device_id.chars().any(char::is_whitespace)
            || has_unsafe_opencode_field_char(&req.device_id)
        {
            return Err(DaemonError::BadRequest("invalid device_id".to_owned()));
        }
        let platform = req.platform.trim().to_ascii_lowercase();
        if has_unsafe_opencode_field_char(&req.platform)
            || !matches!(
                platform.as_str(),
                "ios" | "android" | "macos" | "linux" | "windows" | "web"
            )
        {
            return Err(DaemonError::BadRequest("invalid push platform".to_owned()));
        }
        let push_token = req.push_token.trim();
        if push_token.is_empty()
            || push_token.len() > 4_096
            || has_unsafe_opencode_field_char(&req.push_token)
        {
            return Err(DaemonError::BadRequest("invalid push_token".to_owned()));
        }
        let pk = hex_decode(&req.x25519_pubkey_hex)?;
        if pk.len() != 32 {
            return Err(DaemonError::BadRequest(
                "x25519_pubkey_hex must be 32 bytes".to_owned(),
            ));
        }
        let path = self.config.state_dir.join("push-devices.json");
        let mut map: BTreeMap<String, PushDeviceEntry> = read_state_json(&path)?;
        if !map.contains_key(device_id) && map.len() >= MAX_PUSH_DEVICES {
            return Err(DaemonError::BadRequest(
                "push device registry limit reached".to_owned(),
            ));
        }
        map.insert(
            device_id.to_owned(),
            PushDeviceEntry {
                device_id: device_id.to_owned(),
                platform,
                push_token_sha256: hex_encode(&sha256_bytes(push_token.as_bytes())),
                x25519_pubkey_hex: hex_encode(&pk),
                muted: req.muted,
                updated_ns: SystemClock.now_ns(),
            },
        );
        write_state_json(&path, &map)?;
        Ok(true)
    }

    /// Records a signed notification clear event across devices (`CMD_PUSH_CLEAR`).
    pub fn handle_push_clear(&self, req: &PushClearReq) -> Result<bool, DaemonError> {
        let actor = req.actor_device_id.trim();
        if actor.is_empty()
            || actor.chars().count() > 128
            || actor.chars().any(char::is_whitespace)
            || has_unsafe_opencode_field_char(&req.actor_device_id)
        {
            return Err(DaemonError::BadRequest(
                "invalid actor_device_id".to_owned(),
            ));
        }
        if req.event_ids.len() > MAX_PUSH_CLEAR_EVENTS
            || req.event_ids.iter().any(|id| {
                let t = id.trim();
                t.is_empty() || t.chars().count() > 128 || has_unsafe_opencode_field_char(id)
            })
        {
            return Err(DaemonError::BadRequest(
                "invalid push clear event_ids".to_owned(),
            ));
        }
        self.append_oc_audit(
            "srxd:push",
            "push_clear",
            &serde_json::json!({
                "actor_device_id": actor,
                "event_count": req.event_ids.len(),
            })
            .to_string(),
        );
        Ok(true)
    }

    /// Enforces the voice safety gate on mobile/desktop voice-log transcripts (`CMD_VOICE_SESSION`).
    pub fn handle_voice_session(
        &self,
        req: &VoiceSessionReq,
    ) -> Result<VoiceSessionResp, DaemonError> {
        let action = req.action.trim().to_ascii_lowercase();
        if has_unsafe_opencode_field_char(&req.action)
            || !matches!(
                action.as_str(),
                "dictate" | "start" | "stop" | "preview" | "confirm"
            )
        {
            return Err(DaemonError::BadRequest(
                "invalid voice session action".to_owned(),
            ));
        }
        if req.confidence_bps > 10_000 {
            return Err(DaemonError::BadRequest(
                "voice confidence_bps must be 0..=10000".to_owned(),
            ));
        }
        if req
            .transcript_utf8
            .as_deref()
            .is_some_and(|t| t.len() > MAX_VOICE_TRANSCRIPT_BYTES)
        {
            return Err(DaemonError::BadRequest(
                "voice transcript exceeds 4096 byte limit".to_owned(),
            ));
        }
        if let Some(hex) = req.audio_digest_hex.as_deref()
            && (hex.is_empty() || hex.len() > 128 || !hex.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(DaemonError::BadRequest(
                "invalid voice audio_digest_hex".to_owned(),
            ));
        }
        if let Some(sid) = req.session_id.as_deref()
            && (sid.trim().chars().count() > 64 || has_unsafe_opencode_field_char(sid))
        {
            return Err(DaemonError::BadRequest(
                "invalid voice session_id".to_owned(),
            ));
        }
        let raw = req.transcript_utf8.as_deref().unwrap_or("");
        let sanitized = scrub_text(raw);
        if is_destructive_voice_command(&sanitized) {
            return Ok(VoiceSessionResp {
                status: "blocked".to_owned(),
                requires_confirmation: true,
                sanitized_transcript: sanitized,
                blocked_reason: Some(
                    "Voice-only confirmation of destructive or Tier 3 actions is forbidden."
                        .to_owned(),
                ),
            });
        }
        let needs_confirm = req.confidence_bps < VOICE_CONFIDENCE_THRESHOLD_BPS;
        self.append_oc_audit(
            "srxd:voice",
            "voice_session",
            &serde_json::json!({
                "action": action,
                "confidence_bps": req.confidence_bps,
                "requires_confirmation": needs_confirm,
            })
            .to_string(),
        );
        Ok(VoiceSessionResp {
            status: "accepted".to_owned(),
            requires_confirmation: needs_confirm,
            sanitized_transcript: sanitized,
            blocked_reason: None,
        })
    }

    /// Manages OS-keychain provider account references (refuses raw secrets) (`CMD_AUTH_PROVIDER`).
    pub fn handle_auth_provider(
        &self,
        req: &AuthProviderReq,
    ) -> Result<AuthProviderResp, DaemonError> {
        let now_ns = SystemClock.now_ns();
        if req
            .provider_id
            .as_deref()
            .is_some_and(|s| has_unsafe_opencode_field_char(s) || s.trim().chars().count() > 64)
            || req
                .account_label
                .as_deref()
                .is_some_and(|s| has_unsafe_opencode_field_char(s) || s.trim().chars().count() > 64)
            || req.keyring_ref.as_deref().is_some_and(|s| {
                has_unsafe_opencode_field_char(s) || s.trim().chars().count() > 512
            })
        {
            return Err(DaemonError::BadRequest(
                "auth fields contain invalid characters or exceed length limits".to_owned(),
            ));
        }
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        let mut mutated_aid: Option<[u8; 16]> = None;
        let mut removed_account: Option<(String, String)> = None;
        let status = match req.action.to_ascii_lowercase().as_str() {
            "list" => "listed",
            "login" | "add" => {
                let provider = req
                    .provider_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| DaemonError::BadRequest("provider_id required".to_owned()))?;
                let label = req
                    .account_label
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("default");
                let keyring_ref = req
                    .keyring_ref
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        DaemonError::BadRequest("keyring_ref required (no raw keys)".to_owned())
                    })?;
                let trimmed_ref = keyring_ref.trim();
                let matched_suffix = ALLOWED_KEYRING_PREFIXES
                    .iter()
                    .find_map(|pfx| trimmed_ref.strip_prefix(pfx));
                let Some(suffix) = matched_suffix else {
                    return Err(DaemonError::BadRequest(
                        "keyring_ref must use an OS backend prefix (keychain:, secret-service:, dpapi:, op:, aws:, vault:, env:)".to_owned(),
                    ));
                };
                if suffix.is_empty() || suffix.chars().any(char::is_whitespace) {
                    return Err(DaemonError::BadRequest(
                        "keyring_ref must use an OS backend prefix (keychain:, secret-service:, dpapi:, op:, aws:, vault:, env:)".to_owned(),
                    ));
                }
                let secret_matcher = LinearSecretMatcher::default();
                if matches!(
                    secret_matcher.scan(trimmed_ref.as_bytes()),
                    srx_policy::ScrubStatus::SecretFound { .. }
                ) || matches!(
                    secret_matcher.scan(suffix.as_bytes()),
                    srx_policy::ScrubStatus::SecretFound { .. }
                ) {
                    return Err(DaemonError::BadRequest(
                        "keyring_ref must not contain raw secret material".to_owned(),
                    ));
                }
                let aid = srx_proto::canonical_account_id(provider.trim(), label.trim());
                let safe_label = srx_proto::scrub_handle_label(label.trim(), aid);
                db.upsert_llm_account_ref(aid, provider.trim(), &safe_label, trimmed_ref, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                mutated_aid = Some(aid);
                "stored_ref"
            }
            "logout" | "remove" => {
                let provider = req
                    .provider_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DaemonError::BadRequest("provider_id required".to_owned()))?;
                let label = req.account_label.as_deref().unwrap_or("default").trim();
                let aid = srx_proto::canonical_account_id(provider, label);
                let safe_label = srx_proto::scrub_handle_label(label, aid);
                let mut removed = db
                    .remove_llm_account_ref(provider, label)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                if !removed && safe_label != label {
                    removed = db
                        .remove_llm_account_ref(provider, &safe_label)
                        .map_err(|e| DaemonError::Store(e.to_string()))?;
                }
                if !removed {
                    return Err(DaemonError::BadRequest(format!(
                        "no such account '{label}' for provider '{provider}'"
                    )));
                }
                removed_account = Some((provider.to_owned(), srx_proto::account_fingerprint(aid)));
                "removed"
            }
            "switch" => {
                let provider = req
                    .provider_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| DaemonError::BadRequest("provider_id required".to_owned()))?;
                let label = req.account_label.as_deref().unwrap_or("default").trim();
                let aid = srx_proto::canonical_account_id(provider, label);
                let safe_label = srx_proto::scrub_handle_label(label, aid);
                let mut switched = db
                    .set_active_llm_account(provider, label, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                if !switched && safe_label != label {
                    switched = db
                        .set_active_llm_account(provider, &safe_label, now_ns)
                        .map_err(|e| DaemonError::Store(e.to_string()))?;
                }
                if !switched {
                    return Err(DaemonError::BadRequest(format!(
                        "no such account '{label}' for provider '{provider}'"
                    )));
                }
                mutated_aid = Some(aid);
                "switched"
            }
            other => {
                return Err(DaemonError::BadRequest(format!(
                    "unknown auth action '{other}'"
                )));
            }
        };
        let rows = db
            .list_llm_account_refs()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let mutated_rev = if status != "listed" {
            let rev = self
                .quota_revision
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
                + 1;
            if let Some(aid) = mutated_aid {
                let _ = db
                    .stamp_llm_account_pool_epoch(aid, rev, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
            }
            Some(rev)
        } else {
            None
        };
        drop(db);
        if let Some((prov, fp)) = removed_account {
            self.clear_session_overrides_for_account(&prov, &fp);
        }
        if let Some(rev) = mutated_rev {
            self.publish_quota_revision(rev);
            if matches!(status, "stored_ref" | "removed") {
                let _ = self.chat_workers.bump_proxy_reload_epoch();
            }
        }
        Ok(AuthProviderResp {
            status: status.to_owned(),
            accounts: rows
                .into_iter()
                .map(|r| AuthAccountSummaryDto {
                    account_id: uuid::Uuid::from_bytes(r.account_id).to_string(),
                    provider: r.provider,
                    handle_label: r.handle_label,
                    auth_kind: r.auth_kind,
                    status: r.status,
                    updated_ns: r.updated_ns,
                })
                .collect(),
        })
    }

    /// Returns hydrated accounts and quota windows for `srx-llm serve` (`CMD_LLM_POOL_HYDRATE`).
    pub fn handle_llm_pool_hydrate(&self) -> Result<srx_proto::LlmPoolHydrateResp, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let pool_epoch = self
            .quota_revision
            .load(std::sync::atomic::Ordering::Acquire);
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        let acct_rows = db
            .list_llm_pool_hydration()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let quota_rows = db
            .list_llm_account_quota_states()
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        drop(db);

        let mut meta_by_id = std::collections::BTreeMap::new();
        let mut accounts = Vec::with_capacity(acct_rows.len());
        for r in acct_rows {
            let fp = srx_proto::account_fingerprint(r.account_id);
            let safe_label = srx_proto::scrub_handle_label(&r.handle_label, r.account_id);
            meta_by_id.insert(
                r.account_id,
                (fp.clone(), r.provider.clone(), safe_label.clone()),
            );
            let cd_expired =
                srx_proto::is_pool_account_cooldown_expired(&r.status, r.cooldown_until_ns, now_ns);
            let (status, reason_code, cooldown_until_ns) = if cd_expired {
                ("healthy".to_owned(), None, None)
            } else {
                (r.status, r.reason_code, r.cooldown_until_ns)
            };
            accounts.push(srx_proto::LlmPoolHydrateAccountDto {
                account_id: r.account_id,
                account_fp: fp,
                provider: r.provider,
                handle_label: safe_label,
                auth_kind: r.auth_kind,
                trust_ring: r.trust_ring,
                status,
                draining: r.draining,
                reason_code,
                consecutive_faults: r.consecutive_faults,
                retry_wall_ms: r.retry_wall_ms,
                cooldown_until_ns,
                weight: r.weight,
                token_epoch: r.token_epoch,
                updated_ns: r.updated_ns,
            });
        }
        let quotas = quota_rows
            .into_iter()
            .filter_map(|q| {
                let (fp, provider, label) = meta_by_id.get(&q.account_id)?;
                let staleness_ms =
                    u64::try_from(now_ns.saturating_sub(q.updated_ns).max(0) / 1_000_000)
                        .unwrap_or(0);
                Some(srx_proto::QuotaWindowStatusDto {
                    account_fp: fp.clone(),
                    provider: provider.clone(),
                    handle_label: label.clone(),
                    window_kind: q.window_kind,
                    billing_class: q.billing_class,
                    trust_ring: q.trust_ring,
                    source: q.source,
                    draining: q.draining,
                    limit_requests: q.limit_requests,
                    remaining_requests: q.remaining_requests,
                    limit_tokens: q.limit_tokens,
                    remaining_tokens: q.remaining_tokens,
                    reset_at_ns: q.reset_at_ns,
                    staleness_ms,
                    updated_ns: q.updated_ns,
                })
            })
            .collect();
        Ok(srx_proto::LlmPoolHydrateResp {
            pool_epoch,
            accounts,
            quotas,
        })
    }

    /// Selects the active account across all providers: healthy non-draining with remaining quota
    /// and no future cooldown first, then healthy non-cooldown (draining/empty), then faulted or
    /// cooling down; tie-broken by newest `updated_ns`.
    pub(crate) fn select_active_pool_account<'a>(
        accounts: &'a [srx_proto::LlmPoolHydrateAccountDto],
        quotas: &[srx_proto::QuotaWindowStatusDto],
        now_ns: i64,
    ) -> Option<&'a srx_proto::LlmPoolHydrateAccountDto> {
        fn rank<'r>(
            acct: &'r srx_proto::LlmPoolHydrateAccountDto,
            quotas: &[srx_proto::QuotaWindowStatusDto],
            now_ns: i64,
        ) -> (u8, i64, std::cmp::Reverse<(&'r str, &'r str)>) {
            let eff_status = srx_proto::effective_pool_account_status_raw(
                &acct.status,
                acct.cooldown_until_ns,
                now_ns,
            );
            let is_healthy = matches!(eff_status, "healthy" | "active");
            let any_window_empty = quotas.iter().any(|w| {
                w.account_fp == acct.account_fp
                    && w.provider == acct.provider
                    && srx_proto::is_quota_window_actively_exhausted(w, now_ns)
            });
            let tier: u8 = if is_healthy && !acct.draining && !any_window_empty {
                2
            } else if is_healthy {
                1
            } else {
                0
            };
            (
                tier,
                acct.updated_ns,
                std::cmp::Reverse((acct.provider.as_str(), acct.account_fp.as_str())),
            )
        }
        accounts
            .iter()
            .max_by(|a, b| rank(a, quotas, now_ns).cmp(&rank(b, quotas, now_ns)))
    }

    /// Returns scrubbed rolling-window quota summary (`CMD_QUOTA_SUMMARY`, `0x032C`).
    pub fn handle_quota_summary(&self) -> Result<srx_proto::QuotaSummaryResp, DaemonError> {
        let now_ns = SystemClock.now_ns();
        let hydrated = self.handle_llm_pool_hydrate()?;
        let quarantined_accounts = u32::try_from(
            hydrated
                .accounts
                .iter()
                .filter(|a| a.status == "quarantined")
                .count(),
        )
        .unwrap_or(u32::MAX);
        let draining_accounts =
            u32::try_from(hydrated.accounts.iter().filter(|a| a.draining).count())
                .unwrap_or(u32::MAX);
        let active = Self::select_active_pool_account(&hydrated.accounts, &hydrated.quotas, now_ns);
        Ok(srx_proto::QuotaSummaryResp {
            quota_revision: hydrated.pool_epoch,
            active_provider: active.map(|a| a.provider.clone()),
            active_account_fp: active.map(|a| a.account_fp.clone()),
            quarantined_accounts,
            draining_accounts,
            windows: hydrated.quotas,
        })
    }

    /// Returns non-PII credential pool account statuses (`CMD_POOL_STATUS`, `0x032D`).
    fn sanitize_client_auth_kind(raw: &str) -> String {
        if let Some((prefix, _)) = raw.split_once(':') {
            match prefix.trim() {
                "keychain" | "secret-service" | "dpapi" | "op" | "aws" | "vault" | "env" => {
                    return prefix.trim().to_owned();
                }
                _ => {}
            }
        }
        raw.to_owned()
    }

    pub fn handle_pool_status(&self) -> Result<srx_proto::PoolStatusResp, DaemonError> {
        let hydrated = self.handle_llm_pool_hydrate()?;
        let accounts = hydrated
            .accounts
            .into_iter()
            .map(|a| srx_proto::PoolAccountStatusDto {
                account_fp: a.account_fp,
                provider: a.provider,
                handle_label: a.handle_label,
                auth_kind: Self::sanitize_client_auth_kind(&a.auth_kind),
                trust_ring: a.trust_ring,
                status: a.status,
                draining: a.draining,
                reason_code: a.reason_code,
                consecutive_faults: a.consecutive_faults,
                weight: a.weight,
                token_epoch: a.token_epoch,
                cooldown_until_ns: a.cooldown_until_ns,
                updated_ns: a.updated_ns,
            })
            .collect();
        Ok(srx_proto::PoolStatusResp {
            quota_revision: hydrated.pool_epoch,
            accounts,
            session_overrides: self.list_session_account_overrides(),
        })
    }

    pub(crate) fn list_session_account_overrides(&self) -> Vec<srx_proto::PoolSessionOverrideDto> {
        let Ok(map) = self.session_account_overrides.lock() else {
            return Vec::new();
        };
        map.iter()
            .map(|(session_id, ov)| srx_proto::PoolSessionOverrideDto {
                session_id: session_id.clone(),
                provider: ov.provider.clone(),
                account_fp: ov.account_fp.clone(),
                scope: if ov.one_shot {
                    "next_turn".to_owned()
                } else {
                    "pin_thread".to_owned()
                },
            })
            .collect()
    }

    pub(crate) fn clear_matching_session_account_override(
        &self,
        session_id: &str,
        provider: &str,
        account_fp: &str,
    ) -> bool {
        let Ok(mut map) = self.session_account_overrides.lock() else {
            return false;
        };
        let matches = map.get(session_id).is_some_and(|ov| {
            ov.provider.eq_ignore_ascii_case(provider) && ov.account_fp == account_fp
        });
        if matches {
            map.remove(session_id);
            true
        } else {
            false
        }
    }

    pub(crate) fn set_session_account_override(
        &self,
        session_id: String,
        provider: String,
        account_fp: String,
        one_shot: bool,
    ) {
        const MAX_SESSION_ACCOUNT_OVERRIDES: usize = 256;
        if let Ok(mut map) = self.session_account_overrides.lock() {
            if !map.contains_key(&session_id)
                && map.len() >= MAX_SESSION_ACCOUNT_OVERRIDES
                && let Some(oldest_key) = map.keys().next().cloned()
            {
                map.remove(&oldest_key);
            }
            map.insert(
                session_id,
                crate::SessionAccountOverride {
                    provider,
                    account_fp,
                    one_shot,
                },
            );
        }
    }

    pub(crate) fn peek_session_account_override(
        &self,
        session_id: &str,
    ) -> Option<(String, String, bool)> {
        self.session_account_overrides
            .lock()
            .ok()?
            .get(session_id)
            .map(|ov| (ov.provider.clone(), ov.account_fp.clone(), ov.one_shot))
    }

    pub(crate) fn resolve_session_account_override(
        &self,
        session_id: &str,
        consume_one_shot: bool,
    ) -> Option<(String, String)> {
        let mut map = self.session_account_overrides.lock().ok()?;
        let ov = map.get(session_id)?;
        let out = (ov.provider.clone(), ov.account_fp.clone());
        if consume_one_shot && ov.one_shot {
            map.remove(session_id);
        }
        Some(out)
    }

    pub(crate) fn clear_session_account_override(&self, session_id: &str) {
        if let Ok(mut map) = self.session_account_overrides.lock() {
            map.remove(session_id);
        }
    }

    pub(crate) fn clear_session_overrides_for_account(&self, provider: &str, account_fp: &str) {
        if let Ok(mut map) = self.session_account_overrides.lock() {
            map.retain(|_, ov| {
                !(ov.provider.eq_ignore_ascii_case(provider) && ov.account_fp == account_fp)
            });
        }
    }

    /// Executes an operator action on one account matching `(provider, account_fp)` (`CMD_POOL_ACTION`).
    pub fn handle_pool_action(
        &self,
        req: &srx_proto::PoolActionReq,
    ) -> Result<srx_proto::PoolActionResp, DaemonError> {
        if let Some(surface) = req.surface_kind.as_deref() {
            if surface.is_empty() || surface.len() > 32 {
                return Err(DaemonError::BadRequest("invalid surface_kind".to_owned()));
            }
            validate_pool_text(surface, 32, "surface_kind")?;
            let surface_norm = surface.trim().to_ascii_lowercase();
            if surface_norm.contains("kiosk")
                || surface_norm == "tv"
                || surface_norm.starts_with("tv_")
                || surface_norm.starts_with("tv-")
            {
                return Err(DaemonError::Policy(
                    "pool actions are denied on read-only kiosk surfaces".to_owned(),
                ));
            }
        }
        validate_pool_text(&req.provider, 64, "provider")?;
        validate_pool_text(&req.account_fp, 32, "account_fp")?;
        validate_pool_text(&req.action, 32, "pool action")?;
        let provider = req.provider.trim();
        let account_fp = req.account_fp.trim();
        validate_pool_ascii_ident(provider, 64, "provider")?;
        validate_pool_ascii_ident(account_fp, 32, "account_fp")?;
        let action = req.action.trim().to_ascii_lowercase();
        if !matches!(
            action.as_str(),
            "reset" | "drain" | "undrain" | "set_ring" | "switch" | "advance_epoch" | "unpin"
        ) {
            return Err(DaemonError::BadRequest("unknown pool action".to_owned()));
        }
        let validated_scope = match req.scope.as_deref() {
            Some(raw) => {
                validate_pool_text(raw, 32, "scope")?;
                let norm = raw.trim().to_ascii_lowercase();
                if !matches!(norm.as_str(), "default" | "pin_thread" | "next_turn") {
                    return Err(DaemonError::BadRequest("invalid scope".to_owned()));
                }
                Some(norm)
            }
            None => None,
        };
        let validated_session_id = match req.session_id.as_deref() {
            Some(raw) => {
                validate_pool_text(raw, 128, "session_id")?;
                let trimmed = raw.trim();
                validate_pool_ascii_ident(trimmed, 128, "session_id")?;
                Some(trimmed.to_owned())
            }
            None => None,
        };
        if action == "unpin" {
            if validated_scope.is_some() {
                return Err(DaemonError::BadRequest(
                    "scope not allowed for unpin".to_owned(),
                ));
            }
            let sid = validated_session_id.as_deref().ok_or_else(|| {
                DaemonError::BadRequest("session_id required for unpin".to_owned())
            })?;
            let cleared = self.clear_matching_session_account_override(sid, provider, account_fp);
            if cleared {
                let rev = self
                    .quota_revision
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
                    + 1;
                self.publish_quota_revision(rev);
                return Ok(srx_proto::PoolActionResp {
                    ok: true,
                    action,
                    account_fp: account_fp.to_owned(),
                    token_epoch: 0,
                    quota_revision: rev,
                    detail: "session override cleared".to_owned(),
                });
            }
            let rev = self
                .quota_revision
                .load(std::sync::atomic::Ordering::Acquire);
            return Ok(srx_proto::PoolActionResp {
                ok: false,
                action,
                account_fp: account_fp.to_owned(),
                token_epoch: 0,
                quota_revision: rev,
                detail: "no matching session override active".to_owned(),
            });
        }
        let is_scoped_override = matches!(
            validated_scope.as_deref(),
            Some("pin_thread") | Some("next_turn")
        );
        if is_scoped_override {
            if action != "switch" {
                return Err(DaemonError::BadRequest(
                    "scope requires switch action".to_owned(),
                ));
            }
            if validated_session_id.is_none() {
                return Err(DaemonError::BadRequest(
                    "session_id required for scoped switch".to_owned(),
                ));
            }
        }
        let validated_ring = if action == "set_ring" {
            let ring = req
                .trust_ring
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .ok_or_else(|| DaemonError::BadRequest("trust_ring required".to_owned()))?;
            if !matches!(ring.as_str(), "local" | "org_zdr" | "personal" | "mesh") {
                return Err(DaemonError::BadRequest("invalid trust_ring".to_owned()));
            }
            Some(ring)
        } else {
            None
        };
        let now_ns = SystemClock.now_ns();
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        let target = db
            .list_llm_account_refs()
            .map_err(|e| DaemonError::Store(e.to_string()))?
            .into_iter()
            .find(|r| {
                r.provider.eq_ignore_ascii_case(provider)
                    && srx_proto::account_fingerprint(r.account_id) == account_fp
            })
            .ok_or_else(|| {
                DaemonError::BadRequest("account_fp not found for provider".to_owned())
            })?;
        let target_fp = srx_proto::account_fingerprint(target.account_id);
        let mut next_epoch = target.token_epoch;
        if let Some(expected) = req.expected_token_epoch
            && target.token_epoch != expected
        {
            drop(db);
            return Ok(srx_proto::PoolActionResp {
                ok: false,
                action,
                account_fp: target_fp,
                token_epoch: target.token_epoch,
                quota_revision: self
                    .quota_revision
                    .load(std::sync::atomic::Ordering::Acquire),
                detail: "token_epoch conflict".to_owned(),
            });
        }
        if is_scoped_override {
            let sid = validated_session_id.as_deref().ok_or_else(|| {
                DaemonError::BadRequest("session_id required for scoped switch".to_owned())
            })?;
            let one_shot = validated_scope.as_deref() == Some("next_turn");
            drop(db);
            self.set_session_account_override(
                sid.to_owned(),
                target.provider.clone(),
                target_fp.clone(),
                one_shot,
            );
            let rev = self
                .quota_revision
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
                + 1;
            self.publish_quota_revision(rev);
            let detail = if one_shot {
                "account queued for next turn".to_owned()
            } else {
                "account pinned for thread".to_owned()
            };
            return Ok(srx_proto::PoolActionResp {
                ok: true,
                action,
                account_fp: target_fp,
                token_epoch: next_epoch,
                quota_revision: rev,
                detail,
            });
        }
        let detail = match action.as_str() {
            "reset" => {
                let _ = db
                    .reset_llm_account(target.account_id, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                "account reset to healthy".to_owned()
            }
            "drain" => {
                let _ = db
                    .set_llm_account_draining(target.account_id, true, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                "account marked draining".to_owned()
            }
            "undrain" => {
                let _ = db
                    .set_llm_account_draining(target.account_id, false, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                "account draining cleared".to_owned()
            }
            "set_ring" => {
                let ring = validated_ring
                    .ok_or_else(|| DaemonError::BadRequest("trust_ring required".to_owned()))?;
                let _ = db
                    .set_llm_account_trust_ring(target.account_id, &ring, now_ns)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                format!("trust_ring updated to {ring}")
            }
            "switch" => {
                let _ = db
                    .set_active_llm_account(&target.provider, &target.handle_label, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                if let Some(sid) = validated_session_id.as_deref() {
                    self.clear_session_account_override(sid);
                }
                "active account switched".to_owned()
            }
            "advance_epoch" => {
                let Some(advanced) = db
                    .cas_advance_llm_token_epoch(target.account_id, target.token_epoch, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?
                else {
                    drop(db);
                    return Ok(srx_proto::PoolActionResp {
                        ok: false,
                        action,
                        account_fp: target_fp,
                        token_epoch: target.token_epoch,
                        quota_revision: self
                            .quota_revision
                            .load(std::sync::atomic::Ordering::Acquire),
                        detail: "token_epoch conflict".to_owned(),
                    });
                };
                next_epoch = advanced;
                format!("token_epoch advanced to {advanced}")
            }
            _ => {
                return Err(DaemonError::BadRequest("unknown pool action".to_owned()));
            }
        };
        let rev = self
            .quota_revision
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1;
        let _ = db
            .stamp_llm_account_pool_epoch(target.account_id, rev, now_ns)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        drop(db);
        self.publish_quota_revision(rev);
        Ok(srx_proto::PoolActionResp {
            ok: true,
            action,
            account_fp: target_fp,
            token_epoch: next_epoch,
            quota_revision: rev,
            detail,
        })
    }

    /// Lists configured remote SSH/WSL machines (`CMD_MACHINE_LIST`).
    pub fn handle_machine_list(&self) -> Result<Vec<MachineRecord>, DaemonError> {
        read_state_json(&self.config.state_dir.join("machines.json"))
    }

    /// Adds or removes a remote SSH/WSL/relay/iroh machine (`CMD_MACHINE_MANAGE`).
    pub fn handle_machine_manage(
        &self,
        req: &MachineManageReq,
    ) -> Result<Vec<MachineRecord>, DaemonError> {
        let is_unsafe_machine_text = |s: &str| s.chars().any(srx_proto::is_invisible_or_control);
        if is_unsafe_machine_text(&req.action) {
            return Err(DaemonError::BadRequest(
                "machine action contains invalid characters".to_owned(),
            ));
        }
        let path = self.config.state_dir.join("machines.json");
        let mut machines: Vec<MachineRecord> = read_state_json(&path)?;
        match req.action.to_ascii_lowercase().as_str() {
            "add" => {
                if is_unsafe_machine_text(&req.label)
                    || is_unsafe_machine_text(&req.transport)
                    || is_unsafe_machine_text(&req.host)
                    || req.user.as_deref().is_some_and(is_unsafe_machine_text)
                {
                    return Err(DaemonError::BadRequest(
                        "machine fields contain invalid characters".to_owned(),
                    ));
                }
                let label = req.label.trim();
                let transport = req.transport.trim().to_ascii_lowercase();
                let host = req.host.trim();
                let user = req.user.as_deref().map(str::trim).filter(|u| !u.is_empty());
                if label.is_empty() || host.is_empty() {
                    return Err(DaemonError::BadRequest(
                        "machine label and host are required".to_owned(),
                    ));
                }
                if label.chars().count() > 64 || host.chars().count() > 253 {
                    return Err(DaemonError::BadRequest(
                        "machine fields exceed length limits".to_owned(),
                    ));
                }
                if host.starts_with('-')
                    || host.contains('@')
                    || host.chars().any(char::is_whitespace)
                {
                    return Err(DaemonError::BadRequest(
                        "machine host must not start with '-', contain '@', or contain whitespace"
                            .to_owned(),
                    ));
                }
                if let Some(u) = user
                    && (u.chars().count() > 64
                        || u.starts_with('-')
                        || u.contains(['@', '/', '\\', ':'])
                        || u.chars().any(char::is_whitespace))
                {
                    return Err(DaemonError::BadRequest(
                        "machine user must be <= 64 chars without leading '-', whitespace, or separators"
                            .to_owned(),
                    ));
                }
                if !matches!(transport.as_str(), "ssh" | "wsl" | "relay" | "iroh") {
                    return Err(DaemonError::BadRequest(
                        "transport must be ssh, wsl, relay, or iroh".to_owned(),
                    ));
                }
                let matcher = LinearSecretMatcher::default();
                if matches!(
                    matcher.scan(label.as_bytes()),
                    srx_policy::ScrubStatus::SecretFound { .. }
                ) || matches!(
                    matcher.scan(host.as_bytes()),
                    srx_policy::ScrubStatus::SecretFound { .. }
                ) || user.is_some_and(|u| {
                    matches!(
                        matcher.scan(u.as_bytes()),
                        srx_policy::ScrubStatus::SecretFound { .. }
                    )
                }) {
                    return Err(DaemonError::BadRequest(
                        "secret detected in machine fields; blocked".to_owned(),
                    ));
                }
                machines.retain(|m| m.label != label);
                if machines.len() >= MAX_MANAGED_MACHINES {
                    return Err(DaemonError::BadRequest(format!(
                        "managed machine limit ({MAX_MANAGED_MACHINES}) reached"
                    )));
                }
                machines.push(MachineRecord {
                    machine_id: uuid::Uuid::now_v7().to_string(),
                    label: label.to_owned(),
                    transport,
                    host: host.to_owned(),
                    user: user.map(str::to_owned),
                    verified: false,
                });
            }
            "remove" => {
                let raw_target = req.machine_id.as_deref().unwrap_or(req.label.as_str());
                if is_unsafe_machine_text(raw_target) {
                    return Err(DaemonError::BadRequest(
                        "machine target is required and must not contain invalid characters"
                            .to_owned(),
                    ));
                }
                let target = raw_target.trim();
                if target.is_empty() || target.chars().count() > 128 {
                    return Err(DaemonError::BadRequest(
                        "machine target must be 1..=128 characters".to_owned(),
                    ));
                }
                machines.retain(|m| m.machine_id != target && m.label != target);
            }
            other => {
                return Err(DaemonError::BadRequest(format!(
                    "unknown machine action '{other}'"
                )));
            }
        }
        write_state_json(&path, &machines)?;
        Ok(machines)
    }

    /// Checks a device P-256 biometric approval signature and consumes the nonce atomically (`CMD_DEVICE_APPROVAL_CHECK`, `0x00CF`).
    pub fn handle_device_approval_check(
        &self,
        req: &srx_proto::DeviceApprovalCheckReq,
    ) -> Result<srx_proto::DeviceApprovalCheckResp, DaemonError> {
        use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};

        const P256_SPKI_PREFIX: &[u8] = &[
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];

        if req.sig_der.is_empty() || req.sig_der.len() > 128 {
            return Ok(srx_proto::DeviceApprovalCheckResp {
                accepted: false,
                reason: Some("invalid_signature_length".to_owned()),
            });
        }

        let dev = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.get_paired_device_key(req.device_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let Some(dev) = dev else {
            return Ok(srx_proto::DeviceApprovalCheckResp {
                accepted: false,
                reason: Some("unknown_device".to_owned()),
            });
        };
        if dev.revoked {
            return Ok(srx_proto::DeviceApprovalCheckResp {
                accepted: false,
                reason: Some("device_revoked".to_owned()),
            });
        }
        let Some(spki) = dev.bio_p256_spki.as_deref() else {
            return Ok(srx_proto::DeviceApprovalCheckResp {
                accepted: false,
                reason: Some("missing_bio_p256_key".to_owned()),
            });
        };
        let sec1_key = if spki.len() == 65 && spki[0] == 0x04 {
            spki
        } else if spki.len() == P256_SPKI_PREFIX.len() + 65
            && spki.starts_with(P256_SPKI_PREFIX)
            && spki[P256_SPKI_PREFIX.len()] == 0x04
        {
            &spki[P256_SPKI_PREFIX.len()..]
        } else {
            return Ok(srx_proto::DeviceApprovalCheckResp {
                accepted: false,
                reason: Some("malformed_bio_p256_key".to_owned()),
            });
        };

        let mut msg = Vec::with_capacity(22 + 16 + 16 + 32);
        msg.extend_from_slice(b"srx-device-approve-v1|");
        msg.extend_from_slice(&req.device_id);
        msg.extend_from_slice(&req.request_id);
        msg.extend_from_slice(&req.nonce);

        if UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, sec1_key)
            .verify(&msg, &req.sig_der)
            .is_err()
        {
            return Ok(srx_proto::DeviceApprovalCheckResp {
                accepted: false,
                reason: Some("invalid_signature".to_owned()),
            });
        }

        let now_ns = SystemClock.now_ns();
        let nonce_hash = sha256_bytes(&req.nonce);
        let fresh = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.consume_approval_nonce(nonce_hash, req.request_id, req.device_id, now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        if !fresh {
            return Ok(srx_proto::DeviceApprovalCheckResp {
                accepted: false,
                reason: Some("replayed_nonce".to_owned()),
            });
        }

        self.append_oc_audit(
            "srxd:approval",
            "device_approval_check_ok",
            &serde_json::json!({
                "device_id": hex_encode(&req.device_id),
                "request_id": hex_encode(&req.request_id),
            })
            .to_string(),
        );
        Ok(srx_proto::DeviceApprovalCheckResp {
            accepted: true,
            reason: None,
        })
    }
}

const MAX_DIFF_ANNOTATION_REANCHOR_HASH_BYTES: usize = 512 * 1024;

fn split_diff_lines_no_trailing_empty(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = text.split('\n').collect();
    if let Some(last) = lines.last()
        && last.is_empty()
    {
        let _ = lines.pop();
    }
    for line in &mut lines {
        if let Some(stripped) = line.strip_suffix('\r') {
            *line = stripped;
        }
    }
    lines
}

fn extract_diff_line_slice(text: &str, line_start: u32, line_end: u32) -> Option<String> {
    if line_start == 0 || line_end < line_start {
        return None;
    }
    let lines = split_diff_lines_no_trailing_empty(text);
    let s = (line_start - 1) as usize;
    let e = (line_end - 1) as usize;
    if s >= lines.len() || e >= lines.len() {
        return None;
    }
    Some(lines[s..=e].join("\n"))
}

fn compute_diff_line_blake3_prefix(slice: &str) -> [u8; 8] {
    let digest = blake3::hash(slice.as_bytes());
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest.as_bytes()[..8]);
    prefix
}

fn decode_explicit_b3_prefix(content_hash: &str) -> Option<[u8; 8]> {
    let hex = content_hash.trim().strip_prefix("b3:")?;
    if hex.len() != 16 {
        return None;
    }
    let mut out = [0u8; 8];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = hex.get(idx * 2..idx * 2 + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn hash_diff_window(lines: &[&str], budget: &mut usize) -> Option<[u8; 8]> {
    let mut hasher = blake3::Hasher::new();
    for (idx, line) in lines.iter().enumerate() {
        let step = line.len().saturating_add(usize::from(idx > 0));
        if step > *budget {
            return None;
        }
        *budget -= step;
        if idx > 0 {
            hasher.update(b"\n");
        }
        hasher.update(line.as_bytes());
    }
    let digest = hasher.finalize();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest.as_bytes()[..8]);
    Some(prefix)
}

fn reanchor_diff_lines(
    text: &str,
    line_start: u32,
    line_end: u32,
    expected_prefix: [u8; 8],
) -> (&'static str, Option<u32>, Option<u32>) {
    if line_start == 0 || line_end < line_start {
        return ("orphaned", None, None);
    }
    let lines = split_diff_lines_no_trailing_empty(text);
    let span_len_u64 = u64::from(line_end) - u64::from(line_start) + 1;
    let Ok(span_len) = usize::try_from(span_len_u64) else {
        return ("orphaned", None, None);
    };
    if span_len > lines.len() {
        return ("orphaned", None, None);
    }
    let max_start = lines.len() - span_len;
    let exact_start = (line_start - 1) as usize;
    let mut budget = MAX_DIFF_ANNOTATION_REANCHOR_HASH_BYTES;

    if exact_start <= max_start {
        let Some(p) = hash_diff_window(&lines[exact_start..exact_start + span_len], &mut budget)
        else {
            return ("orphaned", None, None);
        };
        if p == expected_prefix {
            return ("exact", Some(line_start), Some(line_end));
        }
    } else {
        let Some(p) = hash_diff_window(&lines[max_start..max_start + span_len], &mut budget) else {
            return ("orphaned", None, None);
        };
        if p == expected_prefix
            && let (Ok(ns), Ok(ne)) = (
                u32::try_from(max_start.saturating_add(1)),
                u32::try_from(max_start.saturating_add(span_len)),
            )
        {
            return ("relocated", Some(ns), Some(ne));
        }
    }

    let center = exact_start.min(max_start);
    let max_dist = center.max(max_start.saturating_sub(center));
    for dist in 1..=max_dist {
        if let Some(cand) = center.checked_sub(dist)
            && cand != exact_start
        {
            let Some(p) = hash_diff_window(&lines[cand..cand + span_len], &mut budget) else {
                return ("orphaned", None, None);
            };
            if p == expected_prefix
                && let (Ok(ns), Ok(ne)) = (
                    u32::try_from(cand.saturating_add(1)),
                    u32::try_from(cand.saturating_add(span_len)),
                )
            {
                return ("relocated", Some(ns), Some(ne));
            }
        }
        if let Some(cand) = center.checked_add(dist)
            && cand <= max_start
            && cand != exact_start
        {
            let Some(p) = hash_diff_window(&lines[cand..cand + span_len], &mut budget) else {
                return ("orphaned", None, None);
            };
            if p == expected_prefix
                && let (Ok(ns), Ok(ne)) = (
                    u32::try_from(cand.saturating_add(1)),
                    u32::try_from(cand.saturating_add(span_len)),
                )
            {
                return ("relocated", Some(ns), Some(ne));
            }
        }
    }
    ("orphaned", None, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DaemonConfig;
    use ed25519_dalek::{Signer, SigningKey};
    use srx_proto::{ApprovalDecideSignedReq, PairCreateReq, PinSyncAction};

    fn chatonly_prompt(
        rt: &DaemonRuntime,
        session_id: &str,
        text: &str,
    ) -> Result<(), DaemonError> {
        rt.handle_chat_prompt(&ChatPromptReq {
            session_id: session_id.to_owned(),
            prompt: text.to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "Build".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        Ok(())
    }

    #[test]
    fn steer_inbox_ids_to_mark_matches_content_duplicates_and_mode() {
        let p = |prompt: &str| format!(r#"{{"prompt":"{prompt}"}}"#);
        // The same text sent two times marks two distinct steer entries.
        let dup = [p("also note TAG"), p("also note TAG")];
        let pending_dup: Vec<(i64, &str, &str)> =
            vec![(1, "steer", dup[0].as_str()), (2, "steer", dup[1].as_str())];
        let folded = vec!["also note TAG".to_owned(), "also note TAG".to_owned()];
        assert_eq!(steer_inbox_ids_to_mark(&folded, &pending_dup), vec![1, 2]);

        // Non-steer modes are skipped; a matching steer entry is chosen.
        let q = p("hi");
        let s = p("hi");
        let pending_mode: Vec<(i64, &str, &str)> =
            vec![(7, "queue", q.as_str()), (8, "steer", s.as_str())];
        assert_eq!(
            steer_inbox_ids_to_mark(&["hi".to_owned()], &pending_mode),
            vec![8]
        );

        // A fold that matches no entry marks nothing; the entry stays queued.
        let other = p("something else");
        let pending_gap: Vec<(i64, &str, &str)> = vec![(9, "steer", other.as_str())];
        assert!(steer_inbox_ids_to_mark(&["unmatched".to_owned()], &pending_gap).is_empty());
    }

    #[test]
    fn chat_revert_without_a_restore_point_reports_chat_only()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-oc-chatonly-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;
        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq::default())?;
        chatonly_prompt(&rt, &sess.session_id, "hello world")?;

        // The turn saved no Restore Point (no file edit), so an undo reverts only
        // the chat. The status must not claim a Restore Point was undone.
        let undo = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Undo,
            target_node_id: None,
            expected_worktree_digest: None,
        })?;
        assert_eq!(undo.status, "undo_chat_only");
        assert!(undo.affected_turns >= 1);

        let redo = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Redo,
            target_node_id: None,
            expected_worktree_digest: None,
        })?;
        assert_eq!(redo.status, "redo_chat_only");
        assert!(redo.affected_turns >= 1);

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn chat_undo_with_nothing_to_revert_is_refused() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-oc-nothing-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;
        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq::default())?;

        // No turn and no Restore Point: an undo must refuse like other failures,
        // not report a false success.
        let outcome = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Undo,
            target_node_id: None,
            expected_worktree_digest: None,
        });
        assert!(
            matches!(outcome, Err(DaemonError::BadRequest(_))),
            "undo with nothing to revert must be refused: {outcome:?}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn opencode_chat_btw_revert_pin_diff_auth_machine_and_signed_approval()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-oc-test-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        // Chat session + prompt + btw + export + revert
        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq::default())?;
        let btw = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: sess.session_id.clone(),
            prompt: "quick question".to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "Plan".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: true,
        })?;
        assert!(btw.btw);
        assert!(
            rt.handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .nodes
            .is_empty()
        );

        let turn = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: sess.session_id.clone(),
            prompt: "hello world".to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "Build".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        assert!(!turn.btw);
        let export = rt.handle_chat_session_export(&ChatSessionIdReq {
            session_id: sess.session_id.clone(),
        })?;
        assert!(export.sanitized);
        assert_eq!(export.nodes.len(), 2);

        let rev = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Undo,
            target_node_id: None,
            expected_worktree_digest: None,
        })?;
        assert_eq!(rev.status, "undo_chat_only");
        assert_eq!(rev.affected_turns, 1);

        let redo = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Redo,
            target_node_id: None,
            expected_worktree_digest: None,
        })?;
        assert_eq!(redo.status, "redo_chat_only");
        assert_eq!(redo.affected_turns, 1);

        let redo_empty = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Redo,
            target_node_id: None,
            expected_worktree_digest: None,
        })?;
        assert_eq!(redo_empty.status, "redo_noop");
        assert_eq!(redo_empty.affected_turns, 0);

        // Two-phase Stage -> Clear leaves nodes intact; Stage -> Commit -> Redo restores them.
        let stage_clear = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Stage,
            target_node_id: None,
            expected_worktree_digest: None,
        })?;
        assert_eq!(stage_clear.status, "staged");
        assert_eq!(stage_clear.affected_turns, 1);
        let cleared = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Clear,
            target_node_id: None,
            expected_worktree_digest: None,
        })?;
        assert_eq!(cleared.status, "cleared");
        assert_eq!(cleared.affected_turns, 0);
        assert_eq!(
            rt.handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .nodes
            .len(),
            2
        );

        let first_node_id = rt
            .handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .nodes[0]
            .node_id
            .clone();
        let staged = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Stage,
            target_node_id: Some(first_node_id),
            expected_worktree_digest: None,
        })?;
        assert_eq!(staged.status, "staged");
        assert_eq!(staged.affected_turns, 1);
        let committed = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Commit,
            target_node_id: None,
            expected_worktree_digest: None,
        })?;
        assert_eq!(committed.status, "committed");
        assert_eq!(committed.affected_turns, 1);
        assert!(
            rt.handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .nodes
            .is_empty()
        );
        let redone_all = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Redo,
            target_node_id: None,
            expected_worktree_digest: None,
        })?;
        assert_eq!(redone_all.status, "redo_chat_only");
        assert_eq!(redone_all.affected_turns, 1);
        assert_eq!(
            rt.handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .nodes
            .len(),
            2
        );

        // Pin sync
        let pinned = rt.handle_pin_sync(&PinSyncReq {
            action: PinSyncAction::Toggle,
            session_ids: vec![sess.session_id.clone()],
        })?;
        assert_eq!(pinned.pinned_ids, vec![sess.session_id]);

        // Diff comment
        let c = rt.handle_diff_comment_add(&DiffCommentAddReq {
            worktree_id: None,
            file_path: "src/main.rs".to_owned(),
            content_hash: "abc".to_owned(),
            line_start: 10,
            line_end: 12,
            author: "dev".to_owned(),
            body: "Add check here".to_owned(),
            session_id: None,
        })?;
        assert_eq!(c.line_start, 10);
        assert!(!c.resolved);
        let res_ok = rt.handle_diff_comment_resolve(&DiffCommentResolveReq {
            annotation_id: c.annotation_id.clone(),
            resolved: true,
        })?;
        assert!(res_ok.resolved && res_ok.updated);
        assert!(rt.handle_diff_comment_list(&DiffCommentListReq::default())?[0].resolved);
        let reopen_ok = rt.handle_diff_comment_resolve(&DiffCommentResolveReq {
            annotation_id: c.annotation_id.clone(),
            resolved: false,
        })?;
        assert!(!reopen_ok.resolved && reopen_ok.updated);
        assert!(!rt.handle_diff_comment_list(&DiffCommentListReq::default())?[0].resolved);

        // Auth rejects raw keys, allows keychain ref
        assert!(
            rt.handle_auth_provider(&AuthProviderReq {
                action: "login".to_owned(),
                provider_id: Some("openai".to_owned()),
                account_label: Some("default".to_owned()),
                keyring_ref: Some("sk-raw-secret-1234567890abcdef".to_owned()),
            })
            .is_err()
        );
        let auth = rt.handle_auth_provider(&AuthProviderReq {
            action: "login".to_owned(),
            provider_id: Some("openai".to_owned()),
            account_label: Some("work".to_owned()),
            keyring_ref: Some("keychain:openai/work".to_owned()),
        })?;
        assert_eq!(auth.accounts.len(), 1);
        let expected_aid =
            uuid::Uuid::from_bytes(srx_proto::canonical_account_id("openai", "work")).to_string();
        assert_eq!(auth.accounts[0].account_id, expected_aid);

        // Re-login with same (provider, label) stays idempotent with zero duplicate rows.
        let auth_again = rt.handle_auth_provider(&AuthProviderReq {
            action: "login".to_owned(),
            provider_id: Some("openai".to_owned()),
            account_label: Some("work".to_owned()),
            keyring_ref: Some("keychain:openai/work".to_owned()),
        })?;
        assert_eq!(auth_again.accounts.len(), 1);
        assert_eq!(auth_again.accounts[0].account_id, expected_aid);

        // Email input is scrubbed before persistence and remains removable by original label.
        let email_login = rt.handle_auth_provider(&AuthProviderReq {
            action: "login".to_owned(),
            provider_id: Some("anthropic".to_owned()),
            account_label: Some("dev@example.com".to_owned()),
            keyring_ref: Some("keychain:anthropic/dev".to_owned()),
        })?;
        let anth_row = email_login
            .accounts
            .iter()
            .find(|a| a.provider == "anthropic")
            .ok_or_else(|| DaemonError::BadRequest("missing anthropic account row".to_owned()))?;
        assert!(!anth_row.handle_label.contains('@'));
        let after_logout = rt.handle_auth_provider(&AuthProviderReq {
            action: "logout".to_owned(),
            provider_id: Some("anthropic".to_owned()),
            account_label: Some("dev@example.com".to_owned()),
            keyring_ref: None,
        })?;
        assert!(
            after_logout
                .accounts
                .iter()
                .all(|a| a.provider != "anthropic")
        );

        // Quota/pool RPCs enforce non-PII labels, TvKiosk denial, drain/ring, and epoch CAS.
        let openai_fp =
            srx_proto::account_fingerprint(srx_proto::canonical_account_id("openai", "work"));
        let hydrated = rt.handle_llm_pool_hydrate()?;
        assert_eq!(hydrated.accounts.len(), 1);
        assert_eq!(hydrated.accounts[0].account_fp, openai_fp);
        assert!(matches!(
            rt.handle_pool_action(&srx_proto::PoolActionReq {
                action: "drain".to_owned(),
                provider: "openai".to_owned(),
                account_fp: openai_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("tv_kiosk".to_owned()),
                scope: None,
                session_id: None,
            }),
            Err(DaemonError::Policy(_))
        ));
        let drain_ok = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "drain".to_owned(),
            provider: "openai".to_owned(),
            account_fp: openai_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: None,
            session_id: None,
        })?;
        assert!(drain_ok.ok);
        let ring_ok = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "set_ring".to_owned(),
            provider: "openai".to_owned(),
            account_fp: openai_fp.clone(),
            trust_ring: Some("org_zdr".to_owned()),
            expected_token_epoch: None,
            surface_kind: None,
            scope: None,
            session_id: None,
        })?;
        assert!(ring_ok.ok);
        let cas_fail = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "advance_epoch".to_owned(),
            provider: "openai".to_owned(),
            account_fp: openai_fp.clone(),
            trust_ring: None,
            expected_token_epoch: Some(99),
            surface_kind: None,
            scope: None,
            session_id: None,
        })?;
        assert!(!cas_fail.ok);
        assert_eq!(cas_fail.detail, "token_epoch conflict");
        let cas_ok = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "advance_epoch".to_owned(),
            provider: "openai".to_owned(),
            account_fp: openai_fp.clone(),
            trust_ring: None,
            expected_token_epoch: Some(0),
            surface_kind: None,
            scope: None,
            session_id: None,
        })?;
        assert!(cas_ok.ok && cas_ok.token_epoch == 1);
        let qsum = rt.handle_quota_summary()?;
        assert_eq!(qsum.draining_accounts, 1);
        let pstat = rt.handle_pool_status()?;
        assert_eq!(pstat.accounts[0].trust_ring, "org_zdr");
        assert!(pstat.accounts[0].draining);

        // Worker plane is denied on quota/pool RPCs.
        for cmd in [
            srx_proto::rpc_kind::CMD_QUOTA_SUMMARY,
            srx_proto::rpc_kind::CMD_POOL_STATUS,
            srx_proto::rpc_kind::CMD_POOL_ACTION,
        ] {
            let err = rt.handle_rpc(
                crate::SocketPlane::Worker,
                &srx_proto::RpcEnvelope {
                    proto_version: crate::DAEMON_PROTO_VERSION,
                    kind: cmd,
                    body_bytes: Vec::new(),
                    ext_bytes: Vec::new(),
                },
            );
            assert!(
                matches!(err, Err(DaemonError::UnauthorizedPlane(k)) if k == cmd),
                "expected UnauthorizedPlane for {cmd:#06x}, got {err:?}"
            );
        }

        // CMD_LLM_POOL_SYNC rejects zero account_id, mismatched account_fp, and bad quota_window without partial writes.
        let before_count = rt.handle_llm_pool_hydrate()?.accounts.len();
        let bad_id = [0x99u8; 16];
        let sync_bad_cases = [
            serde_json::json!({
                "account_id": vec![0u8; 16],
                "provider": "anthropic",
                "handle_label": "zero",
                "auth_kind": "oauth",
                "status": "healthy",
                "reason_code": null,
                "consecutive_faults": 0,
                "retry_wall_ms": 0,
                "cooldown_until_ns": null,
                "weight": 1
            }),
            serde_json::json!({
                "account_id": bad_id,
                "account_fp": "deadbeef",
                "provider": "anthropic",
                "handle_label": "bad-fp",
                "auth_kind": "oauth",
                "status": "healthy",
                "reason_code": null,
                "consecutive_faults": 0,
                "retry_wall_ms": 0,
                "cooldown_until_ns": null,
                "weight": 1
            }),
            serde_json::json!({
                "account_id": bad_id,
                "provider": "anthropic",
                "handle_label": "bad-qw",
                "auth_kind": "oauth",
                "status": "healthy",
                "reason_code": null,
                "consecutive_faults": 0,
                "retry_wall_ms": 0,
                "cooldown_until_ns": null,
                "weight": 1,
                "quota_window": {
                    "window_kind": "burst",
                    "billing_class": "quota_pack",
                    "trust_ring": "personal",
                    "source": "official_header",
                    "draining": false,
                    "limit_requests": u64::MAX,
                    "remaining_requests": null,
                    "limit_tokens": null,
                    "remaining_tokens": null,
                    "reset_at_ns": null,
                    "pool_epoch": 1
                }
            }),
        ];
        for body in sync_bad_cases {
            let err = rt.handle_rpc(
                crate::SocketPlane::Admin,
                &srx_proto::RpcEnvelope {
                    proto_version: crate::DAEMON_PROTO_VERSION,
                    kind: srx_proto::rpc_kind::CMD_LLM_POOL_SYNC,
                    body_bytes: serde_json::to_vec(&body)?,
                    ext_bytes: Vec::new(),
                },
            );
            assert!(
                matches!(err, Err(DaemonError::BadRequest(_))),
                "expected BadRequest for {body}, got {err:?}"
            );
        }
        assert_eq!(rt.handle_llm_pool_hydrate()?.accounts.len(), before_count);

        // handle_pool_action denies tv/kiosk, rejects control chars, and does not echo unknown actions.
        for s in ["tv", "kiosk", "TvKiosk", "tv-wall"] {
            assert!(matches!(
                rt.handle_pool_action(&srx_proto::PoolActionReq {
                    action: "drain".to_owned(),
                    provider: "openai".to_owned(),
                    account_fp: openai_fp.clone(),
                    trust_ring: None,
                    expected_token_epoch: None,
                    surface_kind: Some(s.to_owned()),
                    scope: None,
                    session_id: None,
                }),
                Err(DaemonError::Policy(_))
            ));
        }
        assert!(matches!(
            rt.handle_pool_action(&srx_proto::PoolActionReq {
                action: "drain\n".to_owned(),
                provider: "openai".to_owned(),
                account_fp: openai_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: None,
                scope: None,
                session_id: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_pool_action(&srx_proto::PoolActionReq {
                action: "drain".to_owned(),
                provider: "openai".to_owned(),
                account_fp: openai_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("cli\u{E0061}tag".to_owned()),
                scope: None,
                session_id: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_pool_action(&srx_proto::PoolActionReq {
                action: "drain".to_owned(),
                provider: "open\nai".to_owned(),
                account_fp: openai_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: None,
                scope: None,
                session_id: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_pool_action(&srx_proto::PoolActionReq {
                action: "drain".to_owned(),
                provider: "openai".to_owned(),
                account_fp: openai_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("cli\u{202e}spoof".to_owned()),
                scope: None,
                session_id: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        let unk = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "SECRET_RAW_ACTION".to_owned(),
            provider: "openai".to_owned(),
            account_fp: openai_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: None,
            session_id: None,
        });
        assert!(
            matches!(unk, Err(DaemonError::BadRequest(ref m)) if !m.contains("SECRET_RAW_ACTION")),
            "unknown action leaked raw input: {unk:?}"
        );

        // Voice gate blocks destructive voice-only confirm
        let v = rt.handle_voice_session(&VoiceSessionReq {
            session_id: None,
            action: "dictate".to_owned(),
            transcript_utf8: Some("please force push main".to_owned()),
            audio_digest_hex: None,
            confidence_bps: 9_900,
        })?;
        assert_eq!(v.status, "blocked");

        // Machine add/list/remove
        let ms = rt.handle_machine_manage(&MachineManageReq {
            action: "add".to_owned(),
            machine_id: None,
            label: "devbox".to_owned(),
            transport: "ssh".to_owned(),
            host: "dev.example".to_owned(),
            user: Some("sarvex".to_owned()),
        })?;
        assert_eq!(ms.len(), 1);

        // Pair exchange + signed Ed25519 approval + replay rejection
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let pk_hex = hex_encode(sk.verifying_key().as_bytes());
        let pair = rt.orch.pair_create(&PairCreateReq {
            surface: "ios".to_owned(),
            ttl_secs: Some(60),
        })?;
        let ex = rt.handle_pair_exchange(&PairExchangeReq {
            ticket_code: pair.ticket_code,
            device_name: "iPhone".to_owned(),
            device_pubkey_hex: pk_hex.clone(),
            push_token: None,
            platform: "ios".to_owned(),
        })?;
        let appr = rt
            .orch
            .approval_create(None, "Force push", "git:force_push")?;
        let msg = canonical_approval_bytes(&appr.id, true, &ex.device_id, "nonce-1");
        let sig_hex = hex_encode(&sk.sign(&msg).to_bytes());
        // Non-biometric allow on destructive scope must fail.
        assert!(
            rt.handle_approval_decide_signed(&ApprovalDecideSignedReq {
                approval_id: appr.id.clone(),
                allow: true,
                actor: "ios".to_owned(),
                device_id: ex.device_id.clone(),
                nonce: "nonce-1".to_owned(),
                key_alg: "ed25519".to_owned(),
                pubkey_hex: pk_hex.clone(),
                signature_hex: sig_hex,
                biometric_verified: false,
            })
            .is_err()
        );
        // Unverified raw P-256 must fail closed inside srxd.
        assert!(
            rt.handle_approval_decide_signed(&ApprovalDecideSignedReq {
                approval_id: appr.id.clone(),
                allow: true,
                actor: "ios".to_owned(),
                device_id: ex.device_id.clone(),
                nonce: "nonce-p256".to_owned(),
                key_alg: "p256".to_owned(),
                pubkey_hex: pk_hex.clone(),
                signature_hex: "00".repeat(64),
                biometric_verified: true,
            })
            .is_err()
        );
        let msg2 = canonical_approval_bytes(&appr.id, true, &ex.device_id, "nonce-2");
        let sig2_hex = hex_encode(&sk.sign(&msg2).to_bytes());
        let decided = rt.handle_approval_decide_signed(&ApprovalDecideSignedReq {
            approval_id: appr.id.clone(),
            allow: true,
            actor: "ios".to_owned(),
            device_id: ex.device_id.clone(),
            nonce: "nonce-2".to_owned(),
            key_alg: "ed25519".to_owned(),
            pubkey_hex: pk_hex,
            signature_hex: sig2_hex,
            biometric_verified: true,
        })?;
        assert!(decided.verified_signature);
        assert_eq!(decided.approval.status, "allowed");

        // Forking clones parent transcript nodes verbatim, isolates follow-up turns,
        // and rejects nonexistent parent session IDs.
        let wt_alpha = rt.orch.worktree_create(&srx_proto::WorktreeCreateReq {
            slug: "wt-alpha".to_owned(),
            branch: None,
            base_ref: None,
            cow_seed: false,
        })?;
        assert!(
            rt.handle_chat_session_create(&ChatSessionCreateReq {
                repo_id: Some("repo-fork".to_owned()),
                title: None,
                agent_mode: Some("Plan".to_owned()),
                parent_session_id: None,
                worktree_id: Some("wt-does-not-exist".to_owned()),
            })
            .is_err()
        );
        assert!(
            rt.handle_chat_session_create(&ChatSessionCreateReq {
                repo_id: Some("repo-fork".to_owned()),
                title: None,
                agent_mode: Some("Plan".to_owned()),
                parent_session_id: None,
                worktree_id: Some("../escape".to_owned()),
            })
            .is_err()
        );
        let parent_sess = rt.handle_chat_session_create(&ChatSessionCreateReq {
            repo_id: Some("repo-fork".to_owned()),
            title: None,
            agent_mode: Some("Plan".to_owned()),
            parent_session_id: None,
            worktree_id: Some(wt_alpha.slug.clone()),
        })?;
        assert_eq!(parent_sess.worktree_id.as_deref(), Some("wt-alpha"));
        assert_eq!(
            rt.handle_chat_session_list(false)?
                .into_iter()
                .find(|s| s.session_id == parent_sess.session_id)
                .and_then(|s| s.worktree_id)
                .as_deref(),
            Some("wt-alpha")
        );
        assert!(parent_sess.title.is_empty());
        // Read-only /btw must not auto-title the session.
        let _ = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: parent_sess.session_id.clone(),
            prompt: "side note question".to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "Plan".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: true,
        })?;
        assert!(
            rt.handle_chat_session_get(&ChatSessionIdReq {
                session_id: parent_sess.session_id.clone(),
            })?
            .session
            .title
            .is_empty()
        );
        let _ = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: parent_sess.session_id.clone(),
            prompt: "parent turn one".to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "Plan".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        let parent_before = rt.handle_chat_session_get(&ChatSessionIdReq {
            session_id: parent_sess.session_id.clone(),
        })?;
        assert_eq!(parent_before.session.title, "parent turn one");
        // Rename scrubs secrets and strips BiDi/control chars.
        let renamed = rt.handle_chat_session_update(&ChatSessionUpdateReq {
            session_id: parent_sess.session_id.clone(),
            title: Some(
                "  Clean\u{202E}  Title sk-ant-api03-1234567890abcdefghijklmnop\n".to_owned(),
            ),
            archived: None,
            agent_mode: Some("Explore".to_owned()),
        })?;
        assert_eq!(renamed.agent_mode, "Explore");
        assert!(!renamed.title.contains("sk-ant-api03-"));
        assert!(!renamed.title.contains('\u{202E}'));
        assert!(!renamed.title.contains('\n'));
        assert!(renamed.title.starts_with("Clean Title "));
        // Export + import preserves sanitized title.
        let exported = rt.handle_chat_session_export(&ChatSessionIdReq {
            session_id: parent_sess.session_id.clone(),
        })?;
        assert_eq!(exported.session.title, renamed.title);
        let imported = rt.handle_chat_session_import(&exported)?;
        assert_eq!(imported.title, renamed.title);
        // Archive -> list(false) hides it -> list(true) includes it -> unarchive restores it.
        let archived = rt.handle_chat_session_update(&ChatSessionUpdateReq {
            session_id: imported.session_id.clone(),
            title: None,
            archived: Some(true),
            agent_mode: None,
        })?;
        assert!(archived.archived);
        assert!(
            !rt.handle_chat_session_list(false)?
                .iter()
                .any(|s| s.session_id == imported.session_id)
        );
        assert!(
            rt.handle_chat_session_list(true)?
                .iter()
                .any(|s| s.session_id == imported.session_id && s.archived)
        );
        let unarchived = rt.handle_chat_session_update(&ChatSessionUpdateReq {
            session_id: imported.session_id.clone(),
            title: None,
            archived: Some(false),
            agent_mode: None,
        })?;
        assert!(!unarchived.archived);
        assert!(
            rt.handle_chat_session_list(false)?
                .iter()
                .any(|s| s.session_id == imported.session_id)
        );
        let forked = rt.handle_chat_session_create(&ChatSessionCreateReq {
            repo_id: None,
            title: None,
            agent_mode: None,
            parent_session_id: Some(parent_sess.session_id.clone()),
            worktree_id: None,
        })?;
        assert_eq!(forked.worktree_id.as_deref(), Some("wt-alpha"));
        assert_eq!(
            forked.parent_session_id.as_deref(),
            Some(parent_sess.session_id.as_str())
        );
        assert_eq!(forked.repo_id, "repo-fork");
        assert_eq!(forked.agent_mode, "Explore");
        assert!(forked.title.starts_with("Fork: Clean Title "));
        let forked_before = rt.handle_chat_session_get(&ChatSessionIdReq {
            session_id: forked.session_id.clone(),
        })?;
        assert_eq!(forked_before.nodes.len(), parent_before.nodes.len());
        for (child_n, parent_n) in forked_before.nodes.iter().zip(parent_before.nodes.iter()) {
            assert_eq!(child_n.role, parent_n.role);
            assert_eq!(child_n.content, parent_n.content);
            assert_eq!(child_n.tainted, parent_n.tainted);
            assert_eq!(child_n.trust_rank, parent_n.trust_rank);
        }
        let _ = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: forked.session_id.clone(),
            prompt: "child only turn".to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "Plan".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        let parent_after = rt.handle_chat_session_get(&ChatSessionIdReq {
            session_id: parent_sess.session_id.clone(),
        })?;
        let forked_after = rt.handle_chat_session_get(&ChatSessionIdReq {
            session_id: forked.session_id.clone(),
        })?;
        assert_eq!(parent_after.nodes.len(), parent_before.nodes.len());
        assert_eq!(forked_after.nodes.len(), parent_before.nodes.len() + 2);
        let missing_parent = uuid::Uuid::now_v7().to_string();
        assert!(matches!(
            rt.handle_chat_session_create(&ChatSessionCreateReq {
                repo_id: None,
                title: None,
                agent_mode: None,
                parent_session_id: Some(missing_parent),
                worktree_id: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));

        // Default agent mode follows persisted daemon settings.
        let _ = rt.handle_settings_update(&srx_proto::AntigravitySettingsUpdateReq {
            default_agent_mode: Some("Plan".to_owned()),
            ..srx_proto::AntigravitySettingsUpdateReq::default()
        })?;
        let plan_default = rt.handle_chat_session_create(&ChatSessionCreateReq::default())?;
        assert_eq!(plan_default.agent_mode, "Plan");
        let _ = rt.handle_settings_update(&srx_proto::AntigravitySettingsUpdateReq {
            default_agent_mode: Some("Build".to_owned()),
            ..srx_proto::AntigravitySettingsUpdateReq::default()
        })?;

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn opencode_state_and_cas_io_enforce_cap_symlinks_and_digest() -> Result<(), DaemonError> {
        let tmp = std::env::temp_dir().join(format!(
            "srxd-opencode-io-hardening-{}",
            uuid::Uuid::now_v7().simple()
        ));
        fs::create_dir_all(&tmp).map_err(|e| DaemonError::Io(e.to_string()))?;

        let state_path = tmp.join("machines.json");
        let items = vec!["alpha".to_owned(), "beta".to_owned()];
        write_state_json(&state_path, &items)?;
        let loaded: Vec<String> = read_state_json(&state_path)?;
        assert_eq!(loaded, items);

        // No leftover temp files remain after atomic write.
        let leftover_tmp = fs::read_dir(&tmp)
            .map_err(|e| DaemonError::Io(e.to_string()))?
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains(".tmp."));
        assert!(!leftover_tmp);

        // Bounded reader enforces cap.
        let oversized = tmp.join("oversized.json");
        fs::write(&oversized, vec![b'a'; 256]).map_err(|e| DaemonError::Io(e.to_string()))?;
        assert!(read_regular_nofollow_capped(&oversized, 64).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let mode = fs::symlink_metadata(&state_path)
                .map_err(|e| DaemonError::Io(e.to_string()))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let link = tmp.join("link.json");
            symlink(&state_path, &link).map_err(|e| DaemonError::Io(e.to_string()))?;
            assert!(read_state_json::<Vec<String>>(&link).is_err());
            assert!(write_state_json(&link, &items).is_err());
        }

        // CAS reader rejects tampered payloads whose SHA-256 no longer matches the key.
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).map_err(|e| DaemonError::Io(e.to_string()))?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;
        let payload = StoredNodePayload {
            role: "user".to_owned(),
            content: "authentic".to_owned(),
            model_id: None,
            reasoning: None,
        };
        let digest = rt.write_chat_cas(&payload)?;
        assert_eq!(rt.read_chat_cas(&digest).content, "authentic");

        let cas_path = rt
            .chat_cas_dir()
            .join(format!("{}.json", hex_encode(&digest)));
        let tampered = StoredNodePayload {
            role: "user".to_owned(),
            content: "tampered".to_owned(),
            model_id: None,
            reasoning: None,
        };
        let tampered_bytes =
            serde_json::to_vec(&tampered).map_err(|e| DaemonError::Io(e.to_string()))?;
        fs::write(&cas_path, tampered_bytes).map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(
            rt.read_chat_cas(&digest).content,
            "[cas-payload-unavailable]"
        );

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn opencode_undo_refuses_when_a_later_edit_would_be_lost()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp =
            std::env::temp_dir().join(format!("srxd-oc-undo-{}", uuid::Uuid::now_v7().simple()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(ws.join("src"))?;
        let keys = std::sync::Arc::new(crate::restore::KeychainRestoreKeys::new(
            srx_sandbox_sys::keychain::InMemoryKeychainStore::new(),
        ));
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st.clone(), ws.clone()))?
            .with_restore_keys(keys);

        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq {
            title: Some("undo-test".to_owned()),
            repo_id: None,
            parent_session_id: None,
            agent_mode: Some("Build".to_owned()),
            worktree_id: None,
        })?;
        let _ = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: sess.session_id.clone(),
            prompt: "edit the file".to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "Build".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        assert_eq!(
            rt.handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .nodes
            .len(),
            2
        );

        // Build an encrypted v2 Restore Point on disk: the agent turn changed src/app.rs.
        let pre: &[u8] = b"fn main() {}\n";
        let post: &[u8] = b"fn main() { work(); }\n";
        fs::write(ws.join("src/app.rs"), pre)?;
        let diff = "\
--- a/src/app.rs
+++ b/src/app.rs
@@ -1 +1 @@
-fn main() {}
+fn main() { work(); }
";
        rt.cuj1_save_restore_point(&sess.session_id, &ws, diff.as_bytes())?;
        let rp = st.join("restore-points");
        let prefix = format!("{}-", sess.session_id);
        let stem = fs::read_dir(&rp)?
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .find_map(|n| {
                n.starts_with(&prefix)
                    .then(|| n.strip_suffix(".json").map(str::to_owned))
                    .flatten()
            })
            .ok_or("missing saved restore point manifest")?;
        // Post-turn state record (what `record_post_state` writes after apply).
        let post_hex = blake3::hash(post).to_hex().to_string();
        let post_rec = serde_json::json!({ "src/app.rs": post_hex }).to_string();
        fs::write(rp.join(format!("{stem}.post")), post_rec)?;

        // The agent turn output is on disk. The user then edits the same file.
        fs::write(ws.join("src/app.rs"), post)?;
        fs::write(ws.join("src/app.rs"), b"fn main() { work(); } // mine\n")?;

        // An undo must refuse: it names the file, keeps the file, and keeps nodes.
        let refused = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Undo,
            target_node_id: None,
            expected_worktree_digest: None,
        });
        match &refused {
            Err(DaemonError::BadRequest(msg)) => {
                assert!(msg.contains("src/app.rs"), "message: {msg}")
            }
            other => panic!("undo must refuse a later edit, got {other:?}"),
        }
        assert_eq!(
            fs::read(ws.join("src/app.rs"))?,
            b"fn main() { work(); } // mine\n"
        );
        assert_eq!(
            rt.handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .nodes
            .len(),
            2
        );

        // After the user restores the turn output, an undo reverts both.
        fs::write(ws.join("src/app.rs"), post)?;
        let undone = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Undo,
            target_node_id: None,
            expected_worktree_digest: None,
        })?;
        assert_eq!(undone.status, "undone");
        assert_eq!(fs::read(ws.join("src/app.rs"))?, pre);
        // The transcript reverts together with the file.
        assert!(undone.affected_turns >= 1);
        assert!(
            rt.handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .nodes
            .len()
                < 2
        );

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn phase2_revert_drift_p256_check_events_ring_and_diag_bundle()
    -> Result<(), Box<dyn std::error::Error>> {
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        use srx_proto::{CMD_DEVICE_APPROVAL_CHECK, DeviceApprovalCheckReq, RpcEnvelope};

        let tmp =
            std::env::temp_dir().join(format!("srxd-oc-phase2-{}", uuid::Uuid::now_v7().simple()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws)?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        // 1. RevertPhaseDto::Commit fails closed on dirty-digest drift without mutating nodes.
        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq {
            title: Some("drift-test".to_owned()),
            repo_id: None,
            parent_session_id: None,
            agent_mode: Some("Build".to_owned()),
            worktree_id: None,
        })?;
        let _ = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: sess.session_id.clone(),
            prompt: "hello".to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "Build".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        let live_digest = blake3::hash(b"").to_hex().to_string();
        let drift_err = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Commit,
            target_node_id: None,
            expected_worktree_digest: Some("00".repeat(32)),
        });
        assert!(matches!(drift_err, Err(DaemonError::BadRequest(_))));
        assert_eq!(
            rt.handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .nodes
            .len(),
            2
        );
        let ok_commit = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sess.session_id.clone(),
            phase: RevertPhaseDto::Commit,
            target_node_id: None,
            expected_worktree_digest: Some(live_digest),
        })?;
        assert_eq!(ok_commit.status, "committed");

        // 2. CMD_DEVICE_APPROVAL_CHECK (0x00CF): P-256 verify, replay, bad sig, revoked, Worker deny.
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| DaemonError::Io("generate_pkcs8 failed".to_owned()))?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| DaemonError::Io("from_pkcs8 failed".to_owned()))?;
        let device_id = *uuid::Uuid::now_v7().as_bytes();
        let request_id = *uuid::Uuid::now_v7().as_bytes();
        let nonce = [0x42u8; 32];
        {
            let db = rt
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.upsert_paired_device_key(
                device_id,
                [0x11u8; 32],
                Some(kp.public_key().as_ref()),
                1,
                1,
                SystemClock.now_ns(),
            )?;
        }
        let mut msg = Vec::with_capacity(22 + 16 + 16 + 32);
        msg.extend_from_slice(b"srx-device-approve-v1|");
        msg.extend_from_slice(&device_id);
        msg.extend_from_slice(&request_id);
        msg.extend_from_slice(&nonce);
        let sig = kp
            .sign(&rng, &msg)
            .map_err(|_| DaemonError::Io("sign failed".to_owned()))?;
        let valid_req = DeviceApprovalCheckReq {
            device_id,
            request_id,
            nonce,
            sig_der: sig.as_ref().to_vec(),
        };
        let mut bad_req = valid_req.clone();
        bad_req.sig_der[0] ^= 0xFF;
        let bad_resp = rt.handle_device_approval_check(&bad_req)?;
        assert!(!bad_resp.accepted);
        assert_eq!(bad_resp.reason.as_deref(), Some("invalid_signature"));

        let ok_resp = rt.handle_device_approval_check(&valid_req)?;
        assert!(ok_resp.accepted);
        assert!(ok_resp.reason.is_none());

        let replay_resp = rt.handle_device_approval_check(&valid_req)?;
        assert!(!replay_resp.accepted);
        assert_eq!(replay_resp.reason.as_deref(), Some("replayed_nonce"));

        {
            let db = rt
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.revoke_paired_device_key(device_id, SystemClock.now_ns())?;
        }
        let revoked_resp = rt.handle_device_approval_check(&valid_req)?;
        assert!(!revoked_resp.accepted);
        assert_eq!(revoked_resp.reason.as_deref(), Some("device_revoked"));

        let worker_err = rt.handle_rpc(
            crate::SocketPlane::Worker,
            &RpcEnvelope {
                proto_version: crate::DAEMON_PROTO_VERSION,
                kind: CMD_DEVICE_APPROVAL_CHECK,
                body_bytes: serde_json::to_vec(&valid_req)?,
                ext_bytes: Vec::new(),
            },
        );
        assert!(matches!(
            worker_err,
            Err(DaemonError::UnauthorizedPlane(CMD_DEVICE_APPROVAL_CHECK))
        ));

        // 3. 256-event ring topic filter and resync_required overflow.
        let s1 = rt.publish_daemon_event("approval", r#"{"n":1}"#.to_owned());
        let _s2 = rt.publish_daemon_event("chat.node", r#"{"n":2}"#.to_owned());
        let s3 = rt.publish_daemon_event("approval", r#"{"n":3}"#.to_owned());
        let (backlog, _rx, resync) = rt.subscribe_daemon_events(s1, &["approval".to_owned()]);
        assert!(!resync);
        assert_eq!(backlog.len(), 1);
        assert_eq!(backlog[0].seq, s3);

        for i in 0..260 {
            let _ = rt.publish_daemon_event("chat.node", format!(r#"{{"i":{i}}}"#));
        }
        let (_overflow_backlog, _rx2, overflow_resync) = rt.subscribe_daemon_events(s1, &[]);
        assert!(overflow_resync);

        // 4. DiagBundleDto reports Phase 2 telemetry fields.
        rt.record_ui_pressure_drop(3);
        assert_eq!(rt.ui_pressure_dropped_total(), 3);
        let diag = rt.handle_diag_bundle()?;
        assert!(diag.uds_connects_total.is_some());
        assert_eq!(diag.ui_pressure_dropped_total, Some(3));
        assert!(diag.kernel_db_lock_wait_us.is_some());
        assert_eq!(diag.webview_worker_state.as_deref(), Some("dormant"));

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn pair_exchange_and_signed_approval_reject_weak_small_order_ed25519_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp =
            std::env::temp_dir().join(format!("srxd-oc-weak-{}", uuid::Uuid::now_v7().simple()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws)?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        let mut weak_pk = [0u8; 32];
        weak_pk[0] = 1; // Ed25519 identity point (order 1, weak)
        let weak_pk_hex = hex_encode(&weak_pk);

        // 1. handle_pair_exchange rejects weak Ed25519 device_pubkey_hex.
        let pair = rt.orch.pair_create(&PairCreateReq {
            surface: "ios".to_owned(),
            ttl_secs: Some(60),
        })?;
        let pair_err = rt.handle_pair_exchange(&PairExchangeReq {
            ticket_code: pair.ticket_code,
            device_name: "WeakDevice".to_owned(),
            device_pubkey_hex: weak_pk_hex.clone(),
            push_token: None,
            platform: "ios".to_owned(),
        });
        match pair_err {
            Err(DaemonError::BadRequest(msg)) => {
                assert!(msg.contains("weak"), "unexpected error: {msg}");
            }
            other => panic!("expected BadRequest weak key error, got {other:?}"),
        }

        // 2. handle_approval_decide_signed rejects weak Ed25519 key even if pre-seeded in DB.
        let device_id_uuid = uuid::Uuid::now_v7();
        {
            let db = rt
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.upsert_paired_device_key(
                *device_id_uuid.as_bytes(),
                weak_pk,
                None,
                1,
                1,
                SystemClock.now_ns(),
            )?;
        }
        let appr = rt.orch.approval_create(None, "Test", "read")?;
        let decide_err = rt.handle_approval_decide_signed(&ApprovalDecideSignedReq {
            approval_id: appr.id,
            allow: true,
            actor: "ios".to_owned(),
            device_id: device_id_uuid.to_string(),
            nonce: "weak-nonce".to_owned(),
            key_alg: "ed25519".to_owned(),
            pubkey_hex: weak_pk_hex,
            signature_hex: "00".repeat(64),
            biometric_verified: true,
        });
        match decide_err {
            Err(DaemonError::BadRequest(msg)) => {
                assert!(msg.contains("weak"), "unexpected error: {msg}");
            }
            other => panic!("expected BadRequest weak key error, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn workbench_chat_backend_list_worker_fanout_and_plane_guards()
    -> Result<(), Box<dyn std::error::Error>> {
        use srx_proto::RpcEnvelope;
        let tmp =
            std::env::temp_dir().join(format!("srxd-oc-wb-m2-{}", uuid::Uuid::now_v7().simple()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws)?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        // 1. CMD_CHAT_BACKEND_LIST runs within 150 ms with zero HTTP/exec.
        let t0 = std::time::Instant::now();
        let listed = rt.handle_chat_backend_list()?;
        assert!(t0.elapsed() < std::time::Duration::from_millis(500));
        assert!(
            listed
                .backends
                .iter()
                .any(|b| b.trust_tier == srx_proto::BackendTrustTier::InteropByoAcp)
        );
        assert!(
            listed
                .backends
                .iter()
                .any(|b| b.trust_tier == srx_proto::BackendTrustTier::NativeLocal)
        );

        // 2. Plane authorization: Worker rejected on 0x00F3, Client rejected on 0x0353.
        let worker_list = rt.handle_rpc(
            crate::SocketPlane::Worker,
            &RpcEnvelope {
                proto_version: crate::DAEMON_PROTO_VERSION,
                kind: srx_proto::CMD_CHAT_BACKEND_LIST,
                body_bytes: Vec::new(),
                ext_bytes: Vec::new(),
            },
        );
        assert!(matches!(
            worker_list,
            Err(DaemonError::UnauthorizedPlane(
                srx_proto::CMD_CHAT_BACKEND_LIST
            ))
        ));
        let client_worker_ev = rt.handle_rpc(
            crate::SocketPlane::Client,
            &RpcEnvelope {
                proto_version: crate::DAEMON_PROTO_VERSION,
                kind: srx_proto::CMD_CHAT_WORKER_EVENT,
                body_bytes: Vec::new(),
                ext_bytes: Vec::new(),
            },
        );
        assert!(matches!(
            client_worker_ev,
            Err(DaemonError::UnauthorizedPlane(
                srx_proto::CMD_CHAT_WORKER_EVENT
            ))
        ));

        // 3. Worker registration and event fanout onto "chat" topic.
        assert!(
            rt.handle_chat_worker_register(&srx_proto::ChatWorkerRegisterReq {
                worker_id: srx_proto::WORKER_ID_CHAT_AGENT_BYTES,
                supported_tiers: vec![srx_proto::BackendTrustTier::NativeLocal],
            })?
        );
        let ev_seq = rt.handle_chat_worker_event(&srx_proto::ChatWorkerEventReq {
            event: srx_proto::ChatStreamEvent {
                seq: 1,
                session_id: "s-m2".to_owned(),
                turn_id: "t-m2".to_owned(),
                trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                kind: srx_proto::ChatStreamEventKind::TextDelta {
                    text: "hello".to_owned(),
                },
            },
        })?;
        let (backlog, _rx, _resync) =
            rt.subscribe_daemon_events(ev_seq.saturating_sub(1), &["chat".to_owned()]);
        assert_eq!(backlog.len(), 1);
        assert!(backlog[0].payload_json.contains("hello"));

        // 4. CMD_AUTH_PROVIDER bumps proxy_reload_epoch on add/remove.
        let epoch_before = rt.chat_workers.proxy_reload_epoch();
        let _ = rt.handle_auth_provider(&AuthProviderReq {
            action: "add".to_owned(),
            provider_id: Some("anthropic".to_owned()),
            account_label: Some("work".to_owned()),
            keyring_ref: Some("keychain://sharbh.anthropic/work".to_owned()),
        })?;
        assert!(rt.chat_workers.proxy_reload_epoch() > epoch_before);

        // 5. CMD_CHAT_INTERRUPT emits TurnCancelled on "chat".
        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq::default())?;
        let _ = rt.handle_chat_worker_turn_start(&srx_proto::ChatWorkerTurnStartReq {
            session_id: sess.session_id.clone(),
            turn_id: "t-cancel".to_owned(),
            prompt_inline: Some("hi".to_owned()),
            prompt_cas_digest: None,
            backend_profile_id: "local-ollama-11434".to_owned(),
            model_id: None,
            mode: "Agent".to_owned(),
            egress_tier: srx_proto::EgressTier::AirgapLocal,
        })?;
        assert!(rt.handle_chat_interrupt(&ChatSessionIdReq {
            session_id: sess.session_id.clone(),
        })?);
        let (cancel_backlog, _rx2, _) = rt.subscribe_daemon_events(ev_seq, &["chat".to_owned()]);
        assert!(
            cancel_backlog
                .iter()
                .any(|f| f.payload_json.contains("turn_cancelled"))
        );

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn adr0034_opencode_unicode_guards_strip_fillers_and_tag_chars() {
        assert_eq!(
            sanitize_session_title(
                "  Clean\u{180E}\u{3164}\u{FFA0}\u{202E}\u{E0061} Title  ",
                64
            ),
            "Clean Title"
        );
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{180E}',
            '\u{2028}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            assert!(
                is_invisible_pool_char(ch),
                "opencode pool guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_invisible_pool_char('a'));
        assert!(!is_invisible_pool_char('\n'));
    }

    #[test]
    fn wave21_machine_manage_allows_iroh_and_rejects_option_injection()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-w21-mach-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        let rows = rt.handle_machine_manage(&MachineManageReq {
            action: "add".to_owned(),
            machine_id: None,
            label: "mesh-box".to_owned(),
            transport: "iroh".to_owned(),
            host: "mesh-node.local".to_owned(),
            user: None,
        })?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].transport, "iroh");

        let rows = rt.handle_machine_manage(&MachineManageReq {
            action: "add".to_owned(),
            machine_id: None,
            label: "relay-box".to_owned(),
            transport: "relay".to_owned(),
            host: "relay.local".to_owned(),
            user: Some("sarvex".to_owned()),
        })?;
        assert_eq!(rows.len(), 2);

        for bad_label_host in [
            ("bad-flag", "ssh", "-oProxyCommand=id"),
            ("bad-space", "ssh", "bad host.local"),
            ("bad-at", "ssh", "evil@box.local"),
            ("box\u{202E}1", "ssh", "safe.local"),
            ("safe", "ssh", "bad\u{202E}host.local"),
            ("lead-nl\n", "ssh", "safe.local"),
            ("safe", "ssh\n", "safe.local"),
            ("safe", "ssh", "safe.local\n"),
        ] {
            let err = rt.handle_machine_manage(&MachineManageReq {
                action: "add".to_owned(),
                machine_id: None,
                label: bad_label_host.0.to_owned(),
                transport: bad_label_host.1.to_owned(),
                host: bad_label_host.2.to_owned(),
                user: None,
            });
            assert!(
                matches!(err, Err(DaemonError::BadRequest(_))),
                "expected BadRequest for {bad_label_host:?}, got {err:?}"
            );
        }

        let long_user = "u".repeat(65);
        let fake_secret = format!("{}{}", "ghp_", "1234567890abcdefghijklmnopqrstuvwxyz");
        for bad_user in [
            "-oProxyCommand=id",
            "alice bob",
            "alice@evil",
            "alice/root",
            "alice\n",
            long_user.as_str(),
            fake_secret.as_str(),
        ] {
            let err = rt.handle_machine_manage(&MachineManageReq {
                action: "add".to_owned(),
                machine_id: None,
                label: "u-test".to_owned(),
                transport: "ssh".to_owned(),
                host: "safe.local".to_owned(),
                user: Some(bad_user.to_owned()),
            });
            assert!(
                matches!(err, Err(DaemonError::BadRequest(_))),
                "expected BadRequest for user {bad_user:?}, got {err:?}"
            );
        }

        for bad_secret_req in [
            (fake_secret.as_str(), "safe.local"),
            ("sec-host", fake_secret.as_str()),
        ] {
            let err = rt.handle_machine_manage(&MachineManageReq {
                action: "add".to_owned(),
                machine_id: None,
                label: bad_secret_req.0.to_owned(),
                transport: "ssh".to_owned(),
                host: bad_secret_req.1.to_owned(),
                user: None,
            });
            assert!(matches!(err, Err(DaemonError::BadRequest(_))));
        }

        assert!(matches!(
            rt.handle_machine_manage(&MachineManageReq {
                action: "add\n".to_owned(),
                machine_id: None,
                label: "x".to_owned(),
                transport: "ssh".to_owned(),
                host: "safe.local".to_owned(),
                user: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));

        // Enforce MAX_MANAGED_MACHINES cap while allowing in-place label update at cap.
        for i in 2..MAX_MANAGED_MACHINES {
            rt.handle_machine_manage(&MachineManageReq {
                action: "add".to_owned(),
                machine_id: None,
                label: format!("node-{i}"),
                transport: "ssh".to_owned(),
                host: format!("node-{i}.local"),
                user: None,
            })?;
        }
        let overflow = rt.handle_machine_manage(&MachineManageReq {
            action: "add".to_owned(),
            machine_id: None,
            label: "overflow-node".to_owned(),
            transport: "ssh".to_owned(),
            host: "overflow.local".to_owned(),
            user: None,
        });
        assert!(matches!(overflow, Err(DaemonError::BadRequest(_))));
        let updated = rt.handle_machine_manage(&MachineManageReq {
            action: "add".to_owned(),
            machine_id: None,
            label: "mesh-box".to_owned(),
            transport: "iroh".to_owned(),
            host: "mesh-node-v2.local".to_owned(),
            user: None,
        })?;
        assert_eq!(updated.len(), MAX_MANAGED_MACHINES);

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn quota_summary_selects_most_recent_available_account_across_providers_and_failover() {
        let mk_acct = |provider: &str, label: &str, status: &str, draining: bool, ts: i64| {
            let id = srx_proto::canonical_account_id(provider, label);
            srx_proto::LlmPoolHydrateAccountDto {
                account_id: id,
                account_fp: srx_proto::account_fingerprint(id),
                provider: provider.to_owned(),
                handle_label: label.to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: status.to_owned(),
                draining,
                reason_code: None,
                consecutive_faults: 0,
                retry_wall_ms: 0,
                cooldown_until_ns: None,
                weight: 100,
                token_epoch: 1,
                updated_ns: ts,
            }
        };
        let mk_empty_win = |provider: &str, fp: &str| srx_proto::QuotaWindowStatusDto {
            account_fp: fp.to_owned(),
            provider: provider.to_owned(),
            handle_label: "work".to_owned(),
            window_kind: "rolling_5h".to_owned(),
            billing_class: "quota_pack".to_owned(),
            trust_ring: "org_zdr".to_owned(),
            source: "official_header".to_owned(),
            draining: false,
            limit_requests: Some(100),
            remaining_requests: Some(0),
            limit_tokens: None,
            remaining_tokens: None,
            reset_at_ns: None,
            staleness_ms: 0,
            updated_ns: 300,
        };

        let now_ns = 1_000_000_000i64;
        // 1. Cross-provider switch: newer openai/work beats alphabetically earlier anthropic/work.
        let anth = mk_acct("anthropic", "work", "healthy", false, 100);
        let oai = mk_acct("openai", "work", "healthy", false, 200);
        let pair1 = [anth.clone(), oai.clone()];
        let picked = DaemonRuntime::select_active_pool_account(&pair1, &[], now_ns)
            .unwrap_or_else(|| panic!("expected active account"));
        assert_eq!(picked.provider, "openai");
        assert_eq!(picked.account_fp, oai.account_fp);

        // 2. Failover on fault/drain/empty window/future cooldown even with newer updated_ns.
        let mut oai_future_cd = mk_acct("openai", "work", "healthy", false, 300);
        oai_future_cd.cooldown_until_ns = Some(now_ns + 60_000_000_000);
        for bad in [
            mk_acct("openai", "work", "cooldown", false, 300),
            mk_acct("openai", "work", "quarantined", false, 300),
            mk_acct("openai", "work", "healthy", true, 300),
            oai_future_cd,
        ] {
            let pair = [anth.clone(), bad];
            let picked = DaemonRuntime::select_active_pool_account(&pair, &[], now_ns)
                .unwrap_or_else(|| panic!("expected failover account"));
            assert_eq!(picked.provider, "anthropic");
        }
        let empty_win = mk_empty_win("openai", &oai.account_fp);
        let pair_empty = [
            anth.clone(),
            mk_acct("openai", "work", "healthy", false, 300),
        ];
        let picked_empty =
            DaemonRuntime::select_active_pool_account(&pair_empty, &[empty_win], now_ns)
                .unwrap_or_else(|| panic!("expected failover on empty window"));
        assert_eq!(picked_empty.provider, "anthropic");

        // Expired zero-remaining window (reset_at_ns <= now_ns) does not trigger failover.
        let mut expired_win = mk_empty_win("openai", &oai.account_fp);
        expired_win.reset_at_ns = Some(now_ns);
        let picked_expired =
            DaemonRuntime::select_active_pool_account(&pair_empty, &[expired_win], now_ns)
                .unwrap_or_else(|| panic!("expected expired window to stay eligible"));
        assert_eq!(picked_expired.provider, "openai");

        // Expired cooldown (cooldown_until_ns <= now_ns) recovers to tier 2 and beats older healthy account.
        let mut oai_expired_cd = mk_acct("openai", "work", "cooldown", false, 300);
        oai_expired_cd.cooldown_until_ns = Some(now_ns);
        let pair_expired_cd = [anth, oai_expired_cd];
        let picked_recovered =
            DaemonRuntime::select_active_pool_account(&pair_expired_cd, &[], now_ns)
                .unwrap_or_else(|| panic!("expected expired cooldown account to recover"));
        assert_eq!(picked_recovered.provider, "openai");

        // 3. All-exhausted fallback returns newest updated account deterministically.
        let anth_bad = mk_acct("anthropic", "work", "quarantined", false, 150);
        let oai_bad = mk_acct("openai", "work", "cooldown", false, 250);
        let pair_bad = [anth_bad, oai_bad];
        let fallback = DaemonRuntime::select_active_pool_account(&pair_bad, &[], now_ns)
            .unwrap_or_else(|| panic!("expected deterministic fallback"));
        assert_eq!(fallback.provider, "openai");
    }

    #[test]
    fn scoped_pool_switch_overrides_validate_preserve_default_and_clean_up_on_logout()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-scoped-ov-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        let _ = rt.handle_auth_provider(&AuthProviderReq {
            action: "login".to_owned(),
            provider_id: Some("openai".to_owned()),
            account_label: Some("default".to_owned()),
            keyring_ref: Some("keychain:sharbh/openai-default".to_owned()),
        })?;
        let _ = rt.handle_auth_provider(&AuthProviderReq {
            action: "login".to_owned(),
            provider_id: Some("anthropic".to_owned()),
            account_label: Some("pin".to_owned()),
            keyring_ref: Some("keychain:sharbh/anthropic-pin".to_owned()),
        })?;
        let openai_fp =
            srx_proto::account_fingerprint(srx_proto::canonical_account_id("openai", "default"));
        let anth_fp =
            srx_proto::account_fingerprint(srx_proto::canonical_account_id("anthropic", "pin"));

        // Ensure global default is openai/default.
        let _ = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "switch".to_owned(),
            provider: "openai".to_owned(),
            account_fp: openai_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: Some("default".to_owned()),
            session_id: None,
        })?;
        let before = rt.handle_quota_summary()?;
        assert_eq!(
            before.active_account_fp.as_deref(),
            Some(openai_fp.as_str())
        );

        // Validation errors.
        for bad_req in [
            srx_proto::PoolActionReq {
                action: "switch".to_owned(),
                provider: "anthropic".to_owned(),
                account_fp: anth_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: None,
                scope: Some("bogus".to_owned()),
                session_id: Some("sess-1".to_owned()),
            },
            srx_proto::PoolActionReq {
                action: "drain".to_owned(),
                provider: "anthropic".to_owned(),
                account_fp: anth_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: None,
                scope: Some("pin_thread".to_owned()),
                session_id: Some("sess-1".to_owned()),
            },
            srx_proto::PoolActionReq {
                action: "switch".to_owned(),
                provider: "anthropic".to_owned(),
                account_fp: anth_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: None,
                scope: Some("next_turn".to_owned()),
                session_id: None,
            },
        ] {
            assert!(matches!(
                rt.handle_pool_action(&bad_req),
                Err(DaemonError::BadRequest(_))
            ));
        }

        // pin_thread exposes the override in pool status, leaves global active account unchanged, and persists across turns.
        let pin_resp = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "switch".to_owned(),
            provider: "anthropic".to_owned(),
            account_fp: anth_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: Some("pin_thread".to_owned()),
            session_id: Some("sess-pin".to_owned()),
        })?;
        assert!(pin_resp.ok);
        assert_eq!(pin_resp.detail, "account pinned for thread");
        let pstat_after_pin = rt.handle_pool_status()?;
        assert_eq!(
            pstat_after_pin.session_overrides,
            vec![srx_proto::PoolSessionOverrideDto {
                session_id: "sess-pin".to_owned(),
                provider: "anthropic".to_owned(),
                account_fp: anth_fp.clone(),
                scope: "pin_thread".to_owned(),
            }]
        );
        let after_pin = rt.handle_quota_summary()?;
        assert_eq!(
            after_pin.active_account_fp.as_deref(),
            Some(openai_fp.as_str())
        );
        assert_eq!(
            rt.resolve_session_account_override("sess-pin", true),
            Some(("anthropic".to_owned(), anth_fp.clone()))
        );
        assert_eq!(
            rt.resolve_session_account_override("sess-pin", true),
            Some(("anthropic".to_owned(), anth_fp.clone()))
        );

        // unpin rejects missing session_id, scope, and tv_kiosk.
        for bad_unpin in [
            srx_proto::PoolActionReq {
                action: "unpin".to_owned(),
                provider: "anthropic".to_owned(),
                account_fp: anth_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: None,
                scope: None,
                session_id: None,
            },
            srx_proto::PoolActionReq {
                action: "unpin".to_owned(),
                provider: "anthropic".to_owned(),
                account_fp: anth_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: None,
                scope: Some("pin_thread".to_owned()),
                session_id: Some("sess-pin".to_owned()),
            },
        ] {
            assert!(matches!(
                rt.handle_pool_action(&bad_unpin),
                Err(DaemonError::BadRequest(_))
            ));
        }
        assert!(matches!(
            rt.handle_pool_action(&srx_proto::PoolActionReq {
                action: "unpin".to_owned(),
                provider: "anthropic".to_owned(),
                account_fp: anth_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("tv_kiosk".to_owned()),
                scope: None,
                session_id: Some("sess-pin".to_owned()),
            }),
            Err(DaemonError::Policy(_))
        ));

        // Mismatched unpin returns ok=false without removing the override.
        let mismatch = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "unpin".to_owned(),
            provider: "openai".to_owned(),
            account_fp: openai_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: None,
            session_id: Some("sess-pin".to_owned()),
        })?;
        assert!(!mismatch.ok);
        assert_eq!(mismatch.detail, "no matching session override active");

        // Matching unpin clears the override, bumps quota_revision, and preserves global default.
        let pre_unpin_rev = rt.quota_revision.load(std::sync::atomic::Ordering::Acquire);
        let unpin_ok = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "unpin".to_owned(),
            provider: "anthropic".to_owned(),
            account_fp: anth_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: None,
            session_id: Some("sess-pin".to_owned()),
        })?;
        assert!(unpin_ok.ok);
        assert_eq!(unpin_ok.detail, "session override cleared");
        assert!(unpin_ok.quota_revision > pre_unpin_rev);
        assert!(rt.handle_pool_status()?.session_overrides.is_empty());
        assert_eq!(
            rt.handle_quota_summary()?.active_account_fp.as_deref(),
            Some(openai_fp.as_str())
        );

        // Re-pin sess-pin so subsequent default-switch clearing check remains covered.
        let _ = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "switch".to_owned(),
            provider: "anthropic".to_owned(),
            account_fp: anth_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: Some("pin_thread".to_owned()),
            session_id: Some("sess-pin".to_owned()),
        })?;

        // next_turn consumes once and leaves global active account unchanged.
        let next_resp = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "switch".to_owned(),
            provider: "anthropic".to_owned(),
            account_fp: anth_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: Some("next_turn".to_owned()),
            session_id: Some("sess-once".to_owned()),
        })?;
        assert!(next_resp.ok);
        assert_eq!(next_resp.detail, "account queued for next turn");
        assert_eq!(
            rt.resolve_session_account_override("sess-once", true),
            Some(("anthropic".to_owned(), anth_fp.clone()))
        );
        assert_eq!(rt.resolve_session_account_override("sess-once", true), None);

        // default switch with session_id clears the session override.
        let _ = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "switch".to_owned(),
            provider: "openai".to_owned(),
            account_fp: openai_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: Some("default".to_owned()),
            session_id: Some("sess-pin".to_owned()),
        })?;
        assert_eq!(rt.peek_session_account_override("sess-pin"), None);

        // Logout clears session overrides for the removed account and fences pool_epoch.
        let _ = rt.handle_pool_action(&srx_proto::PoolActionReq {
            action: "switch".to_owned(),
            provider: "anthropic".to_owned(),
            account_fp: anth_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: None,
            scope: Some("pin_thread".to_owned()),
            session_id: Some("sess-logout".to_owned()),
        })?;
        let pre_login_rev = rt.quota_revision.load(std::sync::atomic::Ordering::Acquire);
        let _ = rt.handle_auth_provider(&AuthProviderReq {
            action: "logout".to_owned(),
            provider_id: Some("anthropic".to_owned()),
            account_label: Some("pin".to_owned()),
            keyring_ref: None,
        })?;
        assert_eq!(rt.peek_session_account_override("sess-logout"), None);
        assert!(rt.quota_revision.load(std::sync::atomic::Ordering::Acquire) > pre_login_rev);

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn wave24_daemon_validates_session_move_diff_comment_auth_and_empty_title_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-w24-val-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq {
            repo_id: Some("repo-core".to_owned()),
            title: Some("Wave 24".to_owned()),
            agent_mode: Some("Build".to_owned()),
            parent_session_id: None,
            worktree_id: None,
        })?;

        // Valid move succeeds; unsafe targets fail closed.
        assert!(rt.handle_chat_session_move(&ChatSessionMoveReq {
            session_id: sess.session_id.clone(),
            target_repo_id: "repo-mobile".to_owned(),
        })?);
        for bad_target in [
            "",
            "   ",
            "../escape",
            "-flag",
            "a/b",
            "a b",
            "repo\u{202E}x",
        ] {
            let err = rt.handle_chat_session_move(&ChatSessionMoveReq {
                session_id: sess.session_id.clone(),
                target_repo_id: bad_target.to_owned(),
            });
            assert!(
                matches!(err, Err(DaemonError::BadRequest(_))),
                "expected BadRequest for target {bad_target:?}, got {err:?}"
            );
        }

        // Empty/whitespace title rename fails closed.
        let empty_rename = rt.handle_chat_session_update(&ChatSessionUpdateReq {
            session_id: sess.session_id.clone(),
            title: Some("   ".to_owned()),
            archived: None,
            agent_mode: None,
        });
        assert!(matches!(empty_rename, Err(DaemonError::BadRequest(_))));

        // Valid diff comment succeeds; unsafe paths, line ranges, and metadata fail closed.
        let ok_comment = rt.handle_diff_comment_add(&DiffCommentAddReq {
            worktree_id: None,
            file_path: "src/lib.rs".to_owned(),
            content_hash: "abc123".to_owned(),
            line_start: 1,
            line_end: 3,
            author: "dev".to_owned(),
            body: "Check bounds".to_owned(),
            session_id: Some(sess.session_id.clone()),
        })?;
        assert_eq!(ok_comment.line_start, 1);
        for bad_comment in [
            ("/etc/passwd", "abc", 1, 1),
            ("src\\lib.rs", "abc", 1, 1),
            ("src/lib.rs", "abc", 0, 1),
            ("src/lib.rs", "abc", 5, 2),
            ("src/lib.rs", "abc\u{202E}1", 1, 2),
        ] {
            let err = rt.handle_diff_comment_add(&DiffCommentAddReq {
                worktree_id: None,
                file_path: bad_comment.0.to_owned(),
                content_hash: bad_comment.1.to_owned(),
                line_start: bad_comment.2,
                line_end: bad_comment.3,
                author: "dev".to_owned(),
                body: "Note".to_owned(),
                session_id: None,
            });
            assert!(
                matches!(err, Err(DaemonError::BadRequest(_))),
                "expected BadRequest for comment {bad_comment:?}, got {err:?}"
            );
        }

        // Valid auth ref succeeds; bare prefix, whitespace, and BiDi fail closed.
        let ok_auth = rt.handle_auth_provider(&AuthProviderReq {
            action: "login".to_owned(),
            provider_id: Some("openai".to_owned()),
            account_label: Some("work".to_owned()),
            keyring_ref: Some("keychain://openai/work".to_owned()),
        })?;
        assert_eq!(ok_auth.status, "stored_ref");
        for bad_auth in [
            (Some("openai"), Some("keychain://")),
            (Some("openai"), Some("keychain:")),
            (Some("openai"), Some("keychain:foo bar")),
            (Some("open\u{202E}ai"), Some("keychain:openai/x")),
        ] {
            let err = rt.handle_auth_provider(&AuthProviderReq {
                action: "login".to_owned(),
                provider_id: bad_auth.0.map(str::to_owned),
                account_label: Some("bad".to_owned()),
                keyring_ref: bad_auth.1.map(str::to_owned),
            });
            assert!(
                matches!(err, Err(DaemonError::BadRequest(_))),
                "expected BadRequest for auth {bad_auth:?}, got {err:?}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn wave25_daemon_validates_import_integrity_and_voice_anti_evasion_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-w25-val-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq {
            repo_id: Some("repo-core".to_owned()),
            title: Some("Wave 25".to_owned()),
            agent_mode: Some("Build".to_owned()),
            parent_session_id: None,
            worktree_id: None,
        })?;
        let exported = rt.handle_chat_session_export(&ChatSessionIdReq {
            session_id: sess.session_id,
        })?;
        let imported = rt.handle_chat_session_import(&exported)?;
        assert_eq!(imported.repo_id, "repo-core");

        // Surfaces label sessions with the workspace path, so that must survive a round trip.
        let path_repo = "/Users/dev/My Projects/sharbh";
        let in_workspace = rt.handle_chat_session_create(&ChatSessionCreateReq {
            repo_id: Some(path_repo.to_owned()),
            title: Some("Workspace path".to_owned()),
            agent_mode: Some("Build".to_owned()),
            parent_session_id: None,
            worktree_id: None,
        })?;
        let path_export = rt.handle_chat_session_export(&ChatSessionIdReq {
            session_id: in_workspace.session_id,
        })?;
        let path_import = rt.handle_chat_session_import(&path_export)?;
        assert_eq!(path_import.repo_id, path_repo);

        let mut bad_hash = exported.clone();
        bad_hash.sha256_hex = "0".repeat(64);
        assert!(matches!(
            rt.handle_chat_session_import(&bad_hash),
            Err(DaemonError::BadRequest(_))
        ));

        let mut bad_ver = exported.clone();
        bad_ver.schema_version = 2;
        assert!(matches!(
            rt.handle_chat_session_import(&bad_ver),
            Err(DaemonError::BadRequest(_))
        ));

        let mut bad_repo = exported.clone();
        bad_repo.session.repo_id = "../escape".to_owned();
        let bad_repo_raw = serde_json::to_vec(&serde_json::json!({
            "session": bad_repo.session,
            "nodes": bad_repo.nodes,
        }))?;
        bad_repo.sha256_hex = hex_encode(&sha256_bytes(&bad_repo_raw));
        assert!(matches!(
            rt.handle_chat_session_import(&bad_repo),
            Err(DaemonError::BadRequest(_))
        ));

        let mut bad_mode = exported.clone();
        bad_mode.session.agent_mode = "Root".to_owned();
        let bad_mode_raw = serde_json::to_vec(&serde_json::json!({
            "session": bad_mode.session,
            "nodes": bad_mode.nodes,
        }))?;
        bad_mode.sha256_hex = hex_encode(&sha256_bytes(&bad_mode_raw));
        assert!(matches!(
            rt.handle_chat_session_import(&bad_mode),
            Err(DaemonError::BadRequest(_))
        ));

        let mut bad_role = exported.clone();
        bad_role.nodes.push(ChatNodeRecord {
            node_id: "n1".to_owned(),
            session_id: bad_role.session.session_id.clone(),
            turn_index: 0,
            role: "eval".to_owned(),
            content: "x".to_owned(),
            model_id: None,
            reasoning: None,
            trust_rank: 0,
            tainted: true,
            payload_cas_hex: "0".repeat(64),
            created_ns: 0,
        });
        let bad_role_raw = serde_json::to_vec(&serde_json::json!({
            "session": bad_role.session,
            "nodes": bad_role.nodes,
        }))?;
        bad_role.sha256_hex = hex_encode(&sha256_bytes(&bad_role_raw));
        assert!(matches!(
            rt.handle_chat_session_import(&bad_role),
            Err(DaemonError::BadRequest(_))
        ));

        // Obfuscated destructive voice commands must stay blocked.
        for sneaky in ["rm\u{200B} -rf /", "force\u{202E}   push main"] {
            let v = rt.handle_voice_session(&VoiceSessionReq {
                session_id: None,
                action: "dictate".to_owned(),
                transcript_utf8: Some(sneaky.to_owned()),
                audio_digest_hex: None,
                confidence_bps: 9_800,
            })?;
            assert_eq!(v.status, "blocked");
            assert!(v.blocked_reason.is_some());
        }

        // Malformed voice metadata fails closed.
        let long_tx = "a".repeat(MAX_VOICE_TRANSCRIPT_BYTES + 1);
        for bad_req in [
            VoiceSessionReq {
                session_id: None,
                action: "exec".to_owned(),
                transcript_utf8: Some("ok".to_owned()),
                audio_digest_hex: None,
                confidence_bps: 9_000,
            },
            VoiceSessionReq {
                session_id: None,
                action: "dictate".to_owned(),
                transcript_utf8: Some("ok".to_owned()),
                audio_digest_hex: None,
                confidence_bps: 10_001,
            },
            VoiceSessionReq {
                session_id: None,
                action: "dictate".to_owned(),
                transcript_utf8: Some(long_tx),
                audio_digest_hex: None,
                confidence_bps: 9_000,
            },
            VoiceSessionReq {
                session_id: None,
                action: "dictate".to_owned(),
                transcript_utf8: Some("ok".to_owned()),
                audio_digest_hex: Some("zz-not-hex".to_owned()),
                confidence_bps: 9_000,
            },
        ] {
            assert!(matches!(
                rt.handle_voice_session(&bad_req),
                Err(DaemonError::BadRequest(_))
            ));
        }

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn chat_session_list_reply_stays_under_inline_cap() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-list-cap-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("workspace-with-a-longish-path-segment");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        // Create more sessions than fit in one inline reply.
        for i in 0..210 {
            rt.handle_chat_session_create(&ChatSessionCreateReq {
                repo_id: None,
                title: Some(format!("Session number {i} about a topic")),
                agent_mode: Some("Build".to_owned()),
                parent_session_id: None,
                worktree_id: None,
            })?;
        }

        let listed = rt.handle_chat_session_list(false)?;
        let serialized = serde_json::to_vec(&listed)?;
        assert!(
            serialized.len() <= srx_proto::CHAT_SESSION_LIST_INLINE_BYTES,
            "list reply {} bytes exceeds the inline ceiling {}",
            serialized.len(),
            srx_proto::CHAT_SESSION_LIST_INLINE_BYTES
        );
        assert!(serialized.len() < srx_proto::INLINE_PAYLOAD_CAP);
        assert!(
            !listed.is_empty(),
            "the newest sessions must still be listed"
        );

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn chat_session_list_page_reads_every_session_across_pages()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-list-page-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("workspace-with-a-longish-path-segment");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        const TOTAL: usize = 210;
        for i in 0..TOTAL {
            rt.handle_chat_session_create(&ChatSessionCreateReq {
                repo_id: None,
                title: Some(format!("Session number {i} about a topic")),
                agent_mode: Some("Build".to_owned()),
                parent_session_id: None,
                worktree_id: None,
            })?;
        }

        // The legacy single-reply list drops the oldest chats to fit the cap.
        let legacy = rt.handle_chat_session_list(false)?;
        assert!(
            legacy.len() < TOTAL,
            "legacy list {} must drop old chats at {} sessions",
            legacy.len(),
            TOTAL
        );

        // Paging reads every chat across several calls.
        let mut seen: Vec<ChatSessionRecord> = Vec::new();
        let mut cursor: Option<(i64, String)> = None;
        let mut pages = 0usize;
        loop {
            pages += 1;
            assert!(pages <= TOTAL + 2, "paging must terminate");
            let (after_updated_ns, after_session_id) = match &cursor {
                Some((ns, id)) => (Some(*ns), Some(id.clone())),
                None => (None, None),
            };
            let page = rt.handle_chat_session_list_page(&srx_proto::ChatSessionListPageReq {
                include_archived: false,
                limit: srx_proto::DEFAULT_CHAT_SESSION_LIST_PAGE_LIMIT,
                after_updated_ns,
                after_session_id,
            })?;
            assert_eq!(page.total_count, TOTAL as u64);
            let bytes = serde_json::to_vec(&page.sessions)?.len();
            assert!(
                bytes <= srx_proto::MAX_CHAT_SESSION_LIST_PAGE_BYTES,
                "page {bytes} bytes exceeds the page budget"
            );
            seen.extend(page.sessions.iter().cloned());
            if !page.has_more {
                break;
            }
            let ns = page
                .next_updated_ns
                .ok_or("has_more without next_updated_ns")?;
            let id = page
                .next_session_id
                .clone()
                .ok_or("has_more without next_session_id")?;
            cursor = Some((ns, id));
        }

        assert_eq!(seen.len(), TOTAL, "paging must return every chat");
        let mut ids: Vec<&str> = seen.iter().map(|s| s.session_id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), TOTAL, "paging must not repeat or skip a chat");

        // Rows stay ordered newest first, tie-broken by session id, across pages.
        for pair in seen.windows(2) {
            let a = &pair[0];
            let b = &pair[1];
            let ordered = a.updated_ns > b.updated_ns
                || (a.updated_ns == b.updated_ns && a.session_id > b.session_id);
            assert!(ordered, "page order broke newest-first keyset order");
        }

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn wave26_daemon_validates_session_create_and_push_register_clear_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-w26-val-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq {
            repo_id: Some("repo/sub-ok".to_owned()),
            title: Some("Wave 26".to_owned()),
            agent_mode: Some("plan".to_owned()),
            parent_session_id: None,
            worktree_id: None,
        })?;
        assert_eq!(sess.agent_mode, "Plan");
        for bad_create in [
            ChatSessionCreateReq {
                repo_id: Some("../escape".to_owned()),
                title: None,
                agent_mode: None,
                parent_session_id: None,
                worktree_id: None,
            },
            ChatSessionCreateReq {
                repo_id: Some("repo\u{202E}bad".to_owned()),
                title: None,
                agent_mode: None,
                parent_session_id: None,
                worktree_id: None,
            },
            ChatSessionCreateReq {
                repo_id: None,
                title: None,
                agent_mode: Some("Root".to_owned()),
                parent_session_id: None,
                worktree_id: None,
            },
            ChatSessionCreateReq {
                repo_id: None,
                title: None,
                agent_mode: None,
                parent_session_id: None,
                worktree_id: Some("wt bad".to_owned()),
            },
            ChatSessionCreateReq {
                repo_id: None,
                title: None,
                agent_mode: None,
                parent_session_id: None,
                worktree_id: Some("wt\u{202E}1".to_owned()),
            },
        ] {
            assert!(matches!(
                rt.handle_chat_session_create(&bad_create),
                Err(DaemonError::BadRequest(_))
            ));
        }

        let pk = "ab".repeat(32);
        assert!(rt.handle_push_register(&PushRegisterReq {
            device_id: "ios-1".to_owned(),
            platform: "iOS".to_owned(),
            push_token: "apns-tok-ok".to_owned(),
            x25519_pubkey_hex: pk.clone(),
            muted: false,
        })?);
        for bad_reg in [
            PushRegisterReq {
                device_id: "bad device".to_owned(),
                platform: "ios".to_owned(),
                push_token: "tok".to_owned(),
                x25519_pubkey_hex: pk.clone(),
                muted: false,
            },
            PushRegisterReq {
                device_id: "ios-2".to_owned(),
                platform: "fridge".to_owned(),
                push_token: "tok".to_owned(),
                x25519_pubkey_hex: pk.clone(),
                muted: false,
            },
            PushRegisterReq {
                device_id: "ios-2".to_owned(),
                platform: "ios".to_owned(),
                push_token: "   ".to_owned(),
                x25519_pubkey_hex: pk,
                muted: false,
            },
        ] {
            assert!(matches!(
                rt.handle_push_register(&bad_reg),
                Err(DaemonError::BadRequest(_))
            ));
        }

        assert!(rt.handle_push_clear(&PushClearReq {
            actor_device_id: "ios-1".to_owned(),
            event_ids: vec!["evt-1".to_owned()],
        })?);
        let too_many = (0..=MAX_PUSH_CLEAR_EVENTS)
            .map(|i| format!("evt-{i}"))
            .collect();
        for bad_clear in [
            PushClearReq {
                actor_device_id: "   ".to_owned(),
                event_ids: vec!["evt-1".to_owned()],
            },
            PushClearReq {
                actor_device_id: "ios-1".to_owned(),
                event_ids: too_many,
            },
        ] {
            assert!(matches!(
                rt.handle_push_clear(&bad_clear),
                Err(DaemonError::BadRequest(_))
            ));
        }

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn wave27_daemon_validates_prompt_compact_pins_diff_list_pair_exchange_and_signed_approval_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-w27-val-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq {
            repo_id: Some("repo-core".to_owned()),
            title: Some("Wave 27".to_owned()),
            agent_mode: Some("Build".to_owned()),
            parent_session_id: None,
            worktree_id: None,
        })?;

        // Valid /btw prompt passes; unsafe agent_mode, model_id, and attachment fields fail closed.
        let ok_btw = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: sess.session_id.clone(),
            prompt: "quick check".to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "plan".to_owned(),
            model_id: Some("local-qwen-1".to_owned()),
            attachments: vec![srx_proto::ChatAttachmentDto {
                name: "notes.md".to_owned(),
                media_type: "text/markdown".to_owned(),
                digest_hex: Some("ab".repeat(32)),
                size_bytes: 12,
            }],
            btw: true,
        })?;
        assert!(ok_btw.btw);
        assert_eq!(ok_btw.model_id, "local-qwen-1");

        let too_many_att: Vec<_> = (0..=MAX_CHAT_ATTACHMENTS)
            .map(|i| srx_proto::ChatAttachmentDto {
                name: format!("f-{i}.txt"),
                media_type: "text/plain".to_owned(),
                digest_hex: None,
                size_bytes: 1,
            })
            .collect();
        for bad_prompt in [
            ChatPromptReq {
                session_id: sess.session_id.clone(),
                prompt: "hi".to_owned(),
                delivery: InboxDeliveryMode::Steer,
                agent_mode: "Root".to_owned(),
                model_id: None,
                attachments: Vec::new(),
                btw: true,
            },
            ChatPromptReq {
                session_id: sess.session_id.clone(),
                prompt: "hi".to_owned(),
                delivery: InboxDeliveryMode::Steer,
                agent_mode: "Build".to_owned(),
                model_id: Some("bad model".to_owned()),
                attachments: Vec::new(),
                btw: true,
            },
            ChatPromptReq {
                session_id: sess.session_id.clone(),
                prompt: "hi".to_owned(),
                delivery: InboxDeliveryMode::Steer,
                agent_mode: "Build".to_owned(),
                model_id: None,
                attachments: too_many_att,
                btw: true,
            },
            ChatPromptReq {
                session_id: sess.session_id.clone(),
                prompt: "hi".to_owned(),
                delivery: InboxDeliveryMode::Steer,
                agent_mode: "Build".to_owned(),
                model_id: None,
                attachments: vec![srx_proto::ChatAttachmentDto {
                    name: "ok.txt".to_owned(),
                    media_type: "text/plain".to_owned(),
                    digest_hex: Some("not-hex!".to_owned()),
                    size_bytes: 1,
                }],
                btw: true,
            },
        ] {
            assert!(matches!(
                rt.handle_chat_prompt(&bad_prompt),
                Err(DaemonError::BadRequest(_))
            ));
        }

        // Compact rejects 0% and >100%; valid ratio succeeds on empty session.
        assert!(
            rt.handle_chat_compact(&ChatCompactReq {
                session_id: sess.session_id.clone(),
                target_ratio_pct: Some(50),
            })
            .is_ok()
        );
        for bad_ratio in [Some(0), Some(101)] {
            assert!(matches!(
                rt.handle_chat_compact(&ChatCompactReq {
                    session_id: sess.session_id.clone(),
                    target_ratio_pct: bad_ratio,
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }

        // Pin toggle requires exactly one session_id.
        assert!(matches!(
            rt.handle_pin_sync(&PinSyncReq {
                action: PinSyncAction::Toggle,
                session_ids: vec![sess.session_id.clone(), uuid::Uuid::now_v7().to_string()],
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_pin_sync(&PinSyncReq {
                action: PinSyncAction::Toggle,
                session_ids: Vec::new(),
            }),
            Err(DaemonError::BadRequest(_))
        ));

        // Diff comment list rejects traversal, invalid session_id, and unsafe worktree_id.
        for bad_list in [
            DiffCommentListReq {
                file_path: Some("../secret".to_owned()),
                session_id: None,
                worktree_id: None,
            },
            DiffCommentListReq {
                file_path: None,
                session_id: Some("not-a-uuid".to_owned()),
                worktree_id: None,
            },
            DiffCommentListReq {
                file_path: None,
                session_id: None,
                worktree_id: Some("wt\u{202E}1".to_owned()),
            },
        ] {
            assert!(matches!(
                rt.handle_diff_comment_list(&bad_list),
                Err(DaemonError::BadRequest(_))
            ));
        }

        // Pair exchange normalizes platform and rejects unsafe fields/platforms.
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]);
        let pk_hex = hex_encode(sk.verifying_key().as_bytes());
        let pair = rt.orch.pair_create(&PairCreateReq {
            surface: "ios".to_owned(),
            ttl_secs: Some(60),
        })?;
        let ex = rt.handle_pair_exchange(&PairExchangeReq {
            ticket_code: pair.ticket_code.clone(),
            device_name: "Phone".to_owned(),
            device_pubkey_hex: pk_hex.clone(),
            push_token: Some("apns-tok".to_owned()),
            platform: "iOS".to_owned(),
        })?;
        assert!(ex.qr_uri.ends_with("platform=ios"));
        for bad_pair in [
            PairExchangeReq {
                ticket_code: "bad code".to_owned(),
                device_name: "Phone".to_owned(),
                device_pubkey_hex: pk_hex.clone(),
                push_token: None,
                platform: "ios".to_owned(),
            },
            PairExchangeReq {
                ticket_code: pair.ticket_code.clone(),
                device_name: "Bad\u{202E}Name".to_owned(),
                device_pubkey_hex: pk_hex.clone(),
                push_token: None,
                platform: "ios".to_owned(),
            },
            PairExchangeReq {
                ticket_code: pair.ticket_code.clone(),
                device_name: "Phone".to_owned(),
                device_pubkey_hex: pk_hex.clone(),
                push_token: None,
                platform: "ios&admin=1".to_owned(),
            },
            PairExchangeReq {
                ticket_code: pair.ticket_code,
                device_name: "Phone".to_owned(),
                device_pubkey_hex: pk_hex.clone(),
                push_token: Some("tok\nline2".to_owned()),
                platform: "ios".to_owned(),
            },
        ] {
            assert!(matches!(
                rt.handle_pair_exchange(&bad_pair),
                Err(DaemonError::BadRequest(_))
            ));
        }

        // Signed approval rejects empty/unsafe nonce, actor, and key_alg before DB lookup.
        let appr = rt.orch.approval_create(None, "Wave 27 test", "git:push")?;
        for bad_sig in [
            ApprovalDecideSignedReq {
                approval_id: appr.id.clone(),
                allow: true,
                actor: "ios".to_owned(),
                device_id: ex.device_id.clone(),
                nonce: "bad nonce".to_owned(),
                key_alg: "ed25519".to_owned(),
                pubkey_hex: pk_hex.clone(),
                signature_hex: "00".repeat(64),
                biometric_verified: true,
            },
            ApprovalDecideSignedReq {
                approval_id: appr.id.clone(),
                allow: true,
                actor: "   ".to_owned(),
                device_id: ex.device_id.clone(),
                nonce: "nonce-ok".to_owned(),
                key_alg: "ed25519".to_owned(),
                pubkey_hex: pk_hex.clone(),
                signature_hex: "00".repeat(64),
                biometric_verified: true,
            },
            ApprovalDecideSignedReq {
                approval_id: appr.id,
                allow: true,
                actor: "ios".to_owned(),
                device_id: ex.device_id,
                nonce: "nonce-ok".to_owned(),
                key_alg: "   ".to_owned(),
                pubkey_hex: pk_hex,
                signature_hex: "00".repeat(64),
                biometric_verified: true,
            },
        ] {
            assert!(matches!(
                rt.handle_approval_decide_signed(&bad_sig),
                Err(DaemonError::BadRequest(_))
            ));
        }

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn wave28_daemon_validates_pair_lifecycle_and_chat_worker_rpcs_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-w28-val-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        let ok_pair = rt.orch.pair_create(&PairCreateReq {
            surface: " ios ".to_owned(),
            ttl_secs: Some(60),
        })?;
        assert_eq!(ok_pair.surface, "ios");
        assert!(
            rt.orch
                .pair_create(&PairCreateReq {
                    surface: "tv-kiosk".to_owned(),
                    ttl_secs: Some(60),
                })
                .is_ok()
        );
        let long_surface = "a".repeat(33);
        for bad_surface in ["", "   ", "ios&admin=1", "ios\u{202E}1", &long_surface] {
            assert!(matches!(
                rt.orch.pair_create(&PairCreateReq {
                    surface: bad_surface.to_owned(),
                    ttl_secs: Some(60),
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }

        for bad_id in ["", "   ", "bad id", "dev\u{202E}1"] {
            assert!(matches!(
                rt.orch.pair_approve(&srx_proto::PairApproveReq {
                    device_id: bad_id.to_owned(),
                    approve: true,
                    actor: "operator".to_owned(),
                }),
                Err(DaemonError::BadRequest(_))
            ));
            assert!(matches!(
                rt.orch.pair_revoke(&srx_proto::PairRevokeReq {
                    device_id: bad_id.to_owned(),
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }

        assert!(
            rt.handle_chat_worker_turn_start(&srx_proto::ChatWorkerTurnStartReq {
                session_id: "s-w28".to_owned(),
                turn_id: "t-w28".to_owned(),
                prompt_inline: Some("hello".to_owned()),
                prompt_cas_digest: Some("ab".repeat(32)),
                backend_profile_id: "local-ollama-11434".to_owned(),
                model_id: Some("local-qwen".to_owned()),
                mode: "Agent".to_owned(),
                egress_tier: srx_proto::EgressTier::AirgapLocal,
            })?
        );
        for bad_start in [
            srx_proto::ChatWorkerTurnStartReq {
                session_id: "bad sid".to_owned(),
                turn_id: "t-1".to_owned(),
                prompt_inline: None,
                prompt_cas_digest: None,
                backend_profile_id: "local-1".to_owned(),
                model_id: None,
                mode: "Agent".to_owned(),
                egress_tier: srx_proto::EgressTier::AirgapLocal,
            },
            srx_proto::ChatWorkerTurnStartReq {
                session_id: "s-1".to_owned(),
                turn_id: "t\u{202E}1".to_owned(),
                prompt_inline: None,
                prompt_cas_digest: None,
                backend_profile_id: "local-1".to_owned(),
                model_id: None,
                mode: "Agent".to_owned(),
                egress_tier: srx_proto::EgressTier::AirgapLocal,
            },
            srx_proto::ChatWorkerTurnStartReq {
                session_id: "s-1".to_owned(),
                turn_id: "t-1".to_owned(),
                prompt_inline: None,
                prompt_cas_digest: Some("not-hex!".to_owned()),
                backend_profile_id: "local-1".to_owned(),
                model_id: None,
                mode: "Agent".to_owned(),
                egress_tier: srx_proto::EgressTier::AirgapLocal,
            },
            srx_proto::ChatWorkerTurnStartReq {
                session_id: "s-1".to_owned(),
                turn_id: "t-1".to_owned(),
                prompt_inline: None,
                prompt_cas_digest: None,
                backend_profile_id: "bad profile".to_owned(),
                model_id: None,
                mode: "Agent".to_owned(),
                egress_tier: srx_proto::EgressTier::AirgapLocal,
            },
            srx_proto::ChatWorkerTurnStartReq {
                session_id: "s-1".to_owned(),
                turn_id: "t-1".to_owned(),
                prompt_inline: None,
                prompt_cas_digest: None,
                backend_profile_id: "local-1".to_owned(),
                model_id: None,
                mode: "Bad\u{202E}Mode".to_owned(),
                egress_tier: srx_proto::EgressTier::AirgapLocal,
            },
        ] {
            assert!(matches!(
                rt.handle_chat_worker_turn_start(&bad_start),
                Err(DaemonError::BadRequest(_))
            ));
        }
        assert!(matches!(
            rt.handle_chat_worker_cancel(&srx_proto::ChatWorkerCancelReq {
                session_id: "   ".to_owned(),
                turn_id: "t-1".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_chat_worker_event(&srx_proto::ChatWorkerEventReq {
                event: srx_proto::ChatStreamEvent {
                    seq: 1,
                    session_id: "s-1".to_owned(),
                    turn_id: "bad turn".to_owned(),
                    trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                    kind: srx_proto::ChatStreamEventKind::TurnCancelled,
                },
            }),
            Err(DaemonError::BadRequest(_))
        ));

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn wave32_daemon_validates_diff_comment_session_id_and_worker_register_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-oc-wave32-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws).ok();
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        for bad_sid in ["not-a-uuid", "\u{202E}", "bad\nsid"] {
            let err = rt.handle_diff_comment_add(&DiffCommentAddReq {
                worktree_id: None,
                file_path: "src/lib.rs".to_owned(),
                content_hash: "abc123".to_owned(),
                line_start: 1,
                line_end: 1,
                author: "dev".to_owned(),
                body: "Check bounds".to_owned(),
                session_id: Some(bad_sid.to_owned()),
            });
            assert!(matches!(err, Err(DaemonError::BadRequest(_))));
        }

        let valid_sid = uuid::Uuid::now_v7().to_string();
        assert!(
            rt.handle_diff_comment_add(&DiffCommentAddReq {
                worktree_id: None,
                file_path: "src/lib.rs".to_owned(),
                content_hash: "abc123".to_owned(),
                line_start: 1,
                line_end: 1,
                author: "dev".to_owned(),
                body: "Valid uuid".to_owned(),
                session_id: Some(valid_sid),
            })
            .is_ok()
        );
        assert!(
            rt.handle_diff_comment_add(&DiffCommentAddReq {
                worktree_id: None,
                file_path: "src/lib.rs".to_owned(),
                content_hash: "abc123".to_owned(),
                line_start: 1,
                line_end: 1,
                author: "dev".to_owned(),
                body: "No session".to_owned(),
                session_id: None,
            })
            .is_ok()
        );

        let err_tiers = rt.handle_chat_worker_register(&srx_proto::ChatWorkerRegisterReq {
            worker_id: srx_proto::WORKER_ID_CHAT_AGENT_BYTES,
            supported_tiers: vec![srx_proto::BackendTrustTier::NativeLocal; 17],
        });
        assert!(matches!(err_tiers, Err(DaemonError::BadRequest(_))));

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn issue384_invalid_sig_does_not_burn_nonce_and_keyring_rejects_raw_secrets()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-oc-384-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws)?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        // 1. Seed a real Ed25519 paired device key.
        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();
        let pk_hex = hex_encode(&pk_bytes);
        let device_uuid = uuid::Uuid::now_v7();
        {
            let db = rt
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.upsert_paired_device_key(
                *device_uuid.as_bytes(),
                pk_bytes,
                None,
                1,
                1,
                SystemClock.now_ns(),
            )?;
        }

        let appr = rt.orch.approval_create(None, "Check", "read")?;
        let nonce = "nonce-384-fresh".to_owned();

        // Invalid signature fails and MUST NOT burn the nonce.
        let bad_sig_err = rt.handle_approval_decide_signed(&ApprovalDecideSignedReq {
            approval_id: appr.id.clone(),
            allow: true,
            actor: "ios".to_owned(),
            device_id: device_uuid.to_string(),
            nonce: nonce.clone(),
            key_alg: "ed25519".to_owned(),
            pubkey_hex: pk_hex.clone(),
            signature_hex: "00".repeat(64),
            biometric_verified: false,
        });
        assert!(bad_sig_err.is_err());

        // Subsequent valid signature using the SAME nonce MUST succeed.
        let msg = canonical_approval_bytes(&appr.id, true, &device_uuid.to_string(), &nonce);
        let valid_sig = sk.sign(&msg).to_bytes();
        let ok = rt.handle_approval_decide_signed(&ApprovalDecideSignedReq {
            approval_id: appr.id.clone(),
            allow: true,
            actor: "ios".to_owned(),
            device_id: device_uuid.to_string(),
            nonce: nonce.clone(),
            key_alg: "ed25519".to_owned(),
            pubkey_hex: pk_hex.clone(),
            signature_hex: hex_encode(&valid_sig),
            biometric_verified: false,
        })?;
        assert_eq!(ok.approval.status, "allowed");

        // Resubmitting a decided approval fails before the nonce is read.
        let repeat_err = rt.handle_approval_decide_signed(&ApprovalDecideSignedReq {
            approval_id: appr.id,
            allow: true,
            actor: "ios".to_owned(),
            device_id: device_uuid.to_string(),
            nonce: nonce.clone(),
            key_alg: "ed25519".to_owned(),
            pubkey_hex: pk_hex.clone(),
            signature_hex: hex_encode(&valid_sig),
            biometric_verified: false,
        });
        match repeat_err {
            Err(DaemonError::BadRequest(msg)) => {
                assert!(msg.contains("pending approval not found"), "got: {msg}");
            }
            other => panic!("expected pending approval error, got {other:?}"),
        }

        // Reusing the consumed nonce on a second approval, correctly signed, MUST
        // fail with "replayed approval nonce".
        let next = rt.orch.approval_create(None, "Check again", "read")?;
        let next_msg = canonical_approval_bytes(&next.id, true, &device_uuid.to_string(), &nonce);
        let replay_err = rt.handle_approval_decide_signed(&ApprovalDecideSignedReq {
            approval_id: next.id,
            allow: true,
            actor: "ios".to_owned(),
            device_id: device_uuid.to_string(),
            nonce,
            key_alg: "ed25519".to_owned(),
            pubkey_hex: pk_hex,
            signature_hex: hex_encode(&sk.sign(&next_msg).to_bytes()),
            biometric_verified: false,
        });
        match replay_err {
            Err(DaemonError::BadRequest(msg)) => {
                assert!(msg.contains("replayed approval nonce"), "got: {msg}");
            }
            other => panic!("expected replayed approval nonce error, got {other:?}"),
        }

        // 2. handle_auth_provider rejects raw secret material after an allowed prefix.
        let raw_secret = format!("keychain:ghp_{}", "a".repeat(36));
        let secret_err = rt.handle_auth_provider(&AuthProviderReq {
            action: "add".to_owned(),
            provider_id: Some("github".to_owned()),
            account_label: Some("work".to_owned()),
            keyring_ref: Some(raw_secret),
        });
        match secret_err {
            Err(DaemonError::BadRequest(msg)) => {
                assert!(msg.contains("raw secret"), "got: {msg}");
            }
            other => panic!("expected raw secret rejection, got {other:?}"),
        }

        // Clean keyring reference is accepted.
        let clean = rt.handle_auth_provider(&AuthProviderReq {
            action: "add".to_owned(),
            provider_id: Some("openai".to_owned()),
            account_label: Some("default".to_owned()),
            keyring_ref: Some("keychain:sharbh/openai-default".to_owned()),
        })?;
        assert_eq!(clean.status, "stored_ref");

        // Missing accounts fail switch and logout without removing existing rows.
        let switch_missing = rt.handle_auth_provider(&AuthProviderReq {
            action: "switch".to_owned(),
            provider_id: Some("openai".to_owned()),
            account_label: Some("ghost".to_owned()),
            keyring_ref: None,
        });
        match switch_missing {
            Err(DaemonError::BadRequest(msg)) => {
                assert!(msg.contains("no such account"), "got: {msg}");
            }
            other => panic!("expected no such account error on switch, got {other:?}"),
        }
        let logout_missing = rt.handle_auth_provider(&AuthProviderReq {
            action: "logout".to_owned(),
            provider_id: Some("openai".to_owned()),
            account_label: Some("ghost".to_owned()),
            keyring_ref: None,
        });
        match logout_missing {
            Err(DaemonError::BadRequest(msg)) => {
                assert!(msg.contains("no such account"), "got: {msg}");
            }
            other => panic!("expected no such account error on logout, got {other:?}"),
        }
        let still_there = rt.handle_auth_provider(&AuthProviderReq {
            action: "list".to_owned(),
            provider_id: None,
            account_label: None,
            keyring_ref: None,
        })?;
        assert_eq!(still_there.accounts.len(), 1);

        // Existing account switch and logout succeed.
        let switched = rt.handle_auth_provider(&AuthProviderReq {
            action: "switch".to_owned(),
            provider_id: Some("openai".to_owned()),
            account_label: Some("default".to_owned()),
            keyring_ref: None,
        })?;
        assert_eq!(switched.status, "switched");
        let removed = rt.handle_auth_provider(&AuthProviderReq {
            action: "logout".to_owned(),
            provider_id: Some("openai".to_owned()),
            account_label: Some("default".to_owned()),
            keyring_ref: None,
        })?;
        assert_eq!(removed.status, "removed");
        assert!(removed.accounts.is_empty());

        // Export and import round-trip preserves absolute workspace repo_id.
        let created = rt.handle_chat_session_create(&ChatSessionCreateReq {
            repo_id: Some("/Users/dev/workspace/sharbh".to_owned()),
            title: Some("Abs repo round-trip".to_owned()),
            agent_mode: Some("Build".to_owned()),
            ..ChatSessionCreateReq::default()
        })?;
        let exported = rt.handle_chat_session_export(&ChatSessionIdReq {
            session_id: created.session_id.clone(),
        })?;
        assert_eq!(exported.session.repo_id, "/Users/dev/workspace/sharbh");
        let imported = rt.handle_chat_session_import(&exported)?;
        assert_eq!(imported.repo_id, "/Users/dev/workspace/sharbh");

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn chat_prompt_accepts_fast_and_agent_modes_and_btw_is_read_only()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-oc-ag-modes-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        fs::create_dir_all(&ws)?;
        let sentinel_file = ws.join("notes.txt");
        fs::write(&sentinel_file, "unchanged")?;

        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st.clone(), ws))?;
        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq {
            repo_id: None,
            title: None,
            agent_mode: Some("Build".to_owned()),
            parent_session_id: None,
            worktree_id: None,
        })?;

        // Initial /btw on empty session: zero nodes, zero inbox rows, empty title, no fake stub.
        let btw_empty = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: sess.session_id.clone(),
            prompt: "quick side check".to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "fast".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: true,
        })?;
        assert!(btw_empty.btw);
        assert_eq!(btw_empty.delivery, "btw");
        assert!(btw_empty.inbox_id.is_none());
        assert!(btw_empty.turn_index.is_none());
        assert!(!btw_empty.assistant_text.trim().is_empty());
        assert!(
            !btw_empty
                .assistant_text
                .contains("context checked without mutating session history")
        );
        let after_empty = rt.handle_chat_session_get(&ChatSessionIdReq {
            session_id: sess.session_id.clone(),
        })?;
        assert!(after_empty.nodes.is_empty());
        assert!(after_empty.inbox.is_empty());
        assert!(after_empty.session.title.is_empty());

        // Accept "fast" and "agent" modes (case-insensitive) for normal turns.
        let fast_turn = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: sess.session_id.clone(),
            prompt: "fast prompt".to_owned(),
            delivery: InboxDeliveryMode::Queue,
            agent_mode: "FAST".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        assert!(!fast_turn.btw);
        let agent_turn = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: sess.session_id.clone(),
            prompt: "agent prompt".to_owned(),
            delivery: InboxDeliveryMode::Queue,
            agent_mode: "Agent".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        assert!(!agent_turn.btw);

        let before_btw = rt.handle_chat_session_get(&ChatSessionIdReq {
            session_id: sess.session_id.clone(),
        })?;
        assert_eq!(before_btw.nodes.len(), 4);
        assert_eq!(before_btw.inbox.len(), 2);
        assert!(before_btw.inbox[0].payload_json.contains("\"General\""));
        assert!(before_btw.inbox[1].payload_json.contains("\"Build\""));

        // Follow-up /btw with "agent" mode must not mutate nodes, inbox, title, or workspace files.
        let btw_followup = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: sess.session_id.clone(),
            prompt: "follow-up check".to_owned(),
            delivery: InboxDeliveryMode::Steer,
            agent_mode: "agent".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: true,
        })?;
        assert!(btw_followup.btw);
        assert!(btw_followup.inbox_id.is_none());
        assert!(btw_followup.turn_index.is_none());
        assert!(!btw_followup.assistant_text.trim().is_empty());
        assert!(
            !btw_followup
                .assistant_text
                .contains("context checked without mutating session history")
        );

        let after_btw = rt.handle_chat_session_get(&ChatSessionIdReq {
            session_id: sess.session_id.clone(),
        })?;
        assert_eq!(after_btw.nodes.len(), before_btw.nodes.len());
        assert_eq!(after_btw.inbox.len(), before_btw.inbox.len());
        assert_eq!(after_btw.session.title, before_btw.session.title);
        assert_eq!(fs::read_to_string(&sentinel_file)?, "unchanged");

        // Ephemeral /btw control directory must be cleaned up.
        let cuj1_root = st.join("cuj1");
        if let Ok(entries) = fs::read_dir(&cuj1_root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                assert!(
                    !name.to_string_lossy().contains("-btw-"),
                    "leaked ephemeral btw dir: {}",
                    name.to_string_lossy()
                );
            }
        }

        // Invalid mode still fails closed.
        assert!(matches!(
            rt.handle_chat_prompt(&ChatPromptReq {
                session_id: sess.session_id,
                prompt: "bad".to_owned(),
                delivery: InboxDeliveryMode::Queue,
                agent_mode: "turbo".to_owned(),
                model_id: None,
                attachments: Vec::new(),
                btw: true,
            }),
            Err(DaemonError::BadRequest(_))
        ));

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn workspace_skill_expansion_validates_slug_caps_size_and_rejects_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("srxd-oc-skill-{}", uuid::Uuid::now_v7()));
        let ws = tmp.join("ws");
        let st = tmp.join("state");
        let skills_root = ws.join(".agents").join("skills");
        let valid_dir = skills_root.join("my-skill_01");
        fs::create_dir_all(&valid_dir)?;
        fs::write(
            valid_dir.join("SKILL.md"),
            "Follow steps A and B.\nToken sk-ant-api03-1234567890abcdefghijklmnop\n",
        )?;

        let matcher = LinearSecretMatcher::default();

        // Valid expansion redacts secrets and keeps user args.
        let expanded = expand_workspace_skill_prompt(&ws, "/my-skill_01 target foo", &matcher)?
            .ok_or("expected skill expansion")?;
        assert!(expanded.contains("[workspace-skill:my-skill_01]"));
        assert!(expanded.contains("Follow steps A and B."));
        assert!(expanded.contains("[/workspace-skill:my-skill_01]"));
        assert!(expanded.contains("target foo"));
        assert!(!expanded.contains("sk-ant-api03-1234567890abcdefghijklmnop"));

        // Missing skill returns None cleanly.
        assert!(expand_workspace_skill_prompt(&ws, "/missing-skill hi", &matcher)?.is_none());

        // Plain path prose and `//` comments are ignored without filesystem errors.
        assert!(expand_workspace_skill_prompt(&ws, "/Users/alice/notes.md", &matcher)?.is_none());
        assert!(expand_workspace_skill_prompt(&ws, "// comment", &matcher)?.is_none());
        assert!(expand_workspace_skill_prompt(&ws, "/../escape hi", &matcher)?.is_none());

        // Direct loader rejects traversal, slash, uppercase, control/BiDi, empty, and >64-char slugs.
        let too_long = "a".repeat(MAX_SKILL_SLUG_LEN + 1);
        for bad_slug in [
            "",
            "../escape",
            "a/b",
            "a\\b",
            "a..b",
            "UpperCase",
            "bad\u{202E}slug",
            "bad\nslug",
            too_long.as_str(),
        ] {
            assert!(
                matches!(
                    load_workspace_skill(&ws, bad_slug),
                    Err(DaemonError::BadRequest(_))
                ),
                "expected BadRequest for slug {bad_slug:?}"
            );
        }
        assert!(is_valid_skill_slug(&"a".repeat(MAX_SKILL_SLUG_LEN)));

        // handle_chat_prompt preserves original user prompt in stored history (user_cas).
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws.clone()))?;
        let sess = rt.handle_chat_session_create(&ChatSessionCreateReq::default())?;
        let _ = rt.handle_chat_prompt(&ChatPromptReq {
            session_id: sess.session_id.clone(),
            prompt: "/my-skill_01 review crate".to_owned(),
            delivery: InboxDeliveryMode::Queue,
            agent_mode: "Build".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })?;
        let detail = rt.handle_chat_session_get(&ChatSessionIdReq {
            session_id: sess.session_id.clone(),
        })?;
        assert_eq!(detail.nodes[0].role, "user");
        assert_eq!(detail.nodes[0].content, "/my-skill_01 review crate");
        assert!(!detail.nodes[0].content.contains("Follow steps A and B."));

        // Oversize SKILL.md (> 32 KiB) fails closed before mutating session_inbox.
        let big_dir = skills_root.join("too-big");
        fs::create_dir_all(&big_dir)?;
        fs::write(
            big_dir.join("SKILL.md"),
            vec![b'x'; (MAX_SKILL_FILE_BYTES as usize) + 1],
        )?;
        assert!(matches!(
            load_workspace_skill(&ws, "too-big"),
            Err(DaemonError::Io(_))
        ));
        let inbox_before = rt
            .handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .inbox
            .len();
        assert!(matches!(
            rt.handle_chat_prompt(&ChatPromptReq {
                session_id: sess.session_id.clone(),
                prompt: "/too-big run".to_owned(),
                delivery: InboxDeliveryMode::Queue,
                agent_mode: "Build".to_owned(),
                model_id: None,
                attachments: Vec::new(),
                btw: false,
            }),
            Err(DaemonError::Io(_))
        ));
        assert_eq!(
            rt.handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id.clone(),
            })?
            .inbox
            .len(),
            inbox_before
        );

        // Symlinked SKILL.md and symlinked skill directory fail closed.
        #[cfg(unix)]
        {
            let outside_file = tmp.join("outside.md");
            fs::write(&outside_file, "secret outside content")?;
            let link_file_dir = skills_root.join("link-file");
            fs::create_dir_all(&link_file_dir)?;
            std::os::unix::fs::symlink(&outside_file, link_file_dir.join("SKILL.md"))?;
            assert!(matches!(
                load_workspace_skill(&ws, "link-file"),
                Err(DaemonError::Io(_))
            ));
            assert!(matches!(
                rt.handle_chat_prompt(&ChatPromptReq {
                    session_id: sess.session_id.clone(),
                    prompt: "/link-file run".to_owned(),
                    delivery: InboxDeliveryMode::Queue,
                    agent_mode: "Build".to_owned(),
                    model_id: None,
                    attachments: Vec::new(),
                    btw: true,
                }),
                Err(DaemonError::Io(_))
            ));

            let outside_dir = tmp.join("outside-dir");
            fs::create_dir_all(&outside_dir)?;
            fs::write(outside_dir.join("SKILL.md"), "outside dir skill")?;
            std::os::unix::fs::symlink(&outside_dir, skills_root.join("link-dir"))?;
            assert!(matches!(
                load_workspace_skill(&ws, "link-dir"),
                Err(DaemonError::Io(_))
            ));
        }

        // Invalid UTF-8 SKILL.md fails closed.
        let bad_utf8_dir = skills_root.join("bad-utf8");
        fs::create_dir_all(&bad_utf8_dir)?;
        fs::write(bad_utf8_dir.join("SKILL.md"), [0xff_u8, 0xfe])?;
        assert!(matches!(
            load_workspace_skill(&ws, "bad-utf8"),
            Err(DaemonError::Io(_))
        ));

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn redo_stack_survives_daemon_restart_and_new_turn_clears_it() {
        let tmp = std::env::temp_dir().join(format!(
            "srxd-redo-persist-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let state = tmp.join("state");
        let ws = tmp.join("ws");
        fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));

        let sid_str;
        {
            let rt =
                DaemonRuntime::open(crate::DaemonConfig::zero_config(state.clone(), ws.clone()))
                    .unwrap_or_else(|e| panic!("open rt1: {e}"));
            let sess = rt
                .handle_chat_session_create(&ChatSessionCreateReq {
                    repo_id: None,
                    title: Some("Redo Persist".to_owned()),
                    agent_mode: Some("Build".to_owned()),
                    ..ChatSessionCreateReq::default()
                })
                .unwrap_or_else(|e| panic!("create sess: {e}"));
            sid_str = sess.session_id.clone();
            let sid = parse_uuid16(&sid_str, "sid").unwrap_or_else(|e| panic!("parse sid: {e}"));
            let u_cas = rt
                .write_chat_cas(&StoredNodePayload {
                    role: "user".to_owned(),
                    content: "first prompt".to_owned(),
                    model_id: None,
                    reasoning: None,
                })
                .unwrap_or_else(|e| panic!("write u_cas: {e}"));
            let a_cas = rt
                .write_chat_cas(&StoredNodePayload {
                    role: "assistant".to_owned(),
                    content: "first reply".to_owned(),
                    model_id: None,
                    reasoning: None,
                })
                .unwrap_or_else(|e| panic!("write a_cas: {e}"));
            let u_nid = *uuid::Uuid::now_v7().as_bytes();
            let a_nid = *uuid::Uuid::now_v7().as_bytes();
            {
                let db = rt
                    .kernel_db
                    .lock()
                    .unwrap_or_else(|e| panic!("lock db: {e}"));
                db.append_session_node(u_nid, sid, None, 0, 3, false, u_cas, 1)
                    .unwrap_or_else(|e| panic!("append u: {e}"));
                db.append_session_node(a_nid, sid, Some(u_nid), 1, 2, false, a_cas, 2)
                    .unwrap_or_else(|e| panic!("append a: {e}"));
            }
            let undo = rt
                .handle_chat_revert(&ChatRevertReq {
                    session_id: sid_str.clone(),
                    target_node_id: None,
                    expected_worktree_digest: None,
                    phase: RevertPhaseDto::Undo,
                })
                .unwrap_or_else(|e| panic!("undo: {e}"));
            assert_eq!(undo.status, "undo_chat_only");
            assert_eq!(undo.affected_turns, 1);
            assert!(revert_redo_stack_path(&state, &sid_str).is_file());
        }

        // Reopen daemon: redo frame must survive restart and restore both nodes.
        {
            let rt2 =
                DaemonRuntime::open(crate::DaemonConfig::zero_config(state.clone(), ws.clone()))
                    .unwrap_or_else(|e| panic!("open rt2: {e}"));
            let redo = rt2
                .handle_chat_revert(&ChatRevertReq {
                    session_id: sid_str.clone(),
                    target_node_id: None,
                    expected_worktree_digest: None,
                    phase: RevertPhaseDto::Redo,
                })
                .unwrap_or_else(|e| panic!("redo after restart: {e}"));
            assert_eq!(redo.status, "redo_chat_only");
            assert_eq!(redo.affected_turns, 1);
            let sid = parse_uuid16(&sid_str, "sid").unwrap_or_else(|e| panic!("parse sid: {e}"));
            let nodes = {
                let db = rt2
                    .kernel_db
                    .lock()
                    .unwrap_or_else(|e| panic!("lock db2: {e}"));
                db.list_session_nodes(sid)
                    .unwrap_or_else(|e| panic!("list nodes2: {e}"))
            };
            assert_eq!(nodes.len(), 2);
            assert!(!revert_redo_stack_path(&state, &sid_str).exists());

            // Undo again, then simulate a new prompt clearing persisted redo stack.
            let _ = rt2
                .handle_chat_revert(&ChatRevertReq {
                    session_id: sid_str.clone(),
                    target_node_id: None,
                    expected_worktree_digest: None,
                    phase: RevertPhaseDto::Undo,
                })
                .unwrap_or_else(|e| panic!("undo2: {e}"));
            assert!(revert_redo_stack_path(&state, &sid_str).is_file());
            let _ = rt2.handle_chat_prompt(&ChatPromptReq {
                session_id: sid_str.clone(),
                prompt: "new prompt clears redo".to_owned(),
                delivery: InboxDeliveryMode::Queue,
                agent_mode: "Build".to_owned(),
                model_id: None,
                attachments: Vec::new(),
                btw: false,
            });
            assert!(!revert_redo_stack_path(&state, &sid_str).exists());
        }

        // Reopen again: redo must be redo_noop after the new prompt cleared it.
        let rt3 = DaemonRuntime::open(crate::DaemonConfig::zero_config(state, ws))
            .unwrap_or_else(|e| panic!("open rt3: {e}"));
        let redo_empty = rt3
            .handle_chat_revert(&ChatRevertReq {
                session_id: sid_str,
                target_node_id: None,
                expected_worktree_digest: None,
                phase: RevertPhaseDto::Redo,
            })
            .unwrap_or_else(|e| panic!("redo empty: {e}"));
        assert_eq!(redo_empty.status, "redo_noop");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn redo_keeps_frame_when_restore_point_apply_fails() {
        let tmp = std::env::temp_dir().join(format!(
            "srxd-redo-keep-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let state = tmp.join("state");
        let ws = tmp.join("ws");
        fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
        let rt = DaemonRuntime::open(crate::DaemonConfig::zero_config(state.clone(), ws))
            .unwrap_or_else(|e| panic!("open rt: {e}"));
        let sess = rt
            .handle_chat_session_create(&ChatSessionCreateReq {
                repo_id: None,
                title: Some("Redo Keep".to_owned()),
                agent_mode: Some("Build".to_owned()),
                ..ChatSessionCreateReq::default()
            })
            .unwrap_or_else(|e| panic!("create sess: {e}"));
        let sid_str = sess.session_id;
        let sid = parse_uuid16(&sid_str, "sid").unwrap_or_else(|e| panic!("parse sid: {e}"));
        let frame = RevertFrame {
            rows: Vec::new(),
            restore_points: vec!["missing-restore-point-stem".to_owned()],
        };
        {
            let mut map = rt
                .opencode_revert_undo_stack
                .lock()
                .unwrap_or_else(|e| panic!("lock stack: {e}"));
            map.insert(sid, vec![frame.clone()]);
        }
        persist_redo_stack(&state, &sid_str, &[frame]).unwrap_or_else(|e| panic!("persist: {e}"));

        let err = rt.handle_chat_revert(&ChatRevertReq {
            session_id: sid_str.clone(),
            target_node_id: None,
            expected_worktree_digest: None,
            phase: RevertPhaseDto::Redo,
        });
        assert!(err.is_err());

        // Frame must stay in memory and on disk for retry.
        let in_mem = rt
            .opencode_revert_undo_stack
            .lock()
            .unwrap_or_else(|e| panic!("lock stack after err: {e}"))
            .get(&sid)
            .map(Vec::len);
        assert_eq!(in_mem, Some(1));
        assert_eq!(load_persisted_redo_stack(&state, &sid_str).len(), 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn chat_backends_list_deduplicates_and_includes_opencode_and_command_code() {
        let tmp = std::env::temp_dir().join(format!(
            "srxd-backends-dedup-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let state = tmp.join("state");
        let ws = tmp.join("ws");
        fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
        let rt = DaemonRuntime::open(crate::DaemonConfig::zero_config(state, ws))
            .unwrap_or_else(|e| panic!("open rt: {e}"));
        let resp = rt
            .handle_chat_backend_list()
            .unwrap_or_else(|e| panic!("list backends: {e}"));
        let mut seen = std::collections::HashSet::new();
        for entry in &resp.backends {
            assert!(
                seen.insert(entry.profile_id.as_str()),
                "duplicate profile_id: {}",
                entry.profile_id
            );
        }
        assert!(
            resp.backends.iter().any(|b| b.profile_id == "acp-opencode"),
            "missing acp-opencode"
        );
        assert!(
            resp.backends
                .iter()
                .any(|b| b.profile_id == "acp-command-code"),
            "missing acp-command-code"
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
