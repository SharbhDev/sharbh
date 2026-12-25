//! Lean resident `srxd` Zed Delta provenance, virtual worktree, Agent Blame, comment,
//! and self-hosted thread-sharing state (`CMD_DELTA_*`, `0x00B8..=0x00BF`).
//!
//! Pure Rust, zero new Cargo dependencies (`blake3` + `srx-proto` only), zero raw secret storage.

use crate::DaemonError;
use srx_proto::{
    DeltaBlameReq, DeltaBlameResp, DeltaCommentDto, DeltaCommentReq, DeltaForkReq, DeltaOpDto,
    DeltaRecordOpReq, DeltaRecordOpResp, DeltaRewindReq, DeltaShareReq, DeltaShareResp,
    DeltaSnapshotResp, DeltaSwitchReq, DeltaWorktreeDto,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

/// Filename for persisted Zed Delta state under `srxd`'s `state_dir`.
pub const DELTA_STATE_FILENAME: &str = "delta_state.json";
/// Maximum bytes allowed when reading or writing `delta_state.json`.
pub const MAX_PERSISTED_DELTA_BYTES: u64 = 4 * 1024 * 1024;
const DELTA_STATE_SCHEMA_VER: u32 = 1;

/// Maximum causal operations retained inside one daemon process.
pub const MAX_DAEMON_DELTA_OPS: usize = 16_384;
/// Maximum virtual worktrees retained inside one daemon process.
pub const MAX_DAEMON_DELTA_WORKTREES: usize = 256;
/// Maximum anchored review comments retained inside one daemon process.
pub const MAX_DAEMON_DELTA_COMMENTS: usize = 4_096;
/// Maximum UTF-8 bytes allowed in a scrubbed summary or comment body.
pub const MAX_DAEMON_DELTA_TEXT_BYTES: usize = 512;
/// Maximum raw diff payload bytes hashed by `CMD_DELTA_RECORD_OP`.
pub const MAX_DAEMON_DELTA_DIFF_BYTES: usize = 1_048_576;
/// Maximum parent operation IDs accepted per causal operation.
pub const MAX_DAEMON_DELTA_PARENT_OPS: usize = 64;
/// Maximum distinct active files tracked per virtual worktree.
pub const MAX_DAEMON_DELTA_ACTIVE_FILES: usize = 4_096;
const MAX_DAEMON_DELTA_CHANGE_ID_BYTES: usize = 256;

const FORBIDDEN_CLOUD_HOSTS: &[&str] = &["delta.dev", "zed.dev", "zed.industries"];

fn is_bidi_or_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn validate_clean_id(id: &str, label: &str) -> Result<(), DaemonError> {
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DaemonError::BadRequest(format!("invalid {label}")));
    }
    Ok(())
}

fn validate_rel_path(path: &str) -> Result<(), DaemonError> {
    if path.is_empty()
        || path.len() > 1_024
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path != path.trim()
        || path.split('/').any(|s| {
            s.is_empty()
                || s == "."
                || s == ".."
                || s.starts_with(' ')
                || s.ends_with(' ')
                || s.ends_with('.')
        })
        || path
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(DaemonError::BadRequest(
            "invalid Delta file path".to_owned(),
        ));
    }
    Ok(())
}

fn trim_token_punct(tok: &str) -> &str {
    tok.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '<' | '>'
        )
    })
}

fn matches_secret_prefix(candidate: &str) -> bool {
    const CASE_SENSITIVE_PREFIXES: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AKIA",
        "ASIA",
        "AIza",
    ];
    if CASE_SENSITIVE_PREFIXES
        .iter()
        .any(|p| candidate.starts_with(p))
    {
        return true;
    }
    let lower = candidate.to_ascii_lowercase();
    lower.starts_with("bearer")
}

fn is_secret_token(raw_tok: &str) -> bool {
    let trimmed = trim_token_punct(raw_tok);
    if matches_secret_prefix(trimmed) {
        return true;
    }
    if let Some((_, rhs)) = trimmed.split_once('=')
        && matches_secret_prefix(trim_token_punct(rhs))
    {
        return true;
    }
    if let Some((_, rhs)) = trimmed.split_once(':')
        && matches_secret_prefix(trim_token_punct(rhs))
    {
        return true;
    }
    false
}

fn is_bearer_label(raw_tok: &str) -> bool {
    trim_token_punct(raw_tok)
        .trim_end_matches(':')
        .eq_ignore_ascii_case("bearer")
}

fn scrub_text(raw: &str, max_bytes: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if is_bidi_or_invisible(ch) || ch.is_control() {
            continue;
        }
        if cleaned.len().saturating_add(ch.len_utf8()) > max_bytes {
            break;
        }
        cleaned.push(ch);
    }
    let mut out = Vec::new();
    let mut redact_next = false;
    for tok in cleaned.split_whitespace() {
        if redact_next {
            out.push("[REDACTED]");
            redact_next = false;
            continue;
        }
        if is_bearer_label(tok) {
            out.push("[REDACTED]");
            redact_next = true;
        } else if is_secret_token(tok) {
            out.push("[REDACTED]");
        } else {
            out.push(tok);
        }
    }
    out.join(" ")
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_32(raw: &str) -> Result<[u8; 32], DaemonError> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DaemonError::BadRequest(
            "invalid persisted delta hmac key".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    let bytes = raw.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| DaemonError::BadRequest("invalid hex nibble".to_owned()))?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| DaemonError::BadRequest("invalid hex nibble".to_owned()))?;
        *slot = u8::try_from((hi << 4) | lo)
            .map_err(|_| DaemonError::BadRequest("invalid hex byte".to_owned()))?;
    }
    Ok(out)
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0o4000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedDeltaState {
    schema_ver: u32,
    prompt_hmac_key_hex: String,
    next_op_id: u64,
    next_vwt_seq: u64,
    next_comment_id: u64,
    active_worktree_id: String,
    ops: Vec<DeltaOpDto>,
    worktrees: Vec<DeltaWorktreeDto>,
    comments: Vec<DeltaCommentDto>,
}

fn is_strict_port(port_s: &str) -> bool {
    !port_s.is_empty()
        && port_s.len() <= 5
        && !port_s.starts_with('0')
        && port_s.bytes().all(|b| b.is_ascii_digit())
        && port_s.parse::<u16>().is_ok_and(|p| p > 0)
}

fn parse_relay_host(authority: &str) -> Result<&str, DaemonError> {
    if authority.is_empty() {
        return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
        };
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
        }
        if !after.is_empty() {
            let Some(port_s) = after.strip_prefix(':') else {
                return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
            };
            if !is_strict_port(port_s) {
                return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
            }
        }
        inner
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
        }
        let host = if let Some((h, port_s)) = authority.split_once(':') {
            if !is_strict_port(port_s) {
                return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
            }
            h
        } else {
            authority
        };
        if host.is_empty() || host.ends_with("..") {
            return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
        }
        let stripped = host.strip_suffix('.').unwrap_or(host);
        if stripped.is_empty()
            || stripped.len() > 253
            || stripped.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
        }
        host
    };
    Ok(host)
}

fn validate_self_hosted_link(thread_id: &str, relay_url: &str) -> Result<String, DaemonError> {
    validate_clean_id(thread_id, "thread_id")?;
    let trimmed = relay_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| {
            c.is_control()
                || is_bidi_or_invisible(c)
                || c.is_whitespace()
                || matches!(c, '@' | '\\' | '?' | '#' | '&')
        })
    {
        return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
    }
    let lower = trimmed.to_ascii_lowercase();
    let (is_https, rest) = if let Some(r) = lower.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = lower.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(DaemonError::BadRequest(
            "relay URL must use https:// or loopback http://".to_owned(),
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = parse_relay_host(authority)?;
    let host_norm = host.trim_end_matches('.');
    if host_norm.is_empty() {
        return Err(DaemonError::BadRequest("invalid relay URL".to_owned()));
    }
    if FORBIDDEN_CLOUD_HOSTS
        .iter()
        .any(|h| host_norm == *h || host_norm.ends_with(&format!(".{h}")))
    {
        return Err(DaemonError::BadRequest(
            "proprietary Zed/Delta Cloud endpoints are refused".to_owned(),
        ));
    }
    if !is_https {
        let is_loopback = host_norm == "localhost"
            || host_norm
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !is_loopback {
            return Err(DaemonError::BadRequest(
                "relay URL must use https:// or loopback http://".to_owned(),
            ));
        }
    }
    Ok(format!("srx://thread/{thread_id}?relay={trimmed}"))
}

#[derive(Debug, Clone)]
struct DaemonWorktree {
    id: String,
    name: String,
    base_op_id: u64,
    head_op_id: u64,
    parent_worktree_id: Option<String>,
    thread_id: String,
    active_files: BTreeSet<String>,
    materialized_git_branch: Option<String>,
}

impl DaemonWorktree {
    fn to_dto(&self) -> DeltaWorktreeDto {
        DeltaWorktreeDto {
            id: self.id.clone(),
            name: self.name.clone(),
            base_op_id: self.base_op_id,
            head_op_id: self.head_op_id,
            parent_worktree_id: self.parent_worktree_id.clone(),
            thread_id: self.thread_id.clone(),
            active_files: self.active_files.iter().cloned().collect(),
            materialized_git_branch: self.materialized_git_branch.clone(),
        }
    }
}

/// Resident in-daemon causal provenance store backing `CMD_DELTA_*` RPCs.
#[derive(Debug)]
pub struct DeltaDaemonState {
    prompt_hmac_key: [u8; 32],
    next_op_id: u64,
    next_vwt_seq: u64,
    next_comment_id: u64,
    active_worktree_id: String,
    ops: Vec<DeltaOpDto>,
    worktrees: BTreeMap<String, DaemonWorktree>,
    comments: Vec<DeltaCommentDto>,
}

impl DeltaDaemonState {
    /// Creates a new [`DeltaDaemonState`] seeded with root virtual worktree `"vwt-main"`.
    pub fn new(seed: &[u8]) -> Self {
        let prompt_hmac_key = *blake3::hash(seed).as_bytes();
        let mut worktrees = BTreeMap::new();
        worktrees.insert(
            "vwt-main".to_owned(),
            DaemonWorktree {
                id: "vwt-main".to_owned(),
                name: "main".to_owned(),
                base_op_id: 0,
                head_op_id: 0,
                parent_worktree_id: None,
                thread_id: "thread-main".to_owned(),
                active_files: BTreeSet::new(),
                materialized_git_branch: None,
            },
        );
        Self {
            prompt_hmac_key,
            next_op_id: 1,
            next_vwt_seq: 1,
            next_comment_id: 1,
            active_worktree_id: "vwt-main".to_owned(),
            ops: Vec::new(),
            worktrees,
            comments: Vec::new(),
        }
    }

    /// Loads `delta_state.json` with symlink/size/mode guards, or initializes a fresh state.
    pub fn load_or_init(state_dir: &Path) -> Result<Self, DaemonError> {
        let path = state_dir.join(DELTA_STATE_FILENAME);
        let pre_meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(Self::new(uuid::Uuid::now_v7().as_bytes()));
            }
            Err(err) => return Err(DaemonError::Io(err.to_string())),
        };
        if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
            return Err(DaemonError::Io(
                "delta_state.json must be a regular non-symlink file".to_owned(),
            ));
        }
        if pre_meta.len() > MAX_PERSISTED_DELTA_BYTES {
            return Err(DaemonError::Io(
                "delta_state.json exceeds 4 MiB cap".to_owned(),
            ));
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
        }
        let file = opts.open(&path).map_err(|e| DaemonError::Io(e.to_string()))?;
        let meta = file.metadata().map_err(|e| DaemonError::Io(e.to_string()))?;
        if !meta.file_type().is_file() || meta.len() > MAX_PERSISTED_DELTA_BYTES {
            return Err(DaemonError::Io(
                "delta_state.json failed regular-file or size check".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (meta.dev(), meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
                return Err(DaemonError::Io(
                    "delta_state.json changed during open".to_owned(),
                ));
            }
        }
        let mut buf = Vec::new();
        file.take(MAX_PERSISTED_DELTA_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        if (buf.len() as u64) > MAX_PERSISTED_DELTA_BYTES {
            return Err(DaemonError::Io(
                "delta_state.json exceeds 4 MiB cap".to_owned(),
            ));
        }
        let persisted: PersistedDeltaState =
            serde_json::from_slice(&buf).map_err(|e| DaemonError::Io(e.to_string()))?;
        if persisted.schema_ver != DELTA_STATE_SCHEMA_VER {
            return Err(DaemonError::Io(format!(
                "unsupported delta_state.json schema_ver: {}",
                persisted.schema_ver
            )));
        }
        if persisted.ops.len() > MAX_DAEMON_DELTA_OPS
            || persisted.worktrees.len() > MAX_DAEMON_DELTA_WORKTREES
            || persisted.comments.len() > MAX_DAEMON_DELTA_COMMENTS
        {
            return Err(DaemonError::Io(
                "delta_state.json exceeds retention caps".to_owned(),
            ));
        }
        let prompt_hmac_key = hex_decode_32(&persisted.prompt_hmac_key_hex)?;

        let mut worktrees = BTreeMap::new();
        let mut max_vwt_seq = 1u64;
        for wt in persisted.worktrees {
            validate_clean_id(&wt.id, "worktree_id")?;
            validate_clean_id(&wt.thread_id, "thread_id")?;
            let clean_name = scrub_text(&wt.name, 64);
            if clean_name.is_empty() {
                return Err(DaemonError::Io(
                    "persisted virtual worktree name is empty".to_owned(),
                ));
            }
            if let Some(seq_s) = wt.id.strip_prefix("vwt-")
                && let Ok(seq) = seq_s.parse::<u64>()
            {
                max_vwt_seq = max_vwt_seq.max(seq);
            }
            let mut active_files = BTreeSet::new();
            for fp in wt.active_files.into_iter().take(MAX_DAEMON_DELTA_ACTIVE_FILES) {
                validate_rel_path(&fp)?;
                active_files.insert(fp);
            }
            worktrees.insert(
                wt.id.clone(),
                DaemonWorktree {
                    id: wt.id,
                    name: clean_name,
                    base_op_id: wt.base_op_id,
                    head_op_id: wt.head_op_id,
                    parent_worktree_id: wt.parent_worktree_id,
                    thread_id: wt.thread_id,
                    active_files,
                    materialized_git_branch: wt.materialized_git_branch,
                },
            );
        }
        worktrees.entry("vwt-main".to_owned()).or_insert_with(|| {
            DaemonWorktree {
                id: "vwt-main".to_owned(),
                name: "main".to_owned(),
                base_op_id: 0,
                head_op_id: 0,
                parent_worktree_id: None,
                thread_id: "thread-main".to_owned(),
                active_files: BTreeSet::new(),
                materialized_git_branch: None,
            }
        });

        let mut ops = Vec::with_capacity(persisted.ops.len());
        let mut max_op_id = 0u64;
        for mut op in persisted.ops {
            validate_clean_id(&op.thread_id, "thread_id")?;
            validate_clean_id(&op.worktree_id, "worktree_id")?;
            validate_rel_path(&op.file_path)?;
            op.author_label = scrub_text(&op.author_label, 64);
            op.acp_source = op.acp_source.as_deref().map(|s| scrub_text(s, 64));
            op.summary = scrub_text(&op.summary, MAX_DAEMON_DELTA_TEXT_BYTES);
            max_op_id = max_op_id.max(op.op_id);
            ops.push(op);
        }

        let mut comments = Vec::with_capacity(persisted.comments.len());
        let mut max_comment_id = 0u64;
        for mut c in persisted.comments {
            validate_clean_id(&c.thread_id, "thread_id")?;
            validate_rel_path(&c.file_path)?;
            c.author = scrub_text(&c.author, 64);
            c.body = scrub_text(&c.body, MAX_DAEMON_DELTA_TEXT_BYTES);
            max_comment_id = max_comment_id.max(c.id);
            comments.push(c);
        }

        let active_worktree_id = if worktrees.contains_key(&persisted.active_worktree_id) {
            persisted.active_worktree_id
        } else {
            "vwt-main".to_owned()
        };

        Ok(Self {
            prompt_hmac_key,
            next_op_id: persisted.next_op_id.max(max_op_id.saturating_add(1)),
            next_vwt_seq: persisted.next_vwt_seq.max(max_vwt_seq),
            next_comment_id: persisted
                .next_comment_id
                .max(max_comment_id.saturating_add(1)),
            active_worktree_id,
            ops,
            worktrees,
            comments,
        })
    }

    /// Atomically persists scrubbed causal provenance state to `delta_state.json` (`0600`).
    pub fn save(&self, state_dir: &Path) -> Result<(), DaemonError> {
        let persisted = PersistedDeltaState {
            schema_ver: DELTA_STATE_SCHEMA_VER,
            prompt_hmac_key_hex: hex_encode(&self.prompt_hmac_key),
            next_op_id: self.next_op_id,
            next_vwt_seq: self.next_vwt_seq,
            next_comment_id: self.next_comment_id,
            active_worktree_id: self.active_worktree_id.clone(),
            ops: self.ops.clone(),
            worktrees: self
                .worktrees
                .values()
                .map(DaemonWorktree::to_dto)
                .collect(),
            comments: self.comments.clone(),
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|e| DaemonError::Io(e.to_string()))?;
        if (bytes.len() as u64) > MAX_PERSISTED_DELTA_BYTES {
            return Err(DaemonError::Io(
                "delta_state.json exceeds 4 MiB cap".to_owned(),
            ));
        }
        let target = state_dir.join(DELTA_STATE_FILENAME);
        let tmp = state_dir.join(format!(
            ".{DELTA_STATE_FILENAME}.tmp.{}",
            uuid::Uuid::now_v7().simple()
        ));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(unix_o_nofollow() | unix_o_nonblock());
        }
        let mut file = opts.open(&tmp).map_err(|e| DaemonError::Io(e.to_string()))?;
        if let Err(err) = file
            .write_all(&bytes)
            .and_then(|()| file.sync_all())
        {
            let _ = fs::remove_file(&tmp);
            return Err(DaemonError::Io(err.to_string()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        drop(file);
        if let Err(err) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(DaemonError::Io(err.to_string()));
        }
        Ok(())
    }

    /// Returns a bounded full snapshot (`CMD_DELTA_SNAPSHOT`).
    pub fn snapshot(&self) -> DeltaSnapshotResp {
        DeltaSnapshotResp {
            active_worktree_id: self.active_worktree_id.clone(),
            ops: self.ops.clone(),
            worktrees: self
                .worktrees
                .values()
                .map(DaemonWorktree::to_dto)
                .collect(),
            comments: self.comments.clone(),
        }
    }

    /// Records one immutable causal operation (`CMD_DELTA_RECORD_OP`).
    pub fn record_op(&mut self, req: &DeltaRecordOpReq) -> Result<DeltaRecordOpResp, DaemonError> {
        if self.ops.len() >= MAX_DAEMON_DELTA_OPS {
            return Err(DaemonError::BadRequest(format!(
                "DeltaLog reached {MAX_DAEMON_DELTA_OPS} operation cap"
            )));
        }
        validate_clean_id(&req.thread_id, "thread_id")?;
        validate_clean_id(&req.worktree_id, "worktree_id")?;
        validate_rel_path(&req.file_path)?;
        if req.line_start == 0 || req.line_end < req.line_start {
            return Err(DaemonError::BadRequest(
                "invalid DeltaOp line range".to_owned(),
            ));
        }
        if req.diff_bytes_b64.len() > MAX_DAEMON_DELTA_DIFF_BYTES {
            return Err(DaemonError::BadRequest(
                "diff payload exceeds 1 MiB cap".to_owned(),
            ));
        }
        if req.prompt_text.len() > MAX_DAEMON_DELTA_DIFF_BYTES {
            return Err(DaemonError::BadRequest(
                "prompt payload exceeds 1 MiB cap".to_owned(),
            ));
        }
        if req.change_id_hex.len() > MAX_DAEMON_DELTA_CHANGE_ID_BYTES {
            return Err(DaemonError::BadRequest(
                "change_id exceeds 256 byte cap".to_owned(),
            ));
        }
        if req.parent_op_ids.len() > MAX_DAEMON_DELTA_PARENT_OPS {
            return Err(DaemonError::BadRequest(format!(
                "parent_op_ids exceeds {MAX_DAEMON_DELTA_PARENT_OPS} entry cap"
            )));
        }
        let mut seen_parents = BTreeSet::new();
        for &pid in &req.parent_op_ids {
            if pid == 0 || !seen_parents.insert(pid) || !self.ops.iter().any(|o| o.op_id == pid) {
                return Err(DaemonError::BadRequest(format!(
                    "invalid or unknown parent op_id: {pid}"
                )));
            }
        }
        let Some(wt) = self.worktrees.get(&req.worktree_id) else {
            return Err(DaemonError::BadRequest(format!(
                "unknown virtual worktree: {}",
                req.worktree_id
            )));
        };
        if !wt.active_files.contains(&req.file_path)
            && wt.active_files.len() >= MAX_DAEMON_DELTA_ACTIVE_FILES
        {
            return Err(DaemonError::BadRequest(format!(
                "virtual worktree reached {MAX_DAEMON_DELTA_ACTIVE_FILES} active file cap"
            )));
        }
        let op_id = self.next_op_id;
        self.next_op_id = self.next_op_id.saturating_add(1);
        let patch_hash_hex = hex_encode(blake3::hash(req.diff_bytes_b64.as_bytes()).as_bytes());
        let prompt_digest_hex = hex_encode(
            blake3::keyed_hash(&self.prompt_hmac_key, req.prompt_text.as_bytes()).as_bytes(),
        );
        let summary = scrub_text(&req.summary, MAX_DAEMON_DELTA_TEXT_BYTES);
        let author_kind = if req.author_kind.eq_ignore_ascii_case("human") {
            "human".to_owned()
        } else {
            "agent".to_owned()
        };
        let author_label = scrub_text(&req.author_label, 64);
        let acp_source = req.acp_source.as_deref().map(|s| scrub_text(s, 64));
        let change_id_hex = if req.change_id_hex.len() == 32
            && req.change_id_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            req.change_id_hex.to_ascii_lowercase()
        } else {
            hex_encode(&blake3::hash(req.change_id_hex.as_bytes()).as_bytes()[..16])
        };

        self.ops.push(DeltaOpDto {
            op_id,
            parent_op_ids: req.parent_op_ids.clone(),
            thread_id: req.thread_id.clone(),
            turn_id: req.turn_id,
            worktree_id: req.worktree_id.clone(),
            author_kind,
            author_label,
            acp_source,
            change_id_hex,
            patch_hash_hex: patch_hash_hex.clone(),
            prompt_digest_hex: prompt_digest_hex.clone(),
            file_path: req.file_path.clone(),
            line_start: req.line_start,
            line_end: req.line_end,
            line_delta: req.line_delta,
            summary: summary.clone(),
            timestamp_ns: req.timestamp_ns,
        });

        if let Some(wt) = self.worktrees.get_mut(&req.worktree_id) {
            wt.head_op_id = op_id;
            wt.active_files.insert(req.file_path.clone());
        }
        self.remap_comments(&req.file_path, req.line_start, req.line_delta);
        Ok(DeltaRecordOpResp {
            op_id,
            patch_hash_hex,
            prompt_digest_hex,
            summary,
        })
    }

    /// Forks a new lightweight virtual worktree (`CMD_DELTA_WORKTREE_FORK`).
    pub fn fork_worktree(&mut self, req: &DeltaForkReq) -> Result<DeltaWorktreeDto, DaemonError> {
        if self.worktrees.len() >= MAX_DAEMON_DELTA_WORKTREES {
            return Err(DaemonError::BadRequest(format!(
                "DeltaLog reached {MAX_DAEMON_DELTA_WORKTREES} virtual worktree cap"
            )));
        }
        validate_clean_id(&req.thread_id, "thread_id")?;
        let clean_name = scrub_text(&req.name, 64);
        if clean_name.is_empty() {
            return Err(DaemonError::BadRequest(
                "virtual worktree name is empty".to_owned(),
            ));
        }
        let parent_worktree_id = if req.from_op_id == 0 {
            Some("vwt-main".to_owned())
        } else {
            let Some(op) = self.ops.iter().find(|o| o.op_id == req.from_op_id) else {
                return Err(DaemonError::BadRequest(format!(
                    "unknown base op_id: {}",
                    req.from_op_id
                )));
            };
            Some(op.worktree_id.clone())
        };
        self.next_vwt_seq = self.next_vwt_seq.saturating_add(1);
        let id = format!("vwt-{}", self.next_vwt_seq);
        let wt = DaemonWorktree {
            id: id.clone(),
            name: clean_name,
            base_op_id: req.from_op_id,
            head_op_id: req.from_op_id,
            parent_worktree_id,
            thread_id: req.thread_id.clone(),
            active_files: BTreeSet::new(),
            materialized_git_branch: None,
        };
        let dto = wt.to_dto();
        self.worktrees.insert(id, wt);
        Ok(dto)
    }

    /// Switches the active virtual worktree (`CMD_DELTA_WORKTREE_SWITCH`).
    pub fn switch_worktree(
        &mut self,
        req: &DeltaSwitchReq,
    ) -> Result<DeltaWorktreeDto, DaemonError> {
        validate_clean_id(&req.worktree_id, "worktree_id")?;
        let Some(wt) = self.worktrees.get(&req.worktree_id) else {
            return Err(DaemonError::BadRequest(format!(
                "unknown virtual worktree: {}",
                req.worktree_id
            )));
        };
        self.active_worktree_id = req.worktree_id.clone();
        Ok(wt.to_dto())
    }

    /// Rewinds a virtual worktree head pointer while preserving immutable ops (`CMD_DELTA_REWIND`).
    pub fn rewind(&mut self, req: &DeltaRewindReq) -> Result<DeltaWorktreeDto, DaemonError> {
        validate_clean_id(&req.worktree_id, "worktree_id")?;
        if req.target_op_id != 0 && !self.ops.iter().any(|o| o.op_id == req.target_op_id) {
            return Err(DaemonError::BadRequest(format!(
                "unknown rewind target op_id: {}",
                req.target_op_id
            )));
        }
        let Some(wt) = self.worktrees.get_mut(&req.worktree_id) else {
            return Err(DaemonError::BadRequest(format!(
                "unknown virtual worktree: {}",
                req.worktree_id
            )));
        };
        wt.head_op_id = req.target_op_id;
        Ok(wt.to_dto())
    }

    /// Returns line-level Agent Blame attribution (`CMD_DELTA_BLAME`).
    pub fn blame(&self, req: &DeltaBlameReq) -> Result<DeltaBlameResp, DaemonError> {
        validate_rel_path(&req.file_path)?;
        if req.line_1based == 0 {
            return Err(DaemonError::BadRequest(
                "blame line must be >= 1".to_owned(),
            ));
        }
        let op = self
            .ops
            .iter()
            .rev()
            .find(|o| {
                o.file_path == req.file_path
                    && (o.line_start..=o.line_end).contains(&req.line_1based)
            })
            .cloned();
        Ok(DeltaBlameResp { op })
    }

    /// Adds or resolves an anchored review comment (`CMD_DELTA_COMMENT`).
    pub fn comment(&mut self, req: &DeltaCommentReq) -> Result<DeltaCommentDto, DaemonError> {
        match req.action.as_str() {
            "add" => {
                if self.comments.len() >= MAX_DAEMON_DELTA_COMMENTS {
                    return Err(DaemonError::BadRequest(format!(
                        "DeltaLog reached {MAX_DAEMON_DELTA_COMMENTS} comment cap"
                    )));
                }
                validate_clean_id(&req.thread_id, "thread_id")?;
                validate_rel_path(&req.file_path)?;
                if req.line_1based == 0 {
                    return Err(DaemonError::BadRequest(
                        "comment line must be >= 1".to_owned(),
                    ));
                }
                let body = scrub_text(&req.body, MAX_DAEMON_DELTA_TEXT_BYTES);
                if body.is_empty() {
                    return Err(DaemonError::BadRequest("comment body is empty".to_owned()));
                }
                let id = self.next_comment_id;
                self.next_comment_id = self.next_comment_id.saturating_add(1);
                let dto = DeltaCommentDto {
                    id,
                    thread_id: req.thread_id.clone(),
                    file_path: req.file_path.clone(),
                    line_1based: req.line_1based,
                    op_id: req.op_id,
                    author: scrub_text(&req.author, 64),
                    body,
                    resolved: false,
                };
                self.comments.push(dto.clone());
                Ok(dto)
            }
            "resolve" => {
                let Some(id) = req.comment_id else {
                    return Err(DaemonError::BadRequest(
                        "comment_id required for resolve".to_owned(),
                    ));
                };
                let Some(c) = self.comments.iter_mut().find(|c| c.id == id) else {
                    return Err(DaemonError::BadRequest(format!("comment not found: {id}")));
                };
                c.resolved = req.resolved;
                Ok(c.clone())
            }
            other => Err(DaemonError::BadRequest(format!(
                "unknown delta comment action: {other}"
            ))),
        }
    }

    /// Generates a self-hosted thread link, refusing proprietary clouds (`CMD_DELTA_SHARE`).
    pub fn share(&self, req: &DeltaShareReq) -> Result<DeltaShareResp, DaemonError> {
        let link = validate_self_hosted_link(&req.thread_id, &req.relay_url)?;
        Ok(DeltaShareResp { link })
    }

    fn remap_comments(&mut self, file_path: &str, edit_start_line: usize, line_delta: isize) {
        if line_delta == 0 {
            return;
        }
        for c in &mut self.comments {
            if c.file_path == file_path && c.line_1based >= edit_start_line {
                let shifted = (c.line_1based as isize).saturating_add(line_delta);
                c.line_1based = shifted.max(1) as usize;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_text_strips_ansi_sequences_and_unicode_tags() {
        let dirty = "\x1b[31malert\x1b[0m \x1b]0;title\x07safe\u{E0001}\u{00AD}";
        assert_eq!(scrub_text(dirty, 256), "alert safe");
    }

    #[test]
    fn delta_validators_reject_strict_port_host_and_path_bypasses() {
        for bad_path in [
            " src/lib.rs",
            "src/lib.rs.",
            "src/ lib.rs",
            "src/a\u{E0001}.rs",
        ] {
            assert!(validate_rel_path(bad_path).is_err());
        }
        for bad_url in [
            "https://relay.example.org:+443",
            "https://relay.example.org:00443",
            "https://[::1]:+443",
            "https://relay.example.org..",
            "https://-bad.example.org",
            "https://bad-.example.org",
            "https://relay.example.org/p\u{E0001}",
        ] {
            assert!(validate_self_hosted_link("thread-1", bad_url).is_err());
        }
        assert!(validate_self_hosted_link("thread-1", "https://relay.example.org:8443").is_ok());
    }
}
