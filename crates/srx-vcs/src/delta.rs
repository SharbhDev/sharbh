//! Clean-room `MIT` causal operation-level provenance (`DeltaLog`), virtual worktrees,
//! line-level `Agent Blame`, anchored review comments, and `ACP v2` event bridge
//! superseding proprietary `Zed Delta`/`DeltaDB` and `AGPL-3.0` `delta-claude` (`FF-206`, `FF-207`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero copyleft code, zero raw secret storage.

use crate::VcsError;
use crate::audit::is_bidi_override;
use crate::blame::{compute_patch_hash, compute_prompt_digest};
use serde::{Deserialize, Serialize};
use srx_proto::ChangeId;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum causal operations retained inside one [`DeltaLog`].
pub const MAX_DELTA_OPS: usize = 16_384;
/// Maximum virtual worktrees registered inside one [`DeltaLog`].
pub const MAX_VIRTUAL_WORKTREES: usize = 256;
/// Maximum anchored review comments retained inside one [`DeltaLog`].
pub const MAX_ANCHORED_COMMENTS: usize = 4_096;
/// Maximum UTF-8 bytes allowed in an operation summary after scrubbing.
pub const MAX_DELTA_SUMMARY_BYTES: usize = 512;

const FORBIDDEN_CLOUD_HOSTS: &[&str] = &["delta.dev", "zed.dev", "zed.industries"];

fn validate_clean_id(id: &str, label: &str) -> Result<(), VcsError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(VcsError::Io(format!("invalid {label}: {id}")));
    }
    Ok(())
}

fn is_invisible_format_char(c: char) -> bool {
    is_bidi_override(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn is_windows_reserved_segment(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_rel_path(path: &str) -> Result<(), VcsError> {
    if path.is_empty()
        || path.len() > 1_024
        || path.trim() != path
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.contains("//")
        || path
            .chars()
            .any(|c| c.is_control() || is_invisible_format_char(c))
    {
        return Err(VcsError::Io(format!("invalid Delta file path: {path}")));
    }
    for seg in path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_windows_reserved_segment(seg)
        {
            return Err(VcsError::Io(format!("invalid Delta file path: {path}")));
        }
    }
    Ok(())
}

fn token_contains_secret(tok: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "AIza",
    ];
    if PREFIXES.iter().any(|p| tok.contains(p)) {
        return true;
    }
    if let Some((_, rest)) = tok.split_once("://") {
        let auth = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        if auth.contains('@') {
            return true;
        }
    }
    if let Some(pos) = tok.find("eyJ") {
        let cand = &tok[pos..];
        if cand.len() >= 20 && cand.split('.').count() == 3 {
            return true;
        }
    }
    false
}

fn scrub_summary_text(raw: &str, max_bytes: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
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
        if ch == '\u{009B}' {
            for nc in chars.by_ref() {
                if ('@'..='~').contains(&nc) {
                    break;
                }
            }
            continue;
        }
        if is_invisible_format_char(ch) || ch.is_control() {
            continue;
        }
        if cleaned.len().saturating_add(ch.len_utf8()) > max_bytes {
            break;
        }
        cleaned.push(ch);
    }
    let mut redacted_tokens = Vec::new();
    let mut redact_next = false;
    for tok in cleaned.split_whitespace() {
        if redact_next {
            redacted_tokens.push("[REDACTED]");
            redact_next = false;
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        let trimmed_scheme = lower.trim_end_matches(':');
        if matches!(trimmed_scheme, "bearer" | "basic") {
            redacted_tokens.push("[REDACTED]");
            redact_next = true;
        } else if lower.starts_with("bearer:")
            || lower.starts_with("basic:")
            || token_contains_secret(tok)
        {
            redacted_tokens.push("[REDACTED]");
        } else {
            redacted_tokens.push(tok);
        }
    }
    redacted_tokens.join(" ")
}

/// Author identity recorded on each causal [`DeltaOp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeltaAuthorKind {
    Human {
        actor: String,
    },
    Agent {
        model: String,
        profile: String,
        acp_source: Option<String>,
    },
}

/// One immutable causal operation stored between Git commits inside [`DeltaLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaOp {
    pub op_id: u64,
    pub parent_op_ids: Vec<u64>,
    pub thread_id: String,
    pub turn_id: u64,
    pub worktree_id: String,
    pub author: DeltaAuthorKind,
    pub change_id: ChangeId,
    pub patch_hash: [u8; 32],
    pub prompt_digest: [u8; 32],
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub line_delta: isize,
    pub summary: String,
    pub timestamp_ns: u64,
}

/// Clean-room `MIT` `ACP v2` event envelope superseding `AGPL-3.0` `delta-claude`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaAcpEvent {
    pub source_cli: String,
    pub model: String,
    pub profile: String,
    pub thread_id: String,
    pub turn_id: u64,
    pub worktree_id: String,
    pub change_id: ChangeId,
    pub diff_bytes: Vec<u8>,
    pub prompt_bytes: Vec<u8>,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub line_delta: isize,
    pub summary: String,
    pub timestamp_ns: u64,
}

/// Lightweight virtual worktree pointer inside [`DeltaLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaVirtualWorktree {
    pub id: String,
    pub name: String,
    pub base_op_id: u64,
    pub head_op_id: u64,
    pub parent_worktree_id: Option<String>,
    pub thread_id: String,
    pub active_files: BTreeSet<String>,
    pub materialized_git_branch: Option<String>,
}

/// Line-anchored multiplayer review comment that remaps cleanly across subsequent edits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchoredReviewComment {
    pub id: u64,
    pub thread_id: String,
    pub file_path: String,
    pub line_1based: usize,
    pub op_id: u64,
    pub author: String,
    pub body: String,
    pub resolved: bool,
}

/// Input arguments for [`DeltaLog::record_op`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaOpInput<'a> {
    pub parent_op_ids: Vec<u64>,
    pub thread_id: &'a str,
    pub turn_id: u64,
    pub worktree_id: &'a str,
    pub author: DeltaAuthorKind,
    pub change_id: ChangeId,
    pub diff_bytes: &'a [u8],
    pub prompt_bytes: &'a [u8],
    pub file_path: &'a str,
    pub line_start: usize,
    pub line_end: usize,
    pub line_delta: isize,
    pub summary: &'a str,
    pub timestamp_ns: u64,
}

/// Immutable causal provenance log with virtual worktree branching and anchored comments.
#[derive(Debug, Clone)]
pub struct DeltaLog {
    prompt_hmac_key: [u8; 32],
    next_op_id: u64,
    next_vwt_seq: u64,
    next_comment_id: u64,
    ops: Vec<DeltaOp>,
    worktrees: BTreeMap<String, DeltaVirtualWorktree>,
    comments: Vec<AnchoredReviewComment>,
}

impl DeltaLog {
    /// Creates a new [`DeltaLog`] seeded with root virtual worktree `"vwt-main"` at op `0`.
    pub fn new(prompt_hmac_key: [u8; 32]) -> Self {
        let mut worktrees = BTreeMap::new();
        worktrees.insert(
            "vwt-main".to_owned(),
            DeltaVirtualWorktree {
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
            ops: Vec::new(),
            worktrees,
            comments: Vec::new(),
        }
    }

    /// Returns all immutable operations recorded in causal append order.
    pub fn ops(&self) -> &[DeltaOp] {
        &self.ops
    }

    /// Returns registered virtual worktrees keyed by ID.
    pub fn worktrees(&self) -> &BTreeMap<String, DeltaVirtualWorktree> {
        &self.worktrees
    }

    /// Returns all anchored review comments.
    pub fn comments(&self) -> &[AnchoredReviewComment] {
        &self.comments
    }

    /// Records an immutable [`DeltaOp`], scrubs secrets from `summary`, hashes the prompt
    /// with keyed BLAKE3, advances the target virtual worktree, and remaps comments.
    pub fn record_op(&mut self, input: DeltaOpInput<'_>) -> Result<u64, VcsError> {
        if self.ops.len() >= MAX_DELTA_OPS {
            return Err(VcsError::Io(format!(
                "DeltaLog reached {MAX_DELTA_OPS} operation cap"
            )));
        }
        validate_clean_id(input.thread_id, "thread_id")?;
        validate_clean_id(input.worktree_id, "worktree_id")?;
        validate_rel_path(input.file_path)?;
        if input.line_start == 0 || input.line_end < input.line_start {
            return Err(VcsError::Io("invalid DeltaOp line range".to_owned()));
        }
        if !self.worktrees.contains_key(input.worktree_id) {
            return Err(VcsError::Io(format!(
                "unknown virtual worktree: {}",
                input.worktree_id
            )));
        }

        let op_id = self.next_op_id;
        self.next_op_id = self.next_op_id.saturating_add(1);
        let patch_hash = compute_patch_hash(input.diff_bytes);
        let prompt_digest = compute_prompt_digest(&self.prompt_hmac_key, input.prompt_bytes);
        let summary = scrub_summary_text(input.summary, MAX_DELTA_SUMMARY_BYTES);

        self.ops.push(DeltaOp {
            op_id,
            parent_op_ids: input.parent_op_ids,
            thread_id: input.thread_id.to_owned(),
            turn_id: input.turn_id,
            worktree_id: input.worktree_id.to_owned(),
            author: input.author,
            change_id: input.change_id,
            patch_hash,
            prompt_digest,
            file_path: input.file_path.to_owned(),
            line_start: input.line_start,
            line_end: input.line_end,
            line_delta: input.line_delta,
            summary,
            timestamp_ns: input.timestamp_ns,
        });

        if let Some(wt) = self.worktrees.get_mut(input.worktree_id) {
            wt.head_op_id = op_id;
            wt.active_files.insert(input.file_path.to_owned());
        }
        self.remap_comments_after_edit(input.file_path, input.line_start, input.line_delta);
        Ok(op_id)
    }

    /// Records an external `ACP v2` CLI agent event without linking copyleft bridges.
    pub fn record_acp_event(&mut self, ev: DeltaAcpEvent) -> Result<u64, VcsError> {
        let parent_op_ids = self
            .worktrees
            .get(&ev.worktree_id)
            .filter(|wt| wt.head_op_id > 0)
            .map(|wt| vec![wt.head_op_id])
            .unwrap_or_default();
        self.record_op(DeltaOpInput {
            parent_op_ids,
            thread_id: &ev.thread_id,
            turn_id: ev.turn_id,
            worktree_id: &ev.worktree_id,
            author: DeltaAuthorKind::Agent {
                model: ev.model,
                profile: ev.profile,
                acp_source: Some(ev.source_cli),
            },
            change_id: ev.change_id,
            diff_bytes: &ev.diff_bytes,
            prompt_bytes: &ev.prompt_bytes,
            file_path: &ev.file_path,
            line_start: ev.line_start,
            line_end: ev.line_end,
            line_delta: ev.line_delta,
            summary: &ev.summary,
            timestamp_ns: ev.timestamp_ns,
        })
    }

    /// Returns the most recent [`DeltaOp`] attributing `file_path:line_1based` (`Agent Blame`).
    pub fn agent_blame(&self, file_path: &str, line_1based: usize) -> Option<&DeltaOp> {
        self.ops.iter().rev().find(|op| {
            op.file_path == file_path && (op.line_start..=op.line_end).contains(&line_1based)
        })
    }

    /// Returns all operations matching a rebase-stable [`ChangeId`].
    pub fn lookup_by_change_id(&self, change_id: ChangeId) -> Vec<&DeltaOp> {
        self.ops
            .iter()
            .filter(|op| op.change_id == change_id)
            .collect()
    }

    /// Returns all operations matching a rebase-invariant `patch_hash`.
    pub fn lookup_by_patch_hash(&self, patch_hash: &[u8; 32]) -> Vec<&DeltaOp> {
        self.ops
            .iter()
            .filter(|op| &op.patch_hash == patch_hash)
            .collect()
    }

    /// Forks a new lightweight virtual worktree anchored at `from_op_id`.
    pub fn fork_virtual_worktree(
        &mut self,
        name: &str,
        from_op_id: u64,
        thread_id: &str,
    ) -> Result<String, VcsError> {
        if self.worktrees.len() >= MAX_VIRTUAL_WORKTREES {
            return Err(VcsError::Io(format!(
                "DeltaLog reached {MAX_VIRTUAL_WORKTREES} virtual worktree cap"
            )));
        }
        validate_clean_id(thread_id, "thread_id")?;
        let clean_name = scrub_summary_text(name, 64);
        if clean_name.is_empty() {
            return Err(VcsError::Io("virtual worktree name is empty".to_owned()));
        }
        let parent_worktree_id = if from_op_id == 0 {
            Some("vwt-main".to_owned())
        } else {
            let Some(op) = self.ops.iter().find(|o| o.op_id == from_op_id) else {
                return Err(VcsError::Io(format!("unknown base op_id: {from_op_id}")));
            };
            Some(op.worktree_id.clone())
        };
        self.next_vwt_seq = self.next_vwt_seq.saturating_add(1);
        let id = format!("vwt-{}", self.next_vwt_seq);
        self.worktrees.insert(
            id.clone(),
            DeltaVirtualWorktree {
                id: id.clone(),
                name: clean_name,
                base_op_id: from_op_id,
                head_op_id: from_op_id,
                parent_worktree_id,
                thread_id: thread_id.to_owned(),
                active_files: BTreeSet::new(),
                materialized_git_branch: None,
            },
        );
        Ok(id)
    }

    /// Rewinds `worktree_id`'s head pointer while strictly preserving immutable [`DeltaOp`] rows.
    pub fn rewind_virtual_worktree(
        &mut self,
        worktree_id: &str,
        target_op_id: u64,
    ) -> Result<(), VcsError> {
        if target_op_id != 0 && !self.ops.iter().any(|o| o.op_id == target_op_id) {
            return Err(VcsError::Io(format!(
                "unknown rewind target op_id: {target_op_id}"
            )));
        }
        let wt = self
            .worktrees
            .get_mut(worktree_id)
            .ok_or_else(|| VcsError::Io(format!("unknown virtual worktree: {worktree_id}")))?;
        wt.head_op_id = target_op_id;
        Ok(())
    }

    /// Adds a line-anchored review comment tied to `op_id`.
    pub fn add_anchored_comment(
        &mut self,
        thread_id: &str,
        file_path: &str,
        line_1based: usize,
        op_id: u64,
        author: &str,
        body: &str,
    ) -> Result<u64, VcsError> {
        if self.comments.len() >= MAX_ANCHORED_COMMENTS {
            return Err(VcsError::Io(format!(
                "DeltaLog reached {MAX_ANCHORED_COMMENTS} comment cap"
            )));
        }
        validate_clean_id(thread_id, "thread_id")?;
        validate_rel_path(file_path)?;
        if line_1based == 0 {
            return Err(VcsError::Io("comment line must be >= 1".to_owned()));
        }
        let id = self.next_comment_id;
        self.next_comment_id = self.next_comment_id.saturating_add(1);
        self.comments.push(AnchoredReviewComment {
            id,
            thread_id: thread_id.to_owned(),
            file_path: file_path.to_owned(),
            line_1based,
            op_id,
            author: scrub_summary_text(author, 64),
            body: scrub_summary_text(body, MAX_DELTA_SUMMARY_BYTES),
            resolved: false,
        });
        Ok(id)
    }

    /// Marks an anchored review comment resolved or reopened.
    pub fn resolve_comment(&mut self, id: u64, resolved: bool) -> Result<(), VcsError> {
        let c = self
            .comments
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| VcsError::Io(format!("comment not found: {id}")))?;
        c.resolved = resolved;
        Ok(())
    }

    /// Shifts anchored comments on `file_path` at or after `edit_start_line` by `line_delta`.
    pub fn remap_comments_after_edit(
        &mut self,
        file_path: &str,
        edit_start_line: usize,
        line_delta: isize,
    ) {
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

    /// Lists anchored comments on `file_path`.
    pub fn comments_for_file(&self, file_path: &str) -> Vec<&AnchoredReviewComment> {
        self.comments
            .iter()
            .filter(|c| c.file_path == file_path)
            .collect()
    }

    /// Lists anchored comments belonging to `thread_id`.
    pub fn comments_for_thread(&self, thread_id: &str) -> Vec<&AnchoredReviewComment> {
        self.comments
            .iter()
            .filter(|c| c.thread_id == thread_id)
            .collect()
    }
}

/// Builds a self-hosted `srx://thread/{thread_id}?relay={relay_url}` link, rejecting
/// proprietary `delta.dev`, `zed.dev`, and `zed.industries` endpoints.
fn is_valid_loopback_http_authority(authority: &str) -> bool {
    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else {
            return false;
        };
        if tail.is_empty() {
            (h, None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (h, Some(p))
        } else {
            return false;
        }
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return false;
    }
    match port_opt {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n > 0)
        }
    }
}

pub fn build_self_hosted_thread_link(thread_id: &str, relay_url: &str) -> Result<String, VcsError> {
    validate_clean_id(thread_id, "thread_id")?;
    let trimmed = relay_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1_024
        || !trimmed.is_ascii()
        || trimmed.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || is_invisible_format_char(c)
                || matches!(c, '@' | '?' | '#' | '&' | '\\')
        })
    {
        return Err(VcsError::Io("invalid relay URL".to_owned()));
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_CLOUD_HOSTS.iter().any(|h| lower.contains(h)) {
        return Err(VcsError::Io(
            "proprietary Zed/Delta Cloud endpoints are refused".to_owned(),
        ));
    }
    if let Some(after) = lower.strip_prefix("https://") {
        let authority = after.split('/').next().unwrap_or("");
        if authority.is_empty() || after.contains("//") || after.contains("..") {
            return Err(VcsError::Io("invalid https relay URL".to_owned()));
        }
    } else if let Some(after) = lower.strip_prefix("http://") {
        let authority = after.split('/').next().unwrap_or("");
        if after.contains("//")
            || after.contains("..")
            || !is_valid_loopback_http_authority(authority)
        {
            return Err(VcsError::Io(
                "relay URL must use https:// or loopback http://".to_owned(),
            ));
        }
    } else {
        return Err(VcsError::Io(
            "relay URL must use https:// or loopback http://".to_owned(),
        ));
    }
    Ok(format!("srx://thread/{thread_id}?relay={trimmed}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_summary_redacts_bearer_token_ansi_zwsp_and_url_userinfo() {
        let s1 = scrub_summary_text("auth Bearer superSecretTok999 done", 256);
        assert!(!s1.contains("superSecretTok999"));
        assert!(s1.contains("done"));

        let s2 = scrub_summary_text("key=ghp_\x1b[31m1234567890\u{200B}abcdef", 256);
        assert!(!s2.contains("1234567890"));
        assert!(!s2.contains("abcdef"));

        let s3 = scrub_summary_text("push https://alice:secret@git.example/repo.git", 256);
        assert!(!s3.contains("secret"));
    }

    #[test]
    fn thread_link_blocks_loopback_prefix_spoofing_userinfo_and_query_injection() {
        for bad in [
            "http://localhost.evil.com/relay",
            "http://127.0.0.1.evil.com/relay",
            "https://user:pass@relay.example.org",
            "https://relay.example.org/r?admin=1",
            "https://relay.example.org/r#frag",
            "http://localhost:0/relay",
        ] {
            assert!(
                build_self_hosted_thread_link("thread-1", bad).is_err(),
                "expected reject for {bad}"
            );
        }
        assert!(build_self_hosted_thread_link("thread-1", "http://127.0.0.1:8080/r").is_ok());
        assert!(build_self_hosted_thread_link("thread-1", "http://[::1]:8080/r").is_ok());
    }

    #[test]
    fn validate_rel_path_blocks_zwsp_drive_colon_and_reserved_names() {
        for bad in ["C:foo.rs", "src/CON.rs", "src/a\u{200B}b.rs", "src/a.rs."] {
            assert!(validate_rel_path(bad).is_err(), "expected reject for {bad}");
        }
    }
}
