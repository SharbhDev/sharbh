//! Bounded Output Channels and Process Explorer snapshot model (`FF-152`).
//!
//! All output lines pass through BiDi/C1 stripping and [`LinearSecretMatcher`] scrubbing before
//! entering fixed-size ring buffers.

use crate::{PtyError, PtyGroupState, SessionId};
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use std::collections::{BTreeMap, VecDeque};

/// Maximum lines retained per [`OutputChannelRing`].
pub const MAX_OUTPUT_CHANNEL_LINES: usize = 4_096;
/// Maximum byte length of a single output line (`4 KiB`).
pub const MAX_OUTPUT_LINE_BYTES: usize = 4_096;
/// Maximum simultaneous output channels inside [`OutputChannelRegistry`].
pub const MAX_OUTPUT_CHANNELS: usize = 64;
/// Maximum processes returned by [`ProcessExplorerModel::snapshot`].
pub const MAX_PROCESS_ENTRIES: usize = 512;

fn is_bidi_or_c1_or_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn sanitize_output_line(raw: &str) -> (String, bool) {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_OUTPUT_LINE_BYTES));
    let mut bytes = 0usize;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let is_osc = chars.peek() == Some(&']');
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if is_osc && c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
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
        if is_bidi_or_c1_or_control(ch) || ch == '\r' || ch == '\n' {
            continue;
        }
        let next = bytes + ch.len_utf8();
        if next > MAX_OUTPUT_LINE_BYTES {
            break;
        }
        cleaned.push(ch);
        bytes = next;
    }
    let matcher = LinearSecretMatcher::default();
    let (redacted, count) = matcher.redact(&cleaned);
    (redacted, count > 0)
}

/// Logical source category of an output channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputChannelKind {
    Task,
    Lsp,
    Build,
    Debug,
    Git,
    Extension,
    System,
}

/// Severity level of an output log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputLogLevel {
    Trace,
    Info,
    Warn,
    Error,
}

/// Single sanitized line stored inside an [`OutputChannelRing`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputLogLine {
    pub seq: u64,
    pub level: OutputLogLevel,
    pub text: String,
    pub redacted: bool,
}

/// Fixed-capacity ring buffer for one named output channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputChannelRing {
    pub name: String,
    pub kind: OutputChannelKind,
    next_seq: u64,
    dropped_lines: u64,
    lines: VecDeque<OutputLogLine>,
}

impl OutputChannelRing {
    /// Creates an empty output channel ring buffer.
    pub fn new(name: impl Into<String>, kind: OutputChannelKind) -> Self {
        Self {
            name: name.into(),
            kind,
            next_seq: 1,
            dropped_lines: 0,
            lines: VecDeque::new(),
        }
    }

    /// Sanitizes, scrubs secrets from, and appends a line to this channel.
    pub fn append(&mut self, level: OutputLogLevel, raw: &str) -> OutputLogLine {
        let (text, redacted) = sanitize_output_line(raw);
        let entry = OutputLogLine {
            seq: self.next_seq,
            level,
            text,
            redacted,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        if self.lines.len() >= MAX_OUTPUT_CHANNEL_LINES {
            let _ = self.lines.pop_front();
            self.dropped_lines = self.dropped_lines.saturating_add(1);
        }
        self.lines.push_back(entry.clone());
        entry
    }

    /// Clears all buffered lines while preserving channel metadata.
    pub fn clear(&mut self) {
        self.lines.clear();
    }

    /// Returns total lines dropped due to ring cap overflow.
    pub fn dropped_lines(&self) -> u64 {
        self.dropped_lines
    }

    /// Returns current line count.
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    /// Returns `true` when no lines are buffered.
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// Returns up to `count` most recent lines in chronological order.
    pub fn tail(&self, count: usize) -> Vec<&OutputLogLine> {
        let skip = self.lines.len().saturating_sub(count);
        self.lines.iter().skip(skip).collect()
    }

    /// Filters buffered lines by minimum severity and optional case-insensitive substring.
    pub fn filter(&self, min_level: OutputLogLevel, query: &str) -> Vec<&OutputLogLine> {
        let q = query.trim().to_ascii_lowercase();
        self.lines
            .iter()
            .filter(|line| {
                line.level >= min_level
                    && (q.is_empty() || line.text.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }
}

/// Registry managing up to [`MAX_OUTPUT_CHANNELS`] named output channels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutputChannelRegistry {
    channels: BTreeMap<String, OutputChannelRing>,
}

impl OutputChannelRegistry {
    /// Creates an empty output channel registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new channel or returns an error when at [`MAX_OUTPUT_CHANNELS`].
    pub fn create(
        &mut self,
        name: impl Into<String>,
        kind: OutputChannelKind,
    ) -> Result<&mut OutputChannelRing, PtyError> {
        let name = name.into();
        let trimmed = name.trim();
        if name != trimmed
            || trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed.chars().any(is_bidi_or_c1_or_control)
        {
            return Err(PtyError::VtFailure {
                reason: "invalid output channel name".to_owned(),
            });
        }
        if !self.channels.contains_key(&name) && self.channels.len() >= MAX_OUTPUT_CHANNELS {
            return Err(PtyError::VtFailure {
                reason: format!("output channel cap reached ({MAX_OUTPUT_CHANNELS})"),
            });
        }
        Ok(self
            .channels
            .entry(name.clone())
            .or_insert_with(|| OutputChannelRing::new(name, kind)))
    }

    /// Returns an immutable reference to a named channel.
    pub fn get(&self, name: &str) -> Option<&OutputChannelRing> {
        self.channels.get(name)
    }

    /// Returns a mutable reference to a named channel.
    pub fn get_mut(&mut self, name: &str) -> Option<&mut OutputChannelRing> {
        self.channels.get_mut(name)
    }

    /// Appends a sanitized line to `name`, creating the channel with `kind` if absent.
    pub fn append(
        &mut self,
        name: &str,
        kind: OutputChannelKind,
        level: OutputLogLevel,
        raw: &str,
    ) -> Result<OutputLogLine, PtyError> {
        let chan = self.create(name.to_owned(), kind)?;
        Ok(chan.append(level, raw))
    }

    /// Clears a channel's buffer when it exists.
    pub fn clear(&mut self, name: &str) -> bool {
        if let Some(chan) = self.channels.get_mut(name) {
            chan.clear();
            true
        } else {
            false
        }
    }

    /// Lists all channel names in sorted order.
    pub fn list_names(&self) -> Vec<&str> {
        self.channels.keys().map(String::as_str).collect()
    }
}

/// Role classification shown inside the Process Explorer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessRole {
    Shell,
    Task,
    Lsp,
    Dap,
    Webview,
    Plugin,
    Daemon,
}

/// Deterministic sort order for Process Explorer snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessSortKey {
    #[default]
    RssDesc,
    CpuDesc,
    PidAsc,
}

/// Single process row shown in the Process Explorer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub label: String,
    pub role: ProcessRole,
    pub session_id: Option<SessionId>,
    pub rss_bytes: u64,
    pub cpu_bps: u32,
    pub owned_by_workspace: bool,
}

/// Snapshot builder combining [`PtyGroupState`] sessions with registered worker entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessExplorerModel {
    entries: BTreeMap<u32, ProcessEntry>,
}

impl ProcessExplorerModel {
    /// Creates an empty Process Explorer model.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or updates a tracked worker/task process entry.
    pub fn register(&mut self, mut entry: ProcessEntry) -> Result<(), PtyError> {
        if entry.pid == 0 {
            return Err(PtyError::VtFailure {
                reason: "process pid 0 is not allowed".to_owned(),
            });
        }
        let (clean, _) = sanitize_output_line(&entry.label);
        entry.label = clean;
        if !self.entries.contains_key(&entry.pid) && self.entries.len() >= MAX_PROCESS_ENTRIES {
            return Err(PtyError::VtFailure {
                reason: format!("process explorer cap reached ({MAX_PROCESS_ENTRIES})"),
            });
        }
        self.entries.insert(entry.pid, entry);
        Ok(())
    }

    /// Removes a tracked process entry by PID.
    pub fn remove(&mut self, pid: u32) -> Option<ProcessEntry> {
        self.entries.remove(&pid)
    }

    /// Produces a bounded, deterministically sorted snapshot merging `group` manifests.
    pub fn snapshot(
        &self,
        group: Option<&PtyGroupState>,
        sort: ProcessSortKey,
    ) -> Vec<ProcessEntry> {
        let mut rows: Vec<ProcessEntry> = self.entries.values().cloned().collect();
        if let Some(pty) = group {
            for manifest in pty.list_manifests() {
                if rows.len() >= MAX_PROCESS_ENTRIES {
                    break;
                }
                if !rows
                    .iter()
                    .any(|r| r.session_id == Some(manifest.session_id))
                {
                    rows.push(ProcessEntry {
                        pid: manifest.shim_pid,
                        label: format!("pty-session-{}", hex_prefix(&manifest.session_id.0)),
                        role: ProcessRole::Shell,
                        session_id: Some(manifest.session_id),
                        rss_bytes: 0,
                        cpu_bps: 0,
                        owned_by_workspace: true,
                    });
                }
            }
        }
        rows.sort_by(|a, b| match sort {
            ProcessSortKey::RssDesc => b
                .rss_bytes
                .cmp(&a.rss_bytes)
                .then_with(|| a.pid.cmp(&b.pid)),
            ProcessSortKey::CpuDesc => b.cpu_bps.cmp(&a.cpu_bps).then_with(|| a.pid.cmp(&b.pid)),
            ProcessSortKey::PidAsc => a.pid.cmp(&b.pid).then_with(|| a.label.cmp(&b.label)),
        });
        rows.truncate(MAX_PROCESS_ENTRIES);
        rows
    }

    /// Validates that a kill request targets a workspace-owned non-daemon process.
    pub fn validate_kill_request(&self, pid: u32) -> Result<ProcessEntry, PtyError> {
        if pid == 0 {
            return Err(PtyError::ObserverReadOnly);
        }
        let Some(entry) = self.entries.get(&pid) else {
            return Err(PtyError::SessionNotFound);
        };
        if !entry.owned_by_workspace || entry.role == ProcessRole::Daemon {
            return Err(PtyError::ObserverReadOnly);
        }
        Ok(entry.clone())
    }
}

fn hex_prefix(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(8);
    for b in bytes.iter().take(4) {
        out.push(nibble_hex(b >> 4));
        out.push(nibble_hex(b & 0x0F));
    }
    out
}

const fn nibble_hex(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_strips_ansi_and_invisibles_before_secret_redaction_and_rejects_pid_zero() {
        let mut ring = OutputChannelRing::new("build", OutputChannelKind::Build);
        let line = ring.append(
            OutputLogLevel::Info,
            "ghp_\x1b[31m1234567890\u{200B}abcdefghijklmnop",
        );
        assert!(line.redacted);
        assert!(!line.text.contains("ghp_"));
        assert!(!line.text.contains("[31m"));

        let mut reg = OutputChannelRegistry::new();
        assert!(reg.create(" build", OutputChannelKind::Build).is_err());

        let mut proc_exp = ProcessExplorerModel::new();
        assert!(
            proc_exp
                .register(ProcessEntry {
                    pid: 0,
                    label: "group".to_owned(),
                    role: ProcessRole::Task,
                    session_id: None,
                    rss_bytes: 0,
                    cpu_bps: 0,
                    owned_by_workspace: true,
                })
                .is_err()
        );
        assert!(proc_exp.validate_kill_request(0).is_err());
    }
}
