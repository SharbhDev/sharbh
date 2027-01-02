//! Pure Layer 0 incremental Markdown IR using `pulldown-cmark` (`design/apps.md` §3, `ADR-0056`).
//!
//! Sealed turns live in an immutable prefix (`sealed_blocks`); streaming deltas re-parse only
//! `streaming_tail_raw`, capped at [`MAX_MARKDOWN_TAIL_BYTES`] (`64 KiB`) to eliminate `O(N^2)`
//! parsing DoS. A pluggable syntax callback keeps `tree-sitter` out of `srx-mobile` and `srx-web`.

use crate::hooks::{EgressDecision, EgressGuard, is_invisible_or_control, strip_bidi_controls};
use core::ops::Range;
use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};

/// Maximum mutable streaming Markdown tail size (`64 KiB`, `design/apps.md` §3).
pub const MAX_MARKDOWN_TAIL_BYTES: usize = 64 * 1024;

/// Maximum accepted hyperlink URL length inside Markdown blocks.
pub const MAX_LINK_URL_BYTES: usize = 4096;

/// Opaque syntax highlight span produced by a host-supplied highlighter callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxSpan {
    pub range: Range<usize>,
    pub role: u16,
}

/// One syntax-highlighted line inside a fenced code block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighlightedCodeLine {
    pub text: String,
    pub spans: Vec<SyntaxSpan>,
}

/// Lifecycle state of a tool-call row.
///
/// A row starts `Running`, becomes `Ok` or `Failed` on completion, and becomes `Stopped` when a
/// cancelled or failed turn closes it before it answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolRowStatus {
    Running,
    Ok,
    Failed,
    Stopped,
}

/// Returns the short static status word for a tool row. Static text keeps reduced-motion and
/// `Dormant0Hz` safe, since nothing animates.
#[must_use]
pub fn tool_status_label(status: ToolRowStatus) -> &'static str {
    match status {
        ToolRowStatus::Running => "running",
        ToolRowStatus::Ok => "done",
        ToolRowStatus::Failed => "failed",
        ToolRowStatus::Stopped => "stopped",
    }
}

/// Variable-height block item stored in [`IncrementalMarkdownDoc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkdownBlock {
    Heading {
        level: u8,
        text: String,
    },
    Paragraph {
        text: String,
        links: Vec<String>,
    },
    CodeFence {
        lang: String,
        synthetic_path: &'static str,
        lines: Vec<HighlightedCodeLine>,
    },
    ListItem {
        depth: u8,
        ordered: bool,
        text: String,
    },
    BlockQuote {
        text: String,
    },
    Table {
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    MathBlock {
        tex: String,
    },
    ThinkingRow {
        id: u64,
        summary: String,
        body: String,
        expanded: bool,
    },
    ToolRow {
        id: u64,
        turn_id: String,
        call_id: String,
        title: String,
        output: String,
        cas_digest: Option<String>,
        total_bytes: u64,
        expanded: bool,
        status: ToolRowStatus,
    },
}

/// Incremental update emitted by [`IncrementalMarkdownDoc::feed_chunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdBlockDelta {
    Sealed {
        index: usize,
        block: MarkdownBlock,
    },
    TailReplaced {
        sealed_len: usize,
        tail_blocks: Vec<MarkdownBlock>,
    },
}

/// Maps a Markdown fenced code block info string to a synthetic filename recognized by host
/// syntax tokenizers.
#[must_use]
pub fn fence_lang_to_synthetic_path(lang: &str) -> &'static str {
    let token = lang
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match token.as_str() {
        "rs" | "rust" => "snippet.rs",
        "sn" | "shulni" => "snippet.sn",
        "toml" => "snippet.toml",
        "yaml" | "yml" => "snippet.yaml",
        "json" => "snippet.json",
        "jsonl" => "snippet.jsonl",
        "md" | "markdown" => "snippet.md",
        "cedar" => "snippet.cedar",
        "sh" | "bash" | "zsh" | "shell" => "snippet.sh",
        "ts" | "typescript" => "snippet.ts",
        "tsx" => "snippet.tsx",
        "js" | "javascript" => "snippet.js",
        "jsx" => "snippet.jsx",
        "py" | "python" => "snippet.py",
        "swift" => "snippet.swift",
        "kt" | "kotlin" => "snippet.kt",
        "go" | "golang" => "snippet.go",
        _ => "snippet.txt",
    }
}

fn has_encoded_control_or_invisible(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("%00")
        || lower.contains("%7f")
        || lower.contains("%e2%80%")
        || lower.contains("%ef%bb%bf")
        || lower.contains("%f3%a0%")
    {
        return true;
    }
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            let val = (hi << 4) | lo;
            if val < 0x20 || val == 0x7f {
                return true;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    false
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Validates and sanitizes a Markdown hyperlink against scheme, control/BiDi, worktree scope, and
/// optional [`EgressGuard`] checks.
#[must_use]
pub fn validate_markdown_link(
    raw: &str,
    worktree_root: &str,
    egress_guard: Option<&dyn EgressGuard>,
) -> Option<String> {
    if raw.is_empty()
        || raw.len() > MAX_LINK_URL_BYTES
        || raw.bytes().any(|b| b < 0x20 || b == 0x7F)
        || raw.chars().any(char::is_whitespace)
        || raw.chars().any(is_invisible_or_control)
        || has_encoded_control_or_invisible(raw)
    {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("srx-ref://")
        || lower.starts_with("smb://")
        || lower.starts_with("file://\\\\")
        || lower.starts_with("file:////")
        || lower.starts_with("javascript:")
        || lower.starts_with("data:")
    {
        return None;
    }
    if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
            return None;
        }
        if let Some(guard) = egress_guard {
            let host = extract_host_from_authority(authority);
            if guard.check_host(host, None) != EgressDecision::Allow {
                return None;
            }
        }
        return Some(raw.to_owned());
    }
    if let Some(rest) = lower.strip_prefix("sharbh://v1/") {
        let verb = rest.split(['?', '#']).next().unwrap_or("");
        if matches!(
            verb,
            "open-workspace" | "open-session" | "review-diff" | "show-plan"
        ) {
            return Some(raw.to_owned());
        }
        return None;
    }
    if let Some(path_part) = raw.strip_prefix("file://") {
        let path_lower = path_part.to_ascii_lowercase();
        if path_part.contains("..")
            || path_part.contains('\\')
            || path_lower.contains("%2e")
            || path_lower.contains("%2f")
            || path_lower.contains("%5c")
            || path_lower.contains("%00")
        {
            return None;
        }
        let root_trimmed = worktree_root.trim_end_matches('/');
        if !root_trimmed.is_empty()
            && (path_part == root_trimmed
                || path_part
                    .strip_prefix(root_trimmed)
                    .is_some_and(|rest| rest.starts_with('/')))
        {
            return Some(raw.to_owned());
        }
    }
    None
}

fn extract_host_from_authority(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return &rest[..end];
    }
    authority.split(':').next().unwrap_or(authority)
}

/// Returns the largest valid UTF-8 prefix length `<= max_bytes`.
fn floor_utf8_boundary(s: &str, max_bytes: usize) -> usize {
    if s.len() <= max_bytes {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    if end == 0 {
        // Guarantee forward progress for a single multi-byte scalar if max_bytes < char len.
        return s.chars().next().map_or(0, char::len_utf8);
    }
    end
}

/// Incremental document holding an immutable sealed prefix plus one bounded mutable streaming tail.
#[derive(Debug, Clone)]
pub struct IncrementalMarkdownDoc {
    sealed_blocks: Vec<MarkdownBlock>,
    streaming_tail_raw: String,
    streaming_tail_blocks: Vec<MarkdownBlock>,
    worktree_root: String,
    next_row_id: u64,
}

impl IncrementalMarkdownDoc {
    /// Creates an empty incremental document scoped to `worktree_root` for link validation.
    #[must_use]
    pub fn new(worktree_root: impl Into<String>) -> Self {
        Self {
            sealed_blocks: Vec::new(),
            streaming_tail_raw: String::new(),
            streaming_tail_blocks: Vec::new(),
            worktree_root: worktree_root.into(),
            next_row_id: 1,
        }
    }

    /// Returns the worktree root used to scope `file://` hyperlinks.
    #[must_use]
    pub fn worktree_root(&self) -> &str {
        &self.worktree_root
    }

    /// Returns the immutable sealed prefix blocks.
    #[must_use]
    pub fn sealed_blocks(&self) -> &[MarkdownBlock] {
        &self.sealed_blocks
    }

    /// Returns the currently parsed mutable streaming tail blocks.
    #[must_use]
    pub fn tail_blocks(&self) -> &[MarkdownBlock] {
        &self.streaming_tail_blocks
    }

    /// Returns the current unsealed raw tail length in bytes (always `<= MAX_MARKDOWN_TAIL_BYTES`).
    #[must_use]
    pub fn tail_raw_len(&self) -> usize {
        self.streaming_tail_raw.len()
    }

    /// Appends a streaming Markdown delta using no syntax highlighting spans.
    pub fn push_delta(&mut self, delta: &str) {
        let mut no_highlight = |_path: &str, _line: &str| Vec::new();
        let _ = self.feed_chunk_with_highlighter(delta, None, &mut no_highlight);
    }

    /// Appends a streaming Markdown delta using a pluggable syntax highlighter callback.
    pub fn push_delta_with_highlighter<F>(&mut self, delta: &str, highlight: &mut F)
    where
        F: FnMut(&str, &str) -> Vec<SyntaxSpan>,
    {
        let _ = self.feed_chunk_with_highlighter(delta, None, highlight);
    }

    /// Feeds a chunk and returns incremental [`MdBlockDelta`] updates without syntax highlighting.
    pub fn feed_chunk(&mut self, chunk: &str) -> Vec<MdBlockDelta> {
        let mut no_highlight = |_path: &str, _line: &str| Vec::new();
        self.feed_chunk_with_highlighter(chunk, None, &mut no_highlight)
    }

    /// Feeds a chunk, enforces [`MAX_MARKDOWN_TAIL_BYTES`], scrubs BiDi controls, validates links,
    /// and invokes `highlight(synthetic_path, line)` for fenced code lines.
    pub fn feed_chunk_with_highlighter<F>(
        &mut self,
        chunk: &str,
        egress_guard: Option<&dyn EgressGuard>,
        highlight: &mut F,
    ) -> Vec<MdBlockDelta>
    where
        F: FnMut(&str, &str) -> Vec<SyntaxSpan>,
    {
        let cleaned = strip_bidi_controls(chunk);
        if cleaned.is_empty() {
            return Vec::new();
        }
        let mut deltas = Vec::new();

        if self.streaming_tail_raw.len().saturating_add(cleaned.len()) <= MAX_MARKDOWN_TAIL_BYTES {
            self.streaming_tail_raw.push_str(&cleaned);
            self.streaming_tail_blocks = parse_markdown_blocks_with(
                &self.streaming_tail_raw,
                &self.worktree_root,
                egress_guard,
                highlight,
            );
            deltas.push(MdBlockDelta::TailReplaced {
                sealed_len: self.sealed_blocks.len(),
                tail_blocks: self.streaming_tail_blocks.clone(),
            });
            return deltas;
        }

        // Force-seal existing buffered tail to enforce the 64 KiB cap and avoid O(N^2) re-parses.
        self.force_seal_tail(&mut deltas);

        let mut remaining = cleaned.as_str();
        while remaining.len() > MAX_MARKDOWN_TAIL_BYTES {
            let split_at = floor_utf8_boundary(remaining, MAX_MARKDOWN_TAIL_BYTES);
            let (head, rest) = remaining.split_at(split_at);
            let blocks =
                parse_markdown_blocks_with(head, &self.worktree_root, egress_guard, highlight);
            for block in blocks {
                let index = self.sealed_blocks.len();
                self.sealed_blocks.push(block.clone());
                deltas.push(MdBlockDelta::Sealed { index, block });
            }
            remaining = rest;
        }

        if !remaining.is_empty() {
            self.streaming_tail_raw.push_str(remaining);
            self.streaming_tail_blocks = parse_markdown_blocks_with(
                &self.streaming_tail_raw,
                &self.worktree_root,
                egress_guard,
                highlight,
            );
            deltas.push(MdBlockDelta::TailReplaced {
                sealed_len: self.sealed_blocks.len(),
                tail_blocks: self.streaming_tail_blocks.clone(),
            });
        }
        deltas
    }

    fn force_seal_tail(&mut self, deltas: &mut Vec<MdBlockDelta>) {
        let pending = core::mem::take(&mut self.streaming_tail_blocks);
        for block in pending {
            let index = self.sealed_blocks.len();
            self.sealed_blocks.push(block.clone());
            deltas.push(MdBlockDelta::Sealed { index, block });
        }
        self.streaming_tail_raw.clear();
    }

    /// Seals the current streaming tail into immutable `sealed_blocks`.
    pub fn seal_turn(&mut self) {
        self.sealed_blocks.append(&mut self.streaming_tail_blocks);
        self.streaming_tail_raw.clear();
    }

    /// Seals the streaming tail before a thinking or tool row joins the sealed prefix.
    ///
    /// An open code fence stays unsealed so later deltas complete one fence instead of two halves.
    fn seal_tail_before_row(&mut self) {
        if self.streaming_tail_raw.is_empty() {
            return;
        }
        if tail_in_open_code_fence(&self.streaming_tail_raw) {
            return;
        }
        self.sealed_blocks.append(&mut self.streaming_tail_blocks);
        self.streaming_tail_raw.clear();
    }

    /// Clears all sealed and unsealed blocks from the timeline.
    pub fn clear(&mut self) {
        self.sealed_blocks.clear();
        self.streaming_tail_raw.clear();
        self.streaming_tail_blocks.clear();
    }

    /// Returns `true` when unsealed streaming Markdown text is buffered.
    #[must_use]
    pub fn has_streaming_tail(&self) -> bool {
        !self.streaming_tail_raw.is_empty()
    }

    /// Appends a collapsible thinking row to the sealed timeline and returns its id.
    pub fn push_thinking(&mut self, summary: impl Into<String>, body: impl Into<String>) -> u64 {
        self.seal_tail_before_row();
        let id = self.next_row_id;
        self.next_row_id = self.next_row_id.saturating_add(1);
        self.sealed_blocks.push(MarkdownBlock::ThinkingRow {
            id,
            summary: strip_bidi_controls(&summary.into()),
            body: strip_bidi_controls(&body.into()),
            expanded: false,
        });
        id
    }

    /// Appends a collapsible tool-output row to the sealed timeline and returns its id.
    pub fn push_tool_output(&mut self, title: impl Into<String>, output: impl Into<String>) -> u64 {
        let output_str = output.into();
        let total_bytes = u64::try_from(output_str.len()).unwrap_or(u64::MAX);
        self.push_tool_output_with_cas(title, output_str, None, total_bytes)
    }

    /// Appends a collapsible tool-output row with optional CAS spill metadata.
    pub fn push_tool_output_with_cas(
        &mut self,
        title: impl Into<String>,
        output: impl Into<String>,
        cas_digest: Option<String>,
        total_bytes: u64,
    ) -> u64 {
        let id = self.next_row_id;
        self.next_row_id = self.next_row_id.saturating_add(1);
        self.sealed_blocks.push(MarkdownBlock::ToolRow {
            id,
            turn_id: String::new(),
            call_id: String::new(),
            title: strip_bidi_controls(&title.into()),
            output: strip_bidi_controls(&output.into()),
            cas_digest: cas_digest.map(|d| strip_bidi_controls(&d)),
            total_bytes,
            expanded: false,
            status: ToolRowStatus::Ok,
        });
        id
    }

    fn tool_row_index(&self, turn_id: &str, call_id: &str) -> Option<usize> {
        if turn_id.is_empty() {
            return None;
        }
        self.sealed_blocks.iter().position(|b| {
            matches!(
                b,
                MarkdownBlock::ToolRow { turn_id: t, call_id: c, .. }
                    if t == turn_id && c == call_id
            )
        })
    }

    /// Starts, or re-uses, a running tool row keyed by (`turn_id`, `call_id`) and titled `title`.
    pub fn upsert_tool_start(
        &mut self,
        turn_id: impl Into<String>,
        call_id: impl Into<String>,
        title: impl Into<String>,
    ) -> u64 {
        let turn_id = turn_id.into();
        let call_id = call_id.into();
        let clean_title = strip_bidi_controls(&title.into());
        if let Some(idx) = self.tool_row_index(&turn_id, &call_id)
            && let MarkdownBlock::ToolRow {
                id,
                title: row_title,
                ..
            } = &mut self.sealed_blocks[idx]
        {
            if row_title.is_empty() && !clean_title.is_empty() {
                *row_title = clean_title;
            }
            return *id;
        }
        self.seal_tail_before_row();
        let id = self.next_row_id;
        self.next_row_id = self.next_row_id.saturating_add(1);
        self.sealed_blocks.push(MarkdownBlock::ToolRow {
            id,
            turn_id,
            call_id,
            title: clean_title,
            output: String::new(),
            cas_digest: None,
            total_bytes: 0,
            expanded: false,
            status: ToolRowStatus::Running,
        });
        id
    }

    /// Fills the output of the turn's tool row for `call_id`, creating one when the start was missed.
    pub fn set_tool_output_for_call(
        &mut self,
        turn_id: impl Into<String>,
        call_id: impl Into<String>,
        output: impl Into<String>,
        cas_digest: Option<String>,
        total_bytes: u64,
    ) -> u64 {
        let turn_id = turn_id.into();
        let call_id = call_id.into();
        let clean_output = strip_bidi_controls(&output.into());
        let clean_digest = cas_digest.map(|d| strip_bidi_controls(&d));
        if let Some(idx) = self.tool_row_index(&turn_id, &call_id)
            && let MarkdownBlock::ToolRow {
                id,
                output: row_output,
                cas_digest: row_digest,
                total_bytes: row_total,
                ..
            } = &mut self.sealed_blocks[idx]
        {
            *row_output = clean_output;
            *row_digest = clean_digest;
            *row_total = total_bytes;
            return *id;
        }
        self.seal_tail_before_row();
        let id = self.next_row_id;
        self.next_row_id = self.next_row_id.saturating_add(1);
        self.sealed_blocks.push(MarkdownBlock::ToolRow {
            id,
            turn_id,
            call_id,
            title: String::new(),
            output: clean_output,
            cas_digest: clean_digest,
            total_bytes,
            expanded: false,
            status: ToolRowStatus::Running,
        });
        id
    }

    /// Marks the turn's tool row for `call_id` finished, ok or failed. Returns `true` on a match.
    pub fn finish_tool_call(&mut self, turn_id: &str, call_id: &str, ok: bool) -> bool {
        if let Some(idx) = self.tool_row_index(turn_id, call_id)
            && let MarkdownBlock::ToolRow { status, .. } = &mut self.sealed_blocks[idx]
        {
            *status = if ok {
                ToolRowStatus::Ok
            } else {
                ToolRowStatus::Failed
            };
            return true;
        }
        false
    }

    /// Closes a completed turn's still-running tool rows. Returns the count that changed.
    pub fn finalize_completed_turn(&mut self, turn_id: &str) -> usize {
        if turn_id.is_empty() {
            return 0;
        }
        let mut changed = 0;
        for block in &mut self.sealed_blocks {
            if let MarkdownBlock::ToolRow {
                turn_id: t,
                status,
                output,
                cas_digest,
                total_bytes,
                ..
            } = block
                && t == turn_id
                && *status == ToolRowStatus::Running
            {
                let has_output = !output.is_empty() || cas_digest.is_some() || *total_bytes > 0;
                *status = if has_output {
                    ToolRowStatus::Ok
                } else {
                    ToolRowStatus::Stopped
                };
                changed += 1;
            }
        }
        changed
    }

    /// Marks a turn's still-running tool rows stopped, for a cancelled or failed turn.
    pub fn stop_turn_tool_rows(&mut self, turn_id: &str) -> usize {
        if turn_id.is_empty() {
            return 0;
        }
        let mut stopped = 0;
        for block in &mut self.sealed_blocks {
            if let MarkdownBlock::ToolRow {
                turn_id: t, status, ..
            } = block
                && t == turn_id
                && *status == ToolRowStatus::Running
            {
                *status = ToolRowStatus::Stopped;
                stopped += 1;
            }
        }
        stopped
    }

    /// Toggles the expanded state of a thinking or tool row by `id`.
    pub fn toggle_row(&mut self, id: u64) -> bool {
        for block in &mut self.sealed_blocks {
            match block {
                MarkdownBlock::ThinkingRow {
                    id: row_id,
                    expanded,
                    ..
                }
                | MarkdownBlock::ToolRow {
                    id: row_id,
                    expanded,
                    ..
                } if *row_id == id => {
                    *expanded = !*expanded;
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// Returns the total block count across sealed and streaming sections.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.sealed_blocks
            .len()
            .saturating_add(self.streaming_tail_blocks.len())
    }

    /// Returns the number of immutable sealed blocks.
    #[must_use]
    pub fn sealed_len(&self) -> usize {
        self.sealed_blocks.len()
    }

    /// Returns the block at flat index `idx`.
    #[must_use]
    pub fn block_at(&self, idx: usize) -> Option<&MarkdownBlock> {
        if let Some(b) = self.sealed_blocks.get(idx) {
            return Some(b);
        }
        self.streaming_tail_blocks
            .get(idx.saturating_sub(self.sealed_blocks.len()))
    }
}

fn heading_level_num(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

/// Returns `true` when `raw` ends inside an unclosed fenced code block.
#[must_use]
pub fn tail_in_open_code_fence(raw: &str) -> bool {
    let mut open: Option<(char, usize)> = None;
    for line in raw.split('\n') {
        let trimmed = line.trim_start();
        let marker = match trimmed.chars().next() {
            Some(c @ ('`' | '~')) => {
                let run = trimmed.chars().take_while(|&x| x == c).count();
                if run >= 3 { Some((c, run)) } else { None }
            }
            _ => None,
        };
        match (open, marker) {
            (None, Some((marker_char, run))) => {
                let info = &trimmed[run..];
                if marker_char == '`' && info.contains('`') {
                    continue;
                }
                open = Some((marker_char, run));
            }
            (Some((open_char, open_run)), Some((marker_char, run)))
                if marker_char == open_char
                    && run >= open_run
                    && trimmed[run..].trim().is_empty() =>
            {
                open = None;
            }
            _ => {}
        }
    }
    open.is_some()
}

fn parse_markdown_blocks_with<F>(
    input: &str,
    worktree_root: &str,
    egress_guard: Option<&dyn EgressGuard>,
    highlight: &mut F,
) -> Vec<MarkdownBlock>
where
    F: FnMut(&str, &str) -> Vec<SyntaxSpan>,
{
    let opts = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_MATH;
    let parser = Parser::new_ext(input, opts);
    let mut blocks = Vec::new();

    let mut heading: Option<(u8, String)> = None;
    let mut paragraph: Option<(String, Vec<String>)> = None;
    let mut code: Option<(String, String)> = None;
    let mut list_stack: Vec<bool> = Vec::new();
    let mut item_text: Option<String> = None;
    let mut quote_text: Option<String> = None;
    let mut table_headers: Vec<String> = Vec::new();
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_cell: Option<String> = None;
    let mut in_table = false;
    let mut in_table_head = false;
    // True while `paragraph` holds the text after display math inside one paragraph.
    let mut paragraph_after_math = false;

    let push_text = |chunk: &str,
                     heading: &mut Option<(u8, String)>,
                     paragraph: &mut Option<(String, Vec<String>)>,
                     code: &mut Option<(String, String)>,
                     item_text: &mut Option<String>,
                     quote_text: &mut Option<String>,
                     current_cell: &mut Option<String>| {
        if let Some((_, buf)) = code.as_mut() {
            buf.push_str(chunk);
        } else if let Some(cell) = current_cell.as_mut() {
            cell.push_str(chunk);
        } else if let Some((_, buf)) = heading.as_mut() {
            buf.push_str(chunk);
        } else if let Some(buf) = item_text.as_mut() {
            buf.push_str(chunk);
        } else if let Some(buf) = quote_text.as_mut() {
            buf.push_str(chunk);
        } else if let Some((buf, _)) = paragraph.as_mut() {
            buf.push_str(chunk);
        }
    };

    for event in parser {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                heading = Some((heading_level_num(level), String::new()));
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some((lvl, text)) = heading.take() {
                    blocks.push(MarkdownBlock::Heading {
                        level: lvl,
                        text: strip_bidi_controls(&text),
                    });
                }
            }
            Event::Start(Tag::CodeBlock(kind)) => {
                let lang = match kind {
                    CodeBlockKind::Fenced(info) => info.to_string(),
                    CodeBlockKind::Indented => String::new(),
                };
                code = Some((lang, String::new()));
            }
            Event::End(TagEnd::CodeBlock) => {
                if let Some((lang, body)) = code.take() {
                    let synthetic_path = fence_lang_to_synthetic_path(&lang);
                    let lines = body
                        .lines()
                        .map(|ln| {
                            let clean = strip_bidi_controls(ln);
                            let spans = highlight(synthetic_path, &clean);
                            HighlightedCodeLine { text: clean, spans }
                        })
                        .collect();
                    blocks.push(MarkdownBlock::CodeFence {
                        lang,
                        synthetic_path,
                        lines,
                    });
                }
            }
            Event::Start(Tag::Paragraph) => {
                if item_text.is_none() && quote_text.is_none() && !in_table {
                    paragraph = Some((String::new(), Vec::new()));
                }
            }
            Event::End(TagEnd::Paragraph) => {
                if let Some((text, links)) = paragraph.take() {
                    let text = if paragraph_after_math {
                        text.trim_start().to_owned()
                    } else {
                        text
                    };
                    if !(paragraph_after_math && text.trim().is_empty() && links.is_empty()) {
                        blocks.push(MarkdownBlock::Paragraph {
                            text: strip_bidi_controls(&text),
                            links,
                        });
                    }
                }
                paragraph_after_math = false;
            }
            Event::Start(Tag::List(first)) => {
                list_stack.push(first.is_some());
            }
            Event::End(TagEnd::List(_)) => {
                let _ = list_stack.pop();
            }
            Event::Start(Tag::Item) => {
                item_text = Some(String::new());
            }
            Event::End(TagEnd::Item) => {
                if let Some(text) = item_text.take() {
                    let depth = u8::try_from(list_stack.len().saturating_sub(1)).unwrap_or(u8::MAX);
                    let ordered = list_stack.last().copied().unwrap_or(false);
                    blocks.push(MarkdownBlock::ListItem {
                        depth,
                        ordered,
                        text: strip_bidi_controls(text.trim()),
                    });
                }
            }
            Event::Start(Tag::BlockQuote(_)) => {
                quote_text = Some(String::new());
            }
            Event::End(TagEnd::BlockQuote(_)) => {
                if let Some(text) = quote_text.take() {
                    blocks.push(MarkdownBlock::BlockQuote {
                        text: strip_bidi_controls(text.trim()),
                    });
                }
            }
            Event::Start(Tag::Table(_)) => {
                in_table = true;
                table_headers.clear();
                table_rows.clear();
            }
            Event::End(TagEnd::Table) => {
                if in_table {
                    blocks.push(MarkdownBlock::Table {
                        headers: core::mem::take(&mut table_headers),
                        rows: core::mem::take(&mut table_rows),
                    });
                }
                in_table = false;
            }
            Event::Start(Tag::TableHead) => {
                in_table_head = true;
                current_row.clear();
            }
            Event::End(TagEnd::TableHead) => {
                table_headers = core::mem::take(&mut current_row);
                in_table_head = false;
            }
            Event::Start(Tag::TableRow) => {
                current_row.clear();
            }
            Event::End(TagEnd::TableRow) => {
                if !in_table_head {
                    table_rows.push(core::mem::take(&mut current_row));
                }
            }
            Event::Start(Tag::TableCell) => {
                current_cell = Some(String::new());
            }
            Event::End(TagEnd::TableCell) => {
                if let Some(cell) = current_cell.take() {
                    current_row.push(strip_bidi_controls(cell.trim()));
                }
            }
            Event::Start(Tag::Link { dest_url, .. }) => {
                if let Some((_, links)) = paragraph.as_mut()
                    && let Some(valid) =
                        validate_markdown_link(dest_url.as_ref(), worktree_root, egress_guard)
                {
                    links.push(valid);
                }
            }
            Event::InlineMath(tex) => {
                let raw = format!("${}$", tex.as_ref());
                push_text(
                    &raw,
                    &mut heading,
                    &mut paragraph,
                    &mut code,
                    &mut item_text,
                    &mut quote_text,
                    &mut current_cell,
                );
            }
            Event::DisplayMath(tex) => {
                // Display math splits the paragraph. Text before it stays a paragraph, and
                // text after it goes into a new paragraph, so no text is lost.
                if let Some((text, links)) = paragraph.take() {
                    let text = if paragraph_after_math {
                        text.trim_start().to_owned()
                    } else {
                        text
                    };
                    if !text.trim().is_empty() {
                        blocks.push(MarkdownBlock::Paragraph {
                            text: strip_bidi_controls(&text),
                            links,
                        });
                    }
                    paragraph = Some((String::new(), Vec::new()));
                    paragraph_after_math = true;
                }
                blocks.push(MarkdownBlock::MathBlock {
                    tex: strip_bidi_controls(tex.as_ref()),
                });
            }
            Event::Text(t) | Event::Code(t) => {
                push_text(
                    t.as_ref(),
                    &mut heading,
                    &mut paragraph,
                    &mut code,
                    &mut item_text,
                    &mut quote_text,
                    &mut current_cell,
                );
            }
            Event::SoftBreak | Event::HardBreak => {
                push_text(
                    "\n",
                    &mut heading,
                    &mut paragraph,
                    &mut code,
                    &mut item_text,
                    &mut quote_text,
                    &mut current_cell,
                );
            }
            _ => {}
        }
    }

    if let Some((lang, body)) = code.take() {
        let synthetic_path = fence_lang_to_synthetic_path(&lang);
        let lines = body
            .lines()
            .map(|ln| {
                let clean = strip_bidi_controls(ln);
                let spans = highlight(synthetic_path, &clean);
                HighlightedCodeLine { text: clean, spans }
            })
            .collect();
        blocks.push(MarkdownBlock::CodeFence {
            lang,
            synthetic_path,
            lines,
        });
    }
    if let Some((lvl, text)) = heading.take() {
        blocks.push(MarkdownBlock::Heading {
            level: lvl,
            text: strip_bidi_controls(&text),
        });
    }
    if let Some((text, links)) = paragraph.take() {
        blocks.push(MarkdownBlock::Paragraph {
            text: strip_bidi_controls(&text),
            links,
        });
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::AirgapDenyGuard;

    #[test]
    fn fence_lang_maps_expected_synthetic_paths() {
        for (lang, expected) in [
            ("rs", "snippet.rs"),
            ("rust", "snippet.rs"),
            ("sn", "snippet.sn"),
            ("toml", "snippet.toml"),
            ("yaml", "snippet.yaml"),
            ("yml", "snippet.yaml"),
            ("json", "snippet.json"),
            ("md", "snippet.md"),
            ("sh", "snippet.sh"),
            ("ts", "snippet.ts"),
            ("py", "snippet.py"),
            ("go", "snippet.go"),
            ("unknown", "snippet.txt"),
        ] {
            assert_eq!(fence_lang_to_synthetic_path(lang), expected);
        }
    }

    #[test]
    fn display_math_keeps_the_rest_of_its_paragraph() {
        let parse = |input: &str| {
            parse_markdown_blocks_with(input, "/tmp/repo", None, &mut |_: &str, _: &str| Vec::new())
        };
        let para = |text: &str, links: &[&str]| MarkdownBlock::Paragraph {
            text: text.to_owned(),
            links: links.iter().map(|l| (*l).to_owned()).collect(),
        };
        let math = |tex: &str| MarkdownBlock::MathBlock {
            tex: tex.to_owned(),
        };

        assert_eq!(
            parse("The value $$x$$ is positive.\n"),
            vec![
                para("The value ", &[]),
                math("x"),
                para("is positive.", &[])
            ]
        );
        assert_eq!(
            parse("a $$x$$ b $$y$$ c\n"),
            vec![
                para("a ", &[]),
                math("x"),
                para("b ", &[]),
                math("y"),
                para("c", &[])
            ]
        );
        assert_eq!(
            parse("See $$x$$ and [docs](https://example.com/a).\n"),
            vec![
                para("See ", &[]),
                math("x"),
                para("and docs.", &["https://example.com/a"])
            ]
        );
        assert_eq!(
            parse("See $$x$$ [](https://example.com/a)\n"),
            vec![
                para("See ", &[]),
                math("x"),
                para("", &["https://example.com/a"])
            ]
        );
        // Display math alone, or at the end of a paragraph, adds no empty paragraph.
        assert_eq!(parse("$$x$$\n"), vec![math("x")]);
        assert_eq!(
            parse("Energy: $$x$$\n"),
            vec![para("Energy: ", &[]), math("x")]
        );
    }

    #[test]
    fn link_validator_blocks_unsafe_schemes_traversal_and_airgap() {
        assert_eq!(
            validate_markdown_link("https://example.com/a", "/tmp/repo", None),
            Some("https://example.com/a".to_owned())
        );
        assert_eq!(
            validate_markdown_link("file:///tmp/repo/src/lib.rs", "/tmp/repo", None),
            Some("file:///tmp/repo/src/lib.rs".to_owned())
        );
        for bad in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "smb://evil/share",
            "srx-ref://workspace/foo",
            "file:///tmp/other/secret",
            "file:///tmp/repo/../secret",
            "file:///tmp/repo/%2e%2e/secret",
            "https://user:pass@example.com",
            "https://example.com/%00",
        ] {
            assert_eq!(
                validate_markdown_link(bad, "/tmp/repo", None),
                None,
                "expected {bad} to be blocked"
            );
        }
        let airgap = AirgapDenyGuard::airgap();
        assert_eq!(
            validate_markdown_link("https://example.com", "/tmp/repo", Some(&airgap)),
            None
        );
        assert_eq!(
            validate_markdown_link("file:///tmp/repo/a.rs", "/tmp/repo", Some(&airgap)),
            Some("file:///tmp/repo/a.rs".to_owned())
        );
    }

    #[test]
    fn markdown_doc_seals_at_64k_cap_and_invokes_highlighter() {
        let mut doc = IncrementalMarkdownDoc::new("/tmp/repo");
        let mut seen = 0usize;
        let mut hl = |path: &str, line: &str| {
            seen += 1;
            assert_eq!(path, "snippet.rs");
            vec![SyntaxSpan {
                range: 0..line.len().min(2),
                role: 2,
            }]
        };
        doc.push_delta_with_highlighter("```rust\nfn main() {}\n```\n", &mut hl);
        assert_eq!(seen, 1);
        assert!(matches!(
            doc.block_at(0),
            Some(MarkdownBlock::CodeFence { lines, .. }) if lines[0].spans.len() == 1
        ));

        let big = "a".repeat(MAX_MARKDOWN_TAIL_BYTES * 2 + 123);
        let deltas = doc.feed_chunk(&big);
        assert!(
            deltas
                .iter()
                .any(|d| matches!(d, MdBlockDelta::Sealed { .. }))
        );
        assert!(doc.tail_raw_len() <= MAX_MARKDOWN_TAIL_BYTES);
        assert!(doc.sealed_len() >= 2);
    }

    #[test]
    fn open_fence_stays_unsealed_across_tool_row() {
        let mut doc = IncrementalMarkdownDoc::new("/tmp/repo");
        doc.push_delta("Here:\n```rust\nlet x = 1;");
        let _ = doc.upsert_tool_start("t-1", "c-1", "read_file");
        assert!(doc.has_streaming_tail());
        doc.push_delta("\nlet y = 2;\n```\n");
        doc.seal_turn();
        let fences = (0..doc.block_count())
            .filter(|&i| matches!(doc.block_at(i), Some(MarkdownBlock::CodeFence { .. })))
            .count();
        assert_eq!(fences, 1);
    }
}
