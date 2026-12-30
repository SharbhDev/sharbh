//! Pure-Rust editor IDE ergonomics (`FF-146`): in-buffer find and replace, code folding,
//! bracket matching and colorization, grapheme-safe word wrap, sticky scroll, minimap,
//! snippets with tabstops, and suspicious Unicode or control-character detection.
//!
//! Zero external crates beyond existing `srx-editor` dependencies, `#![forbid(unsafe_code)]`,
//! and `wasm32`-safe.

use crate::buffer::{RopeBuffer, TextBuffer, TextEdit};
use crate::height::{FenwickHeightIndex, HeightIndex};
use regex::{Captures, Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use srx_proto::ByteOffset;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use thiserror::Error;
use unicode_segmentation::UnicodeSegmentation;

/// Upper cap on matches returned by [`find_in_buffer`].
pub const MAX_BUFFER_FIND_MATCHES: usize = 50_000;

/// Overlap width used when scanning regex queries across windows (`64 KiB`).
pub const REGEX_WINDOW_OVERLAP_BYTES: usize = 65_536;

/// Maximum expanded bytes allowed for regex Replace-All on Desktop (`16 MiB`).
pub const MAX_REPLACE_EXPANDED_DESKTOP_BYTES: usize = 16 * 1024 * 1024;

/// Maximum expanded bytes allowed for regex Replace-All on TUI and Web (`4 MiB`).
pub const MAX_REPLACE_EXPANDED_COMPACT_BYTES: usize = 4 * 1024 * 1024;

/// Errors emitted by linear-time regex compile, search, and replace helpers (`FF-175`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FindError {
    #[error("unsupported regex syntax (lookaround or backreference): {0}")]
    UnsupportedSyntax(String),
    #[error("invalid regex pattern: {0}")]
    InvalidRegex(String),
    #[error("regex replacement exceeds expansion cap ({limit} bytes)")]
    ExpansionLimitExceeded { limit: usize },
    #[error("find I/O error: {0}")]
    Io(String),
}

/// Number of cycling bracket colorization palette slots.
pub const BRACKET_PALETTE_DEPTH: usize = 6;

/// Upper byte limit scanned by bracket pair colorization.
pub const MAX_BRACKET_SCAN_BYTES: usize = 1024 * 1024;

/// Upper limit on enclosing sticky-scroll headers rendered simultaneously.
pub const MAX_STICKY_HEADERS: usize = 5;

/// Options controlling [`find_in_buffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferFindOptions {
    pub query: String,
    pub case_sensitive: bool,
    pub whole_word: bool,
    pub selection_only: Option<Range<ByteOffset>>,
    pub max_matches: usize,
}

impl Default for BufferFindOptions {
    fn default() -> Self {
        Self {
            query: String::new(),
            case_sensitive: false,
            whole_word: false,
            selection_only: None,
            max_matches: MAX_BUFFER_FIND_MATCHES,
        }
    }
}

/// Single in-buffer find match with UTF-8 byte span and `0`-based line/char column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferFindMatch {
    pub range: Range<ByteOffset>,
    pub line: u32,
    pub col_chars: u32,
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn has_word_boundaries(text: &str, start: usize, end: usize) -> bool {
    let left_ok = text[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !is_word_char(c));
    let right_ok = text[end..].chars().next().is_none_or(|c| !is_word_char(c));
    left_ok && right_ok
}

/// Finds non-overlapping occurrences of `opts.query` inside `buf`.
pub fn find_in_buffer(buf: &RopeBuffer, opts: &BufferFindOptions) -> Vec<BufferFindMatch> {
    if opts.query.is_empty() || opts.max_matches == 0 {
        return Vec::new();
    }
    let total_len = buf.len_bytes();
    let (search_start, search_end) = match &opts.selection_only {
        Some(range) => {
            let s = range.start.0.min(total_len.0);
            let e = range.end.0.min(total_len.0).max(s);
            (ByteOffset(s), ByteOffset(e))
        }
        None => (ByteOffset(0), total_len),
    };
    let Ok(haystack) = buf.slice_utf8(search_start..search_end) else {
        return Vec::new();
    };
    if haystack.is_empty() {
        return Vec::new();
    }

    let limit = opts.max_matches.min(MAX_BUFFER_FIND_MATCHES);
    let mut matches = Vec::new();

    if opts.case_sensitive {
        let q = opts.query.as_str();
        let mut cursor = 0usize;
        while cursor <= haystack.len() && matches.len() < limit {
            let Some(rel) = haystack[cursor..].find(q) else {
                break;
            };
            let start = cursor + rel;
            let end = start + q.len();
            if !opts.whole_word || has_word_boundaries(&haystack, start, end) {
                let abs_start = ByteOffset(search_start.0.saturating_add(start as u64));
                let abs_end = ByteOffset(search_start.0.saturating_add(end as u64));
                let (line, col_chars) = line_and_char_col(buf, abs_start);
                matches.push(BufferFindMatch {
                    range: abs_start..abs_end,
                    line,
                    col_chars,
                });
                cursor = end;
            } else {
                cursor = advance_one_char(&haystack, start);
            }
        }
    } else {
        // Build lowercase copy with char-boundary mapping back to original UTF-8 byte offsets.
        let needle: Vec<char> = opts.query.chars().flat_map(char::to_lowercase).collect();
        if needle.is_empty() {
            return Vec::new();
        }
        let mut lower_chars: Vec<char> = Vec::with_capacity(haystack.len());
        let mut start_bytes: Vec<usize> = Vec::with_capacity(haystack.len());
        let mut end_bytes: Vec<usize> = Vec::with_capacity(haystack.len());
        for (byte_idx, ch) in haystack.char_indices() {
            let ch_end = byte_idx + ch.len_utf8();
            for lc in ch.to_lowercase() {
                lower_chars.push(lc);
                start_bytes.push(byte_idx);
                end_bytes.push(ch_end);
            }
        }
        let n_len = needle.len();
        let mut i = 0usize;
        while i + n_len <= lower_chars.len() && matches.len() < limit {
            if lower_chars[i..i + n_len] == needle[..] {
                let orig_start = start_bytes[i];
                let orig_end = end_bytes[i + n_len - 1];
                if !opts.whole_word || has_word_boundaries(&haystack, orig_start, orig_end) {
                    let abs_start = ByteOffset(search_start.0.saturating_add(orig_start as u64));
                    let abs_end = ByteOffset(search_start.0.saturating_add(orig_end as u64));
                    let (line, col_chars) = line_and_char_col(buf, abs_start);
                    matches.push(BufferFindMatch {
                        range: abs_start..abs_end,
                        line,
                        col_chars,
                    });
                    i += n_len;
                    continue;
                }
            }
            i += 1;
        }
    }

    matches
}

fn advance_one_char(text: &str, idx: usize) -> usize {
    text[idx..]
        .chars()
        .next()
        .map_or(text.len().saturating_add(1), |c| {
            idx.saturating_add(c.len_utf8())
        })
}

fn line_and_char_col(buf: &RopeBuffer, abs_offset: ByteOffset) -> (u32, u32) {
    let Ok((line_u64, col_bytes)) = buf.byte_to_line_byte_col(abs_offset) else {
        return (0, 0);
    };
    let line_start = ByteOffset(abs_offset.0.saturating_sub(col_bytes.0));
    let col_chars = buf.slice_utf8(line_start..abs_offset).map_or(0u32, |s| {
        u32::try_from(s.chars().count()).unwrap_or(u32::MAX)
    });
    (u32::try_from(line_u64).unwrap_or(u32::MAX), col_chars)
}

/// Applies VS Code / RSCode-style case preservation to `replacement` based on `matched`.
pub fn preserve_case_replace(matched: &str, replacement: &str) -> String {
    let letters: Vec<char> = matched.chars().filter(|c| c.is_alphabetic()).collect();
    if letters.is_empty() {
        return replacement.to_owned();
    }
    if letters.iter().all(|c| c.is_uppercase()) {
        return replacement.to_uppercase();
    }
    if letters.iter().all(|c| c.is_lowercase()) {
        return replacement.to_lowercase();
    }
    let first_upper = letters[0].is_uppercase();
    let rest_lower = letters[1..].iter().all(|c| c.is_lowercase());
    if first_upper && rest_lower {
        let mut chars = replacement.chars();
        let mut out = String::with_capacity(replacement.len());
        if let Some(first) = chars.next() {
            for uc in first.to_uppercase() {
                out.push(uc);
            }
            for rest in chars {
                for lc in rest.to_lowercase() {
                    out.push(lc);
                }
            }
        }
        return out;
    }
    replacement.to_owned()
}

/// Converts non-overlapping [`BufferFindMatch`] entries into [`TextEdit`] items.
///
/// Pass the returned edits straight into `UndoTree::apply_and_record` for atomic Replace All.
pub fn build_replace_edits(
    buf: &RopeBuffer,
    matches: &[BufferFindMatch],
    replacement: &str,
    preserve_case: bool,
) -> Vec<TextEdit> {
    let mut edits = Vec::with_capacity(matches.len());
    for m in matches {
        let repl = if preserve_case {
            match buf.slice_utf8(m.range.clone()) {
                Ok(orig) => preserve_case_replace(&orig, replacement),
                Err(_) => replacement.to_owned(),
            }
        } else {
            replacement.to_owned()
        };
        edits.push(TextEdit {
            range: m.range.clone(),
            replacement: repl,
        });
    }
    edits
}

/// Classification for a collapsible fold range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FoldKind {
    Indent,
    Comment,
    Imports,
    Region,
    Provider,
}

/// `0`-based inclusive line range representing a foldable block (`start_line < end_line`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FoldRange {
    pub start_line: u32,
    pub end_line: u32,
    pub kind: FoldKind,
}

/// Computes nested indentation-based fold ranges skipping blank lines.
pub fn compute_indent_folds(buf: &RopeBuffer, tab_size: u32) -> Vec<FoldRange> {
    let tab_w = tab_size.max(1);
    let total = usize::try_from(buf.len_lines()).unwrap_or(0);
    let mut levels: Vec<(u32, u32)> = Vec::new(); // (line, indent)
    for line_idx in 0..total {
        let Some(text) = buf.line_utf8(line_idx as u64) else {
            continue;
        };
        let trimmed = text.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            continue;
        }
        let mut indent = 0u32;
        for ch in trimmed.chars() {
            match ch {
                ' ' => indent = indent.saturating_add(1),
                '\t' => {
                    let rem = indent % tab_w;
                    indent = indent.saturating_add(tab_w - rem);
                }
                _ => break,
            }
        }
        if let Ok(line_u32) = u32::try_from(line_idx) {
            levels.push((line_u32, indent));
        }
    }

    let mut folds = Vec::new();
    let mut stack: Vec<(u32, u32)> = Vec::new(); // (start_line, indent)
    for (idx, &(line, indent)) in levels.iter().enumerate() {
        while let Some(&(top_line, top_indent)) = stack.last() {
            if indent <= top_indent {
                stack.pop();
                let prev_non_empty = levels[idx.saturating_sub(1)].0;
                if prev_non_empty > top_line {
                    folds.push(FoldRange {
                        start_line: top_line,
                        end_line: prev_non_empty,
                        kind: FoldKind::Indent,
                    });
                }
            } else {
                break;
            }
        }
        stack.push((line, indent));
    }
    if let Some(&(last_non_empty, _)) = levels.last() {
        while let Some((top_line, _)) = stack.pop() {
            if last_non_empty > top_line {
                folds.push(FoldRange {
                    start_line: top_line,
                    end_line: last_non_empty,
                    kind: FoldKind::Indent,
                });
            }
        }
    }

    folds.sort_by_key(|f| (f.start_line, std::cmp::Reverse(f.end_line)));
    folds
}

/// Manages available fold ranges and collapsed state synced with [`FenwickHeightIndex`].
#[derive(Debug, Clone, Default)]
pub struct FoldState {
    ranges: BTreeMap<u32, FoldRange>,
    collapsed: BTreeSet<u32>,
}

impl FoldState {
    /// Creates an empty fold state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces available fold ranges with deduplicated valid ranges (`start_line < end_line`).
    ///
    /// Preserves collapsed markers for start lines that remain foldable.
    pub fn set_ranges(&mut self, incoming: impl IntoIterator<Item = FoldRange>) {
        self.ranges.clear();
        for r in incoming {
            if r.start_line < r.end_line {
                self.ranges
                    .entry(r.start_line)
                    .and_modify(|existing| {
                        // Prefer explicit non-indent provider ranges over heuristic indent folds.
                        let replace = (existing.kind == FoldKind::Indent
                            && r.kind != FoldKind::Indent)
                            || (existing.kind == r.kind && r.end_line > existing.end_line);
                        if replace {
                            *existing = r;
                        }
                    })
                    .or_insert(r);
            }
        }
        self.collapsed.retain(|line| self.ranges.contains_key(line));
    }

    /// Returns all known fold ranges ordered by `start_line`.
    pub fn ranges(&self) -> Vec<FoldRange> {
        self.ranges.values().copied().collect()
    }

    /// Collapses the block starting at `start_line` if present.
    pub fn collapse(&mut self, start_line: u32) -> bool {
        if self.ranges.contains_key(&start_line) {
            self.collapsed.insert(start_line)
        } else {
            false
        }
    }

    /// Expands the block starting at `start_line`.
    pub fn expand(&mut self, start_line: u32) -> bool {
        self.collapsed.remove(&start_line)
    }

    /// Toggles the fold state of `start_line` and returns `true` if now collapsed.
    pub fn toggle(&mut self, start_line: u32) -> bool {
        if !self.ranges.contains_key(&start_line) {
            return false;
        }
        if self.collapsed.remove(&start_line) {
            false
        } else {
            self.collapsed.insert(start_line);
            true
        }
    }

    /// Collapses all known fold ranges.
    pub fn collapse_all(&mut self) {
        self.collapsed = self.ranges.keys().copied().collect();
    }

    /// Expands all fold ranges.
    pub fn expand_all(&mut self) {
        self.collapsed.clear();
    }

    /// Returns `true` when `line` lies strictly inside any collapsed fold range.
    pub fn is_line_hidden(&self, line: u32) -> bool {
        for &start in &self.collapsed {
            if let Some(range) = self.ranges.get(&start)
                && line > range.start_line
                && line <= range.end_line
            {
                return true;
            }
        }
        false
    }

    /// Counts visible lines in `0..total_lines`.
    pub fn visible_line_count(&self, total_lines: u32) -> u32 {
        (0..total_lines)
            .filter(|&line| !self.is_line_hidden(line))
            .count() as u32
    }

    /// Syncs line heights inside `index` (`0 px` for hidden lines, `line_height_px` otherwise).
    pub fn sync_height_index(
        &self,
        index: &mut FenwickHeightIndex,
        total_lines: u32,
        line_height_px: u32,
    ) {
        for line in 0..total_lines {
            let h = if self.is_line_hidden(line) {
                0
            } else {
                line_height_px
            };
            index.set_block_height(u64::from(line), h);
        }
    }
}

/// Delimiter family for bracket matching and colorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BracketKind {
    Paren,
    Square,
    Curly,
}

/// Colorized bracket token with cycling nesting depth (`0..6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BracketSpan {
    pub offset: ByteOffset,
    pub kind: BracketKind,
    pub is_open: bool,
    pub depth: u8,
    pub unmatched: bool,
}

/// Matching open/close bracket pair offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BracketPairMatch {
    pub open: ByteOffset,
    pub close: ByteOffset,
    pub kind: BracketKind,
    pub depth: u8,
}

fn classify_bracket(b: u8) -> Option<(BracketKind, bool)> {
    match b {
        b'(' => Some((BracketKind::Paren, true)),
        b')' => Some((BracketKind::Paren, false)),
        b'[' => Some((BracketKind::Square, true)),
        b']' => Some((BracketKind::Square, false)),
        b'{' => Some((BracketKind::Curly, true)),
        b'}' => Some((BracketKind::Curly, false)),
        _ => None,
    }
}

fn scan_brackets_with_pairs(text: &str) -> (Vec<BracketSpan>, Vec<BracketPairMatch>) {
    let bytes = text.as_bytes();
    let scan_len = bytes.len().min(MAX_BRACKET_SCAN_BYTES);
    let mut spans = Vec::new();
    let mut pairs = Vec::new();
    let mut stack: Vec<(usize, BracketKind, u8)> = Vec::new();

    let mut i = 0usize;
    let mut in_string: Option<u8> = None;
    let mut escaped = false;
    let mut in_line_comment = false;

    while i < scan_len {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if let Some(quote) = in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                in_string = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < scan_len && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_string = Some(b);
            i += 1;
            continue;
        }
        if let Some((kind, is_open)) = classify_bracket(b) {
            if is_open {
                let depth = (stack.len() % BRACKET_PALETTE_DEPTH) as u8;
                let span_idx = spans.len();
                spans.push(BracketSpan {
                    offset: ByteOffset(i as u64),
                    kind,
                    is_open: true,
                    depth,
                    unmatched: true,
                });
                stack.push((span_idx, kind, depth));
            } else if let Some(&(open_span_idx, open_kind, open_depth)) = stack.last()
                && open_kind == kind
            {
                stack.pop();
                spans[open_span_idx].unmatched = false;
                let open_offset = spans[open_span_idx].offset;
                let close_offset = ByteOffset(i as u64);
                spans.push(BracketSpan {
                    offset: close_offset,
                    kind,
                    is_open: false,
                    depth: open_depth,
                    unmatched: false,
                });
                pairs.push(BracketPairMatch {
                    open: open_offset,
                    close: close_offset,
                    kind,
                    depth: open_depth,
                });
            } else {
                spans.push(BracketSpan {
                    offset: ByteOffset(i as u64),
                    kind,
                    is_open: false,
                    depth: 0,
                    unmatched: true,
                });
            }
        }
        i += 1;
    }

    (spans, pairs)
}

/// Computes bracket pair colorization skipping string literals and `//` line comments.
pub fn compute_bracket_colorization(text: &str) -> Vec<BracketSpan> {
    scan_brackets_with_pairs(text).0
}

/// Finds the matching bracket pair touching or immediately preceding `cursor_byte`.
pub fn match_bracket_at(text: &str, cursor_byte: ByteOffset) -> Option<BracketPairMatch> {
    let (_, pairs) = scan_brackets_with_pairs(text);
    // Prefer exact bracket at cursor, then immediately before cursor.
    if let Some(found) = pairs
        .iter()
        .find(|p| p.open == cursor_byte || p.close == cursor_byte)
    {
        return Some(*found);
    }
    let prev = cursor_byte.0.checked_sub(1).map(ByteOffset)?;
    pairs
        .iter()
        .find(|p| p.open == prev || p.close == prev)
        .copied()
}

/// Editor word-wrap mode (`FF-146`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum WrapMode {
    #[default]
    Off,
    ViewportColumns(u32),
    BoundedColumns(u32),
}

/// Single grapheme-safe visual wrapped line segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisualLineSegment {
    pub logical_line: u32,
    pub wrap_index: u32,
    pub byte_start: ByteOffset,
    pub byte_end: ByteOffset,
    pub display_cols: u32,
}

/// Splits one logical line into grapheme-safe visual segments fitting `max_cols`.
///
/// Prefers breaking after whitespace when available within the current segment.
/// Always makes forward progress even when `max_cols == 1`.
pub fn compute_wrapped_lines(
    line_text: &str,
    logical_line: u32,
    line_start_byte: ByteOffset,
    max_cols: u32,
) -> Vec<VisualLineSegment> {
    let limit = max_cols.max(1);
    let trimmed = line_text.strip_suffix('\n').unwrap_or(line_text);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return vec![VisualLineSegment {
            logical_line,
            wrap_index: 0,
            byte_start: line_start_byte,
            byte_end: line_start_byte,
            display_cols: 0,
        }];
    }

    let graphemes: Vec<(usize, &str)> = trimmed.grapheme_indices(true).collect();
    let mut segments = Vec::new();
    let mut seg_start_idx = 0usize;
    let mut seg_cols = 0u32;
    let mut last_ws_after: Option<(usize, u32)> = None; // (grapheme_idx_after_ws, cols_at_ws_end)
    let mut wrap_index = 0u32;
    let mut i = 0usize;

    while i < graphemes.len() {
        let (_, g) = graphemes[i];
        let g_is_ws = g.chars().all(char::is_whitespace);
        if seg_cols >= limit {
            let (end_idx, end_cols) = if let Some((ws_idx, ws_cols)) = last_ws_after
                && ws_idx > seg_start_idx
                && ws_idx <= i
            {
                (ws_idx, ws_cols)
            } else {
                (i.max(seg_start_idx + 1), seg_cols)
            };
            let b_start = graphemes[seg_start_idx].0;
            let b_end = if end_idx < graphemes.len() {
                graphemes[end_idx].0
            } else {
                trimmed.len()
            };
            segments.push(VisualLineSegment {
                logical_line,
                wrap_index,
                byte_start: ByteOffset(line_start_byte.0.saturating_add(b_start as u64)),
                byte_end: ByteOffset(line_start_byte.0.saturating_add(b_end as u64)),
                display_cols: end_cols,
            });
            wrap_index = wrap_index.saturating_add(1);
            seg_start_idx = end_idx;
            seg_cols = 0;
            last_ws_after = None;
            i = end_idx;
            continue;
        }
        seg_cols = seg_cols.saturating_add(1);
        if g_is_ws {
            last_ws_after = Some((i + 1, seg_cols));
        }
        i += 1;
    }

    if seg_start_idx < graphemes.len() {
        let b_start = graphemes[seg_start_idx].0;
        segments.push(VisualLineSegment {
            logical_line,
            wrap_index,
            byte_start: ByteOffset(line_start_byte.0.saturating_add(b_start as u64)),
            byte_end: ByteOffset(line_start_byte.0.saturating_add(trimmed.len() as u64)),
            display_cols: seg_cols,
        });
    }

    segments
}

/// Enclosing scope header pinned during sticky scroll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickyHeader {
    pub line: u32,
    pub end_line: u32,
    pub depth: u16,
    pub preview: String,
}

/// Returns enclosing scopes covering `top_visible_line`, ordered outer-to-inner.
pub fn compute_sticky_headers(
    buf: &RopeBuffer,
    folds: &[FoldRange],
    top_visible_line: u32,
    max_headers: usize,
) -> Vec<StickyHeader> {
    let cap = max_headers.min(MAX_STICKY_HEADERS);
    if cap == 0 {
        return Vec::new();
    }
    let mut enclosing: Vec<FoldRange> = folds
        .iter()
        .copied()
        .filter(|f| f.start_line < top_visible_line && f.end_line >= top_visible_line)
        .collect();
    enclosing.sort_by_key(|f| (f.start_line, std::cmp::Reverse(f.end_line)));
    if enclosing.len() > cap {
        // Retain innermost `cap` headers while keeping outer-to-inner order.
        let start = enclosing.len() - cap;
        enclosing.drain(0..start);
    }
    enclosing
        .into_iter()
        .enumerate()
        .map(|(depth, f)| {
            let preview = buf
                .line_utf8(u64::from(f.start_line))
                .map(|l| l.trim_end_matches(['\r', '\n']).to_owned())
                .unwrap_or_default();
            StickyHeader {
                line: f.start_line,
                end_line: f.end_line,
                depth: u16::try_from(depth).unwrap_or(u16::MAX),
                preview,
            }
        })
        .collect()
}

/// Compact row summary rendered in the editor minimap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinimapRow {
    pub line: u32,
    pub indent_cols: u16,
    pub content_cols: u16,
    pub dominant_scope: u16,
}

/// Extracts a bounded minimap slice starting at `start_line`.
pub fn compute_minimap_slice(buf: &RopeBuffer, start_line: u32, max_lines: u32) -> Vec<MinimapRow> {
    let total = u32::try_from(buf.len_lines()).unwrap_or(u32::MAX);
    if start_line >= total || max_lines == 0 {
        return Vec::new();
    }
    let end = start_line.saturating_add(max_lines).min(total);
    let mut rows = Vec::with_capacity((end - start_line) as usize);
    for line in start_line..end {
        let Some(text) = buf.line_utf8(u64::from(line)) else {
            break;
        };
        let trimmed = text.trim_end_matches(['\r', '\n']);
        let mut indent = 0u16;
        let mut saw_content = false;
        let mut content = 0u16;
        let mut first_non_ws = None;
        for ch in trimmed.chars() {
            if !saw_content {
                match ch {
                    ' ' => indent = indent.saturating_add(1),
                    '\t' => indent = indent.saturating_add(4),
                    _ => {
                        saw_content = true;
                        first_non_ws = Some(ch);
                        content = content.saturating_add(1);
                    }
                }
            } else {
                content = content.saturating_add(1);
            }
        }
        let dominant_scope = match first_non_ws {
            Some('/') | Some('#') => 1,
            Some('"') | Some('\'') => 2,
            Some(_) => 3,
            None => 0,
        };
        rows.push(MinimapRow {
            line,
            indent_cols: indent,
            content_cols: content,
            dominant_scope,
        });
    }
    rows
}

/// Variable substitutions supplied when expanding a snippet template.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnippetContext {
    pub filename: Option<String>,
    pub clipboard: Option<String>,
    pub selected_text: Option<String>,
}

/// Tabstop entry referencing one or more mirrored byte ranges in the expanded text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnippetTabstop {
    pub index: u32,
    pub ranges: Vec<Range<ByteOffset>>,
    pub placeholder: String,
}

/// Output produced by [`expand_snippet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedSnippet {
    pub text: String,
    pub tabstops: Vec<SnippetTabstop>,
    pub final_offset: ByteOffset,
}

/// Expands `$0`, `$1`, `${1:default}`, mirrored indices, `$TM_FILENAME`, `$CLIPBOARD`,
/// `$TM_SELECTED_TEXT`, and `\$` escapes.
pub fn expand_snippet(
    template: &str,
    base_offset: ByteOffset,
    ctx: &SnippetContext,
) -> ExpandedSnippet {
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len());
    let mut stops: BTreeMap<u32, (Vec<Range<ByteOffset>>, String)> = BTreeMap::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next == b'$' || next == b'\\' || next == b'}' {
                out.push(next as char);
                i += 2;
                continue;
            }
        }
        if b == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(close_rel) = template[i + 2..].find('}') {
                    let inner = &template[i + 2..i + 2 + close_rel];
                    if let Some((idx_str, placeholder)) = inner.split_once(':')
                        && let Ok(idx) = idx_str.parse::<u32>()
                    {
                        let start = ByteOffset(base_offset.0.saturating_add(out.len() as u64));
                        out.push_str(placeholder);
                        let end = ByteOffset(base_offset.0.saturating_add(out.len() as u64));
                        let entry = stops
                            .entry(idx)
                            .or_insert_with(|| (Vec::new(), placeholder.to_owned()));
                        entry.0.push(start..end);
                        if entry.1.is_empty() {
                            entry.1 = placeholder.to_owned();
                        }
                        i += 2 + close_rel + 1;
                        continue;
                    } else if let Ok(idx) = inner.parse::<u32>() {
                        let pos = ByteOffset(base_offset.0.saturating_add(out.len() as u64));
                        stops
                            .entry(idx)
                            .or_insert_with(|| (Vec::new(), String::new()))
                            .0
                            .push(pos..pos);
                        i += 2 + close_rel + 1;
                        continue;
                    } else if let Some(val) = resolve_snippet_var(inner, ctx) {
                        out.push_str(val);
                        i += 2 + close_rel + 1;
                        continue;
                    }
                }
            } else if i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                let mut end = i + 1;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if let Ok(idx) = template[i + 1..end].parse::<u32>() {
                    let pos = ByteOffset(base_offset.0.saturating_add(out.len() as u64));
                    stops
                        .entry(idx)
                        .or_insert_with(|| (Vec::new(), String::new()))
                        .0
                        .push(pos..pos);
                    i = end;
                    continue;
                }
            } else if i + 1 < bytes.len()
                && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
            {
                let mut end = i + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let name = &template[i + 1..end];
                if let Some(val) = resolve_snippet_var(name, ctx) {
                    out.push_str(val);
                    i = end;
                    continue;
                }
            }
        }
        let ch = template[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    let final_offset = stops
        .remove(&0)
        .and_then(|(ranges, _)| ranges.first().map(|r| r.end))
        .unwrap_or_else(|| ByteOffset(base_offset.0.saturating_add(out.len() as u64)));

    let tabstops = stops
        .into_iter()
        .map(|(index, (ranges, placeholder))| SnippetTabstop {
            index,
            ranges,
            placeholder,
        })
        .collect();

    ExpandedSnippet {
        text: out,
        tabstops,
        final_offset,
    }
}

fn resolve_snippet_var<'a>(name: &str, ctx: &'a SnippetContext) -> Option<&'a str> {
    match name {
        "TM_FILENAME" => Some(ctx.filename.as_deref().unwrap_or("")),
        "CLIPBOARD" => Some(ctx.clipboard.as_deref().unwrap_or("")),
        "TM_SELECTED_TEXT" => Some(ctx.selected_text.as_deref().unwrap_or("")),
        _ => None,
    }
}

/// Interactive tabstop navigation state for an expanded snippet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnippetSession {
    tabstops: Vec<SnippetTabstop>,
    cursor: usize,
    finished: bool,
    pub final_offset: ByteOffset,
}

impl SnippetSession {
    /// Starts a session from an [`ExpandedSnippet`].
    pub fn from_expanded(expanded: ExpandedSnippet) -> Self {
        let finished = expanded.tabstops.is_empty();
        Self {
            tabstops: expanded.tabstops,
            cursor: 0,
            finished,
            final_offset: expanded.final_offset,
        }
    }

    /// Returns the currently active tabstop, or `None` when finished.
    pub fn current_tabstop(&self) -> Option<&SnippetTabstop> {
        if self.finished {
            None
        } else {
            self.tabstops.get(self.cursor)
        }
    }

    /// Advances to the next tabstop, finishing the session after the last stop.
    pub fn next_tabstop(&mut self) -> Option<&SnippetTabstop> {
        if self.finished {
            return None;
        }
        if self.cursor + 1 < self.tabstops.len() {
            self.cursor += 1;
            self.tabstops.get(self.cursor)
        } else {
            self.finished = true;
            None
        }
    }

    /// Moves back to the previous tabstop if available.
    pub fn prev_tabstop(&mut self) -> Option<&SnippetTabstop> {
        if self.tabstops.is_empty() {
            return None;
        }
        if self.finished {
            self.finished = false;
            self.cursor = self.tabstops.len() - 1;
            return self.tabstops.get(self.cursor);
        }
        if self.cursor > 0 {
            self.cursor -= 1;
        }
        self.tabstops.get(self.cursor)
    }

    /// Returns `true` when tabstop navigation has completed.
    pub const fn is_finished(&self) -> bool {
        self.finished
    }
}

/// Classification of suspicious or invisible Unicode/control characters (`FF-146`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SuspiciousCharKind {
    BidiOverride,
    ZeroWidthInvisible,
    ControlChar,
    UnusualLineTerminator,
}

/// Single flagged suspicious character location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuspiciousCharSpan {
    pub offset: ByteOffset,
    pub len: u8,
    pub ch: char,
    pub kind: SuspiciousCharKind,
}

/// Scans `text` for BiDi overrides, zero-width invisibles, unusual line terminators,
/// and non-standard control characters.
pub fn scan_suspicious_chars(text: &str, max_spans: usize) -> Vec<SuspiciousCharSpan> {
    if max_spans == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (byte_idx, ch) in text.char_indices() {
        let kind = match ch {
            '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => {
                Some(SuspiciousCharKind::BidiOverride)
            }
            '\u{200B}'..='\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{E0000}'..='\u{E007F}' => {
                Some(SuspiciousCharKind::ZeroWidthInvisible)
            }
            '\u{FEFF}' if byte_idx > 0 => Some(SuspiciousCharKind::ZeroWidthInvisible),
            '\u{2028}' | '\u{2029}' => Some(SuspiciousCharKind::UnusualLineTerminator),
            c if c.is_control() && c != '\t' && c != '\n' && c != '\r' => {
                Some(SuspiciousCharKind::ControlChar)
            }
            _ => None,
        };
        if let Some(kind) = kind {
            out.push(SuspiciousCharSpan {
                offset: ByteOffset(byte_idx as u64),
                len: ch.len_utf8() as u8,
                ch,
                kind,
            });
            if out.len() >= max_spans {
                break;
            }
        }
    }
    out
}

/// Detects unescaped lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`) and backreferences (`\1`..`\9`)
/// outside character classes `[...]`.
pub fn detect_unsupported_regex_syntax(pattern: &str) -> Option<&'static str> {
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if !in_class && i + 1 < bytes.len() && (b'1'..=b'9').contains(&bytes[i + 1]) {
                return Some("backreference \\1..=\\9");
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'[' && !in_class {
            in_class = true;
            i += 1;
            continue;
        }
        if b == b']' && in_class {
            in_class = false;
            i += 1;
            continue;
        }
        if !in_class && b == b'(' && i + 2 < bytes.len() && bytes[i + 1] == b'?' {
            if bytes[i + 2] == b'=' || bytes[i + 2] == b'!' {
                return Some("lookahead assertion");
            }
            if bytes[i + 2] == b'<'
                && i + 3 < bytes.len()
                && (bytes[i + 3] == b'=' || bytes[i + 3] == b'!')
            {
                return Some("lookbehind assertion");
            }
        }
        i += 1;
    }
    None
}

/// Compiles a linear-time Unicode regex after rejecting lookarounds and backreferences.
pub fn compile_safe_regex(pattern: &str, case_sensitive: bool) -> Result<Regex, FindError> {
    if let Some(reason) = detect_unsupported_regex_syntax(pattern) {
        return Err(FindError::UnsupportedSyntax(reason.to_owned()));
    }
    RegexBuilder::new(pattern)
        .case_insensitive(!case_sensitive)
        .unicode(true)
        .build()
        .map_err(|e| FindError::InvalidRegex(e.to_string()))
}

/// Expands replacement syntax supporting `$$`, `$0`/`${0}`, `$1`/`${1}`, and `\U`/`\L`/`\u`/`\l`/`\E`.
pub fn expand_regex_replacement(caps: &Captures<'_>, template: &str) -> String {
    expand_regex_replacement_bounded(caps, template, usize::MAX).unwrap_or_default()
}

fn expand_regex_replacement_bounded(
    caps: &Captures<'_>,
    template: &str,
    max_bytes: usize,
) -> Result<String, FindError> {
    #[derive(Clone, Copy)]
    enum CaseMode {
        None,
        UpperAll,
        LowerAll,
        UpperNext,
        LowerNext,
    }

    let mut out = String::with_capacity(template.len().min(max_bytes));
    let mut mode = CaseMode::None;
    let push_char_bounded = |out: &mut String, ch: char| -> Result<(), FindError> {
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            return Err(FindError::ExpansionLimitExceeded { limit: max_bytes });
        }
        out.push(ch);
        Ok(())
    };
    let push_with_mode =
        |out: &mut String, text: &str, mode: &mut CaseMode| -> Result<(), FindError> {
            for ch in text.chars() {
                match *mode {
                    CaseMode::None => push_char_bounded(out, ch)?,
                    CaseMode::UpperAll => {
                        for uc in ch.to_uppercase() {
                            push_char_bounded(out, uc)?;
                        }
                    }
                    CaseMode::LowerAll => {
                        for lc in ch.to_lowercase() {
                            push_char_bounded(out, lc)?;
                        }
                    }
                    CaseMode::UpperNext => {
                        for uc in ch.to_uppercase() {
                            push_char_bounded(out, uc)?;
                        }
                        *mode = CaseMode::None;
                    }
                    CaseMode::LowerNext => {
                        for lc in ch.to_lowercase() {
                            push_char_bounded(out, lc)?;
                        }
                        *mode = CaseMode::None;
                    }
                }
            }
            Ok(())
        };

    let mut chars = template.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.peek().copied() {
                Some('U') => {
                    chars.next();
                    mode = CaseMode::UpperAll;
                }
                Some('L') => {
                    chars.next();
                    mode = CaseMode::LowerAll;
                }
                Some('u') => {
                    chars.next();
                    mode = CaseMode::UpperNext;
                }
                Some('l') => {
                    chars.next();
                    mode = CaseMode::LowerNext;
                }
                Some('E') => {
                    chars.next();
                    mode = CaseMode::None;
                }
                Some('n') => {
                    chars.next();
                    push_with_mode(&mut out, "\n", &mut mode)?;
                }
                Some('t') => {
                    chars.next();
                    push_with_mode(&mut out, "\t", &mut mode)?;
                }
                Some('\\') => {
                    chars.next();
                    push_with_mode(&mut out, "\\", &mut mode)?;
                }
                _ => push_with_mode(&mut out, "\\", &mut mode)?,
            }
            continue;
        }
        if ch == '$' {
            if chars.peek() == Some(&'$') {
                chars.next();
                push_with_mode(&mut out, "$", &mut mode)?;
                continue;
            }
            if chars.peek() == Some(&'{') {
                chars.next();
                let mut key = String::new();
                while let Some(&c) = chars.peek() {
                    chars.next();
                    if c == '}' {
                        break;
                    }
                    key.push(c);
                }
                let captured = if let Ok(idx) = key.parse::<usize>() {
                    caps.get(idx).map(|m| m.as_str()).unwrap_or("")
                } else {
                    caps.name(&key).map(|m| m.as_str()).unwrap_or("")
                };
                push_with_mode(&mut out, captured, &mut mode)?;
                continue;
            }
            let mut digits = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_digit() {
                    digits.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            if !digits.is_empty() {
                let captured = digits
                    .parse::<usize>()
                    .ok()
                    .and_then(|idx| caps.get(idx))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                push_with_mode(&mut out, captured, &mut mode)?;
                continue;
            }
        }
        let mut buf = [0u8; 4];
        push_with_mode(&mut out, ch.encode_utf8(&mut buf), &mut mode)?;
    }
    Ok(out)
}

/// Finds non-overlapping regex matches inside `buf` with `128 KiB` windows that advance by
/// `64 KiB`.
///
/// Each window keeps one char of left context, so `\b` and multi-line `^` see the real previous
/// char. A non-final window keeps only matches that start in its first `64 KiB` and that end
/// before the window end. A match that touches the window end restarts the next window at the
/// match start. A restarted window never restarts again, so the scan reads at most about
/// `2 * len / 64 KiB` windows. Results agree with a full-buffer `find_iter` when no match is longer
/// than about [`REGEX_WINDOW_OVERLAP_BYTES`] (char-boundary rounding can take up to `3` bytes off).
/// A longer match can differ from the full-buffer result: it can come back shorter or clipped at
/// a window end. An end assertion such as `$` or `\z` can also match at a window end, so the
/// result can hold a range that a full-buffer `find_iter` never returns.
pub fn find_regex_in_buffer(
    buf: &RopeBuffer,
    pattern: &str,
    case_sensitive: bool,
    max_matches: usize,
) -> Result<Vec<BufferFindMatch>, FindError> {
    if pattern.is_empty() || max_matches == 0 {
        return Ok(Vec::new());
    }
    let re = compile_safe_regex(pattern, case_sensitive)?;
    let total = buf.len_bytes().0;
    let limit = max_matches.min(MAX_BUFFER_FIND_MATCHES);
    let chunk_size = (REGEX_WINDOW_OVERLAP_BYTES * 2) as u64;
    let step = REGEX_WINDOW_OVERLAP_BYTES as u64;

    let mut out = Vec::new();
    let mut last_end: Option<u64> = None;
    let mut pos = 0u64;
    // A window that a restart opens never restarts again, so the window count stays bounded.
    let mut restarted = false;

    while pos < total && out.len() < limit {
        let ctx = buf.floor_char_boundary(pos.saturating_sub(1));
        let end = buf.ceil_char_boundary(pos.saturating_add(chunk_size).min(total));
        let mid = buf.ceil_char_boundary(pos.saturating_add(step).min(total));
        let final_window = end >= total;
        let text = buf
            .slice_utf8(ByteOffset(ctx)..ByteOffset(end))
            .map_err(|e| FindError::Io(e.to_string()))?;
        // `ctx` sits at most one char (4 bytes) before `pos`.
        let mut at = (pos - ctx) as usize;
        let mut next = mid;
        let mut restart = false;
        while let Some(m) = re.find_at(&text, at) {
            let abs_start = ctx.saturating_add(m.start() as u64);
            let abs_end = ctx.saturating_add(m.end() as u64);
            if m.is_empty() && last_end == Some(abs_end) {
                // Same rule as `find_iter`: no empty match directly after the previous match.
                match text.get(m.end()..).and_then(|rest| rest.chars().next()) {
                    Some(ch) => {
                        at = m.end() + ch.len_utf8();
                        continue;
                    }
                    None => break,
                }
            }
            if !final_window {
                if abs_start >= mid {
                    break;
                }
                if abs_end >= end && abs_start > pos && !restarted {
                    next = abs_start;
                    restart = true;
                    break;
                }
            }
            let (line, col_chars) = line_and_char_col(buf, ByteOffset(abs_start));
            out.push(BufferFindMatch {
                range: ByteOffset(abs_start)..ByteOffset(abs_end),
                line,
                col_chars,
            });
            last_end = Some(abs_end);
            if out.len() >= limit {
                break;
            }
            at = m.end();
        }
        if final_window {
            break;
        }
        restarted = restart;
        pos = next.max(last_end.unwrap_or(0));
    }
    Ok(out)
}

/// Builds regex Replace-All edits enforcing `max_expanded_bytes`.
pub fn build_regex_replace_edits(
    buf: &RopeBuffer,
    pattern: &str,
    replacement: &str,
    case_sensitive: bool,
    max_expanded_bytes: usize,
) -> Result<Vec<TextEdit>, FindError> {
    let re = compile_safe_regex(pattern, case_sensitive)?;
    let full = buf
        .slice_utf8(ByteOffset(0)..buf.len_bytes())
        .map_err(|e| FindError::Io(e.to_string()))?;
    let mut total_expanded = 0usize;
    let mut edits = Vec::new();
    for caps in re.captures_iter(&full) {
        let Some(m) = caps.get(0) else {
            continue;
        };
        let remaining = max_expanded_bytes.saturating_sub(total_expanded);
        let repl =
            expand_regex_replacement_bounded(&caps, replacement, remaining).map_err(|_| {
                FindError::ExpansionLimitExceeded {
                    limit: max_expanded_bytes,
                }
            })?;
        total_expanded = total_expanded.saturating_add(repl.len());
        edits.push(TextEdit {
            range: ByteOffset(m.start() as u64)..ByteOffset(m.end() as u64),
            replacement: repl,
        });
    }
    Ok(edits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_window_aligns_utf8_and_caps_expansion_and_flags_invisibles() {
        let chunk = REGEX_WINDOW_OVERLAP_BYTES * 2;
        let mut text = "a".repeat(chunk - 1);
        text.push('é');
        text.push_str("needle");
        let buf = RopeBuffer::from_str(&text);
        let hits = match find_regex_in_buffer(&buf, "needle", true, 10) {
            Ok(h) => h,
            Err(err) => panic!("find failed: {err}"),
        };
        assert_eq!(hits.len(), 1);

        let small = RopeBuffer::from_str("abcdefghij");
        let err = build_regex_replace_edits(&small, ".+", "$0$0$0$0$0", true, 24);
        assert!(matches!(
            err,
            Err(FindError::ExpansionLimitExceeded { limit: 24 })
        ));

        let sample = "\u{061C}\u{2061}\u{2064}\u{E0001}";
        let spans = scan_suspicious_chars(sample, 16);
        assert_eq!(spans.len(), 4);
        assert_eq!(spans[0].kind, SuspiciousCharKind::BidiOverride);
        assert_eq!(spans[1].kind, SuspiciousCharKind::ZeroWidthInvisible);
        assert_eq!(spans[2].kind, SuspiciousCharKind::ZeroWidthInvisible);
        assert_eq!(spans[3].kind, SuspiciousCharKind::ZeroWidthInvisible);
    }
}
