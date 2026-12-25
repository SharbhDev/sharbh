// Portions adapted from RSCode (https://github.com/rokartur/rscode, Apache-2.0): TokenStore and incremental tokenization algorithms.
// See NOTICE for upstream attribution.
//! Provides `TokenStore` with `min_quality` merges, incremental edit shifts, and `MirrorText`.
//! Includes resumable `TokenizeCursor`, bounded fallback syntax highlight (`INV-SURF-15`),
//! and a native `tree-sitter` bridge (no `wasmtime`, no `onig`, `wasm32`-safe).

use crate::buffer::{BufferError, TextBuffer, TextEdit};
use srx_proto::{BufferRev, ByteOffset};
use std::ops::Range;
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

/// Default maximum line length in bytes for fallback DFA syntax highlight (`INV-SURF-15`).
pub const DEFAULT_SYNTECT_MAX_LINE_BYTES: usize = 4_096;

/// Default time slice for incremental tokenization (`1 ms`, RSCode `TokenStore` pattern).
pub const DEFAULT_TOKENIZE_BUDGET: Duration = Duration::from_micros(1_000);

/// Maps a syntax scope name to a deterministic `u16` scope identifier.
///
/// Supports exact names and dotted prefixes such as `"keyword.control"`.
pub fn scope_id_for_name(scope: &str) -> u16 {
    let root = scope.split('.').next().unwrap_or(scope);
    match root {
        "comment" | "line_comment" | "block_comment" => 1,
        "keyword" | "storage" | "fn" | "let" | "pub" | "return" => 2,
        "string" | "string_literal" | "char_literal" => 3,
        "number" | "integer" | "float" | "integer_literal" | "float_literal" => 4,
        "type" | "type_identifier" | "primitive_type" => 5,
        "function" | "method" | "function_item" | "call_expression" => 6,
        "variable" | "identifier" | "parameter" => 7,
        "operator" => 8,
        "punctuation" => 9,
        "constant" | "boolean" | "boolean_literal" => 10,
        "attribute" | "attribute_item" => 11,
        "macro" | "macro_invocation" => 12,
        _ => 0,
    }
}

/// Optional trait for Apache-2.0 fallback highlighters (`specs/surfaces.md` Section 2.1).
pub trait SyntaxFallback: Send + Sync {
    fn supports_extension(&self, ext: &str) -> bool;
    fn highlight_line(
        &self,
        line_idx: u64,
        text: &str,
        max_line_bytes: usize,
    ) -> Vec<(Range<ByteOffset>, String)>;
}

/// Bounded fallback highlighter that skips minified lines above `max_line_bytes` (`INV-SURF-15`).
#[derive(Debug, Clone)]
pub struct BoundedFallbackHighlighter {
    pub max_line_bytes: usize,
}

impl Default for BoundedFallbackHighlighter {
    fn default() -> Self {
        Self {
            max_line_bytes: DEFAULT_SYNTECT_MAX_LINE_BYTES,
        }
    }
}

impl SyntaxFallback for BoundedFallbackHighlighter {
    fn supports_extension(&self, ext: &str) -> bool {
        matches!(
            ext,
            "txt" | "md" | "rs" | "toml" | "json" | "js" | "ts" | "py"
        )
    }

    fn highlight_line(
        &self,
        _line_idx: u64,
        text: &str,
        max_line_bytes: usize,
    ) -> Vec<(Range<ByteOffset>, String)> {
        let cap = self.max_line_bytes.min(max_line_bytes);
        if text.len() > cap || text.is_empty() {
            return Vec::new();
        }
        let trimmed = text.trim_start();
        if trimmed.starts_with("//")
            || (trimmed.starts_with('#')
                && !trimmed.starts_with("#[")
                && !trimmed.starts_with("#!["))
        {
            let lead = text.len() - trimmed.len();
            return vec![(
                ByteOffset(lead as u64)..ByteOffset(text.len() as u64),
                "comment".to_owned(),
            )];
        }
        let mut out = Vec::new();
        let mut idx = 0usize;
        let bytes = text.as_bytes();
        while idx < bytes.len() {
            if bytes[idx] == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
                out.push((
                    ByteOffset(idx as u64)..ByteOffset(bytes.len() as u64),
                    "comment".to_owned(),
                ));
                break;
            } else if bytes[idx] == b'"' {
                let start = idx;
                idx += 1;
                while idx < bytes.len() {
                    if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
                        let step = text[idx + 1..].chars().next().map_or(1, char::len_utf8);
                        idx += 1 + step;
                    } else if bytes[idx] == b'"' {
                        idx += 1;
                        break;
                    } else {
                        idx += 1;
                    }
                }
                out.push((
                    ByteOffset(start as u64)..ByteOffset(idx as u64),
                    "string".to_owned(),
                ));
            } else if bytes[idx].is_ascii_digit() {
                let start = idx;
                while idx < bytes.len()
                    && (bytes[idx].is_ascii_alphanumeric()
                        || bytes[idx] == b'_'
                        || bytes[idx] == b'.')
                {
                    idx += 1;
                }
                out.push((
                    ByteOffset(start as u64)..ByteOffset(idx as u64),
                    "number".to_owned(),
                ));
            } else if bytes[idx].is_ascii_alphabetic() || bytes[idx] == b'_' {
                let start = idx;
                while idx < bytes.len()
                    && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_')
                {
                    idx += 1;
                }
                let word = &text[start..idx];
                if matches!(
                    word,
                    "fn" | "let" | "mut" | "pub" | "struct" | "enum" | "impl" | "return" | "def"
                ) {
                    out.push((
                        ByteOffset(start as u64)..ByteOffset(idx as u64),
                        "keyword".to_owned(),
                    ));
                }
            } else {
                idx += 1;
            }
        }
        out
    }
}

/// Quality rank for `min_quality` token arbitration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TokenQuality {
    Heuristic = 1,
    TreeSitter = 2,
    Semantic = 3,
}

/// Byte-addressed syntax token span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSpan {
    pub range: Range<ByteOffset>,
    pub scope_id: u16,
    pub quality: TokenQuality,
}

/// Snapshot mirror of a [`TextBuffer`] tied to one `BufferRev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorText {
    pub rev: BufferRev,
    pub text: String,
}

impl MirrorText {
    /// Captures a contiguous UTF-8 mirror snapshot from a `TextBuffer`.
    pub fn from_buffer(buf: &dyn TextBuffer) -> Result<Self, BufferError> {
        let text = buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?;
        Ok(Self {
            rev: buf.rev(),
            text,
        })
    }
}

/// Resumable line cursor for deterministic incremental tokenization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenizeCursor {
    pub rev: BufferRev,
    pub next_line: u64,
    pub byte_offset: ByteOffset,
    pub done: bool,
}

impl TokenizeCursor {
    /// Creates a cursor positioned at line `0` for `rev`.
    pub const fn start(rev: BufferRev) -> Self {
        Self {
            rev,
            next_line: 0,
            byte_offset: ByteOffset(0),
            done: false,
        }
    }
}

/// Minimal syntax-node span for the pure-Rust token extractor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxNodeSpan<'a> {
    pub range: Range<ByteOffset>,
    pub kind: &'a str,
    pub is_leaf: bool,
}

/// Extracts `TreeSitter`-quality tokens with no overlaps from ordered syntax nodes.
///
/// Skips nodes outside `range`. Bounds CPU work with `max_tokens` and `max_visited`.
pub fn extract_syntax_tokens<'a>(
    nodes: impl IntoIterator<Item = SyntaxNodeSpan<'a>>,
    range: Range<ByteOffset>,
    max_tokens: usize,
    max_visited: usize,
    scope_for_kind: impl Fn(&str) -> Option<u16>,
) -> Vec<TokenSpan> {
    if range.start.0 >= range.end.0 || max_tokens == 0 || max_visited == 0 {
        return Vec::new();
    }
    let mut out: Vec<TokenSpan> = Vec::new();
    let mut last_end = 0u64;

    for (visited, node) in nodes.into_iter().enumerate() {
        if visited >= max_visited || out.len() >= max_tokens {
            break;
        }
        if node.range.start.0 >= node.range.end.0 {
            continue;
        }
        if node.range.end.0 <= range.start.0 || node.range.start.0 >= range.end.0 {
            continue;
        }
        if node.range.start.0 < last_end {
            continue;
        }
        let Some(scope_id) = scope_for_kind(node.kind) else {
            continue;
        };
        if !node.is_leaf && scope_id == 0 {
            continue;
        }
        last_end = node.range.end.0;
        out.push(TokenSpan {
            range: node.range,
            scope_id,
            quality: TokenQuality::TreeSitter,
        });
    }
    out
}

/// Incremental token store that enforces `min_quality` precedence and shifts byte offsets.
#[derive(Debug, Clone, Default)]
pub struct TokenStore {
    rev: BufferRev,
    tokens: Vec<TokenSpan>,
}

impl TokenStore {
    /// Creates an empty token store at revision `0`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the revision this token store matches.
    pub fn rev(&self) -> BufferRev {
        self.rev
    }

    /// Returns stored token spans in ascending byte order.
    pub fn tokens(&self) -> &[TokenSpan] {
        &self.tokens
    }

    /// Returns the subslice of tokens that overlap `range` in `O(log T)` time.
    pub fn tokens_in_range(&self, range: Range<ByteOffset>) -> &[TokenSpan] {
        if range.start.0 >= range.end.0 {
            return &[];
        }
        let start = self
            .tokens
            .partition_point(|tok| tok.range.end.0 <= range.start.0);
        let end = self
            .tokens
            .partition_point(|tok| tok.range.start.0 < range.end.0);
        if start >= end {
            &[]
        } else {
            &self.tokens[start..end]
        }
    }

    /// Inserts or replaces tokens only where `span.quality >= min_quality`.
    ///
    /// Rejects stale revisions (`rev < self.rev`). Keeps spans sorted with no overlaps.
    /// Keeps lower-quality spans intact when an existing span blocks a new span.
    pub fn apply_tokens(
        &mut self,
        rev: BufferRev,
        min_quality: TokenQuality,
        incoming: &[TokenSpan],
    ) {
        if rev < self.rev {
            return;
        }
        self.rev = rev;

        let mut cands: Vec<(usize, &TokenSpan)> = incoming
            .iter()
            .enumerate()
            .filter(|(_, t)| t.quality >= min_quality && t.range.start.0 < t.range.end.0)
            .collect();
        if cands.is_empty() {
            return;
        }
        cands.sort_by_key(|(idx, t)| (t.range.start.0, *idx));

        // Resolve intra-incoming overlaps: higher quality wins; later index wins ties.
        let mut clean_incoming: Vec<(usize, TokenSpan)> = Vec::with_capacity(cands.len());
        for (orig_idx, tok) in cands {
            let mut blocked = false;
            while let Some((last_idx, last_tok)) = clean_incoming.last() {
                if last_tok.range.end.0 <= tok.range.start.0 {
                    break;
                }
                if (tok.quality, orig_idx) > (last_tok.quality, *last_idx) {
                    clean_incoming.pop();
                } else {
                    blocked = true;
                    break;
                }
            }
            if !blocked {
                clean_incoming.push((orig_idx, tok.clone()));
            }
        }

        let mut merged: Vec<TokenSpan> =
            Vec::with_capacity(self.tokens.len().saturating_add(clean_incoming.len()));
        let mut e_idx = 0usize;
        let mut cached_blocker: Option<(u64, TokenQuality)> = None;

        for (_, inc) in clean_incoming {
            while e_idx < self.tokens.len() && self.tokens[e_idx].range.end.0 <= inc.range.start.0 {
                merged.push(self.tokens[e_idx].clone());
                e_idx += 1;
            }
            if let Some((b_end, b_q)) = cached_blocker
                && inc.range.start.0 < b_end
                && inc.quality < b_q
            {
                continue;
            }
            let mut scan = e_idx;
            let mut blocker: Option<(u64, TokenQuality)> = None;
            while scan < self.tokens.len() && self.tokens[scan].range.start.0 < inc.range.end.0 {
                let existing = &self.tokens[scan];
                if existing.quality > inc.quality {
                    blocker = match blocker {
                        Some((prev_end, prev_q)) => {
                            if (existing.range.end.0, existing.quality) > (prev_end, prev_q) {
                                Some((existing.range.end.0, existing.quality))
                            } else {
                                Some((prev_end, prev_q))
                            }
                        }
                        None => Some((existing.range.end.0, existing.quality)),
                    };
                }
                scan += 1;
            }
            if blocker.is_some() {
                cached_blocker = blocker;
            } else {
                // Accept new span and remove stored spans that overlap (<= quality).
                e_idx = scan;
                cached_blocker = None;
                merged.push(inc);
            }
        }

        while e_idx < self.tokens.len() {
            merged.push(self.tokens[e_idx].clone());
            e_idx += 1;
        }
        self.tokens = merged;
    }

    /// Shifts or invalidates stored spans after a single [`TextEdit`].
    pub fn apply_edit(&mut self, new_rev: BufferRev, edit: &TextEdit) {
        if edit.range.end.0 < edit.range.start.0 {
            return;
        }
        let _ = self.apply_batch(new_rev, std::slice::from_ref(edit));
    }

    /// Validates edits for overlaps first, then shifts stored spans atomically.
    pub fn apply_batch(
        &mut self,
        new_rev: BufferRev,
        edits: &[TextEdit],
    ) -> Result<(), BufferError> {
        if edits.is_empty() {
            self.rev = new_rev;
            return Ok(());
        }
        let mut sorted: Vec<(u64, u64, u64)> = Vec::with_capacity(edits.len());
        for edit in edits {
            if edit.range.end.0 < edit.range.start.0 {
                return Err(BufferError::OutOfBounds {
                    requested: edit.range.start.0,
                    len: edit.range.end.0,
                });
            }
            sorted.push((
                edit.range.start.0,
                edit.range.end.0,
                edit.replacement.len() as u64,
            ));
        }
        sorted.sort_by_key(|&(s, e, _)| (s, e));
        for pair in sorted.windows(2) {
            let (s1, e1, _) = pair[0];
            let (s2, e2, _) = pair[1];
            if (s1 == s2 && e1 == e2 && s1 == e1) || s2 < e1 {
                return Err(BufferError::OverlappingEdits);
            }
        }

        let mut e_idx = 0usize;
        let mut delta: i128 = 0;
        let mut out: Vec<TokenSpan> = Vec::with_capacity(self.tokens.len());

        for mut tok in self.tokens.drain(..) {
            while e_idx < sorted.len() && sorted[e_idx].1 <= tok.range.start.0 {
                let (es, ee, rlen) = sorted[e_idx];
                delta = delta
                    .saturating_add(rlen as i128)
                    .saturating_sub((ee - es) as i128);
                e_idx += 1;
            }
            // Remove spans that overlap an edit, plus zero-width edits inside a span.
            let overlaps = e_idx < sorted.len() && {
                let (es, ee, _) = sorted[e_idx];
                if es == ee {
                    es > tok.range.start.0 && es < tok.range.end.0
                } else {
                    es < tok.range.end.0 && tok.range.start.0 < ee
                }
            };
            if overlaps {
                continue;
            }
            let new_start = (tok.range.start.0 as i128).saturating_add(delta).max(0);
            let new_end = (tok.range.end.0 as i128).saturating_add(delta).max(0);
            tok.range.start.0 = u64::try_from(new_start).unwrap_or(u64::MAX);
            tok.range.end.0 = u64::try_from(new_end).unwrap_or(u64::MAX);
            if tok.range.start.0 < tok.range.end.0 {
                out.push(tok);
            }
        }

        self.tokens = out;
        self.rev = new_rev;
        Ok(())
    }

    /// Runs deterministic resumable tokenization without `Instant::now()`.
    ///
    /// Resets the cursor when `cursor.rev != mirror.rev` or when `byte_offset` is invalid.
    ///
    /// Processes at least one line per call when `!cursor.done && max_lines > 0` even if `max_bytes == 0`.
    pub fn tokenize_slice(
        &mut self,
        mirror: &MirrorText,
        highlighter: &dyn SyntaxFallback,
        mut cursor: TokenizeCursor,
        max_line_bytes: usize,
        max_lines: u64,
        max_bytes: u64,
    ) -> TokenizeCursor {
        let text_len = mirror.text.len();
        let off_usize = usize::try_from(cursor.byte_offset.0).unwrap_or(usize::MAX);
        if cursor.rev != mirror.rev
            || off_usize > text_len
            || !mirror.text.is_char_boundary(off_usize)
        {
            cursor = TokenizeCursor::start(mirror.rev);
        }
        if cursor.done || max_lines == 0 {
            return cursor;
        }

        let start_byte = usize::try_from(cursor.byte_offset.0).unwrap_or(text_len);
        if start_byte >= text_len {
            cursor.byte_offset = ByteOffset(text_len as u64);
            cursor.done = true;
            return cursor;
        }

        let mut byte_cursor = start_byte;
        let mut line_no = cursor.next_line;
        let mut lines_done = 0u64;
        let mut bytes_done = 0u64;
        let mut batch = Vec::new();
        let rest = &mirror.text[start_byte..];

        for chunk in rest.split_inclusive('\n') {
            if lines_done > 0 && (lines_done >= max_lines || bytes_done >= max_bytes) {
                break;
            }
            let line = chunk.strip_suffix('\n').unwrap_or(chunk);
            let line_len = line.len() as u64;
            let spans = highlighter.highlight_line(line_no, line, max_line_bytes);
            for (range, scope) in spans {
                if range.start.0 >= range.end.0 || range.end.0 > line_len {
                    continue;
                }
                let rs = range.start.0 as usize;
                let re = range.end.0 as usize;
                if !line.is_char_boundary(rs) || !line.is_char_boundary(re) {
                    continue;
                }
                batch.push(TokenSpan {
                    range: ByteOffset((byte_cursor as u64).saturating_add(range.start.0))
                        ..ByteOffset((byte_cursor as u64).saturating_add(range.end.0)),
                    scope_id: scope_id_for_name(&scope),
                    quality: TokenQuality::Heuristic,
                });
            }
            byte_cursor = byte_cursor.saturating_add(chunk.len());
            bytes_done = bytes_done.saturating_add(chunk.len() as u64);
            line_no = line_no.saturating_add(1);
            lines_done = lines_done.saturating_add(1);
        }

        if !batch.is_empty() {
            self.apply_tokens(mirror.rev, TokenQuality::Heuristic, &batch);
        } else if lines_done > 0 && mirror.rev >= self.rev {
            self.rev = mirror.rev;
        }

        TokenizeCursor {
            rev: mirror.rev,
            next_line: line_no,
            byte_offset: ByteOffset(byte_cursor.min(text_len) as u64),
            done: byte_cursor >= text_len,
        }
    }

    /// Runs bounded line tokenization on a `MirrorText` snapshot until `budget` elapses.
    ///
    /// On `wasm32`, uses a deterministic line budget without `std::time::Instant`.
    /// Returns the count of processed lines.
    pub fn tokenize_with_budget(
        &mut self,
        mirror: &MirrorText,
        highlighter: &dyn SyntaxFallback,
        start_line: u64,
        max_line_bytes: usize,
        budget: Duration,
    ) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        let started = Instant::now();
        #[cfg(target_arch = "wasm32")]
        let max_lines = (budget.as_micros() / 50).clamp(1, 512) as u64;

        let mut processed = 0u64;
        let mut byte_cursor = 0u64;
        let mut batch = Vec::new();

        for (idx, line) in mirror.text.split('\n').enumerate() {
            let line_no = idx as u64;
            let line_len = line.len() as u64;
            if line_no >= start_line {
                #[cfg(not(target_arch = "wasm32"))]
                if processed > 0 && started.elapsed() >= budget {
                    break;
                }
                #[cfg(target_arch = "wasm32")]
                if processed >= max_lines {
                    break;
                }
                let spans = highlighter.highlight_line(line_no, line, max_line_bytes);
                for (range, scope) in spans {
                    if range.start.0 >= range.end.0 || range.end.0 > line_len {
                        continue;
                    }
                    let rs = range.start.0 as usize;
                    let re = range.end.0 as usize;
                    if !line.is_char_boundary(rs) || !line.is_char_boundary(re) {
                        continue;
                    }
                    batch.push(TokenSpan {
                        range: ByteOffset(byte_cursor.saturating_add(range.start.0))
                            ..ByteOffset(byte_cursor.saturating_add(range.end.0)),
                        scope_id: scope_id_for_name(&scope),
                        quality: TokenQuality::Heuristic,
                    });
                }
                processed += 1;
            }
            byte_cursor = byte_cursor.saturating_add(line_len).saturating_add(1);
        }

        if !batch.is_empty() {
            self.apply_tokens(mirror.rev, TokenQuality::Heuristic, &batch);
        } else if processed > 0 && mirror.rev >= self.rev {
            self.rev = mirror.rev;
        }
        processed
    }
}

/// Native `tree-sitter` edit-translation bridge (zero `wasmtime`, excluded on `wasm32`).
#[cfg(all(feature = "native-ts", not(target_arch = "wasm32")))]
pub mod native_ts {
    use super::{SyntaxNodeSpan, TokenSpan, extract_syntax_tokens};
    use crate::buffer::{BufferError, TextBuffer, TextEdit};
    use srx_proto::ByteOffset;
    use std::ops::Range;

    /// Converts a typed [`TextEdit`] into a `tree_sitter::InputEdit` for incremental reparse.
    ///
    /// Uses [`TextBuffer::byte_to_line_byte_col`] (`O(log N)` on `RopeBuffer`).
    pub fn to_input_edit(
        buf: &dyn TextBuffer,
        edit: &TextEdit,
    ) -> Result<tree_sitter::InputEdit, BufferError> {
        let len = buf.len_bytes().0;
        if edit.range.end.0 < edit.range.start.0 {
            return Err(BufferError::OutOfBounds {
                requested: edit.range.start.0,
                len: edit.range.end.0,
            });
        }
        let start_byte =
            usize::try_from(edit.range.start.0).map_err(|_| BufferError::OutOfBounds {
                requested: edit.range.start.0,
                len,
            })?;
        let old_end_byte =
            usize::try_from(edit.range.end.0).map_err(|_| BufferError::OutOfBounds {
                requested: edit.range.end.0,
                len,
            })?;
        let new_end_byte =
            start_byte
                .checked_add(edit.replacement.len())
                .ok_or(BufferError::OutOfBounds {
                    requested: edit
                        .range
                        .start
                        .0
                        .saturating_add(edit.replacement.len() as u64),
                    len,
                })?;

        let (start_row, start_col) = buf.byte_to_line_byte_col(edit.range.start)?;
        let (old_end_row, old_end_col) = buf.byte_to_line_byte_col(edit.range.end)?;

        let start_position = point_from_u64(start_row, start_col.0, len)?;
        let old_end_position = point_from_u64(old_end_row, old_end_col.0, len)?;
        let new_end_position = point_after(start_position, &edit.replacement);

        Ok(tree_sitter::InputEdit {
            start_byte,
            old_end_byte,
            new_end_byte,
            start_position,
            old_end_position,
            new_end_position,
        })
    }

    /// Walks the tree iteratively to extract `TreeSitter` tokens with no overlaps inside `range`.
    pub fn extract_tree_tokens(
        tree: &tree_sitter::Tree,
        range: Range<ByteOffset>,
        max_tokens: usize,
        scope_for_kind: impl Fn(&str) -> Option<u16>,
    ) -> Vec<TokenSpan> {
        if range.start.0 >= range.end.0 || max_tokens == 0 {
            return Vec::new();
        }
        let max_visited = max_tokens.saturating_mul(16).max(65_536);
        let mut cursor = tree.walk();
        let mut collected: Vec<SyntaxNodeSpan<'_>> = Vec::new();
        let mut visited = 0usize;

        'walk: loop {
            if visited >= max_visited || collected.len() >= max_tokens {
                break;
            }
            visited += 1;
            let node = cursor.node();
            let ns = node.start_byte() as u64;
            let ne = node.end_byte() as u64;
            let outside = ne <= range.start.0 || ns >= range.end.0;

            if !outside {
                let is_leaf = node.child_count() == 0;
                let mapped = scope_for_kind(node.kind()).filter(|&id| id != 0);
                if mapped.is_some() {
                    collected.push(SyntaxNodeSpan {
                        range: ByteOffset(ns)..ByteOffset(ne),
                        kind: node.kind(),
                        is_leaf,
                    });
                    if !is_leaf {
                        // Treat mapped parent nodes as atomic to prevent overlap.
                        if !cursor.goto_next_sibling() {
                            loop {
                                if !cursor.goto_parent() {
                                    break 'walk;
                                }
                                if cursor.goto_next_sibling() {
                                    break;
                                }
                            }
                        }
                        continue;
                    }
                }
                if cursor.goto_first_child() {
                    continue;
                }
            }

            if !cursor.goto_next_sibling() {
                loop {
                    if !cursor.goto_parent() {
                        break 'walk;
                    }
                    if cursor.goto_next_sibling() {
                        break;
                    }
                }
            }
        }

        extract_syntax_tokens(collected, range, max_tokens, max_visited, scope_for_kind)
    }

    fn point_from_u64(row: u64, col: u64, len: u64) -> Result<tree_sitter::Point, BufferError> {
        let r = usize::try_from(row).map_err(|_| BufferError::OutOfBounds {
            requested: row,
            len,
        })?;
        let c = usize::try_from(col).map_err(|_| BufferError::OutOfBounds {
            requested: col,
            len,
        })?;
        Ok(tree_sitter::Point::new(r, c))
    }

    fn point_after(mut pt: tree_sitter::Point, text: &str) -> tree_sitter::Point {
        for chunk in text.split_inclusive('\n') {
            if chunk.ends_with('\n') {
                pt.row = pt.row.saturating_add(1);
                pt.column = 0;
            } else {
                pt.column = pt.column.saturating_add(chunk.len());
            }
        }
        pt
    }
}

/// Maximum raw byte size of one declarative plugin `.scm` query overlay (`256 KiB`).
pub const MAX_SCM_OVERLAY_BYTES: usize = 256 * 1024;
/// Maximum combined node-kind and literal rules accepted in one [`PluginScmOverlay`].
pub const MAX_SCM_OVERLAY_RULES: usize = 2_048;

/// Errors returned by [`PluginScmOverlay::parse`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScmOverlayError {
    #[error("SCM overlay size {bytes} exceeds maximum {max_bytes} bytes")]
    TooLarge { bytes: usize, max_bytes: usize },
    #[error("SCM overlay rule count {rules} exceeds maximum {max_rules}")]
    TooManyRules { rules: usize, max_rules: usize },
    #[error("invalid declarative SCM overlay: {0}")]
    InvalidSyntax(String),
}

/// Pure-Rust declarative `.scm` query overlay for plugin language contributions (`NG-7`, `INV-SURF-15`).
///
/// Maps `(node_kind) @scope.name` and `"literal" @scope.name` capture pairs to deterministic
/// `u16` scope IDs without loading compiled native grammars or `wasmtime`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginScmOverlay {
    node_kind_scopes: std::collections::BTreeMap<String, u16>,
    literal_scopes: std::collections::BTreeMap<String, u16>,
}

fn is_forbidden_overlay_char(ch: char) -> bool {
    (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
        || matches!(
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScmAtom {
    NodeKind(String),
    Literal(String),
    Capture(String),
    Other,
}

impl PluginScmOverlay {
    /// Parses a bounded, balanced declarative `.scm` query overlay document.
    pub fn parse(raw: &str) -> Result<Self, ScmOverlayError> {
        if raw.len() > MAX_SCM_OVERLAY_BYTES {
            return Err(ScmOverlayError::TooLarge {
                bytes: raw.len(),
                max_bytes: MAX_SCM_OVERLAY_BYTES,
            });
        }
        if raw.chars().any(is_forbidden_overlay_char) {
            return Err(ScmOverlayError::InvalidSyntax(
                "forbidden NUL, BiDi, or invisible character".to_owned(),
            ));
        }

        let mut atoms: Vec<ScmAtom> = Vec::new();
        let mut chars = raw.chars().peekable();
        let mut depth: i64 = 0;

        while let Some(ch) = chars.next() {
            if ch == ';' {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
                continue;
            }
            if ch.is_whitespace() {
                continue;
            }
            match ch {
                '(' => {
                    depth += 1;
                    let mut inner = String::new();
                    let mut ws_only = true;
                    while let Some(&next) = chars.peek() {
                        if next.is_whitespace() {
                            let _ = chars.next();
                            continue;
                        }
                        if next == ')' || next == '(' || next == ';' || next == '"' {
                            break;
                        }
                        ws_only = false;
                        inner.push(next);
                        let _ = chars.next();
                    }
                    if !ws_only
                        && depth == 1
                        && !inner.is_empty()
                        && inner.len() <= 64
                        && inner
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    {
                        // Peek past trailing whitespace for immediate closing ')' of a simple `(node_kind)`.
                        let mut look = chars.clone();
                        while let Some(&p) = look.peek() {
                            if p.is_whitespace() {
                                let _ = look.next();
                            } else {
                                break;
                            }
                        }
                        if look.peek() == Some(&')') {
                            let _ = look.next();
                            chars = look;
                            depth -= 1;
                            atoms.push(ScmAtom::NodeKind(inner));
                            continue;
                        }
                    }
                    atoms.push(ScmAtom::Other);
                }
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(ScmOverlayError::InvalidSyntax(
                            "unbalanced closing ')'".to_owned(),
                        ));
                    }
                    atoms.push(ScmAtom::Other);
                }
                '"' => {
                    let mut lit = String::new();
                    let mut escaped = false;
                    let mut closed = false;
                    for c in chars.by_ref() {
                        if escaped {
                            lit.push(c);
                            escaped = false;
                        } else if c == '\\' {
                            escaped = true;
                        } else if c == '"' {
                            closed = true;
                            break;
                        } else {
                            lit.push(c);
                        }
                    }
                    if !closed {
                        return Err(ScmOverlayError::InvalidSyntax(
                            "unterminated string literal".to_owned(),
                        ));
                    }
                    if depth == 0 && !lit.is_empty() && lit.len() <= 64 {
                        atoms.push(ScmAtom::Literal(lit));
                    } else {
                        atoms.push(ScmAtom::Other);
                    }
                }
                '@' => {
                    let mut name = String::new();
                    while let Some(&next) = chars.peek() {
                        if next.is_ascii_alphanumeric() || next == '_' || next == '-' || next == '.'
                        {
                            name.push(next);
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    if !name.is_empty() {
                        atoms.push(ScmAtom::Capture(name));
                    }
                }
                _ => {
                    atoms.push(ScmAtom::Other);
                }
            }
        }

        if depth != 0 {
            return Err(ScmOverlayError::InvalidSyntax(
                "unbalanced parentheses".to_owned(),
            ));
        }

        let mut overlay = Self::default();
        for pair in atoms.windows(2) {
            let ScmAtom::Capture(scope_name) = &pair[1] else {
                continue;
            };
            let scope_id = scope_id_for_name(scope_name);
            if scope_id == 0 {
                continue;
            }
            match &pair[0] {
                ScmAtom::NodeKind(kind) => {
                    overlay.node_kind_scopes.insert(kind.clone(), scope_id);
                }
                ScmAtom::Literal(lit) => {
                    overlay.literal_scopes.insert(lit.clone(), scope_id);
                }
                ScmAtom::Capture(_) | ScmAtom::Other => {}
            }
            let total = overlay.rule_count();
            if total > MAX_SCM_OVERLAY_RULES {
                return Err(ScmOverlayError::TooManyRules {
                    rules: total,
                    max_rules: MAX_SCM_OVERLAY_RULES,
                });
            }
        }
        Ok(overlay)
    }

    /// Returns the total number of mapped node-kind and literal rules.
    pub fn rule_count(&self) -> usize {
        self.node_kind_scopes.len() + self.literal_scopes.len()
    }

    /// Resolves a Tree-sitter node kind via overlay rules, falling back to [`scope_id_for_name`].
    pub fn scope_for_kind(&self, node_kind: &str) -> u16 {
        self.node_kind_scopes
            .get(node_kind)
            .copied()
            .unwrap_or_else(|| scope_id_for_name(node_kind))
    }

    /// Resolves a literal token declared via `"token" @scope.name` rules.
    pub fn scope_for_literal(&self, token: &str) -> Option<u16> {
        self.literal_scopes.get(token).copied()
    }

    /// Highlights one line using [`BoundedFallbackHighlighter`] plus overlay literal rules (`INV-SURF-15`).
    pub fn highlight_fallback_line(&self, text: &str, max_line_bytes: usize) -> Vec<TokenSpan> {
        let cap = max_line_bytes.min(DEFAULT_SYNTECT_MAX_LINE_BYTES);
        if text.is_empty() || text.len() > cap {
            return Vec::new();
        }
        let base = BoundedFallbackHighlighter::default().highlight_line(0, text, max_line_bytes);
        let mut out: Vec<TokenSpan> = base
            .into_iter()
            .filter_map(|(range, name)| {
                let scope_id = scope_id_for_name(&name);
                (scope_id != 0).then_some(TokenSpan {
                    range,
                    scope_id,
                    quality: TokenQuality::Heuristic,
                })
            })
            .collect();

        let bytes = text.as_bytes();
        let mut idx = 0usize;
        while idx < bytes.len() {
            if bytes[idx] == b'"' {
                idx += 1;
                while idx < bytes.len() {
                    if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
                        let step = text[idx + 1..].chars().next().map_or(1, char::len_utf8);
                        idx += 1 + step;
                    } else if bytes[idx] == b'"' {
                        idx += 1;
                        break;
                    } else {
                        idx += 1;
                    }
                }
                continue;
            }
            if bytes[idx] == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
                break;
            }
            if bytes[idx].is_ascii_alphabetic() || bytes[idx] == b'_' {
                let start = idx;
                while idx < bytes.len()
                    && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_')
                {
                    idx += 1;
                }
                let word = &text[start..idx];
                if let Some(scope_id) = self.scope_for_literal(word) {
                    let s = ByteOffset(start as u64);
                    let e = ByteOffset(idx as u64);
                    let overlaps = out.iter().any(|sp| sp.range.start < e && s < sp.range.end);
                    if !overlaps {
                        out.push(TokenSpan {
                            range: s..e,
                            scope_id,
                            quality: TokenQuality::Heuristic,
                        });
                    }
                }
            } else {
                idx += 1;
            }
        }
        out.sort_by_key(|sp| (sp.range.start, sp.range.end));
        out
    }
}

#[cfg(test)]
mod overlay_tests {
    use super::*;

    #[test]
    fn plugin_scm_overlay_parses_resolves_and_enforces_bounds() {
        let scm = r#"
; (unbalanced comment ignored
(custom_decl) @keyword.control
(doc_block) @comment.documentation
"workflow" @keyword
"#;
        let overlay = match PluginScmOverlay::parse(scm) {
            Ok(o) => o,
            Err(e) => panic!("parse valid scm overlay failed: {e}"),
        };
        assert_eq!(overlay.rule_count(), 3);
        assert_eq!(overlay.scope_for_kind("custom_decl"), 2);
        assert_eq!(overlay.scope_for_kind("doc_block"), 1);
        assert_eq!(overlay.scope_for_kind("string_literal"), 3);

        let syntax = vec![SyntaxNodeSpan {
            range: ByteOffset(0)..ByteOffset(4),
            kind: "custom_decl",
            is_leaf: true,
        }];
        let extracted = extract_syntax_tokens(syntax, ByteOffset(0)..ByteOffset(10), 64, 64, |k| {
            Some(overlay.scope_for_kind(k))
        });
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].scope_id, 2);

        let line = "workflow run \"ok\"";
        let spans = overlay.highlight_fallback_line(line, 4_096);
        assert!(
            spans
                .iter()
                .any(|s| s.range == (ByteOffset(0)..ByteOffset(8)) && s.scope_id == 2)
        );
        assert!(spans.iter().any(|s| s.scope_id == 3));

        // Minified line > 4,096 B skipped (INV-SURF-15).
        let huge_line = "workflow ".repeat(600);
        assert!(
            overlay
                .highlight_fallback_line(&huge_line, 4_096)
                .is_empty()
        );

        // Malformed inputs fail closed.
        assert!(PluginScmOverlay::parse("(unclosed").is_err());
        assert!(PluginScmOverlay::parse("\"unterminated").is_err());
        assert!(PluginScmOverlay::parse("(ok) @keyword ; \u{202E}").is_err());
        let oversized = "a".repeat(MAX_SCM_OVERLAY_BYTES + 1);
        assert!(matches!(
            PluginScmOverlay::parse(&oversized),
            Err(ScmOverlayError::TooLarge { .. })
        ));
    }

    #[test]
    fn fallback_highlighter_handles_inline_comments_utf8_escapes_and_scm_invisibles() {
        let hi = BoundedFallbackHighlighter::default();
        let line = "let x = \"\\é\"; // fn return \"ignored\"";
        let spans = hi.highlight_line(0, line, 4_096);
        assert!(spans.iter().any(|(_, s)| s == "keyword"));
        assert!(spans.iter().any(|(_, s)| s == "string"));
        let comments: Vec<_> = spans.iter().filter(|(_, s)| s == "comment").collect();
        assert_eq!(comments.len(), 1);
        let comment_start = line.find("//").unwrap_or(0) as u64;
        assert_eq!(
            comments[0].0,
            ByteOffset(comment_start)..ByteOffset(line.len() as u64)
        );
        // Keywords/strings inside trailing // comment must not be emitted.
        assert_eq!(spans.iter().filter(|(_, s)| s == "keyword").count(), 1);
        assert_eq!(spans.iter().filter(|(_, s)| s == "string").count(), 1);
        for (range, _) in &spans {
            assert!(line.is_char_boundary(range.start.0 as usize));
            assert!(line.is_char_boundary(range.end.0 as usize));
        }

        // SCM overlay rejects Unicode Tag chars, ANSI ESC, and invisible fillers.
        assert!(PluginScmOverlay::parse("(ok) @keyword ; \u{E0061}").is_err());
        assert!(PluginScmOverlay::parse("(ok) @keyword ; \u{001B}[31m").is_err());
        assert!(PluginScmOverlay::parse("(ok) @keyword ; \u{034F}").is_err());
        assert!(PluginScmOverlay::parse("(ok) @keyword\r\n\t\"lit\" @string").is_ok());
    }
}
