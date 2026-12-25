//! Code folding, bracket matching, auto-indent, and auto-close pairs (`FF-150`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, and `wasm32`-clean.

use crate::buffer::{RopeBuffer, TextBuffer};
use srx_proto::ByteOffset;
use std::collections::BTreeSet;

/// Maximum bytes scanned when searching for a matching bracket pair.
pub const MAX_PAIR_SCAN_BYTES: usize = 64 * 1024;
/// Maximum fold ranges retained per buffer.
pub const MAX_FOLD_RANGES: usize = 16_384;
/// Maximum line span permitted for a single manual fold range.
pub const MAX_FOLD_SPAN_LINES: u64 = 100_000;
/// Maximum hidden line entries tracked in [`FoldIndex`].
pub const MAX_HIDDEN_LINES: usize = 250_000;

/// Mechanism that produced a [`FoldRegion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoldRegionKind {
    Delimiter,
    Indent,
    Manual,
}

/// One collapsible range of `0`-based buffer lines (`start_line` stays visible as header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoldRegion {
    pub start_line: u64,
    pub end_line: u64,
    pub kind: FoldRegionKind,
    pub collapsed: bool,
}

/// Tracks collapsible line ranges and maps between buffer lines and visible rows.
#[derive(Debug, Clone, Default)]
pub struct FoldIndex {
    ranges: Vec<FoldRegion>,
    hidden_lines: BTreeSet<u64>,
}

impl FoldIndex {
    /// Creates an empty fold index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns all tracked fold ranges sorted by `(start_line, Reverse(end_line))`.
    pub fn ranges(&self) -> &[FoldRegion] {
        &self.ranges
    }

    /// Recomputes delimiter- and indent-based fold ranges from `buf`, preserving collapsed starts.
    pub fn recompute(&mut self, buf: &RopeBuffer) {
        let prev_collapsed: BTreeSet<u64> = self
            .ranges
            .iter()
            .filter(|r| r.collapsed)
            .map(|r| r.start_line)
            .collect();
        let total = buf.len_lines();
        let mut next = Vec::new();
        let mut delim_stack: Vec<(char, u64)> = Vec::new();

        for line_idx in 0..total {
            if next.len() >= MAX_FOLD_RANGES {
                break;
            }
            let Some(line) = buf.line_utf8(line_idx) else {
                continue;
            };
            for ch in line.chars() {
                match ch {
                    '{' | '[' | '(' => {
                        if delim_stack.len() < MAX_FOLD_RANGES {
                            delim_stack.push((ch, line_idx));
                        }
                    }
                    '}' | ']' | ')' => {
                        let expected = match ch {
                            '}' => '{',
                            ']' => '[',
                            _ => '(',
                        };
                        if let Some(pos) = delim_stack.iter().rposition(|&(c, _)| c == expected) {
                            let (_, start_line) = delim_stack.remove(pos);
                            if line_idx > start_line && next.len() < MAX_FOLD_RANGES {
                                next.push(FoldRegion {
                                    start_line,
                                    end_line: line_idx,
                                    kind: FoldRegionKind::Delimiter,
                                    collapsed: prev_collapsed.contains(&start_line),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        // Also detect indentation blocks for lines not already fold headers (e.g. Python/YAML).
        let existing_starts: BTreeSet<u64> = next.iter().map(|r| r.start_line).collect();
        let mut indent_stack: Vec<(usize, u64)> = Vec::new();
        let mut last_non_empty = 0u64;
        for line_idx in 0..total {
            let Some(line) = buf.line_utf8(line_idx) else {
                continue;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = leading_columns(&line, 4);
            while let Some(&(top_indent, start_line)) = indent_stack.last() {
                if indent <= top_indent {
                    indent_stack.pop();
                    if last_non_empty > start_line
                        && !existing_starts.contains(&start_line)
                        && next.len() < MAX_FOLD_RANGES
                    {
                        next.push(FoldRegion {
                            start_line,
                            end_line: last_non_empty,
                            kind: FoldRegionKind::Indent,
                            collapsed: prev_collapsed.contains(&start_line),
                        });
                    }
                } else {
                    break;
                }
            }
            indent_stack.push((indent, line_idx));
            last_non_empty = line_idx;
        }
        while let Some((_, start_line)) = indent_stack.pop() {
            if last_non_empty > start_line
                && !existing_starts.contains(&start_line)
                && next.len() < MAX_FOLD_RANGES
            {
                next.push(FoldRegion {
                    start_line,
                    end_line: last_non_empty,
                    kind: FoldRegionKind::Indent,
                    collapsed: prev_collapsed.contains(&start_line),
                });
            }
        }

        next.sort_by(|a, b| {
            a.start_line
                .cmp(&b.start_line)
                .then_with(|| b.end_line.cmp(&a.end_line))
        });
        next.dedup_by_key(|r| r.start_line);
        self.ranges = next;
        self.rebuild_hidden();
    }

    /// Toggles the fold starting at `start_line`. Returns the new collapsed state if present.
    pub fn toggle_fold(&mut self, start_line: u64) -> Option<bool> {
        let idx = self
            .ranges
            .iter()
            .position(|r| r.start_line == start_line)?;
        self.ranges[idx].collapsed = !self.ranges[idx].collapsed;
        let state = self.ranges[idx].collapsed;
        self.rebuild_hidden();
        Some(state)
    }

    /// Adds a manual fold range covering `start_line..=end_line`.
    pub fn add_manual_fold(&mut self, start_line: u64, end_line: u64, collapsed: bool) -> bool {
        if end_line <= start_line || end_line.saturating_sub(start_line) > MAX_FOLD_SPAN_LINES {
            return false;
        }
        if let Some(existing) = self.ranges.iter_mut().find(|r| r.start_line == start_line) {
            existing.end_line = end_line;
            existing.collapsed = collapsed;
        } else {
            if self.ranges.len() >= MAX_FOLD_RANGES {
                return false;
            }
            self.ranges.push(FoldRegion {
                start_line,
                end_line,
                kind: FoldRegionKind::Manual,
                collapsed,
            });
            self.ranges.sort_by(|a, b| {
                a.start_line
                    .cmp(&b.start_line)
                    .then_with(|| b.end_line.cmp(&a.end_line))
            });
        }
        self.rebuild_hidden();
        true
    }

    /// Collapses every fold range.
    pub fn fold_all(&mut self) {
        for r in &mut self.ranges {
            r.collapsed = true;
        }
        self.rebuild_hidden();
    }

    /// Expands every fold range.
    pub fn unfold_all(&mut self) {
        for r in &mut self.ranges {
            r.collapsed = false;
        }
        self.hidden_lines.clear();
    }

    /// Returns `true` when `line` is hidden inside a collapsed fold range.
    pub fn is_line_hidden(&self, line: u64) -> bool {
        self.hidden_lines.contains(&line)
    }

    /// Returns `true` when `line` is the header line of any fold range.
    pub fn is_fold_start(&self, line: u64) -> bool {
        self.ranges.iter().any(|r| r.start_line == line)
    }

    /// Returns `true` when `line` starts a collapsed fold range.
    pub fn is_collapsed(&self, line: u64) -> bool {
        self.ranges
            .iter()
            .any(|r| r.start_line == line && r.collapsed)
    }

    /// Returns the number of visible lines for a buffer of `total_lines`.
    pub fn visible_line_count(&self, total_lines: u64) -> u64 {
        let hidden = self
            .hidden_lines
            .iter()
            .filter(|&&l| l < total_lines)
            .count() as u64;
        total_lines.saturating_sub(hidden)
    }

    /// Maps a `0`-based visible row to its underlying `0`-based buffer line.
    pub fn visible_to_buffer_line(&self, visible_row: u64, total_lines: u64) -> Option<u64> {
        let mut seen = 0u64;
        for line in 0..total_lines {
            if self.hidden_lines.contains(&line) {
                continue;
            }
            if seen == visible_row {
                return Some(line);
            }
            seen = seen.saturating_add(1);
        }
        None
    }

    /// Maps a `0`-based buffer line to its `0`-based visible row (`None` if hidden).
    pub fn buffer_to_visible_line(&self, buffer_line: u64) -> Option<u64> {
        if self.hidden_lines.contains(&buffer_line) {
            return None;
        }
        let hidden_before = self
            .hidden_lines
            .iter()
            .take_while(|&&l| l < buffer_line)
            .count() as u64;
        Some(buffer_line.saturating_sub(hidden_before))
    }

    fn rebuild_hidden(&mut self) {
        self.hidden_lines.clear();
        for r in &self.ranges {
            if !r.collapsed || self.hidden_lines.len() >= MAX_HIDDEN_LINES {
                continue;
            }
            let capped_end = r
                .end_line
                .min(r.start_line.saturating_add(MAX_FOLD_SPAN_LINES));
            for line in (r.start_line.saturating_add(1))..=capped_end {
                if self.hidden_lines.len() >= MAX_HIDDEN_LINES {
                    break;
                }
                self.hidden_lines.insert(line);
            }
        }
    }
}

fn leading_columns(line: &str, tab_size: usize) -> usize {
    let mut cols = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => cols += 1,
            '\t' => cols += tab_size,
            _ => break,
        }
    }
    cols
}

/// Finds the matching delimiter byte offset for `()`, `[]`, `{}`, or `<>` at `pos`.
pub fn find_matching_bracket(buf: &RopeBuffer, pos: ByteOffset) -> Option<ByteOffset> {
    let total = buf.len_bytes().0;
    if pos.0 >= total {
        return None;
    }
    let text = buf.slice_utf8(ByteOffset(0)..buf.len_bytes()).ok()?;
    let idx = usize::try_from(pos.0).ok()?;
    if !text.is_char_boundary(idx) {
        return None;
    }
    let ch = text[idx..].chars().next()?;
    let (partner, forward) = match ch {
        '(' => (')', true),
        '[' => (']', true),
        '{' => ('}', true),
        '<' => ('>', true),
        ')' => ('(', false),
        ']' => ('[', false),
        '}' => ('{', false),
        '>' => ('<', false),
        _ => return None,
    };

    if forward {
        let mut depth = 0usize;
        let limit = idx.saturating_add(MAX_PAIR_SCAN_BYTES).min(text.len());
        let slice = &text[idx..];
        for (rel, c) in slice.char_indices() {
            if idx.saturating_add(rel) > limit {
                break;
            }
            if c == ch {
                depth += 1;
            } else if c == partner {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(ByteOffset(idx.saturating_add(rel) as u64));
                }
            }
        }
        None
    } else {
        let mut depth = 0usize;
        let start = idx.saturating_sub(MAX_PAIR_SCAN_BYTES);
        let floor = (start..=idx)
            .find(|&b| text.is_char_boundary(b))
            .unwrap_or(0);
        let slice = &text[floor..=idx];
        for (rel, c) in slice.char_indices().rev() {
            if c == ch {
                depth += 1;
            } else if c == partner {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(ByteOffset(floor.saturating_add(rel) as u64));
                }
            }
        }
        None
    }
}

/// Computes the indentation prefix for a new line inserted right after `prev_line`.
pub fn compute_auto_indent(prev_line: &str, tab_size: usize, use_spaces: bool) -> String {
    let base: String = prev_line
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();
    let trimmed = prev_line.trim_end();
    let opens_block = trimmed.ends_with('{')
        || trimmed.ends_with('(')
        || trimmed.ends_with('[')
        || trimmed.ends_with(':');
    if !opens_block {
        return base;
    }
    let step = if use_spaces {
        " ".repeat(tab_size.clamp(1, 16))
    } else {
        "\t".to_owned()
    };
    let mut out = base;
    out.push_str(&step);
    out
}

/// Returns the closing pair character for auto-closing brackets and quotes.
pub const fn auto_close_pair(ch: char) -> Option<char> {
    match ch {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        '"' => Some('"'),
        '\'' => Some('\''),
        '`' => Some('`'),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_fold_rejects_excessive_span_and_prevents_unbounded_hidden_loop() {
        let mut folds = FoldIndex::new();
        assert!(!folds.add_manual_fold(0, u64::MAX, true));
        assert!(!folds.add_manual_fold(0, MAX_FOLD_SPAN_LINES + 1, true));
        assert!(folds.add_manual_fold(1, 5, true));
        assert!(folds.is_line_hidden(2));
        assert!(folds.is_line_hidden(5));
        assert!(!folds.is_line_hidden(1));
    }
}
