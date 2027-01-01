//! Provides typed coordinate newtypes, `ropey 1.6.x` `TextBuffer`, and encoding/BOM metadata.
//! Supports multi-cursor normalization, ephemeral IME preedit, grapheme steps, and `HostSync`
//! state (`ADR-0004`, `INV-SURF-03`, `FF-041`, `FF-124`).

use ropey::Rope;
use serde::{Deserialize, Serialize};
use srx_proto::{BufferRev, ByteOffset, ByteSpan, CharOffset, Utf16UnitOffset};
use std::ops::Range;
use thiserror::Error;
use unicode_segmentation::UnicodeSegmentation;

const UTF8_BOM: &[u8; 3] = b"\xEF\xBB\xBF";

/// Default upper limit on simultaneous active cursors (`specs/surfaces.md`).
pub const DEFAULT_MULTI_CURSOR_LIMIT: usize = 1_024;

/// Maximum per-session override for simultaneous active cursors.
pub const MAX_MULTI_CURSOR_LIMIT: usize = 10_000;

/// Single byte-addressed replacement edit (`specs/surfaces.md` Section 2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextEdit {
    pub range: Range<ByteOffset>,
    pub replacement: String,
}

/// Cursor selection in scalar `CharOffset` coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorSelection {
    pub anchor: CharOffset,
    pub head: CharOffset,
    pub preferred_col: Option<u32>,
}

impl CursorSelection {
    /// Creates a collapsed caret selection at `pos`.
    pub const fn caret(pos: CharOffset) -> Self {
        Self {
            anchor: pos,
            head: pos,
            preferred_col: None,
        }
    }

    /// Returns `(start, end)` in ascending scalar `CharOffset` order.
    pub const fn ordered(&self) -> (CharOffset, CharOffset) {
        if self.anchor.0 <= self.head.0 {
            (self.anchor, self.head)
        } else {
            (self.head, self.anchor)
        }
    }

    /// Returns `true` when `anchor` equals `head`.
    pub const fn is_empty(&self) -> bool {
        self.anchor.0 == self.head.0
    }
}

/// Multi-cursor state with primary index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiCursorState {
    pub primary: usize,
    pub selections: Vec<CursorSelection>,
}

impl MultiCursorState {
    /// Creates a multi-cursor state with one primary selection.
    pub fn new(primary: CursorSelection) -> Self {
        Self {
            primary: 0,
            selections: vec![primary],
        }
    }

    /// Adds a selection and normalizes order, overlaps, and cursor count.
    pub fn add_cursor(&mut self, selection: CursorSelection) {
        self.selections.push(selection);
        self.normalize();
    }

    /// Adds a selection only when the resulting cursor count stays within `limit`.
    pub fn try_add_cursor(
        &mut self,
        selection: CursorSelection,
        limit: usize,
    ) -> Result<(), BufferError> {
        let cap = limit.clamp(1, MAX_MULTI_CURSOR_LIMIT);
        let mut candidate = self.clone();
        candidate.selections.push(selection);
        candidate.normalize_with_cap(cap.saturating_add(1));
        if candidate.selections.len() > cap {
            return Err(BufferError::CursorLimitExceeded { limit: cap });
        }
        *self = candidate;
        Ok(())
    }

    /// Removes the last non-primary selection if more than one selection exists.
    pub fn pop_last_cursor(&mut self) -> bool {
        if self.selections.len() <= 1 {
            return false;
        }
        let remove_idx = if self.primary + 1 == self.selections.len() {
            self.selections.len() - 2
        } else {
            self.selections.len() - 1
        };
        self.selections.remove(remove_idx);
        if remove_idx < self.primary {
            self.primary -= 1;
        }
        true
    }

    /// Selects the word under the primary caret when the primary selection is empty.
    pub fn select_word_at_primary(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        let Some(sel) = self.selections.get(self.primary).copied() else {
            return Ok(false);
        };
        if !sel.is_empty() {
            return Ok(false);
        }
        let head_byte = buf.char_to_byte(sel.head)?;
        let line_idx = buf.byte_to_line(head_byte)?;
        let Some(line_range) = buf.line_byte_range(line_idx) else {
            return Ok(false);
        };
        let line_text = buf.slice_utf8(line_range.clone())?;
        let trimmed = line_text
            .strip_suffix("\r\n")
            .or_else(|| line_text.strip_suffix('\n'))
            .unwrap_or(&line_text);
        let line_start_char = buf.byte_to_char(line_range.start)?.0;
        let col = sel.head.0.saturating_sub(line_start_char) as usize;
        let chars: Vec<char> = trimmed.chars().collect();
        let is_word = |c: char| c.is_alphanumeric() || c == '_';
        let anchor_idx = if col < chars.len() && is_word(chars[col]) {
            col
        } else if col > 0 && col <= chars.len() && is_word(chars[col - 1]) {
            col - 1
        } else {
            return Ok(false);
        };
        let mut lo = anchor_idx;
        while lo > 0 && is_word(chars[lo - 1]) {
            lo -= 1;
        }
        let mut hi = anchor_idx + 1;
        while hi < chars.len() && is_word(chars[hi]) {
            hi += 1;
        }
        if lo >= hi {
            return Ok(false);
        }
        self.selections[self.primary] = CursorSelection {
            anchor: CharOffset(line_start_char.saturating_add(lo as u64)),
            head: CharOffset(line_start_char.saturating_add(hi as u64)),
            preferred_col: None,
        };
        Ok(true)
    }

    /// Adds the next occurrence of the primary selection's text in `buf` (`Primary+D`).
    ///
    /// Selects the word under the primary caret first when the primary selection is empty, and
    /// wraps around to the start of the buffer when no later match exists.
    pub fn add_next_match(&mut self, buf: &RopeBuffer, limit: usize) -> Result<bool, BufferError> {
        let Some(needle) = self.primary_text(buf)? else {
            return self.select_word_at_primary(buf);
        };
        if needle.is_empty() {
            return Ok(false);
        }
        let text = buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?;
        let search_from = self
            .selections
            .iter()
            .filter_map(|sel| buf.char_to_byte(sel.ordered().1).ok().map(|b| b.0 as usize))
            .max()
            .unwrap_or(0);
        let next = find_next_wrapped(&text, &needle, search_from);
        let Some((s, e)) = next else {
            return Ok(false);
        };
        let sc = buf.byte_to_char(ByteOffset(s as u64))?;
        let ec = buf.byte_to_char(ByteOffset(e as u64))?;
        let new_sel = CursorSelection {
            anchor: sc,
            head: ec,
            preferred_col: None,
        };
        if self
            .selections
            .iter()
            .any(|cur| cur.ordered() == new_sel.ordered())
        {
            return Ok(false);
        }
        self.try_add_cursor(new_sel, limit)?;
        Ok(true)
    }

    /// Skips the last-added occurrence and moves to the next wrapped match (`Primary+K Primary+D`).
    pub fn skip_next_match(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        if self.selections.len() <= 1 {
            return Ok(false);
        }
        let Some(needle) = self.primary_text(buf)? else {
            return Ok(false);
        };
        let last_end = self
            .selections
            .last()
            .and_then(|sel| buf.char_to_byte(sel.ordered().1).ok().map(|b| b.0 as usize))
            .unwrap_or(0);
        self.selections.pop();
        if self.primary >= self.selections.len() {
            self.primary = self.selections.len() - 1;
        }
        let text = buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?;
        let Some((s, e)) = find_next_wrapped(&text, &needle, last_end) else {
            return Ok(false);
        };
        let sc = buf.byte_to_char(ByteOffset(s as u64))?;
        let ec = buf.byte_to_char(ByteOffset(e as u64))?;
        let candidate = CursorSelection {
            anchor: sc,
            head: ec,
            preferred_col: None,
        };
        if !self
            .selections
            .iter()
            .any(|cur| cur.ordered() == candidate.ordered())
        {
            self.selections.push(candidate);
            self.normalize();
        }
        Ok(true)
    }

    /// Selects all non-overlapping matches of the primary selection's text up to `limit`.
    ///
    /// Selects the word under the primary caret first when the primary selection is empty.
    pub fn select_all_matches(
        &mut self,
        buf: &RopeBuffer,
        limit: usize,
    ) -> Result<usize, BufferError> {
        let needle = match self.primary_text(buf)? {
            Some(n) => n,
            None => {
                if !self.select_word_at_primary(buf)? {
                    return Ok(0);
                }
                let Some(n) = self.primary_text(buf)? else {
                    return Ok(0);
                };
                n
            }
        };
        if needle.is_empty() {
            return Ok(0);
        }
        let cap = limit.clamp(1, MAX_MULTI_CURSOR_LIMIT);
        let text = buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?;
        let mut cursor = 0usize;
        let mut found = Vec::new();
        while let Some(rel) = text[cursor..].find(&needle) {
            let s = cursor + rel;
            let e = s + needle.len();
            let sc = buf.byte_to_char(ByteOffset(s as u64))?;
            let ec = buf.byte_to_char(ByteOffset(e as u64))?;
            found.push(CursorSelection {
                anchor: sc,
                head: ec,
                preferred_col: None,
            });
            if found.len() > cap {
                return Err(BufferError::CursorLimitExceeded { limit: cap });
            }
            cursor = e.max(s + 1);
        }
        if found.is_empty() {
            return Ok(0);
        }
        self.primary = 0;
        self.selections = found;
        self.normalize_with_cap(cap);
        Ok(self.selections.len())
    }

    /// Splits each multi-line selection into one selection per line (`Primary+Shift+L`).
    pub fn split_selection_into_lines(
        &mut self,
        buf: &RopeBuffer,
        limit: usize,
    ) -> Result<(), BufferError> {
        let cap = limit.clamp(1, MAX_MULTI_CURSOR_LIMIT);
        let mut split = Vec::new();
        for sel in &self.selections {
            let (start_ch, end_ch) = sel.ordered();
            let sb = buf.char_to_byte(start_ch)?.0;
            let eb = buf.char_to_byte(end_ch)?.0;
            let text = buf.slice_utf8(ByteOffset(sb)..ByteOffset(eb))?;
            if !text.contains('\n') {
                split.push(*sel);
                continue;
            }
            let mut offset = sb;
            for segment in text.split('\n') {
                let seg_end = offset + segment.len() as u64;
                // The `\r` of a CRLF line break stays outside the selection.
                let body = segment.strip_suffix('\r').unwrap_or(segment);
                let sc = buf.byte_to_char(ByteOffset(offset))?;
                let ec = buf.byte_to_char(ByteOffset(offset + body.len() as u64))?;
                split.push(CursorSelection {
                    anchor: sc,
                    head: ec,
                    preferred_col: None,
                });
                if split.len() > cap {
                    return Err(BufferError::CursorLimitExceeded { limit: cap });
                }
                offset = seg_end.saturating_add(1);
            }
        }
        self.primary = 0;
        self.selections = split;
        self.normalize_with_cap(cap);
        Ok(())
    }

    /// Builds column box selections across `start_line..=end_line` between `col_start..=col_end`.
    ///
    /// Clamps short lines to line end (before `\n`) and keeps tab characters as single units.
    pub fn column_box_select(
        buf: &RopeBuffer,
        start_line: u64,
        end_line: u64,
        col_start: usize,
        col_end: usize,
        limit: usize,
    ) -> Result<Self, BufferError> {
        let cap = limit.clamp(1, MAX_MULTI_CURSOR_LIMIT);
        let lo_line = start_line.min(end_line);
        let hi_line = start_line.max(end_line);
        let lo_col = col_start.min(col_end);
        let hi_col = col_start.max(col_end);
        let mut sels = Vec::new();
        let mut line_start_byte = 0u64;
        for line_idx in 0..=hi_line {
            let Some(line_text) = buf.line_utf8(line_idx) else {
                break;
            };
            let trimmed = line_text.strip_suffix('\n').unwrap_or(&line_text);
            let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
            if line_idx >= lo_line {
                let s_char = buf.byte_to_char(ByteOffset(line_start_byte))?;
                let line_chars = trimmed.chars().count();
                let a = s_char.0.saturating_add(lo_col.min(line_chars) as u64);
                let b = s_char.0.saturating_add(hi_col.min(line_chars) as u64);
                sels.push(CursorSelection {
                    anchor: CharOffset(a),
                    head: CharOffset(b),
                    preferred_col: None,
                });
                if sels.len() > cap {
                    return Err(BufferError::CursorLimitExceeded { limit: cap });
                }
            }
            line_start_byte = line_start_byte.saturating_add(line_text.len() as u64);
        }
        if sels.is_empty() {
            sels.push(CursorSelection::caret(CharOffset(0)));
        }
        let mut state = Self {
            primary: 0,
            selections: sels,
        };
        state.normalize_with_cap(cap);
        Ok(state)
    }

    /// Collapses multiple cursors or an active selection down to one caret at the primary head.
    pub fn collapse_to_primary(&mut self) -> bool {
        if self.selections.is_empty() {
            return false;
        }
        if self.selections.len() == 1 && self.selections[0].is_empty() {
            return false;
        }
        let head = self
            .selections
            .get(self.primary)
            .map(|s| s.head)
            .unwrap_or(self.selections[0].head);
        self.primary = 0;
        self.selections = vec![CursorSelection::caret(head)];
        true
    }

    /// Returns a selection spanning the full buffer contents.
    pub fn select_all(buf: &RopeBuffer) -> Self {
        Self::new(CursorSelection {
            anchor: CharOffset(0),
            head: buf.len_chars(),
            preferred_col: None,
        })
    }

    /// Builds non-overlapping insert/replace edits across all cursors and computes post-edit carets.
    pub fn build_insert_edits(
        &self,
        buf: &RopeBuffer,
        text: &str,
        advance_chars: usize,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let insert_chars = text.chars().count();
        let adv = advance_chars.min(insert_chars) as i128;
        let insert_i128 = insert_chars as i128;
        let mut edits = Vec::with_capacity(norm.selections.len());
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        let mut delta: i128 = 0;
        for sel in &norm.selections {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            edits.push(TextEdit {
                range: sb..eb,
                replacement: text.to_owned(),
            });
            let new_pos = (sc.0 as i128 + delta + adv).max(0) as u64;
            after_sels.push(CursorSelection::caret(CharOffset(new_pos)));
            delta = delta
                .saturating_add(insert_i128)
                .saturating_sub(ec.0.saturating_sub(sc.0) as i128);
        }
        let primary = norm.primary.min(after_sels.len().saturating_sub(1));
        Ok((
            edits,
            Self {
                primary,
                selections: after_sels,
            },
        ))
    }

    /// Builds non-overlapping backward-delete edits across all cursors and computes post-edit carets.
    pub fn build_backspace_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        self.build_delete_direction_edits(buf, false)
    }

    /// Builds non-overlapping forward-delete edits across all cursors and computes post-edit carets.
    pub fn build_delete_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        self.build_delete_direction_edits(buf, true)
    }

    /// A caret removes one UAX #29 grapheme cluster, so `\r\n` goes as one unit.
    /// A Delete caret inside a range that an earlier caret deletes makes no edit.
    fn build_delete_direction_edits(
        &self,
        buf: &RopeBuffer,
        forward: bool,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let len_chars = buf.len_chars();
        let mut edits: Vec<TextEdit> = Vec::new();
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        let mut delta: i128 = 0;
        let mut prev_del_end = CharOffset(0);
        for sel in &norm.selections {
            let (sc, ec) = sel.ordered();
            let (mut del_s, del_e) = if sc < ec {
                (sc, ec)
            } else if forward {
                if ec.0 < len_chars.0 && ec.0 >= prev_del_end.0 {
                    (ec, buf.next_grapheme(ec)?)
                } else {
                    (ec, ec)
                }
            } else if sc.0 > 0 {
                (buf.prev_grapheme(sc)?, sc)
            } else {
                (sc, sc)
            };
            if del_s.0 < prev_del_end.0 {
                del_s = prev_del_end;
            }
            let new_pos = if del_s.0 < del_e.0 {
                let sb = buf.char_to_byte(del_s)?;
                let eb = buf.char_to_byte(del_e)?;
                if let Some(prev) = edits.last_mut()
                    && prev.range.end == sb
                {
                    prev.range.end = eb;
                } else {
                    edits.push(TextEdit {
                        range: sb..eb,
                        replacement: String::new(),
                    });
                }
                let pos = (del_s.0 as i128 + delta).max(0) as u64;
                delta = delta.saturating_sub(del_e.0.saturating_sub(del_s.0) as i128);
                prev_del_end = del_e;
                pos
            } else {
                (del_s.0 as i128 + delta).max(0) as u64
            };
            after_sels.push(CursorSelection::caret(CharOffset(new_pos)));
        }
        let mut after = Self {
            primary: norm.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Returns unique sorted 0-based line indices touched by any cursor or selection.
    ///
    /// Excludes the trailing line of a non-empty selection ending strictly at column 0.
    pub fn touched_lines(&self, buf: &RopeBuffer) -> Result<Vec<u64>, BufferError> {
        let mut lines = Vec::new();
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            let start_line = buf.byte_to_line(sb)?;
            let mut end_line = buf.byte_to_line(eb)?;
            if !sel.is_empty()
                && end_line > start_line
                && let Some(r) = buf.line_byte_range(end_line)
                && eb == r.start
            {
                end_line -= 1;
            }
            for ln in start_line..=end_line {
                lines.push(ln);
            }
        }
        lines.sort_unstable();
        lines.dedup();
        Ok(lines)
    }

    /// Toggles line comments across all touched lines using `prefix` (e.g. `"//"`, `"#"`).
    pub fn build_toggle_comment_edits(
        &self,
        buf: &RopeBuffer,
        prefix: &str,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        if prefix.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        let lines = self.touched_lines(buf)?;
        if lines.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        struct LineInfo {
            range_start: ByteOffset,
            body_len: usize,
            indent_bytes: usize,
            is_blank: bool,
            has_prefix: bool,
            remove_bytes: usize,
        }
        let mut infos = Vec::with_capacity(lines.len());
        let mut non_blank_count = 0usize;
        let mut all_commented = true;
        let mut min_indent = usize::MAX;
        for &ln in &lines {
            let Some(r) = buf.line_byte_range(ln) else {
                continue;
            };
            let raw = buf.slice_utf8(r.clone())?;
            let body = strip_eol(&raw);
            let indent_bytes = body
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            let rest = &body[indent_bytes..];
            let is_blank = rest.is_empty();
            let has_prefix = rest.starts_with(prefix);
            let remove_bytes = if has_prefix {
                let after = &rest[prefix.len()..];
                prefix.len() + usize::from(after.starts_with(' '))
            } else {
                0
            };
            if !is_blank {
                non_blank_count += 1;
                if !has_prefix {
                    all_commented = false;
                }
                if indent_bytes < min_indent {
                    min_indent = indent_bytes;
                }
            }
            infos.push(LineInfo {
                range_start: r.start,
                body_len: body.len(),
                indent_bytes,
                is_blank,
                has_prefix,
                remove_bytes,
            });
        }
        let uncomment = non_blank_count > 0 && all_commented;
        let target_col = if min_indent == usize::MAX {
            0
        } else {
            min_indent
        };
        let comment_insert = format!("{prefix} ");
        let mut edits = Vec::new();
        let mut shifts: Vec<(u64, u64, i128)> = Vec::new();
        for info in infos {
            if uncomment {
                if !info.has_prefix {
                    continue;
                }
                let s = ByteOffset(info.range_start.0.saturating_add(info.indent_bytes as u64));
                let e = ByteOffset(s.0.saturating_add(info.remove_bytes as u64));
                let sc = buf.byte_to_char(s)?.0;
                let ec = buf.byte_to_char(e)?.0;
                edits.push(TextEdit {
                    range: s..e,
                    replacement: String::new(),
                });
                shifts.push((sc, ec, -((ec.saturating_sub(sc)) as i128)));
            } else {
                if non_blank_count > 0 && info.is_blank {
                    continue;
                }
                let col = target_col.min(info.body_len);
                let s = ByteOffset(info.range_start.0.saturating_add(col as u64));
                let sc = buf.byte_to_char(s)?.0;
                edits.push(TextEdit {
                    range: s..s,
                    replacement: comment_insert.clone(),
                });
                shifts.push((sc, sc, comment_insert.chars().count() as i128));
            }
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Toggles block comments (`open` / `close`) around each selection, or the trimmed line
    /// content for empty carets (inserting `"{open}  {close}"` on blank lines).
    pub fn build_toggle_block_comment_edits(
        &self,
        buf: &RopeBuffer,
        open: &str,
        close: &str,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        if open.is_empty() || close.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        let open_chars: Vec<char> = open.chars().collect();
        let close_chars: Vec<char> = close.chars().collect();
        let open_len = open_chars.len();
        let close_len = close_chars.len();
        let total = buf.len_chars().0 as usize;

        let mut normalized = self.clone();
        normalized.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let mut order: Vec<usize> = (0..normalized.selections.len()).collect();
        order.sort_by_key(|&i| normalized.selections[i].ordered().0.0);

        let mut edits = Vec::new();
        let mut next_sels = Vec::with_capacity(order.len());
        let mut delta: i128 = 0;

        for idx in order {
            let sel = normalized.selections[idx];
            let (mut sc, mut ec) = sel.ordered();
            let was_empty = sc == ec;
            let mut blank_insert = false;
            if was_empty {
                let sb = buf.char_to_byte(sc)?;
                let line = buf.byte_to_line(sb)? as usize;
                let line_start = buf.rope.line_to_char(line);
                let line_end = if line + 1 < buf.len_lines() as usize {
                    buf.rope.line_to_char(line + 1)
                } else {
                    total
                };
                let mut body_end = line_end;
                while body_end > line_start {
                    let ch = buf.rope.char(body_end - 1);
                    if ch == '\n' || ch == '\r' {
                        body_end -= 1;
                    } else {
                        break;
                    }
                }
                let mut ts = line_start;
                while ts < body_end && buf.rope.char(ts).is_whitespace() {
                    ts += 1;
                }
                let mut te = body_end;
                while te > ts && buf.rope.char(te - 1).is_whitespace() {
                    te -= 1;
                }
                if ts == te {
                    blank_insert = true;
                } else {
                    sc = CharOffset(ts as u64);
                    ec = CharOffset(te as u64);
                }
            }

            let s_idx = (sc.0 as usize).min(total);
            let e_idx = (ec.0 as usize).min(total);

            if blank_insert {
                let replacement = format!("{open}  {close}");
                let rep_chars = replacement.chars().count() as i128;
                let sb = buf.char_to_byte(CharOffset(s_idx as u64))?;
                edits.push(TextEdit {
                    range: sb..sb,
                    replacement,
                });
                let new_caret =
                    CharOffset((s_idx as i128 + delta + open_len as i128 + 1).max(0) as u64);
                next_sels.push(CursorSelection::caret(new_caret));
                delta = delta.saturating_add(rep_chars);
                continue;
            }

            let selected: Vec<char> = buf.rope.slice(s_idx..e_idx).chars().collect();
            let inside_wrapped = selected.len() >= open_len + close_len
                && selected[..open_len] == open_chars[..]
                && selected[selected.len() - close_len..] == close_chars[..];
            let outside_exact = !inside_wrapped
                && s_idx >= open_len
                && e_idx + close_len <= total
                && buf
                    .rope
                    .slice(s_idx - open_len..s_idx)
                    .chars()
                    .eq(open_chars.iter().copied())
                && buf
                    .rope
                    .slice(e_idx..e_idx + close_len)
                    .chars()
                    .eq(close_chars.iter().copied());
            let outside_padded = !inside_wrapped
                && !outside_exact
                && s_idx > open_len
                && e_idx + close_len < total
                && buf.rope.char(s_idx - 1) == ' '
                && buf.rope.char(e_idx) == ' '
                && buf
                    .rope
                    .slice(s_idx - 1 - open_len..s_idx - 1)
                    .chars()
                    .eq(open_chars.iter().copied())
                && buf
                    .rope
                    .slice(e_idx + 1..e_idx + 1 + close_len)
                    .chars()
                    .eq(close_chars.iter().copied());

            if inside_wrapped {
                let mut inner_start = open_len;
                let mut inner_end = selected.len() - close_len;
                if inner_end >= inner_start + 2
                    && selected[inner_start] == ' '
                    && selected[inner_end - 1] == ' '
                {
                    inner_start += 1;
                    inner_end -= 1;
                }
                let replacement: String = selected[inner_start..inner_end].iter().collect();
                let rep_chars = replacement.chars().count() as i128;
                let orig_chars = (e_idx - s_idx) as i128;
                let sb = buf.char_to_byte(CharOffset(s_idx as u64))?;
                let eb = buf.char_to_byte(CharOffset(e_idx as u64))?;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement,
                });
                let new_start = CharOffset((s_idx as i128 + delta).max(0) as u64);
                let new_end = CharOffset((s_idx as i128 + delta + rep_chars).max(0) as u64);
                next_sels.push(CursorSelection {
                    anchor: new_start,
                    head: new_end,
                    preferred_col: None,
                });
                delta = delta.saturating_add(rep_chars - orig_chars);
            } else if outside_exact || outside_padded {
                let pad = usize::from(outside_padded);
                let rep_start = s_idx - open_len - pad;
                let rep_end = e_idx + close_len + pad;
                let replacement = buf.rope.slice(s_idx..e_idx).to_string();
                let rep_chars = replacement.chars().count() as i128;
                let orig_chars = (rep_end - rep_start) as i128;
                let sb = buf.char_to_byte(CharOffset(rep_start as u64))?;
                let eb = buf.char_to_byte(CharOffset(rep_end as u64))?;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement,
                });
                let new_start = CharOffset((rep_start as i128 + delta).max(0) as u64);
                let new_end = CharOffset((rep_start as i128 + delta + rep_chars).max(0) as u64);
                next_sels.push(CursorSelection {
                    anchor: new_start,
                    head: new_end,
                    preferred_col: None,
                });
                delta = delta.saturating_add(rep_chars - orig_chars);
            } else {
                let body: String = selected.iter().collect();
                let replacement = format!("{open} {body} {close}");
                let rep_chars = replacement.chars().count() as i128;
                let orig_chars = (e_idx - s_idx) as i128;
                let sb = buf.char_to_byte(CharOffset(s_idx as u64))?;
                let eb = buf.char_to_byte(CharOffset(e_idx as u64))?;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement,
                });
                let inner_offset = open_len as i128 + 1;
                let new_start = CharOffset((s_idx as i128 + delta + inner_offset).max(0) as u64);
                let new_end =
                    CharOffset((s_idx as i128 + delta + inner_offset + orig_chars).max(0) as u64);
                next_sels.push(CursorSelection {
                    anchor: new_start,
                    head: new_end,
                    preferred_col: None,
                });
                delta = delta.saturating_add(rep_chars - orig_chars);
            }
        }

        edits.sort_by_key(|e| std::cmp::Reverse(e.range.start.0));
        let mut after = Self {
            selections: next_sels,
            primary: normalized
                .primary
                .min(normalized.selections.len().saturating_sub(1)),
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Duplicates each non-empty selection in place, or each empty caret's full line below.
    pub fn build_duplicate_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let eol = match buf.encoding().line_ending {
            LineEnding::Lf => "\n",
            LineEnding::Crlf => "\r\n",
        };
        let eol_chars = eol.chars().count() as u64;
        let mut edits: Vec<TextEdit> = Vec::new();
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        let mut seen_dup_lines = std::collections::BTreeSet::new();
        let mut delta: i128 = 0;

        for sel in &norm.selections {
            let (sc, ec) = sel.ordered();
            if sc < ec {
                let sb = buf.char_to_byte(sc)?;
                let eb = buf.char_to_byte(ec)?;
                let slice = buf.slice_utf8(sb..eb)?;
                let len_c = slice.chars().count() as u64;
                if let Some(prev) = edits.last_mut()
                    && prev.range.start == eb
                    && prev.range.end == eb
                {
                    prev.replacement.push_str(&slice);
                } else {
                    edits.push(TextEdit {
                        range: eb..eb,
                        replacement: slice,
                    });
                }
                let new_start = (ec.0 as i128 + delta).max(0) as u64;
                let new_end = new_start.saturating_add(len_c);
                after_sels.push(CursorSelection {
                    anchor: CharOffset(new_start),
                    head: CharOffset(new_end),
                    preferred_col: None,
                });
                delta = delta.saturating_add(len_c as i128);
            } else {
                let sb = buf.char_to_byte(sc)?;
                let ln = buf.byte_to_line(sb)?;
                let Some(r) = buf.line_byte_range(ln) else {
                    continue;
                };
                let raw = buf.slice_utf8(r.clone())?;
                let body = strip_eol(&raw);
                let body_end = ByteOffset(r.start.0.saturating_add(body.len() as u64));
                let body_chars = body.chars().count() as u64;
                let inserted_chars = body_chars.saturating_add(eol_chars);
                let new_caret = (sc.0 as i128 + delta + inserted_chars as i128).max(0) as u64;
                if seen_dup_lines.insert(ln) {
                    let rep = format!("{eol}{body}");
                    if let Some(prev) = edits.last_mut()
                        && prev.range.start == body_end
                        && prev.range.end == body_end
                    {
                        prev.replacement.push_str(&rep);
                    } else {
                        edits.push(TextEdit {
                            range: body_end..body_end,
                            replacement: rep,
                        });
                    }
                    delta = delta.saturating_add(inserted_chars as i128);
                }
                after_sels.push(CursorSelection::caret(CharOffset(new_caret)));
            }
        }
        let mut after = Self {
            primary: norm.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Deletes all full lines touched by any cursor or selection.
    pub fn build_delete_line_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let lines = self.touched_lines(buf)?;
        if lines.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        let line_count = buf.len_lines();
        let runs = contiguous_runs(&lines);
        let mut edits: Vec<TextEdit> = Vec::new();
        let mut after_sels = Vec::with_capacity(runs.len());
        let mut delta: i128 = 0;

        for (run_start, run_end) in runs {
            let Some(first_r) = buf.line_byte_range(run_start) else {
                continue;
            };
            let Some(last_r) = buf.line_byte_range(run_end) else {
                continue;
            };
            let mut s = first_r.start;
            let e = last_r.end;
            let last_raw = buf.slice_utf8(last_r)?;
            if run_end + 1 == line_count
                && run_start > 0
                && !last_raw.ends_with('\n')
                && let Some(prev_r) = buf.line_byte_range(run_start - 1)
            {
                let prev_raw = buf.slice_utf8(prev_r.clone())?;
                let prev_body = strip_eol(&prev_raw);
                s = ByteOffset(prev_r.start.0.saturating_add(prev_body.len() as u64));
            }
            let sc = buf.byte_to_char(s)?.0;
            let ec = buf.byte_to_char(e)?.0;
            let pos = (sc as i128 + delta).max(0) as u64;
            if let Some(prev) = edits.last_mut()
                && prev.range.end >= s
            {
                prev.range.end = prev.range.end.max(e);
            } else {
                edits.push(TextEdit {
                    range: s..e,
                    replacement: String::new(),
                });
            }
            delta = delta.saturating_sub(ec.saturating_sub(sc) as i128);
            after_sels.push(CursorSelection::caret(CharOffset(pos)));
        }
        let new_len = (buf.len_chars().0 as i128 + delta).max(0) as u64;
        for sel in &mut after_sels {
            if sel.anchor.0 > new_len {
                sel.anchor = CharOffset(new_len);
            }
            if sel.head.0 > new_len {
                sel.head = CharOffset(new_len);
            }
        }
        let mut after = Self {
            primary: 0,
            selections: if after_sels.is_empty() {
                vec![CursorSelection::caret(CharOffset(0))]
            } else {
                after_sels
            },
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Swaps each contiguous block of touched lines up or down by one line.
    pub fn build_swap_lines_edits(
        &self,
        buf: &RopeBuffer,
        move_up: bool,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let lines = self.touched_lines(buf)?;
        if lines.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        let line_count = buf.len_lines();
        let eol = match buf.encoding().line_ending {
            LineEnding::Lf => "\n",
            LineEnding::Crlf => "\r\n",
        };
        let eol_chars = eol.chars().count() as i128;
        let runs = contiguous_runs(&lines);
        let mut edits: Vec<TextEdit> = Vec::new();
        let mut line_shifts: Vec<(u64, u64, i128)> = Vec::new();
        let mut last_end = ByteOffset(0);

        for (b_start, b_end) in runs {
            if move_up {
                if b_start == 0 {
                    continue;
                }
                let n_idx = b_start - 1;
                let Some(n_r) = buf.line_byte_range(n_idx) else {
                    continue;
                };
                if n_r.start < last_end {
                    continue;
                }
                let Some(b_end_r) = buf.line_byte_range(b_end) else {
                    continue;
                };
                let c_start = n_r.start;
                let c_end = b_end_r.end;
                let n_raw = buf.slice_utf8(n_r.clone())?;
                let n_body = strip_eol(&n_raw);
                let b_raw = buf.slice_utf8(n_r.end..c_end)?;
                let has_trailing_eol = b_raw.ends_with('\n');
                let b_body = strip_eol(&b_raw);
                let mut rep =
                    String::with_capacity(b_body.len() + eol.len() + n_body.len() + eol.len());
                rep.push_str(b_body);
                rep.push_str(eol);
                rep.push_str(n_body);
                if has_trailing_eol {
                    rep.push_str(eol);
                }
                edits.push(TextEdit {
                    range: c_start..c_end,
                    replacement: rep,
                });
                let n_chars = n_body.chars().count() as i128 + eol_chars;
                let b_start_c = buf.byte_to_char(n_r.end)?.0;
                let b_end_c = buf.byte_to_char(c_end)?.0;
                line_shifts.push((b_start_c, b_end_c, -n_chars));
                last_end = c_end;
            } else {
                if b_end + 1 >= line_count {
                    continue;
                }
                let n_idx = b_end + 1;
                let Some(b_start_r) = buf.line_byte_range(b_start) else {
                    continue;
                };
                if b_start_r.start < last_end {
                    continue;
                }
                let Some(n_r) = buf.line_byte_range(n_idx) else {
                    continue;
                };
                let c_start = b_start_r.start;
                let c_end = n_r.end;
                let b_raw = buf.slice_utf8(c_start..n_r.start)?;
                let b_body = strip_eol(&b_raw);
                let n_raw = buf.slice_utf8(n_r.clone())?;
                let has_trailing_eol = n_raw.ends_with('\n');
                let n_body = strip_eol(&n_raw);
                let mut rep =
                    String::with_capacity(n_body.len() + eol.len() + b_body.len() + eol.len());
                rep.push_str(n_body);
                rep.push_str(eol);
                rep.push_str(b_body);
                if has_trailing_eol {
                    rep.push_str(eol);
                }
                edits.push(TextEdit {
                    range: c_start..c_end,
                    replacement: rep,
                });
                let n_chars = n_body.chars().count() as i128 + eol_chars;
                let b_start_c = buf.byte_to_char(c_start)?.0;
                let b_end_c = buf.byte_to_char(n_r.start)?.0;
                line_shifts.push((b_start_c, b_end_c, n_chars));
                last_end = c_end;
            }
        }
        if edits.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        let max_char = buf.len_chars().0 as i128;
        let map_pos = |pos: CharOffset| -> CharOffset {
            for &(s, e, d) in &line_shifts {
                if pos.0 >= s && pos.0 <= e {
                    return CharOffset((pos.0 as i128 + d).clamp(0, max_char) as u64);
                }
            }
            pos
        };
        let after_sels = self
            .selections
            .iter()
            .map(|sel| CursorSelection {
                anchor: map_pos(sel.anchor),
                head: map_pos(sel.head),
                preferred_col: None,
            })
            .collect();
        let mut after = Self {
            primary: self.primary,
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Inserts an indented blank line before (`Primary+Shift+Enter`) or after (`Primary+Enter`)
    /// each touched line.
    pub fn build_insert_line_edits(
        &self,
        buf: &RopeBuffer,
        before: bool,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let lines = self.touched_lines(buf)?;
        if lines.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        let eol = match buf.encoding().line_ending {
            LineEnding::Lf => "\n",
            LineEnding::Crlf => "\r\n",
        };
        let mut edits = Vec::with_capacity(lines.len());
        let mut after_sels = Vec::with_capacity(lines.len());
        let mut delta: i128 = 0;

        for &ln in &lines {
            let Some(r) = buf.line_byte_range(ln) else {
                continue;
            };
            let raw = buf.slice_utf8(r.clone())?;
            let body = strip_eol(&raw);
            let indent_bytes = body
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            let indent = &body[..indent_bytes];
            let indent_chars = indent.chars().count() as i128;
            if before {
                let rep = format!("{indent}{eol}");
                let rep_chars = rep.chars().count() as i128;
                let sc = buf.byte_to_char(r.start)?.0 as i128;
                edits.push(TextEdit {
                    range: r.start..r.start,
                    replacement: rep,
                });
                after_sels.push(CursorSelection::caret(CharOffset(
                    (sc + delta + indent_chars).max(0) as u64,
                )));
                delta = delta.saturating_add(rep_chars);
            } else {
                let end_b = ByteOffset(r.start.0.saturating_add(body.len() as u64));
                let rep = format!("{eol}{indent}");
                let rep_chars = rep.chars().count() as i128;
                let ec = buf.byte_to_char(end_b)?.0 as i128;
                edits.push(TextEdit {
                    range: end_b..end_b,
                    replacement: rep,
                });
                after_sels.push(CursorSelection::caret(CharOffset(
                    (ec + delta + rep_chars).max(0) as u64,
                )));
                delta = delta.saturating_add(rep_chars);
            }
        }
        let mut after = Self {
            primary: 0,
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Indents (`Primary+]`) or outdents (`Primary+[`) all touched lines by `indent_unit`.
    pub fn build_indent_edits(
        &self,
        buf: &RopeBuffer,
        indent: bool,
        indent_unit: &str,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        if indent_unit.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        let lines = self.touched_lines(buf)?;
        if lines.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        let multi_line = lines.len() > 1;
        let mut edits = Vec::new();
        let mut shifts: Vec<(u64, u64, i128)> = Vec::new();

        for &ln in &lines {
            let Some(r) = buf.line_byte_range(ln) else {
                continue;
            };
            let raw = buf.slice_utf8(r.clone())?;
            let body = strip_eol(&raw);
            if indent {
                if multi_line && body.is_empty() {
                    continue;
                }
                let sc = buf.byte_to_char(r.start)?.0;
                edits.push(TextEdit {
                    range: r.start..r.start,
                    replacement: indent_unit.to_owned(),
                });
                shifts.push((sc, sc, indent_unit.chars().count() as i128));
            } else {
                let mut remove = 0usize;
                if body.starts_with('\t') {
                    remove = 1;
                } else {
                    for b in body.bytes().take(indent_unit.len()) {
                        if b == b' ' {
                            remove += 1;
                        } else {
                            break;
                        }
                    }
                }
                if remove == 0 {
                    continue;
                }
                let e = ByteOffset(r.start.0.saturating_add(remove as u64));
                let sc = buf.byte_to_char(r.start)?.0;
                let ec = buf.byte_to_char(e)?.0;
                edits.push(TextEdit {
                    range: r.start..e,
                    replacement: String::new(),
                });
                shifts.push((sc, ec, -(ec.saturating_sub(sc) as i128)));
            }
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Joins each selection's lines (or the current line with the next line) with a single space.
    pub fn build_join_lines_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let line_count = buf.len_lines();
        if line_count <= 1 {
            return Ok((Vec::new(), self.clone()));
        }
        let mut boundaries = Vec::new();
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            let start_line = buf.byte_to_line(sb)?;
            let mut end_line = buf.byte_to_line(eb)?;
            if !sel.is_empty()
                && end_line > start_line
                && let Some(r) = buf.line_byte_range(end_line)
                && eb == r.start
            {
                end_line -= 1;
            }
            if start_line == end_line {
                if start_line + 1 < line_count {
                    boundaries.push(start_line);
                }
            } else {
                for ln in start_line..end_line {
                    boundaries.push(ln);
                }
            }
        }
        boundaries.sort_unstable();
        boundaries.dedup();
        if boundaries.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        let mut edits = Vec::with_capacity(boundaries.len());
        let mut shifts: Vec<(u64, u64, i128)> = Vec::new();
        for ln in boundaries {
            let (Some(r0), Some(r1)) = (buf.line_byte_range(ln), buf.line_byte_range(ln + 1))
            else {
                continue;
            };
            let raw0 = buf.slice_utf8(r0.clone())?;
            let body0 = strip_eol(&raw0);
            let s = ByteOffset(r0.start.0.saturating_add(body0.len() as u64));
            let raw1 = buf.slice_utf8(r1.clone())?;
            let body1 = strip_eol(&raw1);
            let ws1 = body1
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            let e = ByteOffset(r1.start.0.saturating_add(ws1 as u64));
            let is_blank1 = ws1 == body1.len();
            let rep = if is_blank1 { "" } else { " " };
            let sc = buf.byte_to_char(s)?.0;
            let ec = buf.byte_to_char(e)?.0;
            let rep_c = rep.chars().count() as i128;
            edits.push(TextEdit {
                range: s..e,
                replacement: rep.to_owned(),
            });
            shifts.push((sc, ec, rep_c - ec.saturating_sub(sc) as i128));
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Expands every selection to full line(s), advancing by one line on repeated invocations.
    pub fn expand_selection_to_line(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        let line_count = buf.len_lines() as usize;
        if line_count == 0 {
            return Ok(false);
        }
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let total_chars = buf.len_chars().0;
        let mut next = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            let start_line = buf.byte_to_line(sb)? as usize;
            let end_line = buf.byte_to_line(eb)? as usize;
            let start_line_ch = buf.rope.line_to_char(start_line) as u64;
            let end_line_ch = buf.rope.line_to_char(end_line) as u64;
            let target_end_line = if !sel.is_empty()
                && sc.0 == start_line_ch
                && ec.0 == end_line_ch
                && end_line > start_line
                && end_line < line_count
            {
                end_line
            } else if !sel.is_empty() && end_line > start_line && ec.0 == end_line_ch {
                end_line - 1
            } else {
                end_line
            };
            let new_end = if target_end_line + 1 < line_count {
                buf.rope.line_to_char(target_end_line + 1) as u64
            } else {
                total_chars
            };
            next.push(CursorSelection {
                anchor: CharOffset(start_line_ch),
                head: CharOffset(new_end),
                preferred_col: None,
            });
        }
        self.selections = next;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Expands every selection to contiguous lines with equal or deeper indentation.
    pub fn expand_selection_to_indentation(
        &mut self,
        buf: &RopeBuffer,
    ) -> Result<bool, BufferError> {
        let line_count = buf.len_lines() as usize;
        if line_count == 0 {
            return Ok(false);
        }
        let line_indent = |ln: usize| -> Option<usize> {
            let start = buf.rope.line_to_char(ln);
            let end = if ln + 1 < line_count {
                buf.rope.line_to_char(ln + 1)
            } else {
                buf.len_chars().0 as usize
            };
            let mut width = 0usize;
            for idx in start..end {
                match buf.rope.char(idx) {
                    ' ' => width = width.saturating_add(1),
                    '\t' => width = width.saturating_add(4),
                    '\n' | '\r' => return None,
                    _ => return Some(width),
                }
            }
            None
        };
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let total_chars = buf.len_chars().0;
        let mut next = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            let start_line = buf.byte_to_line(sb)? as usize;
            let mut end_line = buf.byte_to_line(eb)? as usize;
            let end_line_ch = buf.rope.line_to_char(end_line) as u64;
            if !sel.is_empty() && end_line > start_line && ec.0 == end_line_ch {
                end_line -= 1;
            }
            let target_indent = (start_line..=end_line)
                .filter_map(line_indent)
                .min()
                .unwrap_or(0);
            let mut top = start_line;
            while top > 0 {
                match line_indent(top - 1) {
                    None => top -= 1,
                    Some(w) if w >= target_indent => top -= 1,
                    Some(_) => break,
                }
            }
            while top < start_line && line_indent(top).is_none() {
                top += 1;
            }
            let mut bot = end_line;
            while bot + 1 < line_count {
                match line_indent(bot + 1) {
                    None => bot += 1,
                    Some(w) if w >= target_indent => bot += 1,
                    Some(_) => break,
                }
            }
            while bot > end_line && line_indent(bot).is_none() {
                bot -= 1;
            }
            let new_start = buf.rope.line_to_char(top) as u64;
            let new_end = if bot + 1 < line_count {
                buf.rope.line_to_char(bot + 1) as u64
            } else {
                total_chars
            };
            next.push(CursorSelection {
                anchor: CharOffset(new_start),
                head: CharOffset(new_end),
                preferred_col: None,
            });
        }
        self.selections = next;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Expands every selection to the innermost enclosing matching quote pair (`"`, `'`, `` ` ``).
    /// First call selects inside the quotes; second call includes the quote delimiters.
    pub fn expand_selection_to_quotes(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        const MAX_QUOTE_WINDOW: usize = 4_096;
        let line_count = buf.len_lines() as usize;
        if line_count == 0 {
            return Ok(false);
        }
        let total = buf.len_chars().0 as usize;
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let mut next = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let s_idx = (sc.0 as usize).min(total);
            let e_idx = (ec.0 as usize).min(total);
            let sb = buf.char_to_byte(CharOffset(s_idx as u64))?;
            let line = buf.byte_to_line(sb)? as usize;
            let line_start = buf.rope.line_to_char(line);
            let line_end = if line + 1 < line_count {
                buf.rope.line_to_char(line + 1)
            } else {
                total
            };
            let win_start = line_start.max(s_idx.saturating_sub(MAX_QUOTE_WINDOW));
            let win_end = line_end.min(e_idx.saturating_add(MAX_QUOTE_WINDOW));
            let window: Vec<char> = buf.rope.slice(win_start..win_end).chars().collect();

            let mut pairs: Vec<(usize, usize)> = Vec::new();
            let mut open_quote: Option<(char, usize)> = None;
            let mut i = 0usize;
            while i < window.len() {
                let ch = window[i];
                if ch == '\\' && i + 1 < window.len() {
                    i += 2;
                    continue;
                }
                if ch == '"' || ch == '\'' || ch == '`' {
                    match open_quote {
                        None => open_quote = Some((ch, win_start + i)),
                        Some((q, oi)) if q == ch => {
                            pairs.push((oi, win_start + i));
                            open_quote = None;
                        }
                        Some(_) => {}
                    }
                }
                i += 1;
            }

            let mut best: Option<(usize, usize)> = None;
            for (oi, ci) in pairs {
                let inside = s_idx > oi && e_idx <= ci;
                let exact_inner = s_idx == oi + 1 && e_idx == ci;
                if inside && !exact_inner {
                    best = Some((oi + 1, ci));
                } else if exact_inner {
                    best = Some((oi, ci + 1));
                }
            }

            if let Some((ns, ne)) = best {
                next.push(CursorSelection {
                    anchor: CharOffset(ns as u64),
                    head: CharOffset(ne as u64),
                    preferred_col: None,
                });
            } else {
                next.push(*sel);
            }
        }
        self.selections = next;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Inverts all non-empty selected character spans across `[0, len_chars)`.
    /// Selects the entire buffer when no text is selected, or collapses to `0` when full.
    pub fn invert_selection(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        let total = buf.len_chars().0 as usize;
        if total == 0 {
            return Ok(false);
        }
        let before_sels = self.selections.clone();
        let before_primary = self.primary;

        let mut spans: Vec<(usize, usize)> = self
            .selections
            .iter()
            .filter_map(|sel| {
                let (sc, ec) = sel.ordered();
                let s = (sc.0 as usize).min(total);
                let e = (ec.0 as usize).min(total);
                (s < e).then_some((s, e))
            })
            .collect();
        if spans.is_empty() {
            self.selections = vec![CursorSelection {
                anchor: CharOffset(0),
                head: CharOffset(total as u64),
                preferred_col: None,
            }];
            self.primary = 0;
            return Ok(self.selections != before_sels || self.primary != before_primary);
        }
        spans.sort_unstable_by_key(|r| r.0);
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
        for (s, e) in spans {
            if let Some(last) = merged.last_mut()
                && s <= last.1
            {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        let mut gaps = Vec::with_capacity(merged.len() + 1);
        let mut cursor = 0usize;
        for (s, e) in merged {
            if cursor < s {
                gaps.push(CursorSelection {
                    anchor: CharOffset(cursor as u64),
                    head: CharOffset(s as u64),
                    preferred_col: None,
                });
            }
            cursor = e;
        }
        if cursor < total {
            gaps.push(CursorSelection {
                anchor: CharOffset(cursor as u64),
                head: CharOffset(total as u64),
                preferred_col: None,
            });
        }
        self.selections = if gaps.is_empty() {
            vec![CursorSelection::caret(CharOffset(0))]
        } else {
            gaps
        };
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Expands every selection to its enclosing contiguous paragraph (non-blank or blank run).
    pub fn expand_selection_to_paragraph(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        let line_count = buf.len_lines() as usize;
        if line_count == 0 {
            return Ok(false);
        }
        let is_blank_line = |ln: usize| -> bool {
            let start = buf.rope.line_to_char(ln);
            let end = if ln + 1 < line_count {
                buf.rope.line_to_char(ln + 1)
            } else {
                buf.len_chars().0 as usize
            };
            (start..end).all(|i| buf.rope.char(i).is_whitespace())
        };
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let total_chars = buf.len_chars().0;
        let mut next = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            let start_line = buf.byte_to_line(sb)? as usize;
            let mut end_line = buf.byte_to_line(eb)? as usize;
            let end_line_ch = buf.rope.line_to_char(end_line) as u64;
            if !sel.is_empty() && end_line > start_line && ec.0 == end_line_ch {
                end_line -= 1;
            }
            let target_blank = is_blank_line(start_line);
            let mut top = start_line;
            while top > 0 && is_blank_line(top - 1) == target_blank {
                top -= 1;
            }
            let mut bot = end_line;
            while bot + 1 < line_count && is_blank_line(bot + 1) == target_blank {
                bot += 1;
            }
            let new_start = buf.rope.line_to_char(top) as u64;
            let new_end = if bot + 1 < line_count {
                buf.rope.line_to_char(bot + 1) as u64
            } else {
                total_chars
            };
            next.push(CursorSelection {
                anchor: CharOffset(new_start),
                head: CharOffset(new_end),
                preferred_col: None,
            });
        }
        self.selections = next;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Expands every selection to its enclosing word (or contiguous punctuation run if non-word).
    pub fn expand_selection_to_word(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        let total = buf.len_chars().0 as usize;
        if total == 0 {
            return Ok(false);
        }
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let mut next = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let mut ws = (sc.0 as usize).min(total);
            let mut we = (ec.0 as usize).min(total);
            if ws == we {
                let adj_word = (ws > 0 && is_word_char(buf.rope.char(ws - 1)))
                    || (we < total && is_word_char(buf.rope.char(we)));
                if adj_word {
                    while ws > 0 && is_word_char(buf.rope.char(ws - 1)) {
                        ws -= 1;
                    }
                    while we < total && is_word_char(buf.rope.char(we)) {
                        we += 1;
                    }
                } else {
                    let is_punct = |c: char| !is_word_char(c) && !c.is_whitespace();
                    while ws > 0 && is_punct(buf.rope.char(ws - 1)) {
                        ws -= 1;
                    }
                    while we < total && is_punct(buf.rope.char(we)) {
                        we += 1;
                    }
                }
            } else {
                while ws > 0 && is_word_char(buf.rope.char(ws - 1)) {
                    ws -= 1;
                }
                while we < total && is_word_char(buf.rope.char(we)) {
                    we += 1;
                }
            }
            next.push(CursorSelection {
                anchor: CharOffset(ws as u64),
                head: CharOffset(we as u64),
                preferred_col: None,
            });
        }
        self.selections = next;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Replaces each selection (in ascending document order) with `start + i * step`.
    pub fn build_insert_sequence_edits(
        &self,
        buf: &RopeBuffer,
        start: i64,
        step: i64,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let total = buf.len_chars().0 as usize;
        let mut normalized = self.clone();
        normalized.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        if normalized.selections.is_empty() {
            return Ok((Vec::new(), normalized));
        }
        let mut ordered: Vec<(usize, usize)> = normalized
            .selections
            .iter()
            .map(|sel| {
                let (sc, ec) = sel.ordered();
                ((sc.0 as usize).min(total), (ec.0 as usize).min(total))
            })
            .collect();
        ordered.sort_unstable_by_key(|r| r.0);

        let mut edits = Vec::with_capacity(ordered.len());
        let mut next_sels = Vec::with_capacity(ordered.len());
        let mut delta: i128 = 0;
        for (i, (s_idx, e_idx)) in ordered.into_iter().enumerate() {
            let val =
                start.saturating_add(step.saturating_mul(i64::try_from(i).unwrap_or(i64::MAX)));
            let text = val.to_string();
            let rep_chars = text.chars().count() as i128;
            let orig_chars = (e_idx.saturating_sub(s_idx)) as i128;
            let sb = buf.char_to_byte(CharOffset(s_idx as u64))?;
            let eb = buf.char_to_byte(CharOffset(e_idx as u64))?;
            edits.push(TextEdit {
                range: sb..eb,
                replacement: text,
            });
            let caret = CharOffset((s_idx as i128 + delta + rep_chars).max(0) as u64);
            next_sels.push(CursorSelection::caret(caret));
            delta = delta.saturating_add(rep_chars - orig_chars);
        }
        edits.sort_by_key(|e| std::cmp::Reverse(e.range.start.0));
        let mut after = Self {
            selections: next_sels,
            primary: normalized
                .primary
                .min(normalized.selections.len().saturating_sub(1)),
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Captures the head offset of every normalized selection as Sublime marks.
    pub fn capture_marks(&self) -> Vec<CharOffset> {
        let mut normalized = self.clone();
        normalized.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        normalized.selections.iter().map(|s| s.head).collect()
    }

    /// Extends each selection anchor to its paired mark while keeping the head fixed.
    pub fn select_to_marks(&mut self, buf: &RopeBuffer, marks: &[CharOffset]) -> bool {
        if marks.is_empty() || self.selections.is_empty() {
            return false;
        }
        let max_c = buf.len_chars();
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        for (idx, sel) in self.selections.iter_mut().enumerate() {
            let mark = marks.get(idx).copied().unwrap_or(marks[0]).min(max_c);
            sel.anchor = mark;
            sel.preferred_col = None;
        }
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        self.selections != before_sels || self.primary != before_primary
    }

    /// Swaps each caret with its paired mark position and returns `true` when marks existed.
    pub fn swap_with_marks(&mut self, buf: &RopeBuffer, marks: &mut Vec<CharOffset>) -> bool {
        if marks.is_empty() || self.selections.is_empty() {
            return false;
        }
        let max_c = buf.len_chars();
        let new_marks: Vec<CharOffset> =
            self.selections.iter().map(|s| s.head.min(max_c)).collect();
        let next_sels: Vec<CursorSelection> = self
            .selections
            .iter()
            .enumerate()
            .map(|(idx, _)| {
                let mark = marks.get(idx).copied().unwrap_or(marks[0]).min(max_c);
                CursorSelection::caret(mark)
            })
            .collect();
        *marks = new_marks;
        self.selections = next_sels;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        true
    }

    /// Deletes the span between each caret head and its paired mark.
    pub fn build_delete_to_marks_edits(
        &self,
        buf: &RopeBuffer,
        marks: &[CharOffset],
    ) -> Result<Option<(Vec<TextEdit>, Self)>, BufferError> {
        if marks.is_empty() || self.selections.is_empty() {
            return Ok(None);
        }
        let max_c = buf.len_chars();
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for (idx, sel) in self.selections.iter().enumerate() {
            let m = marks.get(idx).copied().unwrap_or(marks[0]).min(max_c).0;
            let h = sel.head.min(max_c).0;
            if m != h {
                ranges.push((m.min(h), m.max(h)));
            }
        }
        if ranges.is_empty() {
            return Ok(None);
        }
        build_merged_delete_batch(buf, self.primary, &ranges).map(Some)
    }

    /// Pastes text at every selection while re-indenting multi-line content to the target line.
    pub fn build_paste_and_indent_edits(
        &self,
        buf: &RopeBuffer,
        text: &str,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        if !text.contains('\n') {
            return self.build_paste_edits_with_cursors(buf, text);
        }
        let lines: Vec<&str> = text
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        let min_indent = lines
            .iter()
            .filter(|l| !l.trim().is_empty())
            .map(|l| leading_indent_char_count(l))
            .min()
            .unwrap_or(0);
        let nl = if buf.encoding().line_ending == LineEnding::Crlf {
            "\r\n"
        } else {
            "\n"
        };
        let total = buf.len_chars().0 as usize;
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let mut edits = Vec::with_capacity(norm.selections.len());
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        let mut delta: i128 = 0;

        for sel in &norm.selections {
            let (sc, ec) = sel.ordered();
            let line_idx = buf.rope.char_to_line((sc.0 as usize).min(total));
            let line_slice = buf.rope.line(line_idx);
            let target_indent: String = line_slice
                .chars()
                .take_while(|c| matches!(c, ' ' | '\t'))
                .collect();
            let line_start_char = buf.rope.line_to_char(line_idx) as u64;
            let at_line_start = sc.0 == line_start_char;

            let mut replacement = String::new();
            for (idx, line) in lines.iter().enumerate() {
                if idx == 0 {
                    let stripped = strip_leading_indent_chars(line, min_indent);
                    if at_line_start && !stripped.is_empty() {
                        replacement.push_str(&target_indent);
                    }
                    replacement.push_str(stripped);
                } else {
                    replacement.push_str(nl);
                    if !line.trim().is_empty() {
                        let stripped = strip_leading_indent_chars(line, min_indent);
                        replacement.push_str(&target_indent);
                        replacement.push_str(stripped);
                    }
                }
            }

            let rep_chars = replacement.chars().count() as i128;
            let orig_chars = ec.0.saturating_sub(sc.0) as i128;
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            edits.push(TextEdit {
                range: sb..eb,
                replacement,
            });
            let new_caret = (sc.0 as i128 + delta + rep_chars).max(0) as u64;
            after_sels.push(CursorSelection::caret(CharOffset(new_caret)));
            delta = delta.saturating_add(rep_chars - orig_chars);
        }

        edits.sort_by_key(|e| std::cmp::Reverse(e.range.start.0));
        let mut after = Self {
            primary: norm.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Inserts the closing HTML/XML/JSX tag matching the innermost unclosed open tag before each caret.
    pub fn build_close_tag_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<Option<(Vec<TextEdit>, Self)>, BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let mut edits = Vec::new();
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        let mut delta: i128 = 0;
        let mut inserted_any = false;

        for sel in &norm.selections {
            let (sc, ec) = sel.ordered();
            let scan_lo = (sc.0 as usize).saturating_sub(crate::folding::MAX_PAIR_SCAN_BYTES);
            let scan_hi = sc.0 as usize;
            let slice_text = buf.rope.slice(scan_lo..scan_hi).to_string();
            let tokens = scan_tag_tokens(scan_lo as u64, &slice_text);
            let mut close_stack: Vec<String> = Vec::new();
            let mut found_open: Option<String> = None;

            for tok in tokens.into_iter().rev() {
                match tok.kind {
                    TagKind::SelfClose => {}
                    TagKind::Close => close_stack.push(tok.name.to_ascii_lowercase()),
                    TagKind::Open => {
                        let lower = tok.name.to_ascii_lowercase();
                        if is_void_html_tag(&lower) {
                            continue;
                        }
                        if close_stack.last().map(String::as_str) == Some(lower.as_str()) {
                            close_stack.pop();
                        } else {
                            found_open = Some(tok.name);
                            break;
                        }
                    }
                }
            }

            if let Some(tag_name) = found_open {
                let replacement = format!("</{tag_name}>");
                let rep_chars = replacement.chars().count() as i128;
                let orig_chars = ec.0.saturating_sub(sc.0) as i128;
                let sb = buf.char_to_byte(sc)?;
                let eb = buf.char_to_byte(ec)?;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement,
                });
                let new_caret = (sc.0 as i128 + delta + rep_chars).max(0) as u64;
                after_sels.push(CursorSelection::caret(CharOffset(new_caret)));
                delta = delta.saturating_add(rep_chars - orig_chars);
                inserted_any = true;
            } else {
                let s = (sc.0 as i128 + delta).max(0) as u64;
                let e = (ec.0 as i128 + delta).max(0) as u64;
                after_sels.push(CursorSelection {
                    anchor: CharOffset(s),
                    head: CharOffset(e),
                    preferred_col: None,
                });
            }
        }

        if !inserted_any {
            return Ok(None);
        }
        edits.sort_by_key(|e| std::cmp::Reverse(e.range.start.0));
        let mut after = Self {
            primary: norm.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(Some((edits, after)))
    }

    /// Expands each selection progressively from inner tag content to the full enclosing tag pair.
    pub fn expand_selection_to_tag(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        let total = buf.len_chars().0 as usize;
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let mut next = Vec::with_capacity(self.selections.len());

        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let scan_lo = (sc.0 as usize).saturating_sub(crate::folding::MAX_PAIR_SCAN_BYTES);
            let scan_hi = (ec.0 as usize)
                .saturating_add(crate::folding::MAX_PAIR_SCAN_BYTES)
                .min(total);
            let slice_text = buf.rope.slice(scan_lo..scan_hi).to_string();
            let tokens = scan_tag_tokens(scan_lo as u64, &slice_text);
            let mut open_stack: Vec<TagToken> = Vec::new();
            let mut pairs: Vec<(u64, u64, u64, u64)> = Vec::new();

            for tok in tokens {
                match tok.kind {
                    TagKind::SelfClose => {}
                    TagKind::Open => {
                        if !is_void_html_tag(&tok.name.to_ascii_lowercase()) {
                            open_stack.push(tok);
                        }
                    }
                    TagKind::Close => {
                        let lower = tok.name.to_ascii_lowercase();
                        if let Some(pos) = open_stack
                            .iter()
                            .rposition(|o| o.name.to_ascii_lowercase() == lower)
                        {
                            let open = open_stack.remove(pos);
                            open_stack.truncate(pos);
                            pairs.push((
                                open.start_char,
                                open.end_char,
                                tok.start_char,
                                tok.end_char,
                            ));
                        }
                    }
                }
            }

            let mut enclosing: Vec<(u64, u64, u64, u64)> = pairs
                .into_iter()
                .filter(|&(os, _, _, ce)| os <= sc.0 && ec.0 <= ce)
                .collect();
            enclosing.sort_by_key(|&(os, _, _, ce)| (ce.saturating_sub(os), os));

            let mut target = *sel;
            for &(os, oe, cs, ce) in &enclosing {
                if sc.0 > oe || ec.0 < cs {
                    target = CursorSelection {
                        anchor: CharOffset(oe),
                        head: CharOffset(cs),
                        preferred_col: None,
                    };
                    break;
                }
                if (sc.0, ec.0) != (os, ce) {
                    target = CursorSelection {
                        anchor: CharOffset(os),
                        head: CharOffset(ce),
                        preferred_col: None,
                    };
                    break;
                }
            }
            next.push(target);
        }

        self.selections = next;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Wraps each selection in `<tag>...</tag>` and selects both tag names for live renaming.
    pub fn build_wrap_with_tag_edits(
        &self,
        buf: &RopeBuffer,
        tag: &str,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let valid_tag = !tag.is_empty()
            && is_tag_name_start(tag.as_bytes()[0])
            && tag.bytes().all(is_tag_name_char);
        let safe_tag = if valid_tag { tag } else { "p" };
        let tag_chars = safe_tag.chars().count() as i128;
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let mut edits = Vec::with_capacity(norm.selections.len());
        let mut after_sels = Vec::with_capacity(norm.selections.len().saturating_mul(2));
        let mut delta: i128 = 0;

        for sel in &norm.selections {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            let inner = buf.slice_utf8(sb..eb)?;
            let inner_chars = ec.0.saturating_sub(sc.0) as i128;
            let replacement = format!("<{safe_tag}>{inner}</{safe_tag}>");
            edits.push(TextEdit {
                range: sb..eb,
                replacement,
            });
            let open_s = (sc.0 as i128 + delta + 1).max(0) as u64;
            let open_e = open_s.saturating_add(tag_chars as u64);
            let close_s = open_e
                .saturating_add(1)
                .saturating_add(inner_chars as u64)
                .saturating_add(2);
            let close_e = close_s.saturating_add(tag_chars as u64);
            after_sels.push(CursorSelection {
                anchor: CharOffset(open_s),
                head: CharOffset(open_e),
                preferred_col: None,
            });
            after_sels.push(CursorSelection {
                anchor: CharOffset(close_s),
                head: CharOffset(close_e),
                preferred_col: None,
            });
            delta = delta.saturating_add(2 * tag_chars + 5);
        }

        edits.sort_by_key(|e| std::cmp::Reverse(e.range.start.0));
        let mut after = Self {
            primary: 0,
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Swaps `anchor` and `head` on every non-empty selection.
    pub fn flip_selections(&mut self) -> bool {
        let mut flipped = false;
        for sel in &mut self.selections {
            if !sel.is_empty() {
                std::mem::swap(&mut sel.anchor, &mut sel.head);
                sel.preferred_col = None;
                flipped = true;
            }
        }
        flipped
    }

    /// Pads the first cursor on each distinct line with spaces to align with the rightmost column.
    pub fn build_align_cursors_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<Option<(Vec<TextEdit>, Self)>, BufferError> {
        const MAX_ALIGN_PAD: u64 = 512;
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        if norm.selections.len() < 2 {
            return Ok(None);
        }
        let total = buf.len_chars().0 as usize;
        let mut seen_lines = std::collections::BTreeSet::new();
        let mut line_targets: Vec<(usize, u64, u64)> = Vec::new();
        for (idx, sel) in norm.selections.iter().enumerate() {
            let sc = sel.ordered().0;
            let line_idx = buf.rope.char_to_line((sc.0 as usize).min(total));
            if seen_lines.insert(line_idx) {
                let line_start = buf.rope.line_to_char(line_idx) as u64;
                let col = sc.0.saturating_sub(line_start);
                line_targets.push((idx, sc.0, col));
            }
        }
        if line_targets.len() < 2 {
            return Ok(None);
        }
        let target_col = line_targets.iter().map(|t| t.2).max().unwrap_or(0);
        let mut pad_by_pos: std::collections::BTreeMap<u64, u64> =
            std::collections::BTreeMap::new();
        let mut any_pad = false;
        for (_, pos, col) in line_targets {
            let pad = target_col.saturating_sub(col).min(MAX_ALIGN_PAD);
            if pad > 0 {
                pad_by_pos.insert(pos, pad);
                any_pad = true;
            }
        }
        if !any_pad {
            return Ok(None);
        }

        let mut edits = Vec::with_capacity(pad_by_pos.len());
        for (&pos, &pad) in &pad_by_pos {
            let sb = buf.char_to_byte(CharOffset(pos))?;
            edits.push(TextEdit {
                range: sb..sb,
                replacement: " ".repeat(pad as usize),
            });
        }
        let shift = |off: u64| -> u64 {
            let add: u64 = pad_by_pos
                .range(..=off)
                .map(|(_, &p)| p)
                .fold(0u64, u64::saturating_add);
            off.saturating_add(add)
        };
        let after_sels: Vec<CursorSelection> = norm
            .selections
            .iter()
            .map(|sel| CursorSelection {
                anchor: CharOffset(shift(sel.anchor.0)),
                head: CharOffset(shift(sel.head.0)),
                preferred_col: None,
            })
            .collect();
        edits.sort_by_key(|e| std::cmp::Reverse(e.range.start.0));
        let mut after = Self {
            primary: norm.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(Some((edits, after)))
    }

    /// Increments or decrements the integer at each cursor or selection by `step`.
    pub fn build_increment_number_edits(
        &self,
        buf: &RopeBuffer,
        step: i64,
    ) -> Result<Option<(Vec<TextEdit>, Self)>, BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let total = buf.len_chars().0 as usize;
        let mut edits = Vec::new();
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        let mut delta: i128 = 0;
        let mut changed_any = false;

        for sel in &norm.selections {
            let (sc, ec) = sel.ordered();
            let found = if sc < ec {
                let sb = buf.char_to_byte(sc)?;
                let eb = buf.char_to_byte(ec)?;
                let raw = buf.slice_utf8(sb..eb)?;
                is_signed_int_token(&raw).then_some((sc.0, ec.0, raw))
            } else {
                find_number_at_caret(buf, sc.0 as usize, total)
            };

            if let Some((ns, ne, raw)) = found
                && let Ok(cur) = raw.parse::<i128>()
            {
                let next_val = cur.saturating_add(i128::from(step));
                let replacement = if next_val >= 0 && raw.starts_with('0') && raw.len() > 1 {
                    format!("{next_val:0>width$}", width = raw.len())
                } else {
                    next_val.to_string()
                };
                let rep_chars = replacement.chars().count() as i128;
                let orig_chars = ne.saturating_sub(ns) as i128;
                let sb = buf.char_to_byte(CharOffset(ns))?;
                let eb = buf.char_to_byte(CharOffset(ne))?;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement,
                });
                let new_s = (ns as i128 + delta).max(0) as u64;
                let new_e = (new_s as i128 + rep_chars).max(0) as u64;
                after_sels.push(CursorSelection {
                    anchor: CharOffset(new_s),
                    head: CharOffset(new_e),
                    preferred_col: None,
                });
                delta = delta.saturating_add(rep_chars - orig_chars);
                changed_any = true;
            } else {
                let a = (sel.anchor.0 as i128 + delta).max(0) as u64;
                let h = (sel.head.0 as i128 + delta).max(0) as u64;
                after_sels.push(CursorSelection {
                    anchor: CharOffset(a),
                    head: CharOffset(h),
                    preferred_col: None,
                });
            }
        }

        if !changed_any {
            return Ok(None);
        }
        edits.sort_by_key(|e| std::cmp::Reverse(e.range.start.0));
        let mut after = Self {
            primary: norm.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(Some((edits, after)))
    }

    /// Evaluates arithmetic expressions across selections or substitutes `x` and cursor index `i`.
    pub fn build_arithmetic_edits(
        &self,
        buf: &RopeBuffer,
        override_expr: Option<&str>,
    ) -> Result<Option<(Vec<TextEdit>, Self)>, BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let mut edits = Vec::new();
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        let mut delta: i128 = 0;
        let mut changed_any = false;

        for (idx, sel) in norm.selections.iter().enumerate() {
            let (sc, ec) = sel.ordered();
            let result = match override_expr {
                Some(expr) => {
                    let x_val = if sc < ec {
                        let sb = buf.char_to_byte(sc)?;
                        let eb = buf.char_to_byte(ec)?;
                        let raw = buf.slice_utf8(sb..eb)?;
                        raw.trim().parse::<f64>().ok()
                    } else {
                        None
                    };
                    eval_arithmetic_expr(expr, x_val, idx)
                }
                None => {
                    if sc == ec {
                        None
                    } else {
                        let sb = buf.char_to_byte(sc)?;
                        let eb = buf.char_to_byte(ec)?;
                        let raw = buf.slice_utf8(sb..eb)?;
                        eval_arithmetic_expr(&raw, None, idx)
                    }
                }
            };

            if let Some(replacement) = result {
                let rep_chars = replacement.chars().count() as i128;
                let orig_chars = ec.0.saturating_sub(sc.0) as i128;
                let sb = buf.char_to_byte(sc)?;
                let eb = buf.char_to_byte(ec)?;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement,
                });
                let new_s = (sc.0 as i128 + delta).max(0) as u64;
                let new_e = (new_s as i128 + rep_chars).max(0) as u64;
                after_sels.push(CursorSelection {
                    anchor: CharOffset(new_s),
                    head: CharOffset(new_e),
                    preferred_col: None,
                });
                delta = delta.saturating_add(rep_chars - orig_chars);
                changed_any = true;
            } else {
                let a = (sel.anchor.0 as i128 + delta).max(0) as u64;
                let h = (sel.head.0 as i128 + delta).max(0) as u64;
                after_sels.push(CursorSelection {
                    anchor: CharOffset(a),
                    head: CharOffset(h),
                    preferred_col: None,
                });
            }
        }

        if !changed_any {
            return Ok(None);
        }
        edits.sort_by_key(|e| std::cmp::Reverse(e.range.start.0));
        let mut after = Self {
            primary: norm.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(Some((edits, after)))
    }

    /// Adds a new caret directly above (`up == true`) or below (`up == false`) the extreme cursor.
    pub fn add_cursor_vertical(
        &mut self,
        buf: &RopeBuffer,
        up: bool,
        limit: usize,
    ) -> Result<bool, BufferError> {
        let line_count = buf.len_lines() as usize;
        if line_count <= 1 || self.selections.is_empty() {
            return Ok(false);
        }
        let anchor_sel = if up {
            self.selections.iter().min_by_key(|s| s.head.0)
        } else {
            self.selections.iter().max_by_key(|s| s.head.0)
        };
        let Some(sel) = anchor_sel.copied() else {
            return Ok(false);
        };
        let head_idx = sel.head.0.min(buf.len_chars().0) as usize;
        let cur_line = buf.rope.char_to_line(head_idx);
        let target_line = if up {
            match cur_line.checked_sub(1) {
                Some(ln) => ln,
                None => return Ok(false),
            }
        } else if cur_line + 1 < line_count {
            cur_line + 1
        } else {
            return Ok(false);
        };
        let cur_line_start = buf.rope.line_to_char(cur_line);
        let cur_col = head_idx.saturating_sub(cur_line_start);
        let want_col = sel.preferred_col.map(|c| c as usize).unwrap_or(cur_col);
        let target_start = buf.rope.line_to_char(target_line);
        let target_content_len = line_content_chars_at(buf, target_line);
        let target_char =
            CharOffset(target_start.saturating_add(want_col.min(target_content_len)) as u64);
        let before_len = self.selections.len();
        self.try_add_cursor(
            CursorSelection {
                anchor: target_char,
                head: target_char,
                preferred_col: Some(u32::try_from(want_col).unwrap_or(u32::MAX)),
            },
            limit,
        )?;
        Ok(self.selections.len() != before_len)
    }

    /// Moves every cursor by one word boundary forward or backward, optionally extending selection.
    pub fn move_word(
        &mut self,
        buf: &RopeBuffer,
        forward: bool,
        extend: bool,
    ) -> Result<bool, BufferError> {
        let total = buf.len_chars().0 as usize;
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        for sel in &mut self.selections {
            let idx = (sel.head.0 as usize).min(total);
            let idx = if forward {
                step_word_forward(&buf.rope, idx, total)
            } else {
                step_word_backward(&buf.rope, idx)
            };
            let new_head = CharOffset(idx as u64);
            sel.head = new_head;
            if !extend {
                sel.anchor = new_head;
            }
            sel.preferred_col = None;
        }
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Deletes one word (or subword) left or right at each empty caret, or deletes each
    /// non-empty selection directly. Merges overlapping or touching ranges safely.
    pub fn build_delete_word_edits(
        &self,
        buf: &RopeBuffer,
        forward: bool,
        subword: bool,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let total = buf.len_chars().0 as usize;
        let mut normalized = self.clone();
        normalized.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);

        let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(normalized.selections.len());
        for sel in &normalized.selections {
            let (sc, ec) = sel.ordered();
            let s_idx = (sc.0 as usize).min(total);
            let e_idx = (ec.0 as usize).min(total);
            let (rs, re) = if s_idx < e_idx {
                (s_idx, e_idx)
            } else if forward {
                let next = if subword {
                    step_subword_forward(&buf.rope, s_idx, total)
                } else {
                    step_word_forward(&buf.rope, s_idx, total)
                };
                (s_idx, next)
            } else {
                let prev = if subword {
                    step_subword_backward(&buf.rope, s_idx)
                } else {
                    step_word_backward(&buf.rope, s_idx)
                };
                (prev, s_idx)
            };
            if rs < re {
                ranges.push((rs, re));
            }
        }
        if ranges.is_empty() {
            return Ok((Vec::new(), normalized));
        }
        ranges.sort_unstable_by_key(|r| r.0);
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
        for (rs, re) in ranges {
            if let Some(last) = merged.last_mut()
                && rs <= last.1
            {
                last.1 = last.1.max(re);
            } else {
                merged.push((rs, re));
            }
        }

        let mut edits = Vec::with_capacity(merged.len());
        let mut next_sels = Vec::with_capacity(merged.len());
        let mut delta: i128 = 0;
        for (rs, re) in merged {
            let sb = buf.char_to_byte(CharOffset(rs as u64))?;
            let eb = buf.char_to_byte(CharOffset(re as u64))?;
            edits.push(TextEdit {
                range: sb..eb,
                replacement: String::new(),
            });
            let caret = CharOffset((rs as i128 + delta).max(0) as u64);
            next_sels.push(CursorSelection::caret(caret));
            delta = delta.saturating_sub((re - rs) as i128);
        }
        edits.sort_by_key(|e| std::cmp::Reverse(e.range.start.0));
        let mut after = Self {
            selections: next_sels,
            primary: normalized
                .primary
                .min(normalized.selections.len().saturating_sub(1)),
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Extracts the primary selection text, or the word under the primary caret (`[A-Za-z0-9_]`).
    pub fn extract_find_target(&self, buf: &RopeBuffer) -> Result<Option<String>, BufferError> {
        let Some(sel) = self.selections.get(self.primary) else {
            return Ok(None);
        };
        let total = buf.len_chars().0 as usize;
        let (sc, ec) = sel.ordered();
        let mut s_idx = (sc.0 as usize).min(total);
        let mut e_idx = (ec.0 as usize).min(total);
        if s_idx == e_idx {
            while s_idx > 0 && is_word_char(buf.rope.char(s_idx - 1)) {
                s_idx -= 1;
            }
            while e_idx < total && is_word_char(buf.rope.char(e_idx)) {
                e_idx += 1;
            }
        }
        if s_idx == e_idx {
            return Ok(None);
        }
        let sb = buf.char_to_byte(CharOffset(s_idx as u64))?;
        let eb = buf.char_to_byte(CharOffset(e_idx as u64))?;
        Ok(Some(buf.slice_utf8(sb..eb)?))
    }

    /// Moves every cursor by one subword boundary (`camelCase`, `HTTPServer`, `snake_case`),
    /// optionally extending selection (`Ctrl+Alt+Left/Right`).
    pub fn move_subword(
        &mut self,
        buf: &RopeBuffer,
        forward: bool,
        extend: bool,
    ) -> Result<bool, BufferError> {
        let total = buf.len_chars().0 as usize;
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        for sel in &mut self.selections {
            let mut idx = (sel.head.0 as usize).min(total);
            if forward {
                idx = step_subword_forward(&buf.rope, idx, total);
            } else {
                idx = step_subword_backward(&buf.rope, idx);
            }
            let new_head = CharOffset(idx as u64);
            sel.head = new_head;
            if !extend {
                sel.anchor = new_head;
            }
            sel.preferred_col = None;
        }
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Jumps to the matching bracket (`select == false`) or expands selection to enclosing brackets.
    pub fn jump_to_matching_bracket(
        &mut self,
        buf: &RopeBuffer,
        select: bool,
    ) -> Result<bool, BufferError> {
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let len_chars = buf.len_chars().0;
        let mut next = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            if !select {
                let hb = buf.char_to_byte(sel.head)?;
                let matched = crate::folding::find_matching_bracket(buf, hb).or_else(|| {
                    if sel.head.0 > 0 {
                        let prev_b = buf.char_to_byte(CharOffset(sel.head.0 - 1)).ok()?;
                        crate::folding::find_matching_bracket(buf, prev_b)
                    } else {
                        None
                    }
                });
                if let Some(target_b) = matched {
                    let target_ch = buf.byte_to_char(target_b)?;
                    next.push(CursorSelection::caret(target_ch));
                } else {
                    next.push(*sel);
                }
            } else {
                let (sc, ec) = sel.ordered();
                if let Some((open_ch, close_ch)) =
                    find_enclosing_bracket_chars(buf, sc.0 as usize, ec.0 as usize)
                {
                    let inner_s = open_ch.saturating_add(1) as u64;
                    let inner_e = close_ch as u64;
                    let (new_s, new_e) = if sc.0 == inner_s && ec.0 == inner_e {
                        (
                            open_ch as u64,
                            close_ch.saturating_add(1).min(len_chars as usize) as u64,
                        )
                    } else {
                        (inner_s, inner_e)
                    };
                    next.push(CursorSelection {
                        anchor: CharOffset(new_s),
                        head: CharOffset(new_e),
                        preferred_col: None,
                    });
                } else {
                    next.push(*sel);
                }
            }
        }
        self.selections = next;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Transforms case across every selection (or word under caret when a selection is empty).
    pub fn build_case_transform_edits(
        &self,
        buf: &RopeBuffer,
        kind: CaseTransform,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(self.selections.len());
        let total = buf.len_chars().0 as usize;
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let (s, e) = if sc != ec {
                (sc.0, ec.0)
            } else {
                let idx = (sc.0 as usize).min(total);
                let mut ws = idx;
                while ws > 0 && is_word_char(buf.rope.char(ws - 1)) {
                    ws -= 1;
                }
                let mut we = idx;
                while we < total && is_word_char(buf.rope.char(we)) {
                    we += 1;
                }
                if ws == we {
                    continue;
                }
                (ws as u64, we as u64)
            };
            ranges.push((s, e));
        }
        ranges.sort_unstable();
        let mut deduped: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges {
            if let Some(prev) = deduped.last_mut()
                && s <= prev.1
            {
                prev.1 = prev.1.max(e);
            } else {
                deduped.push((s, e));
            }
        }
        let mut edits = Vec::new();
        let mut shifts = Vec::new();
        for (sc, ec) in deduped {
            let sb = buf.char_to_byte(CharOffset(sc))?;
            let eb = buf.char_to_byte(CharOffset(ec))?;
            let original = buf.slice_utf8(sb..eb)?;
            let transformed = transform_case_str(&original, kind);
            if transformed != original {
                let rep_chars = transformed.chars().count() as i128;
                let diff = rep_chars - ec.saturating_sub(sc) as i128;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement: transformed,
                });
                if diff != 0 {
                    shifts.push((sc, ec, diff));
                }
            }
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Applies a pure-Rust text codec across every selection (or word under caret when empty).
    ///
    /// For full-document formatting codecs (`JsonPretty`, `JsonMinify`, `JsonSortKeys`,
    /// `StripAnsi`, `Blake3Hex`), empty carets fall back to the entire buffer. Invalid decode
    /// targets are skipped without error or mutation.
    pub fn build_text_codec_edits(
        &self,
        buf: &RopeBuffer,
        op: TextCodecOp,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(self.selections.len());
        let total = buf.len_chars().0 as usize;
        let full_buf_fallback = self.selections.iter().all(CursorSelection::is_empty)
            && matches!(
                op,
                TextCodecOp::JsonPretty
                    | TextCodecOp::JsonMinify
                    | TextCodecOp::JsonSortKeys
                    | TextCodecOp::StripAnsi
                    | TextCodecOp::Blake3Hex
                    | TextCodecOp::StripHtmlTags
                    | TextCodecOp::NormalizeWhitespace
                    | TextCodecOp::QueryStringToJson
                    | TextCodecOp::JsonToQueryString
                    | TextCodecOp::AsciiFold
                    | TextCodecOp::StripPunctuation
                    | TextCodecOp::StripDigits
                    | TextCodecOp::KeepDigitsOnly
                    | TextCodecOp::ReverseWords
                    | TextCodecOp::StripMarkdown
                    | TextCodecOp::StripNonAscii
                    | TextCodecOp::CollapseSpaces
                    | TextCodecOp::ReverseCharsPerLine
                    | TextCodecOp::StripControlChars
                    | TextCodecOp::KeepLettersOnly
                    | TextCodecOp::KeepAlphanumeric
                    | TextCodecOp::SortWordsPerLine
                    | TextCodecOp::UniqueWordsPerLine
                    | TextCodecOp::SortWordsPerLineDesc
            );
        if full_buf_fallback {
            if total > 0 {
                ranges.push((0, total as u64));
            }
        } else {
            for sel in &self.selections {
                let (sc, ec) = sel.ordered();
                let (s, e) = if sc != ec {
                    let s = sc.0.min(total as u64);
                    let e = ec.0.min(total as u64);
                    if s == e {
                        continue;
                    }
                    (s, e)
                } else {
                    let idx = (sc.0 as usize).min(total);
                    let mut ws = idx;
                    while ws > 0 && is_word_char(buf.rope.char(ws - 1)) {
                        ws -= 1;
                    }
                    let mut we = idx;
                    while we < total && is_word_char(buf.rope.char(we)) {
                        we += 1;
                    }
                    if ws == we {
                        continue;
                    }
                    (ws as u64, we as u64)
                };
                ranges.push((s, e));
            }
        }
        ranges.sort_unstable();
        let mut deduped: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges {
            if let Some(prev) = deduped.last_mut()
                && s <= prev.1
            {
                prev.1 = prev.1.max(e);
            } else {
                deduped.push((s, e));
            }
        }
        let mut edits = Vec::new();
        let mut shifts = Vec::new();
        for (sc, ec) in deduped {
            let sb = buf.char_to_byte(CharOffset(sc))?;
            let eb = buf.char_to_byte(CharOffset(ec))?;
            let original = buf.slice_utf8(sb..eb)?;
            let Some(transformed) = apply_text_codec(&original, op) else {
                continue;
            };
            if transformed != original {
                let rep_chars = transformed.chars().count() as i128;
                let diff = rep_chars - ec.saturating_sub(sc) as i128;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement: transformed,
                });
                if diff != 0 {
                    shifts.push((sc, ec, diff));
                }
            }
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Cycles enclosing delimiter quotes (`"` -> `'` -> `` ` `` -> `"`) for each cursor/selection,
    /// unescaping the old quote and escaping the new quote inside the string body.
    pub fn build_cycle_quotes_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        const MAX_QUOTE_WINDOW: usize = 4_096;
        let total = buf.len_chars().0 as usize;
        let mut pairs: Vec<(usize, usize)> = Vec::new();
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let s = (sc.0 as usize).min(total);
            let e = (ec.0 as usize).min(total);
            let exact = if e.saturating_sub(s) >= 2 {
                let first = buf.rope.char(s);
                let last = buf.rope.char(e - 1);
                (matches!(first, '"' | '\'' | '`') && first == last).then_some((s, e - 1))
            } else {
                None
            };
            let found = exact.or_else(|| find_enclosing_quote_pair(buf, s, e, MAX_QUOTE_WINDOW));
            if let Some(pair) = found {
                pairs.push(pair);
            }
        }
        if pairs.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        pairs.sort_unstable();
        let mut deduped: Vec<(usize, usize)> = Vec::with_capacity(pairs.len());
        for (o, c) in pairs {
            if let Some(&(_, prev_c)) = deduped.last()
                && o <= prev_c
            {
                continue;
            }
            deduped.push((o, c));
        }
        let mut edits = Vec::with_capacity(deduped.len());
        let mut shifts = Vec::new();
        for (open_ch, close_ch) in deduped {
            if open_ch >= close_ch {
                continue;
            }
            let old_q = buf.rope.char(open_ch);
            let new_q = match old_q {
                '"' => '\'',
                '\'' => '`',
                _ => '"',
            };
            let sb = buf.char_to_byte(CharOffset(open_ch as u64))?;
            let eb = buf.char_to_byte(CharOffset((close_ch + 1) as u64))?;
            let inner_sb = buf.char_to_byte(CharOffset((open_ch + 1) as u64))?;
            let inner_eb = buf.char_to_byte(CharOffset(close_ch as u64))?;
            let inner = buf.slice_utf8(inner_sb..inner_eb)?;
            let rewritten = rewrite_quoted_body(&inner, old_q, new_q);
            let mut replacement = String::with_capacity(rewritten.len() + 2);
            replacement.push(new_q);
            replacement.push_str(&rewritten);
            replacement.push(new_q);
            let old_chars = (close_ch + 1 - open_ch) as i128;
            let new_chars = replacement.chars().count() as i128;
            edits.push(TextEdit {
                range: sb..eb,
                replacement,
            });
            if new_chars != old_chars {
                shifts.push((open_ch as u64, (close_ch + 1) as u64, new_chars - old_chars));
            }
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Collapses runs of two or more horizontal spaces/tabs to a single space.
    ///
    /// When all selections are empty, processes the full buffer while preserving leading line
    /// indentation and line endings.
    pub fn build_collapse_whitespace_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut ranges: Vec<(u64, u64)> = self
            .selections
            .iter()
            .filter_map(|sel| {
                let (sc, ec) = sel.ordered();
                (sc != ec).then_some((sc.0, ec.0))
            })
            .collect();
        if ranges.is_empty() {
            let full = buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?;
            let collapsed = collapse_horizontal_ws(&full, true);
            if collapsed == full {
                return Ok((Vec::new(), self.clone()));
            }
            let diff = collapsed.chars().count() as i128 - full.chars().count() as i128;
            let edits = vec![TextEdit {
                range: ByteOffset(0)..buf.len_bytes(),
                replacement: collapsed,
            }];
            let max_ch = buf
                .len_chars()
                .0
                .saturating_add_signed(diff.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
            let mut after = self.clone();
            for sel in &mut after.selections {
                sel.anchor = CharOffset(sel.anchor.0.min(max_ch));
                sel.head = CharOffset(sel.head.0.min(max_ch));
            }
            after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
            return Ok((edits, after));
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges {
            if let Some(prev) = merged.last_mut()
                && s <= prev.1
            {
                prev.1 = prev.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        let mut edits = Vec::new();
        let mut shifts = Vec::new();
        for (sc, ec) in merged {
            let sb = buf.char_to_byte(CharOffset(sc))?;
            let eb = buf.char_to_byte(CharOffset(ec))?;
            let original = buf.slice_utf8(sb..eb)?;
            let collapsed = collapse_horizontal_ws(&original, false);
            if collapsed != original {
                let diff = collapsed.chars().count() as i128 - ec.saturating_sub(sc) as i128;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement: collapsed,
                });
                if diff != 0 {
                    shifts.push((sc, ec, diff));
                }
            }
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Builds edits that remove the innermost matching delimiter pair around each selection.
    ///
    /// Checks exact wrapped selection, immediately surrounding delimiters, and then innermost
    /// enclosing brackets (`()`, `[]`, `{}`, `<>`) or quotes (`"`, `'`, `` ` ``).
    pub fn build_unwrap_delimiters_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        const MAX_QUOTE_WINDOW: usize = 4_096;
        let total = buf.len_chars().0 as usize;
        let mut delete_indices = std::collections::BTreeSet::new();
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let s = (sc.0 as usize).min(total);
            let e = (ec.0 as usize).min(total);
            let found = if e.saturating_sub(s) >= 2
                && is_matching_delimiter_pair(buf.rope.char(s), buf.rope.char(e - 1))
            {
                Some((s, e - 1))
            } else if s > 0
                && e < total
                && is_matching_delimiter_pair(buf.rope.char(s - 1), buf.rope.char(e))
            {
                Some((s - 1, e))
            } else {
                let br = find_enclosing_bracket_chars(buf, s, e);
                let qt = find_enclosing_quote_pair(buf, s, e, MAX_QUOTE_WINDOW);
                match (br, qt) {
                    (Some(b), Some(q)) => {
                        if b.0 > q.0 || (b.0 == q.0 && b.1 < q.1) {
                            Some(b)
                        } else {
                            Some(q)
                        }
                    }
                    (Some(b), None) => Some(b),
                    (None, Some(q)) => Some(q),
                    (None, None) => None,
                }
            };
            if let Some((open_idx, close_idx)) = found
                && open_idx < close_idx
            {
                delete_indices.insert(open_idx);
                delete_indices.insert(close_idx);
            }
        }
        if delete_indices.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        let mut edits = Vec::with_capacity(delete_indices.len());
        let mut shifts = Vec::with_capacity(delete_indices.len());
        for idx in delete_indices {
            let sb = buf.char_to_byte(CharOffset(idx as u64))?;
            let eb = buf.char_to_byte(CharOffset((idx + 1) as u64))?;
            edits.push(TextEdit {
                range: sb..eb,
                replacement: String::new(),
            });
            shifts.push((idx as u64, (idx + 1) as u64, -1i128));
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Toggles recognized opposite word pairs across each selection (or word under each caret),
    /// preserving source casing (`lower`, `Title`, or `UPPER`).
    pub fn build_toggle_word_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(self.selections.len());
        let total = buf.len_chars().0 as usize;
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let (s, e) = if sc != ec {
                (sc.0, ec.0)
            } else {
                let idx = (sc.0 as usize).min(total);
                let mut ws = idx;
                while ws > 0 && is_word_char(buf.rope.char(ws - 1)) {
                    ws -= 1;
                }
                let mut we = idx;
                while we < total && is_word_char(buf.rope.char(we)) {
                    we += 1;
                }
                if ws == we {
                    continue;
                }
                (ws as u64, we as u64)
            };
            ranges.push((s, e));
        }
        ranges.sort_unstable();
        let mut deduped: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges {
            if let Some(prev) = deduped.last_mut()
                && s <= prev.1
            {
                prev.1 = prev.1.max(e);
            } else {
                deduped.push((s, e));
            }
        }
        let mut edits = Vec::new();
        let mut shifts = Vec::new();
        for (sc, ec) in deduped {
            let sb = buf.char_to_byte(CharOffset(sc))?;
            let eb = buf.char_to_byte(CharOffset(ec))?;
            let original = buf.slice_utf8(sb..eb)?;
            if let Some(toggled) = toggle_word_str(&original)
                && toggled != original
            {
                let rep_chars = toggled.chars().count() as i128;
                let diff = rep_chars - ec.saturating_sub(sc) as i128;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement: toggled,
                });
                if diff != 0 {
                    shifts.push((sc, ec, diff));
                }
            }
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Sorts (`reverse == false`) or reverses (`reverse == true`) the texts of non-overlapping
    /// multi-cursor selections in document order while updating selection spans.
    pub fn build_sort_selections_edits(
        &self,
        buf: &RopeBuffer,
        reverse: bool,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut raw: Vec<(u64, u64, bool)> = self
            .selections
            .iter()
            .map(|sel| {
                let (sc, ec) = sel.ordered();
                (sc.0, ec.0, sel.head >= sel.anchor)
            })
            .collect();
        raw.sort_by_key(|&(sc, ec, _)| (sc, ec));
        let mut items: Vec<(u64, u64, bool)> = Vec::with_capacity(raw.len());
        for (sc, ec, forward) in raw {
            if let Some(&(_, prev_ec, _)) = items.last()
                && sc < prev_ec
            {
                continue;
            }
            items.push((sc, ec, forward));
        }
        if items.len() < 2 {
            return Ok((Vec::new(), self.clone()));
        }
        let mut texts = Vec::with_capacity(items.len());
        for &(sc, ec, _) in &items {
            let sb = buf.char_to_byte(CharOffset(sc))?;
            let eb = buf.char_to_byte(CharOffset(ec))?;
            texts.push(buf.slice_utf8(sb..eb)?);
        }
        if texts.iter().all(String::is_empty) {
            return Ok((Vec::new(), self.clone()));
        }
        let mut target = texts.clone();
        if reverse {
            target.reverse();
        } else {
            target.sort();
        }
        if target == texts {
            return Ok((Vec::new(), self.clone()));
        }
        let mut edits = Vec::new();
        let mut after_sels = Vec::with_capacity(items.len());
        let mut delta: i128 = 0;
        for ((sc, ec, forward), (orig, rep)) in items.into_iter().zip(texts.into_iter().zip(target))
        {
            let new_start = (sc as i128 + delta).max(0) as u64;
            let rep_chars = rep.chars().count() as u64;
            let new_end = new_start.saturating_add(rep_chars);
            if rep != orig {
                let sb = buf.char_to_byte(CharOffset(sc))?;
                let eb = buf.char_to_byte(CharOffset(ec))?;
                delta = delta.saturating_add(rep_chars as i128 - ec.saturating_sub(sc) as i128);
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement: rep,
                });
            }
            after_sels.push(CursorSelection {
                anchor: if forward {
                    CharOffset(new_start)
                } else {
                    CharOffset(new_end)
                },
                head: if forward {
                    CharOffset(new_end)
                } else {
                    CharOffset(new_start)
                },
                preferred_col: None,
            });
        }
        let mut after = Self {
            primary: self.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Toggles a trailing `suffix` character (for example `,` or `;`) on every non-blank
    /// touched line, preserving trailing horizontal whitespace.
    pub fn build_toggle_line_suffix_edits(
        &self,
        buf: &RopeBuffer,
        suffix: char,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let lines = self.touched_lines(buf)?;
        let mut edits = Vec::new();
        let mut shifts = Vec::new();
        for ln in lines {
            let line_idx = ln as usize;
            let line_start_ch = buf.rope.line_to_char(line_idx);
            let mut trimmed_len = line_content_chars_at(buf, line_idx);
            while trimmed_len > 0 {
                let ch = buf.rope.char(line_start_ch + trimmed_len - 1);
                if ch == ' ' || ch == '\t' {
                    trimmed_len -= 1;
                } else {
                    break;
                }
            }
            if trimmed_len == 0 {
                continue;
            }
            let last_ch_idx = line_start_ch + trimmed_len - 1;
            if buf.rope.char(last_ch_idx) == suffix {
                let sb = buf.char_to_byte(CharOffset(last_ch_idx as u64))?;
                let eb = buf.char_to_byte(CharOffset((last_ch_idx + 1) as u64))?;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement: String::new(),
                });
                shifts.push((last_ch_idx as u64, (last_ch_idx + 1) as u64, -1i128));
            } else {
                let ins_ch = (last_ch_idx + 1) as u64;
                let ins_b = buf.char_to_byte(CharOffset(ins_ch))?;
                edits.push(TextEdit {
                    range: ins_b..ins_b,
                    replacement: suffix.to_string(),
                });
                shifts.push((ins_ch, ins_ch, 1i128));
            }
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Aligns the first standalone occurrence of `delim` (e.g. `=` skipping `==`/`!=`/`<=`/`>=`/`=>`,
    /// or `:` skipping `::`) across touched lines, or the contiguous matching block around a single
    /// empty caret (capped at `4_096` lines).
    pub fn build_align_on_delimiter_edits(
        &self,
        buf: &RopeBuffer,
        delim: char,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        const MAX_ALIGN_LINES: usize = 4_096;
        let total_lines = buf.len_lines() as usize;
        if total_lines == 0 {
            return Ok((Vec::new(), self.clone()));
        }
        let target_lines: Vec<u64> = if self.selections.len() == 1 && self.selections[0].is_empty()
        {
            let cur_ch = (self.selections[0].head.0 as usize).min(buf.len_chars().0 as usize);
            let cur_ln = buf.rope.char_to_line(cur_ch);
            let Some(cur_line_str) = buf.line_utf8(cur_ln as u64) else {
                return Ok((Vec::new(), self.clone()));
            };
            if find_align_delim_char_col(&cur_line_str, delim).is_none() {
                return Ok((Vec::new(), self.clone()));
            }
            let mut start_ln = cur_ln;
            let mut end_ln = cur_ln;
            while start_ln > 0 && end_ln - start_ln + 1 < MAX_ALIGN_LINES {
                let prev = start_ln - 1;
                let Some(s) = buf.line_utf8(prev as u64) else {
                    break;
                };
                if s.trim().is_empty() || find_align_delim_char_col(&s, delim).is_none() {
                    break;
                }
                start_ln = prev;
            }
            while end_ln + 1 < total_lines && end_ln - start_ln + 1 < MAX_ALIGN_LINES {
                let next = end_ln + 1;
                let Some(s) = buf.line_utf8(next as u64) else {
                    break;
                };
                if s.trim().is_empty() || find_align_delim_char_col(&s, delim).is_none() {
                    break;
                }
                end_ln = next;
            }
            (start_ln..=end_ln).map(|ln| ln as u64).collect()
        } else {
            self.touched_lines(buf)?
        };
        let mut matches: Vec<(u64, usize, usize)> = Vec::new();
        for ln in target_lines {
            let Some(line_str) = buf.line_utf8(ln) else {
                continue;
            };
            if let Some(col) = find_align_delim_char_col(&line_str, delim) {
                let line_start_ch = buf.rope.line_to_char(ln as usize);
                matches.push((ln, line_start_ch, col));
            }
        }
        if matches.len() < 2 {
            return Ok((Vec::new(), self.clone()));
        }
        let max_col = matches.iter().map(|&(_, _, c)| c).max().unwrap_or(0);
        let mut edits = Vec::new();
        let mut shifts = Vec::new();
        for &(_, line_start_ch, col) in &matches {
            if col < max_col {
                let pad = max_col - col;
                let ins_ch = (line_start_ch + col) as u64;
                let ins_byte = buf.char_to_byte(CharOffset(ins_ch))?;
                edits.push(TextEdit {
                    range: ins_byte..ins_byte,
                    replacement: " ".repeat(pad),
                });
                shifts.push((ins_ch, ins_ch, pad as i128));
            }
        }
        let after = self.shift_selections(&shifts);
        Ok((edits, after))
    }

    /// Removes secondary cursors whose selected text duplicates an earlier selection.
    ///
    /// Returns the number of dropped cursors.
    pub fn deduplicate_selections_by_text(
        &mut self,
        buf: &RopeBuffer,
    ) -> Result<usize, BufferError> {
        if self.selections.len() < 2 {
            return Ok(0);
        }
        let before = self.selections.len();
        let mut seen = std::collections::BTreeSet::new();
        let mut kept = Vec::with_capacity(before);
        let mut new_primary = 0usize;
        for (idx, sel) in self.selections.iter().copied().enumerate() {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            let text = buf.slice_utf8(sb..eb)?;
            if seen.insert(text) {
                if idx == self.primary {
                    new_primary = kept.len();
                }
                kept.push(sel);
            }
        }
        let dropped = before.saturating_sub(kept.len());
        if dropped > 0 {
            self.primary = new_primary.min(kept.len().saturating_sub(1));
            self.selections = kept;
        }
        Ok(dropped)
    }

    /// Cycles enclosing brackets (`()` -> `[]` -> `{}` -> `()`) for each selection or caret.
    ///
    /// All replacements are single-character ASCII swaps, so cursor offsets remain valid.
    pub fn build_cycle_brackets_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let total = buf.len_chars().0 as usize;
        let mut pairs: Vec<(usize, usize)> = Vec::new();
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let s = (sc.0 as usize).min(total);
            let e = (ec.0 as usize).min(total);
            let is_cycle_pair =
                |o: char, c: char| matches!((o, c), ('(', ')') | ('[', ']') | ('{', '}'));
            let found = if e.saturating_sub(s) >= 2
                && is_cycle_pair(buf.rope.char(s), buf.rope.char(e - 1))
            {
                Some((s, e - 1))
            } else if s > 0 && e < total && is_cycle_pair(buf.rope.char(s - 1), buf.rope.char(e)) {
                Some((s - 1, e))
            } else {
                find_enclosing_bracket_chars(buf, s, e)
            };
            if let Some((o, c)) = found
                && o < c
            {
                pairs.push((o, c));
            }
        }
        if pairs.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        pairs.sort_unstable();
        let mut repls = std::collections::BTreeMap::new();
        for (o, c) in pairs {
            if repls.contains_key(&o) || repls.contains_key(&c) {
                continue;
            }
            let (no, nc) = match buf.rope.char(o) {
                '(' => ('[', ']'),
                '[' => ('{', '}'),
                '{' => ('(', ')'),
                _ => continue,
            };
            repls.insert(o, no);
            repls.insert(c, nc);
        }
        let mut edits = Vec::with_capacity(repls.len());
        for (idx, new_ch) in repls {
            let sb = buf.char_to_byte(CharOffset(idx as u64))?;
            let eb = buf.char_to_byte(CharOffset((idx + 1) as u64))?;
            edits.push(TextEdit {
                range: sb..eb,
                replacement: new_ch.to_string(),
            });
        }
        Ok((edits, self.clone()))
    }

    /// Shrinks each non-empty selection to strip leading and trailing whitespace while preserving
    /// selection direction. Returns the number of selections modified.
    pub fn trim_selections_whitespace(&mut self, buf: &RopeBuffer) -> Result<usize, BufferError> {
        let total = buf.len_chars().0 as usize;
        let mut trimmed = 0usize;
        for sel in &mut self.selections {
            let (sc_off, ec_off) = sel.ordered();
            let sc = (sc_off.0 as usize).min(total);
            let ec = (ec_off.0 as usize).min(total);
            if sc == ec {
                continue;
            }
            let mut ns = sc;
            while ns < ec && buf.rope.char(ns).is_whitespace() {
                ns += 1;
            }
            let mut ne = ec;
            while ne > ns && buf.rope.char(ne - 1).is_whitespace() {
                ne -= 1;
            }
            if (ns, ne) != (sc, ec) {
                let forward = sel.head >= sel.anchor;
                sel.anchor = CharOffset(if forward { ns } else { ne } as u64);
                sel.head = CharOffset(if forward { ne } else { ns } as u64);
                sel.preferred_col = None;
                trimmed += 1;
            }
        }
        if trimmed > 0 {
            self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        }
        Ok(trimmed)
    }

    /// Drops empty carets when at least one non-empty selection exists.
    ///
    /// Returns the number of dropped selections.
    pub fn drop_empty_selections(&mut self) -> usize {
        if self.selections.len() < 2 || self.selections.iter().all(CursorSelection::is_empty) {
            return 0;
        }
        let before = self.selections.len();
        let mut kept = Vec::with_capacity(before);
        let mut new_primary: Option<usize> = None;
        for (idx, sel) in self.selections.iter().copied().enumerate() {
            if !sel.is_empty() {
                if idx == self.primary {
                    new_primary = Some(kept.len());
                }
                kept.push(sel);
            }
        }
        let dropped = before.saturating_sub(kept.len());
        if dropped > 0 {
            self.primary = new_primary.unwrap_or(0);
            self.selections = kept;
        }
        dropped
    }

    /// Rotates the text of non-overlapping selections forward (`right`) or backward (`left`).
    pub fn build_rotate_selections_edits(
        &self,
        buf: &RopeBuffer,
        forward: bool,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut raw: Vec<(u64, u64, bool)> = self
            .selections
            .iter()
            .map(|sel| {
                let (sc, ec) = sel.ordered();
                (sc.0, ec.0, sel.head >= sel.anchor)
            })
            .collect();
        raw.sort_by_key(|&(sc, ec, _)| (sc, ec));
        let mut items: Vec<(u64, u64, bool)> = Vec::with_capacity(raw.len());
        for (sc, ec, forward_sel) in raw {
            if let Some(&(_, prev_ec, _)) = items.last()
                && sc < prev_ec
            {
                continue;
            }
            items.push((sc, ec, forward_sel));
        }
        if items.len() < 2 {
            return Ok((Vec::new(), self.clone()));
        }
        let mut texts = Vec::with_capacity(items.len());
        for &(sc, ec, _) in &items {
            let sb = buf.char_to_byte(CharOffset(sc))?;
            let eb = buf.char_to_byte(CharOffset(ec))?;
            texts.push(buf.slice_utf8(sb..eb)?);
        }
        if texts.iter().all(String::is_empty) {
            return Ok((Vec::new(), self.clone()));
        }
        let mut target = texts.clone();
        if forward {
            target.rotate_right(1);
        } else {
            target.rotate_left(1);
        }
        if target == texts {
            return Ok((Vec::new(), self.clone()));
        }
        let mut edits = Vec::new();
        let mut after_sels = Vec::with_capacity(items.len());
        let mut delta: i128 = 0;
        for ((sc, ec, forward_sel), (orig, rep)) in
            items.into_iter().zip(texts.into_iter().zip(target))
        {
            let new_start = (sc as i128 + delta).max(0) as u64;
            let rep_chars = rep.chars().count() as u64;
            let new_end = new_start.saturating_add(rep_chars);
            if rep != orig {
                let sb = buf.char_to_byte(CharOffset(sc))?;
                let eb = buf.char_to_byte(CharOffset(ec))?;
                delta = delta.saturating_add(rep_chars as i128 - ec.saturating_sub(sc) as i128);
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement: rep,
                });
            }
            after_sels.push(CursorSelection {
                anchor: CharOffset(if forward_sel { new_start } else { new_end }),
                head: CharOffset(if forward_sel { new_end } else { new_start }),
                preferred_col: None,
            });
        }
        let primary = self.primary.min(after_sels.len().saturating_sub(1));
        Ok((
            edits,
            Self {
                selections: after_sels,
                primary,
            },
        ))
    }

    /// Wraps each non-overlapping selection (or word under caret) with `open` and `close`.
    pub fn build_wrap_selections_edits(
        &self,
        buf: &RopeBuffer,
        open: char,
        close: char,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let total = buf.len_chars().0 as usize;
        let mut raw: Vec<(u64, u64, bool)> = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let forward_sel = sel.head >= sel.anchor;
            if sc != ec {
                raw.push((sc.0.min(total as u64), ec.0.min(total as u64), forward_sel));
            } else {
                let idx = (sc.0 as usize).min(total);
                let mut ws = idx;
                while ws > 0 && is_word_char(buf.rope.char(ws - 1)) {
                    ws -= 1;
                }
                let mut we = idx;
                while we < total && is_word_char(buf.rope.char(we)) {
                    we += 1;
                }
                if ws < we {
                    raw.push((ws as u64, we as u64, true));
                } else {
                    raw.push((idx as u64, idx as u64, true));
                }
            }
        }
        raw.sort_by_key(|&(sc, ec, _)| (sc, ec));
        let mut items: Vec<(u64, u64, bool)> = Vec::with_capacity(raw.len());
        for (sc, ec, forward_sel) in raw {
            if let Some(&(_, prev_ec, _)) = items.last()
                && sc < prev_ec
            {
                continue;
            }
            if let Some(&(_, prev_ec, _)) = items.last()
                && sc == ec
                && sc == prev_ec
            {
                continue;
            }
            items.push((sc, ec, forward_sel));
        }
        let mut edits = Vec::with_capacity(items.len());
        let mut after_sels = Vec::with_capacity(items.len());
        let mut delta: i128 = 0;
        for (sc, ec, forward_sel) in items {
            let sb = buf.char_to_byte(CharOffset(sc))?;
            let eb = buf.char_to_byte(CharOffset(ec))?;
            let slice = buf.slice_utf8(sb..eb)?;
            let wrapped = format!("{open}{slice}{close}");
            let new_start = (sc as i128 + delta).max(0) as u64 + 1;
            let new_end = new_start.saturating_add(ec.saturating_sub(sc));
            delta = delta.saturating_add(2);
            edits.push(TextEdit {
                range: sb..eb,
                replacement: wrapped,
            });
            after_sels.push(CursorSelection {
                anchor: CharOffset(if forward_sel { new_start } else { new_end }),
                head: CharOffset(if forward_sel { new_end } else { new_start }),
                preferred_col: None,
            });
        }
        let primary = self.primary.min(after_sels.len().saturating_sub(1));
        Ok((
            edits,
            Self {
                selections: after_sels,
                primary,
            },
        ))
    }

    /// Shrinks each selection of length `>= 2` by one character on each side,
    /// preserving selection direction. Returns the number of modified selections.
    pub fn shrink_selections_by_one(&mut self) -> usize {
        let mut modified = 0usize;
        for sel in &mut self.selections {
            let (sc, ec) = sel.ordered();
            if ec.0.saturating_sub(sc.0) >= 2 {
                let ns = sc.0 + 1;
                let ne = ec.0 - 1;
                let forward = sel.head >= sel.anchor;
                sel.anchor = CharOffset(if forward { ns } else { ne });
                sel.head = CharOffset(if forward { ne } else { ns });
                sel.preferred_col = None;
                modified += 1;
            }
        }
        if modified > 0 {
            self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        }
        modified
    }

    /// Expands each selection by one character on each side within buffer bounds,
    /// preserving selection direction. Returns the number of modified selections.
    pub fn expand_selections_by_one(&mut self, buf: &RopeBuffer) -> usize {
        let total = buf.len_chars().0;
        let mut modified = 0usize;
        for sel in &mut self.selections {
            let (sc, ec) = sel.ordered();
            let ns = sc.0.saturating_sub(1);
            let ne = ec.0.saturating_add(1).min(total);
            if (ns, ne) != (sc.0, ec.0) {
                let forward = sel.head >= sel.anchor;
                sel.anchor = CharOffset(if forward { ns } else { ne });
                sel.head = CharOffset(if forward { ne } else { ns });
                sel.preferred_col = None;
                modified += 1;
            }
        }
        if modified > 0 {
            self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        }
        modified
    }

    /// Collapses multiple cursors down to the earliest selection in document order.
    pub fn collapse_to_first_cursor(&mut self) -> bool {
        if self.selections.len() <= 1 {
            return false;
        }
        if let Some(first) = self.selections.iter().copied().min_by_key(|s| s.ordered()) {
            self.selections = vec![first];
            self.primary = 0;
            true
        } else {
            false
        }
    }

    /// Collapses multiple cursors down to the latest selection in document order.
    pub fn collapse_to_last_cursor(&mut self) -> bool {
        if self.selections.len() <= 1 {
            return false;
        }
        if let Some(last) = self.selections.iter().copied().max_by_key(|s| s.ordered()) {
            self.selections = vec![last];
            self.primary = 0;
            true
        } else {
            false
        }
    }

    /// Drops the earliest cursor/selection when more than one exists.
    pub fn drop_first_cursor(&mut self) -> bool {
        if self.selections.len() <= 1 {
            return false;
        }
        self.selections.remove(0);
        self.primary = self
            .primary
            .saturating_sub(1)
            .min(self.selections.len().saturating_sub(1));
        true
    }

    /// Keeps only even-indexed (`keep_odd == false`) or odd-indexed (`keep_odd == true`)
    /// cursors in 0-based order, returning how many cursors were dropped.
    pub fn keep_alternating_cursors(&mut self, keep_odd: bool) -> usize {
        if self.selections.len() <= 1 {
            return 0;
        }
        let before = self.selections.len();
        let next: Vec<CursorSelection> = self
            .selections
            .iter()
            .copied()
            .enumerate()
            .filter_map(|(idx, sel)| ((idx % 2 == 1) == keep_odd).then_some(sel))
            .collect();
        if next.is_empty() {
            return 0;
        }
        let dropped = before.saturating_sub(next.len());
        self.selections = next;
        self.primary = self.primary.min(self.selections.len().saturating_sub(1));
        dropped
    }

    /// Splits each non-empty selection into word selections (alphanumeric or `_`).
    /// Carets and selections without word characters remain unchanged.
    pub fn split_selections_into_words(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        let total_chars = buf.len_chars().0 as usize;
        if total_chars == 0 {
            return Ok(false);
        }
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let mut next = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let start = (sc.0 as usize).min(total_chars);
            let end = (ec.0 as usize).min(total_chars);
            if start >= end {
                next.push(*sel);
                continue;
            }
            let mut found = false;
            let mut i = start;
            while i < end && next.len() < MAX_MULTI_CURSOR_LIMIT {
                while i < end {
                    let ch = buf.rope.char(i);
                    if ch.is_alphanumeric() || ch == '_' {
                        break;
                    }
                    i += 1;
                }
                if i >= end {
                    break;
                }
                let word_start = i;
                while i < end {
                    let ch = buf.rope.char(i);
                    if !(ch.is_alphanumeric() || ch == '_') {
                        break;
                    }
                    i += 1;
                }
                next.push(CursorSelection {
                    anchor: CharOffset(word_start as u64),
                    head: CharOffset(i as u64),
                    preferred_col: None,
                });
                found = true;
            }
            if !found && next.len() < MAX_MULTI_CURSOR_LIMIT {
                next.push(*sel);
            }
        }
        if next.is_empty() {
            return Ok(false);
        }
        self.selections = next;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Splits each non-empty selection into single-character selections, capped at
    /// [`MAX_MULTI_CURSOR_LIMIT`]. Carets remain unchanged.
    pub fn split_selections_into_chars(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        let total_chars = buf.len_chars().0 as usize;
        if total_chars == 0 {
            return Ok(false);
        }
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let mut next = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let start = (sc.0 as usize).min(total_chars);
            let end = (ec.0 as usize).min(total_chars);
            if start >= end {
                if next.len() < MAX_MULTI_CURSOR_LIMIT {
                    next.push(*sel);
                }
                continue;
            }
            for i in start..end {
                if next.len() >= MAX_MULTI_CURSOR_LIMIT {
                    break;
                }
                next.push(CursorSelection {
                    anchor: CharOffset(i as u64),
                    head: CharOffset((i + 1) as u64),
                    preferred_col: None,
                });
            }
        }
        if next.is_empty() {
            return Ok(false);
        }
        self.selections = next;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Selects each touched line's non-whitespace content (excluding leading spaces/tabs and EOL).
    pub fn select_line_contents(&mut self, buf: &RopeBuffer) -> Result<bool, BufferError> {
        let line_count = buf.len_lines() as usize;
        if line_count == 0 {
            return Ok(false);
        }
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let total_chars = buf.len_chars().0 as usize;
        let mut next = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            let start_line = buf.byte_to_line(sb)? as usize;
            let end_line = buf.byte_to_line(eb)? as usize;
            let line_start = buf.rope.line_to_char(start_line);
            let start_line_end = line_end_excluding_eol(buf, start_line, total_chars);
            let mut first_non_ws = line_start;
            while first_non_ws < start_line_end && matches!(buf.rope.char(first_non_ws), ' ' | '\t')
            {
                first_non_ws += 1;
            }
            let start_ch = if first_non_ws == start_line_end {
                line_start
            } else {
                first_non_ws
            };
            let end_ch = line_end_excluding_eol(buf, end_line, total_chars);
            next.push(CursorSelection {
                anchor: CharOffset(start_ch as u64),
                head: CharOffset(end_ch as u64),
                preferred_col: None,
            });
        }
        self.selections = next;
        self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok(self.selections != before_sels || self.primary != before_primary)
    }

    /// Extends each selection head to end of line (`to_end`) or smart beginning of line.
    pub fn select_to_line_boundary(
        &mut self,
        buf: &RopeBuffer,
        to_end: bool,
    ) -> Result<bool, BufferError> {
        let line_count = buf.len_lines() as usize;
        if line_count == 0 {
            return Ok(false);
        }
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let total_chars = buf.len_chars().0 as usize;
        for sel in &mut self.selections {
            let head_clamped = (sel.head.0 as usize).min(total_chars);
            let head_byte = buf.char_to_byte(CharOffset(head_clamped as u64))?;
            let head_line = buf.byte_to_line(head_byte)? as usize;
            let line_start = buf.rope.line_to_char(head_line);
            let line_end = line_end_excluding_eol(buf, head_line, total_chars);
            let new_head = if to_end {
                line_end
            } else {
                let mut first_non_ws = line_start;
                while first_non_ws < line_end && matches!(buf.rope.char(first_non_ws), ' ' | '\t') {
                    first_non_ws += 1;
                }
                if head_clamped > first_non_ws {
                    first_non_ws
                } else {
                    line_start
                }
            };
            sel.head = CharOffset(new_head as u64);
            sel.preferred_col = None;
        }
        let changed = self.selections != before_sels || self.primary != before_primary;
        if changed {
            self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        }
        Ok(changed)
    }

    /// Extends each selection head to end of document (`to_end`) or start of document (`0`).
    pub fn select_to_doc_boundary(
        &mut self,
        buf: &RopeBuffer,
        to_end: bool,
    ) -> Result<bool, BufferError> {
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        let target = if to_end {
            buf.len_chars()
        } else {
            CharOffset(0)
        };
        for sel in &mut self.selections {
            sel.head = target;
            sel.preferred_col = None;
        }
        let changed = self.selections != before_sels || self.primary != before_primary;
        if changed {
            self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        }
        Ok(changed)
    }

    /// Collapses each selection to its ordered end (`to_end`) or ordered start,
    /// retaining all distinct cursors.
    pub fn collapse_selections_to_edge(&mut self, to_end: bool) -> bool {
        let before_sels = self.selections.clone();
        let before_primary = self.primary;
        for sel in &mut self.selections {
            let (sc, ec) = sel.ordered();
            let pos = if to_end { ec } else { sc };
            sel.anchor = pos;
            sel.head = pos;
            sel.preferred_col = None;
        }
        let changed = self.selections != before_sels || self.primary != before_primary;
        if changed {
            self.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        }
        changed
    }

    /// Duplicates each non-empty non-overlapping selection inline right after itself,
    /// placing the resulting selections on the inserted duplicates.
    pub fn build_duplicate_selections_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut raw: Vec<(u64, u64, bool)> = self
            .selections
            .iter()
            .filter_map(|sel| {
                let (sc, ec) = sel.ordered();
                (sc != ec).then_some((sc.0, ec.0, sel.head >= sel.anchor))
            })
            .collect();
        if raw.is_empty() {
            return Ok((Vec::new(), self.clone()));
        }
        raw.sort_by_key(|&(sc, ec, _)| (sc, ec));
        let mut items: Vec<(u64, u64, bool)> = Vec::with_capacity(raw.len());
        for (sc, ec, forward_sel) in raw {
            if let Some(&(_, prev_ec, _)) = items.last()
                && sc < prev_ec
            {
                continue;
            }
            items.push((sc, ec, forward_sel));
        }
        let mut edits = Vec::with_capacity(items.len());
        let mut after_sels = Vec::with_capacity(items.len());
        let mut delta: i128 = 0;
        for (sc, ec, forward_sel) in items {
            let sb = buf.char_to_byte(CharOffset(sc))?;
            let eb = buf.char_to_byte(CharOffset(ec))?;
            let slice = buf.slice_utf8(sb..eb)?;
            let len_chars = ec.saturating_sub(sc);
            let dup_start = (ec as i128 + delta).max(0) as u64;
            let dup_end = dup_start.saturating_add(len_chars);
            delta = delta.saturating_add(len_chars as i128);
            edits.push(TextEdit {
                range: eb..eb,
                replacement: slice,
            });
            after_sels.push(CursorSelection {
                anchor: CharOffset(if forward_sel { dup_start } else { dup_end }),
                head: CharOffset(if forward_sel { dup_end } else { dup_start }),
                preferred_col: None,
            });
        }
        let primary = self.primary.min(after_sels.len().saturating_sub(1));
        Ok((
            edits,
            Self {
                selections: after_sels,
                primary,
            },
        ))
    }

    /// Computes line, word, character, and byte counts across merged non-empty selections,
    /// or the full buffer when all selections are empty.
    pub fn compute_text_stats(&self, buf: &RopeBuffer) -> Result<TextStats, BufferError> {
        let mut ranges: Vec<(u64, u64)> = self
            .selections
            .iter()
            .filter_map(|sel| {
                let (sc, ec) = sel.ordered();
                (sc != ec).then_some((sc.0, ec.0))
            })
            .collect();
        if ranges.is_empty() {
            let text = buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?;
            return Ok(TextStats {
                lines: if text.is_empty() {
                    0
                } else {
                    text.lines().count()
                },
                words: text.split_whitespace().count(),
                chars: text.chars().count(),
                bytes: text.len(),
                selection_only: false,
            });
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges {
            if let Some(prev) = merged.last_mut()
                && s <= prev.1
            {
                prev.1 = prev.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        let mut stats = TextStats {
            selection_only: true,
            ..TextStats::default()
        };
        for (sc, ec) in merged {
            let sb = buf.char_to_byte(CharOffset(sc))?;
            let eb = buf.char_to_byte(CharOffset(ec))?;
            let span = buf.slice_utf8(sb..eb)?;
            stats.bytes = stats.bytes.saturating_add(span.len());
            stats.chars = stats.chars.saturating_add(span.chars().count());
            stats.words = stats.words.saturating_add(span.split_whitespace().count());
            if !span.is_empty() {
                stats.lines = stats.lines.saturating_add(span.lines().count());
            }
        }
        Ok(stats)
    }

    /// Rotates multi-selection texts clockwise, or transposes the two characters around each caret.
    pub fn build_transpose_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        if norm.selections.len() >= 2 && norm.selections.iter().all(|s| !s.is_empty()) {
            let mut texts = Vec::with_capacity(norm.selections.len());
            let mut spans = Vec::with_capacity(norm.selections.len());
            for sel in &norm.selections {
                let (sc, ec) = sel.ordered();
                let sb = buf.char_to_byte(sc)?;
                let eb = buf.char_to_byte(ec)?;
                texts.push(buf.slice_utf8(sb..eb)?);
                spans.push((sc, ec, sb, eb));
            }
            let n = texts.len();
            let mut edits = Vec::with_capacity(n);
            let mut shifts = Vec::with_capacity(n);
            for (i, &(sc, ec, sb, eb)) in spans.iter().enumerate() {
                let rep = texts[(i + n - 1) % n].clone();
                let rep_chars = rep.chars().count() as i128;
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement: rep,
                });
                shifts.push((sc.0, ec.0, rep_chars - ec.0.saturating_sub(sc.0) as i128));
            }
            let after = norm.shift_selections(&shifts);
            return Ok((edits, after));
        }

        let mut edits: Vec<TextEdit> = Vec::new();
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        for sel in &norm.selections {
            if !sel.is_empty() {
                after_sels.push(*sel);
                continue;
            }
            let head = (sel.head.0 as usize).min(buf.len_chars().0 as usize);
            let line = buf.rope.char_to_line(head);
            let line_start = buf.rope.line_to_char(line);
            let content_len = line_content_chars_at(buf, line);
            if content_len < 2 {
                after_sels.push(*sel);
                continue;
            }
            let col = head.saturating_sub(line_start);
            let (left_idx, advance) = if col >= content_len {
                (line_start + content_len - 2, false)
            } else if col > 0 {
                (head - 1, true)
            } else {
                after_sels.push(*sel);
                continue;
            };
            let sb = buf.char_to_byte(CharOffset(left_idx as u64))?;
            let eb = buf.char_to_byte(CharOffset((left_idx + 2) as u64))?;
            if let Some(prev) = edits.last()
                && prev.range.end.0 >= sb.0
            {
                after_sels.push(*sel);
                continue;
            }
            let c1 = buf.rope.char(left_idx);
            let c2 = buf.rope.char(left_idx + 1);
            let mut swapped = String::with_capacity(c1.len_utf8() + c2.len_utf8());
            swapped.push(c2);
            swapped.push(c1);
            edits.push(TextEdit {
                range: sb..eb,
                replacement: swapped,
            });
            let new_pos = if advance { head + 1 } else { head };
            after_sels.push(CursorSelection::caret(CharOffset(new_pos as u64)));
        }
        let mut after = Self {
            primary: norm.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((edits, after))
    }

    /// Deletes from each selection to the end (`to_end == true`) or start of its line.
    pub fn build_delete_to_line_boundary_edits(
        &self,
        buf: &RopeBuffer,
        to_end: bool,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let line_count = buf.len_lines() as usize;
        if line_count == 0 {
            return Ok((Vec::new(), self.clone()));
        }
        let total_chars = buf.len_chars().0 as usize;
        let mut raw_ranges: Vec<(u64, u64)> = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let (sc, ec) = sel.ordered();
            let s_idx = (sc.0 as usize).min(total_chars);
            let e_idx = (ec.0 as usize).min(total_chars);
            let (ds, de) = if to_end {
                let line = buf.rope.char_to_line(s_idx);
                let line_start = buf.rope.line_to_char(line);
                let line_content_end = line_start + line_content_chars_at(buf, line);
                let target_end = if s_idx == e_idx && s_idx >= line_content_end {
                    if line + 1 < line_count {
                        buf.rope.line_to_char(line + 1)
                    } else {
                        total_chars
                    }
                } else {
                    line_content_end.max(e_idx)
                };
                (s_idx, target_end)
            } else {
                let line = buf.rope.char_to_line(e_idx);
                let line_start = buf.rope.line_to_char(line);
                let target_start = if s_idx == e_idx && e_idx == line_start && e_idx > 0 {
                    e_idx - newline_chars_before(&buf.rope, e_idx)
                } else {
                    line_start.min(s_idx)
                };
                (target_start, e_idx)
            };
            if ds < de {
                raw_ranges.push((ds as u64, de as u64));
            }
        }
        build_merged_delete_batch(buf, self.primary, &raw_ranges)
    }

    /// Builds auto-closing pair insert, wrap, or closing overtype edits for `ch`.
    ///
    /// Returns `Ok(None)` when `ch` should be inserted literally.
    pub fn build_auto_pair_insert_edits(
        &self,
        buf: &RopeBuffer,
        ch: char,
    ) -> Result<Option<(Vec<TextEdit>, Self)>, BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let total = buf.len_chars().0 as usize;
        let all_empty = norm.selections.iter().all(|s| s.is_empty());

        if all_empty
            && matches!(ch, ')' | ']' | '}' | '"' | '\'' | '`')
            && !norm.selections.is_empty()
            && norm.selections.iter().all(|s| {
                let idx = s.head.0 as usize;
                idx < total && buf.rope.char(idx) == ch
            })
        {
            let advanced: Vec<CursorSelection> = norm
                .selections
                .iter()
                .map(|s| CursorSelection::caret(CharOffset(s.head.0.saturating_add(1))))
                .collect();
            return Ok(Some((
                Vec::new(),
                Self {
                    primary: norm.primary.min(advanced.len().saturating_sub(1)),
                    selections: advanced,
                },
            )));
        }

        let Some(close) = crate::folding::auto_close_pair(ch) else {
            return Ok(None);
        };
        if all_empty
            && ch == close
            && norm.selections.iter().any(|s| {
                let idx = s.head.0 as usize;
                idx > 0 && is_word_char(buf.rope.char(idx - 1))
            })
        {
            return Ok(None);
        }

        let mut edits = Vec::with_capacity(norm.selections.len());
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        let mut delta: i128 = 0;
        for sel in &norm.selections {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            if sc == ec {
                let mut rep = String::with_capacity(ch.len_utf8() + close.len_utf8());
                rep.push(ch);
                rep.push(close);
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement: rep,
                });
                let new_caret = (sc.0 as i128 + delta + 1).max(0) as u64;
                after_sels.push(CursorSelection::caret(CharOffset(new_caret)));
                delta = delta.saturating_add(2);
            } else {
                let inner = buf.slice_utf8(sb..eb)?;
                let mut rep = String::with_capacity(inner.len() + ch.len_utf8() + close.len_utf8());
                rep.push(ch);
                rep.push_str(&inner);
                rep.push(close);
                edits.push(TextEdit {
                    range: sb..eb,
                    replacement: rep,
                });
                let new_s = (sc.0 as i128 + delta + 1).max(0) as u64;
                let new_e = (ec.0 as i128 + delta + 1).max(0) as u64;
                after_sels.push(CursorSelection {
                    anchor: CharOffset(new_s),
                    head: CharOffset(new_e),
                    preferred_col: None,
                });
                delta = delta.saturating_add(2);
            }
        }
        Ok(Some((
            edits,
            Self {
                primary: norm.primary.min(after_sels.len().saturating_sub(1)),
                selections: after_sels,
            },
        )))
    }

    /// Deletes both characters when a caret sits inside an empty auto-pair, else normal backspace.
    pub fn build_smart_backspace_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let total = buf.len_chars().0 as usize;
        let all_empty = self.selections.iter().all(|s| s.is_empty());
        let has_pair = all_empty
            && self.selections.iter().any(|s| {
                let idx = s.head.0 as usize;
                idx > 0
                    && idx < total
                    && crate::folding::auto_close_pair(buf.rope.char(idx - 1))
                        == Some(buf.rope.char(idx))
            });
        if !has_pair {
            return self.build_backspace_edits(buf);
        }
        let mut raw_ranges: Vec<(u64, u64)> = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            let idx = (sel.head.0 as usize).min(total);
            if idx == 0 {
                continue;
            }
            if idx < total
                && crate::folding::auto_close_pair(buf.rope.char(idx - 1))
                    == Some(buf.rope.char(idx))
            {
                raw_ranges.push(((idx - 1) as u64, (idx + 1) as u64));
            } else {
                let prev = buf.prev_grapheme(CharOffset(idx as u64))?;
                raw_ranges.push((prev.0, idx as u64));
            }
        }
        build_merged_delete_batch(buf, self.primary, &raw_ranges)
    }

    fn shift_selections(&self, shifts: &[(u64, u64, i128)]) -> Self {
        let mut after_sels = Vec::with_capacity(self.selections.len());
        for sel in &self.selections {
            after_sels.push(CursorSelection {
                anchor: shift_char_offset(sel.anchor, shifts),
                head: shift_char_offset(sel.head, shifts),
                preferred_col: None,
            });
        }
        let mut after = Self {
            primary: self.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        after
    }

    /// Builds a copy payload across all cursors (copies full lines when all selections are empty).
    pub fn build_copy_payload(&self, buf: &RopeBuffer) -> Result<CopyCutPayload, BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let all_empty = norm.selections.iter().all(|s| s.is_empty());
        if all_empty {
            let lines = norm.touched_lines(buf)?;
            let mut text = String::new();
            for ln in lines {
                if let Some(range) = buf.line_byte_range(ln) {
                    text.push_str(&buf.slice_utf8(range)?);
                }
            }
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            return Ok(CopyCutPayload {
                text,
                whole_line: true,
            });
        }
        let mut parts = Vec::with_capacity(norm.selections.len());
        for sel in &norm.selections {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            parts.push(buf.slice_utf8(sb..eb)?);
        }
        Ok(CopyCutPayload {
            text: parts.join("\n"),
            whole_line: false,
        })
    }

    /// Cuts all selections (or full touched lines when all selections are empty).
    pub fn build_cut_edits(
        &self,
        buf: &RopeBuffer,
    ) -> Result<(CopyCutPayload, Vec<TextEdit>, Self), BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let payload = norm.build_copy_payload(buf)?;
        if norm.selections.iter().all(|s| s.is_empty()) {
            let (edits, after) = norm.build_delete_line_edits(buf)?;
            return Ok((payload, edits, after));
        }
        let mut raw_ranges: Vec<(u64, u64)> = Vec::with_capacity(norm.selections.len());
        for sel in &norm.selections {
            let (sc, ec) = sel.ordered();
            if sc < ec {
                raw_ranges.push((sc.0, ec.0));
            }
        }
        raw_ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(raw_ranges.len());
        for (s, e) in raw_ranges {
            if let Some(prev) = merged.last_mut()
                && prev.1 >= s
            {
                prev.1 = prev.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        let mut edits = Vec::with_capacity(merged.len());
        let mut shifts = Vec::with_capacity(merged.len());
        for (sc, ec) in merged {
            let sb = buf.char_to_byte(CharOffset(sc))?;
            let eb = buf.char_to_byte(CharOffset(ec))?;
            edits.push(TextEdit {
                range: sb..eb,
                replacement: String::new(),
            });
            shifts.push((sc, ec, -(ec.saturating_sub(sc) as i128)));
        }
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        for sel in &norm.selections {
            let (sc, _) = sel.ordered();
            let pos = shift_char_offset(sc, &shifts);
            after_sels.push(CursorSelection::caret(pos));
        }
        let mut after = Self {
            primary: norm.primary.min(after_sels.len().saturating_sub(1)),
            selections: after_sels,
        };
        after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        Ok((payload, edits, after))
    }

    /// Pastes a [`CopyCutPayload`] across all cursors, inserting whole-line payloads above each line.
    pub fn build_paste_payload_edits(
        &self,
        buf: &RopeBuffer,
        payload: &CopyCutPayload,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        if payload.whole_line
            && !payload.text.is_empty()
            && norm.selections.iter().all(|s| s.is_empty())
        {
            let lines = norm.touched_lines(buf)?;
            let mut insert_text = payload.text.clone();
            if !insert_text.ends_with('\n') {
                insert_text.push('\n');
            }
            let ins_chars = insert_text.chars().count() as i128;
            let mut edits = Vec::with_capacity(lines.len());
            let mut shifts = Vec::with_capacity(lines.len());
            for ln in lines {
                let Some(range) = buf.line_byte_range(ln) else {
                    continue;
                };
                let sc = buf.byte_to_char(range.start)?.0;
                edits.push(TextEdit {
                    range: range.start..range.start,
                    replacement: insert_text.clone(),
                });
                shifts.push((sc, sc, ins_chars));
            }
            let after = norm.shift_selections(&shifts);
            return Ok((edits, after));
        }
        norm.build_paste_edits_with_cursors(buf, &payload.text)
    }

    /// Builds paste edits across all cursors and computes post-paste carets.
    ///
    /// When clipboard line count equals cursor count (`> 1`), pastes one line per cursor;
    /// otherwise pastes the full clipboard text at each cursor.
    pub fn build_paste_edits_with_cursors(
        &self,
        buf: &RopeBuffer,
        clipboard: &str,
    ) -> Result<(Vec<TextEdit>, Self), BufferError> {
        let mut norm = self.clone();
        norm.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let lines: Vec<&str> = clipboard.split('\n').collect();
        let per_cursor_lines = lines.len() == norm.selections.len() && norm.selections.len() > 1;
        let mut edits = Vec::with_capacity(norm.selections.len());
        let mut after_sels = Vec::with_capacity(norm.selections.len());
        let mut delta: i128 = 0;
        for (idx, sel) in norm.selections.iter().enumerate() {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            let replacement = if per_cursor_lines {
                lines[idx].to_owned()
            } else {
                clipboard.to_owned()
            };
            let rep_chars = replacement.chars().count() as i128;
            edits.push(TextEdit {
                range: sb..eb,
                replacement,
            });
            let new_pos = (sc.0 as i128 + delta + rep_chars).max(0) as u64;
            after_sels.push(CursorSelection::caret(CharOffset(new_pos)));
            delta = delta
                .saturating_add(rep_chars)
                .saturating_sub(ec.0.saturating_sub(sc.0) as i128);
        }
        let primary = norm.primary.min(after_sels.len().saturating_sub(1));
        Ok((
            edits,
            Self {
                primary,
                selections: after_sels,
            },
        ))
    }

    /// Builds paste edits across all cursors.
    ///
    /// When clipboard line count equals cursor count, pastes one line per cursor; otherwise
    /// pastes the full clipboard text at each cursor.
    pub fn build_paste_edits(
        &self,
        buf: &RopeBuffer,
        clipboard: &str,
    ) -> Result<Vec<TextEdit>, BufferError> {
        let lines: Vec<&str> = clipboard.split('\n').collect();
        let per_cursor_lines = lines.len() == self.selections.len() && self.selections.len() > 1;
        let mut edits = Vec::with_capacity(self.selections.len());
        for (idx, sel) in self.selections.iter().enumerate() {
            let (sc, ec) = sel.ordered();
            let sb = buf.char_to_byte(sc)?;
            let eb = buf.char_to_byte(ec)?;
            let replacement = if per_cursor_lines {
                lines[idx].to_owned()
            } else {
                clipboard.to_owned()
            };
            edits.push(TextEdit {
                range: sb..eb,
                replacement,
            });
        }
        Ok(edits)
    }

    fn primary_text(&self, buf: &RopeBuffer) -> Result<Option<String>, BufferError> {
        let Some(sel) = self.selections.get(self.primary) else {
            return Ok(None);
        };
        let (sc, ec) = sel.ordered();
        if sc == ec {
            return Ok(None);
        }
        let sb = buf.char_to_byte(sc)?;
        let eb = buf.char_to_byte(ec)?;
        Ok(Some(buf.slice_utf8(sb..eb)?))
    }

    /// Sorts selections in ascending order, merges overlaps and duplicate carets, and tracks `primary`.
    ///
    /// Adjacent non-empty selections such as `[0, 3)` and `[3, 6)` remain separate.
    pub fn normalize(&mut self) {
        self.normalize_with_cap(DEFAULT_MULTI_CURSOR_LIMIT);
    }

    /// Runs [`Self::normalize`] with `cap` as the cursor limit in place of the default limit.
    pub fn normalize_with_cap(&mut self, cap: usize) {
        if self.selections.is_empty() {
            self.primary = 0;
            return;
        }
        let clamped_primary = self.primary.min(self.selections.len() - 1);
        let mut tagged: Vec<(CursorSelection, bool)> = self
            .selections
            .drain(..)
            .enumerate()
            .map(|(idx, sel)| (sel, idx == clamped_primary))
            .collect();

        tagged.sort_by_key(|(sel, is_primary)| {
            let (start, end) = sel.ordered();
            (start.0, end.0, !*is_primary)
        });

        let mut merged: Vec<(CursorSelection, bool)> = Vec::with_capacity(tagged.len());
        for (sel, is_primary) in tagged {
            let (cur_start, cur_end) = sel.ordered();
            if let Some((prev, prev_primary)) = merged.last_mut() {
                let (prev_start, prev_end) = prev.ordered();
                let overlaps = cur_start.0 < prev_end.0
                    || (prev_start.0 == prev_end.0 && cur_start.0 == prev_end.0)
                    || (cur_start.0 == cur_end.0 && cur_start.0 == prev_end.0);
                if overlaps {
                    let new_start = CharOffset(prev_start.0.min(cur_start.0));
                    let new_end = CharOffset(prev_end.0.max(cur_end.0));
                    let use_cur_dir = !sel.is_empty() && (is_primary || prev.is_empty());
                    let backward = if use_cur_dir {
                        sel.head.0 < sel.anchor.0
                    } else {
                        prev.head.0 < prev.anchor.0
                    };
                    *prev = if backward {
                        CursorSelection {
                            anchor: new_end,
                            head: new_start,
                            preferred_col: None,
                        }
                    } else {
                        CursorSelection {
                            anchor: new_start,
                            head: new_end,
                            preferred_col: None,
                        }
                    };
                    *prev_primary = *prev_primary || is_primary;
                    continue;
                }
            }
            merged.push((sel, is_primary));
        }

        let effective_cap = cap.max(1);
        if merged.len() > effective_cap {
            if let Some(p_idx) = merged.iter().position(|&(_, is_p)| is_p)
                && p_idx >= effective_cap
            {
                let primary_entry = merged.remove(p_idx);
                merged.truncate(effective_cap - 1);
                merged.push(primary_entry);
            } else {
                merged.truncate(effective_cap);
            }
        }

        let mut new_primary = 0usize;
        self.selections = merged
            .into_iter()
            .enumerate()
            .map(|(idx, (sel, is_primary))| {
                if is_primary {
                    new_primary = idx;
                }
                sel
            })
            .collect();
        self.primary = new_primary;
    }
}

/// Normative buffer errors (`specs/surfaces.md` Section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BufferError {
    #[error("buffer revision mismatch: expected {expected:?}, actual {actual:?}")]
    RevisionMismatch {
        expected: BufferRev,
        actual: BufferRev,
    },
    #[error("invalid UTF-8 boundary at byte offset {0:?}")]
    InvalidBoundary(ByteOffset),
    #[error("offset {requested} exceeds buffer length {len}")]
    OutOfBounds { requested: u64, len: u64 },
    #[error("batch contains text edits that overlap")]
    OverlappingEdits,
    #[error("buffer is read-only")]
    ReadOnlyBuffer,
    #[error("checkpoint digest mismatch")]
    CorruptCheckpoint,
    #[error("cursor limit exceeded ({limit})")]
    CursorLimitExceeded { limit: usize },
}

/// Line-ending format that save operations preserve (`FF-124`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub enum LineEnding {
    #[default]
    Lf,
    Crlf,
}

/// Encoding and line-ending metadata that open operations record (`FF-124`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub struct BufferEncoding {
    pub utf8_bom: bool,
    pub line_ending: LineEnding,
}

/// Ephemeral IME preedit overlay that never mutates `BufferRev` (`VER-SURF-36`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImePreedit {
    pub anchor: CharOffset,
    pub text: String,
    pub cursor_range: Option<(u32, u32)>,
}

/// Pre-edit rollback snapshot (`FileTurnCheckpoint`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTurnCheckpoint {
    pub rev: BufferRev,
    pub content_digest: [u8; 32],
    pub snapshot: String,
}

/// Tracks edits before LSP or search queries (`FF-124`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostSyncState {
    pub synced_rev: BufferRev,
    pub dirty_since_query: bool,
}

impl HostSyncState {
    /// Marks the buffer dirty after a local edit advances `BufferRev`.
    pub fn record_edit(&mut self, _new_rev: BufferRev) {
        self.dirty_since_query = true;
    }

    /// Marks the buffer synchronized before a host query.
    ///
    /// Returns `true` when the state needed a flush.
    pub fn flush_for_query(&mut self, current_rev: BufferRev) -> bool {
        let needed = self.dirty_since_query || self.synced_rev != current_rev;
        self.synced_rev = current_rev;
        self.dirty_since_query = false;
        needed
    }
}

/// Wrapper trait over `ropey 1.6.x` (`ADR-0004`).
///
/// Zero raw `usize` indices cross this trait boundary.
pub trait TextBuffer: Send + Sync {
    fn rev(&self) -> BufferRev;
    fn len_bytes(&self) -> ByteOffset;
    fn len_chars(&self) -> CharOffset;
    fn len_utf16(&self) -> Utf16UnitOffset;
    fn len_lines(&self) -> u64;

    fn byte_to_char(&self, byte: ByteOffset) -> Result<CharOffset, BufferError>;
    fn char_to_byte(&self, ch: CharOffset) -> Result<ByteOffset, BufferError>;
    fn char_to_utf16(&self, ch: CharOffset) -> Result<Utf16UnitOffset, BufferError>;
    fn utf16_to_char(&self, u16_off: Utf16UnitOffset) -> Result<CharOffset, BufferError>;

    /// Maps a UTF-8 byte offset to its `0`-based LF line index.
    fn byte_to_line(&self, byte: ByteOffset) -> Result<u64, BufferError> {
        let (line, _) = self.byte_to_line_byte_col(byte)?;
        Ok(line)
    }

    /// Maps a UTF-8 byte offset to `(0-based line, UTF-8 byte column from line start)`.
    fn byte_to_line_byte_col(&self, byte: ByteOffset) -> Result<(u64, ByteOffset), BufferError> {
        let prefix = self.slice_utf8(ByteOffset(0)..byte)?;
        let mut line = 0u64;
        let mut col = 0u64;
        for b in prefix.bytes() {
            if b == b'\n' {
                line = line.saturating_add(1);
                col = 0;
            } else {
                col = col.saturating_add(1);
            }
        }
        Ok((line, ByteOffset(col)))
    }

    /// Returns the byte range of `0`-based line `line_idx` with its final `\n` or `\r\n`.
    ///
    /// An empty buffer returns `Some(ByteOffset(0)..ByteOffset(0))` for line `0`.
    fn line_byte_range(&self, line_idx: u64) -> Option<Range<ByteOffset>> {
        let total = self.len_bytes();
        let text = self.slice_utf8(ByteOffset(0)..total).ok()?;
        let mut cur_line = 0u64;
        let mut start = 0u64;
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                let end = (idx as u64).saturating_add(1);
                if cur_line == line_idx {
                    return Some(ByteOffset(start)..ByteOffset(end));
                }
                cur_line = cur_line.saturating_add(1);
                start = end;
            }
        }
        if cur_line == line_idx {
            Some(ByteOffset(start)..total)
        } else {
            None
        }
    }

    fn validate_span(&self, span: ByteSpan) -> Result<(), BufferError>;
    fn slice_utf8(&self, range: Range<ByteOffset>) -> Result<String, BufferError>;
    fn apply_batch(
        &mut self,
        expected: BufferRev,
        edits: &[TextEdit],
    ) -> Result<BufferRev, BufferError>;
}

/// One LSP text edit interpreted under a negotiated [`srx_proto::PositionEncoding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspTextEdit {
    pub range: srx_proto::LspRange,
    pub new_text: String,
}

/// Pure-Rust `TextBuffer` that uses `ropey::Rope` (`1.6.x`, LF-only line breaks).
#[derive(Debug, Clone)]
pub struct RopeBuffer {
    rope: Rope,
    rev: BufferRev,
    read_only: bool,
    encoding: BufferEncoding,
    preedit: Option<ImePreedit>,
    host_sync: HostSyncState,
}

impl RopeBuffer {
    /// Creates an empty UTF-8 LF buffer at revision `0`.
    pub fn new() -> Self {
        Self::from_str("")
    }

    /// Creates a buffer from a UTF-8 string slice and detects its line ending.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(text: &str) -> Self {
        let line_ending = detect_line_ending(text);
        Self {
            rope: Rope::from_str(text),
            rev: BufferRev(0),
            read_only: false,
            encoding: BufferEncoding {
                utf8_bom: false,
                line_ending,
            },
            preedit: None,
            host_sync: HostSyncState::default(),
        }
    }

    /// Creates a buffer from raw bytes, strips an initial UTF-8 BOM, and records metadata.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, std::str::Utf8Error> {
        let (utf8_bom, body) = match raw.strip_prefix(UTF8_BOM) {
            Some(rest) => (true, rest),
            None => (false, raw),
        };
        let text = std::str::from_utf8(body)?;
        let line_ending = detect_line_ending(text);
        Ok(Self {
            rope: Rope::from_str(text),
            rev: BufferRev(0),
            read_only: false,
            encoding: BufferEncoding {
                utf8_bom,
                line_ending,
            },
            preedit: None,
            host_sync: HostSyncState::default(),
        })
    }

    /// Streams raw UTF-8 rope chunks directly into a `blake3` hasher without copying.
    pub(crate) fn update_blake3(&self, hasher: &mut blake3::Hasher) {
        for chunk in self.rope.chunks() {
            hasher.update(chunk.as_bytes());
        }
    }

    /// Returns `true` when `offset` lies on a valid UTF-8 character boundary within the buffer.
    pub(crate) fn is_byte_char_boundary(&self, offset: ByteOffset) -> bool {
        let len = self.rope.len_bytes() as u64;
        if offset.0 > len {
            return false;
        }
        if offset.0 == 0 || offset.0 == len {
            return true;
        }
        let idx = offset.0 as usize;
        let (chunk, chunk_byte_idx, _, _) = self.rope.chunk_at_byte(idx);
        chunk.is_char_boundary(idx - chunk_byte_idx)
    }

    /// Rounds `offset` down to the nearest valid UTF-8 character boundary.
    pub(crate) fn floor_char_boundary(&self, offset: u64) -> u64 {
        let mut pos = offset.min(self.rope.len_bytes() as u64);
        while pos > 0 && !self.is_byte_char_boundary(ByteOffset(pos)) {
            pos -= 1;
        }
        pos
    }

    /// Rounds `offset` up to the nearest valid UTF-8 character boundary.
    pub(crate) fn ceil_char_boundary(&self, offset: u64) -> u64 {
        let len = self.rope.len_bytes() as u64;
        let mut pos = offset.min(len);
        while pos < len && !self.is_byte_char_boundary(ByteOffset(pos)) {
            pos += 1;
        }
        pos
    }

    /// Serializes the buffer back to bytes with BOM and line-ending normalization.
    ///
    /// Handles chunk boundaries between `\r` and `\n` without duplicate `\r\r\n` bytes.
    /// Keeps standalone `\r` bytes unchanged under `LineEnding::Lf`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let extra_bom = if self.encoding.utf8_bom { 3 } else { 0 };
        let cap = self.rope.len_bytes().saturating_add(extra_bom);
        let mut out = Vec::with_capacity(cap);

        if self.encoding.utf8_bom && !self.starts_with_bom() {
            out.extend_from_slice(UTF8_BOM);
        }

        match self.encoding.line_ending {
            LineEnding::Crlf => {
                let mut prev_cr = false;
                for chunk in self.rope.chunks() {
                    for &b in chunk.as_bytes() {
                        if b == b'\n' {
                            if !prev_cr {
                                out.push(b'\r');
                            }
                            out.push(b'\n');
                            prev_cr = false;
                        } else {
                            out.push(b);
                            prev_cr = b == b'\r';
                        }
                    }
                }
            }
            LineEnding::Lf => {
                let mut pending_cr = false;
                for chunk in self.rope.chunks() {
                    for &b in chunk.as_bytes() {
                        if pending_cr {
                            if b == b'\n' {
                                out.push(b'\n');
                                pending_cr = false;
                                continue;
                            }
                            out.push(b'\r');
                            pending_cr = false;
                        }
                        if b == b'\r' {
                            pending_cr = true;
                        } else {
                            out.push(b);
                        }
                    }
                }
                if pending_cr {
                    out.push(b'\r');
                }
            }
        }

        out
    }

    fn starts_with_bom(&self) -> bool {
        let mut collected = [0u8; 3];
        let mut filled = 0usize;
        for chunk in self.rope.chunks() {
            for &b in chunk.as_bytes() {
                collected[filled] = b;
                filled += 1;
                if filled == 3 {
                    return &collected == UTF8_BOM;
                }
            }
        }
        false
    }

    /// Returns encoding and line-ending metadata.
    pub fn encoding(&self) -> BufferEncoding {
        self.encoding
    }

    /// Updates the buffer line-ending mode (`LF` or `CRLF`) and bumps revision if changed.
    pub fn set_line_ending(&mut self, line_ending: LineEnding) -> Result<bool, BufferError> {
        if self.read_only {
            return Err(BufferError::ReadOnlyBuffer);
        }
        if self.encoding.line_ending == line_ending {
            return Ok(false);
        }
        self.encoding.line_ending = line_ending;
        self.rev = BufferRev(self.rev.0.saturating_add(1));
        self.host_sync.record_edit(self.rev);
        Ok(true)
    }

    /// Sets read-only protection.
    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    /// Returns whether this buffer rejects edits.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Sets or clears the ephemeral IME preedit overlay without changing `BufferRev`.
    pub fn set_preedit(&mut self, preedit: Option<ImePreedit>) {
        self.preedit = preedit;
    }

    /// Returns the active IME preedit overlay, if any.
    pub fn preedit(&self) -> Option<&ImePreedit> {
        self.preedit.as_ref()
    }

    /// Returns the `HostSync` edit-before-query state.
    pub fn host_sync(&self) -> HostSyncState {
        self.host_sync
    }

    /// Flushes `HostSync` state before an LSP or search query.
    pub fn flush_host_sync(&mut self) -> bool {
        self.host_sync.flush_for_query(self.rev)
    }

    /// Captures a rollback checkpoint with the current revision and BLAKE3 digest.
    pub fn checkpoint(&self) -> Result<FileTurnCheckpoint, BufferError> {
        let snapshot = self.slice_utf8(ByteOffset(0)..self.len_bytes())?;
        let digest = *blake3::hash(snapshot.as_bytes()).as_bytes();
        Ok(FileTurnCheckpoint {
            rev: self.rev,
            content_digest: digest,
            snapshot,
        })
    }

    /// Verifies the checkpoint BLAKE3 digest, then restores the buffer.
    pub fn restore_checkpoint(
        &mut self,
        checkpoint: &FileTurnCheckpoint,
    ) -> Result<BufferRev, BufferError> {
        if self.read_only {
            return Err(BufferError::ReadOnlyBuffer);
        }
        let actual_digest = *blake3::hash(checkpoint.snapshot.as_bytes()).as_bytes();
        if actual_digest != checkpoint.content_digest {
            return Err(BufferError::CorruptCheckpoint);
        }
        self.rope = Rope::from_str(&checkpoint.snapshot);
        self.rev = BufferRev(self.rev.0.saturating_add(1));
        self.host_sync.record_edit(self.rev);
        Ok(self.rev)
    }

    /// Steps a `CharOffset` forward by one UAX #29 extended grapheme cluster.
    pub fn next_grapheme(&self, ch: CharOffset) -> Result<CharOffset, BufferError> {
        let total = self.len_chars();
        if ch.0 > total.0 {
            return Err(BufferError::OutOfBounds {
                requested: ch.0,
                len: total.0,
            });
        }
        if ch.0 == total.0 {
            return Ok(total);
        }
        let start_byte = self.char_to_byte(ch)?;
        let step_chars;
        let mut window = 64u64;
        loop {
            let window_end_char = ch.0.saturating_add(window).min(total.0);
            let end_byte = self.char_to_byte(CharOffset(window_end_char))?;
            let slice = self.slice_utf8(start_byte..end_byte)?;
            let count = slice
                .graphemes(true)
                .next()
                .map_or(1u64, |g| g.chars().count() as u64);
            if window_end_char == total.0 || ch.0.saturating_add(count) < window_end_char {
                step_chars = count;
                break;
            }
            window = window.saturating_mul(4);
        }
        Ok(CharOffset(ch.0.saturating_add(step_chars).min(total.0)))
    }

    /// Steps a `CharOffset` backward by one UAX #29 extended grapheme cluster.
    pub fn prev_grapheme(&self, ch: CharOffset) -> Result<CharOffset, BufferError> {
        let total = self.len_chars();
        if ch.0 > total.0 {
            return Err(BufferError::OutOfBounds {
                requested: ch.0,
                len: total.0,
            });
        }
        if ch.0 == 0 {
            return Ok(CharOffset(0));
        }
        let end_byte = self.char_to_byte(ch)?;
        let step_chars;
        let mut window = 64u64;
        loop {
            let window_start_char = ch.0.saturating_sub(window);
            let start_byte = self.char_to_byte(CharOffset(window_start_char))?;
            let slice = self.slice_utf8(start_byte..end_byte)?;
            let count = slice
                .graphemes(true)
                .next_back()
                .map_or(1u64, |g| g.chars().count() as u64);
            if window_start_char == 0 || ch.0.saturating_sub(count) > window_start_char {
                step_chars = count;
                break;
            }
            window = window.saturating_mul(4);
        }
        Ok(CharOffset(ch.0.saturating_sub(step_chars)))
    }

    /// Steps a cursor selection by one grapheme cluster and keeps `preferred_col`.
    pub fn step_cursor_grapheme(
        &self,
        mut selection: CursorSelection,
        forward: bool,
        extend: bool,
    ) -> Result<CursorSelection, BufferError> {
        let next = if forward {
            self.next_grapheme(selection.head)?
        } else {
            self.prev_grapheme(selection.head)?
        };
        selection.head = next;
        if !extend {
            selection.anchor = next;
        }
        Ok(selection)
    }

    /// Replaces every selection in `state` atomically with `replacement`.
    ///
    /// Returns the new revision and post-edit carets shifted by character delta.
    pub fn apply_multi_cursor_replace(
        &mut self,
        state: &MultiCursorState,
        replacement: &str,
    ) -> Result<(BufferRev, MultiCursorState), BufferError> {
        let mut normalized = state.clone();
        normalized.normalize();
        if normalized.selections.is_empty() {
            return Ok((self.rev, normalized));
        }

        let mut edits = Vec::with_capacity(normalized.selections.len());
        let mut ordered_chars = Vec::with_capacity(normalized.selections.len());
        for sel in &normalized.selections {
            let (s_char, e_char) = sel.ordered();
            let s_byte = self.char_to_byte(s_char)?;
            let e_byte = self.char_to_byte(e_char)?;
            ordered_chars.push((s_char.0, e_char.0));
            edits.push(TextEdit {
                range: s_byte..e_byte,
                replacement: replacement.to_owned(),
            });
        }

        let new_rev = self.apply_batch(self.rev, &edits)?;

        let repl_chars = replacement.chars().count() as i128;
        let mut delta: i128 = 0;
        let mut updated = Vec::with_capacity(ordered_chars.len());
        for (s_char, e_char) in ordered_chars {
            let removed = (e_char - s_char) as i128;
            let new_pos_i128 = (s_char as i128)
                .saturating_add(delta)
                .saturating_add(repl_chars);
            let new_pos = CharOffset(u64::try_from(new_pos_i128.max(0)).unwrap_or(u64::MAX));
            updated.push(CursorSelection::caret(new_pos));
            delta = delta.saturating_add(repl_chars).saturating_sub(removed);
        }

        let mut out_state = MultiCursorState {
            primary: normalized.primary,
            selections: updated,
        };
        out_state.normalize();
        Ok((new_rev, out_state))
    }

    /// Steps every cursor in `state` by one grapheme cluster and normalizes collisions.
    pub fn step_multi_cursor_grapheme(
        &self,
        state: &MultiCursorState,
        forward: bool,
        extend: bool,
    ) -> Result<MultiCursorState, BufferError> {
        let mut next = Vec::with_capacity(state.selections.len());
        for &sel in &state.selections {
            next.push(self.step_cursor_grapheme(sel, forward, extend)?);
        }
        let mut out = MultiCursorState {
            primary: state.primary,
            selections: next,
        };
        out.normalize();
        Ok(out)
    }

    /// Returns the UTF-8 contents of line `line_idx` (`0`-based), or `None` if out of range.
    pub fn line_utf8(&self, line_idx: u64) -> Option<String> {
        let idx = usize::try_from(line_idx).ok()?;
        if idx >= self.rope.len_lines() {
            return None;
        }
        Some(self.rope.line(idx).to_string())
    }

    /// Converts an LSP `(line, character)` coordinate under `encoding` to a UTF-8 `ByteOffset` in `O(log n)`.
    ///
    /// Clamps out-of-range lines to EOF, clamps columns past line content (excluding `\r\n`/`\n`),
    /// and clamps offsets inside multi-byte scalars or UTF-16 surrogate pairs to scalar start.
    pub fn position_to_byte(
        &self,
        pos: srx_proto::LspPosition,
        encoding: srx_proto::PositionEncoding,
    ) -> Result<ByteOffset, BufferError> {
        let total_lines = self.rope.len_lines();
        if total_lines == 0 {
            return Ok(ByteOffset(0));
        }
        let line_idx = pos.line as usize;
        if line_idx >= total_lines {
            return Ok(ByteOffset(self.rope.len_bytes() as u64));
        }
        let line_start_char = self.rope.line_to_char(line_idx);
        let line_start_byte = self.rope.line_to_byte(line_idx);
        let line_slice = self.rope.line(line_idx);
        let mut content_len_chars = line_slice.len_chars();
        if content_len_chars > 0 && line_slice.char(content_len_chars - 1) == '\n' {
            content_len_chars -= 1;
            if content_len_chars > 0 && line_slice.char(content_len_chars - 1) == '\r' {
                content_len_chars -= 1;
            }
        }
        let line_end_char = line_start_char + content_len_chars;
        let line_end_byte = self.rope.char_to_byte(line_end_char);

        let target_byte = match encoding {
            srx_proto::PositionEncoding::Utf32 => {
                let target_char = line_start_char
                    .saturating_add(pos.character as usize)
                    .min(line_end_char);
                self.rope.char_to_byte(target_char)
            }
            srx_proto::PositionEncoding::Utf8 => {
                let raw_byte = line_start_byte
                    .saturating_add(pos.character as usize)
                    .min(line_end_byte);
                let ch = self.rope.byte_to_char(raw_byte);
                self.rope.char_to_byte(ch)
            }
            srx_proto::PositionEncoding::Utf16 => {
                let line_start_u16 = self.rope.char_to_utf16_cu(line_start_char);
                let line_end_u16 = self.rope.char_to_utf16_cu(line_end_char);
                let target_u16 = line_start_u16
                    .saturating_add(pos.character as usize)
                    .min(line_end_u16);
                let ch = self.rope.utf16_cu_to_char(target_u16);
                let ch_byte = self.rope.char_to_byte(ch);
                ch_byte.min(line_end_byte)
            }
        };
        Ok(ByteOffset(target_byte as u64))
    }

    /// Converts a UTF-8 `ByteOffset` on a scalar boundary to an LSP `(line, character)` coordinate in `O(log n)`.
    pub fn byte_to_position(
        &self,
        byte: ByteOffset,
        encoding: srx_proto::PositionEncoding,
    ) -> Result<srx_proto::LspPosition, BufferError> {
        let idx = self.byte_to_usize(byte)?;
        self.ensure_char_boundary(idx, byte)?;
        let line = self.rope.byte_to_line(idx);
        let line_start_byte = self.rope.line_to_byte(line);
        let line_start_char = self.rope.line_to_char(line);
        let col = match encoding {
            srx_proto::PositionEncoding::Utf8 => idx.saturating_sub(line_start_byte),
            srx_proto::PositionEncoding::Utf32 => {
                self.rope.byte_to_char(idx).saturating_sub(line_start_char)
            }
            srx_proto::PositionEncoding::Utf16 => {
                let ch = self.rope.byte_to_char(idx);
                let u16_off = self.rope.char_to_utf16_cu(ch);
                let line_start_u16 = self.rope.char_to_utf16_cu(line_start_char);
                u16_off.saturating_sub(line_start_u16)
            }
        };
        Ok(srx_proto::LspPosition {
            line: u32::try_from(line).unwrap_or(u32::MAX),
            character: u32::try_from(col).unwrap_or(u32::MAX),
        })
    }

    /// Atomically converts and applies a batch of LSP edits checked against `expected` revision.
    pub fn apply_lsp_edits(
        &mut self,
        expected: BufferRev,
        edits: &[LspTextEdit],
        encoding: srx_proto::PositionEncoding,
    ) -> Result<BufferRev, BufferError> {
        if self.read_only {
            return Err(BufferError::ReadOnlyBuffer);
        }
        if expected != self.rev {
            return Err(BufferError::RevisionMismatch {
                expected,
                actual: self.rev,
            });
        }
        let mut converted = Vec::with_capacity(edits.len());
        for edit in edits {
            let start = self.position_to_byte(edit.range.start, encoding)?;
            let end = self.position_to_byte(edit.range.end, encoding)?;
            if start.0 > end.0 {
                return Err(BufferError::OutOfBounds {
                    requested: start.0,
                    len: end.0,
                });
            }
            converted.push(TextEdit {
                range: start..end,
                replacement: edit.new_text.clone(),
            });
        }
        self.apply_batch(expected, &converted)
    }

    fn byte_to_usize(&self, byte: ByteOffset) -> Result<usize, BufferError> {
        let len = self.rope.len_bytes() as u64;
        if byte.0 > len {
            return Err(BufferError::OutOfBounds {
                requested: byte.0,
                len,
            });
        }
        usize::try_from(byte.0).map_err(|_| BufferError::OutOfBounds {
            requested: byte.0,
            len,
        })
    }

    fn char_to_usize(&self, ch: CharOffset) -> Result<usize, BufferError> {
        let len = self.rope.len_chars() as u64;
        if ch.0 > len {
            return Err(BufferError::OutOfBounds {
                requested: ch.0,
                len,
            });
        }
        usize::try_from(ch.0).map_err(|_| BufferError::OutOfBounds {
            requested: ch.0,
            len,
        })
    }

    fn ensure_char_boundary(&self, byte_idx: usize, byte: ByteOffset) -> Result<(), BufferError> {
        if byte_idx == self.rope.len_bytes() || byte_idx == 0 {
            return Ok(());
        }
        let ch = self.rope.byte_to_char(byte_idx);
        if self.rope.char_to_byte(ch) != byte_idx {
            return Err(BufferError::InvalidBoundary(byte));
        }
        Ok(())
    }
}

impl Default for RopeBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl TextBuffer for RopeBuffer {
    fn rev(&self) -> BufferRev {
        self.rev
    }

    fn len_bytes(&self) -> ByteOffset {
        ByteOffset(self.rope.len_bytes() as u64)
    }

    fn len_chars(&self) -> CharOffset {
        CharOffset(self.rope.len_chars() as u64)
    }

    fn len_utf16(&self) -> Utf16UnitOffset {
        Utf16UnitOffset(self.rope.len_utf16_cu() as u64)
    }

    fn len_lines(&self) -> u64 {
        self.rope.len_lines() as u64
    }

    fn byte_to_char(&self, byte: ByteOffset) -> Result<CharOffset, BufferError> {
        let idx = self.byte_to_usize(byte)?;
        self.ensure_char_boundary(idx, byte)?;
        Ok(CharOffset(self.rope.byte_to_char(idx) as u64))
    }

    fn char_to_byte(&self, ch: CharOffset) -> Result<ByteOffset, BufferError> {
        let idx = self.char_to_usize(ch)?;
        Ok(ByteOffset(self.rope.char_to_byte(idx) as u64))
    }

    fn char_to_utf16(&self, ch: CharOffset) -> Result<Utf16UnitOffset, BufferError> {
        let idx = self.char_to_usize(ch)?;
        Ok(Utf16UnitOffset(self.rope.char_to_utf16_cu(idx) as u64))
    }

    fn utf16_to_char(&self, u16_off: Utf16UnitOffset) -> Result<CharOffset, BufferError> {
        let len = self.rope.len_utf16_cu() as u64;
        if u16_off.0 > len {
            return Err(BufferError::OutOfBounds {
                requested: u16_off.0,
                len,
            });
        }
        let idx = usize::try_from(u16_off.0).map_err(|_| BufferError::OutOfBounds {
            requested: u16_off.0,
            len,
        })?;
        Ok(CharOffset(self.rope.utf16_cu_to_char(idx) as u64))
    }

    fn byte_to_line(&self, byte: ByteOffset) -> Result<u64, BufferError> {
        let idx = self.byte_to_usize(byte)?;
        self.ensure_char_boundary(idx, byte)?;
        Ok(self.rope.byte_to_line(idx) as u64)
    }

    fn byte_to_line_byte_col(&self, byte: ByteOffset) -> Result<(u64, ByteOffset), BufferError> {
        let idx = self.byte_to_usize(byte)?;
        self.ensure_char_boundary(idx, byte)?;
        let line = self.rope.byte_to_line(idx);
        let line_start = self.rope.line_to_byte(line);
        Ok((line as u64, ByteOffset((idx - line_start) as u64)))
    }

    fn line_byte_range(&self, line_idx: u64) -> Option<Range<ByteOffset>> {
        let idx = usize::try_from(line_idx).ok()?;
        let total_lines = self.rope.len_lines();
        if idx >= total_lines {
            return None;
        }
        let start = self.rope.line_to_byte(idx);
        let end = if idx + 1 < total_lines {
            self.rope.line_to_byte(idx + 1)
        } else {
            self.rope.len_bytes()
        };
        Some(ByteOffset(start as u64)..ByteOffset(end as u64))
    }

    fn validate_span(&self, span: ByteSpan) -> Result<(), BufferError> {
        if span.rev != self.rev {
            return Err(BufferError::RevisionMismatch {
                expected: span.rev,
                actual: self.rev,
            });
        }
        if !span.is_valid() {
            return Err(BufferError::OutOfBounds {
                requested: span.start.0,
                len: span.end.0,
            });
        }
        let s = self.byte_to_usize(span.start)?;
        let e = self.byte_to_usize(span.end)?;
        self.ensure_char_boundary(s, span.start)?;
        self.ensure_char_boundary(e, span.end)?;
        Ok(())
    }

    fn slice_utf8(&self, range: Range<ByteOffset>) -> Result<String, BufferError> {
        if range.start.0 > range.end.0 {
            return Err(BufferError::OutOfBounds {
                requested: range.start.0,
                len: range.end.0,
            });
        }
        let s = self.byte_to_usize(range.start)?;
        let e = self.byte_to_usize(range.end)?;
        self.ensure_char_boundary(s, range.start)?;
        self.ensure_char_boundary(e, range.end)?;
        let sc = self.rope.byte_to_char(s);
        let ec = self.rope.byte_to_char(e);
        Ok(self.rope.slice(sc..ec).to_string())
    }

    fn apply_batch(
        &mut self,
        expected: BufferRev,
        edits: &[TextEdit],
    ) -> Result<BufferRev, BufferError> {
        if self.read_only {
            return Err(BufferError::ReadOnlyBuffer);
        }
        if expected != self.rev {
            return Err(BufferError::RevisionMismatch {
                expected,
                actual: self.rev,
            });
        }
        if edits.is_empty() {
            return Ok(self.rev);
        }

        // Validate each edit before any rope mutation (atomic batch semantics).
        let mut resolved: Vec<(usize, usize, &str)> = Vec::with_capacity(edits.len());
        for edit in edits {
            if edit.range.start.0 > edit.range.end.0 {
                return Err(BufferError::OutOfBounds {
                    requested: edit.range.start.0,
                    len: edit.range.end.0,
                });
            }
            let s = self.byte_to_usize(edit.range.start)?;
            let e = self.byte_to_usize(edit.range.end)?;
            self.ensure_char_boundary(s, edit.range.start)?;
            self.ensure_char_boundary(e, edit.range.end)?;
            resolved.push((s, e, edit.replacement.as_str()));
        }

        // Sort by (start, end) to find overlaps and duplicate points.
        resolved.sort_by_key(|&(s, e, _)| (s, e));
        for pair in resolved.windows(2) {
            let (s1, e1, _) = pair[0];
            let (s2, e2, _) = pair[1];
            if s1 == s2 && e1 == e2 && s1 == e1 {
                return Err(BufferError::OverlappingEdits);
            }
            if s2 < e1 {
                return Err(BufferError::OverlappingEdits);
            }
        }

        // Apply in descending byte order so earlier coordinates remain valid.
        for &(s, e, replacement) in resolved.iter().rev() {
            let sc = self.rope.byte_to_char(s);
            let ec = self.rope.byte_to_char(e);
            if sc < ec {
                self.rope.remove(sc..ec);
            }
            if !replacement.is_empty() {
                self.rope.insert(sc, replacement);
            }
        }

        self.rev = BufferRev(self.rev.0.saturating_add(1));
        self.host_sync.record_edit(self.rev);
        Ok(self.rev)
    }
}

fn detect_line_ending(text: &str) -> LineEnding {
    let bytes = text.as_bytes();
    if let Some(nl_idx) = bytes.iter().position(|&b| b == b'\n')
        && nl_idx > 0
        && bytes[nl_idx - 1] == b'\r'
    {
        return LineEnding::Crlf;
    }
    LineEnding::Lf
}

#[cfg(test)]
mod lsp_offset_tests {
    use super::*;
    use srx_proto::{LspPosition, LspRange, PositionEncoding};

    #[test]
    fn lsp_positions_handle_utf8_utf16_surrogates_and_crlf() {
        let buf = RopeBuffer::from_str("a😀b\r\ncé\n");
        // Line 0 content: "a😀b" (bytes: 1+4+1=6, utf16: 1+2+1=4, utf32: 3)
        assert_eq!(
            buf.position_to_byte(
                LspPosition {
                    line: 0,
                    character: 1
                },
                PositionEncoding::Utf16
            ),
            Ok(ByteOffset(1))
        );
        // Mid-surrogate (utf16 col 2 inside 😀) clamps to scalar start (byte 1)
        assert_eq!(
            buf.position_to_byte(
                LspPosition {
                    line: 0,
                    character: 2
                },
                PositionEncoding::Utf16
            ),
            Ok(ByteOffset(1))
        );
        assert_eq!(
            buf.position_to_byte(
                LspPosition {
                    line: 0,
                    character: 3
                },
                PositionEncoding::Utf16
            ),
            Ok(ByteOffset(5))
        );
        // Column past line end excludes \r\n (clamps to byte 6)
        assert_eq!(
            buf.position_to_byte(
                LspPosition {
                    line: 0,
                    character: 99
                },
                PositionEncoding::Utf16
            ),
            Ok(ByteOffset(6))
        );
        // Round-trip byte -> position for 'b' (byte 5)
        assert_eq!(
            buf.byte_to_position(ByteOffset(5), PositionEncoding::Utf16),
            Ok(LspPosition {
                line: 0,
                character: 3
            })
        );
        assert_eq!(
            buf.byte_to_position(ByteOffset(5), PositionEncoding::Utf32),
            Ok(LspPosition {
                line: 0,
                character: 2
            })
        );
        assert_eq!(
            buf.byte_to_position(ByteOffset(5), PositionEncoding::Utf8),
            Ok(LspPosition {
                line: 0,
                character: 5
            })
        );
        // Line 1 'é' starts at byte 9 (after "a😀b\r\nc")
        assert_eq!(
            buf.byte_to_position(ByteOffset(9), PositionEncoding::Utf8),
            Ok(LspPosition {
                line: 1,
                character: 1
            })
        );
        assert_eq!(
            buf.position_to_byte(
                LspPosition {
                    line: 1,
                    character: 2
                },
                PositionEncoding::Utf8
            ),
            Ok(ByteOffset(9))
        );
        // Out-of-range line clamps to EOF
        assert_eq!(
            buf.position_to_byte(
                LspPosition {
                    line: 99,
                    character: 0
                },
                PositionEncoding::Utf16
            ),
            Ok(buf.len_bytes())
        );
    }

    #[test]
    fn apply_lsp_edits_checks_rev_and_applies_atomically() {
        let mut buf = RopeBuffer::from_str("let x = \"😀\";\nlet y = 1;\n");
        let edits = [
            LspTextEdit {
                range: LspRange {
                    start: LspPosition {
                        line: 0,
                        character: 9,
                    },
                    end: LspPosition {
                        line: 0,
                        character: 11,
                    },
                },
                new_text: "ok".to_owned(),
            },
            LspTextEdit {
                range: LspRange {
                    start: LspPosition {
                        line: 1,
                        character: 8,
                    },
                    end: LspPosition {
                        line: 1,
                        character: 9,
                    },
                },
                new_text: "42".to_owned(),
            },
        ];
        assert!(matches!(
            buf.apply_lsp_edits(BufferRev(9), &edits, PositionEncoding::Utf16),
            Err(BufferError::RevisionMismatch { .. })
        ));
        let new_rev = buf
            .apply_lsp_edits(BufferRev(0), &edits, PositionEncoding::Utf16)
            .unwrap_or_else(|e| panic!("apply_lsp_edits failed: {e}"));
        assert_eq!(new_rev, BufferRev(1));
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())
                .unwrap_or_default(),
            "let x = \"ok\";\nlet y = 42;\n"
        );
    }
}

fn find_next_wrapped(haystack: &str, needle: &str, from: usize) -> Option<(usize, usize)> {
    let start = from.min(haystack.len());
    if let Some(rel) = haystack[start..].find(needle) {
        let s = start + rel;
        return Some((s, s + needle.len()));
    }
    haystack[..start]
        .find(needle)
        .map(|s| (s, s + needle.len()))
}

/// Clipboard payload preserving whether the copy/cut came from whole-line caret fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyCutPayload {
    pub text: String,
    pub whole_line: bool,
}

/// Case transformation operations supported by [`MultiCursorState::build_case_transform_edits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaseTransform {
    Upper,
    Lower,
    Title,
    Swap,
    Snake,
    Camel,
    Pascal,
    Kebab,
    ScreamingSnake,
    Dot,
    Path,
    Sentence,
    Train,
}

/// Counts computed across the active selection(s) or full buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TextStats {
    pub lines: usize,
    pub words: usize,
    pub chars: usize,
    pub bytes: usize,
    pub selection_only: bool,
}

impl TextStats {
    /// Formats a concise single-line summary for status bars and command output.
    #[must_use]
    pub fn format_summary(&self) -> String {
        format!(
            "{}: {} words, {} chars, {} lines, {} bytes",
            if self.selection_only {
                "Selection"
            } else {
                "Document"
            },
            self.words,
            self.chars,
            self.lines,
            self.bytes
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharClass {
    Word,
    Space,
    Newline,
    Punct,
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn char_class(c: char) -> CharClass {
    if is_word_char(c) {
        CharClass::Word
    } else if c == '\n' {
        CharClass::Newline
    } else if c.is_whitespace() {
        CharClass::Space
    } else {
        CharClass::Punct
    }
}

fn line_content_chars_at(buf: &RopeBuffer, line_idx: usize) -> usize {
    let slice = buf.rope.line(line_idx);
    let mut len = slice.len_chars();
    if len > 0 && slice.char(len - 1) == '\n' {
        len -= 1;
        if len > 0 && slice.char(len - 1) == '\r' {
            len -= 1;
        }
    }
    len
}

fn leading_indent_char_count(line: &str) -> usize {
    line.chars().take_while(|c| matches!(c, ' ' | '\t')).count()
}

fn strip_leading_indent_chars(line: &str, count: usize) -> &str {
    let mut byte_idx = 0usize;
    for (stripped, ch) in line.chars().enumerate() {
        if stripped >= count || !matches!(ch, ' ' | '\t') {
            break;
        }
        byte_idx += ch.len_utf8();
    }
    &line[byte_idx..]
}

fn is_void_html_tag(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TagKind {
    Open,
    Close,
    SelfClose,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TagToken {
    kind: TagKind,
    name: String,
    start_char: u64,
    end_char: u64,
}

fn is_tag_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_tag_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.')
}

fn scan_tag_tokens(base_char: u64, text: &str) -> Vec<TagToken> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut cur_char = base_char;

    let advance_to = |from: usize, to: usize, ch_pos: &mut u64| {
        if to > from {
            *ch_pos += text[from..to].chars().count() as u64;
        }
    };

    while i < len {
        if bytes[i] != b'<' {
            let step = text[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
            cur_char += 1;
            continue;
        }
        let start_idx = i;
        let start_char = cur_char;
        if bytes[i..].starts_with(b"<!--") {
            let end_rel = text[i + 4..].find("-->").map(|p| i + 4 + p + 3);
            let next_i = end_rel.unwrap_or(len);
            advance_to(i, next_i, &mut cur_char);
            i = next_i;
            continue;
        }
        if bytes[i..].starts_with(b"<!") {
            let end_rel = text[i + 2..].find('>').map(|p| i + 2 + p + 1);
            let next_i = end_rel.unwrap_or(len);
            advance_to(i, next_i, &mut cur_char);
            i = next_i;
            continue;
        }
        if bytes[i..].starts_with(b"<?") {
            let end_rel = text[i + 2..].find("?>").map(|p| i + 2 + p + 2);
            let next_i = end_rel.unwrap_or(len);
            advance_to(i, next_i, &mut cur_char);
            i = next_i;
            continue;
        }
        let mut j = i + 1;
        let is_close = if j < len && bytes[j] == b'/' {
            j += 1;
            true
        } else {
            false
        };
        if j >= len || !is_tag_name_start(bytes[j]) {
            i += 1;
            cur_char += 1;
            continue;
        }
        let name_start = j;
        while j < len && is_tag_name_char(bytes[j]) {
            j += 1;
        }
        let name = &text[name_start..j];
        let mut quote: Option<u8> = None;
        let mut closed = false;
        let mut self_close = false;
        while j < len {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
                j += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                quote = Some(b);
                j += 1;
                continue;
            }
            if b == b'>' {
                let mut back = j;
                while back > name_start && bytes[back - 1].is_ascii_whitespace() {
                    back -= 1;
                }
                if !is_close && back > name_start && bytes[back - 1] == b'/' {
                    self_close = true;
                }
                j += 1;
                closed = true;
                break;
            }
            if b == b'<' {
                break;
            }
            j += 1;
        }
        if closed {
            advance_to(start_idx, j, &mut cur_char);
            let kind = if is_close {
                TagKind::Close
            } else if self_close {
                TagKind::SelfClose
            } else {
                TagKind::Open
            };
            tokens.push(TagToken {
                kind,
                name: name.to_owned(),
                start_char,
                end_char: cur_char,
            });
            i = j;
        } else {
            i += 1;
            cur_char += 1;
        }
    }
    tokens
}

fn split_identifier_words(segment: &str) -> Vec<String> {
    let chars: Vec<char> = segment.chars().collect();
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    for i in 0..chars.len() {
        let c = chars[i];
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev = if i > 0 { Some(chars[i - 1]) } else { None };
        let next = chars.get(i + 1).copied();
        let split_before = if cur.is_empty() {
            false
        } else if let Some(p) = prev {
            (p.is_lowercase() && c.is_uppercase())
                || (p.is_uppercase() && c.is_uppercase() && next.is_some_and(char::is_lowercase))
        } else {
            false
        };
        if split_before {
            words.push(std::mem::take(&mut cur));
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn push_capitalized(out: &mut String, word: &str) {
    let mut chars = word.chars();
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
}

fn convert_identifier_line(line: &str, kind: CaseTransform) -> String {
    let lead_len = line
        .bytes()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r'))
        .count();
    let rest = &line[lead_len..];
    let trail_len = rest
        .bytes()
        .rev()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r'))
        .count();
    let core_len = rest.len().saturating_sub(trail_len);
    let prefix = &line[..lead_len];
    let core = &rest[..core_len];
    let suffix = &rest[core_len..];
    let words = split_identifier_words(core);
    if words.is_empty() {
        return line.to_owned();
    }
    let mut out = String::with_capacity(line.len());
    out.push_str(prefix);
    match kind {
        CaseTransform::Snake => {
            for (idx, w) in words.iter().enumerate() {
                if idx > 0 {
                    out.push('_');
                }
                for lc in w.chars().flat_map(char::to_lowercase) {
                    out.push(lc);
                }
            }
        }
        CaseTransform::Kebab => {
            for (idx, w) in words.iter().enumerate() {
                if idx > 0 {
                    out.push('-');
                }
                for lc in w.chars().flat_map(char::to_lowercase) {
                    out.push(lc);
                }
            }
        }
        CaseTransform::ScreamingSnake => {
            for (idx, w) in words.iter().enumerate() {
                if idx > 0 {
                    out.push('_');
                }
                for uc in w.chars().flat_map(char::to_uppercase) {
                    out.push(uc);
                }
            }
        }
        CaseTransform::Dot => {
            for (idx, w) in words.iter().enumerate() {
                if idx > 0 {
                    out.push('.');
                }
                for lc in w.chars().flat_map(char::to_lowercase) {
                    out.push(lc);
                }
            }
        }
        CaseTransform::Camel => {
            for (idx, w) in words.iter().enumerate() {
                if idx == 0 {
                    for lc in w.chars().flat_map(char::to_lowercase) {
                        out.push(lc);
                    }
                } else {
                    push_capitalized(&mut out, w);
                }
            }
        }
        CaseTransform::Pascal => {
            for w in &words {
                push_capitalized(&mut out, w);
            }
        }
        CaseTransform::Path => {
            for (idx, w) in words.iter().enumerate() {
                if idx > 0 {
                    out.push('/');
                }
                for lc in w.chars().flat_map(char::to_lowercase) {
                    out.push(lc);
                }
            }
        }
        CaseTransform::Train => {
            for (idx, w) in words.iter().enumerate() {
                if idx > 0 {
                    out.push('-');
                }
                push_capitalized(&mut out, w);
            }
        }
        CaseTransform::Sentence => {
            for (idx, w) in words.iter().enumerate() {
                if idx > 0 {
                    out.push(' ');
                    for lc in w.chars().flat_map(char::to_lowercase) {
                        out.push(lc);
                    }
                } else {
                    push_capitalized(&mut out, w);
                }
            }
        }
        _ => out.push_str(core),
    }
    out.push_str(suffix);
    out
}

fn is_matching_delimiter_pair(open: char, close: char) -> bool {
    matches!(
        (open, close),
        ('(', ')') | ('[', ']') | ('{', '}') | ('<', '>') | ('"', '"') | ('\'', '\'') | ('`', '`')
    )
}

fn toggle_word_str(word: &str) -> Option<String> {
    let target = match word.to_ascii_lowercase().as_str() {
        "true" => "false",
        "false" => "true",
        "yes" => "no",
        "no" => "yes",
        "on" => "off",
        "off" => "on",
        "enable" => "disable",
        "disable" => "enable",
        "enabled" => "disabled",
        "disabled" => "enabled",
        "show" => "hide",
        "hide" => "show",
        "open" => "close",
        "close" => "open",
        "start" => "stop",
        "stop" => "start",
        "min" => "max",
        "max" => "min",
        "asc" => "desc",
        "desc" => "asc",
        "left" => "right",
        "right" => "left",
        "up" => "down",
        "down" => "up",
        "width" => "height",
        "height" => "width",
        "public" => "private",
        "private" => "public",
        "and" => "or",
        "or" => "and",
        "0" => "1",
        "1" => "0",
        _ => return None,
    };
    let mut has_alpha = false;
    let mut all_upper = true;
    for ch in word.chars() {
        if ch.is_alphabetic() {
            has_alpha = true;
            if !ch.is_uppercase() {
                all_upper = false;
                break;
            }
        }
    }
    if has_alpha && all_upper {
        Some(target.to_ascii_uppercase())
    } else if word.chars().next().is_some_and(char::is_uppercase) {
        let mut out = String::with_capacity(target.len());
        push_capitalized(&mut out, target);
        Some(out)
    } else {
        Some(target.to_owned())
    }
}

fn parse_leading_number(line: &str) -> Option<f64> {
    let s = line.trim_start();
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut i = 0usize;
    if bytes[i] == b'+' || bytes[i] == b'-' {
        i += 1;
    }
    let mut has_digit = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        has_digit = true;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_digit = true;
            i += 1;
        }
    }
    if !has_digit {
        return None;
    }
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        let exp_start = i;
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let mut has_exp_digit = false;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_exp_digit = true;
            i += 1;
        }
        if !has_exp_digit {
            i = exp_start;
        }
    }
    s[..i].parse::<f64>().ok().filter(|v| v.is_finite())
}

fn transform_case_str(input: &str, kind: CaseTransform) -> String {
    match kind {
        CaseTransform::Upper => input.to_uppercase(),
        CaseTransform::Lower => input.to_lowercase(),
        CaseTransform::Title => {
            let mut out = String::with_capacity(input.len());
            let mut prev_alnum = false;
            for c in input.chars() {
                if c.is_alphanumeric() {
                    if prev_alnum {
                        for lc in c.to_lowercase() {
                            out.push(lc);
                        }
                    } else {
                        for uc in c.to_uppercase() {
                            out.push(uc);
                        }
                    }
                    prev_alnum = true;
                } else {
                    out.push(c);
                    prev_alnum = false;
                }
            }
            out
        }
        CaseTransform::Swap => {
            let mut out = String::with_capacity(input.len());
            for c in input.chars() {
                if c.is_uppercase() {
                    for lc in c.to_lowercase() {
                        out.push(lc);
                    }
                } else if c.is_lowercase() {
                    for uc in c.to_uppercase() {
                        out.push(uc);
                    }
                } else {
                    out.push(c);
                }
            }
            out
        }
        CaseTransform::Snake
        | CaseTransform::Camel
        | CaseTransform::Pascal
        | CaseTransform::Kebab
        | CaseTransform::ScreamingSnake
        | CaseTransform::Dot
        | CaseTransform::Path
        | CaseTransform::Sentence
        | CaseTransform::Train => input
            .split('\n')
            .map(|line| convert_identifier_line(line, kind))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

fn find_enclosing_bracket_chars(buf: &RopeBuffer, sc: usize, ec: usize) -> Option<(usize, usize)> {
    let total_chars = buf.len_chars().0 as usize;
    let sc_c = sc.min(total_chars);
    let ec_c = ec.min(total_chars);
    let scan_lo = sc_c.saturating_sub(crate::folding::MAX_PAIR_SCAN_BYTES);
    let scan_hi = ec_c
        .saturating_add(crate::folding::MAX_PAIR_SCAN_BYTES)
        .min(total_chars);

    let mut stack: Vec<char> = Vec::new();
    let mut open_pos: Option<usize> = None;
    let mut target_open_ch = '\0';
    for idx in (scan_lo..sc_c).rev() {
        let c = buf.rope.char(idx);
        match c {
            ')' | ']' | '}' => stack.push(c),
            '(' | '[' | '{' => {
                let want = match c {
                    '(' => ')',
                    '[' => ']',
                    _ => '}',
                };
                if stack.last().copied() == Some(want) {
                    stack.pop();
                } else if stack.is_empty() {
                    open_pos = Some(idx);
                    target_open_ch = c;
                    break;
                } else {
                    return None;
                }
            }
            _ => {}
        }
    }
    let open_idx = open_pos?;
    let target_close_ch = match target_open_ch {
        '(' => ')',
        '[' => ']',
        _ => '}',
    };
    let mut depth = 0usize;
    for idx in open_idx..scan_hi {
        let c = buf.rope.char(idx);
        if c == target_open_ch {
            depth += 1;
        } else if c == target_close_ch {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return if idx >= ec_c {
                    Some((open_idx, idx))
                } else {
                    None
                };
            }
        }
    }
    None
}

fn build_merged_delete_batch(
    buf: &RopeBuffer,
    primary: usize,
    raw_ranges: &[(u64, u64)],
) -> Result<(Vec<TextEdit>, MultiCursorState), BufferError> {
    if raw_ranges.is_empty() {
        return Ok((
            Vec::new(),
            MultiCursorState::new(CursorSelection::caret(CharOffset(0))),
        ));
    }
    let mut sorted = raw_ranges.to_vec();
    sorted.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
    for (s, e) in sorted {
        if let Some(prev) = merged.last_mut()
            && prev.1 >= s
        {
            prev.1 = prev.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    let mut edits = Vec::with_capacity(merged.len());
    let mut after_sels = Vec::with_capacity(merged.len());
    let mut removed = 0u64;
    for (sc, ec) in merged {
        let sb = buf.char_to_byte(CharOffset(sc))?;
        let eb = buf.char_to_byte(CharOffset(ec))?;
        edits.push(TextEdit {
            range: sb..eb,
            replacement: String::new(),
        });
        after_sels.push(CursorSelection::caret(CharOffset(
            sc.saturating_sub(removed),
        )));
        removed = removed.saturating_add(ec.saturating_sub(sc));
    }
    let mut after = MultiCursorState {
        primary: primary.min(after_sels.len().saturating_sub(1)),
        selections: after_sels,
    };
    after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
    Ok((edits, after))
}

/// Line permutation operations supported by [`permute_lines_edits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinePermuteOp {
    Reverse,
    Unique,
    SortAsc,
    SortDesc,
    SortAscIgnoreCase,
    RemoveEmpty,
    SortNatural,
    CollapseBlank,
    SortLength,
    Shuffle,
    UniqueIgnoreCase,
    KeepDuplicates,
    SortLengthDesc,
    SortNumeric,
    UniqueAdjacent,
    TrimLines,
    NumberLines,
    StripLineNumbers,
    QuoteLinesDouble,
    QuoteLinesSingle,
    JoinLinesComma,
    SplitOnComma,
    UnquoteLines,
    SplitOnWhitespace,
    ToggleBulletList,
    ToggleTodoCheckbox,
    SortDescIgnoreCase,
    SortNaturalDesc,
    QuoteLinesBacktick,
    JoinLinesSpace,
    SortNumericDesc,
    SortByWordCount,
    KeepUniqueOnly,
    JoinLinesTab,
    SortByWordCountDesc,
    SplitOnSemicolon,
    JoinLinesSemicolon,
    ToggleBlockquote,
    SplitOnPipe,
    JoinLinesPipe,
    SortByLastWord,
    TrimEmptyEdgeLines,
    SortByLastWordDesc,
    SplitOnTab,
    ToggleNumberedList,
    SortByExtension,
    SortByExtensionDesc,
    SplitOnColon,
    JoinLinesColon,
    DoubleSpaceLines,
}

/// Pure-Rust text encoding/decoding operations supported by [`apply_text_codec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextCodecOp {
    Base64Encode,
    Base64Decode,
    UrlEncode,
    UrlDecode,
    HtmlEncode,
    HtmlDecode,
    JsonEscape,
    JsonUnescape,
    Rot13,
    HexEncode,
    HexDecode,
    ReverseChars,
    JsonPretty,
    JsonMinify,
    JsonSortKeys,
    UnicodeEscape,
    UnicodeUnescape,
    StripAnsi,
    Blake3Hex,
    Slugify,
    RegexEscape,
    Base64UrlEncode,
    Base64UrlDecode,
    ShellQuote,
    StripHtmlTags,
    NormalizeWhitespace,
    QueryStringToJson,
    JsonToQueryString,
    DecToHex,
    HexToDec,
    DecToBin,
    BinToDec,
    AsciiFold,
    CsvEscape,
    CsvUnescape,
    DecToOct,
    OctToDec,
    SqlEscape,
    SqlUnescape,
    StripPunctuation,
    XmlEscape,
    XmlUnescape,
    StripDigits,
    KeepDigitsOnly,
    ReverseWords,
    StripMarkdown,
    CStringEscape,
    CStringUnescape,
    Rot47,
    StripNonAscii,
    CollapseSpaces,
    ReverseCharsPerLine,
    HexToBin,
    BinToHex,
    StripControlChars,
    KeepLettersOnly,
    KeepAlphanumeric,
    SortWordsPerLine,
    OctToHex,
    HexToOct,
    OctToBin,
    BinToOct,
    UniqueWordsPerLine,
    SortWordsPerLineDesc,
}

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_decode_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(BASE64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() >= 2 {
            out.push(BASE64_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() == 3 {
            out.push(BASE64_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_base64_utf8(input: &str) -> Option<String> {
    let filtered: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if filtered.is_empty() {
        return Some(String::new());
    }
    if !filtered.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    let total_chunks = filtered.len() / 4;
    for (ci, chunk) in filtered.as_chunks::<4>().0.iter().enumerate() {
        let is_last = ci + 1 == total_chunks;
        let v0 = base64_decode_val(chunk[0])?;
        let v1 = base64_decode_val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return None;
        }
        if pad2 && !pad3 {
            return None;
        }
        let v2 = if pad2 {
            0
        } else {
            base64_decode_val(chunk[2])?
        };
        let v3 = if pad3 {
            0
        } else {
            base64_decode_val(chunk[3])?
        };
        if pad2 && pad3 && (v1 & 0x0F) != 0 {
            return None;
        }
        if !pad2 && pad3 && (v2 & 0x03) != 0 {
            return None;
        }
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((triple & 0xFF) as u8);
        }
    }
    String::from_utf8(out).ok()
}

fn encode_url(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn decode_url_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn encode_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn decode_html(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let max_end = (i + 14).min(bytes.len());
            if let Some(rel_semi) = bytes[i + 1..max_end].iter().position(|&b| b == b';') {
                let entity = &input[i + 1..i + 1 + rel_semi];
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some('\u{00A0}'),
                    s if s.starts_with("#x") || s.starts_with("#X") => {
                        let digits = &s[2..];
                        (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()))
                            .then(|| u32::from_str_radix(digits, 16).ok())
                            .flatten()
                            .filter(|&n| n != 0)
                            .and_then(char::from_u32)
                    }
                    s if s.starts_with('#') => {
                        let digits = &s[1..];
                        (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| digits.parse::<u32>().ok())
                            .flatten()
                            .filter(|&n| n != 0)
                            .and_then(char::from_u32)
                    }
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += rel_semi + 2;
                    continue;
                }
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn encode_json_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            _ => out.push(c),
        }
    }
    out
}

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let mut val = 0u16;
    for &b in &bytes[..4] {
        val = (val << 4) | u16::from(hex_nibble(b)?);
    }
    Some(val)
}

fn decode_json_string(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'\\' => out.push('\\'),
                b'"' => out.push('"'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let hi = parse_hex4(bytes.get(i + 1..)?)?;
                    i += 4;
                    if (0xD800..=0xDBFF).contains(&hi) {
                        if bytes.get(i + 1) != Some(&b'\\') || bytes.get(i + 2) != Some(&b'u') {
                            return None;
                        }
                        let lo = parse_hex4(bytes.get(i + 3..)?)?;
                        if !(0xDC00..=0xDFFF).contains(&lo) {
                            return None;
                        }
                        let scalar =
                            0x10000 + (((u32::from(hi) - 0xD800) << 10) | (u32::from(lo) - 0xDC00));
                        out.push(char::from_u32(scalar)?);
                        i += 6;
                    } else if (0xDC00..=0xDFFF).contains(&hi) {
                        return None;
                    } else {
                        out.push(char::from_u32(u32::from(hi))?);
                    }
                }
                _ => return None,
            }
            i += 1;
        } else {
            let ch = input[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Some(out)
}

/// Maximum number of lines bookmarked by [`invert_bookmarks_in_buffer`].
pub const MAX_INVERTED_BOOKMARKS: usize = 4_096;

fn is_escaped_at(buf: &RopeBuffer, idx: usize) -> bool {
    let mut bs = 0usize;
    let mut cur = idx;
    while cur > 0 && buf.rope.char(cur - 1) == '\\' {
        bs += 1;
        cur -= 1;
    }
    bs % 2 == 1
}

fn find_enclosing_quote_pair(
    buf: &RopeBuffer,
    sc: usize,
    ec: usize,
    max_window: usize,
) -> Option<(usize, usize)> {
    let total = buf.len_chars().0 as usize;
    let left_floor = sc.saturating_sub(max_window);
    let right_ceil = ec.saturating_add(max_window).min(total);
    let mut best: Option<(usize, usize)> = None;
    for q in ['"', '\'', '`'] {
        let mut open = None;
        let mut i = sc;
        while i > left_floor {
            i -= 1;
            let ch = buf.rope.char(i);
            if ch == '\n' {
                break;
            }
            if ch == q && !is_escaped_at(buf, i) {
                open = Some(i);
                break;
            }
        }
        let Some(open_idx) = open else {
            continue;
        };
        let mut close = None;
        let mut j = ec;
        while j < right_ceil {
            let ch = buf.rope.char(j);
            if ch == '\n' {
                break;
            }
            if ch == q && !is_escaped_at(buf, j) {
                close = Some(j);
                break;
            }
            j += 1;
        }
        if let Some(close_idx) = close
            && open_idx < close_idx
        {
            match best {
                Some((bo, bc)) if close_idx - open_idx >= bc - bo => {}
                _ => best = Some((open_idx, close_idx)),
            }
        }
    }
    best
}

fn rewrite_quoted_body(inner: &str, old_q: char, new_q: char) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.peek().copied() {
                Some('\\') => {
                    out.push('\\');
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                }
                Some(next) if next == old_q => {
                    let _ = chars.next();
                    out.push(old_q);
                }
                Some(next) => {
                    out.push('\\');
                    let _ = chars.next();
                    out.push(next);
                }
                None => out.push('\\'),
            }
        } else if c == new_q {
            out.push('\\');
            out.push(new_q);
        } else {
            out.push(c);
        }
    }
    out
}

fn collapse_horizontal_ws(input: &str, preserve_leading_indent: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut lines = input.split('\n').peekable();
    while let Some(line) = lines.next() {
        let mut chars = line.chars().peekable();
        if preserve_leading_indent {
            while let Some(&c) = chars.peek() {
                if c == ' ' || c == '\t' {
                    out.push(c);
                    let _ = chars.next();
                } else {
                    break;
                }
            }
        }
        let mut ws_run = 0usize;
        for c in chars {
            if c == ' ' || c == '\t' {
                ws_run += 1;
            } else {
                if ws_run > 0 {
                    out.push(' ');
                    ws_run = 0;
                }
                out.push(c);
            }
        }
        if ws_run > 0 {
            out.push(' ');
        }
        if lines.peek().is_some() {
            out.push('\n');
        }
    }
    out
}

fn apply_rot13(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        let mapped = match c {
            'a'..='z' => ((c as u8 - b'a' + 13) % 26 + b'a') as char,
            'A'..='Z' => ((c as u8 - b'A' + 13) % 26 + b'A') as char,
            other => other,
        };
        out.push(mapped);
    }
    out
}

fn encode_hex_utf8(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn decode_hex_utf8(input: &str) -> Option<String> {
    let filtered: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if filtered.is_empty() {
        return Some(String::new());
    }
    if !filtered.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(filtered.len() / 2);
    for pair in filtered.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    String::from_utf8(out).ok()
}

fn build_delete_line_set_edits(
    buf: &RopeBuffer,
    lines: &std::collections::BTreeSet<u64>,
) -> Result<(Vec<TextEdit>, usize), BufferError> {
    if lines.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let total_lines = buf.len_lines();
    let deleted_count = lines.len();
    let sorted: Vec<u64> = lines.iter().copied().collect();
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for ln in sorted {
        if let Some(last) = runs.last_mut()
            && ln == last.1 + 1
        {
            last.1 = ln;
        } else {
            runs.push((ln, ln));
        }
    }
    let mut edits = Vec::with_capacity(runs.len());
    for (start_ln, end_ln) in runs.into_iter().rev() {
        let start_b = buf
            .line_byte_range(start_ln)
            .ok_or(BufferError::OutOfBounds {
                requested: start_ln,
                len: total_lines,
            })?
            .start;
        let end_b = if end_ln + 1 < total_lines {
            buf.line_byte_range(end_ln + 1)
                .ok_or(BufferError::OutOfBounds {
                    requested: end_ln + 1,
                    len: total_lines,
                })?
                .start
        } else {
            buf.len_bytes()
        };
        let adjusted_start = if end_ln + 1 == total_lines && start_ln > 0 {
            let prev_end = buf
                .line_byte_range(start_ln - 1)
                .ok_or(BufferError::OutOfBounds {
                    requested: start_ln - 1,
                    len: total_lines,
                })?
                .end;
            if prev_end.0 < start_b.0 {
                prev_end
            } else if start_b.0 > 0 {
                ByteOffset(start_b.0 - 1)
            } else {
                start_b
            }
        } else {
            start_b
        };
        edits.push(TextEdit {
            range: adjusted_start..end_b,
            replacement: String::new(),
        });
    }
    Ok((edits, deleted_count))
}

/// Builds non-overlapping edits that remove every line containing at least one bookmark.
///
/// Returns `(edits, deleted_line_count)`.
pub fn build_delete_bookmarked_lines_edits(
    buf: &RopeBuffer,
    bookmarks: &crate::macros::BookmarkSet,
) -> Result<(Vec<TextEdit>, usize), BufferError> {
    let anchors = bookmarks.list();
    if anchors.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let max_bytes = buf.len_bytes().0;
    let total_lines = buf.len_lines();
    let mut lines = std::collections::BTreeSet::new();
    for anchor in anchors {
        let clamped = ByteOffset(anchor.offset.0.min(max_bytes));
        if let Ok(ln) = buf.byte_to_line(clamped)
            && ln < total_lines
        {
            lines.insert(ln);
        }
    }
    build_delete_line_set_edits(buf, &lines)
}

/// Builds non-overlapping edits that remove every line without a bookmark.
///
/// Returns a safe no-op when `bookmarks` is empty so users never delete the full document.
pub fn build_delete_unbookmarked_lines_edits(
    buf: &RopeBuffer,
    bookmarks: &crate::macros::BookmarkSet,
) -> Result<(Vec<TextEdit>, usize), BufferError> {
    let anchors = bookmarks.list();
    if anchors.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let max_bytes = buf.len_bytes().0;
    let total_lines = buf.len_lines();
    let mut bookmarked = std::collections::BTreeSet::new();
    for anchor in anchors {
        let clamped = ByteOffset(anchor.offset.0.min(max_bytes));
        if let Ok(ln) = buf.byte_to_line(clamped)
            && ln < total_lines
        {
            bookmarked.insert(ln);
        }
    }
    if bookmarked.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let unbookmarked: std::collections::BTreeSet<u64> = (0..total_lines)
        .filter(|ln| !bookmarked.contains(ln))
        .collect();
    build_delete_line_set_edits(buf, &unbookmarked)
}

/// Re-anchors bookmarks at the start of every remaining line (bounded by [`MAX_INVERTED_BOOKMARKS`]).
pub fn reanchor_bookmarks_on_all_lines(
    buf: &RopeBuffer,
    bookmarks: &mut crate::macros::BookmarkSet,
) -> usize {
    bookmarks.clear();
    let limit = buf.len_lines().min(MAX_INVERTED_BOOKMARKS as u64);
    for ln in 0..limit {
        if let Some(r) = buf.line_byte_range(ln) {
            let _ = bookmarks.toggle(r.start);
        }
    }
    bookmarks.list().len()
}

/// Replaces `bookmarks` with one anchor at the start of every previously unbookmarked line
/// (bounded by [`MAX_INVERTED_BOOKMARKS`]). Returns the new bookmark count.
pub fn invert_bookmarks_in_buffer(
    buf: &RopeBuffer,
    bookmarks: &mut crate::macros::BookmarkSet,
) -> usize {
    let max_bytes = buf.len_bytes().0;
    let mut marked_lines = std::collections::BTreeSet::new();
    for anchor in bookmarks.list() {
        let clamped = ByteOffset(anchor.offset.0.min(max_bytes));
        if let Ok(ln) = buf.byte_to_line(clamped) {
            marked_lines.insert(ln);
        }
    }
    bookmarks.clear();
    let limit = buf.len_lines().min(MAX_INVERTED_BOOKMARKS as u64);
    for ln in 0..limit {
        if !marked_lines.contains(&ln)
            && let Some(r) = buf.line_byte_range(ln)
        {
            let _ = bookmarks.toggle(r.start);
        }
    }
    bookmarks.list().len()
}

/// Extracts every line containing at least one bookmark, joined with `'\n'`.
///
/// Returns `(joined_text, unique_line_count)`.
pub fn build_extract_bookmarked_lines_text(
    buf: &RopeBuffer,
    bookmarks: &crate::macros::BookmarkSet,
) -> Result<(String, usize), BufferError> {
    let anchors = bookmarks.list();
    if anchors.is_empty() {
        return Ok((String::new(), 0));
    }
    let max_bytes = buf.len_bytes().0;
    let total_lines = buf.len_lines();
    let mut lines = std::collections::BTreeSet::new();
    for anchor in anchors {
        let clamped = ByteOffset(anchor.offset.0.min(max_bytes));
        if let Ok(ln) = buf.byte_to_line(clamped)
            && ln < total_lines
        {
            lines.insert(ln);
        }
    }
    if lines.is_empty() {
        return Ok((String::new(), 0));
    }
    let mut out = Vec::with_capacity(lines.len());
    for ln in &lines {
        if let Some(range) = buf.line_byte_range(*ln) {
            let raw = buf.slice_utf8(range)?;
            let stripped = raw.strip_suffix('\n').unwrap_or(&raw);
            let stripped = stripped.strip_suffix('\r').unwrap_or(stripped);
            out.push(stripped.to_owned());
        }
    }
    Ok((out.join("\n"), out.len()))
}

fn find_align_delim_char_col(line: &str, delim: char) -> Option<usize> {
    let chars: Vec<char> = line.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if ch != delim {
            continue;
        }
        let prev = if i > 0 { Some(chars[i - 1]) } else { None };
        let next = chars.get(i + 1).copied();
        let valid = match delim {
            '=' => !matches!(prev, Some('=' | '!' | '<' | '>')) && !matches!(next, Some('=' | '>')),
            ':' => prev != Some(':') && next != Some(':'),
            _ => true,
        };
        if valid {
            return Some(i);
        }
    }
    None
}

fn sort_json_value_keys(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted: std::collections::BTreeMap<String, serde_json::Value> =
                std::collections::BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, sort_json_value_keys(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(sort_json_value_keys).collect())
        }
        other => other,
    }
}

fn format_json_codec(input: &str, op: TextCodecOp) -> Option<String> {
    let val = crate::json_edit::JsoncDocument::parse(input)
        .ok()?
        .to_value()
        .ok()?;
    let mut out = match op {
        TextCodecOp::JsonPretty => serde_json::to_string_pretty(&val).ok()?,
        TextCodecOp::JsonMinify => serde_json::to_string(&val).ok()?,
        TextCodecOp::JsonSortKeys => {
            serde_json::to_string_pretty(&sort_json_value_keys(val)).ok()?
        }
        _ => return None,
    };
    if input.ends_with('\n') {
        out.push('\n');
    }
    Some(out)
}

fn encode_unicode_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else if (ch as u32) <= 0xFFFF {
            use std::fmt::Write;
            let _ = write!(out, "\\u{:04X}", ch as u32);
        } else {
            use std::fmt::Write;
            let mut buf = [0u16; 2];
            let units = ch.encode_utf16(&mut buf);
            for unit in units {
                let _ = write!(out, "\\u{unit:04X}");
            }
        }
    }
    out
}

fn parse_u16_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let mut val = 0u16;
    for &b in &bytes[..4] {
        val = (val << 4) | u16::from(hex_nibble(b)?);
    }
    Some(val)
}

fn decode_unicode_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'u' {
            if i + 2 < bytes.len() && bytes[i + 2] == b'{' {
                let start = i + 3;
                let mut end = start;
                while end < bytes.len() && end - start < 6 && bytes[end].is_ascii_hexdigit() {
                    end += 1;
                }
                if end > start
                    && end < bytes.len()
                    && bytes[end] == b'}'
                    && let Ok(code) = u32::from_str_radix(&input[start..end], 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                    i = end + 1;
                    continue;
                }
            } else if i + 6 <= bytes.len()
                && let Some(hi) = parse_u16_hex4(&bytes[i + 2..i + 6])
            {
                if (0xD800..=0xDBFF).contains(&hi)
                    && i + 12 <= bytes.len()
                    && bytes[i + 6] == b'\\'
                    && bytes[i + 7] == b'u'
                    && let Some(lo) = parse_u16_hex4(&bytes[i + 8..i + 12])
                    && (0xDC00..=0xDFFF).contains(&lo)
                {
                    let scalar = 0x10000 + (u32::from(hi - 0xD800) << 10) + u32::from(lo - 0xDC00);
                    if let Some(ch) = char::from_u32(scalar) {
                        out.push(ch);
                        i += 12;
                        continue;
                    }
                } else if let Some(ch) = char::from_u32(u32::from(hi)) {
                    out.push(ch);
                    i += 6;
                    continue;
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn strip_ansi_escapes(input: &str) -> String {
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
                Some(']') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for nc in chars.by_ref() {
                        if nc == '\x07' || (prev_esc && nc == '\\') {
                            break;
                        }
                        prev_esc = nc == '\x1b';
                    }
                }
                Some(' '..='~') => {
                    let _ = chars.next();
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
        out.push(c);
    }
    out
}

/// Removes a leading line number, its separator, and the one space or tab after it.
///
/// Any further whitespace is the indentation of the text and stays, so this reverses
/// [`LinePermuteOp::NumberLines`]. A digit after the separator means a value such as
/// `3.14` or `12:30`, not a line number.
fn strip_line_number_prefix(line: &str) -> &str {
    let rest = line.trim_start_matches([' ', '\t']);
    let after = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    if after.len() == rest.len() {
        return line;
    }
    if let Some(rem) = after.strip_prefix(['.', ':', ')']) {
        if rem.starts_with(|c: char| c.is_ascii_digit()) {
            return line;
        }
        rem.strip_prefix([' ', '\t']).unwrap_or(rem)
    } else {
        after.strip_prefix('\t').unwrap_or(line)
    }
}

/// Applies a pure-Rust Base64, URL, HTML, JSON, Unicode, ANSI, ROT13, Hex, or character-reverse
/// transformation.
///
/// Returns `None` for invalid Base64, URL, JSON, or Hex decode inputs (or non-UTF-8 output).
pub fn apply_text_codec(input: &str, op: TextCodecOp) -> Option<String> {
    match op {
        TextCodecOp::Base64Encode => Some(encode_base64(input.as_bytes())),
        TextCodecOp::Base64Decode => decode_base64_utf8(input),
        TextCodecOp::UrlEncode => Some(encode_url(input)),
        TextCodecOp::UrlDecode => decode_url_utf8(input),
        TextCodecOp::HtmlEncode => Some(encode_html(input)),
        TextCodecOp::HtmlDecode => Some(decode_html(input)),
        TextCodecOp::JsonEscape => Some(encode_json_string(input)),
        TextCodecOp::JsonUnescape => decode_json_string(input),
        TextCodecOp::Rot13 => Some(apply_rot13(input)),
        TextCodecOp::HexEncode => Some(encode_hex_utf8(input)),
        TextCodecOp::HexDecode => decode_hex_utf8(input),
        TextCodecOp::ReverseChars => Some(input.chars().rev().collect()),
        TextCodecOp::JsonPretty | TextCodecOp::JsonMinify | TextCodecOp::JsonSortKeys => {
            format_json_codec(input, op)
        }
        TextCodecOp::UnicodeEscape => Some(encode_unicode_escapes(input)),
        TextCodecOp::UnicodeUnescape => Some(decode_unicode_escapes(input)),
        TextCodecOp::StripAnsi => Some(strip_ansi_escapes(input)),
        TextCodecOp::Blake3Hex => Some(blake3::hash(input.as_bytes()).to_hex().to_string()),
        TextCodecOp::Slugify => Some(slugify_str(input)),
        TextCodecOp::RegexEscape => Some(regex::escape(input)),
        TextCodecOp::Base64UrlEncode => Some(encode_base64url(input.as_bytes())),
        TextCodecOp::Base64UrlDecode => decode_base64url_utf8(input),
        TextCodecOp::ShellQuote => Some(shell_quote_posix(input)),
        TextCodecOp::StripHtmlTags => Some(strip_html_tags(input)),
        TextCodecOp::NormalizeWhitespace => {
            Some(input.split_whitespace().collect::<Vec<_>>().join(" "))
        }
        TextCodecOp::QueryStringToJson => query_string_to_json(input),
        TextCodecOp::JsonToQueryString => json_to_query_string(input),
        TextCodecOp::DecToHex => parse_signed_radix(input, 10, None).map(|n| {
            if n < 0 {
                format!("-0x{:x}", n.unsigned_abs())
            } else {
                format!("0x{:x}", n.unsigned_abs())
            }
        }),
        TextCodecOp::HexToDec => {
            parse_signed_radix(input, 16, Some(("0x", "0X"))).map(|n| n.to_string())
        }
        TextCodecOp::DecToBin => parse_signed_radix(input, 10, None).map(|n| {
            if n < 0 {
                format!("-0b{:b}", n.unsigned_abs())
            } else {
                format!("0b{:b}", n.unsigned_abs())
            }
        }),
        TextCodecOp::BinToDec => {
            parse_signed_radix(input, 2, Some(("0b", "0B"))).map(|n| n.to_string())
        }
        TextCodecOp::AsciiFold => Some(ascii_fold_str(input)),
        TextCodecOp::CsvEscape => Some(format!("\"{}\"", input.replace('"', "\"\""))),
        TextCodecOp::CsvUnescape => unescape_doubled_quote(input, '"'),
        TextCodecOp::DecToOct => parse_signed_radix(input, 10, None).map(|n| {
            if n < 0 {
                format!("-0o{:o}", n.unsigned_abs())
            } else {
                format!("0o{:o}", n.unsigned_abs())
            }
        }),
        TextCodecOp::OctToDec => {
            parse_signed_radix(input, 8, Some(("0o", "0O"))).map(|n| n.to_string())
        }
        TextCodecOp::SqlEscape => Some(format!("'{}'", input.replace('\'', "''"))),
        TextCodecOp::SqlUnescape => unescape_doubled_quote(input, '\''),
        TextCodecOp::StripPunctuation => Some(
            input
                .chars()
                .filter(|c| !c.is_ascii_punctuation())
                .collect(),
        ),
        TextCodecOp::XmlEscape => Some(xml_escape_str(input)),
        TextCodecOp::XmlUnescape => Some(xml_unescape_str(input)),
        TextCodecOp::StripDigits => Some(input.chars().filter(|c| !c.is_ascii_digit()).collect()),
        TextCodecOp::KeepDigitsOnly => Some(input.chars().filter(char::is_ascii_digit).collect()),
        TextCodecOp::ReverseWords => Some(
            input
                .split('\n')
                .map(|line| {
                    let has_cr = line.ends_with('\r');
                    let core = line.strip_suffix('\r').unwrap_or(line);
                    let rev = core.split_whitespace().rev().collect::<Vec<_>>().join(" ");
                    if has_cr { format!("{rev}\r") } else { rev }
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        TextCodecOp::StripMarkdown => Some(strip_markdown_str(input)),
        TextCodecOp::CStringEscape => Some(c_string_escape_str(input)),
        TextCodecOp::CStringUnescape => c_string_unescape_str(input),
        TextCodecOp::Rot47 => Some(rot47_str(input)),
        TextCodecOp::StripNonAscii => Some(input.chars().filter(char::is_ascii).collect()),
        TextCodecOp::CollapseSpaces => Some(collapse_spaces_per_line(input)),
        TextCodecOp::ReverseCharsPerLine => Some(
            input
                .split('\n')
                .map(|line| {
                    let has_cr = line.ends_with('\r');
                    let core = line.strip_suffix('\r').unwrap_or(line);
                    let rev: String = core.chars().rev().collect();
                    if has_cr { format!("{rev}\r") } else { rev }
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        TextCodecOp::HexToBin => parse_signed_radix(input, 16, Some(("0x", "0X"))).map(|n| {
            if n < 0 {
                format!("-0b{:b}", n.unsigned_abs())
            } else {
                format!("0b{:b}", n.unsigned_abs())
            }
        }),
        TextCodecOp::BinToHex => parse_signed_radix(input, 2, Some(("0b", "0B"))).map(|n| {
            if n < 0 {
                format!("-0x{:x}", n.unsigned_abs())
            } else {
                format!("0x{:x}", n.unsigned_abs())
            }
        }),
        TextCodecOp::StripControlChars => Some(
            input
                .chars()
                .filter(|&c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
                .collect(),
        ),
        TextCodecOp::KeepLettersOnly => Some(input.chars().filter(|c| c.is_alphabetic()).collect()),
        TextCodecOp::KeepAlphanumeric => {
            Some(input.chars().filter(|c| c.is_alphanumeric()).collect())
        }
        TextCodecOp::SortWordsPerLine => Some(
            input
                .split('\n')
                .map(|line| {
                    let has_cr = line.ends_with('\r');
                    let core = line.strip_suffix('\r').unwrap_or(line);
                    let mut words: Vec<&str> = core.split_whitespace().collect();
                    words.sort_by(|a, b| {
                        a.to_lowercase()
                            .cmp(&b.to_lowercase())
                            .then_with(|| a.cmp(b))
                    });
                    let joined = words.join(" ");
                    if has_cr {
                        format!("{joined}\r")
                    } else {
                        joined
                    }
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        TextCodecOp::OctToHex => parse_signed_radix(input, 8, Some(("0o", "0O"))).map(|n| {
            if n < 0 {
                format!("-0x{:x}", n.unsigned_abs())
            } else {
                format!("0x{:x}", n.unsigned_abs())
            }
        }),
        TextCodecOp::HexToOct => parse_signed_radix(input, 16, Some(("0x", "0X"))).map(|n| {
            if n < 0 {
                format!("-0o{:o}", n.unsigned_abs())
            } else {
                format!("0o{:o}", n.unsigned_abs())
            }
        }),
        TextCodecOp::OctToBin => parse_signed_radix(input, 8, Some(("0o", "0O"))).map(|n| {
            if n < 0 {
                format!("-0b{:b}", n.unsigned_abs())
            } else {
                format!("0b{:b}", n.unsigned_abs())
            }
        }),
        TextCodecOp::BinToOct => parse_signed_radix(input, 2, Some(("0b", "0B"))).map(|n| {
            if n < 0 {
                format!("-0o{:o}", n.unsigned_abs())
            } else {
                format!("0o{:o}", n.unsigned_abs())
            }
        }),
        TextCodecOp::UniqueWordsPerLine => Some(
            input
                .split('\n')
                .map(|line| {
                    let has_cr = line.ends_with('\r');
                    let core = line.strip_suffix('\r').unwrap_or(line);
                    let mut seen = std::collections::HashSet::new();
                    let words: Vec<&str> = core
                        .split_whitespace()
                        .filter(|w| seen.insert(*w))
                        .collect();
                    let joined = words.join(" ");
                    if has_cr {
                        format!("{joined}\r")
                    } else {
                        joined
                    }
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        TextCodecOp::SortWordsPerLineDesc => Some(
            input
                .split('\n')
                .map(|line| {
                    let has_cr = line.ends_with('\r');
                    let core = line.strip_suffix('\r').unwrap_or(line);
                    let mut words: Vec<&str> = core.split_whitespace().collect();
                    words.sort_by(|a, b| {
                        b.to_lowercase()
                            .cmp(&a.to_lowercase())
                            .then_with(|| b.cmp(a))
                    });
                    let joined = words.join(" ");
                    if has_cr {
                        format!("{joined}\r")
                    } else {
                        joined
                    }
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ),
    }
}

fn strip_ordered_list_prefix(rest: &str) -> Option<&str> {
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 && rest.as_bytes().get(digits..digits + 2) == Some(b". ") {
        Some(&rest[digits + 2..])
    } else {
        None
    }
}

fn toggle_numbered_list_lines(body: &str) -> String {
    let lines: Vec<&str> = body.split('\n').collect();
    let non_blank: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| !l.strip_suffix('\r').unwrap_or(l).trim().is_empty())
        .collect();
    let all_numbered = !non_blank.is_empty()
        && non_blank.iter().all(|l| {
            let core = l.strip_suffix('\r').unwrap_or(l);
            let (_, rest) = split_leading_indent(core);
            strip_ordered_list_prefix(rest).is_some()
        });
    let mut seq = 1usize;
    let out_lines: Vec<String> = lines
        .into_iter()
        .map(|line| {
            let has_cr = line.ends_with('\r');
            let core = line.strip_suffix('\r').unwrap_or(line);
            if core.trim().is_empty() {
                return line.to_owned();
            }
            let (indent, rest) = split_leading_indent(core);
            let mut s = if all_numbered {
                let stripped = strip_ordered_list_prefix(rest).unwrap_or(rest);
                format!("{indent}{stripped}")
            } else {
                let numbered = format!("{indent}{seq}. {rest}");
                seq += 1;
                numbered
            };
            if has_cr {
                s.push('\r');
            }
            s
        })
        .collect();
    out_lines.join("\n")
}

fn line_file_extension(line: &str) -> String {
    let trimmed = line.trim();
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    if let Some(dot) = base.rfind('.')
        && dot > 0
        && dot + 1 < base.len()
    {
        base[dot + 1..].to_ascii_lowercase()
    } else {
        String::new()
    }
}

fn c_string_escape_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn c_string_unescape_str(input: &str) -> Option<String> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let esc = chars.next()?;
        match esc {
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            'x' => {
                let h1 = chars.next()?;
                let h2 = chars.next()?;
                let mut hex = String::with_capacity(2);
                hex.push(h1);
                hex.push(h2);
                let byte = u8::from_str_radix(&hex, 16).ok()?;
                if byte > 0x7f {
                    return None;
                }
                out.push(char::from(byte));
            }
            _ => return None,
        }
    }
    Some(out)
}

fn rot47_str(input: &str) -> String {
    input
        .chars()
        .map(|ch| {
            if ch.is_ascii() && (33..=126).contains(&(ch as u8)) {
                char::from(33 + (((ch as u8) - 33 + 47) % 94))
            } else {
                ch
            }
        })
        .collect()
}

fn collapse_spaces_per_line(input: &str) -> String {
    input
        .split('\n')
        .map(|line| {
            let has_cr = line.ends_with('\r');
            let core = line.strip_suffix('\r').unwrap_or(line);
            let mut out = String::with_capacity(core.len());
            let mut prev_ws = false;
            for ch in core.chars() {
                if matches!(ch, ' ' | '\t') {
                    if !prev_ws {
                        out.push(' ');
                        prev_ws = true;
                    }
                } else {
                    out.push(ch);
                    prev_ws = false;
                }
            }
            if has_cr {
                out.push('\r');
            }
            out
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn xml_escape_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_unescape_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after = &rest[amp_idx + 1..];
        let Some(semi_idx) = after.find(';') else {
            out.push_str(&rest[amp_idx..]);
            return out;
        };
        let entity = &after[..semi_idx];
        let decoded = match entity {
            "apos" => Some('\''),
            "quot" => Some('"'),
            "gt" => Some('>'),
            "lt" => Some('<'),
            "amp" => Some('&'),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => {
                entity[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[semi_idx + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn strip_markdown_inline(line: &str) -> String {
    // 1. Convert [label](url) -> label (single-line, skipping nested '[').
    let mut linked = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(open_b) = rest.find('[') {
        linked.push_str(&rest[..open_b]);
        let after_open = &rest[open_b + 1..];
        let Some(close_b) = after_open.find(']') else {
            linked.push('[');
            rest = after_open;
            continue;
        };
        let label = &after_open[..close_b];
        let after_close = &after_open[close_b + 1..];
        if !label.contains('[')
            && let Some(url_rest) = after_close.strip_prefix('(')
            && let Some(close_p) = url_rest.find(')')
        {
            linked.push_str(label);
            rest = &url_rest[close_p + 1..];
        } else {
            linked.push('[');
            rest = after_open;
        }
    }
    linked.push_str(rest);

    // 2. Strip **, __, ~~, and backticks.
    let no_multi = linked
        .replace("**", "")
        .replace("__", "")
        .replace("~~", "")
        .replace('`', "");

    // 3. Strip matching single *...* italic pairs when inner text is non-empty and
    //    does not start or end with whitespace (bare '_' is kept for snake_case).
    let chars: Vec<char> = no_multi.chars().collect();
    let mut out = String::with_capacity(no_multi.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '*'
            && i + 1 < chars.len()
            && !chars[i + 1].is_whitespace()
            && let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '*')
        {
            let end_idx = i + 1 + rel_end;
            if end_idx > i + 1 && !chars[end_idx - 1].is_whitespace() {
                for &c in &chars[i + 1..end_idx] {
                    out.push(c);
                }
                i = end_idx + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn strip_markdown_str(input: &str) -> String {
    input
        .split('\n')
        .map(|line| {
            let has_cr = line.ends_with('\r');
            let core = line.strip_suffix('\r').unwrap_or(line);
            let hash_count = core.bytes().take_while(|&b| b == b'#').count();
            let mut body = if (1..=6).contains(&hash_count)
                && core.as_bytes().get(hash_count) == Some(&b' ')
            {
                &core[hash_count + 1..]
            } else {
                core
            };
            if let Some(after_q) = body.strip_prefix("> ") {
                body = after_q;
            } else if let Some(after_q) = body.strip_prefix('>') {
                body = after_q;
            }
            let cleaned = strip_markdown_inline(body);
            if has_cr {
                format!("{cleaned}\r")
            } else {
                cleaned
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn toggle_blockquote_lines(body: &str) -> String {
    let lines: Vec<&str> = body.split('\n').collect();
    let non_blank: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| !l.strip_suffix('\r').unwrap_or(l).trim().is_empty())
        .collect();
    let all_quoted = !non_blank.is_empty()
        && non_blank.iter().all(|l| {
            let core = l.strip_suffix('\r').unwrap_or(l);
            let (_, rest) = split_leading_indent(core);
            rest.starts_with('>')
        });
    let out_lines: Vec<String> = lines
        .into_iter()
        .map(|line| {
            let has_cr = line.ends_with('\r');
            let core = line.strip_suffix('\r').unwrap_or(line);
            if core.trim().is_empty() {
                return line.to_owned();
            }
            let (indent, rest) = split_leading_indent(core);
            let next_rest = if all_quoted {
                rest.strip_prefix("> ")
                    .or_else(|| rest.strip_prefix('>'))
                    .unwrap_or(rest)
            } else {
                let mut s = String::with_capacity(indent.len() + 2 + rest.len());
                s.push_str(indent);
                s.push_str("> ");
                s.push_str(rest);
                if has_cr {
                    s.push('\r');
                }
                return s;
            };
            let mut s = String::with_capacity(indent.len() + next_rest.len() + usize::from(has_cr));
            s.push_str(indent);
            s.push_str(next_rest);
            if has_cr {
                s.push('\r');
            }
            s
        })
        .collect();
    out_lines.join("\n")
}

fn line_end_excluding_eol(buf: &RopeBuffer, line_idx: usize, total_chars: usize) -> usize {
    let line_count = buf.len_lines() as usize;
    let raw_end = if line_idx + 1 < line_count {
        buf.rope.line_to_char(line_idx + 1)
    } else {
        total_chars
    };
    let mut end = raw_end.min(total_chars);
    let line_start = buf.rope.line_to_char(line_idx);
    if end > line_start && buf.rope.char(end - 1) == '\n' {
        end -= 1;
    }
    if end > line_start && buf.rope.char(end - 1) == '\r' {
        end -= 1;
    }
    end
}

fn unescape_doubled_quote(input: &str, quote: char) -> Option<String> {
    let mut chars = input.chars();
    if chars.next() != Some(quote) {
        return None;
    }
    if !input.ends_with(quote) || input.len() < 2 * quote.len_utf8() {
        return None;
    }
    let inner = &input[quote.len_utf8()..input.len() - quote.len_utf8()];
    let mut out = String::with_capacity(inner.len());
    let mut it = inner.chars();
    while let Some(ch) = it.next() {
        if ch == quote {
            if it.next() == Some(quote) {
                out.push(quote);
            } else {
                return None;
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn parse_signed_radix(input: &str, radix: u32, prefixes: Option<(&str, &str)>) -> Option<i128> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(s) = trimmed.strip_prefix('-') {
        (true, s)
    } else if let Some(s) = trimmed.strip_prefix('+') {
        (false, s)
    } else {
        (false, trimmed)
    };
    let body = if let Some((lo, hi)) = prefixes {
        rest.strip_prefix(lo)
            .or_else(|| rest.strip_prefix(hi))
            .unwrap_or(rest)
    } else {
        rest
    };
    let cleaned: String = body.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() {
        return None;
    }
    let mag = u128::from_str_radix(&cleaned, radix).ok()?;
    if neg {
        if mag == (i128::MAX as u128) + 1 {
            Some(i128::MIN)
        } else {
            i128::try_from(mag).ok().map(|v| -v)
        }
    } else {
        i128::try_from(mag).ok()
    }
}

fn ascii_fold_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' => out.push('A'),
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => out.push('a'),
            'Æ' => out.push_str("AE"),
            'æ' => out.push_str("ae"),
            'Ç' => out.push('C'),
            'ç' => out.push('c'),
            'È' | 'É' | 'Ê' | 'Ë' => out.push('E'),
            'è' | 'é' | 'ê' | 'ë' => out.push('e'),
            'Ì' | 'Í' | 'Î' | 'Ï' => out.push('I'),
            'ì' | 'í' | 'î' | 'ï' => out.push('i'),
            'Ð' | 'Đ' => out.push('D'),
            'ð' | 'đ' => out.push('d'),
            'Ñ' => out.push('N'),
            'ñ' => out.push('n'),
            'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' => out.push('O'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' => out.push('o'),
            'Œ' => out.push_str("OE"),
            'œ' => out.push_str("oe"),
            'Ù' | 'Ú' | 'Û' | 'Ü' => out.push('U'),
            'ù' | 'ú' | 'û' | 'ü' => out.push('u'),
            'Ý' | 'Ÿ' => out.push('Y'),
            'ý' | 'ÿ' => out.push('y'),
            'Ł' => out.push('L'),
            'ł' => out.push('l'),
            'ß' => out.push_str("ss"),
            '“' | '”' => out.push('"'),
            '‘' | '’' => out.push('\''),
            '—' | '–' => out.push('-'),
            '…' => out.push_str("..."),
            '\u{00A0}' => out.push(' '),
            '×' => out.push('x'),
            '÷' => out.push('/'),
            other => out.push(other),
        }
    }
    out
}

fn shell_quote_posix(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        if in_tag {
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                }
            } else if ch == '"' || ch == '\'' {
                quote = Some(ch);
            } else if ch == '>' {
                in_tag = false;
            }
        } else if ch == '<' {
            in_tag = true;
            quote = None;
        } else {
            out.push(ch);
        }
    }
    out
}

fn query_string_to_json(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let qs = trimmed.strip_prefix('?').unwrap_or(trimmed);
    if qs.is_empty() {
        return None;
    }
    let mut map: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for seg in qs.split('&') {
        if seg.is_empty() {
            continue;
        }
        let (rk, rv) = seg.split_once('=').unwrap_or((seg, ""));
        let key = decode_url_utf8(&rk.replace('+', " "))?;
        let val = decode_url_utf8(&rv.replace('+', " "))?;
        map.entry(key).or_default().push(val);
    }
    if map.is_empty() {
        return None;
    }
    let mut obj = serde_json::Map::new();
    for (k, mut vals) in map {
        if vals.len() == 1 {
            obj.insert(k, serde_json::Value::String(vals.remove(0)));
        } else {
            obj.insert(
                k,
                serde_json::Value::Array(vals.into_iter().map(serde_json::Value::String).collect()),
            );
        }
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(obj)).ok()
}

fn json_scalar_to_string(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Null => Some(String::new()),
        _ => None,
    }
}

fn json_to_query_string(input: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(input.trim()).ok()?;
    let serde_json::Value::Object(map) = parsed else {
        return None;
    };
    let mut sorted = std::collections::BTreeMap::new();
    for (k, v) in map {
        sorted.insert(k, v);
    }
    let mut pairs = Vec::new();
    for (k, v) in sorted {
        let ek = encode_url(&k);
        match v {
            serde_json::Value::Array(items) => {
                for item in &items {
                    let s = json_scalar_to_string(item)?;
                    pairs.push(format!("{ek}={}", encode_url(&s)));
                }
            }
            other => {
                let s = json_scalar_to_string(&other)?;
                pairs.push(format!("{ek}={}", encode_url(&s)));
            }
        }
    }
    Some(pairs.join("&"))
}

fn unquote_line_preserving_cr(line: &str) -> String {
    let has_cr = line.ends_with('\r');
    let core = line.strip_suffix('\r').unwrap_or(line);
    let trimmed = core.trim_matches([' ', '\t']);
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
            || (bytes[0] == b'`' && bytes[bytes.len() - 1] == b'`'))
    {
        let q = bytes[0] as char;
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                if ch == '\\' || ch == q {
                    out.push(ch);
                } else {
                    out.push('\\');
                    out.push(ch);
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        if escaped {
            out.push('\\');
        }
        let lead = &core[..core.len() - core.trim_start_matches([' ', '\t']).len()];
        let tail = &core[core.trim_end_matches([' ', '\t']).len()..];
        if has_cr {
            format!("{lead}{out}{tail}\r")
        } else {
            format!("{lead}{out}{tail}")
        }
    } else {
        line.to_owned()
    }
}

fn split_leading_indent(core: &str) -> (&str, &str) {
    let idx = core
        .bytes()
        .position(|b| b != b' ' && b != b'\t')
        .unwrap_or(core.len());
    core.split_at(idx)
}

fn toggle_bullet_lines(body: &str) -> String {
    let lines: Vec<&str> = body.split('\n').collect();
    let non_blank: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| !l.strip_suffix('\r').unwrap_or(l).trim().is_empty())
        .collect();
    let all_bulleted = !non_blank.is_empty()
        && non_blank.iter().all(|l| {
            let core = l.strip_suffix('\r').unwrap_or(l);
            let (_, rest) = split_leading_indent(core);
            rest.starts_with("- ") || rest.starts_with("* ")
        });
    let out_lines: Vec<String> = lines
        .into_iter()
        .map(|line| {
            let has_cr = line.ends_with('\r');
            let core = line.strip_suffix('\r').unwrap_or(line);
            if core.trim().is_empty() {
                return line.to_owned();
            }
            let (indent, rest) = split_leading_indent(core);
            let next_rest = if all_bulleted {
                rest.strip_prefix("- ")
                    .or_else(|| rest.strip_prefix("* "))
                    .unwrap_or(rest)
                    .to_owned()
            } else if rest.starts_with("- ") || rest.starts_with("* ") {
                rest.to_owned()
            } else {
                format!("- {rest}")
            };
            if has_cr {
                format!("{indent}{next_rest}\r")
            } else {
                format!("{indent}{next_rest}")
            }
        })
        .collect();
    out_lines.join("\n")
}

fn toggle_todo_line(line: &str) -> String {
    let has_cr = line.ends_with('\r');
    let core = line.strip_suffix('\r').unwrap_or(line);
    if core.trim().is_empty() {
        return line.to_owned();
    }
    let (indent, rest) = split_leading_indent(core);
    let next_rest = if let Some(after) = rest.strip_prefix("- [ ] ") {
        format!("- [x] {after}")
    } else if let Some(after) = rest
        .strip_prefix("- [x] ")
        .or_else(|| rest.strip_prefix("- [X] "))
    {
        after.to_owned()
    } else if let Some(after) = rest.strip_prefix("- ") {
        format!("- [ ] {after}")
    } else {
        format!("- [ ] {rest}")
    };
    if has_cr {
        format!("{indent}{next_rest}\r")
    } else {
        format!("{indent}{next_rest}")
    }
}

fn slugify_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars().flat_map(char::to_lowercase) {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn encode_base64url(bytes: &[u8]) -> String {
    let mut s = encode_base64(bytes);
    while s.ends_with('=') {
        s.pop();
    }
    s.chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect()
}

fn decode_base64url_utf8(input: &str) -> Option<String> {
    let filtered: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if filtered.is_empty() {
        return Some(String::new());
    }
    if filtered.contains(['+', '/']) || filtered.len() % 4 == 1 {
        return None;
    }
    let mut std_b64: String = filtered
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    while !std_b64.len().is_multiple_of(4) {
        std_b64.push('=');
    }
    decode_base64_utf8(&std_b64)
}

fn quote_line_preserving_cr(line: &str, q: char) -> String {
    let has_cr = line.ends_with('\r');
    let core = line.strip_suffix('\r').unwrap_or(line);
    if core.trim().is_empty() {
        return line.to_owned();
    }
    let mut out = String::with_capacity(core.len() + 4);
    out.push(q);
    for ch in core.chars() {
        if ch == '\\' || ch == q {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push(q);
    if has_cr {
        out.push('\r');
    }
    out
}

fn split_line_on_unquoted_comma(line: &str) -> Vec<String> {
    let core = line.strip_suffix('\r').unwrap_or(line);
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut saw_comma = false;
    for ch in core.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quote.is_some() {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if let Some(q) = in_quote {
            cur.push(ch);
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            cur.push(ch);
            in_quote = Some(ch);
            continue;
        }
        if ch == ',' {
            saw_comma = true;
            parts.push(cur.trim_matches(|c| c == ' ' || c == '\t').to_owned());
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    if !saw_comma {
        return vec![core.to_owned()];
    }
    parts.push(cur.trim_matches(|c| c == ' ' || c == '\t').to_owned());
    parts
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

const MAX_ARITH_DEPTH: usize = 32;
const MAX_ARITH_TOKENS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq)]
enum ArithToken {
    Num(f64),
    VarX,
    VarI,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    LParen,
    RParen,
}

fn tokenize_arith(expr: &str) -> Option<Vec<ArithToken>> {
    let bytes = expr.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if tokens.len() >= MAX_ARITH_TOKENS {
            return None;
        }
        let tok = match b {
            b'+' => {
                i += 1;
                ArithToken::Plus
            }
            b'-' => {
                i += 1;
                ArithToken::Minus
            }
            b'*' => {
                i += 1;
                ArithToken::Star
            }
            b'/' => {
                i += 1;
                ArithToken::Slash
            }
            b'%' => {
                i += 1;
                ArithToken::Percent
            }
            b'(' => {
                i += 1;
                ArithToken::LParen
            }
            b')' => {
                i += 1;
                ArithToken::RParen
            }
            b'x' => {
                i += 1;
                ArithToken::VarX
            }
            b'i' => {
                i += 1;
                ArithToken::VarI
            }
            b'0'..=b'9' | b'.' => {
                let start = i;
                let mut seen_dot = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c.is_ascii_digit() {
                        i += 1;
                    } else if c == b'.' && !seen_dot {
                        seen_dot = true;
                        i += 1;
                    } else {
                        break;
                    }
                }
                let raw = &expr[start..i];
                let val = raw.parse::<f64>().ok()?;
                if !val.is_finite() {
                    return None;
                }
                ArithToken::Num(val)
            }
            _ => return None,
        };
        tokens.push(tok);
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens)
    }
}

struct ArithParser<'a> {
    tokens: &'a [ArithToken],
    pos: usize,
    x_val: Option<f64>,
    cursor_index: usize,
    depth: usize,
}

impl ArithParser<'_> {
    fn peek(&self) -> Option<ArithToken> {
        self.tokens.get(self.pos).copied()
    }

    fn parse_expr(&mut self) -> Option<f64> {
        let mut lhs = self.parse_term()?;
        while let Some(op) = self.peek() {
            match op {
                ArithToken::Plus => {
                    self.pos += 1;
                    lhs += self.parse_term()?;
                }
                ArithToken::Minus => {
                    self.pos += 1;
                    lhs -= self.parse_term()?;
                }
                _ => break,
            }
            if !lhs.is_finite() {
                return None;
            }
        }
        Some(lhs)
    }

    fn parse_term(&mut self) -> Option<f64> {
        let mut lhs = self.parse_unary()?;
        while let Some(op) = self.peek() {
            match op {
                ArithToken::Star => {
                    self.pos += 1;
                    lhs *= self.parse_unary()?;
                }
                ArithToken::Slash => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    if rhs == 0.0 {
                        return None;
                    }
                    lhs /= rhs;
                }
                ArithToken::Percent => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    if rhs == 0.0 {
                        return None;
                    }
                    lhs %= rhs;
                }
                _ => break,
            }
            if !lhs.is_finite() {
                return None;
            }
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<f64> {
        self.depth += 1;
        if self.depth > MAX_ARITH_DEPTH {
            return None;
        }
        let res = match self.peek()? {
            ArithToken::Plus => {
                self.pos += 1;
                self.parse_unary()
            }
            ArithToken::Minus => {
                self.pos += 1;
                self.parse_unary().map(|v| -v)
            }
            _ => self.parse_primary(),
        };
        self.depth -= 1;
        res
    }

    fn parse_primary(&mut self) -> Option<f64> {
        match self.peek()? {
            ArithToken::Num(v) => {
                self.pos += 1;
                Some(v)
            }
            ArithToken::VarI => {
                self.pos += 1;
                Some(self.cursor_index as f64)
            }
            ArithToken::VarX => {
                self.pos += 1;
                self.x_val.filter(|v| v.is_finite())
            }
            ArithToken::LParen => {
                self.pos += 1;
                self.depth += 1;
                if self.depth > MAX_ARITH_DEPTH {
                    return None;
                }
                let val = self.parse_expr()?;
                self.depth -= 1;
                if self.peek() != Some(ArithToken::RParen) {
                    return None;
                }
                self.pos += 1;
                Some(val)
            }
            _ => None,
        }
    }
}

/// Evaluates a bounded pure-Rust arithmetic expression with optional `x` and cursor index `i`.
pub fn eval_arithmetic_expr(expr: &str, x_val: Option<f64>, cursor_index: usize) -> Option<String> {
    let tokens = tokenize_arith(expr)?;
    let mut parser = ArithParser {
        tokens: &tokens,
        pos: 0,
        x_val,
        cursor_index,
        depth: 0,
    };
    let val = parser.parse_expr()?;
    if parser.pos != tokens.len() || !val.is_finite() {
        return None;
    }
    if (val - val.round()).abs() < 1e-9 && val.abs() <= 9_007_199_254_740_991.0 {
        let int_val = val.round() as i64;
        return Some(if int_val == 0 {
            "0".to_owned()
        } else {
            int_val.to_string()
        });
    }
    let formatted = format!("{val:.6}");
    let trimmed = formatted.trim_end_matches('0').trim_end_matches('.');
    if trimmed == "-0" || trimmed.is_empty() {
        Some("0".to_owned())
    } else {
        Some(trimmed.to_owned())
    }
}

fn is_signed_int_token(raw: &str) -> bool {
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn find_number_at_caret(
    buf: &RopeBuffer,
    caret: usize,
    total: usize,
) -> Option<(u64, u64, String)> {
    let c = caret.min(total);
    let line_idx = buf.rope.char_to_line(c);
    let line_start = buf.rope.line_to_char(line_idx);
    let line_slice = buf.rope.line(line_idx);
    let line_end = line_start + line_slice.len_chars();

    let mut pos = if c < line_end && buf.rope.char(c).is_ascii_digit() {
        c
    } else if c > line_start && buf.rope.char(c - 1).is_ascii_digit() {
        c - 1
    } else {
        return None;
    };
    while pos > line_start && buf.rope.char(pos - 1).is_ascii_digit() {
        pos -= 1;
    }
    let mut end = pos;
    while end < line_end && buf.rope.char(end).is_ascii_digit() {
        end += 1;
    }
    let mut start = pos;
    if start > line_start && buf.rope.char(start - 1) == '-' {
        let unary = if start - 1 == line_start {
            true
        } else {
            let prev = buf.rope.char(start - 2);
            !prev.is_alphanumeric() && !matches!(prev, ')' | ']')
        };
        if unary {
            start -= 1;
        }
    }
    let raw = buf.rope.slice(start..end).to_string();
    is_signed_int_token(&raw).then_some((start as u64, end as u64, raw))
}

fn natural_line_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let (mut ia, mut ib) = (0usize, 0usize);
    while ia < ab.len() && ib < bb.len() {
        let a_dig = ab[ia].is_ascii_digit();
        let b_dig = bb[ib].is_ascii_digit();
        if a_dig && b_dig {
            let sa = ia;
            let sb = ib;
            while ia < ab.len() && ab[ia].is_ascii_digit() {
                ia += 1;
            }
            while ib < bb.len() && bb[ib].is_ascii_digit() {
                ib += 1;
            }
            let ra = &ab[sa..ia];
            let rb = &bb[sb..ib];
            let ta = ra
                .iter()
                .position(|&x| x != b'0')
                .map_or(&[][..], |p| &ra[p..]);
            let tb = rb
                .iter()
                .position(|&x| x != b'0')
                .map_or(&[][..], |p| &rb[p..]);
            let ord = ta
                .len()
                .cmp(&tb.len())
                .then_with(|| ta.cmp(tb))
                .then_with(|| ra.len().cmp(&rb.len()));
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        } else {
            let ca = a[ia..].chars().next().unwrap_or('\0');
            let cb = b[ib..].chars().next().unwrap_or('\0');
            let ord = ca.to_lowercase().cmp(cb.to_lowercase());
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
            ia += ca.len_utf8();
            ib += cb.len_utf8();
        }
    }
    ab.len().cmp(&bb.len()).then_with(|| a.cmp(b))
}

/// Builds a [`TextEdit`] that wraps paragraph text inside `range` to `width` characters.
pub fn wrap_paragraph_edits(
    buf: &RopeBuffer,
    range: Range<ByteOffset>,
    width: usize,
) -> Result<Vec<TextEdit>, BufferError> {
    let max_width = width.max(1);
    let raw = buf.slice_utf8(range.clone())?;
    let mut wrapped = String::new();
    let mut col = 0usize;
    for word in raw.split_whitespace() {
        let wlen = word.chars().count();
        if col > 0 {
            if col + 1 + wlen > max_width {
                wrapped.push('\n');
                col = 0;
            } else {
                wrapped.push(' ');
                col += 1;
            }
        }
        wrapped.push_str(word);
        col += wlen;
    }
    Ok(vec![TextEdit {
        range,
        replacement: wrapped,
    }])
}

/// Builds a [`TextEdit`] that joins wrapped lines inside each paragraph while keeping blank lines.
pub fn unwrap_paragraph_edits(
    buf: &RopeBuffer,
    range: Range<ByteOffset>,
) -> Result<Vec<TextEdit>, BufferError> {
    let raw = buf.slice_utf8(range.clone())?;
    let trailing_nl = raw.ends_with('\n');
    let body = raw.strip_suffix('\n').unwrap_or(&raw);
    let mut out_lines: Vec<String> = Vec::new();
    let mut current_para: Vec<&str> = Vec::new();

    for raw_line in body.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            if !current_para.is_empty() {
                out_lines.push(current_para.join(" "));
                current_para.clear();
            }
            out_lines.push(String::new());
        } else {
            for word in line.split_whitespace() {
                current_para.push(word);
            }
        }
    }
    if !current_para.is_empty() {
        out_lines.push(current_para.join(" "));
    }

    let mut out = out_lines.join("\n");
    if trailing_nl && !out.is_empty() {
        out.push('\n');
    }
    Ok(vec![TextEdit {
        range,
        replacement: out,
    }])
}

/// Builds a [`TextEdit`] that reorders or deduplicates lines inside `range`.
pub fn permute_lines_edits(
    buf: &RopeBuffer,
    range: Range<ByteOffset>,
    op: LinePermuteOp,
) -> Result<Vec<TextEdit>, BufferError> {
    let raw = buf.slice_utf8(range.clone())?;
    let trailing_nl = raw.ends_with('\n');
    let body = raw.strip_suffix('\n').unwrap_or(&raw);
    match op {
        LinePermuteOp::TrimLines => {
            let trimmed: Vec<String> = body
                .split('\n')
                .map(|line| {
                    let has_cr = line.ends_with('\r');
                    let core = line.strip_suffix('\r').unwrap_or(line);
                    let t = core.trim_matches(|c| c == ' ' || c == '\t');
                    if has_cr {
                        format!("{t}\r")
                    } else {
                        t.to_owned()
                    }
                })
                .collect();
            let mut out = trimmed.join("\n");
            if trailing_nl && !trimmed.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::NumberLines => {
            let numbered: Vec<String> = body
                .split('\n')
                .enumerate()
                .map(|(idx, line)| format!("{}. {line}", idx + 1))
                .collect();
            let mut out = numbered.join("\n");
            if trailing_nl && !numbered.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::StripLineNumbers => {
            let stripped: Vec<&str> = body.split('\n').map(strip_line_number_prefix).collect();
            let mut out = stripped.join("\n");
            if trailing_nl && !stripped.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::QuoteLinesDouble => {
            let quoted: Vec<String> = body
                .split('\n')
                .map(|l| quote_line_preserving_cr(l, '"'))
                .collect();
            let mut out = quoted.join("\n");
            if trailing_nl && !quoted.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::JoinLinesTab => {
            let joined: Vec<&str> = body
                .split('\n')
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let mut out = joined.join("\t");
            if trailing_nl && !joined.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::JoinLinesSemicolon => {
            let joined: Vec<&str> = body
                .split('\n')
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let mut out = joined.join("; ");
            if trailing_nl && !joined.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::JoinLinesColon => {
            let joined: Vec<&str> = body
                .split('\n')
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let mut out = joined.join(": ");
            if trailing_nl && !joined.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::DoubleSpaceLines => {
            let split: Vec<&str> = body
                .split('\n')
                .map(|line| line.strip_suffix('\r').unwrap_or(line))
                .collect();
            let mut out = split.join("\n\n");
            if trailing_nl && !split.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::SplitOnSemicolon => {
            let split: Vec<&str> = body
                .split('\n')
                .flat_map(|line| {
                    line.strip_suffix('\r')
                        .unwrap_or(line)
                        .split(';')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                })
                .collect();
            let mut out = split.join("\n");
            if trailing_nl && !split.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::SplitOnColon => {
            let split: Vec<&str> = body
                .split('\n')
                .flat_map(|line| {
                    line.strip_suffix('\r')
                        .unwrap_or(line)
                        .split(':')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                })
                .collect();
            let mut out = split.join("\n");
            if trailing_nl && !split.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::SplitOnPipe => {
            let split: Vec<&str> = body
                .split('\n')
                .flat_map(|line| {
                    line.strip_suffix('\r')
                        .unwrap_or(line)
                        .split('|')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                })
                .collect();
            let mut out = split.join("\n");
            if trailing_nl && !split.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::JoinLinesPipe => {
            let joined: Vec<&str> = body
                .split('\n')
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let mut out = joined.join(" | ");
            if trailing_nl && !joined.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::SplitOnTab => {
            let split: Vec<&str> = body
                .split('\n')
                .flat_map(|line| {
                    line.strip_suffix('\r')
                        .unwrap_or(line)
                        .split('\t')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                })
                .collect();
            let mut out = split.join("\n");
            if trailing_nl && !split.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::ToggleNumberedList => {
            let mut out = toggle_numbered_list_lines(body);
            if trailing_nl && !body.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::ToggleBlockquote => {
            let mut out = toggle_blockquote_lines(body);
            if trailing_nl && !body.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::QuoteLinesSingle => {
            let quoted: Vec<String> = body
                .split('\n')
                .map(|l| quote_line_preserving_cr(l, '\''))
                .collect();
            let mut out = quoted.join("\n");
            if trailing_nl && !quoted.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::QuoteLinesBacktick => {
            let quoted: Vec<String> = body
                .split('\n')
                .map(|l| quote_line_preserving_cr(l, '`'))
                .collect();
            let mut out = quoted.join("\n");
            if trailing_nl && !quoted.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::JoinLinesSpace => {
            let joined: Vec<&str> = body
                .split('\n')
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let mut out = joined.join(" ");
            if trailing_nl && !joined.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::JoinLinesComma => {
            let joined: Vec<&str> = body
                .split('\n')
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let mut out = joined.join(", ");
            if trailing_nl && !joined.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::SplitOnComma => {
            let split: Vec<String> = body
                .split('\n')
                .flat_map(split_line_on_unquoted_comma)
                .collect();
            let mut out = split.join("\n");
            if trailing_nl && !split.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::UnquoteLines => {
            let unquoted: Vec<String> = body.split('\n').map(unquote_line_preserving_cr).collect();
            let mut out = unquoted.join("\n");
            if trailing_nl && !unquoted.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::SplitOnWhitespace => {
            let mut split = Vec::new();
            for line in body.split('\n') {
                let has_cr = line.ends_with('\r');
                let core = line.strip_suffix('\r').unwrap_or(line);
                if core.trim().is_empty() {
                    split.push(line.to_owned());
                } else {
                    for tok in core.split_whitespace() {
                        if has_cr {
                            split.push(format!("{tok}\r"));
                        } else {
                            split.push(tok.to_owned());
                        }
                    }
                }
            }
            let mut out = split.join("\n");
            if trailing_nl && !split.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::ToggleBulletList => {
            let mut out = toggle_bullet_lines(body);
            if trailing_nl && !body.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        LinePermuteOp::ToggleTodoCheckbox => {
            let toggled: Vec<String> = body.split('\n').map(toggle_todo_line).collect();
            let mut out = toggled.join("\n");
            if trailing_nl && !toggled.is_empty() {
                out.push('\n');
            }
            return Ok(vec![TextEdit {
                range,
                replacement: out,
            }]);
        }
        _ => {}
    }
    let mut lines: Vec<&str> = body.split('\n').collect();
    match op {
        LinePermuteOp::Reverse => lines.reverse(),
        LinePermuteOp::SortAsc => lines.sort_unstable(),
        LinePermuteOp::SortDesc => {
            lines.sort_unstable();
            lines.reverse();
        }
        LinePermuteOp::SortAscIgnoreCase => {
            lines.sort_by(|a, b| {
                a.to_lowercase()
                    .cmp(&b.to_lowercase())
                    .then_with(|| a.cmp(b))
            });
        }
        LinePermuteOp::Unique => {
            let mut seen = std::collections::BTreeSet::new();
            lines.retain(|l| seen.insert(*l));
        }
        LinePermuteOp::RemoveEmpty => {
            lines.retain(|l| !l.trim().is_empty());
        }
        LinePermuteOp::SortNatural => {
            lines.sort_by(|a, b| natural_line_cmp(a, b));
        }
        LinePermuteOp::CollapseBlank => {
            let mut prev_blank = false;
            let mut kept = Vec::with_capacity(lines.len());
            for line in lines {
                if line.trim().is_empty() {
                    if !prev_blank {
                        kept.push("");
                        prev_blank = true;
                    }
                } else {
                    kept.push(line);
                    prev_blank = false;
                }
            }
            lines = kept;
        }
        LinePermuteOp::SortLength => {
            lines.sort_by(|a, b| {
                a.chars()
                    .count()
                    .cmp(&b.chars().count())
                    .then_with(|| a.cmp(b))
            });
        }
        LinePermuteOp::Shuffle => {
            if lines.len() >= 2 {
                let original = lines.clone();
                let mut seed: u64 = 0xCBF2_9CE4_8422_2325;
                seed ^= lines.len() as u64;
                seed = seed.wrapping_mul(0x0100_0000_01B3);
                for line in &lines {
                    for &b in line.as_bytes() {
                        seed ^= u64::from(b);
                        seed = seed.wrapping_mul(0x0100_0000_01B3);
                    }
                    seed ^= 0xFF;
                    seed = seed.wrapping_mul(0x0100_0000_01B3);
                }
                for i in (1..lines.len()).rev() {
                    let j = (splitmix64(&mut seed) as usize) % (i + 1);
                    lines.swap(i, j);
                }
                if lines == original && lines.iter().any(|l| *l != lines[0]) {
                    lines.rotate_left(1);
                }
            }
        }
        LinePermuteOp::UniqueIgnoreCase => {
            let mut seen = std::collections::BTreeSet::new();
            lines.retain(|l| seen.insert(l.to_lowercase()));
        }
        LinePermuteOp::KeepDuplicates => {
            let mut counts: std::collections::BTreeMap<&str, usize> =
                std::collections::BTreeMap::new();
            for &line in &lines {
                *counts.entry(line).or_insert(0) += 1;
            }
            let mut emitted = std::collections::BTreeSet::new();
            lines.retain(|l| counts.get(l).copied().unwrap_or(0) >= 2 && emitted.insert(*l));
        }
        LinePermuteOp::SortLengthDesc => {
            lines.sort_by(|a, b| {
                b.chars()
                    .count()
                    .cmp(&a.chars().count())
                    .then_with(|| a.cmp(b))
            });
        }
        LinePermuteOp::SortNumeric => {
            lines.sort_by(
                |a, b| match (parse_leading_number(a), parse_leading_number(b)) {
                    (Some(na), Some(nb)) => na.total_cmp(&nb).then_with(|| a.cmp(b)),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                },
            );
        }
        LinePermuteOp::UniqueAdjacent => {
            lines.dedup();
        }
        LinePermuteOp::SortDescIgnoreCase => {
            lines.sort_by(|a, b| {
                b.to_lowercase()
                    .cmp(&a.to_lowercase())
                    .then_with(|| b.cmp(a))
            });
        }
        LinePermuteOp::SortNaturalDesc => {
            lines.sort_by(|a, b| natural_line_cmp(b, a));
        }
        LinePermuteOp::SortNumericDesc => {
            lines.sort_by(
                |a, b| match (parse_leading_number(a), parse_leading_number(b)) {
                    (Some(na), Some(nb)) => nb.total_cmp(&na).then_with(|| a.cmp(b)),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                },
            );
        }
        LinePermuteOp::SortByWordCount => {
            lines.sort_by(|a, b| {
                a.split_whitespace()
                    .count()
                    .cmp(&b.split_whitespace().count())
                    .then_with(|| a.cmp(b))
            });
        }
        LinePermuteOp::SortByWordCountDesc => {
            lines.sort_by(|a, b| {
                b.split_whitespace()
                    .count()
                    .cmp(&a.split_whitespace().count())
            });
        }
        LinePermuteOp::SortByLastWord => {
            lines.sort_by(|a, b| {
                let la = a
                    .split_whitespace()
                    .next_back()
                    .unwrap_or("")
                    .to_lowercase();
                let lb = b
                    .split_whitespace()
                    .next_back()
                    .unwrap_or("")
                    .to_lowercase();
                la.cmp(&lb).then_with(|| a.cmp(b))
            });
        }
        LinePermuteOp::SortByLastWordDesc => {
            lines.sort_by(|a, b| {
                let la = a
                    .split_whitespace()
                    .next_back()
                    .unwrap_or("")
                    .to_lowercase();
                let lb = b
                    .split_whitespace()
                    .next_back()
                    .unwrap_or("")
                    .to_lowercase();
                lb.cmp(&la).then_with(|| a.cmp(b))
            });
        }
        LinePermuteOp::SortByExtension => {
            lines.sort_by(|a, b| {
                let ea = line_file_extension(a);
                let eb = line_file_extension(b);
                (ea.is_empty(), ea, a.to_lowercase(), a).cmp(&(
                    eb.is_empty(),
                    eb,
                    b.to_lowercase(),
                    b,
                ))
            });
        }
        LinePermuteOp::SortByExtensionDesc => {
            lines.sort_by(|a, b| {
                let ea = line_file_extension(a);
                let eb = line_file_extension(b);
                (
                    ea.is_empty(),
                    std::cmp::Reverse(ea),
                    std::cmp::Reverse(a.to_lowercase()),
                    std::cmp::Reverse(*a),
                )
                    .cmp(&(
                        eb.is_empty(),
                        std::cmp::Reverse(eb),
                        std::cmp::Reverse(b.to_lowercase()),
                        std::cmp::Reverse(*b),
                    ))
            });
        }
        LinePermuteOp::TrimEmptyEdgeLines => {
            while lines.first().is_some_and(|l| l.trim().is_empty()) {
                lines.remove(0);
            }
            while lines.last().is_some_and(|l| l.trim().is_empty()) {
                lines.pop();
            }
        }
        LinePermuteOp::KeepUniqueOnly => {
            let mut counts: std::collections::BTreeMap<&str, usize> =
                std::collections::BTreeMap::new();
            for &line in &lines {
                *counts.entry(line).or_insert(0) += 1;
            }
            lines.retain(|l| counts.get(l).copied().unwrap_or(0) == 1);
        }
        LinePermuteOp::TrimLines
        | LinePermuteOp::NumberLines
        | LinePermuteOp::StripLineNumbers
        | LinePermuteOp::QuoteLinesDouble
        | LinePermuteOp::QuoteLinesSingle
        | LinePermuteOp::QuoteLinesBacktick
        | LinePermuteOp::JoinLinesComma
        | LinePermuteOp::JoinLinesSpace
        | LinePermuteOp::JoinLinesTab
        | LinePermuteOp::JoinLinesSemicolon
        | LinePermuteOp::JoinLinesColon
        | LinePermuteOp::DoubleSpaceLines
        | LinePermuteOp::JoinLinesPipe
        | LinePermuteOp::SplitOnComma
        | LinePermuteOp::SplitOnSemicolon
        | LinePermuteOp::SplitOnColon
        | LinePermuteOp::SplitOnPipe
        | LinePermuteOp::SplitOnTab
        | LinePermuteOp::UnquoteLines
        | LinePermuteOp::SplitOnWhitespace
        | LinePermuteOp::ToggleBulletList
        | LinePermuteOp::ToggleTodoCheckbox
        | LinePermuteOp::ToggleBlockquote
        | LinePermuteOp::ToggleNumberedList => {}
    }
    let mut out = lines.join("\n");
    if trailing_nl && !lines.is_empty() {
        out.push('\n');
    }
    Ok(vec![TextEdit {
        range,
        replacement: out,
    }])
}

/// Builds a [`TextEdit`] that reindents lines inside `range` based on brace nesting.
pub fn reindent_edits(
    buf: &RopeBuffer,
    range: Range<ByteOffset>,
    indent_unit: &str,
) -> Result<Vec<TextEdit>, BufferError> {
    let raw = buf.slice_utf8(range.clone())?;
    let trailing_nl = raw.ends_with('\n');
    let body = raw.strip_suffix('\n').unwrap_or(&raw);
    let mut depth = 0usize;
    let mut out_lines = Vec::new();
    for line in body.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            out_lines.push(String::new());
            continue;
        }
        if trimmed.starts_with('}') || trimmed.starts_with(']') || trimmed.starts_with(')') {
            depth = depth.saturating_sub(1);
        }
        let mut rebuilt = indent_unit.repeat(depth);
        rebuilt.push_str(trimmed);
        out_lines.push(rebuilt);
        let opens = trimmed
            .chars()
            .filter(|&c| c == '{' || c == '[' || c == '(')
            .count();
        let closes = trimmed
            .chars()
            .filter(|&c| c == '}' || c == ']' || c == ')')
            .count();
        let leading_close = usize::from(
            trimmed.starts_with('}') || trimmed.starts_with(']') || trimmed.starts_with(')'),
        );
        depth = depth
            .saturating_add(opens)
            .saturating_sub(closes.saturating_sub(leading_close));
    }
    let mut out = out_lines.join("\n");
    if trailing_nl {
        out.push('\n');
    }
    Ok(vec![TextEdit {
        range,
        replacement: out,
    }])
}

/// Per-document indentation configuration (`Spaces: N` or `Tabs: N`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IndentationStyle {
    pub use_spaces: bool,
    pub tab_size: u8,
}

impl Default for IndentationStyle {
    fn default() -> Self {
        Self {
            use_spaces: true,
            tab_size: 4,
        }
    }
}

impl IndentationStyle {
    /// Returns a copy with `tab_size` clamped to `1..=16`.
    pub const fn normalized(self) -> Self {
        let size = if self.tab_size < 1 {
            1
        } else if self.tab_size > 16 {
            16
        } else {
            self.tab_size
        };
        Self {
            use_spaces: self.use_spaces,
            tab_size: size,
        }
    }

    /// Returns the single indent step string (`"\t"` or `tab_size` spaces).
    pub fn indent_unit(self) -> String {
        let norm = self.normalized();
        if norm.use_spaces {
            " ".repeat(usize::from(norm.tab_size))
        } else {
            "\t".to_owned()
        }
    }

    /// Returns a compact status label such as `"Spaces: 4"` or `"Tabs: 4"`.
    pub fn label(self) -> String {
        let norm = self.normalized();
        if norm.use_spaces {
            format!("Spaces: {}", norm.tab_size)
        } else {
            format!("Tabs: {}", norm.tab_size)
        }
    }
}

/// Detects indentation style (`Tabs` vs `Spaces` and width) from the first 256 lines.
pub fn detect_indentation(buf: &RopeBuffer, default_tab_size: u8) -> IndentationStyle {
    let fallback_size = default_tab_size.clamp(1, 16);
    let max_lines = buf.len_lines().min(256);
    let mut tab_lines = 0usize;
    let mut space_lines = 0usize;
    let mut prev_spaces = 0usize;
    let mut min_spaces: Option<usize> = None;
    let mut delta_counts = [0usize; 9]; // indices 2..=8

    for line_idx in 0..max_lines {
        let Some(range) = buf.line_byte_range(line_idx) else {
            break;
        };
        let Ok(raw) = buf.slice_utf8(range) else {
            break;
        };
        let line = strip_eol(&raw);
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() {
            continue;
        }
        let prefix_len = line.len().saturating_sub(trimmed.len());
        if prefix_len == 0 {
            prev_spaces = 0;
            continue;
        }
        let prefix = &line[..prefix_len];
        if prefix.starts_with('\t') {
            tab_lines = tab_lines.saturating_add(1);
            prev_spaces = 0;
        } else {
            // Skip single-space doc-comment continuation lines like " * text".
            if prefix_len == 1 && trimmed.starts_with('*') {
                continue;
            }
            space_lines = space_lines.saturating_add(1);
            if (2..=8).contains(&prefix_len) {
                min_spaces = Some(min_spaces.map_or(prefix_len, |m| m.min(prefix_len)));
            }
            if prefix_len > prev_spaces {
                let delta = prefix_len - prev_spaces;
                if (2..=8).contains(&delta) {
                    delta_counts[delta] = delta_counts[delta].saturating_add(1);
                }
            }
            prev_spaces = prefix_len;
        }
    }

    if tab_lines > space_lines {
        return IndentationStyle {
            use_spaces: false,
            tab_size: fallback_size,
        };
    }
    if space_lines == 0 {
        return IndentationStyle {
            use_spaces: true,
            tab_size: fallback_size,
        };
    }

    let preferred_order = [2usize, 4, 8, 3, 6, 5, 7];
    let mut best_width: Option<usize> = None;
    let mut best_count = 0usize;
    for w in preferred_order {
        let count = delta_counts[w];
        if count > best_count {
            best_count = count;
            best_width = Some(w);
        }
    }
    let tab_size = best_width
        .or(min_spaces)
        .and_then(|w| u8::try_from(w).ok())
        .unwrap_or(fallback_size)
        .clamp(1, 16);
    IndentationStyle {
        use_spaces: true,
        tab_size,
    }
}

/// Builds edits converting leading indentation between spaces and hard tabs.
pub fn build_convert_indentation_edits(
    buf: &RopeBuffer,
    to_spaces: bool,
    tab_size: u8,
) -> Result<Vec<TextEdit>, BufferError> {
    if buf.is_read_only() {
        return Err(BufferError::ReadOnlyBuffer);
    }
    let width = usize::from(tab_size.clamp(1, 16));
    let mut edits = Vec::new();
    for line_idx in 0..buf.len_lines() {
        let Some(range) = buf.line_byte_range(line_idx) else {
            break;
        };
        let raw = buf.slice_utf8(range.clone())?;
        let body = strip_eol(&raw);
        let mut prefix_bytes = 0usize;
        let mut visual_col = 0usize;
        for b in body.bytes() {
            match b {
                b' ' => {
                    prefix_bytes += 1;
                    visual_col += 1;
                }
                b'\t' => {
                    prefix_bytes += 1;
                    let step = width.saturating_sub(visual_col % width);
                    visual_col += step;
                }
                _ => break,
            }
        }
        if prefix_bytes == 0 {
            continue;
        }
        let target = if to_spaces {
            " ".repeat(visual_col)
        } else {
            let tabs = visual_col / width;
            let rem = visual_col % width;
            format!("{}{}", "\t".repeat(tabs), " ".repeat(rem))
        };
        let existing = &body[..prefix_bytes];
        if target != existing {
            edits.push(TextEdit {
                range: range.start..ByteOffset(range.start.0.saturating_add(prefix_bytes as u64)),
                replacement: target,
            });
        }
    }
    Ok(edits)
}

/// Builds edits removing trailing ASCII spaces and tabs before each line ending.
pub fn build_trim_trailing_whitespace_edits(
    buf: &RopeBuffer,
) -> Result<Vec<TextEdit>, BufferError> {
    if buf.is_read_only() {
        return Err(BufferError::ReadOnlyBuffer);
    }
    let mut edits = Vec::new();
    for line_idx in 0..buf.len_lines() {
        let Some(range) = buf.line_byte_range(line_idx) else {
            break;
        };
        let raw = buf.slice_utf8(range.clone())?;
        let body = strip_eol(&raw);
        let body_len = body.len();
        let trimmed_len = body.trim_end_matches([' ', '\t']).len();
        if trimmed_len < body_len {
            edits.push(TextEdit {
                range: ByteOffset(range.start.0.saturating_add(trimmed_len as u64))
                    ..ByteOffset(range.start.0.saturating_add(body_len as u64)),
                replacement: String::new(),
            });
        }
    }
    Ok(edits)
}

/// Builds edits stripping leading ASCII spaces and tabs from every line.
pub fn build_trim_leading_whitespace_edits(buf: &RopeBuffer) -> Result<Vec<TextEdit>, BufferError> {
    if buf.is_read_only() {
        return Err(BufferError::ReadOnlyBuffer);
    }
    let mut edits = Vec::new();
    for line_idx in 0..buf.len_lines() {
        let Some(range) = buf.line_byte_range(line_idx) else {
            break;
        };
        let raw = buf.slice_utf8(range.clone())?;
        let body = strip_eol(&raw);
        let lead_len = body
            .len()
            .saturating_sub(body.trim_start_matches([' ', '\t']).len());
        if lead_len > 0 {
            edits.push(TextEdit {
                range: range.start..ByteOffset(range.start.0.saturating_add(lead_len as u64)),
                replacement: String::new(),
            });
        }
    }
    Ok(edits)
}

/// Builds an edit appending a final line ending if the non-empty buffer lacks one.
pub fn build_ensure_final_newline_edit(buf: &RopeBuffer) -> Result<Option<TextEdit>, BufferError> {
    if buf.is_read_only() {
        return Err(BufferError::ReadOnlyBuffer);
    }
    let total = buf.len_bytes();
    if total.0 == 0 {
        return Ok(None);
    }
    // Slice the last char, not the last byte, so a multi-byte final char stays valid UTF-8.
    let last_char_start = buf.char_to_byte(CharOffset(buf.len_chars().0.saturating_sub(1)))?;
    let tail = buf.slice_utf8(last_char_start..total)?;
    if tail == "\n" {
        return Ok(None);
    }
    let eol = match buf.encoding().line_ending {
        LineEnding::Lf => "\n",
        LineEnding::Crlf => "\r\n",
    };
    Ok(Some(TextEdit {
        range: total..total,
        replacement: eol.to_owned(),
    }))
}

/// Resolves a companion header/source or source/test file from `candidates` (`Alt+O`).
///
/// Prefers candidates in the same directory as `rel_path`, then falls back to matching
/// basenames anywhere in `candidates`.
pub fn find_companion_file(rel_path: &str, candidates: &[String]) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let (dir, file) = match norm.rsplit_once('/') {
        Some((d, f)) => (d, f),
        None => ("", norm.as_str()),
    };
    let (stem, ext) = file.rsplit_once('.')?;
    let ext_lower = ext.to_ascii_lowercase();

    let mut target_names: Vec<String> = Vec::new();
    match ext_lower.as_str() {
        "c" | "cc" | "cpp" | "cxx" | "m" | "mm" => {
            for e in ["h", "hpp", "hh", "hxx"] {
                target_names.push(format!("{stem}.{e}"));
            }
        }
        "h" | "hh" | "hpp" | "hxx" => {
            for e in ["c", "cpp", "cc", "cxx", "mm", "m"] {
                target_names.push(format!("{stem}.{e}"));
            }
        }
        "rs" => {
            if let Some(base) = stem.strip_suffix("_test") {
                target_names.push(format!("{base}.rs"));
            } else {
                target_names.push(format!("{stem}_test.rs"));
                target_names.push(format!("{stem}_tests.rs"));
            }
        }
        "go" => {
            if let Some(base) = stem.strip_suffix("_test") {
                target_names.push(format!("{base}.go"));
            } else {
                target_names.push(format!("{stem}_test.go"));
            }
        }
        "ts" | "tsx" | "js" | "jsx" => {
            if let Some(base) = stem
                .strip_suffix(".test")
                .or_else(|| stem.strip_suffix(".spec"))
            {
                target_names.push(format!("{base}.{ext_lower}"));
            } else {
                target_names.push(format!("{stem}.test.{ext_lower}"));
                target_names.push(format!("{stem}.spec.{ext_lower}"));
            }
        }
        "py" => {
            if let Some(base) = stem
                .strip_prefix("test_")
                .or_else(|| stem.strip_suffix("_test"))
            {
                target_names.push(format!("{base}.py"));
            } else {
                target_names.push(format!("test_{stem}.py"));
                target_names.push(format!("{stem}_test.py"));
            }
        }
        "swift" => {
            if let Some(base) = stem.strip_suffix("Tests") {
                target_names.push(format!("{base}.swift"));
            } else {
                target_names.push(format!("{stem}Tests.swift"));
            }
        }
        "kt" | "java" => {
            if let Some(base) = stem.strip_suffix("Test") {
                target_names.push(format!("{base}.{ext_lower}"));
            } else {
                target_names.push(format!("{stem}Test.{ext_lower}"));
            }
        }
        _ => return None,
    }

    // Pass 1: exact same directory.
    for name in &target_names {
        let same_dir = if dir.is_empty() {
            name.clone()
        } else {
            format!("{dir}/{name}")
        };
        if let Some(found) = candidates.iter().find(|c| c.replace('\\', "/") == same_dir) {
            return Some(found.clone());
        }
    }
    // Pass 2: basename match anywhere in workspace (e.g. `include/foo.h` <-> `src/foo.c`).
    for name in &target_names {
        if let Some(found) = candidates.iter().find(|c| {
            let cn = c.replace('\\', "/");
            cn != norm && cn.rsplit('/').next() == Some(name.as_str())
        }) {
            return Some(found.clone());
        }
    }
    None
}

/// Returns `true` when a `\r\n` pair starts at `idx`.
fn is_crlf_at(rope: &Rope, idx: usize) -> bool {
    idx + 1 < rope.len_chars() && rope.char(idx) == '\r' && rope.char(idx + 1) == '\n'
}

/// Returns the length of the line break that ends at `idx`: `2` for `\r\n`, else `1`.
fn newline_chars_before(rope: &Rope, idx: usize) -> usize {
    if idx >= 2 && is_crlf_at(rope, idx - 2) {
        2
    } else {
        1
    }
}

fn step_word_forward(rope: &Rope, mut idx: usize, total: usize) -> usize {
    let mut skipped_space = false;
    while idx < total && char_class(rope.char(idx)) == CharClass::Space && !is_crlf_at(rope, idx) {
        idx += 1;
        skipped_space = true;
    }
    if idx < total {
        let cls = char_class(rope.char(idx));
        let crlf = is_crlf_at(rope, idx);
        if crlf || cls == CharClass::Newline {
            if !skipped_space {
                idx += if crlf { 2 } else { 1 };
            }
        } else if matches!(cls, CharClass::Word | CharClass::Punct) {
            while idx < total && char_class(rope.char(idx)) == cls {
                idx += 1;
            }
        }
    }
    idx
}

fn step_word_backward(rope: &Rope, mut idx: usize) -> usize {
    let mut skipped_space = false;
    while idx > 0 && char_class(rope.char(idx - 1)) == CharClass::Space {
        idx -= 1;
        skipped_space = true;
    }
    if idx > 0 {
        let cls = char_class(rope.char(idx - 1));
        if cls == CharClass::Newline {
            if !skipped_space {
                idx -= newline_chars_before(rope, idx);
            }
        } else if matches!(cls, CharClass::Word | CharClass::Punct) {
            while idx > 0 && char_class(rope.char(idx - 1)) == cls {
                idx -= 1;
            }
        }
    }
    idx
}

fn step_subword_forward(rope: &Rope, mut idx: usize, total: usize) -> usize {
    if idx >= total {
        return total;
    }
    let mut skipped_sep = false;
    while idx < total {
        let ch = rope.char(idx);
        if ch == ' ' || ch == '\t' || ch == '_' {
            idx += 1;
            skipped_sep = true;
        } else {
            break;
        }
    }
    if idx >= total {
        return total;
    }
    let ch = rope.char(idx);
    if ch == '\n' || ch == '\r' {
        let step = if is_crlf_at(rope, idx) { 2 } else { 1 };
        return if skipped_sep { idx } else { idx + step };
    }
    if !ch.is_alphanumeric() {
        while idx < total {
            let c = rope.char(idx);
            if c.is_alphanumeric() || c == '_' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
                break;
            }
            idx += 1;
        }
        return idx;
    }
    if ch.is_numeric() {
        while idx < total && rope.char(idx).is_numeric() {
            idx += 1;
        }
        return idx;
    }
    if ch.is_uppercase() {
        let start = idx;
        while idx < total && rope.char(idx).is_uppercase() {
            idx += 1;
        }
        if idx - start == 1 {
            // PascalCase: consume trailing lowercase run (`Bar` in `fooBar`).
            while idx < total && rope.char(idx).is_lowercase() {
                idx += 1;
            }
        } else if idx < total && rope.char(idx).is_lowercase() {
            // Acronym followed by word (`HTTPServer` -> stop before `Server`).
            idx -= 1;
        }
        return idx;
    }
    // Lowercase word run.
    while idx < total && rope.char(idx).is_lowercase() {
        idx += 1;
    }
    idx
}

fn step_subword_backward(rope: &Rope, mut idx: usize) -> usize {
    if idx == 0 {
        return 0;
    }
    let mut skipped_sep = false;
    while idx > 0 {
        let ch = rope.char(idx - 1);
        if ch == ' ' || ch == '\t' || ch == '_' {
            idx -= 1;
            skipped_sep = true;
        } else {
            break;
        }
    }
    if idx == 0 {
        return 0;
    }
    let ch = rope.char(idx - 1);
    if ch == '\n' || ch == '\r' {
        return if skipped_sep {
            idx
        } else {
            idx - newline_chars_before(rope, idx)
        };
    }
    if !ch.is_alphanumeric() {
        while idx > 0 {
            let c = rope.char(idx - 1);
            if c.is_alphanumeric() || c == '_' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
                break;
            }
            idx -= 1;
        }
        return idx;
    }
    if ch.is_numeric() {
        while idx > 0 && rope.char(idx - 1).is_numeric() {
            idx -= 1;
        }
        return idx;
    }
    if ch.is_lowercase() {
        while idx > 0 && rope.char(idx - 1).is_lowercase() {
            idx -= 1;
        }
        // Include leading single uppercase letter of `PascalCase` (`Bar` in `fooBar`).
        if idx > 0 && rope.char(idx - 1).is_uppercase() {
            idx -= 1;
        }
        return idx;
    }
    // Uppercase run (`HTTP` in `HTTPServer`).
    while idx > 0 && rope.char(idx - 1).is_uppercase() {
        idx -= 1;
    }
    idx
}

/// Returns the single-line comment prefix for `rel_path` (default `"//"`).
pub fn comment_prefix_for_path(rel_path: &str) -> &'static str {
    let base = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    if base == "Dockerfile" || base.eq_ignore_ascii_case("makefile") {
        return "#";
    }
    let ext = base
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "py" | "sh" | "bash" | "zsh" | "rb" | "pl" | "yaml" | "yml" | "toml" | "r" | "mk"
        | "conf" | "ini" | "env" => "#",
        "sql" | "lua" | "hs" | "elm" | "ada" => "--",
        "lisp" | "clj" | "cljs" | "el" | "scm" | "asm" | "s" => ";",
        "tex" | "erl" => "%",
        _ => "//",
    }
}

/// Returns the block comment `(open, close)` delimiters for `rel_path`.
pub fn block_comment_delimiters_for_path(rel_path: &str) -> (&'static str, &'static str) {
    let base = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    let ext = base
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" | "xml" | "svg" | "md" | "markdown" | "mdx" | "vue" | "svelte" => {
            ("<!--", "-->")
        }
        "py" | "pyi" => ("\"\"\"", "\"\"\""),
        "hs" => ("{-", "-}"),
        "ml" | "mli" | "pas" => ("(*", "*)"),
        "lua" => ("--[[", "]]"),
        _ => ("/*", "*/"),
    }
}

fn strip_eol(raw: &str) -> &str {
    raw.strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw)
}

fn contiguous_runs(sorted_unique_lines: &[u64]) -> Vec<(u64, u64)> {
    let mut runs = Vec::new();
    for &ln in sorted_unique_lines {
        if let Some((_, end)) = runs.last_mut()
            && ln == *end + 1
        {
            *end = ln;
        } else {
            runs.push((ln, ln));
        }
    }
    runs
}

fn shift_char_offset(pos: CharOffset, shifts: &[(u64, u64, i128)]) -> CharOffset {
    let mut delta: i128 = 0;
    for &(s, e, d) in shifts {
        if s == e {
            if pos.0 >= s {
                delta = delta.saturating_add(d);
            }
        } else if pos.0 >= e {
            delta = delta.saturating_add(d);
        } else if pos.0 > s {
            return CharOffset((s as i128 + delta).max(0) as u64);
        }
    }
    CharOffset((pos.0 as i128 + delta).max(0) as u64)
}

#[cfg(test)]
mod wave5h_tests {
    use super::*;

    #[test]
    fn add_next_match_selects_word_under_caret_and_builds_multicursor_edits()
    -> Result<(), BufferError> {
        let mut buf = RopeBuffer::from_str("alpha beta alpha\ngamma alpha\n");
        let mut cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        assert!(cursors.add_next_match(&buf, MAX_MULTI_CURSOR_LIMIT)?);
        assert_eq!(cursors.selections.len(), 1);
        assert_eq!(
            cursors.selections[0].ordered(),
            (CharOffset(0), CharOffset(5))
        );

        assert!(cursors.add_next_match(&buf, MAX_MULTI_CURSOR_LIMIT)?);
        assert_eq!(cursors.selections.len(), 2);

        let (edits, after) = cursors.build_insert_edits(&buf, "z", 1)?;
        let rev = buf.rev();
        buf.apply_batch(rev, &edits)?;
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "z beta z\ngamma alpha\n"
        );
        assert_eq!(after.selections.len(), 2);

        let (edits2, after2) = after.build_insert_edits(&buf, "9", 1)?;
        let rev2 = buf.rev();
        buf.apply_batch(rev2, &edits2)?;
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "z9 beta z9\ngamma alpha\n"
        );

        let (bs_edits, after_bs) = after2.build_backspace_edits(&buf)?;
        let rev3 = buf.rev();
        buf.apply_batch(rev3, &bs_edits)?;
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "z beta z\ngamma alpha\n"
        );
        assert_eq!(after_bs.selections.len(), 2);

        let (del_edits, _after_del) = after_bs.build_delete_edits(&buf)?;
        let rev4 = buf.rev();
        buf.apply_batch(rev4, &del_edits)?;
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "zbeta zgamma alpha\n"
        );
        Ok(())
    }

    #[test]
    fn select_all_matches_collapse_and_paste_modes() -> Result<(), BufferError> {
        let mut buf = RopeBuffer::from_str("foo bar foo\nfoo");
        let mut cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(1)));
        let count = cursors.select_all_matches(&buf, MAX_MULTI_CURSOR_LIMIT)?;
        assert_eq!(count, 3);

        // Per-cursor line paste (3 lines for 3 cursors).
        let (edits, after) = cursors.build_paste_edits_with_cursors(&buf, "one\ntwo\nthree")?;
        let rev = buf.rev();
        buf.apply_batch(rev, &edits)?;
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "one bar two\nthree"
        );
        assert_eq!(after.selections.len(), 3);

        // Broadcast paste (1 line != 3 cursors).
        let (b_edits, b_after) = after.build_paste_edits_with_cursors(&buf, "!")?;
        let rev2 = buf.rev();
        buf.apply_batch(rev2, &b_edits)?;
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "one! bar two!\nthree!"
        );

        let mut c = b_after;
        assert!(c.collapse_to_primary());
        assert_eq!(c.selections.len(), 1);
        assert!(c.selections[0].is_empty());
        assert!(!c.collapse_to_primary());

        let all = MultiCursorState::select_all(&buf);
        assert_eq!(
            all.selections[0].ordered(),
            (CharOffset(0), buf.len_chars())
        );
        Ok(())
    }

    #[test]
    fn backspace_handles_selection_and_adjacent_carets() -> Result<(), BufferError> {
        let mut buf = RopeBuffer::from_str("abcdef");
        let cursors = MultiCursorState {
            primary: 0,
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(2),
                    preferred_col: None,
                },
                CursorSelection::caret(CharOffset(5)),
            ],
        };
        let (edits, after) = cursors.build_backspace_edits(&buf)?;
        let rev = buf.rev();
        buf.apply_batch(rev, &edits)?;
        assert_eq!(buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?, "cdf");
        assert_eq!(after.selections.len(), 2);
        Ok(())
    }

    #[test]
    fn comment_prefix_and_line_ops_roundtrip() -> Result<(), BufferError> {
        assert_eq!(comment_prefix_for_path("src/main.rs"), "//");
        assert_eq!(comment_prefix_for_path("scripts/run.py"), "#");
        assert_eq!(comment_prefix_for_path("Makefile"), "#");
        assert_eq!(comment_prefix_for_path("query.sql"), "--");
        assert_eq!(comment_prefix_for_path("init.el"), ";");
        assert_eq!(comment_prefix_for_path("paper.tex"), "%");

        // Toggle line comment across two lines round-trips identically.
        let mut buf = RopeBuffer::from_str("    alpha\n    beta\n");
        let cursors = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(18),
            preferred_col: None,
        });
        let (c_edits, c_after) = cursors.build_toggle_comment_edits(&buf, "//")?;
        let rev = buf.rev();
        buf.apply_batch(rev, &c_edits)?;
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "    // alpha\n    // beta\n"
        );
        let (u_edits, _u_after) = c_after.build_toggle_comment_edits(&buf, "//")?;
        let rev2 = buf.rev();
        buf.apply_batch(rev2, &u_edits)?;
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "    alpha\n    beta\n"
        );

        // Duplicate line and duplicate selection.
        let mut d_buf = RopeBuffer::from_str("one\ntwo\n");
        let d_cur = MultiCursorState::new(CursorSelection::caret(CharOffset(1)));
        let (d_edits, d_after) = d_cur.build_duplicate_edits(&d_buf)?;
        let d_rev = d_buf.rev();
        d_buf.apply_batch(d_rev, &d_edits)?;
        assert_eq!(
            d_buf.slice_utf8(ByteOffset(0)..d_buf.len_bytes())?,
            "one\none\ntwo\n"
        );
        assert_eq!(d_after.selections[0].head, CharOffset(5));

        let mut ds_buf = RopeBuffer::from_str("abc def");
        let ds_cur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(3),
            preferred_col: None,
        });
        let (ds_edits, ds_after) = ds_cur.build_duplicate_edits(&ds_buf)?;
        let ds_rev = ds_buf.rev();
        ds_buf.apply_batch(ds_rev, &ds_edits)?;
        assert_eq!(
            ds_buf.slice_utf8(ByteOffset(0)..ds_buf.len_bytes())?,
            "abcabc def"
        );
        assert_eq!(
            ds_after.selections[0].ordered(),
            (CharOffset(3), CharOffset(6))
        );

        // Swap line down twice, then delete last line without trailing newline.
        let mut s_buf = RopeBuffer::from_str("a\nb\nc");
        let s_cur = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let (s1, s1_after) = s_cur.build_swap_lines_edits(&s_buf, false)?;
        let r1 = s_buf.rev();
        s_buf.apply_batch(r1, &s1)?;
        assert_eq!(
            s_buf.slice_utf8(ByteOffset(0)..s_buf.len_bytes())?,
            "b\na\nc"
        );
        let (s2, s2_after) = s1_after.build_swap_lines_edits(&s_buf, false)?;
        let r2 = s_buf.rev();
        s_buf.apply_batch(r2, &s2)?;
        assert_eq!(
            s_buf.slice_utf8(ByteOffset(0)..s_buf.len_bytes())?,
            "b\nc\na"
        );
        let (del, _del_after) = s2_after.build_delete_line_edits(&s_buf)?;
        let r3 = s_buf.rev();
        s_buf.apply_batch(r3, &del)?;
        assert_eq!(s_buf.slice_utf8(ByteOffset(0)..s_buf.len_bytes())?, "b\nc");

        // Insert line after/before, indent/outdent, and join lines.
        let mut j_buf = RopeBuffer::from_str("  x\n  y\n");
        let j_cur = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        let (in_e, in_after) = j_cur.build_insert_line_edits(&j_buf, false)?;
        let jr1 = j_buf.rev();
        j_buf.apply_batch(jr1, &in_e)?;
        assert_eq!(
            j_buf.slice_utf8(ByteOffset(0)..j_buf.len_bytes())?,
            "  x\n  \n  y\n"
        );
        let (ind_e, ind_after) = in_after.build_indent_edits(&j_buf, true, "    ")?;
        let jr2 = j_buf.rev();
        j_buf.apply_batch(jr2, &ind_e)?;
        assert_eq!(
            j_buf.slice_utf8(ByteOffset(0)..j_buf.len_bytes())?,
            "  x\n      \n  y\n"
        );
        let (out_e, _out_after) = ind_after.build_indent_edits(&j_buf, false, "    ")?;
        let jr3 = j_buf.rev();
        j_buf.apply_batch(jr3, &out_e)?;
        assert_eq!(
            j_buf.slice_utf8(ByteOffset(0)..j_buf.len_bytes())?,
            "  x\n  \n  y\n"
        );

        let mut j2 = RopeBuffer::from_str("foo\n    bar\n");
        let j2_cur = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let (je, _ja) = j2_cur.build_join_lines_edits(&j2)?;
        let j2r = j2.rev();
        j2.apply_batch(j2r, &je)?;
        assert_eq!(j2.slice_utf8(ByteOffset(0)..j2.len_bytes())?, "foo bar\n");
        Ok(())
    }

    #[test]
    fn wave5j_selection_navigation_case_transpose_and_auto_pair() -> Result<(), BufferError> {
        // Expand selection to line repeatedly.
        let buf = RopeBuffer::from_str("first\nsecond\nthird");
        let mut cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        assert!(cursors.expand_selection_to_line(&buf)?);
        assert_eq!(
            cursors.selections[0].ordered(),
            (CharOffset(0), CharOffset(6))
        );
        assert!(cursors.expand_selection_to_line(&buf)?);
        assert_eq!(
            cursors.selections[0].ordered(),
            (CharOffset(0), CharOffset(13))
        );

        // Add cursor vertical and clamp column on shorter line.
        let mut vc = MultiCursorState::new(CursorSelection::caret(CharOffset(4)));
        assert!(vc.add_cursor_vertical(&buf, false, MAX_MULTI_CURSOR_LIMIT)?);
        assert_eq!(vc.selections.len(), 2);
        assert_eq!(vc.selections[1].head, CharOffset(10));

        // Word movement forward and backward with extend.
        let wbuf = RopeBuffer::from_str("foo_bar baz\nqux");
        let mut wc = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        assert!(wc.move_word(&wbuf, true, true)?);
        assert_eq!(wc.selections[0].ordered(), (CharOffset(0), CharOffset(7)));
        assert!(wc.move_word(&wbuf, true, false)?);
        assert_eq!(wc.selections[0].head, CharOffset(11));
        assert!(wc.move_word(&wbuf, false, false)?);
        assert_eq!(wc.selections[0].head, CharOffset(8));

        // Bracket jump and two-step expansion to brackets.
        let bbuf = RopeBuffer::from_str("fn f(a, b) { x }");
        let mut bc = MultiCursorState::new(CursorSelection::caret(CharOffset(4)));
        assert!(bc.jump_to_matching_bracket(&bbuf, false)?);
        assert_eq!(bc.selections[0].head, CharOffset(9));
        let mut ec = MultiCursorState::new(CursorSelection::caret(CharOffset(6)));
        assert!(ec.jump_to_matching_bracket(&bbuf, true)?);
        assert_eq!(ec.selections[0].ordered(), (CharOffset(5), CharOffset(9)));
        assert!(ec.jump_to_matching_bracket(&bbuf, true)?);
        assert_eq!(ec.selections[0].ordered(), (CharOffset(4), CharOffset(10)));

        // Case transforms on word under caret.
        let mut cbuf = RopeBuffer::from_str("hello world");
        let cc = MultiCursorState::new(CursorSelection::caret(CharOffset(1)));
        let (ue, _ua) = cc.build_case_transform_edits(&cbuf, CaseTransform::Upper)?;
        let r = cbuf.rev();
        cbuf.apply_batch(r, &ue)?;
        assert_eq!(
            cbuf.slice_utf8(ByteOffset(0)..cbuf.len_bytes())?,
            "HELLO world"
        );
        let (te, _ta) = cc.build_case_transform_edits(&cbuf, CaseTransform::Title)?;
        let r2 = cbuf.rev();
        cbuf.apply_batch(r2, &te)?;
        assert_eq!(
            cbuf.slice_utf8(ByteOffset(0)..cbuf.len_bytes())?,
            "Hello world"
        );
        let (se, _sa) = cc.build_case_transform_edits(&cbuf, CaseTransform::Swap)?;
        let r3 = cbuf.rev();
        cbuf.apply_batch(r3, &se)?;
        assert_eq!(
            cbuf.slice_utf8(ByteOffset(0)..cbuf.len_bytes())?,
            "hELLO world"
        );
        let (le, _la) = cc.build_case_transform_edits(&cbuf, CaseTransform::Lower)?;
        let r4 = cbuf.rev();
        cbuf.apply_batch(r4, &le)?;
        assert_eq!(
            cbuf.slice_utf8(ByteOffset(0)..cbuf.len_bytes())?,
            "hello world"
        );

        // Single-caret transpose and multi-selection swap.
        let mut tbuf = RopeBuffer::from_str("ab cd");
        let tc = MultiCursorState::new(CursorSelection::caret(CharOffset(1)));
        let (te1, ta1) = tc.build_transpose_edits(&tbuf)?;
        let tr1 = tbuf.rev();
        tbuf.apply_batch(tr1, &te1)?;
        assert_eq!(tbuf.slice_utf8(ByteOffset(0)..tbuf.len_bytes())?, "ba cd");
        assert_eq!(ta1.selections[0].head, CharOffset(2));

        let mswap = MultiCursorState {
            primary: 0,
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(2),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(3),
                    head: CharOffset(5),
                    preferred_col: None,
                },
            ],
        };
        let (me, _ma) = mswap.build_transpose_edits(&tbuf)?;
        let tr2 = tbuf.rev();
        tbuf.apply_batch(tr2, &me)?;
        assert_eq!(tbuf.slice_utf8(ByteOffset(0)..tbuf.len_bytes())?, "cd ba");

        // Delete to line end/beginning including UndoTree roundtrip on touching deletes.
        let mut dbuf = RopeBuffer::from_str("ab\ncd");
        let mut tree = crate::undo_tree::UndoTree::new();
        let dcur = MultiCursorState {
            primary: 0,
            selections: vec![
                CursorSelection::caret(CharOffset(2)),
                CursorSelection::caret(CharOffset(3)),
            ],
        };
        let (de_edits, de_after) = dcur.build_delete_to_line_boundary_edits(&dbuf, true)?;
        tree.apply_and_record(
            &mut dbuf,
            "del_eol",
            de_edits,
            dcur.clone(),
            de_after,
            1,
            false,
        )?;
        assert_eq!(dbuf.slice_utf8(ByteOffset(0)..dbuf.len_bytes())?, "ab");
        assert!(tree.undo(&mut dbuf)?.is_some());
        assert_eq!(dbuf.slice_utf8(ByteOffset(0)..dbuf.len_bytes())?, "ab\ncd");

        let bol_cur = MultiCursorState::new(CursorSelection::caret(CharOffset(4)));
        let (bol_e, _bol_a) = bol_cur.build_delete_to_line_boundary_edits(&dbuf, false)?;
        let br = dbuf.rev();
        dbuf.apply_batch(br, &bol_e)?;
        assert_eq!(dbuf.slice_utf8(ByteOffset(0)..dbuf.len_bytes())?, "ab\nd");

        // Auto-pair insert, overtype, wrap, contraction guard, and smart backspace.
        let mut pbuf = RopeBuffer::from_str("");
        let pc = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let Some((pe, pa)) = pc.build_auto_pair_insert_edits(&pbuf, '(')? else {
            return Err(BufferError::ReadOnlyBuffer);
        };
        let pr1 = pbuf.rev();
        pbuf.apply_batch(pr1, &pe)?;
        assert_eq!(pbuf.slice_utf8(ByteOffset(0)..pbuf.len_bytes())?, "()");
        assert_eq!(pa.selections[0].head, CharOffset(1));
        let Some((ot_e, ot_a)) = pa.build_auto_pair_insert_edits(&pbuf, ')')? else {
            return Err(BufferError::ReadOnlyBuffer);
        };
        assert!(ot_e.is_empty());
        assert_eq!(ot_a.selections[0].head, CharOffset(2));
        let (sb_e, sb_a) = pa.build_smart_backspace_edits(&pbuf)?;
        let pr2 = pbuf.rev();
        pbuf.apply_batch(pr2, &sb_e)?;
        assert_eq!(pbuf.slice_utf8(ByteOffset(0)..pbuf.len_bytes())?, "");
        assert_eq!(sb_a.selections[0].head, CharOffset(0));

        let qbuf = RopeBuffer::from_str("don");
        let qc = MultiCursorState::new(CursorSelection::caret(CharOffset(3)));
        assert!(qc.build_auto_pair_insert_edits(&qbuf, '\'')?.is_none());

        let mut wrap_buf = RopeBuffer::from_str("word");
        let wrap_c = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(4),
            preferred_col: None,
        });
        let Some((we, wa)) = wrap_c.build_auto_pair_insert_edits(&wrap_buf, '"')? else {
            return Err(BufferError::ReadOnlyBuffer);
        };
        let wr = wrap_buf.rev();
        wrap_buf.apply_batch(wr, &we)?;
        assert_eq!(
            wrap_buf.slice_utf8(ByteOffset(0)..wrap_buf.len_bytes())?,
            "\"word\""
        );
        assert_eq!(wa.selections[0].ordered(), (CharOffset(1), CharOffset(5)));
        Ok(())
    }

    #[test]
    fn wave5k_copy_cut_paste_whole_line_and_multicursor() -> Result<(), BufferError> {
        // Whole-line copy/cut/paste when all selections are empty carets.
        let mut buf = RopeBuffer::from_str("first\nsecond\nthird\n");
        let mut tree = crate::undo_tree::UndoTree::new();
        let caret = MultiCursorState::new(CursorSelection::caret(CharOffset(8)));
        let copied = caret.build_copy_payload(&buf)?;
        assert!(copied.whole_line);
        assert_eq!(copied.text, "second\n");

        let (cut_payload, cut_edits, cut_after) = caret.build_cut_edits(&buf)?;
        assert!(cut_payload.whole_line);
        assert_eq!(cut_payload.text, "second\n");
        tree.apply_and_record(
            &mut buf,
            "cut_line",
            cut_edits,
            caret.clone(),
            cut_after.clone(),
            1,
            false,
        )?;
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "first\nthird\n"
        );
        let (paste_edits, _paste_after) =
            cut_after.build_paste_payload_edits(&buf, &cut_payload)?;
        let rev = buf.rev();
        buf.apply_batch(rev, &paste_edits)?;
        assert_eq!(
            buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?,
            "first\nsecond\nthird\n"
        );

        // Multi-cursor selection copy/cut/paste.
        let mut mbuf = RopeBuffer::from_str("aa bb cc");
        let msels = MultiCursorState {
            primary: 0,
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(2),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(6),
                    head: CharOffset(8),
                    preferred_col: None,
                },
            ],
        };
        let mcopy = msels.build_copy_payload(&mbuf)?;
        assert!(!mcopy.whole_line);
        assert_eq!(mcopy.text, "aa\ncc");

        let (mcut_payload, mcut_edits, mcut_after) = msels.build_cut_edits(&mbuf)?;
        assert_eq!(mcut_payload.text, "aa\ncc");
        let mr = mbuf.rev();
        mbuf.apply_batch(mr, &mcut_edits)?;
        assert_eq!(mbuf.slice_utf8(ByteOffset(0)..mbuf.len_bytes())?, " bb ");
        let (mp_edits, _mp_after) = mcut_after.build_paste_payload_edits(&mbuf, &mcut_payload)?;
        let mr2 = mbuf.rev();
        mbuf.apply_batch(mr2, &mp_edits)?;
        assert_eq!(
            mbuf.slice_utf8(ByteOffset(0)..mbuf.len_bytes())?,
            "aa bb cc"
        );
        Ok(())
    }

    #[test]
    fn wave5l_line_ending_indentation_and_whitespace_hygiene()
    -> Result<(), Box<dyn std::error::Error>> {
        // Line ending conversion and read-only rejection.
        let mut buf = RopeBuffer::from_str("a\nb");
        assert_eq!(buf.encoding().line_ending, LineEnding::Lf);
        assert!(buf.set_line_ending(LineEnding::Crlf)?);
        assert!(!buf.set_line_ending(LineEnding::Crlf)?);
        assert_eq!(buf.to_bytes(), b"a\r\nb");
        buf.set_read_only(true);
        assert_eq!(
            buf.set_line_ending(LineEnding::Lf),
            Err(BufferError::ReadOnlyBuffer)
        );
        assert_eq!(
            build_convert_indentation_edits(&buf, true, 4),
            Err(BufferError::ReadOnlyBuffer)
        );
        assert_eq!(
            build_trim_trailing_whitespace_edits(&buf),
            Err(BufferError::ReadOnlyBuffer)
        );
        assert_eq!(
            build_ensure_final_newline_edit(&buf),
            Err(BufferError::ReadOnlyBuffer)
        );

        // Indentation detection: 2-space, 4-space, tabs.
        let two_sp = RopeBuffer::from_str("fn a() {\n  let x = 1;\n    let y = 2;\n}\n");
        assert_eq!(
            detect_indentation(&two_sp, 4),
            IndentationStyle {
                use_spaces: true,
                tab_size: 2
            }
        );
        let tabs = RopeBuffer::from_str("fn a() {\n\tlet x = 1;\n\t\tlet y = 2;\n}\n");
        assert_eq!(
            detect_indentation(&tabs, 4),
            IndentationStyle {
                use_spaces: false,
                tab_size: 4
            }
        );

        // Convert tabs -> spaces -> tabs.
        let mut conv = RopeBuffer::from_str("\talpha\n\t\tbeta\n  gamma\n");
        let to_sp = build_convert_indentation_edits(&conv, true, 4)?;
        let r0 = conv.rev();
        conv.apply_batch(r0, &to_sp)?;
        assert_eq!(
            conv.slice_utf8(ByteOffset(0)..conv.len_bytes())?,
            "    alpha\n        beta\n  gamma\n"
        );
        let to_tab = build_convert_indentation_edits(&conv, false, 4)?;
        let r1 = conv.rev();
        conv.apply_batch(r1, &to_tab)?;
        assert_eq!(
            conv.slice_utf8(ByteOffset(0)..conv.len_bytes())?,
            "\talpha\n\t\tbeta\n  gamma\n"
        );

        // Trim trailing whitespace (preserves CRLF).
        let mut ws = RopeBuffer::from_str("one   \r\ntwo\t \r\nthree");
        let trim_edits = build_trim_trailing_whitespace_edits(&ws)?;
        let r2 = ws.rev();
        ws.apply_batch(r2, &trim_edits)?;
        assert_eq!(
            ws.slice_utf8(ByteOffset(0)..ws.len_bytes())?,
            "one\r\ntwo\r\nthree"
        );

        // Ensure final newline appends CRLF for CRLF buffer and skips when present or empty.
        let eof_edit =
            build_ensure_final_newline_edit(&ws)?.ok_or("expected final newline edit")?;
        assert_eq!(eof_edit.replacement, "\r\n");
        let r3 = ws.rev();
        ws.apply_batch(r3, &[eof_edit])?;
        assert_eq!(
            ws.slice_utf8(ByteOffset(0)..ws.len_bytes())?,
            "one\r\ntwo\r\nthree\r\n"
        );
        assert_eq!(build_ensure_final_newline_edit(&ws)?, None);
        let empty = RopeBuffer::new();
        assert_eq!(build_ensure_final_newline_edit(&empty)?, None);

        // A multi-byte final char must not split a UTF-8 sequence.
        let accented = RopeBuffer::from_str("café");
        let accented_edit =
            build_ensure_final_newline_edit(&accented)?.ok_or("expected final newline edit")?;
        assert_eq!(accented_edit.range, ByteOffset(5)..ByteOffset(5));
        assert_eq!(accented_edit.replacement, "\n");
        assert_eq!(
            build_ensure_final_newline_edit(&RopeBuffer::from_str("日本\n"))?,
            None
        );
        Ok(())
    }

    #[test]
    fn wave5n_subword_navigation_and_companion_file_resolver()
    -> Result<(), Box<dyn std::error::Error>> {
        let buf = RopeBuffer::from_str("HTTPServer_fooBar123");
        let mut cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        assert!(cursors.move_subword(&buf, true, false)?);
        assert_eq!(cursors.selections[0].head, CharOffset(4)); // HTTP|Server
        assert!(cursors.move_subword(&buf, true, false)?);
        assert_eq!(cursors.selections[0].head, CharOffset(10)); // Server|_foo
        assert!(cursors.move_subword(&buf, true, false)?);
        assert_eq!(cursors.selections[0].head, CharOffset(14)); // _foo|Bar
        assert!(cursors.move_subword(&buf, true, false)?);
        assert_eq!(cursors.selections[0].head, CharOffset(17)); // Bar|123
        assert!(cursors.move_subword(&buf, true, true)?);
        assert_eq!(cursors.selections[0].anchor, CharOffset(17));
        assert_eq!(cursors.selections[0].head, CharOffset(20)); // selected "123"

        // Backward subword navigation.
        cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(17)));
        assert!(cursors.move_subword(&buf, false, false)?);
        assert_eq!(cursors.selections[0].head, CharOffset(14)); // |Bar
        assert!(cursors.move_subword(&buf, false, false)?);
        assert_eq!(cursors.selections[0].head, CharOffset(11)); // |foo
        assert!(cursors.move_subword(&buf, false, false)?);
        assert_eq!(cursors.selections[0].head, CharOffset(4)); // |Server
        assert!(cursors.move_subword(&buf, false, false)?);
        assert_eq!(cursors.selections[0].head, CharOffset(0)); // |HTTP

        // Companion file resolution.
        let files = vec![
            "src/engine.cpp".to_owned(),
            "include/engine.hpp".to_owned(),
            "src/app.rs".to_owned(),
            "src/app_test.rs".to_owned(),
            "web/util.ts".to_owned(),
            "web/util.test.ts".to_owned(),
        ];
        assert_eq!(
            find_companion_file("src/engine.cpp", &files).as_deref(),
            Some("include/engine.hpp")
        );
        assert_eq!(
            find_companion_file("include/engine.hpp", &files).as_deref(),
            Some("src/engine.cpp")
        );
        assert_eq!(
            find_companion_file("src/app.rs", &files).as_deref(),
            Some("src/app_test.rs")
        );
        assert_eq!(
            find_companion_file("web/util.test.ts", &files).as_deref(),
            Some("web/util.ts")
        );
        Ok(())
    }

    #[test]
    fn wave5o_block_comment_and_indentation_quote_expansion()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(block_comment_delimiters_for_path("main.rs"), ("/*", "*/"));
        assert_eq!(
            block_comment_delimiters_for_path("page.html"),
            ("<!--", "-->")
        );
        assert_eq!(
            block_comment_delimiters_for_path("script.py"),
            ("\"\"\"", "\"\"\"")
        );
        assert_eq!(block_comment_delimiters_for_path("Mod.hs"), ("{-", "-}"));
        assert_eq!(block_comment_delimiters_for_path("lib.ml"), ("(*", "*)"));
        assert_eq!(
            block_comment_delimiters_for_path("init.lua"),
            ("--[[", "]]")
        );

        // Wrap and unwrap block comment around selection.
        let mut buf = RopeBuffer::from_str("let x = foo_bar;");
        let mut cursors = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(8),
            head: CharOffset(15),
            preferred_col: None,
        });
        let rev0 = buf.rev();
        let (edits, next) = cursors.build_toggle_block_comment_edits(&buf, "/*", "*/")?;
        let rev1 = buf.apply_batch(rev0, &edits)?;
        assert_eq!(buf.line_utf8(0).as_deref(), Some("let x = /* foo_bar */;"));
        cursors = next;
        let (edits2, _) = cursors.build_toggle_block_comment_edits(&buf, "/*", "*/")?;
        buf.apply_batch(rev1, &edits2)?;
        assert_eq!(buf.line_utf8(0).as_deref(), Some("let x = foo_bar;"));

        // Wrap blank line with empty caret.
        let mut blank = RopeBuffer::from_str("  \n");
        let blank_cur = MultiCursorState::new(CursorSelection::caret(CharOffset(1)));
        let (bedits, bnext) = blank_cur.build_toggle_block_comment_edits(&blank, "<!--", "-->")?;
        blank.apply_batch(blank.rev(), &bedits)?;
        assert_eq!(blank.line_utf8(0).as_deref(), Some(" <!--  --> \n"));
        assert_eq!(bnext.selections[0].head, CharOffset(6));

        // Expand selection to indentation (does not swallow blank lines before sibling block).
        let indent_buf = RopeBuffer::from_str(
            "fn a() {\n    let x = 1;\n    let y = 2;\n}\n\nfn b() {\n    let z = 3;\n}\n",
        );
        let mut icur = MultiCursorState::new(CursorSelection::caret(CharOffset(13)));
        assert!(icur.expand_selection_to_indentation(&indent_buf)?);
        let (s, e) = icur.selections[0].ordered();
        let sb = indent_buf.char_to_byte(s)?;
        let eb = indent_buf.char_to_byte(e)?;
        assert_eq!(
            indent_buf.slice_utf8(sb..eb)?,
            "    let x = 1;\n    let y = 2;\n"
        );

        // Escape-aware quote expansion: inner first, then including quotes.
        let qbuf = RopeBuffer::from_str("let s = \"hello \\\"world\\\"\";");
        let mut qcur = MultiCursorState::new(CursorSelection::caret(CharOffset(12)));
        assert!(qcur.expand_selection_to_quotes(&qbuf)?);
        let (qs, qe) = qcur.selections[0].ordered();
        let qsb = qbuf.char_to_byte(qs)?;
        let qeb = qbuf.char_to_byte(qe)?;
        assert_eq!(qbuf.slice_utf8(qsb..qeb)?, "hello \\\"world\\\"");
        assert!(qcur.expand_selection_to_quotes(&qbuf)?);
        let (qs2, qe2) = qcur.selections[0].ordered();
        let qsb2 = qbuf.char_to_byte(qs2)?;
        let qeb2 = qbuf.char_to_byte(qe2)?;
        assert_eq!(qbuf.slice_utf8(qsb2..qeb2)?, "\"hello \\\"world\\\"\"");
        Ok(())
    }

    #[test]
    fn wave5p_delete_word_subword_and_extract_find_target() -> Result<(), Box<dyn std::error::Error>>
    {
        // Delete word left / right.
        let mut buf = RopeBuffer::from_str("alpha beta gamma");
        let cur = MultiCursorState::new(CursorSelection::caret(CharOffset(10)));
        let (edits, next) = cur.build_delete_word_edits(&buf, false, false)?;
        let rev = buf.apply_batch(buf.rev(), &edits)?;
        assert_eq!(buf.line_utf8(0).as_deref(), Some("alpha  gamma"));
        assert_eq!(next.selections[0].head, CharOffset(6));
        let (redits, rnext) = next.build_delete_word_edits(&buf, true, false)?;
        buf.apply_batch(rev, &redits)?;
        assert_eq!(buf.line_utf8(0).as_deref(), Some("alpha "));
        assert_eq!(rnext.selections[0].head, CharOffset(6));

        // Delete subword left / right.
        let mut sbuf = RopeBuffer::from_str("HTTPServer_fooBar");
        let scur = MultiCursorState::new(CursorSelection::caret(CharOffset(10)));
        let (sedits, snext) = scur.build_delete_word_edits(&sbuf, false, true)?;
        let srev = sbuf.apply_batch(sbuf.rev(), &sedits)?;
        assert_eq!(sbuf.line_utf8(0).as_deref(), Some("HTTP_fooBar"));
        assert_eq!(snext.selections[0].head, CharOffset(4));
        let (sredits, _) = snext.build_delete_word_edits(&sbuf, true, true)?;
        sbuf.apply_batch(srev, &sredits)?;
        assert_eq!(sbuf.line_utf8(0).as_deref(), Some("HTTPBar"));

        // Multi-cursor overlap merge.
        let mut mbuf = RopeBuffer::from_str("abcdef");
        let mut mcur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(1),
            head: CharOffset(4),
            preferred_col: None,
        });
        mcur.add_cursor(CursorSelection {
            anchor: CharOffset(3),
            head: CharOffset(5),
            preferred_col: None,
        });
        let (medits, mnext) = mcur.build_delete_word_edits(&mbuf, false, false)?;
        mbuf.apply_batch(mbuf.rev(), &medits)?;
        assert_eq!(mbuf.line_utf8(0).as_deref(), Some("af"));
        assert_eq!(mnext.selections.len(), 1);
        assert_eq!(mnext.selections[0].head, CharOffset(1));

        // extract_find_target: word under caret, explicit selection, and punctuation/empty.
        let fbuf = RopeBuffer::from_str("let foo_bar = 42;");
        let c_word = MultiCursorState::new(CursorSelection::caret(CharOffset(6)));
        assert_eq!(
            c_word.extract_find_target(&fbuf)?.as_deref(),
            Some("foo_bar")
        );
        let c_sel = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(4),
            head: CharOffset(7),
            preferred_col: None,
        });
        assert_eq!(c_sel.extract_find_target(&fbuf)?.as_deref(), Some("foo"));
        let c_ws = MultiCursorState::new(CursorSelection::caret(CharOffset(12)));
        assert_eq!(c_ws.extract_find_target(&fbuf)?, None);
        Ok(())
    }

    #[test]
    fn wave5q_invert_paragraph_sequence_and_case_insensitive_sort()
    -> Result<(), Box<dyn std::error::Error>> {
        // Invert selection: partial, empty, and full buffer.
        let ibuf = RopeBuffer::from_str("0123456789");
        let mut icur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(2),
            head: CharOffset(5),
            preferred_col: None,
        });
        assert!(icur.invert_selection(&ibuf)?);
        assert_eq!(icur.selections.len(), 2);
        assert_eq!(icur.selections[0].ordered(), (CharOffset(0), CharOffset(2)));
        assert_eq!(
            icur.selections[1].ordered(),
            (CharOffset(5), CharOffset(10))
        );

        let mut ecur = MultiCursorState::new(CursorSelection::caret(CharOffset(3)));
        assert!(ecur.invert_selection(&ibuf)?);
        assert_eq!(
            ecur.selections[0].ordered(),
            (CharOffset(0), CharOffset(10))
        );
        assert!(ecur.invert_selection(&ibuf)?);
        assert_eq!(ecur.selections[0].ordered(), (CharOffset(0), CharOffset(0)));

        // Expand selection to paragraph.
        let pbuf = RopeBuffer::from_str("line one\nline two\n\npara two\n");
        let mut pcur = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        assert!(pcur.expand_selection_to_paragraph(&pbuf)?);
        let (ps, pe) = pcur.selections[0].ordered();
        assert_eq!(
            pbuf.slice_utf8(pbuf.char_to_byte(ps)?..pbuf.char_to_byte(pe)?)?,
            "line one\nline two\n"
        );

        // Multi-cursor sequential numbering.
        let mut nbuf = RopeBuffer::from_str("a\nb\nc\n");
        let mut ncur = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        ncur.add_cursor(CursorSelection::caret(CharOffset(2)));
        ncur.add_cursor(CursorSelection::caret(CharOffset(4)));
        let (nedits, _) = ncur.build_insert_sequence_edits(&nbuf, 1, 1)?;
        nbuf.apply_batch(nbuf.rev(), &nedits)?;
        assert_eq!(
            nbuf.slice_utf8(ByteOffset(0)..nbuf.len_bytes())?,
            "1a\n2b\n3c\n"
        );

        // Case-insensitive sort.
        let mut sbuf = RopeBuffer::from_str("banana\nApple\ncherry\napricot\n");
        let sedits = permute_lines_edits(
            &sbuf,
            ByteOffset(0)..sbuf.len_bytes(),
            LinePermuteOp::SortAscIgnoreCase,
        )?;
        sbuf.apply_batch(sbuf.rev(), &sedits)?;
        assert_eq!(
            sbuf.slice_utf8(ByteOffset(0)..sbuf.len_bytes())?,
            "Apple\napricot\nbanana\ncherry\n"
        );
        Ok(())
    }

    #[test]
    fn wave5r_marks_paste_indent_tags_cases_and_remove_empty() -> Result<(), BufferError> {
        // 1. Marks: capture, select_to_marks, swap_with_marks, delete_to_marks.
        let mut mbuf = RopeBuffer::from_str("hello world");
        let mut mcur = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        let mut marks = mcur.capture_marks();
        assert_eq!(marks, vec![CharOffset(2)]);
        mcur.selections[0] = CursorSelection::caret(CharOffset(7));
        assert!(mcur.select_to_marks(&mbuf, &marks));
        assert_eq!(mcur.selections[0].anchor, CharOffset(2));
        assert_eq!(mcur.selections[0].head, CharOffset(7));
        assert!(mcur.swap_with_marks(&mbuf, &mut marks));
        assert_eq!(mcur.selections[0].head, CharOffset(2));
        assert_eq!(marks, vec![CharOffset(7)]);
        let maybe_dedits = mcur.build_delete_to_marks_edits(&mbuf, &marks)?;
        assert!(maybe_dedits.is_some(), "delete to marks edits");
        if let Some((dedits, dafter)) = maybe_dedits {
            mbuf.apply_batch(mbuf.rev(), &dedits)?;
            assert_eq!(mbuf.slice_utf8(ByteOffset(0)..mbuf.len_bytes())?, "heorld");
            assert_eq!(dafter.selections[0].head, CharOffset(2));
        }

        // 2. Multi-line paste and indent preserves relative indentation.
        let mut pbuf = RopeBuffer::from_str("fn main() {\n    \n}");
        let pcur = MultiCursorState::new(CursorSelection::caret(CharOffset(16)));
        let (pedits, _) =
            pcur.build_paste_and_indent_edits(&pbuf, "  if ok {\n      run();\n  }")?;
        pbuf.apply_batch(pbuf.rev(), &pedits)?;
        assert_eq!(
            pbuf.slice_utf8(ByteOffset(0)..pbuf.len_bytes())?,
            "fn main() {\n    if ok {\n        run();\n    }\n}"
        );

        // 3. Close tag ignores void HTML tags (<br>, <img>) and self-closing tags.
        let mut tbuf = RopeBuffer::from_str("<div><br><img src=\"a>b\"><span/>");
        let tcur = MultiCursorState::new(CursorSelection::caret(tbuf.len_chars()));
        let maybe_tedits = tcur.build_close_tag_edits(&tbuf)?;
        assert!(maybe_tedits.is_some(), "should close div");
        if let Some((tedits, tafter)) = maybe_tedits {
            tbuf.apply_batch(tbuf.rev(), &tedits)?;
            assert_eq!(
                tbuf.slice_utf8(ByteOffset(0)..tbuf.len_bytes())?,
                "<div><br><img src=\"a>b\"><span/></div>"
            );
            assert_eq!(tafter.selections[0].head, tbuf.len_chars());
        }

        // 4. Expand selection to tag: nested inner -> outer -> parent outer.
        let xbuf = RopeBuffer::from_str("<div><p>hi</p></div>");
        let mut xcur = MultiCursorState::new(CursorSelection::caret(CharOffset(9)));
        assert!(xcur.expand_selection_to_tag(&xbuf)?);
        let (s1, e1) = xcur.selections[0].ordered();
        assert_eq!(
            xbuf.slice_utf8(xbuf.char_to_byte(s1)?..xbuf.char_to_byte(e1)?)?,
            "hi"
        );
        assert!(xcur.expand_selection_to_tag(&xbuf)?);
        let (s2, e2) = xcur.selections[0].ordered();
        assert_eq!(
            xbuf.slice_utf8(xbuf.char_to_byte(s2)?..xbuf.char_to_byte(e2)?)?,
            "<p>hi</p>"
        );
        assert!(xcur.expand_selection_to_tag(&xbuf)?);
        let (s3, e3) = xcur.selections[0].ordered();
        assert_eq!(
            xbuf.slice_utf8(xbuf.char_to_byte(s3)?..xbuf.char_to_byte(e3)?)?,
            "<div><p>hi</p></div>"
        );

        // 5. Extended case conversions including acronyms.
        assert_eq!(
            transform_case_str("HTTPServer", CaseTransform::Snake),
            "http_server"
        );
        assert_eq!(
            transform_case_str("HTTPServer", CaseTransform::Camel),
            "httpServer"
        );
        assert_eq!(
            transform_case_str("http_server", CaseTransform::Pascal),
            "HttpServer"
        );
        assert_eq!(
            transform_case_str("HTTPServer", CaseTransform::Kebab),
            "http-server"
        );
        assert_eq!(
            transform_case_str("  fooBar\n  baz-qux  ", CaseTransform::Snake),
            "  foo_bar\n  baz_qux  "
        );

        // 6. RemoveEmpty drops blank/whitespace lines without leaving stray newline.
        let mut rbuf = RopeBuffer::from_str("alpha\n   \n\nbeta\n");
        let redits = permute_lines_edits(
            &rbuf,
            ByteOffset(0)..rbuf.len_bytes(),
            LinePermuteOp::RemoveEmpty,
        )?;
        rbuf.apply_batch(rbuf.rev(), &redits)?;
        assert_eq!(
            rbuf.slice_utf8(ByteOffset(0)..rbuf.len_bytes())?,
            "alpha\nbeta\n"
        );
        let mut empty_buf = RopeBuffer::from_str("  \n\n");
        let eedits = permute_lines_edits(
            &empty_buf,
            ByteOffset(0)..empty_buf.len_bytes(),
            LinePermuteOp::RemoveEmpty,
        )?;
        empty_buf.apply_batch(empty_buf.rev(), &eedits)?;
        assert_eq!(
            empty_buf.slice_utf8(ByteOffset(0)..empty_buf.len_bytes())?,
            ""
        );
        Ok(())
    }

    #[test]
    fn wave5s_wrap_tag_flip_align_natural_collapse_and_increment() -> Result<(), BufferError> {
        // 1. Wrap with tag creates paired tag-name selections so typing renames both tags.
        let mut wbuf = RopeBuffer::from_str("hi");
        let wcur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(2),
            preferred_col: None,
        });
        let (wedits, wafter) = wcur.build_wrap_with_tag_edits(&wbuf, "p")?;
        wbuf.apply_batch(wbuf.rev(), &wedits)?;
        assert_eq!(
            wbuf.slice_utf8(ByteOffset(0)..wbuf.len_bytes())?,
            "<p>hi</p>"
        );
        let (ren_edits, _) = wafter.build_insert_edits(&wbuf, "div", MAX_MULTI_CURSOR_LIMIT)?;
        wbuf.apply_batch(wbuf.rev(), &ren_edits)?;
        assert_eq!(
            wbuf.slice_utf8(ByteOffset(0)..wbuf.len_bytes())?,
            "<div>hi</div>"
        );

        // 2. Flip selections swaps anchor and head on non-empty selections only.
        let mut fcur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(1),
            head: CharOffset(5),
            preferred_col: None,
        });
        assert!(fcur.flip_selections());
        assert_eq!(fcur.selections[0].anchor, CharOffset(5));
        assert_eq!(fcur.selections[0].head, CharOffset(1));
        let mut caret = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        assert!(!caret.flip_selections());

        // 3. Align cursors pads uneven lines to the rightmost column.
        let mut abuf = RopeBuffer::from_str("a = 1\nlonger = 2");
        let mut acur = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        acur.add_cursor(CursorSelection::caret(CharOffset(13)));
        let (aedits, _) = acur
            .build_align_cursors_edits(&abuf)?
            .unwrap_or_else(|| panic!("align edits"));
        abuf.apply_batch(abuf.rev(), &aedits)?;
        assert_eq!(
            abuf.slice_utf8(ByteOffset(0)..abuf.len_bytes())?,
            "a      = 1\nlonger = 2"
        );

        // 4. Natural sort and collapse blank lines.
        let mut nbuf = RopeBuffer::from_str("item100\nitem2\nitem10\n");
        let nedits = permute_lines_edits(
            &nbuf,
            ByteOffset(0)..nbuf.len_bytes(),
            LinePermuteOp::SortNatural,
        )?;
        nbuf.apply_batch(nbuf.rev(), &nedits)?;
        assert_eq!(
            nbuf.slice_utf8(ByteOffset(0)..nbuf.len_bytes())?,
            "item2\nitem10\nitem100\n"
        );
        let mut cbuf = RopeBuffer::from_str("a\n\n   \n\nb\n");
        let cedits = permute_lines_edits(
            &cbuf,
            ByteOffset(0)..cbuf.len_bytes(),
            LinePermuteOp::CollapseBlank,
        )?;
        cbuf.apply_batch(cbuf.rev(), &cedits)?;
        assert_eq!(
            cbuf.slice_utf8(ByteOffset(0)..cbuf.len_bytes())?,
            "a\n\nb\n"
        );

        // 5. Increment/decrement numbers: negative, zero-padded, subtraction.
        let mut ibuf = RopeBuffer::from_str("x = -1, p = 009, d = a-5");
        let mut icur = MultiCursorState::new(CursorSelection::caret(CharOffset(5)));
        icur.add_cursor(CursorSelection::caret(CharOffset(14)));
        icur.add_cursor(CursorSelection::caret(CharOffset(24)));
        let (iedits, _) = icur
            .build_increment_number_edits(&ibuf, 1)?
            .unwrap_or_else(|| panic!("inc edits"));
        ibuf.apply_batch(ibuf.rev(), &iedits)?;
        assert_eq!(
            ibuf.slice_utf8(ByteOffset(0)..ibuf.len_bytes())?,
            "x = 0, p = 010, d = a-6"
        );
        Ok(())
    }

    #[test]
    fn wave5t_arithmetic_unwrap_sort_length_and_trim_leading() -> Result<(), BufferError> {
        // 1. Bounded arithmetic evaluator.
        assert_eq!(
            eval_arithmetic_expr("(12 + 30) / 2", None, 0).as_deref(),
            Some("21")
        );
        assert_eq!(
            eval_arithmetic_expr("3.5 * 2", None, 0).as_deref(),
            Some("7")
        );
        assert_eq!(
            eval_arithmetic_expr("7 / 2", None, 0).as_deref(),
            Some("3.5")
        );
        assert_eq!(eval_arithmetic_expr("10 / 0", None, 0), None);
        assert_eq!(eval_arithmetic_expr("10 % 0", None, 0), None);
        assert_eq!(eval_arithmetic_expr("foo + 1", None, 0), None);
        let deep = format!("{}1{}", "(".repeat(40), ")".repeat(40));
        assert_eq!(eval_arithmetic_expr(&deep, None, 0), None);

        let mut abuf = RopeBuffer::from_str("10\n20\n30");
        let mut acur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(2),
            preferred_col: None,
        });
        acur.add_cursor(CursorSelection {
            anchor: CharOffset(3),
            head: CharOffset(5),
            preferred_col: None,
        });
        acur.add_cursor(CursorSelection {
            anchor: CharOffset(6),
            head: CharOffset(8),
            preferred_col: None,
        });
        let (aedits, _) = acur
            .build_arithmetic_edits(&abuf, Some("x * 2 + i"))?
            .unwrap_or_else(|| panic!("arithmetic edits"));
        abuf.apply_batch(abuf.rev(), &aedits)?;
        assert_eq!(
            abuf.slice_utf8(ByteOffset(0)..abuf.len_bytes())?,
            "20\n41\n62"
        );

        // 2. Unwrap paragraph preserves blank separator lines.
        let mut ubuf = RopeBuffer::from_str("one two\nthree   four\n\nfive\nsix\n");
        let uedits = unwrap_paragraph_edits(&ubuf, ByteOffset(0)..ubuf.len_bytes())?;
        ubuf.apply_batch(ubuf.rev(), &uedits)?;
        assert_eq!(
            ubuf.slice_utf8(ByteOffset(0)..ubuf.len_bytes())?,
            "one two three four\n\nfive six\n"
        );

        // 3. Sort by length.
        let mut lbuf = RopeBuffer::from_str("bb\na\nccc\naa\n");
        let ledits = permute_lines_edits(
            &lbuf,
            ByteOffset(0)..lbuf.len_bytes(),
            LinePermuteOp::SortLength,
        )?;
        lbuf.apply_batch(lbuf.rev(), &ledits)?;
        assert_eq!(
            lbuf.slice_utf8(ByteOffset(0)..lbuf.len_bytes())?,
            "a\naa\nbb\nccc\n"
        );

        // 4. Trim leading whitespace.
        let mut tbuf = RopeBuffer::from_str("  alpha  \n\tbeta\ngamma\n");
        let mut tedits = build_trim_leading_whitespace_edits(&tbuf)?;
        tedits.sort_by_key(|e| std::cmp::Reverse(e.range.start.0));
        tbuf.apply_batch(tbuf.rev(), &tedits)?;
        assert_eq!(
            tbuf.slice_utf8(ByteOffset(0)..tbuf.len_bytes())?,
            "alpha  \nbeta\ngamma\n"
        );
        Ok(())
    }

    #[test]
    fn wave5u_shuffle_text_codecs_and_expand_to_word() -> Result<(), BufferError> {
        // 1. Shuffle lines: preserves multiset & trailing newline, visibly permutes distinct lines.
        let mut sbuf = RopeBuffer::from_str("alpha\nbeta\ngamma\ndelta\n");
        let sedits = permute_lines_edits(
            &sbuf,
            ByteOffset(0)..sbuf.len_bytes(),
            LinePermuteOp::Shuffle,
        )?;
        sbuf.apply_batch(sbuf.rev(), &sedits)?;
        let shuffled = sbuf.slice_utf8(ByteOffset(0)..sbuf.len_bytes())?;
        assert!(shuffled.ends_with('\n'));
        assert_ne!(shuffled, "alpha\nbeta\ngamma\ndelta\n");
        let mut sorted: Vec<&str> = shuffled.lines().collect();
        sorted.sort_unstable();
        assert_eq!(sorted, vec!["alpha", "beta", "delta", "gamma"]);

        // Single-line and identical-line shuffle are no-op safe.
        let single = RopeBuffer::from_str("solo");
        let se1 = permute_lines_edits(
            &single,
            ByteOffset(0)..single.len_bytes(),
            LinePermuteOp::Shuffle,
        )?;
        assert_eq!(se1[0].replacement, "solo");
        let same = RopeBuffer::from_str("dup\ndup\n");
        let se2 = permute_lines_edits(
            &same,
            ByteOffset(0)..same.len_bytes(),
            LinePermuteOp::Shuffle,
        )?;
        assert_eq!(se2[0].replacement, "dup\ndup\n");

        // 2. Base64, URL, HTML encode/decode round-trips including UTF-8.
        let sample = "café & <tag> \"hi\" 'x'";
        let b64 = apply_text_codec(sample, TextCodecOp::Base64Encode)
            .unwrap_or_else(|| panic!("b64 encode"));
        assert_eq!(
            apply_text_codec(&b64, TextCodecOp::Base64Decode).as_deref(),
            Some(sample)
        );
        assert_eq!(
            apply_text_codec("   \n", TextCodecOp::Base64Decode).as_deref(),
            Some("")
        );
        assert_eq!(apply_text_codec("abc", TextCodecOp::Base64Decode), None);
        assert_eq!(apply_text_codec("a=bc", TextCodecOp::Base64Decode), None);
        assert_eq!(apply_text_codec("////", TextCodecOp::Base64Decode), None);
        // RFC 4648 canonical zero trailing bits required for padded Base64.
        assert_eq!(
            apply_text_codec("YQ==", TextCodecOp::Base64Decode).as_deref(),
            Some("a")
        );
        assert_eq!(apply_text_codec("YR==", TextCodecOp::Base64Decode), None);
        assert_eq!(
            apply_text_codec("YWI=", TextCodecOp::Base64Decode).as_deref(),
            Some("ab")
        );
        assert_eq!(apply_text_codec("YWJ=", TextCodecOp::Base64Decode), None);

        let url = apply_text_codec(sample, TextCodecOp::UrlEncode)
            .unwrap_or_else(|| panic!("url encode"));
        assert_eq!(
            apply_text_codec(&url, TextCodecOp::UrlDecode).as_deref(),
            Some(sample)
        );
        assert_eq!(apply_text_codec("%ZZ", TextCodecOp::UrlDecode), None);
        assert_eq!(apply_text_codec("abc%", TextCodecOp::UrlDecode), None);

        let html = apply_text_codec(sample, TextCodecOp::HtmlEncode)
            .unwrap_or_else(|| panic!("html encode"));
        assert_eq!(html, "café &amp; &lt;tag&gt; &quot;hi&quot; &#39;x&#39;");
        assert_eq!(
            apply_text_codec(&html, TextCodecOp::HtmlDecode).as_deref(),
            Some(sample)
        );
        assert_eq!(
            apply_text_codec("&#x41;&#66;&unknown;&apos;", TextCodecOp::HtmlDecode).as_deref(),
            Some("AB&unknown;'")
        );
        // Signed and NUL numeric HTML entities remain literal.
        assert_eq!(
            apply_text_codec("&#+65;&#x+41;&#0;&#x0;&#x00;", TextCodecOp::HtmlDecode).as_deref(),
            Some("&#+65;&#x+41;&#0;&#x0;&#x00;")
        );

        // 3. Multi-cursor text codec edits + invalid decode skip.
        let mut cbuf = RopeBuffer::from_str("hi bad! ok");
        let mut ccur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(2),
            preferred_col: None,
        });
        ccur.add_cursor(CursorSelection {
            anchor: CharOffset(8),
            head: CharOffset(10),
            preferred_col: None,
        });
        let (cedits, _) = ccur.build_text_codec_edits(&cbuf, TextCodecOp::Base64Encode)?;
        cbuf.apply_batch(cbuf.rev(), &cedits)?;
        assert_eq!(
            cbuf.slice_utf8(ByteOffset(0)..cbuf.len_bytes())?,
            "aGk= bad! b2s="
        );
        let inv_buf = RopeBuffer::from_str("%%%");
        let inv_cur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(3),
            preferred_col: None,
        });
        let (inv_edits, _) = inv_cur.build_text_codec_edits(&inv_buf, TextCodecOp::UrlDecode)?;
        assert!(inv_edits.is_empty());

        // Out-of-bounds selections clamp safely without returning Err.
        let oob_cur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(99),
            head: CharOffset(120),
            preferred_col: None,
        });
        let (oob_edits, _) = oob_cur.build_text_codec_edits(&inv_buf, TextCodecOp::Base64Encode)?;
        assert!(oob_edits.is_empty());

        // 4. Expand selection to word (single + multi-cursor).
        let wbuf = RopeBuffer::from_str("hello world_2 foo");
        let mut wcur = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        wcur.add_cursor(CursorSelection::caret(CharOffset(6)));
        assert!(wcur.expand_selection_to_word(&wbuf)?);
        let sels: Vec<(u64, u64)> = wcur
            .selections
            .iter()
            .map(|s| {
                let (a, b) = s.ordered();
                (a.0, b.0)
            })
            .collect();
        assert_eq!(sels, vec![(0, 5), (6, 13)]);
        Ok(())
    }

    #[test]
    fn wave5v_case_variants_json_codec_and_text_stats() -> Result<(), BufferError> {
        assert_eq!(
            transform_case_str("httpServer", CaseTransform::ScreamingSnake),
            "HTTP_SERVER"
        );
        assert_eq!(
            transform_case_str("  foo-bar  ", CaseTransform::ScreamingSnake),
            "  FOO_BAR  "
        );
        assert_eq!(
            transform_case_str("HTTPServer", CaseTransform::Dot),
            "http.server"
        );
        assert_eq!(transform_case_str("foo_bar", CaseTransform::Dot), "foo.bar");

        let raw = "hi \"q\"\n\t\\\x07";
        let escaped =
            apply_text_codec(raw, TextCodecOp::JsonEscape).unwrap_or_else(|| panic!("json escape"));
        assert_eq!(escaped, "hi \\\"q\\\"\\n\\t\\\\\\u0007");
        assert_eq!(
            apply_text_codec(&escaped, TextCodecOp::JsonUnescape).as_deref(),
            Some(raw)
        );
        assert_eq!(
            apply_text_codec("\\uD83D\\uDE00", TextCodecOp::JsonUnescape).as_deref(),
            Some("😀")
        );
        assert_eq!(apply_text_codec("\\uD800", TextCodecOp::JsonUnescape), None);
        assert_eq!(apply_text_codec("\\u12", TextCodecOp::JsonUnescape), None);
        assert_eq!(apply_text_codec("\\q", TextCodecOp::JsonUnescape), None);
        assert_eq!(apply_text_codec("abc\\", TextCodecOp::JsonUnescape), None);

        let buf = RopeBuffer::from_str("one two\nthree four");
        let caret = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let doc_stats = caret.compute_text_stats(&buf)?;
        assert!(!doc_stats.selection_only);
        assert_eq!(doc_stats.words, 4);
        assert_eq!(doc_stats.lines, 2);
        assert_eq!(doc_stats.bytes, 18);
        assert_eq!(
            doc_stats.format_summary(),
            "Document: 4 words, 18 chars, 2 lines, 18 bytes"
        );

        let mut sels = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(7),
            preferred_col: None,
        });
        sels.add_cursor(CursorSelection {
            anchor: CharOffset(4),
            head: CharOffset(7),
            preferred_col: None,
        });
        sels.add_cursor(CursorSelection {
            anchor: CharOffset(14),
            head: CharOffset(18),
            preferred_col: None,
        });
        let sel_stats = sels.compute_text_stats(&buf)?;
        assert!(sel_stats.selection_only);
        assert_eq!(sel_stats.words, 3);
        assert_eq!(sel_stats.bytes, 11);
        assert_eq!(
            sel_stats.format_summary(),
            "Selection: 3 words, 11 chars, 2 lines, 11 bytes"
        );
        Ok(())
    }

    #[test]
    fn wave5w_rot13_hex_reverse_unique_ci_dups_quotes_whitespace_and_bookmarks()
    -> Result<(), BufferError> {
        // 1. ROT13, Hex, ReverseChars.
        assert_eq!(
            apply_text_codec("Hello, World! é", TextCodecOp::Rot13).as_deref(),
            Some("Uryyb, Jbeyq! é")
        );
        let hex = apply_text_codec("café", TextCodecOp::HexEncode)
            .unwrap_or_else(|| panic!("hex encode"));
        assert_eq!(hex, "636166c3a9");
        assert_eq!(
            apply_text_codec(&hex, TextCodecOp::HexDecode).as_deref(),
            Some("café")
        );
        assert_eq!(apply_text_codec("abc", TextCodecOp::HexDecode), None);
        assert_eq!(apply_text_codec("zz", TextCodecOp::HexDecode), None);
        assert_eq!(
            apply_text_codec("aé😀", TextCodecOp::ReverseChars).as_deref(),
            Some("😀éa")
        );

        // 2. UniqueIgnoreCase and KeepDuplicates.
        let mut ubuf = RopeBuffer::from_str("Foo\nbar\nfoo\nBAR\nbaz\n");
        let uedits = permute_lines_edits(
            &ubuf,
            ByteOffset(0)..ubuf.len_bytes(),
            LinePermuteOp::UniqueIgnoreCase,
        )?;
        ubuf.apply_batch(ubuf.rev(), &uedits)?;
        assert_eq!(
            ubuf.slice_utf8(ByteOffset(0)..ubuf.len_bytes())?,
            "Foo\nbar\nbaz\n"
        );

        let mut dbuf = RopeBuffer::from_str("a\nb\na\nc\nb\nb\n");
        let dedits = permute_lines_edits(
            &dbuf,
            ByteOffset(0)..dbuf.len_bytes(),
            LinePermuteOp::KeepDuplicates,
        )?;
        dbuf.apply_batch(dbuf.rev(), &dedits)?;
        assert_eq!(dbuf.slice_utf8(ByteOffset(0)..dbuf.len_bytes())?, "a\nb\n");

        // 3. CycleQuotes: " -> ' -> ` -> " with inner escaping.
        let mut qbuf = RopeBuffer::from_str("let s = \"it's \\\"ok\\\"\";");
        let qcur = MultiCursorState::new(CursorSelection::caret(CharOffset(12)));
        let (qe1, _) = qcur.build_cycle_quotes_edits(&qbuf)?;
        qbuf.apply_batch(qbuf.rev(), &qe1)?;
        assert_eq!(
            qbuf.slice_utf8(ByteOffset(0)..qbuf.len_bytes())?,
            "let s = 'it\\'s \"ok\"';"
        );
        let (qe2, _) = qcur.build_cycle_quotes_edits(&qbuf)?;
        qbuf.apply_batch(qbuf.rev(), &qe2)?;
        assert_eq!(
            qbuf.slice_utf8(ByteOffset(0)..qbuf.len_bytes())?,
            "let s = `it's \"ok\"`;"
        );

        // 4. CollapseWhitespace preserves leading indent on full buffer and collapses selections.
        let mut wbuf = RopeBuffer::from_str("    a   \tb   c\n  d    e\n");
        let wcur = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let (wedits, _) = wcur.build_collapse_whitespace_edits(&wbuf)?;
        wbuf.apply_batch(wbuf.rev(), &wedits)?;
        assert_eq!(
            wbuf.slice_utf8(ByteOffset(0)..wbuf.len_bytes())?,
            "    a b c\n  d e\n"
        );

        // 5. Bookmark delete lines and invert.
        let mut bbuf = RopeBuffer::from_str("l0\nl1\nl2\nl3");
        let mut bm = crate::macros::BookmarkSet::new();
        let total = bbuf.len_lines();
        let _ = bm.toggle(
            bbuf.line_byte_range(1)
                .ok_or(BufferError::OutOfBounds {
                    requested: 1,
                    len: total,
                })?
                .start,
        );
        let _ = bm.toggle(
            bbuf.line_byte_range(3)
                .ok_or(BufferError::OutOfBounds {
                    requested: 3,
                    len: total,
                })?
                .start,
        );
        assert_eq!(invert_bookmarks_in_buffer(&bbuf, &mut bm), 2);
        let (bedits, del_count) = build_delete_bookmarked_lines_edits(&bbuf, &bm)?;
        assert_eq!(del_count, 2);
        bbuf.apply_batch(bbuf.rev(), &bedits)?;
        assert_eq!(bbuf.slice_utf8(ByteOffset(0)..bbuf.len_bytes())?, "l1\nl3");
        Ok(())
    }

    #[test]
    fn wave5x_cases_sorts_unwrap_toggle_sort_selections_and_delete_unbookmarked()
    -> Result<(), BufferError> {
        // 1. Path, Sentence, and Train case transforms.
        assert_eq!(
            transform_case_str("  myCool_module-name  ", CaseTransform::Path),
            "  my/cool/module/name  "
        );
        assert_eq!(
            transform_case_str("helloWorld_TEST", CaseTransform::Sentence),
            "Hello world test"
        );
        assert_eq!(
            transform_case_str("content_type-header", CaseTransform::Train),
            "Content-Type-Header"
        );

        // 2. SortLengthDesc, SortNumeric, UniqueAdjacent.
        let mut lbuf = RopeBuffer::from_str("a\nbbb\ncc\n");
        let ledits = permute_lines_edits(
            &lbuf,
            ByteOffset(0)..lbuf.len_bytes(),
            LinePermuteOp::SortLengthDesc,
        )?;
        lbuf.apply_batch(lbuf.rev(), &ledits)?;
        assert_eq!(
            lbuf.slice_utf8(ByteOffset(0)..lbuf.len_bytes())?,
            "bbb\ncc\na\n"
        );

        let mut nbuf = RopeBuffer::from_str("10 x\nalpha\n-2.5 y\n3 z\n");
        let nedits = permute_lines_edits(
            &nbuf,
            ByteOffset(0)..nbuf.len_bytes(),
            LinePermuteOp::SortNumeric,
        )?;
        nbuf.apply_batch(nbuf.rev(), &nedits)?;
        assert_eq!(
            nbuf.slice_utf8(ByteOffset(0)..nbuf.len_bytes())?,
            "-2.5 y\n3 z\n10 x\nalpha\n"
        );

        let mut abuf = RopeBuffer::from_str("a\na\nb\na\na\n");
        let aedits = permute_lines_edits(
            &abuf,
            ByteOffset(0)..abuf.len_bytes(),
            LinePermuteOp::UniqueAdjacent,
        )?;
        abuf.apply_batch(abuf.rev(), &aedits)?;
        assert_eq!(
            abuf.slice_utf8(ByteOffset(0)..abuf.len_bytes())?,
            "a\nb\na\n"
        );

        // 3. Unwrap delimiters (exact wrapped, caret inside, nested, multi-cursor).
        let mut ubuf = RopeBuffer::from_str("((baz))");
        let ucur = MultiCursorState::new(CursorSelection::caret(CharOffset(3)));
        let (ue1, ucur1) = ucur.build_unwrap_delimiters_edits(&ubuf)?;
        ubuf.apply_batch(ubuf.rev(), &ue1)?;
        assert_eq!(ubuf.slice_utf8(ByteOffset(0)..ubuf.len_bytes())?, "(baz)");
        let (ue2, _) = ucur1.build_unwrap_delimiters_edits(&ubuf)?;
        ubuf.apply_batch(ubuf.rev(), &ue2)?;
        assert_eq!(ubuf.slice_utf8(ByteOffset(0)..ubuf.len_bytes())?, "baz");

        let mut mubuf = RopeBuffer::from_str("(\"a\") + ('b')");
        let mucur = MultiCursorState {
            primary: 0,
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(5),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(9),
                    head: CharOffset(12),
                    preferred_col: None,
                },
            ],
        };
        let (mue, _) = mucur.build_unwrap_delimiters_edits(&mubuf)?;
        mubuf.apply_batch(mubuf.rev(), &mue)?;
        assert_eq!(
            mubuf.slice_utf8(ByteOffset(0)..mubuf.len_bytes())?,
            "\"a\" + (b)"
        );

        // 4. Toggle word with casing preservation and unknown no-op.
        assert_eq!(toggle_word_str("true"), Some("false".to_owned()));
        assert_eq!(toggle_word_str("False"), Some("True".to_owned()));
        assert_eq!(toggle_word_str("ON"), Some("OFF".to_owned()));
        assert_eq!(toggle_word_str("enabled"), Some("disabled".to_owned()));
        assert_eq!(toggle_word_str("0"), Some("1".to_owned()));
        assert_eq!(toggle_word_str("foobar"), None);

        let mut tbuf = RopeBuffer::from_str("true False ON enabled 0");
        let tcur = MultiCursorState {
            primary: 0,
            selections: vec![
                CursorSelection::caret(CharOffset(1)),
                CursorSelection::caret(CharOffset(7)),
                CursorSelection::caret(CharOffset(12)),
                CursorSelection::caret(CharOffset(16)),
                CursorSelection::caret(CharOffset(22)),
            ],
        };
        let (tedits, _) = tcur.build_toggle_word_edits(&tbuf)?;
        tbuf.apply_batch(tbuf.rev(), &tedits)?;
        assert_eq!(
            tbuf.slice_utf8(ByteOffset(0)..tbuf.len_bytes())?,
            "false True OFF disabled 1"
        );

        // 5. Sort and reverse multi-cursor selections (uneven lengths).
        let mut sbuf = RopeBuffer::from_str("cherry a bb");
        let scur = MultiCursorState {
            primary: 0,
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(6),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(7),
                    head: CharOffset(8),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(9),
                    head: CharOffset(11),
                    preferred_col: None,
                },
            ],
        };
        let (sedits, safter) = scur.build_sort_selections_edits(&sbuf, false)?;
        sbuf.apply_batch(sbuf.rev(), &sedits)?;
        assert_eq!(
            sbuf.slice_utf8(ByteOffset(0)..sbuf.len_bytes())?,
            "a bb cherry"
        );
        assert_eq!(safter.selections.len(), 3);
        let (redits, _) = safter.build_sort_selections_edits(&sbuf, true)?;
        sbuf.apply_batch(sbuf.rev(), &redits)?;
        assert_eq!(
            sbuf.slice_utf8(ByteOffset(0)..sbuf.len_bytes())?,
            "cherry bb a"
        );

        // 6. Delete unbookmarked lines (empty bookmarks is safe no-op).
        let mut bbuf = RopeBuffer::from_str("l0\nl1\nl2\nl3");
        let mut bm = crate::macros::BookmarkSet::new();
        let (noop, noop_n) = build_delete_unbookmarked_lines_edits(&bbuf, &bm)?;
        assert!(noop.is_empty());
        assert_eq!(noop_n, 0);
        let total = bbuf.len_lines();
        let _ = bm.toggle(
            bbuf.line_byte_range(0)
                .ok_or(BufferError::OutOfBounds {
                    requested: 0,
                    len: total,
                })?
                .start,
        );
        let _ = bm.toggle(
            bbuf.line_byte_range(2)
                .ok_or(BufferError::OutOfBounds {
                    requested: 2,
                    len: total,
                })?
                .start,
        );
        let (del_edits, del_n) = build_delete_unbookmarked_lines_edits(&bbuf, &bm)?;
        assert_eq!(del_n, 2);
        bbuf.apply_batch(bbuf.rev(), &del_edits)?;
        assert_eq!(bbuf.slice_utf8(ByteOffset(0)..bbuf.len_bytes())?, "l0\nl2");
        assert_eq!(reanchor_bookmarks_on_all_lines(&bbuf, &mut bm), 2);
        Ok(())
    }

    #[test]
    fn normalize_with_cap_preserves_sorted_primary_and_allows_merging_at_cap() {
        let mut state = MultiCursorState {
            primary: 5,
            selections: [1, 5, 9, 13, 17, 21]
                .into_iter()
                .map(|p| CursorSelection::caret(CharOffset(p)))
                .collect(),
        };
        state.normalize_with_cap(3);
        assert_eq!(state.selections.len(), 3);
        assert_eq!(state.selections[state.primary].head, CharOffset(21));
        assert!(
            state
                .selections
                .windows(2)
                .all(|w| w[0].ordered().0 <= w[1].ordered().0)
        );

        // At cap=3, adding an overlapping/duplicate cursor merges and succeeds.
        assert!(
            state
                .try_add_cursor(CursorSelection::caret(CharOffset(1)), 3)
                .is_ok()
        );
        assert_eq!(state.selections.len(), 3);

        // Adding a disjoint cursor beyond cap=3 fails closed.
        assert!(matches!(
            state.try_add_cursor(CursorSelection::caret(CharOffset(30)), 3),
            Err(BufferError::CursorLimitExceeded { limit: 3 })
        ));
    }

    #[test]
    fn wave5y_json_unicode_ansi_line_ops_suffix_align_and_copy_bookmarks() -> Result<(), BufferError>
    {
        // 1. JSON pretty / minify / sort keys (empty-caret full-buffer fallback + JSONC comment).
        let mut jbuf = RopeBuffer::from_str("{\"b\":1, /* c */ \"a\":{\"d\":2,\"c\":3},}\n");
        let jcur = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let (je1, _) = jcur.build_text_codec_edits(&jbuf, TextCodecOp::JsonSortKeys)?;
        jbuf.apply_batch(jbuf.rev(), &je1)?;
        assert_eq!(
            jbuf.slice_utf8(ByteOffset(0)..jbuf.len_bytes())?,
            "{\n  \"a\": {\n    \"c\": 3,\n    \"d\": 2\n  },\n  \"b\": 1\n}\n"
        );
        let (je2, _) = jcur.build_text_codec_edits(&jbuf, TextCodecOp::JsonMinify)?;
        jbuf.apply_batch(jbuf.rev(), &je2)?;
        assert_eq!(
            jbuf.slice_utf8(ByteOffset(0)..jbuf.len_bytes())?,
            "{\"a\":{\"c\":3,\"d\":2},\"b\":1}\n"
        );
        let (je3, _) = jcur.build_text_codec_edits(&jbuf, TextCodecOp::JsonPretty)?;
        jbuf.apply_batch(jbuf.rev(), &je3)?;
        assert!(
            jbuf.slice_utf8(ByteOffset(0)..jbuf.len_bytes())?
                .contains("\n  \"a\"")
        );
        assert_eq!(apply_text_codec("not-json", TextCodecOp::JsonPretty), None);

        // 2. Unicode escape / unescape (BMP + surrogate pair + Rust brace form).
        assert_eq!(
            apply_text_codec("caf\u{00E9} \u{1F600}", TextCodecOp::UnicodeEscape),
            Some("caf\\u00E9 \\uD83D\\uDE00".to_owned())
        );
        assert_eq!(
            apply_text_codec(
                "caf\\u00E9 \\uD83D\\uDE00 \\u{1F600}",
                TextCodecOp::UnicodeUnescape
            ),
            Some("caf\u{00E9} \u{1F600} \u{1F600}".to_owned())
        );

        // 3. Strip ANSI (CSI + OSC + full-buffer fallback).
        let mut abuf = RopeBuffer::from_str("\x1b[31mred\x1b[0m \x1b]0;title\x07ok");
        let acur = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let (ae, _) = acur.build_text_codec_edits(&abuf, TextCodecOp::StripAnsi)?;
        abuf.apply_batch(abuf.rev(), &ae)?;
        assert_eq!(abuf.slice_utf8(ByteOffset(0)..abuf.len_bytes())?, "red ok");

        // 4. TrimLines, NumberLines, StripLineNumbers (preserves "100px").
        let mut lbuf = RopeBuffer::from_str("  alpha  \n\t100px\t\n");
        let te = permute_lines_edits(
            &lbuf,
            ByteOffset(0)..lbuf.len_bytes(),
            LinePermuteOp::TrimLines,
        )?;
        lbuf.apply_batch(lbuf.rev(), &te)?;
        assert_eq!(
            lbuf.slice_utf8(ByteOffset(0)..lbuf.len_bytes())?,
            "alpha\n100px\n"
        );
        let ne = permute_lines_edits(
            &lbuf,
            ByteOffset(0)..lbuf.len_bytes(),
            LinePermuteOp::NumberLines,
        )?;
        lbuf.apply_batch(lbuf.rev(), &ne)?;
        assert_eq!(
            lbuf.slice_utf8(ByteOffset(0)..lbuf.len_bytes())?,
            "1. alpha\n2. 100px\n"
        );
        let se = permute_lines_edits(
            &lbuf,
            ByteOffset(0)..lbuf.len_bytes(),
            LinePermuteOp::StripLineNumbers,
        )?;
        lbuf.apply_batch(lbuf.rev(), &se)?;
        assert_eq!(
            lbuf.slice_utf8(ByteOffset(0)..lbuf.len_bytes())?,
            "alpha\n100px\n"
        );

        // 5. Toggle trailing comma / semicolon (add & remove, skips blank lines).
        let mut sbuf = RopeBuffer::from_str("a = 1  \n\nb = 2,\n");
        let scur = MultiCursorState::select_all(&sbuf);
        let (ce1, scur1) = scur.build_toggle_line_suffix_edits(&sbuf, ',')?;
        sbuf.apply_batch(sbuf.rev(), &ce1)?;
        assert_eq!(
            sbuf.slice_utf8(ByteOffset(0)..sbuf.len_bytes())?,
            "a = 1,  \n\nb = 2\n"
        );
        let (ce2, _) = scur1.build_toggle_line_suffix_edits(&sbuf, ';')?;
        sbuf.apply_batch(sbuf.rev(), &ce2)?;
        assert_eq!(
            sbuf.slice_utf8(ByteOffset(0)..sbuf.len_bytes())?,
            "a = 1,;  \n\nb = 2;\n"
        );

        // 6. Align on '=' (auto-expands contiguous block, skips '=='/'=>') and ':'.
        let mut eqbuf = RopeBuffer::from_str("a = 1\nlong_key = 2\n\nlet eq = x == y;");
        let eqcur = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let (eqe, _) = eqcur.build_align_on_delimiter_edits(&eqbuf, '=')?;
        eqbuf.apply_batch(eqbuf.rev(), &eqe)?;
        assert_eq!(
            eqbuf.slice_utf8(ByteOffset(0)..eqbuf.len_bytes())?,
            "a        = 1\nlong_key = 2\n\nlet eq = x == y;"
        );

        let mut colbuf = RopeBuffer::from_str("x: i32\nlong_name: std::fmt::Result");
        let colcur = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let (cole, _) = colcur.build_align_on_delimiter_edits(&colbuf, ':')?;
        colbuf.apply_batch(colbuf.rev(), &cole)?;
        assert_eq!(
            colbuf.slice_utf8(ByteOffset(0)..colbuf.len_bytes())?,
            "x        : i32\nlong_name: std::fmt::Result"
        );

        // 7. Extract bookmarked lines text.
        let bbuf = RopeBuffer::from_str("l0\nl1\nl2\nl3");
        let mut bm = crate::macros::BookmarkSet::new();
        assert_eq!(
            build_extract_bookmarked_lines_text(&bbuf, &bm)?,
            (String::new(), 0)
        );
        let total = bbuf.len_lines();
        let _ = bm.toggle(
            bbuf.line_byte_range(1)
                .ok_or(BufferError::OutOfBounds {
                    requested: 1,
                    len: total,
                })?
                .start,
        );
        let _ = bm.toggle(
            bbuf.line_byte_range(3)
                .ok_or(BufferError::OutOfBounds {
                    requested: 3,
                    len: total,
                })?
                .start,
        );
        assert_eq!(
            build_extract_bookmarked_lines_text(&bbuf, &bm)?,
            ("l1\nl3".to_owned(), 2)
        );
        Ok(())
    }

    #[test]
    fn strip_line_numbers_keeps_indentation_and_values() -> Result<(), BufferError> {
        let run = |text: &str, op: LinePermuteOp| -> Result<String, BufferError> {
            let buf = RopeBuffer::from_str(text);
            let edits = permute_lines_edits(&buf, ByteOffset(0)..buf.len_bytes(), op)?;
            Ok(edits.into_iter().map(|e| e.replacement).collect())
        };
        // Number, then strip, gives the same text back.
        for text in [
            "def f(x):\n    if x:\n        return 1\n\n    return 2\n",
            "fn a() {\r\n\tlet x = 1;\r\n}\r\n",
            "नमस्ते\n  日本語 🙂\nno final newline",
        ] {
            let numbered = run(text, LinePermuteOp::NumberLines)?;
            assert_ne!(numbered, text);
            assert_eq!(run(&numbered, LinePermuteOp::StripLineNumbers)?, text);
        }
        // A value at the start of a line is not a line number.
        let values = "3.14 is pi\n1.000 ms\n12:30 lunch\n100px\n";
        assert_eq!(run(values, LinePermuteOp::StripLineNumbers)?, values);
        // Other listing styles, with padding before the number.
        assert_eq!(
            run(
                "     9\tnine\n    10\t  ten\n1) a\n2: b\n3.c\n",
                LinePermuteOp::StripLineNumbers
            )?,
            "nine\n  ten\na\nb\nc\n"
        );
        Ok(())
    }

    #[test]
    fn wave5z_quote_join_split_codecs_unique_brackets_trim_selections() -> Result<(), BufferError> {
        // 1. Quote lines double / single, join comma, split comma (respecting quoted commas).
        let mut qbuf = RopeBuffer::from_str("a\"b\\c\n\nd\n");
        let qde = permute_lines_edits(
            &qbuf,
            ByteOffset(0)..qbuf.len_bytes(),
            LinePermuteOp::QuoteLinesDouble,
        )?;
        qbuf.apply_batch(qbuf.rev(), &qde)?;
        assert_eq!(
            qbuf.slice_utf8(ByteOffset(0)..qbuf.len_bytes())?,
            "\"a\\\"b\\\\c\"\n\n\"d\"\n"
        );

        let mut sbuf = RopeBuffer::from_str("it's\nok\n");
        let sse = permute_lines_edits(
            &sbuf,
            ByteOffset(0)..sbuf.len_bytes(),
            LinePermuteOp::QuoteLinesSingle,
        )?;
        sbuf.apply_batch(sbuf.rev(), &sse)?;
        assert_eq!(
            sbuf.slice_utf8(ByteOffset(0)..sbuf.len_bytes())?,
            "'it\\'s'\n'ok'\n"
        );

        let mut jbuf = RopeBuffer::from_str("a\n\nb\nc\n");
        let je = permute_lines_edits(
            &jbuf,
            ByteOffset(0)..jbuf.len_bytes(),
            LinePermuteOp::JoinLinesComma,
        )?;
        jbuf.apply_batch(jbuf.rev(), &je)?;
        assert_eq!(
            jbuf.slice_utf8(ByteOffset(0)..jbuf.len_bytes())?,
            "a, b, c\n"
        );

        let mut spbuf = RopeBuffer::from_str("\"a, b\", c, d\n");
        let spe = permute_lines_edits(
            &spbuf,
            ByteOffset(0)..spbuf.len_bytes(),
            LinePermuteOp::SplitOnComma,
        )?;
        spbuf.apply_batch(spbuf.rev(), &spe)?;
        assert_eq!(
            spbuf.slice_utf8(ByteOffset(0)..spbuf.len_bytes())?,
            "\"a, b\"\nc\nd\n"
        );

        // 2. BLAKE3 hex (full-buffer fallback), slugify, regex escape, base64url.
        let mut hbuf = RopeBuffer::from_str("hello");
        let hcur = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let (he, _) = hcur.build_text_codec_edits(&hbuf, TextCodecOp::Blake3Hex)?;
        hbuf.apply_batch(hbuf.rev(), &he)?;
        assert_eq!(
            hbuf.slice_utf8(ByteOffset(0)..hbuf.len_bytes())?,
            blake3::hash(b"hello").to_hex().as_str()
        );
        assert_eq!(
            apply_text_codec("  Hello, World!! 2026 ", TextCodecOp::Slugify),
            Some("hello-world-2026".to_owned())
        );
        assert_eq!(
            apply_text_codec("a+b[0]?", TextCodecOp::RegexEscape),
            Some(regex::escape("a+b[0]?"))
        );
        let raw_b64 = "\u{00FB}\u{00EF}\u{00FE}";
        let enc = apply_text_codec(raw_b64, TextCodecOp::Base64UrlEncode).ok_or(
            BufferError::OutOfBounds {
                requested: 0,
                len: 0,
            },
        )?;
        assert!(!enc.contains(['=', '+', '/']));
        assert_eq!(
            apply_text_codec(&enc, TextCodecOp::Base64UrlDecode),
            Some(raw_b64.to_owned())
        );
        assert_eq!(apply_text_codec("ab+c", TextCodecOp::Base64UrlDecode), None);

        // 3. Deduplicate selections by text.
        let dbuf = RopeBuffer::from_str("foo bar foo baz");
        let mut dcur = MultiCursorState {
            primary: 1,
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(3),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(4),
                    head: CharOffset(7),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(8),
                    head: CharOffset(11),
                    preferred_col: None,
                },
            ],
        };
        assert_eq!(dcur.deduplicate_selections_by_text(&dbuf)?, 1);
        assert_eq!(dcur.selections.len(), 2);
        assert_eq!(dcur.selections[dcur.primary].head, CharOffset(7));

        // 4. Cycle brackets () -> [] -> {} -> ().
        let mut bbuf = RopeBuffer::from_str("(a)");
        let bcur = MultiCursorState::new(CursorSelection::caret(CharOffset(1)));
        let (be1, bcur1) = bcur.build_cycle_brackets_edits(&bbuf)?;
        bbuf.apply_batch(bbuf.rev(), &be1)?;
        assert_eq!(bbuf.slice_utf8(ByteOffset(0)..bbuf.len_bytes())?, "[a]");
        let (be2, bcur2) = bcur1.build_cycle_brackets_edits(&bbuf)?;
        bbuf.apply_batch(bbuf.rev(), &be2)?;
        assert_eq!(bbuf.slice_utf8(ByteOffset(0)..bbuf.len_bytes())?, "{a}");
        let (be3, _) = bcur2.build_cycle_brackets_edits(&bbuf)?;
        bbuf.apply_batch(bbuf.rev(), &be3)?;
        assert_eq!(bbuf.slice_utf8(ByteOffset(0)..bbuf.len_bytes())?, "(a)");

        // 5. Trim selections whitespace preserving direction.
        let tbuf = RopeBuffer::from_str("  foo  ");
        let mut tcur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(7),
            head: CharOffset(0),
            preferred_col: None,
        });
        assert_eq!(tcur.trim_selections_whitespace(&tbuf)?, 1);
        assert_eq!(tcur.selections[0].anchor, CharOffset(5));
        assert_eq!(tcur.selections[0].head, CharOffset(2));
        Ok(())
    }

    #[test]
    fn wave6a_unquote_split_markdown_codecs_drop_rotate_and_wrap() -> Result<(), BufferError> {
        // 1. Unquote lines (preserving escaped quotes & CRLF).
        let mut uq = RopeBuffer::from_str("\"a\\\"b\"\r\n'c\\'d'\nplain\n");
        let uq_edits = permute_lines_edits(
            &uq,
            ByteOffset(0)..uq.len_bytes(),
            LinePermuteOp::UnquoteLines,
        )?;
        uq.apply_batch(uq.rev(), &uq_edits)?;
        assert_eq!(
            uq.slice_utf8(ByteOffset(0)..uq.len_bytes())?,
            "a\"b\r\nc'd\nplain\n"
        );

        // 2. Split on whitespace.
        let mut sw = RopeBuffer::from_str("one   two\tthree\n\nfour\n");
        let sw_edits = permute_lines_edits(
            &sw,
            ByteOffset(0)..sw.len_bytes(),
            LinePermuteOp::SplitOnWhitespace,
        )?;
        sw.apply_batch(sw.rev(), &sw_edits)?;
        assert_eq!(
            sw.slice_utf8(ByteOffset(0)..sw.len_bytes())?,
            "one\ntwo\nthree\n\nfour\n"
        );

        // 3. Toggle bullet list (on -> off).
        let mut bl = RopeBuffer::from_str("  alpha\n\n  beta\n");
        let bl1 = permute_lines_edits(
            &bl,
            ByteOffset(0)..bl.len_bytes(),
            LinePermuteOp::ToggleBulletList,
        )?;
        bl.apply_batch(bl.rev(), &bl1)?;
        assert_eq!(
            bl.slice_utf8(ByteOffset(0)..bl.len_bytes())?,
            "  - alpha\n\n  - beta\n"
        );
        let bl2 = permute_lines_edits(
            &bl,
            ByteOffset(0)..bl.len_bytes(),
            LinePermuteOp::ToggleBulletList,
        )?;
        bl.apply_batch(bl.rev(), &bl2)?;
        assert_eq!(
            bl.slice_utf8(ByteOffset(0)..bl.len_bytes())?,
            "  alpha\n\n  beta\n"
        );

        // 4. Toggle todo checkbox cycle: plain -> [ ] -> [x] -> plain, and "- x" -> "- [ ] x".
        let mut td = RopeBuffer::from_str("task\n- item\n");
        let td1 = permute_lines_edits(
            &td,
            ByteOffset(0)..td.len_bytes(),
            LinePermuteOp::ToggleTodoCheckbox,
        )?;
        td.apply_batch(td.rev(), &td1)?;
        assert_eq!(
            td.slice_utf8(ByteOffset(0)..td.len_bytes())?,
            "- [ ] task\n- [ ] item\n"
        );
        let td2 = permute_lines_edits(
            &td,
            ByteOffset(0)..td.len_bytes(),
            LinePermuteOp::ToggleTodoCheckbox,
        )?;
        td.apply_batch(td.rev(), &td2)?;
        assert_eq!(
            td.slice_utf8(ByteOffset(0)..td.len_bytes())?,
            "- [x] task\n- [x] item\n"
        );
        let td3 = permute_lines_edits(
            &td,
            ByteOffset(0)..td.len_bytes(),
            LinePermuteOp::ToggleTodoCheckbox,
        )?;
        td.apply_batch(td.rev(), &td3)?;
        assert_eq!(
            td.slice_utf8(ByteOffset(0)..td.len_bytes())?,
            "task\nitem\n"
        );

        // 5. Text codecs: ShellQuote, StripHtmlTags, NormalizeWhitespace, QueryString <-> JSON.
        assert_eq!(
            apply_text_codec("", TextCodecOp::ShellQuote).as_deref(),
            Some("''")
        );
        assert_eq!(
            apply_text_codec("it's ok", TextCodecOp::ShellQuote).as_deref(),
            Some("'it'\\''s ok'")
        );
        assert_eq!(
            apply_text_codec(
                "<a title=\"1>2\">hi</a> <b>!</b>",
                TextCodecOp::StripHtmlTags
            )
            .as_deref(),
            Some("hi !")
        );
        assert_eq!(
            apply_text_codec("  a\t\t b\n  c  ", TextCodecOp::NormalizeWhitespace).as_deref(),
            Some("a b c")
        );
        let qs_json = apply_text_codec("?b=2&a=hello+world&a=2", TextCodecOp::QueryStringToJson);
        let qs_json = qs_json.as_deref().unwrap_or("");
        assert!(qs_json.contains("\"b\": \"2\""));
        assert!(qs_json.contains("\"hello world\""));
        assert_eq!(
            apply_text_codec("?bad=%ZZ", TextCodecOp::QueryStringToJson),
            None
        );
        assert_eq!(
            apply_text_codec(
                "{\"b\":2,\"a\":[\"hello world\",\"x\"]}",
                TextCodecOp::JsonToQueryString
            )
            .as_deref(),
            Some("a=hello%20world&a=x&b=2")
        );
        assert_eq!(
            apply_text_codec("{\"nested\":{\"x\":1}}", TextCodecOp::JsonToQueryString),
            None
        );

        // 6. drop_empty_selections.
        let mut dc = MultiCursorState {
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(0),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(2),
                    head: CharOffset(5),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(6),
                    head: CharOffset(6),
                    preferred_col: None,
                },
            ],
            primary: 0,
        };
        assert_eq!(dc.drop_empty_selections(), 2);
        assert_eq!(dc.selections.len(), 1);
        assert_eq!(dc.primary, 0);
        let mut all_empty = MultiCursorState {
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(0),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(1),
                    head: CharOffset(1),
                    preferred_col: None,
                },
            ],
            primary: 0,
        };
        assert_eq!(all_empty.drop_empty_selections(), 0);

        // 7. rotate_selections forward & backward.
        let mut rbuf = RopeBuffer::from_str("one two three");
        let rcur = MultiCursorState {
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(3),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(4),
                    head: CharOffset(7),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(8),
                    head: CharOffset(13),
                    preferred_col: None,
                },
            ],
            primary: 0,
        };
        let (re_fwd, rcur_fwd) = rcur.build_rotate_selections_edits(&rbuf, true)?;
        rbuf.apply_batch(rbuf.rev(), &re_fwd)?;
        assert_eq!(
            rbuf.slice_utf8(ByteOffset(0)..rbuf.len_bytes())?,
            "three one two"
        );
        let (re_bwd, _) = rcur_fwd.build_rotate_selections_edits(&rbuf, false)?;
        rbuf.apply_batch(rbuf.rev(), &re_bwd)?;
        assert_eq!(
            rbuf.slice_utf8(ByteOffset(0)..rbuf.len_bytes())?,
            "one two three"
        );

        // 8. wrap_selections (empty caret expands to word; empty line wraps empty pair).
        let mut wbuf = RopeBuffer::from_str("foo bar");
        let wcur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(1),
            head: CharOffset(1),
            preferred_col: None,
        });
        let (we, wafter) = wcur.build_wrap_selections_edits(&wbuf, '(', ')')?;
        wbuf.apply_batch(wbuf.rev(), &we)?;
        assert_eq!(
            wbuf.slice_utf8(ByteOffset(0)..wbuf.len_bytes())?,
            "(foo) bar"
        );
        assert_eq!(
            wafter.selections[0].ordered(),
            (CharOffset(1), CharOffset(4))
        );
        let mut ebuf = RopeBuffer::from_str("");
        let ecur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(0),
            preferred_col: None,
        });
        let (ee, eafter) = ecur.build_wrap_selections_edits(&ebuf, '[', ']')?;
        ebuf.apply_batch(ebuf.rev(), &ee)?;
        assert_eq!(ebuf.slice_utf8(ByteOffset(0)..ebuf.len_bytes())?, "[]");
        assert_eq!(
            eafter.selections[0].ordered(),
            (CharOffset(1), CharOffset(1))
        );
        Ok(())
    }

    #[test]
    fn wave6b_sorts_backtick_join_radix_ascii_csv_and_cursor_bounds() -> Result<(), BufferError> {
        // 1. SortDescIgnoreCase & SortNaturalDesc.
        let mut s1 = RopeBuffer::from_str("b\nA\nc\n");
        let e1 = permute_lines_edits(
            &s1,
            ByteOffset(0)..s1.len_bytes(),
            LinePermuteOp::SortDescIgnoreCase,
        )?;
        s1.apply_batch(s1.rev(), &e1)?;
        assert_eq!(s1.slice_utf8(ByteOffset(0)..s1.len_bytes())?, "c\nb\nA\n");

        let mut s2 = RopeBuffer::from_str("item2\nitem100\nitem10\n");
        let e2 = permute_lines_edits(
            &s2,
            ByteOffset(0)..s2.len_bytes(),
            LinePermuteOp::SortNaturalDesc,
        )?;
        s2.apply_batch(s2.rev(), &e2)?;
        assert_eq!(
            s2.slice_utf8(ByteOffset(0)..s2.len_bytes())?,
            "item100\nitem10\nitem2\n"
        );

        // 2. QuoteLinesBacktick -> UnquoteLines roundtrip & JoinLinesSpace.
        let mut bt = RopeBuffer::from_str("a`b\nc\n");
        let bte = permute_lines_edits(
            &bt,
            ByteOffset(0)..bt.len_bytes(),
            LinePermuteOp::QuoteLinesBacktick,
        )?;
        bt.apply_batch(bt.rev(), &bte)?;
        assert_eq!(
            bt.slice_utf8(ByteOffset(0)..bt.len_bytes())?,
            "`a\\`b`\n`c`\n"
        );
        let uqe = permute_lines_edits(
            &bt,
            ByteOffset(0)..bt.len_bytes(),
            LinePermuteOp::UnquoteLines,
        )?;
        bt.apply_batch(bt.rev(), &uqe)?;
        assert_eq!(bt.slice_utf8(ByteOffset(0)..bt.len_bytes())?, "a`b\nc\n");

        let mut js = RopeBuffer::from_str("  one\n\n  two \n");
        let jse = permute_lines_edits(
            &js,
            ByteOffset(0)..js.len_bytes(),
            LinePermuteOp::JoinLinesSpace,
        )?;
        js.apply_batch(js.rev(), &jse)?;
        assert_eq!(js.slice_utf8(ByteOffset(0)..js.len_bytes())?, "one two\n");

        // 3. Radix codecs, AsciiFold, CsvEscape.
        assert_eq!(
            apply_text_codec("255", TextCodecOp::DecToHex).as_deref(),
            Some("0xff")
        );
        assert_eq!(
            apply_text_codec("-16", TextCodecOp::DecToHex).as_deref(),
            Some("-0x10")
        );
        assert_eq!(
            apply_text_codec("-0x10", TextCodecOp::HexToDec).as_deref(),
            Some("-16")
        );
        assert_eq!(
            apply_text_codec("10", TextCodecOp::DecToBin).as_deref(),
            Some("0b1010")
        );
        assert_eq!(
            apply_text_codec("-10", TextCodecOp::DecToBin).as_deref(),
            Some("-0b1010")
        );
        assert_eq!(
            apply_text_codec("0b1010_0000", TextCodecOp::BinToDec).as_deref(),
            Some("160")
        );
        assert_eq!(apply_text_codec("xyz", TextCodecOp::DecToHex), None);
        assert_eq!(apply_text_codec("0b102", TextCodecOp::BinToDec), None);
        assert_eq!(
            apply_text_codec(
                "caf\u{00E9} \u{201C}na\u{00EF}ve\u{201D}\u{2014}ok\u{2026}",
                TextCodecOp::AsciiFold
            )
            .as_deref(),
            Some("cafe \"naive\"-ok...")
        );
        assert_eq!(
            apply_text_codec("a, \"b\"", TextCodecOp::CsvEscape).as_deref(),
            Some("\"a, \"\"b\"\"\"")
        );

        // 4. Shrink/expand selections preserving direction, plus first/last cursor collapse.
        let cbuf = RopeBuffer::from_str("hello world");
        let mut c = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(5),
            head: CharOffset(0),
            preferred_col: None,
        });
        assert_eq!(c.shrink_selections_by_one(), 1);
        assert_eq!(c.selections[0].anchor, CharOffset(4));
        assert_eq!(c.selections[0].head, CharOffset(1));
        assert_eq!(c.expand_selections_by_one(&cbuf), 1);
        assert_eq!(c.selections[0].anchor, CharOffset(5));
        assert_eq!(c.selections[0].head, CharOffset(0));

        let mut short = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(1),
            preferred_col: None,
        });
        assert_eq!(short.shrink_selections_by_one(), 0);

        let mut multi = MultiCursorState {
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(8),
                    head: CharOffset(11),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(3),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(4),
                    head: CharOffset(6),
                    preferred_col: None,
                },
            ],
            primary: 1,
        };
        assert!(multi.collapse_to_first_cursor());
        assert_eq!(
            multi.selections[0].ordered(),
            (CharOffset(0), CharOffset(3))
        );
        assert!(!multi.collapse_to_first_cursor());

        let mut multi2 = MultiCursorState {
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(3),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(8),
                    head: CharOffset(11),
                    preferred_col: None,
                },
            ],
            primary: 0,
        };
        assert!(multi2.collapse_to_last_cursor());
        assert_eq!(
            multi2.selections[0].ordered(),
            (CharOffset(8), CharOffset(11))
        );
        Ok(())
    }

    #[test]
    fn wave6c_sorts_unique_tab_csv_oct_sql_punct_and_line_select_dup() -> Result<(), BufferError> {
        // 1. SortNumericDesc, SortByWordCount, KeepUniqueOnly, JoinLinesTab.
        let mut s1 = RopeBuffer::from_str("2 apples\n10 pears\nfoo\n1 fig\n");
        let e1 = permute_lines_edits(
            &s1,
            ByteOffset(0)..s1.len_bytes(),
            LinePermuteOp::SortNumericDesc,
        )?;
        s1.apply_batch(s1.rev(), &e1)?;
        assert_eq!(
            s1.slice_utf8(ByteOffset(0)..s1.len_bytes())?,
            "10 pears\n2 apples\n1 fig\nfoo\n"
        );

        let mut s2 = RopeBuffer::from_str("one two three\na\nx y\n");
        let e2 = permute_lines_edits(
            &s2,
            ByteOffset(0)..s2.len_bytes(),
            LinePermuteOp::SortByWordCount,
        )?;
        s2.apply_batch(s2.rev(), &e2)?;
        assert_eq!(
            s2.slice_utf8(ByteOffset(0)..s2.len_bytes())?,
            "a\nx y\none two three\n"
        );

        let mut uq = RopeBuffer::from_str("a\nb\na\nc\nb\n");
        let euq = permute_lines_edits(
            &uq,
            ByteOffset(0)..uq.len_bytes(),
            LinePermuteOp::KeepUniqueOnly,
        )?;
        uq.apply_batch(uq.rev(), &euq)?;
        assert_eq!(uq.slice_utf8(ByteOffset(0)..uq.len_bytes())?, "c\n");

        let mut jt = RopeBuffer::from_str(" one\n\n two \nthree\n");
        let ejt = permute_lines_edits(
            &jt,
            ByteOffset(0)..jt.len_bytes(),
            LinePermuteOp::JoinLinesTab,
        )?;
        jt.apply_batch(jt.rev(), &ejt)?;
        assert_eq!(
            jt.slice_utf8(ByteOffset(0)..jt.len_bytes())?,
            "one\ttwo\tthree\n"
        );

        // 2. Codecs: CsvUnescape, DecToOct, OctToDec, SqlEscape, SqlUnescape, StripPunctuation.
        assert_eq!(
            apply_text_codec("\"a, \"\"b\"\"\"", TextCodecOp::CsvUnescape).as_deref(),
            Some("a, \"b\"")
        );
        assert_eq!(
            apply_text_codec("\"bad\"quote\"", TextCodecOp::CsvUnescape),
            None
        );
        assert_eq!(
            apply_text_codec("64", TextCodecOp::DecToOct).as_deref(),
            Some("0o100")
        );
        assert_eq!(
            apply_text_codec("-16", TextCodecOp::DecToOct).as_deref(),
            Some("-0o20")
        );
        assert_eq!(
            apply_text_codec("-0o20", TextCodecOp::OctToDec).as_deref(),
            Some("-16")
        );
        assert_eq!(apply_text_codec("0o89", TextCodecOp::OctToDec), None);
        assert_eq!(
            apply_text_codec("O'Reilly", TextCodecOp::SqlEscape).as_deref(),
            Some("'O''Reilly'")
        );
        assert_eq!(
            apply_text_codec("'O''Reilly'", TextCodecOp::SqlUnescape).as_deref(),
            Some("O'Reilly")
        );
        assert_eq!(apply_text_codec("'bad's'", TextCodecOp::SqlUnescape), None);
        assert_eq!(
            apply_text_codec("hi, world! (ok?)", TextCodecOp::StripPunctuation).as_deref(),
            Some("hi world ok")
        );

        // 3. select_line_contents (CRLF + indentation) & select_to_line_boundary (smart BOL + EOL).
        let lbuf = RopeBuffer::from_str("  alpha  \r\n  beta");
        let mut lc = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(4),
            head: CharOffset(4),
            preferred_col: None,
        });
        assert!(lc.select_line_contents(&lbuf)?);
        assert_eq!(lc.selections[0].ordered(), (CharOffset(2), CharOffset(9)));

        let mut sb = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(6),
            head: CharOffset(6),
            preferred_col: None,
        });
        assert!(sb.select_to_line_boundary(&lbuf, false)?);
        assert_eq!(sb.selections[0].anchor, CharOffset(6));
        assert_eq!(sb.selections[0].head, CharOffset(2));
        assert!(sb.select_to_line_boundary(&lbuf, false)?);
        assert_eq!(sb.selections[0].head, CharOffset(0));
        assert!(sb.select_to_line_boundary(&lbuf, true)?);
        assert_eq!(sb.selections[0].head, CharOffset(9));

        // 4. duplicate_selections preserving direction across multiple cursors.
        let mut dbuf = RopeBuffer::from_str("ab cd");
        let dcur = MultiCursorState {
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(2),
                    head: CharOffset(0),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(3),
                    head: CharOffset(5),
                    preferred_col: None,
                },
            ],
            primary: 0,
        };
        let (de, dafter) = dcur.build_duplicate_selections_edits(&dbuf)?;
        dbuf.apply_batch(dbuf.rev(), &de)?;
        assert_eq!(
            dbuf.slice_utf8(ByteOffset(0)..dbuf.len_bytes())?,
            "abab cdcd"
        );
        assert_eq!(dafter.selections[0].anchor, CharOffset(4));
        assert_eq!(dafter.selections[0].head, CharOffset(2));
        assert_eq!(dafter.selections[1].anchor, CharOffset(7));
        assert_eq!(dafter.selections[1].head, CharOffset(9));
        Ok(())
    }

    #[test]
    fn wave6d_line_ops_codecs_and_cursor_boundary_collapse() -> Result<(), BufferError> {
        // 1. SortByWordCountDesc (stable tie order).
        let mut s = RopeBuffer::from_str("a\none two three\nx y\np q\n");
        let es = permute_lines_edits(
            &s,
            ByteOffset(0)..s.len_bytes(),
            LinePermuteOp::SortByWordCountDesc,
        )?;
        s.apply_batch(s.rev(), &es)?;
        assert_eq!(
            s.slice_utf8(ByteOffset(0)..s.len_bytes())?,
            "one two three\nx y\np q\na\n"
        );

        // 2. SplitOnSemicolon and JoinLinesSemicolon.
        let mut sp = RopeBuffer::from_str("a; b; ; c\n");
        let esp = permute_lines_edits(
            &sp,
            ByteOffset(0)..sp.len_bytes(),
            LinePermuteOp::SplitOnSemicolon,
        )?;
        sp.apply_batch(sp.rev(), &esp)?;
        assert_eq!(sp.slice_utf8(ByteOffset(0)..sp.len_bytes())?, "a\nb\nc\n");

        let ej = permute_lines_edits(
            &sp,
            ByteOffset(0)..sp.len_bytes(),
            LinePermuteOp::JoinLinesSemicolon,
        )?;
        sp.apply_batch(sp.rev(), &ej)?;
        assert_eq!(sp.slice_utf8(ByteOffset(0)..sp.len_bytes())?, "a; b; c\n");

        // 3. ToggleBlockquote (quote then unquote, keeping blank line).
        let mut bq = RopeBuffer::from_str("  alpha\n\n  beta\n");
        let ebq1 = permute_lines_edits(
            &bq,
            ByteOffset(0)..bq.len_bytes(),
            LinePermuteOp::ToggleBlockquote,
        )?;
        bq.apply_batch(bq.rev(), &ebq1)?;
        assert_eq!(
            bq.slice_utf8(ByteOffset(0)..bq.len_bytes())?,
            "  > alpha\n\n  > beta\n"
        );
        let ebq2 = permute_lines_edits(
            &bq,
            ByteOffset(0)..bq.len_bytes(),
            LinePermuteOp::ToggleBlockquote,
        )?;
        bq.apply_batch(bq.rev(), &ebq2)?;
        assert_eq!(
            bq.slice_utf8(ByteOffset(0)..bq.len_bytes())?,
            "  alpha\n\n  beta\n"
        );

        // 4. Codecs: XmlEscape, XmlUnescape (incl. numeric), StripDigits, KeepDigitsOnly,
        //    ReverseWords, StripMarkdown (preserving snake_case).
        assert_eq!(
            apply_text_codec("<a b=\"1\" c='2'>&</a>", TextCodecOp::XmlEscape).as_deref(),
            Some("&lt;a b=&quot;1&quot; c=&apos;2&apos;&gt;&amp;&lt;/a&gt;")
        );
        assert_eq!(
            apply_text_codec(
                "&lt;x&gt;&#65;&#x42;&apos;&quot;&amp;&bad;&",
                TextCodecOp::XmlUnescape
            )
            .as_deref(),
            Some("<x>AB'\"&&bad;&")
        );
        assert_eq!(
            apply_text_codec("abc123def45", TextCodecOp::StripDigits).as_deref(),
            Some("abcdef")
        );
        assert_eq!(
            apply_text_codec("abc123def45", TextCodecOp::KeepDigitsOnly).as_deref(),
            Some("12345")
        );
        assert_eq!(
            apply_text_codec("one two three\nfour  five", TextCodecOp::ReverseWords).as_deref(),
            Some("three two one\nfive four")
        );
        assert_eq!(
            apply_text_codec(
                "## > **Bold** *italic* `code` ~~del~~ [docs](https://example.com) snake_case_var",
                TextCodecOp::StripMarkdown
            )
            .as_deref(),
            Some("Bold italic code del docs snake_case_var")
        );

        // 5. select_to_doc_boundary & collapse_selections_to_edge.
        let doc = RopeBuffer::from_str("hello world");
        let mut cur = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(3),
            head: CharOffset(6),
            preferred_col: None,
        });
        assert!(cur.select_to_doc_boundary(&doc, false)?);
        assert_eq!(cur.selections[0].anchor, CharOffset(3));
        assert_eq!(cur.selections[0].head, CharOffset(0));
        assert!(cur.select_to_doc_boundary(&doc, true)?);
        assert_eq!(cur.selections[0].anchor, CharOffset(3));
        assert_eq!(cur.selections[0].head, CharOffset(11));

        let mut mc = MultiCursorState {
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(4),
                    head: CharOffset(1),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(6),
                    head: CharOffset(10),
                    preferred_col: None,
                },
            ],
            primary: 1,
        };
        assert!(mc.collapse_selections_to_edge(false));
        assert_eq!(mc.selections.len(), 2);
        assert_eq!(mc.selections[0].ordered(), (CharOffset(1), CharOffset(1)));
        assert_eq!(mc.selections[1].ordered(), (CharOffset(6), CharOffset(6)));
        assert!(!mc.collapse_selections_to_edge(false));

        let mut mc2 = MultiCursorState {
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(4),
                    head: CharOffset(1),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(6),
                    head: CharOffset(10),
                    preferred_col: None,
                },
            ],
            primary: 0,
        };
        assert!(mc2.collapse_selections_to_edge(true));
        assert_eq!(mc2.selections.len(), 2);
        assert_eq!(mc2.selections[0].ordered(), (CharOffset(4), CharOffset(4)));
        assert_eq!(
            mc2.selections[1].ordered(),
            (CharOffset(10), CharOffset(10))
        );
        Ok(())
    }

    #[test]
    fn wave6e_pipe_last_word_trim_edge_c_rot47_ascii_spaces_rev_line_and_drop_first_cursor()
    -> Result<(), BufferError> {
        let mut p = RopeBuffer::from_str("a | b | | c\n");
        let ep = permute_lines_edits(&p, ByteOffset(0)..p.len_bytes(), LinePermuteOp::SplitOnPipe)?;
        p.apply_batch(p.rev(), &ep)?;
        assert_eq!(p.slice_utf8(ByteOffset(0)..p.len_bytes())?, "a\nb\nc\n");
        let ej = permute_lines_edits(
            &p,
            ByteOffset(0)..p.len_bytes(),
            LinePermuteOp::JoinLinesPipe,
        )?;
        p.apply_batch(p.rev(), &ej)?;
        assert_eq!(p.slice_utf8(ByteOffset(0)..p.len_bytes())?, "a | b | c\n");

        let mut lw = RopeBuffer::from_str("z Beta\na alpha\nm Gamma\n");
        let elw = permute_lines_edits(
            &lw,
            ByteOffset(0)..lw.len_bytes(),
            LinePermuteOp::SortByLastWord,
        )?;
        lw.apply_batch(lw.rev(), &elw)?;
        assert_eq!(
            lw.slice_utf8(ByteOffset(0)..lw.len_bytes())?,
            "a alpha\nz Beta\nm Gamma\n"
        );

        let mut te = RopeBuffer::from_str("\n  \none\n\ntwo\n  \n");
        let ete = permute_lines_edits(
            &te,
            ByteOffset(0)..te.len_bytes(),
            LinePermuteOp::TrimEmptyEdgeLines,
        )?;
        te.apply_batch(te.rev(), &ete)?;
        assert_eq!(
            te.slice_utf8(ByteOffset(0)..te.len_bytes())?,
            "one\n\ntwo\n"
        );

        assert_eq!(
            apply_text_codec("a\"b\nc\t\\d\x07", TextCodecOp::CStringEscape).as_deref(),
            Some("a\\\"b\\nc\\t\\\\d\\x07")
        );
        assert_eq!(
            apply_text_codec("a\\\"b\\nc\\t\\\\d\\x07", TextCodecOp::CStringUnescape).as_deref(),
            Some("a\"b\nc\t\\d\x07")
        );
        assert_eq!(
            apply_text_codec("bad\\", TextCodecOp::CStringUnescape),
            None
        );
        assert_eq!(
            apply_text_codec("bad\\xzz", TextCodecOp::CStringUnescape),
            None
        );
        assert_eq!(
            apply_text_codec("bad\\xff", TextCodecOp::CStringUnescape),
            None
        );
        let r1 = apply_text_codec("Hello, 123!", TextCodecOp::Rot47).unwrap_or_default();
        assert_ne!(r1, "Hello, 123!");
        assert_eq!(
            apply_text_codec(&r1, TextCodecOp::Rot47).as_deref(),
            Some("Hello, 123!")
        );
        assert_eq!(
            apply_text_codec("café résumé!", TextCodecOp::StripNonAscii).as_deref(),
            Some("caf rsum!")
        );
        assert_eq!(
            apply_text_codec("a   \t b\nc\t\td", TextCodecOp::CollapseSpaces).as_deref(),
            Some("a b\nc d")
        );
        assert_eq!(
            apply_text_codec("abc\r\n123", TextCodecOp::ReverseCharsPerLine).as_deref(),
            Some("cba\r\n321")
        );

        let mut mc = MultiCursorState {
            selections: vec![
                CursorSelection {
                    anchor: CharOffset(0),
                    head: CharOffset(2),
                    preferred_col: None,
                },
                CursorSelection {
                    anchor: CharOffset(4),
                    head: CharOffset(6),
                    preferred_col: None,
                },
            ],
            primary: 1,
        };
        assert!(mc.drop_first_cursor());
        assert_eq!(mc.selections.len(), 1);
        assert_eq!(mc.primary, 0);
        assert_eq!(mc.selections[0].ordered(), (CharOffset(4), CharOffset(6)));
        assert!(!mc.drop_first_cursor());

        for (open, close, expected) in [
            ('"', '"', "\"hi\""),
            ('\'', '\'', "'hi'"),
            ('<', '>', "<hi>"),
        ] {
            let mut wb = RopeBuffer::from_str("hi");
            let wc = MultiCursorState::new(CursorSelection {
                anchor: CharOffset(0),
                head: CharOffset(2),
                preferred_col: None,
            });
            let (we, _) = wc.build_wrap_selections_edits(&wb, open, close)?;
            wb.apply_batch(wb.rev(), &we)?;
            assert_eq!(wb.slice_utf8(ByteOffset(0)..wb.len_bytes())?, expected);
        }
        Ok(())
    }

    #[test]
    fn wave6f_last_word_desc_tab_numbered_ext_radix_filter_sort_words_align_and_alt_cursors()
    -> Result<(), BufferError> {
        let mut lwd = RopeBuffer::from_str("z Beta\na alpha\nm Gamma\n");
        let elwd = permute_lines_edits(
            &lwd,
            ByteOffset(0)..lwd.len_bytes(),
            LinePermuteOp::SortByLastWordDesc,
        )?;
        lwd.apply_batch(lwd.rev(), &elwd)?;
        assert_eq!(
            lwd.slice_utf8(ByteOffset(0)..lwd.len_bytes())?,
            "m Gamma\nz Beta\na alpha\n"
        );

        let mut tb = RopeBuffer::from_str("a\t b\t\tc\n");
        let etb = permute_lines_edits(
            &tb,
            ByteOffset(0)..tb.len_bytes(),
            LinePermuteOp::SplitOnTab,
        )?;
        tb.apply_batch(tb.rev(), &etb)?;
        assert_eq!(tb.slice_utf8(ByteOffset(0)..tb.len_bytes())?, "a\nb\nc\n");

        let mut nl = RopeBuffer::from_str("  alpha\n\n  beta\n");
        let enl1 = permute_lines_edits(
            &nl,
            ByteOffset(0)..nl.len_bytes(),
            LinePermuteOp::ToggleNumberedList,
        )?;
        nl.apply_batch(nl.rev(), &enl1)?;
        assert_eq!(
            nl.slice_utf8(ByteOffset(0)..nl.len_bytes())?,
            "  1. alpha\n\n  2. beta\n"
        );
        let enl2 = permute_lines_edits(
            &nl,
            ByteOffset(0)..nl.len_bytes(),
            LinePermuteOp::ToggleNumberedList,
        )?;
        nl.apply_batch(nl.rev(), &enl2)?;
        assert_eq!(
            nl.slice_utf8(ByteOffset(0)..nl.len_bytes())?,
            "  alpha\n\n  beta\n"
        );

        let mut ex = RopeBuffer::from_str("Makefile\nsrc/main.rs\nweb/app.css\nCargo.toml\n");
        let eex = permute_lines_edits(
            &ex,
            ByteOffset(0)..ex.len_bytes(),
            LinePermuteOp::SortByExtension,
        )?;
        ex.apply_batch(ex.rev(), &eex)?;
        assert_eq!(
            ex.slice_utf8(ByteOffset(0)..ex.len_bytes())?,
            "web/app.css\nsrc/main.rs\nCargo.toml\nMakefile\n"
        );

        assert_eq!(
            apply_text_codec("0x0a", TextCodecOp::HexToBin).as_deref(),
            Some("0b1010")
        );
        assert_eq!(
            apply_text_codec("-0xff", TextCodecOp::HexToBin).as_deref(),
            Some("-0b11111111")
        );
        assert_eq!(apply_text_codec("0xzz", TextCodecOp::HexToBin), None);
        assert_eq!(
            apply_text_codec("0b1010", TextCodecOp::BinToHex).as_deref(),
            Some("0xa")
        );
        assert_eq!(
            apply_text_codec("-0b1010", TextCodecOp::BinToHex).as_deref(),
            Some("-0xa")
        );
        assert_eq!(apply_text_codec("0b12", TextCodecOp::BinToHex), None);
        assert_eq!(
            apply_text_codec("a\0b\x07c\x1bd\te\n", TextCodecOp::StripControlChars).as_deref(),
            Some("abcd\te\n")
        );
        assert_eq!(
            apply_text_codec("a1-b2! c", TextCodecOp::KeepLettersOnly).as_deref(),
            Some("abc")
        );
        assert_eq!(
            apply_text_codec("a1-b2! c", TextCodecOp::KeepAlphanumeric).as_deref(),
            Some("a1b2c")
        );
        assert_eq!(
            apply_text_codec("pear Apple banana\n2 1", TextCodecOp::SortWordsPerLine).as_deref(),
            Some("Apple banana pear\n1 2")
        );

        let mut mc = MultiCursorState {
            selections: (0..4)
                .map(|i| CursorSelection {
                    anchor: CharOffset(i * 2),
                    head: CharOffset(i * 2 + 1),
                    preferred_col: None,
                })
                .collect(),
            primary: 3,
        };
        assert_eq!(mc.keep_alternating_cursors(false), 2);
        assert_eq!(mc.selections.len(), 2);
        assert_eq!(mc.selections[0].ordered(), (CharOffset(0), CharOffset(1)));
        assert_eq!(mc.selections[1].ordered(), (CharOffset(4), CharOffset(5)));
        assert_eq!(mc.primary, 1);
        assert_eq!(mc.keep_alternating_cursors(true), 1);
        assert_eq!(mc.selections.len(), 1);
        assert_eq!(mc.selections[0].ordered(), (CharOffset(4), CharOffset(5)));
        assert_eq!(mc.keep_alternating_cursors(false), 0);

        for (delim, src, expected) in [
            ('|', "a | 1\nlong | 2\n", "a    | 1\nlong | 2\n"),
            (',', "a, 1\nlong, 2\n", "a   , 1\nlong, 2\n"),
        ] {
            let mut ab = RopeBuffer::from_str(src);
            let ac = MultiCursorState::new(CursorSelection {
                anchor: CharOffset(0),
                head: ab.len_chars(),
                preferred_col: None,
            });
            let (ae, _) = ac.build_align_on_delimiter_edits(&ab, delim)?;
            ab.apply_batch(ab.rev(), &ae)?;
            assert_eq!(ab.slice_utf8(ByteOffset(0)..ab.len_bytes())?, expected);
        }
        Ok(())
    }

    #[test]
    fn wave6g_ext_desc_colon_double_space_radix_words_split_and_suffixes() -> Result<(), BufferError>
    {
        let cases = [
            (
                LinePermuteOp::SortByExtensionDesc,
                "a.md\nMakefile\nb.rs\nc.js\n",
                "b.rs\na.md\nc.js\nMakefile\n",
            ),
            (
                LinePermuteOp::SplitOnColon,
                "alpha: beta : gamma\n",
                "alpha\nbeta\ngamma\n",
            ),
            (
                LinePermuteOp::JoinLinesColon,
                "alpha\nbeta\ngamma\n",
                "alpha: beta: gamma\n",
            ),
            (
                LinePermuteOp::DoubleSpaceLines,
                "a\nb\nc\n",
                "a\n\nb\n\nc\n",
            ),
        ];
        for (op, src, expected) in cases {
            let mut b = RopeBuffer::from_str(src);
            let edits = permute_lines_edits(&b, ByteOffset(0)..b.len_bytes(), op)?;
            b.apply_batch(b.rev(), &edits)?;
            assert_eq!(b.slice_utf8(ByteOffset(0)..b.len_bytes())?, expected);
        }

        assert_eq!(
            apply_text_codec("0o12", TextCodecOp::OctToHex).as_deref(),
            Some("0xa")
        );
        assert_eq!(
            apply_text_codec("-0o17", TextCodecOp::OctToHex).as_deref(),
            Some("-0xf")
        );
        assert_eq!(apply_text_codec("0o89", TextCodecOp::OctToHex), None);
        assert_eq!(
            apply_text_codec("0x0f", TextCodecOp::HexToOct).as_deref(),
            Some("0o17")
        );
        assert_eq!(
            apply_text_codec("-0x10", TextCodecOp::HexToOct).as_deref(),
            Some("-0o20")
        );
        assert_eq!(apply_text_codec("0xzz", TextCodecOp::HexToOct), None);
        assert_eq!(
            apply_text_codec("0o12", TextCodecOp::OctToBin).as_deref(),
            Some("0b1010")
        );
        assert_eq!(
            apply_text_codec("-0o5", TextCodecOp::OctToBin).as_deref(),
            Some("-0b101")
        );
        assert_eq!(apply_text_codec("0o9", TextCodecOp::OctToBin), None);
        assert_eq!(
            apply_text_codec("0b1010", TextCodecOp::BinToOct).as_deref(),
            Some("0o12")
        );
        assert_eq!(
            apply_text_codec("-0b1111", TextCodecOp::BinToOct).as_deref(),
            Some("-0o17")
        );
        assert_eq!(apply_text_codec("0b12", TextCodecOp::BinToOct), None);
        assert_eq!(
            apply_text_codec("a b a c b\nx y x", TextCodecOp::UniqueWordsPerLine).as_deref(),
            Some("a b c\nx y")
        );
        assert_eq!(
            apply_text_codec("pear Apple banana\n1 2", TextCodecOp::SortWordsPerLineDesc)
                .as_deref(),
            Some("pear banana Apple\n2 1")
        );

        let wb = RopeBuffer::from_str("foo, bar_baz  qux\n");
        let mut wc = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: wb.len_chars(),
            preferred_col: None,
        });
        assert!(wc.split_selections_into_words(&wb)?);
        let words: Vec<String> = wc
            .selections
            .iter()
            .map(|s| {
                let (sc, ec) = s.ordered();
                Ok::<_, BufferError>(wb.slice_utf8(wb.char_to_byte(sc)?..wb.char_to_byte(ec)?)?)
            })
            .collect::<Result<_, _>>()?;
        assert_eq!(words, vec!["foo", "bar_baz", "qux"]);

        let cb = RopeBuffer::from_str("abc");
        let mut cc = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(3),
            preferred_col: None,
        });
        assert!(cc.split_selections_into_chars(&cb)?);
        assert_eq!(cc.selections.len(), 3);
        assert_eq!(cc.selections[0].ordered(), (CharOffset(0), CharOffset(1)));
        assert_eq!(cc.selections[2].ordered(), (CharOffset(2), CharOffset(3)));

        let mut sb = RopeBuffer::from_str("one\ntwo\n");
        let sc = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: sb.len_chars(),
            preferred_col: None,
        });
        let (se1, sc1) = sc.build_toggle_line_suffix_edits(&sb, ':')?;
        sb.apply_batch(sb.rev(), &se1)?;
        assert_eq!(
            sb.slice_utf8(ByteOffset(0)..sb.len_bytes())?,
            "one:\ntwo:\n"
        );
        let (se2, sc2) = sc1.build_toggle_line_suffix_edits(&sb, ':')?;
        sb.apply_batch(sb.rev(), &se2)?;
        assert_eq!(sb.slice_utf8(ByteOffset(0)..sb.len_bytes())?, "one\ntwo\n");
        let (se3, sc3) = sc2.build_toggle_line_suffix_edits(&sb, '.')?;
        sb.apply_batch(sb.rev(), &se3)?;
        assert_eq!(
            sb.slice_utf8(ByteOffset(0)..sb.len_bytes())?,
            "one.\ntwo.\n"
        );
        let (se4, _) = sc3.build_toggle_line_suffix_edits(&sb, '.')?;
        sb.apply_batch(sb.rev(), &se4)?;
        assert_eq!(sb.slice_utf8(ByteOffset(0)..sb.len_bytes())?, "one\ntwo\n");
        Ok(())
    }
}
