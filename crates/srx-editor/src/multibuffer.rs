//! Editable multibuffer combining multi-file excerpts and project replace (`FF-145`, `FF-156`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, and `wasm32`-clean.

use crate::buffer::{BufferError, RopeBuffer, TextBuffer, TextEdit};
use crate::search::WorkspaceSearchMatch;
use srx_proto::ByteOffset;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// Maximum backing buffers tracked inside one [`MultiBuffer`].
pub const MAX_MULTIBUFFER_BUFFERS: usize = 1_024;
/// Maximum excerpts tracked inside one [`MultiBuffer`].
pub const MAX_MULTIBUFFER_EXCERPTS: usize = 4_096;
/// Maximum replace-all edits applied to one backing buffer per invocation.
pub const MAX_REPLACE_EDITS_PER_BUFFER: usize = 65_536;

fn is_safe_display_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1_024
        && path.trim() == path
        && !path.split(['/', '\\']).any(|seg| seg == "..")
        && !path.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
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
        })
}

/// Identifier for one backing [`RopeBuffer`] inside a [`MultiBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BufferId(pub u64);

/// Identifier for one excerpt slice inside a [`MultiBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExcerptId(pub u64);

/// One contiguous range of `0`-based lines from a backing buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excerpt {
    pub id: ExcerptId,
    pub buffer_id: BufferId,
    pub path: String,
    pub line_range: Range<u64>,
    pub context_lines: u32,
}

impl Excerpt {
    /// Returns the number of lines displayed by this excerpt.
    pub const fn line_count(&self) -> u64 {
        self.line_range.end.saturating_sub(self.line_range.start)
    }
}

/// Options controlling project-wide replace-all across a [`MultiBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplaceOptions {
    pub case_sensitive: bool,
    pub whole_word: bool,
    pub preserve_case: bool,
}

impl Default for ReplaceOptions {
    fn default() -> Self {
        Self {
            case_sensitive: true,
            whole_word: false,
            preserve_case: false,
        }
    }
}

/// Summary returned by [`MultiBuffer::replace_all_in_multibuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplaceReport {
    pub replacements: usize,
    pub buffers_modified: usize,
}

/// Stale-line badge state reported for one [`MultiBuffer`] file (`FF-175`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleExcerptStatus {
    Clean,
    StaleDiskChange,
}

/// One proposed edit previewed before committing Replace in Files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacePreviewItem {
    pub buffer_id: BufferId,
    pub path: String,
    pub edit: TextEdit,
    pub before: String,
}

/// Preview bundle produced by [`MultiBuffer::preview_replace_all`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplacePreview {
    pub items: Vec<ReplacePreviewItem>,
    pub buffers_affected: usize,
}

/// Editable multi-file view mapping virtual lines back to backing [`RopeBuffer`]s.
#[derive(Debug, Clone, Default)]
pub struct MultiBuffer {
    buffers: BTreeMap<BufferId, RopeBuffer>,
    path_to_id: BTreeMap<String, BufferId>,
    excerpts: Vec<Excerpt>,
    dirty: BTreeSet<BufferId>,
    folded_buffers: BTreeSet<BufferId>,
    fingerprints: BTreeMap<BufferId, [u8; 32]>,
    next_buffer_id: u64,
    next_excerpt_id: u64,
}

impl MultiBuffer {
    /// Creates an empty multibuffer.
    pub fn new() -> Self {
        Self {
            buffers: BTreeMap::new(),
            path_to_id: BTreeMap::new(),
            excerpts: Vec::new(),
            dirty: BTreeSet::new(),
            folded_buffers: BTreeSet::new(),
            fingerprints: BTreeMap::new(),
            next_buffer_id: 1,
            next_excerpt_id: 1,
        }
    }

    /// Toggles per-file fold state for `buffer_id`. Returns `true` when folded.
    pub fn toggle_buffer_fold(&mut self, buffer_id: BufferId) -> bool {
        if !self.folded_buffers.remove(&buffer_id) {
            self.folded_buffers.insert(buffer_id);
            true
        } else {
            false
        }
    }

    /// Returns `true` when `buffer_id` is folded in the `Find in Files` view.
    pub fn is_buffer_folded(&self, buffer_id: BufferId) -> bool {
        self.folded_buffers.contains(&buffer_id)
    }

    /// Records the last-indexed `blake3` digest for `buffer_id`.
    pub fn set_buffer_fingerprint(&mut self, buffer_id: BufferId, digest: [u8; 32]) {
        self.fingerprints.insert(buffer_id, digest);
    }

    /// Compares current backing buffer digests against stored fingerprints and flags stale files.
    pub fn stale_excerpts(&self) -> Vec<(BufferId, StaleExcerptStatus)> {
        let mut out = Vec::with_capacity(self.buffers.len());
        for (&buf_id, buf) in &self.buffers {
            let status = match self.fingerprints.get(&buf_id) {
                Some(expected) if &crate::session::compute_streamed_blake3(buf) != expected => {
                    StaleExcerptStatus::StaleDiskChange
                }
                _ => StaleExcerptStatus::Clean,
            };
            out.push((buf_id, status));
        }
        out
    }

    /// Builds a read-only preview of Replace in Files edits without mutating any backing buffer.
    pub fn preview_replace_all(
        &self,
        needle: &str,
        replacement: &str,
        options: ReplaceOptions,
    ) -> ReplacePreview {
        if needle.is_empty() {
            return ReplacePreview::default();
        }
        let mut items = Vec::new();
        let mut affected = BTreeSet::new();
        for (path, &buf_id) in &self.path_to_id {
            let Some(buf) = self.buffers.get(&buf_id) else {
                continue;
            };
            let Ok(text) = buf.slice_utf8(ByteOffset(0)..buf.len_bytes()) else {
                continue;
            };
            for edit in find_replace_edits(&text, needle, replacement, options) {
                let s = edit.range.start.0 as usize;
                let e = edit.range.end.0 as usize;
                let before = text.get(s..e).unwrap_or("").to_owned();
                items.push(ReplacePreviewItem {
                    buffer_id: buf_id,
                    path: path.clone(),
                    edit,
                    before,
                });
                affected.insert(buf_id);
            }
        }
        ReplacePreview {
            items,
            buffers_affected: affected.len(),
        }
    }

    /// Commits a previously inspected [`ReplacePreview`] atomically per buffer.
    pub fn apply_replace_preview(
        &mut self,
        preview: &ReplacePreview,
    ) -> Result<ReplaceReport, BufferError> {
        let mut by_buf: BTreeMap<BufferId, Vec<&ReplacePreviewItem>> = BTreeMap::new();
        for item in &preview.items {
            by_buf.entry(item.buffer_id).or_default().push(item);
        }
        for (&buf_id, items) in &by_buf {
            if items.len() > MAX_REPLACE_EDITS_PER_BUFFER {
                return Err(BufferError::CorruptCheckpoint);
            }
            let Some(buf) = self.buffers.get(&buf_id) else {
                continue;
            };
            for item in items {
                let current = buf.slice_utf8(item.edit.range.clone())?;
                if current != item.before {
                    return Err(BufferError::CorruptCheckpoint);
                }
            }
        }
        let mut replacements = 0usize;
        let mut buffers_modified = 0usize;
        for (buf_id, items) in by_buf {
            let Some(buf) = self.buffers.get_mut(&buf_id) else {
                continue;
            };
            let edits: Vec<TextEdit> = items.into_iter().map(|i| i.edit.clone()).collect();
            let rev = buf.rev();
            replacements = replacements.saturating_add(edits.len());
            buf.apply_batch(rev, &edits)?;
            self.dirty.insert(buf_id);
            buffers_modified = buffers_modified.saturating_add(1);
        }
        Ok(ReplaceReport {
            replacements,
            buffers_modified,
        })
    }

    /// Inserts or replaces the backing buffer for `path` and returns its [`BufferId`].
    pub fn insert_buffer(&mut self, path: impl Into<String>, buf: RopeBuffer) -> BufferId {
        let p = path.into();
        if let Some(&id) = self.path_to_id.get(&p) {
            self.buffers.insert(id, buf);
            return id;
        }
        let id = BufferId(self.next_buffer_id);
        self.next_buffer_id = self.next_buffer_id.saturating_add(1);
        self.path_to_id.insert(p, id);
        self.buffers.insert(id, buf);
        id
    }

    /// Looks up a backing buffer by ID.
    pub fn buffer(&self, id: BufferId) -> Option<&RopeBuffer> {
        self.buffers.get(&id)
    }

    /// Looks up a backing buffer mutably by ID.
    pub fn buffer_mut(&mut self, id: BufferId) -> Option<&mut RopeBuffer> {
        self.buffers.get_mut(&id)
    }

    /// Looks up the [`BufferId`] associated with `path`.
    pub fn buffer_id_for_path(&self, path: &str) -> Option<BufferId> {
        self.path_to_id.get(path).copied()
    }

    /// Appends an excerpt referencing `buffer_id` lines `line_range` (`0`-based half-open).
    pub fn add_excerpt(
        &mut self,
        buffer_id: BufferId,
        path: impl Into<String>,
        line_range: Range<u64>,
        context_lines: u32,
    ) -> Option<ExcerptId> {
        if self.excerpts.len() >= MAX_MULTIBUFFER_EXCERPTS {
            return None;
        }
        let path_str = path.into();
        if !is_safe_display_path(&path_str) {
            return None;
        }
        let buf = self.buffers.get(&buffer_id)?;
        let total = buf.len_lines();
        let start = line_range.start.min(total);
        let end = line_range.end.min(total).max(start);
        let id = ExcerptId(self.next_excerpt_id);
        self.next_excerpt_id = self.next_excerpt_id.saturating_add(1);
        self.excerpts.push(Excerpt {
            id,
            buffer_id,
            path: path_str,
            line_range: start..end,
            context_lines,
        });
        Some(id)
    }

    /// Returns all excerpts in virtual display order.
    pub fn excerpts(&self) -> &[Excerpt] {
        &self.excerpts
    }

    /// Returns total virtual lines across all excerpts.
    pub fn total_virtual_lines(&self) -> u64 {
        self.excerpts
            .iter()
            .fold(0u64, |acc, ex| acc.saturating_add(ex.line_count()))
    }

    /// Maps a `0`-based virtual line to `(ExcerptId, BufferId, buffer_line)`.
    pub fn multi_line_to_excerpt(&self, virtual_line: u64) -> Option<(ExcerptId, BufferId, u64)> {
        let mut cursor = 0u64;
        for ex in &self.excerpts {
            let count = ex.line_count();
            if virtual_line < cursor.saturating_add(count) {
                let offset = virtual_line.saturating_sub(cursor);
                return Some((
                    ex.id,
                    ex.buffer_id,
                    ex.line_range.start.saturating_add(offset),
                ));
            }
            cursor = cursor.saturating_add(count);
        }
        None
    }

    /// Returns the UTF-8 contents of `virtual_line` from its backing buffer.
    pub fn virtual_line_text(&self, virtual_line: u64) -> Option<String> {
        let (_, buf_id, buf_line) = self.multi_line_to_excerpt(virtual_line)?;
        self.buffers.get(&buf_id)?.line_utf8(buf_line)
    }

    /// Applies an edit to the backing buffer line referenced by `virtual_line`.
    ///
    /// Adjusts line ranges for any later excerpts inside the same backing buffer when
    /// the edit adds or removes newline characters.
    pub fn edit_at_multi_line(
        &mut self,
        virtual_line: u64,
        col_byte_start: u64,
        col_byte_end: u64,
        replacement: &str,
    ) -> Result<bool, BufferError> {
        let Some((ex_id, buf_id, buf_line)) = self.multi_line_to_excerpt(virtual_line) else {
            return Ok(false);
        };
        let (lines_before, lines_after) = {
            let Some(buf) = self.buffers.get_mut(&buf_id) else {
                return Ok(false);
            };
            let Some(line_range) = buf.line_byte_range(buf_line) else {
                return Ok(false);
            };
            let edit_start = line_range
                .start
                .0
                .saturating_add(col_byte_start)
                .min(line_range.end.0);
            let edit_end = line_range
                .start
                .0
                .saturating_add(col_byte_end)
                .clamp(edit_start, line_range.end.0);
            let before = buf.len_lines();
            let rev = buf.rev();
            buf.apply_batch(
                rev,
                &[TextEdit {
                    range: ByteOffset(edit_start)..ByteOffset(edit_end),
                    replacement: replacement.to_owned(),
                }],
            )?;
            (before, buf.len_lines())
        };

        let delta = lines_after as i128 - lines_before as i128;
        if delta != 0 {
            for ex in &mut self.excerpts {
                if ex.buffer_id != buf_id {
                    continue;
                }
                if ex.id == ex_id
                    || (ex.line_range.start <= buf_line && buf_line < ex.line_range.end)
                {
                    ex.line_range.start = ex.line_range.start.min(lines_after);
                    let min_end = if ex.id == ex_id && lines_after > ex.line_range.start {
                        ex.line_range.start.saturating_add(1)
                    } else {
                        ex.line_range.start
                    };
                    let new_end = (ex.line_range.end as i128 + delta).max(min_end as i128) as u64;
                    ex.line_range.end = new_end.min(lines_after).max(ex.line_range.start);
                } else if ex.line_range.start > buf_line {
                    let new_start = (ex.line_range.start as i128 + delta).max(0) as u64;
                    ex.line_range.start = new_start.min(lines_after);
                    let new_end =
                        (ex.line_range.end as i128 + delta).max(ex.line_range.start as i128) as u64;
                    ex.line_range.end = new_end.min(lines_after).max(ex.line_range.start);
                }
            }
        }
        self.dirty.insert(buf_id);
        Ok(true)
    }

    /// Returns the IDs of all backing buffers modified through this multibuffer.
    pub fn dirty_buffers(&self) -> Vec<(BufferId, String)> {
        self.path_to_id
            .iter()
            .filter(|(_, id)| self.dirty.contains(id))
            .map(|(path, id)| (*id, path.clone()))
            .collect()
    }

    /// Clears the dirty flag for `buf_id`.
    pub fn clear_dirty(&mut self, buf_id: BufferId) {
        self.dirty.remove(&buf_id);
    }

    /// Builds a [`MultiBuffer`] from workspace search matches and file contents.
    pub fn build_from_search_matches(
        matches: &[WorkspaceSearchMatch],
        files: &BTreeMap<String, String>,
        context_lines: u32,
    ) -> Self {
        let mut mb = Self::new();
        for m in matches {
            if !is_safe_display_path(&m.rel_path) {
                continue;
            }
            let Some(content) = files.get(&m.rel_path) else {
                continue;
            };
            let buf_id = match mb.buffer_id_for_path(&m.rel_path) {
                Some(id) => id,
                None => {
                    if mb.buffers.len() >= MAX_MULTIBUFFER_BUFFERS {
                        continue;
                    }
                    mb.insert_buffer(&m.rel_path, RopeBuffer::from_str(content))
                }
            };
            let total = mb.buffer(buf_id).map(|b| b.len_lines()).unwrap_or(0);
            let center = m.line.saturating_sub(1);
            let start = center.saturating_sub(u64::from(context_lines));
            let end = center
                .saturating_add(u64::from(context_lines))
                .saturating_add(1)
                .min(total);
            // Merge overlapping or adjacent excerpts in the same buffer.
            if let Some(last) = mb.excerpts.iter_mut().rev().find(|e| e.buffer_id == buf_id)
                && start <= last.line_range.end
                && end >= last.line_range.start
            {
                last.line_range.start = last.line_range.start.min(start);
                last.line_range.end = last.line_range.end.max(end);
                continue;
            }
            mb.add_excerpt(buf_id, &m.rel_path, start..end, context_lines);
        }
        mb
    }

    /// Replaces every match of `needle` with `replacement` across all excerpted buffers.
    pub fn replace_all_in_multibuffer(
        &mut self,
        needle: &str,
        replacement: &str,
        options: ReplaceOptions,
    ) -> Result<ReplaceReport, BufferError> {
        if needle.is_empty() {
            return Ok(ReplaceReport::default());
        }
        let target_ids: BTreeSet<BufferId> = self.excerpts.iter().map(|e| e.buffer_id).collect();
        let mut report = ReplaceReport::default();

        for buf_id in target_ids {
            let Some(buf) = self.buffers.get_mut(&buf_id) else {
                continue;
            };
            let text = buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?;
            let edits = find_replace_edits(&text, needle, replacement, options);
            if edits.is_empty() {
                continue;
            }
            report.replacements = report.replacements.saturating_add(edits.len());
            report.buffers_modified = report.buffers_modified.saturating_add(1);
            let rev = buf.rev();
            buf.apply_batch(rev, &edits)?;
            let total_lines = buf.len_lines();
            for ex in &mut self.excerpts {
                if ex.buffer_id == buf_id {
                    ex.line_range.start = ex.line_range.start.min(total_lines);
                    ex.line_range.end = ex.line_range.end.min(total_lines).max(ex.line_range.start);
                }
            }
            self.dirty.insert(buf_id);
        }

        Ok(report)
    }
}

fn find_replace_edits(
    text: &str,
    needle: &str,
    replacement: &str,
    options: ReplaceOptions,
) -> Vec<TextEdit> {
    let mut edits = Vec::new();
    let haystack = if options.case_sensitive {
        text.to_owned()
    } else {
        text.to_ascii_lowercase()
    };
    let pat = if options.case_sensitive {
        needle.to_owned()
    } else {
        needle.to_ascii_lowercase()
    };

    let mut pos = 0usize;
    while pos <= haystack.len() && edits.len() < MAX_REPLACE_EDITS_PER_BUFFER {
        let Some(rel) = haystack[pos..].find(&pat) else {
            break;
        };
        let start = pos + rel;
        let end = start + pat.len();
        if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
            pos = start.saturating_add(1);
            continue;
        }
        if options.whole_word && !is_word_boundary(text, start, end) {
            pos = end.max(start.saturating_add(1));
            continue;
        }
        let matched = &text[start..end];
        let repl = if options.preserve_case {
            apply_preserve_case(matched, replacement)
        } else {
            replacement.to_owned()
        };
        edits.push(TextEdit {
            range: ByteOffset(start as u64)..ByteOffset(end as u64),
            replacement: repl,
        });
        pos = end.max(start.saturating_add(1));
    }
    edits
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn is_word_boundary(text: &str, start: usize, end: usize) -> bool {
    let before_ok = text[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !is_word_char(c));
    let after_ok = text[end..].chars().next().is_none_or(|c| !is_word_char(c));
    before_ok && after_ok
}

/// Applies the capitalization style of `matched` (`UPPER`, `Title`, or `lower`) to `replacement`.
pub fn apply_preserve_case(matched: &str, replacement: &str) -> String {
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
    if letters[0].is_uppercase() {
        let mut chars = replacement.chars();
        if let Some(first) = chars.next() {
            let mut out = first.to_uppercase().to_string();
            out.push_str(&chars.as_str().to_lowercase());
            return out;
        }
    }
    replacement.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_display_path_rejects_traversal_untrimmed_and_tag_chars() {
        assert!(is_safe_display_path("src/lib.rs"));
        assert!(!is_safe_display_path("../secret.rs"));
        assert!(!is_safe_display_path("src\\..\\secret.rs"));
        assert!(!is_safe_display_path(" src/lib.rs"));
        assert!(!is_safe_display_path("src/lib.rs "));
        assert!(!is_safe_display_path("src/\u{E0001}lib.rs"));
    }

    #[test]
    fn build_from_search_matches_skips_unsafe_paths_and_caps_buffers() {
        let mut files = BTreeMap::new();
        let mut matches = Vec::new();
        files.insert("../escape.rs".to_owned(), "hit\n".to_owned());
        matches.push(WorkspaceSearchMatch {
            rel_path: "../escape.rs".to_owned(),
            line: 1,
            range: ByteOffset(0)..ByteOffset(3),
            preview: "hit".to_owned(),
        });
        for i in 0..(MAX_MULTIBUFFER_BUFFERS + 5) {
            let path = format!("src/f{i}.rs");
            files.insert(path.clone(), "hit\n".to_owned());
            matches.push(WorkspaceSearchMatch {
                rel_path: path,
                line: 1,
                range: ByteOffset(0)..ByteOffset(3),
                preview: "hit".to_owned(),
            });
        }
        let mb = MultiBuffer::build_from_search_matches(&matches, &files, 0);
        assert!(mb.buffer_id_for_path("../escape.rs").is_none());
        assert_eq!(mb.buffers.len(), MAX_MULTIBUFFER_BUFFERS);
    }

    #[test]
    fn apply_replace_preview_rejects_stale_buffer_atomically() -> Result<(), BufferError> {
        let mut mb = MultiBuffer::new();
        let a = mb.insert_buffer("a.rs", RopeBuffer::from_str("foo = 1;"));
        let b = mb.insert_buffer("b.rs", RopeBuffer::from_str("foo = 2;"));
        let preview = mb.preview_replace_all("foo", "bar", ReplaceOptions::default());
        assert_eq!(preview.items.len(), 2);

        if let Some(buf_b) = mb.buffer_mut(b) {
            let rev = buf_b.rev();
            buf_b.apply_batch(
                rev,
                &[TextEdit {
                    range: ByteOffset(0)..ByteOffset(3),
                    replacement: "baz".to_owned(),
                }],
            )?;
        }

        let err = mb.apply_replace_preview(&preview);
        assert!(matches!(err, Err(BufferError::CorruptCheckpoint)));
        let text_a = mb
            .buffer(a)
            .ok_or(BufferError::CorruptCheckpoint)?
            .slice_utf8(ByteOffset(0)..ByteOffset(8))?;
        assert_eq!(text_a, "foo = 1;");
        Ok(())
    }
}
