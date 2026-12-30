//! Converged headless `EditorSession` unifying buffer, cursors, undo, bookmarks, modal engine,
//! height index, and optional `tree-sitter` `TokenStore` (`FF-175`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, and `wasm32`-clean.

use crate::buffer::{BufferError, MultiCursorState, RopeBuffer, TextBuffer, TextEdit};
use crate::editing::{
    BRACKET_PALETTE_DEPTH, BracketSpan, SuspiciousCharSpan, compute_bracket_colorization,
    scan_suspicious_chars,
};
use crate::height::FenwickHeightIndex;
use crate::macros::{BookmarkSet, SoftUndoStack};
use crate::modal::DefaultModalEngine;
use crate::undo_tree::{MAX_UNDO_BYTES, UndoTree};
use srx_proto::{BufferRev, ByteOffset};
use std::ops::Range;

/// File size above which `TokenStore`, modal full-text clones, Quick Diff, and full fold
/// outlines fall back to viewport-only mode (`4 MiB`).
pub const LARGE_FILE_FALLBACK_BYTES: u64 = 4 * 1024 * 1024;

/// Line count above which heavy whole-buffer analyses fall back to viewport-only mode.
pub const LARGE_FILE_FALLBACK_LINES: u64 = 50_000;

/// Maximum edits allowed in a single [`EditorSession::apply_edits`] batch.
pub const MAX_SESSION_BATCH_EDITS: usize = 65_536;

/// Unified headless editor session for Desktop, TUI, and Web.
#[derive(Debug, Clone)]
pub struct EditorSession {
    pub buffer: RopeBuffer,
    pub cursors: MultiCursorState,
    pub undo: UndoTree,
    pub soft_undo: SoftUndoStack,
    pub bookmarks: BookmarkSet,
    pub modal: DefaultModalEngine,
    pub heights: FenwickHeightIndex,
    pub expected_blake3: [u8; 32],
    pub max_editable_bytes: u64,
    pub max_cursors: usize,
    pub large_file_readonly: bool,
    pub outliner_raw_source: bool,
    pub outliner_vault_marked: bool,
    pub outliner_tree: Option<crate::outliner::BlockTree>,
    pub marks: Vec<srx_proto::CharOffset>,
    #[cfg(feature = "native-ts")]
    pub tokens: Option<crate::tokens::TokenStore>,
}

impl EditorSession {
    /// Creates a new converged session with streamed initial `blake3` fingerprint.
    pub fn new(
        buffer: RopeBuffer,
        max_editable_bytes: u64,
        max_undo_bytes: usize,
        max_cursors: usize,
        default_line_px: u32,
    ) -> Self {
        let len = buffer.len_bytes().0;
        let lines = buffer.len_lines().max(1) as usize;
        let large_file_readonly = len > max_editable_bytes;
        let expected_blake3 = compute_streamed_blake3(&buffer);
        let cursors = MultiCursorState::new(crate::buffer::CursorSelection::caret(
            srx_proto::CharOffset(0),
        ));
        Self {
            buffer,
            cursors,
            undo: UndoTree::with_max_bytes(max_undo_bytes.min(MAX_UNDO_BYTES)),
            soft_undo: SoftUndoStack::new(),
            bookmarks: BookmarkSet::new(),
            modal: DefaultModalEngine::default(),
            heights: FenwickHeightIndex::new(lines, default_line_px),
            expected_blake3,
            max_editable_bytes,
            max_cursors: max_cursors.max(1),
            large_file_readonly,
            outliner_raw_source: false,
            outliner_vault_marked: false,
            outliner_tree: None,
            marks: Vec::new(),
            #[cfg(feature = "native-ts")]
            tokens: None,
        }
    }

    /// Returns `true` when heavy whole-file features must stay in viewport-only fallback mode.
    pub fn is_large_file_fallback(&self) -> bool {
        self.large_file_readonly
            || self.buffer.len_bytes().0 > LARGE_FILE_FALLBACK_BYTES
            || self.buffer.len_lines() > LARGE_FILE_FALLBACK_LINES
    }

    /// Re-parses the session's dual-grammar outliner `BlockTree` using `outliner_vault_marked`.
    pub fn refresh_outliner_tree(&mut self, rel_path: &str, text: &str) {
        self.outliner_tree = Some(crate::outliner::parse_outliner(
            rel_path,
            self.outliner_vault_marked,
            text,
        ));
    }

    /// Applies an edit batch atomically, records undo, updates bookmarks, and returns new rev.
    pub fn apply_edits(
        &mut self,
        label: impl Into<String>,
        edits: Vec<TextEdit>,
        cursors_after: MultiCursorState,
        timestamp_ms: u64,
        coalesceable: bool,
    ) -> Result<BufferRev, BufferError> {
        if self.large_file_readonly || self.buffer.is_read_only() {
            return Err(BufferError::ReadOnlyBuffer);
        }
        if edits.len() > MAX_SESSION_BATCH_EDITS {
            return Err(BufferError::OutOfBounds {
                requested: edits.len() as u64,
                len: MAX_SESSION_BATCH_EDITS as u64,
            });
        }
        let buf_len = self.buffer.len_bytes().0;
        let mut delta: i128 = 0;
        for edit in &edits {
            if edit.range.start.0 > edit.range.end.0 || edit.range.end.0 > buf_len {
                return Err(BufferError::OutOfBounds {
                    requested: edit.range.start.0.max(edit.range.end.0),
                    len: buf_len,
                });
            }
            if !self.buffer.is_byte_char_boundary(edit.range.start) {
                return Err(BufferError::InvalidBoundary(edit.range.start));
            }
            if !self.buffer.is_byte_char_boundary(edit.range.end) {
                return Err(BufferError::InvalidBoundary(edit.range.end));
            }
            delta = delta
                .saturating_add(edit.replacement.len() as i128)
                .saturating_sub((edit.range.end.0 - edit.range.start.0) as i128);
        }
        let projected =
            u64::try_from(i128::from(buf_len).saturating_add(delta).max(0)).unwrap_or(u64::MAX);
        if projected > self.max_editable_bytes {
            return Err(BufferError::OutOfBounds {
                requested: projected,
                len: self.max_editable_bytes,
            });
        }
        let before = self.cursors.clone();
        self.undo.apply_and_record(
            &mut self.buffer,
            label,
            edits.clone(),
            before.clone(),
            cursors_after.clone(),
            timestamp_ms,
            coalesceable,
        )?;
        self.soft_undo.push(before);
        self.cursors = cursors_after;
        self.sync_after_edits(&edits);
        Ok(self.buffer.rev())
    }

    /// Undoes the active transaction, restores saved cursors, and shifts bookmarks back.
    pub fn undo(&mut self) -> Result<bool, BufferError> {
        let inverse = self
            .undo
            .current_id()
            .and_then(|id| self.undo.get(id))
            .map(|tx| tx.inverse.clone())
            .unwrap_or_default();
        let Some(restored) = self.undo.undo(&mut self.buffer)? else {
            return Ok(false);
        };
        self.cursors = restored;
        self.sync_after_edits(&inverse);
        Ok(true)
    }

    /// Redoes the active branch transaction, restores saved cursors, and shifts bookmarks.
    pub fn redo(&mut self) -> Result<bool, BufferError> {
        let Some(restored) = self.undo.redo(&mut self.buffer)? else {
            return Ok(false);
        };
        let forward = self
            .undo
            .current_id()
            .and_then(|id| self.undo.get(id))
            .map(|tx| tx.forward.clone())
            .unwrap_or_default();
        self.cursors = restored;
        self.sync_after_edits(&forward);
        Ok(true)
    }

    /// Clamps `marks`, shifts bookmarks, and resizes heights after `edits` reach the buffer.
    ///
    /// `edits` use the byte coordinates of the buffer before the batch, as `apply_batch` does.
    fn sync_after_edits(&mut self, edits: &[TextEdit]) {
        let max_char = self.buffer.len_chars();
        for mark in &mut self.marks {
            if *mark > max_char {
                *mark = max_char;
            }
        }
        self.bookmarks.adjust_for_edits(edits);
        self.heights.resize(self.buffer.len_lines().max(1) as usize);
    }

    /// Steps back one cursor selection snapshot without changing `BufferRev`.
    pub fn soft_undo(&mut self) -> bool {
        let Some(prev) = self.soft_undo.undo(&self.cursors) else {
            return false;
        };
        self.cursors = prev;
        true
    }

    /// Steps forward one cursor selection snapshot without changing `BufferRev`.
    pub fn soft_redo(&mut self) -> bool {
        let Some(next) = self.soft_undo.redo(&self.cursors) else {
            return false;
        };
        self.cursors = next;
        true
    }

    /// Scans only `viewport_range` for BiDi overrides and control characters.
    pub fn viewport_suspicious_chars(
        &self,
        viewport_range: Range<ByteOffset>,
        max_spans: usize,
    ) -> Vec<SuspiciousCharSpan> {
        let total = self.buffer.len_bytes().0;
        let start = self
            .buffer
            .floor_char_boundary(viewport_range.start.0.min(total));
        let end = self
            .buffer
            .ceil_char_boundary(viewport_range.end.0.min(total))
            .max(start);
        let Ok(slice) = self.buffer.slice_utf8(ByteOffset(start)..ByteOffset(end)) else {
            return Vec::new();
        };
        let mut spans = scan_suspicious_chars(&slice, max_spans);
        for span in &mut spans {
            span.offset = ByteOffset(span.offset.0.saturating_add(start));
        }
        spans
    }

    /// Colorizes brackets strictly inside `viewport_range` (never whole large files).
    pub fn viewport_brackets(&self, viewport_range: Range<ByteOffset>) -> Vec<BracketSpan> {
        let total = self.buffer.len_bytes().0;
        let start = self
            .buffer
            .floor_char_boundary(viewport_range.start.0.min(total));
        let end = self
            .buffer
            .ceil_char_boundary(viewport_range.end.0.min(total))
            .max(start);
        let Ok(slice) = self.buffer.slice_utf8(ByteOffset(start)..ByteOffset(end)) else {
            return Vec::new();
        };
        let _ = BRACKET_PALETTE_DEPTH;
        let mut spans = compute_bracket_colorization(&slice);
        for span in &mut spans {
            span.offset = ByteOffset(span.offset.0.saturating_add(start));
        }
        spans
    }

    /// Computes the current buffer digest in `64 KiB` chunks without a full-file copy.
    pub fn compute_blake3(&self) -> [u8; 32] {
        compute_streamed_blake3(&self.buffer)
    }

    /// Updates `expected_blake3` after a verified save.
    pub fn mark_saved(&mut self) {
        self.expected_blake3 = compute_streamed_blake3(&self.buffer);
        self.undo.mark_saved();
    }
}

/// Streams a `blake3` digest across `buf` over native UTF-8 rope chunks.
pub fn compute_streamed_blake3(buf: &RopeBuffer) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    buf.update_blake3(&mut hasher);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::CursorSelection;
    use srx_proto::CharOffset;

    #[test]
    fn session_converges_edits_undo_soft_undo_and_blake3() {
        let buf = RopeBuffer::from_str("alpha\nbeta\n");
        let mut session = EditorSession::new(buf, 16 * 1024 * 1024, MAX_UNDO_BYTES, 1_024, 18);
        assert!(!session.is_large_file_fallback());
        let initial_hash = session.expected_blake3;

        let after_cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(5)));
        let rev = match session.apply_edits(
            "insert",
            vec![TextEdit {
                range: ByteOffset(0)..ByteOffset(5),
                replacement: "gamma".to_owned(),
            }],
            after_cursors,
            100,
            false,
        ) {
            Ok(r) => r,
            Err(err) => panic!("apply failed: {err}"),
        };
        assert_eq!(rev.0, 1);
        assert_ne!(session.compute_blake3(), initial_hash);
        assert!(session.soft_undo());
        assert_eq!(session.cursors.selections[0].head, CharOffset(0));
        assert!(session.undo().unwrap_or(false));
        assert_eq!(session.compute_blake3(), initial_hash);
    }

    #[test]
    fn session_gates_large_file_fallback_and_viewport_bidi_scan() {
        let text = "safe \u{202E}hidden\n";
        let buf = RopeBuffer::from_str(text);
        let session = EditorSession::new(buf, 4, MAX_UNDO_BYTES, 1_024, 18);
        assert!(session.is_large_file_fallback());
        let spans =
            session.viewport_suspicious_chars(ByteOffset(0)..ByteOffset(text.len() as u64), 8);
        assert_eq!(spans.len(), 1);
    }

    #[test]
    fn streamed_blake3_matches_across_64k_utf8_boundary() {
        let mut text = "a".repeat(65_535);
        text.push('é');
        text.push_str("tail");
        let buf = RopeBuffer::from_str(&text);
        let expected = *blake3::hash(text.as_bytes()).as_bytes();
        assert_eq!(compute_streamed_blake3(&buf), expected);
    }

    #[test]
    fn apply_edits_validates_boundaries_size_and_batch_limit() {
        let buf = RopeBuffer::from_str("héllo");
        let mut session = EditorSession::new(buf, 16, MAX_UNDO_BYTES, 64, 18);
        let cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));

        // Mid-codepoint boundary fails without mutation.
        let mid_err = session.apply_edits(
            "bad-boundary",
            vec![TextEdit {
                range: ByteOffset(2)..ByteOffset(3),
                replacement: "x".to_owned(),
            }],
            cursors.clone(),
            1,
            false,
        );
        assert!(matches!(mid_err, Err(BufferError::InvalidBoundary(_))));

        // Inverted range fails without mutation.
        let inv_err = session.apply_edits(
            "inverted",
            vec![TextEdit {
                range: ByteOffset(4)..ByteOffset(1),
                replacement: "x".to_owned(),
            }],
            cursors.clone(),
            2,
            false,
        );
        assert!(matches!(inv_err, Err(BufferError::OutOfBounds { .. })));

        // Projected size over max_editable_bytes fails without mutation.
        let big_err = session.apply_edits(
            "too-big",
            vec![TextEdit {
                range: ByteOffset(0)..ByteOffset(0),
                replacement: "a".repeat(32),
            }],
            cursors.clone(),
            3,
            false,
        );
        assert!(matches!(big_err, Err(BufferError::OutOfBounds { .. })));

        // Batch exceeding MAX_SESSION_BATCH_EDITS fails without mutation.
        let too_many = (0..=MAX_SESSION_BATCH_EDITS)
            .map(|_| TextEdit {
                range: ByteOffset(0)..ByteOffset(0),
                replacement: String::new(),
            })
            .collect();
        let batch_err = session.apply_edits("too-many", too_many, cursors, 4, false);
        assert!(matches!(batch_err, Err(BufferError::OutOfBounds { .. })));
        assert_eq!(session.buffer.rev().0, 0);
    }

    #[test]
    fn viewport_helpers_align_split_utf8_boundaries() {
        let text = "é(\u{202E})é";
        let buf = RopeBuffer::from_str(text);
        let session = EditorSession::new(buf, 1024, MAX_UNDO_BYTES, 64, 18);
        // Start at byte 1 (inside leading 'é'), end at byte text.len() - 1 (inside trailing 'é').
        let range = ByteOffset(1)..ByteOffset((text.len() - 1) as u64);
        assert_eq!(session.viewport_suspicious_chars(range.clone(), 8).len(), 1);
        assert_eq!(session.viewport_brackets(range).len(), 2);
    }

    fn text(session: &EditorSession) -> String {
        let all = ByteOffset(0)..session.buffer.len_bytes();
        session
            .buffer
            .slice_utf8(all)
            .unwrap_or_else(|e| panic!("slice failed: {e}"))
    }

    fn bookmark_offsets(session: &EditorSession) -> Vec<u64> {
        session
            .bookmarks
            .list()
            .iter()
            .map(|anchor| anchor.offset.0)
            .collect()
    }

    fn step(result: Result<bool, BufferError>) -> bool {
        result.unwrap_or_else(|e| panic!("undo or redo failed: {e}"))
    }

    fn edit(start: u64, end: u64, replacement: &str) -> TextEdit {
        TextEdit {
            range: ByteOffset(start)..ByteOffset(end),
            replacement: replacement.to_owned(),
        }
    }

    #[test]
    fn undo_and_redo_shift_bookmarks_like_apply_edits() {
        let buf = RopeBuffer::from_str("line one\nline two\n");
        let mut session = EditorSession::new(buf, 1024, MAX_UNDO_BYTES, 64, 18);
        let caret = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        assert!(session.bookmarks.toggle(ByteOffset(10)));

        if let Err(err) =
            session.apply_edits("insert", vec![edit(0, 0, "hello")], caret.clone(), 1, false)
        {
            panic!("insert failed: {err}");
        }
        assert_eq!(bookmark_offsets(&session), vec![15]);
        session.marks = vec![session.buffer.len_chars()];

        assert!(step(session.undo()));
        assert_eq!(bookmark_offsets(&session), vec![10], "undo must shift back");
        let len = session.buffer.len_chars();
        assert!(
            session.marks.iter().all(|mark| *mark <= len),
            "marks past end"
        );

        assert!(step(session.redo()));
        assert_eq!(
            bookmark_offsets(&session),
            vec![15],
            "redo must shift again"
        );

        // Multi-edit transaction, given out of order: insert, delete, and grow.
        let buf = RopeBuffer::from_str("0123456789abcdefghij");
        let mut session = EditorSession::new(buf, 1024, MAX_UNDO_BYTES, 64, 18);
        for offset in [5, 12, 18] {
            assert!(session.bookmarks.toggle(ByteOffset(offset)));
        }
        let edits = vec![edit(14, 15, "YYYY"), edit(2, 2, "XX"), edit(8, 10, "")];
        if let Err(err) = session.apply_edits("multi", edits, caret, 2, false) {
            panic!("multi-edit failed: {err}");
        }
        assert_eq!(text(&session), "01XX234567abcdYYYYfghij");
        assert_eq!(bookmark_offsets(&session), vec![7, 12, 21]);

        assert!(step(session.undo()));
        assert_eq!(text(&session), "0123456789abcdefghij");
        assert_eq!(bookmark_offsets(&session), vec![5, 12, 18]);

        assert!(step(session.redo()));
        assert_eq!(bookmark_offsets(&session), vec![7, 12, 21]);
    }
}
