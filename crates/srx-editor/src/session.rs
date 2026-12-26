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

/// Chunk size used when streaming `blake3` hashes without full-buffer copies (`64 KiB`).
const HASH_CHUNK_BYTES: usize = 65_536;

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
        if cursors_after.selections.len() > self.max_cursors {
            return Err(BufferError::CursorLimitExceeded {
                limit: self.max_cursors,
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
        self.bookmarks.adjust_for_edits(&edits);
        self.heights.resize(self.buffer.len_lines().max(1) as usize);
        Ok(self.buffer.rev())
    }

    /// Undoes the active transaction and restores saved cursors.
    pub fn undo(&mut self) -> Result<bool, BufferError> {
        let Some(restored) = self.undo.undo(&mut self.buffer)? else {
            return Ok(false);
        };
        self.cursors = restored;
        self.heights.resize(self.buffer.len_lines().max(1) as usize);
        Ok(true)
    }

    /// Redoes the active branch transaction and restores saved cursors.
    pub fn redo(&mut self) -> Result<bool, BufferError> {
        let Some(restored) = self.undo.redo(&mut self.buffer)? else {
            return Ok(false);
        };
        self.cursors = restored;
        self.heights.resize(self.buffer.len_lines().max(1) as usize);
        Ok(true)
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
        let start = viewport_range.start.0.min(total);
        let end = viewport_range.end.0.min(total).max(start);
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
        let start = viewport_range.start.0.min(total);
        let end = viewport_range.end.0.min(total).max(start);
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

/// Streams a `blake3` digest across `buf` in UTF-8-aligned `<= 64 KiB` slices.
pub fn compute_streamed_blake3(buf: &RopeBuffer) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    let total = buf.len_bytes().0;
    let mut offset = 0u64;
    while offset < total {
        let mut end = offset.saturating_add(HASH_CHUNK_BYTES as u64).min(total);
        let mut advanced = false;
        // Back off up to 3 bytes if a multibyte UTF-8 scalar straddles the chunk boundary.
        for _ in 0..4 {
            if end <= offset {
                break;
            }
            if let Ok(chunk) = buf.slice_utf8(ByteOffset(offset)..ByteOffset(end)) {
                hasher.update(chunk.as_bytes());
                offset = end;
                advanced = true;
                break;
            }
            end = end.saturating_sub(1);
        }
        if !advanced {
            // Advance across one multibyte scalar if `HASH_CHUNK_BYTES` was smaller than its width.
            let limit = offset.saturating_add(4).min(total);
            let mut step = offset.saturating_add(1).min(total);
            while step <= limit {
                if let Ok(chunk) = buf.slice_utf8(ByteOffset(offset)..ByteOffset(step)) {
                    hasher.update(chunk.as_bytes());
                    offset = step;
                    advanced = true;
                    break;
                }
                step = step.saturating_add(1);
            }
            if !advanced {
                break;
            }
        }
    }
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
    fn streamed_blake3_handles_multibyte_utf8_across_64k_boundary_and_enforces_cursor_cap() {
        let mut text = "a".repeat(HASH_CHUNK_BYTES - 2);
        text.push('🦀');
        text.push_str("tail-after-64k-boundary");
        let buf = RopeBuffer::from_str(&text);
        let streamed = compute_streamed_blake3(&buf);
        let expected = *blake3::hash(text.as_bytes()).as_bytes();
        assert_eq!(streamed, expected);

        let mut session =
            EditorSession::new(RopeBuffer::from_str("hello"), 1024, MAX_UNDO_BYTES, 1, 18);
        let mut too_many = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        let extra = CursorSelection::caret(CharOffset(1));
        too_many.selections.push(extra);
        assert!(matches!(
            session.apply_edits("noop", Vec::new(), too_many, 1, false),
            Err(BufferError::CursorLimitExceeded { limit: 1 })
        ));
    }
}
