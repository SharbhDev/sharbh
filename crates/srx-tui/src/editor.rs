//! Converged SSH TUI editor state backed by `srx_editor::EditorSession` (`FF-175`, `FF-176`).
//!
//! Keeps `srx-editor` on `default-features = false` (zero C `tree-sitter`). Enforces a `4 MiB`
//! editable ceiling (`LargeFileMode` read-only above cap), `>= 100` column threshold for 2-pane
//! splits, compact `srx_kit::hotexit` recovery (`4 MiB`/buffer), and passive Sublime import.

use crate::app::TuiError;
use srx_editor::{
    ByteOffset, CompoundGotoQuery, CursorSelection, DeclarativeMacro, EditorMacroOp, EditorSession,
    FindError, MAX_MULTI_CURSOR_LIMIT, MAX_REPLACE_EXPANDED_COMPACT_BYTES, MAX_UNDO_BYTES,
    MultiCursorState, RopeBuffer, TextBuffer, TextEdit, build_regex_replace_edits,
    find_regex_in_buffer,
};
use srx_kit::{
    HOT_EXIT_MAX_BUFFER_COMPACT_BYTES, HOT_EXIT_SCHEMA_VERSION, HotExitDeltaEntry, HotExitManifest,
    ImportReport, KeymapPreset, import_sublime_keymap_jsonc, profile_hash_8hex,
    read_manifest_or_quarantine, write_manifest_atomic,
};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::CharOffset;
use std::path::Path;

/// Static default ESC disambiguation timeout in milliseconds (`50 ms`; `0` bypasses timeout).
pub const DEFAULT_ESC_TIMEOUT_MS: u64 = 50;

/// Minimum terminal column width required to display two split editor panes in `srx-tui`.
pub const TUI_SPLIT_MIN_COLS: u16 = 100;

/// Maximum editable buffer size in `srx-tui` before entering read-only `LargeFileMode` (`4 MiB`).
pub const TUI_MAX_EDITABLE_BYTES: u64 = 4 * 1024 * 1024;

/// Headless-testable editor pane state embedded inside [`crate::TuiApp`].
#[derive(Debug, Clone)]
pub struct TuiEditorState {
    pub rel_path: String,
    pub session: EditorSession,
    pub split_enabled: bool,
    pub secondary_path: Option<String>,
    pub macro_recording: bool,
    pub recorded_macro: Option<DeclarativeMacro>,
    pub distraction_free: bool,
    pub keymap_preset: KeymapPreset,
    pub status_message: String,
    pub dirty: bool,
    pub inline_edit: Option<srx_editor::InlineCommandSession>,
    edit_ts_seq: u64,
}

impl Default for TuiEditorState {
    fn default() -> Self {
        Self::new_scratch()
    }
}

impl TuiEditorState {
    /// Creates an empty scratch editor buffer.
    pub fn new_scratch() -> Self {
        Self::open_text("scratch.txt", "")
    }

    /// Opens UTF-8 `text` under `rel_path`, enabling read-only `LargeFileMode` above `4 MiB`.
    pub fn open_text(rel_path: impl Into<String>, text: &str) -> Self {
        let buffer = RopeBuffer::from_str(text);
        let session = EditorSession::new(
            buffer,
            TUI_MAX_EDITABLE_BYTES,
            MAX_UNDO_BYTES,
            MAX_MULTI_CURSOR_LIMIT,
            1,
        );
        let large = session.is_large_file_fallback();
        let status_message = if large {
            "LargeFileMode (read-only > 4 MiB)".to_owned()
        } else {
            "Ready".to_owned()
        };
        Self {
            rel_path: rel_path.into(),
            session,
            split_enabled: false,
            secondary_path: None,
            macro_recording: false,
            recorded_macro: None,
            distraction_free: false,
            keymap_preset: KeymapPreset::Cua,
            status_message,
            dirty: false,
            inline_edit: None,
            edit_ts_seq: 1,
        }
    }

    /// Returns the full buffer text for small/medium buffers.
    pub fn text(&self) -> String {
        self.session
            .buffer
            .slice_utf8(ByteOffset(0)..self.session.buffer.len_bytes())
            .unwrap_or_default()
    }

    /// Returns `true` when `terminal_cols` allows a side-by-side 2-pane split (`>= 100` cols).
    pub const fn can_split_two_panes(terminal_cols: u16) -> bool {
        terminal_cols >= TUI_SPLIT_MIN_COLS
    }

    /// Returns `true` when the active buffer exceeds editable/full-analysis thresholds.
    pub fn is_large_file_mode(&self) -> bool {
        self.session.is_large_file_fallback()
    }

    /// Appends one character at the end of the buffer (or primary caret) through `EditorSession`.
    pub fn insert_char(&mut self, ch: char) -> Result<(), TuiError> {
        let mut s = String::with_capacity(ch.len_utf8());
        s.push(ch);
        self.insert_str(&s)
    }

    /// Inserts a literal Tab (`\t`) isolated from `FF-139` pane/composer cycling.
    pub fn insert_tab(&mut self) -> Result<(), TuiError> {
        self.insert_str("\t")
    }

    /// Opens an inline edit session anchored to the current editor line.
    pub fn open_inline_edit(&mut self, prompt: impl Into<String>) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Inline edit unavailable in read-only LargeFileMode.".to_owned(),
            });
        }
        let line = self.current_line() as u64;
        let offset = self
            .session
            .buffer
            .line_byte_range(line)
            .map_or(ByteOffset(0), |r| r.start);
        let rev = self.session.buffer.rev();
        let mut session = srx_editor::InlineCommandSession::open_at_cursor(offset, rev, prompt);
        session.capture_span_anchor(&self.session.buffer, &self.rel_path);
        self.inline_edit = Some(session);
        self.status_message = "Inline edit opened.".to_owned();
        Ok(())
    }

    /// Stages a replacement proposal using BLAKE3 line-hash re-anchoring.
    pub fn stage_inline_edit_reanchored(&mut self, replacement: String) -> Result<usize, TuiError> {
        let Some(session) = self.inline_edit.as_mut() else {
            return Err(TuiError::EditorError {
                detail: "No active inline edit session.".to_owned(),
            });
        };
        let hunks = session
            .stage_proposal_reanchored(&self.session.buffer, replacement)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        let count = hunks.len();
        self.status_message = format!("Inline edit preview ready ({count} hunk(s)).");
        Ok(count)
    }

    /// Applies the staged inline edit proposal if editable.
    pub fn accept_inline_edit(&mut self) -> Result<u64, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Inline edit accept blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let Some(mut session) = self.inline_edit.take() else {
            return Err(TuiError::EditorError {
                detail: "No active inline edit session.".to_owned(),
            });
        };
        match session.accept(&mut self.session.buffer) {
            Ok(rev) => {
                self.dirty = true;
                self.status_message = format!("Inline edit applied (rev {}).", rev.0);
                Ok(rev.0)
            }
            Err(err) => {
                self.inline_edit = Some(session);
                Err(TuiError::EditorError {
                    detail: format!("Inline edit accept failed: {err}"),
                })
            }
        }
    }

    /// Rejects and clears any active inline edit session without mutating the buffer.
    pub fn reject_inline_edit(&mut self, reason: Option<String>) -> Option<String> {
        let mut session = self.inline_edit.take()?;
        let change_id = session.change_id.clone();
        session.cancel(reason);
        self.status_message = "Inline edit canceled.".to_owned();
        change_id
    }

    fn insert_str(&mut self, text: &str) -> Result<(), TuiError> {
        let pos = self.primary_byte_offset();
        let next_char = self
            .session
            .buffer
            .byte_to_char(pos)
            .map(|c| CharOffset(c.0.saturating_add(text.chars().count() as u64)))
            .unwrap_or(CharOffset(0));
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session
            .apply_edits(
                "insert",
                vec![TextEdit {
                    range: pos..pos,
                    replacement: text.to_owned(),
                }],
                MultiCursorState::new(CursorSelection::caret(next_char)),
                ts,
                true,
            )
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.dirty = true;
        if self.macro_recording {
            let mac = self.recorded_macro.get_or_insert_with(|| DeclarativeMacro {
                name: "tui-recorded".to_owned(),
                steps: Vec::new(),
            });
            mac.steps.push(EditorMacroOp::InsertText {
                text: text.to_owned(),
            });
        }
        Ok(())
    }

    /// Deletes one UTF-8 scalar before the primary caret through `EditorSession`.
    pub fn backspace(&mut self) -> Result<bool, TuiError> {
        let pos = self.primary_byte_offset();
        if pos.0 == 0 {
            return Ok(false);
        }
        let Ok(cur_char) = self.session.buffer.byte_to_char(pos) else {
            return Ok(false);
        };
        if cur_char.0 == 0 {
            return Ok(false);
        }
        let prev_char = CharOffset(cur_char.0 - 1);
        let Ok(prev_byte) = self.session.buffer.char_to_byte(prev_char) else {
            return Ok(false);
        };
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session
            .apply_edits(
                "backspace",
                vec![TextEdit {
                    range: prev_byte..pos,
                    replacement: String::new(),
                }],
                MultiCursorState::new(CursorSelection::caret(prev_char)),
                ts,
                true,
            )
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.dirty = true;
        Ok(true)
    }

    /// Undoes the active transaction.
    pub fn undo(&mut self) -> Result<bool, TuiError> {
        let changed = self.session.undo().map_err(|e| TuiError::EditorError {
            detail: e.to_string(),
        })?;
        if changed {
            self.dirty = !self.session.undo.is_at_saved_checkpoint();
        }
        Ok(changed)
    }

    /// Redoes the active transaction.
    pub fn redo(&mut self) -> Result<bool, TuiError> {
        let changed = self.session.redo().map_err(|e| TuiError::EditorError {
            detail: e.to_string(),
        })?;
        if changed {
            self.dirty = !self.session.undo.is_at_saved_checkpoint();
        }
        Ok(changed)
    }

    /// Steps back one cursor selection snapshot without changing text.
    pub fn soft_undo(&mut self) -> bool {
        self.session.soft_undo()
    }

    /// Steps forward one cursor selection snapshot without changing text.
    pub fn soft_redo(&mut self) -> bool {
        self.session.soft_redo()
    }

    /// Returns the 0-based line index of the primary cursor.
    pub fn current_line(&self) -> u32 {
        let byte = self.primary_byte_offset();
        self.session
            .buffer
            .byte_to_line(byte)
            .ok()
            .and_then(|ln| u32::try_from(ln).ok())
            .unwrap_or(0)
    }

    /// Returns all bookmarked 0-based line indices in ascending order.
    pub fn bookmarked_lines(&self) -> Vec<u32> {
        let mut lines: Vec<u32> = self
            .session
            .bookmarks
            .list()
            .into_iter()
            .filter_map(|anchor| {
                self.session
                    .buffer
                    .byte_to_line(anchor.offset)
                    .ok()
                    .and_then(|ln| u32::try_from(ln).ok())
            })
            .collect();
        lines.sort_unstable();
        lines.dedup();
        lines
    }

    /// Removes all bookmarks from the active buffer.
    pub fn clear_bookmarks(&mut self) {
        self.session.bookmarks.clear();
        self.status_message = "Bookmarks cleared".to_owned();
    }

    /// Selects the next occurrence of the primary selection/word (`Ctrl+D`).
    pub fn add_next_occurrence(&mut self) -> Result<usize, TuiError> {
        let _added = self
            .session
            .cursors
            .add_next_match(&self.session.buffer, MAX_MULTI_CURSOR_LIMIT)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        let count = self.session.cursors.selections.len();
        self.status_message = format!("Cursors: {count}");
        Ok(count)
    }

    /// Toggles declarative macro recording and returns the new recording state.
    pub fn toggle_macro_recording(&mut self) -> bool {
        self.macro_recording = !self.macro_recording;
        if self.macro_recording {
            self.recorded_macro = Some(DeclarativeMacro {
                name: "tui-recorded".to_owned(),
                steps: Vec::new(),
            });
            self.status_message = "Recording macro...".to_owned();
        } else {
            let steps = self.recorded_macro.as_ref().map_or(0, |m| m.steps.len());
            self.status_message = format!("Macro recorded ({steps} steps)");
        }
        self.macro_recording
    }

    /// Plays back the recorded declarative macro steps and returns executed step count.
    pub fn play_recorded_macro(&mut self) -> Result<usize, TuiError> {
        let Some(steps) = self.recorded_macro.as_ref().map(|m| m.steps.clone()) else {
            self.status_message = "No macro recorded".to_owned();
            return Ok(0);
        };
        let was_recording = self.macro_recording;
        self.macro_recording = false;
        let mut played = 0usize;
        for step in steps {
            match step {
                EditorMacroOp::InsertText { text } => {
                    self.insert_str(&text)?;
                    played += 1;
                }
                EditorMacroOp::ToggleBookmark => {
                    let line = self.current_line();
                    let _ = self.toggle_bookmark(line);
                    played += 1;
                }
                EditorMacroOp::AddNextMatch => {
                    let _ = self.add_next_occurrence()?;
                    played += 1;
                }
                _ => {}
            }
        }
        self.macro_recording = was_recording;
        self.status_message = format!("Played macro ({played} steps)");
        Ok(played)
    }

    /// Evaluates a compound Goto Anything query and jumps to `:line` when present.
    pub fn goto_compound(&mut self, query: &str) -> Result<String, TuiError> {
        let trimmed = query.trim();
        let parsed = self.parse_goto_anything(trimmed, |_| false);
        if let Some(line_1based) = parsed.line {
            let buf = &self.session.buffer;
            // Clamp the line to the last line and the column to the line end.
            let last_line = buf.len_lines().saturating_sub(1);
            let target_line = u64::from(line_1based.saturating_sub(1)).min(last_line);
            let range = buf
                .line_byte_range(target_line)
                .unwrap_or(ByteOffset(0)..ByteOffset(0));
            let base_char = buf.byte_to_char(range.start).unwrap_or(CharOffset(0));
            let line_end = buf
                .slice_utf8(range.clone())
                .map(|s| {
                    let body = s.strip_suffix('\n').unwrap_or(&s);
                    let body = body.strip_suffix('\r').unwrap_or(body);
                    base_char.0.saturating_add(body.chars().count() as u64)
                })
                .unwrap_or(base_char.0);
            let col_chars = u64::from(parsed.col.unwrap_or(1).saturating_sub(1));
            let caret = base_char
                .0
                .saturating_add(col_chars)
                .min(line_end)
                .min(buf.len_chars().0);
            self.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(caret)));
            let msg = format!("Goto line {line_1based}");
            self.status_message = msg.clone();
            return Ok(msg);
        }
        let msg = if let Some(sym) = parsed.symbol {
            format!("Goto symbol @{sym}")
        } else if let Some(word) = parsed.word {
            format!("Goto word #{word}")
        } else if !parsed.file_query.is_empty() {
            format!("Goto file {}", parsed.file_query)
        } else {
            "Goto: empty query".to_owned()
        };
        self.status_message = msg.clone();
        Ok(msg)
    }

    /// Toggles a bookmark on `line` and returns `true` when added.
    pub fn toggle_bookmark(&mut self, line: u32) -> bool {
        let byte = self
            .session
            .buffer
            .line_byte_range(line as u64)
            .map(|r| r.start)
            .unwrap_or(ByteOffset(0));
        self.session.bookmarks.toggle(byte)
    }

    /// Returns the next bookmarked line after `current_line`, wrapping when needed.
    pub fn next_bookmark(&self, current_line: u32) -> Option<u32> {
        let byte = self
            .session
            .buffer
            .line_byte_range(current_line as u64)
            .map(|r| r.start)
            .unwrap_or(ByteOffset(0));
        let anchor = self.session.bookmarks.next_after(byte)?;
        self.session
            .buffer
            .byte_to_line(anchor.offset)
            .ok()
            .and_then(|ln| u32::try_from(ln).ok())
    }

    /// Returns the previous bookmarked line before `current_line`, wrapping when needed.
    pub fn prev_bookmark(&self, current_line: u32) -> Option<u32> {
        let byte = self
            .session
            .buffer
            .line_byte_range(current_line as u64)
            .map(|r| r.start)
            .unwrap_or(ByteOffset(0));
        let anchor = self.session.bookmarks.prev_before(byte)?;
        self.session
            .buffer
            .byte_to_line(anchor.offset)
            .ok()
            .and_then(|ln| u32::try_from(ln).ok())
    }

    /// Runs linear-time regex find across the active buffer.
    pub fn find_regex(&self, pattern: &str, case_sensitive: bool) -> Result<usize, FindError> {
        let matches = find_regex_in_buffer(&self.session.buffer, pattern, case_sensitive, 512)?;
        Ok(matches.len())
    }

    /// Runs linear-time regex replace-all capped to `MAX_REPLACE_EXPANDED_COMPACT_BYTES` (`4 MiB`).
    pub fn replace_regex_all(
        &mut self,
        pattern: &str,
        replacement: &str,
        case_sensitive: bool,
    ) -> Result<usize, FindError> {
        let edits = build_regex_replace_edits(
            &self.session.buffer,
            pattern,
            replacement,
            case_sensitive,
            MAX_REPLACE_EXPANDED_COMPACT_BYTES,
        )?;
        let count = edits.len();
        if count > 0 {
            let ts = self.edit_ts_seq;
            self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
            // Map cursors through the edits, so undo history never stores a caret past EOF.
            let after =
                map_cursors_through_edits(&self.session.buffer, &self.session.cursors, &edits);
            let _ = self
                .session
                .apply_edits("regex-replace-all", edits, after, ts, false)
                .map_err(|e| FindError::InvalidRegex(e.to_string()))?;
            self.dirty = true;
        }
        Ok(count)
    }

    /// Parses a compound Goto Anything query with caller-injected `path_exists`.
    pub fn parse_goto_anything(
        &self,
        query: &str,
        path_exists: impl Fn(&str) -> bool,
    ) -> CompoundGotoQuery {
        CompoundGotoQuery::parse(query, path_exists)
    }

    /// Saves the dirty buffer to `hot_exit_dir` via `srx_kit::hotexit` (`4 MiB` compact cap).
    ///
    /// Returns `Ok(false)` when clean or when a secret is detected (secret buffers never persist).
    pub fn save_hot_exit(
        &self,
        hot_exit_dir: &Path,
        profile_path: &str,
        now_unix_ms: u64,
    ) -> Result<bool, TuiError> {
        if !self.dirty {
            return Ok(false);
        }
        let bytes = self.session.buffer.to_bytes();
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(&bytes) {
            return Ok(false);
        }
        let mut base_blake3_hex = String::with_capacity(64);
        for b in self.session.expected_blake3 {
            use std::fmt::Write;
            let _ = write!(&mut base_blake3_hex, "{b:02x}");
        }
        let manifest = HotExitManifest {
            schema_version: HOT_EXIT_SCHEMA_VERSION,
            profile_hash: profile_hash_8hex(profile_path),
            entries: vec![HotExitDeltaEntry {
                doc_id: self.rel_path.clone(),
                path: Some(self.rel_path.clone()),
                base_blake3_hex,
                delta_bytes: bytes,
                updated_unix_ms: now_unix_ms,
            }],
        };
        write_manifest_atomic(hot_exit_dir, &manifest, HOT_EXIT_MAX_BUFFER_COMPACT_BYTES).map_err(
            |e| TuiError::EditorError {
                detail: format!("hot-exit write failed: {e}"),
            },
        )?;
        Ok(true)
    }

    /// Restores a dirty buffer from `hot_exit_dir`, quarantining corrupt manifests cleanly.
    pub fn restore_hot_exit(
        &mut self,
        hot_exit_dir: &Path,
        now_unix_secs: u64,
    ) -> Result<bool, TuiError> {
        let Some(manifest) =
            read_manifest_or_quarantine(hot_exit_dir, now_unix_secs).map_err(|e| {
                TuiError::EditorError {
                    detail: format!("hot-exit read failed: {e}"),
                }
            })?
        else {
            return Ok(false);
        };
        let Some(entry) = manifest.entries.into_iter().next() else {
            return Ok(false);
        };
        let buffer =
            RopeBuffer::from_bytes(&entry.delta_bytes).map_err(|e| TuiError::EditorError {
                detail: format!("hot-exit UTF-8 failed: {e}"),
            })?;
        self.rel_path = entry.path.unwrap_or(entry.doc_id);
        self.session = EditorSession::new(
            buffer,
            TUI_MAX_EDITABLE_BYTES,
            MAX_UNDO_BYTES,
            MAX_MULTI_CURSOR_LIMIT,
            1,
        );
        self.dirty = true;
        self.status_message = "Restored from hot-exit".to_owned();
        Ok(true)
    }

    /// Passively imports a `.sublime-keymap` JSONC document and reports skipped/blocked items.
    pub fn import_sublime_keymap(&mut self, raw_jsonc: &str) -> Result<ImportReport, TuiError> {
        let (_rules, report) =
            import_sublime_keymap_jsonc(raw_jsonc).map_err(|e| TuiError::EditorError {
                detail: format!("sublime import failed: {e}"),
            })?;
        self.status_message = format!(
            "Sublime import: {} ok, {} skipped, {} blocked",
            report.imported_count,
            report.skipped_commands.len(),
            report.blocked_safety_chords.len()
        );
        Ok(report)
    }

    fn primary_byte_offset(&self) -> ByteOffset {
        let head = self
            .session
            .cursors
            .selections
            .first()
            .map(|s| s.head)
            .unwrap_or(CharOffset(0));
        self.session
            .buffer
            .char_to_byte(head)
            .unwrap_or_else(|_| self.session.buffer.len_bytes())
    }
}

/// One edit in char offsets: the old range `start..end` and the char count of its replacement.
struct CharEdit {
    start: u64,
    end: u64,
    new_len: u64,
}

/// Maps each cursor offset through a batch of `edits` on `buffer`. The edits must not overlap.
///
/// `buffer` holds the text before the edits. For each edit:
///
/// * An offset at or before the edit start does not move relative to the text before it.
/// * An offset inside the replaced range moves to the end of the replacement.
/// * An offset at or after the edit end moves by the length change of the edit.
///
/// Each offset then clamps to the new text length. The result goes through
/// [`MultiCursorState::normalize`], which sorts the selections and merges duplicates.
fn map_cursors_through_edits(
    buffer: &RopeBuffer,
    cursors: &MultiCursorState,
    edits: &[TextEdit],
) -> MultiCursorState {
    let mut spans: Vec<CharEdit> = edits
        .iter()
        .map(|edit| {
            let start = buffer.byte_to_char(edit.range.start).map_or(0, |c| c.0);
            let end = buffer
                .byte_to_char(edit.range.end)
                .map_or(start, |c| c.0)
                .max(start);
            CharEdit {
                start,
                end,
                new_len: edit.replacement.chars().count() as u64,
            }
        })
        .collect();
    spans.sort_by_key(|span| (span.start, span.end));
    let new_text_len = spans.iter().fold(buffer.len_chars().0, |len, span| {
        len.saturating_sub(span.end - span.start)
            .saturating_add(span.new_len)
    });
    let map = |offset: CharOffset| -> CharOffset {
        let mut delta: i128 = 0;
        let mut mapped: Option<i128> = None;
        for span in &spans {
            if offset.0 <= span.start {
                break;
            }
            if offset.0 < span.end {
                mapped = Some(i128::from(span.start) + delta + i128::from(span.new_len));
                break;
            }
            delta += i128::from(span.new_len) - i128::from(span.end - span.start);
        }
        let value = mapped.unwrap_or(i128::from(offset.0) + delta).max(0);
        CharOffset(u64::try_from(value).unwrap_or(0).min(new_text_len))
    };
    let mut after = MultiCursorState {
        primary: cursors.primary,
        selections: cursors
            .selections
            .iter()
            .map(|sel| CursorSelection {
                anchor: map(sel.anchor),
                head: map(sel.head),
                preferred_col: None,
            })
            .collect(),
    };
    after.normalize();
    after
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tui_editor_edits_tab_isolation_undo_regex_and_bookmarks() {
        let mut ed = TuiEditorState::open_text("lib.rs", "");
        assert!(ed.insert_char('a').is_ok());
        assert!(ed.insert_tab().is_ok());
        assert!(ed.insert_char('b').is_ok());
        assert_eq!(ed.text(), "a\tb");
        assert!(ed.dirty);

        assert!(ed.backspace().unwrap_or(false));
        assert_eq!(ed.text(), "a\t");
        assert!(ed.undo().unwrap_or(false));
        assert_eq!(ed.text(), "a\tb");
        assert!(ed.soft_undo());
        assert!(ed.soft_redo());

        let replaced = match ed.replace_regex_all(r"a\tb", "alpha=1\nbeta=2", false) {
            Ok(n) => n,
            Err(err) => panic!("regex replace failed: {err}"),
        };
        assert_eq!(replaced, 1);
        assert_eq!(ed.find_regex(r"[0-9]+", false).unwrap_or(0), 2);
        assert!(ed.toggle_bookmark(0));
        assert!(ed.toggle_bookmark(1));
        assert_eq!(ed.next_bookmark(0), Some(1));
        assert_eq!(ed.prev_bookmark(1), Some(0));
    }

    #[test]
    fn tui_editor_split_threshold_hot_exit_secret_omission_and_sublime_import() {
        assert!(!TuiEditorState::can_split_two_panes(99));
        assert!(TuiEditorState::can_split_two_panes(100));

        let dir = std::env::temp_dir().join(format!("srx-tui-hotexit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut clean = TuiEditorState::open_text("note.txt", "hello");
        assert!(clean.insert_char('!').is_ok());
        assert!(
            clean
                .save_hot_exit(&dir, "/profile/tui", 1_700_000_000_000)
                .unwrap_or(false)
        );

        let mut restored = TuiEditorState::new_scratch();
        assert!(
            restored
                .restore_hot_exit(&dir, 1_700_000_000)
                .unwrap_or(false)
        );
        assert_eq!(restored.rel_path, "note.txt");
        assert_eq!(restored.text(), "!hello");

        let mut secret = TuiEditorState::open_text("sec.txt", "ghp_1234567890abcdefghijklmnop");
        secret.dirty = true;
        assert!(
            !secret
                .save_hot_exit(&dir, "/profile/tui", 1_700_000_000_001)
                .unwrap_or(true)
        );

        let rep = match clean.import_sublime_keymap(
            r#"[{"keys":["alt+a"],"command":"find_under_expand"},{"keys":["super+d"],"command":"find_under_expand"}]"#,
        ) {
            Ok(r) => r,
            Err(err) => panic!("sublime import failed: {err}"),
        };
        assert_eq!(rep.imported_count, 1);
        assert_eq!(rep.blocked_safety_chords.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_editor_sublime_errata_workflows() {
        let mut ed =
            TuiEditorState::open_text("lib.rs", "alpha beta alpha\nline two\nline three\n");
        assert_eq!(ed.current_line(), 0);
        assert!(ed.toggle_bookmark(1));
        assert_eq!(ed.bookmarked_lines(), vec![1]);
        ed.clear_bookmarks();
        assert!(ed.bookmarked_lines().is_empty());

        let goto_msg = ed
            .goto_compound(":2:1")
            .unwrap_or_else(|e| panic!("goto_compound failed: {e}"));
        assert_eq!(goto_msg, "Goto line 2");
        assert_eq!(ed.current_line(), 1);

        assert!(ed.toggle_macro_recording());
        ed.insert_char('X')
            .unwrap_or_else(|e| panic!("insert_char failed: {e}"));
        assert!(!ed.toggle_macro_recording());
        let played = ed
            .play_recorded_macro()
            .unwrap_or_else(|e| panic!("play_recorded_macro failed: {e}"));
        assert_eq!(played, 1);
        assert!(ed.text().contains("XX"));

        ed.keymap_preset = KeymapPreset::Sublime;
        assert_eq!(ed.keymap_preset, KeymapPreset::Sublime);
        ed.distraction_free = true;
        assert!(ed.distraction_free);
    }

    fn assert_cursors_in_buffer(ed: &TuiEditorState, label: &str) {
        let len = ed.session.buffer.len_chars().0;
        for sel in &ed.session.cursors.selections {
            assert!(
                sel.anchor.0 <= len && sel.head.0 <= len,
                "{label}: cursor {sel:?} is past EOF ({len} chars)"
            );
        }
    }

    fn carets(ed: &TuiEditorState) -> Vec<(u64, u64)> {
        ed.session
            .cursors
            .selections
            .iter()
            .map(|s| (s.anchor.0, s.head.0))
            .collect()
    }

    fn replace_with_carets(text: &str, at: &[u64], pattern: &str, with: &str) -> TuiEditorState {
        let mut ed = TuiEditorState::open_text("m.txt", text);
        ed.session.cursors = MultiCursorState {
            primary: 0,
            selections: at
                .iter()
                .map(|&o| CursorSelection::caret(CharOffset(o)))
                .collect(),
        };
        let _ = ed
            .replace_regex_all(pattern, with, false)
            .unwrap_or_else(|e| panic!("regex replace failed: {e}"));
        ed
    }

    #[test]
    fn tui_editor_replace_regex_all_maps_cursors_through_edits() {
        // Two carets past the new EOF map to it and merge into one caret.
        let ed = replace_with_carets("aaaa bbbb", &[7, 9], "[a-z]+", "x");
        assert_eq!(ed.text(), "x x");
        assert_eq!(carets(&ed), vec![(3, 3)]);

        // A caret after an earlier edit shifts by the length change.
        let mut ed = replace_with_carets("aaaa bbbb", &[7], "a+", "");
        assert_eq!(ed.text(), " bbbb");
        assert_eq!(carets(&ed), vec![(3, 3)]);
        assert!(ed.undo().unwrap_or(false));
        assert_eq!(carets(&ed), vec![(7, 7)]);
        assert!(ed.redo().unwrap_or(false));
        assert_eq!(carets(&ed), vec![(3, 3)]);

        // A caret at a match start stays in front of the replacement.
        let ed = replace_with_carets("x aaaa y", &[2], "a+", "QQ");
        assert_eq!(ed.text(), "x QQ y");
        assert_eq!(carets(&ed), vec![(2, 2)]);

        // A caret inside a match moves to the end of its replacement.
        let ed = replace_with_carets("x aaaa y bb z", &[0, 5, 12], "a+|b+", "QQ");
        assert_eq!(ed.text(), "x QQ y QQ z");
        assert_eq!(carets(&ed), vec![(0, 0), (4, 4), (10, 10)]);
    }

    #[test]
    fn tui_editor_goto_and_replace_clamp_cursors_to_buffer() {
        let mut ed = TuiEditorState::open_text("a.txt", "ab\ncd\n");
        let _ = ed
            .goto_compound(":40:999")
            .unwrap_or_else(|e| panic!("goto_compound failed: {e}"));
        assert_cursors_in_buffer(&ed, "goto past last line");

        let _ = ed
            .goto_compound(":1:999")
            .unwrap_or_else(|e| panic!("goto_compound failed: {e}"));
        assert_cursors_in_buffer(&ed, "goto past line end");
        assert_eq!(ed.current_line(), 0, "column overflow must stay on line 1");

        let mut ed = TuiEditorState::open_text("b.txt", "a1 a2 a3 bbbb");
        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(13)));
        let replaced = ed
            .replace_regex_all(r"a\d", "", false)
            .unwrap_or_else(|e| panic!("regex replace failed: {e}"));
        assert_eq!(replaced, 3);
        assert_eq!(ed.text(), "   bbbb");
        assert_cursors_in_buffer(&ed, "replace that removes text");
        assert!(ed.undo().unwrap_or(false));
        assert!(ed.redo().unwrap_or(false));
        assert_cursors_in_buffer(&ed, "redo after the replace");
    }

    #[test]
    fn tui_editor_inline_edit_reanchors_accepts_and_rejects() {
        let mut ed = TuiEditorState::open_text("demo.rs", "fn target() {\n    let x = 1;\n}\n");
        assert!(ed.open_inline_edit("add doc comment").is_ok());
        let hunks = ed
            .stage_inline_edit_reanchored("/// Demo.\n".to_owned())
            .unwrap_or(0);
        assert!(hunks >= 1);
        assert!(ed.accept_inline_edit().is_ok());
        assert!(ed.dirty);
        assert!(ed.text().contains("/// Demo."));
        assert!(ed.inline_edit.is_none());

        assert!(ed.open_inline_edit("cancel me").is_ok());
        if let Some(s) = ed.inline_edit.as_mut() {
            s.begin_streaming("chg-tui-1", srx_editor::InlineEditSource::HumanInline);
        }
        assert_eq!(
            ed.reject_inline_edit(Some("user cancel".to_owned())),
            Some("chg-tui-1".to_owned())
        );
        assert!(ed.inline_edit.is_none());
    }
}
