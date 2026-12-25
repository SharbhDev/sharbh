//! Converged SSH TUI editor state backed by `srx_editor::EditorSession` (`FF-175`, `FF-176`).
//!
//! Keeps `srx-editor` on `default-features = false` (zero C `tree-sitter`). Enforces a `4 MiB`
//! editable ceiling (`LargeFileMode` read-only above cap), `>= 100` column threshold for 2-pane
//! splits, compact `srx_kit::hotexit` recovery (`4 MiB`/buffer), and passive Sublime import.

use crate::app::TuiError;
use srx_editor::{
    ByteOffset, CompoundGotoQuery, CursorSelection, DeclarativeMacro, EditorSession, FindError,
    MAX_MULTI_CURSOR_LIMIT, MAX_REPLACE_EXPANDED_COMPACT_BYTES, MAX_UNDO_BYTES, MultiCursorState,
    RopeBuffer, TextBuffer, TextEdit, build_regex_replace_edits, find_regex_in_buffer,
};
use srx_kit::{
    HOT_EXIT_MAX_BUFFER_COMPACT_BYTES, HOT_EXIT_SCHEMA_VERSION, HotExitDeltaEntry, HotExitManifest,
    ImportReport, import_sublime_keymap_jsonc, profile_hash_8hex, read_manifest_or_quarantine,
    write_manifest_atomic,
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

const MAX_HOT_EXIT_REL_PATH_BYTES: usize = 512;

const fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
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
}

fn is_safe_hot_exit_rel_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let has_drive_prefix = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    !path.is_empty()
        && path.len() <= MAX_HOT_EXIT_REL_PATH_BYTES
        && path.trim() == path
        && !path.starts_with('/')
        && !path.starts_with('\\')
        && !has_drive_prefix
        && !Path::new(path).is_absolute()
        && !path.split(['/', '\\']).any(|seg| seg == "..")
        && !path
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
}

fn strip_ansi_and_invisibles(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for ch in chars.by_ref() {
                        if ('@'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    let is_osc = chars.peek() == Some(&']');
                    let _ = chars.next();
                    while let Some(ch) = chars.next() {
                        if is_osc && ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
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
        if is_invisible_or_bidi(c) {
            continue;
        }
        out.push(c);
    }
    out
}

fn contains_secret_bytes(bytes: &[u8]) -> bool {
    let matcher = LinearSecretMatcher::default();
    if let ScrubStatus::SecretFound { .. } = matcher.scan(bytes) {
        return true;
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let normalized = strip_ansi_and_invisibles(text);
        if let ScrubStatus::SecretFound { .. } = matcher.scan(normalized.as_bytes()) {
            return true;
        }
    }
    false
}

/// Headless-testable editor pane state embedded inside [`crate::TuiApp`].
#[derive(Debug, Clone)]
pub struct TuiEditorState {
    pub rel_path: String,
    pub session: EditorSession,
    pub split_enabled: bool,
    pub secondary_path: Option<String>,
    pub macro_recording: bool,
    pub recorded_macro: Option<DeclarativeMacro>,
    pub status_message: String,
    pub dirty: bool,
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
            status_message,
            dirty: false,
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
            let after = self.session.cursors.clone();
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
        if !is_safe_hot_exit_rel_path(&self.rel_path) {
            return Err(TuiError::EditorError {
                detail: "unsafe hot-exit relative path".to_owned(),
            });
        }
        let bytes = self.session.buffer.to_bytes();
        if contains_secret_bytes(&bytes) {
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
        let restored_path = entry.path.unwrap_or(entry.doc_id);
        if !is_safe_hot_exit_rel_path(&restored_path) {
            return Err(TuiError::EditorError {
                detail: "unsafe hot-exit relative path".to_owned(),
            });
        }
        if contains_secret_bytes(&entry.delta_bytes) {
            return Err(TuiError::EditorError {
                detail: "hot-exit entry contains secret material".to_owned(),
            });
        }
        let buffer =
            RopeBuffer::from_bytes(&entry.delta_bytes).map_err(|e| TuiError::EditorError {
                detail: format!("hot-exit UTF-8 failed: {e}"),
            })?;
        self.rel_path = restored_path;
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
    fn hot_exit_blocks_ansi_and_invisible_split_secrets_and_unsafe_paths() {
        let dir =
            std::env::temp_dir().join(format!("srx-tui-hotexit-hardening-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut ansi_secret =
            TuiEditorState::open_text("sec.txt", "ghp_\x1b[31m1234567890abcdefghijklmnop");
        ansi_secret.dirty = true;
        assert!(
            !ansi_secret
                .save_hot_exit(&dir, "/profile/tui", 1_700_000_000_010)
                .unwrap_or(true)
        );

        let mut zwsp_secret =
            TuiEditorState::open_text("sec.txt", "ghp_\u{200B}1234567890abcdefghijklmnop");
        zwsp_secret.dirty = true;
        assert!(
            !zwsp_secret
                .save_hot_exit(&dir, "/profile/tui", 1_700_000_000_011)
                .unwrap_or(true)
        );

        let mut bad_path = TuiEditorState::open_text("../escape.txt", "hello");
        bad_path.dirty = true;
        assert!(
            bad_path
                .save_hot_exit(&dir, "/profile/tui", 1_700_000_000_012)
                .is_err()
        );

        assert!(!is_safe_hot_exit_rel_path("/etc/passwd"));
        assert!(!is_safe_hot_exit_rel_path("C:\\Windows\\win.ini"));
        assert!(!is_safe_hot_exit_rel_path("a\u{202E}b.txt"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
