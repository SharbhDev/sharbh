//! Converged SSH TUI editor state backed by `srx_editor::EditorSession` (`FF-175`, `FF-176`).
//!
//! Keeps `srx-editor` on `default-features = false` (zero C `tree-sitter`). Enforces a `4 MiB`
//! editable ceiling (`LargeFileMode` read-only above cap), `>= 100` column threshold for 2-pane
//! splits, compact `srx_kit::hotexit` recovery (`4 MiB`/buffer), and passive Sublime import.

use crate::app::TuiError;
use srx_editor::CharOffset;
use srx_editor::{
    ByteOffset, CompoundGotoQuery, CursorSelection, DeclarativeMacro, EditorMacroOp, EditorSession,
    FindError, MAX_MULTI_CURSOR_LIMIT, MAX_REPLACE_EXPANDED_COMPACT_BYTES, MAX_UNDO_BYTES,
    MultiCursorState, RopeBuffer, TextBuffer, TextEdit, build_regex_replace_edits,
    compute_streamed_blake3, find_regex_in_buffer,
};
use srx_kit::{
    HOT_EXIT_MAX_BUFFER_COMPACT_BYTES, HOT_EXIT_SCHEMA_VERSION, HotExitDeltaEntry, HotExitManifest,
    ImportReport, ImportedSublimeBundle, KeybindingRule, KeymapPreset, SafetyCapsuleLock,
    SublimeColorScheme, SublimeSnippet, import_sublime_color_scheme_jsonc,
    import_sublime_keymap_jsonc, import_sublime_macro_jsonc, import_sublime_project_jsonc,
    import_sublime_snippet_xml, load_sublime_bundle_file, parse_imported_sublime_bundle_toml,
    profile_hash_8hex, read_manifest_or_quarantine, write_manifest_atomic,
};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use std::path::Path;

/// Static default ESC disambiguation timeout in milliseconds (`50 ms`; `0` bypasses timeout).
pub const DEFAULT_ESC_TIMEOUT_MS: u64 = 50;

/// Minimum terminal column width required to display two split editor panes in `srx-tui`.
pub const TUI_SPLIT_MIN_COLS: u16 = 100;

/// Maximum editable buffer size in `srx-tui` before entering read-only `LargeFileMode` (`4 MiB`).
pub const TUI_MAX_EDITABLE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum byte length allowed for an editor relative path.
const MAX_EDITOR_REL_PATH_BYTES: usize = 1_024;

fn skip_csi_seq(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for c in chars.by_ref() {
        if ('@'..='~').contains(&c) {
            break;
        }
    }
}

fn skip_osc_seq(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if c == '\x07' || c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek().copied() == Some('\\') {
            let _ = chars.next();
            break;
        }
    }
}

fn skip_st_seq(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek().copied() == Some('\\') {
            let _ = chars.next();
            break;
        }
    }
}

fn strip_ansi_and_invisible(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    skip_csi_seq(&mut chars);
                }
                Some(']') => {
                    let _ = chars.next();
                    skip_osc_seq(&mut chars);
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    skip_st_seq(&mut chars);
                }
                Some(' '..='/') => {
                    while let Some(next) = chars.peek().copied() {
                        let _ = chars.next();
                        if !(' '..='/').contains(&next) {
                            break;
                        }
                    }
                }
                Some('0'..='~') => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            skip_csi_seq(&mut chars);
            continue;
        }
        if ch == '\u{009D}' {
            skip_osc_seq(&mut chars);
            continue;
        }
        if matches!(ch, '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}') {
            skip_st_seq(&mut chars);
            continue;
        }
        if srx_proto::is_invisible_format(ch) {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Parses a 64-character lowercase BLAKE3 hex digest into raw bytes.
fn parse_blake3_hex_64(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&bytes[i * 2..i * 2 + 2]).ok()?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn validate_editor_rel_path(path: &str) -> Result<(), TuiError> {
    if path.is_empty()
        || path.len() > MAX_EDITOR_REL_PATH_BYTES
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.contains('\0')
        || path.chars().any(srx_proto::is_invisible_or_control)
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(TuiError::EditorError {
            detail: "invalid editor relative path".to_owned(),
        });
    }
    Ok(())
}

/// Active inline keyboard bar mode inside [`TuiEditorState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuiEditorInputMode {
    #[default]
    Normal,
    Find,
    Replace,
    Goto,
}

const MAX_TUI_FIND_QUERY_BYTES: usize = 512;
const MAX_TUI_GOTO_QUERY_BYTES: usize = 256;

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
    pub imported_sublime_rules: Vec<KeybindingRule>,
    pub imported_sublime_snippets: Vec<SublimeSnippet>,
    pub imported_sublime_color_scheme: Option<SublimeColorScheme>,
    pub pending_chord: srx_kit::PendingChord,
    pub clipboard: Option<srx_editor::CopyCutPayload>,
    pub clipboard_history: Vec<srx_editor::CopyCutPayload>,
    pub indentation: srx_editor::IndentationStyle,
    pub word_wrap: bool,
    pub rulers: Vec<u16>,
    pub trim_trailing_whitespace_on_save: bool,
    pub ensure_newline_at_eof_on_save: bool,
    pub nav_history: srx_kit::NavHistory,
    pub modal: srx_editor::DefaultModalEngine,
    pub modal_undo_tree: srx_editor::UndoTree,
    pub scroll_line: usize,
    pub find_query: String,
    pub replace_text: String,
    pub input_mode: TuiEditorInputMode,
    pub goto_query: String,
    pub find_match_index: usize,
    pub find_case_sensitive: bool,
    pub find_whole_word: bool,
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

    /// Validates `rel_path` fail-closed before opening UTF-8 `text`.
    pub fn try_open_text(rel_path: &str, text: &str) -> Result<Self, TuiError> {
        validate_editor_rel_path(rel_path)?;
        Ok(Self::open_text(rel_path, text))
    }

    /// Opens UTF-8 `text` under `rel_path`, enabling read-only `LargeFileMode` above `4 MiB`.
    pub fn open_text(rel_path: impl Into<String>, text: &str) -> Self {
        let buffer = RopeBuffer::from_str(text);
        let indentation = srx_editor::detect_indentation(&buffer, 4);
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
            imported_sublime_rules: Vec::new(),
            imported_sublime_snippets: Vec::new(),
            imported_sublime_color_scheme: None,
            pending_chord: srx_kit::PendingChord::new(1500),
            clipboard: None,
            clipboard_history: Vec::new(),
            indentation,
            word_wrap: false,
            rulers: vec![80],
            trim_trailing_whitespace_on_save: false,
            ensure_newline_at_eof_on_save: false,
            nav_history: srx_kit::NavHistory::default(),
            modal: srx_editor::DefaultModalEngine::new(),
            modal_undo_tree: srx_editor::UndoTree::new(),
            scroll_line: 0,
            find_query: String::new(),
            replace_text: String::new(),
            input_mode: TuiEditorInputMode::Normal,
            goto_query: String::new(),
            find_match_index: 0,
            find_case_sensitive: false,
            find_whole_word: false,
            status_message,
            dirty: false,
            inline_edit: None,
            edit_ts_seq: 1,
        }
    }

    /// Opens a workspace file strictly beneath `workspace_root` using confined `srx-sys` reads.
    pub fn open_workspace_file(workspace_root: &Path, rel_path: &str) -> Result<Self, TuiError> {
        use srx_sys::OsFs as _;
        validate_editor_rel_path(rel_path)?;
        if crate::workspace::is_sensitive_path(rel_path) {
            return Err(TuiError::EditorError {
                detail: format!("refused to open sensitive path '{rel_path}'"),
            });
        }
        let confined =
            srx_sys::ConfinedDir::open(workspace_root).map_err(|e| TuiError::EditorError {
                detail: format!("open workspace root failed: {e}"),
            })?;
        let raw = srx_sys::NativeFs
            .read_capped_under(
                &confined,
                rel_path,
                TUI_MAX_EDITABLE_BYTES.saturating_add(1),
            )
            .map_err(|e| TuiError::EditorError {
                detail: format!("read '{rel_path}' failed: {e}"),
            })?;
        if (raw.len() as u64) > TUI_MAX_EDITABLE_BYTES {
            return Err(TuiError::EditorError {
                detail: format!("file '{rel_path}' exceeds 4 MiB editable limit"),
            });
        }
        let text = String::from_utf8(raw).map_err(|_| TuiError::EditorError {
            detail: format!("file '{rel_path}' is not valid UTF-8"),
        })?;
        Ok(Self::open_text(rel_path, &text))
    }

    /// Saves the active buffer atomically beneath `workspace_root`, blocking secrets fail-closed.
    pub fn save_to_disk(&mut self, workspace_root: &Path) -> Result<usize, TuiError> {
        use srx_sys::OsFs as _;
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "cannot save read-only LargeFileMode buffer".to_owned(),
            });
        }
        validate_editor_rel_path(&self.rel_path)?;
        if crate::workspace::is_sensitive_path(&self.rel_path) {
            return Err(TuiError::EditorError {
                detail: format!("refused to write sensitive path '{}'", self.rel_path),
            });
        }
        if self.trim_trailing_whitespace_on_save {
            let _ = self.trim_trailing_whitespace();
        }
        if self.ensure_newline_at_eof_on_save {
            let _ = self.ensure_final_newline();
        }
        let text = self.text();
        if matches!(
            LinearSecretMatcher::default().scan(text.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            self.status_message = "Save blocked: secret detected.".to_owned();
            return Err(TuiError::EditorError {
                detail: "save blocked: secret detected in buffer".to_owned(),
            });
        }
        let confined =
            srx_sys::ConfinedDir::open(workspace_root).map_err(|e| TuiError::EditorError {
                detail: format!("open workspace root failed: {e}"),
            })?;
        srx_sys::NativeFs
            .write_atomic_under(&confined, &self.rel_path, text.as_bytes())
            .map_err(|e| TuiError::EditorError {
                detail: format!("write '{}' failed: {e}", self.rel_path),
            })?;
        self.session.mark_saved();
        self.modal_undo_tree.mark_saved();
        self.dirty = false;
        let len = text.len();
        self.status_message = format!("Saved {} ({len} bytes).", self.rel_path);
        Ok(len)
    }

    /// Returns the active modal keymap mode (`Cua`, `Vim`, or `Helix`).
    pub fn keymap_mode(&self) -> srx_editor::KeymapMode {
        use srx_editor::ModalEngine as _;
        self.modal.mode()
    }

    /// Switches the modal keymap engine between CUA, Vim, and Helix.
    pub fn set_keymap_mode(&mut self, mode: srx_editor::KeymapMode) {
        use srx_editor::ModalEngine as _;
        self.modal.set_mode(mode);
        self.status_message = match mode {
            srx_editor::KeymapMode::Vim => "Keymap set to Vim.".to_owned(),
            srx_editor::KeymapMode::Helix => "Keymap set to Helix.".to_owned(),
            srx_editor::KeymapMode::Cua => "Keymap set to CUA.".to_owned(),
        };
    }

    /// Dispatches one modal keystroke when Vim or Helix mode is active.
    pub fn apply_modal_key(
        &mut self,
        key: &srx_editor::ModalKey,
    ) -> Result<srx_editor::ModalOutcome, TuiError> {
        if self.is_large_file_mode() {
            let msg = "Modal edit blocked in read-only LargeFileMode.".to_owned();
            self.status_message = msg.clone();
            return Err(TuiError::EditorError { detail: msg });
        }
        let out = self.modal.handle_key(
            key,
            &mut self.session.buffer,
            &mut self.session.cursors,
            &mut self.modal_undo_tree,
        );
        for edits in self.modal.take_last_key_edits() {
            self.session.bookmarks.adjust_for_edits(&edits);
        }
        if out.handled {
            if let Some(ref hint) = out.status_hint {
                self.status_message = hint.clone();
            }
            if out.dirty {
                self.dirty = !self.modal_undo_tree.is_at_saved_checkpoint();
            }
        }
        Ok(out)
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

    /// Inserts one line break at each caret in the line-ending style of the buffer.
    pub fn insert_newline(&mut self) -> Result<(), TuiError> {
        match self.session.buffer.encoding().line_ending {
            srx_editor::LineEnding::Lf => self.insert_str("\n"),
            srx_editor::LineEnding::Crlf => self.insert_str("\r\n"),
        }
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
        let (edits, after) = self
            .session
            .cursors
            .build_insert_edits(&self.session.buffer, text, text.chars().count())
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session
            .apply_edits("insert", edits, after, ts, true)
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

    /// Deletes active selections or one UTF-8 scalar before each cursor.
    pub fn backspace(&mut self) -> Result<bool, TuiError> {
        let (edits, after) = self
            .session
            .cursors
            .build_backspace_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(false);
        }
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session
            .apply_edits("backspace", edits, after, ts, true)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.dirty = true;
        Ok(true)
    }

    /// Deletes active selections or one UTF-8 scalar after each cursor.
    pub fn delete_forward(&mut self) -> Result<bool, TuiError> {
        let (edits, after) = self
            .session
            .cursors
            .build_delete_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(false);
        }
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session
            .apply_edits("delete", edits, after, ts, false)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.dirty = true;
        Ok(true)
    }

    /// Selects the entire buffer contents.
    pub fn select_all(&mut self) {
        self.session.cursors = MultiCursorState::select_all(&self.session.buffer);
        self.status_message = "Selected all text".to_owned();
    }

    /// Collapses multi-cursor or non-empty selections down to a single caret.
    pub fn collapse_selections_to_primary(&mut self) -> bool {
        let collapsed = self.session.cursors.collapse_to_primary();
        if collapsed {
            self.status_message = "Collapsed to single cursor".to_owned();
        }
        collapsed
    }

    /// Returns `true` when any active selection spans at least one character.
    pub fn has_non_empty_selection(&self) -> bool {
        self.session
            .cursors
            .selections
            .iter()
            .any(|s| !s.is_empty())
    }

    fn selected_single_line_seed(&self) -> Option<String> {
        let sel = self
            .session
            .cursors
            .selections
            .get(self.session.cursors.primary)
            .or_else(|| self.session.cursors.selections.first())?;
        if sel.is_empty() {
            return None;
        }
        let (start, end) = sel.ordered();
        let sb = self.session.buffer.char_to_byte(start).ok()?;
        let eb = self.session.buffer.char_to_byte(end).ok()?;
        let text = self.session.buffer.slice_utf8(sb..eb).ok()?;
        if text.is_empty() || text.contains('\n') || text.len() > MAX_TUI_FIND_QUERY_BYTES {
            return None;
        }
        Some(text)
    }

    /// Returns active in-buffer find matches respecting case/whole-word flags.
    pub fn find_matches(&self) -> Vec<srx_editor::BufferFindMatch> {
        if self.find_query.is_empty() || self.is_large_file_mode() {
            return Vec::new();
        }
        srx_editor::find_in_buffer(
            &self.session.buffer,
            &srx_editor::BufferFindOptions {
                query: self.find_query.clone(),
                case_sensitive: self.find_case_sensitive,
                whole_word: self.find_whole_word,
                selection_only: None,
                max_matches: 1_024,
            },
        )
    }

    fn select_find_match_at(&mut self, matches: &[srx_editor::BufferFindMatch], idx: usize) {
        let Some(hit) = matches.get(idx) else {
            return;
        };
        let start = self
            .session
            .buffer
            .byte_to_char(hit.range.start)
            .unwrap_or(CharOffset(0));
        let end = self
            .session
            .buffer
            .byte_to_char(hit.range.end)
            .unwrap_or(start);
        self.session.cursors = MultiCursorState::new(CursorSelection {
            anchor: start,
            head: end,
            preferred_col: None,
        });
    }

    fn sync_find_matches(&mut self, select_active: bool) -> usize {
        if self.find_query.is_empty() {
            self.find_match_index = 0;
            self.status_message = "Find: type to search".to_owned();
            return 0;
        }
        if self.is_large_file_mode() {
            self.find_match_index = 0;
            self.status_message = "Find disabled in LargeFileMode".to_owned();
            return 0;
        }
        let matches = self.find_matches();
        let total = matches.len();
        if total == 0 {
            self.find_match_index = 0;
            self.status_message = "Find: 0 matches".to_owned();
            return 0;
        }
        if self.find_match_index >= total {
            self.find_match_index = 0;
        }
        if select_active {
            self.select_find_match_at(&matches, self.find_match_index);
        }
        self.status_message = format!("Find: {}/{total}", self.find_match_index + 1);
        total
    }

    /// Opens the live keyboard Find bar (`Ctrl+F`), seeding from a single-line selection.
    pub fn open_find_bar(&mut self) {
        self.input_mode = TuiEditorInputMode::Find;
        if let Some(seed) = self.selected_single_line_seed() {
            self.find_query = seed;
            self.find_match_index = 0;
        }
        self.sync_find_matches(false);
    }

    /// Opens the live keyboard Replace bar (`Ctrl+H`), seeding `find_query` if empty.
    pub fn open_replace_bar(&mut self) {
        self.input_mode = TuiEditorInputMode::Replace;
        if self.find_query.is_empty()
            && let Some(seed) = self.selected_single_line_seed()
        {
            self.find_query = seed;
            self.find_match_index = 0;
        }
        let total = self.find_matches().len();
        self.status_message = if self.find_query.is_empty() {
            "Replace: enter replacement text".to_owned()
        } else if total == 0 {
            "Replace: 0 matches".to_owned()
        } else {
            format!(
                "Replace: {}/{total}",
                self.find_match_index.min(total - 1) + 1
            )
        };
    }

    /// Opens the live keyboard Goto bar (`Ctrl+G`).
    pub fn open_goto_bar(&mut self) {
        self.input_mode = TuiEditorInputMode::Goto;
        self.goto_query.clear();
        self.status_message = "Goto (:line, @symbol, #term)".to_owned();
    }

    /// Closes the active Find, Replace, or Goto bar and clears its query buffer.
    pub fn close_input_bar(&mut self) {
        match self.input_mode {
            TuiEditorInputMode::Find | TuiEditorInputMode::Replace => {
                self.find_query.clear();
                self.find_match_index = 0;
            }
            TuiEditorInputMode::Goto => {
                self.goto_query.clear();
            }
            TuiEditorInputMode::Normal => {}
        }
        self.input_mode = TuiEditorInputMode::Normal;
        self.status_message = "Ready".to_owned();
    }

    /// Appends a character to `find_query` and updates search-as-you-type selection.
    pub fn push_find_char(&mut self, ch: char) -> usize {
        if self.find_query.len().saturating_add(ch.len_utf8()) <= MAX_TUI_FIND_QUERY_BYTES {
            self.find_query.push(ch);
            self.find_match_index = 0;
        }
        self.sync_find_matches(true)
    }

    /// Removes the trailing character from `find_query` and refreshes match selection.
    pub fn pop_find_char(&mut self) -> usize {
        self.find_query.pop();
        self.find_match_index = 0;
        self.sync_find_matches(!self.find_query.is_empty())
    }

    /// Toggles case sensitivity for the live Find/Replace bar and re-syncs matches.
    pub fn toggle_find_case_sensitive(&mut self) -> usize {
        self.find_case_sensitive = !self.find_case_sensitive;
        self.find_match_index = 0;
        self.sync_find_matches(!self.find_query.is_empty())
    }

    /// Toggles whole-word matching for the live Find/Replace bar and re-syncs matches.
    pub fn toggle_find_whole_word(&mut self) -> usize {
        self.find_whole_word = !self.find_whole_word;
        self.find_match_index = 0;
        self.sync_find_matches(!self.find_query.is_empty())
    }

    /// Appends a character to `replace_text` within the `512`-byte cap.
    pub fn push_replace_char(&mut self, ch: char) {
        if self.replace_text.len().saturating_add(ch.len_utf8()) <= MAX_TUI_FIND_QUERY_BYTES {
            self.replace_text.push(ch);
        }
    }

    /// Removes the trailing character from `replace_text`.
    pub fn pop_replace_char(&mut self) {
        self.replace_text.pop();
    }

    /// Appends a character to `goto_query` within the `256`-byte cap.
    pub fn push_goto_char(&mut self, ch: char) {
        if self.goto_query.len().saturating_add(ch.len_utf8()) <= MAX_TUI_GOTO_QUERY_BYTES {
            self.goto_query.push(ch);
        }
    }

    /// Removes the trailing character from `goto_query`.
    pub fn pop_goto_char(&mut self) {
        self.goto_query.pop();
    }

    /// Cycles to the next find match with wrap-around and selects it.
    pub fn find_next_match(&mut self) -> Option<(usize, usize)> {
        let matches = self.find_matches();
        let total = matches.len();
        if total == 0 {
            self.find_match_index = 0;
            self.status_message = if self.find_query.is_empty() {
                "Find: query empty".to_owned()
            } else {
                "Find: 0 matches".to_owned()
            };
            return None;
        }
        self.find_match_index = (self.find_match_index + 1) % total;
        self.select_find_match_at(&matches, self.find_match_index);
        self.status_message = format!("Find: {}/{total}", self.find_match_index + 1);
        Some((self.find_match_index + 1, total))
    }

    /// Cycles to the previous find match with wrap-around and selects it.
    pub fn find_prev_match(&mut self) -> Option<(usize, usize)> {
        let matches = self.find_matches();
        let total = matches.len();
        if total == 0 {
            self.find_match_index = 0;
            self.status_message = if self.find_query.is_empty() {
                "Find: query empty".to_owned()
            } else {
                "Find: 0 matches".to_owned()
            };
            return None;
        }
        self.find_match_index = if self.find_match_index == 0 {
            total - 1
        } else {
            self.find_match_index - 1
        };
        self.select_find_match_at(&matches, self.find_match_index);
        self.status_message = format!("Find: {}/{total}", self.find_match_index + 1);
        Some((self.find_match_index + 1, total))
    }

    /// Converts all active find matches into multi-cursor selections (`Alt+Enter` Find All).
    pub fn select_all_find_matches_as_cursors(&mut self) -> usize {
        let matches = self.find_matches();
        if matches.is_empty() {
            self.status_message = "Find All: 0 matches".to_owned();
            return 0;
        }
        let mut sels = Vec::with_capacity(matches.len().min(MAX_MULTI_CURSOR_LIMIT));
        for hit in matches.into_iter().take(MAX_MULTI_CURSOR_LIMIT) {
            let start = self
                .session
                .buffer
                .byte_to_char(hit.range.start)
                .unwrap_or(CharOffset(0));
            let end = self
                .session
                .buffer
                .byte_to_char(hit.range.end)
                .unwrap_or(start);
            sels.push(CursorSelection {
                anchor: start,
                head: end,
                preferred_col: None,
            });
        }
        let mut state = MultiCursorState {
            selections: sels,
            primary: 0,
        };
        state.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let count = state.selections.len();
        self.session.cursors = state;
        self.input_mode = TuiEditorInputMode::Normal;
        self.find_query.clear();
        self.find_match_index = 0;
        self.status_message = format!("Find All: {count} cursor(s)");
        count
    }

    /// Replaces the currently indexed find match with `replace_text` as a single undoable edit.
    pub fn replace_current_find_match(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Replace blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let matches = self.find_matches();
        if matches.is_empty() {
            self.status_message = "Replace: 0 matches".to_owned();
            return Ok(false);
        }
        if self.find_match_index >= matches.len() {
            self.find_match_index = 0;
        }
        let hit = &matches[self.find_match_index];
        let start_char = self
            .session
            .buffer
            .byte_to_char(hit.range.start)
            .unwrap_or(CharOffset(0));
        let end_char = CharOffset(
            start_char
                .0
                .saturating_add(self.replace_text.chars().count() as u64),
        );
        let edit = TextEdit {
            range: hit.range.clone(),
            replacement: self.replace_text.clone(),
        };
        let after = MultiCursorState::new(CursorSelection::caret(end_char));
        self.apply_line_op_edits("replace_one", vec![edit], after)?;
        let remaining = self.find_matches();
        if remaining.is_empty() {
            self.find_match_index = 0;
            self.status_message = "Replaced last match".to_owned();
        } else {
            if self.find_match_index >= remaining.len() {
                self.find_match_index = 0;
            }
            self.select_find_match_at(&remaining, self.find_match_index);
            self.status_message = format!(
                "Replaced (next {}/{})",
                self.find_match_index + 1,
                remaining.len()
            );
        }
        Ok(true)
    }

    /// Submits `goto_query`, normalizing bare ASCII digits to `:line`.
    pub fn submit_goto_bar(&mut self) -> Result<String, TuiError> {
        let trimmed = self.goto_query.trim().to_owned();
        let normalized = if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            format!(":{trimmed}")
        } else {
            trimmed
        };
        self.goto_query.clear();
        self.input_mode = TuiEditorInputMode::Normal;
        if normalized.is_empty() {
            self.status_message = "Ready".to_owned();
            return Ok("Ready".to_owned());
        }
        self.goto_compound(&normalized)
    }

    fn line_char_bounds(&self, line_idx: u64, line_count: u64) -> (u64, u64) {
        let Some(range) = self.session.buffer.line_byte_range(line_idx) else {
            let end = self.session.buffer.len_chars().0;
            return (end, end);
        };
        let start = self
            .session
            .buffer
            .byte_to_char(range.start)
            .map_or(0, |c| c.0);
        let mut end = self
            .session
            .buffer
            .byte_to_char(range.end)
            .map_or(start, |c| c.0);
        if line_idx + 1 < line_count && end > start {
            end = end.saturating_sub(1);
        }
        (start, end)
    }

    /// Moves every cursor horizontally by one character (or collapses an active selection).
    pub fn move_horizontal(&mut self, forward: bool, extend: bool) -> bool {
        let max_char = self.session.buffer.len_chars().0;
        let mut changed = false;
        let mut next = Vec::with_capacity(self.session.cursors.selections.len());
        for sel in &self.session.cursors.selections {
            let (new_anchor, new_head) = if !extend && !sel.is_empty() {
                let (s, e) = sel.ordered();
                let pos = if forward { e } else { s };
                (pos, pos)
            } else {
                let target = if forward {
                    sel.head.0.saturating_add(1).min(max_char)
                } else {
                    sel.head.0.saturating_sub(1)
                };
                let head = CharOffset(target);
                let anchor = if extend { sel.anchor } else { head };
                (anchor, head)
            };
            if new_anchor != sel.anchor || new_head != sel.head {
                changed = true;
            }
            next.push(CursorSelection {
                anchor: new_anchor,
                head: new_head,
                preferred_col: None,
            });
        }
        if changed {
            let mut state = MultiCursorState {
                selections: next,
                primary: self.session.cursors.primary,
            };
            state.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
            self.session.cursors = state;
        }
        changed
    }

    /// Moves every cursor vertically by one line, preserving character column.
    pub fn move_vertical(&mut self, down: bool, extend: bool) -> bool {
        let line_count = self.session.buffer.len_lines().max(1);
        let mut changed = false;
        let mut next = Vec::with_capacity(self.session.cursors.selections.len());
        for sel in &self.session.cursors.selections {
            let head_byte = self
                .session
                .buffer
                .char_to_byte(sel.head)
                .unwrap_or(ByteOffset(0));
            let cur_line = self.session.buffer.byte_to_line(head_byte).unwrap_or(0);
            let (cur_start, _) = self.line_char_bounds(cur_line, line_count);
            let cur_col = sel.head.0.saturating_sub(cur_start);
            let pref = sel.preferred_col.unwrap_or(cur_col as u32);
            let target_line = if down {
                cur_line.saturating_add(1).min(line_count.saturating_sub(1))
            } else {
                cur_line.saturating_sub(1)
            };
            let (t_start, t_end) = self.line_char_bounds(target_line, line_count);
            let new_head = CharOffset(t_start.saturating_add(u64::from(pref)).min(t_end));
            let new_anchor = if extend { sel.anchor } else { new_head };
            if new_anchor != sel.anchor || new_head != sel.head {
                changed = true;
            }
            next.push(CursorSelection {
                anchor: new_anchor,
                head: new_head,
                preferred_col: Some(pref),
            });
        }
        if changed {
            let mut state = MultiCursorState {
                selections: next,
                primary: self.session.cursors.primary,
            };
            state.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
            self.session.cursors = state;
        }
        changed
    }

    /// Moves every cursor to smart line start (`Home`) or line end (`End`).
    pub fn move_line_boundary(&mut self, to_end: bool, extend: bool) -> bool {
        let line_count = self.session.buffer.len_lines().max(1);
        let mut changed = false;
        let mut next = Vec::with_capacity(self.session.cursors.selections.len());
        for sel in &self.session.cursors.selections {
            let head_byte = self
                .session
                .buffer
                .char_to_byte(sel.head)
                .unwrap_or(ByteOffset(0));
            let cur_line = self.session.buffer.byte_to_line(head_byte).unwrap_or(0);
            let (l_start, l_end) = self.line_char_bounds(cur_line, line_count);
            let target = if to_end {
                l_end
            } else {
                let first_non_ws = self
                    .session
                    .buffer
                    .line_utf8(cur_line)
                    .map(|s| {
                        s.trim_end_matches(['\r', '\n'])
                            .chars()
                            .take_while(|c| *c == ' ' || *c == '\t')
                            .count() as u64
                    })
                    .unwrap_or(0);
                let indent_pos = l_start.saturating_add(first_non_ws).min(l_end);
                if sel.head.0 == indent_pos {
                    l_start
                } else {
                    indent_pos
                }
            };
            let new_head = CharOffset(target);
            let new_anchor = if extend { sel.anchor } else { new_head };
            if new_anchor != sel.anchor || new_head != sel.head {
                changed = true;
            }
            next.push(CursorSelection {
                anchor: new_anchor,
                head: new_head,
                preferred_col: None,
            });
        }
        if changed {
            let mut state = MultiCursorState {
                selections: next,
                primary: self.session.cursors.primary,
            };
            state.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
            self.session.cursors = state;
        }
        changed
    }

    fn apply_line_op_edits(
        &mut self,
        label: &str,
        edits: Vec<TextEdit>,
        after: MultiCursorState,
    ) -> Result<(), TuiError> {
        if edits.is_empty() {
            return Ok(());
        }
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session
            .apply_edits(label, edits, after, ts, false)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.dirty = true;
        Ok(())
    }

    /// Toggles line comments across all touched lines using the file's comment prefix.
    pub fn toggle_line_comment(&mut self) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Comment toggle blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let prefix = srx_editor::comment_prefix_for_path(&self.rel_path);
        let (edits, after) = self
            .session
            .cursors
            .build_toggle_comment_edits(&self.session.buffer, prefix)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.toggle_comment", edits, after)
    }

    /// Toggles block comments across all active selections using file-specific delimiters.
    pub fn toggle_block_comment(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Block comment toggle blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (open, close) = srx_editor::block_comment_delimiters_for_path(&self.rel_path);
        let (edits, after) = self
            .session
            .cursors
            .build_toggle_block_comment_edits(&self.session.buffer, open, close)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_line_op_edits("editor.toggle_block_comment", edits, after)?;
        Ok(true)
    }

    /// Deletes one word (or subword) left or right at each caret, or deletes non-empty selections.
    pub fn delete_word(&mut self, forward: bool, subword: bool) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Delete word blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_delete_word_edits(&self.session.buffer, forward, subword)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_line_op_edits("editor.delete_word", edits, after)?;
        Ok(true)
    }

    /// Sets `find_query` from the primary selection or word under caret.
    pub fn use_selection_for_find(&mut self) -> Option<String> {
        let target = self
            .session
            .cursors
            .extract_find_target(&self.session.buffer)
            .ok()
            .flatten()?;
        self.find_query = target.clone();
        self.status_message = format!("Find target '{target}'.");
        Some(target)
    }

    /// Sets `replace_text` from the primary selection or word under caret (secret-checked).
    pub fn use_selection_for_replace(&mut self) -> Result<Option<String>, TuiError> {
        let Some(target) = self
            .session
            .cursors
            .extract_find_target(&self.session.buffer)
            .ok()
            .flatten()
        else {
            return Ok(None);
        };
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(target.as_bytes()) {
            return Err(TuiError::EditorError {
                detail: "Secret blocked in replace target.".to_owned(),
            });
        }
        self.replace_text = target.clone();
        self.status_message = format!("Replace target '{target}'.");
        Ok(Some(target))
    }

    /// Turns every bookmark anchor in the active buffer into a multi-cursor caret.
    pub fn select_all_bookmarks(&mut self) -> usize {
        let anchors = self.session.bookmarks.list();
        if anchors.is_empty() {
            return 0;
        }
        let max_bytes = self.session.buffer.len_bytes().0;
        let mut sels = Vec::with_capacity(anchors.len().min(MAX_MULTI_CURSOR_LIMIT));
        for anchor in anchors.into_iter().take(MAX_MULTI_CURSOR_LIMIT) {
            let clamped = ByteOffset(anchor.offset.0.min(max_bytes));
            if let Ok(ch) = self.session.buffer.byte_to_char(clamped) {
                sels.push(CursorSelection::caret(ch));
            }
        }
        if sels.is_empty() {
            return 0;
        }
        let mut state = MultiCursorState {
            selections: sels,
            primary: 0,
        };
        state.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
        let count = state.selections.len();
        self.session.cursors = state;
        self.status_message = format!("Selected {count} bookmark cursor(s).");
        count
    }

    /// Creates rectangular column-box multi-cursor selections across lines and columns.
    pub fn column_box_select(
        &mut self,
        start_line: u64,
        end_line: u64,
        start_col: usize,
        end_col: usize,
    ) -> Result<usize, TuiError> {
        let state = MultiCursorState::column_box_select(
            &self.session.buffer,
            start_line,
            end_line,
            start_col,
            end_col,
            MAX_MULTI_CURSOR_LIMIT,
        )
        .map_err(|e| TuiError::EditorError {
            detail: e.to_string(),
        })?;
        let count = state.selections.len();
        self.session.cursors = state;
        Ok(count)
    }

    /// Duplicates each selection in place, or each empty caret's full line below.
    pub fn duplicate_line_or_selection(&mut self) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Duplicate blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_duplicate_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.duplicate", edits, after)
    }

    /// Deletes all full lines touched by any cursor or selection.
    pub fn delete_line(&mut self) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Delete line blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_delete_line_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.delete_line", edits, after)
    }

    /// Swaps each contiguous block of touched lines up or down by one line.
    pub fn swap_lines(&mut self, move_up: bool) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Swap lines blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_swap_lines_edits(&self.session.buffer, move_up)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.swap_lines", edits, after)
    }

    /// Inserts an indented blank line before or after each touched line.
    pub fn insert_line(&mut self, before: bool) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Insert line blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_insert_line_edits(&self.session.buffer, before)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.insert_line", edits, after)
    }

    /// Indents or outdents all touched lines by four spaces.
    pub fn indent_lines(&mut self, indent: bool) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Indent blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let indent_unit = self.indentation.indent_unit();
        let (edits, after) = self
            .session
            .cursors
            .build_indent_edits(&self.session.buffer, indent, &indent_unit)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.indent_lines", edits, after)
    }

    /// Joins each selection's lines (or current and next line) with a single space.
    pub fn join_lines(&mut self) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Join lines blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_join_lines_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.join_lines", edits, after)
    }

    /// Converts leading indentation between spaces and hard tabs.
    pub fn convert_indentation(&mut self, to_spaces: bool) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Convert indentation blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let edits = srx_editor::build_convert_indentation_edits(
            &self.session.buffer,
            to_spaces,
            self.indentation.tab_size,
        )
        .map_err(|e| TuiError::EditorError {
            detail: e.to_string(),
        })?;
        let count = edits.len();
        self.indentation.use_spaces = to_spaces;
        if count > 0 {
            let after =
                clamp_tui_cursors_after_edits(&self.session.buffer, &self.session.cursors, &edits);
            self.apply_line_op_edits("editor.convert_indentation", edits, after)?;
        }
        self.status_message = format!(
            "Indentation: {} ({count} line(s) updated).",
            self.indentation.label()
        );
        Ok(count)
    }

    /// Detects indentation style from the current buffer content.
    pub fn detect_indentation(&mut self) -> srx_editor::IndentationStyle {
        let detected =
            srx_editor::detect_indentation(&self.session.buffer, self.indentation.tab_size);
        self.indentation = detected;
        self.status_message = format!("Detected indentation: {}.", detected.label());
        detected
    }

    /// Switches buffer line-ending mode (`LF` or `CRLF`).
    pub fn set_line_ending(
        &mut self,
        line_ending: srx_editor::LineEnding,
    ) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Line ending conversion blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let changed = self
            .session
            .buffer
            .set_line_ending(line_ending)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if changed {
            self.dirty = true;
        }
        self.status_message = format!("Line ending: {line_ending:?}.");
        Ok(changed)
    }

    /// Trims trailing ASCII spaces and tabs from every line.
    pub fn trim_trailing_whitespace(&mut self) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Trim trailing whitespace blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let edits = srx_editor::build_trim_trailing_whitespace_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        let count = edits.len();
        if count > 0 {
            let after =
                clamp_tui_cursors_after_edits(&self.session.buffer, &self.session.cursors, &edits);
            self.apply_line_op_edits("editor.trim_trailing_whitespace", edits, after)?;
        }
        self.status_message = format!("Trimmed trailing whitespace on {count} line(s).");
        Ok(count)
    }

    /// Appends a matching final line ending when the buffer is non-empty and lacks one.
    pub fn ensure_final_newline(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Ensure final newline blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let Some(edit) = srx_editor::build_ensure_final_newline_edit(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?
        else {
            return Ok(false);
        };
        let edits = vec![edit];
        let after =
            clamp_tui_cursors_after_edits(&self.session.buffer, &self.session.cursors, &edits);
        self.apply_line_op_edits("editor.ensure_final_newline", edits, after)?;
        self.status_message = "Added final newline.".to_owned();
        Ok(true)
    }

    /// Toggles soft word wrap inside the TUI editor pane.
    pub fn toggle_word_wrap(&mut self) -> bool {
        self.word_wrap = !self.word_wrap;
        self.status_message = format!(
            "Word wrap {}.",
            if self.word_wrap {
                "enabled"
            } else {
                "disabled"
            }
        );
        self.word_wrap
    }

    /// Returns all 0-based line indices containing any cursor or spanned by a selection.
    pub fn active_cursor_lines(&self) -> std::collections::BTreeSet<usize> {
        self.session
            .cursors
            .touched_lines(&self.session.buffer)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|ln| usize::try_from(ln).ok())
            .collect()
    }

    /// Expands every selection to full line(s), advancing by one line on repeat presses.
    pub fn expand_selection_to_line(&mut self) -> bool {
        self.session
            .cursors
            .expand_selection_to_line(&self.session.buffer)
            .unwrap_or(false)
    }

    /// Expands every selection to contiguous lines with equal or deeper indentation.
    pub fn expand_selection_to_indentation(&mut self) -> bool {
        self.session
            .cursors
            .expand_selection_to_indentation(&self.session.buffer)
            .unwrap_or(false)
    }

    /// Inverts all non-empty selected character spans across the active buffer.
    pub fn invert_selection(&mut self) -> bool {
        self.session
            .cursors
            .invert_selection(&self.session.buffer)
            .unwrap_or(false)
    }

    /// Expands every selection to its enclosing contiguous paragraph.
    pub fn expand_selection_to_paragraph(&mut self) -> bool {
        self.session
            .cursors
            .expand_selection_to_paragraph(&self.session.buffer)
            .unwrap_or(false)
    }

    /// Replaces each selection in ascending order with `start + i * step`.
    pub fn insert_sequence(&mut self, start: i64, step: i64) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Sequence numbering blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_insert_sequence_edits(&self.session.buffer, start, step)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_line_op_edits("editor.insert_sequence", edits, after)?;
        Ok(true)
    }

    /// Captures all active caret offsets as Sublime marks.
    pub fn set_mark(&mut self) -> usize {
        self.session.marks = self.session.cursors.capture_marks();
        let count = self.session.marks.len();
        self.status_message = format!("Set mark ({count} cursor(s)).");
        count
    }

    /// Extends each selection anchor to its paired Sublime mark.
    pub fn select_to_mark(&mut self) -> bool {
        let changed = self
            .session
            .cursors
            .select_to_marks(&self.session.buffer, &self.session.marks);
        self.status_message = if changed {
            "Selected to mark.".to_owned()
        } else {
            "No mark set.".to_owned()
        };
        changed
    }

    /// Swaps each caret with its paired Sublime mark.
    pub fn swap_with_mark(&mut self) -> bool {
        let changed = self
            .session
            .cursors
            .swap_with_marks(&self.session.buffer, &mut self.session.marks);
        self.status_message = if changed {
            "Swapped cursor with mark.".to_owned()
        } else {
            "No mark set.".to_owned()
        };
        changed
    }

    /// Deletes from each caret to its paired Sublime mark and clears marks.
    pub fn delete_to_mark(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Delete to mark blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let Some((edits, after)) = self
            .session
            .cursors
            .build_delete_to_marks_edits(&self.session.buffer, &self.session.marks)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?
        else {
            return Ok(false);
        };
        self.session.marks.clear();
        self.apply_line_op_edits("editor.delete_to_mark", edits, after)?;
        Ok(true)
    }

    /// Clears all stored Sublime marks.
    pub fn clear_mark(&mut self) -> bool {
        let had = !self.session.marks.is_empty();
        self.session.marks.clear();
        self.status_message = if had {
            "Cleared mark.".to_owned()
        } else {
            "No mark to clear.".to_owned()
        };
        had
    }

    /// Pastes the internal clipboard across cursors while matching target line indentation.
    pub fn paste_and_indent_clipboard(&mut self) -> Result<(), TuiError> {
        let Some(payload) = self.clipboard.clone() else {
            return Ok(());
        };
        self.paste_and_indent_at_cursors(&payload.text)
    }

    /// Pastes `clipboard` across cursors while re-indenting multi-line content to the target line.
    pub fn paste_and_indent_at_cursors(&mut self, clipboard: &str) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Paste blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(clipboard.as_bytes()) {
            return Err(TuiError::EditorError {
                detail: "Paste blocked: secret token detected.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_paste_and_indent_edits(&self.session.buffer, clipboard)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.paste_and_indent", edits, after)
    }

    /// Inserts the closing HTML/XML/JSX tag matching the innermost unclosed open tag.
    pub fn close_tag(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Close tag blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let Some((edits, after)) = self
            .session
            .cursors
            .build_close_tag_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?
        else {
            return Ok(false);
        };
        self.apply_line_op_edits("editor.close_tag", edits, after)?;
        Ok(true)
    }

    /// Returns the active wrap column derived from the first configured ruler (default `80`).
    #[must_use]
    pub fn active_wrap_width(&self) -> usize {
        self.rulers
            .first()
            .copied()
            .map(usize::from)
            .unwrap_or(80)
            .clamp(1, 500)
    }

    /// Sets the active ruler column (or clears all rulers when `None`).
    pub fn set_ruler_column(&mut self, col: Option<u16>) {
        match col {
            Some(c) => {
                let clamped = c.clamp(1, 500);
                self.rulers = vec![clamped];
                self.status_message = format!("Ruler set to column {clamped}.");
            }
            None => {
                self.rulers.clear();
                self.status_message = "Rulers cleared.".to_owned();
            }
        }
    }

    /// Wraps each selection in `<tag>...</tag>` with paired tag-name selections.
    pub fn wrap_with_tag(&mut self, tag: &str) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Wrap with tag blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_wrap_with_tag_edits(&self.session.buffer, tag)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.wrap_with_tag", edits, after)
    }

    /// Swaps `anchor` and `head` on every non-empty selection.
    pub fn flip_selections(&mut self) -> bool {
        let flipped = self.session.cursors.flip_selections();
        self.status_message = if flipped {
            "Flipped selection anchor and head.".to_owned()
        } else {
            "No non-empty selection to flip.".to_owned()
        };
        flipped
    }

    /// Aligns multi-line cursors with spaces to the rightmost column.
    pub fn align_cursors(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Align cursors blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let Some((edits, after)) = self
            .session
            .cursors
            .build_align_cursors_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?
        else {
            return Ok(false);
        };
        self.apply_line_op_edits("editor.align_cursors", edits, after)?;
        Ok(true)
    }

    /// Increments or decrements integers at every cursor/selection by `step`.
    pub fn increment_number(&mut self, step: i64) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Number adjustment blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let Some((edits, after)) = self
            .session
            .cursors
            .build_increment_number_edits(&self.session.buffer, step)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?
        else {
            return Ok(false);
        };
        self.apply_line_op_edits("editor.increment_number", edits, after)?;
        Ok(true)
    }

    /// Evaluates arithmetic expressions across selections or substitutes `x` and cursor index `i`.
    pub fn evaluate_arithmetic(&mut self, override_expr: Option<&str>) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Arithmetic blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let Some((edits, after)) = self
            .session
            .cursors
            .build_arithmetic_edits(&self.session.buffer, override_expr)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?
        else {
            return Ok(false);
        };
        self.apply_line_op_edits("editor.evaluate_arithmetic", edits, after)?;
        Ok(true)
    }

    /// Applies a pure-Rust Base64, URL, or HTML text codec across selections.
    pub fn transform_text_codec(&mut self, op: srx_editor::TextCodecOp) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Text codec blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_text_codec_edits(&self.session.buffer, op)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_line_op_edits("editor.text_codec", edits, after)?;
        Ok(true)
    }

    /// Expands every selection to its enclosing word (or punctuation run).
    pub fn expand_selection_to_word(&mut self) -> bool {
        self.session
            .cursors
            .expand_selection_to_word(&self.session.buffer)
            .unwrap_or(false)
    }

    /// Strips leading spaces and tabs from every line.
    pub fn trim_leading_whitespace(&mut self) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Trim leading whitespace blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let edits =
            srx_editor::build_trim_leading_whitespace_edits(&self.session.buffer).map_err(|e| {
                TuiError::EditorError {
                    detail: e.to_string(),
                }
            })?;
        let count = edits.len();
        if count > 0 {
            let after = self.session.cursors.clone();
            self.apply_line_op_edits("editor.trim_leading_whitespace", edits, after)?;
        }
        Ok(count)
    }

    /// Removes the most recently added secondary cursor.
    pub fn pop_last_cursor(&mut self) -> bool {
        let popped = self.session.cursors.pop_last_cursor();
        self.status_message = if popped {
            "Removed last cursor.".to_owned()
        } else {
            "Only one cursor active.".to_owned()
        };
        popped
    }

    /// Computes line, word, character, and byte counts for the selection(s) or full document.
    pub fn word_count(&mut self) -> Result<srx_editor::TextStats, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Word count unavailable in read-only LargeFileMode.".to_owned(),
            });
        }
        let stats = self
            .session
            .cursors
            .compute_text_stats(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.status_message = stats.format_summary();
        Ok(stats)
    }

    /// Cycles enclosing quotes (`"` -> `'` -> `` ` `` -> `"`) for each cursor/selection.
    pub fn cycle_quotes(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Cycle quotes blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_cycle_quotes_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_line_op_edits("editor.cycle_quotes", edits, after)?;
        Ok(true)
    }

    /// Collapses runs of horizontal whitespace into single spaces.
    pub fn collapse_whitespace(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Collapse whitespace blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_collapse_whitespace_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_line_op_edits("editor.collapse_whitespace", edits, after)?;
        Ok(true)
    }

    /// Deletes every bookmarked line and clears the deleted bookmark anchors.
    pub fn delete_bookmarked_lines(&mut self) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Delete bookmarked lines blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, deleted) = srx_editor::build_delete_bookmarked_lines_edits(
            &self.session.buffer,
            &self.session.bookmarks,
        )
        .map_err(|e| TuiError::EditorError {
            detail: e.to_string(),
        })?;
        if edits.is_empty() {
            return Ok(0);
        }
        let after = self.session.cursors.clone();
        self.apply_line_op_edits("editor.delete_bookmarked_lines", edits, after)?;
        self.session.bookmarks.clear();
        Ok(deleted)
    }

    /// Replaces bookmarks with one anchor on each previously unbookmarked line.
    pub fn invert_bookmarks(&mut self) -> usize {
        let count = srx_editor::invert_bookmarks_in_buffer(
            &self.session.buffer,
            &mut self.session.bookmarks,
        );
        self.status_message = format!("Inverted bookmarks ({count} active).");
        count
    }

    /// Removes the innermost matching delimiter pair around each selection.
    pub fn unwrap_delimiters(&mut self) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Unwrap delimiters blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_unwrap_delimiters_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(0);
        }
        let pairs = edits.len() / 2;
        self.apply_line_op_edits("editor.unwrap_delimiters", edits, after)?;
        Ok(pairs)
    }

    /// Toggles recognized opposite word pairs at each selection or caret.
    pub fn toggle_word(&mut self) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Toggle word blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_toggle_word_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.apply_line_op_edits("editor.toggle_word", edits, after)?;
        Ok(count)
    }

    /// Sorts or reverses non-overlapping multi-cursor selection texts.
    pub fn sort_selections(&mut self, reverse: bool) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Sort selections blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_sort_selections_edits(&self.session.buffer, reverse)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        let label = if reverse {
            "editor.reverse_selections"
        } else {
            "editor.sort_selections"
        };
        self.apply_line_op_edits(label, edits, after)?;
        Ok(count)
    }

    /// Deletes every unbookmarked line (no-op when bookmarks are empty) and re-anchors remaining lines.
    pub fn delete_unbookmarked_lines(&mut self) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Delete unbookmarked lines blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, deleted) = srx_editor::build_delete_unbookmarked_lines_edits(
            &self.session.buffer,
            &self.session.bookmarks,
        )
        .map_err(|e| TuiError::EditorError {
            detail: e.to_string(),
        })?;
        if edits.is_empty() {
            return Ok(0);
        }
        let after = self.session.cursors.clone();
        self.apply_line_op_edits("editor.delete_unbookmarked_lines", edits, after)?;
        let _ = srx_editor::reanchor_bookmarks_on_all_lines(
            &self.session.buffer,
            &mut self.session.bookmarks,
        );
        Ok(deleted)
    }

    /// Toggles a trailing `suffix` character (e.g. `,` or `;`) on every non-blank touched line.
    pub fn toggle_line_suffix(&mut self, suffix: char) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Toggle line suffix blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_toggle_line_suffix_edits(&self.session.buffer, suffix)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        let label = if suffix == ',' {
            "editor.toggle_trailing_comma"
        } else {
            "editor.toggle_trailing_semicolon"
        };
        self.apply_line_op_edits(label, edits, after)?;
        Ok(count)
    }

    /// Aligns the first standalone `delim` (`=` or `:`) across touched or contiguous lines.
    pub fn align_on_delimiter(&mut self, delim: char) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Align on delimiter blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_align_on_delimiter_edits(&self.session.buffer, delim)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        let label = if delim == '=' {
            "editor.align_on_equals"
        } else {
            "editor.align_on_colon"
        };
        self.apply_line_op_edits(label, edits, after)?;
        Ok(count)
    }

    /// Copies all bookmarked lines into the TUI clipboard after secret scanning.
    pub fn copy_bookmarked_lines(&mut self) -> Result<usize, TuiError> {
        let (text, count) = srx_editor::build_extract_bookmarked_lines_text(
            &self.session.buffer,
            &self.session.bookmarks,
        )
        .map_err(|e| TuiError::EditorError {
            detail: e.to_string(),
        })?;
        if count == 0 {
            self.status_message = "No bookmarked lines to copy.".to_owned();
            return Ok(0);
        }
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(text.as_bytes()) {
            return Err(TuiError::EditorError {
                detail: "Copy blocked: secret token detected.".to_owned(),
            });
        }
        self.clipboard = Some(srx_editor::CopyCutPayload {
            text,
            whole_line: true,
        });
        self.status_message = format!("Copied {count} bookmarked line(s).");
        Ok(count)
    }

    /// Removes secondary cursors whose selected text duplicates an earlier selection.
    pub fn unique_selections(&mut self) -> Result<usize, TuiError> {
        let dropped = self
            .session
            .cursors
            .deduplicate_selections_by_text(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.status_message = if dropped == 0 {
            "All selections are unique.".to_owned()
        } else {
            format!("Removed {dropped} duplicate selection(s).")
        };
        Ok(dropped)
    }

    /// Cycles enclosing brackets (`()` -> `[]` -> `{}` -> `()`) for each cursor or selection.
    pub fn cycle_brackets(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Cycle brackets blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_cycle_brackets_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            self.status_message = "No enclosing brackets found.".to_owned();
            return Ok(false);
        }
        self.apply_line_op_edits("editor.cycle_brackets", edits, after)?;
        self.status_message = "Cycled enclosing brackets.".to_owned();
        Ok(true)
    }

    /// Shrinks each non-empty selection to remove leading and trailing whitespace.
    pub fn trim_selections(&mut self) -> Result<usize, TuiError> {
        let trimmed = self
            .session
            .cursors
            .trim_selections_whitespace(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.status_message = if trimmed == 0 {
            "No selections needed trimming.".to_owned()
        } else {
            format!("Trimmed {trimmed} selection(s).")
        };
        Ok(trimmed)
    }

    /// Cuts all bookmarked lines into the TUI clipboard after secret scanning and before deletion.
    pub fn cut_bookmarked_lines(&mut self) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Cut bookmarked lines blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (text, count) = srx_editor::build_extract_bookmarked_lines_text(
            &self.session.buffer,
            &self.session.bookmarks,
        )
        .map_err(|e| TuiError::EditorError {
            detail: e.to_string(),
        })?;
        if count == 0 {
            self.status_message = "No bookmarked lines to cut.".to_owned();
            return Ok(0);
        }
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(text.as_bytes()) {
            return Err(TuiError::EditorError {
                detail: "Cut blocked: secret token detected.".to_owned(),
            });
        }
        let deleted = self.delete_bookmarked_lines()?;
        self.clipboard = Some(srx_editor::CopyCutPayload {
            text,
            whole_line: true,
        });
        self.status_message = format!("Cut {deleted} bookmarked line(s).");
        Ok(deleted)
    }

    /// Drops empty carets when at least one non-empty selection exists.
    pub fn drop_empty_selections(&mut self) -> usize {
        let dropped = self.session.cursors.drop_empty_selections();
        self.status_message = if dropped == 0 {
            "No empty selections dropped.".to_owned()
        } else {
            format!("Dropped {dropped} empty selection(s).")
        };
        dropped
    }

    /// Rotates text across non-overlapping selections forward or backward.
    pub fn rotate_selections(&mut self, forward: bool) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Rotate selections blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_rotate_selections_edits(&self.session.buffer, forward)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        let label = if forward {
            "editor.rotate_selections_forward"
        } else {
            "editor.rotate_selections_backward"
        };
        self.apply_line_op_edits(label, edits, after)?;
        Ok(count)
    }

    /// Wraps each non-overlapping selection (or word under caret) with `open` and `close`.
    pub fn wrap_selections(&mut self, open: char, close: char) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Wrap selections blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_wrap_selections_edits(&self.session.buffer, open, close)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.apply_line_op_edits("editor.wrap_selections", edits, after)?;
        Ok(count)
    }

    /// Shrinks each selection of length `>= 2` by one char on each side.
    pub fn shrink_selections(&mut self) -> usize {
        let modified = self.session.cursors.shrink_selections_by_one();
        self.status_message = format!("Shrunk {modified} selection(s).");
        modified
    }

    /// Expands each selection by one char on each side within buffer bounds.
    pub fn expand_selections(&mut self) -> usize {
        let modified = self
            .session
            .cursors
            .expand_selections_by_one(&self.session.buffer);
        self.status_message = format!("Expanded {modified} selection(s).");
        modified
    }

    /// Collapses multiple cursors to the earliest selection in document order.
    pub fn keep_first_cursor(&mut self) -> bool {
        let changed = self.session.cursors.collapse_to_first_cursor();
        self.status_message = if changed {
            "Kept first cursor.".to_owned()
        } else {
            "Only one cursor active.".to_owned()
        };
        changed
    }

    /// Collapses multiple cursors to the latest selection in document order.
    pub fn keep_last_cursor(&mut self) -> bool {
        let changed = self.session.cursors.collapse_to_last_cursor();
        self.status_message = if changed {
            "Kept last cursor.".to_owned()
        } else {
            "Only one cursor active.".to_owned()
        };
        changed
    }

    /// Selects each touched line's non-whitespace content (excluding leading spaces/tabs and EOL).
    pub fn select_line_contents(&mut self) -> Result<bool, TuiError> {
        let changed = self
            .session
            .cursors
            .select_line_contents(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.status_message = if changed {
            "Selected line contents.".to_owned()
        } else {
            "Line contents already selected.".to_owned()
        };
        Ok(changed)
    }

    /// Extends each selection head to end of line (`to_end`) or smart beginning of line.
    pub fn select_to_line_boundary(&mut self, to_end: bool) -> Result<bool, TuiError> {
        let changed = self
            .session
            .cursors
            .select_to_line_boundary(&self.session.buffer, to_end)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.status_message = if to_end {
            "Selected to line end.".to_owned()
        } else {
            "Selected to line start.".to_owned()
        };
        Ok(changed)
    }

    /// Extends each selection head to end of document (`to_end`) or start of document.
    pub fn select_to_doc_boundary(&mut self, to_end: bool) -> Result<bool, TuiError> {
        let changed = self
            .session
            .cursors
            .select_to_doc_boundary(&self.session.buffer, to_end)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.status_message = if to_end {
            "Selected to end of file.".to_owned()
        } else {
            "Selected to beginning of file.".to_owned()
        };
        Ok(changed)
    }

    /// Collapses each selection to its ordered end (`to_end`) or ordered start,
    /// retaining all distinct cursors.
    pub fn collapse_selections_to_edge(&mut self, to_end: bool) -> bool {
        let changed = self.session.cursors.collapse_selections_to_edge(to_end);
        self.status_message = if to_end {
            "Collapsed selections to end.".to_owned()
        } else {
            "Collapsed selections to start.".to_owned()
        };
        changed
    }

    /// Drops the earliest cursor/selection when more than one exists.
    pub fn drop_first_cursor(&mut self) -> bool {
        let changed = self.session.cursors.drop_first_cursor();
        self.status_message = if changed {
            "Dropped first cursor.".to_owned()
        } else {
            "Only one cursor active.".to_owned()
        };
        changed
    }

    /// Keeps only even-indexed (`keep_odd == false`) or odd-indexed (`keep_odd == true`)
    /// cursors in 0-based order, returning how many cursors were dropped.
    pub fn keep_alternating_cursors(&mut self, keep_odd: bool) -> usize {
        let dropped = self.session.cursors.keep_alternating_cursors(keep_odd);
        self.status_message = if keep_odd {
            format!("Kept odd cursors (dropped {dropped}).")
        } else {
            format!("Kept even cursors (dropped {dropped}).")
        };
        dropped
    }

    /// Splits each non-empty selection into word selections (alphanumeric or `_`).
    pub fn split_selections_into_words(&mut self) -> Result<bool, TuiError> {
        let changed = self
            .session
            .cursors
            .split_selections_into_words(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.status_message = if changed {
            "Split selections into words.".to_owned()
        } else {
            "No selections split into words.".to_owned()
        };
        Ok(changed)
    }

    /// Splits each non-empty selection into single-character selections.
    pub fn split_selections_into_chars(&mut self) -> Result<bool, TuiError> {
        let changed = self
            .session
            .cursors
            .split_selections_into_chars(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.status_message = if changed {
            "Split selections into characters.".to_owned()
        } else {
            "No selections split into characters.".to_owned()
        };
        Ok(changed)
    }

    /// Duplicates each non-empty non-overlapping selection inline right after itself.
    pub fn duplicate_selections(&mut self) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Duplicate selections blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_duplicate_selections_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.apply_line_op_edits("editor.duplicate_selections", edits, after)?;
        Ok(count)
    }

    /// Expands each selection progressively across enclosing HTML/XML/JSX tags.
    pub fn expand_selection_to_tag(&mut self) -> bool {
        self.session
            .cursors
            .expand_selection_to_tag(&self.session.buffer)
            .unwrap_or(false)
    }

    /// Expands every selection to the innermost enclosing matching quote pair.
    pub fn expand_selection_to_quotes(&mut self) -> bool {
        self.session
            .cursors
            .expand_selection_to_quotes(&self.session.buffer)
            .unwrap_or(false)
    }

    /// Scrolls the viewport start line by `delta`, clamped to `[0, line_count - 1]`.
    pub fn scroll_lines(&mut self, delta: isize) -> usize {
        let max_start = (self.session.buffer.len_lines() as usize).saturating_sub(1);
        let cur = isize::try_from(self.scroll_line).unwrap_or(isize::MAX);
        self.scroll_line = (cur.saturating_add(delta).max(0) as usize).min(max_start);
        self.scroll_line
    }

    /// Centers `scroll_line` around the primary cursor line.
    pub fn center_view_on_cursor(&mut self, viewport_lines: usize) -> usize {
        let max_start = (self.session.buffer.len_lines() as usize).saturating_sub(1);
        let cursor_line = self
            .session
            .cursors
            .selections
            .get(self.session.cursors.primary)
            .and_then(|sel| {
                let byte = self.session.buffer.char_to_byte(sel.head).ok()?;
                self.session
                    .buffer
                    .byte_to_line(byte)
                    .ok()
                    .map(|l| l as usize)
            })
            .unwrap_or(0);
        self.scroll_line = cursor_line
            .saturating_sub(viewport_lines / 2)
            .min(max_start);
        self.scroll_line
    }

    /// Adds a vertical caret directly above (`up == true`) or below the extreme cursor.
    pub fn add_cursor_vertical(&mut self, up: bool) -> bool {
        let added = self
            .session
            .cursors
            .add_cursor_vertical(&self.session.buffer, up, MAX_MULTI_CURSOR_LIMIT)
            .unwrap_or(false);
        if added {
            let count = self.session.cursors.selections.len();
            self.status_message = format!("Cursors: {count}");
        }
        added
    }

    /// Moves every cursor by one word boundary forward or backward.
    pub fn move_word(&mut self, forward: bool, extend: bool) -> bool {
        self.session
            .cursors
            .move_word(&self.session.buffer, forward, extend)
            .unwrap_or(false)
    }

    /// Moves every cursor by one subword boundary (`camelCase`, `HTTPServer`, `snake_case`).
    pub fn move_subword(&mut self, forward: bool, extend: bool) -> bool {
        self.session
            .cursors
            .move_subword(&self.session.buffer, forward, extend)
            .unwrap_or(false)
    }

    /// Records the current file and primary cursor char offset in `nav_history`.
    pub fn record_nav_position(&mut self) {
        let head = self
            .session
            .cursors
            .selections
            .get(self.session.cursors.primary)
            .map_or(0, |s| s.head.0);
        let loc = format!("{}:{head}", self.rel_path);
        let cur = self
            .nav_history
            .entries
            .get(self.nav_history.cursor)
            .map(String::as_str);
        if cur != Some(loc.as_str()) {
            self.nav_history.push(loc);
        }
    }

    /// Jumps backward through `nav_history` inside the active TUI buffer.
    pub fn jump_back(&mut self) -> bool {
        let Some(entry) = self.nav_history.back().map(str::to_owned) else {
            return false;
        };
        self.apply_nav_entry(&entry)
    }

    /// Jumps forward through `nav_history` inside the active TUI buffer.
    pub fn jump_forward(&mut self) -> bool {
        let Some(entry) = self.nav_history.forward().map(str::to_owned) else {
            return false;
        };
        self.apply_nav_entry(&entry)
    }

    fn apply_nav_entry(&mut self, entry: &str) -> bool {
        let Some((path, offset_str)) = entry.rsplit_once(':') else {
            return false;
        };
        if path != self.rel_path {
            self.status_message = format!("Nav target: {entry}");
            return true;
        }
        let max_ch = self.session.buffer.len_chars().0;
        let ch = CharOffset(offset_str.parse::<u64>().unwrap_or(0).min(max_ch));
        self.session.cursors = MultiCursorState::new(CursorSelection::caret(ch));
        self.status_message = format!("Jumped to {entry}");
        true
    }

    /// Jumps to matching bracket (`select == false`) or expands selection to enclosing brackets.
    pub fn jump_to_matching_bracket(&mut self, select: bool) -> bool {
        self.session
            .cursors
            .jump_to_matching_bracket(&self.session.buffer, select)
            .unwrap_or(false)
    }

    /// Transforms case across all selections (or word under each empty caret).
    pub fn transform_case(&mut self, kind: srx_editor::CaseTransform) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Case transform blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_case_transform_edits(&self.session.buffer, kind)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.transform_case", edits, after)
    }

    /// Rotates multi-selection texts or transposes characters around each caret.
    pub fn transpose(&mut self) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Transpose blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_transpose_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.transpose", edits, after)
    }

    /// Deletes from each selection to end (`to_end == true`) or start of its line.
    pub fn delete_to_line_boundary(&mut self, to_end: bool) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Delete to line boundary blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_delete_to_line_boundary_edits(&self.session.buffer, to_end)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        let label = if to_end {
            "editor.delete_to_eol"
        } else {
            "editor.delete_to_bol"
        };
        self.apply_line_op_edits(label, edits, after)
    }

    /// Sorts, reverses, or deduplicates selected lines (or entire buffer when empty).
    pub fn sort_lines(&mut self, op: srx_editor::LinePermuteOp) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Sort lines blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let range = self
            .session
            .cursors
            .selections
            .get(self.session.cursors.primary)
            .filter(|sel| !sel.is_empty())
            .and_then(|sel| {
                let (sc, ec) = sel.ordered();
                let sb = self.session.buffer.char_to_byte(sc).ok()?;
                let eb = self.session.buffer.char_to_byte(ec).ok()?;
                let sl = self.session.buffer.byte_to_line(sb).ok()?;
                let mut el = self.session.buffer.byte_to_line(eb).ok()?;
                if el > sl
                    && let Some(r) = self.session.buffer.line_byte_range(el)
                    && eb == r.start
                {
                    el -= 1;
                }
                let start = self.session.buffer.line_byte_range(sl)?.start;
                let end = self.session.buffer.line_byte_range(el)?.end;
                Some(start..end)
            })
            .unwrap_or_else(|| ByteOffset(0)..self.session.buffer.len_bytes());
        let edits =
            srx_editor::permute_lines_edits(&self.session.buffer, range, op).map_err(|e| {
                TuiError::EditorError {
                    detail: e.to_string(),
                }
            })?;
        let changed = edits.iter().any(|edit| {
            self.session
                .buffer
                .slice_utf8(edit.range.clone())
                .ok()
                .as_deref()
                != Some(edit.replacement.as_str())
        });
        if !changed {
            return Ok(());
        }
        let mut after = self.session.cursors.clone();
        let max_char = self.session.buffer.len_chars();
        for sel in &mut after.selections {
            if sel.anchor > max_char {
                sel.anchor = max_char;
            }
            if sel.head > max_char {
                sel.head = max_char;
            }
        }
        self.apply_line_op_edits("editor.sort_lines", edits, after)
    }

    /// Inserts `ch` with auto-closing pairs, selection wrap, and closing overtype.
    pub fn insert_char_auto_pair(&mut self, ch: char) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Auto-pair edit blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        if let Some((edits, after)) = self
            .session
            .cursors
            .build_auto_pair_insert_edits(&self.session.buffer, ch)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?
        {
            if edits.is_empty() {
                self.session.cursors = after;
                return Ok(());
            }
            return self.apply_line_op_edits("editor.auto_pair", edits, after);
        }
        self.insert_char(ch)
    }

    /// Deletes both characters of an empty auto-pair around a caret, else normal backspace.
    pub fn smart_backspace(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Smart backspace blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let before = self.session.cursors.clone();
        let (edits, after) = self
            .session
            .cursors
            .build_smart_backspace_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        if edits.is_empty() {
            return Ok(false);
        }
        let pair_delete = edits.iter().any(|e| {
            e.range.end.0.saturating_sub(e.range.start.0) == 2
                && before.selections.iter().all(|s| s.is_empty())
        });
        if !pair_delete {
            return self.backspace();
        }
        self.apply_line_op_edits("editor.smart_backspace", edits, after)?;
        Ok(true)
    }

    fn push_clipboard_history(&mut self, payload: srx_editor::CopyCutPayload) {
        if payload.text.is_empty() {
            return;
        }
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(payload.text.as_bytes()) {
            return;
        }
        if self.clipboard_history.last() == Some(&payload) {
            return;
        }
        self.clipboard_history.push(payload);
        const MAX_TUI_CLIPBOARD_HISTORY: usize = 16;
        if self.clipboard_history.len() > MAX_TUI_CLIPBOARD_HISTORY {
            let drain = self.clipboard_history.len() - MAX_TUI_CLIPBOARD_HISTORY;
            self.clipboard_history.drain(0..drain);
        }
    }

    /// Copies all selections (or full touched lines when all selections are empty).
    pub fn copy_selection(&mut self) -> Option<String> {
        let payload = self
            .session
            .cursors
            .build_copy_payload(&self.session.buffer)
            .ok()?;
        if payload.text.is_empty() {
            return None;
        }
        let text = payload.text.clone();
        self.clipboard = Some(payload.clone());
        self.push_clipboard_history(payload);
        self.status_message = "Copied selection/line(s).".to_owned();
        Some(text)
    }

    /// Cuts all selections (or full touched lines when all selections are empty).
    pub fn cut_selection(&mut self) -> Result<Option<String>, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Cut blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (payload, edits, after) = self
            .session
            .cursors
            .build_cut_edits(&self.session.buffer)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.cut", edits, after)?;
        if payload.text.is_empty() {
            return Ok(None);
        }
        let text = payload.text.clone();
        self.clipboard = Some(payload.clone());
        self.push_clipboard_history(payload);
        self.status_message = "Cut selection/line(s).".to_owned();
        Ok(Some(text))
    }

    /// Pastes the internal clipboard payload across all active cursors.
    pub fn paste_clipboard(&mut self) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Paste blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let Some(payload) = self.clipboard.clone() else {
            return Ok(());
        };
        let (edits, after) = self
            .session
            .cursors
            .build_paste_payload_edits(&self.session.buffer, &payload)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.paste", edits, after)
    }

    /// Pastes the most recent non-secret clipboard history entry (`Ctrl+K V`).
    pub fn paste_from_history(&mut self) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Paste blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let Some(payload) = self.clipboard_history.last().cloned() else {
            self.status_message = "Clipboard history is empty.".to_owned();
            return Ok(());
        };
        let (edits, after) = self
            .session
            .cursors
            .build_paste_payload_edits(&self.session.buffer, &payload)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.apply_line_op_edits("editor.paste_from_history", edits, after)
    }

    /// Replaces all literal matches atomically in the active buffer.
    pub fn replace_all_literal(
        &mut self,
        query: &str,
        replacement: &str,
        case_sensitive: bool,
        whole_word: bool,
        preserve_case: bool,
    ) -> Result<usize, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Replace blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        if query.is_empty() {
            return Ok(0);
        }
        let opts = srx_editor::BufferFindOptions {
            query: query.to_owned(),
            case_sensitive,
            whole_word,
            selection_only: None,
            max_matches: 10_000,
        };
        let matches = srx_editor::find_in_buffer(&self.session.buffer, &opts);
        let edits = srx_editor::build_replace_edits(
            &self.session.buffer,
            &matches,
            replacement,
            preserve_case,
        );
        let count = edits.len();
        if count == 0 {
            return Ok(0);
        }
        let after = self.session.cursors.clone();
        self.apply_line_op_edits("editor.replace_all", edits, after)?;
        let max_char = self.session.buffer.len_chars();
        for sel in &mut self.session.cursors.selections {
            if sel.anchor > max_char {
                sel.anchor = max_char;
            }
            if sel.head > max_char {
                sel.head = max_char;
            }
        }
        Ok(count)
    }

    /// Pastes `clipboard` across all active cursors (line-per-cursor when counts match).
    pub fn paste_at_cursors(&mut self, clipboard: &str) -> Result<(), TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Paste blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let (edits, after) = self
            .session
            .cursors
            .build_paste_edits_with_cursors(&self.session.buffer, clipboard)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session
            .apply_edits("paste", edits, after, ts, false)
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.dirty = true;
        Ok(())
    }

    /// Expands a matching imported `.sublime-snippet` `tab_trigger` immediately before the caret.
    pub fn try_expand_snippet_at_cursor(&mut self) -> Result<bool, TuiError> {
        if self.is_large_file_mode() || self.imported_sublime_snippets.is_empty() {
            return Ok(false);
        }
        if self.session.cursors.selections.len() != 1
            || !self.session.cursors.selections[0].is_empty()
        {
            return Ok(false);
        }
        let end_b = self.primary_byte_offset();
        let Ok(line_idx) = self.session.buffer.byte_to_line(end_b) else {
            return Ok(false);
        };
        let Some(line_range) = self.session.buffer.line_byte_range(line_idx) else {
            return Ok(false);
        };
        if end_b.0 <= line_range.start.0 {
            return Ok(false);
        }
        let Ok(prefix) = self.session.buffer.slice_utf8(line_range.start..end_b) else {
            return Ok(false);
        };
        let is_trigger = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
        let Some(start_rel) = prefix
            .char_indices()
            .rev()
            .take_while(|(_, c)| is_trigger(*c))
            .last()
            .map(|(i, _)| i)
        else {
            return Ok(false);
        };
        let token = &prefix[start_rel..];
        let Some(snippet) = self
            .imported_sublime_snippets
            .iter()
            .find(|s| s.tab_trigger == token)
            .cloned()
        else {
            return Ok(false);
        };
        let ctx = srx_editor::SnippetContext {
            filename: Some(self.rel_path.clone()),
            clipboard: None,
            selected_text: None,
        };
        let expanded = srx_editor::expand_snippet(&snippet.content, ByteOffset(0), &ctx);
        let start_b = ByteOffset(line_range.start.0.saturating_add(start_rel as u64));
        let start_char = self
            .session
            .buffer
            .byte_to_char(start_b)
            .unwrap_or(CharOffset(0));
        let end_char = CharOffset(
            start_char
                .0
                .saturating_add(expanded.text.chars().count() as u64),
        );
        let ts = self.edit_ts_seq;
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.session
            .apply_edits(
                "snippet",
                vec![TextEdit {
                    range: start_b..end_b,
                    replacement: expanded.text,
                }],
                MultiCursorState::new(CursorSelection::caret(end_char)),
                ts,
                false,
            )
            .map_err(|e| TuiError::EditorError {
                detail: e.to_string(),
            })?;
        self.dirty = true;
        self.status_message = format!("Expanded snippet '{token}'.");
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
                EditorMacroOp::DeleteRange {
                    direction: srx_editor::DeleteDir::Backward,
                    ..
                } => {
                    let _ = self.backspace()?;
                    played += 1;
                }
                EditorMacroOp::DeleteRange {
                    direction: srx_editor::DeleteDir::Forward,
                    ..
                } => {
                    let _ = self.delete_forward()?;
                    played += 1;
                }
                EditorMacroOp::SkipNextMatch => {
                    let _ = self
                        .session
                        .cursors
                        .skip_next_match(&self.session.buffer)
                        .map_err(|e| TuiError::EditorError {
                            detail: e.to_string(),
                        })?;
                    played += 1;
                }
                EditorMacroOp::SelectAllMatches => {
                    let _ = self
                        .session
                        .cursors
                        .select_all_matches(&self.session.buffer, MAX_MULTI_CURSOR_LIMIT)
                        .map_err(|e| TuiError::EditorError {
                            detail: e.to_string(),
                        })?;
                    played += 1;
                }
                EditorMacroOp::Reindent if !self.is_large_file_mode() => {
                    let range = ByteOffset(0)..self.session.buffer.len_bytes();
                    let edits = srx_editor::reindent_edits(&self.session.buffer, range, "    ")
                        .map_err(|e| TuiError::EditorError {
                            detail: e.to_string(),
                        })?;
                    let ts = self.edit_ts_seq;
                    self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
                    let after = self.session.cursors.clone();
                    let _ = self
                        .session
                        .apply_edits("editor.reindent", edits, after, ts, false)
                        .map_err(|e| TuiError::EditorError {
                            detail: e.to_string(),
                        })?;
                    self.dirty = true;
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
            let line_count = self.session.buffer.len_lines().max(1);
            let target_line =
                u64::from(line_1based.saturating_sub(1)).min(line_count.saturating_sub(1));
            let range = self.session.buffer.line_byte_range(target_line);
            let byte = range.as_ref().map_or(ByteOffset(0), |r| r.start);
            let line_end_byte = range
                .as_ref()
                .map_or(self.session.buffer.len_bytes(), |r| r.end);
            let base_char = self
                .session
                .buffer
                .byte_to_char(byte)
                .unwrap_or(CharOffset(0));
            let mut line_end_char = self
                .session
                .buffer
                .byte_to_char(line_end_byte)
                .unwrap_or_else(|_| self.session.buffer.len_chars());
            if target_line + 1 < line_count && line_end_char.0 > base_char.0 {
                line_end_char = CharOffset(line_end_char.0.saturating_sub(1));
            }
            let max_char = self.session.buffer.len_chars();
            let col_chars = parsed.col.unwrap_or(1).saturating_sub(1);
            let clamped = CharOffset(
                base_char
                    .0
                    .saturating_add(u64::from(col_chars))
                    .min(line_end_char.0)
                    .min(max_char.0),
            );
            self.session.cursors = MultiCursorState::new(CursorSelection::caret(clamped));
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
            let after = self.session.cursors.clone();
            let _ = self
                .session
                .apply_edits("regex-replace-all", edits, after, ts, false)
                .map_err(|e| FindError::InvalidRegex(e.to_string()))?;
            let max_char = self.session.buffer.len_chars();
            for sel in &mut self.session.cursors.selections {
                if sel.anchor > max_char {
                    sel.anchor = max_char;
                }
                if sel.head > max_char {
                    sel.head = max_char;
                }
            }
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
        let Some(entry) = self.hot_exit_entry(now_unix_ms)? else {
            return Ok(false);
        };
        let manifest = HotExitManifest {
            schema_version: HOT_EXIT_SCHEMA_VERSION,
            profile_hash: profile_hash_8hex(profile_path),
            entries: vec![entry],
        };
        write_manifest_atomic(hot_exit_dir, &manifest, HOT_EXIT_MAX_BUFFER_COMPACT_BYTES).map_err(
            |e| TuiError::EditorError {
                detail: format!("hot-exit write failed: {e}"),
            },
        )?;
        Ok(true)
    }

    pub(crate) fn hot_exit_entry(
        &self,
        now_unix_ms: u64,
    ) -> Result<Option<HotExitDeltaEntry>, TuiError> {
        if !self.dirty {
            return Ok(None);
        }
        validate_editor_rel_path(&self.rel_path)?;
        let bytes = self.session.buffer.to_bytes();
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(&bytes) {
            return Ok(None);
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            let cleaned = strip_ansi_and_invisible(text);
            if let ScrubStatus::SecretFound { .. } = matcher.scan(cleaned.as_bytes()) {
                return Ok(None);
            }
        }
        let mut base_blake3_hex = String::with_capacity(64);
        for b in self.session.expected_blake3 {
            use std::fmt::Write;
            let _ = write!(&mut base_blake3_hex, "{b:02x}");
        }
        Ok(Some(HotExitDeltaEntry {
            doc_id: self.rel_path.clone(),
            path: Some(self.rel_path.clone()),
            base_blake3_hex,
            delta_bytes: bytes,
            updated_unix_ms: now_unix_ms,
        }))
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
        validate_editor_rel_path(&restored_path)?;
        let buffer =
            RopeBuffer::from_bytes(&entry.delta_bytes).map_err(|e| TuiError::EditorError {
                detail: format!("hot-exit UTF-8 failed: {e}"),
            })?;
        // Keep the base hash the user edited from, so a later save compares the disk
        // file against that base and not against the dirty delta. Fall back to the
        // restored-buffer hash only when the stored field is malformed.
        let expected_blake3 = parse_blake3_hex_64(&entry.base_blake3_hex)
            .unwrap_or_else(|| compute_streamed_blake3(&buffer));
        self.rel_path = restored_path;
        self.session = EditorSession::new(
            buffer,
            TUI_MAX_EDITABLE_BYTES,
            MAX_UNDO_BYTES,
            MAX_MULTI_CURSOR_LIMIT,
            1,
        );
        self.session.expected_blake3 = expected_blake3;
        self.dirty = true;
        self.status_message = "Restored from hot-exit".to_owned();
        Ok(true)
    }

    /// Passively imports a `.sublime-keymap` JSONC document and reports skipped/blocked items.
    pub fn import_sublime_keymap(&mut self, raw_jsonc: &str) -> Result<ImportReport, TuiError> {
        let (rules, report) =
            import_sublime_keymap_jsonc(raw_jsonc).map_err(|e| TuiError::EditorError {
                detail: format!("sublime import failed: {e}"),
            })?;
        self.imported_sublime_rules = rules;
        self.status_message = format!(
            "Sublime import: {} ok, {} skipped, {} blocked",
            report.imported_count,
            report.skipped_commands.len(),
            report.blocked_safety_chords.len()
        );
        Ok(report)
    }

    /// Passively imports a `.sublime-snippet` XML document into `imported_sublime_snippets`.
    pub fn import_sublime_snippet(&mut self, raw_xml: &str) -> Result<ImportReport, TuiError> {
        let (snippet, report) =
            import_sublime_snippet_xml(raw_xml).map_err(|e| TuiError::EditorError {
                detail: format!("sublime snippet import failed: {e}"),
            })?;
        self.imported_sublime_snippets
            .retain(|s| s.tab_trigger != snippet.tab_trigger);
        if self.imported_sublime_snippets.len() >= 128 {
            self.imported_sublime_snippets.remove(0);
        }
        let trigger = snippet.tab_trigger.clone();
        self.imported_sublime_snippets.push(snippet);
        self.status_message = format!("Sublime snippet '{trigger}' imported.");
        Ok(report)
    }

    /// Expands an imported `.sublime-snippet` by `tab_trigger` at the primary cursor.
    pub fn expand_sublime_snippet(&mut self, trigger: &str) -> Result<String, TuiError> {
        if self.is_large_file_mode() {
            return Err(TuiError::EditorError {
                detail: "Snippet expansion blocked in read-only LargeFileMode.".to_owned(),
            });
        }
        let Some(snippet) = self
            .imported_sublime_snippets
            .iter()
            .find(|s| s.tab_trigger == trigger)
            .cloned()
        else {
            return Err(TuiError::EditorError {
                detail: format!("Unknown sublime snippet trigger '{trigger}'."),
            });
        };
        let ctx = srx_editor::SnippetContext {
            filename: Some(self.rel_path.clone()),
            clipboard: None,
            selected_text: None,
        };
        let expanded = srx_editor::expand_snippet(&snippet.content, ByteOffset(0), &ctx);
        self.insert_str(&expanded.text)?;
        self.status_message = format!("Expanded snippet '{trigger}'.");
        Ok(expanded.text)
    }

    /// Passively imports a `.sublime-color-scheme` JSONC document with WCAG AA validation.
    pub fn import_sublime_color_scheme(
        &mut self,
        raw_jsonc: &str,
    ) -> Result<ImportReport, TuiError> {
        let (scheme, report) =
            import_sublime_color_scheme_jsonc(raw_jsonc).map_err(|e| TuiError::EditorError {
                detail: format!("sublime color scheme import failed: {e}"),
            })?;
        let name = scheme.name.clone();
        let count = scheme.rules.len();
        self.imported_sublime_color_scheme = Some(scheme);
        self.status_message = format!("Sublime color scheme '{name}': {count} rules.");
        Ok(report)
    }

    fn apply_imported_sublime_bundle(&mut self, bundle: ImportedSublimeBundle) -> usize {
        self.imported_sublime_rules = bundle.keybindings;
        for snippet in bundle.snippets {
            self.imported_sublime_snippets
                .retain(|s| s.tab_trigger != snippet.tab_trigger);
            if self.imported_sublime_snippets.len() >= 128 {
                self.imported_sublime_snippets.remove(0);
            }
            self.imported_sublime_snippets.push(snippet);
        }
        self.imported_sublime_color_scheme = bundle.color_schemes.into_iter().last();
        let prefs = srx_kit::extract_sublime_editor_settings(&bundle.settings);
        if let Some(sz) = prefs.tab_size {
            self.indentation.tab_size = sz;
        }
        if let Some(use_spaces) = prefs.translate_tabs_to_spaces {
            self.indentation.use_spaces = use_spaces;
        }
        if let Some(wrap) = prefs.word_wrap {
            self.word_wrap = wrap;
        }
        if !prefs.rulers.is_empty() {
            self.rulers = prefs.rulers.clone();
        }
        if let Some(trim) = prefs.trim_trailing_whitespace_on_save {
            self.trim_trailing_whitespace_on_save = trim;
        }
        if let Some(eof_nl) = prefs.ensure_newline_at_eof_on_save {
            self.ensure_newline_at_eof_on_save = eof_nl;
        }
        let total = self.imported_sublime_rules.len()
            + self.imported_sublime_snippets.len()
            + usize::from(self.imported_sublime_color_scheme.is_some());
        self.status_message = format!("Loaded Sublime bundle ({total} entries).");
        total
    }

    /// Dispatches an imported `.sublime-keymap` chord while preserving `SafetyCapsuleLock`.
    pub fn dispatch_imported_sublime_chord(
        &mut self,
        chord: &str,
    ) -> Result<Option<String>, TuiError> {
        if SafetyCapsuleLock::is_reserved_safety_chord(chord) {
            return Ok(None);
        }
        let target = canonicalize_tui_chord(chord);
        let Some(cmd_id) = self
            .imported_sublime_rules
            .iter()
            .rev()
            .find(|rule| {
                !SafetyCapsuleLock::is_reserved_safety_chord(&rule.chord)
                    && canonicalize_tui_chord(&rule.chord) == target
            })
            .map(|rule| rule.command_id.clone())
        else {
            return Ok(None);
        };
        match cmd_id.as_str() {
            "editor.add_next_match" => {
                let _ = self.add_next_occurrence()?;
            }
            "editor.skip_next_match" => {
                let _ = self
                    .session
                    .cursors
                    .skip_next_match(&self.session.buffer)
                    .map_err(|e| TuiError::EditorError {
                        detail: e.to_string(),
                    })?;
            }
            "editor.select_all_matches" => {
                let count = self
                    .session
                    .cursors
                    .select_all_matches(&self.session.buffer, MAX_MULTI_CURSOR_LIMIT)
                    .map_err(|e| TuiError::EditorError {
                        detail: e.to_string(),
                    })?;
                self.status_message = format!("Selected {count} matches.");
            }
            "editor.split_selection_into_lines" => {
                self.session
                    .cursors
                    .split_selection_into_lines(&self.session.buffer, MAX_MULTI_CURSOR_LIMIT)
                    .map_err(|e| TuiError::EditorError {
                        detail: e.to_string(),
                    })?;
                let count = self.session.cursors.selections.len();
                self.status_message = format!("Split into {count} lines.");
            }
            "editor.soft_undo" => {
                let _ = self.soft_undo();
            }
            "editor.soft_redo" => {
                let _ = self.soft_redo();
            }
            "editor.toggle_bookmark" => {
                let line = self.current_line();
                let added = self.toggle_bookmark(line);
                self.status_message = if added {
                    format!("Bookmark added on line {}.", line + 1)
                } else {
                    format!("Bookmark removed from line {}.", line + 1)
                };
            }
            "editor.next_bookmark" => {
                let cur = self.current_line();
                if let Some(ln) = self.next_bookmark(cur) {
                    let _ = self.goto_compound(&format!(":{}:1", ln + 1))?;
                }
            }
            "editor.prev_bookmark" => {
                let cur = self.current_line();
                if let Some(ln) = self.prev_bookmark(cur) {
                    let _ = self.goto_compound(&format!(":{}:1", ln + 1))?;
                }
            }
            "view.distraction_free" => {
                self.distraction_free = !self.distraction_free;
                self.status_message = if self.distraction_free {
                    "Distraction-free enabled.".to_owned()
                } else {
                    "Distraction-free disabled.".to_owned()
                };
            }
            "goto.anything" => {
                self.status_message = "Goto Anything requested.".to_owned();
            }
            "find.in_files" => {
                self.status_message = "Workspace find requested.".to_owned();
            }
            "editor.reindent"
            | "editor.wrap_paragraph"
            | "editor.unwrap_paragraph"
            | "editor.permute_lines" => {
                if self.is_large_file_mode() {
                    return Err(TuiError::EditorError {
                        detail: "Buffer transform blocked in read-only LargeFileMode.".to_owned(),
                    });
                }
                let range = self
                    .session
                    .cursors
                    .selections
                    .get(self.session.cursors.primary)
                    .filter(|sel| !sel.is_empty())
                    .and_then(|sel| {
                        let (s, e) = sel.ordered();
                        let sb = self.session.buffer.char_to_byte(s).ok()?;
                        let eb = self.session.buffer.char_to_byte(e).ok()?;
                        Some(sb..eb)
                    })
                    .unwrap_or_else(|| ByteOffset(0)..self.session.buffer.len_bytes());
                let wrap_width = self.active_wrap_width();
                let indent_unit = self.indentation.indent_unit();
                let edits = match cmd_id.as_str() {
                    "editor.reindent" => {
                        srx_editor::reindent_edits(&self.session.buffer, range, &indent_unit)
                    }
                    "editor.wrap_paragraph" => {
                        srx_editor::wrap_paragraph_edits(&self.session.buffer, range, wrap_width)
                    }
                    "editor.unwrap_paragraph" => {
                        srx_editor::unwrap_paragraph_edits(&self.session.buffer, range)
                    }
                    _ => srx_editor::permute_lines_edits(
                        &self.session.buffer,
                        range,
                        srx_editor::LinePermuteOp::SortAsc,
                    ),
                }
                .map_err(|e| TuiError::EditorError {
                    detail: e.to_string(),
                })?;
                let ts = self.edit_ts_seq;
                self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
                let after = self.session.cursors.clone();
                let _ = self
                    .session
                    .apply_edits(&cmd_id, edits, after, ts, false)
                    .map_err(|e| TuiError::EditorError {
                        detail: e.to_string(),
                    })?;
                let max_char = self.session.buffer.len_chars();
                for sel in &mut self.session.cursors.selections {
                    if sel.anchor > max_char {
                        sel.anchor = max_char;
                    }
                    if sel.head > max_char {
                        sel.head = max_char;
                    }
                }
                self.dirty = true;
                self.status_message = format!("Applied {cmd_id}.");
            }
            "editor.toggle_line_comment" => self.toggle_line_comment()?,
            "editor.duplicate_line" => self.duplicate_line_or_selection()?,
            "editor.delete_line" => self.delete_line()?,
            "editor.swap_line_up" => self.swap_lines(true)?,
            "editor.swap_line_down" => self.swap_lines(false)?,
            "editor.join_lines" => self.join_lines()?,
            "editor.indent_lines" => self.indent_lines(true)?,
            "editor.outdent_lines" => self.indent_lines(false)?,
            "editor.upper_case" => self.transform_case(srx_editor::CaseTransform::Upper)?,
            "editor.lower_case" => self.transform_case(srx_editor::CaseTransform::Lower)?,
            "editor.title_case" => self.transform_case(srx_editor::CaseTransform::Title)?,
            "editor.swap_case" => self.transform_case(srx_editor::CaseTransform::Swap)?,
            "editor.transpose" => self.transpose()?,
            "editor.expand_selection_to_line" => {
                let _ = self.expand_selection_to_line();
            }
            "editor.jump_to_matching_bracket" => {
                let _ = self.jump_to_matching_bracket(false);
            }
            "editor.sort_lines" => self.sort_lines(srx_editor::LinePermuteOp::SortAsc)?,
            "editor.find_next" | "editor.find_prev" => {
                self.status_message = format!("Requested {cmd_id}.");
            }
            "editor.copy" => {
                let _ = self.copy_selection();
            }
            "editor.cut" => {
                let _ = self.cut_selection()?;
            }
            "editor.paste" => self.paste_clipboard()?,
            "editor.paste_from_history" => self.paste_from_history()?,
            "editor.replace_next" | "editor.replace_all" | "goto.symbol" | "goto.line" => {
                self.status_message = format!("Requested {cmd_id}.");
            }
            "editor.convert_indentation_to_spaces" => {
                let _ = self.convert_indentation(true)?;
            }
            "editor.convert_indentation_to_tabs" => {
                let _ = self.convert_indentation(false)?;
            }
            "editor.detect_indentation" => {
                let _ = self.detect_indentation();
            }
            "editor.toggle_line_ending" => {
                let next = match self.session.buffer.encoding().line_ending {
                    srx_editor::LineEnding::Lf => srx_editor::LineEnding::Crlf,
                    srx_editor::LineEnding::Crlf => srx_editor::LineEnding::Lf,
                };
                let _ = self.set_line_ending(next)?;
            }
            "editor.trim_trailing_whitespace" => {
                let _ = self.trim_trailing_whitespace()?;
            }
            "editor.ensure_final_newline" => {
                let _ = self.ensure_final_newline()?;
            }
            "view.toggle_word_wrap" => {
                let _ = self.toggle_word_wrap();
            }
            "view.toggle_minimap"
            | "view.toggle_sidebar"
            | "editor.fold_current"
            | "editor.unfold_current"
            | "editor.fold_all"
            | "editor.unfold_all"
            | "editor.fold_level_2"
            | "editor.close_tab"
            | "editor.reopen_closed_tab"
            | "editor.next_tab"
            | "editor.prev_tab" => {
                self.status_message = format!("Requested {cmd_id}.");
            }
            "editor.subword_left" => {
                let _ = self.move_subword(false, false);
            }
            "editor.subword_right" => {
                let _ = self.move_subword(true, false);
            }
            "editor.jump_back" => {
                let _ = self.jump_back();
            }
            "editor.jump_forward" => {
                let _ = self.jump_forward();
            }
            "editor.switch_header_source" | "find.replace_in_files" => {
                self.status_message = format!("Requested {cmd_id}.");
            }
            "editor.toggle_block_comment" => {
                let _ = self.toggle_block_comment()?;
            }
            "editor.expand_selection_to_indentation" => {
                let _ = self.expand_selection_to_indentation();
            }
            "editor.expand_selection_to_quotes" => {
                let _ = self.expand_selection_to_quotes();
            }
            "view.center_cursor" => {
                let _ = self.center_view_on_cursor(24);
            }
            "view.scroll_line_down" => {
                let _ = self.scroll_lines(1);
            }
            "file.save_all" | "file.revert" | "editor.close_all_tabs" | "file.copy_path" => {
                self.status_message = format!("Requested {cmd_id}.");
            }
            "editor.delete_word_left" => {
                let _ = self.delete_word(false, false)?;
            }
            "editor.delete_word_right" => {
                let _ = self.delete_word(true, false)?;
            }
            "editor.delete_subword_left" => {
                let _ = self.delete_word(false, true)?;
            }
            "editor.delete_subword_right" => {
                let _ = self.delete_word(true, true)?;
            }
            "editor.use_selection_for_find" | "editor.quick_find" => {
                let _ = self.use_selection_for_find();
            }
            "editor.use_selection_for_replace" => {
                let _ = self.use_selection_for_replace()?;
            }
            "editor.select_all_bookmarks" => {
                let _ = self.select_all_bookmarks();
            }
            "editor.invert_selection" => {
                let _ = self.invert_selection();
            }
            "editor.expand_selection_to_paragraph" => {
                let _ = self.expand_selection_to_paragraph();
            }
            "editor.insert_line_numbers" => {
                let _ = self.insert_sequence(1, 1)?;
            }
            "editor.sort_lines_case_insensitive" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortAscIgnoreCase)?;
            }
            "editor.set_mark" => {
                let _ = self.set_mark();
            }
            "editor.select_to_mark" => {
                let _ = self.select_to_mark();
            }
            "editor.delete_to_mark" => {
                let _ = self.delete_to_mark()?;
            }
            "editor.swap_with_mark" => {
                let _ = self.swap_with_mark();
            }
            "editor.clear_mark" => {
                let _ = self.clear_mark();
            }
            "editor.paste_and_indent" => {
                self.paste_and_indent_clipboard()?;
            }
            "editor.close_tag" => {
                let _ = self.close_tag()?;
            }
            "editor.expand_selection_to_tag" => {
                let _ = self.expand_selection_to_tag();
            }
            "editor.snake_case" => {
                self.transform_case(srx_editor::CaseTransform::Snake)?;
            }
            "editor.camel_case" => {
                self.transform_case(srx_editor::CaseTransform::Camel)?;
            }
            "editor.pascal_case" => {
                self.transform_case(srx_editor::CaseTransform::Pascal)?;
            }
            "editor.kebab_case" => {
                self.transform_case(srx_editor::CaseTransform::Kebab)?;
            }
            "editor.remove_empty_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::RemoveEmpty)?;
            }
            "editor.wrap_with_tag" => {
                self.wrap_with_tag("p")?;
            }
            "editor.flip_selection" => {
                let _ = self.flip_selections();
            }
            "editor.align_cursors" => {
                let _ = self.align_cursors()?;
            }
            "editor.sort_lines_natural" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNatural)?;
            }
            "editor.collapse_blank_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::CollapseBlank)?;
            }
            "editor.increment_number" => {
                let _ = self.increment_number(1)?;
            }
            "editor.decrement_number" => {
                let _ = self.increment_number(-1)?;
            }
            "view.ruler_80" => {
                self.set_ruler_column(Some(80));
            }
            "view.ruler_100" => {
                self.set_ruler_column(Some(100));
            }
            "view.ruler_120" => {
                self.set_ruler_column(Some(120));
            }
            "view.ruler_off" => {
                self.set_ruler_column(None);
            }
            "editor.evaluate_arithmetic" => {
                let _ = self.evaluate_arithmetic(None)?;
            }
            "editor.sort_lines_by_length" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortLength)?;
            }
            "editor.shuffle_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::Shuffle)?;
            }
            "editor.expand_selection_to_word" => {
                let _ = self.expand_selection_to_word();
            }
            "editor.expand_selection_to_brackets" => {
                let _ = self.jump_to_matching_bracket(true);
            }
            "editor.encode_base64" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64Encode)?;
            }
            "editor.decode_base64" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64Decode)?;
            }
            "editor.url_encode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UrlEncode)?;
            }
            "editor.url_decode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UrlDecode)?;
            }
            "editor.html_encode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HtmlEncode)?;
            }
            "editor.html_decode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HtmlDecode)?;
            }
            "editor.trim_leading_whitespace" => {
                let _ = self.trim_leading_whitespace()?;
            }
            "editor.pop_last_cursor" => {
                let _ = self.pop_last_cursor();
            }
            "editor.clear_bookmarks" => {
                self.clear_bookmarks();
            }
            "editor.select_all" => {
                self.select_all();
            }
            "editor.collapse_cursors" => {
                let _ = self.collapse_selections_to_primary();
            }
            "editor.add_cursor_above" => {
                let _ = self.add_cursor_vertical(true);
            }
            "editor.add_cursor_below" => {
                let _ = self.add_cursor_vertical(false);
            }
            "editor.insert_line_after" => {
                self.insert_line(false)?;
            }
            "editor.insert_line_before" => {
                self.insert_line(true)?;
            }
            "editor.undo" => {
                let _ = self.undo()?;
            }
            "editor.redo" => {
                let _ = self.redo()?;
            }
            "editor.screaming_snake_case" => {
                self.transform_case(srx_editor::CaseTransform::ScreamingSnake)?;
            }
            "editor.dot_case" => {
                self.transform_case(srx_editor::CaseTransform::Dot)?;
            }
            "editor.json_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonEscape)?;
            }
            "editor.json_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonUnescape)?;
            }
            "editor.word_count" => {
                let _ = self.word_count()?;
            }
            "editor.rot13" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Rot13)?;
            }
            "editor.hex_encode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexEncode)?;
            }
            "editor.hex_decode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexDecode)?;
            }
            "editor.reverse_chars" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ReverseChars)?;
            }
            "editor.unique_lines_case_insensitive" => {
                self.sort_lines(srx_editor::LinePermuteOp::UniqueIgnoreCase)?;
            }
            "editor.keep_duplicate_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::KeepDuplicates)?;
            }
            "editor.cycle_quotes" => {
                let _ = self.cycle_quotes()?;
            }
            "editor.collapse_whitespace" => {
                let _ = self.collapse_whitespace()?;
            }
            "editor.delete_bookmarked_lines" => {
                let _ = self.delete_bookmarked_lines()?;
            }
            "editor.invert_bookmarks" => {
                let _ = self.invert_bookmarks();
            }
            "editor.path_case" => {
                self.transform_case(srx_editor::CaseTransform::Path)?;
            }
            "editor.sentence_case" => {
                self.transform_case(srx_editor::CaseTransform::Sentence)?;
            }
            "editor.train_case" => {
                self.transform_case(srx_editor::CaseTransform::Train)?;
            }
            "editor.sort_lines_by_length_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortLengthDesc)?;
            }
            "editor.sort_lines_numeric" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNumeric)?;
            }
            "editor.unique_adjacent_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::UniqueAdjacent)?;
            }
            "editor.unwrap_delimiters" => {
                let _ = self.unwrap_delimiters()?;
            }
            "editor.toggle_word" => {
                let _ = self.toggle_word()?;
            }
            "editor.sort_selections" => {
                let _ = self.sort_selections(false)?;
            }
            "editor.reverse_selections" => {
                let _ = self.sort_selections(true)?;
            }
            "editor.delete_unbookmarked_lines" => {
                let _ = self.delete_unbookmarked_lines()?;
            }
            "editor.delete_to_bol" => {
                self.delete_to_line_boundary(false)?;
            }
            "editor.delete_to_eol" => {
                self.delete_to_line_boundary(true)?;
            }
            "editor.json_pretty" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonPretty)?;
            }
            "editor.json_minify" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonMinify)?;
            }
            "editor.json_sort_keys" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonSortKeys)?;
            }
            "editor.unicode_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UnicodeEscape)?;
            }
            "editor.unicode_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UnicodeUnescape)?;
            }
            "editor.strip_ansi" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripAnsi)?;
            }
            "editor.trim_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::TrimLines)?;
            }
            "editor.number_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::NumberLines)?;
            }
            "editor.strip_line_numbers" => {
                self.sort_lines(srx_editor::LinePermuteOp::StripLineNumbers)?;
            }
            "editor.toggle_trailing_comma" => {
                let _ = self.toggle_line_suffix(',')?;
            }
            "editor.toggle_trailing_semicolon" => {
                let _ = self.toggle_line_suffix(';')?;
            }
            "editor.align_on_equals" => {
                let _ = self.align_on_delimiter('=')?;
            }
            "editor.align_on_colon" => {
                let _ = self.align_on_delimiter(':')?;
            }
            "editor.copy_bookmarked_lines" => {
                let _ = self.copy_bookmarked_lines()?;
            }
            "editor.quote_lines_double" => {
                self.sort_lines(srx_editor::LinePermuteOp::QuoteLinesDouble)?;
            }
            "editor.quote_lines_single" => {
                self.sort_lines(srx_editor::LinePermuteOp::QuoteLinesSingle)?;
            }
            "editor.join_lines_comma" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesComma)?;
            }
            "editor.split_lines_on_comma" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnComma)?;
            }
            "editor.blake3_hash" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Blake3Hex)?;
            }
            "editor.slugify" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Slugify)?;
            }
            "editor.regex_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::RegexEscape)?;
            }
            "editor.encode_base64url" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64UrlEncode)?;
            }
            "editor.decode_base64url" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64UrlDecode)?;
            }
            "editor.unique_selections" => {
                let _ = self.unique_selections()?;
            }
            "editor.cycle_brackets" => {
                let _ = self.cycle_brackets()?;
            }
            "editor.trim_selections" => {
                let _ = self.trim_selections()?;
            }
            "editor.cut_bookmarked_lines" => {
                let _ = self.cut_bookmarked_lines()?;
            }
            "editor.unquote_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::UnquoteLines)?;
            }
            "editor.split_lines_on_whitespace" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnWhitespace)?;
            }
            "editor.toggle_bullet_list" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleBulletList)?;
            }
            "editor.toggle_todo_checkbox" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleTodoCheckbox)?;
            }
            "editor.shell_quote" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ShellQuote)?;
            }
            "editor.strip_html_tags" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripHtmlTags)?;
            }
            "editor.normalize_whitespace" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::NormalizeWhitespace)?;
            }
            "editor.query_string_to_json" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::QueryStringToJson)?;
            }
            "editor.json_to_query_string" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonToQueryString)?;
            }
            "editor.drop_empty_selections" => {
                let _ = self.drop_empty_selections();
            }
            "editor.rotate_selections_forward" => {
                let _ = self.rotate_selections(true)?;
            }
            "editor.rotate_selections_backward" => {
                let _ = self.rotate_selections(false)?;
            }
            "editor.wrap_with_parens" => {
                let _ = self.wrap_selections('(', ')')?;
            }
            "editor.wrap_with_brackets" => {
                let _ = self.wrap_selections('[', ']')?;
            }
            "editor.wrap_with_braces" => {
                let _ = self.wrap_selections('{', '}')?;
            }
            "editor.wrap_with_backticks" => {
                let _ = self.wrap_selections('`', '`')?;
            }
            "editor.sort_lines_desc_case_insensitive" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortDescIgnoreCase)?;
            }
            "editor.sort_lines_natural_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNaturalDesc)?;
            }
            "editor.quote_lines_backtick" => {
                self.sort_lines(srx_editor::LinePermuteOp::QuoteLinesBacktick)?;
            }
            "editor.join_lines_space" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesSpace)?;
            }
            "editor.dec_to_hex" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::DecToHex)?;
            }
            "editor.hex_to_dec" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexToDec)?;
            }
            "editor.dec_to_bin" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::DecToBin)?;
            }
            "editor.bin_to_dec" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::BinToDec)?;
            }
            "editor.ascii_fold" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::AsciiFold)?;
            }
            "editor.csv_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CsvEscape)?;
            }
            "editor.shrink_selections" => {
                let _ = self.shrink_selections();
            }
            "editor.expand_selections" => {
                let _ = self.expand_selections();
            }
            "editor.keep_first_cursor" => {
                let _ = self.keep_first_cursor();
            }
            "editor.keep_last_cursor" => {
                let _ = self.keep_last_cursor();
            }
            "editor.sort_lines_numeric_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNumericDesc)?;
            }
            "editor.sort_lines_by_word_count" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByWordCount)?;
            }
            "editor.keep_unique_only" => {
                self.sort_lines(srx_editor::LinePermuteOp::KeepUniqueOnly)?;
            }
            "editor.join_lines_tab" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesTab)?;
            }
            "editor.csv_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CsvUnescape)?;
            }
            "editor.dec_to_oct" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::DecToOct)?;
            }
            "editor.oct_to_dec" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::OctToDec)?;
            }
            "editor.sql_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SqlEscape)?;
            }
            "editor.sql_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SqlUnescape)?;
            }
            "editor.strip_punctuation" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripPunctuation)?;
            }
            "editor.select_line_contents" => {
                let _ = self.select_line_contents()?;
            }
            "editor.select_to_bol" => {
                let _ = self.select_to_line_boundary(false)?;
            }
            "editor.select_to_eol" => {
                let _ = self.select_to_line_boundary(true)?;
            }
            "editor.duplicate_selections" => {
                let _ = self.duplicate_selections()?;
            }
            "editor.sort_lines_by_word_count_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByWordCountDesc)?;
            }
            "editor.split_lines_on_semicolon" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnSemicolon)?;
            }
            "editor.join_lines_semicolon" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesSemicolon)?;
            }
            "editor.toggle_blockquote" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleBlockquote)?;
            }
            "editor.xml_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::XmlEscape)?;
            }
            "editor.xml_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::XmlUnescape)?;
            }
            "editor.strip_digits" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripDigits)?;
            }
            "editor.keep_digits_only" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::KeepDigitsOnly)?;
            }
            "editor.reverse_words" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ReverseWords)?;
            }
            "editor.strip_markdown" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripMarkdown)?;
            }
            "editor.select_to_bof" => {
                let _ = self.select_to_doc_boundary(false)?;
            }
            "editor.select_to_eof" => {
                let _ = self.select_to_doc_boundary(true)?;
            }
            "editor.collapse_selections_to_start" => {
                let _ = self.collapse_selections_to_edge(false);
            }
            "editor.collapse_selections_to_end" => {
                let _ = self.collapse_selections_to_edge(true);
            }
            "editor.split_lines_on_pipe" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnPipe)?;
            }
            "editor.join_lines_pipe" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesPipe)?;
            }
            "editor.sort_lines_by_last_word" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByLastWord)?;
            }
            "editor.trim_empty_edge_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::TrimEmptyEdgeLines)?;
            }
            "editor.c_string_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CStringEscape)?;
            }
            "editor.c_string_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CStringUnescape)?;
            }
            "editor.rot47" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Rot47)?;
            }
            "editor.strip_non_ascii" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripNonAscii)?;
            }
            "editor.collapse_spaces" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CollapseSpaces)?;
            }
            "editor.reverse_chars_per_line" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ReverseCharsPerLine)?;
            }
            "editor.wrap_with_double_quotes" => {
                let _ = self.wrap_selections('"', '"')?;
            }
            "editor.wrap_with_single_quotes" => {
                let _ = self.wrap_selections('\'', '\'')?;
            }
            "editor.wrap_with_angle_brackets" => {
                let _ = self.wrap_selections('<', '>')?;
            }
            "editor.drop_first_cursor" => {
                let _ = self.drop_first_cursor();
            }
            "editor.sort_lines_by_last_word_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByLastWordDesc)?;
            }
            "editor.split_lines_on_tab" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnTab)?;
            }
            "editor.toggle_numbered_list" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleNumberedList)?;
            }
            "editor.sort_lines_by_extension" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByExtension)?;
            }
            "editor.hex_to_bin" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexToBin)?;
            }
            "editor.bin_to_hex" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::BinToHex)?;
            }
            "editor.strip_control_chars" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripControlChars)?;
            }
            "editor.keep_letters_only" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::KeepLettersOnly)?;
            }
            "editor.keep_alphanumeric" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::KeepAlphanumeric)?;
            }
            "editor.sort_words_per_line" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SortWordsPerLine)?;
            }
            "editor.keep_even_cursors" => {
                let _ = self.keep_alternating_cursors(false);
            }
            "editor.keep_odd_cursors" => {
                let _ = self.keep_alternating_cursors(true);
            }
            "editor.align_on_pipe" => {
                let _ = self.align_on_delimiter('|')?;
            }
            "editor.align_on_comma" => {
                let _ = self.align_on_delimiter(',')?;
            }
            "editor.sort_lines_by_extension_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByExtensionDesc)?;
            }
            "editor.split_lines_on_colon" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnColon)?;
            }
            "editor.join_lines_colon" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesColon)?;
            }
            "editor.double_space_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::DoubleSpaceLines)?;
            }
            "editor.oct_to_hex" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::OctToHex)?;
            }
            "editor.hex_to_oct" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexToOct)?;
            }
            "editor.oct_to_bin" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::OctToBin)?;
            }
            "editor.bin_to_oct" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::BinToOct)?;
            }
            "editor.unique_words_per_line" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UniqueWordsPerLine)?;
            }
            "editor.sort_words_per_line_desc" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SortWordsPerLineDesc)?;
            }
            "editor.split_selections_into_words" => {
                let _ = self.split_selections_into_words()?;
            }
            "editor.split_selections_into_chars" => {
                let _ = self.split_selections_into_chars()?;
            }
            "editor.toggle_trailing_colon" => {
                let _ = self.toggle_line_suffix(':')?;
            }
            "editor.toggle_trailing_period" => {
                let _ = self.toggle_line_suffix('.')?;
            }
            "file.copy_filename" => {
                let name = self
                    .rel_path
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(&self.rel_path)
                    .to_owned();
                let matcher = LinearSecretMatcher::default();
                if let ScrubStatus::SecretFound { .. } = matcher.scan(name.as_bytes()) {
                    return Err(TuiError::EditorError {
                        detail: "Copy blocked: secret token detected.".to_owned(),
                    });
                }
                self.clipboard = Some(srx_editor::CopyCutPayload {
                    text: name.clone(),
                    whole_line: false,
                });
                self.status_message = format!("Copied filename {name}.");
            }
            "file.copy_relative_path" => {
                let rel = self.rel_path.clone();
                let matcher = LinearSecretMatcher::default();
                if let ScrubStatus::SecretFound { .. } = matcher.scan(rel.as_bytes()) {
                    return Err(TuiError::EditorError {
                        detail: "Copy blocked: secret token detected.".to_owned(),
                    });
                }
                self.clipboard = Some(srx_editor::CopyCutPayload {
                    text: rel.clone(),
                    whole_line: false,
                });
                self.status_message = format!("Copied path {rel}.");
            }
            "editor.close_tabs_to_right"
            | "editor.close_tabs_to_left"
            | "editor.close_unmodified_tabs"
            | "editor.select_tab_1" => {
                self.status_message = format!("Requested {cmd_id}.");
            }
            _ => return Ok(None),
        }
        Ok(Some(cmd_id))
    }

    /// Loads a persisted `sublime.toml` bundle with re-validated safety and WCAG AA guards.
    pub fn load_sublime_bundle_toml(&mut self, raw_toml: &str) -> Result<usize, TuiError> {
        let bundle =
            parse_imported_sublime_bundle_toml(raw_toml).map_err(|e| TuiError::EditorError {
                detail: format!("sublime bundle load failed: {e}"),
            })?;
        Ok(self.apply_imported_sublime_bundle(bundle))
    }

    /// Safely reloads `<config_dir>/sublime.toml` from disk with symlink and size checks.
    pub fn reload_sublime_bundle_from_path(&mut self, path: &Path) -> Result<usize, TuiError> {
        match load_sublime_bundle_file(path).map_err(|e| TuiError::EditorError {
            detail: format!("sublime bundle reload failed: {e}"),
        })? {
            None => {
                self.status_message = "No sublime.toml bundle found.".to_owned();
                Ok(0)
            }
            Some(bundle) => Ok(self.apply_imported_sublime_bundle(bundle)),
        }
    }

    /// Passively imports safe folders and editor settings from `.sublime-project` JSONC.
    pub fn import_sublime_project(
        &mut self,
        raw_jsonc: &str,
        project_root: &str,
        allow_external_roots: bool,
    ) -> Result<(Vec<String>, ImportReport), TuiError> {
        let (folders, settings, report) =
            import_sublime_project_jsonc(raw_jsonc, project_root, allow_external_roots).map_err(
                |e| TuiError::EditorError {
                    detail: format!("sublime project import failed: {e}"),
                },
            )?;
        let prefs = srx_kit::extract_sublime_editor_settings(&settings);
        if let Some(sz) = prefs.tab_size {
            self.indentation.tab_size = sz;
        }
        if let Some(use_spaces) = prefs.translate_tabs_to_spaces {
            self.indentation.use_spaces = use_spaces;
        }
        if let Some(wrap) = prefs.word_wrap {
            self.word_wrap = wrap;
        }
        if !prefs.rulers.is_empty() {
            self.rulers = prefs.rulers.clone();
        }
        if let Some(trim) = prefs.trim_trailing_whitespace_on_save {
            self.trim_trailing_whitespace_on_save = trim;
        }
        if let Some(eof_nl) = prefs.ensure_newline_at_eof_on_save {
            self.ensure_newline_at_eof_on_save = eof_nl;
        }
        self.status_message = format!(
            "Sublime project imported: {} folder(s), {} setting(s).",
            folders.len(),
            settings.len()
        );
        Ok((folders, report))
    }

    /// Passively imports allowlisted `.sublime-macro` steps into `recorded_macro`.
    pub fn import_sublime_macro(
        &mut self,
        raw_jsonc: &str,
        name: &str,
    ) -> Result<ImportReport, TuiError> {
        let (macro_def, report) =
            import_sublime_macro_jsonc(raw_jsonc, name).map_err(|e| TuiError::EditorError {
                detail: format!("sublime macro import failed: {e}"),
            })?;
        let count = macro_def.steps.len();
        self.recorded_macro = Some(macro_def);
        self.status_message = format!("Imported Sublime macro '{name}' ({count} step(s)).");
        Ok(report)
    }

    /// Returns WCAG AA-verified `(foreground_rgb, background_rgb)` for TrueColor TUI rendering.
    #[must_use]
    pub fn active_sublime_color_rgb(&self) -> Option<([u8; 3], [u8; 3])> {
        self.imported_sublime_color_scheme
            .as_ref()
            .and_then(SublimeColorScheme::verified_canvas_rgb)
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

fn clamp_tui_cursors_after_edits(
    buffer: &RopeBuffer,
    cursors: &MultiCursorState,
    edits: &[TextEdit],
) -> MultiCursorState {
    let mut spans: Vec<(u64, u64, u64)> = edits
        .iter()
        .map(|edit| {
            let start = buffer.byte_to_char(edit.range.start).map_or(0, |c| c.0);
            let end = buffer
                .byte_to_char(edit.range.end)
                .map_or(start, |c| c.0)
                .max(start);
            (start, end, edit.replacement.chars().count() as u64)
        })
        .collect();
    spans.sort_unstable();
    let new_len = spans
        .iter()
        .fold(buffer.len_chars().0, |len, &(start, end, repl)| {
            len.saturating_sub(end - start).saturating_add(repl)
        });
    let map = |offset: CharOffset| -> CharOffset {
        let mut delta: i128 = 0;
        for &(start, end, repl) in &spans {
            if offset.0 <= start {
                break;
            }
            if offset.0 < end {
                let moved = i128::from(start) + delta + i128::from(repl);
                return CharOffset(u64::try_from(moved).unwrap_or(0).min(new_len));
            }
            delta += i128::from(repl) - i128::from(end - start);
        }
        let moved = i128::from(offset.0) + delta;
        CharOffset(u64::try_from(moved).unwrap_or(0).min(new_len))
    };
    let mut after = MultiCursorState {
        primary: cursors.primary,
        selections: cursors
            .selections
            .iter()
            .map(|sel| CursorSelection {
                anchor: map(sel.anchor),
                head: map(sel.head),
                preferred_col: sel.preferred_col,
            })
            .collect(),
    };
    after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
    after
}

fn canonicalize_tui_chord(raw: &str) -> String {
    let mut parts: Vec<String> = raw
        .split('+')
        .map(|part| match part.trim().to_ascii_lowercase().as_str() {
            "super" | "cmd" | "meta" | "primary" => "primary".to_owned(),
            "escape" => "esc".to_owned(),
            other => other.to_owned(),
        })
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() > 1 {
        let key = parts.pop().unwrap_or_default();
        parts.sort();
        parts.push(key);
    }
    parts.join("+")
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

    #[test]
    fn tui_editor_sublime_wave5_snippet_and_color_scheme() {
        let mut ed = TuiEditorState::open_text("demo.rs", "");
        let rep = ed
            .import_sublime_snippet(
                r#"<snippet><content><![CDATA[fn ${1:run}() {}]]></content><tabTrigger>fnr</tabTrigger></snippet>"#,
            )
            .unwrap_or_else(|e| panic!("snippet import: {e}"));
        assert_eq!(rep.imported_count, 1);
        let expanded = ed
            .expand_sublime_snippet("fnr")
            .unwrap_or_else(|e| panic!("expand snippet: {e}"));
        assert_eq!(expanded, "fn run() {}");
        assert!(ed.text().contains("fn run() {}"));
        assert!(ed.dirty);

        assert!(
            ed.import_sublime_snippet(
                r#"<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><snippet><content>&e;</content><tabTrigger>x</tabTrigger></snippet>"#
            )
            .is_err()
        );

        let scheme_rep = ed
            .import_sublime_color_scheme(
                r##"{ "name": "TuiDark", "globals": { "background": "#101018", "foreground": "#f0f0f8" }, "rules": [{ "scope": "keyword", "foreground": "#89b4fa" }] }"##,
            )
            .unwrap_or_else(|e| panic!("color scheme import: {e}"));
        assert!(scheme_rep.imported_count >= 3);
        assert_eq!(
            ed.imported_sublime_color_scheme
                .as_ref()
                .map(|s| s.name.as_str()),
            Some("TuiDark")
        );
    }

    #[test]
    fn tui_editor_sublime_wave5d_bundle_load_and_wcag_rgb() {
        let mut ed = TuiEditorState::open_text("lib.rs", "fn main() {}\n");
        let valid_toml = r##"
[[snippets]]
tab_trigger = "t5d"
content = "let ${1:x} = 1;$0"

[[color_schemes]]
name = "TuiValid"
wcag_aa_globals_ok = true
[color_schemes.globals]
background = "#101018"
foreground = "#f0f0f8"
"##;
        let count = ed
            .load_sublime_bundle_toml(valid_toml)
            .unwrap_or_else(|e| panic!("bundle load: {e}"));
        assert_eq!(count, 2);
        assert_eq!(
            ed.active_sublime_color_rgb(),
            Some(([0xF0, 0xF0, 0xF8], [0x10, 0x10, 0x18]))
        );

        let low_contrast = r##"
[[color_schemes]]
name = "TuiTampered"
wcag_aa_globals_ok = true
[color_schemes.globals]
background = "#222222"
foreground = "#333333"
"##;
        let _ = ed
            .load_sublime_bundle_toml(low_contrast)
            .unwrap_or_else(|e| panic!("low contrast load: {e}"));
        assert_eq!(ed.active_sublime_color_rgb(), None);
    }

    #[test]
    fn tui_editor_sublime_wave5g_imported_keymap_rule_dispatch() {
        let mut ed = TuiEditorState::open_text("lib.rs", "alpha\nbeta\nalpha\n");
        let rep = ed
            .import_sublime_keymap(
                r#"[
                    {"keys":["alt+a"],"command":"find_under_expand"},
                    {"keys":["super+shift+b"],"command":"toggle_bookmark"},
                    {"keys":["super+d"],"command":"find_under_expand"},
                    {"keys":["super+alt+s"],"command":"permute_lines"}
                ]"#,
            )
            .unwrap_or_else(|e| panic!("import keymap: {e}"));
        assert_eq!(rep.imported_count, 3);
        assert_eq!(rep.blocked_safety_chords.len(), 1);

        // Safety chord stays un-overridable even if inserted manually.
        ed.imported_sublime_rules.push(KeybindingRule {
            chord: "Alt+a".to_owned(),
            mode: None,
            when: None,
            command_id: "editor.toggle_bookmark".to_owned(),
        });
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+a")
                .unwrap_or_else(|e| panic!("alt+a dispatch: {e}")),
            None
        );

        assert_eq!(
            ed.dispatch_imported_sublime_chord("super+shift+b")
                .unwrap_or_else(|e| panic!("bookmark dispatch: {e}")),
            Some("editor.toggle_bookmark".to_owned())
        );
        assert_eq!(ed.bookmarked_lines(), vec![0]);

        ed.session.cursors = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(5),
            preferred_col: None,
        });
        assert_eq!(
            ed.dispatch_imported_sublime_chord("Primary+d")
                .unwrap_or_else(|e| panic!("add_next_match dispatch: {e}")),
            Some("editor.add_next_match".to_owned())
        );
        assert_eq!(ed.session.cursors.selections.len(), 2);

        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+super+s")
                .unwrap_or_else(|e| panic!("permute dispatch: {e}")),
            Some("editor.permute_lines".to_owned())
        );
        assert_eq!(ed.text(), "alpha\nalpha\nbeta\n");
    }

    #[test]
    fn tui_editor_sublime_wave5h_multicursor_typing_backspace_delete_paste_and_snippet_tab()
    -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("lib.rs", "alpha beta alpha\ngamma\n");
        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        assert_eq!(ed.add_next_occurrence()?, 1);
        assert_eq!(
            ed.session.cursors.selections[0].ordered(),
            (CharOffset(0), CharOffset(5))
        );
        assert_eq!(ed.add_next_occurrence()?, 2);

        ed.insert_char('X')?;
        assert_eq!(ed.text(), "X beta X\ngamma\n");
        ed.insert_char('1')?;
        assert_eq!(ed.text(), "X1 beta X1\ngamma\n");
        assert!(ed.backspace()?);
        assert_eq!(ed.text(), "X beta X\ngamma\n");
        assert!(ed.undo()?);
        assert_eq!(ed.text(), "X1 beta X1\ngamma\n");
        assert!(ed.delete_forward()?);
        assert_eq!(ed.text(), "X1beta X1gamma\n");

        ed.paste_at_cursors("p1\np2")?;
        assert_eq!(ed.text(), "X1p1beta X1p2gamma\n");

        assert!(ed.collapse_selections_to_primary());
        assert_eq!(ed.session.cursors.selections.len(), 1);

        ed.select_all();
        assert!(ed.delete_forward()?);
        assert_eq!(ed.text(), "");

        let _ = ed.import_sublime_snippet(
            r#"<snippet><content><![CDATA[fn ${1:go}() {}]]></content><tabTrigger>fng</tabTrigger></snippet>"#,
        )?;
        ed.insert_char('f')?;
        ed.insert_char('n')?;
        ed.insert_char('g')?;
        assert!(ed.try_expand_snippet_at_cursor()?);
        assert_eq!(ed.text(), "fn go() {}");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5i_line_ops_and_comment_toggle() -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("script.py", "alpha\nbeta\n");
        ed.toggle_line_comment()?;
        assert_eq!(ed.text(), "# alpha\nbeta\n");
        ed.toggle_line_comment()?;
        assert_eq!(ed.text(), "alpha\nbeta\n");

        ed.duplicate_line_or_selection()?;
        assert_eq!(ed.text(), "alpha\nalpha\nbeta\n");
        ed.swap_lines(false)?;
        assert_eq!(ed.text(), "alpha\nbeta\nalpha\n");
        // Cursor follows swapped `alpha` onto line 2, so indent/outdent/delete act on line 2.
        ed.indent_lines(true)?;
        assert_eq!(ed.text(), "alpha\nbeta\n    alpha\n");
        ed.indent_lines(false)?;
        assert_eq!(ed.text(), "alpha\nbeta\nalpha\n");
        ed.delete_line()?;
        assert_eq!(ed.text(), "alpha\nbeta\n");
        let _ = ed.goto_compound(":1:1")?;
        ed.join_lines()?;
        assert_eq!(ed.text(), "alpha beta\n");
        ed.insert_line(true)?;
        assert_eq!(ed.text(), "\nalpha beta\n");
        assert!(ed.active_cursor_lines().contains(&0));
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5j_selection_case_transpose_brackets_and_autopair()
    -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("lib.rs", "zeta\nalpha\nbeta\n");
        ed.sort_lines(srx_editor::LinePermuteOp::SortAsc)?;
        assert_eq!(ed.text(), "alpha\nbeta\nzeta\n");
        assert!(ed.expand_selection_to_line());
        assert_eq!(
            ed.session.cursors.selections[0].ordered(),
            (CharOffset(0), CharOffset(6))
        );
        assert!(ed.add_cursor_vertical(false));
        assert_eq!(ed.session.cursors.selections.len(), 2);
        assert!(ed.collapse_selections_to_primary());

        let _ = ed.goto_compound(":1:2")?;
        ed.transform_case(srx_editor::CaseTransform::Upper)?;
        assert_eq!(ed.text(), "ALPHA\nbeta\nzeta\n");
        ed.transform_case(srx_editor::CaseTransform::Lower)?;
        assert_eq!(ed.text(), "alpha\nbeta\nzeta\n");

        ed.delete_to_line_boundary(true)?;
        assert_eq!(ed.text(), "a\nbeta\nzeta\n");
        ed.insert_char_auto_pair('(')?;
        assert_eq!(ed.text(), "a()\nbeta\nzeta\n");
        assert!(ed.smart_backspace()?);
        assert_eq!(ed.text(), "a\nbeta\nzeta\n");

        let mut bed = TuiEditorState::open_text("main.rs", "fn f(x) {}");
        let _ = bed.goto_compound(":1:5")?;
        assert!(bed.jump_to_matching_bracket(false));
        assert_eq!(bed.session.cursors.selections[0].head, CharOffset(6));
        let _ = bed.goto_compound(":1:2")?;
        bed.transpose()?;
        assert_eq!(bed.text(), "nf f(x) {}");
        assert!(bed.move_word(true, false));
        assert!(bed.session.cursors.selections[0].head.0 >= 2);
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5k_copy_cut_paste_history_and_replace() -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("main.rs", "alpha\nbeta\ngamma\n");
        let _ = ed.goto_compound(":2:2")?;
        let cut = ed.cut_selection()?;
        assert_eq!(cut.as_deref(), Some("beta\n"));
        assert_eq!(ed.text(), "alpha\ngamma\n");
        ed.paste_clipboard()?;
        assert_eq!(ed.text(), "alpha\nbeta\ngamma\n");
        assert!(!ed.clipboard_history.is_empty());

        // Secret payloads must be omitted from clipboard history.
        let mut sed = TuiEditorState::open_text(
            "tmp.txt",
            &format!("sk-{}{}", "a1b2c3d4e5f6g7h8i9j0", "k1l2m3n4o5p6q7r8s9t0"),
        );
        let _ = sed.copy_selection();
        assert!(sed.clipboard_history.is_empty());

        let mut hed = TuiEditorState::open_text("h.txt", "keep\n");
        let _ = hed.copy_selection();
        assert_eq!(hed.clipboard_history.len(), 1);
        hed.paste_from_history()?;
        assert_eq!(hed.text(), "keep\nkeep\n");

        let mut red = TuiEditorState::open_text("r.rs", "Foo bar foo foobar");
        let count = red.replace_all_literal("foo", "qux", false, true, true)?;
        assert_eq!(count, 2);
        assert_eq!(red.text(), "Qux bar qux foobar");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5l_indentation_eol_whitespace_and_settings() -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("main.rs", "\talpha   \n\t\tbeta\t");
        assert!(!ed.indentation.use_spaces);
        assert_eq!(ed.convert_indentation(true)?, 2);
        assert!(ed.indentation.use_spaces);
        assert!(ed.set_line_ending(srx_editor::LineEnding::Crlf)?);
        assert_eq!(ed.trim_trailing_whitespace()?, 2);
        assert!(ed.ensure_final_newline()?);
        assert_eq!(
            ed.session.buffer.to_bytes(),
            b"    alpha\r\n        beta\r\n"
        );
        assert!(ed.toggle_word_wrap());

        let bundle_toml = r#"
[settings]
tab_size = 2
translate_tabs_to_spaces = false
word_wrap = false
trim_trailing_white_space_on_save = true
ensure_newline_at_eof_on_save = true
"#;
        assert_eq!(ed.load_sublime_bundle_toml(bundle_toml)?, 0);
        assert_eq!(ed.indentation.tab_size, 2);
        assert!(!ed.indentation.use_spaces);
        assert!(!ed.word_wrap);
        assert!(ed.trim_trailing_whitespace_on_save);
        assert!(ed.ensure_newline_at_eof_on_save);
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5m_project_and_macro_imports() -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("main.rs", "");
        let proj = r#"{
            "folders": [{ "path": "src" }, { "path": "../secret" }],
            "build_systems": [{ "cmd": ["sh"] }],
            "settings": { "tab_size": 2, "translate_tabs_to_spaces": true, "word_wrap": true }
        }"#;
        let (folders, proj_report) = ed.import_sublime_project(proj, "/ws/app", false)?;
        assert_eq!(folders, vec!["src"]);
        assert!(
            proj_report
                .skipped_commands
                .iter()
                .any(|s| s == "build_systems")
        );
        assert_eq!(ed.indentation.tab_size, 2);
        assert!(ed.indentation.use_spaces);
        assert!(ed.word_wrap);

        let mac = r#"[
            { "command": "insert", "args": { "characters": "ok" } },
            { "command": "exec" }
        ]"#;
        let mac_report = ed.import_sublime_macro(mac, "m5")?;
        assert_eq!(mac_report.skipped_commands, vec!["exec"]);
        assert!(ed.play_recorded_macro()? >= 1);
        assert_eq!(ed.text(), "ok");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5n_subword_and_nav_history() -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("main.rs", "HTTPServer_fooBar");
        ed.record_nav_position();
        assert!(ed.move_subword(true, false));
        assert_eq!(ed.session.cursors.selections[0].head, CharOffset(4));
        ed.record_nav_position();
        assert!(ed.move_subword(true, false));
        assert_eq!(ed.session.cursors.selections[0].head, CharOffset(10));
        assert!(ed.jump_back());
        assert_eq!(ed.session.cursors.selections[0].head, CharOffset(0));
        assert!(ed.jump_forward());
        assert_eq!(ed.session.cursors.selections[0].head, CharOffset(4));
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5o_block_comment_expansion_and_scroll() -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("main.rs", "let s = \"hi\";\n    a();\n    b();\n");
        ed.session.cursors = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(13),
            preferred_col: None,
        });
        assert!(ed.toggle_block_comment()?);
        assert!(ed.text().starts_with("/* let s = \"hi\"; */"));
        assert!(ed.toggle_block_comment()?);
        assert!(ed.text().starts_with("let s = \"hi\";"));

        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(10)));
        assert!(ed.expand_selection_to_quotes());
        assert_eq!(
            ed.session.cursors.selections[0].ordered(),
            (CharOffset(9), CharOffset(11))
        );
        assert!(ed.expand_selection_to_quotes());
        assert_eq!(
            ed.session.cursors.selections[0].ordered(),
            (CharOffset(8), CharOffset(12))
        );

        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(19)));
        assert!(ed.expand_selection_to_indentation());
        assert_eq!(ed.scroll_lines(2), 2);
        assert_eq!(ed.center_view_on_cursor(2), 2);
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5p_delete_word_slurp_and_select_bookmarks() -> Result<(), TuiError> {
        let mut ed =
            TuiEditorState::open_text("main.rs", "alpha beta gamma\nHTTPServer_fooBar\nneedle\n");
        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(10)));
        assert!(ed.delete_word(false, false)?);
        assert!(ed.text().starts_with("alpha  gamma\n"));
        assert!(ed.delete_word(true, false)?);
        assert!(ed.text().starts_with("alpha \n"));

        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(17)));
        assert!(ed.delete_word(false, true)?);
        assert!(ed.text().contains("HTTP_fooBar"));
        assert!(ed.delete_word(true, true)?);
        assert!(ed.text().contains("HTTPBar"));

        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(18)));
        assert_eq!(ed.use_selection_for_find().as_deref(), Some("needle"));
        assert_eq!(ed.use_selection_for_replace()?.as_deref(), Some("needle"));

        assert!(ed.toggle_bookmark(0));
        assert!(ed.toggle_bookmark(2));
        assert_eq!(ed.select_all_bookmarks(), 2);
        assert_eq!(ed.column_box_select(0, 1, 0, 4)?, 2);
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5q_invert_paragraph_numbers_and_ci_sort() -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("main.rs", "banana\nApple\ncherry\n\npara two\n");
        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        assert!(ed.expand_selection_to_paragraph());
        assert_eq!(
            ed.session.cursors.selections[0].ordered(),
            (CharOffset(0), CharOffset(20))
        );
        assert!(ed.invert_selection());
        assert_eq!(
            ed.session.cursors.selections[0].ordered(),
            (CharOffset(20), CharOffset(30))
        );
        ed.session.cursors = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(20),
            preferred_col: None,
        });
        ed.sort_lines(srx_editor::LinePermuteOp::SortAscIgnoreCase)?;
        assert!(ed.text().starts_with("Apple\nbanana\ncherry\n"));

        let mut seq = TuiEditorState::open_text("n.txt", "a\nb\nc\n");
        let mut c = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        c.add_cursor(CursorSelection::caret(CharOffset(2)));
        c.add_cursor(CursorSelection::caret(CharOffset(4)));
        seq.session.cursors = c;
        assert!(seq.insert_sequence(1, 1)?);
        assert_eq!(seq.text(), "1a\n2b\n3c\n");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5r_marks_paste_indent_tags_cases_and_remove_empty()
    -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("index.html", "<div><p>hi</p></div>");
        ed.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(9)));
        assert!(ed.expand_selection_to_tag());
        assert_eq!(
            ed.session.cursors.selections[0].ordered(),
            (CharOffset(8), CharOffset(10))
        );
        ed.session.buffer = srx_editor::RopeBuffer::from_str("<section><br>");
        ed.session.cursors =
            MultiCursorState::new(CursorSelection::caret(ed.session.buffer.len_chars()));
        assert!(ed.close_tag()?);
        assert_eq!(ed.text(), "<section><br></section>");

        let mut marks = TuiEditorState::open_text("m.rs", "hello world");
        marks.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        assert_eq!(marks.set_mark(), 1);
        marks.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(7)));
        assert!(marks.select_to_mark());
        assert!(marks.swap_with_mark());
        assert!(marks.delete_to_mark()?);
        assert_eq!(marks.text(), "heorld");
        marks.set_mark();
        assert!(marks.clear_mark());

        let mut pi = TuiEditorState::open_text("p.rs", "{\n    \n}");
        pi.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(6)));
        pi.paste_and_indent_at_cursors("  a\n    b")?;
        assert_eq!(pi.text(), "{\n    a\n      b\n}");

        let secret = format!("ghp_{}{}", "1234567890abcdef", "1234567890abcdef1234");
        assert!(pi.paste_and_indent_at_cursors(&secret).is_err());

        let mut cases = TuiEditorState::open_text("c.rs", "HTTPServer\n   \n\nend\n");
        cases.session.cursors = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(10),
            preferred_col: None,
        });
        cases.transform_case(srx_editor::CaseTransform::Snake)?;
        assert!(cases.text().starts_with("http_server\n"));
        cases.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        cases.sort_lines(srx_editor::LinePermuteOp::RemoveEmpty)?;
        assert_eq!(cases.text(), "http_server\nend\n");
        Ok(())
    }

    #[test]
    fn hot_exit_strips_ansi_and_invisible_and_validates_editor_paths() -> Result<(), TuiError> {
        let dir =
            std::env::temp_dir().join(format!("srx-tui-hotexit-hardening-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let ansi_secret = format!("ghp_\x1b[31m{}", "1234567890abcdefghijklmnop");
        let mut ed_ansi = TuiEditorState::open_text("sec.txt", &ansi_secret);
        ed_ansi.dirty = true;
        assert!(!ed_ansi.save_hot_exit(&dir, "/profile/tui", 1_700_000_000_000)?);

        let zwsp_secret = format!("ghp_\u{200B}{}", "1234567890abcdefghijklmnop");
        let mut ed_zwsp = TuiEditorState::open_text("sec.txt", &zwsp_secret);
        ed_zwsp.dirty = true;
        assert!(!ed_zwsp.save_hot_exit(&dir, "/profile/tui", 1_700_000_000_001)?);

        for bad_path in [
            "../evil.rs",
            "a\0b.rs",
            "a\u{202E}b.rs",
            "a\u{E0001}b.rs",
            "C:evil.rs",
            "/etc/passwd",
        ] {
            assert!(
                TuiEditorState::try_open_text(bad_path, "ok").is_err(),
                "expected try_open_text rejection for {bad_path:?}"
            );
            let mut bad_ed = TuiEditorState::open_text(bad_path, "ok");
            bad_ed.dirty = true;
            assert!(
                bad_ed
                    .save_hot_exit(&dir, "/profile/tui", 1_700_000_000_002)
                    .is_err(),
                "expected save_hot_exit rejection for {bad_path:?}"
            );
        }

        let manifest = HotExitManifest {
            schema_version: HOT_EXIT_SCHEMA_VERSION,
            profile_hash: profile_hash_8hex("/profile/tui"),
            entries: vec![HotExitDeltaEntry {
                doc_id: "../escape.rs".to_owned(),
                path: Some("../escape.rs".to_owned()),
                base_blake3_hex: "0".repeat(64),
                delta_bytes: b"hello".to_vec(),
                updated_unix_ms: 1_700_000_000_003,
            }],
        };
        assert!(write_manifest_atomic(&dir, &manifest, HOT_EXIT_MAX_BUFFER_COMPACT_BYTES).is_ok());
        let mut target = TuiEditorState::new_scratch();
        assert!(target.restore_hot_exit(&dir, 1_700_000_000).is_err());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5s_wrap_tag_flip_align_natural_number_and_rulers()
    -> Result<(), TuiError> {
        let mut wrap = TuiEditorState::open_text("w.html", "hi");
        wrap.session.cursors = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(2),
            preferred_col: None,
        });
        wrap.wrap_with_tag("p")?;
        assert_eq!(wrap.text(), "<p>hi</p>");
        assert!(wrap.flip_selections());

        let mut al = TuiEditorState::open_text("a.txt", "a = 1\nlonger = 2");
        let mut c = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        c.add_cursor(CursorSelection::caret(CharOffset(13)));
        al.session.cursors = c;
        assert!(al.align_cursors()?);
        assert_eq!(al.text(), "a      = 1\nlonger = 2");

        let mut nat = TuiEditorState::open_text("n.txt", "item100\nitem2\nitem10\n");
        nat.sort_lines(srx_editor::LinePermuteOp::SortNatural)?;
        assert_eq!(nat.text(), "item2\nitem10\nitem100\n");

        let mut blk = TuiEditorState::open_text("b.txt", "a\n\n   \n\nb\n");
        blk.sort_lines(srx_editor::LinePermuteOp::CollapseBlank)?;
        assert_eq!(blk.text(), "a\n\nb\n");

        let mut num = TuiEditorState::open_text("num.txt", "x = 009");
        num.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(6)));
        assert!(num.increment_number(1)?);
        assert_eq!(num.text(), "x = 010");

        let mut r = TuiEditorState::open_text(
            "wrap.txt",
            "one two three four five six seven eight nine ten eleven twelve",
        );
        let proj = r#"{ "settings": { "rulers": [40] } }"#;
        let _ = r.import_sublime_project(proj, "/ws/app", false)?;
        assert_eq!(r.rulers, vec![40]);
        assert_eq!(r.active_wrap_width(), 40);
        let _ = r.import_sublime_keymap(r#"[{"keys":["alt+q"],"command":"wrap_lines"}]"#)?;
        assert_eq!(
            r.dispatch_imported_sublime_chord("alt+q")?,
            Some("editor.wrap_paragraph".to_owned())
        );
        assert!(r.text().lines().all(|l| l.chars().count() <= 40));
        r.set_ruler_column(None);
        assert!(r.rulers.is_empty());
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5t_arithmetic_unwrap_sort_length_trim_pop_and_reindent()
    -> Result<(), TuiError> {
        let mut ar = TuiEditorState::open_text("a.txt", "10\n20\n30");
        let mut c = MultiCursorState::new(CursorSelection {
            anchor: CharOffset(0),
            head: CharOffset(2),
            preferred_col: None,
        });
        c.add_cursor(CursorSelection {
            anchor: CharOffset(3),
            head: CharOffset(5),
            preferred_col: None,
        });
        c.add_cursor(CursorSelection {
            anchor: CharOffset(6),
            head: CharOffset(8),
            preferred_col: None,
        });
        ar.session.cursors = c;
        assert!(ar.evaluate_arithmetic(Some("x * 2 + i"))?);
        assert_eq!(ar.text(), "20\n41\n62");
        assert!(ar.pop_last_cursor());
        assert_eq!(ar.session.cursors.selections.len(), 2);

        let mut p = TuiEditorState::open_text("p.txt", "one two\nthree   four\n\nfive\nsix\n");
        let _ = p.import_sublime_keymap(
            r#"[{"keys":["alt+u"],"command":"unwrap_lines"},{"keys":["alt+r"],"command":"reindent"}]"#,
        )?;
        assert_eq!(
            p.dispatch_imported_sublime_chord("alt+u")?,
            Some("editor.unwrap_paragraph".to_owned())
        );
        assert_eq!(p.text(), "one two three four\n\nfive six\n");

        let mut ind = TuiEditorState::open_text("src/ind.rs", "fn a() {\nlet x=1;\n}\n");
        ind.indentation = srx_editor::IndentationStyle {
            use_spaces: true,
            tab_size: 2,
        };
        let _ = ind.import_sublime_keymap(r#"[{"keys":["alt+r"],"command":"reindent"}]"#)?;
        assert_eq!(
            ind.dispatch_imported_sublime_chord("alt+r")?,
            Some("editor.reindent".to_owned())
        );
        assert_eq!(ind.text(), "fn a() {\n  let x=1;\n}\n");

        let mut len = TuiEditorState::open_text("l.txt", "bb\na\nccc\naa\n");
        len.sort_lines(srx_editor::LinePermuteOp::SortLength)?;
        assert_eq!(len.text(), "a\naa\nbb\nccc\n");

        let mut trim = TuiEditorState::open_text("t.txt", "  alpha\n\tbeta\ngamma\n");
        assert_eq!(trim.trim_leading_whitespace()?, 2);
        assert_eq!(trim.text(), "alpha\nbeta\ngamma\n");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5u_shuffle_word_brackets_and_codecs() -> Result<(), TuiError> {
        let mut sh = TuiEditorState::open_text("s.txt", "alpha\nbeta\ngamma\ndelta\n");
        sh.sort_lines(srx_editor::LinePermuteOp::Shuffle)?;
        assert_ne!(sh.text(), "alpha\nbeta\ngamma\ndelta\n");

        let mut ed = TuiEditorState::open_text("c.txt", "hello world");
        let km = r#"[
            {"keys":["alt+b"],"command":"encode_base64"},
            {"keys":["alt+d"],"command":"decode_base64"},
            {"keys":["alt+w"],"command":"expand_selection_to_word"}
        ]"#;
        let _ = ed.import_sublime_keymap(km)?;
        ed.session.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(2),
        ));
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+w")?,
            Some("editor.expand_selection_to_word".to_owned())
        );
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+b")?,
            Some("editor.encode_base64".to_owned())
        );
        assert_eq!(ed.text(), "aGVsbG8= world");
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+d")?,
            Some("editor.decode_base64".to_owned())
        );
        assert_eq!(ed.text(), "hello world");

        let mut html = TuiEditorState::open_text("h.txt", "<a&b>");
        html.session.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(5),
            preferred_col: None,
        });
        assert!(html.transform_text_codec(srx_editor::TextCodecOp::HtmlEncode)?);
        assert_eq!(html.text(), "&lt;a&amp;b&gt;");
        assert!(html.transform_text_codec(srx_editor::TextCodecOp::HtmlDecode)?);
        assert_eq!(html.text(), "<a&b>");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5v_cases_json_word_count_and_core_dispatch() -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("w.txt", "httpServer");
        let km = r#"[
            {"keys":["alt+c"],"command":"convert_case_screaming_snake"},
            {"keys":["alt+d"],"command":"convert_case_dot"},
            {"keys":["alt+w"],"command":"word_count"},
            {"keys":["alt+j"],"command":"json_escape"},
            {"keys":["alt+u"],"command":"json_unescape"},
            {"keys":["alt+s"],"command":"select_all"}
        ]"#;
        let _ = ed.import_sublime_keymap(km)?;
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+s")?,
            Some("editor.select_all".to_owned())
        );
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+c")?,
            Some("editor.screaming_snake_case".to_owned())
        );
        assert_eq!(ed.text(), "HTTP_SERVER");
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+s")?,
            Some("editor.select_all".to_owned())
        );
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+d")?,
            Some("editor.dot_case".to_owned())
        );
        assert_eq!(ed.text(), "http.server");
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+w")?,
            Some("editor.word_count".to_owned())
        );
        assert!(ed.status_message.contains("1 words"));

        let mut je = TuiEditorState::open_text("j.txt", "a\"b\n");
        let _ = je.import_sublime_keymap(km)?;
        je.select_all();
        assert_eq!(
            je.dispatch_imported_sublime_chord("alt+j")?,
            Some("editor.json_escape".to_owned())
        );
        assert_eq!(je.text(), "a\\\"b\\n");
        je.select_all();
        assert_eq!(
            je.dispatch_imported_sublime_chord("alt+u")?,
            Some("editor.json_unescape".to_owned())
        );
        assert_eq!(je.text(), "a\"b\n");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5w_rot13_hex_reverse_dups_quotes_whitespace_and_bookmarks()
    -> Result<(), TuiError> {
        let mut ed = TuiEditorState::open_text("r.txt", "Hello");
        let km = r#"[
            {"keys":["alt+r"],"command":"rot13"},
            {"keys":["alt+s"],"command":"select_all"}
        ]"#;
        let _ = ed.import_sublime_keymap(km)?;
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+s")?,
            Some("editor.select_all".to_owned())
        );
        assert_eq!(
            ed.dispatch_imported_sublime_chord("alt+r")?,
            Some("editor.rot13".to_owned())
        );
        assert_eq!(ed.text(), "Uryyb");

        let mut u = TuiEditorState::open_text("u.txt", "Foo\nbar\nfoo\nbaz\n");
        u.sort_lines(srx_editor::LinePermuteOp::UniqueIgnoreCase)?;
        assert_eq!(u.text(), "Foo\nbar\nbaz\n");

        let mut q = TuiEditorState::open_text("q.txt", "let s = \"hi\";");
        q.session.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(10),
        ));
        assert!(q.cycle_quotes()?);
        assert_eq!(q.text(), "let s = 'hi';");

        let mut w = TuiEditorState::open_text("w.txt", "  a   \tb\n");
        assert!(w.collapse_whitespace()?);
        assert_eq!(w.text(), "  a b\n");

        let mut bm = TuiEditorState::open_text("b.txt", "l0\nl1\nl2\nl3");
        if let Some(r) = bm.session.buffer.line_byte_range(1) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        if let Some(r) = bm.session.buffer.line_byte_range(3) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        assert_eq!(bm.invert_bookmarks(), 2);
        assert_eq!(bm.delete_bookmarked_lines()?, 2);
        assert_eq!(bm.text(), "l1\nl3");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5x_cases_sorts_unwrap_toggle_selections_bookmarks_and_bol_eol()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut c = TuiEditorState::open_text("c.txt", "myCool_name");
        c.select_all();
        c.transform_case(srx_editor::CaseTransform::Path)?;
        assert_eq!(c.text(), "my/cool/name");
        c.select_all();
        c.transform_case(srx_editor::CaseTransform::Sentence)?;
        assert_eq!(c.text(), "My cool name");
        c.select_all();
        c.transform_case(srx_editor::CaseTransform::Train)?;
        assert_eq!(c.text(), "My-Cool-Name");

        let mut l = TuiEditorState::open_text("l.txt", "a\nbbb\ncc\n");
        l.sort_lines(srx_editor::LinePermuteOp::SortLengthDesc)?;
        assert_eq!(l.text(), "bbb\ncc\na\n");

        let mut n = TuiEditorState::open_text("n.txt", "10 x\nalpha\n-2 y\n3 z\n");
        n.sort_lines(srx_editor::LinePermuteOp::SortNumeric)?;
        assert_eq!(n.text(), "-2 y\n3 z\n10 x\nalpha\n");

        let mut a = TuiEditorState::open_text("a.txt", "a\na\nb\na\na\n");
        a.sort_lines(srx_editor::LinePermuteOp::UniqueAdjacent)?;
        assert_eq!(a.text(), "a\nb\na\n");

        let mut w = TuiEditorState::open_text("w.txt", "(hello)");
        w.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(3)));
        assert_eq!(w.unwrap_delimiters()?, 1);
        assert_eq!(w.text(), "hello");

        let mut t = TuiEditorState::open_text("t.txt", "enabled");
        assert_eq!(t.toggle_word()?, 1);
        assert_eq!(t.text(), "disabled");

        let mut s = TuiEditorState::open_text("s.txt", "cherry a bb");
        s.session.cursors = MultiCursorState {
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
        assert_eq!(s.sort_selections(false)?, 3);
        assert_eq!(s.text(), "a bb cherry");
        assert_eq!(s.sort_selections(true)?, 2);
        assert_eq!(s.text(), "cherry bb a");

        let mut bm = TuiEditorState::open_text("b.txt", "l0\nl1\nl2\nl3");
        assert_eq!(bm.delete_unbookmarked_lines()?, 0);
        if let Some(r) = bm.session.buffer.line_byte_range(0) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        if let Some(r) = bm.session.buffer.line_byte_range(2) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        assert_eq!(bm.delete_unbookmarked_lines()?, 2);
        assert_eq!(bm.text(), "l0\nl2");

        let mut b = TuiEditorState::open_text("bol.txt", "abcdef");
        b.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(3)));
        b.delete_to_line_boundary(false)?;
        assert_eq!(b.text(), "def");
        b.delete_to_line_boundary(true)?;
        assert_eq!(b.text(), "");

        let mut km = TuiEditorState::open_text("km.txt", "(true)");
        km.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+u"], "command": "unwrap_delimiters" },
                { "keys": ["super+alt+t"], "command": "toggle_word" },
                { "keys": ["super+alt+p"], "command": "convert_case_path" },
                { "keys": ["super+alt+b"], "command": "delete_to_bol" },
                { "keys": ["super+alt+e"], "command": "delete_to_eol" }
            ]"#,
        )?;
        km.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+u")?,
            Some("editor.unwrap_delimiters".to_owned())
        );
        assert_eq!(km.text(), "true");
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+t")?,
            Some("editor.toggle_word".to_owned())
        );
        assert_eq!(km.text(), "false");
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+p")?,
            Some("editor.path_case".to_owned())
        );
        km.session.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(2)));
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+b")?,
            Some("editor.delete_to_bol".to_owned())
        );
        assert_eq!(km.text(), "lse");
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+e")?,
            Some("editor.delete_to_eol".to_owned())
        );
        assert_eq!(km.text(), "");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5y_json_unicode_ansi_lines_suffix_align_and_copy_bookmarks()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut j = TuiEditorState::open_text("j.json", "{\"b\":1,\"a\":2}");
        assert!(j.transform_text_codec(srx_editor::TextCodecOp::JsonSortKeys)?);
        assert_eq!(j.text(), "{\n  \"a\": 2,\n  \"b\": 1\n}");
        assert!(j.transform_text_codec(srx_editor::TextCodecOp::JsonMinify)?);
        assert_eq!(j.text(), "{\"a\":2,\"b\":1}");
        assert!(j.transform_text_codec(srx_editor::TextCodecOp::JsonPretty)?);
        assert!(j.text().contains("\n  \"a\": 2"));

        let mut u = TuiEditorState::open_text("u.txt", "caf\u{00E9}");
        u.select_all();
        assert!(u.transform_text_codec(srx_editor::TextCodecOp::UnicodeEscape)?);
        assert_eq!(u.text(), "caf\\u00E9");
        u.select_all();
        assert!(u.transform_text_codec(srx_editor::TextCodecOp::UnicodeUnescape)?);
        assert_eq!(u.text(), "caf\u{00E9}");

        let mut a = TuiEditorState::open_text("a.txt", "\x1b[31mhi\x1b[0m");
        assert!(a.transform_text_codec(srx_editor::TextCodecOp::StripAnsi)?);
        assert_eq!(a.text(), "hi");

        let mut l = TuiEditorState::open_text("l.txt", "  alpha  \n  100px  \n");
        l.sort_lines(srx_editor::LinePermuteOp::TrimLines)?;
        assert_eq!(l.text(), "alpha\n100px\n");
        l.sort_lines(srx_editor::LinePermuteOp::NumberLines)?;
        assert_eq!(l.text(), "1. alpha\n2. 100px\n");
        l.sort_lines(srx_editor::LinePermuteOp::StripLineNumbers)?;
        assert_eq!(l.text(), "alpha\n100px\n");

        let mut s = TuiEditorState::open_text("s.txt", "a = 1\nlong_key = 2\n");
        assert_eq!(s.align_on_delimiter('=')?, 1);
        assert_eq!(s.text(), "a        = 1\nlong_key = 2\n");
        s.select_all();
        assert_eq!(s.toggle_line_suffix(',')?, 2);
        assert_eq!(s.text(), "a        = 1,\nlong_key = 2,\n");

        let mut bm = TuiEditorState::open_text("b.txt", "l0\nl1\nl2\n");
        if let Some(r) = bm.session.buffer.line_byte_range(0) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        if let Some(r) = bm.session.buffer.line_byte_range(2) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        assert_eq!(bm.copy_bookmarked_lines()?, 2);
        assert_eq!(
            bm.clipboard.as_ref().map(|c| c.text.as_str()),
            Some("l0\nl2")
        );

        let mut km = TuiEditorState::open_text("km.json", "{\"b\":1,\"a\":2}");
        km.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+j"], "command": "json_sort_keys" },
                { "keys": ["super+alt+c"], "command": "toggle_trailing_comma" }
            ]"#,
        )?;
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+j")?,
            Some("editor.json_sort_keys".to_owned())
        );
        assert_eq!(km.text(), "{\n  \"a\": 2,\n  \"b\": 1\n}");
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+c")?,
            Some("editor.toggle_trailing_comma".to_owned())
        );
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave5z_quote_join_split_codecs_selections_brackets_and_cut_bookmarks()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut l = TuiEditorState::open_text("l.txt", "alpha\nbeta\n");
        l.sort_lines(srx_editor::LinePermuteOp::QuoteLinesDouble)?;
        assert_eq!(l.text(), "\"alpha\"\n\"beta\"\n");
        l.sort_lines(srx_editor::LinePermuteOp::JoinLinesComma)?;
        assert_eq!(l.text(), "\"alpha\", \"beta\"\n");
        l.sort_lines(srx_editor::LinePermuteOp::SplitOnComma)?;
        assert_eq!(l.text(), "\"alpha\"\n\"beta\"\n");

        let mut s = TuiEditorState::open_text("s.txt", "Hello, World!");
        s.select_all();
        assert!(s.transform_text_codec(srx_editor::TextCodecOp::Slugify)?);
        assert_eq!(s.text(), "hello-world");
        s.select_all();
        assert!(s.transform_text_codec(srx_editor::TextCodecOp::Blake3Hex)?);
        assert_eq!(s.text().len(), 64);

        let mut b = TuiEditorState::open_text("b.txt", "foo+bar/baz=");
        b.select_all();
        assert!(b.transform_text_codec(srx_editor::TextCodecOp::Base64UrlEncode)?);
        b.select_all();
        assert!(b.transform_text_codec(srx_editor::TextCodecOp::Base64UrlDecode)?);
        assert_eq!(b.text(), "foo+bar/baz=");

        let mut sel = TuiEditorState::open_text("sel.txt", " x  y  x ");
        sel.session.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(3),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(3),
                head: srx_editor::CharOffset(6),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(6),
                head: srx_editor::CharOffset(9),
                preferred_col: None,
            },
        ];
        assert_eq!(sel.trim_selections()?, 3);
        assert_eq!(sel.unique_selections()?, 1);
        assert_eq!(sel.session.cursors.selections.len(), 2);

        let mut br = TuiEditorState::open_text("br.txt", "(x)");
        br.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(1),
            head: srx_editor::CharOffset(2),
            preferred_col: None,
        }];
        assert!(br.cycle_brackets()?);
        assert_eq!(br.text(), "[x]");

        let mut bm = TuiEditorState::open_text("bm.txt", "l0\nl1\nl2\n");
        if let Some(r) = bm.session.buffer.line_byte_range(1) {
            let _ = bm.session.bookmarks.toggle(r.start);
        }
        assert_eq!(bm.cut_bookmarked_lines()?, 1);
        assert_eq!(bm.text(), "l0\nl2\n");
        assert_eq!(bm.clipboard.as_ref().map(|c| c.text.as_str()), Some("l1"));

        let mut sec = TuiEditorState::open_text("sec.txt", "sk-1234567890abcdefghijklmnop\nkeep\n");
        if let Some(r) = sec.session.buffer.line_byte_range(0) {
            let _ = sec.session.bookmarks.toggle(r.start);
        }
        assert!(sec.cut_bookmarked_lines().is_err());
        assert!(sec.text().contains("sk-1234567890"));

        let mut km = TuiEditorState::open_text("km.txt", "a.b+");
        km.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+r"], "command": "regex_escape" },
                { "keys": ["super+alt+q"], "command": "quote_lines_single" }
            ]"#,
        )?;
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+r")?,
            Some("editor.regex_escape".to_owned())
        );
        assert_eq!(km.text(), r"a\.b\+");
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+q")?,
            Some("editor.quote_lines_single".to_owned())
        );
        assert_eq!(km.text(), r"'a\\.b\\+'");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave6a_unquote_split_markdown_codecs_drop_rotate_and_wrap()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut q = TuiEditorState::open_text("q.txt", "\"a\\\"b\"\n'c'\n");
        q.sort_lines(srx_editor::LinePermuteOp::UnquoteLines)?;
        assert_eq!(q.text(), "a\"b\nc\n");

        let mut ws = TuiEditorState::open_text("ws.txt", "a   b\tc\n");
        ws.sort_lines(srx_editor::LinePermuteOp::SplitOnWhitespace)?;
        assert_eq!(ws.text(), "a\nb\nc\n");

        let mut md = TuiEditorState::open_text("md.txt", "one\ntwo\n");
        md.sort_lines(srx_editor::LinePermuteOp::ToggleBulletList)?;
        assert_eq!(md.text(), "- one\n- two\n");
        md.sort_lines(srx_editor::LinePermuteOp::ToggleTodoCheckbox)?;
        assert_eq!(md.text(), "- [ ] one\n- [ ] two\n");
        md.sort_lines(srx_editor::LinePermuteOp::ToggleTodoCheckbox)?;
        assert_eq!(md.text(), "- [x] one\n- [x] two\n");
        md.sort_lines(srx_editor::LinePermuteOp::ToggleTodoCheckbox)?;
        assert_eq!(md.text(), "one\ntwo\n");

        let mut sh = TuiEditorState::open_text("sh.txt", "it's ok");
        sh.select_all();
        assert!(sh.transform_text_codec(srx_editor::TextCodecOp::ShellQuote)?);
        assert_eq!(sh.text(), "'it'\\''s ok'");

        let mut h = TuiEditorState::open_text("h.txt", "<p>hi</p>");
        assert!(h.transform_text_codec(srx_editor::TextCodecOp::StripHtmlTags)?);
        assert_eq!(h.text(), "hi");

        let mut n = TuiEditorState::open_text("n.txt", "  a\t b\n c ");
        assert!(n.transform_text_codec(srx_editor::TextCodecOp::NormalizeWhitespace)?);
        assert_eq!(n.text(), "a b c");

        let mut qs = TuiEditorState::open_text("qs.txt", "?b=2&a=hi");
        assert!(qs.transform_text_codec(srx_editor::TextCodecOp::QueryStringToJson)?);
        assert!(qs.transform_text_codec(srx_editor::TextCodecOp::JsonToQueryString)?);
        assert_eq!(qs.text(), "a=hi&b=2");

        let mut r = TuiEditorState::open_text("r.txt", "one two three");
        r.session.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(0),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(3),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(4),
                head: srx_editor::CharOffset(7),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(8),
                head: srx_editor::CharOffset(13),
                preferred_col: None,
            },
        ];
        assert_eq!(r.drop_empty_selections(), 1);
        assert_eq!(r.rotate_selections(true)?, 3);
        assert_eq!(r.text(), "three one two");
        assert_eq!(r.rotate_selections(false)?, 3);
        assert_eq!(r.text(), "one two three");

        let mut km = TuiEditorState::open_text("km.txt", "foo");
        km.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+p"], "command": "wrap_with_parens" },
                { "keys": ["super+alt+b"], "command": "wrap_with_backticks" }
            ]"#,
        )?;
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+p")?,
            Some("editor.wrap_with_parens".to_owned())
        );
        assert_eq!(km.text(), "(foo)");
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+b")?,
            Some("editor.wrap_with_backticks".to_owned())
        );
        assert_eq!(km.text(), "(`foo`)");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave6b_sorts_backtick_join_radix_ascii_csv_and_cursor_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut s1 = TuiEditorState::open_text("s1.txt", "b\nA\nc\n");
        s1.sort_lines(srx_editor::LinePermuteOp::SortDescIgnoreCase)?;
        assert_eq!(s1.text(), "c\nb\nA\n");

        let mut s2 = TuiEditorState::open_text("s2.txt", "item2\nitem100\nitem10\n");
        s2.sort_lines(srx_editor::LinePermuteOp::SortNaturalDesc)?;
        assert_eq!(s2.text(), "item100\nitem10\nitem2\n");

        let mut bt = TuiEditorState::open_text("bt.txt", "a\nb\n");
        bt.sort_lines(srx_editor::LinePermuteOp::QuoteLinesBacktick)?;
        assert_eq!(bt.text(), "`a`\n`b`\n");

        let mut js = TuiEditorState::open_text("js.txt", " one\n\n two \n");
        js.sort_lines(srx_editor::LinePermuteOp::JoinLinesSpace)?;
        assert_eq!(js.text(), "one two\n");

        let mut num = TuiEditorState::open_text("n.txt", "-16");
        num.select_all();
        assert!(num.transform_text_codec(srx_editor::TextCodecOp::DecToHex)?);
        assert_eq!(num.text(), "-0x10");
        num.select_all();
        assert!(num.transform_text_codec(srx_editor::TextCodecOp::HexToDec)?);
        assert_eq!(num.text(), "-16");

        let mut af = TuiEditorState::open_text("af.txt", "caf\u{00E9}");
        assert!(af.transform_text_codec(srx_editor::TextCodecOp::AsciiFold)?);
        assert_eq!(af.text(), "cafe");

        let mut cur = TuiEditorState::open_text("c.txt", "hello world");
        cur.session.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(5),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(6),
                head: srx_editor::CharOffset(11),
                preferred_col: None,
            },
        ];
        assert_eq!(cur.shrink_selections(), 2);
        assert_eq!(cur.expand_selections(), 2);
        assert!(cur.keep_last_cursor());
        assert_eq!(
            cur.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(6), srx_editor::CharOffset(11))
        );

        let mut km = TuiEditorState::open_text("km.txt", "10");
        km.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+b"], "command": "dec_to_bin" },
                { "keys": ["super+alt+d"], "command": "bin_to_dec" }
            ]"#,
        )?;
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+b")?,
            Some("editor.dec_to_bin".to_owned())
        );
        assert_eq!(km.text(), "0b1010");
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+d")?,
            Some("editor.bin_to_dec".to_owned())
        );
        assert_eq!(km.text(), "10");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave6c_sorts_unique_tab_csv_oct_sql_punct_and_line_select_dup()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut s1 = TuiEditorState::open_text("s1.txt", "2 a\n10 b\n1 c\n");
        s1.sort_lines(srx_editor::LinePermuteOp::SortNumericDesc)?;
        assert_eq!(s1.text(), "10 b\n2 a\n1 c\n");

        let mut uq = TuiEditorState::open_text("uq.txt", "a\nb\na\nc\n");
        uq.sort_lines(srx_editor::LinePermuteOp::KeepUniqueOnly)?;
        assert_eq!(uq.text(), "b\nc\n");

        let mut jt = TuiEditorState::open_text("jt.txt", " one\n\n two \n");
        jt.sort_lines(srx_editor::LinePermuteOp::JoinLinesTab)?;
        assert_eq!(jt.text(), "one\ttwo\n");

        let mut o = TuiEditorState::open_text("o.txt", "64");
        o.select_all();
        assert!(o.transform_text_codec(srx_editor::TextCodecOp::DecToOct)?);
        assert_eq!(o.text(), "0o100");
        o.select_all();
        assert!(o.transform_text_codec(srx_editor::TextCodecOp::OctToDec)?);
        assert_eq!(o.text(), "64");

        let mut p = TuiEditorState::open_text("p.txt", "hi, world!");
        assert!(p.transform_text_codec(srx_editor::TextCodecOp::StripPunctuation)?);
        assert_eq!(p.text(), "hi world");

        let mut dup = TuiEditorState::open_text("d.txt", "ab");
        dup.select_all();
        assert_eq!(dup.duplicate_selections()?, 1);
        assert_eq!(dup.text(), "abab");

        let mut km = TuiEditorState::open_text("km.txt", "O'Reilly");
        km.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+e"], "command": "sql_escape" },
                { "keys": ["super+alt+u"], "command": "sql_unescape" }
            ]"#,
        )?;
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+e")?,
            Some("editor.sql_escape".to_owned())
        );
        assert_eq!(km.text(), "'O''Reilly'");
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+u")?,
            Some("editor.sql_unescape".to_owned())
        );
        assert_eq!(km.text(), "O'Reilly");
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave6d_word_desc_semicolon_blockquote_xml_digits_md_and_doc_edge_cursors()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut wd = TuiEditorState::open_text("wd.txt", "a\none two three\nx y\np q\n");
        wd.sort_lines(srx_editor::LinePermuteOp::SortByWordCountDesc)?;
        assert_eq!(wd.text(), "one two three\nx y\np q\na\n");

        let mut sc = TuiEditorState::open_text("sc.txt", "a; b; ; c\n");
        sc.sort_lines(srx_editor::LinePermuteOp::SplitOnSemicolon)?;
        assert_eq!(sc.text(), "a\nb\nc\n");
        sc.sort_lines(srx_editor::LinePermuteOp::JoinLinesSemicolon)?;
        assert_eq!(sc.text(), "a; b; c\n");

        let mut bq = TuiEditorState::open_text("bq.txt", "  alpha\n\n  beta\n");
        bq.sort_lines(srx_editor::LinePermuteOp::ToggleBlockquote)?;
        assert_eq!(bq.text(), "  > alpha\n\n  > beta\n");
        bq.sort_lines(srx_editor::LinePermuteOp::ToggleBlockquote)?;
        assert_eq!(bq.text(), "  alpha\n\n  beta\n");

        let mut dg = TuiEditorState::open_text("dg.txt", "ab12cd34");
        assert!(dg.transform_text_codec(srx_editor::TextCodecOp::StripDigits)?);
        assert_eq!(dg.text(), "abcd");

        let mut kd = TuiEditorState::open_text("kd.txt", "ab12cd34");
        assert!(kd.transform_text_codec(srx_editor::TextCodecOp::KeepDigitsOnly)?);
        assert_eq!(kd.text(), "1234");

        let mut rw = TuiEditorState::open_text("rw.txt", "one two three\nfour five");
        assert!(rw.transform_text_codec(srx_editor::TextCodecOp::ReverseWords)?);
        assert_eq!(rw.text(), "three two one\nfive four");

        let mut md = TuiEditorState::open_text(
            "md.txt",
            "## **Bold** *it* `code` [link](https://example.com) snake_case",
        );
        assert!(md.transform_text_codec(srx_editor::TextCodecOp::StripMarkdown)?);
        assert_eq!(md.text(), "Bold it code link snake_case");

        let mut km = TuiEditorState::open_text("km.txt", "<x>&'\"");
        km.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+e"], "command": "xml_escape" },
                { "keys": ["super+alt+u"], "command": "xml_unescape" },
                { "keys": ["super+alt+b"], "command": "select_to_bof" },
                { "keys": ["super+alt+f"], "command": "select_to_eof" },
                { "keys": ["super+alt+["], "command": "collapse_selections_to_start" },
                { "keys": ["super+alt+]"], "command": "collapse_selections_to_end" }
            ]"#,
        )?;
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+e")?,
            Some("editor.xml_escape".to_owned())
        );
        assert_eq!(km.text(), "&lt;x&gt;&amp;&apos;&quot;");
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+u")?,
            Some("editor.xml_unescape".to_owned())
        );
        assert_eq!(km.text(), "<x>&'\"");

        km.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(2),
            head: srx_editor::CharOffset(4),
            preferred_col: None,
        }];
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+b")?,
            Some("editor.select_to_bof".to_owned())
        );
        assert_eq!(
            km.session.cursors.selections[0].head,
            srx_editor::CharOffset(0)
        );
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+f")?,
            Some("editor.select_to_eof".to_owned())
        );
        assert_eq!(
            km.session.cursors.selections[0].head,
            srx_editor::CharOffset(6)
        );
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+[")?,
            Some("editor.collapse_selections_to_start".to_owned())
        );
        assert_eq!(
            km.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(2), srx_editor::CharOffset(2))
        );
        assert!(km.select_to_doc_boundary(true)?);
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+]")?,
            Some("editor.collapse_selections_to_end".to_owned())
        );
        assert_eq!(
            km.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(6), srx_editor::CharOffset(6))
        );

        let mut ro = TuiEditorState::open_text("ro.txt", "ab12");
        ro.session.large_file_readonly = true;
        assert!(ro.is_large_file_mode());
        assert!(ro.select_to_doc_boundary(true).is_ok());
        assert!(ro.collapse_selections_to_edge(false));
        assert!(
            ro.sort_lines(srx_editor::LinePermuteOp::ToggleBlockquote)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave6e_pipe_last_word_trim_edge_c_rot47_ascii_spaces_rev_wrap_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut p = TuiEditorState::open_text("p.txt", "a | b | | c\n");
        p.sort_lines(srx_editor::LinePermuteOp::SplitOnPipe)?;
        assert_eq!(p.text(), "a\nb\nc\n");
        p.sort_lines(srx_editor::LinePermuteOp::JoinLinesPipe)?;
        assert_eq!(p.text(), "a | b | c\n");

        let mut lw = TuiEditorState::open_text("lw.txt", "z Beta\na alpha\nm Gamma\n");
        lw.sort_lines(srx_editor::LinePermuteOp::SortByLastWord)?;
        assert_eq!(lw.text(), "a alpha\nz Beta\nm Gamma\n");

        let mut te = TuiEditorState::open_text("te.txt", "\n  \none\n\ntwo\n  \n");
        te.sort_lines(srx_editor::LinePermuteOp::TrimEmptyEdgeLines)?;
        assert_eq!(te.text(), "one\n\ntwo\n");

        let mut na = TuiEditorState::open_text("na.txt", "café résumé!");
        assert!(na.transform_text_codec(srx_editor::TextCodecOp::StripNonAscii)?);
        assert_eq!(na.text(), "caf rsum!");

        let mut sp = TuiEditorState::open_text("sp.txt", "a   \t b\nc\t\td");
        assert!(sp.transform_text_codec(srx_editor::TextCodecOp::CollapseSpaces)?);
        assert_eq!(sp.text(), "a b\nc d");

        let mut rc = TuiEditorState::open_text("rc.txt", "abc\n123");
        assert!(rc.transform_text_codec(srx_editor::TextCodecOp::ReverseCharsPerLine)?);
        assert_eq!(rc.text(), "cba\n321");

        let mut km = TuiEditorState::open_text("km.txt", "a\"b\nc");
        km.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+e"], "command": "c_string_escape" },
                { "keys": ["super+alt+u"], "command": "c_string_unescape" },
                { "keys": ["super+alt+r"], "command": "rot47" },
                { "keys": ["super+alt+d"], "command": "wrap_with_double_quotes" },
                { "keys": ["super+alt+s"], "command": "wrap_with_single_quotes" },
                { "keys": ["super+alt+a"], "command": "wrap_with_angle_brackets" },
                { "keys": ["super+alt+f"], "command": "drop_first_cursor" }
            ]"#,
        )?;
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+e")?,
            Some("editor.c_string_escape".to_owned())
        );
        assert_eq!(km.text(), "a\\\"b\\nc");
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+u")?,
            Some("editor.c_string_unescape".to_owned())
        );
        assert_eq!(km.text(), "a\"b\nc");

        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+r")?,
            Some("editor.rot47".to_owned())
        );
        assert_ne!(km.text(), "a\"b\nc");
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+r")?,
            Some("editor.rot47".to_owned())
        );
        assert_eq!(km.text(), "a\"b\nc");

        let mut w = TuiEditorState::open_text("w.txt", "hi");
        w.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+d"], "command": "wrap_with_double_quotes" },
                { "keys": ["super+alt+s"], "command": "wrap_with_single_quotes" },
                { "keys": ["super+alt+a"], "command": "wrap_with_angle_brackets" }
            ]"#,
        )?;
        w.select_all();
        assert_eq!(
            w.dispatch_imported_sublime_chord("Primary+Alt+d")?,
            Some("editor.wrap_with_double_quotes".to_owned())
        );
        assert_eq!(w.text(), "\"hi\"");
        w.select_all();
        assert_eq!(
            w.dispatch_imported_sublime_chord("Primary+Alt+s")?,
            Some("editor.wrap_with_single_quotes".to_owned())
        );
        assert_eq!(w.text(), "'\"hi\"'");
        w.select_all();
        assert_eq!(
            w.dispatch_imported_sublime_chord("Primary+Alt+a")?,
            Some("editor.wrap_with_angle_brackets".to_owned())
        );
        assert_eq!(w.text(), "<'\"hi\"'>");

        km.session.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(1),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(2),
                head: srx_editor::CharOffset(3),
                preferred_col: None,
            },
        ];
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+f")?,
            Some("editor.drop_first_cursor".to_owned())
        );
        assert_eq!(km.session.cursors.selections.len(), 1);
        assert_eq!(
            km.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(2), srx_editor::CharOffset(3))
        );

        let mut ro = TuiEditorState::open_text("ro.txt", "ab cd");
        ro.session.large_file_readonly = true;
        ro.session.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(2),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(3),
                head: srx_editor::CharOffset(5),
                preferred_col: None,
            },
        ];
        assert!(ro.drop_first_cursor());
        assert!(
            ro.sort_lines(srx_editor::LinePermuteOp::SplitOnPipe)
                .is_err()
        );
        assert!(ro.wrap_selections('"', '"').is_err());
        Ok(())
    }

    #[test]
    fn tui_editor_sublime_wave6f_last_word_desc_tab_numbered_ext_radix_filter_sort_words_align_alt()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut lwd = TuiEditorState::open_text("lwd.txt", "z Beta\na alpha\nm Gamma\n");
        lwd.sort_lines(srx_editor::LinePermuteOp::SortByLastWordDesc)?;
        assert_eq!(lwd.text(), "m Gamma\nz Beta\na alpha\n");

        let mut tb = TuiEditorState::open_text("tb.txt", "a\t b\t\tc\n");
        tb.sort_lines(srx_editor::LinePermuteOp::SplitOnTab)?;
        assert_eq!(tb.text(), "a\nb\nc\n");

        let mut nl = TuiEditorState::open_text("nl.txt", "  alpha\n\n  beta\n");
        nl.sort_lines(srx_editor::LinePermuteOp::ToggleNumberedList)?;
        assert_eq!(nl.text(), "  1. alpha\n\n  2. beta\n");
        nl.sort_lines(srx_editor::LinePermuteOp::ToggleNumberedList)?;
        assert_eq!(nl.text(), "  alpha\n\n  beta\n");

        let mut ex =
            TuiEditorState::open_text("ex.txt", "Makefile\nsrc/main.rs\nweb/app.css\nCargo.toml\n");
        ex.sort_lines(srx_editor::LinePermuteOp::SortByExtension)?;
        assert_eq!(
            ex.text(),
            "web/app.css\nsrc/main.rs\nCargo.toml\nMakefile\n"
        );

        let mut cc = TuiEditorState::open_text("cc.txt", "a\0b\x07c\te\n");
        assert!(cc.transform_text_codec(srx_editor::TextCodecOp::StripControlChars)?);
        assert_eq!(cc.text(), "abc\te\n");

        let mut kl = TuiEditorState::open_text("kl.txt", "a1-b2! c");
        assert!(kl.transform_text_codec(srx_editor::TextCodecOp::KeepLettersOnly)?);
        assert_eq!(kl.text(), "abc");

        let mut ka = TuiEditorState::open_text("ka.txt", "a1-b2! c");
        assert!(ka.transform_text_codec(srx_editor::TextCodecOp::KeepAlphanumeric)?);
        assert_eq!(ka.text(), "a1b2c");

        let mut sw = TuiEditorState::open_text("sw.txt", "pear Apple banana\n2 1");
        assert!(sw.transform_text_codec(srx_editor::TextCodecOp::SortWordsPerLine)?);
        assert_eq!(sw.text(), "Apple banana pear\n1 2");

        let mut km = TuiEditorState::open_text("km.txt", "0x0a");
        km.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+b"], "command": "hex_to_bin" },
                { "keys": ["super+alt+h"], "command": "bin_to_hex" },
                { "keys": ["super+alt+p"], "command": "align_on_pipe" },
                { "keys": ["super+alt+c"], "command": "align_on_comma" },
                { "keys": ["super+alt+e"], "command": "keep_even_cursors" },
                { "keys": ["super+alt+o"], "command": "keep_odd_cursors" }
            ]"#,
        )?;
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+b")?,
            Some("editor.hex_to_bin".to_owned())
        );
        assert_eq!(km.text(), "0b1010");
        km.select_all();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+h")?,
            Some("editor.bin_to_hex".to_owned())
        );
        assert_eq!(km.text(), "0xa");

        let mut ap = TuiEditorState::open_text("ap.txt", "a | 1\nlong | 2\n");
        ap.import_sublime_keymap(r#"[{ "keys": ["super+alt+p"], "command": "align_on_pipe" }]"#)?;
        ap.select_all();
        assert_eq!(
            ap.dispatch_imported_sublime_chord("Primary+Alt+p")?,
            Some("editor.align_on_pipe".to_owned())
        );
        assert_eq!(ap.text(), "a    | 1\nlong | 2\n");

        let mut ac = TuiEditorState::open_text("ac.txt", "a, 1\nlong, 2\n");
        ac.import_sublime_keymap(r#"[{ "keys": ["super+alt+c"], "command": "align_on_comma" }]"#)?;
        ac.select_all();
        assert_eq!(
            ac.dispatch_imported_sublime_chord("Primary+Alt+c")?,
            Some("editor.align_on_comma".to_owned())
        );
        assert_eq!(ac.text(), "a   , 1\nlong, 2\n");

        km.session.cursors.selections = (0..4)
            .map(|i| srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(i),
                head: srx_editor::CharOffset(i),
                preferred_col: None,
            })
            .collect();
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+e")?,
            Some("editor.keep_even_cursors".to_owned())
        );
        assert_eq!(km.session.cursors.selections.len(), 2);
        assert_eq!(
            km.dispatch_imported_sublime_chord("Primary+Alt+o")?,
            Some("editor.keep_odd_cursors".to_owned())
        );
        assert_eq!(km.session.cursors.selections.len(), 1);
        assert_eq!(
            km.session.cursors.selections[0].ordered(),
            (srx_editor::CharOffset(2), srx_editor::CharOffset(2))
        );

        let mut ro = TuiEditorState::open_text("ro.txt", "a | 1\nlong | 2\n");
        ro.session.large_file_readonly = true;
        ro.session.cursors.selections = (0..2)
            .map(|i| srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(i),
                head: srx_editor::CharOffset(i),
                preferred_col: None,
            })
            .collect();
        assert_eq!(ro.keep_alternating_cursors(false), 1);
        assert!(ro.align_on_delimiter('|').is_err());
        assert!(
            ro.sort_lines(srx_editor::LinePermuteOp::ToggleNumberedList)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn wave6g_tui_ext_desc_colon_double_space_radix_words_split_and_suffixes()
    -> Result<(), TuiError> {
        let mut ex = TuiEditorState::open_text("exd.txt", "a.md\nMakefile\nb.rs\nc.js\n");
        ex.sort_lines(srx_editor::LinePermuteOp::SortByExtensionDesc)?;
        assert_eq!(ex.text(), "b.rs\na.md\nc.js\nMakefile\n");

        let mut col = TuiEditorState::open_text("col.txt", "alpha: beta : gamma\n");
        col.sort_lines(srx_editor::LinePermuteOp::SplitOnColon)?;
        assert_eq!(col.text(), "alpha\nbeta\ngamma\n");
        col.sort_lines(srx_editor::LinePermuteOp::JoinLinesColon)?;
        assert_eq!(col.text(), "alpha: beta: gamma\n");

        let mut ds = TuiEditorState::open_text("ds.txt", "a\nb\nc\n");
        ds.sort_lines(srx_editor::LinePermuteOp::DoubleSpaceLines)?;
        assert_eq!(ds.text(), "a\n\nb\n\nc\n");

        let mut rad = TuiEditorState::open_text("rad.txt", "0o12");
        rad.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: rad.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(rad.transform_text_codec(srx_editor::TextCodecOp::OctToHex)?);
        assert_eq!(rad.text(), "0xa");
        rad.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: rad.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(rad.transform_text_codec(srx_editor::TextCodecOp::HexToOct)?);
        assert_eq!(rad.text(), "0o12");
        rad.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: rad.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(rad.transform_text_codec(srx_editor::TextCodecOp::OctToBin)?);
        assert_eq!(rad.text(), "0b1010");
        rad.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: rad.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(rad.transform_text_codec(srx_editor::TextCodecOp::BinToOct)?);
        assert_eq!(rad.text(), "0o12");

        let mut uw = TuiEditorState::open_text("uw.txt", "a b a c b\nx y x");
        assert!(uw.transform_text_codec(srx_editor::TextCodecOp::UniqueWordsPerLine)?);
        assert_eq!(uw.text(), "a b c\nx y");

        let mut swd = TuiEditorState::open_text("swd.txt", "pear Apple banana\n1 2");
        assert!(swd.transform_text_codec(srx_editor::TextCodecOp::SortWordsPerLineDesc)?);
        assert_eq!(swd.text(), "pear banana Apple\n2 1");

        let mut ws = TuiEditorState::open_text("ws.txt", "foo, bar_baz  qux\n");
        ws.import_sublime_keymap(
            r#"[
                { "keys": ["super+alt+w"], "command": "split_selections_into_words" },
                { "keys": ["super+alt+c"], "command": "split_selections_into_chars" },
                { "keys": ["super+alt+p"], "command": "toggle_trailing_colon" }
            ]"#,
        )?;
        ws.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: ws.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert_eq!(
            ws.dispatch_imported_sublime_chord("Primary+Alt+w")?,
            Some("editor.split_selections_into_words".to_owned())
        );
        assert_eq!(ws.session.cursors.selections.len(), 3);

        let mut cs = TuiEditorState::open_text("cs.txt", "abc");
        cs.import_sublime_keymap(
            r#"[{ "keys": ["super+alt+c"], "command": "split_selections_into_chars" }]"#,
        )?;
        cs.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(3),
            preferred_col: None,
        }];
        assert_eq!(
            cs.dispatch_imported_sublime_chord("Primary+Alt+c")?,
            Some("editor.split_selections_into_chars".to_owned())
        );
        assert_eq!(cs.session.cursors.selections.len(), 3);

        let mut suf = TuiEditorState::open_text("suf.txt", "one\ntwo\n");
        suf.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: suf.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert_eq!(suf.toggle_line_suffix(':')?, 2);
        assert_eq!(suf.text(), "one:\ntwo:\n");
        suf.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: suf.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert_eq!(suf.toggle_line_suffix('.')?, 2);
        assert_eq!(suf.text(), "one:.\ntwo:.\n");

        let mut ro = TuiEditorState::open_text("ro.txt", "alpha beta\n");
        ro.session.large_file_readonly = true;
        ro.session.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: ro.session.buffer.len_chars(),
            preferred_col: None,
        }];
        assert!(ro.split_selections_into_words()?);
        assert!(ro.split_selections_into_chars()?);
        assert!(ro.toggle_line_suffix(':').is_err());
        assert!(
            ro.sort_lines(srx_editor::LinePermuteOp::DoubleSpaceLines)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn confined_open_and_save_roundtrip_blocks_traversal_and_secrets() -> Result<(), TuiError> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("srx-tui-ed-save-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).map_err(|e| TuiError::EditorError {
            detail: e.to_string(),
        })?;
        std::fs::write(dir.join("src/main.rs"), "fn main() {}\n").map_err(|e| {
            TuiError::EditorError {
                detail: e.to_string(),
            }
        })?;

        let mut ed = TuiEditorState::open_workspace_file(&dir, "src/main.rs")?;
        assert_eq!(ed.text(), "fn main() {}\n");
        ed.insert_char('/')?;
        ed.insert_char('/')?;
        let written = ed.save_to_disk(&dir)?;
        assert!(written > 0);
        assert!(!ed.dirty);
        let saved = std::fs::read_to_string(dir.join("src/main.rs")).map_err(|e| {
            TuiError::EditorError {
                detail: e.to_string(),
            }
        })?;
        assert!(saved.contains("//"));

        assert!(TuiEditorState::open_workspace_file(&dir, "../escape.rs").is_err());

        let fake_tok = format!("{}{}", "ghp_", "1234567890abcdef1234567890abcdef1234");
        let mut secret_ed =
            TuiEditorState::open_text("src/main.rs", &format!("let k = \"{fake_tok}\";\n"));
        assert!(secret_ed.save_to_disk(&dir).is_err());
        let after = std::fs::read_to_string(dir.join("src/main.rs")).map_err(|e| {
            TuiError::EditorError {
                detail: e.to_string(),
            }
        })?;
        assert!(!after.contains(&fake_tok));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
