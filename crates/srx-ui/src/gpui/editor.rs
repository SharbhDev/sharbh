//! Editor, workspace file, search, inline assist, bookmark/macro, Sublime
//! import, delta sync, and passive VSCode import methods for
//! [`SharbhDesktopView`] (`design/reliability.md` Phase 3 Slice 3).

use crate::gpui_app::{InputTarget, SharbhDesktopView, VsCodeImportUiSummary};
use crate::state::{
    MAX_SESSION_HEADERS_COUNT, SESSION_HEADERS_FILENAME, SESSION_HEADERS_SCHEMA_VER,
    SessionHeaderEntryV1, SessionHeadersV1, load_or_default_session_headers_file,
    save_session_headers_file,
};
use crate::workspace::{DEFAULT_EDITOR_PAGE_LINES, FilePreviewKind};
use crate::zed_delta::UiDeltaAuthor;
use crate::zed_runtime::DapBreakpointKind;
use gpui::ScrollStrategy;
use srx_editor::{KeymapMode, TextBuffer};
use srx_kit::{PartRegion, SurfaceError};

/// Target action represented by an entry in the floating Goto Anything overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GotoAnythingAction {
    OpenFile(String),
    JumpLine { line_idx: usize, col: usize },
    Compound(String),
    Command { label: String, hint: String },
}

/// Ranked entry displayed inside the floating Goto Anything overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GotoAnythingItem {
    pub label: String,
    pub hint: String,
    pub icon: &'static str,
    pub action: GotoAnythingAction,
}
use std::path::Path;

fn editor_line_col_char_pos(
    doc: &crate::workspace::EditorDocument,
    line_idx: usize,
    col: usize,
) -> Result<
    (
        srx_editor::CharOffset,
        srx_editor::CharOffset,
        srx_editor::CharOffset,
    ),
    SurfaceError,
> {
    use srx_editor::{ByteOffset, CharOffset};

    let clamped_line = line_idx.min(doc.line_count().saturating_sub(1));
    let Some(range) = doc.buffer.line_byte_range(clamped_line as u64) else {
        return Err(SurfaceError::Platform("line out of range".to_owned()));
    };
    let line_text = doc.buffer.slice_utf8(range.clone()).unwrap_or_default();
    let trimmed = line_text
        .strip_suffix("\r\n")
        .or_else(|| line_text.strip_suffix('\n'))
        .unwrap_or(&line_text);
    let max_col = trimmed.chars().count();
    let clamped_col = col.min(max_col);
    let rel_byte = trimmed
        .char_indices()
        .nth(clamped_col)
        .map(|(b, _)| b)
        .unwrap_or(trimmed.len());
    let line_start_char = doc
        .buffer
        .byte_to_char(range.start)
        .unwrap_or(CharOffset(0));
    let pos_byte = ByteOffset(range.start.0.saturating_add(rel_byte as u64));
    let pos_char = doc.buffer.byte_to_char(pos_byte).unwrap_or(line_start_char);
    let line_end_char = CharOffset(line_start_char.0.saturating_add(max_col as u64));
    Ok((pos_char, line_start_char, line_end_char))
}

fn editor_word_span_at(
    doc: &crate::workspace::EditorDocument,
    pos_char: srx_editor::CharOffset,
) -> (srx_editor::CharOffset, srx_editor::CharOffset) {
    let mut tmp = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(pos_char));
    let _ = tmp.expand_selection_to_word(&doc.buffer);
    tmp.selections
        .first()
        .map(|s| s.ordered())
        .unwrap_or((pos_char, pos_char))
}

impl SharbhDesktopView {
    /// Toggles a bookmark on the active cursor line.
    pub fn toggle_bookmark(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let added = doc.toggle_bookmark_at_cursor();
        let line_no = doc.cursor_line + 1;
        self.workspace.sync_active_doc_into_map();
        self.status_message = if added {
            format!("Bookmark added on line {line_no}.")
        } else {
            format!("Bookmark removed from line {line_no}.")
        };
        Ok(added)
    }

    /// Jumps to the next bookmarked line in the active document, wrapping around.
    pub fn next_bookmark(&mut self) -> Result<Option<usize>, SurfaceError> {
        let target = {
            let Some(doc) = self.workspace.active_doc.as_ref() else {
                return Err(SurfaceError::Platform(
                    "no active editor document".to_owned(),
                ));
            };
            doc.next_bookmark()
        };
        if let Some(line_idx) = target {
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.push_soft_undo();
            }
            self.select_editor_line(line_idx)?;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.sync_cursor_state_from_line_col();
            }
            self.workspace.editor_scroll_line =
                line_idx.saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2);
            self.workspace.sync_active_doc_into_map();
            self.status_message = format!("Jumped to bookmark on line {}.", line_idx + 1);
        } else {
            self.status_message = "No bookmarks in active document.".to_owned();
        }
        Ok(target)
    }

    /// Jumps to the previous bookmarked line in the active document, wrapping around.
    pub fn prev_bookmark(&mut self) -> Result<Option<usize>, SurfaceError> {
        let target = {
            let Some(doc) = self.workspace.active_doc.as_ref() else {
                return Err(SurfaceError::Platform(
                    "no active editor document".to_owned(),
                ));
            };
            doc.prev_bookmark()
        };
        if let Some(line_idx) = target {
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.push_soft_undo();
            }
            self.select_editor_line(line_idx)?;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.sync_cursor_state_from_line_col();
            }
            self.workspace.editor_scroll_line =
                line_idx.saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2);
            self.workspace.sync_active_doc_into_map();
            self.status_message = format!("Jumped to bookmark on line {}.", line_idx + 1);
        } else {
            self.status_message = "No bookmarks in active document.".to_owned();
        }
        Ok(target)
    }

    /// Clears all bookmarks in the active document.
    pub fn clear_bookmarks(&mut self) -> Result<(), SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        doc.clear_bookmarks();
        self.workspace.sync_active_doc_into_map();
        self.status_message = "Cleared all bookmarks.".to_owned();
        Ok(())
    }

    /// Steps backward one cursor selection snapshot without modifying buffer text.
    pub fn soft_undo(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let changed = doc.soft_undo();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Soft undo restored prior cursor.".to_owned()
        } else {
            "Nothing to soft undo.".to_owned()
        };
        Ok(changed)
    }

    /// Steps forward one cursor selection snapshot without modifying buffer text.
    pub fn soft_redo(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let changed = doc.soft_redo();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Soft redo restored cursor.".to_owned()
        } else {
            "Nothing to soft redo.".to_owned()
        };
        Ok(changed)
    }

    /// Starts or stops declarative macro recording on the active document.
    pub fn toggle_macro_recording(&mut self) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let recording = doc.toggle_macro_recording();
        let step_count = doc.last_macro.as_ref().map(|m| m.steps.len()).unwrap_or(0);
        self.workspace.sync_active_doc_into_map();
        self.status_message = if recording {
            "Macro recording started.".to_owned()
        } else {
            format!("Macro recording stopped ({step_count} step(s)).")
        };
        Ok(recording)
    }

    /// Replays the most recently recorded declarative macro on the active document.
    pub fn play_last_macro(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let executed = doc.play_last_macro(kiosk)?;
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Replayed macro ({executed} step(s)).");
        Ok(executed)
    }

    /// Evaluates a compound Sublime Goto Anything query (`file@sym:line:col`, `#word`, `##word`).
    pub fn run_compound_goto(&mut self, raw: &str) -> Result<(), SurfaceError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let parsed = srx_editor::CompoundGotoQuery::parse(trimmed, |candidate| {
            self.workspace.files.iter().any(|f| f.rel_path == candidate)
        });
        if !parsed.file_query.is_empty() {
            let exact = self
                .workspace
                .files
                .iter()
                .find(|f| f.rel_path == parsed.file_query)
                .map(|f| f.rel_path.clone());
            let target_rel = exact.or_else(|| {
                self.workspace
                    .files
                    .iter()
                    .filter_map(|f| {
                        srx_editor::score_fuzzy(&parsed.file_query, &f.rel_path)
                            .map(|m| (m.score, f.rel_path.clone()))
                    })
                    .max_by_key(|(score, _)| *score)
                    .map(|(_, rel)| rel)
            });
            if let Some(rel) = target_rel {
                self.open_workspace_file(&rel)?;
            } else {
                self.status_message = format!("No file matching '{}'.", parsed.file_query);
                return Ok(());
            }
        }
        self.active_stage_overlay = None;
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.push_soft_undo();
        }
        if let Some(line_1based) = parsed.line {
            let target_line = usize::try_from(line_1based.saturating_sub(1)).unwrap_or(0);
            self.select_editor_line(target_line)?;
            if let Some(col_1based) = parsed.col
                && let Some(doc) = self.workspace.active_doc.as_mut()
            {
                doc.cursor_col = usize::try_from(col_1based.saturating_sub(1)).unwrap_or(0);
                doc.sync_cursor_state_from_line_col();
            }
            let max_start = self
                .workspace
                .active_doc
                .as_ref()
                .map(|d| d.line_count().saturating_sub(1))
                .unwrap_or(0);
            self.workspace.editor_scroll_line = target_line
                .saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2)
                .min(max_start);
            self.workspace.sync_active_doc_into_map();
            self.status_message = if let Some(col) = parsed.col {
                format!("Goto line {line_1based}, col {col}.")
            } else {
                format!("Goto line {line_1based}.")
            };
        } else if let Some(sym) = parsed.symbol {
            let sym_lower = sym.to_ascii_lowercase();
            let decl_prefixes = [
                "fn ",
                "struct ",
                "enum ",
                "trait ",
                "impl ",
                "mod ",
                "const ",
                "type ",
                "class ",
                "def ",
                "function ",
            ];
            let matched = self.workspace.active_doc.as_ref().and_then(|doc| {
                let mut fallback = None;
                for (ln_1, text) in doc.visible_lines(0, doc.line_count()) {
                    let lower = text.trim_start().to_ascii_lowercase();
                    if lower.contains(&sym_lower) {
                        if decl_prefixes.iter().any(|p| lower.contains(p)) {
                            return Some(ln_1.saturating_sub(1));
                        }
                        if fallback.is_none() {
                            fallback = Some(ln_1.saturating_sub(1));
                        }
                    }
                }
                fallback
            });
            if let Some(target_line) = matched {
                self.select_editor_line(target_line)?;
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.sync_cursor_state_from_line_col();
                }
                self.workspace.editor_scroll_line =
                    target_line.saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2);
                self.workspace.sync_active_doc_into_map();
                self.status_message = format!("Goto symbol '@{sym}' at line {}.", target_line + 1);
            } else {
                self.status_message = format!("Symbol '@{sym}' not found.");
            }
        } else if let Some(word) = parsed.word {
            if parsed.workspace_word {
                self.workspace.workspace_search_query = word;
                let _ = self.run_workspace_search()?;
            } else {
                let hits = self.search_active_document(&word);
                if hits > 0
                    && let Some(first) = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .and_then(|d| d.search_matches.first().cloned())
                    && let Some(line_idx) = self
                        .workspace
                        .active_doc
                        .as_ref()
                        .and_then(|d| d.buffer.byte_to_line(first.range.start).ok())
                        .and_then(|ln| usize::try_from(ln).ok())
                {
                    self.select_editor_line(line_idx)?;
                    if let Some(doc) = self.workspace.active_doc.as_mut() {
                        doc.sync_cursor_state_from_line_col();
                    }
                    self.workspace.editor_scroll_line =
                        line_idx.saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2);
                    self.workspace.sync_active_doc_into_map();
                }
            }
        }
        Ok(())
    }

    /// Passively imports a `.sublime-keymap` JSONC document into `imported_sublime_rules`.
    pub fn import_sublime_keymap_text(
        &mut self,
        raw_jsonc: &str,
    ) -> Result<srx_kit::ImportReport, SurfaceError> {
        let (rules, report) = srx_kit::import_sublime_keymap_jsonc(raw_jsonc)
            .map_err(|e| SurfaceError::Platform(format!("sublime keymap import failed: {e}")))?;
        self.imported_sublime_rules = rules;
        self.last_sublime_import_report = Some(report.clone());
        self.status_message = format!(
            "Sublime keymap: {} imported, {} skipped, {} blocked.",
            report.imported_count,
            report.skipped_commands.len(),
            report.blocked_safety_chords.len()
        );
        Ok(report)
    }

    /// Passively imports a `.sublime-snippet` XML document into `imported_sublime_snippets`.
    pub fn import_sublime_snippet_text(
        &mut self,
        raw_xml: &str,
    ) -> Result<srx_kit::ImportReport, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let (snippet, report) = srx_kit::import_sublime_snippet_xml(raw_xml)
            .map_err(|e| SurfaceError::Platform(format!("sublime snippet import failed: {e}")))?;
        self.imported_sublime_snippets
            .retain(|s| s.tab_trigger != snippet.tab_trigger);
        if self.imported_sublime_snippets.len() >= 128 {
            self.imported_sublime_snippets.remove(0);
        }
        let trigger = snippet.tab_trigger.clone();
        self.imported_sublime_snippets.push(snippet);
        self.last_sublime_import_report = Some(report.clone());
        self.status_message = format!("Sublime snippet '{trigger}' imported.");
        Ok(report)
    }

    /// Expands an imported `.sublime-snippet` by `tab_trigger` and inserts it at the cursor.
    pub fn expand_sublime_snippet_trigger(
        &mut self,
        trigger: &str,
    ) -> Result<String, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(snippet) = self
            .imported_sublime_snippets
            .iter()
            .find(|s| s.tab_trigger == trigger)
            .cloned()
        else {
            return Err(SurfaceError::Platform(format!(
                "unknown sublime snippet trigger `{trigger}`"
            )));
        };
        let filename = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone());
        let ctx = srx_editor::SnippetContext {
            filename,
            clipboard: None,
            selected_text: None,
        };
        let expanded =
            srx_editor::expand_snippet(&snippet.content, srx_editor::ByteOffset(0), &ctx);
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.insert_text_at_cursor(&expanded.text, kiosk)?;
        }
        self.status_message = format!("Expanded snippet '{trigger}'.");
        Ok(expanded.text)
    }

    /// Expands an imported `.sublime-snippet` or Zed snippet when its trigger immediately precedes the caret.
    pub fn try_expand_sublime_snippet_at_cursor(&mut self) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if self.imported_sublime_snippets.is_empty() && self.zed_delta.snippets.entries().is_empty()
        {
            return Ok(false);
        }
        let Some((rel_path, start_b, end_b, token)) =
            self.workspace.active_doc.as_ref().and_then(|doc| {
                let (s, e, tok) = doc.word_prefix_before_caret()?;
                Some((doc.rel_path.clone(), s, e, tok))
            })
        else {
            return Ok(false);
        };
        if let Some(snippet) = self
            .imported_sublime_snippets
            .iter()
            .find(|s| s.tab_trigger == token)
            .cloned()
        {
            let ctx = srx_editor::SnippetContext {
                filename: Some(rel_path),
                clipboard: None,
                selected_text: None,
            };
            let expanded =
                srx_editor::expand_snippet(&snippet.content, srx_editor::ByteOffset(0), &ctx);
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.replace_byte_range(start_b..end_b, &expanded.text, kiosk)?;
            }
            self.workspace.sync_active_doc_into_map();
            self.refresh_active_code_lenses();
            self.status_message = format!("Expanded snippet '{token}'.");
            return Ok(true);
        }
        let Some(entry) = self.zed_delta.snippets.find_by_prefix(&token).cloned() else {
            return Ok(false);
        };
        let expanded = srx_editor::parse_and_expand_snippet(&entry.body);
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        doc.replace_byte_range(start_b..end_b, &expanded.text, kiosk)?;
        let ln = doc.cursor_line + 1;
        let line_delta = expanded.text.matches('\n').count() as isize;
        let author = crate::zed_delta::UiDeltaAuthor::Human("local-user".to_owned());
        let _ = self.zed_delta.record_edit_op(
            author.clone(),
            &rel_path,
            ln,
            ln,
            line_delta,
            "Expanded Zed snippet",
            kiosk,
        );
        self.sync_delta_record_op(
            &author,
            &rel_path,
            ln,
            ln,
            line_delta,
            "Expanded Zed snippet",
        );
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!(
            "Expanded Zed snippet '{}' ({} B).",
            entry.name,
            expanded.text.len()
        );
        Ok(true)
    }

    /// Toggles line comments across all active cursors/selections (`Primary+/`).
    pub fn toggle_line_comment(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.toggle_line_comment(kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = "Toggled line comment.".to_owned();
        Ok(())
    }

    /// Duplicates each selection in place, or each empty caret's line below (`Primary+Shift+D`).
    pub fn duplicate_line_or_selection(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.duplicate_line_or_selection(kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = "Duplicated line or selection.".to_owned();
        Ok(())
    }

    /// Deletes all full lines touched by any cursor or selection (`Ctrl+Shift+K`).
    pub fn delete_line(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.delete_line(kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = "Deleted line(s).".to_owned();
        Ok(())
    }

    /// Swaps each contiguous block of touched lines up or down (`Alt+Up`/`Alt+Down`).
    pub fn swap_lines(&mut self, move_up: bool) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.swap_lines(move_up, kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if move_up {
            "Swapped line(s) up.".to_owned()
        } else {
            "Swapped line(s) down.".to_owned()
        };
        Ok(())
    }

    /// Inserts an indented blank line before or after each touched line (`Primary+[Shift+]Enter`).
    pub fn insert_line(&mut self, before: bool) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.insert_line(before, kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if before {
            "Inserted line before.".to_owned()
        } else {
            "Inserted line after.".to_owned()
        };
        Ok(())
    }

    /// Indents or outdents all touched lines (`Primary+]` / `Primary+[`).
    pub fn indent_lines(&mut self, indent: bool) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.indent_lines(indent, kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if indent {
            "Indented line(s).".to_owned()
        } else {
            "Outdented line(s).".to_owned()
        };
        Ok(())
    }

    /// Joins each selection's lines (or current and next line) with a single space.
    pub fn join_lines(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.join_lines(kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = "Joined line(s).".to_owned();
        Ok(())
    }

    /// Expands every selection to full line(s) (`Primary+L`).
    pub fn expand_selection_to_line(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        let changed = doc.expand_selection_to_line();
        self.workspace.sync_active_doc_into_map();
        self.status_message = "Expanded selection to line(s).".to_owned();
        Ok(changed)
    }

    /// Adds a vertical caret directly above (`up == true`) or below the extreme cursor.
    pub fn add_cursor_vertical(&mut self, up: bool) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        let added = doc.add_cursor_vertical(up);
        let count = doc.cursors.selections.len();
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Cursors: {count}");
        Ok(added)
    }

    /// Moves every cursor by one word boundary forward or backward.
    pub fn move_cursor_word(&mut self, forward: bool, extend: bool) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        let moved = doc.move_cursor_word_with_extend(forward, extend);
        self.workspace.sync_active_doc_into_map();
        Ok(moved)
    }

    /// Jumps to matching bracket (`Ctrl+M`) or expands selection to brackets (`Ctrl+Shift+M`).
    pub fn jump_to_matching_bracket(&mut self, select: bool) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        let changed = doc.jump_to_matching_bracket(select);
        self.workspace.sync_active_doc_into_map();
        self.status_message = if select {
            "Expanded selection to brackets.".to_owned()
        } else if changed {
            "Jumped to matching bracket.".to_owned()
        } else {
            "No matching bracket.".to_owned()
        };
        Ok(changed)
    }

    /// Transforms case across selections (or word under each empty caret).
    pub fn transform_case(&mut self, kind: srx_editor::CaseTransform) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.transform_case(kind, kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = match kind {
            srx_editor::CaseTransform::Upper => "Converted to UPPERCASE.".to_owned(),
            srx_editor::CaseTransform::Lower => "Converted to lowercase.".to_owned(),
            srx_editor::CaseTransform::Title => "Converted to Title Case.".to_owned(),
            srx_editor::CaseTransform::Swap => "Swapped case.".to_owned(),
            srx_editor::CaseTransform::Snake => "Converted to snake_case.".to_owned(),
            srx_editor::CaseTransform::Camel => "Converted to camelCase.".to_owned(),
            srx_editor::CaseTransform::Pascal => "Converted to PascalCase.".to_owned(),
            srx_editor::CaseTransform::Kebab => "Converted to kebab-case.".to_owned(),
            srx_editor::CaseTransform::ScreamingSnake => "Converted to CONSTANT_CASE.".to_owned(),
            srx_editor::CaseTransform::Dot => "Converted to dot.case.".to_owned(),
            srx_editor::CaseTransform::Path => "Converted to path/case.".to_owned(),
            srx_editor::CaseTransform::Sentence => "Converted to Sentence case.".to_owned(),
            srx_editor::CaseTransform::Train => "Converted to Train-Case.".to_owned(),
        };
        Ok(())
    }

    /// Rotates multi-selection texts or transposes characters around each caret (`Ctrl+T`).
    pub fn transpose_at_cursors(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.transpose_at_cursors(kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = "Transposed selection/characters.".to_owned();
        Ok(())
    }

    /// Deletes from each selection to end (`to_end == true`) or start of its line.
    pub fn delete_to_line_boundary(&mut self, to_end: bool) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.delete_to_line_boundary(to_end, kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if to_end {
            "Deleted to end of line.".to_owned()
        } else {
            "Deleted to beginning of line.".to_owned()
        };
        Ok(())
    }

    /// Sorts, reverses, or deduplicates selected lines (or entire buffer when empty).
    pub fn sort_lines(&mut self, op: srx_editor::LinePermuteOp) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.sort_lines(op, kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = match op {
            srx_editor::LinePermuteOp::SortAsc => "Sorted lines ascending.".to_owned(),
            srx_editor::LinePermuteOp::SortDesc => "Sorted lines descending.".to_owned(),
            srx_editor::LinePermuteOp::SortAscIgnoreCase => {
                "Sorted lines (case insensitive).".to_owned()
            }
            srx_editor::LinePermuteOp::Reverse => "Reversed lines.".to_owned(),
            srx_editor::LinePermuteOp::Unique => "Removed duplicate lines.".to_owned(),
            srx_editor::LinePermuteOp::RemoveEmpty => "Removed empty lines.".to_owned(),
            srx_editor::LinePermuteOp::SortNatural => "Sorted lines (natural).".to_owned(),
            srx_editor::LinePermuteOp::CollapseBlank => "Collapsed blank lines.".to_owned(),
            srx_editor::LinePermuteOp::SortLength => "Sorted lines by length.".to_owned(),
            srx_editor::LinePermuteOp::Shuffle => "Shuffled lines.".to_owned(),
            srx_editor::LinePermuteOp::UniqueIgnoreCase => {
                "Removed duplicate lines (case insensitive).".to_owned()
            }
            srx_editor::LinePermuteOp::KeepDuplicates => "Kept duplicate lines.".to_owned(),
            srx_editor::LinePermuteOp::SortLengthDesc => {
                "Sorted lines by length (descending).".to_owned()
            }
            srx_editor::LinePermuteOp::SortNumeric => "Sorted lines (numeric).".to_owned(),
            srx_editor::LinePermuteOp::UniqueAdjacent => {
                "Removed adjacent duplicate lines.".to_owned()
            }
            srx_editor::LinePermuteOp::TrimLines => {
                "Trimmed horizontal whitespace on lines.".to_owned()
            }
            srx_editor::LinePermuteOp::NumberLines => "Numbered lines.".to_owned(),
            srx_editor::LinePermuteOp::StripLineNumbers => {
                "Stripped leading line numbers.".to_owned()
            }
            srx_editor::LinePermuteOp::QuoteLinesDouble => {
                "Quoted lines with double quotes.".to_owned()
            }
            srx_editor::LinePermuteOp::QuoteLinesSingle => {
                "Quoted lines with single quotes.".to_owned()
            }
            srx_editor::LinePermuteOp::JoinLinesComma => "Joined lines with comma.".to_owned(),
            srx_editor::LinePermuteOp::SplitOnComma => "Split lines on unquoted comma.".to_owned(),
            srx_editor::LinePermuteOp::UnquoteLines => "Unquoted lines.".to_owned(),
            srx_editor::LinePermuteOp::SplitOnWhitespace => "Split lines on whitespace.".to_owned(),
            srx_editor::LinePermuteOp::ToggleBulletList => "Toggled bullet list.".to_owned(),
            srx_editor::LinePermuteOp::ToggleTodoCheckbox => "Toggled todo checkbox.".to_owned(),
            srx_editor::LinePermuteOp::SortDescIgnoreCase => {
                "Sorted lines descending (case insensitive).".to_owned()
            }
            srx_editor::LinePermuteOp::SortNaturalDesc => {
                "Sorted lines (natural descending).".to_owned()
            }
            srx_editor::LinePermuteOp::QuoteLinesBacktick => {
                "Quoted lines with backticks.".to_owned()
            }
            srx_editor::LinePermuteOp::JoinLinesSpace => "Joined lines with space.".to_owned(),
            srx_editor::LinePermuteOp::SortNumericDesc => {
                "Sorted lines (numeric descending).".to_owned()
            }
            srx_editor::LinePermuteOp::SortByWordCount => "Sorted lines by word count.".to_owned(),
            srx_editor::LinePermuteOp::KeepUniqueOnly => "Kept unique lines only.".to_owned(),
            srx_editor::LinePermuteOp::JoinLinesTab => "Joined lines with tab.".to_owned(),
            srx_editor::LinePermuteOp::SortByWordCountDesc => {
                "Sorted lines by word count descending.".to_owned()
            }
            srx_editor::LinePermuteOp::SplitOnSemicolon => "Split lines on semicolon.".to_owned(),
            srx_editor::LinePermuteOp::JoinLinesSemicolon => {
                "Joined lines with semicolon.".to_owned()
            }
            srx_editor::LinePermuteOp::ToggleBlockquote => {
                "Toggled markdown blockquote.".to_owned()
            }
            srx_editor::LinePermuteOp::SplitOnPipe => "Split lines on pipe.".to_owned(),
            srx_editor::LinePermuteOp::JoinLinesPipe => "Joined lines with pipe.".to_owned(),
            srx_editor::LinePermuteOp::SortByLastWord => "Sorted lines by last word.".to_owned(),
            srx_editor::LinePermuteOp::TrimEmptyEdgeLines => {
                "Trimmed leading and trailing blank lines.".to_owned()
            }
            srx_editor::LinePermuteOp::SortByLastWordDesc => {
                "Sorted lines by last word descending.".to_owned()
            }
            srx_editor::LinePermuteOp::SplitOnTab => "Split lines on tab.".to_owned(),
            srx_editor::LinePermuteOp::ToggleNumberedList => {
                "Toggled markdown numbered list.".to_owned()
            }
            srx_editor::LinePermuteOp::SortByExtension => {
                "Sorted lines by file extension.".to_owned()
            }
            srx_editor::LinePermuteOp::SortByExtensionDesc => {
                "Sorted lines by file extension descending.".to_owned()
            }
            srx_editor::LinePermuteOp::SplitOnColon => "Split lines on colon.".to_owned(),
            srx_editor::LinePermuteOp::JoinLinesColon => "Joined lines with colon.".to_owned(),
            srx_editor::LinePermuteOp::DoubleSpaceLines => "Double-spaced lines.".to_owned(),
        };
        Ok(())
    }

    /// Passively imports a `.sublime-color-scheme` JSONC document with WCAG AA verification.
    pub fn import_sublime_color_scheme_text(
        &mut self,
        raw_jsonc: &str,
    ) -> Result<srx_kit::ImportReport, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let (scheme, report) =
            srx_kit::import_sublime_color_scheme_jsonc(raw_jsonc).map_err(|e| {
                SurfaceError::Platform(format!("sublime color scheme import failed: {e}"))
            })?;
        let wcag = match scheme.wcag_aa_globals_ok {
            Some(true) => "WCAG AA pass",
            Some(false) => "WCAG AA fail",
            None => "WCAG AA n/a",
        };
        let name = scheme.name.clone();
        let rules_len = scheme.rules.len();
        self.imported_sublime_color_scheme = Some(scheme);
        self.last_sublime_import_report = Some(report.clone());
        self.status_message = format!("Sublime color scheme '{name}': {rules_len} rules ({wcag}).");
        Ok(report)
    }

    fn apply_imported_sublime_bundle(&mut self, bundle: srx_kit::ImportedSublimeBundle) -> usize {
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
            self.default_tab_size = sz;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.set_indentation(doc.indentation.use_spaces, sz);
            }
        }
        if let Some(use_spaces) = prefs.translate_tabs_to_spaces {
            self.default_use_spaces = use_spaces;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.set_indentation(use_spaces, doc.indentation.tab_size);
            }
        }
        if let Some(wrap) = prefs.word_wrap {
            self.word_wrap = wrap;
        }
        if !prefs.rulers.is_empty() {
            self.rulers = prefs.rulers.clone();
        }
        if let Some(trim) = prefs.trim_trailing_whitespace_on_save {
            self.trim_trailing_whitespace_on_save = trim;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.trim_trailing_whitespace_on_save = trim;
            }
        }
        if let Some(eof_nl) = prefs.ensure_newline_at_eof_on_save {
            self.ensure_newline_at_eof_on_save = eof_nl;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.ensure_newline_at_eof_on_save = eof_nl;
            }
        }
        if prefs.tab_size.is_some()
            || prefs.translate_tabs_to_spaces.is_some()
            || prefs.trim_trailing_whitespace_on_save.is_some()
            || prefs.ensure_newline_at_eof_on_save.is_some()
        {
            self.workspace.sync_active_doc_into_map();
        }
        let total = self.imported_sublime_rules.len()
            + self.imported_sublime_snippets.len()
            + usize::from(self.imported_sublime_color_scheme.is_some());
        self.status_message = format!("Loaded Sublime bundle ({total} entries).");
        total
    }

    /// Loads a persisted `sublime.toml` bundle with re-validated safety and WCAG AA guards.
    pub fn load_sublime_bundle_toml(&mut self, raw_toml: &str) -> Result<usize, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let bundle = srx_kit::parse_imported_sublime_bundle_toml(raw_toml)
            .map_err(|e| SurfaceError::Platform(format!("sublime bundle load failed: {e}")))?;
        Ok(self.apply_imported_sublime_bundle(bundle))
    }

    /// Safely reloads `<config_dir>/sublime.toml` from disk with symlink and size checks.
    pub fn reload_sublime_bundle_from_path(
        &mut self,
        path: &std::path::Path,
    ) -> Result<usize, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        match srx_kit::load_sublime_bundle_file(path)
            .map_err(|e| SurfaceError::Platform(format!("sublime bundle reload failed: {e}")))?
        {
            None => {
                self.status_message = "No sublime.toml bundle found.".to_owned();
                Ok(0)
            }
            Some(bundle) => Ok(self.apply_imported_sublime_bundle(bundle)),
        }
    }

    /// Returns WCAG AA-verified `(foreground, background)` overrides for the code canvas.
    #[must_use]
    pub fn active_sublime_code_colors(
        &self,
    ) -> Option<(srx_icons::theme::Rgba8, srx_icons::theme::Rgba8)> {
        let (fg, bg) = self
            .imported_sublime_color_scheme
            .as_ref()
            .and_then(srx_kit::SublimeColorScheme::verified_canvas_rgb)?;
        Some((
            srx_icons::theme::Rgba8 {
                r: fg[0],
                g: fg[1],
                b: fg[2],
                a: 255,
            },
            srx_icons::theme::Rgba8 {
                r: bg[0],
                g: bg[1],
                b: bg[2],
                a: 255,
            },
        ))
    }

    /// Resolves WCAG AA-verified Sublime syntax token styling for `role` over `canvas_bg`.
    #[must_use]
    pub fn active_sublime_token_style(
        &self,
        role: crate::syntax::SyntaxRole,
        canvas_bg: srx_icons::theme::Rgba8,
    ) -> Option<srx_kit::SublimeResolvedTokenStyle> {
        self.imported_sublime_color_scheme
            .as_ref()?
            .resolve_scope_style(
                role.textmate_scopes(),
                [canvas_bg.r, canvas_bg.g, canvas_bg.b],
            )
    }

    /// Selects the active non-modal keymap preset (`Cua` or `Sublime`).
    pub fn set_keymap_preset(&mut self, preset: srx_kit::KeymapPreset) {
        self.keymap_preset = preset;
        if preset == srx_kit::KeymapPreset::Sublime
            && let Some(doc) = self.workspace.active_doc.as_mut()
        {
            doc.set_keymap_mode(KeymapMode::Cua);
        }
        self.status_message = match preset {
            srx_kit::KeymapPreset::Cua => "Keymap set to Standard (CUA).".to_owned(),
            srx_kit::KeymapPreset::Sublime => "Keymap set to Sublime.".to_owned(),
        };
    }

    /// Dispatches one allowlisted imported Sublime command ID against the active editor.
    ///
    /// Returns `Ok(true)` when handled, `Ok(false)` when unknown, or an error on failure.
    pub fn dispatch_sublime_command_id(&mut self, command_id: &str) -> Result<bool, SurfaceError> {
        match command_id {
            "editor.add_next_match" => {
                let Some(doc) = self.workspace.active_doc.as_mut() else {
                    return Ok(false);
                };
                doc.push_soft_undo();
                let added = doc
                    .cursors
                    .add_next_match(&doc.buffer, srx_editor::MAX_MULTI_CURSOR_LIMIT)
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                doc.sync_cursor_line_col_from_state();
                let count = doc.cursors.selections.len();
                self.workspace.sync_active_doc_into_map();
                self.status_message = if added {
                    format!("Added next match ({count} cursors).")
                } else {
                    format!("No further match ({count} cursors).")
                };
                Ok(true)
            }
            "editor.skip_next_match" => {
                let Some(doc) = self.workspace.active_doc.as_mut() else {
                    return Ok(false);
                };
                doc.push_soft_undo();
                let skipped = doc
                    .cursors
                    .skip_next_match(&doc.buffer)
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                doc.sync_cursor_line_col_from_state();
                self.workspace.sync_active_doc_into_map();
                self.status_message = if skipped {
                    "Skipped to next match.".to_owned()
                } else {
                    "No further match to skip.".to_owned()
                };
                Ok(true)
            }
            "editor.select_all_matches" => {
                let Some(doc) = self.workspace.active_doc.as_mut() else {
                    return Ok(false);
                };
                doc.push_soft_undo();
                let count = doc
                    .cursors
                    .select_all_matches(&doc.buffer, srx_editor::MAX_MULTI_CURSOR_LIMIT)
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                doc.sync_cursor_line_col_from_state();
                self.workspace.sync_active_doc_into_map();
                self.status_message = format!("Selected {count} matches.");
                Ok(true)
            }
            "editor.split_selection_into_lines" => {
                let Some(doc) = self.workspace.active_doc.as_mut() else {
                    return Ok(false);
                };
                doc.push_soft_undo();
                doc.cursors
                    .split_selection_into_lines(&doc.buffer, srx_editor::MAX_MULTI_CURSOR_LIMIT)
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                doc.sync_cursor_line_col_from_state();
                let count = doc.cursors.selections.len();
                self.workspace.sync_active_doc_into_map();
                self.status_message = format!("Split selection into {count} lines.");
                Ok(true)
            }
            "editor.soft_undo" => {
                let _ = self.soft_undo()?;
                Ok(true)
            }
            "editor.soft_redo" => {
                let _ = self.soft_redo()?;
                Ok(true)
            }
            "goto.anything" => {
                self.active_stage_overlay = None;
                self.active_input = InputTarget::QuickOpen;
                self.status_message =
                    "Jump Anywhere active. Type to filter, Enter to open.".to_owned();
                Ok(true)
            }
            "find.in_files" => {
                self.active_stage_overlay = None;
                self.active_input = InputTarget::WorkspaceSearch;
                self.status_message =
                    "Workspace search active. Type query and press Enter.".to_owned();
                Ok(true)
            }
            "editor.toggle_bookmark" => {
                let _ = self.toggle_bookmark()?;
                Ok(true)
            }
            "editor.next_bookmark" => {
                let _ = self.next_bookmark()?;
                Ok(true)
            }
            "editor.prev_bookmark" => {
                let _ = self.prev_bookmark()?;
                Ok(true)
            }
            "view.distraction_free" => {
                let _ = self.toggle_distraction_free()?;
                Ok(true)
            }
            "editor.reindent" => self.apply_sublime_buffer_transform("reindent"),
            "editor.wrap_paragraph" => self.apply_sublime_buffer_transform("wrap_paragraph"),
            "editor.permute_lines" => self.apply_sublime_buffer_transform("permute_lines"),
            "editor.toggle_line_comment" => {
                self.toggle_line_comment()?;
                Ok(true)
            }
            "editor.duplicate_line" => {
                self.duplicate_line_or_selection()?;
                Ok(true)
            }
            "editor.delete_line" => {
                self.delete_line()?;
                Ok(true)
            }
            "editor.swap_line_up" => {
                self.swap_lines(true)?;
                Ok(true)
            }
            "editor.swap_line_down" => {
                self.swap_lines(false)?;
                Ok(true)
            }
            "editor.join_lines" => {
                self.join_lines()?;
                Ok(true)
            }
            "editor.indent_lines" => {
                self.indent_lines(true)?;
                Ok(true)
            }
            "editor.outdent_lines" => {
                self.indent_lines(false)?;
                Ok(true)
            }
            "editor.upper_case" => {
                self.transform_case(srx_editor::CaseTransform::Upper)?;
                Ok(true)
            }
            "editor.lower_case" => {
                self.transform_case(srx_editor::CaseTransform::Lower)?;
                Ok(true)
            }
            "editor.title_case" => {
                self.transform_case(srx_editor::CaseTransform::Title)?;
                Ok(true)
            }
            "editor.swap_case" => {
                self.transform_case(srx_editor::CaseTransform::Swap)?;
                Ok(true)
            }
            "editor.transpose" => {
                self.transpose_at_cursors()?;
                Ok(true)
            }
            "editor.expand_selection_to_line" => {
                let _ = self.expand_selection_to_line()?;
                Ok(true)
            }
            "editor.jump_to_matching_bracket" => {
                let _ = self.jump_to_matching_bracket(false)?;
                Ok(true)
            }
            "editor.sort_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortAsc)?;
                Ok(true)
            }
            "editor.find_next" => {
                let _ = self.find_next_in_active_doc()?;
                Ok(true)
            }
            "editor.find_prev" => {
                let _ = self.find_prev_in_active_doc()?;
                Ok(true)
            }
            "editor.copy" => {
                let _ = self.copy_editor_selection();
                Ok(true)
            }
            "editor.cut" => {
                let _ = self.cut_editor_selection()?;
                Ok(true)
            }
            "editor.paste" => {
                self.paste_editor_clipboard(None)?;
                Ok(true)
            }
            "editor.paste_from_history" => {
                self.paste_from_clipboard_history()?;
                Ok(true)
            }
            "editor.replace_next" => {
                let _ = self.replace_next_in_active_doc()?;
                Ok(true)
            }
            "editor.replace_all" => {
                let _ = self.replace_all_in_active_doc()?;
                Ok(true)
            }
            "goto.symbol" => {
                self.open_goto_symbol();
                Ok(true)
            }
            "goto.line" => {
                self.open_goto_line();
                Ok(true)
            }
            "editor.convert_indentation_to_spaces" => {
                let _ = self.convert_active_indentation(true)?;
                Ok(true)
            }
            "editor.convert_indentation_to_tabs" => {
                let _ = self.convert_active_indentation(false)?;
                Ok(true)
            }
            "editor.detect_indentation" => {
                let _ = self.detect_active_indentation()?;
                Ok(true)
            }
            "editor.toggle_line_ending" => {
                let _ = self.toggle_active_line_ending()?;
                Ok(true)
            }
            "editor.trim_trailing_whitespace" => {
                let _ = self.trim_active_trailing_whitespace()?;
                Ok(true)
            }
            "editor.ensure_final_newline" => {
                let _ = self.ensure_active_final_newline()?;
                Ok(true)
            }
            "view.toggle_word_wrap" => {
                let _ = self.toggle_word_wrap()?;
                Ok(true)
            }
            "view.toggle_minimap" => {
                self.execute_palette_action("view: toggle minimap")?;
                Ok(true)
            }
            "view.toggle_sidebar" => {
                self.execute_palette_action("view: toggle sidebar")?;
                Ok(true)
            }
            "editor.fold_current" => {
                let _ = self.fold_current()?;
                Ok(true)
            }
            "editor.unfold_current" => {
                let _ = self.unfold_current()?;
                Ok(true)
            }
            "editor.fold_all" => {
                self.execute_palette_action("editor: fold all")?;
                Ok(true)
            }
            "editor.unfold_all" => {
                self.execute_palette_action("editor: unfold all")?;
                Ok(true)
            }
            "editor.fold_level_2" => {
                let _ = self.fold_level(2)?;
                Ok(true)
            }
            "editor.close_tab" => {
                if let Some(rel) = self
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| d.rel_path.clone())
                {
                    self.close_editor_tab(&rel);
                }
                Ok(true)
            }
            "editor.reopen_closed_tab" => {
                let _ = self.reopen_closed_tab()?;
                Ok(true)
            }
            "editor.next_tab" => {
                self.execute_palette_action("editor: next tab")?;
                Ok(true)
            }
            "editor.prev_tab" => {
                self.execute_palette_action("editor: prev tab")?;
                Ok(true)
            }
            "editor.subword_left" => {
                let _ = self.move_cursor_subword(false, false)?;
                Ok(true)
            }
            "editor.subword_right" => {
                let _ = self.move_cursor_subword(true, false)?;
                Ok(true)
            }
            "editor.switch_header_source" => {
                let _ = self.switch_header_source()?;
                Ok(true)
            }
            "editor.jump_back" => {
                let _ = self.jump_back()?;
                Ok(true)
            }
            "editor.jump_forward" => {
                let _ = self.jump_forward()?;
                Ok(true)
            }
            "find.replace_in_files" => {
                self.execute_palette_action("find: replace in files")?;
                Ok(true)
            }
            "editor.toggle_block_comment" => {
                let _ = self.toggle_block_comment()?;
                Ok(true)
            }
            "editor.expand_selection_to_indentation" => {
                let _ = self.expand_selection_to_indentation()?;
                Ok(true)
            }
            "editor.expand_selection_to_quotes" => {
                let _ = self.expand_selection_to_quotes()?;
                Ok(true)
            }
            "file.save_all" => {
                let _ = self.save_all_documents()?;
                Ok(true)
            }
            "file.revert" => {
                self.revert_active_document()?;
                Ok(true)
            }
            "editor.close_all_tabs" => {
                let _ = self.close_all_tabs();
                Ok(true)
            }
            "file.copy_path" => {
                let _ = self.copy_active_file_path(false)?;
                Ok(true)
            }
            "view.center_cursor" => {
                let _ = self.center_view_on_cursor();
                Ok(true)
            }
            "view.scroll_line_down" => {
                let _ = self.scroll_editor_lines(1);
                Ok(true)
            }
            "editor.delete_word_left" => {
                let _ = self.delete_word(false, false)?;
                Ok(true)
            }
            "editor.delete_word_right" => {
                let _ = self.delete_word(true, false)?;
                Ok(true)
            }
            "editor.delete_subword_left" => {
                let _ = self.delete_word(false, true)?;
                Ok(true)
            }
            "editor.delete_subword_right" => {
                let _ = self.delete_word(true, true)?;
                Ok(true)
            }
            "editor.use_selection_for_find" => {
                let _ = self.use_selection_for_find()?;
                Ok(true)
            }
            "editor.use_selection_for_replace" => {
                let _ = self.use_selection_for_replace()?;
                Ok(true)
            }
            "editor.quick_find" => {
                let _ = self.quick_find_under_cursor()?;
                Ok(true)
            }
            "editor.select_all_bookmarks" => {
                let _ = self.select_all_bookmarks()?;
                Ok(true)
            }
            "editor.invert_selection" => {
                let _ = self.invert_selection()?;
                Ok(true)
            }
            "editor.expand_selection_to_paragraph" => {
                let _ = self.expand_selection_to_paragraph()?;
                Ok(true)
            }
            "editor.insert_line_numbers" => {
                let _ = self.insert_sequence(1, 1)?;
                Ok(true)
            }
            "editor.sort_lines_case_insensitive" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortAscIgnoreCase)?;
                Ok(true)
            }
            "editor.close_tabs_to_right" => {
                let _ = self.close_tabs_to_right();
                Ok(true)
            }
            "editor.close_unmodified_tabs" => {
                let _ = self.close_unmodified_tabs();
                Ok(true)
            }
            "editor.select_tab_1" => {
                let _ = self.select_tab_by_index(0)?;
                Ok(true)
            }
            "editor.set_mark" => {
                let _ = self.set_mark();
                Ok(true)
            }
            "editor.select_to_mark" => {
                let _ = self.select_to_mark();
                Ok(true)
            }
            "editor.delete_to_mark" => {
                let _ = self.delete_to_mark()?;
                Ok(true)
            }
            "editor.swap_with_mark" => {
                let _ = self.swap_with_mark();
                Ok(true)
            }
            "editor.clear_mark" => {
                let _ = self.clear_mark();
                Ok(true)
            }
            "editor.paste_and_indent" => {
                self.paste_and_indent_editor_clipboard(None)?;
                Ok(true)
            }
            "editor.close_tag" => {
                let _ = self.close_tag()?;
                Ok(true)
            }
            "editor.expand_selection_to_tag" => {
                let _ = self.expand_selection_to_tag()?;
                Ok(true)
            }
            "editor.snake_case" => {
                self.transform_case(srx_editor::CaseTransform::Snake)?;
                Ok(true)
            }
            "editor.camel_case" => {
                self.transform_case(srx_editor::CaseTransform::Camel)?;
                Ok(true)
            }
            "editor.pascal_case" => {
                self.transform_case(srx_editor::CaseTransform::Pascal)?;
                Ok(true)
            }
            "editor.kebab_case" => {
                self.transform_case(srx_editor::CaseTransform::Kebab)?;
                Ok(true)
            }
            "editor.remove_empty_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::RemoveEmpty)?;
                Ok(true)
            }
            "editor.close_tabs_to_left" => {
                let _ = self.close_tabs_to_left();
                Ok(true)
            }
            "editor.wrap_with_tag" => {
                self.wrap_with_tag("p")?;
                Ok(true)
            }
            "editor.flip_selection" => {
                let _ = self.flip_selections();
                Ok(true)
            }
            "editor.align_cursors" => {
                let _ = self.align_cursors()?;
                Ok(true)
            }
            "editor.sort_lines_natural" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNatural)?;
                Ok(true)
            }
            "editor.collapse_blank_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::CollapseBlank)?;
                Ok(true)
            }
            "editor.increment_number" => {
                let _ = self.increment_number(1)?;
                Ok(true)
            }
            "editor.decrement_number" => {
                let _ = self.increment_number(-1)?;
                Ok(true)
            }
            "view.ruler_80" => {
                self.set_ruler_column(Some(80));
                Ok(true)
            }
            "view.ruler_100" => {
                self.set_ruler_column(Some(100));
                Ok(true)
            }
            "view.ruler_120" => {
                self.set_ruler_column(Some(120));
                Ok(true)
            }
            "view.ruler_off" => {
                self.set_ruler_column(None);
                Ok(true)
            }
            "editor.evaluate_arithmetic" => {
                let _ = self.evaluate_arithmetic(None)?;
                Ok(true)
            }
            "editor.unwrap_paragraph" => self.apply_sublime_buffer_transform("unwrap_paragraph"),
            "editor.sort_lines_by_length" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortLength)?;
                Ok(true)
            }
            "editor.trim_leading_whitespace" => {
                let _ = self.trim_leading_whitespace()?;
                Ok(true)
            }
            "editor.pop_last_cursor" => {
                let _ = self.pop_last_cursor();
                Ok(true)
            }
            "file.copy_filename" => {
                let _ = self.copy_active_file_name()?;
                Ok(true)
            }
            "file.copy_relative_path" => {
                let _ = self.copy_active_file_path(true)?;
                Ok(true)
            }
            "editor.shuffle_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::Shuffle)?;
                Ok(true)
            }
            "editor.expand_selection_to_word" => {
                let _ = self.expand_selection_to_word()?;
                Ok(true)
            }
            "editor.expand_selection_to_brackets" => {
                let _ = self.jump_to_matching_bracket(true)?;
                Ok(true)
            }
            "editor.encode_base64" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64Encode)?;
                Ok(true)
            }
            "editor.decode_base64" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64Decode)?;
                Ok(true)
            }
            "editor.url_encode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UrlEncode)?;
                Ok(true)
            }
            "editor.url_decode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UrlDecode)?;
                Ok(true)
            }
            "editor.html_encode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HtmlEncode)?;
                Ok(true)
            }
            "editor.html_decode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HtmlDecode)?;
                Ok(true)
            }
            "editor.clear_bookmarks" => {
                self.clear_bookmarks()?;
                Ok(true)
            }
            "editor.select_all" => {
                let _ = self.select_all_in_active_doc();
                Ok(true)
            }
            "editor.collapse_cursors" => {
                let _ = self.collapse_cursors_to_primary();
                Ok(true)
            }
            "editor.add_cursor_above" => {
                let _ = self.add_cursor_vertical(true)?;
                Ok(true)
            }
            "editor.add_cursor_below" => {
                let _ = self.add_cursor_vertical(false)?;
                Ok(true)
            }
            "editor.insert_line_after" => {
                self.insert_line(false)?;
                Ok(true)
            }
            "editor.insert_line_before" => {
                self.insert_line(true)?;
                Ok(true)
            }
            "editor.undo" => {
                self.execute_palette_action("editor: undo")?;
                Ok(true)
            }
            "editor.redo" => {
                self.execute_palette_action("editor: redo")?;
                Ok(true)
            }
            "editor.screaming_snake_case" => {
                self.transform_case(srx_editor::CaseTransform::ScreamingSnake)?;
                Ok(true)
            }
            "editor.dot_case" => {
                self.transform_case(srx_editor::CaseTransform::Dot)?;
                Ok(true)
            }
            "editor.json_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonEscape)?;
                Ok(true)
            }
            "editor.json_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonUnescape)?;
                Ok(true)
            }
            "editor.word_count" => {
                let _ = self.word_count_active_doc()?;
                Ok(true)
            }
            "editor.rot13" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Rot13)?;
                Ok(true)
            }
            "editor.hex_encode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexEncode)?;
                Ok(true)
            }
            "editor.hex_decode" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexDecode)?;
                Ok(true)
            }
            "editor.reverse_chars" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ReverseChars)?;
                Ok(true)
            }
            "editor.unique_lines_case_insensitive" => {
                self.sort_lines(srx_editor::LinePermuteOp::UniqueIgnoreCase)?;
                Ok(true)
            }
            "editor.keep_duplicate_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::KeepDuplicates)?;
                Ok(true)
            }
            "editor.cycle_quotes" => {
                let _ = self.cycle_quotes()?;
                Ok(true)
            }
            "editor.collapse_whitespace" => {
                let _ = self.collapse_whitespace()?;
                Ok(true)
            }
            "editor.delete_bookmarked_lines" => {
                let _ = self.delete_bookmarked_lines()?;
                Ok(true)
            }
            "editor.invert_bookmarks" => {
                let _ = self.invert_bookmarks()?;
                Ok(true)
            }
            "editor.path_case" => {
                self.transform_case(srx_editor::CaseTransform::Path)?;
                Ok(true)
            }
            "editor.sentence_case" => {
                self.transform_case(srx_editor::CaseTransform::Sentence)?;
                Ok(true)
            }
            "editor.train_case" => {
                self.transform_case(srx_editor::CaseTransform::Train)?;
                Ok(true)
            }
            "editor.sort_lines_by_length_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortLengthDesc)?;
                Ok(true)
            }
            "editor.sort_lines_numeric" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNumeric)?;
                Ok(true)
            }
            "editor.unique_adjacent_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::UniqueAdjacent)?;
                Ok(true)
            }
            "editor.unwrap_delimiters" => {
                let _ = self.unwrap_delimiters()?;
                Ok(true)
            }
            "editor.toggle_word" => {
                let _ = self.toggle_word()?;
                Ok(true)
            }
            "editor.sort_selections" => {
                let _ = self.sort_selections(false)?;
                Ok(true)
            }
            "editor.reverse_selections" => {
                let _ = self.sort_selections(true)?;
                Ok(true)
            }
            "editor.delete_unbookmarked_lines" => {
                let _ = self.delete_unbookmarked_lines()?;
                Ok(true)
            }
            "editor.delete_to_bol" => {
                self.delete_to_line_boundary(false)?;
                Ok(true)
            }
            "editor.delete_to_eol" => {
                self.delete_to_line_boundary(true)?;
                Ok(true)
            }
            "editor.json_pretty" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonPretty)?;
                Ok(true)
            }
            "editor.json_minify" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonMinify)?;
                Ok(true)
            }
            "editor.json_sort_keys" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonSortKeys)?;
                Ok(true)
            }
            "editor.unicode_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UnicodeEscape)?;
                Ok(true)
            }
            "editor.unicode_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UnicodeUnescape)?;
                Ok(true)
            }
            "editor.strip_ansi" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripAnsi)?;
                Ok(true)
            }
            "editor.trim_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::TrimLines)?;
                Ok(true)
            }
            "editor.number_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::NumberLines)?;
                Ok(true)
            }
            "editor.strip_line_numbers" => {
                self.sort_lines(srx_editor::LinePermuteOp::StripLineNumbers)?;
                Ok(true)
            }
            "editor.toggle_trailing_comma" => {
                let _ = self.toggle_line_suffix(',')?;
                Ok(true)
            }
            "editor.toggle_trailing_semicolon" => {
                let _ = self.toggle_line_suffix(';')?;
                Ok(true)
            }
            "editor.align_on_equals" => {
                let _ = self.align_on_delimiter('=')?;
                Ok(true)
            }
            "editor.align_on_colon" => {
                let _ = self.align_on_delimiter(':')?;
                Ok(true)
            }
            "editor.copy_bookmarked_lines" => {
                let _ = self.copy_bookmarked_lines()?;
                Ok(true)
            }
            "editor.quote_lines_double" => {
                self.sort_lines(srx_editor::LinePermuteOp::QuoteLinesDouble)?;
                Ok(true)
            }
            "editor.quote_lines_single" => {
                self.sort_lines(srx_editor::LinePermuteOp::QuoteLinesSingle)?;
                Ok(true)
            }
            "editor.join_lines_comma" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesComma)?;
                Ok(true)
            }
            "editor.split_lines_on_comma" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnComma)?;
                Ok(true)
            }
            "editor.blake3_hash" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Blake3Hex)?;
                Ok(true)
            }
            "editor.slugify" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Slugify)?;
                Ok(true)
            }
            "editor.regex_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::RegexEscape)?;
                Ok(true)
            }
            "editor.encode_base64url" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64UrlEncode)?;
                Ok(true)
            }
            "editor.decode_base64url" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Base64UrlDecode)?;
                Ok(true)
            }
            "editor.unique_selections" => {
                let _ = self.unique_selections()?;
                Ok(true)
            }
            "editor.cycle_brackets" => {
                let _ = self.cycle_brackets()?;
                Ok(true)
            }
            "editor.trim_selections" => {
                let _ = self.trim_selections()?;
                Ok(true)
            }
            "editor.cut_bookmarked_lines" => {
                let _ = self.cut_bookmarked_lines()?;
                Ok(true)
            }
            "editor.unquote_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::UnquoteLines)?;
                Ok(true)
            }
            "editor.split_lines_on_whitespace" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnWhitespace)?;
                Ok(true)
            }
            "editor.toggle_bullet_list" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleBulletList)?;
                Ok(true)
            }
            "editor.toggle_todo_checkbox" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleTodoCheckbox)?;
                Ok(true)
            }
            "editor.shell_quote" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ShellQuote)?;
                Ok(true)
            }
            "editor.strip_html_tags" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripHtmlTags)?;
                Ok(true)
            }
            "editor.normalize_whitespace" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::NormalizeWhitespace)?;
                Ok(true)
            }
            "editor.query_string_to_json" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::QueryStringToJson)?;
                Ok(true)
            }
            "editor.json_to_query_string" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::JsonToQueryString)?;
                Ok(true)
            }
            "editor.drop_empty_selections" => {
                let _ = self.drop_empty_selections();
                Ok(true)
            }
            "editor.rotate_selections_forward" => {
                let _ = self.rotate_selections(true)?;
                Ok(true)
            }
            "editor.rotate_selections_backward" => {
                let _ = self.rotate_selections(false)?;
                Ok(true)
            }
            "editor.wrap_with_parens" => {
                let _ = self.wrap_selections('(', ')')?;
                Ok(true)
            }
            "editor.wrap_with_brackets" => {
                let _ = self.wrap_selections('[', ']')?;
                Ok(true)
            }
            "editor.wrap_with_braces" => {
                let _ = self.wrap_selections('{', '}')?;
                Ok(true)
            }
            "editor.wrap_with_backticks" => {
                let _ = self.wrap_selections('`', '`')?;
                Ok(true)
            }
            "editor.sort_lines_desc_case_insensitive" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortDescIgnoreCase)?;
                Ok(true)
            }
            "editor.sort_lines_natural_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNaturalDesc)?;
                Ok(true)
            }
            "editor.quote_lines_backtick" => {
                self.sort_lines(srx_editor::LinePermuteOp::QuoteLinesBacktick)?;
                Ok(true)
            }
            "editor.join_lines_space" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesSpace)?;
                Ok(true)
            }
            "editor.dec_to_hex" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::DecToHex)?;
                Ok(true)
            }
            "editor.hex_to_dec" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexToDec)?;
                Ok(true)
            }
            "editor.dec_to_bin" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::DecToBin)?;
                Ok(true)
            }
            "editor.bin_to_dec" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::BinToDec)?;
                Ok(true)
            }
            "editor.ascii_fold" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::AsciiFold)?;
                Ok(true)
            }
            "editor.csv_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CsvEscape)?;
                Ok(true)
            }
            "editor.shrink_selections" => {
                let _ = self.shrink_selections();
                Ok(true)
            }
            "editor.expand_selections" => {
                let _ = self.expand_selections();
                Ok(true)
            }
            "editor.keep_first_cursor" => {
                let _ = self.keep_first_cursor();
                Ok(true)
            }
            "editor.keep_last_cursor" => {
                let _ = self.keep_last_cursor();
                Ok(true)
            }
            "editor.sort_lines_numeric_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortNumericDesc)?;
                Ok(true)
            }
            "editor.sort_lines_by_word_count" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByWordCount)?;
                Ok(true)
            }
            "editor.keep_unique_only" => {
                self.sort_lines(srx_editor::LinePermuteOp::KeepUniqueOnly)?;
                Ok(true)
            }
            "editor.join_lines_tab" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesTab)?;
                Ok(true)
            }
            "editor.csv_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CsvUnescape)?;
                Ok(true)
            }
            "editor.dec_to_oct" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::DecToOct)?;
                Ok(true)
            }
            "editor.oct_to_dec" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::OctToDec)?;
                Ok(true)
            }
            "editor.sql_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SqlEscape)?;
                Ok(true)
            }
            "editor.sql_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SqlUnescape)?;
                Ok(true)
            }
            "editor.strip_punctuation" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripPunctuation)?;
                Ok(true)
            }
            "editor.select_line_contents" => {
                let _ = self.select_line_contents()?;
                Ok(true)
            }
            "editor.select_to_bol" => {
                let _ = self.select_to_line_boundary(false)?;
                Ok(true)
            }
            "editor.select_to_eol" => {
                let _ = self.select_to_line_boundary(true)?;
                Ok(true)
            }
            "editor.duplicate_selections" => {
                let _ = self.duplicate_selections()?;
                Ok(true)
            }
            "editor.sort_lines_by_word_count_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByWordCountDesc)?;
                Ok(true)
            }
            "editor.split_lines_on_semicolon" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnSemicolon)?;
                Ok(true)
            }
            "editor.join_lines_semicolon" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesSemicolon)?;
                Ok(true)
            }
            "editor.toggle_blockquote" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleBlockquote)?;
                Ok(true)
            }
            "editor.xml_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::XmlEscape)?;
                Ok(true)
            }
            "editor.xml_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::XmlUnescape)?;
                Ok(true)
            }
            "editor.strip_digits" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripDigits)?;
                Ok(true)
            }
            "editor.keep_digits_only" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::KeepDigitsOnly)?;
                Ok(true)
            }
            "editor.reverse_words" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ReverseWords)?;
                Ok(true)
            }
            "editor.strip_markdown" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripMarkdown)?;
                Ok(true)
            }
            "editor.select_to_bof" => {
                let _ = self.select_to_doc_boundary(false)?;
                Ok(true)
            }
            "editor.select_to_eof" => {
                let _ = self.select_to_doc_boundary(true)?;
                Ok(true)
            }
            "editor.collapse_selections_to_start" => {
                let _ = self.collapse_selections_to_edge(false)?;
                Ok(true)
            }
            "editor.collapse_selections_to_end" => {
                let _ = self.collapse_selections_to_edge(true)?;
                Ok(true)
            }
            "editor.split_lines_on_pipe" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnPipe)?;
                Ok(true)
            }
            "editor.join_lines_pipe" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesPipe)?;
                Ok(true)
            }
            "editor.sort_lines_by_last_word" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByLastWord)?;
                Ok(true)
            }
            "editor.trim_empty_edge_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::TrimEmptyEdgeLines)?;
                Ok(true)
            }
            "editor.c_string_escape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CStringEscape)?;
                Ok(true)
            }
            "editor.c_string_unescape" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CStringUnescape)?;
                Ok(true)
            }
            "editor.rot47" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::Rot47)?;
                Ok(true)
            }
            "editor.strip_non_ascii" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripNonAscii)?;
                Ok(true)
            }
            "editor.collapse_spaces" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::CollapseSpaces)?;
                Ok(true)
            }
            "editor.reverse_chars_per_line" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::ReverseCharsPerLine)?;
                Ok(true)
            }
            "editor.wrap_with_double_quotes" => {
                let _ = self.wrap_selections('"', '"')?;
                Ok(true)
            }
            "editor.wrap_with_single_quotes" => {
                let _ = self.wrap_selections('\'', '\'')?;
                Ok(true)
            }
            "editor.wrap_with_angle_brackets" => {
                let _ = self.wrap_selections('<', '>')?;
                Ok(true)
            }
            "editor.drop_first_cursor" => {
                let _ = self.drop_first_cursor()?;
                Ok(true)
            }
            "editor.sort_lines_by_last_word_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByLastWordDesc)?;
                Ok(true)
            }
            "editor.split_lines_on_tab" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnTab)?;
                Ok(true)
            }
            "editor.toggle_numbered_list" => {
                self.sort_lines(srx_editor::LinePermuteOp::ToggleNumberedList)?;
                Ok(true)
            }
            "editor.sort_lines_by_extension" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByExtension)?;
                Ok(true)
            }
            "editor.hex_to_bin" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexToBin)?;
                Ok(true)
            }
            "editor.bin_to_hex" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::BinToHex)?;
                Ok(true)
            }
            "editor.strip_control_chars" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::StripControlChars)?;
                Ok(true)
            }
            "editor.keep_letters_only" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::KeepLettersOnly)?;
                Ok(true)
            }
            "editor.keep_alphanumeric" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::KeepAlphanumeric)?;
                Ok(true)
            }
            "editor.sort_words_per_line" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SortWordsPerLine)?;
                Ok(true)
            }
            "editor.keep_even_cursors" => {
                let _ = self.keep_alternating_cursors(false)?;
                Ok(true)
            }
            "editor.keep_odd_cursors" => {
                let _ = self.keep_alternating_cursors(true)?;
                Ok(true)
            }
            "editor.align_on_pipe" => {
                let _ = self.align_on_delimiter('|')?;
                Ok(true)
            }
            "editor.align_on_comma" => {
                let _ = self.align_on_delimiter(',')?;
                Ok(true)
            }
            "editor.sort_lines_by_extension_desc" => {
                self.sort_lines(srx_editor::LinePermuteOp::SortByExtensionDesc)?;
                Ok(true)
            }
            "editor.split_lines_on_colon" => {
                self.sort_lines(srx_editor::LinePermuteOp::SplitOnColon)?;
                Ok(true)
            }
            "editor.join_lines_colon" => {
                self.sort_lines(srx_editor::LinePermuteOp::JoinLinesColon)?;
                Ok(true)
            }
            "editor.double_space_lines" => {
                self.sort_lines(srx_editor::LinePermuteOp::DoubleSpaceLines)?;
                Ok(true)
            }
            "editor.oct_to_hex" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::OctToHex)?;
                Ok(true)
            }
            "editor.hex_to_oct" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::HexToOct)?;
                Ok(true)
            }
            "editor.oct_to_bin" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::OctToBin)?;
                Ok(true)
            }
            "editor.bin_to_oct" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::BinToOct)?;
                Ok(true)
            }
            "editor.unique_words_per_line" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::UniqueWordsPerLine)?;
                Ok(true)
            }
            "editor.sort_words_per_line_desc" => {
                let _ = self.transform_text_codec(srx_editor::TextCodecOp::SortWordsPerLineDesc)?;
                Ok(true)
            }
            "editor.split_selections_into_words" => {
                let _ = self.split_selections_into_words()?;
                Ok(true)
            }
            "editor.split_selections_into_chars" => {
                let _ = self.split_selections_into_chars()?;
                Ok(true)
            }
            "editor.toggle_trailing_colon" => {
                let _ = self.toggle_line_suffix(':')?;
                Ok(true)
            }
            "editor.toggle_trailing_period" => {
                let _ = self.toggle_line_suffix('.')?;
                Ok(true)
            }
            _ => Ok(false),
        }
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

    fn apply_sublime_buffer_transform(&mut self, op: &str) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let wrap_width = self.active_wrap_width();
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        let range = doc
            .cursors
            .selections
            .get(doc.cursors.primary)
            .filter(|sel| !sel.is_empty())
            .and_then(|sel| {
                let (s, e) = sel.ordered();
                let sb = doc.buffer.char_to_byte(s).ok()?;
                let eb = doc.buffer.char_to_byte(e).ok()?;
                Some(sb..eb)
            })
            .unwrap_or_else(|| srx_editor::ByteOffset(0)..doc.buffer.len_bytes());
        let indent_unit = doc.indentation.indent_unit();
        let edits = match op {
            "reindent" => srx_editor::reindent_edits(&doc.buffer, range, &indent_unit),
            "wrap_paragraph" => srx_editor::wrap_paragraph_edits(&doc.buffer, range, wrap_width),
            "unwrap_paragraph" => srx_editor::unwrap_paragraph_edits(&doc.buffer, range),
            "permute_lines" => srx_editor::permute_lines_edits(
                &doc.buffer,
                range,
                srx_editor::LinePermuteOp::SortAsc,
            ),
            _ => return Ok(false),
        }
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let changed = edits.iter().any(|edit| {
            doc.buffer.slice_utf8(edit.range.clone()).ok().as_deref()
                != Some(edit.replacement.as_str())
        });
        if changed {
            let before = doc.cursors.clone();
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            doc.undo_tree
                .apply_and_record(
                    &mut doc.buffer,
                    format!("editor.{op}"),
                    edits.clone(),
                    before.clone(),
                    before,
                    ts,
                    false,
                )
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            doc.session.bookmarks.adjust_for_edits(&edits);
            let max_char = doc.buffer.len_chars();
            for sel in &mut doc.cursors.selections {
                if sel.anchor > max_char {
                    sel.anchor = max_char;
                }
                if sel.head > max_char {
                    sel.head = max_char;
                }
            }
            doc.sync_cursor_line_col_from_state();
            doc.dirty = !doc.undo_tree.is_at_saved_checkpoint();
            doc.refresh_derived();
            self.workspace.sync_active_doc_into_map();
            self.refresh_active_code_lenses();
            self.status_message = format!("Applied editor.{op}.");
        } else {
            self.status_message = format!("No changes from editor.{op}.");
        }
        Ok(true)
    }

    /// Hydrates `self.zed_delta` from a live `srxd` daemon snapshot when connected (`CMD_DELTA_SNAPSHOT`).
    pub fn sync_delta_from_daemon(&mut self) -> Result<usize, SurfaceError> {
        #[cfg(unix)]
        {
            let Some(sd) = self.shell.daemon_state_dir() else {
                return Ok(self.zed_delta.ops().len());
            };
            let _ = self.dispatch_bg_ipc(move || {
                let client = crate::daemon::DesktopDaemonClient::new(sd);
                let result = client.delta_snapshot();
                Box::new(move |view| match result {
                    Ok(snap) => view.zed_delta.apply_daemon_snapshot(&snap),
                    Err(e) => view.status_message = format!("Delta sync failed: {e}"),
                })
            });
            Ok(self.zed_delta.ops().len())
        }
        #[cfg(not(unix))]
        {
            Ok(self.zed_delta.ops().len())
        }
    }

    pub(crate) fn sync_delta_record_op(
        &self,
        author: &UiDeltaAuthor,
        file_path: &str,
        line_start: usize,
        line_end: usize,
        line_delta: isize,
        summary: &str,
    ) {
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let (author_kind, author_label, acp_source) = match author {
                UiDeltaAuthor::Human(name) => ("human".to_owned(), name.clone(), None),
                UiDeltaAuthor::Agent {
                    model,
                    profile,
                    acp_source,
                } => (
                    "agent".to_owned(),
                    format!("{model}/{profile}"),
                    acp_source.clone(),
                ),
            };
            let timestamp_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
            let start = line_start.max(1);
            let req = srx_proto::DeltaRecordOpReq {
                parent_op_ids: Vec::new(),
                thread_id: self.zed_delta.active_thread_id.clone(),
                turn_id: 0,
                worktree_id: self.zed_delta.active_worktree_id.clone(),
                author_kind,
                author_label,
                acp_source,
                change_id_hex: "gpui-edit".to_owned(),
                diff_bytes_b64: String::new(),
                prompt_text: String::new(),
                file_path: file_path.to_owned(),
                line_start: start,
                line_end: line_end.max(start),
                line_delta,
                summary: summary.to_owned(),
                timestamp_ns,
            };
            let _ = self.dispatch_bg_ipc(move || {
                let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_record_op(&req);
                Box::new(|_| {})
            });
        }
        #[cfg(not(unix))]
        {
            let _ = (author, file_path, line_start, line_end, line_delta, summary);
        }
    }

    pub(crate) fn resolve_delta_comment(
        &mut self,
        cid: u64,
        resolved: bool,
    ) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        self.zed_delta.resolve_comment(cid, resolved, kiosk)?;
        #[cfg(unix)]
        if let Some(sd) = self.shell.daemon_state_dir() {
            let thread_id = self.zed_delta.active_thread_id.clone();
            let _ = self.dispatch_bg_ipc(move || {
                let _ = crate::daemon::DesktopDaemonClient::new(sd).delta_comment(
                    &srx_proto::DeltaCommentReq {
                        action: "resolve".to_owned(),
                        comment_id: Some(cid),
                        thread_id,
                        file_path: String::new(),
                        line_1based: 1,
                        op_id: 0,
                        author: "local-peer".to_owned(),
                        body: String::new(),
                        resolved,
                    },
                );
                Box::new(|_| {})
            });
        }
        self.status_message = if resolved {
            format!("Resolved review comment #{cid}.")
        } else {
            format!("Reopened review comment #{cid}.")
        };
        Ok(())
    }

    /// Sets the active configuration scope (`UserGlobal` or `Workspace`).
    pub fn set_settings_scope(&mut self, scope: srx_kit::SettingScope) {
        self.settings_scope = scope;
        self.status_message = format!("Settings scope: {scope:?}.");
    }

    /// Resolves a specific conflict ID in the active buffer's 3-way merge document.
    pub fn resolve_active_merge_conflict(
        &mut self,
        conflict_id: u32,
        resolution: srx_editor::MergeResolution,
    ) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(rel) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active document for merge resolution".to_owned(),
            ));
        };
        let Some(buf) = self.shell.ide_mut().buffers.get_mut(&rel) else {
            return Ok(false);
        };
        Ok(buf.resolve_merge_conflict(conflict_id, resolution))
    }

    pub(crate) fn resolve_first_active_conflict(
        &mut self,
        resolution: srx_editor::MergeResolution,
    ) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(rel) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active document for merge resolution".to_owned(),
            ));
        };
        let first_id = self
            .shell
            .ide()
            .buffers
            .get(&rel)
            .and_then(|b| b.merge_doc.as_ref())
            .and_then(|m| {
                m.regions.iter().find_map(|r| match r {
                    srx_editor::MergeRegion::Conflict {
                        id,
                        resolution: srx_editor::MergeResolution::Unresolved,
                        ..
                    } => Some(*id),
                    _ => None,
                })
            });
        let Some(cid) = first_id else {
            return Ok(false);
        };
        self.resolve_active_merge_conflict(cid, resolution)
    }

    fn spawn_authorized_ui_task(
        &mut self,
        task: &crate::subsystems::UiTaskEntry,
    ) -> Result<Option<srx_proto::LiveSessionInfo>, SurfaceError> {
        self.terminal_drawer_open = true;
        self.bottom_drawer_tab = srx_kit::BottomPanelTab::Terminal;
        self.mark_region_dirty(PartRegion::TerminalDock);
        if self.shell.daemon_state_dir().is_some() {
            let req = crate::subsystems::TasksPanelState::build_spawn_request(
                task,
                self.workspace.root.as_deref(),
                self.selected_worktree.clone(),
                crate::terminal::DEFAULT_TERM_COLS as u16,
                crate::terminal::DEFAULT_TERM_ROWS as u16,
            )?;
            let result = self
                .shell
                .dispatch_live_action(crate::daemon::DesktopLiveAction::SpawnSession(req))?;
            let crate::daemon::DesktopLiveResult::Session(info) = result else {
                return Err(SurfaceError::Platform(
                    "unexpected srxd response for SpawnSession".to_owned(),
                ));
            };
            let sid = info.session_id.clone();
            self.shell.subsystems_mut().tasks.record_started_run(
                &task.label,
                sid.clone(),
                task.command.clone(),
                task.args.clone(),
                Some(info.cwd.clone()),
            );
            self.selected_session = Some(sid.clone());
            self.terminal_emulators
                .entry(sid.clone())
                .or_insert_with(|| {
                    crate::terminal::TerminalScreen::new(
                        crate::terminal::DEFAULT_TERM_COLS,
                        crate::terminal::DEFAULT_TERM_ROWS,
                    )
                });
            self.status_message =
                format!("Running task '{}' in terminal session {sid}.", task.label);
            return Ok(Some(info));
        }
        if !task.command.trim().is_empty() {
            let _ = crate::subsystems::TasksPanelState::build_spawn_request(
                task,
                self.workspace.root.as_deref(),
                self.selected_worktree.clone(),
                crate::terminal::DEFAULT_TERM_COLS as u16,
                crate::terminal::DEFAULT_TERM_ROWS as u16,
            )?;
        }
        self.status_message = format!("Task '{}' authorized for execution.", task.label);
        Ok(None)
    }

    /// Passively loads `.srx/tasks.toml` and `.vscode/tasks.json` into the Tasks panel.
    pub fn load_workspace_tasks(&mut self) -> Result<usize, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(root) = self.workspace.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        let count = self.shell.load_workspace_tasks(&root)?;
        self.mark_region_dirty(PartRegion::TerminalDock);
        self.status_message = format!("Loaded {count} workspace task(s) passively.");
        Ok(count)
    }

    /// Validates trust and launches a task in a confined `srxd` PTY session when authorized.
    pub fn check_or_run_ui_task(&mut self, label: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let outcome = {
            let trusted =
                self.shell.workspace_trusted() || self.shell.subsystems().workspace_trust.trusted;
            let tasks = &mut self.shell.subsystems_mut().tasks;
            tasks.workspace_trusted = trusted;
            tasks.request_run(label)?
        };
        match outcome {
            crate::subsystems::TaskRunRequestOutcome::PromptRequired(prompt) => {
                self.terminal_drawer_open = true;
                self.bottom_drawer_tab = srx_kit::BottomPanelTab::Tasks;
                self.mark_region_dirty(PartRegion::TerminalDock);
                self.status_message = format!(
                    "Trust required before running task '{}'.",
                    prompt.task_label
                );
                Err(SurfaceError::Platform(prompt.reason))
            }
            crate::subsystems::TaskRunRequestOutcome::Authorized(task) => {
                let _ = self.spawn_authorized_ui_task(&task)?;
                Ok(())
            }
        }
    }

    /// Confirms the pending task trust prompt, marks workspace trusted, and launches the task.
    pub fn confirm_ui_task_trust_and_run(
        &mut self,
    ) -> Result<Option<srx_proto::LiveSessionInfo>, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let task = self.shell.subsystems_mut().tasks.confirm_pending_prompt()?;
        self.shell.set_workspace_trusted(true);
        self.zed_delta.workspace_trusted = true;
        self.spawn_authorized_ui_task(&task)
    }

    /// Dismisses any pending task trust prompt without changing workspace trust.
    pub fn dismiss_ui_task_trust_prompt(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.shell.dismiss_ui_task_trust_prompt()?;
        self.mark_region_dirty(PartRegion::TerminalDock);
        self.status_message = "Canceled task launch; workspace remains untrusted.".to_owned();
        Ok(())
    }

    /// Terminates a non-protected process entry inside the Process Explorer panel.
    pub fn terminate_ui_process(&mut self, pid: u32) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.shell.subsystems_mut().processes.terminate(pid)?;
        self.status_message = format!("Stopped worker process PID {pid}.");
        Ok(())
    }

    /// Toggles modified-only filtering inside the Editor Settings view.
    pub fn toggle_settings_modified_only(&mut self) -> bool {
        self.settings_modified_only = !self.settings_modified_only;
        self.settings_modified_only
    }

    /// Toggles raw key/value display inside the Editor Settings view.
    pub fn toggle_settings_raw_view(&mut self) -> bool {
        self.settings_raw_view = !self.settings_raw_view;
        self.settings_raw_view
    }

    /// Applies a typed boolean setting override under the active scope and syncs UI toggles.
    pub fn set_ide_setting_bool(&mut self, key: &str, value: bool) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.shell.ide_mut().settings_search.apply_override(
            self.settings_scope,
            key.to_owned(),
            srx_kit::SettingValue::Bool(value),
        )?;
        match key {
            "editor.minimap.enabled" => self.minimap_visible = value,
            "breadcrumbs.enabled" => self.breadcrumbs_visible = value,
            "editor.stickyScroll.enabled" => self.sticky_scroll_visible = value,
            "editor.wordWrap" => self.word_wrap = value,
            "editor.trimTrailingWhitespaceOnSave" => {
                self.trim_trailing_whitespace_on_save = value;
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.trim_trailing_whitespace_on_save = value;
                    self.workspace.sync_active_doc_into_map();
                }
            }
            "editor.ensureNewlineAtEofOnSave" => {
                self.ensure_newline_at_eof_on_save = value;
                if let Some(doc) = self.workspace.active_doc.as_mut() {
                    doc.ensure_newline_at_eof_on_save = value;
                    self.workspace.sync_active_doc_into_map();
                }
            }
            _ => {}
        }
        self.status_message = format!("{key} = {value} ({:?}).", self.settings_scope);
        Ok(())
    }

    /// Switches the active UI locale tag via `srx_kit::I18nCatalog`.
    pub fn set_ui_locale(&mut self, tag: &str) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let parsed = srx_kit::LocaleTag::parse(tag)?;
        let normalized = parsed.as_str().to_owned();
        self.shell.ide_mut().i18n.set_active_locale(parsed);
        self.status_message = format!("UI locale: {normalized}.");
        Ok(())
    }

    /// Passively scans `.vscode/*` and `*.code-workspace` without executing scripts or tasks.
    pub fn run_passive_vscode_import(&mut self) -> Result<VsCodeImportUiSummary, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(root) = self.workspace.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace root open for VS Code import".to_owned(),
            ));
        };
        let mut summary = VsCodeImportUiSummary::default();
        let vscode_dir = root.join(".vscode");
        match std::fs::symlink_metadata(&vscode_dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(SurfaceError::Platform(
                    ".vscode must be a regular non-symlink directory".to_owned(),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SurfaceError::Platform(format!("stat .vscode failed: {e}")));
            }
        }
        let settings_path = vscode_dir.join("settings.json");
        if let Some(raw) = read_optional_vscode_jsonc(&settings_path, ".vscode/settings.json")? {
            let imported = srx_kit::import_vscode_settings_jsonc(&raw)?;
            summary.settings_imported = imported.imported_keys.len();
            summary.settings_ignored = imported.skipped_keys.len();
            summary.blocked_security_keys = imported.blocked_security_keys;
            if let Some(enabled) = imported.minimap_enabled {
                self.minimap_visible = enabled;
                let _ = self.shell.ide_mut().settings_search.apply_override(
                    srx_kit::SettingScope::Workspace,
                    "editor.minimap.enabled",
                    srx_kit::SettingValue::Bool(enabled),
                );
            }
            if let Some(enabled) = imported.sticky_scroll_enabled {
                self.sticky_scroll_visible = enabled;
                let _ = self.shell.ide_mut().settings_search.apply_override(
                    srx_kit::SettingScope::Workspace,
                    "editor.stickyScroll.enabled",
                    srx_kit::SettingValue::Bool(enabled),
                );
            }
            summary
                .notes
                .push("Parsed .vscode/settings.json passively (zero script execution).".to_owned());
        }
        let kb_path = vscode_dir.join("keybindings.json");
        if let Some(raw) = read_optional_vscode_jsonc(&kb_path, ".vscode/keybindings.json")? {
            let imported = srx_kit::import_vscode_keybindings_jsonc(&raw)?;
            summary.keybindings_imported = imported.len();
            for item in imported {
                if !item.is_removal {
                    self.shell.ide_mut().keybindings_editor.set_override(
                        item.command,
                        item.key,
                        item.when,
                    );
                }
            }
            summary
                .notes
                .push("Parsed .vscode/keybindings.json passively.".to_owned());
        }
        if std::fs::symlink_metadata(vscode_dir.join("tasks.json"))
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        {
            summary.tasks_detected = 1;
            summary.notes.push(
                "Detected .vscode/tasks.json (auto-run denied; use srx ide import-vscode)."
                    .to_owned(),
            );
        }
        if let Ok(entries) = std::fs::read_dir(&root) {
            for ent in entries.flatten() {
                if ent
                    .file_type()
                    .is_ok_and(|ft| !ft.is_symlink() && ft.is_file())
                    && ent.path().extension().and_then(|e| e.to_str()) == Some("code-workspace")
                {
                    summary.workspace_files_detected += 1;
                }
            }
        }
        self.vscode_import_summary = Some(summary.clone());
        self.status_message = format!(
            "Imported {} settings and {} keybindings ({} blocked).",
            summary.settings_imported,
            summary.keybindings_imported,
            summary.blocked_security_keys.len()
        );
        Ok(summary)
    }

    /// Rescans the bound workspace directory and updates the status footer.
    pub fn rescan_workspace(&mut self) -> Result<usize, SurfaceError> {
        let count = self.workspace.rescan()?;
        self.status_message = format!("Scanned {count} workspace files.");
        Ok(count)
    }

    /// Updates the fuzzy quick-open query used in the sidebar and Editor tab.
    pub fn set_quick_open_query(&mut self, query: String) {
        self.workspace.quick_open_query = query;
        self.quick_open_selected = 0;
    }

    /// Activates an interactive keyboard input target (mutations blocked on TV kiosks).
    pub fn focus_input(&mut self, target: InputTarget) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv()
            && matches!(
                target,
                InputTarget::EditorLine
                    | InputTarget::EditorCanvas
                    | InputTarget::SessionCommand
                    | InputTarget::TerminalLive
                    | InputTarget::ChatComposer
                    | InputTarget::InlineCommand
                    | InputTarget::SchedulePrompt
                    | InputTarget::ScheduleCron
                    | InputTarget::OcDiffComment
                    | InputTarget::OcSessionRename
                    | InputTarget::OcSessionMove
                    | InputTarget::OcMachineAdd
                    | InputTarget::OcAuthAdd
                    | InputTarget::OcModelAdd
                    | InputTarget::OrcaMailboxBody
                    | InputTarget::OrcaTaskTitle
                    | InputTarget::OrcaGateQuestion
                    | InputTarget::RoamPlaceDraft
                    | InputTarget::RoamThingDraft
                    | InputTarget::RoamHandoffDraft
                    | InputTarget::RoamCanvasDraft
                    | InputTarget::RoamPrincipalDraft
            )
        {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.active_input = target;
        if target == InputTarget::EditorLine
            && let Some(doc) = &self.workspace.active_doc
        {
            let line_idx = doc.cursor_line;
            self.editor_line_buf = doc
                .visible_lines(line_idx, 1)
                .into_iter()
                .next()
                .map(|(_, text)| text)
                .unwrap_or_default();
        }
        Ok(())
    }

    /// Selects a 0-based line in the active editor document and loads it into `editor_line_buf`.
    pub fn select_editor_line(&mut self, line_idx: usize) -> Result<(), SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let clamped = line_idx.min(doc.line_count().saturating_sub(1));
        doc.cursor_line = clamped;
        doc.sync_cursor_state_from_line_col();
        if let Some(vis) = doc.folds.buffer_to_visible_line(clamped as u64) {
            self.code_scroll
                .scroll_to_item(vis as usize, ScrollStrategy::Nearest);
        }
        let line_text = doc
            .visible_lines(clamped, 1)
            .into_iter()
            .next()
            .map(|(_, text)| text)
            .unwrap_or_default();
        self.editor_line_buf = line_text;
        if !self.shell.is_kiosk_tv() {
            self.active_input = InputTarget::EditorLine;
        }
        self.status_message = format!("Line {} selected in {}.", clamped + 1, doc.rel_path);
        Ok(())
    }

    /// Opens `rel_path` (when non-empty), places the caret at `(line_0based, col_0based)`,
    /// scrolls the viewport, and focuses `EditorCanvas` (read-only safe on TV kiosk).
    pub fn open_workspace_location(
        &mut self,
        rel_path: &str,
        line_0based: usize,
        col_0based: usize,
    ) -> Result<(), SurfaceError> {
        if !rel_path.is_empty()
            && self
                .workspace
                .active_doc
                .as_ref()
                .is_none_or(|d| d.rel_path != rel_path)
        {
            self.open_workspace_file(rel_path)?;
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let line = line_0based.min(doc.line_count().saturating_sub(1));
        let line_len = doc
            .visible_lines(line, 1)
            .into_iter()
            .next()
            .map_or(0, |(_, text)| text.chars().count());
        let col = col_0based.min(line_len);
        doc.cursor_line = line;
        doc.cursor_col = col;
        doc.sync_cursor_state_from_line_col();
        if let Some(vis) = doc.folds.buffer_to_visible_line(line as u64) {
            self.code_scroll
                .scroll_to_item(vis as usize, ScrollStrategy::Nearest);
        }
        let jumped_path = doc.rel_path.clone();
        self.active_stage_overlay = None;
        if !self.shell.is_kiosk_tv() {
            self.active_input = InputTarget::EditorCanvas;
        }
        self.mark_region_dirty(srx_kit::PartRegion::MainStage);
        self.status_message = format!("Jumped to {jumped_path}:{}:{}.", line + 1, col + 1);
        Ok(())
    }

    /// Places or extends inline editor caret(s) from a mouse click and focuses `EditorCanvas`.
    ///
    /// Supports single click (caret), `Shift+Click` (extend selection), `Alt+Click` (multi-cursor),
    /// double-click (select word), and triple-click (select full line). Read-only in TV kiosk mode.
    pub fn click_editor_canvas(
        &mut self,
        line_idx: usize,
        col: usize,
        click_count: usize,
        shift: bool,
        alt: bool,
    ) -> Result<(), SurfaceError> {
        use srx_editor::{CursorSelection, MultiCursorState};

        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let (pos_char, line_start_char, line_end_char) =
            editor_line_col_char_pos(doc, line_idx, col)?;

        if click_count >= 3 {
            doc.cursors = MultiCursorState::new(CursorSelection {
                anchor: line_start_char,
                head: line_end_char,
                preferred_col: None,
            });
            self.editor_dragging = true;
            self.editor_drag_granularity = 3;
            self.editor_drag_anchor_span = Some((line_start_char, line_end_char));
        } else if click_count == 2 {
            doc.cursors = MultiCursorState::new(CursorSelection::caret(pos_char));
            doc.sync_cursor_line_col_from_state();
            let _ = doc.expand_selection_to_word();
            let span = doc
                .cursors
                .selections
                .first()
                .map(|s| s.ordered())
                .unwrap_or((pos_char, pos_char));
            self.editor_dragging = true;
            self.editor_drag_granularity = 2;
            self.editor_drag_anchor_span = Some(span);
        } else if alt && !shift {
            if doc.cursors.selections.len() > 1
                && let Some(idx) = doc
                    .cursors
                    .selections
                    .iter()
                    .position(|s| s.is_empty() && s.head == pos_char)
            {
                doc.cursors.selections.remove(idx);
                doc.cursors.primary = doc
                    .cursors
                    .primary
                    .min(doc.cursors.selections.len().saturating_sub(1));
            } else {
                let _ = doc.cursors.try_add_cursor(
                    CursorSelection::caret(pos_char),
                    srx_editor::MAX_MULTI_CURSOR_LIMIT,
                );
            }
            self.editor_dragging = false;
            self.editor_drag_granularity = 1;
            self.editor_drag_anchor_span = None;
        } else if shift {
            let anchor = doc
                .cursors
                .selections
                .get(doc.cursors.primary)
                .map(|s| s.anchor)
                .unwrap_or(pos_char);
            doc.cursors = MultiCursorState::new(CursorSelection {
                anchor,
                head: pos_char,
                preferred_col: None,
            });
            self.editor_dragging = true;
            self.editor_drag_granularity = 1;
            self.editor_drag_anchor_span = Some((anchor, anchor));
        } else {
            doc.cursors = MultiCursorState::new(CursorSelection::caret(pos_char));
            self.editor_dragging = true;
            self.editor_drag_granularity = 1;
            self.editor_drag_anchor_span = Some((pos_char, pos_char));
        }

        doc.sync_cursor_line_col_from_state();
        if let Some(vis) = doc.folds.buffer_to_visible_line(doc.cursor_line as u64) {
            self.code_scroll
                .scroll_to_item(vis as usize, ScrollStrategy::Nearest);
        }
        self.editor_line_buf = doc
            .visible_lines(doc.cursor_line, 1)
            .into_iter()
            .next()
            .map(|(_, text)| text)
            .unwrap_or_default();
        if !self.shell.is_kiosk_tv() {
            self.active_input = InputTarget::EditorCanvas;
        }
        let cursor_count = doc.cursors.selections.len();
        self.status_message = if cursor_count > 1 {
            format!(
                "Ln {}, Col {} ({cursor_count} cursors) in {}.",
                doc.cursor_line + 1,
                doc.cursor_col + 1,
                doc.rel_path
            )
        } else {
            format!(
                "Ln {}, Col {} in {}.",
                doc.cursor_line + 1,
                doc.cursor_col + 1,
                doc.rel_path
            )
        };
        Ok(())
    }

    /// Extends the active pointer drag selection at character, word, or line granularity.
    pub fn drag_editor_canvas(
        &mut self,
        line_idx: usize,
        col: usize,
    ) -> Result<bool, SurfaceError> {
        use srx_editor::{CursorSelection, MultiCursorState};

        if !self.editor_dragging {
            return Ok(false);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.editor_dragging = false;
            self.editor_drag_anchor_span = None;
            return Ok(false);
        };
        let (pos_char, line_start_char, line_end_char) =
            editor_line_col_char_pos(doc, line_idx, col)?;
        let (t_start, t_end) = match self.editor_drag_granularity {
            3 => (line_start_char, line_end_char),
            2 => editor_word_span_at(doc, pos_char),
            _ => (pos_char, pos_char),
        };
        let (a_start, a_end) = self.editor_drag_anchor_span.unwrap_or((t_start, t_end));
        let (anchor, head) = if t_start < a_start {
            (a_end, t_start)
        } else if t_end > a_end {
            (a_start, t_end)
        } else {
            (a_start, a_end)
        };
        doc.cursors = MultiCursorState::new(CursorSelection {
            anchor,
            head,
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
        if let Some(vis) = doc.folds.buffer_to_visible_line(doc.cursor_line as u64) {
            self.code_scroll
                .scroll_to_item(vis as usize, ScrollStrategy::Nearest);
        }
        let (sel_start, sel_end) = doc
            .cursors
            .selections
            .first()
            .map(|s| s.ordered())
            .unwrap_or((pos_char, pos_char));
        let selected = sel_end.0.saturating_sub(sel_start.0);
        self.status_message = if selected > 0 {
            format!(
                "Ln {}, Col {} ({selected} chars selected) in {}.",
                doc.cursor_line + 1,
                doc.cursor_col + 1,
                doc.rel_path
            )
        } else {
            format!(
                "Ln {}, Col {} in {}.",
                doc.cursor_line + 1,
                doc.cursor_col + 1,
                doc.rel_path
            )
        };
        Ok(true)
    }

    /// Ends an active pointer drag inside the editor canvas.
    pub fn finish_editor_drag(&mut self) -> bool {
        let was_dragging = self.editor_dragging;
        self.editor_dragging = false;
        self.editor_drag_anchor_span = None;
        was_dragging
    }

    /// Moves the caret to `(line_idx, col)` and triggers LSP go-to-definition (`Cmd/Ctrl+Click`).
    pub fn cmd_click_editor_canvas(
        &mut self,
        line_idx: usize,
        col: usize,
    ) -> Result<(), SurfaceError> {
        self.click_editor_canvas(line_idx, col, 1, false, false)?;
        self.editor_dragging = false;
        self.editor_drag_anchor_span = None;
        self.execute_palette_action("lsp: goto definition")
    }

    /// Selects a full line from the line-number gutter and arms line-granularity dragging.
    pub fn click_editor_gutter_line(
        &mut self,
        line_idx: usize,
        shift: bool,
    ) -> Result<(), SurfaceError> {
        use srx_editor::{CursorSelection, MultiCursorState};

        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let (_, target_start, target_end) = editor_line_col_char_pos(doc, line_idx, 0)?;
        let (anchor_span, anchor, head) = if shift {
            let prev_anchor = doc
                .cursors
                .selections
                .get(doc.cursors.primary)
                .map(|s| s.anchor)
                .unwrap_or(target_start);
            let prev_byte = doc
                .buffer
                .char_to_byte(prev_anchor)
                .unwrap_or(srx_editor::ByteOffset(0));
            let prev_line = doc.buffer.byte_to_line(prev_byte).unwrap_or(0) as usize;
            let (_, a_start, a_end) = editor_line_col_char_pos(doc, prev_line, 0)?;
            let (anc, hd) = if target_start < a_start {
                (a_end, target_start)
            } else {
                (a_start, target_end)
            };
            ((a_start, a_end), anc, hd)
        } else {
            ((target_start, target_end), target_start, target_end)
        };
        doc.cursors = MultiCursorState::new(CursorSelection {
            anchor,
            head,
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
        if let Some(vis) = doc.folds.buffer_to_visible_line(doc.cursor_line as u64) {
            self.code_scroll
                .scroll_to_item(vis as usize, ScrollStrategy::Nearest);
        }
        self.editor_line_buf = doc
            .visible_lines(doc.cursor_line, 1)
            .into_iter()
            .next()
            .map(|(_, text)| text)
            .unwrap_or_default();
        self.editor_dragging = true;
        self.editor_drag_granularity = 3;
        self.editor_drag_anchor_span = Some(anchor_span);
        if !self.shell.is_kiosk_tv() {
            self.active_input = InputTarget::EditorCanvas;
        }
        let selected = head.0.abs_diff(anchor.0);
        self.status_message = if selected > 0 {
            format!(
                "Ln {}, Col {} ({selected} chars selected) in {}.",
                doc.cursor_line + 1,
                doc.cursor_col + 1,
                doc.rel_path
            )
        } else {
            format!(
                "Ln {}, Col {} in {}.",
                doc.cursor_line + 1,
                doc.cursor_col + 1,
                doc.rel_path
            )
        };
        Ok(())
    }

    /// Places the caret (or extends selection) to the end of the last line when clicking below it.
    pub fn click_editor_canvas_end(&mut self, shift: bool) -> Result<(), SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_ref() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let last_line = doc.line_count().saturating_sub(1);
        self.click_editor_canvas(last_line, usize::MAX, 1, shift, false)
    }

    /// Handles clicking a breadcrumb segment: directories filter Quick Open; leaf opens Goto Symbol.
    pub fn click_editor_breadcrumb(&mut self, segment_index: usize) -> Result<(), SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_ref() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let crumbs = doc.breadcrumbs();
        if segment_index >= crumbs.len() {
            return Err(SurfaceError::Platform(
                "breadcrumb segment out of range".to_owned(),
            ));
        }
        if segment_index + 1 < crumbs.len() {
            let prefix = format!("{}/", crumbs[..=segment_index].join("/"));
            self.active_stage_overlay = None;
            self.workspace.quick_open_query = prefix.clone();
            self.quick_open_selected = 0;
            self.active_input = InputTarget::QuickOpen;
            self.status_message = format!("Quick Open filtered to {prefix}.");
        } else {
            self.open_goto_symbol();
        }
        Ok(())
    }

    /// Toggles the inline git hunk diff preview banner at `line_1based` (or the active cursor line).
    pub fn toggle_inline_hunk_diff(
        &mut self,
        line_1based: Option<usize>,
    ) -> Result<bool, SurfaceError> {
        let Some((rel_path, target_line, current_text)) =
            self.workspace.active_doc.as_ref().map(|d| {
                let text = d
                    .buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .unwrap_or_default();
                let line = line_1based.unwrap_or_else(|| d.cursor_line.saturating_add(1));
                (d.rel_path.clone(), line, text)
            })
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let preview = self
            .shell
            .ide()
            .buffers
            .get(&rel_path)
            .and_then(|b| b.hunk_preview_at_line(&rel_path, &current_text, target_line));
        let Some(preview) = preview else {
            self.inline_hunk_preview = None;
            self.status_message = "No git hunk at this line.".to_owned();
            return Ok(false);
        };
        let anchor = preview.anchor_line_1based;
        if self
            .inline_hunk_preview
            .as_ref()
            .is_some_and(|p| p.rel_path == preview.rel_path && p.anchor_line_1based == anchor)
        {
            self.inline_hunk_preview = None;
            self.status_message = "Closed inline git hunk diff.".to_owned();
            return Ok(false);
        }
        self.inline_hunk_preview = Some(preview);
        self.status_message = format!("Opened inline git hunk diff at line {anchor}.");
        Ok(true)
    }

    /// Opens a fresh untitled scratch buffer tab and focuses the editor canvas.
    pub fn new_untitled_editor_tab(&mut self) -> Result<String, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let name = self.workspace.open_untitled_buffer();
        if !self.open_tabs.iter().any(|t| t == &name) {
            self.open_tabs.push(name.clone());
        }
        self.active_stage_overlay = None;
        self.inline_hunk_preview = None;
        self.editor_line_buf.clear();
        self.active_input = InputTarget::EditorCanvas;
        self.status_message = format!("Opened untitled buffer {name}.");
        Ok(name)
    }

    /// Adjusts the Zed buffer font size by `delta` points, clamped to `8..=36`.
    pub fn adjust_zed_font_size(&mut self, delta: i16) -> Result<u16, SurfaceError> {
        let next = (i32::from(self.zed_delta.settings.buffer_font_size) + i32::from(delta))
            .clamp(8, 36) as u16;
        let applied = self
            .zed_delta
            .set_buffer_font_size(next, self.shell.is_kiosk_tv())?;
        self.status_message = format!("Buffer font size: {applied}pt.");
        Ok(applied)
    }

    /// Resets the Zed buffer font size to the default value (`13pt`).
    pub fn reset_zed_font_size(&mut self) -> Result<u16, SurfaceError> {
        let default_pt = srx_kit::ZedSettings::default().buffer_font_size;
        let applied = self
            .zed_delta
            .set_buffer_font_size(default_pt, self.shell.is_kiosk_tv())?;
        self.status_message = format!("Buffer font size: {applied}pt.");
        Ok(applied)
    }

    /// Cycles the active editor tab by `delta` using the existing split/tab action.
    pub fn cycle_editor_tab(&mut self, delta: isize) -> Result<(), SurfaceError> {
        let action = if delta >= 0 {
            "editor: next tab"
        } else {
            "editor: prev tab"
        };
        self.execute_palette_action(action)
    }

    /// Applies `editor_line_buf` onto the active cursor line and keeps buffer dirty state current.
    pub fn commit_editor_line(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let line_text = self.editor_line_buf.clone();
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let line_idx = doc.cursor_line;
        if line_idx < doc.line_count() {
            doc.replace_line(line_idx, &line_text, kiosk)?;
        } else {
            doc.append_line(&line_text, kiosk)?;
        }
        self.status_message = format!(
            "Updated {}:{} (rev {}).",
            doc.rel_path,
            line_idx + 1,
            doc.rev()
        );
        let rel_for_delta = doc.rel_path.clone();
        self.refresh_active_code_lenses();
        let _ = self.zed_collab.on_local_edit();
        let author = UiDeltaAuthor::Human("local-user".to_owned());
        let _ = self.zed_delta.record_edit_op(
            author.clone(),
            &rel_for_delta,
            line_idx + 1,
            line_idx + 1,
            0,
            "Edited line",
            kiosk,
        );
        self.sync_delta_record_op(
            &author,
            &rel_for_delta,
            line_idx + 1,
            line_idx + 1,
            0,
            "Edited line",
        );
        Ok(())
    }

    /// Toggles a DAP line breakpoint at `rel_path:line_1based` (creates one if absent).
    pub fn toggle_breakpoint_at_line(
        &mut self,
        rel_path: &str,
        line_1based: usize,
    ) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let existing_id = self
            .zed_dap
            .breakpoints()
            .iter()
            .find(|bp| bp.rel_path == rel_path && bp.line_1based == line_1based)
            .map(|bp| bp.id);
        if let Some(id) = existing_id {
            let enabled = self.zed_dap.toggle_breakpoint(id, false)?;
            self.status_message = if enabled {
                format!("Enabled breakpoint at {rel_path}:{line_1based}.")
            } else {
                format!("Disabled breakpoint at {rel_path}:{line_1based}.")
            };
            Ok(enabled)
        } else {
            let _ = self.zed_dap.add_breakpoint(
                rel_path,
                line_1based,
                DapBreakpointKind::Line,
                false,
            )?;
            self.status_message = format!("Added breakpoint at {rel_path}:{line_1based}.");
            Ok(true)
        }
    }

    /// Opens the top fuzzy-matched file or command for the current Jump Anywhere query.
    pub fn submit_quick_open(&mut self) -> Result<(), SurfaceError> {
        let query = self.workspace.quick_open_query.clone();
        if query.trim_start().starts_with('>') {
            return self.execute_goto_anything_index(0, false);
        }
        if query.contains(':') || query.contains('@') || query.contains('#') {
            self.run_compound_goto(&query)?;
            self.active_input = InputTarget::None;
            return Ok(());
        }
        let Some((entry, _)) = self.workspace.quick_open_results(1).into_iter().next() else {
            self.status_message = "No matching file for quick-open query.".to_owned();
            return Ok(());
        };
        let rel = entry.rel_path;
        self.open_workspace_file(&rel)?;
        self.active_input = InputTarget::None;
        Ok(())
    }

    /// Sends `session_input_buf` followed by newline to the selected PTY session and clears the buffer.
    pub fn submit_session_command(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let cmd = std::mem::take(&mut self.session_input_buf);
        self.send_session_input(format!("{cmd}\n"))
    }

    /// Runs bounded two-pass search across the bound workspace root.
    pub fn run_workspace_search(&mut self) -> Result<usize, SurfaceError> {
        let count = self.workspace.search_workspace()?;
        // Count files that contain a match, not every file the search scanned.
        let files = self
            .workspace
            .workspace_search_matches
            .iter()
            .map(|m| m.rel_path.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let trunc = if self.workspace.workspace_search_truncated {
            " (truncated)"
        } else {
            ""
        };
        let match_word = if count == 1 { "match" } else { "matches" };
        let file_word = if files == 1 { "file" } else { "files" };
        self.status_message = format!("Found {count} {match_word} in {files} {file_word}{trunc}.");
        Ok(count)
    }

    /// Toggles case sensitivity for workspace search and reruns non-empty queries.
    pub fn toggle_workspace_search_case(&mut self) -> bool {
        let next = !self.workspace.workspace_search_case_sensitive;
        self.workspace.workspace_search_case_sensitive = next;
        if !self.workspace.workspace_search_query.is_empty() {
            let res = self.run_workspace_search().map(|_| ());
            self.apply_action_status(res);
        } else {
            self.status_message = if next {
                "Workspace search: case sensitive.".to_owned()
            } else {
                "Workspace search: case insensitive.".to_owned()
            };
        }
        next
    }

    /// Opens a workspace search hit in the `Editor` tab and selects its line.
    pub fn open_workspace_search_hit(&mut self, index: usize) -> Result<(), SurfaceError> {
        let Some(hit) = self.workspace.workspace_search_matches.get(index) else {
            return Err(SurfaceError::Platform(
                "workspace search hit index out of range".to_owned(),
            ));
        };
        let rel_path = hit.rel_path.clone();
        let line_1based = usize::try_from(hit.line).unwrap_or(1);
        self.open_workspace_file(&rel_path)?;
        self.active_stage_overlay = None;
        let target_line = line_1based.saturating_sub(1);
        self.select_editor_line(target_line)?;
        let max_start = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.line_count().saturating_sub(1))
            .unwrap_or(0);
        self.workspace.editor_scroll_line = target_line
            .saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2)
            .min(max_start);
        if self.shell.is_kiosk_tv() {
            self.active_input = InputTarget::None;
        }
        self.status_message = format!("Opened {rel_path}:{line_1based}.");
        Ok(())
    }

    /// Searches the active editor document and jumps to the next match.
    pub fn submit_editor_find(&mut self) -> Result<usize, SurfaceError> {
        let query = self.editor_find_buf.clone();
        let needs_search = match &self.workspace.active_doc {
            Some(doc) => {
                doc.search_query != query || (doc.search_matches.is_empty() && !query.is_empty())
            }
            None => {
                return Err(SurfaceError::Platform(
                    "no active editor document".to_owned(),
                ));
            }
        };
        if needs_search {
            self.search_active_document(&query);
            self.workspace.active_find_index = 0;
        }
        let total = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.search_matches.len())
            .unwrap_or(0);
        if total == 0 {
            self.status_message = format!("No matches for '{query}'.");
            return Ok(0);
        }
        if let Some(line_idx) = self.workspace.jump_to_next_doc_match()
            && let Some(doc) = &self.workspace.active_doc
        {
            self.editor_line_buf = doc
                .visible_lines(line_idx, 1)
                .into_iter()
                .next()
                .map(|(_, text)| text)
                .unwrap_or_default();
            let shown_idx = if self.workspace.active_find_index == 0 {
                total
            } else {
                self.workspace.active_find_index
            };
            self.status_message = format!(
                "Match {shown_idx}/{total} at line {} in {}.",
                line_idx + 1,
                doc.rel_path
            );
        }
        Ok(total)
    }

    /// Jumps to and selects the next match in the active document (`Primary+G` / `F3`).
    pub fn find_next_in_active_doc(&mut self) -> Result<usize, SurfaceError> {
        self.find_step_in_active_doc(true)
    }

    /// Jumps to and selects the previous match in the active document (`Primary+Shift+G` / `Shift+F3`).
    pub fn find_prev_in_active_doc(&mut self) -> Result<usize, SurfaceError> {
        self.find_step_in_active_doc(false)
    }

    fn find_step_in_active_doc(&mut self, forward: bool) -> Result<usize, SurfaceError> {
        if self.workspace.active_doc.is_none() {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        }
        let query = self.editor_find_buf.clone();
        let needs_search = self
            .workspace
            .active_doc
            .as_ref()
            .is_some_and(|d| d.search_matches.is_empty() && !query.is_empty());
        if needs_search {
            self.search_active_document(&query);
            self.workspace.active_find_index = 0;
        }
        let total = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.search_matches.len())
            .unwrap_or(0);
        if total == 0 {
            self.status_message = "No active find matches.".to_owned();
            return Ok(0);
        }
        let jumped = if forward {
            self.workspace.jump_to_next_doc_match()
        } else {
            self.workspace.jump_to_prev_doc_match()
        };
        if let Some(line_idx) = jumped
            && let Some(doc) = &self.workspace.active_doc
        {
            self.editor_line_buf = doc
                .visible_lines(line_idx, 1)
                .into_iter()
                .next()
                .map(|(_, text)| text)
                .unwrap_or_default();
            let shown_idx = if self.workspace.active_find_index == 0 {
                total
            } else {
                self.workspace.active_find_index
            };
            self.status_message = format!(
                "Match {shown_idx}/{total} at line {} in {}.",
                line_idx + 1,
                doc.rel_path
            );
        }
        Ok(total)
    }

    pub(crate) fn active_input_buf_mut(&mut self) -> Option<&mut String> {
        match self.active_input {
            InputTarget::None
            | InputTarget::TerminalLive
            | InputTarget::EditorCanvas
            | InputTarget::OutlinerBlock => None,
            InputTarget::QuickOpen => Some(&mut self.workspace.quick_open_query),
            InputTarget::WorkspaceSearch => Some(&mut self.workspace.workspace_search_query),
            InputTarget::EditorFind => Some(&mut self.editor_find_buf),
            InputTarget::EditorReplace => Some(&mut self.editor_replace_buf),
            InputTarget::EditorLine => Some(&mut self.editor_line_buf),
            InputTarget::SessionCommand => Some(&mut self.session_input_buf),
            InputTarget::ChatComposer => Some(&mut self.oc.chat_composer.input),
            InputTarget::InlineCommand => Some(&mut self.ide_assist.inline_cmd_prompt),
            InputTarget::BrowserUrl => Some(&mut self.browser_tool.url),
            InputTarget::SettingsSearch => Some(&mut self.settings_desk.search),
            InputTarget::SchedulePrompt => Some(&mut self.tasks_tool.schedule_prompt),
            InputTarget::ScheduleCron => Some(&mut self.tasks_tool.schedule_cron),
            InputTarget::OcSessionSearch => Some(&mut self.oc.session_query),
            InputTarget::OcTimelineFind => Some(&mut self.oc.timeline_find),
            InputTarget::OcDiffComment => Some(&mut self.oc.diff_comment_draft),
            InputTarget::OcSessionRename => Some(&mut self.oc.rename_draft),
            InputTarget::OcSessionMove => Some(&mut self.oc.move_draft),
            InputTarget::OcMachineAdd => Some(&mut self.oc.machine_add_draft),
            InputTarget::OcAuthAdd => Some(&mut self.oc.auth_add_draft),
            InputTarget::OcModelAdd => Some(&mut self.oc.model_add_draft),
            InputTarget::OrcaMailboxBody => Some(&mut self.orca_mailbox_draft),
            InputTarget::OrcaTaskTitle => Some(&mut self.orca_task_draft),
            InputTarget::OrcaGateQuestion => Some(&mut self.orca_gate_draft),
            InputTarget::OutlinerDatalog => Some(&mut self.outliner.datalog_query_input),
            InputTarget::OutlinerPageSearch => Some(&mut self.outliner.all_pages_filter),
            InputTarget::ExplorerInline => Some(&mut self.explorer_inline_buf),
            InputTarget::RoamPlaceDraft => Some(&mut self.roam.place_draft),
            InputTarget::RoamThingDraft => Some(&mut self.roam.thing_draft),
            InputTarget::RoamSearchQuery => Some(&mut self.roam.search_query),
            InputTarget::RoamHandoffDraft => Some(&mut self.roam.handoff_draft),
            InputTarget::RoamCanvasDraft => Some(&mut self.roam.canvas_draft),
            InputTarget::RoamPrincipalDraft => Some(&mut self.roam.principal_draft),
            InputTarget::ScmCommitMessage => Some(&mut self.scm.commit_message),
        }
    }

    pub(crate) fn refresh_active_code_lenses(&mut self) {
        let Some(doc) = &self.workspace.active_doc else {
            self.ide_assist.code_lenses.clear();
            return;
        };
        let ext = doc
            .rel_path
            .rsplit('.')
            .next()
            .unwrap_or_default()
            .to_owned();
        let text = doc
            .buffer
            .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
            .unwrap_or_default();
        self.ide_assist.refresh_code_lenses(&text, &ext);
    }

    pub(crate) fn open_inline_command_prompt(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(doc) = &self.workspace.active_doc else {
            self.status_message = "Open a file before using Cmd+I.".to_owned();
            return;
        };
        let offset = doc
            .buffer
            .line_byte_range(doc.cursor_line as u64)
            .map_or(srx_editor::ByteOffset(0), |r| r.start);
        let rev = doc.buffer.rev();
        let mut session = srx_editor::InlineCommandSession::open_at_cursor(offset, rev, "");
        session.capture_span_anchor(&doc.buffer, &doc.rel_path);
        self.ide_assist.inline_command = Some(session);
        self.ide_assist.inline_cmd_prompt.clear();
        self.active_input = InputTarget::InlineCommand;
        self.status_message = "Cmd+I active. Type edit prompt and press Enter.".to_owned();
    }

    pub(crate) fn submit_inline_command(&mut self) {
        let prompt = self.ide_assist.inline_cmd_prompt.trim().to_owned();
        self.active_input = InputTarget::None;
        if self.shell.is_kiosk_tv() {
            self.ide_assist.inline_command = None;
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        if prompt.is_empty() {
            self.ide_assist.inline_command = None;
            self.status_message = "Cmd+I canceled (empty prompt).".to_owned();
            return;
        }
        let Some(doc) = &self.workspace.active_doc else {
            self.ide_assist.inline_command = None;
            self.status_message = "No active document for Cmd+I.".to_owned();
            return;
        };
        let Some(session) = self.ide_assist.inline_command.as_mut() else {
            self.status_message = "No active Cmd+I session.".to_owned();
            return;
        };
        session.prompt = prompt.clone();
        let file_path = doc.rel_path.clone();
        let base_rev = doc.buffer.rev().0;
        let line_start = u32::try_from(doc.cursor_line.saturating_add(1)).unwrap_or(u32::MAX);
        let line_end = line_start;
        let full_text = doc
            .buffer
            .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
            .unwrap_or_default();
        let mut context_window = String::new();
        for ch in full_text.chars() {
            if context_window.len().saturating_add(ch.len_utf8())
                > srx_proto::MAX_INLINE_EDIT_CONTEXT_BYTES
            {
                break;
            }
            context_window.push(ch);
        }
        let matcher = srx_policy::LinearSecretMatcher::default();
        let (redacted_prompt, p_cnt) = srx_policy::SecretMatcher::redact(&matcher, &prompt);
        let (redacted_ctx, c_cnt) = srx_policy::SecretMatcher::redact(&matcher, &context_window);
        let redacted_total = p_cnt.saturating_add(c_cnt);
        let context_blake3_hex = blake3::hash(redacted_ctx.as_bytes()).to_hex().to_string();

        let Some(sd) = self.shell.daemon_state_dir() else {
            session.fail("Inline edits require a running Sharbh daemon.");
            self.status_message =
                "Cmd+I unavailable offline: start the Sharbh daemon to run inline edits."
                    .to_owned();
            return;
        };

        let req = srx_proto::InlineEditStartReq {
            file_path,
            base_rev,
            line_start,
            line_end,
            context_window: redacted_ctx,
            context_blake3_hex,
            prompt: redacted_prompt,
            provenance: srx_proto::InlineEditProvenanceKind::HumanApproved,
        };
        self.status_message = "Cmd+I submitting...".to_owned();
        let _ = self.dispatch_bg_ipc(move || {
            let result = crate::daemon::DesktopDaemonClient::new(sd).start_inline_edit(&req);
            Box::new(move |view| match result {
                Ok(resp) if resp.accepted => {
                    let change_id = resp.change_id;
                    let total_redacted = redacted_total.saturating_add(resp.redacted_count);
                    if let Some(session) = view.ide_assist.inline_command.as_mut() {
                        session.begin_streaming(
                            change_id.clone(),
                            srx_editor::InlineEditSource::HumanInline,
                        );
                    }
                    if total_redacted > 0 {
                        view.status_message = format!(
                            "Cmd+I streaming ({change_id}, {total_redacted} secret(s) redacted)."
                        );
                    } else {
                        view.status_message = format!(
                            "Cmd+I streaming ({change_id}, audit {}).",
                            resp.audit_event_id
                        );
                    }
                }
                Ok(resp) => {
                    let reason = resp
                        .deny_reason
                        .unwrap_or_else(|| "Inline edit requires approval.".to_owned());
                    if let Some(session) = view.ide_assist.inline_command.as_mut() {
                        session.mark_awaiting_approval(reason.clone());
                    }
                    view.status_message = format!("Cmd+I awaiting approval: {reason}");
                }
                Err(err) => {
                    let msg = err.to_string();
                    if let Some(session) = view.ide_assist.inline_command.as_mut() {
                        session.fail(msg.clone());
                    }
                    view.status_message = format!("Cmd+I failed: {msg}");
                }
            })
        });
    }

    /// Stages a deterministic LSP quick-fix proposal using BLAKE3 span re-anchoring.
    pub fn stage_deterministic_inline_quickfix(
        &mut self,
        prompt: impl Into<String>,
        replacement: String,
    ) -> Result<usize, String> {
        if self.shell.is_kiosk_tv() {
            return Err("TV kiosk is read-only.".to_owned());
        }
        let Some(doc) = &self.workspace.active_doc else {
            return Err("No active document.".to_owned());
        };
        let prompt_str = prompt.into();
        let session = self.ide_assist.inline_command.get_or_insert_with(|| {
            let offset = doc
                .buffer
                .line_byte_range(doc.cursor_line as u64)
                .map_or(srx_editor::ByteOffset(0), |r| r.start);
            let mut s = srx_editor::InlineCommandSession::open_at_cursor(
                offset,
                doc.buffer.rev(),
                prompt_str.clone(),
            );
            s.capture_span_anchor(&doc.buffer, &doc.rel_path);
            s
        });
        session.prompt = prompt_str;
        session.source = srx_editor::InlineEditSource::DeterministicLsp;
        let hunks = session
            .stage_proposal_reanchored(&doc.buffer, replacement)
            .map_err(|e| e.to_string())?;
        let count = hunks.len();
        self.status_message = format!("Quick-fix preview ready ({count} hunk(s)).");
        Ok(count)
    }

    pub(crate) fn ide_accept_tab_full(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.ide_assist.ide_completion.dismiss();
            return;
        };
        let completion = &mut self.ide_assist.ide_completion;
        match doc.record_change("editor.accept_tab", |doc| {
            completion.accept_full(&mut doc.buffer)
        }) {
            Ok(srx_editor::TabAcceptOutcome::Edited { applied, .. }) => {
                let applied_len = applied.len();
                self.refresh_active_code_lenses();
                self.status_message = format!("Tab accepted ({applied_len} B).");
            }
            Ok(srx_editor::TabAcceptOutcome::Jumped(target)) => {
                doc.cursor_line = target.line.min(doc.line_count().saturating_sub(1));
                self.status_message = format!("Tab jumped to line {}.", doc.cursor_line + 1);
            }
            Ok(srx_editor::TabAcceptOutcome::AlreadyImported { symbol }) => {
                self.status_message = format!("`{symbol}` is already imported.");
            }
            Err(err) => {
                self.status_message = format!("Tab accept failed: {err}");
            }
        }
    }

    pub(crate) fn ide_accept_tab_word(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.ide_assist.ide_completion.dismiss();
            return;
        };
        let completion = &mut self.ide_assist.ide_completion;
        match doc.record_change("editor.accept_tab_word", |doc| {
            completion.accept_word(&mut doc.buffer)
        }) {
            Ok(word) => {
                self.refresh_active_code_lenses();
                self.status_message = format!("Accepted word: {word}");
            }
            Err(err) => {
                self.status_message = format!("Word accept failed: {err}");
            }
        }
    }

    pub(crate) fn ide_accept_inline_command(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.ide_assist.inline_command = None;
            return;
        };
        let Some(mut session) = self.ide_assist.inline_command.take() else {
            return;
        };
        match doc.record_change("editor.inline_command", |doc| {
            session.accept(&mut doc.buffer)
        }) {
            Ok(rev) => {
                self.ide_assist.last_inline_checkpoint = session.undo_checkpoint.take();
                self.refresh_active_code_lenses();
                self.status_message = format!("Cmd+I applied (rev {}).", rev.0);
            }
            Err(err) => {
                self.ide_assist.inline_command = Some(session);
                self.status_message = format!("Cmd+I accept failed: {err}");
            }
        }
    }

    pub(crate) fn ide_undo_inline_command(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(cp) = self.ide_assist.last_inline_checkpoint.take() else {
            return;
        };
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.ide_assist.last_inline_checkpoint = Some(cp);
            return;
        };
        match doc.record_change("editor.inline_command_undo", |doc| {
            doc.buffer.restore_checkpoint(&cp)
        }) {
            Ok(rev) => {
                self.refresh_active_code_lenses();
                self.status_message = format!("Cmd+I undone (rev {}).", rev.0);
            }
            Err(err) => {
                self.ide_assist.last_inline_checkpoint = Some(cp);
                self.status_message = format!("Cmd+I undo failed: {err}");
            }
        }
    }

    pub(crate) fn ide_apply_inline_diff(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        let Some(overlay) = self.ide_assist.inline_diff.take() else {
            return;
        };
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            self.ide_assist.inline_diff = Some(overlay);
            return;
        };
        let replacement = overlay.materialize_text();
        let rev = doc.buffer.rev();
        let edit = srx_editor::TextEdit {
            range: srx_editor::ByteOffset(0)..doc.buffer.len_bytes(),
            replacement,
        };
        match doc.record_change("editor.inline_diff", |doc| {
            doc.buffer.apply_batch(rev, &[edit])
        }) {
            Ok(new_rev) => {
                self.refresh_active_code_lenses();
                self.status_message = format!("Applied inline diff hunks (rev {}).", new_rev.0);
            }
            Err(err) => {
                self.ide_assist.inline_diff = Some(overlay);
                self.status_message = format!("Apply inline diff failed: {err}");
            }
        }
    }

    pub(crate) fn ide_reject_inline_command(&mut self) {
        if let Some(mut session) = self.ide_assist.inline_command.take() {
            if let Some(change_id) = session.change_id.clone()
                && let Some(sd) = self.shell.daemon_state_dir()
            {
                let _ = self.dispatch_bg_ipc(move || {
                    let _ = crate::daemon::DesktopDaemonClient::new(sd).cancel_inline_edit(
                        &srx_proto::InlineEditCancelReq {
                            change_id,
                            reason: Some("user rejected".to_owned()),
                        },
                    );
                    Box::new(|_| {})
                });
            }
            session.reject();
        }
        self.ide_assist.inline_cmd_prompt.clear();
        self.active_input = InputTarget::None;
        self.status_message = "Cmd+I edit rejected.".to_owned();
    }

    /// Builds a confined external editor launch vector (`--` before path) via `srx_sys::desktop::ExternalLauncher`.
    pub fn build_external_editor_command(
        &self,
        editor_bin: &str,
        rel_path: &str,
    ) -> Result<(String, Vec<String>), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root = self
            .workspace
            .root
            .as_deref()
            .ok_or_else(|| SurfaceError::Platform("no workspace root bound".to_owned()))?;
        srx_sys::desktop::ExternalLauncher::editor_command(editor_bin, root, rel_path)
            .map_err(|e| SurfaceError::Platform(e.to_string()))
    }

    /// Builds a confined `"Open in..."` launch vector checked against a user-global allowlist (`INV-SURF-02`).
    pub fn build_external_open_command(
        &self,
        launcher_bin: &str,
        user_global_allowlist: &[String],
        rel_path: &str,
    ) -> Result<(String, Vec<String>), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root = self
            .workspace
            .root
            .as_deref()
            .ok_or_else(|| SurfaceError::Platform("no workspace root bound".to_owned()))?;
        srx_sys::desktop::ExternalLauncher::launcher_command(
            launcher_bin,
            user_global_allowlist,
            root,
            rel_path,
        )
        .map_err(|e| SurfaceError::Platform(e.to_string()))
    }

    /// Builds a confined system-browser launch vector enforcing `AirgapLocal` zero-DNS loopback rules.
    pub fn build_system_browser_command(
        &self,
        url: &str,
    ) -> Result<(String, Vec<String>), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let airgap = matches!(
            self.shell.live_state().egress_tier,
            None | Some(srx_proto::EgressTier::AirgapLocal)
        );
        srx_sys::desktop::ExternalLauncher::system_browser_command(url, airgap)
            .map_err(|e| SurfaceError::Platform(e.to_string()))
    }

    /// Builds a confined OS reveal command (`open -R`, `xdg-open`, `explorer /select,`).
    pub fn build_reveal_external_command(
        &self,
        rel_path: &str,
    ) -> Result<(String, Vec<String>), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root = self
            .workspace
            .root
            .as_deref()
            .ok_or_else(|| SurfaceError::Platform("no workspace root bound".to_owned()))?;
        srx_sys::desktop::ExternalLauncher::reveal_command(root, rel_path)
            .map_err(|e| SurfaceError::Platform(e.to_string()))
    }

    /// Hydrates Frame-0 session headers from `session-headers.v1.json` when `oc.sessions` is empty.
    pub fn hydrate_session_headers_from_path(&mut self, path: &Path) -> usize {
        if !self.oc.sessions.is_empty() {
            return 0;
        }
        let Ok(doc) = load_or_default_session_headers_file(path) else {
            return 0;
        };
        if doc.headers.is_empty() {
            return 0;
        }
        let records: Vec<srx_proto::ChatSessionRecord> = doc
            .headers
            .into_iter()
            .map(|entry| srx_proto::ChatSessionRecord {
                session_id: entry.session_id,
                parent_session_id: None,
                repo_id: entry.repo_id.unwrap_or_default(),
                title: entry.title,
                agent_mode: entry.agent_mode,
                autonomy_mode: "Supervised".to_owned(),
                sandbox_tier: "OsSandbox".to_owned(),
                egress_tier: "AirgapLocal".to_owned(),
                tainted: false,
                archived: entry.archived,
                created_ns: entry.updated_ns,
                updated_ns: entry.updated_ns,
                worktree_id: entry.worktree_id,
                terminal_session_id: None,
                browser_profile_id: None,
            })
            .collect();
        let count = records.len();
        self.oc.sessions = records;
        count
    }

    /// Persists scrubbed Frame-0 session headers to `path` (`0o600`, `<= 64 KiB`).
    pub fn persist_session_headers_to_path(&self, path: &Path) -> Result<(), SurfaceError> {
        let headers = self
            .oc
            .sessions
            .iter()
            .take(MAX_SESSION_HEADERS_COUNT)
            .map(|s| SessionHeaderEntryV1 {
                session_id: s.session_id.clone(),
                title: s.title.clone(),
                repo_id: (!s.repo_id.is_empty()).then(|| s.repo_id.clone()),
                agent_mode: s.agent_mode.clone(),
                archived: s.archived,
                updated_ns: s.updated_ns,
                worktree_id: s.worktree_id.clone(),
            })
            .collect();
        let doc = SessionHeadersV1 {
            schema_ver: SESSION_HEADERS_SCHEMA_VER,
            headers,
        };
        save_session_headers_file(path, &doc)
    }

    pub(crate) fn persist_session_headers_best_effort(&self) {
        if self.oc.sessions.is_empty() {
            return;
        }
        if let Some(dir) = self.shell.daemon_state_dir() {
            let _ = self.persist_session_headers_to_path(&dir.join(SESSION_HEADERS_FILENAME));
        }
    }

    /// Opens a confined workspace file and switches to `Editor` or `Preview`.
    pub fn open_workspace_file(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        let prev_path = self
            .workspace
            .active_preview
            .as_ref()
            .map(|p| p.rel_path.clone())
            .or_else(|| {
                self.workspace
                    .active_doc
                    .as_ref()
                    .map(|d| d.rel_path.clone())
            });
        let kind = self.workspace.open_file(rel_path)?;
        if prev_path.as_deref() != Some(rel_path) {
            self.media_pdf_page = 0;
        }
        if !self.open_tabs.iter().any(|p| p == rel_path) {
            if self.open_tabs.len() >= 12 {
                self.open_tabs.remove(0);
            }
            self.open_tabs.push(rel_path.to_owned());
        }
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.trim_trailing_whitespace_on_save = self.trim_trailing_whitespace_on_save;
            doc.ensure_newline_at_eof_on_save = self.ensure_newline_at_eof_on_save;
        }
        if let Some(doc) = &self.workspace.active_doc {
            self.editor_line_buf = doc
                .visible_lines(doc.cursor_line, 1)
                .into_iter()
                .next()
                .map(|(_, text)| text)
                .unwrap_or_default();
            if !self.shell.is_kiosk_tv() {
                let title = rel_path.rsplit('/').next().unwrap_or(rel_path).to_owned();
                let content = doc
                    .buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
                    .unwrap_or_default();
                let target_group = self.shell.ide().grid.active_group_id();
                let _ = self
                    .shell
                    .dispatch_ide_action(crate::ide::IdeAction::OpenFile {
                        group_id: target_group,
                        path: rel_path.to_owned(),
                        title,
                        content,
                        preview: false,
                    });
            }
        }
        let within_editor_limit = self
            .workspace
            .active_preview
            .as_ref()
            .is_some_and(|p| p.size_bytes <= crate::workspace::MAX_EDITOR_FILE_BYTES);
        let tabular_editable = kind == FilePreviewKind::Tabular
            && within_editor_limit
            && self
                .workspace
                .active_doc
                .as_ref()
                .map(|d| d.rel_path.as_str())
                == Some(rel_path);
        match kind {
            FilePreviewKind::Image | FilePreviewKind::Pdf | FilePreviewKind::Binary => {
                self.active_stage_overlay = None;
                self.active_drawer_tool = srx_kit::ToolId::Media;
                self.preview_mode = crate::subsystems::PreviewSurfaceMode::Media;
                self.inspector_open = true;
            }
            FilePreviewKind::Code | FilePreviewKind::Markdown => {
                self.active_stage_overlay = None;
            }
            FilePreviewKind::Tabular => {
                self.active_stage_overlay = None;
                if !tabular_editable {
                    self.active_drawer_tool = srx_kit::ToolId::Media;
                    self.preview_mode = crate::subsystems::PreviewSurfaceMode::Media;
                    self.inspector_open = true;
                }
            }
        }
        let lower_rel = rel_path.to_ascii_lowercase();
        let needs_external_handoff = kind == FilePreviewKind::Pdf
            || lower_rel.ends_with(".svg")
            || lower_rel.ends_with(".svgz")
            || lower_rel.ends_with(".mp3")
            || lower_rel.ends_with(".wav")
            || lower_rel.ends_with(".mp4")
            || lower_rel.ends_with(".webm");
        self.status_message = if needs_external_handoff {
            format!(
                "Opened {rel_path} ({}; external handoff via Open in...).",
                kind.label()
            )
        } else if kind == FilePreviewKind::Tabular && !tabular_editable && within_editor_limit {
            format!("Opened {rel_path} (tabular, read-only: the editor cannot open this file).")
        } else if kind == FilePreviewKind::Tabular && !tabular_editable {
            format!(
                "Opened {rel_path} (tabular, read-only: exceeds the {} KiB editor limit).",
                crate::workspace::MAX_EDITOR_FILE_BYTES / 1024
            )
        } else {
            format!("Opened {rel_path} ({}).", kind.label())
        };
        self.mark_region_dirty(PartRegion::MainStage);
        self.mark_region_dirty(PartRegion::TopBar);
        self.refresh_active_code_lenses();
        if matches!(kind, FilePreviewKind::Code | FilePreviewKind::Markdown) || tabular_editable {
            self.lsp_sync_active_doc();
        }
        if !self.nav_jumping {
            self.record_nav_position();
        }
        Ok(())
    }

    /// Opens the currently loaded editor document inside the safe `Preview` tab.
    pub fn open_active_in_preview(&mut self) -> Result<(), SurfaceError> {
        let Some(rel_path) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        self.workspace.open_preview(&rel_path)?;
        self.active_stage_overlay = None;
        self.active_drawer_tool = srx_kit::ToolId::Media;
        self.preview_mode = crate::subsystems::PreviewSurfaceMode::Media;
        self.inspector_open = true;
        self.status_message = format!("Previewing {rel_path}.");
        Ok(())
    }

    /// Appends a line to the active editor document (blocked in TV kiosk mode).
    pub fn append_editor_note(&mut self, line: &str) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        doc.append_line(line, kiosk)?;
        self.status_message = format!("Edited {} (rev {}).", doc.rel_path, doc.rev());
        self.refresh_active_code_lenses();
        Ok(())
    }

    /// Saves the active editor document atomically (blocked on kiosk, protected paths, and secrets).
    pub fn save_active_document(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let Some(root) = self.workspace.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let written = doc.save_confined(&root, kiosk)?;
        self.status_message = format!("Saved {} ({written} B).", doc.rel_path);
        Ok(written)
    }

    /// Discards unsaved changes in the active editor document (blocked in TV kiosk mode).
    pub fn revert_active_document(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        doc.revert(kiosk)?;
        self.workspace.editor_scroll_line = 0;
        self.status_message = format!("Reverted {}.", doc.rel_path);
        self.refresh_active_code_lenses();
        Ok(())
    }

    /// Searches the active editor document and returns the match count.
    pub fn search_active_document(&mut self, query: &str) -> usize {
        let case_sensitive = self.editor_find_case_sensitive;
        let whole_word = self.editor_find_whole_word;
        let regex = self.editor_find_regex;
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return 0;
        };
        match doc.search_with_options(query, case_sensitive, whole_word, regex) {
            Ok(hits) => {
                self.status_message =
                    format!("Search '{query}': {hits} match(es) in {}.", doc.rel_path);
                hits
            }
            Err(err) => {
                self.status_message = format!("Search error: {err}");
                0
            }
        }
    }

    pub(crate) fn push_clipboard_history(&mut self, payload: srx_editor::CopyCutPayload) {
        if payload.text.is_empty() {
            return;
        }
        let matcher = srx_policy::LinearSecretMatcher::default();
        if let srx_policy::ScrubStatus::SecretFound { .. } =
            srx_policy::SecretMatcher::scan(&matcher, payload.text.as_bytes())
        {
            return;
        }
        if self.editor_clipboard_history.last() == Some(&payload) {
            return;
        }
        self.editor_clipboard_history.push(payload);
        const MAX_CLIPBOARD_HISTORY: usize = 16;
        if self.editor_clipboard_history.len() > MAX_CLIPBOARD_HISTORY {
            let drain = self.editor_clipboard_history.len() - MAX_CLIPBOARD_HISTORY;
            self.editor_clipboard_history.drain(0..drain);
        }
    }

    /// Copies all active selections (or full lines when carets are empty) to internal clipboard.
    pub fn copy_editor_selection(&mut self) -> Option<String> {
        let payload = self.workspace.active_doc.as_mut()?.copy_at_cursors();
        if payload.text.is_empty() {
            return None;
        }
        let text = payload.text.clone();
        self.editor_clipboard = Some(payload.clone());
        self.push_clipboard_history(payload);
        self.status_message = "Copied selection/line(s).".to_owned();
        Some(text)
    }

    /// Cuts all active selections (or full lines when carets are empty) to internal clipboard.
    pub fn cut_editor_selection(&mut self) -> Result<Option<String>, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(None);
        };
        let payload = doc.cut_at_cursors(kiosk)?;
        let _ = self.zed_collab.on_local_edit();
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        if payload.text.is_empty() {
            return Ok(None);
        }
        let text = payload.text.clone();
        self.editor_clipboard = Some(payload.clone());
        self.push_clipboard_history(payload);
        self.status_message = "Cut selection/line(s).".to_owned();
        Ok(Some(text))
    }

    /// Pastes `external_text` (or the internal clipboard payload) across all active cursors.
    pub fn paste_editor_clipboard(
        &mut self,
        external_text: Option<&str>,
    ) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let payload = match external_text {
            Some(raw) => {
                if self
                    .editor_clipboard
                    .as_ref()
                    .is_some_and(|p| p.text == raw)
                {
                    self.editor_clipboard
                        .clone()
                        .unwrap_or(srx_editor::CopyCutPayload {
                            text: raw.to_owned(),
                            whole_line: false,
                        })
                } else {
                    srx_editor::CopyCutPayload {
                        text: raw.to_owned(),
                        whole_line: false,
                    }
                }
            }
            None => match self.editor_clipboard.clone() {
                Some(p) => p,
                None => return Ok(()),
            },
        };
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(());
        };
        doc.paste_payload_at_cursors(&payload, kiosk)?;
        let _ = self.zed_collab.on_local_edit();
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = "Pasted clipboard.".to_owned();
        Ok(())
    }

    /// Pastes the most recent non-secret clipboard history entry (`Primary+K Primary+V`).
    pub fn paste_from_clipboard_history(&mut self) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(payload) = self.editor_clipboard_history.last().cloned() else {
            self.status_message = "Clipboard history is empty.".to_owned();
            return Ok(());
        };
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(());
        };
        doc.paste_payload_at_cursors(&payload, kiosk)?;
        let _ = self.zed_collab.on_local_edit();
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!(
            "Pasted from history ({} item(s)).",
            self.editor_clipboard_history.len()
        );
        Ok(())
    }

    /// Focuses the in-file Replace bar (`Primary+H`).
    pub fn open_editor_replace(&mut self) {
        if self.shell.is_kiosk_tv() {
            self.status_message = "Action failed: TV kiosk is read-only.".to_owned();
            return;
        }
        self.active_stage_overlay = None;
        self.active_input = InputTarget::EditorReplace;
        self.status_message =
            "Find & Replace active. Tab switches Find/Replace, Enter replaces next.".to_owned();
    }

    /// Replaces the current or next match in the active document.
    pub fn replace_next_in_active_doc(&mut self) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let query = self.editor_find_buf.clone();
        let repl = self.editor_replace_buf.clone();
        let cs = self.editor_find_case_sensitive;
        let ww = self.editor_find_whole_word;
        let re = self.editor_find_regex;
        let pc = self.editor_replace_preserve_case;
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let replaced = doc.replace_current_match(&query, &repl, cs, ww, re, pc, kiosk)?;
        let remaining = doc.search_matches.len();
        if replaced {
            let _ = self.zed_collab.on_local_edit();
            self.workspace.sync_active_doc_into_map();
            self.refresh_active_code_lenses();
            self.status_message = format!("Replaced match ({remaining} remaining).");
        } else {
            self.status_message = "No matching text to replace.".to_owned();
        }
        Ok(replaced)
    }

    /// Replaces all matches in the active document in one atomic Undo batch.
    pub fn replace_all_in_active_doc(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let query = self.editor_find_buf.clone();
        let repl = self.editor_replace_buf.clone();
        let cs = self.editor_find_case_sensitive;
        let ww = self.editor_find_whole_word;
        let re = self.editor_find_regex;
        let pc = self.editor_replace_preserve_case;
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let count = doc.replace_all_matches(&query, &repl, cs, ww, re, pc, kiosk)?;
        if count > 0 {
            let _ = self.zed_collab.on_local_edit();
            self.workspace.sync_active_doc_into_map();
            self.refresh_active_code_lenses();
        }
        self.status_message = format!("Replaced {count} match(es).");
        Ok(count)
    }

    /// Replaces all project search matches across workspace files via [`srx_editor::MultiBuffer`].
    pub fn replace_all_in_project_workspace(
        &mut self,
    ) -> Result<srx_editor::ReplaceReport, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if self.workspace.workspace_search_query.is_empty() {
            return Err(SurfaceError::Platform(
                "project search query is empty".to_owned(),
            ));
        }
        if self.workspace.workspace_search_matches.is_empty() {
            let _ = self.workspace.search_workspace()?;
        }
        self.workspace.project_replace_case_sensitive =
            self.workspace.workspace_search_case_sensitive;
        // The replacement text and the preserve-case toggle come from the same Replace bar.
        self.workspace.project_replace_preserve_case = self.editor_replace_preserve_case;
        self.workspace.multibuffer = None;
        let repl = self.editor_replace_buf.clone();
        let report = self.workspace.replace_all_in_project(&repl, kiosk)?;
        if report.replacements > 0 {
            let _ = self.zed_collab.on_local_edit();
            self.refresh_active_code_lenses();
            self.lsp_sync_active_doc();
            self.mark_region_dirty(PartRegion::MainStage);
        }
        self.status_message = format!(
            "Replaced {} match(es) across {} file(s) in project.",
            report.replacements, report.buffers_modified
        );
        Ok(report)
    }

    /// Opens Goto Anything pre-seeded with `@` for Goto Symbol (`Primary+R`).
    pub fn open_goto_symbol(&mut self) {
        self.active_stage_overlay = None;
        self.workspace.quick_open_query = "@".to_owned();
        self.quick_open_selected = 0;
        self.active_input = InputTarget::QuickOpen;
        self.status_message = "Goto Symbol active. Type symbol name and press Enter.".to_owned();
    }

    /// Opens Goto Anything pre-seeded with `:` for Goto Line (`Ctrl+G`).
    pub fn open_goto_line(&mut self) {
        self.active_stage_overlay = None;
        self.workspace.quick_open_query = ":".to_owned();
        self.quick_open_selected = 0;
        self.active_input = InputTarget::QuickOpen;
        self.status_message = "Goto Line active. Type line[:col] and press Enter.".to_owned();
    }

    /// Builds ranked items for the floating Sublime Goto Anything overlay.
    #[must_use]
    pub fn goto_anything_items(&self, limit: usize) -> Vec<GotoAnythingItem> {
        if limit == 0 {
            return Vec::new();
        }
        let raw = self.workspace.quick_open_query.trim();
        if raw.starts_with('>') {
            return self
                .filter_palette_entries_for_query(raw)
                .into_iter()
                .take(limit)
                .map(|(label, hint, icon)| GotoAnythingItem {
                    label: label.clone(),
                    hint: hint.clone(),
                    icon,
                    action: GotoAnythingAction::Command { label, hint },
                })
                .collect();
        }
        if let Some(rest) = raw.strip_prefix(':') {
            let mut parts = rest.split(':');
            let line_1based = parts
                .next()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(1)
                .max(1);
            let col_1based = parts
                .next()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(1)
                .max(1);
            let Some(doc) = self.workspace.active_doc.as_ref() else {
                return Vec::new();
            };
            let clamped = line_1based
                .saturating_sub(1)
                .min(doc.line_count().saturating_sub(1));
            let preview = doc
                .visible_lines(clamped, 1)
                .into_iter()
                .next()
                .map(|(_, t)| t.trim().chars().take(64).collect::<String>())
                .unwrap_or_default();
            return vec![GotoAnythingItem {
                label: if preview.is_empty() {
                    format!("Line {}", clamped + 1)
                } else {
                    format!("Line {}: {preview}", clamped + 1)
                },
                hint: format!("L{}:C{col_1based}", clamped + 1),
                icon: "hash",
                action: GotoAnythingAction::JumpLine {
                    line_idx: clamped,
                    col: col_1based.saturating_sub(1),
                },
            }];
        }
        if let Some(sym_query) = raw.strip_prefix('@') {
            let Some(doc) = self.workspace.active_doc.as_ref() else {
                return Vec::new();
            };
            let needle = sym_query.trim();
            let decl_prefixes = [
                "pub fn ",
                "pub(crate) fn ",
                "async fn ",
                "fn ",
                "pub struct ",
                "struct ",
                "pub enum ",
                "enum ",
                "pub trait ",
                "trait ",
                "impl ",
                "pub mod ",
                "mod ",
                "pub const ",
                "const ",
                "pub type ",
                "type ",
                "class ",
                "def ",
                "function ",
                "export function ",
            ];
            let max_scan = doc.line_count().min(4_000);
            let mut scored: Vec<(i32, usize, String)> = Vec::new();
            for (ln_1, text) in doc.visible_lines(0, max_scan) {
                let trimmed = text.trim();
                let is_decl = decl_prefixes.iter().any(|p| trimmed.starts_with(p));
                if !is_decl {
                    continue;
                }
                let snippet: String = trimmed.chars().take(72).collect();
                if needle.is_empty() {
                    scored.push((0, ln_1.saturating_sub(1), snippet));
                } else if let Some(m) = srx_editor::score_fuzzy(needle, &snippet) {
                    scored.push((m.score, ln_1.saturating_sub(1), snippet));
                }
            }
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            scored.truncate(limit);
            return scored
                .into_iter()
                .map(|(_, line_idx, label)| GotoAnythingItem {
                    label,
                    hint: format!("L{}", line_idx + 1),
                    icon: "code",
                    action: GotoAnythingAction::JumpLine { line_idx, col: 0 },
                })
                .collect();
        }
        if let Some(word) = raw.strip_prefix('#')
            && !word.starts_with('#')
        {
            let Some(doc) = self.workspace.active_doc.as_ref() else {
                return Vec::new();
            };
            let needle = word.trim().to_ascii_lowercase();
            if needle.is_empty() {
                return Vec::new();
            }
            let max_scan = doc.line_count().min(4_000);
            let mut hits = Vec::new();
            for (ln_1, text) in doc.visible_lines(0, max_scan) {
                if text.to_ascii_lowercase().contains(&needle) {
                    let snippet: String = text.trim().chars().take(72).collect();
                    hits.push(GotoAnythingItem {
                        label: snippet,
                        hint: format!("L{ln_1}"),
                        icon: "search",
                        action: GotoAnythingAction::JumpLine {
                            line_idx: ln_1.saturating_sub(1),
                            col: 0,
                        },
                    });
                    if hits.len() >= limit {
                        break;
                    }
                }
            }
            return hits;
        }
        if raw.contains(':') || raw.contains('@') || raw.contains('#') {
            return vec![GotoAnythingItem {
                label: format!("Jump: {raw}"),
                hint: "Compound".to_owned(),
                icon: "arrow-right",
                action: GotoAnythingAction::Compound(raw.to_owned()),
            }];
        }
        self.workspace
            .quick_open_results(limit)
            .into_iter()
            .map(|(entry, _)| GotoAnythingItem {
                label: entry.rel_path.clone(),
                hint: entry.preview_kind.label().to_owned(),
                icon: "file",
                action: GotoAnythingAction::OpenFile(entry.rel_path),
            })
            .collect()
    }

    /// Executes the item at `index` from [`Self::goto_anything_items`].
    pub fn execute_goto_anything_index(
        &mut self,
        index: usize,
        focus_canvas: bool,
    ) -> Result<(), SurfaceError> {
        let items = self.goto_anything_items(32);
        let Some(item) = items.get(index).cloned() else {
            return self.submit_quick_open();
        };
        match item.action {
            GotoAnythingAction::OpenFile(rel) => {
                self.open_workspace_file(&rel)?;
            }
            GotoAnythingAction::JumpLine { line_idx, col } => {
                self.click_editor_canvas(line_idx, col, 1, false, false)?;
            }
            GotoAnythingAction::Compound(raw) => {
                self.run_compound_goto(&raw)?;
            }
            GotoAnythingAction::Command { label, hint } => {
                self.quick_open_selected = 0;
                self.active_input = InputTarget::None;
                self.execute_palette_entry(label, hint);
                return Ok(());
            }
        }
        self.quick_open_selected = 0;
        self.active_input = if focus_canvas && !self.shell.is_kiosk_tv() {
            InputTarget::EditorCanvas
        } else {
            InputTarget::None
        };
        Ok(())
    }

    /// Toggles soft word wrap in the desktop code pane (`Alt+Z`).
    pub fn toggle_word_wrap(&mut self) -> Result<bool, SurfaceError> {
        self.word_wrap = !self.word_wrap;
        self.status_message = format!(
            "Word wrap {}.",
            if self.word_wrap {
                "enabled"
            } else {
                "disabled"
            }
        );
        self.mark_region_dirty(PartRegion::MainStage);
        Ok(self.word_wrap)
    }

    /// Converts leading indentation in the active document to spaces or hard tabs.
    pub fn convert_active_indentation(&mut self, to_spaces: bool) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let count = doc.convert_indentation(to_spaces, kiosk)?;
        let label = doc.indentation_label();
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Indentation set to {label} ({count} line(s) updated).");
        Ok(count)
    }

    /// Detects indentation style from the active document buffer content.
    pub fn detect_active_indentation(
        &mut self,
    ) -> Result<srx_editor::IndentationStyle, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let style = doc.detect_and_apply_indentation();
        let label = style.label();
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Detected indentation: {label}.");
        Ok(style)
    }

    /// Sets the active document tab width (`1..=16`).
    pub fn set_active_tab_size(&mut self, tab_size: u8) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        doc.set_indentation(doc.indentation.use_spaces, tab_size);
        let label = doc.indentation_label();
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Indentation set to {label}.");
        Ok(())
    }

    /// Sets the active document line-ending mode (`LF` or `CRLF`).
    pub fn set_active_line_ending(
        &mut self,
        line_ending: srx_editor::LineEnding,
    ) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let changed = doc.set_line_ending(line_ending, kiosk)?;
        let label = doc.encoding_label();
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Line ending set to {label}.");
        Ok(changed)
    }

    /// Toggles the active document line-ending mode between `LF` and `CRLF`.
    pub fn toggle_active_line_ending(&mut self) -> Result<srx_editor::LineEnding, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let next = match doc.buffer.encoding().line_ending {
            srx_editor::LineEnding::Lf => srx_editor::LineEnding::Crlf,
            srx_editor::LineEnding::Crlf => srx_editor::LineEnding::Lf,
        };
        let _ = doc.set_line_ending(next, kiosk)?;
        let label = doc.encoding_label();
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Line ending set to {label}.");
        Ok(next)
    }

    /// Trims trailing whitespace across the active document with atomic Undo.
    pub fn trim_active_trailing_whitespace(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let count = doc.trim_trailing_whitespace(kiosk)?;
        if count > 0 {
            let _ = self.zed_collab.on_local_edit();
            self.workspace.sync_active_doc_into_map();
            self.refresh_active_code_lenses();
        }
        self.status_message = format!("Trimmed trailing whitespace on {count} line(s).");
        Ok(count)
    }

    /// Appends a matching final newline to the active document when missing.
    pub fn ensure_active_final_newline(&mut self) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let added = doc.ensure_final_newline(kiosk)?;
        if added {
            let _ = self.zed_collab.on_local_edit();
            self.workspace.sync_active_doc_into_map();
        }
        self.status_message = if added {
            "Added final newline.".to_owned()
        } else {
            "Final newline already present.".to_owned()
        };
        Ok(added)
    }

    /// Collapses the innermost fold range covering the active cursor line.
    pub fn fold_current(&mut self) -> Result<Option<bool>, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let state = doc.fold_current();
        self.workspace.sync_active_doc_into_map();
        self.status_message = match state {
            Some(true) => "Folded current block.".to_owned(),
            Some(false) => "Current block already folded.".to_owned(),
            None => "No foldable block at cursor.".to_owned(),
        };
        Ok(state)
    }

    /// Expands the innermost collapsed fold range covering the active cursor line.
    pub fn unfold_current(&mut self) -> Result<Option<bool>, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let state = doc.unfold_current();
        self.workspace.sync_active_doc_into_map();
        self.status_message = match state {
            Some(true) => "Unfolded current block.".to_owned(),
            Some(false) => "No collapsed block at cursor.".to_owned(),
            None => "No foldable block at cursor.".to_owned(),
        };
        Ok(state)
    }

    /// Collapses fold ranges at nesting depth `>= level` (1-based) and expands shallower ones.
    pub fn fold_level(&mut self, level: usize) -> Result<usize, SurfaceError> {
        let clamped = level.clamp(1, 9);
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let count = doc.fold_level(clamped);
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Folded level {clamped} ({count} range(s) collapsed).");
        Ok(count)
    }

    /// Passively imports safe settings and folder report from a `.sublime-project` JSONC string.
    ///
    /// Ignores `build_systems` and applies allowlisted `[settings]` live to desktop defaults and
    /// the active document.
    pub fn import_sublime_project_text(
        &mut self,
        raw_jsonc: &str,
        allow_external_roots: bool,
    ) -> Result<(Vec<String>, srx_kit::ImportReport), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let root_str = self
            .workspace
            .root
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (folders, settings, report) =
            srx_kit::import_sublime_project_jsonc(raw_jsonc, &root_str, allow_external_roots)
                .map_err(|e| {
                    SurfaceError::Platform(format!("sublime project import failed: {e}"))
                })?;
        let prefs = srx_kit::extract_sublime_editor_settings(&settings);
        if let Some(sz) = prefs.tab_size {
            self.default_tab_size = sz;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.set_indentation(doc.indentation.use_spaces, sz);
            }
        }
        if let Some(use_spaces) = prefs.translate_tabs_to_spaces {
            self.default_use_spaces = use_spaces;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.set_indentation(use_spaces, doc.indentation.tab_size);
            }
        }
        if let Some(wrap) = prefs.word_wrap {
            self.word_wrap = wrap;
        }
        if !prefs.rulers.is_empty() {
            self.rulers = prefs.rulers.clone();
        }
        if let Some(trim) = prefs.trim_trailing_whitespace_on_save {
            self.trim_trailing_whitespace_on_save = trim;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.trim_trailing_whitespace_on_save = trim;
            }
        }
        if let Some(eof_nl) = prefs.ensure_newline_at_eof_on_save {
            self.ensure_newline_at_eof_on_save = eof_nl;
            if let Some(doc) = self.workspace.active_doc.as_mut() {
                doc.ensure_newline_at_eof_on_save = eof_nl;
            }
        }
        if self.workspace.active_doc.is_some() {
            self.workspace.sync_active_doc_into_map();
        }
        self.last_sublime_import_report = Some(report.clone());
        self.status_message = format!(
            "Sublime project imported: {} folder(s), {} setting(s), {} skipped.",
            folders.len(),
            settings.len(),
            report.skipped_commands.len() + report.rejected_paths.len()
        );
        Ok((folders, report))
    }

    /// Passively imports allowlisted steps from a `.sublime-macro` JSONC string into `last_macro`.
    pub fn import_sublime_macro_text(
        &mut self,
        raw_jsonc: &str,
        name: &str,
    ) -> Result<srx_kit::ImportReport, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let (macro_def, report) = srx_kit::import_sublime_macro_jsonc(raw_jsonc, name)
            .map_err(|e| SurfaceError::Platform(format!("sublime macro import failed: {e}")))?;
        let step_count = macro_def.steps.len();
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.load_macro(macro_def);
            self.workspace.sync_active_doc_into_map();
        } else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        }
        self.last_sublime_import_report = Some(report.clone());
        self.status_message = format!(
            "Imported Sublime macro '{name}' ({step_count} step(s), {} skipped).",
            report.skipped_commands.len()
        );
        Ok(report)
    }

    /// Records the active editor document and cursor position in `nav_history`.
    pub fn record_nav_position(&mut self) {
        let Some(doc) = self.workspace.active_doc.as_ref() else {
            return;
        };
        let loc = format!("{}:{}:{}", doc.rel_path, doc.cursor_line, doc.cursor_col);
        let cur = self
            .nav_history
            .entries
            .get(self.nav_history.cursor)
            .map(String::as_str);
        if cur != Some(loc.as_str()) {
            self.nav_history.push(loc);
        }
    }

    fn open_nav_entry(&mut self, entry: &str) -> Result<(), SurfaceError> {
        // Parse `<rel_path>:<line>:<col>` from the right so Windows/colons stay safe.
        let (rest, col_str) = entry.rsplit_once(':').unwrap_or((entry, "0"));
        let (rel_path, line_str) = rest.rsplit_once(':').unwrap_or((rest, "0"));
        let line = line_str.parse::<usize>().unwrap_or(0);
        let col = col_str.parse::<usize>().unwrap_or(0);
        let prev_jumping = self.nav_jumping;
        self.nav_jumping = true;
        let open_res = self.open_workspace_file(rel_path);
        self.nav_jumping = prev_jumping;
        open_res?;
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            let max_line = doc.line_count().saturating_sub(1);
            doc.cursor_line = line.min(max_line);
            doc.cursor_col = col;
            doc.sync_cursor_state_from_line_col();
            self.workspace.sync_active_doc_into_map();
        }
        Ok(())
    }

    /// Jumps backward through `nav_history` (`Ctrl+-`).
    pub fn jump_back(&mut self) -> Result<bool, SurfaceError> {
        let Some(target) = self.nav_history.back().map(str::to_owned) else {
            self.status_message = "Already at earliest navigation entry.".to_owned();
            return Ok(false);
        };
        self.open_nav_entry(&target)?;
        self.status_message = format!("Jumped back to {target}.");
        Ok(true)
    }

    /// Jumps forward through `nav_history` (`Ctrl+Shift+-`).
    pub fn jump_forward(&mut self) -> Result<bool, SurfaceError> {
        let Some(target) = self.nav_history.forward().map(str::to_owned) else {
            self.status_message = "Already at latest navigation entry.".to_owned();
            return Ok(false);
        };
        self.open_nav_entry(&target)?;
        self.status_message = format!("Jumped forward to {target}.");
        Ok(true)
    }

    /// Moves every cursor by one subword boundary (`camelCase`, `HTTPServer`, `snake_case`).
    pub fn move_cursor_subword(
        &mut self,
        forward: bool,
        extend: bool,
    ) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let moved = doc.move_cursor_subword_with_extend(forward, extend);
        if moved {
            self.workspace.sync_active_doc_into_map();
        }
        Ok(moved)
    }

    /// Switches between companion header/source or source/test files (`Alt+O`).
    pub fn switch_header_source(&mut self) -> Result<Option<String>, SurfaceError> {
        let Some(active) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let mut candidates: Vec<String> = self
            .workspace
            .files
            .iter()
            .map(|f| f.rel_path.clone())
            .collect();
        for tab in &self.open_tabs {
            if !candidates.iter().any(|c| c == tab) {
                candidates.push(tab.clone());
            }
        }
        let Some(companion) = srx_editor::find_companion_file(&active, &candidates) else {
            self.status_message = format!("No companion file found for {active}.");
            return Ok(None);
        };
        self.open_workspace_file(&companion)?;
        self.status_message = format!("Switched to companion {companion}.");
        Ok(Some(companion))
    }

    /// Replaces `query` with `replacement` across confined workspace files (atomic, secret-checked).
    pub fn replace_in_workspace_files(
        &mut self,
        query: &str,
        replacement: &str,
    ) -> Result<(usize, usize), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let (files_mod, count) =
            self.workspace
                .replace_in_workspace_files(query, replacement, kiosk)?;
        self.status_message =
            format!("Replaced {count} match(es) across {files_mod} workspace file(s).");
        Ok((files_mod, count))
    }

    /// Toggles block comments across all active selections (`Primary+Alt+/`).
    pub fn toggle_block_comment(&mut self) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.toggle_block_comment(kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = "Toggled block comment.".to_owned();
        Ok(changed)
    }

    /// Expands every selection to contiguous lines with equal or deeper indentation (`Primary+Alt+J`).
    pub fn expand_selection_to_indentation(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        let changed = doc.expand_selection_to_indentation()?;
        self.workspace.sync_active_doc_into_map();
        self.status_message = "Expanded selection to indentation.".to_owned();
        Ok(changed)
    }

    /// Expands every selection to the innermost enclosing matching quote pair (`Primary+Alt+'`).
    pub fn expand_selection_to_quotes(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        let changed = doc.expand_selection_to_quotes()?;
        self.workspace.sync_active_doc_into_map();
        self.status_message = "Expanded selection to quotes.".to_owned();
        Ok(changed)
    }

    /// Saves every dirty open document atomically, skipping secret-bearing or protected files.
    pub fn save_all_documents(&mut self) -> Result<(usize, usize), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let (saved, skipped) = self.workspace.save_all_documents(kiosk)?;
        self.status_message = if skipped > 0 {
            format!("Saved {saved} file(s); skipped {skipped} blocked file(s).")
        } else {
            format!("Saved {saved} file(s).")
        };
        Ok((saved, skipped))
    }

    /// Copies the active document's relative or absolute path into clipboard history after secret scan.
    pub fn copy_active_file_path(&mut self, relative: bool) -> Result<String, SurfaceError> {
        let Some(rel_path) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let path_str = if relative {
            rel_path
        } else if let Some(root) = self.workspace.root.as_ref() {
            root.join(&rel_path).to_string_lossy().into_owned()
        } else {
            rel_path
        };
        let matcher = srx_policy::LinearSecretMatcher::default();
        if let srx_policy::ScrubStatus::SecretFound { .. } =
            srx_policy::SecretMatcher::scan(&matcher, path_str.as_bytes())
        {
            return Err(SurfaceError::SecretBlocked);
        }
        let payload = srx_editor::CopyCutPayload {
            text: path_str.clone(),
            whole_line: false,
        };
        self.push_clipboard_history(payload);
        self.status_message = format!("Copied path {path_str}.");
        Ok(path_str)
    }

    /// Centers the editor viewport on the active cursor line (`Primary+K C`).
    pub fn center_view_on_cursor(&mut self) -> usize {
        let target = self.workspace.center_editor_on_cursor(24);
        self.code_scroll
            .scroll_to_item(target, gpui::ScrollStrategy::Center);
        self.status_message = format!("Centered view at line {}.", target + 1);
        target
    }

    /// Scrolls the editor viewport by `delta` lines (`Ctrl+Alt+Up/Down`).
    pub fn scroll_editor_lines(&mut self, delta: isize) -> usize {
        self.workspace.scroll_editor(delta);
        let line = self.workspace.editor_scroll_line;
        self.code_scroll
            .scroll_to_item(line, gpui::ScrollStrategy::Top);
        self.status_message = format!("Scrolled to line {}.", line + 1);
        line
    }

    /// Deletes one word or subword left/right at each caret (or deletes non-empty selections).
    pub fn delete_word(&mut self, forward: bool, subword: bool) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.delete_word(forward, subword, kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        let kind = if subword { "subword" } else { "word" };
        let dir = if forward { "right" } else { "left" };
        self.status_message = format!("Deleted {kind} {dir}.");
        Ok(changed)
    }

    fn selected_single_line_find_seed(&self) -> Option<String> {
        self.workspace.active_doc.as_ref().and_then(|doc| {
            let sel = doc.cursors.selections.get(doc.cursors.primary)?;
            if sel.is_empty() {
                return None;
            }
            let (sc, ec) = sel.ordered();
            let sb = doc.buffer.char_to_byte(sc).ok()?;
            let eb = doc.buffer.char_to_byte(ec).ok()?;
            if eb.0.saturating_sub(sb.0) > 128 {
                return None;
            }
            let text = doc.buffer.slice_utf8(sb..eb).ok()?;
            if text.is_empty() || text.contains('\n') || text.contains('\r') {
                return None;
            }
            Some(text)
        })
    }

    /// Opens Project Find / Replace in Files, reveals the Search sidebar, and seeds selection.
    pub fn open_workspace_search(&mut self, focus_replace: bool) {
        self.active_stage_overlay = None;
        self.activity_bar_view = crate::gpui_app::ActivityBarView::Search;
        self.sidebar_collapsed = false;
        if let Some(target) = self.selected_single_line_find_seed() {
            self.workspace.workspace_search_query = target;
            let _ = self.run_workspace_search();
        }
        if focus_replace && !self.shell.is_kiosk_tv() {
            self.active_input = InputTarget::EditorReplace;
            self.status_message =
                "Replace in files active. Type replacement and click Replace All.".to_owned();
        } else {
            self.active_input = InputTarget::WorkspaceSearch;
            self.status_message = "Workspace search active. Type query and press Enter.".to_owned();
        }
    }

    /// Clears Project Search query, cached hits, and active WorkspaceSearch focus.
    pub fn clear_workspace_search(&mut self) {
        self.workspace.workspace_search_query.clear();
        self.workspace.workspace_search_matches.clear();
        self.workspace.workspace_search_truncated = false;
        if self.active_input == InputTarget::WorkspaceSearch {
            self.active_input = InputTarget::None;
        }
        self.status_message = "Workspace search cleared.".to_owned();
    }

    /// Opens the inline Find bar, auto-seeding from a single-line selection if present.
    pub fn open_editor_find(&mut self) {
        self.active_stage_overlay = None;
        self.active_input = InputTarget::EditorFind;
        let seeded = self.selected_single_line_find_seed();
        if let Some(target) = seeded {
            self.editor_find_buf = target.clone();
            self.search_active_document(&target);
            self.workspace.active_find_index = 0;
        } else if !self.editor_find_buf.is_empty() {
            let q = self.editor_find_buf.clone();
            self.search_active_document(&q);
        }
        self.status_message = "Find in file active. Type query and press Enter.".to_owned();
    }

    /// Formats the live Sublime Find counter (`"1/5"`, `"No results"`, or `"0 hits"`).
    #[must_use]
    pub fn format_find_match_counter(&self) -> String {
        if self.editor_find_buf.is_empty() {
            return "0 hits".to_owned();
        }
        let total = self
            .workspace
            .active_doc
            .as_ref()
            .map_or(0, |d| d.search_matches.len());
        if total == 0 {
            return "No results".to_owned();
        }
        let shown = if self.workspace.active_find_index == 0 {
            1
        } else {
            self.workspace.active_find_index.min(total)
        };
        format!("{shown}/{total}")
    }

    /// Selects every active Find match as a multi-cursor selection (`Alt+Enter` / Find All).
    pub fn select_all_find_matches_as_cursors(&mut self) -> Result<usize, SurfaceError> {
        let query = self.editor_find_buf.clone();
        if query.is_empty() {
            return Ok(0);
        }
        let needs_search = self
            .workspace
            .active_doc
            .as_ref()
            .is_some_and(|d| d.search_query != query || d.search_matches.is_empty());
        if needs_search {
            self.search_active_document(&query);
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let mut next = Vec::with_capacity(
            doc.search_matches
                .len()
                .min(srx_editor::MAX_MULTI_CURSOR_LIMIT),
        );
        for m in doc
            .search_matches
            .iter()
            .take(srx_editor::MAX_MULTI_CURSOR_LIMIT)
        {
            if let (Ok(sc), Ok(ec)) = (
                doc.buffer.byte_to_char(m.range.start),
                doc.buffer.byte_to_char(m.range.end),
            ) {
                next.push(srx_editor::CursorSelection {
                    anchor: sc,
                    head: ec,
                    preferred_col: None,
                });
            }
        }
        if next.is_empty() {
            self.status_message = format!("No matches for '{query}'.");
            return Ok(0);
        }
        doc.cursors.selections = next;
        doc.cursors.primary = 0;
        doc.cursors
            .normalize_with_cap(srx_editor::MAX_MULTI_CURSOR_LIMIT);
        doc.sync_cursor_line_col_from_state();
        let count = doc.cursors.selections.len();
        self.workspace.sync_active_doc_into_map();
        self.active_input = if self.shell.is_kiosk_tv() {
            InputTarget::None
        } else {
            InputTarget::EditorCanvas
        };
        self.status_message = format!("Selected {count} match(es) across {count} cursor(s).");
        Ok(count)
    }

    /// Closes the Find/Replace bar, clears inline highlights, and returns focus to the canvas.
    pub fn close_editor_find(&mut self) {
        self.editor_find_buf.clear();
        self.editor_replace_buf.clear();
        self.workspace.active_find_index = 0;
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.search_query.clear();
            doc.search_matches.clear();
        }
        self.active_input = if !self.shell.is_kiosk_tv() && self.workspace.active_doc.is_some() {
            InputTarget::EditorCanvas
        } else {
            InputTarget::None
        };
        self.status_message = "Closed Find bar.".to_owned();
    }

    /// Copies the primary selection or word under caret into `editor_find_buf` without stealing focus.
    pub fn use_selection_for_find(&mut self) -> Result<Option<String>, SurfaceError> {
        let Some(target) = self
            .workspace
            .active_doc
            .as_ref()
            .and_then(crate::workspace::EditorDocument::extract_find_target)
        else {
            self.status_message = "No word or selection to use for find.".to_owned();
            return Ok(None);
        };
        self.editor_find_buf = target.clone();
        let hits = self.search_active_document(&target);
        self.status_message = format!("Find target '{target}': {hits} match(es).");
        Ok(Some(target))
    }

    /// Copies the primary selection or word under caret into `editor_replace_buf` (secret-checked).
    pub fn use_selection_for_replace(&mut self) -> Result<Option<String>, SurfaceError> {
        let Some(target) = self
            .workspace
            .active_doc
            .as_ref()
            .and_then(crate::workspace::EditorDocument::extract_find_target)
        else {
            self.status_message = "No word or selection to use for replace.".to_owned();
            return Ok(None);
        };
        let matcher = srx_policy::LinearSecretMatcher::default();
        if let srx_policy::ScrubStatus::SecretFound { .. } =
            srx_policy::SecretMatcher::scan(&matcher, target.as_bytes())
        {
            return Err(SurfaceError::SecretBlocked);
        }
        self.editor_replace_buf = target.clone();
        self.status_message = format!("Replace target set to '{target}'.");
        Ok(Some(target))
    }

    /// Sets find target from selection/word under cursor and jumps to the next match.
    pub fn quick_find_under_cursor(&mut self) -> Result<Option<usize>, SurfaceError> {
        if self.use_selection_for_find()?.is_none() {
            return Ok(None);
        }
        Ok(Some(self.find_next_in_active_doc()?))
    }

    /// Turns all bookmarks in the active document into multi-cursor carets (`Alt+F2`).
    pub fn select_all_bookmarks(&mut self) -> Result<usize, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(0);
        };
        let count = doc.select_all_bookmarks();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if count == 0 {
            "No bookmarks in active document.".to_owned()
        } else {
            format!("Selected {count} bookmark cursor(s).")
        };
        Ok(count)
    }

    /// Creates rectangular column-box multi-cursor selections across lines and columns.
    pub fn column_box_select(
        &mut self,
        start_line: u64,
        end_line: u64,
        start_col: usize,
        end_col: usize,
    ) -> Result<usize, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(0);
        };
        let count = doc.column_box_select(start_line, end_line, start_col, end_col)?;
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Column box selected {count} line(s).");
        Ok(count)
    }

    /// Inverts all non-empty selected character spans across the active buffer.
    pub fn invert_selection(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        let changed = doc.invert_selection()?;
        self.workspace.sync_active_doc_into_map();
        self.status_message = "Inverted selection.".to_owned();
        Ok(changed)
    }

    /// Expands every selection to its enclosing contiguous paragraph.
    pub fn expand_selection_to_paragraph(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        let changed = doc.expand_selection_to_paragraph()?;
        self.workspace.sync_active_doc_into_map();
        self.status_message = "Expanded selection to paragraph.".to_owned();
        Ok(changed)
    }

    /// Replaces each selection in ascending order with `start + i * step`.
    pub fn insert_sequence(&mut self, start: i64, step: i64) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.insert_sequence(start, step, kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = "Inserted sequential numbers.".to_owned();
        Ok(changed)
    }

    /// Captures all active caret positions as Sublime marks (`Primary+K Space`).
    pub fn set_mark(&mut self) -> usize {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return 0;
        };
        let count = doc.set_mark();
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Set mark ({count} cursor(s)).");
        count
    }

    /// Extends selections to stored Sublime marks (`Primary+K Primary+A`).
    pub fn select_to_mark(&mut self) -> bool {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return false;
        };
        let changed = doc.select_to_mark();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Selected to mark.".to_owned()
        } else {
            "No mark set.".to_owned()
        };
        changed
    }

    /// Swaps active carets with stored Sublime marks (`Primary+K Primary+X`).
    pub fn swap_with_mark(&mut self) -> bool {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return false;
        };
        let changed = doc.swap_with_mark();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Swapped cursor with mark.".to_owned()
        } else {
            "No mark set.".to_owned()
        };
        changed
    }

    /// Deletes from each caret to its paired Sublime mark.
    pub fn delete_to_mark(&mut self) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.delete_to_mark(kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if changed {
            "Deleted to mark.".to_owned()
        } else {
            "No mark range to delete.".to_owned()
        };
        Ok(changed)
    }

    /// Clears all stored Sublime marks (`Primary+K Primary+G`).
    pub fn clear_mark(&mut self) -> bool {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return false;
        };
        let cleared = doc.clear_mark();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if cleared {
            "Cleared mark.".to_owned()
        } else {
            "No mark to clear.".to_owned()
        };
        cleared
    }

    /// Pastes text across cursors while matching the target line indentation (`Primary+Shift+V`).
    pub fn paste_and_indent_editor_clipboard(
        &mut self,
        external_text: Option<&str>,
    ) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let raw = match external_text {
            Some(text) => text.to_owned(),
            None => match self.editor_clipboard.as_ref() {
                Some(p) => p.text.clone(),
                None => return Ok(()),
            },
        };
        let matcher = srx_policy::LinearSecretMatcher::default();
        if let srx_policy::ScrubStatus::SecretFound { .. } =
            srx_policy::SecretMatcher::scan(&matcher, raw.as_bytes())
        {
            return Err(SurfaceError::Platform(
                "Paste blocked: secret token detected.".to_owned(),
            ));
        }
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(());
        };
        doc.paste_and_indent_at_cursors(&raw, kiosk)?;
        let _ = self.zed_collab.on_local_edit();
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = "Pasted and indented.".to_owned();
        Ok(())
    }

    /// Inserts the closing HTML/XML/JSX tag matching the innermost unclosed tag (`Alt+.`).
    pub fn close_tag(&mut self) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.close_tag(kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if changed {
            "Closed tag.".to_owned()
        } else {
            "No unclosed tag found.".to_owned()
        };
        Ok(changed)
    }

    /// Expands selections progressively across enclosing HTML/XML/JSX tags (`Primary+Shift+A`).
    pub fn expand_selection_to_tag(&mut self) -> Result<bool, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Ok(false);
        };
        let changed = doc.expand_selection_to_tag()?;
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Expanded selection to tag.".to_owned()
        } else {
            "No enclosing tag found.".to_owned()
        };
        Ok(changed)
    }

    /// Wraps each selection in `<tag>...</tag>` with paired tag-name selections.
    pub fn wrap_with_tag(&mut self, tag: &str) -> Result<(), SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.wrap_with_tag(tag, kiosk)?;
            let _ = self.zed_collab.on_local_edit();
        }
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Wrapped selection with <{tag}>.");
        Ok(())
    }

    /// Swaps `anchor` and `head` on every non-empty selection.
    pub fn flip_selections(&mut self) -> bool {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return false;
        };
        let flipped = doc.flip_selections();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if flipped {
            "Flipped selection anchor and head.".to_owned()
        } else {
            "No non-empty selection to flip.".to_owned()
        };
        flipped
    }

    /// Aligns multi-line cursors with spaces to the rightmost column.
    pub fn align_cursors(&mut self) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.align_cursors(kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if changed {
            "Aligned cursors.".to_owned()
        } else {
            "Cursors already aligned.".to_owned()
        };
        Ok(changed)
    }

    /// Increments or decrements integers at every cursor/selection by `step`.
    pub fn increment_number(&mut self, step: i64) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.increment_number(step, kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if changed {
            format!("Adjusted number by {step:+}.")
        } else {
            "No number at cursor.".to_owned()
        };
        Ok(changed)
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

    /// Evaluates arithmetic expressions across selections or substitutes `x` and cursor index `i`.
    pub fn evaluate_arithmetic(
        &mut self,
        override_expr: Option<&str>,
    ) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.evaluate_arithmetic(override_expr, kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if changed {
            "Evaluated arithmetic expression.".to_owned()
        } else {
            "No valid arithmetic expression.".to_owned()
        };
        Ok(changed)
    }

    /// Applies a pure-Rust Base64, URL, or HTML codec across selections in the active document.
    pub fn transform_text_codec(
        &mut self,
        op: srx_editor::TextCodecOp,
    ) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.transform_text_codec(op, kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if changed {
            match op {
                srx_editor::TextCodecOp::Base64Encode => "Encoded Base64.",
                srx_editor::TextCodecOp::Base64Decode => "Decoded Base64.",
                srx_editor::TextCodecOp::UrlEncode => "URL encoded selection.",
                srx_editor::TextCodecOp::UrlDecode => "URL decoded selection.",
                srx_editor::TextCodecOp::HtmlEncode => "HTML encoded selection.",
                srx_editor::TextCodecOp::HtmlDecode => "HTML decoded selection.",
                srx_editor::TextCodecOp::JsonEscape => "JSON escaped selection.",
                srx_editor::TextCodecOp::JsonUnescape => "JSON unescaped selection.",
                srx_editor::TextCodecOp::Rot13 => "Applied ROT13.",
                srx_editor::TextCodecOp::HexEncode => "Encoded hex.",
                srx_editor::TextCodecOp::HexDecode => "Decoded hex.",
                srx_editor::TextCodecOp::ReverseChars => "Reversed selection characters.",
                srx_editor::TextCodecOp::JsonPretty => "Formatted JSON (pretty).",
                srx_editor::TextCodecOp::JsonMinify => "Minified JSON.",
                srx_editor::TextCodecOp::JsonSortKeys => "Sorted JSON keys.",
                srx_editor::TextCodecOp::UnicodeEscape => "Unicode escaped selection.",
                srx_editor::TextCodecOp::UnicodeUnescape => "Unicode unescaped selection.",
                srx_editor::TextCodecOp::StripAnsi => "Stripped ANSI escape sequences.",
                srx_editor::TextCodecOp::Blake3Hex => "Computed BLAKE3 hex digest.",
                srx_editor::TextCodecOp::Slugify => "Converted selection to URL slug.",
                srx_editor::TextCodecOp::RegexEscape => "Escaped regex metacharacters.",
                srx_editor::TextCodecOp::Base64UrlEncode => "Encoded Base64URL.",
                srx_editor::TextCodecOp::Base64UrlDecode => "Decoded Base64URL.",
                srx_editor::TextCodecOp::ShellQuote => "POSIX shell-quoted selection.",
                srx_editor::TextCodecOp::StripHtmlTags => "Stripped HTML tags.",
                srx_editor::TextCodecOp::NormalizeWhitespace => "Normalized whitespace.",
                srx_editor::TextCodecOp::QueryStringToJson => "Converted query string to JSON.",
                srx_editor::TextCodecOp::JsonToQueryString => "Converted JSON to query string.",
                srx_editor::TextCodecOp::DecToHex => "Converted decimal to hex.",
                srx_editor::TextCodecOp::HexToDec => "Converted hex to decimal.",
                srx_editor::TextCodecOp::DecToBin => "Converted decimal to binary.",
                srx_editor::TextCodecOp::BinToDec => "Converted binary to decimal.",
                srx_editor::TextCodecOp::AsciiFold => "Folded Unicode to ASCII.",
                srx_editor::TextCodecOp::CsvEscape => "Escaped RFC 4180 CSV field.",
                srx_editor::TextCodecOp::CsvUnescape => "Unescaped RFC 4180 CSV field.",
                srx_editor::TextCodecOp::DecToOct => "Converted decimal to octal.",
                srx_editor::TextCodecOp::OctToDec => "Converted octal to decimal.",
                srx_editor::TextCodecOp::SqlEscape => "SQL-escaped single-quoted literal.",
                srx_editor::TextCodecOp::SqlUnescape => "SQL-unescaped single-quoted literal.",
                srx_editor::TextCodecOp::StripPunctuation => "Stripped ASCII punctuation.",
                srx_editor::TextCodecOp::XmlEscape => "Escaped XML entities.",
                srx_editor::TextCodecOp::XmlUnescape => "Unescaped XML entities.",
                srx_editor::TextCodecOp::StripDigits => "Stripped ASCII digits.",
                srx_editor::TextCodecOp::KeepDigitsOnly => "Kept ASCII digits only.",
                srx_editor::TextCodecOp::ReverseWords => "Reversed word order on each line.",
                srx_editor::TextCodecOp::StripMarkdown => "Stripped Markdown formatting.",
                srx_editor::TextCodecOp::CStringEscape => "Escaped C string literal.",
                srx_editor::TextCodecOp::CStringUnescape => "Unescaped C string literal.",
                srx_editor::TextCodecOp::Rot47 => "Applied ROT47 transform.",
                srx_editor::TextCodecOp::StripNonAscii => "Stripped non-ASCII characters.",
                srx_editor::TextCodecOp::CollapseSpaces => "Collapsed spaces on each line.",
                srx_editor::TextCodecOp::ReverseCharsPerLine => "Reversed characters on each line.",
                srx_editor::TextCodecOp::HexToBin => "Converted hex to binary.",
                srx_editor::TextCodecOp::BinToHex => "Converted binary to hex.",
                srx_editor::TextCodecOp::StripControlChars => "Stripped control characters.",
                srx_editor::TextCodecOp::KeepLettersOnly => "Kept letters only.",
                srx_editor::TextCodecOp::KeepAlphanumeric => "Kept alphanumeric characters only.",
                srx_editor::TextCodecOp::SortWordsPerLine => "Sorted words on each line.",
                srx_editor::TextCodecOp::OctToHex => "Converted octal to hex.",
                srx_editor::TextCodecOp::HexToOct => "Converted hex to octal.",
                srx_editor::TextCodecOp::OctToBin => "Converted octal to binary.",
                srx_editor::TextCodecOp::BinToOct => "Converted binary to octal.",
                srx_editor::TextCodecOp::UniqueWordsPerLine => "Deduplicated words on each line.",
                srx_editor::TextCodecOp::SortWordsPerLineDesc => {
                    "Sorted words on each line descending."
                }
            }
            .to_owned()
        } else {
            "No valid codec transform applied.".to_owned()
        };
        Ok(changed)
    }

    /// Expands every selection in the active document to its enclosing word.
    pub fn expand_selection_to_word(&mut self) -> Result<bool, SurfaceError> {
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.expand_selection_to_word()?
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Expanded selection to word.".to_owned()
        } else {
            "Selection unchanged.".to_owned()
        };
        Ok(changed)
    }

    /// Cycles enclosing quotes (`"` -> `'` -> `` ` `` -> `"`) for each cursor/selection.
    pub fn cycle_quotes(&mut self) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.cycle_quotes(kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if changed {
            "Cycled quotes.".to_owned()
        } else {
            "No enclosing quote pair found.".to_owned()
        };
        Ok(changed)
    }

    /// Collapses runs of horizontal whitespace into single spaces.
    pub fn collapse_whitespace(&mut self) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.collapse_whitespace(kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if changed {
            "Collapsed whitespace.".to_owned()
        } else {
            "Whitespace already collapsed.".to_owned()
        };
        Ok(changed)
    }

    /// Deletes every bookmarked line in the active document.
    pub fn delete_bookmarked_lines(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.delete_bookmarked_lines(kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Deleted {count} bookmarked line(s).");
        Ok(count)
    }

    /// Inverts bookmarks across the active document.
    pub fn invert_bookmarks(&mut self) -> Result<usize, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let count = doc.invert_bookmarks();
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Inverted bookmarks ({count} active).");
        Ok(count)
    }

    /// Removes the innermost matching delimiter pair around each selection.
    pub fn unwrap_delimiters(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.unwrap_delimiters(kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Unwrapped {count} delimiter pair(s).");
        Ok(count)
    }

    /// Toggles recognized opposite word pairs at each selection or caret.
    pub fn toggle_word(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.toggle_word(kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Toggled {count} word(s).");
        Ok(count)
    }

    /// Sorts or reverses non-overlapping multi-cursor selection texts.
    pub fn sort_selections(&mut self, reverse: bool) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.sort_selections(reverse, kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if reverse {
            format!("Reversed {count} selection(s).")
        } else {
            format!("Sorted {count} selection(s).")
        };
        Ok(count)
    }

    /// Deletes every unbookmarked line in the active document (no-op without bookmarks).
    pub fn delete_unbookmarked_lines(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.delete_unbookmarked_lines(kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Deleted {count} unbookmarked line(s).");
        Ok(count)
    }

    /// Toggles a trailing `suffix` character (e.g. `,` or `;`) on touched non-blank lines.
    pub fn toggle_line_suffix(&mut self, suffix: char) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.toggle_line_suffix(suffix, kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Toggled trailing '{suffix}' on {count} line(s).");
        Ok(count)
    }

    /// Aligns the first standalone `delim` (`=` or `:`) across touched or contiguous lines.
    pub fn align_on_delimiter(&mut self, delim: char) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.align_on_delimiter(delim, kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Aligned {count} line(s) on '{delim}'.");
        Ok(count)
    }

    /// Copies all bookmarked lines into the editor clipboard after secret scanning.
    pub fn copy_bookmarked_lines(&mut self) -> Result<usize, SurfaceError> {
        let (text, count) = if let Some(doc) = self.workspace.active_doc.as_ref() {
            doc.extract_bookmarked_lines_text()?
        } else {
            (String::new(), 0)
        };
        if count == 0 {
            self.status_message = "No bookmarked lines to copy.".to_owned();
            return Ok(0);
        }
        let matcher = srx_policy::LinearSecretMatcher::default();
        if let srx_policy::ScrubStatus::SecretFound { .. } =
            srx_policy::SecretMatcher::scan(&matcher, text.as_bytes())
        {
            return Err(SurfaceError::SecretBlocked);
        }
        let payload = srx_editor::CopyCutPayload {
            text,
            whole_line: true,
        };
        self.editor_clipboard = Some(payload.clone());
        self.push_clipboard_history(payload);
        self.status_message = format!("Copied {count} bookmarked line(s).");
        Ok(count)
    }

    /// Removes secondary cursors whose selected text duplicates an earlier selection.
    pub fn unique_selections(&mut self) -> Result<usize, SurfaceError> {
        let dropped = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.deduplicate_selections_by_text()?
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if dropped == 0 {
            "All selections are unique.".to_owned()
        } else {
            format!("Removed {dropped} duplicate selection(s).")
        };
        Ok(dropped)
    }

    /// Cycles enclosing brackets (`()` -> `[]` -> `{}` -> `()`) for each cursor or selection.
    pub fn cycle_brackets(&mut self) -> Result<bool, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let c = doc.cycle_brackets(kiosk)?;
            if c {
                let _ = self.zed_collab.on_local_edit();
            }
            c
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = if changed {
            "Cycled enclosing brackets.".to_owned()
        } else {
            "No enclosing brackets found.".to_owned()
        };
        Ok(changed)
    }

    /// Shrinks each non-empty selection to remove leading and trailing whitespace.
    pub fn trim_selections(&mut self) -> Result<usize, SurfaceError> {
        let trimmed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.trim_selections_whitespace()?
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if trimmed == 0 {
            "No selections needed trimming.".to_owned()
        } else {
            format!("Trimmed {trimmed} selection(s).")
        };
        Ok(trimmed)
    }

    /// Cuts all bookmarked lines into the clipboard after secret scanning and before deletion.
    pub fn cut_bookmarked_lines(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let (text, count) = if let Some(doc) = self.workspace.active_doc.as_ref() {
            doc.extract_bookmarked_lines_text()?
        } else {
            (String::new(), 0)
        };
        if count == 0 {
            self.status_message = "No bookmarked lines to cut.".to_owned();
            return Ok(0);
        }
        let matcher = srx_policy::LinearSecretMatcher::default();
        if let srx_policy::ScrubStatus::SecretFound { .. } =
            srx_policy::SecretMatcher::scan(&matcher, text.as_bytes())
        {
            return Err(SurfaceError::SecretBlocked);
        }
        let payload = srx_editor::CopyCutPayload {
            text,
            whole_line: true,
        };
        let deleted = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.delete_bookmarked_lines(kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.editor_clipboard = Some(payload.clone());
        self.push_clipboard_history(payload);
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Cut {deleted} bookmarked line(s).");
        Ok(deleted)
    }

    /// Drops empty carets when at least one non-empty selection exists.
    pub fn drop_empty_selections(&mut self) -> usize {
        let dropped = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.drop_empty_selections()
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if dropped == 0 {
            "No empty selections dropped.".to_owned()
        } else {
            format!("Dropped {dropped} empty selection(s).")
        };
        dropped
    }

    /// Rotates text across non-overlapping selections forward or backward.
    pub fn rotate_selections(&mut self, forward: bool) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.rotate_selections(forward, kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!(
            "Rotated {count} selection(s) {}.",
            if forward { "forward" } else { "backward" }
        );
        Ok(count)
    }

    /// Wraps each non-overlapping selection (or word under caret) with `open` and `close`.
    pub fn wrap_selections(&mut self, open: char, close: char) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.wrap_selections(open, close, kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Wrapped {count} selection(s) with {open}{close}.");
        Ok(count)
    }

    /// Shrinks each selection of length `>= 2` by one char on each side.
    pub fn shrink_selections(&mut self) -> usize {
        let modified = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.shrink_selections()
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Shrunk {modified} selection(s).");
        modified
    }

    /// Expands each selection by one char on each side within buffer bounds.
    pub fn expand_selections(&mut self) -> usize {
        let modified = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.expand_selections()
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = format!("Expanded {modified} selection(s).");
        modified
    }

    /// Collapses multiple cursors to the earliest selection in document order.
    pub fn keep_first_cursor(&mut self) -> bool {
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.keep_first_cursor()
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Kept first cursor.".to_owned()
        } else {
            "Only one cursor active.".to_owned()
        };
        changed
    }

    /// Collapses multiple cursors to the latest selection in document order.
    pub fn keep_last_cursor(&mut self) -> bool {
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.keep_last_cursor()
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Kept last cursor.".to_owned()
        } else {
            "Only one cursor active.".to_owned()
        };
        changed
    }

    /// Selects each touched line's non-whitespace content (excluding leading spaces/tabs and EOL).
    pub fn select_line_contents(&mut self) -> Result<bool, SurfaceError> {
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.select_line_contents()?
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Selected line contents.".to_owned()
        } else {
            "Line contents already selected.".to_owned()
        };
        Ok(changed)
    }

    /// Extends each selection head to end of line (`to_end`) or smart beginning of line.
    pub fn select_to_line_boundary(&mut self, to_end: bool) -> Result<bool, SurfaceError> {
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.select_to_line_boundary(to_end)?
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if to_end {
            "Selected to line end.".to_owned()
        } else {
            "Selected to line start.".to_owned()
        };
        Ok(changed)
    }

    /// Extends each selection head to end of document (`to_end`) or start of document.
    pub fn select_to_doc_boundary(&mut self, to_end: bool) -> Result<bool, SurfaceError> {
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.select_to_doc_boundary(to_end)?
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if to_end {
            "Selected to end of file.".to_owned()
        } else {
            "Selected to beginning of file.".to_owned()
        };
        Ok(changed)
    }

    /// Collapses each selection to its ordered end (`to_end`) or ordered start,
    /// retaining all distinct cursors.
    pub fn collapse_selections_to_edge(&mut self, to_end: bool) -> Result<bool, SurfaceError> {
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.collapse_selections_to_edge(to_end)
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if to_end {
            "Collapsed selections to end.".to_owned()
        } else {
            "Collapsed selections to start.".to_owned()
        };
        Ok(changed)
    }

    /// Drops the earliest cursor/selection when more than one exists.
    pub fn drop_first_cursor(&mut self) -> Result<bool, SurfaceError> {
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.drop_first_cursor()
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Dropped first cursor.".to_owned()
        } else {
            "Only one cursor active.".to_owned()
        };
        Ok(changed)
    }

    /// Keeps only even-indexed (`keep_odd == false`) or odd-indexed (`keep_odd == true`)
    /// cursors in 0-based order.
    pub fn keep_alternating_cursors(&mut self, keep_odd: bool) -> Result<usize, SurfaceError> {
        let dropped = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.keep_alternating_cursors(keep_odd)
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if keep_odd {
            format!("Kept odd cursors (dropped {dropped}).")
        } else {
            format!("Kept even cursors (dropped {dropped}).")
        };
        Ok(dropped)
    }

    /// Splits each non-empty selection in the active document into word selections.
    pub fn split_selections_into_words(&mut self) -> Result<bool, SurfaceError> {
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.split_selections_into_words()?
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Split selections into words.".to_owned()
        } else {
            "No selections split into words.".to_owned()
        };
        Ok(changed)
    }

    /// Splits each non-empty selection in the active document into character selections.
    pub fn split_selections_into_chars(&mut self) -> Result<bool, SurfaceError> {
        let changed = if let Some(doc) = self.workspace.active_doc.as_mut() {
            doc.split_selections_into_chars()?
        } else {
            false
        };
        self.workspace.sync_active_doc_into_map();
        self.status_message = if changed {
            "Split selections into characters.".to_owned()
        } else {
            "No selections split into characters.".to_owned()
        };
        Ok(changed)
    }

    /// Duplicates each non-empty non-overlapping selection inline right after itself.
    pub fn duplicate_selections(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.duplicate_selections(kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Duplicated {count} selection(s).");
        Ok(count)
    }

    /// Strips leading spaces and tabs from every line in the active document.
    pub fn trim_leading_whitespace(&mut self) -> Result<usize, SurfaceError> {
        let kiosk = self.shell.is_kiosk_tv();
        if kiosk {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let count = if let Some(doc) = self.workspace.active_doc.as_mut() {
            let n = doc.trim_leading_whitespace(kiosk)?;
            if n > 0 {
                let _ = self.zed_collab.on_local_edit();
            }
            n
        } else {
            0
        };
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.status_message = format!("Trimmed leading whitespace on {count} line(s).");
        Ok(count)
    }

    /// Removes the most recently added secondary cursor.
    pub fn pop_last_cursor(&mut self) -> bool {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return false;
        };
        let popped = doc.pop_last_cursor();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if popped {
            "Removed last cursor.".to_owned()
        } else {
            "Only one cursor active.".to_owned()
        };
        popped
    }

    /// Selects the entire active document buffer.
    pub fn select_all_in_active_doc(&mut self) -> bool {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return false;
        };
        doc.select_all();
        self.workspace.sync_active_doc_into_map();
        self.status_message = "Selected all text.".to_owned();
        true
    }

    /// Collapses multiple selections down to the primary cursor.
    pub fn collapse_cursors_to_primary(&mut self) -> bool {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return false;
        };
        let collapsed = doc.collapse_selections_to_primary();
        self.workspace.sync_active_doc_into_map();
        self.status_message = if collapsed {
            "Collapsed to single selection.".to_owned()
        } else {
            "Single selection active.".to_owned()
        };
        collapsed
    }

    /// Computes and reports word/character/line/byte counts for the active document (read-only).
    pub fn word_count_active_doc(&mut self) -> Result<srx_editor::TextStats, SurfaceError> {
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let stats = doc.word_count_stats()?;
        self.status_message = stats.format_summary();
        Ok(stats)
    }

    /// Copies the active document's basename into clipboard history after secret scan.
    pub fn copy_active_file_name(&mut self) -> Result<String, SurfaceError> {
        let Some(rel_path) = self
            .workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.clone())
        else {
            return Err(SurfaceError::Platform(
                "no active editor document".to_owned(),
            ));
        };
        let name = rel_path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&rel_path)
            .to_owned();
        let matcher = srx_policy::LinearSecretMatcher::default();
        if let srx_policy::ScrubStatus::SecretFound { .. } =
            srx_policy::SecretMatcher::scan(&matcher, name.as_bytes())
        {
            return Err(SurfaceError::SecretBlocked);
        }
        let payload = srx_editor::CopyCutPayload {
            text: name.clone(),
            whole_line: false,
        };
        self.editor_clipboard = Some(payload.clone());
        self.push_clipboard_history(payload);
        self.status_message = format!("Copied filename {name}.");
        Ok(name)
    }
}

fn read_optional_vscode_jsonc(path: &Path, label: &str) -> Result<Option<String>, SurfaceError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(SurfaceError::Platform(format!(
                "{label} must be a regular non-symlink file"
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(SurfaceError::Platform(format!("stat {label} failed: {e}"))),
    }
    let bytes =
        srx_sys::read_regular_file_capped(path, srx_kit::MAX_VSCODE_IMPORT_BYTES as u64, label)
            .map_err(|e| SurfaceError::Platform(format!("read {label} failed: {e}")))?;
    let raw = String::from_utf8(bytes)
        .map_err(|e| SurfaceError::Platform(format!("{label} is not valid UTF-8: {e}")))?;
    Ok(Some(raw))
}

#[cfg(test)]
mod tests {
    use super::read_optional_vscode_jsonc;

    #[test]
    fn hardening_vscode_import_rejects_symlinks_and_oversized_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!(
            "srx-ui-vscode-hardening-{}-{nanos}",
            std::process::id()
        ));
        let vscode = base.join(".vscode");
        let _ = std::fs::remove_dir_all(&base);
        assert!(std::fs::create_dir_all(&vscode).is_ok());

        let missing = read_optional_vscode_jsonc(&vscode.join("missing.json"), "missing.json");
        assert!(matches!(missing, Ok(None)));

        let big = vscode.join("settings.json");
        let payload = vec![b' '; srx_kit::MAX_VSCODE_IMPORT_BYTES + 1];
        assert!(std::fs::write(&big, payload).is_ok());
        assert!(read_optional_vscode_jsonc(&big, ".vscode/settings.json").is_err());

        #[cfg(unix)]
        {
            let target = base.join("outside.json");
            assert!(std::fs::write(&target, b"{}").is_ok());
            let link = vscode.join("keybindings.json");
            assert!(std::os::unix::fs::symlink(&target, &link).is_ok());
            assert!(read_optional_vscode_jsonc(&link, ".vscode/keybindings.json").is_err());
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
