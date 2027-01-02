//! Reusable GPUI `EntityInputHandler` IME composition, UTF-16 offset conversion, and
//! `DropPasteGuard`-sanitized paste handling (`VER-SURF-36`, `INV-GUI-02`).

use crate::gpui_app::{InputTarget, MAX_INPUT_BUF_BYTES, SharbhDesktopView};
use crate::security::{DropPasteGuard, DropPastePayload};
use gpui::{
    Bounds, ClipboardItem, Context, EntityInputHandler, Pixels, Point, ShapedLine, TextRun,
    UTF16Selection, Window, hsla, point, px, size,
};
use srx_editor::{CharOffset, Utf16UnitOffset};
use srx_editor::{CursorSelection, ImePreedit, MultiCursorState, TextBuffer, TextEdit};
use srx_kit::SurfaceError;
use std::cell::Cell;
use std::ops::Range;
use std::rc::Rc;

const IME_DEFAULT_FONT_PX: f32 = 14.0;
const IME_MULTILINE_LINE_HEIGHT_PX: f32 = IME_DEFAULT_FONT_PX * 1.4;
const TERMINAL_IME_DEDUP_WINDOW: std::time::Duration = std::time::Duration::from_millis(30);

impl SharbhDesktopView {
    /// Returns `true` and consumes a recent IME commit when `on_key_down` repeats the same char.
    pub fn consume_terminal_ime_dedup(&mut self, key_char: Option<&str>) -> bool {
        let Some((committed, at)) = self.ime_state.terminal_ime_dedup.take() else {
            return false;
        };
        at.elapsed() < TERMINAL_IME_DEDUP_WINDOW && key_char.is_some_and(|ch| ch == committed)
    }

    #[cfg(test)]
    pub(crate) fn record_terminal_ime_dedup(&mut self, text: &str) {
        self.ime_state.terminal_ime_dedup = Some((text.to_owned(), std::time::Instant::now()));
    }
}
/// Maximum UTF-8 byte length accepted in the multiline chat composer (`256 KiB`).
pub const COMPOSER_MAX_BUF_BYTES: usize = 256 * 1024;

/// Ephemeral IME composition state kept outside committed `TextBuffer` / `BufferRev`.
#[derive(Clone)]
pub struct TextInputImeState {
    pub preedit: Option<ImePreedit>,
    pub marked_utf16_range: Option<Range<usize>>,
    pub last_terminal_commit: Option<String>,
    terminal_ime_dedup: Option<(String, std::time::Instant)>,
    last_bounds: Rc<Cell<Option<Bounds<Pixels>>>>,
    last_element_bounds: Rc<Cell<Option<Bounds<Pixels>>>>,
    cached_text: String,
    cached_lines: Vec<ShapedLine>,
    line_byte_starts: Vec<usize>,
}

impl std::fmt::Debug for TextInputImeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TextInputImeState")
            .field("preedit", &self.preedit)
            .field("marked_utf16_range", &self.marked_utf16_range)
            .field("last_terminal_commit", &self.last_terminal_commit)
            .field("has_registered_bounds", &self.has_registered_bounds())
            .finish()
    }
}

impl Default for TextInputImeState {
    fn default() -> Self {
        Self {
            preedit: None,
            marked_utf16_range: None,
            last_terminal_commit: None,
            terminal_ime_dedup: None,
            last_bounds: Rc::new(Cell::new(None)),
            last_element_bounds: Rc::new(Cell::new(None)),
            cached_text: String::new(),
            cached_lines: Vec::new(),
            line_byte_starts: Vec::new(),
        }
    }
}

impl PartialEq for TextInputImeState {
    fn eq(&self, other: &Self) -> bool {
        self.preedit == other.preedit
            && self.marked_utf16_range == other.marked_utf16_range
            && self.last_terminal_commit == other.last_terminal_commit
    }
}

impl Eq for TextInputImeState {}

/// Returns the first display line of `text`, stripping a trailing `\r` on CRLF input (`#1072`).
#[cfg(test)]
pub(crate) fn first_shaped_line(text: &str) -> &str {
    text.split('\n').next().unwrap_or("").trim_end_matches('\r')
}

/// Bounds IME preedit text to `MAX_INPUT_BUF_BYTES` on a UTF-8 boundary and normalizes cursor range (`#1072`).
pub(crate) fn clamp_preedit_and_cursor(
    new_text: &str,
    selected: Option<Range<usize>>,
) -> (&str, Option<(u32, u32)>) {
    let mut end = new_text.len().min(MAX_INPUT_BUF_BYTES);
    while end > 0 && !new_text.is_char_boundary(end) {
        end -= 1;
    }
    let capped = &new_text[..end];
    let cursor = selected.map(|r| {
        let a = r.start.min(capped.len());
        let b = r.end.min(capped.len());
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        (
            u32::try_from(lo).unwrap_or(u32::MAX),
            u32::try_from(hi).unwrap_or(u32::MAX),
        )
    });
    (capped, cursor)
}

impl TextInputImeState {
    /// Clears any active composition overlay.
    pub fn clear(&mut self) {
        self.preedit = None;
        self.marked_utf16_range = None;
    }

    /// Returns whether paint-phase `window.handle_input` recorded element bounds.
    #[must_use]
    pub fn has_registered_bounds(&self) -> bool {
        self.last_bounds.get().is_some()
    }

    /// Returns a shared handle updated during paint without re-entrant entity updates.
    #[must_use]
    pub fn bounds_cell(&self) -> Rc<Cell<Option<Bounds<Pixels>>>> {
        Rc::clone(&self.last_bounds)
    }

    /// Returns committed text with active IME `preedit` appended for inline display.
    #[must_use]
    pub fn display_with_preedit(&self, committed: &str) -> String {
        match &self.preedit {
            Some(pre) if !pre.text.is_empty() => format!("{committed}{}", pre.text),
            _ => committed.to_owned(),
        }
    }

    fn ensure_shaped_lines(&mut self, text: &str, window: &Window) -> (&[ShapedLine], &[usize]) {
        if self.cached_lines.is_empty() || self.cached_text != text {
            let font = window.text_style().font();
            self.cached_lines.clear();
            self.line_byte_starts.clear();
            let mut byte_offset = 0usize;
            for segment in text.split('\n') {
                // GPUI's `shape_line` asserts there are no newlines in the shaped segment.
                let run = TextRun {
                    len: segment.len(),
                    font: font.clone(),
                    color: hsla(0.0, 0.0, 1.0, 1.0),
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                let runs: &[TextRun] = if segment.is_empty() { &[] } else { &[run] };
                let shaped = window.text_system().shape_line(
                    gpui::SharedString::from(segment.to_owned()),
                    px(IME_DEFAULT_FONT_PX),
                    runs,
                    None,
                );
                self.line_byte_starts.push(byte_offset);
                self.cached_lines.push(shaped);
                byte_offset = byte_offset.saturating_add(segment.len()).saturating_add(1);
            }
            self.cached_text.clear();
            self.cached_text.push_str(text);
        }
        (&self.cached_lines, &self.line_byte_starts)
    }
}

/// Returns the UTF-16 code unit length of `text`.
#[must_use]
pub fn utf16_len(text: &str) -> usize {
    srx_kit::text::utf16_len(text)
}

/// Converts a UTF-16 code unit offset into a safe UTF-8 byte boundary in `text`.
#[must_use]
pub fn utf16_to_byte_offset(text: &str, utf16_offset: usize) -> usize {
    srx_kit::text::utf16_to_byte_offset(text, utf16_offset)
}

/// Converts a UTF-8 byte offset in `text` into its UTF-16 code unit offset.
#[must_use]
pub fn byte_to_utf16_offset(text: &str, byte_offset: usize) -> usize {
    srx_kit::text::byte_to_utf16_offset(text, byte_offset)
}

/// Sanitizes pasted or dropped text through [`DropPasteGuard`] (`INV-GUI-02`).
pub fn sanitize_paste_text(raw: &str) -> Result<String, SurfaceError> {
    match DropPasteGuard::new().sanitize_text(raw)? {
        DropPastePayload::Text(clean) => Ok(clean),
        _ => Err(SurfaceError::Platform(
            "unexpected non-text payload for text paste".to_owned(),
        )),
    }
}

enum ActiveInputAdapter<'a> {
    StringBuf(&'a mut String),
    EditorCanvas,
    OutlinerBlock,
    TerminalLive,
}

impl SharbhDesktopView {
    fn active_input_text(&self) -> Option<String> {
        if self.approval_capsule_open {
            return None;
        }
        if self.palette_open {
            return Some(self.palette_query.clone());
        }
        if self.settings_open || self.active_input == InputTarget::SettingsSearch {
            return Some(self.settings_desk.search.clone());
        }
        match self.active_input {
            InputTarget::None => None,
            InputTarget::QuickOpen => Some(self.workspace.quick_open_query.clone()),
            InputTarget::WorkspaceSearch => Some(self.workspace.workspace_search_query.clone()),
            InputTarget::EditorFind => Some(self.editor_find_buf.clone()),
            InputTarget::EditorReplace => Some(self.editor_replace_buf.clone()),
            InputTarget::EditorLine => Some(self.editor_line_buf.clone()),
            InputTarget::SessionCommand => Some(self.session_input_buf.clone()),
            InputTarget::ChatComposer => Some(self.oc.chat_composer.input.clone()),
            InputTarget::InlineCommand => Some(self.ide_assist.inline_cmd_prompt.clone()),
            InputTarget::BrowserUrl => Some(self.browser_tool.url.clone()),
            InputTarget::SettingsSearch => Some(self.settings_desk.search.clone()),
            InputTarget::SchedulePrompt => Some(self.tasks_tool.schedule_prompt.clone()),
            InputTarget::ScheduleCron => Some(self.tasks_tool.schedule_cron.clone()),
            InputTarget::OcSessionSearch => Some(self.oc.session_query.clone()),
            InputTarget::OcTimelineFind => Some(self.oc.timeline_find.clone()),
            InputTarget::OcDiffComment => Some(self.oc.diff_comment_draft.clone()),
            InputTarget::OcSessionRename => Some(self.oc.rename_draft.clone()),
            InputTarget::OcSessionMove => Some(self.oc.move_draft.clone()),
            InputTarget::OcMachineAdd => Some(self.oc.machine_add_draft.clone()),
            InputTarget::OcAuthAdd => Some(self.oc.auth_add_draft.clone()),
            InputTarget::OcModelAdd => Some(self.oc.model_add_draft.clone()),
            InputTarget::OrcaMailboxBody => Some(self.orca_mailbox_draft.clone()),
            InputTarget::OrcaTaskTitle => Some(self.orca_task_draft.clone()),
            InputTarget::OrcaGateQuestion => Some(self.orca_gate_draft.clone()),
            InputTarget::OutlinerBlock => self.outliner.focused_block_content().map(str::to_owned),
            InputTarget::OutlinerDatalog => Some(self.outliner.datalog_query_input.clone()),
            InputTarget::OutlinerPageSearch => Some(self.outliner.all_pages_filter.clone()),
            InputTarget::ExplorerInline => Some(self.explorer_inline_buf.clone()),
            InputTarget::RoamPlaceDraft => Some(self.roam.place_draft.clone()),
            InputTarget::RoamThingDraft => Some(self.roam.thing_draft.clone()),
            InputTarget::RoamSearchQuery => Some(self.roam.search_query.clone()),
            InputTarget::RoamHandoffDraft => Some(self.roam.handoff_draft.clone()),
            InputTarget::RoamCanvasDraft => Some(self.roam.canvas_draft.clone()),
            InputTarget::RoamPrincipalDraft => Some(self.roam.principal_draft.clone()),
            InputTarget::ScmCommitMessage => Some(self.scm.commit_message.clone()),
            InputTarget::EditorCanvas => {
                let doc = self.workspace.active_doc.as_ref()?;
                let end = doc.buffer.len_bytes();
                doc.buffer.slice_utf8(srx_editor::ByteOffset(0)..end).ok()
            }
            InputTarget::TerminalLive => Some(String::new()),
        }
    }

    fn active_input_adapter_mut(&mut self) -> Option<ActiveInputAdapter<'_>> {
        if self.approval_capsule_open {
            return None;
        }
        if self.palette_open {
            return Some(ActiveInputAdapter::StringBuf(&mut self.palette_query));
        }
        if self.settings_open || self.active_input == InputTarget::SettingsSearch {
            return Some(ActiveInputAdapter::StringBuf(
                &mut self.settings_desk.search,
            ));
        }
        match self.active_input {
            InputTarget::None => None,
            InputTarget::QuickOpen => Some(ActiveInputAdapter::StringBuf(
                &mut self.workspace.quick_open_query,
            )),
            InputTarget::WorkspaceSearch => Some(ActiveInputAdapter::StringBuf(
                &mut self.workspace.workspace_search_query,
            )),
            InputTarget::EditorFind => {
                Some(ActiveInputAdapter::StringBuf(&mut self.editor_find_buf))
            }
            InputTarget::EditorReplace => {
                Some(ActiveInputAdapter::StringBuf(&mut self.editor_replace_buf))
            }
            InputTarget::EditorLine => {
                Some(ActiveInputAdapter::StringBuf(&mut self.editor_line_buf))
            }
            InputTarget::SessionCommand => {
                Some(ActiveInputAdapter::StringBuf(&mut self.session_input_buf))
            }
            InputTarget::ChatComposer => Some(ActiveInputAdapter::StringBuf(
                &mut self.oc.chat_composer.input,
            )),
            InputTarget::InlineCommand => Some(ActiveInputAdapter::StringBuf(
                &mut self.ide_assist.inline_cmd_prompt,
            )),
            InputTarget::BrowserUrl => {
                Some(ActiveInputAdapter::StringBuf(&mut self.browser_tool.url))
            }
            InputTarget::SettingsSearch => Some(ActiveInputAdapter::StringBuf(
                &mut self.settings_desk.search,
            )),
            InputTarget::SchedulePrompt => Some(ActiveInputAdapter::StringBuf(
                &mut self.tasks_tool.schedule_prompt,
            )),
            InputTarget::ScheduleCron => Some(ActiveInputAdapter::StringBuf(
                &mut self.tasks_tool.schedule_cron,
            )),
            InputTarget::OcSessionSearch => {
                Some(ActiveInputAdapter::StringBuf(&mut self.oc.session_query))
            }
            InputTarget::OcTimelineFind => {
                Some(ActiveInputAdapter::StringBuf(&mut self.oc.timeline_find))
            }
            InputTarget::OcDiffComment => Some(ActiveInputAdapter::StringBuf(
                &mut self.oc.diff_comment_draft,
            )),
            InputTarget::OcSessionRename => {
                Some(ActiveInputAdapter::StringBuf(&mut self.oc.rename_draft))
            }
            InputTarget::OcSessionMove => {
                Some(ActiveInputAdapter::StringBuf(&mut self.oc.move_draft))
            }
            InputTarget::OcMachineAdd => Some(ActiveInputAdapter::StringBuf(
                &mut self.oc.machine_add_draft,
            )),
            InputTarget::OcAuthAdd => {
                Some(ActiveInputAdapter::StringBuf(&mut self.oc.auth_add_draft))
            }
            InputTarget::OcModelAdd => {
                Some(ActiveInputAdapter::StringBuf(&mut self.oc.model_add_draft))
            }
            InputTarget::OrcaMailboxBody => {
                Some(ActiveInputAdapter::StringBuf(&mut self.orca_mailbox_draft))
            }
            InputTarget::OrcaTaskTitle => {
                Some(ActiveInputAdapter::StringBuf(&mut self.orca_task_draft))
            }
            InputTarget::OrcaGateQuestion => {
                Some(ActiveInputAdapter::StringBuf(&mut self.orca_gate_draft))
            }
            InputTarget::OutlinerBlock => Some(ActiveInputAdapter::OutlinerBlock),
            InputTarget::OutlinerDatalog => Some(ActiveInputAdapter::StringBuf(
                &mut self.outliner.datalog_query_input,
            )),
            InputTarget::OutlinerPageSearch => Some(ActiveInputAdapter::StringBuf(
                &mut self.outliner.all_pages_filter,
            )),
            InputTarget::ExplorerInline => {
                Some(ActiveInputAdapter::StringBuf(&mut self.explorer_inline_buf))
            }
            InputTarget::RoamPlaceDraft => {
                Some(ActiveInputAdapter::StringBuf(&mut self.roam.place_draft))
            }
            InputTarget::RoamThingDraft => {
                Some(ActiveInputAdapter::StringBuf(&mut self.roam.thing_draft))
            }
            InputTarget::RoamSearchQuery => {
                Some(ActiveInputAdapter::StringBuf(&mut self.roam.search_query))
            }
            InputTarget::RoamHandoffDraft => {
                Some(ActiveInputAdapter::StringBuf(&mut self.roam.handoff_draft))
            }
            InputTarget::RoamCanvasDraft => {
                Some(ActiveInputAdapter::StringBuf(&mut self.roam.canvas_draft))
            }
            InputTarget::RoamPrincipalDraft => {
                Some(ActiveInputAdapter::StringBuf(&mut self.roam.principal_draft))
            }
            InputTarget::ScmCommitMessage => {
                Some(ActiveInputAdapter::StringBuf(&mut self.scm.commit_message))
            }
            InputTarget::EditorCanvas => Some(ActiveInputAdapter::EditorCanvas),
            InputTarget::TerminalLive => Some(ActiveInputAdapter::TerminalLive),
        }
    }

    fn apply_editor_canvas_ime(&mut self, range: Option<Range<usize>>, clean: &str) -> bool {
        let kiosk = self.shell.is_kiosk_tv();
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return false;
        };
        if doc.modal.ime_suspended() {
            return false;
        }
        let res = match range {
            None => doc.insert_text_at_cursor(clean, kiosk),
            Some(r) => {
                if kiosk {
                    Err(SurfaceError::TvKioskReadOnly)
                } else {
                    let max_u16 = doc.buffer.len_utf16().0 as usize;
                    let s_u16 = r.start.min(max_u16) as u64;
                    let e_u16 = r.end.min(max_u16).max(s_u16 as usize) as u64;
                    let s_ch = doc
                        .buffer
                        .utf16_to_char(Utf16UnitOffset(s_u16))
                        .unwrap_or(CharOffset(0));
                    let e_ch = doc
                        .buffer
                        .utf16_to_char(Utf16UnitOffset(e_u16))
                        .unwrap_or(s_ch);
                    let s_byte = doc
                        .buffer
                        .char_to_byte(s_ch)
                        .unwrap_or(srx_editor::ByteOffset(0));
                    let e_byte = doc.buffer.char_to_byte(e_ch).unwrap_or(s_byte);
                    let before = doc.cursors.clone();
                    let new_head = CharOffset(s_ch.0.saturating_add(clean.chars().count() as u64));
                    let after = MultiCursorState::new(CursorSelection::caret(new_head));
                    let ts = doc.buffer.rev().0;
                    doc.undo_tree
                        .apply_and_record(
                            &mut doc.buffer,
                            "editor.ime",
                            vec![TextEdit {
                                range: s_byte..e_byte,
                                replacement: clean.to_owned(),
                            }],
                            before,
                            after.clone(),
                            ts,
                            false,
                        )
                        .map(|_| {
                            doc.cursors = after;
                            doc.sync_cursor_line_col_from_state();
                            doc.dirty = !doc.undo_tree.is_at_saved_checkpoint();
                            doc.refresh_derived();
                        })
                        .map_err(|e| SurfaceError::Platform(e.to_string()))
                }
            }
        };
        let ok = res.is_ok();
        self.workspace.sync_active_doc_into_map();
        self.refresh_active_code_lenses();
        self.apply_action_status(res);
        ok
    }
}

impl EntityInputHandler for SharbhDesktopView {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<String> {
        let text = self.active_input_text()?;
        let start = utf16_to_byte_offset(&text, range.start);
        let end = utf16_to_byte_offset(&text, range.end).max(start);
        *adjusted_range =
            Some(byte_to_utf16_offset(&text, start)..byte_to_utf16_offset(&text, end));
        Some(text[start..end].to_owned())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<UTF16Selection> {
        let text = self.active_input_text()?;
        let end = utf16_len(&text);
        Some(UTF16Selection {
            range: end..end,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<Range<usize>> {
        self.ime_state.marked_utf16_range.clone()
    }

    fn unmark_text(&mut self, _window: &mut Window, _cx: &mut Context<'_, Self>) {
        self.ime_state.clear();
    }

    fn paste(&mut self, item: ClipboardItem, window: &mut Window, cx: &mut Context<'_, Self>) {
        let Some(raw) = item.text() else {
            return;
        };
        match sanitize_paste_text(&raw) {
            Ok(clean) => {
                self.replace_text_in_range(None, &clean, window, cx);
            }
            Err(err) => {
                self.status_message = format!("Paste blocked: {err}");
                cx.notify();
            }
        }
    }

    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        new_text: &str,
        _window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.shell.is_kiosk_tv() || self.approval_capsule_open {
            return;
        }
        let clean = match sanitize_paste_text(new_text) {
            Ok(c) => c,
            Err(err) => {
                self.status_message = format!("Input blocked: {err}");
                self.ime_state.clear();
                cx.notify();
                return;
            }
        };
        self.ime_state.clear();
        match self.active_input_adapter_mut() {
            Some(ActiveInputAdapter::StringBuf(buf)) => {
                let (start, end) = match range {
                    Some(r) => {
                        let s = utf16_to_byte_offset(buf, r.start);
                        let e = utf16_to_byte_offset(buf, r.end).max(s);
                        (s, e)
                    }
                    None => (buf.len(), buf.len()),
                };
                let next_len = buf
                    .len()
                    .saturating_sub(end.saturating_sub(start))
                    .saturating_add(clean.len());
                if next_len <= MAX_INPUT_BUF_BYTES {
                    buf.replace_range(start..end, &clean);
                    cx.notify();
                }
            }
            Some(ActiveInputAdapter::EditorCanvas) => {
                if self.apply_editor_canvas_ime(range, &clean) {
                    cx.notify();
                }
            }
            Some(ActiveInputAdapter::OutlinerBlock) => {
                if let Err(err) = self.outliner.insert_text_in_focused_block(&clean) {
                    self.status_message = format!("Outliner edit blocked: {err}");
                }
                self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                cx.notify();
            }
            Some(ActiveInputAdapter::TerminalLive) => {
                self.ime_state.last_terminal_commit = Some(clean.clone());
                self.ime_state.terminal_ime_dedup =
                    Some((clean.clone(), std::time::Instant::now()));
                let res = self.send_session_input(clean);
                self.apply_action_status(res);
                cx.notify();
            }
            None => {}
        }
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        new_text: &str,
        new_selected_range: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        if self.shell.is_kiosk_tv() || self.approval_capsule_open {
            return;
        }
        if new_text.is_empty() {
            self.ime_state.clear();
            cx.notify();
            return;
        }
        // Keep IME preedit ephemeral so committed BufferRev never mutates mid-composition.
        let (capped, cursor) = clamp_preedit_and_cursor(new_text, new_selected_range);
        if capped.is_empty() {
            self.ime_state.clear();
            cx.notify();
            return;
        }
        let base_utf16 = self
            .active_input_text()
            .as_deref()
            .map(utf16_len)
            .unwrap_or(0);
        let start_u16 = range.map_or(base_utf16, |r| r.start.min(base_utf16));
        let preedit_len = utf16_len(capped);
        self.ime_state.preedit = Some(ImePreedit {
            anchor: CharOffset(start_u16 as u64),
            text: capped.to_owned(),
            cursor_range: cursor,
        });
        self.ime_state.marked_utf16_range = Some(start_u16..start_u16.saturating_add(preedit_len));
        if self.active_input == InputTarget::EditorCanvas
            && let Some(doc) = self.workspace.active_doc.as_ref()
        {
            let _ = doc.buffer.rev();
        }
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        element_bounds: Bounds<Pixels>,
        window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<Bounds<Pixels>> {
        let text = self.active_input_text()?;
        self.ime_state.last_element_bounds.set(Some(element_bounds));
        let start_byte = utf16_to_byte_offset(&text, range_utf16.start);
        let end_byte = utf16_to_byte_offset(&text, range_utf16.end).max(start_byte);
        let (lines, starts) = self.ime_state.ensure_shaped_lines(&text, window);
        let line_idx = starts
            .partition_point(|&s| s <= start_byte)
            .saturating_sub(1)
            .min(lines.len().saturating_sub(1));
        let line = lines.get(line_idx)?;
        let line_start = starts[line_idx];
        let line_len = text
            .get(line_start..)
            .and_then(|s| s.split('\n').next())
            .map_or(0, str::len);
        let local_start = start_byte.saturating_sub(line_start).min(line_len);
        let local_end = end_byte
            .saturating_sub(line_start)
            .clamp(local_start, line_len);
        let start_x = line.x_for_index(local_start);
        let end_x = line.x_for_index(local_end);
        let line_height = if lines.len() <= 1 {
            element_bounds.size.height.max(px(IME_DEFAULT_FONT_PX))
        } else {
            px(IME_MULTILINE_LINE_HEIGHT_PX)
        };
        let y = element_bounds.origin.y + line_height * (line_idx as f32);
        Some(Bounds::new(
            point(element_bounds.origin.x + start_x, y),
            size((end_x - start_x).max(px(1.0)), line_height),
        ))
    }

    fn character_index_for_point(
        &mut self,
        pt: Point<Pixels>,
        window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<usize> {
        let text = self.active_input_text()?;
        let origin = self
            .ime_state
            .last_element_bounds
            .get()
            .or_else(|| self.ime_state.last_bounds.get())
            .unwrap_or_default()
            .origin;
        let local_x = (pt.x - origin.x).max(px(0.0));
        let local_y = (pt.y - origin.y).max(px(0.0));
        let (lines, starts) = self.ime_state.ensure_shaped_lines(&text, window);
        let line_idx = if lines.len() <= 1 {
            0
        } else {
            ((f32::from(local_y) / IME_MULTILINE_LINE_HEIGHT_PX).floor() as usize)
                .min(lines.len().saturating_sub(1))
        };
        let line = lines.get(line_idx)?;
        let local_byte = line.closest_index_for_x(local_x);
        let byte_idx = starts[line_idx].saturating_add(local_byte).min(text.len());
        Some(byte_to_utf16_offset(&text, byte_idx))
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<usize> {
        self.active_input_text().as_deref().map(utf16_len)
    }

    fn accepts_text_input(&self, _window: &mut Window, _cx: &mut Context<'_, Self>) -> bool {
        if self.shell.is_kiosk_tv() || self.approval_capsule_open {
            return false;
        }
        if self.palette_open || self.settings_open {
            return true;
        }
        if self.active_input == InputTarget::EditorCanvas
            && let Some(doc) = self.workspace.active_doc.as_ref()
            && doc.modal.ime_suspended()
        {
            return false;
        }
        self.active_input != InputTarget::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_editor::{KeymapMode, ModalEngine};
    use srx_icons::theme::ThemeId;

    #[test]
    fn utf16_conversion_handles_cjk_and_emoji() {
        let sample = "a日🦀z";
        assert_eq!(utf16_len(sample), 5);
        assert_eq!(utf16_to_byte_offset(sample, 0), 0);
        assert_eq!(utf16_to_byte_offset(sample, 1), 1);
        assert_eq!(utf16_to_byte_offset(sample, 2), 4);
        assert_eq!(utf16_to_byte_offset(sample, 4), 8);
        assert_eq!(byte_to_utf16_offset(sample, 8), 4);
        assert_eq!(byte_to_utf16_offset(sample, sample.len()), 5);
    }

    #[test]
    fn sanitize_paste_blocks_secrets_and_bracketed_terminators() {
        assert_eq!(
            sanitize_paste_text("hello world").ok().as_deref(),
            Some("hello world")
        );
        assert_eq!(
            sanitize_paste_text("Result<Vec<T>, E>").ok().as_deref(),
            Some("Result<Vec<T>, E>")
        );
        assert_eq!(
            sanitize_paste_text("a < b && c > d").ok().as_deref(),
            Some("a < b && c > d")
        );
        assert!(sanitize_paste_text("echo \x1b[201~pwn").is_err());
        assert_eq!(
            sanitize_paste_text("AKIAIOSFODNN7EXAMPLE"),
            Err(SurfaceError::SecretBlocked)
        );
    }

    #[test]
    fn ime_preedit_preserves_buffer_rev_and_vim_normal_suspends_ime() {
        let mut ime = TextInputImeState {
            preedit: Some(ImePreedit {
                anchor: CharOffset(3),
                text: "にほん".to_owned(),
                cursor_range: Some((0, 3)),
            }),
            ..Default::default()
        };
        assert_eq!(ime.display_with_preedit("hi "), "hi にほん");
        assert_eq!(ime.display_with_preedit(""), "にほん");
        ime.clear();
        assert_eq!(ime.display_with_preedit("hi "), "hi ");
        assert_eq!(ime.display_with_preedit(""), "");

        let tmp = std::env::temp_dir().join(format!("srx-ui-ime-vim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(std::fs::create_dir_all(&tmp).is_ok());
        assert!(std::fs::write(tmp.join("a.rs"), "fn main() {}\n").is_ok());
        let mut view = SharbhDesktopView::with_workspace(
            None,
            Some(tmp.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        assert!(view.open_workspace_file("a.rs").is_ok());
        if let Some(doc) = view.workspace.active_doc.as_mut() {
            let rev_before = doc.buffer.rev();
            doc.modal.set_mode(KeymapMode::Vim);
            assert!(doc.modal.ime_suspended());
            assert_eq!(doc.buffer.rev(), rev_before);
        } else {
            panic!("active doc missing");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[allow(clippy::reversed_empty_ranges)]
    fn clamp_preedit_cursor_and_crlf_line_1072() {
        let oversized = "é".repeat(MAX_INPUT_BUF_BYTES);
        let (capped, cur) = clamp_preedit_and_cursor(&oversized, Some(usize::MAX..4));
        assert!(capped.len() <= MAX_INPUT_BUF_BYTES);
        assert!(oversized.is_char_boundary(capped.len()));
        assert_eq!(cur, Some((4, capped.len() as u32)));

        let (small, inverted) = clamp_preedit_and_cursor("abcdef", Some(8..2));
        assert_eq!(small, "abcdef");
        assert_eq!(inverted, Some((2, 6)));

        assert_eq!(first_shaped_line("hello\r\nworld"), "hello");
        assert_eq!(first_shaped_line("plain\r"), "plain");
    }
}
