//! Reusable GPUI `SrxTextInput`, multiline `EntityInputHandler`, UTF-16 helpers, and
//! `DropPasteGuard` paste checks (`VER-SURF-36`, `INV-GUI-02`).

use crate::gpui::tokens::{TERM_FONT_PX, TERM_LINE_H, rgba8};
use crate::gpui_app::{InputTarget, MAX_INPUT_BUF_BYTES, SharbhDesktopView};
use crate::security::{DropPasteGuard, DropPastePayload};
use gpui::{
    App, Bounds, ClipboardItem, ContentMask, Context, Div, Element, ElementId, ElementInputHandler,
    Entity, EntityInputHandler, FocusHandle, GlobalElementId, InspectorElementId,
    InteractiveElement, IntoElement, LayoutId, MouseButton, MouseDownEvent, ParentElement, Pixels,
    Point, ScrollDelta, ScrollEvent, ShapedLine, SharedString, Stateful, Style, Styled, TextAlign,
    TextRun, UTF16Selection, Window, canvas, div, fill, font, hsla, point, px, relative, size,
};
use srx_editor::{CursorSelection, ImePreedit, MultiCursorState, TextBuffer, TextEdit};
use srx_icons::theme::Rgba8;
use srx_kit::SurfaceError;
use srx_proto::{ByteOffset, CharOffset, Utf16UnitOffset};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ops::Range;
use std::panic::Location;
use std::rc::Rc;

const IME_DEFAULT_FONT_PX: f32 = 14.0;
/// Top padding (`py_2`) inside `code-scroll-container`.
pub const EDITOR_PAD_TOP_PX: f32 = 8.0;
/// Horizontal gutter width (`px_2` + git bar + bp + fold + diff + line number).
pub const EDITOR_GUTTER_OFFSET_PX: f32 = 91.0;

/// Identifies one single-line `SrxTextInput` buffer slot on `SharbhDesktopView`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TextInputSlot {
    Palette,
    QuickOpen,
    WorkspaceSearch,
    EditorFind,
    EditorLine,
    SessionCommand,
    ChatComposer,
    InlineCommand,
    BrowserUrl,
    SettingsSearch,
    SchedulePrompt,
    ScheduleCron,
    OcSessionSearch,
    OcTimelineFind,
}

impl TextInputSlot {
    /// Maps an `InputTarget` to its single-line `TextInputSlot` when applicable.
    #[must_use]
    pub const fn from_target(target: InputTarget) -> Option<Self> {
        match target {
            InputTarget::QuickOpen => Some(Self::QuickOpen),
            InputTarget::WorkspaceSearch => Some(Self::WorkspaceSearch),
            InputTarget::EditorFind => Some(Self::EditorFind),
            InputTarget::EditorLine => Some(Self::EditorLine),
            InputTarget::SessionCommand => Some(Self::SessionCommand),
            InputTarget::ChatComposer => Some(Self::ChatComposer),
            InputTarget::InlineCommand => Some(Self::InlineCommand),
            InputTarget::BrowserUrl => Some(Self::BrowserUrl),
            InputTarget::SettingsSearch => Some(Self::SettingsSearch),
            InputTarget::SchedulePrompt => Some(Self::SchedulePrompt),
            InputTarget::ScheduleCron => Some(Self::ScheduleCron),
            InputTarget::OcSessionSearch => Some(Self::OcSessionSearch),
            InputTarget::OcTimelineFind => Some(Self::OcTimelineFind),
            InputTarget::None | InputTarget::EditorCanvas | InputTarget::TerminalLive => None,
        }
    }
}

/// Pure-Rust caret, selection, and horizontal scroll state for `SrxTextInput`.
#[derive(Debug, Clone, PartialEq)]
pub struct SrxTextInputState {
    /// Caret byte offset on a UTF-8 character boundary.
    pub caret: usize,
    /// Selection anchor byte offset on a UTF-8 character boundary.
    pub anchor: usize,
    /// Horizontal viewport scroll offset in pixels.
    pub scroll_x: f32,
    /// Last viewport width in pixels.
    pub viewport_w: f32,
    last_text: String,
}

impl Default for SrxTextInputState {
    fn default() -> Self {
        Self {
            caret: 0,
            anchor: 0,
            scroll_x: 0.0,
            viewport_w: 0.0,
            last_text: String::new(),
        }
    }
}

impl SrxTextInputState {
    /// Syncs state when external code replaces `text` outside `SrxTextInputState`.
    pub fn sync_with_text(&mut self, text: &str) {
        if self.last_text != text {
            self.caret = text.len();
            self.anchor = text.len();
            self.scroll_x = 0.0;
            self.last_text.clear();
            self.last_text.push_str(text);
        } else {
            self.caret = clamp_char_boundary(text, self.caret);
            self.anchor = clamp_char_boundary(text, self.anchor);
        }
    }

    /// Returns ordered selection byte bounds inside `text`.
    #[must_use]
    pub fn selection_range(&self, text: &str) -> Range<usize> {
        let a = clamp_char_boundary(text, self.anchor);
        let c = clamp_char_boundary(text, self.caret);
        a.min(c)..a.max(c)
    }

    /// Returns `true` when selection spans at least one byte.
    #[must_use]
    pub fn has_selection(&self, text: &str) -> bool {
        !self.selection_range(text).is_empty()
    }

    /// Returns the selected slice in `text` when selection is non-empty.
    #[must_use]
    pub fn selected_text<'a>(&self, text: &'a str) -> Option<&'a str> {
        let range = self.selection_range(text);
        if range.is_empty() {
            None
        } else {
            text.get(range)
        }
    }

    /// Moves the caret one character left or extends selection.
    pub fn move_left(&mut self, text: &str, extend_selection: bool) {
        self.sync_with_text(text);
        if !extend_selection && self.has_selection(text) {
            let start = self.selection_range(text).start;
            self.caret = start;
            self.anchor = start;
            return;
        }
        self.caret = prev_char_boundary(text, self.caret);
        if !extend_selection {
            self.anchor = self.caret;
        }
    }

    /// Moves the caret one character right or extends selection.
    pub fn move_right(&mut self, text: &str, extend_selection: bool) {
        self.sync_with_text(text);
        if !extend_selection && self.has_selection(text) {
            let end = self.selection_range(text).end;
            self.caret = end;
            self.anchor = end;
            return;
        }
        self.caret = next_char_boundary(text, self.caret);
        if !extend_selection {
            self.anchor = self.caret;
        }
    }

    /// Moves the caret one word left or extends selection.
    pub fn move_word_left(&mut self, text: &str, extend_selection: bool) {
        self.sync_with_text(text);
        let mut pos = self.caret;
        while pos > 0 {
            let prev = prev_char_boundary(text, pos);
            let is_word = text[prev..pos].chars().next().is_some_and(is_word_char);
            pos = prev;
            if is_word {
                break;
            }
        }
        while pos > 0 {
            let prev = prev_char_boundary(text, pos);
            let is_word = text[prev..pos].chars().next().is_some_and(is_word_char);
            if !is_word {
                break;
            }
            pos = prev;
        }
        self.caret = pos;
        if !extend_selection {
            self.anchor = pos;
        }
    }

    /// Moves the caret one word right or extends selection.
    pub fn move_word_right(&mut self, text: &str, extend_selection: bool) {
        self.sync_with_text(text);
        let mut pos = self.caret;
        while pos < text.len() {
            let next = next_char_boundary(text, pos);
            let is_word = text[pos..next].chars().next().is_some_and(is_word_char);
            pos = next;
            if is_word {
                break;
            }
        }
        while pos < text.len() {
            let next = next_char_boundary(text, pos);
            let is_word = text[pos..next].chars().next().is_some_and(is_word_char);
            if !is_word {
                break;
            }
            pos = next;
        }
        self.caret = pos;
        if !extend_selection {
            self.anchor = pos;
        }
    }

    /// Moves the caret to byte offset `0` or extends selection.
    pub fn move_home(&mut self, text: &str, extend_selection: bool) {
        self.sync_with_text(text);
        self.caret = 0;
        if !extend_selection {
            self.anchor = 0;
        }
    }

    /// Moves the caret to the end of `text` or extends selection.
    pub fn move_end(&mut self, text: &str, extend_selection: bool) {
        self.sync_with_text(text);
        self.caret = text.len();
        if !extend_selection {
            self.anchor = text.len();
        }
    }

    /// Selects the entire content of `text`.
    pub fn select_all(&mut self, text: &str) {
        self.sync_with_text(text);
        self.anchor = 0;
        self.caret = text.len();
    }

    /// Sets the caret to `byte_offset` on a UTF-8 boundary.
    pub fn set_caret(&mut self, text: &str, byte_offset: usize, extend_selection: bool) {
        self.sync_with_text(text);
        let pos = clamp_char_boundary(text, byte_offset);
        self.caret = pos;
        if !extend_selection {
            self.anchor = pos;
        }
    }

    /// Selects the word around `byte_offset`.
    pub fn select_word_at(&mut self, text: &str, byte_offset: usize) {
        self.sync_with_text(text);
        if text.is_empty() {
            self.anchor = 0;
            self.caret = 0;
            return;
        }
        let pos = clamp_char_boundary(text, byte_offset);
        let probe = if pos == text.len() {
            prev_char_boundary(text, pos)
        } else {
            pos
        };
        let target_is_word = text[probe..].chars().next().is_some_and(is_word_char);
        let mut start = probe;
        while start > 0 {
            let prev = prev_char_boundary(text, start);
            let ch_ok = text[prev..start]
                .chars()
                .next()
                .is_some_and(|c| is_word_char(c) == target_is_word);
            if !ch_ok {
                break;
            }
            start = prev;
        }
        let mut end = next_char_boundary(text, probe);
        while end < text.len() {
            let next = next_char_boundary(text, end);
            let ch_ok = text[end..next]
                .chars()
                .next()
                .is_some_and(|c| is_word_char(c) == target_is_word);
            if !ch_ok {
                break;
            }
            end = next;
        }
        self.anchor = start;
        self.caret = end;
    }

    /// Inserts `chunk` at the active caret or replaces the active selection.
    pub fn insert_str(&mut self, buf: &mut String, chunk: &str, max_bytes: usize) -> bool {
        self.sync_with_text(buf);
        let range = self.selection_range(buf);
        self.replace_byte_range(buf, range, chunk, max_bytes)
    }

    /// Replaces `range` in `buf` with `chunk` when total bytes stay within `max_bytes`.
    pub fn replace_byte_range(
        &mut self,
        buf: &mut String,
        range: Range<usize>,
        chunk: &str,
        max_bytes: usize,
    ) -> bool {
        self.sync_with_text(buf);
        let normalized = normalize_single_line(chunk);
        let start = clamp_char_boundary(buf, range.start);
        let end = clamp_char_boundary(buf, range.end).max(start);
        let next_len = buf
            .len()
            .saturating_sub(end.saturating_sub(start))
            .saturating_add(normalized.len());
        if next_len > max_bytes {
            return false;
        }
        buf.replace_range(start..end, &normalized);
        let next_pos = start.saturating_add(normalized.len());
        self.caret = next_pos;
        self.anchor = next_pos;
        self.last_text.clear();
        self.last_text.push_str(buf);
        true
    }

    /// Removes the active selection or the previous character before the caret.
    pub fn backspace(&mut self, buf: &mut String) -> bool {
        self.sync_with_text(buf);
        let range = self.selection_range(buf);
        if !range.is_empty() {
            buf.replace_range(range.clone(), "");
            self.caret = range.start;
            self.anchor = range.start;
            self.last_text.clear();
            self.last_text.push_str(buf);
            return true;
        }
        if self.caret == 0 {
            return false;
        }
        let prev = prev_char_boundary(buf, self.caret);
        buf.replace_range(prev..self.caret, "");
        self.caret = prev;
        self.anchor = prev;
        self.last_text.clear();
        self.last_text.push_str(buf);
        true
    }

    /// Removes the active selection or the next character after the caret.
    pub fn delete_forward(&mut self, buf: &mut String) -> bool {
        self.sync_with_text(buf);
        let range = self.selection_range(buf);
        if !range.is_empty() {
            buf.replace_range(range.clone(), "");
            self.caret = range.start;
            self.anchor = range.start;
            self.last_text.clear();
            self.last_text.push_str(buf);
            return true;
        }
        if self.caret >= buf.len() {
            return false;
        }
        let next = next_char_boundary(buf, self.caret);
        buf.replace_range(self.caret..next, "");
        self.anchor = self.caret;
        self.last_text.clear();
        self.last_text.push_str(buf);
        true
    }

    /// Cuts the active selection from `buf` and returns the removed text.
    pub fn cut_selection(&mut self, buf: &mut String) -> Option<String> {
        self.sync_with_text(buf);
        let range = self.selection_range(buf);
        if range.is_empty() {
            return None;
        }
        let cut = buf.get(range.clone())?.to_owned();
        buf.replace_range(range.clone(), "");
        self.caret = range.start;
        self.anchor = range.start;
        self.last_text.clear();
        self.last_text.push_str(buf);
        Some(cut)
    }

    /// Clears `buf` and resets caret, selection, and horizontal scroll.
    pub fn clear(&mut self, buf: &mut String) {
        buf.clear();
        self.caret = 0;
        self.anchor = 0;
        self.scroll_x = 0.0;
        self.last_text.clear();
    }

    /// Clamps `scroll_x` so `caret_x` stays visible inside `viewport_w`.
    pub fn ensure_caret_visible(&mut self, caret_x: f32, text_width: f32, viewport_w: f32) {
        if !self.scroll_x.is_finite() {
            self.scroll_x = 0.0;
        }
        if !viewport_w.is_finite()
            || !text_width.is_finite()
            || !caret_x.is_finite()
            || viewport_w <= 2.0
        {
            return;
        }
        self.viewport_w = viewport_w;
        let margin = 4.0_f32.min(viewport_w * 0.25);
        let max_scroll = (text_width - viewport_w + margin).max(0.0);
        if text_width + margin <= viewport_w {
            self.scroll_x = 0.0;
            return;
        }
        if caret_x < self.scroll_x {
            self.scroll_x = caret_x.max(0.0);
        } else if caret_x > self.scroll_x + viewport_w - margin {
            self.scroll_x = (caret_x - (viewport_w - margin)).max(0.0);
        }
        self.scroll_x = self.scroll_x.clamp(0.0, max_scroll);
    }

    /// Applies horizontal scroll `delta_x` within valid text bounds.
    pub fn scroll_by_delta(&mut self, delta_x: f32, text_width: f32, viewport_w: f32) {
        if !self.scroll_x.is_finite() {
            self.scroll_x = 0.0;
        }
        if !viewport_w.is_finite()
            || !text_width.is_finite()
            || !delta_x.is_finite()
            || viewport_w <= 2.0
        {
            return;
        }
        self.viewport_w = viewport_w;
        let max_scroll = (text_width - viewport_w + 4.0).max(0.0);
        self.scroll_x = (self.scroll_x + delta_x).clamp(0.0, max_scroll);
    }
}

#[derive(Clone, Default)]
pub(crate) struct SrxTextInputPaintMetrics {
    pub(crate) bounds: Option<Bounds<Pixels>>,
    pub(crate) scroll_x: f32,
    pub(crate) text_width: f32,
    pub(crate) viewport_w: f32,
    pub(crate) font_size_px: f32,
    pub(crate) mono_family: Option<SharedString>,
    pub(crate) shaped_line: Option<ShapedLine>,
    pub(crate) shaped_is_placeholder: bool,
    pub(crate) last_caret_byte: usize,
}

/// Ephemeral IME composition state and `SrxTextInput` slot metrics kept outside `TextBuffer`.
#[derive(Clone)]
pub struct TextInputImeState {
    pub preedit: Option<ImePreedit>,
    pub marked_utf16_range: Option<Range<usize>>,
    marked_committed_range: Option<Range<usize>>,
    pub last_terminal_commit: Option<String>,
    last_bounds: Rc<Cell<Option<Bounds<Pixels>>>>,
    last_element_bounds: Rc<Cell<Option<Bounds<Pixels>>>>,
    last_font_size_px: Rc<Cell<f32>>,
    last_scroll_x: Rc<Cell<f32>>,
    registered_this_frame: Rc<Cell<bool>>,
    editor_first_visible_row: Rc<Cell<usize>>,
    inputs: BTreeMap<TextInputSlot, SrxTextInputState>,
    paint_metrics: Rc<RefCell<BTreeMap<TextInputSlot, SrxTextInputPaintMetrics>>>,
    cached_text: String,
    cached_font_size_px: f32,
    cached_mono: Option<SharedString>,
    cached_line: Option<ShapedLine>,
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
            marked_committed_range: None,
            last_terminal_commit: None,
            last_bounds: Rc::new(Cell::new(None)),
            last_element_bounds: Rc::new(Cell::new(None)),
            last_font_size_px: Rc::new(Cell::new(IME_DEFAULT_FONT_PX)),
            last_scroll_x: Rc::new(Cell::new(0.0)),
            registered_this_frame: Rc::new(Cell::new(false)),
            editor_first_visible_row: Rc::new(Cell::new(0)),
            inputs: BTreeMap::new(),
            paint_metrics: Rc::new(RefCell::new(BTreeMap::new())),
            cached_text: String::new(),
            cached_font_size_px: IME_DEFAULT_FONT_PX,
            cached_mono: None,
            cached_line: None,
        }
    }
}

impl PartialEq for TextInputImeState {
    fn eq(&self, other: &Self) -> bool {
        self.preedit == other.preedit
            && self.marked_utf16_range == other.marked_utf16_range
            && self.marked_committed_range == other.marked_committed_range
            && self.last_terminal_commit == other.last_terminal_commit
    }
}

impl Eq for TextInputImeState {}

impl TextInputImeState {
    /// Clears active IME composition state.
    pub fn clear(&mut self) {
        self.preedit = None;
        self.marked_utf16_range = None;
        self.marked_committed_range = None;
        self.last_element_bounds.set(None);
    }

    /// Resets per-frame IME registration flag before element paint starts.
    pub fn begin_frame(&self) {
        self.registered_this_frame.set(false);
        self.last_element_bounds.set(None);
    }

    /// Returns whether paint-phase `window.handle_input` recorded element bounds.
    #[must_use]
    pub fn has_registered_bounds(&self) -> bool {
        self.last_bounds.get().is_some()
    }

    /// Returns the most recently painted IME anchor bounds.
    #[must_use]
    pub fn registered_bounds(&self) -> Option<Bounds<Pixels>> {
        self.last_bounds.get()
    }

    /// Returns whether an active input element already registered IME bounds this frame.
    #[must_use]
    pub fn registered_this_frame_cell(&self) -> Rc<Cell<bool>> {
        Rc::clone(&self.registered_this_frame)
    }

    /// Returns the shared bounds handle updated during paint.
    #[must_use]
    pub fn bounds_cell(&self) -> Rc<Cell<Option<Bounds<Pixels>>>> {
        Rc::clone(&self.last_bounds)
    }

    /// Returns the shared handle for the first visible row in `EditorCanvas`.
    #[must_use]
    pub fn editor_first_visible_row_cell(&self) -> Rc<Cell<usize>> {
        Rc::clone(&self.editor_first_visible_row)
    }

    /// Updates the first visible row painted by `EditorCanvas`.
    pub fn set_editor_first_visible_row(&self, first_row: usize) {
        self.editor_first_visible_row.set(first_row);
    }

    /// Returns the first visible row painted by `EditorCanvas`.
    #[must_use]
    pub fn editor_first_visible_row(&self) -> usize {
        self.editor_first_visible_row.get()
    }

    /// Returns a cloned snapshot of `SrxTextInputState` for `slot`, synced to `text`.
    #[must_use]
    pub fn slot_state_snapshot(&self, slot: TextInputSlot, text: &str) -> SrxTextInputState {
        let mut st = self.inputs.get(&slot).cloned().unwrap_or_default();
        st.sync_with_text(text);
        if let Some(m) = self.paint_metrics.borrow().get(&slot) {
            st.scroll_x = m.scroll_x;
            st.viewport_w = m.viewport_w;
        }
        st
    }

    /// Returns mutable access to `SrxTextInputState` for `slot`, synced to `text`.
    pub fn slot_state_mut(&mut self, slot: TextInputSlot, text: &str) -> &mut SrxTextInputState {
        let paint_scroll = self
            .paint_metrics
            .borrow()
            .get(&slot)
            .map(|m| (m.scroll_x, m.viewport_w));
        let st = self.inputs.entry(slot).or_default();
        if let Some((sx, vw)) = paint_scroll {
            st.scroll_x = sx;
            st.viewport_w = vw;
        }
        st.sync_with_text(text);
        st
    }

    /// Returns the current horizontal scroll offset in pixels for `slot`.
    #[must_use]
    pub fn slot_scroll_x(&self, slot: TextInputSlot) -> f32 {
        self.paint_metrics
            .borrow()
            .get(&slot)
            .map(|m| m.scroll_x)
            .unwrap_or_else(|| self.inputs.get(&slot).map_or(0.0, |s| s.scroll_x))
    }

    /// Returns committed text with active IME `preedit` inserted for display.
    #[must_use]
    pub fn display_with_preedit(&self, committed: &str) -> String {
        match &self.preedit {
            Some(pre) if !pre.text.is_empty() => {
                if let Some(ref range) = self.marked_committed_range {
                    let s = utf16_to_byte_offset(committed, range.start);
                    let e = utf16_to_byte_offset(committed, range.end).max(s);
                    let mut out =
                        String::with_capacity(committed.len().saturating_add(pre.text.len()));
                    out.push_str(&committed[..s]);
                    out.push_str(&pre.text);
                    out.push_str(&committed[e..]);
                    out
                } else {
                    let anchor_b = utf16_to_byte_offset(committed, pre.anchor.0 as usize);
                    let mut out =
                        String::with_capacity(committed.len().saturating_add(pre.text.len()));
                    out.push_str(&committed[..anchor_b]);
                    out.push_str(&pre.text);
                    out.push_str(&committed[anchor_b..]);
                    out
                }
            }
            _ => committed.to_owned(),
        }
    }

    pub(crate) fn paint_anchor_cells(
        &self,
    ) -> (
        Rc<Cell<Option<Bounds<Pixels>>>>,
        Rc<Cell<f32>>,
        Rc<Cell<f32>>,
        Rc<Cell<bool>>,
    ) {
        (
            Rc::clone(&self.last_bounds),
            Rc::clone(&self.last_font_size_px),
            Rc::clone(&self.last_scroll_x),
            Rc::clone(&self.registered_this_frame),
        )
    }

    pub(crate) fn paint_metrics_handle(
        &self,
    ) -> Rc<RefCell<BTreeMap<TextInputSlot, SrxTextInputPaintMetrics>>> {
        Rc::clone(&self.paint_metrics)
    }

    fn ensure_shaped_line(
        &mut self,
        text: &str,
        font_size_px: f32,
        mono_family: Option<&SharedString>,
        window: &Window,
    ) -> &ShapedLine {
        let single_line = text.split('\n').next().unwrap_or("");
        let font_px = if font_size_px.is_finite() && font_size_px >= 6.0 {
            font_size_px
        } else {
            IME_DEFAULT_FONT_PX
        };
        let mono_matches = self.cached_mono.as_ref() == mono_family;
        let size_matches = (self.cached_font_size_px - font_px).abs() < 0.01;
        if self.cached_line.is_none()
            || self.cached_text != single_line
            || !mono_matches
            || !size_matches
        {
            let shaped_font = match mono_family {
                Some(fam) => font(fam.clone()),
                None => window.text_style().font(),
            };
            let run = TextRun {
                len: single_line.len(),
                font: shaped_font,
                color: hsla(0.0, 0.0, 1.0, 1.0),
                background_color: None,
                underline: None,
                strikethrough: None,
            };
            let runs: &[TextRun] = if single_line.is_empty() { &[] } else { &[run] };
            let shaped = window.text_system().shape_line(
                SharedString::from(single_line.to_owned()),
                px(font_px),
                runs,
                None,
            );
            self.cached_text.clear();
            self.cached_text.push_str(single_line);
            self.cached_font_size_px = font_px;
            self.cached_mono = mono_family.cloned();
            self.cached_line = Some(shaped);
        }
        match self.cached_line.as_ref() {
            Some(line) => line,
            None => unreachable!("cached_line populated before read"),
        }
    }
}

/// Visual and behavioral parameters for one rendered `SrxTextInput`.
pub struct SrxTextInputConfig {
    pub id: &'static str,
    pub slot: TextInputSlot,
    pub target: Option<InputTarget>,
    pub value: String,
    pub placeholder: &'static str,
    pub focused: bool,
    pub font_size_px: f32,
    pub mono_family: Option<SharedString>,
    pub text_color: Rgba8,
    pub placeholder_color: Rgba8,
    pub caret_color: Rgba8,
    pub selection_color: Rgba8,
}

struct SrxTextInputElement {
    id: ElementId,
    slot: TextInputSlot,
    value: String,
    placeholder: &'static str,
    focused: bool,
    font_size_px: f32,
    mono_family: Option<SharedString>,
    text_color: Rgba8,
    placeholder_color: Rgba8,
    caret_color: Rgba8,
    selection_color: Rgba8,
    caret_byte: usize,
    selection_bytes: Range<usize>,
    preedit_text: Option<String>,
    preedit_anchor_utf16: usize,
    preedit_committed_range: Option<Range<usize>>,
    focus_handle: Option<FocusHandle>,
    entity: Entity<SharbhDesktopView>,
    bounds_cell: Rc<Cell<Option<Bounds<Pixels>>>>,
    font_size_cell: Rc<Cell<f32>>,
    scroll_x_cell: Rc<Cell<f32>>,
    registered_cell: Rc<Cell<bool>>,
    paint_metrics: Rc<RefCell<BTreeMap<TextInputSlot, SrxTextInputPaintMetrics>>>,
}

struct SrxTextInputPrepaint {
    shaped: ShapedLine,
    line_height_px: f32,
    scroll_x: f32,
    caret_x: f32,
    is_placeholder: bool,
    selection_bytes: Range<usize>,
    preedit_bytes: Option<Range<usize>>,
}

impl Element for SrxTextInputElement {
    type RequestLayoutState = ();
    type PrepaintState = SrxTextInputPrepaint;

    fn id(&self) -> Option<ElementId> {
        Some(self.id.clone())
    }

    fn source_location(&self) -> Option<&'static Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let line_h = (self.font_size_px * 1.4).ceil().max(16.0);
        let style = Style {
            size: size(relative(1.0).into(), px(line_h).into()),
            ..Style::default()
        };
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        _cx: &mut App,
    ) -> Self::PrepaintState {
        let line_height_px = (self.font_size_px * 1.4).ceil().max(16.0);
        let (display, is_placeholder, display_caret_b, display_sel, preedit_bytes) = if self.focused
            && let Some(ref pre) = self.preedit_text
            && !pre.is_empty()
        {
            let (s, e) = match &self.preedit_committed_range {
                Some(r) => {
                    let sb = utf16_to_byte_offset(&self.value, r.start);
                    let eb = utf16_to_byte_offset(&self.value, r.end).max(sb);
                    (sb, eb)
                }
                None => {
                    let ab = utf16_to_byte_offset(&self.value, self.preedit_anchor_utf16);
                    (ab, ab)
                }
            };
            let mut out = String::with_capacity(self.value.len().saturating_add(pre.len()));
            out.push_str(&self.value[..s]);
            out.push_str(pre);
            out.push_str(&self.value[e..]);
            let pre_end = s.saturating_add(pre.len());
            (out, false, pre_end, pre_end..pre_end, Some(s..pre_end))
        } else if self.value.is_empty() {
            (self.placeholder.to_owned(), true, 0, 0..0, None)
        } else {
            let cb = clamp_char_boundary(&self.value, self.caret_byte);
            let s0 = clamp_char_boundary(&self.value, self.selection_bytes.start);
            let s1 = clamp_char_boundary(&self.value, self.selection_bytes.end).max(s0);
            (self.value.clone(), false, cb, s0..s1, None)
        };

        let text_font = match &self.mono_family {
            Some(fam) => font(fam.clone()),
            None => window.text_style().font(),
        };
        let color = if is_placeholder {
            rgba8(self.placeholder_color)
        } else {
            rgba8(self.text_color)
        };
        let safe_display = normalize_single_line(&display);
        let display_caret_b = clamp_char_boundary(&safe_display, display_caret_b);
        let display_sel = clamp_char_boundary(&safe_display, display_sel.start)
            ..clamp_char_boundary(&safe_display, display_sel.end)
                .max(clamp_char_boundary(&safe_display, display_sel.start));
        let preedit_bytes = preedit_bytes.map(|r| {
            let ps = clamp_char_boundary(&safe_display, r.start);
            let pe = clamp_char_boundary(&safe_display, r.end).max(ps);
            ps..pe
        });
        let run = TextRun {
            len: safe_display.len(),
            font: text_font,
            color: color.into(),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs: &[TextRun] = if safe_display.is_empty() { &[] } else { &[run] };
        let shaped = window.text_system().shape_line(
            SharedString::from(safe_display),
            px(self.font_size_px),
            runs,
            None,
        );

        let raw_vw = f32::from(bounds.size.width);
        let viewport_w = if raw_vw.is_finite() {
            raw_vw.max(1.0)
        } else {
            1.0
        };
        let text_width = if is_placeholder {
            0.0
        } else {
            let tw = f32::from(shaped.width);
            if tw.is_finite() { tw.max(0.0) } else { 0.0 }
        };
        let caret_x = if is_placeholder {
            0.0
        } else {
            let cx_px = f32::from(shaped.x_for_index(display_caret_b));
            if cx_px.is_finite() {
                cx_px.max(0.0)
            } else {
                0.0
            }
        };

        let (prev_scroll_x, prev_caret, prev_vw) = {
            let map = self.paint_metrics.borrow();
            map.get(&self.slot).map_or((0.0, usize::MAX, 0.0), |m| {
                (
                    if m.scroll_x.is_finite() {
                        m.scroll_x
                    } else {
                        0.0
                    },
                    m.last_caret_byte,
                    m.viewport_w,
                )
            })
        };

        let mut scroll_helper = SrxTextInputState {
            scroll_x: prev_scroll_x,
            viewport_w,
            ..Default::default()
        };
        if self.focused && (prev_caret != display_caret_b || (prev_vw - viewport_w).abs() > 0.5) {
            scroll_helper.ensure_caret_visible(caret_x, text_width, viewport_w);
        } else if text_width + 4.0 <= viewport_w {
            scroll_helper.scroll_x = 0.0;
        } else {
            let max_scroll = (text_width - viewport_w + 4.0).max(0.0);
            scroll_helper.scroll_x = scroll_helper.scroll_x.clamp(0.0, max_scroll);
        }
        let scroll_x = scroll_helper.scroll_x;

        self.paint_metrics.borrow_mut().insert(
            self.slot,
            SrxTextInputPaintMetrics {
                bounds: Some(bounds),
                scroll_x,
                text_width,
                viewport_w,
                font_size_px: self.font_size_px,
                mono_family: self.mono_family.clone(),
                shaped_line: Some(shaped.clone()),
                shaped_is_placeholder: is_placeholder,
                last_caret_byte: display_caret_b,
            },
        );

        SrxTextInputPrepaint {
            shaped,
            line_height_px,
            scroll_x,
            caret_x,
            is_placeholder,
            selection_bytes: display_sel,
            preedit_bytes,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        if self.focused
            && let Some(ref handle) = self.focus_handle
        {
            self.bounds_cell.set(Some(bounds));
            self.font_size_cell.set(self.font_size_px);
            self.scroll_x_cell.set(prepaint.scroll_x);
            self.registered_cell.set(true);
            window.handle_input(
                handle,
                ElementInputHandler::new(bounds, self.entity.clone()),
                cx,
            );
        }

        let line_h = px(prepaint.line_height_px);
        let y_pad = ((bounds.size.height - line_h) * 0.5).max(px(0.0));
        let text_origin = point(
            bounds.origin.x - px(prepaint.scroll_x),
            bounds.origin.y + y_pad,
        );
        let sel_color = rgba8(self.selection_color);
        let caret_color = rgba8(self.caret_color);

        window.with_content_mask(Some(ContentMask { bounds }), |window| {
            if self.focused && !prepaint.is_placeholder && !prepaint.selection_bytes.is_empty() {
                let x0 =
                    text_origin.x + prepaint.shaped.x_for_index(prepaint.selection_bytes.start);
                let x1 = text_origin.x + prepaint.shaped.x_for_index(prepaint.selection_bytes.end);
                let sel_quad = Bounds::new(
                    point(x0, bounds.origin.y + px(1.0)),
                    size(
                        (x1 - x0).max(px(1.0)),
                        (bounds.size.height - px(2.0)).max(px(1.0)),
                    ),
                );
                window.paint_quad(fill(sel_quad, sel_color));
            }

            let _ = prepaint
                .shaped
                .paint(text_origin, line_h, TextAlign::Left, None, window, cx);

            if self.focused
                && let Some(ref pr) = prepaint.preedit_bytes
            {
                let x0 = text_origin.x + prepaint.shaped.x_for_index(pr.start);
                let x1 = text_origin.x + prepaint.shaped.x_for_index(pr.end);
                let underline = Bounds::new(
                    point(x0, bounds.origin.y + bounds.size.height - px(2.0)),
                    size((x1 - x0).max(px(2.0)), px(1.5)),
                );
                window.paint_quad(fill(underline, caret_color));
            }

            if self.focused {
                let raw_caret_x = text_origin.x + px(prepaint.caret_x);
                let max_x = (bounds.origin.x + bounds.size.width - px(2.0)).max(bounds.origin.x);
                let caret_x = raw_caret_x.clamp(bounds.origin.x, max_x);
                let caret_quad = Bounds::new(
                    point(caret_x, bounds.origin.y + px(2.0)),
                    size(px(2.0), (bounds.size.height - px(4.0)).max(px(2.0))),
                );
                window.paint_quad(fill(caret_quad, caret_color));
            }
        });
    }
}

/// Renders a reusable pure-Rust GPUI `SrxTextInput` with real caret, selection, scroll, and IME anchor.
pub fn render_text_input(
    view: &SharbhDesktopView,
    cfg: SrxTextInputConfig,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> Stateful<Div> {
    let id_str = cfg.id;
    let slot = cfg.slot;
    let target = cfg.target;
    let st = view.ime_state.slot_state_snapshot(slot, &cfg.value);
    let sel_bytes = st.selection_range(&cfg.value);
    let caret_byte = clamp_char_boundary(&cfg.value, st.caret);
    let (preedit_text, preedit_anchor_utf16, preedit_committed_range) = if cfg.focused {
        match &view.ime_state.preedit {
            Some(pre) if !pre.text.is_empty() => (
                Some(pre.text.clone()),
                pre.anchor.0 as usize,
                view.ime_state.marked_committed_range.clone(),
            ),
            _ => (None, 0, None),
        }
    } else {
        (None, 0, None)
    };
    let (bounds_cell, font_size_cell, scroll_x_cell, registered_cell) =
        view.ime_state.paint_anchor_cells();
    let paint_metrics = view.ime_state.paint_metrics_handle();

    let inner = SrxTextInputElement {
        id: ElementId::Name(SharedString::from(format!("{id_str}-el"))),
        slot,
        value: cfg.value,
        placeholder: cfg.placeholder,
        focused: cfg.focused,
        font_size_px: cfg.font_size_px,
        mono_family: cfg.mono_family,
        text_color: cfg.text_color,
        placeholder_color: cfg.placeholder_color,
        caret_color: cfg.caret_color,
        selection_color: cfg.selection_color,
        caret_byte,
        selection_bytes: sel_bytes,
        preedit_text,
        preedit_anchor_utf16,
        preedit_committed_range,
        focus_handle: view.focus_handle.clone(),
        entity: cx.entity(),
        bounds_cell,
        font_size_cell,
        scroll_x_cell,
        registered_cell,
        paint_metrics,
    };

    div()
        .id(id_str)
        .debug_selector(move || id_str.to_owned())
        .flex()
        .flex_row()
        .items_center()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .cursor_text()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                cx.stop_propagation();
                if let Some(t) = target {
                    let _ = this.focus_input(t);
                }
                this.place_text_input_caret_at_point(
                    slot,
                    ev.position,
                    ev.click_count,
                    ev.modifiers.shift,
                );
                cx.notify();
            }),
        )
        .on_scroll(cx.listener(move |this, ev: &ScrollEvent, _, cx| {
            let dx: f32 = match ev.delta {
                ScrollDelta::Lines(p) => {
                    if p.x.abs() > 0.01 {
                        -p.x * 24.0
                    } else if ev.modifiers.shift {
                        -p.y * 24.0
                    } else {
                        0.0
                    }
                }
                ScrollDelta::Pixels(p) => {
                    let px_x: f32 = p.x.into();
                    let px_y: f32 = p.y.into();
                    if px_x.abs() > 0.01 {
                        -px_x
                    } else if ev.modifiers.shift {
                        -px_y
                    } else {
                        0.0
                    }
                }
            };
            if dx.abs() > 0.01 {
                this.scroll_text_input_by_px(slot, dx);
                cx.notify();
            }
        }))
        .child(inner)
}

/// Renders a full-size transparent IME anchor that registers real `Bounds<Pixels>` when `active`.
pub fn render_ime_bounds_anchor(
    view: &SharbhDesktopView,
    active: bool,
    font_size_px: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    if !active {
        return div().into_any_element();
    }
    let Some(handle) = view.focus_handle.clone() else {
        return div().into_any_element();
    };
    let entity = cx.entity();
    let (bounds_cell, font_size_cell, scroll_x_cell, registered_cell) =
        view.ime_state.paint_anchor_cells();
    div()
        .absolute()
        .inset_0()
        .child(
            canvas(
                |_, _, _| {},
                move |bounds, (), window, cx| {
                    bounds_cell.set(Some(bounds));
                    font_size_cell.set(font_size_px);
                    scroll_x_cell.set(0.0);
                    registered_cell.set(true);
                    window.handle_input(
                        &handle,
                        ElementInputHandler::new(bounds, entity.clone()),
                        cx,
                    );
                },
            )
            .size_full(),
        )
        .into_any_element()
}

/// Renders a non-`(0,0)` fallback IME anchor only when an unmounted input target is active.
pub fn render_ime_fallback_anchor(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let fallback_accepts = !view.shell.is_kiosk_tv()
        && !view.approval_capsule_open
        && (view.palette_open || view.settings_open || view.active_input != InputTarget::None);
    if !fallback_accepts {
        return div().into_any_element();
    }
    let Some(handle) = view.focus_handle.clone() else {
        return div().into_any_element();
    };
    let entity = cx.entity();
    let (bounds_cell, font_size_cell, scroll_x_cell, registered_cell) =
        view.ime_state.paint_anchor_cells();
    div()
        .absolute()
        .inset_0()
        .child(
            canvas(
                |_, _, _| {},
                move |bounds, (), window, cx| {
                    if registered_cell.get() {
                        return;
                    }
                    let win_w = f32::from(bounds.size.width);
                    let win_h = f32::from(bounds.size.height);
                    let fb_w = (win_w * 0.5).clamp(160.0, 480.0).min(win_w.max(1.0));
                    let fb_h = 24.0_f32.min(win_h.max(1.0));
                    let fb_x = f32::from(bounds.origin.x) + ((win_w - fb_w) * 0.5).max(8.0);
                    let fb_y = (f32::from(bounds.origin.y) + win_h - fb_h - 32.0)
                        .max(f32::from(bounds.origin.y) + 32.0);
                    let fb_bounds =
                        Bounds::new(point(px(fb_x), px(fb_y)), size(px(fb_w), px(fb_h)));
                    bounds_cell.set(Some(fb_bounds));
                    font_size_cell.set(IME_DEFAULT_FONT_PX);
                    scroll_x_cell.set(0.0);
                    registered_cell.set(true);
                    window.handle_input(
                        &handle,
                        ElementInputHandler::new(fb_bounds, entity.clone()),
                        cx,
                    );
                },
            )
            .size_full(),
        )
        .into_any_element()
}

/// Returns the UTF-16 code unit length of `text`.
#[must_use]
pub fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Converts a UTF-16 code unit offset into a safe UTF-8 byte boundary in `text`.
#[must_use]
pub fn utf16_to_byte_offset(text: &str, utf16_offset: usize) -> usize {
    let mut u16_acc = 0usize;
    for (byte_idx, ch) in text.char_indices() {
        if u16_acc >= utf16_offset {
            return byte_idx;
        }
        u16_acc = u16_acc.saturating_add(ch.len_utf16());
    }
    text.len()
}

/// Converts a UTF-8 byte offset in `text` into its UTF-16 code unit offset.
#[must_use]
pub fn byte_to_utf16_offset(text: &str, byte_offset: usize) -> usize {
    let end = clamp_char_boundary(text, byte_offset);
    utf16_len(&text[..end])
}

fn clamp_char_boundary(text: &str, offset: usize) -> usize {
    let mut end = offset.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn prev_char_boundary(text: &str, offset: usize) -> usize {
    let pos = clamp_char_boundary(text, offset);
    if pos == 0 {
        return 0;
    }
    let mut prev = pos - 1;
    while prev > 0 && !text.is_char_boundary(prev) {
        prev -= 1;
    }
    prev
}

fn next_char_boundary(text: &str, offset: usize) -> usize {
    let pos = clamp_char_boundary(text, offset);
    if pos >= text.len() {
        return text.len();
    }
    let mut next = pos + 1;
    while next < text.len() && !text.is_char_boundary(next) {
        next += 1;
    }
    next
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn normalize_single_line(raw: &str) -> String {
    if !raw.contains(['\r', '\n']) {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push(' ');
        } else if ch == '\n' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn map_display_range_to_committed(
    range: Option<Range<usize>>,
    marked: Option<&Range<usize>>,
    marked_committed: Option<&Range<usize>>,
    committed_len_u16: usize,
) -> Option<Range<usize>> {
    let Some(m) = marked else {
        return range;
    };
    let mc = marked_committed
        .cloned()
        .unwrap_or(m.start.min(committed_len_u16)..m.start.min(committed_len_u16));
    let Some(r) = range else {
        return Some(mc);
    };
    let m_len = m.end.saturating_sub(m.start);
    let mc_len = mc.end.saturating_sub(mc.start);
    let map_point = |pt: usize, is_end: bool| -> usize {
        if pt <= m.start {
            pt.min(committed_len_u16)
        } else if pt >= m.end {
            let delta = pt.saturating_sub(m_len);
            delta.saturating_add(mc_len).min(committed_len_u16)
        } else if is_end {
            mc.end.min(committed_len_u16)
        } else {
            mc.start.min(committed_len_u16)
        }
    };
    let s = map_point(r.start, false);
    let e = map_point(r.end, true).max(s);
    Some(s..e)
}

/// Sanitizes pasted or dropped text through [`DropPasteGuard`] (`INV-GUI-02`).
pub fn sanitize_paste_text(raw: &str) -> Result<String, SurfaceError> {
    if raw.chars().any(crate::workspace::is_bidi_override) {
        return Err(SurfaceError::Platform(
            "BiDi override character rejected in text input.".to_owned(),
        ));
    }
    match DropPasteGuard::new().sanitize_text(raw)? {
        DropPastePayload::Text(clean) => Ok(clean),
        _ => Err(SurfaceError::Platform(
            "unexpected non-text payload for text paste".to_owned(),
        )),
    }
}

impl SharbhDesktopView {
    /// Returns the active single-line `TextInputSlot` when one has keyboard focus.
    #[must_use]
    pub fn active_text_input_slot(&self) -> Option<TextInputSlot> {
        if self.approval_capsule_open
            || self.morph_popover_open
            || self.quota_panel.popover_open
            || self.identity_popover_open
        {
            return None;
        }
        if self.palette_open {
            return Some(TextInputSlot::Palette);
        }
        if self.settings_open || self.active_input == InputTarget::SettingsSearch {
            return Some(TextInputSlot::SettingsSearch);
        }
        TextInputSlot::from_target(self.active_input)
    }

    fn slot_text(&self, slot: TextInputSlot) -> &str {
        match slot {
            TextInputSlot::Palette => &self.palette_query,
            TextInputSlot::QuickOpen => &self.workspace.quick_open_query,
            TextInputSlot::WorkspaceSearch => &self.workspace.workspace_search_query,
            TextInputSlot::EditorFind => &self.editor_find_buf,
            TextInputSlot::EditorLine => &self.editor_line_buf,
            TextInputSlot::SessionCommand => &self.session_input_buf,
            TextInputSlot::ChatComposer => &self.oc.chat_composer.input,
            TextInputSlot::InlineCommand => &self.ide_assist.inline_cmd_prompt,
            TextInputSlot::BrowserUrl => &self.browser_tool.url,
            TextInputSlot::SettingsSearch => &self.settings_desk.search,
            TextInputSlot::SchedulePrompt => &self.tasks_tool.schedule_prompt,
            TextInputSlot::ScheduleCron => &self.tasks_tool.schedule_cron,
            TextInputSlot::OcSessionSearch => &self.oc.session_query,
            TextInputSlot::OcTimelineFind => &self.oc.timeline_find,
        }
    }

    fn slot_buf_mut(&mut self, slot: TextInputSlot) -> &mut String {
        match slot {
            TextInputSlot::Palette => &mut self.palette_query,
            TextInputSlot::QuickOpen => &mut self.workspace.quick_open_query,
            TextInputSlot::WorkspaceSearch => &mut self.workspace.workspace_search_query,
            TextInputSlot::EditorFind => &mut self.editor_find_buf,
            TextInputSlot::EditorLine => &mut self.editor_line_buf,
            TextInputSlot::SessionCommand => &mut self.session_input_buf,
            TextInputSlot::ChatComposer => &mut self.oc.chat_composer.input,
            TextInputSlot::InlineCommand => &mut self.ide_assist.inline_cmd_prompt,
            TextInputSlot::BrowserUrl => &mut self.browser_tool.url,
            TextInputSlot::SettingsSearch => &mut self.settings_desk.search,
            TextInputSlot::SchedulePrompt => &mut self.tasks_tool.schedule_prompt,
            TextInputSlot::ScheduleCron => &mut self.tasks_tool.schedule_cron,
            TextInputSlot::OcSessionSearch => &mut self.oc.session_query,
            TextInputSlot::OcTimelineFind => &mut self.oc.timeline_find,
        }
    }

    /// Places the caret in `slot` from a mouse click at window point `pt`.
    pub(crate) fn place_text_input_caret_at_point(
        &mut self,
        slot: TextInputSlot,
        pt: Point<Pixels>,
        click_count: usize,
        shift: bool,
    ) {
        let text = self.slot_text(slot).to_owned();
        let byte_idx = {
            let map = self.ime_state.paint_metrics.borrow();
            match map.get(&slot) {
                Some(m) if !m.shaped_is_placeholder => {
                    let origin_x = m.bounds.map_or(px(0.0), |b| b.origin.x);
                    let local_x = (pt.x - origin_x).max(px(0.0)) + px(m.scroll_x);
                    m.shaped_line
                        .as_ref()
                        .map_or(text.len(), |line| line.closest_index_for_x(local_x))
                }
                _ => text.len(),
            }
        };
        let st = self.ime_state.slot_state_mut(slot, &text);
        if click_count >= 3 {
            st.select_all(&text);
        } else if click_count == 2 {
            st.select_word_at(&text, byte_idx);
        } else {
            st.set_caret(&text, byte_idx, shift);
        }
        self.ime_state.clear();
    }

    /// Scrolls `slot` horizontally by `delta_x` pixels.
    pub(crate) fn scroll_text_input_by_px(&mut self, slot: TextInputSlot, delta_x: f32) {
        if !delta_x.is_finite() {
            return;
        }
        let mut map = self.ime_state.paint_metrics.borrow_mut();
        if let Some(m) = map.get_mut(&slot) {
            if !m.scroll_x.is_finite() {
                m.scroll_x = 0.0;
            }
            if !m.text_width.is_finite() || !m.viewport_w.is_finite() {
                return;
            }
            let max_scroll = (m.text_width - m.viewport_w + 4.0).max(0.0);
            m.scroll_x = (m.scroll_x + delta_x).clamp(0.0, max_scroll);
            if let Some(st) = self.ime_state.inputs.get_mut(&slot) {
                st.scroll_x = m.scroll_x;
                st.viewport_w = m.viewport_w;
            }
        }
    }

    /// Copies the selected text from the active `SrxTextInput` slot.
    #[must_use]
    pub fn copy_active_text_input_selection(&mut self) -> Option<String> {
        let slot = self.active_text_input_slot()?;
        let text = self.slot_text(slot).to_owned();
        let st = self.ime_state.slot_state_mut(slot, &text);
        st.selected_text(&text).map(str::to_owned)
    }

    /// Cuts the selected text from the active `SrxTextInput` slot.
    pub fn cut_active_text_input_selection(&mut self) -> Option<String> {
        if self.shell.is_kiosk_tv() {
            return None;
        }
        let slot = self.active_text_input_slot()?;
        self.ime_state.clear();
        let mut buf = self.slot_text(slot).to_owned();
        let cut = self
            .ime_state
            .slot_state_mut(slot, &buf)
            .cut_selection(&mut buf)?;
        *self.slot_buf_mut(slot) = buf;
        if slot == TextInputSlot::Palette {
            self.palette_selected = 0;
        }
        Some(cut)
    }

    /// Pastes sanitized text into the active `SrxTextInput` slot at the caret.
    pub fn paste_into_active_text_input(&mut self, raw: &str) -> Result<bool, SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(slot) = self.active_text_input_slot() else {
            return Ok(false);
        };
        let clean = normalize_single_line(&sanitize_paste_text(raw)?);
        self.ime_state.clear();
        let mut buf = self.slot_text(slot).to_owned();
        let changed = self.ime_state.slot_state_mut(slot, &buf).insert_str(
            &mut buf,
            &clean,
            MAX_INPUT_BUF_BYTES,
        );
        if changed {
            *self.slot_buf_mut(slot) = buf;
            if slot == TextInputSlot::Palette {
                self.palette_selected = 0;
            }
        }
        Ok(changed)
    }

    /// Clears the active `SrxTextInput` slot and resets its caret and scroll state.
    pub(crate) fn clear_active_text_input(&mut self) -> bool {
        if self.shell.is_kiosk_tv() {
            return false;
        }
        let Some(slot) = self.active_text_input_slot() else {
            return false;
        };
        self.ime_state.clear();
        let mut buf = self.slot_text(slot).to_owned();
        self.ime_state.slot_state_mut(slot, &buf).clear(&mut buf);
        *self.slot_buf_mut(slot) = buf;
        if let Some(m) = self.ime_state.paint_metrics.borrow_mut().get_mut(&slot) {
            m.scroll_x = 0.0;
        }
        if slot == TextInputSlot::Palette {
            self.palette_selected = 0;
        }
        true
    }

    /// Handles navigation, selection, delete, and printable input for one `SrxTextInput` slot.
    pub(crate) fn handle_text_input_key(
        &mut self,
        slot: TextInputSlot,
        key: &str,
        lower_key: &str,
        key_char: Option<&str>,
        ctrl: bool,
        platform: bool,
        shift: bool,
        alt: bool,
    ) -> Option<bool> {
        let mod_primary = ctrl || platform;
        let mut buf = self.slot_text(slot).to_owned();
        let mut mutated = false;
        let handled = match lower_key {
            "left" => {
                let st = self.ime_state.slot_state_mut(slot, &buf);
                if platform && !ctrl {
                    st.move_home(&buf, shift);
                } else if alt || ctrl {
                    st.move_word_left(&buf, shift);
                } else {
                    st.move_left(&buf, shift);
                }
                true
            }
            "right" => {
                let st = self.ime_state.slot_state_mut(slot, &buf);
                if platform && !ctrl {
                    st.move_end(&buf, shift);
                } else if alt || ctrl {
                    st.move_word_right(&buf, shift);
                } else {
                    st.move_right(&buf, shift);
                }
                true
            }
            "home" => {
                self.ime_state
                    .slot_state_mut(slot, &buf)
                    .move_home(&buf, shift);
                true
            }
            "end" => {
                self.ime_state
                    .slot_state_mut(slot, &buf)
                    .move_end(&buf, shift);
                true
            }
            "a" if mod_primary && !alt => {
                self.ime_state.slot_state_mut(slot, &buf).select_all(&buf);
                true
            }
            "backspace" => {
                mutated = self
                    .ime_state
                    .slot_state_mut(slot, &buf)
                    .backspace(&mut buf);
                true
            }
            "delete" => {
                mutated = self
                    .ime_state
                    .slot_state_mut(slot, &buf)
                    .delete_forward(&mut buf);
                true
            }
            _ if !mod_primary => {
                let insert_opt = match key_char {
                    Some(ch)
                        if !ch.is_empty()
                            && !ch.chars().any(char::is_control)
                            && !ch.chars().any(crate::workspace::is_bidi_override) =>
                    {
                        Some(ch)
                    }
                    _ if lower_key == "space" && !alt => Some(" "),
                    _ if !alt
                        && key.chars().count() == 1
                        && !key.chars().any(char::is_control)
                        && !key.chars().any(crate::workspace::is_bidi_override) =>
                    {
                        Some(key)
                    }
                    _ => None,
                };
                if let Some(chunk) = insert_opt {
                    mutated = self.ime_state.slot_state_mut(slot, &buf).insert_str(
                        &mut buf,
                        chunk,
                        MAX_INPUT_BUF_BYTES,
                    );
                    true
                } else {
                    false
                }
            }
            _ => false,
        };
        if !handled {
            return None;
        }
        self.ime_state.clear();
        if mutated {
            *self.slot_buf_mut(slot) = buf;
            if slot == TextInputSlot::Palette {
                self.palette_selected = 0;
            }
        }
        Some(mutated)
    }

    fn active_input_text(&self) -> Option<String> {
        if self.approval_capsule_open {
            return None;
        }
        if let Some(slot) = self.active_text_input_slot() {
            return Some(self.slot_text(slot).to_owned());
        }
        match self.active_input {
            InputTarget::EditorCanvas => {
                let doc = self.workspace.active_doc.as_ref()?;
                let end = doc.buffer.len_bytes();
                doc.buffer.slice_utf8(ByteOffset(0)..end).ok()
            }
            InputTarget::TerminalLive => Some(String::new()),
            _ => None,
        }
    }

    fn is_editor_canvas_active(&self) -> bool {
        !self.approval_capsule_open
            && !self.palette_open
            && !self.settings_open
            && self.active_input == InputTarget::EditorCanvas
    }

    fn is_terminal_live_active(&self) -> bool {
        !self.approval_capsule_open
            && !self.palette_open
            && !self.settings_open
            && self.active_input == InputTarget::TerminalLive
    }

    fn editor_primary_selection_utf16(&self) -> Option<(Range<usize>, bool)> {
        let doc = self.workspace.active_doc.as_ref()?;
        let max_ch = doc.buffer.len_chars().0;
        let sel = doc
            .cursors
            .selections
            .get(doc.cursors.primary)
            .copied()
            .unwrap_or(CursorSelection::caret(CharOffset(0)));
        let anchor_ch = CharOffset(sel.anchor.0.min(max_ch));
        let head_ch = CharOffset(sel.head.0.min(max_ch));
        let anchor_u16 = doc.buffer.char_to_utf16(anchor_ch).ok()?.0 as usize;
        let head_u16 = doc.buffer.char_to_utf16(head_ch).ok()?.0 as usize;
        let reversed = head_u16 < anchor_u16;
        Some((anchor_u16.min(head_u16)..anchor_u16.max(head_u16), reversed))
    }

    fn apply_editor_canvas_ime(&mut self, range: Option<Range<usize>>, clean: &str) -> bool {
        let kiosk = self.shell.is_kiosk_tv();
        let Some(doc) = self.workspace.active_doc.as_mut() else {
            return false;
        };
        if doc.modal.ime_suspended() {
            return false;
        }
        if kiosk {
            self.apply_action_status(Err(SurfaceError::TvKioskReadOnly));
            return false;
        }
        if clean.chars().any(crate::workspace::is_bidi_override) {
            self.apply_action_status(Err(SurfaceError::Platform(
                "BiDi override character rejected in editor input.".to_owned(),
            )));
            return false;
        }
        let max_u16 = doc.buffer.len_utf16().0 as usize;
        let (s_ch, e_ch) = match range {
            Some(r) => {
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
                (s_ch, e_ch)
            }
            None => {
                let max_ch = doc.buffer.len_chars().0;
                let sel = doc
                    .cursors
                    .selections
                    .get(doc.cursors.primary)
                    .copied()
                    .unwrap_or(CursorSelection::caret(CharOffset(0)));
                let (s_raw, e_raw) = sel.ordered();
                (
                    CharOffset(s_raw.0.min(max_ch)),
                    CharOffset(e_raw.0.min(max_ch)),
                )
            }
        };
        let s_byte = doc.buffer.char_to_byte(s_ch).unwrap_or(ByteOffset(0));
        let e_byte = doc.buffer.char_to_byte(e_ch).unwrap_or(s_byte);
        doc.push_soft_undo();
        let before = doc.cursors.clone();
        let new_head = CharOffset(s_ch.0.saturating_add(clean.chars().count() as u64));
        let after = MultiCursorState::new(CursorSelection::caret(new_head));
        let ts = doc.buffer.rev().0;
        let edits = vec![TextEdit {
            range: s_byte..e_byte,
            replacement: clean.to_owned(),
        }];
        let res = doc
            .undo_tree
            .apply_and_record(
                &mut doc.buffer,
                "editor.ime",
                edits.clone(),
                before,
                after.clone(),
                ts,
                false,
            )
            .map(|_| {
                doc.session.bookmarks.adjust_for_edits(&edits);
                doc.cursors = after;
                doc.sync_cursor_line_col_from_state();
                doc.dirty = !doc.undo_tree.is_at_saved_checkpoint();
                doc.refresh_derived();
            })
            .map_err(|e| SurfaceError::Platform(e.to_string()));
        let ok = res.is_ok();
        if ok {
            let _ = self.zed_collab.on_local_edit();
            if let Some(vis) = doc.folds.buffer_to_visible_line(doc.cursor_line as u64) {
                self.code_scroll
                    .scroll_to_item(vis as usize, gpui::ScrollStrategy::Nearest);
            }
        }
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
        let committed = self.active_input_text()?;
        let text = self.ime_state.display_with_preedit(&committed);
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
        if self.approval_capsule_open {
            return None;
        }
        if let Some(ref marked) = self.ime_state.marked_utf16_range {
            let (s, e) = match self.ime_state.preedit.as_ref().and_then(|p| p.cursor_range) {
                Some((cs, ce)) => {
                    let base = marked.start;
                    let a = base.saturating_add(cs as usize).min(marked.end);
                    let b = base.saturating_add(ce as usize).min(marked.end);
                    (a.min(b), a.max(b))
                }
                None => (marked.end, marked.end),
            };
            return Some(UTF16Selection {
                range: s..e,
                reversed: false,
            });
        }
        if let Some(slot) = self.active_text_input_slot() {
            let text = self.slot_text(slot).to_owned();
            let st = self.ime_state.slot_state_mut(slot, &text);
            let a_u16 = byte_to_utf16_offset(&text, st.anchor);
            let c_u16 = byte_to_utf16_offset(&text, st.caret);
            return Some(UTF16Selection {
                range: a_u16.min(c_u16)..a_u16.max(c_u16),
                reversed: c_u16 < a_u16,
            });
        }
        if self.is_editor_canvas_active() {
            let (range, reversed) = self.editor_primary_selection_utf16()?;
            return Some(UTF16Selection { range, reversed });
        }
        if self.is_terminal_live_active() {
            return Some(UTF16Selection {
                range: 0..0,
                reversed: false,
            });
        }
        None
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<Range<usize>> {
        self.ime_state.marked_utf16_range.clone()
    }

    fn unmark_text(&mut self, _window: &mut Window, cx: &mut Context<'_, Self>) {
        self.ime_state.clear();
        cx.notify();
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
        // Map an active preedit range to its committed buffer range so commits do not overwrite
        // adjacent text.
        let committed_len_u16 = self.active_input_text().map_or(0, |text| utf16_len(&text));
        let effective_range = map_display_range_to_committed(
            range,
            self.ime_state.marked_utf16_range.as_ref(),
            self.ime_state.marked_committed_range.as_ref(),
            committed_len_u16,
        );
        self.ime_state.clear();

        if let Some(slot) = self.active_text_input_slot() {
            let mut buf = self.slot_text(slot).to_owned();
            let changed = match effective_range {
                Some(r) => {
                    let s = utf16_to_byte_offset(&buf, r.start);
                    let e = utf16_to_byte_offset(&buf, r.end).max(s);
                    self.ime_state
                        .slot_state_mut(slot, &buf)
                        .replace_byte_range(&mut buf, s..e, &clean, MAX_INPUT_BUF_BYTES)
                }
                None => self.ime_state.slot_state_mut(slot, &buf).insert_str(
                    &mut buf,
                    &clean,
                    MAX_INPUT_BUF_BYTES,
                ),
            };
            if changed {
                *self.slot_buf_mut(slot) = buf;
                if slot == TextInputSlot::Palette {
                    self.palette_selected = 0;
                }
                cx.notify();
            }
            return;
        }

        if self.is_editor_canvas_active() {
            if self.apply_editor_canvas_ime(effective_range, &clean) {
                cx.notify();
            }
        } else if self.is_terminal_live_active() {
            self.ime_state.last_terminal_commit = Some(clean.clone());
            let res = self.send_session_input(clean);
            self.apply_action_status(res);
            cx.notify();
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
        if self.is_editor_canvas_active()
            && self
                .workspace
                .active_doc
                .as_ref()
                .is_some_and(|doc| doc.modal.ime_suspended())
        {
            return;
        }
        if new_text.is_empty() {
            self.ime_state.clear();
            cx.notify();
            return;
        }
        if new_text.chars().any(crate::workspace::is_bidi_override) {
            self.status_message =
                "Input blocked: BiDi override character rejected in text input.".to_owned();
            self.ime_state.clear();
            cx.notify();
            return;
        }
        let capped_raw = if new_text.len() > MAX_INPUT_BUF_BYTES {
            let cut = clamp_char_boundary(new_text, MAX_INPUT_BUF_BYTES);
            &new_text[..cut]
        } else {
            new_text
        };
        let preedit_text = if self.active_text_input_slot().is_some() {
            normalize_single_line(capped_raw)
        } else {
            capped_raw.to_owned()
        };
        // Keep IME preedit ephemeral so committed BufferRev never mutates mid-composition.
        let committed = self.active_input_text().unwrap_or_default();
        let committed_len_u16 = utf16_len(&committed);
        let default_anchor = if let Some(slot) = self.active_text_input_slot() {
            let st = self.ime_state.slot_state_mut(slot, &committed);
            let sel = st.selection_range(&committed);
            byte_to_utf16_offset(&committed, sel.start)..byte_to_utf16_offset(&committed, sel.end)
        } else if self.is_editor_canvas_active() {
            self.editor_primary_selection_utf16()
                .map(|(r, _)| r)
                .unwrap_or(0..0)
        } else {
            committed_len_u16..committed_len_u16
        };

        let committed_range = map_display_range_to_committed(
            range,
            self.ime_state.marked_utf16_range.as_ref(),
            self.ime_state.marked_committed_range.as_ref(),
            committed_len_u16,
        )
        .unwrap_or(default_anchor);

        let start_u16 = committed_range.start;
        let preedit_len = utf16_len(&preedit_text);
        let cursor = new_selected_range.map(|r| (r.start as u32, r.end as u32));
        self.ime_state.preedit = Some(ImePreedit {
            anchor: CharOffset(start_u16 as u64),
            text: preedit_text,
            cursor_range: cursor,
        });
        self.ime_state.marked_committed_range = Some(committed_range);
        self.ime_state.marked_utf16_range = Some(start_u16..start_u16.saturating_add(preedit_len));
        if self.is_editor_canvas_active()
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
        if self.approval_capsule_open {
            return None;
        }
        self.ime_state.last_element_bounds.set(Some(element_bounds));

        if self.is_editor_canvas_active() {
            let doc = self.workspace.active_doc.as_ref()?;
            let max_u16 = doc.buffer.len_utf16().0 as usize;
            let preedit_on_range = self
                .ime_state
                .preedit
                .as_ref()
                .filter(|p| !p.text.is_empty())
                .and_then(|p| {
                    let m = self.ime_state.marked_utf16_range.as_ref()?;
                    (range_utf16.start >= m.start && range_utf16.start <= m.end).then_some((
                        p.text.clone(),
                        m.clone(),
                        self.ime_state.marked_committed_range.clone(),
                    ))
                });
            let (start_line, line_text, sb, eb) =
                if let Some((pre_text, marked, committed_range)) = preedit_on_range {
                    let anchor_u16 = marked.start.min(max_u16) as u64;
                    let anchor_ch = doc
                        .buffer
                        .utf16_to_char(Utf16UnitOffset(anchor_u16))
                        .unwrap_or(CharOffset(0));
                    let anchor_byte = doc.buffer.char_to_byte(anchor_ch).unwrap_or(ByteOffset(0));
                    let (line_idx, col_b) = doc
                        .buffer
                        .byte_to_line_byte_col(anchor_byte)
                        .unwrap_or((0, ByteOffset(0)));
                    let raw_line = doc
                        .buffer
                        .line_byte_range(line_idx)
                        .and_then(|r| doc.buffer.slice_utf8(r).ok())
                        .unwrap_or_default();
                    let base_line = raw_line
                        .strip_suffix("\r\n")
                        .or_else(|| raw_line.strip_suffix('\n'))
                        .unwrap_or(&raw_line);
                    let anchor_col = clamp_char_boundary(base_line, col_b.0 as usize);
                    let replace_end_col = committed_range
                        .as_ref()
                        .map(|cr| {
                            let u16_span = cr.end.saturating_sub(cr.start);
                            let rel_end = utf16_to_byte_offset(&base_line[anchor_col..], u16_span);
                            anchor_col.saturating_add(rel_end).min(base_line.len())
                        })
                        .unwrap_or(anchor_col);
                    let mut virtual_line =
                        String::with_capacity(base_line.len().saturating_add(pre_text.len()));
                    virtual_line.push_str(&base_line[..anchor_col]);
                    virtual_line.push_str(&pre_text);
                    virtual_line.push_str(&base_line[replace_end_col..]);
                    let rel_s = range_utf16.start.saturating_sub(marked.start);
                    let rel_e = range_utf16
                        .end
                        .min(marked.end)
                        .saturating_sub(marked.start)
                        .max(rel_s);
                    let pre_sb = utf16_to_byte_offset(&pre_text, rel_s);
                    let pre_eb = utf16_to_byte_offset(&pre_text, rel_e).max(pre_sb);
                    (
                        line_idx,
                        virtual_line,
                        anchor_col.saturating_add(pre_sb),
                        anchor_col.saturating_add(pre_eb),
                    )
                } else {
                    let s_u16 = range_utf16.start.min(max_u16) as u64;
                    let e_u16 = range_utf16.end.min(max_u16).max(s_u16 as usize) as u64;
                    let s_ch = doc
                        .buffer
                        .utf16_to_char(Utf16UnitOffset(s_u16))
                        .unwrap_or(CharOffset(0));
                    let e_ch = doc
                        .buffer
                        .utf16_to_char(Utf16UnitOffset(e_u16))
                        .unwrap_or(s_ch);
                    let s_byte = doc.buffer.char_to_byte(s_ch).unwrap_or(ByteOffset(0));
                    let e_byte = doc.buffer.char_to_byte(e_ch).unwrap_or(s_byte);
                    let (start_line, start_col_b) = doc
                        .buffer
                        .byte_to_line_byte_col(s_byte)
                        .unwrap_or((0, ByteOffset(0)));
                    let (end_line, end_col_b) = doc
                        .buffer
                        .byte_to_line_byte_col(e_byte)
                        .unwrap_or((start_line, start_col_b));
                    let raw_line = doc
                        .buffer
                        .line_byte_range(start_line)
                        .and_then(|r| doc.buffer.slice_utf8(r).ok())
                        .unwrap_or_default();
                    let line_text = raw_line
                        .strip_suffix("\r\n")
                        .or_else(|| raw_line.strip_suffix('\n'))
                        .unwrap_or(&raw_line)
                        .to_owned();
                    let sb = clamp_char_boundary(&line_text, start_col_b.0 as usize);
                    let eb = if end_line == start_line {
                        clamp_char_boundary(&line_text, end_col_b.0 as usize).max(sb)
                    } else {
                        line_text.len()
                    };
                    (start_line, line_text, sb, eb)
                };
            let vis_row = doc
                .folds
                .buffer_to_visible_line(start_line)
                .or_else(|| {
                    (0..start_line)
                        .rev()
                        .find_map(|ln| doc.folds.buffer_to_visible_line(ln))
                })
                .unwrap_or(0) as usize;
            let first_vis = self.ime_state.editor_first_visible_row();
            let mono = crate::gpui::tokens::resolve_mono_font(self.shell.font_profile());
            let shaped =
                self.ime_state
                    .ensure_shaped_line(&line_text, TERM_FONT_PX, Some(&mono), window);
            let raw_sx = f32::from(shaped.x_for_index(sb));
            let raw_ex = f32::from(shaped.x_for_index(eb));
            let raw_w = f32::from(element_bounds.size.width);
            let raw_h = f32::from(element_bounds.size.height);
            let elem_w = if raw_w.is_finite() {
                raw_w.max(1.0)
            } else {
                1.0
            };
            let elem_h = if raw_h.is_finite() {
                raw_h.max(1.0)
            } else {
                1.0
            };
            let safe_sx = if raw_sx.is_finite() { raw_sx } else { 0.0 };
            let safe_ex = if raw_ex.is_finite() { raw_ex } else { safe_sx };
            let gutter_x = EDITOR_GUTTER_OFFSET_PX.min((elem_w - 2.0).max(0.0));
            let local_sx = (gutter_x + safe_sx).clamp(0.0, (elem_w - 2.0).max(0.0));
            let local_ex = (gutter_x + safe_ex).clamp(local_sx, elem_w);
            let span_w = (local_ex - local_sx)
                .max(1.0)
                .min((elem_w - local_sx).max(1.0));
            let line_h = TERM_LINE_H.min(elem_h);
            let raw_y = if vis_row < first_vis {
                0.0
            } else {
                EDITOR_PAD_TOP_PX + (vis_row.saturating_sub(first_vis) as f32) * TERM_LINE_H
            };
            let local_y = raw_y.clamp(0.0, (elem_h - line_h).max(0.0));
            return Some(Bounds::new(
                point(
                    element_bounds.origin.x + px(local_sx),
                    element_bounds.origin.y + px(local_y),
                ),
                size(px(span_w), px(line_h)),
            ));
        }

        if self.is_terminal_live_active() {
            let (cell_w, line_h) = self.term_metrics_cell().get();
            let (row, col) = self
                .selected_session
                .as_ref()
                .and_then(|sid| self.terminal_emulators.get(sid))
                .map_or((0, 0), |t| t.cursor_position());
            let elem_w = f32::from(element_bounds.size.width).max(1.0);
            let elem_h = f32::from(element_bounds.size.height).max(1.0);
            let cw = cell_w.max(2.0).min(elem_w);
            let lh = line_h.max(TERM_LINE_H).min(elem_h);
            let local_x = (8.0 + (col as f32) * cw).clamp(0.0, (elem_w - cw).max(0.0));
            let local_y = (8.0 + (row as f32) * lh).clamp(0.0, (elem_h - lh).max(0.0));
            return Some(Bounds::new(
                point(
                    element_bounds.origin.x + px(local_x),
                    element_bounds.origin.y + px(local_y),
                ),
                size(px(cw), px(lh)),
            ));
        }

        let committed = self.active_input_text()?;
        let display = self.ime_state.display_with_preedit(&committed);
        let single_line = display.split('\n').next().unwrap_or("");
        let (font_px, scroll_x, mono_family) = match self.active_text_input_slot() {
            Some(slot) => {
                let map = self.ime_state.paint_metrics.borrow();
                match map.get(&slot) {
                    Some(m) => (
                        if m.font_size_px >= 6.0 {
                            m.font_size_px
                        } else {
                            self.ime_state.last_font_size_px.get()
                        },
                        m.scroll_x,
                        m.mono_family.clone(),
                    ),
                    None => (
                        self.ime_state.last_font_size_px.get(),
                        self.ime_state.last_scroll_x.get(),
                        None,
                    ),
                }
            }
            None => (
                self.ime_state.last_font_size_px.get(),
                self.ime_state.last_scroll_x.get(),
                None,
            ),
        };
        let start_byte = utf16_to_byte_offset(single_line, range_utf16.start);
        let end_byte = utf16_to_byte_offset(single_line, range_utf16.end).max(start_byte);
        let line =
            self.ime_state
                .ensure_shaped_line(single_line, font_px, mono_family.as_ref(), window);
        let raw_w = f32::from(element_bounds.size.width);
        let elem_w = if raw_w.is_finite() {
            raw_w.max(1.0)
        } else {
            1.0
        };
        let safe_scroll = if scroll_x.is_finite() { scroll_x } else { 0.0 };
        let raw_sx_val = f32::from(line.x_for_index(start_byte)) - safe_scroll;
        let raw_ex_val = f32::from(line.x_for_index(end_byte)) - safe_scroll;
        let raw_sx = if raw_sx_val.is_finite() {
            raw_sx_val
        } else {
            0.0
        };
        let raw_ex = if raw_ex_val.is_finite() {
            raw_ex_val
        } else {
            raw_sx
        };
        let local_sx = raw_sx.clamp(0.0, (elem_w - 1.0).max(0.0));
        let local_ex = raw_ex.clamp(local_sx, elem_w);
        let span_w = (local_ex - local_sx)
            .max(1.0)
            .min((elem_w - local_sx).max(1.0));
        let line_height = element_bounds.size.height.max(px(font_px.max(12.0)));
        Some(Bounds::new(
            point(
                element_bounds.origin.x + px(local_sx),
                element_bounds.origin.y,
            ),
            size(px(span_w), line_height),
        ))
    }

    fn character_index_for_point(
        &mut self,
        pt: Point<Pixels>,
        window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<usize> {
        if self.approval_capsule_open {
            return None;
        }
        let origin = self
            .ime_state
            .last_element_bounds
            .get()
            .or_else(|| self.ime_state.last_bounds.get())
            .unwrap_or_default()
            .origin;

        if self.is_editor_canvas_active() {
            let doc = self.workspace.active_doc.as_ref()?;
            let total_lines = doc.line_count();
            if total_lines == 0 {
                return Some(0);
            }
            let local_y = (f32::from(pt.y - origin.y) - EDITOR_PAD_TOP_PX).max(0.0);
            let rel_row = (local_y / TERM_LINE_H).floor() as usize;
            let vis_row = self
                .ime_state
                .editor_first_visible_row()
                .saturating_add(rel_row);
            let buf_line = doc
                .folds
                .visible_to_buffer_line(vis_row as u64, total_lines as u64)
                .unwrap_or(total_lines.saturating_sub(1) as u64);
            let line_range = doc.buffer.line_byte_range(buf_line)?;
            let raw_line = doc.buffer.slice_utf8(line_range.clone()).ok()?;
            let line_text = raw_line
                .strip_suffix("\r\n")
                .or_else(|| raw_line.strip_suffix('\n'))
                .unwrap_or(&raw_line)
                .to_owned();
            let mono = crate::gpui::tokens::resolve_mono_font(self.shell.font_profile());
            let local_x = (pt.x - origin.x - px(EDITOR_GUTTER_OFFSET_PX)).max(px(0.0));
            let shaped =
                self.ime_state
                    .ensure_shaped_line(&line_text, TERM_FONT_PX, Some(&mono), window);
            let col_byte = shaped.closest_index_for_x(local_x).min(line_text.len());
            let abs_byte = ByteOffset(line_range.start.0.saturating_add(col_byte as u64));
            let ch = doc.buffer.byte_to_char(abs_byte).ok()?;
            let u16_off = doc.buffer.char_to_utf16(ch).ok()?;
            return Some(u16_off.0 as usize);
        }

        if self.is_terminal_live_active() {
            return Some(0);
        }

        let committed = self.active_input_text()?;
        let display = self.ime_state.display_with_preedit(&committed);
        let single_line = display.split('\n').next().unwrap_or("");
        let (font_px, scroll_x, mono_family) = match self.active_text_input_slot() {
            Some(slot) => {
                let map = self.ime_state.paint_metrics.borrow();
                match map.get(&slot) {
                    Some(m) => (
                        if m.font_size_px >= 6.0 {
                            m.font_size_px
                        } else {
                            self.ime_state.last_font_size_px.get()
                        },
                        m.scroll_x,
                        m.mono_family.clone(),
                    ),
                    None => (
                        self.ime_state.last_font_size_px.get(),
                        self.ime_state.last_scroll_x.get(),
                        None,
                    ),
                }
            }
            None => (
                self.ime_state.last_font_size_px.get(),
                self.ime_state.last_scroll_x.get(),
                None,
            ),
        };
        let local_x = (pt.x - origin.x).max(px(0.0)) + px(scroll_x);
        let line =
            self.ime_state
                .ensure_shaped_line(single_line, font_px, mono_family.as_ref(), window);
        let byte_idx = line.closest_index_for_x(local_x);
        Some(byte_to_utf16_offset(single_line, byte_idx))
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<'_, Self>,
    ) -> Option<usize> {
        let committed = self.active_input_text()?;
        let display = self.ime_state.display_with_preedit(&committed);
        Some(utf16_len(&display))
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
        assert!(sanitize_paste_text("echo \x1b[201~pwn").is_err());
        assert_eq!(
            sanitize_paste_text("AKIAIOSFODNN7EXAMPLE"),
            Err(SurfaceError::SecretBlocked)
        );
    }

    #[test]
    fn srx_text_input_state_navigation_selection_cut_and_scroll() {
        let mut buf = "hello world".to_owned();
        let mut st = SrxTextInputState::default();
        st.sync_with_text(&buf);
        assert_eq!(st.caret, buf.len());

        st.move_left(&buf, false);
        st.move_left(&buf, false);
        assert_eq!(st.caret, 9);
        st.move_left(&buf, true);
        st.move_left(&buf, true);
        assert_eq!(st.selected_text(&buf), Some("or"));

        let cut = st.cut_selection(&mut buf);
        assert_eq!(cut.as_deref(), Some("or"));
        assert_eq!(buf, "hello wld");
        assert_eq!(st.caret, 7);

        assert!(st.insert_str(&mut buf, "OR", 64));
        assert_eq!(buf, "hello wORld");

        st.move_home(&buf, false);
        assert_eq!(st.caret, 0);
        assert!(st.delete_forward(&mut buf));
        assert_eq!(buf, "ello wORld");

        st.move_end(&buf, false);
        assert_eq!(st.caret, buf.len());
        assert!(st.backspace(&mut buf));
        assert_eq!(buf, "ello wORl");

        st.select_all(&buf);
        assert_eq!(st.selected_text(&buf), Some("ello wORl"));

        // Horizontal scroll tracks caret beyond viewport width and recovers from NaN.
        st.ensure_caret_visible(420.0, 500.0, 120.0);
        assert!(st.scroll_x > 290.0);
        st.scroll_x = f32::NAN;
        st.scroll_by_delta(f32::NAN, 500.0, 120.0);
        assert_eq!(st.scroll_x, 0.0);
        st.ensure_caret_visible(f32::NAN, 500.0, f32::NAN);
        assert!(st.scroll_x.is_finite());

        // Single-line input normalizes newlines on insert/paste and handles emoji surrogates.
        assert!(st.insert_str(&mut buf, "a\r\nb\nc🦀", 128));
        assert!(!buf.contains('\n') && !buf.contains('\r'));
        st.move_left(&buf, false);
        assert!(buf.is_char_boundary(st.caret));

        // BiDi override characters are rejected by paste sanitization.
        assert!(sanitize_paste_text("bad\u{202E}rtl").is_err());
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
}
