//! GPU-rendered monospace terminal pane powered by `alacritty_terminal` and `AnsiTokens`.
//!
//! Paints visible rows through a single batched GPUI [`Element`] (`TerminalGridElement`)
//! with cached `ShapedLine` runs, merged background quads, real `TextSystem` cell metrics,
//! `font_profile_epoch` cache invalidation, and debounced off-prepaint async `SIGWINCH` resize.

use crate::gpui::assets::icon;
use crate::gpui::tokens::{
    TERM_CELL_W_APPROX, TERM_FONT_PX, TERM_LINE_H, hsla8, morph_card_radius_px,
    morph_chip_radius_px, morph_chrome_bg_palette, pane_border_ref, pty_padding_insets_px,
    resolve_mono_font, rgba8, zone1_accent_border_ref,
};
use crate::gpui_app::{BottomDrawerTab, InputTarget, SharbhDesktopView};
use crate::terminal::{
    MAX_TERM_COLS, MAX_TERM_ROWS, MIN_TERM_COLS, MIN_TERM_ROWS, TerminalRenderRow, TerminalScreen,
    TerminalSpan,
};
use gpui::{
    App, Bounds, ClipboardItem, Context, Element, ElementId, Entity, Font, FontStyle, FontWeight,
    GlobalElementId, InspectorElementId, InteractiveElement, IntoElement, LayoutId, MouseButton,
    MouseDownEvent, MouseMoveEvent, ParentElement, Pixels, ScrollDelta, ScrollEvent, ShapedLine,
    SharedString, StatefulInteractiveElement, Style, Styled, TextAlign, TextRun, UnderlineStyle,
    Window, div, fill, font, point, prelude::FluentBuilder, px, relative, size,
};
use srx_icons::theme::{AnsiTokens, Rgba8, ThemeId};
use std::cell::{Cell, RefCell};
use std::panic::Location;
use std::path::Path;
use std::rc::Rc;

/// Inner padding around the terminal cell grid in pixels.
pub const TERM_PAD_PX: f32 = 8.0;
/// Debounce interval for async `CMD_SESSION_RESIZE` updates (`50–75 ms` per Wave 3).
pub const TERM_RESIZE_DEBOUNCE_MS: u64 = 60;

/// Cache key scoping shaped terminal rows and merged background quads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalCacheKey {
    pub session_id: String,
    pub font_profile_epoch: u64,
    pub theme_id: ThemeId,
    pub theme_slug: &'static str,
    pub cvd_safe: bool,
    pub is_focused: bool,
    pub sel_norm: Option<((usize, usize), (usize, usize))>,
    pub cols: usize,
    pub rows: usize,
    pub generation: u64,
}

/// Cached shaped glyphs and merged background quads for a single terminal row.
pub struct CachedTermRow {
    pub shaped: Option<ShapedLine>,
    pub bg_quads: Vec<(usize, usize, Rgba8)>,
}

/// Frame-reused terminal shaping and font-metric cache invalidated by `font_profile_epoch`.
#[derive(Default)]
pub struct TerminalRenderCache {
    metrics_key: Option<(SharedString, u64)>,
    metrics: (f32, f32),
    row_key: Option<TerminalCacheKey>,
    rows: Vec<CachedTermRow>,
    hits: u64,
    misses: u64,
    last_epoch: u64,
}

impl TerminalRenderCache {
    /// Creates an empty terminal render cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of row-cache hits observed.
    #[must_use]
    pub const fn cache_hits(&self) -> u64 {
        self.hits
    }

    /// Returns the number of row-cache misses observed.
    #[must_use]
    pub const fn cache_misses(&self) -> u64 {
        self.misses
    }

    /// Returns the most recent `font_profile_epoch` recorded by this cache.
    #[must_use]
    pub const fn last_font_profile_epoch(&self) -> u64 {
        self.last_epoch
    }

    /// Returns the number of cached rows currently retained.
    #[must_use]
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Clears cached metrics and shaped rows when `font_profile_epoch` advances.
    pub fn invalidate_if_epoch_changed(&mut self, epoch: u64) -> bool {
        if self.last_epoch != epoch {
            self.last_epoch = epoch;
            self.metrics_key = None;
            self.row_key = None;
            self.rows.clear();
            return true;
        }
        false
    }

    /// Returns `true` when the cache already holds shaped rows for `key`.
    #[must_use]
    pub fn has_key(&self, key: &TerminalCacheKey) -> bool {
        self.row_key.as_ref() == Some(key)
    }

    /// Returns cached `(cell_w, line_h)` metrics when `(mono_family, epoch)` matches.
    #[must_use]
    pub fn cached_metrics(&self, mono: &SharedString, epoch: u64) -> Option<(f32, f32)> {
        match &self.metrics_key {
            Some((fam, cached_epoch)) if fam == mono && *cached_epoch == epoch => {
                Some(self.metrics)
            }
            _ => None,
        }
    }

    /// Stores measured `(cell_w, line_h)` metrics for `(mono_family, epoch)`.
    pub fn store_metrics(&mut self, mono: SharedString, epoch: u64, metrics: (f32, f32)) {
        self.last_epoch = epoch;
        self.metrics_key = Some((mono, epoch));
        self.metrics = metrics;
    }

    /// Stores shaped rows for `key`.
    pub fn set_rows(&mut self, key: TerminalCacheKey, rows: Vec<CachedTermRow>) {
        self.last_epoch = key.font_profile_epoch;
        self.row_key = Some(key);
        self.rows = rows;
    }

    /// Records a cache hit without mutating stored rows.
    pub fn record_hit(&mut self) {
        self.hits = self.hits.saturating_add(1);
    }

    /// Records a cache miss.
    pub fn record_miss(&mut self) {
        self.misses = self.misses.saturating_add(1);
    }
}

/// Merges contiguous `(col, Rgba8)` background entries into `(col_start, col_len, Rgba8)` quads.
#[must_use]
pub fn coalesce_bg_quads(cells: &[(usize, Rgba8)]) -> Vec<(usize, usize, Rgba8)> {
    let mut quads: Vec<(usize, usize, Rgba8)> = Vec::new();
    for &(col, color) in cells {
        if let Some(last) = quads.last_mut()
            && last.2 == color
            && last.0.saturating_add(last.1) == col
        {
            last.1 = last.1.saturating_add(1);
            continue;
        }
        quads.push((col, 1, color));
    }
    quads
}

fn scale_alpha(color: Rgba8, factor: f32) -> Rgba8 {
    let a = (f32::from(color.a) * factor).round().clamp(0.0, 255.0) as u8;
    Rgba8 { a, ..color }
}

fn is_col_selected(
    row_idx: usize,
    col: usize,
    sel_norm: Option<((usize, usize), (usize, usize))>,
) -> bool {
    sel_norm.is_some_and(|((r0, c0), (r1, c1))| {
        row_idx >= r0 && row_idx <= r1 && (row_idx > r0 || col >= c0) && (row_idx < r1 || col <= c1)
    })
}

fn resolve_span_colors(
    span: &TerminalSpan,
    ansi: &AnsiTokens,
    is_focused: bool,
    in_sel: bool,
) -> (Rgba8, Rgba8) {
    let (raw_fg, raw_bg) = if span.inverse {
        (
            span.bg.to_bg_rgba8_with_ansi(ansi),
            span.fg.to_fg_rgba8(ansi),
        )
    } else {
        (
            span.fg.to_fg_rgba8(ansi),
            span.bg.to_bg_rgba8_with_ansi(ansi),
        )
    };
    if span.is_cursor {
        if is_focused {
            (ansi.cursor_fg, ansi.cursor_bg)
        } else {
            (raw_fg, ansi.selection_bg)
        }
    } else if in_sel {
        (ansi.terminal_fg, ansi.selection_bg)
    } else {
        (raw_fg, raw_bg)
    }
}

struct RowRunBuilder<'a> {
    ansi: &'a AnsiTokens,
    is_focused: bool,
    base_font: &'a Font,
    runs: Vec<TextRun>,
    bg_cells: Vec<(usize, Rgba8)>,
}

impl<'a> RowRunBuilder<'a> {
    fn new(ansi: &'a AnsiTokens, is_focused: bool, base_font: &'a Font) -> Self {
        Self {
            ansi,
            is_focused,
            base_font,
            runs: Vec::new(),
            bg_cells: Vec::new(),
        }
    }

    fn push_segment(
        &mut self,
        span: &TerminalSpan,
        byte_len: usize,
        col_start: usize,
        col_count: usize,
        in_sel: bool,
    ) {
        if byte_len == 0 {
            return;
        }
        let (raw_fg, bg) = resolve_span_colors(span, self.ansi, self.is_focused, in_sel);
        let fg = if span.dim {
            scale_alpha(raw_fg, 0.55)
        } else {
            raw_fg
        };
        if bg != self.ansi.terminal_bg || span.is_cursor || in_sel {
            for offset in 0..col_count {
                self.bg_cells.push((col_start.saturating_add(offset), bg));
            }
        }
        let mut run_font = self.base_font.clone();
        if span.bold {
            run_font.weight = FontWeight::BOLD;
        }
        if span.italic {
            run_font.style = FontStyle::Italic;
        }
        let underline = span.underline.then(|| UnderlineStyle {
            thickness: px(1.0),
            color: Some(hsla8(fg)),
            wavy: false,
        });
        self.runs.push(TextRun {
            len: byte_len,
            font: run_font,
            color: hsla8(fg),
            background_color: None,
            underline,
            strikethrough: None,
        });
    }
}

fn build_row_runs_and_bg(
    row: &TerminalRenderRow,
    row_idx: usize,
    ansi: &AnsiTokens,
    is_focused: bool,
    sel_norm: Option<((usize, usize), (usize, usize))>,
    base_font: &Font,
) -> (String, Vec<TextRun>, Vec<(usize, usize, Rgba8)>) {
    let mut line_text = String::new();
    let mut builder = RowRunBuilder::new(ansi, is_focused, base_font);
    let mut col_cursor = 0usize;
    let boundary_row = sel_norm.is_some_and(|((r0, _), (r1, _))| row_idx == r0 || row_idx == r1);

    for span in &row.spans {
        if span.text.is_empty() {
            continue;
        }
        if !boundary_row {
            let span_cols = span.text.chars().count();
            let in_sel = is_col_selected(row_idx, col_cursor, sel_norm);
            line_text.push_str(&span.text);
            builder.push_segment(span, span.text.len(), col_cursor, span_cols, in_sel);
            col_cursor = col_cursor.saturating_add(span_cols);
            continue;
        }

        // Split only on selection boundary rows so partial-span highlights stay cell-exact.
        let mut seg_start_col = col_cursor;
        let mut seg_bytes = 0usize;
        let mut seg_cols = 0usize;
        let mut seg_sel: Option<bool> = None;
        for ch in span.text.chars() {
            let in_sel = is_col_selected(row_idx, col_cursor, sel_norm);
            if let Some(prev_sel) = seg_sel
                && prev_sel != in_sel
            {
                builder.push_segment(span, seg_bytes, seg_start_col, seg_cols, prev_sel);
                seg_start_col = col_cursor;
                seg_bytes = 0;
                seg_cols = 0;
            }
            seg_sel = Some(in_sel);
            line_text.push(ch);
            seg_bytes = seg_bytes.saturating_add(ch.len_utf8());
            seg_cols = seg_cols.saturating_add(1);
            col_cursor = col_cursor.saturating_add(1);
        }
        if let Some(final_sel) = seg_sel {
            builder.push_segment(span, seg_bytes, seg_start_col, seg_cols, final_sel);
        }
    }

    let bg_quads = coalesce_bg_quads(&builder.bg_cells);
    (line_text, builder.runs, bg_quads)
}

struct TerminalGridElement {
    id: ElementId,
    cache: Rc<RefCell<TerminalRenderCache>>,
    bounds_cell: Rc<Cell<Option<Bounds<Pixels>>>>,
    metrics_cell: Rc<Cell<(f32, f32)>>,
    entity: Entity<SharbhDesktopView>,
    kiosk: bool,
    mono_family: SharedString,
    key: TerminalCacheKey,
    current_dims: Option<(u16, u16)>,
    pending_rows: Option<Vec<TerminalRenderRow>>,
    pad_x: f32,
    pad_y: f32,
    inset_w: f32,
    inset_h: f32,
}

struct TerminalGridPrepaint {
    cell_w: f32,
    line_h: f32,
}

impl Element for TerminalGridElement {
    type RequestLayoutState = ();
    type PrepaintState = TerminalGridPrepaint;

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
        let style = Style {
            size: size(relative(1.0).into(), relative(1.0).into()),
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
        cx: &mut App,
    ) -> Self::PrepaintState {
        let base_font = font(self.mono_family.clone());
        let epoch = self.key.font_profile_epoch;

        let (cell_w, line_h) = {
            let mut cache = self.cache.borrow_mut();
            cache.invalidate_if_epoch_changed(epoch);
            if let Some(cached) = cache.cached_metrics(&self.mono_family, epoch) {
                cached
            } else {
                let probe_run = TextRun {
                    len: 1,
                    font: base_font.clone(),
                    color: hsla8(Rgba8 {
                        r: 255,
                        g: 255,
                        b: 255,
                        a: 255,
                    }),
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                let sample = window.text_system().shape_line(
                    SharedString::from("M"),
                    px(TERM_FONT_PX),
                    &[probe_run],
                    None,
                );
                let measured_w: f32 = sample.width.into();
                let cell_w = if measured_w >= 4.0 && measured_w.is_finite() {
                    measured_w
                } else {
                    TERM_CELL_W_APPROX
                };
                let ascent: f32 = sample.ascent.into();
                let descent: f32 = sample.descent.into();
                let line_h = (ascent + descent).ceil().max(TERM_LINE_H);
                cache.store_metrics(self.mono_family.clone(), epoch, (cell_w, line_h));
                (cell_w, line_h)
            }
        };

        self.bounds_cell.set(Some(bounds));
        self.metrics_cell.set((cell_w, line_h));

        let w: f32 = bounds.size.width.into();
        let h: f32 = bounds.size.height.into();
        let target_cols = ((w - self.inset_w).max(0.0) / cell_w)
            .floor()
            .clamp(MIN_TERM_COLS as f32, MAX_TERM_COLS as f32) as u16;
        let target_rows = ((h - self.inset_h).max(0.0) / line_h)
            .floor()
            .clamp(MIN_TERM_ROWS as f32, MAX_TERM_ROWS as f32) as u16;
        if !self.kiosk && self.current_dims != Some((target_cols, target_rows)) {
            let entity = self.entity.clone();
            window.defer(cx, move |_window, cx| {
                entity.update(cx, |this, cx| {
                    this.schedule_debounced_term_resize(target_cols, target_rows, cx);
                });
            });
        }

        let cache_hit = {
            let mut cache = self.cache.borrow_mut();
            if cache.has_key(&self.key) {
                cache.record_hit();
                true
            } else {
                cache.record_miss();
                false
            }
        };
        if !cache_hit && let Some(raw_rows) = self.pending_rows.take() {
            let spec = srx_icons::theme::spec_for(self.key.theme_id, self.key.cvd_safe);
            let ansi = spec.ansi();
            let mut cached_rows = Vec::with_capacity(raw_rows.len());
            for (row_idx, row) in raw_rows.iter().enumerate() {
                if row.spans.is_empty() {
                    cached_rows.push(CachedTermRow {
                        shaped: None,
                        bg_quads: Vec::new(),
                    });
                    continue;
                }
                let (line_text, runs, bg_quads) = build_row_runs_and_bg(
                    row,
                    row_idx,
                    ansi,
                    self.key.is_focused,
                    self.key.sel_norm,
                    &base_font,
                );
                let shaped = (!line_text.is_empty() && !runs.is_empty()).then(|| {
                    window.text_system().shape_line(
                        SharedString::from(line_text),
                        px(TERM_FONT_PX),
                        &runs,
                        None,
                    )
                });
                cached_rows.push(CachedTermRow { shaped, bg_quads });
            }
            self.cache
                .borrow_mut()
                .set_rows(self.key.clone(), cached_rows);
        }

        TerminalGridPrepaint { cell_w, line_h }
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
        let spec = srx_icons::theme::spec_for(self.key.theme_id, self.key.cvd_safe);
        let ansi = spec.ansi();
        window.paint_quad(fill(bounds, rgba8(ansi.terminal_bg)));

        let origin_x = bounds.origin.x + px(self.pad_x);
        let origin_y = bounds.origin.y + px(self.pad_y);
        let cache = self.cache.borrow();
        let line_h = prepaint.line_h;
        let cell_w = prepaint.cell_w;

        for (row_idx, row) in cache.rows.iter().enumerate() {
            let y = origin_y + px((row_idx as f32) * line_h);
            for &(col_start, col_len, color) in &row.bg_quads {
                let q_bounds = Bounds {
                    origin: point(origin_x + px((col_start as f32) * cell_w), y),
                    size: size(px((col_len as f32) * cell_w), px(line_h)),
                };
                window.paint_quad(fill(q_bounds, hsla8(color)));
            }
        }
        for (row_idx, row) in cache.rows.iter().enumerate() {
            if let Some(shaped) = &row.shaped {
                let y = origin_y + px((row_idx as f32) * line_h);
                let _ = shaped.paint(
                    point(origin_x, y),
                    px(line_h),
                    TextAlign::Left,
                    None,
                    window,
                    cx,
                );
            }
        }
    }
}

/// Renders the live interactive terminal pane via one batched GPUI [`Element`].
pub fn render_terminal_pane(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let cvd_safe = view.shell.is_cvd_safe();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let ansi = spec.ansi();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let chrome_bg = morph_chrome_bg_palette(spec, intent);
    let z1_border = zone1_accent_border_ref(theme_id, chrome, intent);
    let kiosk = view.shell.is_kiosk_tv();
    let is_focused = view.active_input == InputTarget::TerminalLive;
    let sessions = &view.shell.live_state().sessions;
    let selected = view.selected_session.clone();
    let mono = resolve_mono_font(view.shell.font_profile());
    let font_profile_epoch = view.shell.font_profile_epoch();

    let mut tabs = div()
        .id("pty-tabs-scroll")
        .debug_selector(|| "pty-tabs-scroll".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .flex_1()
        .min_w_0()
        .overflow_x_scroll()
        .track_scroll(&view.pty_tab_scroll)
        .gap_1();
    for (idx, sess) in sessions.iter().enumerate() {
        let sid = sess.session_id.clone();
        let sid_dbg = sess.session_id.clone();
        let is_sel = selected.as_deref() == Some(sess.session_id.as_str());
        let label = view
            .terminal_emulators
            .get(&sess.session_id)
            .map(TerminalScreen::title)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                let short = Path::new(&sess.program)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("sh");
                format!("{short} #{}", idx + 1)
            });
        let dot_col = if sess.alive {
            chrome.status_pass
        } else {
            chrome.fg_muted
        };
        tabs = tabs.child(
            div()
                .id(SharedString::from(format!("pty-tab-{}", sess.session_id)))
                .debug_selector(move || format!("pty-tab-{sid_dbg}"))
                .flex()
                .flex_row()
                .items_center()
                .flex_shrink_0()
                .max_w(px(160.0))
                .overflow_hidden()
                .gap_2()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8(if is_sel {
                    ansi.terminal_bg
                } else {
                    chrome.bg_recessed
                }))
                .when(is_sel, |el| {
                    el.border_b_2().border_color(rgba8(chrome.accent_primary))
                })
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .when(is_sel, |el| el.font_weight(FontWeight::SEMIBOLD))
                .text_color(rgba8(if is_sel {
                    chrome.fg_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_session_and_focus(sid.clone());
                    cx.notify();
                }))
                .child(
                    div()
                        .w(px(6.0))
                        .h(px(6.0))
                        .flex_shrink_0()
                        .rounded_full()
                        .bg(rgba8(dot_col)),
                )
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child(label),
                ),
        );
    }

    let (cols, rows, scroll_offset) = view
        .selected_session
        .as_deref()
        .and_then(|sid| view.terminal_emulators.get(sid))
        .map(|t| (t.cols(), t.rows(), t.scroll_offset()))
        .unwrap_or((120, 28, 0));

    let has_selection = view.term_selection.is_some();
    let header = div()
        .id("pty-header")
        .debug_selector(|| "pty-header".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .flex_shrink_0()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .gap_2()
        .h(px(32.0))
        .px_2()
        .bg(chrome_bg)
        .border_b_1()
        .border_color(rgba8(z1_border))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .gap_2()
                .child(icon("terminal", 13.0, chrome.accent_primary))
                .child(tabs)
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id("pty-btn-new")
                            .debug_selector(|| "pty-btn-new".to_owned())
                            .flex_shrink_0()
                            .p_1()
                            .rounded(px(chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.new_terminal_and_focus();
                                cx.notify();
                            }))
                            .child(icon("plus", 12.0, chrome.fg_secondary)),
                    )
                }),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .flex_shrink_0()
                .gap_2()
                .child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .font_family(mono.clone())
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("{cols}x{rows}")),
                )
                .when(has_selection, |el| {
                    el.child(
                        div()
                            .id("pty-btn-copy")
                            .debug_selector(|| "pty-btn-copy".to_owned())
                            .flex()
                            .flex_row()
                            .items_center()
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .gap_1()
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(text) = this.copy_terminal_selection() {
                                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                                }
                                cx.notify();
                            }))
                            .child(icon("copy", 11.0, chrome.accent_primary))
                            .child("Copy"),
                    )
                })
                .child(
                    div()
                        .id("pty-btn-clear")
                        .debug_selector(|| "pty-btn-clear".to_owned())
                        .flex_shrink_0()
                        .p_1()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.clear_selected_session_output();
                            cx.notify();
                        }))
                        .child(icon("trash", 12.0, chrome.fg_muted)),
                )
                .when(!kiosk && selected.is_some(), |el| {
                    el.child(
                        div()
                            .id("pty-btn-kill")
                            .debug_selector(|| "pty-btn-kill".to_owned())
                            .flex_shrink_0()
                            .p_1()
                            .rounded(px(chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.kill_selected_session();
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(icon("x", 12.0, chrome.status_fail)),
                    )
                }),
        );

    let sel_norm = view
        .term_selection
        .map(|(a, b)| if a <= b { (a, b) } else { (b, a) });

    let grid_body = if let Some(sid) = &view.selected_session {
        if let Some(term) = view.terminal_emulators.get(sid) {
            let key = TerminalCacheKey {
                session_id: sid.clone(),
                font_profile_epoch,
                theme_id: view.shell.theme_id(),
                theme_slug: view.shell.theme_ref().slug(),
                cvd_safe,
                is_focused,
                sel_norm,
                cols: term.cols(),
                rows: term.rows(),
                generation: term.generation(),
            };
            let pending_rows = if view.term_render_cache_handle().borrow().has_key(&key) {
                None
            } else {
                Some(term.visible_rows(term.rows()))
            };
            let (pad_x, pad_y, inset_w, inset_h) =
                pty_padding_insets_px(view.effective_density_metrics());
            div()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .size_full()
                .child(TerminalGridElement {
                    id: ElementId::Name(SharedString::from(format!("pty-grid-{sid}"))),
                    cache: view.term_render_cache_handle(),
                    bounds_cell: view.term_bounds_cell(),
                    metrics_cell: view.term_metrics_cell(),
                    entity: cx.entity().clone(),
                    kiosk,
                    mono_family: mono.clone(),
                    key,
                    current_dims: view.recorded_term_dims(sid),
                    pending_rows,
                    pad_x,
                    pad_y,
                    inset_w,
                    inset_h,
                })
        } else {
            div()
                .p_2()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("Shell connected. Type a command...")
        }
    } else {
        div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .flex_1()
            .gap_3()
            .child(icon("terminal", 24.0, chrome.fg_muted))
            .child(div().text_xs().text_color(rgba8(chrome.fg_muted)).child(
                if view.shell.live_state().connected {
                    "No active shell session"
                } else {
                    "Daemon offline - start srxd or press Cmd+K"
                },
            ))
            .when(!kiosk && view.shell.live_state().connected, |el| {
                el.child(
                    div()
                        .id("pty-empty-spawn")
                        .px_3()
                        .py_2()
                        .rounded(px(card_r.min(10.0)))
                        .bg(rgba8(chrome.accent_primary))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_on_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.new_terminal_and_focus();
                            cx.notify();
                        }))
                        .child("Start Interactive Shell"),
                )
            })
    };

    let viewport = div()
        .id("pty-live-viewport")
        .relative()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .bg(rgba8(ansi.terminal_bg))
        .font_family(mono)
        .text_size(px(TERM_FONT_PX))
        .text_color(rgba8(ansi.terminal_fg))
        .cursor_text()
        .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
            let (_, line_h) = this.term_metrics_cell().get();
            let dy_px: f32 = match ev.delta {
                ScrollDelta::Lines(p) => p.y * line_h * 3.0,
                ScrollDelta::Pixels(p) => p.y.into(),
            };
            this.scroll_active_terminal_px(dy_px);
            cx.notify();
        }))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                if !this.shell.is_kiosk_tv() {
                    if this.selected_session.is_none() && this.shell.live_state().connected {
                        let _ = this.spawn_shell_session();
                    }
                    let _ = this.focus_input(InputTarget::TerminalLive);
                }
                if let Some((r, c)) = this.pixel_to_term_cell(ev.position) {
                    if ev.click_count >= 3 {
                        this.term_selection = Some(((r, 0), (r, 399)));
                        this.term_dragging = false;
                    } else if ev.click_count == 2 {
                        if let Some(sid) = &this.selected_session
                            && let Some(term) = this.terminal_emulators.get(sid)
                        {
                            this.term_selection = Some(term.word_bounds_at(r, c));
                        }
                        this.term_dragging = false;
                    } else {
                        this.term_selection = Some(((r, c), (r, c)));
                        this.term_dragging = true;
                    }
                }
                cx.notify();
            }),
        )
        .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
            if this.term_dragging
                && let Some((anchor, _)) = this.term_selection
                && let Some(cell) = this.pixel_to_term_cell(ev.position)
            {
                this.term_selection = Some((anchor, cell));
                cx.notify();
            }
        }))
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                if this.term_dragging {
                    this.term_dragging = false;
                    if let Some((a, b)) = this.term_selection
                        && a == b
                    {
                        this.term_selection = None;
                    }
                    cx.notify();
                }
            }),
        )
        .child(grid_body)
        .when(scroll_offset > 0, |el| {
            el.child(
                div()
                    .id("pty-jump-bottom")
                    .absolute()
                    .bottom_2()
                    .right_3()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .px_2()
                    .py_1()
                    .rounded(px(card_r.min(10.0)))
                    .bg(rgba8(chrome.accent_primary))
                    .text_xs()
                    .text_color(rgba8(chrome.accent_on_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.snap_active_terminal_bottom();
                        cx.notify();
                    }))
                    .child(icon("arrow-down", 11.0, chrome.accent_on_primary))
                    .child(format!("{scroll_offset} lines")),
            )
        });

    let drawer_tabs: [(BottomDrawerTab, &str); 6] = [
        (BottomDrawerTab::Terminal, "Terminal"),
        (BottomDrawerTab::Problems, "Problems"),
        (BottomDrawerTab::Output, "Output"),
        (BottomDrawerTab::DebugConsole, "Debug Console"),
        (BottomDrawerTab::Tasks, "Tasks"),
        (BottomDrawerTab::Processes, "Processes"),
    ];
    let mut drawer_bar = div()
        .id("pty-drawer-bar")
        .debug_selector(|| "pty-drawer-bar".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .flex_shrink_0()
        .w_full()
        .min_w_0()
        .gap_1()
        .h(px(26.0))
        .px_2()
        .overflow_x_scroll()
        .track_scroll(&view.drawer_tab_scroll)
        .bg(chrome_bg)
        .border_b_1()
        .border_color(rgba8(z1_border));
    for (tab, label) in drawer_tabs {
        let active = view.bottom_drawer_tab == tab;
        drawer_bar = drawer_bar.child(
            div()
                .id(SharedString::from(format!("bottom-tab-{label}")))
                .debug_selector(move || format!("bottom-tab-{label}"))
                .flex_shrink_0()
                .whitespace_nowrap()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .text_xs()
                .when(active, |el| {
                    el.font_weight(FontWeight::SEMIBOLD)
                        .bg(rgba8(chrome.bg_selection))
                })
                .text_color(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.bottom_drawer_tab = tab;
                    cx.notify();
                }))
                .child(label),
        );
    }

    if view.bottom_drawer_tab != BottomDrawerTab::Terminal {
        let mut body = div()
            .flex()
            .flex_col()
            .w_full()
            .min_w_0()
            .flex_1()
            .min_h_0()
            .p_3()
            .gap_1()
            .bg(rgba8(chrome.bg_canvas))
            .text_xs();
        match view.bottom_drawer_tab {
            BottomDrawerTab::Problems => {
                let filter = view.problems_filter_severity;
                let filter_bar = div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .min_w_0()
                    .gap_1()
                    .children(
                        [(0u8, "All"), (1u8, "Errors"), (2u8, "Warnings")]
                            .into_iter()
                            .map(|(sev, lbl)| {
                                let active = filter == sev;
                                div()
                                    .id(SharedString::from(format!("prob-filter-{lbl}")))
                                    .px_2()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(if active {
                                        chrome.bg_selection
                                    } else {
                                        chrome.bg_elevated
                                    }))
                                    .text_color(rgba8(if active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.problems_filter_severity = sev;
                                        cx.notify();
                                    }))
                                    .child(lbl)
                            }),
                    );
                body = body.child(filter_bar);
                let active_rel = view
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| d.rel_path.clone());
                let diags: Vec<_> = view
                    .shell
                    .ide()
                    .lsp_overlay
                    .diagnostics
                    .iter()
                    .filter(|d| match filter {
                        1 => d.severity <= 1,
                        2 => d.severity == 2,
                        _ => true,
                    })
                    .take(24)
                    .collect();
                if diags.is_empty() {
                    body = body.child(
                        div()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("No LSP problems matching filter."),
                    );
                } else {
                    for (idx, d) in diags.into_iter().enumerate() {
                        let d_path = d.path.clone();
                        let d_line = d.line as usize;
                        let can_jump = active_rel.as_deref() == Some(d_path.as_str());
                        body = body.child(
                            div()
                                .id(SharedString::from(format!("prob-row-{idx}")))
                                .text_color(rgba8(if d.severity <= 1 {
                                    chrome.status_fail
                                } else {
                                    chrome.status_warn
                                }))
                                .when(can_jump, |el| {
                                    el.cursor_pointer().on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            let res = this.select_editor_line(d_line);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        },
                                    ))
                                })
                                .child(format!(
                                    "{}:{}:{} {}",
                                    d.path,
                                    d.line + 1,
                                    d.character + 1,
                                    d.message
                                )),
                        );
                    }
                }
            }
            BottomDrawerTab::Output => {
                let out = &view.shell.subsystems().output;
                let chan_names: Vec<String> = out.channels.keys().cloned().collect();
                let chan_bar = div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .min_w_0()
                    .gap_1()
                    .children(chan_names.into_iter().take(6).map(|ch| {
                        let active = out.active_channel == ch;
                        let ch_click = ch.clone();
                        div()
                            .id(SharedString::from(format!("out-ch-{ch}")))
                            .px_2()
                            .rounded(px(chip_r))
                            .bg(rgba8(if active {
                                chrome.bg_selection
                            } else {
                                chrome.bg_elevated
                            }))
                            .text_color(rgba8(if active {
                                chrome.accent_primary
                            } else {
                                chrome.fg_muted
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.shell.subsystems_mut().output.active_channel =
                                    ch_click.clone();
                                cx.notify();
                            }))
                            .child(ch)
                    }));
                let level_bar = div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .flex_shrink_0()
                    .gap_1()
                    .children(
                        [
                            (crate::subsystems::OutputLogLevel::Trace, "Trace"),
                            (crate::subsystems::OutputLogLevel::Info, "Info"),
                            (crate::subsystems::OutputLogLevel::Warn, "Warn"),
                            (crate::subsystems::OutputLogLevel::Error, "Error"),
                        ]
                        .into_iter()
                        .map(|(lvl, lbl)| {
                            let active = out.min_level == lvl;
                            div()
                                .id(SharedString::from(format!("out-lvl-{lbl}")))
                                .px_1()
                                .rounded(px(chip_r))
                                .text_color(rgba8(if active {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_muted
                                }))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.shell.subsystems_mut().output.min_level = lvl;
                                    cx.notify();
                                }))
                                .child(lbl)
                        }),
                    );
                body = body.child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .min_w_0()
                        .gap_1()
                        .child(chan_bar)
                        .child(level_bar),
                );
                let lines = out.visible_lines();
                if lines.is_empty() {
                    body = body.child(
                        div()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("No output lines recorded."),
                    );
                } else {
                    for line in lines.into_iter().rev().take(24) {
                        body = body.child(
                            div()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(format!("[{:?}] {}", line.level, line.text)),
                        );
                    }
                }
            }
            BottomDrawerTab::DebugConsole => {
                let lines = &view.shell.subsystems().debug.console_lines;
                if lines.is_empty() {
                    body = body.child(
                        div()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("Debug console empty (outputs are secret-scrubbed)."),
                    );
                } else {
                    for line in lines.iter().rev().take(24) {
                        body = body.child(
                            div()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(line.clone()),
                        );
                    }
                }
            }
            BottomDrawerTab::Tasks => {
                let tasks = &view.shell.subsystems().tasks;
                body = body.child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(if tasks.workspace_trusted {
                            chrome.status_pass
                        } else {
                            chrome.status_warn
                        }))
                        .child(if tasks.workspace_trusted {
                            "Tasks (Workspace Trusted)"
                        } else {
                            "Tasks (Restricted Mode — execution blocked)"
                        }),
                );
                for (idx, task) in tasks.tasks.iter().take(24).enumerate() {
                    let lbl_run = task.label.clone();
                    body = body.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .min_w_0()
                            .overflow_hidden()
                            .gap_2()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(format!(
                                        "{} [{}] · {}{}",
                                        task.label,
                                        task.group,
                                        task.source,
                                        if task.auto_run_denied {
                                            " · review required"
                                        } else {
                                            ""
                                        }
                                    )),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("task-run-{idx}")))
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .px_2()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_elevated))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.check_or_run_ui_task(&lbl_run);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Run"),
                                )
                            }),
                    );
                }
            }
            BottomDrawerTab::Processes => {
                let procs = &view.shell.subsystems().processes.processes;
                if procs.is_empty() {
                    body = body.child(
                        div()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("No managed worker processes registered."),
                    );
                } else {
                    for proc_entry in procs.iter().take(24) {
                        let pid = proc_entry.pid;
                        let protected = proc_entry.protected_daemon;
                        body = body.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .min_w_0()
                                .overflow_hidden()
                                .gap_2()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .child(format!(
                                            "PID {} · {} ({}) · {} KiB{}",
                                            proc_entry.pid,
                                            proc_entry.name,
                                            proc_entry.kind,
                                            proc_entry.rss_kib,
                                            if protected { " · protected" } else { "" }
                                        )),
                                )
                                .when(!kiosk && !protected, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!("proc-stop-{pid}")))
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .px_2()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_elevated))
                                            .text_color(rgba8(chrome.status_fail))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.terminate_ui_process(pid);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Stop"),
                                    )
                                }),
                        );
                    }
                }
            }
            BottomDrawerTab::Terminal => {}
        }
        return div()
            .id("pty-pane")
            .debug_selector(|| "pty-pane".to_owned())
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_canvas))
            .border_1()
            .border_color(rgba8(pane_border_ref(is_focused, theme_id, chrome)))
            .overflow_hidden()
            .child(drawer_bar)
            .child(body);
    }

    div()
        .id("pty-pane")
        .debug_selector(|| "pty-pane".to_owned())
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .rounded(px(card_r))
        .bg(rgba8(ansi.terminal_bg))
        .border_1()
        .border_color(rgba8(pane_border_ref(is_focused, theme_id, chrome)))
        .overflow_hidden()
        .child(drawer_bar)
        .child(header)
        .child(viewport)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesce_bg_quads_merges_adjacent_matching_runs() {
        let red = Rgba8 {
            r: 200,
            g: 10,
            b: 10,
            a: 255,
        };
        let blue = Rgba8 {
            r: 10,
            g: 10,
            b: 200,
            a: 255,
        };
        let quads = coalesce_bg_quads(&[(2, red), (3, red), (4, red), (5, blue), (8, blue)]);
        assert_eq!(quads, vec![(2, 3, red), (5, 1, blue), (8, 1, blue)]);
    }

    #[test]
    fn terminal_render_cache_invalidates_on_font_profile_epoch_change() {
        let mut cache = TerminalRenderCache::new();
        let fam = SharedString::from("Menlo");
        cache.store_metrics(fam.clone(), 0, (7.5, 18.0));
        let key0 = TerminalCacheKey {
            session_id: "s1".to_owned(),
            font_profile_epoch: 0,
            theme_id: ThemeId::SharbhDark,
            theme_slug: "sharbh-dark",
            cvd_safe: false,
            is_focused: true,
            sel_norm: None,
            cols: 80,
            rows: 24,
            generation: 1,
        };
        cache.set_rows(
            key0.clone(),
            vec![CachedTermRow {
                shaped: None,
                bg_quads: Vec::new(),
            }],
        );
        assert!(cache.has_key(&key0));
        assert_eq!(cache.cached_metrics(&fam, 0), Some((7.5, 18.0)));
        assert!(!cache.invalidate_if_epoch_changed(0));
        assert!(cache.invalidate_if_epoch_changed(1));
        assert_eq!(cache.last_font_profile_epoch(), 1);
        assert_eq!(cache.row_count(), 0);
        assert!(!cache.has_key(&key0));
        assert_eq!(cache.cached_metrics(&fam, 0), None);
    }

    #[test]
    fn terminal_render_cache_invalidates_on_community_theme_slug_change() {
        let mut cache = TerminalRenderCache::new();
        let key_catppuccin = TerminalCacheKey {
            session_id: "s1".to_owned(),
            font_profile_epoch: 0,
            theme_id: ThemeId::SharbhDark,
            theme_slug: "catppuccin-mocha",
            cvd_safe: false,
            is_focused: true,
            sel_norm: None,
            cols: 80,
            rows: 24,
            generation: 1,
        };
        let key_nord = TerminalCacheKey {
            theme_slug: "nord",
            ..key_catppuccin.clone()
        };
        cache.set_rows(
            key_catppuccin.clone(),
            vec![CachedTermRow {
                shaped: None,
                bg_quads: Vec::new(),
            }],
        );
        assert!(cache.has_key(&key_catppuccin));
        assert!(!cache.has_key(&key_nord));
        assert_ne!(key_catppuccin, key_nord);
    }
}
