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
    App, Bounds, ClipboardItem, ContentMask, Context, Element, ElementId, Entity, Font, FontStyle,
    FontWeight, GlobalElementId, InspectorElementId, InteractiveElement, IntoElement, LayoutId,
    MouseButton, MouseDownEvent, MouseMoveEvent, ParentElement, Pixels, ScrollDelta, ScrollEvent,
    ShapedLine, SharedString, StatefulInteractiveElement, Style, Styled, TextAlign, TextRun,
    UnderlineStyle, Window, div, fill, font, point, prelude::FluentBuilder, px, relative, size,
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct WideGlyphKey {
    text: String,
    weight_u16: u16,
    italic: bool,
    color_bits: [u32; 4],
    underline_bits: Option<[u32; 4]>,
}

const MAX_WIDE_GLYPH_CACHE_ENTRIES: usize = 1_024;
const MAX_IME_PREEDIT_BYTES: usize = 256;

/// Cached shaped glyphs and merged background quads for a single terminal row.
pub struct CachedTermRow {
    pub shaped: Option<ShapedLine>,
    pub wide_segments: Vec<(usize, Rc<ShapedLine>)>,
    pub bg_quads: Vec<(usize, usize, Rgba8)>,
}

/// Frame-reused terminal shaping and font-metric cache invalidated by `font_profile_epoch`.
#[derive(Default)]
pub struct TerminalRenderCache {
    metrics_key: Option<(SharedString, u64)>,
    metrics: (f32, f32),
    row_key: Option<TerminalCacheKey>,
    rows: Vec<CachedTermRow>,
    wide_glyph_cache: std::collections::HashMap<WideGlyphKey, Rc<ShapedLine>>,
    hits: u64,
    misses: u64,
    last_epoch: u64,
    last_painted_rows: usize,
    last_painted_ime_preedit: Option<String>,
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

    /// Returns the number of rows rendered inside the element bounds on the last frame.
    #[must_use]
    pub const fn last_painted_rows(&self) -> usize {
        self.last_painted_rows
    }

    /// Returns the inline IME preedit text from the last frame, if any.
    #[must_use]
    pub fn last_painted_ime_preedit(&self) -> Option<&str> {
        self.last_painted_ime_preedit.as_deref()
    }

    /// Clears cached metrics and shaped rows when `font_profile_epoch` advances.
    pub fn invalidate_if_epoch_changed(&mut self, epoch: u64) -> bool {
        if self.last_epoch != epoch {
            self.last_epoch = epoch;
            self.metrics_key = None;
            self.row_key = None;
            self.rows.clear();
            self.wide_glyph_cache.clear();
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

/// Returns the display width (`0`, `1`, or `2`) for a Unicode scalar value.
#[must_use]
pub fn terminal_char_display_width(ch: char) -> usize {
    let cp = ch as u32;
    // Fast path for printable ASCII.
    if (0x20..=0x7E).contains(&cp) {
        return 1;
    }
    // Control codes, non-spacing marks, zero-width joiners, variation selectors, and BiDi marks.
    if cp <= 0x1F
        || (0x7F..=0x9F).contains(&cp)
        || (0x0300..=0x036F).contains(&cp)
        || (0x0483..=0x0489).contains(&cp)
        || (0x0591..=0x05BD).contains(&cp)
        || cp == 0x05BF
        || (0x05C1..=0x05C2).contains(&cp)
        || (0x05C4..=0x05C5).contains(&cp)
        || cp == 0x05C7
        || (0x0610..=0x061A).contains(&cp)
        || (0x064B..=0x065F).contains(&cp)
        || cp == 0x0670
        || (0x06D6..=0x06DC).contains(&cp)
        || (0x06DF..=0x06E4).contains(&cp)
        || (0x06E7..=0x06E8).contains(&cp)
        || (0x06EA..=0x06ED).contains(&cp)
        || (0x0730..=0x074A).contains(&cp)
        || (0x0900..=0x0902).contains(&cp)
        || matches!(cp, 0x093A | 0x093C | 0x094D)
        || (0x0941..=0x0948).contains(&cp)
        || (0x0951..=0x0957).contains(&cp)
        || (0x0962..=0x0963).contains(&cp)
        || cp == 0x0E31
        || (0x0E34..=0x0E3A).contains(&cp)
        || (0x0E47..=0x0E4E).contains(&cp)
        || (0x1160..=0x11FF).contains(&cp)
        || (0x1AB0..=0x1AFF).contains(&cp)
        || (0x1DC0..=0x1DFF).contains(&cp)
        || (0x200B..=0x200F).contains(&cp)
        || (0x2028..=0x202E).contains(&cp)
        || (0x2060..=0x206F).contains(&cp)
        || (0x20D0..=0x20FF).contains(&cp)
        || (0x3099..=0x309A).contains(&cp)
        || (0xFE00..=0xFE0F).contains(&cp)
        || (0xFE20..=0xFE2F).contains(&cp)
        || cp == 0xFEFF
        || (0x1F3FB..=0x1F3FF).contains(&cp)
        || (0xE0001..=0xE007F).contains(&cp)
        || (0xE0100..=0xE01EF).contains(&cp)
    {
        return 0;
    }
    // East Asian Wide CJK ideographs, Hangul, Kana, and wide emoji blocks.
    if (0x1100..=0x115F).contains(&cp)
        || matches!(
            cp,
            0x231A..=0x231B
                | 0x2329..=0x232A
                | 0x23E9..=0x23EC
                | 0x23F0
                | 0x23F3
                | 0x25FD..=0x25FE
                | 0x2614..=0x2615
                | 0x2648..=0x2653
                | 0x267F
                | 0x2693
                | 0x26A1
                | 0x26AA..=0x26AB
                | 0x26BD..=0x26BE
                | 0x26C4..=0x26C5
                | 0x26CE
                | 0x26D4
                | 0x26EA
                | 0x26F2..=0x26F3
                | 0x26F5
                | 0x26FA
                | 0x26FD
                | 0x2705
                | 0x270A..=0x270B
                | 0x2728
                | 0x274C
                | 0x274E
                | 0x2753..=0x2755
                | 0x2757
                | 0x2795..=0x2797
                | 0x27B0
                | 0x27BF
                | 0x2B1B..=0x2B1C
                | 0x2B50
                | 0x2B55
        )
        || (0x2E80..=0x303E).contains(&cp)
        || (0x3041..=0x33FF).contains(&cp)
        || (0x3400..=0x4DBF).contains(&cp)
        || (0x4E00..=0xA4CF).contains(&cp)
        || (0xA960..=0xA97F).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE19).contains(&cp)
        || (0xFE30..=0xFE6F).contains(&cp)
        || (0xFF01..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || matches!(
            cp,
            0x1F004 | 0x1F0CF | 0x1F18E | 0x1F191..=0x1F19A | 0x1F1E6..=0x1F1FF
        )
        || (0x1F200..=0x1F2FF).contains(&cp)
        || (0x1F300..=0x1F64F).contains(&cp)
        || (0x1F680..=0x1F6FF).contains(&cp)
        || (0x1F900..=0x1F9FF).contains(&cp)
        || (0x1FA00..=0x1FAFF).contains(&cp)
        || (0x20000..=0x2FFFD).contains(&cp)
        || (0x30000..=0x3FFFD).contains(&cp)
    {
        return 2;
    }
    1
}

/// Returns the display width in terminal columns for `text`.
#[must_use]
pub fn terminal_str_display_width(text: &str) -> usize {
    text.chars().map(terminal_char_display_width).sum()
}

/// Authoritative cell cluster `(byte_len, col_start, col_width)` in a built row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RowCellCluster {
    byte_len: usize,
    col_start: usize,
    col_width: u8,
}

fn span_clusters(span: &TerminalSpan) -> Vec<(usize, usize, u8)> {
    let total_len = span.text.len();
    if !span.cell_clusters.is_empty() {
        let mut off = 0usize;
        let mut out = Vec::with_capacity(span.cell_clusters.len());
        let mut valid = true;
        for &(blen, w) in &span.cell_clusters {
            let next = off.saturating_add(usize::from(blen));
            if next > total_len || !span.text.is_char_boundary(next) {
                valid = false;
                break;
            }
            out.push((off, next, w.max(1)));
            off = next;
        }
        if valid && off == total_len {
            return out;
        }
    }
    let mut out = Vec::new();
    let mut iter = span.text.char_indices().peekable();
    while let Some((b_start, ch)) = iter.next() {
        let w = u8::try_from(terminal_char_display_width(ch)).unwrap_or(1);
        let mut b_end = b_start + ch.len_utf8();
        while let Some(&(nb, nch)) = iter.peek() {
            if terminal_char_display_width(nch) == 0 {
                b_end = nb + nch.len_utf8();
                let _ = iter.next();
            } else {
                break;
            }
        }
        out.push((b_start, b_end, w));
    }
    out
}

fn build_row_runs_and_bg(
    row: &TerminalRenderRow,
    row_idx: usize,
    ansi: &AnsiTokens,
    is_focused: bool,
    sel_norm: Option<((usize, usize), (usize, usize))>,
    base_font: &Font,
) -> (
    String,
    Vec<TextRun>,
    Vec<(usize, usize, Rgba8)>,
    Vec<RowCellCluster>,
) {
    let mut line_text = String::new();
    let mut builder = RowRunBuilder::new(ansi, is_focused, base_font);
    let mut clusters: Vec<RowCellCluster> = Vec::new();
    let mut col_cursor = 0usize;
    let boundary_row = sel_norm.is_some_and(|((r0, _), (r1, _))| row_idx == r0 || row_idx == r1);

    for span in &row.spans {
        if span.text.is_empty() {
            continue;
        }
        let span_cells = span_clusters(span);
        if !boundary_row {
            let mut span_cols = 0usize;
            for &(bs, be, w) in &span_cells {
                let w_usize = usize::from(w);
                clusters.push(RowCellCluster {
                    byte_len: be.saturating_sub(bs),
                    col_start: col_cursor.saturating_add(span_cols),
                    col_width: w,
                });
                span_cols = span_cols.saturating_add(w_usize);
            }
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
        for &(bs, be, w) in &span_cells {
            let w_usize = usize::from(w);
            let in_sel = if w_usize == 0 {
                seg_sel.unwrap_or_else(|| {
                    is_col_selected(row_idx, col_cursor.saturating_sub(1), sel_norm)
                })
            } else {
                (0..w_usize)
                    .any(|o| is_col_selected(row_idx, col_cursor.saturating_add(o), sel_norm))
            };
            if let Some(prev_sel) = seg_sel
                && prev_sel != in_sel
            {
                builder.push_segment(span, seg_bytes, seg_start_col, seg_cols, prev_sel);
                seg_start_col = col_cursor;
                seg_bytes = 0;
                seg_cols = 0;
            }
            seg_sel = Some(in_sel);
            let slice = &span.text[bs..be];
            line_text.push_str(slice);
            clusters.push(RowCellCluster {
                byte_len: slice.len(),
                col_start: col_cursor,
                col_width: w,
            });
            seg_bytes = seg_bytes.saturating_add(slice.len());
            seg_cols = seg_cols.saturating_add(w_usize);
            col_cursor = col_cursor.saturating_add(w_usize);
        }
        if let Some(final_sel) = seg_sel {
            builder.push_segment(span, seg_bytes, seg_start_col, seg_cols, final_sel);
        }
    }

    let bg_quads = coalesce_bg_quads(&builder.bg_cells);
    (line_text, builder.runs, bg_quads, clusters)
}

/// Splits a wide-glyph row into column-anchored `(col_start, text, runs)` chunks
/// so fallback font advances do not shift later columns off the cell grid.
fn split_wide_row_segments(
    line_text: &str,
    runs: &[TextRun],
    clusters: &[RowCellCluster],
) -> Vec<(usize, String, Vec<TextRun>)> {
    let mut segments: Vec<(usize, String, Vec<TextRun>)> = Vec::new();
    let mut seg_col = 0usize;
    let mut seg_text = String::new();
    let mut seg_runs: Vec<TextRun> = Vec::new();

    let flush = |segments: &mut Vec<(usize, String, Vec<TextRun>)>,
                 seg_col: usize,
                 seg_text: &mut String,
                 seg_runs: &mut Vec<TextRun>| {
        if !seg_text.is_empty() && !seg_runs.is_empty() {
            segments.push((seg_col, std::mem::take(seg_text), std::mem::take(seg_runs)));
        } else {
            seg_text.clear();
            seg_runs.clear();
        }
    };

    let mut run_idx = 0usize;
    let mut run_rem = runs.first().map_or(0, |r| r.len);
    let mut byte_pos = 0usize;

    for cluster in clusters {
        let end = byte_pos
            .saturating_add(cluster.byte_len)
            .min(line_text.len());
        if end <= byte_pos
            || !line_text.is_char_boundary(byte_pos)
            || !line_text.is_char_boundary(end)
        {
            byte_pos = end;
            continue;
        }
        while run_idx < runs.len() && run_rem == 0 {
            run_idx += 1;
            run_rem = runs.get(run_idx).map_or(0, |r| r.len);
        }
        let Some(run) = runs.get(run_idx) else {
            break;
        };
        let slice = &line_text[byte_pos..end];
        let slice_len = slice.len();
        run_rem = run_rem.saturating_sub(slice_len);

        if cluster.col_width > 1 {
            flush(&mut segments, seg_col, &mut seg_text, &mut seg_runs);
            let mut wide_run = run.clone();
            wide_run.len = slice_len;
            segments.push((cluster.col_start, slice.to_owned(), vec![wide_run]));
        } else {
            if seg_text.is_empty() {
                seg_col = cluster.col_start;
            }
            seg_text.push_str(slice);
            if let Some(last) = seg_runs.last_mut()
                && last.font == run.font
                && last.color == run.color
                && last.background_color == run.background_color
                && last.underline == run.underline
                && last.strikethrough == run.strikethrough
            {
                last.len = last.len.saturating_add(slice_len);
            } else {
                let mut sub = run.clone();
                sub.len = slice_len;
                seg_runs.push(sub);
            }
        }
        byte_pos = end;
    }
    flush(&mut segments, seg_col, &mut seg_text, &mut seg_runs);
    segments
}

struct PrepaintImePreedit {
    cur_row: usize,
    cur_col: usize,
    col_width: usize,
    text: String,
    shaped: ShapedLine,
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
    ime_preedit: Option<String>,
    cursor_pos: (usize, usize),
    scroll_offset: usize,
    pad_x: f32,
    pad_y: f32,
    inset_w: f32,
    inset_h: f32,
}

struct TerminalGridPrepaint {
    cell_w: f32,
    line_h: f32,
    ime_preedit: Option<PrepaintImePreedit>,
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
        if w.is_finite() && h.is_finite() && w > self.inset_w && h > self.inset_h {
            let target_cols = ((w - self.inset_w) / cell_w)
                .floor()
                .clamp(MIN_TERM_COLS as f32, MAX_TERM_COLS as f32)
                as u16;
            let target_rows = ((h - self.inset_h) / line_h)
                .floor()
                .clamp(MIN_TERM_ROWS as f32, MAX_TERM_ROWS as f32)
                as u16;
            if !self.kiosk && self.current_dims != Some((target_cols, target_rows)) {
                let entity = self.entity.clone();
                window.defer(cx, move |_window, cx| {
                    entity.update(cx, |this, cx| {
                        this.schedule_debounced_term_resize(target_cols, target_rows, cx);
                    });
                });
            }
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
        let spec = srx_icons::theme::spec_for(self.key.theme_id, self.key.cvd_safe);
        let ansi = spec.ansi();
        if !cache_hit && let Some(raw_rows) = self.pending_rows.take() {
            let mut cached_rows = Vec::with_capacity(raw_rows.len());
            for (row_idx, row) in raw_rows.iter().enumerate() {
                if row.spans.is_empty() {
                    cached_rows.push(CachedTermRow {
                        shaped: None,
                        wide_segments: Vec::new(),
                        bg_quads: Vec::new(),
                    });
                    continue;
                }
                let (line_text, runs, bg_quads, clusters) = build_row_runs_and_bg(
                    row,
                    row_idx,
                    ansi,
                    self.key.is_focused,
                    self.key.sel_norm,
                    &base_font,
                );
                let has_wide = clusters.iter().any(|c| c.col_width > 1);
                if has_wide && !line_text.is_empty() && !runs.is_empty() {
                    let segs = split_wide_row_segments(&line_text, &runs, &clusters);
                    let mut cache_ref = self.cache.borrow_mut();
                    let wide_segments = segs
                        .into_iter()
                        .map(|(col_start, seg_text, seg_runs)| {
                            let shaped_rc = if seg_runs.len() == 1 {
                                let r = &seg_runs[0];
                                let key = WideGlyphKey {
                                    text: seg_text.clone(),
                                    weight_u16: r.font.weight.0 as u16,
                                    italic: r.font.style == FontStyle::Italic,
                                    color_bits: [
                                        r.color.h.to_bits(),
                                        r.color.s.to_bits(),
                                        r.color.l.to_bits(),
                                        r.color.a.to_bits(),
                                    ],
                                    underline_bits: r.underline.and_then(|u| {
                                        u.color.map(|c| {
                                            [
                                                c.h.to_bits(),
                                                c.s.to_bits(),
                                                c.l.to_bits(),
                                                c.a.to_bits(),
                                            ]
                                        })
                                    }),
                                };
                                if let Some(hit) = cache_ref.wide_glyph_cache.get(&key) {
                                    Rc::clone(hit)
                                } else {
                                    let shaped = Rc::new(window.text_system().shape_line(
                                        SharedString::from(seg_text),
                                        px(TERM_FONT_PX),
                                        &seg_runs,
                                        None,
                                    ));
                                    if cache_ref.wide_glyph_cache.len()
                                        >= MAX_WIDE_GLYPH_CACHE_ENTRIES
                                    {
                                        cache_ref.wide_glyph_cache.clear();
                                    }
                                    cache_ref.wide_glyph_cache.insert(key, Rc::clone(&shaped));
                                    shaped
                                }
                            } else {
                                Rc::new(window.text_system().shape_line(
                                    SharedString::from(seg_text),
                                    px(TERM_FONT_PX),
                                    &seg_runs,
                                    None,
                                ))
                            };
                            (col_start, shaped_rc)
                        })
                        .collect();
                    cached_rows.push(CachedTermRow {
                        shaped: None,
                        wide_segments,
                        bg_quads,
                    });
                } else {
                    let shaped = (!line_text.is_empty() && !runs.is_empty()).then(|| {
                        window.text_system().shape_line(
                            SharedString::from(line_text),
                            px(TERM_FONT_PX),
                            &runs,
                            None,
                        )
                    });
                    cached_rows.push(CachedTermRow {
                        shaped,
                        wide_segments: Vec::new(),
                        bg_quads,
                    });
                }
            }
            self.cache
                .borrow_mut()
                .set_rows(self.key.clone(), cached_rows);
        }

        let ime_preedit = if self.scroll_offset == 0
            && let Some(raw_preedit) = self.ime_preedit.as_deref()
        {
            let first_line = raw_preedit.split(['\r', '\n']).next().unwrap_or("");
            let mut cut = first_line.len().min(MAX_IME_PREEDIT_BYTES);
            while cut > 0 && !first_line.is_char_boundary(cut) {
                cut -= 1;
            }
            let single_line = &first_line[..cut];
            if single_line.is_empty() {
                None
            } else {
                let pre_run = TextRun {
                    len: single_line.len(),
                    font: base_font,
                    color: hsla8(ansi.terminal_fg),
                    background_color: None,
                    underline: Some(UnderlineStyle {
                        thickness: px(1.5),
                        color: Some(hsla8(ansi.cursor_bg)),
                        wavy: false,
                    }),
                    strikethrough: None,
                };
                let pre_shaped = window.text_system().shape_line(
                    SharedString::from(single_line.to_owned()),
                    px(TERM_FONT_PX),
                    &[pre_run],
                    None,
                );
                let col_width = terminal_str_display_width(single_line).max(1);
                Some(PrepaintImePreedit {
                    cur_row: self.cursor_pos.0,
                    cur_col: self.cursor_pos.1,
                    col_width,
                    text: single_line.to_owned(),
                    shaped: pre_shaped,
                })
            }
        } else {
            None
        };

        TerminalGridPrepaint {
            cell_w,
            line_h,
            ime_preedit,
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
        let bw = f32::from(bounds.size.width);
        let bh = f32::from(bounds.size.height);
        if !bw.is_finite() || !bh.is_finite() || bw <= 0.0 || bh <= 0.0 {
            let mut cache = self.cache.borrow_mut();
            cache.last_painted_rows = 0;
            cache.last_painted_ime_preedit = None;
            return;
        }
        let spec = srx_icons::theme::spec_for(self.key.theme_id, self.key.cvd_safe);
        let ansi = spec.ansi();
        window.paint_quad(fill(bounds, rgba8(ansi.terminal_bg)));

        let origin_x = bounds.origin.x + px(self.pad_x);
        let origin_y = bounds.origin.y + px(self.pad_y);
        let line_h = prepaint.line_h;
        let cell_w = prepaint.cell_w;
        let mut painted_rows = 0usize;
        let mut painted_preedit: Option<String> = None;

        {
            let cache = self.cache.borrow();
            window.with_content_mask(Some(ContentMask { bounds }), |window| {
                for (row_idx, row) in cache.rows.iter().enumerate() {
                    let y = origin_y + px((row_idx as f32) * line_h);
                    if y >= bounds.bottom() {
                        break;
                    }
                    painted_rows = painted_rows.saturating_add(1);
                    for &(col_start, col_len, color) in &row.bg_quads {
                        let q_x = origin_x + px((col_start as f32) * cell_w);
                        if q_x >= bounds.right() {
                            continue;
                        }
                        let q_bounds = Bounds {
                            origin: point(q_x, y),
                            size: size(px((col_len as f32) * cell_w), px(line_h)),
                        };
                        window.paint_quad(fill(q_bounds, hsla8(color)));
                    }
                }
                for (row_idx, row) in cache.rows.iter().enumerate() {
                    let y = origin_y + px((row_idx as f32) * line_h);
                    if y >= bounds.bottom() {
                        break;
                    }
                    if !row.wide_segments.is_empty() {
                        for (col_start, seg) in &row.wide_segments {
                            let seg_x = origin_x + px((*col_start as f32) * cell_w);
                            if seg_x >= bounds.right() {
                                continue;
                            }
                            let _ = seg.paint(
                                point(seg_x, y),
                                px(line_h),
                                TextAlign::Left,
                                None,
                                window,
                                cx,
                            );
                        }
                    } else if let Some(shaped) = &row.shaped {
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
                if let Some(ref pre) = prepaint.ime_preedit {
                    let pre_y = origin_y + px((pre.cur_row as f32) * line_h);
                    let box_w = px((pre.col_width as f32) * cell_w).max(pre.shaped.width);
                    let raw_x = origin_x + px((pre.cur_col as f32) * cell_w);
                    let max_x = (bounds.right() - box_w).max(origin_x);
                    let pre_x = raw_x.min(max_x);
                    if pre_y < bounds.bottom() && pre_x < bounds.right() {
                        let pre_bounds = Bounds {
                            origin: point(pre_x, pre_y),
                            size: size(box_w, px(line_h)),
                        };
                        window.paint_quad(fill(pre_bounds, rgba8(ansi.terminal_bg)));
                        window.paint_quad(fill(pre_bounds, hsla8(ansi.selection_bg)));
                        let _ = pre.shaped.paint(
                            point(pre_x, pre_y),
                            px(line_h),
                            TextAlign::Left,
                            None,
                            window,
                            cx,
                        );
                        painted_preedit = Some(pre.text.clone());
                    }
                }
            });
        }

        let mut cache = self.cache.borrow_mut();
        cache.last_painted_rows = painted_rows;
        cache.last_painted_ime_preedit = painted_preedit;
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

    let mut tabs = div().flex().flex_row().items_center().gap_1();
    for (idx, sess) in sessions.iter().enumerate() {
        let sid = sess.session_id.clone();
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
                .flex()
                .flex_row()
                .items_center()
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
                        .rounded_full()
                        .bg(rgba8(dot_col)),
                )
                .child(label),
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
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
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
                .gap_2()
                .min_w_0()
                .child(icon("terminal", 13.0, chrome.accent_primary))
                .child(tabs)
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id("pty-btn-new")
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
                .gap_2()
                .child(
                    div()
                        .font_family(mono.clone())
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("{cols}x{rows}")),
                )
                .when(has_selection, |el| {
                    el.child(
                        div()
                            .id("pty-btn-copy")
                            .flex()
                            .flex_row()
                            .items_center()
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
            let ime_preedit = is_focused
                .then(|| view.ime_state.preedit.as_ref().map(|p| p.text.clone()))
                .flatten()
                .filter(|t| !t.is_empty());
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
                    ime_preedit,
                    cursor_pos: term.cursor_position(),
                    scroll_offset: term.scroll_offset(),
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
                        .debug_selector(|| "pty-empty-spawn".to_owned())
                        .px_3()
                        .py_2()
                        .rounded(px(card_r.min(10.0)))
                        .bg(rgba8(chrome.accent_primary))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_on_primary))
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            this.new_terminal_and_focus();
                            cx.notify();
                        }))
                        .child("Start Interactive Shell"),
                )
            })
    };

    let viewport = div()
        .id("pty-live-viewport")
        .debug_selector(|| "pty-live-viewport".to_owned())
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
            let (_, measured_h) = this.term_metrics_cell().get();
            let line_h = if measured_h.is_finite() && measured_h >= 8.0 {
                measured_h
            } else {
                TERM_LINE_H
            };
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
                        let last_col = this
                            .selected_session
                            .as_deref()
                            .and_then(|sid| this.terminal_emulators.get(sid))
                            .map(|term| term.cols().saturating_sub(1))
                            .unwrap_or(0);
                        this.term_selection = Some(((r, 0), (r, last_col)));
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
            if this.term_dragging && ev.pressed_button != Some(MouseButton::Left) {
                if this.finish_terminal_drag() {
                    cx.notify();
                }
                return;
            }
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
                if this.finish_terminal_drag() {
                    cx.notify();
                }
            }),
        )
        .on_mouse_up_out(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                if this.finish_terminal_drag() {
                    cx.notify();
                }
            }),
        )
        .child(grid_body)
        .when(scroll_offset > 0, |el| {
            el.child(
                div()
                    .id("pty-jump-bottom")
                    .debug_selector(|| "pty-jump-bottom".to_owned())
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
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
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
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .h(px(26.0))
        .px_2()
        .bg(chrome_bg)
        .border_b_1()
        .border_color(rgba8(z1_border));
    for (tab, label) in drawer_tabs {
        let active = view.bottom_drawer_tab == tab;
        drawer_bar = drawer_bar.child(
            div()
                .id(SharedString::from(format!("bottom-tab-{label}")))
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
            .flex_1()
            .min_h_0()
            .p_3()
            .gap_1()
            .bg(rgba8(chrome.bg_canvas))
            .text_xs();
        match view.bottom_drawer_tab {
            BottomDrawerTab::Problems => {
                let filter = view.problems_filter_severity;
                let filter_bar = div().flex().flex_row().items_center().gap_1().children(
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
                let chan_bar = div().flex().flex_row().items_center().gap_1().children(
                    chan_names.into_iter().take(6).map(|ch| {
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
                    }),
                );
                let level_bar = div().flex().flex_row().items_center().gap_1().children(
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
                        .items_center()
                        .justify_between()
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
                            .text_color(rgba8(chrome.fg_primary))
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
                            ))
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("task-run-{idx}")))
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
                                .text_color(rgba8(chrome.fg_primary))
                                .child(format!(
                                    "PID {} · {} ({}) · {} KiB{}",
                                    proc_entry.pid,
                                    proc_entry.name,
                                    proc_entry.kind,
                                    proc_entry.rss_kib,
                                    if protected { " · protected" } else { "" }
                                ))
                                .when(!kiosk && !protected, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!("proc-stop-{pid}")))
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
                wide_segments: Vec::new(),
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
                wide_segments: Vec::new(),
                bg_quads: Vec::new(),
            }],
        );
        assert!(cache.has_key(&key_catppuccin));
        assert!(!cache.has_key(&key_nord));
        assert_ne!(key_catppuccin, key_nord);
    }

    #[test]
    fn build_row_runs_and_bg_preserves_wide_cjk_emoji_and_combining_column_spans() {
        use crate::terminal::{TerminalColor, TerminalRenderRow, TerminalSpan};

        let spec = srx_icons::theme::spec_for(ThemeId::SharbhDark, false);
        let ansi = spec.ansi();
        let base_font = font("Menlo");
        // Row: "日本語 🚀 e\u{0301}X" where X is the cursor cell.
        // Expected columns:
        //   '日': 0..2, '本': 2..4, '語': 4..6, ' ': 6..7, '🚀': 7..9, ' ': 9..10,
        //   'e' + '\u{0301}': 10..11 (combining mark width = 0), 'X' (cursor): 11..12.
        let row = TerminalRenderRow {
            spans: vec![
                TerminalSpan {
                    text: "日本語 🚀 e\u{0301}".to_owned(),
                    cell_clusters: Vec::new(),
                    fg: TerminalColor::Default,
                    bg: TerminalColor::Default,
                    bold: false,
                    dim: false,
                    italic: false,
                    underline: false,
                    inverse: false,
                    is_cursor: false,
                },
                TerminalSpan {
                    text: "X".to_owned(),
                    cell_clusters: Vec::new(),
                    fg: TerminalColor::Default,
                    bg: TerminalColor::Default,
                    bold: false,
                    dim: false,
                    italic: false,
                    underline: false,
                    inverse: false,
                    is_cursor: true,
                },
            ],
        };

        let (text, runs, bg_quads, clusters) =
            build_row_runs_and_bg(&row, 0, ansi, true, None, &base_font);
        assert_eq!(text, "日本語 🚀 e\u{0301}X");
        assert_eq!(runs.len(), 2);
        // Cursor background quad starts at col 11 with width 1, not col 9.
        assert_eq!(bg_quads, vec![(11, 1, ansi.cursor_bg)]);

        let segs = split_wide_row_segments(&text, &runs, &clusters);
        assert!(segs.iter().any(|(col, t, _)| *col == 0 && t == "日"));
        assert!(segs.iter().any(|(col, t, _)| *col == 7 && t == "🚀"));
        assert!(
            segs.iter()
                .any(|(col, t, _)| *col == 9 && t == " e\u{0301}X")
        );

        // Selection over '🚀' (cols 7..=8) and 'e'+'\u{0301}' (col 10) on a boundary row.
        let (_, sel_runs, sel_quads, _) =
            build_row_runs_and_bg(&row, 0, ansi, true, Some(((0, 7), (0, 10))), &base_font);
        // Accent mark stays attached to 'e' inside the selected segment (no split).
        assert!(sel_runs.iter().map(|r| r.len).sum::<usize>() == text.len());
        assert_eq!(
            sel_quads,
            vec![(7, 4, ansi.selection_bg), (11, 1, ansi.cursor_bg)]
        );
        // Authoritative cell_clusters from alacritty_terminal preserve ZWJ emoji & Thai marks.
        let zwj = "👨\u{200D}👩\u{200D}👧";
        let thai = "ก\u{0E31}";
        let auth_row = TerminalRenderRow {
            spans: vec![
                TerminalSpan {
                    text: format!("{zwj}{thai}"),
                    cell_clusters: vec![(zwj.len() as u16, 2), (thai.len() as u16, 1)],
                    fg: TerminalColor::Default,
                    bg: TerminalColor::Default,
                    bold: false,
                    dim: false,
                    italic: false,
                    underline: false,
                    inverse: false,
                    is_cursor: false,
                },
                TerminalSpan {
                    text: "Z".to_owned(),
                    cell_clusters: vec![(1, 1)],
                    fg: TerminalColor::Default,
                    bg: TerminalColor::Default,
                    bold: false,
                    dim: false,
                    italic: false,
                    underline: false,
                    inverse: false,
                    is_cursor: true,
                },
            ],
        };
        let (auth_text, auth_runs, auth_bg, auth_clusters) =
            build_row_runs_and_bg(&auth_row, 0, ansi, true, None, &base_font);
        assert_eq!(auth_bg, vec![(3, 1, ansi.cursor_bg)]);
        let auth_segs = split_wide_row_segments(&auth_text, &auth_runs, &auth_clusters);
        assert_eq!(auth_segs.len(), 2);
        assert_eq!(auth_segs[0].0, 0);
        assert_eq!(auth_segs[0].1, zwj);
        assert_eq!(auth_segs[1].0, 2);
        assert_eq!(auth_segs[1].1, format!("{thai}Z"));
        assert_eq!(terminal_char_display_width('日'), 2);
        assert_eq!(terminal_char_display_width('🚀'), 2);
        assert_eq!(terminal_char_display_width('\u{0301}'), 0);
        assert_eq!(terminal_char_display_width('\u{1F3FB}'), 0);
        assert_eq!(terminal_char_display_width('\u{3099}'), 0);
        assert_eq!(terminal_char_display_width('\u{0E31}'), 0);
        assert_eq!(terminal_char_display_width('a'), 1);
    }

    #[test]
    fn scroll_active_terminal_px_uses_measured_line_height() {
        let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
        let mut term = TerminalScreen::new(80, 10);
        for i in 0..40 {
            term.feed(&format!("line-{i}\r\n"));
        }
        view.terminal_emulators.insert("s-scroll".to_owned(), term);
        view.selected_session = Some("s-scroll".to_owned());

        // Set measured line_h = 24.0 (larger than constant TERM_LINE_H = 18.0).
        view.term_metrics_cell().set((8.0, 24.0));
        // 20 px is less than one 24 px line, so scroll_offset must remain 0 (not 1).
        view.scroll_active_terminal_px(20.0);
        let off_20 = view
            .terminal_emulators
            .get("s-scroll")
            .map(TerminalScreen::scroll_offset);
        assert_eq!(off_20, Some(0));

        // Additional 4 px reaches exact 24.0 px -> scrolls exactly 1 line.
        view.scroll_active_terminal_px(4.0);
        let off_24 = view
            .terminal_emulators
            .get("s-scroll")
            .map(TerminalScreen::scroll_offset);
        assert_eq!(off_24, Some(1));

        // Extreme negative finite and NaN deltas do not panic or poison scroll state.
        view.scroll_active_terminal_px(f32::MIN);
        view.scroll_active_terminal_px(f32::NAN);
        view.scroll_active_terminal_px(f32::INFINITY);
        view.scroll_active_terminal_px(24.0);
        let off_after = view
            .terminal_emulators
            .get("s-scroll")
            .map(TerminalScreen::scroll_offset);
        assert_eq!(off_after, Some(1));
    }
}
