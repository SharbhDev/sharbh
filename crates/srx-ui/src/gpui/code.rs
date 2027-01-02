//! Syntax-highlighted multi-tab code pane rendered with `StyledText` and `SyntaxTokens`.

use crate::gpui::assets::{file_icon, icon};
use crate::gpui::tokens::{
    TERM_FONT_PX, hsla8, morph_card_radius_px, morph_chip_radius_px,
    morph_chrome_bg_palette_opacity, resolve_mono_font, rgba8, surface_pane_border_ref,
    zone1_accent_border_ref,
};
use crate::gpui::widgets::SrxTextInput;
use crate::gpui_app::{InputTarget, SharbhDesktopView};
use crate::security::DropPasteGuard;
use crate::workspace::GutterMarkKind;
use gpui::{
    AnyElement, Context, FontStyle, FontWeight, HighlightStyle, InteractiveElement, IntoElement,
    MouseButton, MouseDownEvent, MouseMoveEvent, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, StyledText, UnderlineStyle, canvas, div,
    prelude::FluentBuilder, px, relative, uniform_list,
};
use srx_editor::{BufferRev, TextBuffer};
use std::collections::{BTreeMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::ops::Range;

/// Maximum cached `(rel_path, BufferRev, annotations_rev)` line-decoration maps.
pub const MAX_DECORATION_CACHE_ENTRIES: usize = 64;

/// Returns `true` when `rel_path` has a previewable document or media extension.
pub(crate) fn is_previewable_rel_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    [
        ".md",
        ".markdown",
        ".pdf",
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".svg",
        ".html",
        ".htm",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// Blends ~7% of `fg_primary` into `code_bg` for a subtle neutral active-line band.
pub(crate) fn subtle_active_line_bg(
    code_bg: srx_icons::theme::Rgba8,
    fg_primary: srx_icons::theme::Rgba8,
) -> srx_icons::theme::Rgba8 {
    let blend = |bg: u8, fg: u8| -> u8 {
        ((u16::from(bg) * 237 + u16::from(fg) * 18) / 255) as u8
    };
    srx_icons::theme::Rgba8 {
        r: blend(code_bg.r, fg_primary.r),
        g: blend(code_bg.g, fg_primary.g),
        b: blend(code_bg.b, fg_primary.b),
        a: code_bg.a,
    }
}

/// Estimates the 0-based character column from a click X coordinate inside the code viewport.
pub(crate) fn estimate_clicked_editor_col(
    click_x_px: f32,
    text_origin_x_px: f32,
    char_advance_px: f32,
) -> usize {
    if char_advance_px <= 0.0 || !click_x_px.is_finite() || !text_origin_x_px.is_finite() {
        return 0;
    }
    let rel = (click_x_px - text_origin_x_px).max(0.0);
    (rel / char_advance_px).round().max(0.0) as usize
}

/// Computes `(font_px, row_h_px, char_advance_px)` from Zed font size and line-height settings.
pub(crate) fn compute_editor_line_metrics(
    font_size_pt: u16,
    line_height: srx_kit::ZedLineHeight,
) -> (f32, f32, f32) {
    let font_px = f32::from(font_size_pt.clamp(8, 36));
    let mult = match line_height {
        srx_kit::ZedLineHeight::Comfortable => 1.618,
        srx_kit::ZedLineHeight::Standard => 1.3,
        srx_kit::ZedLineHeight::CustomHundredths(h) => f32::from(h.clamp(100, 300)) / 100.0,
    };
    let row_h_px = (font_px * mult).round().max(font_px + 4.0);
    let char_advance_px = (font_px * 0.60).max(5.0);
    (font_px, row_h_px, char_advance_px)
}

/// Computes UTF-8 byte selection ranges and 0-based caret columns intersecting a single line.
pub(crate) fn line_selections_and_carets(
    line_start_char: u64,
    line_text: &str,
    selections: &[srx_editor::CursorSelection],
) -> (Vec<Range<usize>>, Vec<usize>) {
    let line_char_len = line_text.chars().count() as u64;
    let line_end_char = line_start_char.saturating_add(line_char_len);
    let char_to_byte = |rel_char: usize| -> usize {
        line_text
            .char_indices()
            .nth(rel_char)
            .map(|(b, _)| b)
            .unwrap_or(line_text.len())
    };
    let mut sel_ranges = Vec::new();
    let mut caret_cols = Vec::new();
    for sel in selections {
        if sel.head.0 >= line_start_char && sel.head.0 <= line_end_char {
            caret_cols.push((sel.head.0 - line_start_char) as usize);
        }
        let (s, e) = sel.ordered();
        if e.0 > s.0 && e.0 > line_start_char && s.0 < line_end_char {
            let s_rel = s.0.saturating_sub(line_start_char).min(line_char_len) as usize;
            let e_rel = e.0.saturating_sub(line_start_char).min(line_char_len) as usize;
            let bs = char_to_byte(s_rel);
            let be = char_to_byte(e_rel);
            if be > bs {
                sel_ranges.push(bs..be);
            }
        }
    }
    sel_ranges.sort_by_key(|r| (r.start, r.end));
    caret_cols.sort_unstable();
    caret_cols.dedup();
    (sel_ranges, caret_cols)
}

/// Splits and merges syntax highlights with selection background spans so output ranges are
/// strictly ascending, non-overlapping, and preserve underlying foreground colors.
pub(crate) fn overlay_selection_highlights(
    base: Vec<(Range<usize>, HighlightStyle)>,
    sel_ranges: &[Range<usize>],
    sel_bg: gpui::Hsla,
) -> Vec<(Range<usize>, HighlightStyle)> {
    if sel_ranges.is_empty() {
        return base;
    }
    let mut pts =
        Vec::with_capacity(base.len().saturating_mul(2) + sel_ranges.len().saturating_mul(2));
    for (r, _) in &base {
        if r.end > r.start {
            pts.push(r.start);
            pts.push(r.end);
        }
    }
    for r in sel_ranges {
        if r.end > r.start {
            pts.push(r.start);
            pts.push(r.end);
        }
    }
    pts.sort_unstable();
    pts.dedup();
    let mut out = Vec::with_capacity(pts.len());
    for pair in pts.windows(2) {
        let a = pair[0];
        let b = pair[1];
        if b <= a {
            continue;
        }
        let in_sel = sel_ranges.iter().any(|sr| sr.start <= a && sr.end >= b);
        let base_style = base
            .iter()
            .find(|(r, _)| r.start <= a && r.end >= b)
            .map(|(_, st)| *st);
        match (base_style, in_sel) {
            (Some(mut st), true) => {
                st.background_color = Some(sel_bg);
                out.push((a..b, st));
            }
            (None, true) => {
                out.push((
                    a..b,
                    HighlightStyle {
                        background_color: Some(sel_bg),
                        ..HighlightStyle::default()
                    },
                ));
            }
            (Some(st), false) => out.push((a..b, st)),
            (None, false) => {}
        }
    }
    out
}

/// Renders visible whitespace glyphs (`·` for space, `→` for tab) per `mode` and remaps
/// highlight UTF-8 byte ranges to match the expanded string.
pub(crate) fn render_visible_whitespace_and_remap(
    text: &str,
    mode: srx_kit::ZedShowWhitespaces,
    sel_ranges: &[Range<usize>],
    highlights: Vec<(Range<usize>, HighlightStyle)>,
) -> (String, Vec<(Range<usize>, HighlightStyle)>) {
    if mode == srx_kit::ZedShowWhitespaces::None
        || (mode == srx_kit::ZedShowWhitespaces::Selection && sel_ranges.is_empty())
    {
        return (text.to_owned(), highlights);
    }
    let first_non_ws = text
        .char_indices()
        .find(|(_, c)| *c != ' ' && *c != '\t')
        .map(|(i, _)| i);
    let last_non_ws_end = text
        .char_indices()
        .rev()
        .find(|(_, c)| *c != ' ' && *c != '\t')
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    let mut out = String::with_capacity(text.len());
    let mut byte_map = vec![0usize; text.len().saturating_add(1)];
    for (idx, ch) in text.char_indices() {
        let out_start = out.len();
        byte_map[idx] = out_start;
        let is_leading = first_non_ws.is_none_or(|f| idx < f);
        let is_trailing = idx >= last_non_ws_end;
        let show = match mode {
            srx_kit::ZedShowWhitespaces::All => true,
            srx_kit::ZedShowWhitespaces::Boundary => is_leading || is_trailing,
            srx_kit::ZedShowWhitespaces::Trailing => is_trailing,
            srx_kit::ZedShowWhitespaces::Selection => {
                sel_ranges.iter().any(|sr| idx >= sr.start && idx < sr.end)
            }
            srx_kit::ZedShowWhitespaces::None => false,
        };
        if show && ch == ' ' {
            out.push('·');
        } else if show && ch == '\t' {
            out.push('→');
        } else {
            out.push(ch);
        }
        let out_end = out.len();
        for b in (idx + 1)..=(idx + ch.len_utf8()) {
            if b < byte_map.len() {
                byte_map[b] = out_end;
            }
        }
    }
    byte_map[text.len()] = out.len();
    let remapped = highlights
        .into_iter()
        .filter_map(|(r, st)| {
            let s = *byte_map.get(r.start.min(text.len()))?;
            let e = *byte_map.get(r.end.min(text.len()))?;
            (e > s).then_some((s..e, st))
        })
        .collect();
    (out, remapped)
}

/// Returns sorted, UTF-8-char-boundary-safe byte ranges inside `line_text` for every
/// [`srx_editor::SearchMatch`] intersecting `[line_byte_start, line_byte_start + line_text.len())`.
pub(crate) fn line_find_match_ranges(
    line_byte_start: u64,
    line_text: &str,
    matches: &[srx_editor::SearchMatch],
) -> Vec<Range<usize>> {
    if matches.is_empty() || line_text.is_empty() {
        return Vec::new();
    }
    let line_len = line_text.len();
    let line_byte_end = line_byte_start.saturating_add(line_len as u64);
    let mut out = Vec::new();
    for m in matches {
        if m.range.end.0 <= line_byte_start || m.range.start.0 >= line_byte_end {
            continue;
        }
        let mut s = m.range.start.0.saturating_sub(line_byte_start) as usize;
        let mut e = m.range.end.0.saturating_sub(line_byte_start) as usize;
        s = s.min(line_len);
        e = e.min(line_len);
        while s > 0 && !line_text.is_char_boundary(s) {
            s -= 1;
        }
        while e < line_len && !line_text.is_char_boundary(e) {
            e += 1;
        }
        if e > s {
            out.push(s..e);
        }
    }
    out.sort_by_key(|r| (r.start, r.end));
    out
}

/// Returns `(anchor_byte, matched_byte)` for the bracket at or immediately before the primary caret.
pub(crate) fn compute_matching_bracket_pair_bytes(
    doc: &crate::workspace::EditorDocument,
) -> Option<(u64, u64)> {
    let sel = doc.cursors.selections.get(doc.cursors.primary)?;
    if !sel.is_empty() {
        return None;
    }
    let pos = doc.buffer.char_to_byte(sel.head).ok()?;
    if let Some(matched) = srx_editor::find_matching_bracket(&doc.buffer, pos) {
        return Some((pos.0, matched.0));
    }
    if pos.0 > 0 {
        let prev = srx_editor::ByteOffset(pos.0 - 1);
        if let Some(matched) = srx_editor::find_matching_bracket(&doc.buffer, prev) {
            return Some((prev.0, matched.0));
        }
    }
    None
}

/// Returns sorted single-character UTF-8 byte ranges inside `line_text` for `pair`.
pub(crate) fn line_bracket_highlight_ranges(
    line_byte_start: u64,
    line_text: &str,
    pair: Option<(u64, u64)>,
) -> Vec<Range<usize>> {
    let Some((a, m)) = pair else {
        return Vec::new();
    };
    let line_end = line_byte_start.saturating_add(line_text.len() as u64);
    let mut out = Vec::new();
    for off in [a, m] {
        if off >= line_byte_start && off < line_end {
            let s = (off - line_byte_start) as usize;
            if line_text.is_char_boundary(s)
                && let Some(ch) = line_text[s..].chars().next()
            {
                out.push(s..(s + ch.len_utf8()));
            }
        }
    }
    out.sort_by_key(|r| (r.start, r.end));
    out.dedup();
    out
}

fn is_ident_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Returns the identifier needle (`2..=64` chars) under the primary caret or single-word selection.
pub(crate) fn active_occurrence_needle(doc: &crate::workspace::EditorDocument) -> Option<String> {
    let sel = doc.cursors.selections.get(doc.cursors.primary)?;
    let candidate = if !sel.is_empty() {
        let (start, end) = sel.ordered();
        let sb = doc.buffer.char_to_byte(start).ok()?;
        let eb = doc.buffer.char_to_byte(end).ok()?;
        doc.buffer.slice_utf8(sb..eb).ok()?
    } else {
        let range = doc.buffer.line_byte_range(doc.cursor_line as u64)?;
        let line = doc.buffer.slice_utf8(range).ok()?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let chars: Vec<char> = trimmed.chars().collect();
        if chars.is_empty() {
            return None;
        }
        let col = doc.cursor_col.min(chars.len());
        let anchor = if col < chars.len() && is_ident_char(chars[col]) {
            col
        } else if col > 0 && is_ident_char(chars[col - 1]) {
            col - 1
        } else {
            return None;
        };
        let mut s = anchor;
        while s > 0 && is_ident_char(chars[s - 1]) {
            s -= 1;
        }
        let mut e = anchor + 1;
        while e < chars.len() && is_ident_char(chars[e]) {
            e += 1;
        }
        chars[s..e].iter().collect()
    };
    let len = candidate.chars().count();
    if !(2..=64).contains(&len)
        || candidate.contains('\n')
        || candidate.contains('\r')
        || !candidate.chars().all(is_ident_char)
        || !candidate.chars().any(|c| c.is_alphabetic() || c == '_')
    {
        return None;
    }
    Some(candidate)
}

/// Returns up to `128` whole-word byte ranges matching `needle` inside `line_text`.
pub(crate) fn line_word_occurrence_ranges(line_text: &str, needle: &str) -> Vec<Range<usize>> {
    if needle.is_empty() || line_text.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (idx, _) in line_text.match_indices(needle) {
        if out.len() >= 128 {
            break;
        }
        let end = idx + needle.len();
        let prev_ok = line_text[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !is_ident_char(c));
        let next_ok = line_text[end..]
            .chars()
            .next()
            .is_none_or(|c| !is_ident_char(c));
        if prev_ok && next_ok {
            out.push(idx..end);
        }
    }
    out
}

/// Returns the non-whitespace byte span on `line_text` suitable for a wavy diagnostic squiggle.
pub(crate) fn line_diagnostic_underline_range(line_text: &str) -> Option<Range<usize>> {
    let trimmed = line_text.trim_end_matches(['\r', '\n']);
    let start = trimmed
        .char_indices()
        .find(|(_, c)| !c.is_whitespace())
        .map(|(i, _)| i)?;
    let end = trimmed
        .char_indices()
        .rev()
        .find(|(_, c)| !c.is_whitespace())
        .map(|(i, c)| i + c.len_utf8())?;
    (end > start).then_some(start..end)
}

/// Overlays a wavy [`UnderlineStyle`] over `span` while preserving existing syntax/selection styles.
pub(crate) fn overlay_diagnostic_underline(
    highlights: Vec<(Range<usize>, HighlightStyle)>,
    span: Option<Range<usize>>,
    color: gpui::Hsla,
) -> Vec<(Range<usize>, HighlightStyle)> {
    let Some(span) = span else {
        return highlights;
    };
    if span.is_empty() {
        return highlights;
    }
    let mut bounds = Vec::with_capacity(highlights.len() * 2 + 2);
    bounds.push(span.start);
    bounds.push(span.end);
    for (r, _) in &highlights {
        bounds.push(r.start);
        bounds.push(r.end);
    }
    bounds.sort_unstable();
    bounds.dedup();
    let underline = Some(UnderlineStyle {
        thickness: px(1.0),
        color: Some(color),
        wavy: true,
    });
    let mut out = Vec::new();
    for pair in bounds.windows(2) {
        let a = pair[0];
        let b = pair[1];
        if a >= b {
            continue;
        }
        let base = highlights
            .iter()
            .rev()
            .find(|(r, _)| r.start <= a && r.end >= b)
            .map(|(_, s)| *s);
        let in_span = a >= span.start && b <= span.end;
        if let Some(mut style) = base {
            if in_span {
                style.underline = underline;
            }
            out.push((a..b, style));
        } else if in_span {
            out.push((
                a..b,
                HighlightStyle {
                    underline,
                    ..HighlightStyle::default()
                },
            ));
        }
    }
    out
}

/// Summary row for the interactive visual minimap strip.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MinimapBucket {
    pub start_line: usize,
    pub end_line: usize,
    pub indent_frac: f32,
    pub density_frac: f32,
    pub has_cursor: bool,
    pub has_bookmark: bool,
    pub has_match: bool,
    pub gutter: Option<GutterMarkKind>,
    pub in_viewport: bool,
}

/// Aggregates a document into at most `max_buckets` (`1..=96`) visual minimap bars.
pub(crate) fn compute_minimap_buckets(
    doc: &crate::workspace::EditorDocument,
    viewport_start: usize,
    viewport_len: usize,
    max_buckets: usize,
) -> Vec<MinimapBucket> {
    let total = doc.line_count();
    if total == 0 {
        return Vec::new();
    }
    let cap = max_buckets.clamp(1, 96);
    let bucket_count = total.min(cap);
    let cursor_lines = doc.active_cursor_lines();
    let vp_end = viewport_start.saturating_add(viewport_len.max(1));
    let mut match_lines = std::collections::BTreeSet::new();
    for m in doc.search_matches.iter().take(1_024) {
        if let Ok(ln) = doc.buffer.byte_to_line(m.range.start) {
            match_lines.insert(ln as usize);
        }
    }
    let mut out = Vec::with_capacity(bucket_count);
    for b in 0..bucket_count {
        let start_line = b.saturating_mul(total) / bucket_count;
        let raw_end = (b.saturating_add(1).saturating_mul(total)) / bucket_count;
        let end_line = raw_end.max(start_line.saturating_add(1)).min(total);
        let span = end_line.saturating_sub(start_line).max(1);
        let mut indent_sum = 0.0f32;
        let mut density_sum = 0.0f32;
        let mut has_cursor = false;
        let mut has_bookmark = false;
        let mut has_match = false;
        let mut gutter: Option<GutterMarkKind> = None;
        let sample_step = (span / 4).max(1);
        let mut sampled = 0u32;
        for line_idx in start_line..end_line {
            let line_1based = line_idx.saturating_add(1);
            if cursor_lines.contains(&line_idx) {
                has_cursor = true;
            }
            if doc.is_line_bookmarked(line_1based) {
                has_bookmark = true;
            }
            if match_lines.contains(&line_idx) {
                has_match = true;
            }
            if gutter.is_none()
                && let Some(mark) = doc.gutter_marks.get(&line_1based).copied()
            {
                gutter = Some(mark);
            }
            if (line_idx - start_line).is_multiple_of(sample_step)
                && let Some(range) = doc.buffer.line_byte_range(line_idx as u64)
            {
                let text = doc.buffer.slice_utf8(range).unwrap_or_default();
                let core = text.trim_end_matches(['\r', '\n']);
                let mut lead = 0usize;
                for ch in core.chars() {
                    match ch {
                        ' ' => lead += 1,
                        '\t' => lead += 4,
                        _ => break,
                    }
                }
                let content = core.trim().chars().count();
                indent_sum += (lead as f32 / 32.0).min(0.45);
                density_sum += (content as f32 / 80.0).min(1.0);
                sampled += 1;
            }
        }
        let denom = sampled.max(1) as f32;
        let in_viewport = end_line > viewport_start && start_line < vp_end;
        out.push(MinimapBucket {
            start_line,
            end_line,
            indent_frac: (indent_sum / denom).clamp(0.0, 0.45),
            density_frac: (density_sum / denom).clamp(0.0, 1.0),
            has_cursor,
            has_bookmark,
            has_match,
            gutter,
            in_viewport,
        });
    }
    out
}

/// Computes visual column offsets for leading indent guide bars (capped at 16 guides).
pub(crate) fn leading_indent_guide_cols(text: &str, tab_size: usize) -> Vec<usize> {
    let step = tab_size.max(1);
    let mut cols = 0usize;
    for ch in text.chars() {
        match ch {
            ' ' => cols = cols.saturating_add(1),
            '\t' => {
                let rem = cols % step;
                cols = cols.saturating_add(step - rem);
            }
            _ => break,
        }
    }
    let mut out = Vec::new();
    let mut g = step;
    while g < cols && out.len() < 16 {
        out.push(g);
        g = g.saturating_add(step);
    }
    out
}

/// Cache key combining path, buffer revision, and annotation/peer-cursor revision.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LineDecorationCacheKey {
    pub rel_path: String,
    pub buffer_rev: BufferRev,
    pub annotations_rev: u64,
}

/// Pre-indexed line decorations for O(1) lookup inside `uniform_list`.
#[derive(Debug, Clone, Default)]
pub struct LineDecorationMap {
    pub open_comment_lines: BTreeMap<usize, bool>,
    pub breakpoints: BTreeMap<usize, bool>,
    pub blame_by_line: BTreeMap<usize, String>,
    pub peers_by_line: BTreeMap<usize, (String, [u8; 4])>,
    pub diagnostics_by_line: BTreeMap<usize, (u8, String)>,
    pub inlay_hints_by_line: BTreeMap<usize, String>,
}

/// Bounded LRU cache of [`LineDecorationMap`] entries.
#[derive(Debug, Default)]
pub struct LineDecorationCache {
    entries: BTreeMap<LineDecorationCacheKey, LineDecorationMap>,
    order: VecDeque<LineDecorationCacheKey>,
    hits: u64,
    misses: u64,
}

impl LineDecorationCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn hits(&self) -> u64 {
        self.hits
    }

    pub fn misses(&self) -> u64 {
        self.misses
    }

    /// Returns a cached map or populates and evicts LRU entries past [`MAX_DECORATION_CACHE_ENTRIES`].
    pub fn get_or_insert_with(
        &mut self,
        key: LineDecorationCacheKey,
        build: impl FnOnce() -> LineDecorationMap,
    ) -> LineDecorationMap {
        if let Some(existing) = self.entries.get(&key).cloned() {
            self.hits = self.hits.saturating_add(1);
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
            self.order.push_back(key);
            return existing;
        }
        self.misses = self.misses.saturating_add(1);
        let built = build();
        while self.entries.len() >= MAX_DECORATION_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, built.clone());
        built
    }
}

/// Computes a deterministic hash over comments, breakpoints, blame toggle, remote peer cursors,
/// and LSP inline diagnostics/inlay hints.
pub(crate) fn compute_annotations_rev(view: &SharbhDesktopView, rel_path: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    view.zed_delta.show_agent_blame.hash(&mut hasher);
    view.zed_delta.ops().len().hash(&mut hasher);
    for c in view.zed_delta.comments_for_file(rel_path) {
        c.id.hash(&mut hasher);
        c.line_1based.hash(&mut hasher);
        c.resolved.hash(&mut hasher);
    }
    for bp in view.zed_dap.breakpoints() {
        if bp.rel_path == rel_path {
            bp.line_1based.hash(&mut hasher);
            bp.enabled.hash(&mut hasher);
        }
    }
    for (idx, p) in view
        .zed_collab
        .remote_cursors_for_doc(rel_path)
        .iter()
        .enumerate()
    {
        idx.hash(&mut hasher);
        p.peer_id.hash(&mut hasher);
        p.display_name.hash(&mut hasher);
        p.line.hash(&mut hasher);
        p.col.hash(&mut hasher);
    }
    let lsp_overlay = &view.shell.ide().lsp_overlay;
    for d in &lsp_overlay.diagnostics {
        if d.path == rel_path {
            d.line.hash(&mut hasher);
            d.severity.hash(&mut hasher);
            d.message.hash(&mut hasher);
        }
    }
    for h in &lsp_overlay.inlay_hints {
        h.line.hash(&mut hasher);
        h.character.hash(&mut hasher);
        h.label.hash(&mut hasher);
    }
    hasher.finish()
}

fn render_pane_tab_actions(
    pane_id: u64,
    pane_count: usize,
    is_zoomed: bool,
    chrome: &srx_icons::theme::ChromeTokens,
    chip_r: f32,
    kiosk: bool,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    div()
        .flex()
        .flex_row()
        .flex_shrink_0()
        .items_center()
        .gap_1()
        .when(!kiosk, |el| {
            el.child(
                div()
                    .id(SharedString::from(format!(
                        "code-pane-split-right-{pane_id}"
                    )))
                    .p_1()
                    .rounded(px(chip_r))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let _ = this.focus_split_pane(pane_id);
                        let res = this
                            .split_editor_pane(srx_kit::PaneSplitAxis::Horizontal)
                            .map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child(icon("split-h", 12.0, chrome.fg_muted)),
            )
            .child(
                div()
                    .id(SharedString::from(format!(
                        "code-pane-split-down-{pane_id}"
                    )))
                    .p_1()
                    .rounded(px(chip_r))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let _ = this.focus_split_pane(pane_id);
                        let res = this
                            .split_editor_pane(srx_kit::PaneSplitAxis::Vertical)
                            .map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child(icon("split-v", 12.0, chrome.fg_muted)),
            )
        })
        .when(pane_count > 1, |el| {
            el.child(
                div()
                    .id(SharedString::from(format!("code-pane-zoom-{pane_id}")))
                    .px_1()
                    .py_0p5()
                    .rounded(px(2.0))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(if is_zoomed {
                        chrome.accent_primary
                    } else {
                        chrome.fg_muted
                    }))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let _ = this.focus_split_pane(pane_id);
                        let zoomed = this.workspace.splits.toggle_zoom().is_some();
                        this.mark_region_dirty(srx_kit::PartRegion::MainStage);
                        this.status_message = if zoomed {
                            format!("Zoomed pane #{pane_id}.")
                        } else {
                            "Restored pane layout.".to_owned()
                        };
                        cx.notify();
                    }))
                    .child(if is_zoomed { "⤡" } else { "⤢" }),
            )
            .when(!kiosk, |el| {
                el.child(
                    div()
                        .id(SharedString::from(format!("code-pane-close-{pane_id}")))
                        .p_1()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            let res = this.close_split_pane(pane_id).map(|_| ());
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(icon("x", 11.0, chrome.fg_muted)),
                )
            })
        })
}

#[allow(clippy::too_many_arguments)]
fn render_inactive_split_pane(
    view: &SharbhDesktopView,
    pane: &srx_kit::PaneGroup,
    pane_count: usize,
    theme_id: srx_icons::ThemeRef,
    chrome: &srx_icons::theme::ChromeTokens,
    syn: &srx_icons::theme::SyntaxTokens,
    chrome_bg: gpui::Rgba,
    card_r: f32,
    chip_r: f32,
    z1_border: srx_icons::theme::Rgba8,
    mono: SharedString,
    kiosk: bool,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> AnyElement {
    let pane_id = pane.id;
    let border = crate::gpui::tokens::surface_divider_ref(theme_id, chrome);
    let _ = (chrome_bg, z1_border);
    let active_tab = pane.active();
    let active_rel = active_tab.map(|t| t.rel_path.as_str());
    let mut tabs_row = div()
        .id(SharedString::from(format!(
            "code-pane-tabs-scroll-{pane_id}"
        )))
        .flex()
        .flex_row()
        .flex_1()
        .min_w_0()
        .overflow_x_scroll()
        .items_center()
        .gap_1();

    for tab in &pane.tabs {
        let is_active = active_rel == Some(tab.rel_path.as_str());
        let name = tab
            .rel_path
            .rsplit('/')
            .next()
            .unwrap_or(tab.rel_path.as_str())
            .to_owned();
        let rel_open = tab.rel_path.clone();
        let rel_close = tab.rel_path.clone();
        let is_dirty = view.workspace.has_unsaved_edits(&tab.rel_path);
        tabs_row = tabs_row.child(
            div()
                .id(SharedString::from(format!(
                    "code-pane-{pane_id}-tab-{}",
                    tab.rel_path
                )))
                .flex()
                .flex_row()
                .flex_shrink_0()
                .items_center()
                .h_full()
                .gap_2()
                .px_3()
                .rounded_none()
                .border_r_1()
                .border_color(rgba8(border))
                .when(is_active, |el| {
                    el.bg(rgba8(chrome.bg_canvas))
                        .border_t_2()
                        .border_color(rgba8(chrome.accent_primary))
                })
                .when(!is_active, |el| {
                    el.bg(rgba8(chrome.bg_recessed))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                })
                .text_size(px(13.0))
                .text_color(rgba8(if is_active {
                    chrome.fg_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    let res = this.open_tab_in_split_pane(pane_id, &rel_open);
                    this.apply_action_status(res);
                    cx.notify();
                }))
                .child(file_icon(&tab.rel_path, false, false, 14.0, syn, chrome))
                .child(name)
                .when(is_dirty, |el| {
                    el.child(
                        div()
                            .w(px(6.0))
                            .h(px(6.0))
                            .rounded_full()
                            .bg(rgba8(chrome.fg_primary)),
                    )
                })
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id(SharedString::from(format!(
                                "code-pane-{pane_id}-tab-close-{}",
                                tab.rel_path
                            )))
                            .p_0p5()
                            .rounded(px(2.0))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                let res = this.close_tab_in_split_pane(pane_id, &rel_close);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(icon("x", 11.0, chrome.fg_muted)),
                    )
                }),
        );
    }

    let tab_bar = div()
        .id(SharedString::from(format!("code-pane-tabs-{pane_id}")))
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .flex_shrink_0()
        .min_w_0()
        .h(px(35.0))
        .pr_2()
        .bg(rgba8(chrome.bg_recessed))
        .border_b_1()
        .border_color(rgba8(border))
        .child(tabs_row)
        .child(render_pane_tab_actions(
            pane_id, pane_count, false, chrome, chip_r, kiosk, cx,
        ));

    let preview_doc = active_rel.and_then(|rel| {
        view.workspace
            .active_doc
            .as_ref()
            .filter(|d| d.rel_path == rel)
            .or_else(|| view.workspace.open_docs.get(rel))
    });

    let body = match preview_doc {
        Some(doc) => {
            let start_line = doc.cursor_line.saturating_sub(8);
            let lines = doc.visible_lines(start_line, 120);
            let code_bg = view
                .active_sublime_code_colors()
                .map_or(chrome.bg_canvas, |(_, bg)| bg);
            let gutter_w = ((doc.line_count().max(1).ilog10() as f32 + 1.0) * 8.0 + 16.0).max(40.0);
            let mut rows = div()
                .id(SharedString::from(format!("code-pane-preview-{pane_id}")))
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .py_2()
                .font_family(mono.clone())
                .text_size(px(TERM_FONT_PX))
                .bg(rgba8(code_bg));

            for (line_idx, text) in lines {
                let spans = doc.cached_syntax_highlights_for_line(line_idx, &text);
                let highlights: Vec<_> = spans
                    .into_iter()
                    .map(|(r, role)| {
                        let style = match view.active_sublime_token_style(role, code_bg) {
                            Some(tok) => HighlightStyle {
                                color: Some(hsla8(srx_icons::theme::Rgba8 {
                                    r: tok.foreground_rgb[0],
                                    g: tok.foreground_rgb[1],
                                    b: tok.foreground_rgb[2],
                                    a: 255,
                                })),
                                font_weight: tok.bold.then_some(FontWeight::BOLD),
                                font_style: tok.italic.then_some(FontStyle::Italic),
                                ..HighlightStyle::default()
                            },
                            None => HighlightStyle {
                                color: Some(hsla8(role.color(syn))),
                                ..HighlightStyle::default()
                            },
                        };
                        (r, style)
                    })
                    .collect();
                let display = if text.is_empty() {
                    " ".to_owned()
                } else {
                    text
                };
                rows = rows.child(
                    div()
                        .id(SharedString::from(format!(
                            "code-pane-{pane_id}-ln-{line_idx}"
                        )))
                        .flex()
                        .flex_row()
                        .items_center()
                        .w_full()
                        .px_2()
                        .cursor_pointer()
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            let res = this.focus_split_pane_at_line(pane_id, line_idx);
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .w(px(gutter_w))
                                .flex_shrink_0()
                                .pr_2()
                                .text_right()
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("{}", line_idx + 1)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_x_hidden()
                                .whitespace_nowrap()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(StyledText::new(display).with_highlights(highlights)),
                        ),
                );
            }
            rows.into_any_element()
        }
        None => div()
            .flex()
            .flex_col()
            .flex_1()
            .items_center()
            .justify_center()
            .gap_2()
            .child(icon("code", 20.0, chrome.fg_muted))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("Click to focus pane #{pane_id}")),
            )
            .into_any_element(),
    };

    div()
        .id(SharedString::from(format!("code-split-pane-{pane_id}")))
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .overflow_hidden()
        .rounded(px(card_r))
        .border_1()
        .border_color(rgba8(surface_pane_border_ref(false, theme_id, chrome)))
        .bg(rgba8(chrome.bg_canvas))
        .on_click(cx.listener(move |this, _, _, cx| {
            let res = this.focus_split_pane(pane_id);
            this.apply_action_status(res);
            cx.notify();
        }))
        .child(tab_bar)
        .child(body)
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn render_split_node(
    view: &SharbhDesktopView,
    node: &srx_kit::SplitNode,
    focused_pane_id: u64,
    focused_el: &mut Option<AnyElement>,
    pane_count: usize,
    theme_id: srx_icons::ThemeRef,
    chrome: &srx_icons::theme::ChromeTokens,
    syn: &srx_icons::theme::SyntaxTokens,
    border: srx_icons::theme::Rgba8,
    chrome_bg: gpui::Rgba,
    card_r: f32,
    chip_r: f32,
    z1_border: srx_icons::theme::Rgba8,
    mono: &SharedString,
    kiosk: bool,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> AnyElement {
    match node {
        srx_kit::SplitNode::Leaf(pane) => {
            if pane.id == focused_pane_id {
                focused_el
                    .take()
                    .unwrap_or_else(|| div().into_any_element())
            } else {
                render_inactive_split_pane(
                    view,
                    pane,
                    pane_count,
                    theme_id,
                    chrome,
                    syn,
                    chrome_bg,
                    card_r,
                    chip_r,
                    z1_border,
                    mono.clone(),
                    kiosk,
                    cx,
                )
            }
        }
        srx_kit::SplitNode::Split {
            axis,
            ratio_bps,
            children,
        } => {
            let is_horizontal = *axis == srx_kit::PaneSplitAxis::Horizontal;
            let mut container = div().flex().flex_1().min_w_0().min_h_0().gap_1();
            container = if is_horizontal {
                container.flex_row()
            } else {
                container.flex_col()
            };
            if children.len() == 2 {
                let ratio = (*ratio_bps as f32 / 10_000.0).clamp(0.15, 0.85);
                let first = render_split_node(
                    view,
                    &children[0],
                    focused_pane_id,
                    focused_el,
                    pane_count,
                    theme_id,
                    chrome,
                    syn,
                    border,
                    chrome_bg,
                    card_r,
                    chip_r,
                    z1_border,
                    mono,
                    kiosk,
                    cx,
                );
                let second = render_split_node(
                    view,
                    &children[1],
                    focused_pane_id,
                    focused_el,
                    pane_count,
                    theme_id,
                    chrome,
                    syn,
                    border,
                    chrome_bg,
                    card_r,
                    chip_r,
                    z1_border,
                    mono,
                    kiosk,
                    cx,
                );
                let divider = if is_horizontal {
                    div().w(px(1.0)).h_full().flex_shrink_0().bg(rgba8(border))
                } else {
                    div().h(px(1.0)).w_full().flex_shrink_0().bg(rgba8(border))
                };
                container
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_basis(relative(ratio))
                            .flex_shrink_0()
                            .min_w_0()
                            .min_h_0()
                            .child(first),
                    )
                    .child(divider)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .child(second),
                    )
                    .into_any_element()
            } else {
                for child in children {
                    let rendered = render_split_node(
                        view,
                        child,
                        focused_pane_id,
                        focused_el,
                        pane_count,
                        theme_id,
                        chrome,
                        syn,
                        border,
                        chrome_bg,
                        card_r,
                        chip_r,
                        z1_border,
                        mono,
                        kiosk,
                        cx,
                    );
                    container = container.child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .child(rendered),
                    );
                }
                container.into_any_element()
            }
        }
    }
}

/// Renders the Zed-style syntax-highlighted multi-tab code pane.
pub fn render_code_pane(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let syn = spec.syntax();
    let border = crate::gpui::tokens::surface_divider_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let chrome_bg =
        morph_chrome_bg_palette_opacity(spec, intent, view.shell.chrome_opacity_effective_pct);
    let z1_border = zone1_accent_border_ref(theme_id, chrome, intent);
    let kiosk = view.shell.is_kiosk_tv();
    let mono = resolve_mono_font(view.shell.font_profile());
    let pane_count = view.workspace.splits.root.pane_count();
    let focused_pane_id = view.workspace.splits.focused_pane_id;
    let is_zoomed = view.workspace.splits.zoomed_pane_id.is_some();
    let multi_pane_active = pane_count > 1 && !is_zoomed;
    let active_rel = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| d.rel_path.clone());

    let focused_pane_tabs: Vec<String> = if multi_pane_active {
        let tabs: Vec<String> = view
            .workspace
            .splits
            .focused_pane()
            .map(|p| p.tabs.iter().map(|t| t.rel_path.clone()).collect())
            .unwrap_or_default();
        if tabs.is_empty() && active_rel.is_some() {
            view.open_tabs.clone()
        } else {
            tabs
        }
    } else {
        view.open_tabs.clone()
    };

    let mut tabs_row = div()
        .id("code-tab-strip-scroll")
        .flex()
        .flex_row()
        .flex_1()
        .h_full()
        .min_w_0()
        .overflow_x_scroll()
        .items_center()
        .gap_0();

    for rel in &focused_pane_tabs {
        let is_active = active_rel.as_deref() == Some(rel.as_str());
        let name = rel.rsplit('/').next().unwrap_or(rel.as_str()).to_owned();
        let rel_open = rel.clone();
        let rel_close = rel.clone();
        let rel_mid = rel.clone();
        let rel_ctx = rel.clone();
        let rel_dbg = rel.clone();
        let is_dirty = view.workspace.has_unsaved_edits(rel);
        tabs_row = tabs_row.child(
            div()
                .id(SharedString::from(format!("code-tab-{rel}")))
                .flex()
                .flex_row()
                .flex_shrink_0()
                .items_center()
                .h_full()
                .gap_2()
                .px_3()
                .rounded_none()
                .border_r_1()
                .border_color(rgba8(border))
                .when(is_active, |el| {
                    el.bg(rgba8(chrome.bg_canvas))
                        .border_t_2()
                        .border_color(rgba8(chrome.accent_primary))
                })
                .when(!is_active, |el| {
                    el.bg(rgba8(chrome.bg_recessed))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                })
                .text_size(px(13.0))
                .text_color(rgba8(if is_active {
                    chrome.fg_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Middle,
                    cx.listener(move |this, _, _, cx| {
                        if !this.shell.is_kiosk_tv() {
                            cx.stop_propagation();
                            if multi_pane_active {
                                let res = this.close_tab_in_split_pane(focused_pane_id, &rel_mid);
                                this.apply_action_status(res);
                            } else {
                                this.close_editor_tab(&rel_mid);
                            }
                            cx.notify();
                        }
                    }),
                )
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                        cx.stop_propagation();
                        this.open_context_menu(
                            crate::gpui::context_menu::ContextMenuTarget::EditorTab {
                                rel_path: rel_ctx.clone(),
                                pane_id: multi_pane_active.then_some(focused_pane_id),
                            },
                            f32::from(ev.position.x),
                            f32::from(ev.position.y),
                        );
                        cx.notify();
                    }),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    let res = if multi_pane_active {
                        this.open_tab_in_split_pane(focused_pane_id, &rel_open)
                    } else {
                        this.open_workspace_file(&rel_open)
                    };
                    this.apply_action_status(res);
                    cx.notify();
                }))
                .child(file_icon(rel, false, false, 14.0, syn, chrome))
                .child(name)
                .when(is_dirty, |el| {
                    el.child(
                        div()
                            .w(px(6.0))
                            .h(px(6.0))
                            .rounded_full()
                            .bg(rgba8(chrome.fg_primary)),
                    )
                })
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id(SharedString::from(format!("code-tab-close-{rel}")))
                            .debug_selector(move || format!("code-tab-close-{rel_dbg}"))
                            .p_0p5()
                            .rounded(px(2.0))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                if multi_pane_active {
                                    let res =
                                        this.close_tab_in_split_pane(focused_pane_id, &rel_close);
                                    this.apply_action_status(res);
                                } else {
                                    this.close_editor_tab(&rel_close);
                                }
                                cx.notify();
                            }))
                            .child(icon("x", 11.0, chrome.fg_muted)),
                    )
                }),
        );
    }
    if !kiosk {
        tabs_row = tabs_row
            .child(
                div()
                    .id("code-tab-new-untitled")
                    .debug_selector(|| "code-tab-new-untitled".to_owned())
                    .flex_shrink_0()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.new_untitled_editor_tab().map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("+"),
            )
            .child(
                div()
                    .id("code-tab-strip-spacer")
                    .flex_1()
                    .min_w(px(16.0))
                    .h_full()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                            if ev.click_count >= 2 && !this.shell.is_kiosk_tv() {
                                let res = this.new_untitled_editor_tab().map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }
                        }),
                    ),
            );
    }

    let tab_strip = div()
        .id("code-tab-strip")
        .debug_selector(|| "code-tab-strip".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .flex_shrink_0()
        .min_w_0()
        .h(px(35.0))
        .pr_2()
        .bg(rgba8(chrome.bg_recessed))
        .border_b_1()
        .border_color(rgba8(border))
        .child(tabs_row)
        .child(render_pane_tab_actions(
            focused_pane_id,
            pane_count,
            is_zoomed,
            chrome,
            chip_r,
            kiosk,
            cx,
        ));

    let body = match &view.workspace.active_doc {
        Some(doc) => {
            let line_count = doc.line_count();
            let cursor_line = doc.cursor_line;
            let find_focused = view.active_input == InputTarget::EditorFind;
            let replace_focused = view.active_input == InputTarget::EditorReplace;
            let line_edit_focused = view.active_input == InputTarget::EditorLine;
            let canvas_focused = view.active_input == InputTarget::EditorCanvas;
            let raw_crumbs = doc.breadcrumbs();
            let show_preview_strip = is_previewable_rel_path(&doc.rel_path);
            let wrap_enabled = view.word_wrap;
            let pane_count = view.workspace.splits.root.pane_count();
            let focused_pane_id = view.workspace.splits.focused_pane_id;
            let lsp_diag_count = view.shell.ide().lsp_overlay.diagnostics.len();
            let mut lsp_diag_rows: Vec<(u8, String, u32, String)> = view
                .shell
                .ide()
                .lsp_overlay
                .diagnostics
                .iter()
                .map(|d| (d.severity, d.path.clone(), d.line, d.message.clone()))
                .collect();
            lsp_diag_rows.sort_by(|a, b| a.1.cmp(&b.1).then(a.2.cmp(&b.2)));
            lsp_diag_rows.truncate(4);
            let ide_tab_pinned = view.shell.ide().grid.active_tab().is_some_and(|t| t.pinned);
            let zen_active = view.shell.ide().zen_mode.active;
            let (quick_diff_count, conflict_count) = view
                .shell
                .ide()
                .buffers
                .get(&doc.rel_path)
                .map(|b| {
                    let qd = b.quick_diff.marks().len();
                    let cf = b.merge_doc.as_ref().map_or(0, |m| m.unresolved_count());
                    (qd, cf)
                })
                .unwrap_or((0, 0));

            let toolbar = div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .min_w_0()
                .overflow_hidden()
                .gap_2()
                .h(px(28.0))
                .px_3()
                .bg(rgba8(chrome.bg_canvas))
                .when(theme_id.is_high_contrast(), |el| {
                    el.border_b_1().border_color(rgba8(border))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .gap_2()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .child(format!("{line_count} lines")),
                        )
                        .when(lsp_diag_count > 0, |el| {
                            el.child(
                                div()
                                    .id("code-btn-lsp-diag")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_color(rgba8(chrome.status_warn))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("lsp: next diagnostic");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(format!("LSP: {lsp_diag_count}")),
                            )
                        })
                        .when(quick_diff_count > 0, |el| {
                            el.child(
                                div()
                                    .id("code-btn-quick-diff")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("editor: next git hunk");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(format!("±{quick_diff_count}")),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id("code-btn-revert-hunk")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("editor: revert git hunk");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Revert Hunk"),
                                )
                            })
                        })
                        .when(conflict_count > 0, |el| {
                            el.child(
                                div()
                                    .id("code-btn-conflicts")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_color(rgba8(chrome.status_fail))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("editor: next conflict");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(format!("Conflicts: {conflict_count}")),
                            )
                        }),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id("code-btn-pin")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(if ide_tab_pinned {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_secondary
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this
                                            .shell
                                            .dispatch_ide_action(
                                                crate::ide::IdeAction::TogglePinActiveTab,
                                            )
                                            .map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(if ide_tab_pinned { "Pinned" } else { "Pin" }),
                            )
                            .child(
                                div()
                                    .id("code-btn-zen")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(if zen_active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_secondary
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.toggle_zen_mode().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(if zen_active { "Exit Zen" } else { "Zen" }),
                            )
                        })
                        .child(
                            div()
                                .id("code-btn-wrap")
                                .flex_shrink_0()
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(if wrap_enabled {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_muted
                                }))
                                .when(!kiosk, |el| {
                                    el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.toggle_word_wrap().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                })
                                .child(if wrap_enabled { "Wrap" } else { "NoWrap" }),
                        )
                        .child(
                            div()
                                .id("code-btn-split")
                                .flex_shrink_0()
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .when(!kiosk, |el| {
                                    el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("workspace: split right");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                })
                                .child(format!("Split ({pane_count})")),
                        )
                        .when(pane_count > 1, |el| {
                            el.child(
                                div()
                                    .id("code-btn-focus-pane")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this
                                            .execute_palette_action("workspace: focus next pane");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(format!("Pane #{focused_pane_id}")),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id("code-btn-close-pane")
                                        .px_2()
                                        .py_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("workspace: close pane");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Close Pane"),
                                )
                            })
                        })
                        .child(
                            div()
                                .id("code-btn-find")
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.focus_input(InputTarget::EditorFind);
                                    cx.notify();
                                }))
                                .child(icon("search", 11.0, chrome.fg_muted))
                                .child("Find"),
                        )
                        .when(!kiosk && doc.dirty, |el| {
                            el.child(
                                div()
                                    .id("code-btn-revert")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.revert_active_document();
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Revert"),
                            )
                            .child(
                                div()
                                    .id("code-btn-save")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.accent_primary))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_on_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.save_active_document().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Save"),
                            )
                        }),
                );

            let find_bar = if find_focused
                || replace_focused
                || !view.editor_find_buf.is_empty()
                || !view.editor_replace_buf.is_empty()
            {
                let find_display = if find_focused {
                    view.ime_state.display_with_preedit(&view.editor_find_buf)
                } else {
                    view.editor_find_buf.clone()
                };
                let repl_display = if replace_focused {
                    view.ime_state
                        .display_with_preedit(&view.editor_replace_buf)
                } else {
                    view.editor_replace_buf.clone()
                };
                let case_on = view.editor_find_case_sensitive;
                let regex_on = view.editor_find_regex;
                let word_on = view.editor_find_whole_word;
                let preserve_on = view.editor_replace_preserve_case;
                let chip_fg = |on: bool| {
                    if on {
                        chrome.accent_primary
                    } else {
                        chrome.fg_muted
                    }
                };
                let find_row = div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_1()
                    .child(
                        div()
                            .id("find-input-focus")
                            .flex_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chrome.fg_primary))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.focus_input(InputTarget::EditorFind);
                                cx.notify();
                            }))
                            .child(format!(
                                "Find: {find_display}{}",
                                if find_focused { "|" } else { "" }
                            )),
                    )
                    .child(
                        div()
                            .id("find-toggle-case")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chip_fg(case_on)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.editor_find_case_sensitive = !this.editor_find_case_sensitive;
                                let q = this.editor_find_buf.clone();
                                this.search_active_document(&q);
                                cx.notify();
                            }))
                            .child("Aa"),
                    )
                    .child(
                        div()
                            .id("find-toggle-regex")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chip_fg(regex_on)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.editor_find_regex = !this.editor_find_regex;
                                let q = this.editor_find_buf.clone();
                                this.search_active_document(&q);
                                cx.notify();
                            }))
                            .child(".*"),
                    )
                    .child(
                        div()
                            .id("find-toggle-word")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chip_fg(word_on)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.editor_find_whole_word = !this.editor_find_whole_word;
                                let q = this.editor_find_buf.clone();
                                this.search_active_document(&q);
                                cx.notify();
                            }))
                            .child("\\b"),
                    )
                    .child(
                        div()
                            .id("find-toggle-preserve")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chip_fg(preserve_on)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.editor_replace_preserve_case =
                                    !this.editor_replace_preserve_case;
                                cx.notify();
                            }))
                            .child("Ab"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(view.format_find_match_counter()),
                    )
                    .child(
                        div()
                            .id("find-btn-prev")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chrome.fg_secondary))
                            .hover(|s| s.text_color(rgba8(chrome.accent_primary)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.find_prev_in_active_doc().map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Prev"),
                    )
                    .child(
                        div()
                            .id("find-btn-next")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chrome.fg_secondary))
                            .hover(|s| s.text_color(rgba8(chrome.accent_primary)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.find_next_in_active_doc().map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Next"),
                    )
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .id("find-btn-all")
                                .px_1()
                                .text_xs()
                                .cursor_pointer()
                                .text_color(rgba8(chrome.accent_primary))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.select_all_find_matches_as_cursors().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("All"),
                        )
                    })
                    .child(
                        div()
                            .id("find-btn-close")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chrome.fg_muted))
                            .hover(|s| s.text_color(rgba8(chrome.fg_primary)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.close_editor_find();
                                cx.notify();
                            }))
                            .child("×"),
                    );
                let mut bar = div()
                    .flex()
                    .flex_col()
                    .bg(rgba8(chrome.bg_elevated))
                    .when(theme_id.is_high_contrast(), |el| {
                        el.border_b_1().border_color(rgba8(chrome.border_default))
                    })
                    .child(find_row);
                if !kiosk && (replace_focused || !view.editor_replace_buf.is_empty()) {
                    bar = bar.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_3()
                            .pb_1()
                            .child(
                                div()
                                    .id("replace-input-focus")
                                    .flex_1()
                                    .text_xs()
                                    .cursor_pointer()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.focus_input(InputTarget::EditorReplace);
                                        cx.notify();
                                    }))
                                    .child(format!(
                                        "Replace: {repl_display}{}",
                                        if replace_focused { "|" } else { "" }
                                    )),
                            )
                            .child(
                                div()
                                    .id("editor-replace-next-btn")
                                    .px_2()
                                    .text_xs()
                                    .cursor_pointer()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.replace_next_in_active_doc().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Replace"),
                            )
                            .child(
                                div()
                                    .id("editor-replace-all-btn")
                                    .px_2()
                                    .text_xs()
                                    .cursor_pointer()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.replace_all_in_active_doc().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("All"),
                            ),
                    );
                }
                bar.into_any_element()
            } else {
                div().into_any_element()
            };

            let edit_bar = if !kiosk && line_edit_focused {
                let line_display = view.ime_state.display_with_preedit(&view.editor_line_buf);
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_1()
                    .bg(rgba8(chrome.bg_elevated))
                    .border_b_1()
                    .border_color(rgba8(chrome.accent_primary))
                    .child({
                        let cursor_count = doc.cursors.selections.len();
                        let guard = DropPasteGuard::new();
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .font_family(mono.clone())
                            .text_xs()
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(format!("L{}:", cursor_line + 1)),
                            )
                            .child(
                                SrxTextInput {
                                    id: "editor-line",
                                    guard: &guard,
                                    text: &line_display,
                                    placeholder: "",
                                    focused: true,
                                    fg: rgba8(chrome.fg_primary),
                                    muted: rgba8(chrome.fg_muted),
                                    caret_bg: rgba8(chrome.accent_primary),
                                    bounds_slot: view.ime_state.bounds_cell(),
                                }
                                .render(),
                            )
                            .when(cursor_count > 1, |el| {
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .child(format!("({cursor_count} cursors)")),
                                )
                            })
                    })
                    .child(
                        div()
                            .id("code-btn-apply-line")
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.commit_editor_line();
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Apply"),
                    )
                    .into_any_element()
            } else {
                div().into_any_element()
            };

            let visible_count = doc.visible_line_count();
            let list_el = uniform_list(
                "code-scroll-viewport",
                visible_count,
                cx.processor(|this, range: Range<usize>, _window, cx| {
                    let Some(doc) = this.workspace.active_doc.as_ref() else {
                        return Vec::new();
                    };
                    let spec = this.shell.active_palette();
                    let chrome = spec.chrome();
                    let syn = spec.syntax();
                    let peer_chip_r = morph_chip_radius_px(this.shell.active_effect_intent());
                    let rel_path = doc.rel_path.clone();
                    let cursor_line = doc.cursor_line;
                    let active_cursor_lines = doc.active_cursor_lines();
                    let bracket_pair = compute_matching_bracket_pair_bytes(doc);
                    let occurrence_needle = active_occurrence_needle(doc);
                    let row_kiosk = this.shell.is_kiosk_tv();
                    let code_colors = this.active_sublime_code_colors();
                    let code_fg = code_colors.map_or(chrome.fg_primary, |(fg, _)| fg);
                    let code_bg = code_colors.map_or(chrome.bg_canvas, |(_, bg)| bg);
                    let rel_nums = this.zed_delta.settings.relative_line_numbers;
                    let show_git_gutter = this.zed_delta.settings.git_gutter;
                    let show_blame = this.zed_delta.show_agent_blame;
                    let prediction_ghost = this
                        .zed_prediction
                        .active()
                        .filter(|p| p.rel_path == rel_path)
                        .map(|p| p.replacement.lines().next().unwrap_or("").to_owned());
                    let cache_key = LineDecorationCacheKey {
                        rel_path: rel_path.clone(),
                        buffer_rev: doc.buffer.rev(),
                        annotations_rev: compute_annotations_rev(this, &rel_path),
                    };
                    let cache_handle = this.code_decoration_cache_handle();
                    let deco = cache_handle.borrow_mut().get_or_insert_with(cache_key, || {
                        let mut map = LineDecorationMap::default();
                        for c in this.zed_delta.comments_for_file(&rel_path) {
                            if !c.resolved {
                                map.open_comment_lines.insert(c.line_1based, true);
                            }
                        }
                        for bp in this.zed_dap.breakpoints() {
                            if bp.rel_path == rel_path {
                                map.breakpoints.insert(bp.line_1based, bp.enabled);
                            }
                        }
                        if show_blame {
                            for line_1based in 1..=doc.line_count() {
                                if let Some(op) =
                                    this.zed_delta.agent_blame_at(&rel_path, line_1based)
                                {
                                    map.blame_by_line.insert(
                                        line_1based,
                                        format!(
                                            "  // {} · {}",
                                            op.author.short_label(),
                                            op.summary
                                        ),
                                    );
                                }
                            }
                        }
                        for (i, p) in this
                            .zed_collab
                            .remote_cursors_for_doc(&rel_path)
                            .iter()
                            .enumerate()
                        {
                            let color = parse_hex_rgba8(this.zed_delta.player_color_hex(i))
                                .unwrap_or_else(|| {
                                    let fallback = match i % 3 {
                                        0 => chrome.accent_primary,
                                        1 => chrome.status_pass,
                                        _ => chrome.status_warn,
                                    };
                                    [fallback.r, fallback.g, fallback.b, fallback.a]
                                });
                            map.peers_by_line
                                .entry(p.line)
                                .or_insert_with(|| (p.display_name.clone(), color));
                        }
                        let lsp_overlay = &this.shell.ide().lsp_overlay;
                        for d in &lsp_overlay.diagnostics {
                            if d.path == rel_path {
                                let ln = (d.line as usize).saturating_add(1);
                                let replace = map
                                    .diagnostics_by_line
                                    .get(&ln)
                                    .is_none_or(|(prev_sev, _)| d.severity < *prev_sev);
                                if replace {
                                    map.diagnostics_by_line
                                        .insert(ln, (d.severity, d.message.clone()));
                                }
                            }
                        }
                        for h in &lsp_overlay.inlay_hints {
                            let ln = (h.line as usize).saturating_add(1);
                            map.inlay_hints_by_line
                                .entry(ln)
                                .and_modify(|s| {
                                    s.push(' ');
                                    s.push_str(&h.label);
                                })
                                .or_insert_with(|| h.label.clone());
                        }
                        map
                    });
                    let lines = doc.visible_lines_with_folds(range.start, range.len());
                    let mut rows = Vec::with_capacity(lines.len());
                    for (line_no, text, is_fold_start, is_collapsed) in lines {
                        let line_idx = line_no.saturating_sub(1);
                        let is_cursor =
                            line_idx == cursor_line || active_cursor_lines.contains(&line_idx);
                        let gutter_mark = show_git_gutter
                            .then(|| doc.gutter_marks.get(&line_no).copied())
                            .flatten();
                        let bp_state = deco.breakpoints.get(&line_no).copied();
                        let diag_here = deco.diagnostics_by_line.get(&line_no).cloned();
                        let hint_here = deco.inlay_hints_by_line.get(&line_no).cloned();
                        let line_num_text = if rel_nums && !is_cursor {
                            format!("{:>4}", cursor_line.abs_diff(line_idx))
                        } else {
                            format!("{line_no:>4}")
                        };
                        let blame_eol = deco.blame_by_line.get(&line_no).cloned();
                        let peer_here = deco.peers_by_line.get(&line_no).map(|(name, c)| {
                            (
                                name.clone(),
                                srx_icons::theme::Rgba8 {
                                    r: c[0],
                                    g: c[1],
                                    b: c[2],
                                    a: c[3],
                                },
                            )
                        });
                        let ghost_here = is_cursor.then(|| prediction_ghost.clone()).flatten();
                        let rel_bp = rel_path.clone();
                        let qd_mark = this.shell.ide().buffers.get(&rel_path).and_then(|b| {
                            u32::try_from(line_no)
                                .ok()
                                .and_then(|ln| b.quick_diff.mark_at(ln))
                        });
                        let fold_glyph = if is_fold_start {
                            if is_collapsed { "▸" } else { "▾" }
                        } else {
                            " "
                        };
                        let spans = doc.cached_syntax_highlights_for_line(line_idx, &text);
                        let highlights: Vec<_> = spans
                            .into_iter()
                            .map(|(r, role)| {
                                let style = match this.active_sublime_token_style(role, code_bg) {
                                    Some(tok) => HighlightStyle {
                                        color: Some(hsla8(srx_icons::theme::Rgba8 {
                                            r: tok.foreground_rgb[0],
                                            g: tok.foreground_rgb[1],
                                            b: tok.foreground_rgb[2],
                                            a: 255,
                                        })),
                                        font_weight: tok.bold.then_some(FontWeight::BOLD),
                                        font_style: tok.italic.then_some(FontStyle::Italic),
                                        ..HighlightStyle::default()
                                    },
                                    None => HighlightStyle {
                                        color: Some(hsla8(role.color(syn))),
                                        ..HighlightStyle::default()
                                    },
                                };
                                (r, style)
                            })
                            .collect();
                        let settings = &this.zed_delta.settings;
                        let (font_px, row_h_px, char_w) = compute_editor_line_metrics(
                            settings.buffer_font_size,
                            settings.buffer_line_height,
                        );
                        let cursor_shape = settings.cursor_shape;
                        let show_inlay_hints = settings.inlay_hints_enabled;
                        let show_indent_guides = settings.indent_guides_enabled;
                        let show_ws = settings.show_whitespaces;
                        let tab_size = settings.tab_size.max(1);
                        let canvas_focused = this.active_input == InputTarget::EditorCanvas;
                        let gutter_num_w = ((doc.line_count().max(1).ilog10() as f32 + 1.0) * 8.0
                            + 16.0)
                            .max(40.0);
                        let left_rail_offset = if this.project_panel_on_right() {
                            if this.inspector_open {
                                this.inspector_width_px.max(0.0)
                            } else {
                                0.0
                            }
                        } else if this.sidebar_collapsed {
                            0.0
                        } else {
                            this.rail_width_px.max(0.0)
                        };
                        let fallback_origin_x =
                            left_rail_offset + 12.0 + gutter_num_w + 6.0 + 14.0;
                        let origin_cell_down = this.editor_text_origin_x_px.clone();
                        let origin_cell_move = this.editor_text_origin_x_px.clone();
                        let origin_cell_paint = this.editor_text_origin_x_px.clone();
                        let origin_cell_right = this.editor_text_origin_x_px.clone();
                        let rel_ctx_row = rel_path.clone();
                        let line_byte_range = doc.buffer.line_byte_range(line_idx as u64);
                        let line_start_char = line_byte_range
                            .as_ref()
                            .and_then(|r| doc.buffer.byte_to_char(r.start).ok())
                            .map_or(0, |c| c.0);
                        let line_byte_start = line_byte_range.as_ref().map_or(0, |r| r.start.0);
                        let occ_ranges = occurrence_needle
                            .as_deref()
                            .map(|needle| line_word_occurrence_ranges(&text, needle))
                            .unwrap_or_default();
                        let occ_bg = hsla8(srx_icons::theme::Rgba8 {
                            r: chrome.accent_primary.r,
                            g: chrome.accent_primary.g,
                            b: chrome.accent_primary.b,
                            a: 36,
                        });
                        let highlights =
                            overlay_selection_highlights(highlights, &occ_ranges, occ_bg);
                        let bracket_ranges =
                            line_bracket_highlight_ranges(line_byte_start, &text, bracket_pair);
                        let bracket_bg = hsla8(srx_icons::theme::Rgba8 {
                            r: chrome.accent_primary.r,
                            g: chrome.accent_primary.g,
                            b: chrome.accent_primary.b,
                            a: 96,
                        });
                        let highlights =
                            overlay_selection_highlights(highlights, &bracket_ranges, bracket_bg);
                        let find_ranges =
                            line_find_match_ranges(line_byte_start, &text, &doc.search_matches);
                        let find_bg = hsla8(srx_icons::theme::Rgba8 {
                            r: chrome.status_warn.r,
                            g: chrome.status_warn.g,
                            b: chrome.status_warn.b,
                            a: 72,
                        });
                        let highlights =
                            overlay_selection_highlights(highlights, &find_ranges, find_bg);
                        let (sel_ranges, caret_cols) = line_selections_and_carets(
                            line_start_char,
                            &text,
                            &doc.cursors.selections,
                        );
                        let highlights = overlay_selection_highlights(
                            highlights,
                            &sel_ranges,
                            hsla8(chrome.bg_selection),
                        );
                        let highlights = if let Some((sev, _)) = diag_here.as_ref() {
                            let diag_color = if *sev == 1 {
                                chrome.status_fail
                            } else {
                                chrome.status_warn
                            };
                            overlay_diagnostic_underline(
                                highlights,
                                line_diagnostic_underline_range(&text),
                                hsla8(diag_color),
                            )
                        } else {
                            highlights
                        };
                        let (display_text, highlights) = render_visible_whitespace_and_remap(
                            &text,
                            show_ws,
                            &sel_ranges,
                            highlights,
                        );
                        let indent_guides = if show_indent_guides {
                            leading_indent_guide_cols(&text, tab_size)
                        } else {
                            Vec::new()
                        };
                        let hint_here = show_inlay_hints.then_some(hint_here).flatten();
                        let caret_color = if canvas_focused {
                            chrome.accent_primary
                        } else {
                            chrome.fg_muted
                        };
                        let active_line_bg = subtle_active_line_bg(code_bg, chrome.fg_primary);
                        let muted_ln_color = srx_icons::theme::Rgba8 {
                            r: chrome.fg_muted.r,
                            g: chrome.fg_muted.g,
                            b: chrome.fg_muted.b,
                            a: 140,
                        };
                        let indent_guide_color = srx_icons::theme::Rgba8 {
                            r: chrome.fg_muted.r,
                            g: chrome.fg_muted.g,
                            b: chrome.fg_muted.b,
                            a: 32,
                        };
                        let clean_bp_glyph = match bp_state {
                            Some(true) => "●",
                            Some(false) => "○",
                            None => " ",
                        };
                        let clean_bp_color = match bp_state {
                            Some(true) => chrome.status_fail,
                            _ => chrome.fg_muted,
                        };
                        let diff_bar_color = match qd_mark {
                            Some(crate::ide::QuickDiffMark::Added) => chrome.status_pass,
                            Some(crate::ide::QuickDiffMark::Modified) => chrome.accent_primary,
                            Some(crate::ide::QuickDiffMark::Deleted) => chrome.status_fail,
                            None => match gutter_mark {
                                Some(GutterMarkKind::Added) => chrome.status_pass,
                                Some(GutterMarkKind::Modified) => chrome.accent_primary,
                                Some(GutterMarkKind::Deleted) => chrome.status_fail,
                                None => srx_icons::theme::Rgba8 {
                                    r: 0,
                                    g: 0,
                                    b: 0,
                                    a: 0,
                                },
                            },
                        };
                        rows.push(
                            div()
                                .id(SharedString::from(format!("code-ln-{line_no}")))
                                .flex()
                                .flex_row()
                                .items_center()
                                .h(px(row_h_px))
                                .text_size(px(font_px))
                                .when(!this.word_wrap, |el| el.whitespace_nowrap())
                                .bg(rgba8(if is_cursor {
                                    active_line_bg
                                } else {
                                    code_bg
                                }))
                                .cursor_text()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                        cx.stop_propagation();
                                        let origin_x =
                                            origin_cell_down.get().unwrap_or(fallback_origin_x);
                                        let col = estimate_clicked_editor_col(
                                            f32::from(ev.position.x),
                                            origin_x,
                                            char_w,
                                        );
                                        let is_sublime =
                                            this.keymap_preset == srx_kit::KeymapPreset::Sublime;
                                        let res = if ev.click_count == 1
                                            && (ev.modifiers.platform || ev.modifiers.control)
                                            && !ev.modifiers.alt
                                            && !ev.modifiers.shift
                                            && !is_sublime
                                        {
                                            this.cmd_click_editor_canvas(line_idx, col)
                                        } else {
                                            this.click_editor_canvas(
                                                line_idx,
                                                col,
                                                ev.click_count,
                                                ev.modifiers.shift,
                                                ev.modifiers.alt
                                                    || (ev.modifiers.platform && is_sublime),
                                            )
                                        };
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }),
                                )
                                .on_mouse_down(
                                    MouseButton::Right,
                                    cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                        cx.stop_propagation();
                                        let origin_x =
                                            origin_cell_right.get().unwrap_or(fallback_origin_x);
                                        let col = estimate_clicked_editor_col(
                                            f32::from(ev.position.x),
                                            origin_x,
                                            char_w,
                                        );
                                        this.open_context_menu(
                                            crate::gpui::context_menu::ContextMenuTarget::EditorCanvas {
                                                rel_path: rel_ctx_row.clone(),
                                                line_idx,
                                                col,
                                            },
                                            f32::from(ev.position.x),
                                            f32::from(ev.position.y),
                                        );
                                        cx.notify();
                                    }),
                                )
                                .on_mouse_move(cx.listener(
                                    move |this, ev: &MouseMoveEvent, _, cx| {
                                        if this.editor_dragging {
                                            let origin_x =
                                                origin_cell_move.get().unwrap_or(fallback_origin_x);
                                            let col = estimate_clicked_editor_col(
                                                f32::from(ev.position.x),
                                                origin_x,
                                                char_w,
                                            );
                                            if let Ok(true) = this.drag_editor_canvas(line_idx, col)
                                            {
                                                cx.notify();
                                            }
                                        }
                                    },
                                ))
                                .on_mouse_up(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        if this.finish_editor_drag() {
                                            cx.notify();
                                        }
                                    }),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("code-bp-{line_no}")))
                                        .w(px(12.0))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_color(rgba8(clean_bp_color))
                                        .when(!row_kiosk, |el| {
                                            el.cursor_pointer()
                                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                    cx.stop_propagation();
                                                })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    let res = this
                                                        .toggle_breakpoint_at_line(&rel_bp, line_no)
                                                        .map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                        })
                                        .child(clean_bp_glyph),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("code-ln-num-{line_no}")))
                                        .w(px(gutter_num_w))
                                        .flex()
                                        .justify_end()
                                        .flex_shrink_0()
                                        .pr_2()
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                                cx.stop_propagation();
                                                let res = this.click_editor_gutter_line(
                                                    line_idx,
                                                    ev.modifiers.shift,
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }),
                                        )
                                        .text_color(rgba8(if is_cursor {
                                            chrome.fg_primary
                                        } else {
                                            muted_ln_color
                                        }))
                                        .child(line_num_text),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("code-qd-{line_no}")))
                                        .w(px(2.0))
                                        .h_full()
                                        .mr_1()
                                        .bg(rgba8(diff_bar_color))
                                        .when(qd_mark.is_some(), |el| {
                                            el.cursor_pointer()
                                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                    cx.stop_propagation();
                                                })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    let res = this
                                                        .toggle_inline_hunk_diff(Some(line_no))
                                                        .map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                        }),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("code-fold-{line_no}")))
                                        .w(px(14.0))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .cursor_pointer()
                                        .when(is_fold_start, |el| {
                                            el.on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                cx.stop_propagation();
                                            })
                                            .on_click(
                                                cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    if let Some(d) =
                                                        this.workspace.active_doc.as_mut()
                                                    {
                                                        d.cursor_line = line_idx;
                                                        d.sync_cursor_state_from_line_col();
                                                        let _ = d.toggle_fold_at_cursor();
                                                    }
                                                    cx.notify();
                                                }),
                                            )
                                        })
                                        .child(fold_glyph),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .flex_1()
                                        .h_full()
                                        .gap_2()
                                        .text_color(rgba8(code_fg))
                                        .child(
                                            div()
                                                .relative()
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .h_full()
                                                .min_w(px(char_w))
                                                .child(div().absolute().inset_0().child(canvas(
                                                    move |bounds, _, _| {
                                                        origin_cell_paint
                                                            .set(Some(f32::from(bounds.origin.x)));
                                                    },
                                                    |_, _, _, _| {},
                                                )))
                                                .children(indent_guides.into_iter().map(|col| {
                                                    div()
                                                        .absolute()
                                                        .top_0()
                                                        .bottom_0()
                                                        .left(px(col as f32 * char_w))
                                                        .w(px(1.0))
                                                        .bg(rgba8(indent_guide_color))
                                                }))
                                                .child(
                                                    StyledText::new(display_text)
                                                        .with_highlights(highlights),
                                                )
                                                .children(caret_cols.into_iter().map(|col| {
                                                    let x = col as f32 * char_w;
                                                    let base = div().absolute().left(px(x));
                                                    match cursor_shape {
                                                        srx_kit::ZedCursorShape::Bar => base
                                                            .top(px(2.0))
                                                            .bottom(px(2.0))
                                                            .w(px(2.0))
                                                            .bg(rgba8(caret_color)),
                                                        srx_kit::ZedCursorShape::Block => base
                                                            .top(px(1.0))
                                                            .bottom(px(1.0))
                                                            .w(px(char_w))
                                                            .border_1()
                                                            .border_color(rgba8(caret_color))
                                                            .bg(rgba8(chrome.bg_selection)),
                                                        srx_kit::ZedCursorShape::Underline => base
                                                            .bottom(px(1.0))
                                                            .h(px(2.0))
                                                            .w(px(char_w))
                                                            .bg(rgba8(caret_color)),
                                                        srx_kit::ZedCursorShape::Hollow => base
                                                            .top(px(1.0))
                                                            .bottom(px(1.0))
                                                            .w(px(char_w))
                                                            .border_1()
                                                            .border_color(rgba8(caret_color)),
                                                    }
                                                })),
                                        )
                                        .when_some(ghost_here, |el, ghost| {
                                            el.child(
                                                div()
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .child(ghost),
                                            )
                                        })
                                        .when_some(hint_here, |el, hint| {
                                            el.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .child(hint),
                                            )
                                        })
                                        .when_some(diag_here, |el, (sev, msg)| {
                                            let short: String = msg.chars().take(80).collect();
                                            let fg = if sev == 1 {
                                                chrome.status_fail
                                            } else {
                                                chrome.status_warn
                                            };
                                            el.child(
                                                div()
                                                    .px_1()
                                                    .rounded(px(peer_chip_r))
                                                    .text_xs()
                                                    .text_color(rgba8(fg))
                                                    .child(short),
                                            )
                                        })
                                        .when_some(blame_eol, |el, blame| {
                                            el.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .child(blame),
                                            )
                                        })
                                        .when_some(peer_here, |el, (name, col)| {
                                            el.child(
                                                div()
                                                    .px_1()
                                                    .rounded(px(peer_chip_r))
                                                    .bg(rgba8(col))
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.accent_on_primary))
                                                    .child(name),
                                            )
                                        }),
                                ),
                        );
                    }
                    rows
                }),
            )
            .flex_1()
            .h_full()
            .track_scroll(&view.code_scroll);

            let code_bg_override = view.active_sublime_code_colors().map(|(_, bg)| bg);
            let lines_el = div()
                .id("code-scroll-container")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_hidden()
                .when_some(code_bg_override, |el, bg| el.bg(rgba8(bg)))
                .py_2()
                .font_family(mono.clone())
                .text_size(px(TERM_FONT_PX))
                .border_1()
                .border_color(rgba8(if canvas_focused {
                    chrome.accent_primary
                } else {
                    chrome.bg_canvas
                }))
                .cursor_text()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                        let res = this.click_editor_canvas_end(ev.modifiers.shift);
                        this.apply_action_status(res);
                        cx.notify();
                    }),
                )
                .child(list_el);

            let inline_assistant_bar = if let Some(draft) = view.zed_inline.draft() {
                let preview_line: String = draft
                    .proposed_text
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or(&draft.proposed_text)
                    .chars()
                    .take(64)
                    .collect();
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_3()
                    .py_1()
                    .bg(rgba8(chrome.bg_elevated))
                    .border_b_1()
                    .border_color(rgba8(chrome.accent_primary))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .child(div().text_xs().text_color(rgba8(chrome.fg_primary)).child(
                                format!(
                                    "Inline Assistant (gen {}): {}",
                                    draft.generation, draft.prompt
                                ),
                            ))
                            .when(!preview_line.is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .child(format!("Preview: {preview_line}")),
                                )
                            }),
                    )
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("code-inline-regen")
                                        .px_2()
                                        .py_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.execute_palette_action(
                                                "editor: inline assistant regenerate",
                                            );
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Regen"),
                                )
                                .child(
                                    div()
                                        .id("code-inline-accept")
                                        .px_2()
                                        .py_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.accent_primary))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_on_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.execute_palette_action(
                                                "editor: inline assistant accept",
                                            );
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Accept"),
                                )
                                .child(
                                    div()
                                        .id("code-inline-reject")
                                        .px_2()
                                        .py_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.execute_palette_action(
                                                "editor: inline assistant reject",
                                            );
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Reject"),
                                ),
                        )
                    })
                    .into_any_element()
            } else {
                div().into_any_element()
            };

            let show_ide_overlay = view.ide_assist.ide_completion.is_active()
                || view.ide_assist.inline_command.is_some()
                || view.ide_assist.inline_diff.is_some()
                || !view.ide_assist.code_lenses.is_empty();
            let sticky_items: Vec<String> = if view.sticky_scroll_visible {
                view.shell
                    .ide()
                    .buffers
                    .get(&doc.rel_path)
                    .map(|b| {
                        b.sticky_headers(u32::try_from(cursor_line).unwrap_or(0))
                            .into_iter()
                            .map(|h| h.preview)
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let ide_symbols = view.shell.ide().lsp_overlay.doc_symbols.clone();
            let preview_mode = view.preview_mode;
            let preview_strip =
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .h(px(24.0))
                    .px_3()
                    .bg(chrome_bg)
                    .when(theme_id.is_high_contrast(), |el| {
                        el.border_b_1().border_color(rgba8(z1_border))
                    })
                    .child(
                        div().flex().flex_row().items_center().gap_1().children(
                            [
                                (
                                    "Markdown",
                                    crate::subsystems::PreviewSurfaceMode::Markdown,
                                    "preview: markdown sync",
                                ),
                                (
                                    "PDF",
                                    crate::subsystems::PreviewSurfaceMode::Pdf,
                                    "preview: visual pdf",
                                ),
                                (
                                    "Media",
                                    crate::subsystems::PreviewSurfaceMode::Media,
                                    "preview: media carousel",
                                ),
                                (
                                    "Browser",
                                    crate::subsystems::PreviewSurfaceMode::Browser,
                                    "preview: simple browser",
                                ),
                            ]
                            .into_iter()
                            .map(|(lbl, mode, action)| {
                                let active = preview_mode == mode;
                                div()
                                    .id(SharedString::from(format!("code-preview-{lbl}")))
                                    .px_2()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(if active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .when(active, |el| el.font_weight(FontWeight::SEMIBOLD))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            move |this, _, _, cx| {
                                                let res = this.execute_palette_action(action);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child(lbl)
                            }),
                        ),
                    )
                    .child(div().flex().flex_row().items_center().gap_2().child(
                        match preview_mode {
                            crate::subsystems::PreviewSurfaceMode::Markdown => {
                                let sync = &view.shell.subsystems().markdown_sync;
                                let lbl = format!(
                                    "MD Sync {} · L{}",
                                    if sync.enabled { "ON" } else { "OFF" },
                                    sync.active_source_line
                                );
                                div()
                                    .id("code-md-sync-toggle")
                                    .text_xs()
                                    .text_color(rgba8(if sync.enabled {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "preview: toggle markdown sync",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child(lbl)
                                    .into_any_element()
                            }
                            crate::subsystems::PreviewSurfaceMode::Pdf => {
                                let pdf = &view.shell.subsystems().pdf_viewer;
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(
                                        div()
                                            .id("code-pdf-prev")
                                            .px_1()
                                            .when(!kiosk, |el| {
                                                el.cursor_pointer().on_click(cx.listener(
                                                    |this, _, _, cx| {
                                                        let res = this.execute_palette_action(
                                                            "preview: pdf prev page",
                                                        );
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    },
                                                ))
                                            })
                                            .child("Prev"),
                                    )
                                    .child(format!("p.{}/{}", pdf.current_page, pdf.total_pages))
                                    .child(
                                        div()
                                            .id("code-pdf-next")
                                            .px_1()
                                            .when(!kiosk, |el| {
                                                el.cursor_pointer().on_click(cx.listener(
                                                    |this, _, _, cx| {
                                                        let res = this.execute_palette_action(
                                                            "preview: pdf next page",
                                                        );
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    },
                                                ))
                                            })
                                            .child("Next"),
                                    )
                                    .child(
                                        div()
                                            .id("code-pdf-zout")
                                            .px_1()
                                            .when(!kiosk, |el| {
                                                el.cursor_pointer().on_click(cx.listener(
                                                    |this, _, _, cx| {
                                                        let res = this.execute_palette_action(
                                                            "preview: pdf zoom out",
                                                        );
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    },
                                                ))
                                            })
                                            .child("-"),
                                    )
                                    .child(format!("{}%", pdf.zoom_pct))
                                    .child(
                                        div()
                                            .id("code-pdf-zin")
                                            .px_1()
                                            .when(!kiosk, |el| {
                                                el.cursor_pointer().on_click(cx.listener(
                                                    |this, _, _, cx| {
                                                        let res = this.execute_palette_action(
                                                            "preview: pdf zoom in",
                                                        );
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    },
                                                ))
                                            })
                                            .child("+"),
                                    )
                                    .into_any_element()
                            }
                            crate::subsystems::PreviewSurfaceMode::Media => {
                                let mc = &view.shell.subsystems().media_carousel;
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(format!("Media ({} items)", mc.len()))
                                    .when(!kiosk, |el| {
                                        el.child(
                                            div()
                                                .id("code-media-next")
                                                .px_1()
                                                .text_color(rgba8(chrome.accent_primary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let res = this.execute_palette_action(
                                                        "preview: media next",
                                                    );
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Next"),
                                        )
                                    })
                                    .into_any_element()
                            }
                            crate::subsystems::PreviewSurfaceMode::Browser => {
                                let br = &view.shell.subsystems().simple_browser;
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(
                                        br.current_url
                                            .clone()
                                            .unwrap_or_else(|| "PreviewUrlGuard ready".to_owned()),
                                    )
                                    .into_any_element()
                            }
                        },
                    ));

            let lsp_overlay = &view.shell.ide().lsp_overlay;
            let show_lsp_popup = lsp_overlay.hover_card.is_some()
                || lsp_overlay.signature_help.is_some()
                || !lsp_overlay.completions.is_empty()
                || !lsp_overlay.code_actions.is_empty()
                || !lsp_overlay.rename_preview.is_empty()
                || !lsp_overlay.call_hierarchy.is_empty()
                || !lsp_overlay.type_hierarchy.is_empty();
            let lsp_popup_summary = if let Some(ref h) = lsp_overlay.hover_card {
                format!("Hover: {h}")
            } else if let Some(ref s) = lsp_overlay.signature_help {
                format!("Sig: {s}")
            } else if !lsp_overlay.completions.is_empty() {
                format!("{} completions", lsp_overlay.completions.len())
            } else if !lsp_overlay.rename_preview.is_empty() {
                format!("{} rename preview(s)", lsp_overlay.rename_preview.len())
            } else if !lsp_overlay.call_hierarchy.is_empty() {
                format!(
                    "{} call hierarchy node(s)",
                    lsp_overlay.call_hierarchy.len()
                )
            } else if !lsp_overlay.type_hierarchy.is_empty() {
                format!(
                    "{} type hierarchy node(s)",
                    lsp_overlay.type_hierarchy.len()
                )
            } else {
                format!("{} code actions", lsp_overlay.code_actions.len())
            };
            let lsp_completion_cursor = lsp_overlay.completion_cursor;
            let lsp_completions: Vec<(usize, String, Option<String>)> = lsp_overlay
                .completions
                .iter()
                .take(8)
                .enumerate()
                .map(|(i, c)| (i, c.label.clone(), c.detail.clone()))
                .collect();
            let lsp_code_actions: Vec<(usize, String, bool)> = if lsp_completions.is_empty() {
                lsp_overlay
                    .code_actions
                    .iter()
                    .take(6)
                    .enumerate()
                    .map(|(i, a)| (i, a.title.clone(), a.is_preferred))
                    .collect()
            } else {
                Vec::new()
            };
            let lsp_rename_preview: Vec<(String, u32, String, String)> = lsp_overlay
                .rename_preview
                .iter()
                .take(6)
                .map(|r| {
                    (
                        r.path.clone(),
                        r.line,
                        r.old_text.clone(),
                        r.new_text.clone(),
                    )
                })
                .collect();
            let lsp_call_hierarchy: Vec<(String, Option<String>, String, u32, u16)> = lsp_overlay
                .call_hierarchy
                .iter()
                .take(6)
                .map(|n| {
                    (
                        n.name.clone(),
                        n.detail.clone(),
                        n.path.clone(),
                        n.line,
                        n.depth,
                    )
                })
                .collect();
            let lsp_type_hierarchy: Vec<(String, Option<String>, String, u32, u16)> = lsp_overlay
                .type_hierarchy
                .iter()
                .take(6)
                .map(|n| {
                    (
                        n.name.clone(),
                        n.detail.clone(),
                        n.path.clone(),
                        n.line,
                        n.depth,
                    )
                })
                .collect();

            let show_minimap =
                view.minimap_visible && (!view.terminal_drawer_open || view.terminal_maximized);
            let side_strip = if show_minimap || view.outline_visible {
                let mut strip = div()
                    .flex()
                    .flex_col()
                    .w(px(116.0))
                    .flex_shrink_0()
                    .p_2()
                    .gap_1()
                    .bg(chrome_bg)
                    .border_l_1()
                    .border_color(rgba8(border));
                if view.outline_visible {
                    strip = strip.child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(format!("Outline ({})", ide_symbols.len())),
                    );
                    for (idx, sym) in ide_symbols.iter().take(10).enumerate() {
                        let sym_path = sym.path.clone();
                        let sym_line = sym.line as usize;
                        strip = strip.child(
                            div()
                                .id(SharedString::from(format!("code-outline-{idx}")))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .hover(|s| s.text_color(rgba8(chrome.accent_primary)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let same = this
                                        .workspace
                                        .active_doc
                                        .as_ref()
                                        .is_some_and(|d| d.rel_path == sym_path);
                                    if !same && !sym_path.is_empty() {
                                        let _ = this.open_workspace_file(&sym_path);
                                    }
                                    let res = this.select_editor_line(sym_line);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(format!("L{} {}", sym.line + 1, sym.name)),
                        );
                    }
                }
                if show_minimap {
                    let vp_start = view.workspace.editor_scroll_line;
                    let buckets = compute_minimap_buckets(doc, vp_start, 36, 72);
                    strip = strip.child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("Minimap · {line_count}L")),
                    );
                    let mut map_col = div()
                        .id("code-minimap-strip")
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .gap(px(1.0));
                    for (idx, bucket) in buckets.into_iter().enumerate() {
                        let jump_line = bucket.start_line;
                        let bar_color = if bucket.has_cursor {
                            chrome.accent_primary
                        } else if bucket.has_match {
                            chrome.status_warn
                        } else if bucket.has_bookmark {
                            chrome.accent_primary
                        } else if let Some(mark) = bucket.gutter {
                            match mark {
                                GutterMarkKind::Added => chrome.status_pass,
                                GutterMarkKind::Modified => chrome.status_warn,
                                GutterMarkKind::Deleted => chrome.status_fail,
                            }
                        } else {
                            chrome.fg_muted
                        };
                        let ml_px = (bucket.indent_frac * 92.0).round();
                        let w_px = (bucket.density_frac * 88.0).max(if bucket.has_cursor {
                            20.0
                        } else {
                            0.0
                        });
                        map_col = map_col.child(
                            div()
                                .id(SharedString::from(format!("code-minimap-b-{idx}")))
                                .w_full()
                                .h(px(4.0))
                                .flex()
                                .flex_row()
                                .items_center()
                                .when(bucket.in_viewport, |el| el.bg(rgba8(chrome.bg_selection)))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res =
                                        this.click_editor_canvas(jump_line, 0, 1, false, false);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .when(w_px > 0.0, |el| {
                                    el.child(
                                        div()
                                            .ml(px(ml_px))
                                            .w(px(w_px))
                                            .h(px(2.0))
                                            .rounded(px(1.0))
                                            .bg(rgba8(bar_color)),
                                    )
                                }),
                        );
                    }
                    strip = strip.child(map_col);
                }
                Some(strip)
            } else {
                None
            };

            let _ = (toolbar, lsp_diag_rows, lsp_diag_count);
            let crumb_bg = view
                .active_sublime_code_colors()
                .map_or(chrome.bg_canvas, |(_, bg)| bg);
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .when(view.breadcrumbs_visible, |el| {
                    let mut bar = div()
                        .id("editor-breadcrumbs")
                        .debug_selector(|| "editor-breadcrumbs".to_owned())
                        .flex()
                        .flex_row()
                        .items_center()
                        .h(px(22.0))
                        .gap_1()
                        .px_3()
                        .py_0()
                        .bg(rgba8(crumb_bg))
                        .overflow_hidden()
                        .text_size(px(12.0));
                    let last_idx = raw_crumbs.len().min(64).saturating_sub(1);
                    for (seg_idx, seg) in raw_crumbs.iter().take(64).enumerate() {
                        if seg_idx > 0 {
                            bar = bar.child(div().text_color(rgba8(chrome.fg_muted)).child("›"));
                        }
                        let is_leaf = seg_idx == last_idx;
                        bar = bar.child(
                            div()
                                .id(SharedString::from(format!("editor-crumb-{seg_idx}")))
                                .px_1()
                                .rounded(px(chip_r))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(if is_leaf {
                                    chrome.fg_primary
                                } else {
                                    chrome.fg_muted
                                }))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.click_editor_breadcrumb(seg_idx);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(seg.clone()),
                        );
                    }
                    el.child(bar)
                })
                .when(!sticky_items.is_empty(), |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_col()
                            .px_3()
                            .py_1()
                            .bg(rgba8(chrome.bg_elevated))
                            .when(theme_id.is_high_contrast(), |el| {
                                el.border_b_1().border_color(rgba8(border))
                            })
                            .children(sticky_items.into_iter().map(|t| {
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(t)
                            })),
                    )
                })
                .when(show_preview_strip, |el| el.child(preview_strip))
                .when(conflict_count > 0 && !kiosk, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .px_3()
                            .py_1()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_b_1()
                            .border_color(rgba8(chrome.status_fail))
                            .text_xs()
                            .child(
                                div()
                                    .text_color(rgba8(chrome.status_fail))
                                    .child(format!("3-Way Merge: {conflict_count} unresolved")),
                            )
                            .child(
                                div().flex().flex_row().items_center().gap_2().children(
                                    [
                                        ("Prev", "code-conflict-prev", "editor: prev conflict"),
                                        ("Next", "code-conflict-next", "editor: next conflict"),
                                        (
                                            "Accept Ours",
                                            "merge-Accept Ours",
                                            "editor: resolve conflict ours",
                                        ),
                                        (
                                            "Accept Theirs",
                                            "merge-Accept Theirs",
                                            "editor: resolve conflict theirs",
                                        ),
                                        (
                                            "Accept Both",
                                            "merge-Accept Both",
                                            "editor: resolve conflict both",
                                        ),
                                    ]
                                    .into_iter()
                                    .map(|(lbl, id, act)| {
                                        div()
                                            .id(SharedString::from(id))
                                            .px_2()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_canvas))
                                            .text_color(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.execute_palette_action(act);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(lbl)
                                    }),
                                ),
                            ),
                    )
                })
                .when(show_lsp_popup, |el| {
                    let mut popup = div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .px_3()
                        .py_1()
                        .bg(rgba8(chrome.bg_elevated))
                        .when(theme_id.is_high_contrast(), |el| {
                            el.border_b_1().border_color(rgba8(border))
                        })
                        .text_xs()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .child(lsp_popup_summary.clone()),
                                )
                                .child(
                                    div()
                                        .id("code-lsp-dismiss")
                                        .px_2()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res =
                                                this.execute_palette_action("lsp: dismiss popups");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Dismiss"),
                                ),
                        );
                    for (idx, label, detail) in lsp_completions.clone() {
                        let is_selected = idx == lsp_completion_cursor;
                        let text = match detail {
                            Some(d) => format!("{label}  {d}"),
                            None => label,
                        };
                        popup = popup.child(
                            div()
                                .id(SharedString::from(format!("code-lsp-comp-{idx}")))
                                .px_2()
                                .rounded(px(chip_r))
                                .bg(rgba8(if is_selected {
                                    chrome.bg_selection
                                } else {
                                    chrome.bg_elevated
                                }))
                                .text_color(rgba8(if is_selected {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_primary
                                }))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.shell.ide_mut().lsp_overlay.completion_cursor = idx;
                                    let res = this.execute_palette_action("lsp: accept completion");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(text),
                        );
                    }
                    for (idx, title, preferred) in lsp_code_actions.clone() {
                        let prefix = if preferred { "★ " } else { "" };
                        popup = popup.child(
                            div()
                                .id(SharedString::from(format!("code-lsp-act-{idx}")))
                                .px_2()
                                .rounded(px(chip_r))
                                .text_color(rgba8(if preferred {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_secondary
                                }))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .when(!kiosk, |el| {
                                    el.cursor_pointer().on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            let res = this.apply_lsp_code_action(idx).map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        },
                                    ))
                                })
                                .child(format!("{prefix}{title}")),
                        );
                    }
                    for (idx, (path, line, old_text, new_text)) in
                        lsp_rename_preview.clone().into_iter().enumerate()
                    {
                        let row_path = path.clone();
                        let target_line = line as usize;
                        popup = popup.child(
                            div()
                                .id(SharedString::from(format!("code-lsp-rename-{idx}")))
                                .px_2()
                                .rounded(px(chip_r))
                                .text_color(rgba8(chrome.fg_secondary))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let same = this
                                        .workspace
                                        .active_doc
                                        .as_ref()
                                        .is_some_and(|d| d.rel_path == row_path);
                                    if !same && !row_path.is_empty() {
                                        let _ = this.open_workspace_file(&row_path);
                                    }
                                    let _ = this.select_editor_line(target_line);
                                    this.workspace.editor_scroll_line =
                                        target_line.saturating_sub(4);
                                    cx.notify();
                                }))
                                .child(format!(
                                    "{path}:{} {old_text} -> {new_text}",
                                    line.saturating_add(1)
                                )),
                        );
                    }
                    if !kiosk && !lsp_rename_preview.is_empty() {
                        popup = popup.child(
                            div()
                                .id("code-lsp-rename-apply")
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .text_color(rgba8(chrome.accent_primary))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.apply_lsp_rename_preview().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Apply Rename"),
                        );
                    }
                    for (idx, (name, detail, path, line, depth)) in
                        lsp_call_hierarchy.clone().into_iter().enumerate()
                    {
                        let row_path = path.clone();
                        let target_line = line as usize;
                        let indent = if depth > 0 { "  " } else { "" };
                        let tag = detail.as_deref().unwrap_or("call");
                        popup = popup.child(
                            div()
                                .id(SharedString::from(format!("code-lsp-call-hier-{idx}")))
                                .px_2()
                                .rounded(px(chip_r))
                                .text_color(rgba8(chrome.fg_secondary))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let same = this
                                        .workspace
                                        .active_doc
                                        .as_ref()
                                        .is_some_and(|d| d.rel_path == row_path);
                                    if !same && !row_path.is_empty() {
                                        let _ = this.open_workspace_file(&row_path);
                                    }
                                    let _ = this.select_editor_line(target_line);
                                    this.workspace.editor_scroll_line =
                                        target_line.saturating_sub(4);
                                    cx.notify();
                                }))
                                .child(format!(
                                    "{indent}{name} [{tag}] ({path}:{})",
                                    line.saturating_add(1)
                                )),
                        );
                    }
                    for (idx, (name, detail, path, line, depth)) in
                        lsp_type_hierarchy.clone().into_iter().enumerate()
                    {
                        let row_path = path.clone();
                        let target_line = line as usize;
                        let indent = if depth > 0 { "  " } else { "" };
                        let tag = detail.as_deref().unwrap_or("type");
                        popup = popup.child(
                            div()
                                .id(SharedString::from(format!("code-lsp-type-hier-{idx}")))
                                .px_2()
                                .rounded(px(chip_r))
                                .text_color(rgba8(chrome.fg_secondary))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let same = this
                                        .workspace
                                        .active_doc
                                        .as_ref()
                                        .is_some_and(|d| d.rel_path == row_path);
                                    if !same && !row_path.is_empty() {
                                        let _ = this.open_workspace_file(&row_path);
                                    }
                                    let _ = this.select_editor_line(target_line);
                                    this.workspace.editor_scroll_line =
                                        target_line.saturating_sub(4);
                                    cx.notify();
                                }))
                                .child(format!(
                                    "{indent}{name} [{tag}] ({path}:{})",
                                    line.saturating_add(1)
                                )),
                        );
                    }
                    el.child(popup)
                })
                .child(find_bar)
                .child(edit_bar)
                .child(inline_assistant_bar)
                .when_some(
                    view.inline_hunk_preview
                        .as_ref()
                        .filter(|p| p.rel_path == doc.rel_path)
                        .cloned(),
                    |el, hunk| {
                        let mut card = div()
                            .id("code-inline-hunk-diff")
                            .debug_selector(|| "code-inline-hunk-diff".to_owned())
                            .flex()
                            .flex_col()
                            .mx_3()
                            .my_1()
                            .p_2()
                            .gap_1()
                            .rounded(px(6.0))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(crate::gpui::tokens::surface_divider_ref(
                                theme_id, chrome,
                            )))
                            .font_family(mono.clone())
                            .text_xs()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgba8(chrome.fg_secondary))
                                            .child(format!(
                                                "Git Hunk · L{}",
                                                hunk.anchor_line_1based
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_2()
                                            .when(!kiosk, |row| {
                                                row.child(
                                                    div()
                                                        .id("code-hunk-revert-btn")
                                                        .px_2()
                                                        .py(px(1.0))
                                                        .rounded(px(chip_r))
                                                        .bg(rgba8(chrome.bg_canvas))
                                                        .text_color(rgba8(chrome.status_warn))
                                                        .cursor_pointer()
                                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            let res = this.execute_palette_action(
                                                                "editor: revert git hunk",
                                                            );
                                                            this.apply_action_status(res);
                                                            cx.notify();
                                                        }))
                                                        .child("Revert Hunk"),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .id("code-hunk-close-btn")
                                                    .px_1()
                                                    .rounded(px(chip_r))
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.inline_hunk_preview = None;
                                                        this.status_message =
                                                            "Closed inline git hunk diff."
                                                                .to_owned();
                                                        cx.notify();
                                                    }))
                                                    .child("×"),
                                            ),
                                    ),
                            );
                        for line in hunk.deleted_lines {
                            card = card.child(
                                div()
                                    .text_color(rgba8(chrome.status_fail))
                                    .child(format!("- {line}")),
                            );
                        }
                        for line in hunk.added_lines {
                            card = card.child(
                                div()
                                    .text_color(rgba8(chrome.status_pass))
                                    .child(format!("+ {line}")),
                            );
                        }
                        el.child(card)
                    },
                )
                .when(show_ide_overlay, |el| {
                    el.child(view.render_ide_overlay_bar(cx))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_1()
                        .min_h_0()
                        .child(lines_el)
                        .when_some(side_strip, |el, s| el.child(s)),
                )
        }
        None => div()
            .flex()
            .flex_col()
            .flex_1()
            .items_center()
            .justify_center()
            .gap_3()
            .child(icon("code", 24.0, chrome.fg_muted))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("Select a file in the Explorer or press Cmd+K"),
            ),
    };

    let inner = div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .when(multi_pane_active || view.show_editor_tab_strip(), |el| {
            el.child(tab_strip)
        })
        .child(body);

    let focused_panel = div()
        .id("code-pane")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .overflow_hidden()
        .bg(rgba8(chrome.bg_canvas))
        .child(inner)
        .into_any_element();

    if !multi_pane_active {
        return focused_panel;
    }

    let mut focused_slot = Some(focused_panel);
    let tree = render_split_node(
        view,
        &view.workspace.splits.root,
        focused_pane_id,
        &mut focused_slot,
        pane_count,
        theme_id,
        chrome,
        syn,
        border,
        chrome_bg,
        card_r,
        chip_r,
        z1_border,
        &mono,
        kiosk,
        cx,
    );
    div()
        .flex()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .child(tree)
        .into_any_element()
}

pub(crate) fn parse_hex_rgba8(hex: &str) -> Option<[u8; 4]> {
    let raw = hex.strip_prefix('#')?;
    match raw.len() {
        6 => {
            let r = u8::from_str_radix(&raw[0..2], 16).ok()?;
            let g = u8::from_str_radix(&raw[2..4], 16).ok()?;
            let b = u8::from_str_radix(&raw[4..6], 16).ok()?;
            Some([r, g, b, 0xFF])
        }
        8 => {
            let r = u8::from_str_radix(&raw[0..2], 16).ok()?;
            let g = u8::from_str_radix(&raw[2..4], 16).ok()?;
            let b = u8::from_str_radix(&raw[4..6], 16).ok()?;
            let a = u8::from_str_radix(&raw[6..8], 16).ok()?;
            Some([r, g, b, a])
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::parse_hex_rgba8;

    #[test]
    fn parse_hex_rgba8_accepts_rgb_and_rgba_and_rejects_invalid() {
        assert_eq!(parse_hex_rgba8("#3b82f6"), Some([0x3b, 0x82, 0xf6, 0xFF]));
        assert_eq!(parse_hex_rgba8("#10b98180"), Some([0x10, 0xb9, 0x81, 0x80]));
        assert_eq!(parse_hex_rgba8("3b82f6"), None);
        assert_eq!(parse_hex_rgba8("#fff"), None);
        assert_eq!(parse_hex_rgba8("#zzzzzz"), None);
    }

    #[test]
    fn rscode_previewable_and_subtle_active_line_helpers() {
        use super::{is_previewable_rel_path, subtle_active_line_bg};
        use srx_icons::theme::Rgba8;

        for p in ["README.md", "doc.MARKDOWN", "spec.pdf", "img.png", "a.svg", "x.html"] {
            assert!(is_previewable_rel_path(p), "{p} should be previewable");
        }
        for p in ["src/main.rs", "app.ts", "Cargo.toml", "data.json", "script.py"] {
            assert!(!is_previewable_rel_path(p), "{p} should not be previewable");
        }

        let code_bg = Rgba8 {
            r: 10,
            g: 10,
            b: 10,
            a: 255,
        };
        let fg = Rgba8 {
            r: 228,
            g: 228,
            b: 228,
            a: 255,
        };
        let sel = Rgba8 {
            r: 24,
            g: 79,
            b: 153,
            a: 255,
        };
        let line_bg = subtle_active_line_bg(code_bg, fg);
        assert_ne!(line_bg, code_bg);
        assert_ne!(line_bg, sel);
        assert_eq!(line_bg.r, line_bg.g);
        assert_eq!(line_bg.g, line_bg.b);
        assert!(line_bg.r > code_bg.r && line_bg.r < 48);
    }

    #[test]
    fn line_decoration_cache_invalidates_on_annotations_rev_and_evicts_lru() {
        use super::{
            LineDecorationCache, LineDecorationCacheKey, LineDecorationMap,
            MAX_DECORATION_CACHE_ENTRIES,
        };
        use srx_editor::BufferRev;

        let mut cache = LineDecorationCache::new();
        let rev = BufferRev(7);
        let k1 = LineDecorationCacheKey {
            rel_path: "src/lib.rs".to_owned(),
            buffer_rev: rev,
            annotations_rev: 1,
        };
        let k2 = LineDecorationCacheKey {
            rel_path: "src/lib.rs".to_owned(),
            buffer_rev: rev,
            annotations_rev: 2,
        };

        let first = cache.get_or_insert_with(k1.clone(), || LineDecorationMap {
            open_comment_lines: [(3, true)].into_iter().collect(),
            ..LineDecorationMap::default()
        });
        assert_eq!(first.open_comment_lines.get(&3), Some(&true));
        let _ = cache.get_or_insert_with(k1, LineDecorationMap::default);
        assert_eq!(cache.hits(), 1);
        assert_eq!(cache.misses(), 1);

        // Static BufferRev with new annotations_rev forces rebuild.
        let second = cache.get_or_insert_with(k2, || LineDecorationMap {
            peers_by_line: [(5, ("alice".to_owned(), [0x3b, 0x82, 0xf6, 0xff]))]
                .into_iter()
                .collect(),
            ..LineDecorationMap::default()
        });
        assert!(second.peers_by_line.contains_key(&5));
        assert_eq!(cache.misses(), 2);

        // Fill past MAX_DECORATION_CACHE_ENTRIES and confirm bounded LRU size.
        for i in 0..(MAX_DECORATION_CACHE_ENTRIES + 10) {
            let key = LineDecorationCacheKey {
                rel_path: format!("f{i}.rs"),
                buffer_rev: BufferRev(i as u64),
                annotations_rev: 0,
            };
            let _ = cache.get_or_insert_with(key, LineDecorationMap::default);
        }
        assert_eq!(cache.len(), MAX_DECORATION_CACHE_ENTRIES);
    }
}
