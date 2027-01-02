//! GPUI presenters for code-level Prangri M3B Batch 5 models (`43`-widget catalog parity).

use gpui::{
    AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div,
    prelude::FluentBuilder, px,
};
use srx_kit::{
    ActionListModel, ComboboxModel, KpiStatCardModel, SegmentedControlModel, TextAreaModel,
    ToastSeverity, TooltipPopoverModel, should_show_focus_ring,
};

use super::controls::ControlStyle;
use super::input::placeholder_color;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_TEXT_AREA_ROWS: usize = 256;
const MAX_COMBOBOX_ROWS: usize = 128;
const MAX_SEGMENTED_ITEMS: usize = 32;
const MAX_KPI_SAMPLES: usize = 64;

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders a bounded multi-line [`TextAreaModel`] as a styled [`Div`].
pub fn render_text_area_div(
    id: impl Into<String>,
    model: &TextAreaModel,
    max_rows: usize,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("text-area", &id);
    let ring = model.is_focused() && !model.is_disabled() && show_ring(style);
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.fg
    };
    let ro_tag = if model.is_read_only() { " [RO]" } else { "" };
    let empty = model.total_bytes() == 0 && model.line_count() == 1;

    let limit = max_rows.min(MAX_TEXT_AREA_ROWS);
    let mut body = div().flex().flex_col().w_full().min_w_0().gap(px(2.0));
    if empty {
        body = body.child(
            div()
                .min_w_0()
                .text_xs()
                .text_color(placeholder_color(style.muted))
                .child(sanitize_ui_text(model.placeholder())),
        );
    } else {
        for idx in 0..model.line_count().min(limit) {
            let line = sanitize_ui_text(&model.display_line(idx).unwrap_or_default());
            body = body.child(
                div()
                    .min_w_0()
                    .text_xs()
                    .text_color(fg)
                    .child(if line.is_empty() {
                        " ".to_owned()
                    } else {
                        line
                    }),
            );
        }
    }

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .min_h(px(56.0))
        .p(px(8.0))
        .gap(px(4.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { style.border })
        .child(
            div()
                .flex()
                .flex_row()
                .justify_between()
                .w_full()
                .min_w_0()
                .text_xs()
                .text_color(style.muted)
                .child(format!("{}{}", sanitize_ui_text(model.label()), ro_tag))
                .child(format!(
                    "{}L · {}B",
                    model.line_count(),
                    model.total_bytes()
                )),
        )
        .child(body)
}

/// Renders a bounded [`TextAreaModel`] element.
pub fn render_text_area(
    id: &'static str,
    model: &TextAreaModel,
    max_rows: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_text_area_div(id, model, max_rows, style).into_any_element()
}

/// Renders a filterable [`ComboboxModel`] as a styled [`Div`]; dropdown suppressed when sealed.
pub fn render_combobox_div(
    id: impl Into<String>,
    model: &ComboboxModel,
    max_rows: usize,
    sealed: bool,
    style: &ControlStyle,
) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let id = id.into();
    let selector = sanitized_selector("combobox", &id);
    let ring = model.is_focused() && show_ring(style);
    let display = if !model.query().is_empty() {
        sanitize_ui_text(model.query())
    } else if let Some(sel) = model.selected_index() {
        model.options().get(sel).map_or_else(
            || sanitize_ui_text(model.placeholder()),
            |o| sanitize_ui_text(&o.label),
        )
    } else {
        sanitize_ui_text(model.placeholder())
    };

    let mut container = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .gap(px(4.0))
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .w_full()
                .min_w_0()
                .min_h(px(min_target))
                .px(px(10.0))
                .py(px(5.0))
                .gap(px(6.0))
                .rounded(px((style.radius_px - 2.0).max(0.0)))
                .bg(style.bg)
                .border_1()
                .border_color(if ring { style.accent } else { style.border })
                .text_xs()
                .child(
                    div()
                        .text_color(style.muted)
                        .child(sanitize_ui_text(model.label())),
                )
                .child(div().min_w_0().text_color(style.fg).child(display)),
        );

    if model.is_open() && !sealed {
        let active = model.active_filtered_index();
        let limit = max_rows.min(MAX_COMBOBOX_ROWS);
        let mut popup = div()
            .flex()
            .flex_col()
            .w_full()
            .min_w_0()
            .overflow_hidden()
            .p(px(4.0))
            .gap(px(2.0))
            .rounded(px((style.radius_px - 2.0).max(0.0)))
            .bg(style.bg)
            .border_1()
            .border_color(style.border);
        for (f_idx, &raw_idx) in model.filtered_indices().iter().take(limit).enumerate() {
            if let Some(opt) = model.options().get(raw_idx) {
                let is_active = active == Some(f_idx);
                let is_selected = model.selected_index() == Some(raw_idx);
                let fg = if opt.disabled {
                    style.muted
                } else if is_selected {
                    style.accent
                } else {
                    style.fg
                };
                popup = popup.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px(4.0))
                        .when(is_active && ring && !opt.disabled, |el| {
                            el.border_1().border_color(style.accent)
                        })
                        .text_xs()
                        .text_color(fg)
                        .child(sanitize_ui_text(&opt.label)),
                );
            }
        }
        container = container.child(popup);
    }
    container
}

/// Renders a filterable [`ComboboxModel`] element.
pub fn render_combobox(
    id: &'static str,
    model: &ComboboxModel,
    max_rows: usize,
    sealed: bool,
    style: &ControlStyle,
) -> AnyElement {
    render_combobox_div(id, model, max_rows, sealed, style).into_any_element()
}

/// Renders a horizontal [`SegmentedControlModel`] as a styled [`Div`].
pub fn render_segmented_control_div(
    id: impl Into<String>,
    model: &SegmentedControlModel,
    style: &ControlStyle,
) -> Div {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let id = id.into();
    let selector = sanitized_selector("segmented-control", &id);
    let selected = model.selected_index();
    let active = model.active_index();
    let ring = model.is_focused() && show_ring(style);

    let mut row = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .gap(px(4.0));
    for (idx, item) in model.items().iter().take(MAX_SEGMENTED_ITEMS).enumerate() {
        let is_selected = selected == Some(idx);
        let is_active = active == Some(idx);
        let border_c = if is_selected || (is_active && ring) {
            style.accent
        } else {
            style.border
        };
        let fg_c = if item.disabled {
            style.muted
        } else if is_selected {
            style.accent
        } else {
            style.fg
        };
        row = row.child(
            div()
                .flex()
                .items_center()
                .min_h(px(min_target.min(28.0)))
                .px(px(8.0))
                .py(px(3.0))
                .rounded(px((style.radius_px - 2.0).max(0.0)))
                .bg(style.bg)
                .border_1()
                .border_color(border_c)
                .text_xs()
                .text_color(fg_c)
                .child(sanitize_ui_text(&item.format_marker(is_selected))),
        );
    }

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .gap(px(5.0))
        .child(
            div()
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label())),
        )
        .child(row)
}

/// Renders a horizontal [`SegmentedControlModel`] element.
pub fn render_segmented_control(
    id: &'static str,
    model: &SegmentedControlModel,
    style: &ControlStyle,
) -> AnyElement {
    render_segmented_control_div(id, model, style).into_any_element()
}

/// Renders an anchored Band-1 [`TooltipPopoverModel`]; collapses to `0x0` when closed or sealed.
pub fn render_tooltip_popover_div(
    id: impl Into<String>,
    model: &TooltipPopoverModel,
    sealed: bool,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("tooltip-popover", &id);
    if !model.is_open() || sealed {
        return div()
            .debug_selector(move || selector.clone())
            .w_0()
            .h_0()
            .overflow_hidden();
    }
    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .px(px(10.0))
        .py(px(6.0))
        .gap(px(2.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(style.accent)
        .text_xs()
        .child(
            div()
                .min_w_0()
                .text_color(style.fg)
                .child(sanitize_ui_text(model.title())),
        )
        .child(
            div()
                .min_w_0()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.body())),
        )
}

/// Renders a Band-1 [`TooltipPopoverModel`] element.
pub fn render_tooltip_popover(
    id: &'static str,
    model: &TooltipPopoverModel,
    sealed: bool,
    style: &ControlStyle,
) -> AnyElement {
    render_tooltip_popover_div(id, model, sealed, style).into_any_element()
}

/// Renders a telemetry [`KpiStatCardModel`] with trend delta and clipped sparkline.
pub fn render_kpi_stat_card_div(
    id: impl Into<String>,
    model: &KpiStatCardModel,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("kpi-stat-card", &id);
    let border_c = match model.severity() {
        ToastSeverity::Fail => style.danger,
        ToastSeverity::Pass | ToastSeverity::Warn => style.accent,
        ToastSeverity::Info => style.border,
    };
    let mut card = div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .p(px(8.0))
        .gap(px(5.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(border_c)
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .justify_between()
                .w_full()
                .min_w_0()
                .gap(px(6.0))
                .text_xs()
                .child(
                    div()
                        .text_color(style.muted)
                        .child(sanitize_ui_text(model.title())),
                )
                .child(
                    div()
                        .text_color(border_c)
                        .child(sanitize_ui_text(&model.format_delta())),
                ),
        )
        .child(
            div()
                .min_w_0()
                .text_xs()
                .text_color(style.fg)
                .child(format!(
                    "{}{}",
                    sanitize_ui_text(model.value()),
                    sanitize_ui_text(model.unit())
                )),
        );

    if !model.samples().is_empty() {
        let mut spark = div()
            .flex()
            .flex_row()
            .items_end()
            .w_full()
            .min_w_0()
            .h(px(18.0))
            .gap(px(2.0))
            .overflow_hidden();
        for &s in model.samples().iter().take(MAX_KPI_SAMPLES) {
            let h = ((f32::from(s.min(10_000)) / 10_000.0) * 18.0).clamp(2.0, 18.0);
            spark = spark.child(div().w(px(6.0)).h(px(h)).rounded(px(1.0)).bg(border_c));
        }
        card = card.child(spark);
    }
    card
}

/// Renders a telemetry [`KpiStatCardModel`] element.
pub fn render_kpi_stat_card(
    id: &'static str,
    model: &KpiStatCardModel,
    style: &ControlStyle,
) -> AnyElement {
    render_kpi_stat_card_div(id, model, style).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{ActionItemModel, SegmentItem};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn batch5_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let area = TextAreaModel::new(1, dirty, dirty).with_text(dirty);
        let options = (0..200u64)
            .map(|i| ActionItemModel::new(i, dirty, dirty))
            .collect();
        let mut combo = ComboboxModel::new(2, dirty, dirty, options).with_selected(0);
        combo.open();
        let segments = (0..64u64).map(|i| SegmentItem::new(i, dirty)).collect();
        let seg = SegmentedControlModel::new(3, dirty, segments).with_selected(0);
        let tip = TooltipPopoverModel::new(4, dirty, dirty, 10, 20, true);
        let mut kpi = KpiStatCardModel::new(5, dirty, dirty, ToastSeverity::Pass)
            .with_unit(dirty)
            .with_delta_bps(250);
        for _ in 0..200 {
            kpi.push_sample(u16::MAX);
        }

        let _ = render_text_area_div(dirty, &area, usize::MAX, &style);
        let _ = render_combobox_div(dirty, &combo, usize::MAX, false, &style);
        let _ = render_combobox_div(dirty, &combo, usize::MAX, true, &style);
        let _ = render_segmented_control_div(dirty, &seg, &style);
        let _ = render_tooltip_popover_div(dirty, &tip, false, &style);
        let _ = render_tooltip_popover_div(dirty, &tip, true, &style);
        let _ = render_kpi_stat_card_div(dirty, &kpi, &style);
    }
}
