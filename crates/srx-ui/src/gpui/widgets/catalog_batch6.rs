//! GPUI presenters for code-level Prangri M3B Batch 6 models (`48`-widget catalog parity).

use gpui::{AnyElement, Div, InteractiveElement, IntoElement, ParentElement, Styled, div, px};
use srx_kit::{
    EmptyStateCardModel, SearchFilterBarModel, SplitDividerModel, SplitTabOrientation,
    StepperWizardModel, TabPanelContainerModel, ToastSeverity, WizardOrientation,
    should_show_focus_ring,
};

use super::controls::ControlStyle;
use super::input::placeholder_color;
use super::{sanitize_ui_text, sanitized_selector};

const MAX_TAB_PANEL_PAGES: usize = 32;
const MAX_TAB_PANEL_ROWS: usize = 128;
const MAX_WIZARD_STEPS: usize = 32;

fn show_ring(style: &ControlStyle) -> bool {
    should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    )
}

/// Renders an interactive [`SplitDividerModel`] with proportional track and handle indicator.
pub fn render_split_divider_div(
    id: impl Into<String>,
    model: &SplitDividerModel,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("split-divider", &id);
    let ring = model.is_focused() && show_ring(style);
    let axis = match model.orientation() {
        SplitTabOrientation::Row => "Row",
        SplitTabOrientation::Column => "Col",
    };
    let ratio_pct = model.effective_ratio_bp().min(10_000) / 100;
    let state_tag = if model.is_disabled() {
        " [-]"
    } else if model.is_dragging() {
        " [drag]"
    } else {
        ""
    };
    let (first_px, second_px) = model.split_extents(200);
    let first_flex = f32::from(first_px.max(1) as u16);
    let second_flex = f32::from(second_px.max(1) as u16);

    div()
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
        .border_color(if ring { style.accent } else { style.border })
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
                        .text_color(if model.is_disabled() {
                            style.muted
                        } else {
                            style.fg
                        })
                        .child(format!("{}{}", sanitize_ui_text(model.label()), state_tag)),
                )
                .child(
                    div()
                        .text_color(style.muted)
                        .child(format!("{axis} · {ratio_pct}%")),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .w_full()
                .min_w_0()
                .h(px(10.0))
                .gap(px(3.0))
                .child(
                    div()
                        .h(px(4.0))
                        .rounded(px(2.0))
                        .bg(if model.is_disabled() {
                            style.muted
                        } else {
                            style.accent
                        })
                        .flex_grow(first_flex)
                        .min_w(px(8.0)),
                )
                .child(div().w(px(4.0)).h(px(10.0)).rounded(px(2.0)).bg(style.fg))
                .child(
                    div()
                        .h(px(4.0))
                        .rounded(px(2.0))
                        .bg(style.border)
                        .flex_grow(second_flex)
                        .min_w(px(8.0)),
                ),
        )
}

/// Renders an interactive [`SplitDividerModel`] element.
pub fn render_split_divider(
    id: &'static str,
    model: &SplitDividerModel,
    style: &ControlStyle,
) -> AnyElement {
    render_split_divider_div(id, model, style).into_any_element()
}

/// Renders a [`SearchFilterBarModel`] with `[Aa]` / `[W]` toggle pills and match counter.
pub fn render_search_filter_bar_div(
    id: impl Into<String>,
    model: &SearchFilterBarModel,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("search-filter-bar", &id);
    let ring = model.is_focused() && show_ring(style);
    let fg = if model.is_disabled() {
        style.muted
    } else {
        style.fg
    };
    let state_tag = if model.is_dismissed() {
        " [dismissed]"
    } else if model.is_disabled() {
        " [-]"
    } else {
        ""
    };
    let body_text = if model.query().is_empty() {
        sanitize_ui_text(model.placeholder())
    } else {
        sanitize_ui_text(model.query())
    };
    let body_color = if model.query().is_empty() {
        placeholder_color(style.muted)
    } else if model.is_disabled() {
        style.muted
    } else {
        fg
    };
    let case_tag = if model.case_sensitive() {
        "[*Aa*]"
    } else {
        "[Aa]"
    };
    let word_tag = if model.whole_word() { "[*W*]" } else { "[W]" };

    div()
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
        .border_color(if ring { style.accent } else { style.border })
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
                .child(div().text_color(style.muted).child(format!(
                    "{}{}",
                    sanitize_ui_text(model.label()),
                    state_tag
                )))
                .child(div().text_color(style.muted).child(format!(
                    "{}/{}",
                    model.match_index(),
                    model.match_count()
                ))),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .w_full()
                .min_w_0()
                .gap(px(6.0))
                .text_xs()
                .child(div().min_w_0().text_color(body_color).child(body_text))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(4.0))
                        .child(
                            div()
                                .px(px(4.0))
                                .py(px(1.0))
                                .rounded(px(3.0))
                                .border_1()
                                .border_color(if model.case_sensitive() {
                                    style.accent
                                } else {
                                    style.border
                                })
                                .text_color(if model.case_sensitive() {
                                    style.accent
                                } else {
                                    style.muted
                                })
                                .child(case_tag),
                        )
                        .child(
                            div()
                                .px(px(4.0))
                                .py(px(1.0))
                                .rounded(px(3.0))
                                .border_1()
                                .border_color(if model.whole_word() {
                                    style.accent
                                } else {
                                    style.border
                                })
                                .text_color(if model.whole_word() {
                                    style.accent
                                } else {
                                    style.muted
                                })
                                .child(word_tag),
                        ),
                ),
        )
}

/// Renders a [`SearchFilterBarModel`] element.
pub fn render_search_filter_bar(
    id: &'static str,
    model: &SearchFilterBarModel,
    style: &ControlStyle,
) -> AnyElement {
    render_search_filter_bar_div(id, model, style).into_any_element()
}

/// Renders an [`EmptyStateCardModel`] with non-color severity marker and optional CTA chip.
pub fn render_empty_state_card_div(
    id: impl Into<String>,
    model: &EmptyStateCardModel,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("empty-state", &id);
    let ring = model.is_focused() && show_ring(style);
    let accent_c = match model.severity() {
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
        .p(px(10.0))
        .gap(px(4.0))
        .rounded(px((style.radius_px - 2.0).max(0.0)))
        .bg(style.bg)
        .border_1()
        .border_color(if ring { style.accent } else { accent_c })
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .w_full()
                .min_w_0()
                .gap(px(6.0))
                .text_xs()
                .child(div().text_color(accent_c).child(model.severity().marker()))
                .child(
                    div()
                        .text_color(style.fg)
                        .child(sanitize_ui_text(model.title())),
                ),
        )
        .child(
            div()
                .min_w_0()
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.body())),
        );

    if let Some(action) = model.action_label() {
        let action = sanitize_ui_text(action);
        let disabled = model.is_action_disabled();
        card = card.child(
            div()
                .flex()
                .flex_row()
                .w_full()
                .min_w_0()
                .pt(px(2.0))
                .child(
                    div()
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px((style.radius_px - 3.0).max(0.0)))
                        .border_1()
                        .border_color(if disabled { style.border } else { style.accent })
                        .text_xs()
                        .text_color(if disabled { style.muted } else { style.fg })
                        .child(if disabled {
                            format!("[-] {action}")
                        } else {
                            action
                        }),
                ),
        );
    }
    card
}

/// Renders an [`EmptyStateCardModel`] element.
pub fn render_empty_state_card(
    id: &'static str,
    model: &EmptyStateCardModel,
    style: &ControlStyle,
) -> AnyElement {
    render_empty_state_card_div(id, model, style).into_any_element()
}

/// Renders a [`TabPanelContainerModel`] with marked tab headers and bounded visible lines.
pub fn render_tab_panel_container_div(
    id: impl Into<String>,
    model: &TabPanelContainerModel,
    max_rows: usize,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("tab-panel", &id);
    let ring = model.is_focused() && show_ring(style);

    let mut strip = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .w_full()
        .min_w_0()
        .gap(px(4.0))
        .text_xs();
    for (idx, page) in model.pages().iter().take(MAX_TAB_PANEL_PAGES).enumerate() {
        let selected = idx == model.active_index();
        strip = strip.child(
            div()
                .px(px(6.0))
                .py(px(2.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(if selected { style.accent } else { style.border })
                .text_color(if page.tab.disabled {
                    style.muted
                } else if selected {
                    style.fg
                } else {
                    style.muted
                })
                .child(sanitize_ui_text(&page.format_marker(selected))),
        );
    }

    let limit = max_rows.min(MAX_TAB_PANEL_ROWS);
    let mut body = div().flex().flex_col().w_full().min_w_0().gap(px(2.0));
    for line in model.visible_lines(limit) {
        body = body.child(
            div()
                .min_w_0()
                .text_xs()
                .text_color(style.fg)
                .child(sanitize_ui_text(line)),
        );
    }

    div()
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
        .border_color(if ring { style.accent } else { style.border })
        .child(
            div()
                .min_w_0()
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label())),
        )
        .child(strip)
        .child(body)
}

/// Renders a [`TabPanelContainerModel`] element.
pub fn render_tab_panel_container(
    id: &'static str,
    model: &TabPanelContainerModel,
    max_rows: usize,
    style: &ControlStyle,
) -> AnyElement {
    render_tab_panel_container_div(id, model, max_rows, style).into_any_element()
}

/// Renders a [`StepperWizardModel`] with non-color step markers and active step detail.
pub fn render_stepper_wizard_div(
    id: impl Into<String>,
    model: &StepperWizardModel,
    style: &ControlStyle,
) -> Div {
    let id = id.into();
    let selector = sanitized_selector("stepper-wizard", &id);
    let ring = model.is_focused() && show_ring(style);

    let mut steps_el = div().flex().w_full().min_w_0().gap(px(4.0)).text_xs();
    steps_el = match model.orientation() {
        WizardOrientation::Horizontal => steps_el.flex_row().flex_wrap(),
        WizardOrientation::Vertical => steps_el.flex_col(),
    };
    for (idx, step) in model.steps().iter().take(MAX_WIZARD_STEPS).enumerate() {
        let active = idx == model.active_index();
        steps_el = steps_el.child(
            div()
                .px(px(6.0))
                .py(px(2.0))
                .rounded(px(3.0))
                .border_1()
                .border_color(if active { style.accent } else { style.border })
                .text_color(if step.disabled {
                    style.muted
                } else if active {
                    style.fg
                } else {
                    style.muted
                })
                .child(sanitize_ui_text(&step.format_row())),
        );
    }

    let mut root = div()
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
        .border_color(if ring { style.accent } else { style.border })
        .child(
            div()
                .min_w_0()
                .text_xs()
                .text_color(style.muted)
                .child(sanitize_ui_text(model.label())),
        )
        .child(steps_el);

    if let Some(active) = model.active_step() {
        let detail = sanitize_ui_text(&active.detail);
        if !detail.is_empty() {
            root = root.child(
                div()
                    .min_w_0()
                    .text_xs()
                    .text_color(style.muted)
                    .child(detail),
            );
        }
    }
    root
}

/// Renders a [`StepperWizardModel`] element.
pub fn render_stepper_wizard(
    id: &'static str,
    model: &StepperWizardModel,
    style: &ControlStyle,
) -> AnyElement {
    render_stepper_wizard_div(id, model, style).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{TabPanelPage, WizardStep};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn batch6_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let split = SplitDividerModel::new(1, dirty, SplitTabOrientation::Row, u16::MAX, 4);
        let search = SearchFilterBarModel::new(2, dirty, dirty).with_query(dirty);
        let empty =
            EmptyStateCardModel::new(3, ToastSeverity::Warn, dirty, dirty).with_action(dirty);
        let pages = (0..64u64)
            .map(|i| TabPanelPage::new(i, dirty, (0..256).map(|_| dirty.to_owned()).collect()))
            .collect();
        let tabs = TabPanelContainerModel::new(4, dirty, pages);
        let steps = (0..64u64)
            .map(|i| WizardStep::new(i, dirty, dirty))
            .collect();
        let wizard = StepperWizardModel::new(5, dirty, steps).with_active(0);

        let _ = render_split_divider_div(dirty, &split, &style);
        let _ = render_search_filter_bar_div(dirty, &search, &style);
        let _ = render_empty_state_card_div(dirty, &empty, &style);
        let _ = render_tab_panel_container_div(dirty, &tabs, usize::MAX, &style);
        let _ = render_stepper_wizard_div(dirty, &wizard, &style);
    }
}
