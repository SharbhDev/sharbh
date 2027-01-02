//! GPUI presenters for `ActionListModel`, `ButtonBarModel`, and `SplitTabStripModel`.

use crate::gpui::tokens::rgba8;
use gpui::{
    AnyElement, AnyView, App, AppContext, Context, FontWeight, InteractiveElement, IntoElement,
    ParentElement, Render, Rgba, SharedString, Styled, Window, div, prelude::FluentBuilder, px,
};
use srx_icons::theme::{ChromeTokens, Rgba8};
use srx_kit::{
    ActionListModel, ActionListOrientation, ButtonBarModel, FocusModality, PillPaddingMetrics,
    SplitTabOrientation, SplitTabStripModel, UiDensity, pill_padding_metrics,
    should_show_focus_ring,
};

use super::{sanitize_ui_text, sanitized_selector};

const MAX_ACTION_LIST_ITEMS: usize = 128;
const MAX_SPLIT_TABS: usize = 32;

/// Hover tooltip card displaying a concise control title and explanation.
pub struct HoverTooltip {
    title: SharedString,
    detail: SharedString,
    bg: Rgba8,
    border: Rgba8,
    fg_title: Rgba8,
    fg_detail: Rgba8,
}

impl Render for HoverTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<'_, Self>) -> impl IntoElement {
        div()
            .max_w(px(260.0))
            .px_2p5()
            .py_1p5()
            .rounded(px(8.0))
            .bg(rgba8(self.bg))
            .border_1()
            .border_color(rgba8(self.border))
            .shadow_md()
            .flex()
            .flex_col()
            .gap_0p5()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(self.fg_title))
                    .child(self.title.clone()),
            )
            .when(!self.detail.is_empty(), |el| {
                el.child(
                    div()
                        .text_xs()
                        .text_color(rgba8(self.fg_detail))
                        .child(self.detail.clone()),
                )
            })
    }
}

/// Builds a GPUI hover tooltip factory showing a title and brief explanation.
pub fn hover_tooltip(
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    chrome: &ChromeTokens,
    border: Rgba8,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let title = title.into();
    let detail = detail.into();
    let bg = chrome.bg_elevated;
    let fg_title = chrome.fg_primary;
    let fg_detail = chrome.fg_muted;
    move |_, cx| {
        let title = title.clone();
        let detail = detail.clone();
        cx.new(|_| HoverTooltip {
            title,
            detail,
            bg,
            border,
            fg_title,
            fg_detail,
        })
        .into()
    }
}

/// Shared visual tokens for code-level Prangri GPUI control presenters.
#[derive(Clone, Copy, Debug)]
pub struct ControlStyle {
    pub bg: Rgba,
    pub fg: Rgba,
    pub muted: Rgba,
    pub accent: Rgba,
    pub border: Rgba,
    pub danger: Rgba,
    pub radius_px: f32,
    pub high_contrast: bool,
    pub tv_10ft: bool,
    pub touch: bool,
    pub focus_modality: FocusModality,
}

impl ControlStyle {
    /// Builds a [`ControlStyle`] directly from active [`ChromeTokens`].
    #[must_use]
    pub fn from_chrome(
        chrome: &ChromeTokens,
        radius_px: f32,
        high_contrast: bool,
        tv_10ft: bool,
    ) -> Self {
        Self {
            bg: rgba8(chrome.bg_elevated),
            fg: rgba8(chrome.fg_primary),
            muted: rgba8(chrome.fg_muted),
            accent: rgba8(chrome.accent_primary),
            border: if high_contrast {
                rgba8(chrome.border_default)
            } else {
                rgba8(crate::gpui::tokens::TRANSPARENT_RGBA8)
            },
            danger: rgba8(chrome.status_fail),
            radius_px,
            high_contrast,
            tv_10ft,
            touch: false,
            focus_modality: FocusModality::Pointer,
        }
    }

    /// Overrides the active [`FocusModality`] for modality-aware focus rings.
    #[must_use]
    pub const fn with_focus_modality(mut self, focus_modality: FocusModality) -> Self {
        self.focus_modality = focus_modality;
        self
    }
}

/// Renders an [`ActionListModel`] honoring orientation, disabled items, filtering, and targets.
pub fn render_action_list(
    id: &'static str,
    model: &ActionListModel,
    style: &ControlStyle,
) -> AnyElement {
    render_action_list_with_density(
        id,
        model,
        style,
        srx_kit::CANONICAL_SURFACE_DEFAULTS.density,
    )
}

/// Renders an [`ActionListModel`] using Antigravity pill/button padding for `density`.
pub fn render_action_list_with_density(
    id: &'static str,
    model: &ActionListModel,
    style: &ControlStyle,
    density: UiDensity,
) -> AnyElement {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let pill_pad: PillPaddingMetrics = pill_padding_metrics(density);
    let show_ring = should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    );
    let clean_id = sanitize_ui_text(id);
    let selector = sanitized_selector("action-list", id);
    let mut root = div()
        .debug_selector(move || selector.clone())
        .flex()
        .min_w_0()
        .gap(px(f32::from(pill_pad.btn_gap_px)))
        .bg(style.bg)
        .rounded(px(style.radius_px))
        .when(
            model.orientation() == ActionListOrientation::Vertical,
            |el| el.flex_col(),
        )
        .when(
            model.orientation() == ActionListOrientation::Horizontal,
            |el| el.flex_row().items_center(),
        );

    for idx in model
        .filtered_indices()
        .into_iter()
        .take(MAX_ACTION_LIST_ITEMS)
    {
        let Some(item) = model.items().get(idx) else {
            continue;
        };
        let is_focused = model.focused_index() == Some(idx);
        let is_selected = model.selection().contains(idx);
        let item_sel = format!("action-item:{clean_id}:{}", item.id);
        let fg = if item.disabled {
            style.muted
        } else if is_selected {
            style.bg
        } else {
            style.fg
        };
        let bg = if is_selected && !item.disabled {
            style.accent
        } else {
            style.bg
        };
        let border_color = if is_focused && show_ring && !item.disabled {
            style.accent
        } else {
            style.border
        };

        let mut row = div()
            .debug_selector(move || item_sel.clone())
            .flex()
            .flex_row()
            .items_center()
            .min_h(px(min_target))
            .min_w(px(min_target))
            .px(px(f32::from(pill_pad.btn_px)))
            .py(px(f32::from(pill_pad.btn_py)))
            .gap(px(f32::from(pill_pad.tab_gap_px)))
            .rounded(px((style.radius_px - 2.0).max(0.0)))
            .bg(bg)
            .text_color(fg)
            .border_1()
            .border_color(border_color)
            .child(sanitize_ui_text(&item.label));

        let detail = sanitize_ui_text(&item.detail);
        if !detail.is_empty() {
            row = row.child(div().text_color(style.muted).child(detail));
        }
        root = root.child(row);
    }

    root.into_any_element()
}

/// Renders a horizontal [`ButtonBarModel`] using [`render_action_list`].
pub fn render_button_bar(
    id: &'static str,
    model: &ButtonBarModel,
    style: &ControlStyle,
) -> AnyElement {
    render_action_list(id, model, style)
}

/// Renders a [`SplitTabStripModel`], collapsing to a single column below `640 px`.
pub fn render_split_tab_strip(
    id: &'static str,
    model: &SplitTabStripModel,
    viewport_w: u32,
    style: &ControlStyle,
    primary: AnyElement,
    secondary: AnyElement,
) -> AnyElement {
    let min_target = f32::from(ActionListModel::min_target_px(style.touch, style.tv_10ft));
    let show_ring = should_show_focus_ring(
        style.focus_modality,
        style.high_contrast,
        style.tv_10ft,
        false,
    );
    let collapsed = model.is_collapsed_for_width(viewport_w);
    let clean_id = sanitize_ui_text(id);
    let selector = sanitized_selector("split-tab-strip", id);
    let strip_sel = format!("tab-bar:{clean_id}");
    let mut strip = div()
        .debug_selector(move || strip_sel.clone())
        .flex()
        .flex_row()
        .items_center()
        .gap(px(4.0))
        .min_w_0()
        .overflow_hidden()
        .bg(style.bg);

    for (idx, tab) in model.tabs().iter().take(MAX_SPLIT_TABS).enumerate() {
        let active = idx == model.active_tab();
        let tab_sel = format!("tab:{clean_id}:{}", tab.id);
        let border_color = if active && show_ring {
            style.accent
        } else {
            style.border
        };
        let fg = if tab.disabled {
            style.muted
        } else if active {
            style.accent
        } else {
            style.fg
        };
        strip = strip.child(
            div()
                .debug_selector(move || tab_sel.clone())
                .flex()
                .items_center()
                .min_h(px(min_target))
                .px(px(10.0))
                .rounded(px((style.radius_px - 2.0).max(0.0)))
                .border_1()
                .border_color(border_color)
                .text_color(fg)
                .child(sanitize_ui_text(&tab.label)),
        );
    }

    let is_row = !collapsed && model.orientation() == SplitTabOrientation::Row;
    let body = if collapsed {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .gap(px(4.0))
            .child(div().flex_1().min_w_0().min_h_0().child(primary))
            .child(div().flex_1().min_w_0().min_h_0().child(secondary))
    } else if is_row {
        let ratio = (f32::from(model.effective_ratio_bp().min(10_000)) / 10_000.0).clamp(0.0, 1.0);
        let primary_w = (viewport_w as f32 * ratio).max(1.0);
        div()
            .flex()
            .flex_row()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .child(div().w(px(primary_w)).min_w_0().min_h_0().child(primary))
            .child(div().w(px(1.0)).flex_shrink_0().bg(style.border))
            .child(div().flex_1().min_w_0().min_h_0().child(secondary))
    } else {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .child(div().flex_1().min_w_0().min_h_0().child(primary))
            .child(div().h(px(1.0)).flex_shrink_0().bg(style.border))
            .child(div().flex_1().min_w_0().min_h_0().child(secondary))
    };

    div()
        .debug_selector(move || selector.clone())
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .gap(px(4.0))
        .child(strip)
        .child(body)
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::community::{ThemeRef, palette_for};
    use srx_icons::theme::ThemeId;
    use srx_kit::{ActionItemModel, SplitTabItem};

    fn test_style() -> ControlStyle {
        let palette = palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        ControlStyle::from_chrome(palette.chrome(), 6.0, false, false)
    }

    #[test]
    fn controls_sanitizes_and_bounds_hostile_models() {
        let dirty = "\x1b[31mRed\x1b[0m\x1b]0;title\x07\u{202E}txt\x1b\n";
        let style = test_style();

        let items = (0..200u64)
            .map(|i| ActionItemModel::new(i, dirty, dirty))
            .collect();
        let list = ActionListModel::new(1, dirty, items, ActionListOrientation::Vertical);
        let tabs = (0..64u64).map(|i| SplitTabItem::new(i, dirty)).collect();
        let split = SplitTabStripModel::new(2, dirty, tabs, SplitTabOrientation::Row, u16::MAX);

        let _ = render_action_list(dirty, &list, &style);
        let _ = render_button_bar(dirty, &list, &style);
        let _ = render_split_tab_strip(
            dirty,
            &split,
            480,
            &style,
            div().into_any_element(),
            div().into_any_element(),
        );
        let _ = render_split_tab_strip(
            dirty,
            &split,
            1280,
            &style,
            div().into_any_element(),
            div().into_any_element(),
        );
    }
}
