//! Scrollable host wrapper (`SrxSubviewShell`) for secondary tabs and `aux_pane` (`#1283`).

use crate::gpui::tokens::rgba8;
use gpui::{
    AnyElement, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};
use srx_icons::theme::ChromeTokens;

/// Renders a single vertically scrollable container with a non-scrolling header.
pub fn render_subview_shell(
    id: &'static str,
    title: &str,
    chrome: &ChromeTokens,
    body: AnyElement,
) -> impl IntoElement {
    let header_title = title.to_owned();
    div()
        .id(id)
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .overflow_hidden()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .flex_shrink_0()
                .px_3()
                .py(px(6.0))
                .border_b_1()
                .border_color(rgba8(chrome.border_subtle))
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_secondary))
                .child(header_title),
        )
        .child(
            div()
                .id(gpui::SharedString::from(format!("{id}-scroll")))
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_y_scroll()
                .child(body),
        )
}
