//! Interactive drag-resize sashes for the desktop workbench panes (`design/workbench.md`).

use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, MouseDownEvent, Styled, div,
    prelude::FluentBuilder, px,
};
use srx_icons::theme::Rgba8;

/// Pane divider targeted by an active pointer drag gesture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeHandle {
    Rail,
    Inspector,
    CenterSplit,
    TerminalDock,
}

/// Renders a 6 px transparent vertical drag-resize gutter between horizontal sibling panes.
pub fn render_vertical_sash(
    id: &'static str,
    handle: ResizeHandle,
    active: bool,
    accent_color: Rgba8,
    _line_color: Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let accent = crate::gpui::tokens::with_alpha(accent_color, 180);
    let hover_accent = crate::gpui::tokens::with_alpha(accent_color, 96);
    div()
        .id(id)
        .flex()
        .flex_row()
        .items_stretch()
        .justify_center()
        .w(px(6.0))
        .flex_shrink_0()
        .cursor_col_resize()
        .when(active, |el| el.bg(accent))
        .hover(move |s| s.bg(hover_accent))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                if ev.click_count >= 2 {
                    this.reset_resize(handle);
                } else {
                    this.begin_resize(handle, ev.position);
                }
                cx.notify();
            }),
        )
}

/// Renders a 6 px transparent horizontal drag-resize gutter between vertically stacked panes.
pub fn render_horizontal_sash(
    id: &'static str,
    handle: ResizeHandle,
    active: bool,
    accent_color: Rgba8,
    _line_color: Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let accent = crate::gpui::tokens::with_alpha(accent_color, 180);
    let hover_accent = crate::gpui::tokens::with_alpha(accent_color, 96);
    div()
        .id(id)
        .flex()
        .flex_col()
        .items_stretch()
        .justify_center()
        .h(px(6.0))
        .flex_shrink_0()
        .cursor_row_resize()
        .when(active, |el| el.bg(accent))
        .hover(move |s| s.bg(hover_accent))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                if ev.click_count >= 2 {
                    this.reset_resize(handle);
                } else {
                    this.begin_resize(handle, ev.position);
                }
                cx.notify();
            }),
        )
}
