//! Interactive drag-resize sashes for the desktop workbench panes (`design/workbench.md`).

use crate::gpui::tokens::rgba8;
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, MouseDownEvent, ParentElement, Styled,
    div, px,
};
use srx_icons::theme::Rgba8;

/// Pane divider targeted by an active pointer drag gesture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeHandle {
    Rail,
    Inspector,
    CenterSplit,
}

/// Renders a 4 px vertical drag-resize sash between horizontal sibling panes.
pub fn render_vertical_sash(
    id: &'static str,
    handle: ResizeHandle,
    active: bool,
    accent_color: Rgba8,
    line_color: Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let accent = rgba8(accent_color);
    let line = rgba8(line_color);
    div()
        .id(id)
        .debug_selector(move || id.to_owned())
        .flex()
        .flex_row()
        .items_stretch()
        .justify_center()
        .w(px(4.0))
        .flex_shrink_0()
        .cursor_col_resize()
        .hover(move |s| s.bg(accent))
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
        .child(
            div()
                .w(px(1.0))
                .h_full()
                .bg(if active { accent } else { line }),
        )
}

/// Renders a 4 px horizontal drag-resize sash between vertically stacked panes.
pub fn render_horizontal_sash(
    id: &'static str,
    handle: ResizeHandle,
    active: bool,
    accent_color: Rgba8,
    line_color: Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let accent = rgba8(accent_color);
    let line = rgba8(line_color);
    div()
        .id(id)
        .debug_selector(move || id.to_owned())
        .flex()
        .flex_col()
        .items_stretch()
        .justify_center()
        .h(px(4.0))
        .flex_shrink_0()
        .cursor_row_resize()
        .hover(move |s| s.bg(accent))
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
        .child(
            div()
                .h(px(1.0))
                .w_full()
                .bg(if active { accent } else { line }),
        )
}
