//! Focus-stable panel wrapper that avoids border-width layout shifts (`#1286`).

use gpui::{AnyElement, InteractiveElement, IntoElement, ParentElement, Rgba, Styled, div, px};

/// Renders a panel whose border width stays constant across focus transitions.
pub fn render_focus_stable_panel(
    id: &'static str,
    focused: bool,
    border_px: f32,
    unfocused_border: Rgba,
    focused_border: Rgba,
    body: AnyElement,
) -> impl IntoElement {
    let selector = format!("focus-stable:{id}");
    div()
        .debug_selector(move || selector.clone())
        .border(px(border_px.max(1.0)))
        .border_color(if focused {
            focused_border
        } else {
            unfocused_border
        })
        .min_w_0()
        .min_h_0()
        .child(body)
}
