//! Dedicated non-dismissible Zone 0 SafetyCapsule overlay slot (`ADR-0021`).

use crate::gpui::tokens::rgba8;
use gpui::{
    AnyElement, InteractiveElement, IntoElement, ParentElement, Rgba, StatefulInteractiveElement,
    Styled, div, prelude::FluentBuilder, px,
};
use srx_icons::theme::SafetyCapsuleStyle;

/// Renders the opaque, unblurred, non-dismissible Zone 0 SafetyCapsule overlay slot.
pub fn render_zone0_overlay_slot(
    cap: &SafetyCapsuleStyle,
    high_contrast: bool,
    shadows_allowed: bool,
    max_w_px: f32,
    pad_px: f32,
    gap_px: f32,
    card_body: AnyElement,
) -> AnyElement {
    let scrim_alpha = (f32::from(cap.scrim_min_alpha()) / 255.0).max(0.55);
    div()
        .id("safety-capsule-scrim")
        .debug_selector(|| "safety-capsule-scrim".to_owned())
        .absolute()
        .inset_0()
        .p_4()
        .flex()
        .items_center()
        .justify_center()
        .bg(Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: scrim_alpha,
        })
        // Swallow backdrop clicks so approvals never auto-dismiss or auto-deny.
        .on_click(|_, _, _| {})
        .child(
            div()
                .id("safety-capsule-card")
                .debug_selector(|| "safety-capsule-card".to_owned())
                .flex()
                .flex_col()
                .w(px(max_w_px))
                .max_w_full()
                .max_h_full()
                .overflow_hidden()
                .gap(px(gap_px))
                .p(px(pad_px))
                .rounded_lg()
                .bg(rgba8(cap.bg()))
                .when(high_contrast, |el| el.border_2())
                .when(!high_contrast, |el| el.border_1())
                .border_color(rgba8(cap.border()))
                .when(shadows_allowed, |el| el.shadow_lg())
                .on_click(|_, _, _| {})
                .child(card_body),
        )
        .into_any_element()
}
