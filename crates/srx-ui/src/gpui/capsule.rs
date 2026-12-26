//! Sealed non-stealing `Cedar` Approval SafetyCapsule overlay (`brand/DESIGN.md` §5,
//! `VER-SURF-27`). Uses strictly hoisted `SAFETY_CAPSULES` colors and blocks `Esc`.

use crate::gpui::assets::icon;
use crate::gpui::tokens::{allows_elevation_shadow_for_intent_ref, cedar_capsule_palette, rgba8};
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, Rgba, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_proto::GateStatus;

/// Normative ASD-STE100 micro-hint displayed when `Esc` is pressed on an open approval capsule.
pub use srx_kit::APPROVAL_ESC_MICRO_HINT;

/// Renders the sealed `Cedar` approval overlay (`SafetyCapsule`) with `Esc` blocked.
pub fn render_approval_capsule(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let cap = cedar_capsule_palette(&spec);
    let dm = view.effective_density_metrics();
    let hc = theme_id.is_high_contrast();
    let shadows_allowed =
        allows_elevation_shadow_for_intent_ref(theme_id, view.shell.active_effect_intent());
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
    let scrim_alpha = (f32::from(cap.scrim_min_alpha()) / 255.0).max(0.55);

    let (viewport_w, viewport_h) = view.viewport_size_px();
    let card_w = 560.0_f32.min((viewport_w - 32.0).max(280.0));
    let max_card_h = (viewport_h - 32.0).max(200.0);

    let mut items = div()
        .id("safety-capsule-items-scroll")
        .debug_selector(|| "safety-capsule-items-scroll".to_owned())
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .track_scroll(&view.approval_capsule_scroll)
        .gap_2();
    if live.approvals.is_empty() && live.gates.is_empty() {
        items = items.child(
            div()
                .text_xs()
                .text_color(rgba8(cap.fg()))
                .child("No pending approvals or decision gates."),
        );
    }

    let mut pending_idx = 0usize;
    for ap in &live.approvals {
        let id_ok = ap.id.clone();
        let id_deny = ap.id.clone();
        let is_selected = if ap.status == "pending" {
            let sel = pending_idx == view.approval_selected;
            pending_idx += 1;
            sel
        } else {
            false
        };
        let card_id = ap.id.clone();
        items = items.child(
            div()
                .debug_selector(move || format!("cap-ap-card-{card_id}"))
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded_md()
                .bg(rgba8(cap.bg()))
                .border_2()
                .border_color(if is_selected {
                    rgba8(cap.fg())
                } else {
                    rgba8(cap.border())
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(cap.fg()))
                        .child(icon("shield", 13.0, cap.fg()))
                        .child(format!("[APPROVAL] {}", ap.title)),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(cap.fg()))
                        .child(format!("{} · {}", ap.scope, ap.status)),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(cap.fg()))
                        .child(crate::daemon::format_approval_binding(ap)),
                )
                .child({
                    let digest = ap.canonical_payload_blake3();
                    let short_hex: String =
                        digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
                    div()
                        .text_xs()
                        .text_color(rgba8(cap.fg()))
                        .child(format!("payload blake3: {short_hex}"))
                })
                .when(!kiosk && ap.status == "pending", |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                div()
                                    .id(SharedString::from(format!("cap-ap-ok-{}", ap.id)))
                                    .px_3()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8(cap.fg()))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(cap.bg()))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.decide_approval(id_ok.clone(), true);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Allow (Enter)"),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("cap-ap-deny-{}", ap.id)))
                                    .px_3()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8(cap.bg()))
                                    .border_1()
                                    .border_color(rgba8(cap.border()))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(cap.fg()))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.decide_approval(id_deny.clone(), false);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Deny (D)"),
                            ),
                    )
                }),
        );
    }

    for gate in &live.gates {
        let gid = gate.id.clone();
        let is_selected = if gate.status == GateStatus::Open {
            let sel = pending_idx == view.approval_selected;
            pending_idx += 1;
            sel
        } else {
            false
        };
        let gate_card_id = gate.id.clone();
        items = items.child(
            div()
                .debug_selector(move || format!("cap-gate-card-{gate_card_id}"))
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded_md()
                .bg(rgba8(cap.bg()))
                .border_2()
                .border_color(if is_selected {
                    rgba8(cap.fg())
                } else {
                    rgba8(cap.border())
                })
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(cap.fg()))
                        .child(format!("[GATE] {}", gate.question)),
                )
                .when(!kiosk && gate.status == GateStatus::Open, |el| {
                    el.child(
                        div()
                            .id(SharedString::from(format!("cap-gate-ok-{}", gate.id)))
                            .px_3()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8(cap.fg()))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(cap.bg()))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.resolve_gate(gid.clone(), "approve".to_owned());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Approve Gate (Enter)"),
                    )
                }),
        );
    }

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
                .w(px(card_w))
                .max_h(px(max_card_h))
                .overflow_hidden()
                .gap(px(dm.capsule_gap_px as f32))
                .p(px(dm.capsule_pad_px as f32))
                .rounded_lg()
                .bg(rgba8(cap.bg()))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(rgba8(cap.border()))
                .when(shadows_allowed, |el| el.shadow_lg())
                .on_click(|_, _, _| {})
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_shrink_0()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(cap.fg()))
                                .child(icon("shield", 16.0, cap.fg()))
                                .child("Sealed Cedar Approvals"),
                        )
                        .child(
                            div()
                                .id("capsule-btn-minimize")
                                .debug_selector(|| "capsule-btn-minimize".to_owned())
                                .flex_shrink_0()
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8(cap.bg()))
                                .border_1()
                                .border_color(rgba8(cap.border()))
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgba8(cap.fg()))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.minimize_approval_capsule();
                                    cx.notify();
                                }))
                                .child("Minimize (Alt+A)"),
                        ),
                )
                .when(view.approval_esc_hint_visible, |el| {
                    el.child(
                        div()
                            .id("capsule-esc-hint")
                            .debug_selector(|| "capsule-esc-hint".to_owned())
                            .flex_shrink_0()
                            .px_3()
                            .py_2()
                            .rounded_sm()
                            .bg(rgba8(cap.bg()))
                            .border_1()
                            .border_color(rgba8(cap.border()))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(cap.fg()))
                            .child(APPROVAL_ESC_MICRO_HINT),
                    )
                })
                .child(items),
        )
}

/// Renders the Zone-0 confirmation overlay for a staged `srx://thread/` deep link (`>= 500 ms` dwell).
pub fn render_thread_join_capsule(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let cap = cedar_capsule_palette(&spec);
    let dm = view.effective_density_metrics();
    let hc = theme_id.is_high_contrast();
    let shadows_allowed =
        allows_elevation_shadow_for_intent_ref(theme_id, view.shell.active_effect_intent());
    let kiosk = view.shell.is_kiosk_tv();
    let scrim_alpha = (f32::from(cap.scrim_min_alpha()) / 255.0).max(0.55);
    let (thread_id, relay_url) = view
        .pending_thread_join
        .as_ref()
        .map(|p| (p.thread_id.as_str(), p.relay_url.as_str()))
        .unwrap_or(("", ""));

    let (viewport_w, viewport_h) = view.viewport_size_px();
    let card_w = 520.0_f32.min((viewport_w - 32.0).max(280.0));
    let max_card_h = (viewport_h - 32.0).max(200.0);

    div()
        .id("safety-thread-join-scrim")
        .debug_selector(|| "safety-thread-join-scrim".to_owned())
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
        // Swallow backdrop clicks so external thread joins never auto-confirm.
        .on_click(|_, _, _| {})
        .child(
            div()
                .id("safety-thread-join-card")
                .debug_selector(|| "safety-thread-join-card".to_owned())
                .flex()
                .flex_col()
                .w(px(card_w))
                .max_h(px(max_card_h))
                .overflow_hidden()
                .gap(px(dm.capsule_gap_px as f32))
                .p(px(dm.capsule_pad_px as f32))
                .rounded_lg()
                .bg(rgba8(cap.bg()))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(rgba8(cap.border()))
                .when(shadows_allowed, |el| el.shadow_lg())
                .on_click(|_, _, _| {})
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_shrink_0()
                        .items_center()
                        .gap_2()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(cap.fg()))
                        .child(icon("shield", 16.0, cap.fg()))
                        .child("Confirm Thread Join"),
                )
                .child(
                    div()
                        .id("safety-thread-join-scroll")
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .overflow_y_scroll()
                        .gap_1()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8(cap.fg()))
                                .child(format!("Thread: {thread_id}")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8(cap.fg()))
                                .child(format!("Relay: {relay_url}")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8(cap.fg()))
                                .child("Wait 500 ms before you confirm this external thread link."),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_shrink_0()
                        .gap_2()
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id("capsule-thread-join-confirm")
                                    .debug_selector(|| "capsule-thread-join-confirm".to_owned())
                                    .px_3()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgba8(cap.fg()))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(cap.bg()))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let elapsed_ms =
                                            this.pending_thread_join.as_ref().map_or(0, |p| {
                                                u64::try_from(p.opened_at.elapsed().as_millis())
                                                    .unwrap_or(u64::MAX)
                                            });
                                        let res = this.confirm_pending_thread_join(elapsed_ms);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Confirm Join"),
                            )
                        })
                        .child(
                            div()
                                .id("capsule-thread-join-cancel")
                                .debug_selector(|| "capsule-thread-join-cancel".to_owned())
                                .px_3()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8(cap.bg()))
                                .border_1()
                                .border_color(rgba8(cap.border()))
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(cap.fg()))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cancel_pending_thread_join();
                                    cx.notify();
                                }))
                                .child("Cancel"),
                        ),
                ),
        )
}
