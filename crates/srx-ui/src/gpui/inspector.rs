//! Collapsible right Agent / Diff / Plan / Approvals inspector (`design/workbench.md`).

use crate::antigravity::format_short_change_id;
use crate::gpui::assets::{file_icon, icon, icon_id_styled, resolve_icon_id};
use crate::gpui::tokens::{
    allows_elevation_shadow_ref, cedar_capsule_palette, morph_card_radius_px, morph_chip_radius_px,
    morph_chrome_bg_palette_opacity, morph_control_radius_px, rgba8, surface_divider_ref,
    surface_raised_rim_ref, zone1_accent_border_ref,
};
use crate::gpui::widgets::{SrxTextInput, hover_tooltip};
use crate::gpui_app::{ReviewSubTab, SharbhDesktopView};
use crate::security::DropPasteGuard;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px, uniform_list,
};
use srx_icons::IconStyle;
use srx_kit::{
    DiffHunkRisk, PlanProposalReviewModel, VirtualDiffProjection, VirtualDiffRowKind,
    standardized_risk_label,
};
use srx_proto::GateStatus;
use std::cell::Cell;
use std::ops::Range;
use std::rc::Rc;

/// Renders the collapsible 328 px right contextual inspector panel.
pub fn render_inspector(
    view: &SharbhDesktopView,
    effective_width_px: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let intent = view.shell.active_effect_intent();
    let dm = view.effective_density_metrics();
    let item_gap = dm.item_gap_px as f32;
    let card_pad = dm.card_pad_px as f32;

    let border = surface_divider_ref(theme_id, chrome);
    let top_bar_overlaid = view.resolved_chrome_policy().mask.hide_top_bar
        && view.tab_strip.visibility == srx_kit::TabStripVisibility::AutoHide
        && !view.distraction_free;
    let card_r = morph_card_radius_px(intent);

    let tabs: [(srx_kit::ToolId, Option<ReviewSubTab>, &str, &str, &str); 12] = [
        (
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Files),
            "folder-open",
            "Files",
            "Browse workspace files and directories.",
        ),
        (
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Diff),
            "diff",
            "Diff",
            "Inspect staged and working tree diffs.",
        ),
        (
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Approvals),
            "shield",
            "Approvals",
            "Review pending approvals and decision gates.",
        ),
        (
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Plan),
            "layers",
            "Plan",
            "View active plan graph and steps.",
        ),
        (
            srx_kit::ToolId::BackgroundTasks,
            None,
            "play",
            "Agents",
            "Monitor background agents and tasks.",
        ),
        (
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Debug),
            "alert",
            "Debug",
            "Inspect debugger sessions and diagnostics.",
        ),
        (
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Tests),
            "check",
            "Tests",
            "Inspect test runs and verification status.",
        ),
        (
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Notebooks),
            "code",
            "Notebooks",
            "Browse interactive notebook outputs.",
        ),
        (
            srx_kit::ToolId::Plugins,
            None,
            "package",
            "Plugins",
            "Manage installed plugins and tools.",
        ),
        (
            srx_kit::ToolId::BlockStack,
            None,
            "history",
            "BlockStack",
            "Inspect stacked blocks and snapshots.",
        ),
        (
            srx_kit::ToolId::Browser,
            None,
            "globe",
            "Browser",
            "Open the isolated out-of-process browser.",
        ),
        (
            srx_kit::ToolId::Media,
            None,
            "image",
            "Media",
            "Preview attached images and media.",
        ),
    ];

    let mut seg = div()
        .id("insp-tab-strip")
        .debug_selector(|| "insp-tab-strip".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .flex_shrink_0()
        .min_w_0()
        .overflow_x_scroll()
        .gap(px(2.0))
        .px(px(6.0))
        .py(px(4.0))
        .when(theme_id.is_high_contrast(), |el| {
            el.border_b_1()
                .border_color(rgba8(zone1_accent_border_ref(theme_id, chrome, intent)))
        });
    for (tool, sub, glyph, label, desc) in tabs {
        let active =
            view.active_drawer_tool == tool && sub.is_none_or(|s| view.review_sub_tab == s);
        seg = seg.child(
            div()
                .id(SharedString::from(format!("insp-tab-{label}")))
                .debug_selector(move || format!("insp-tab-{label}"))
                .flex()
                .flex_row()
                .flex_shrink_0()
                .items_center()
                .justify_center()
                .w(px(28.0))
                .h(px(26.0))
                .rounded(px(morph_chip_radius_px(intent)))
                .when(active, |el| el.bg(rgba8(chrome.bg_selection)))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .cursor_pointer()
                .tooltip(hover_tooltip(label, desc, chrome, border))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_drawer_view(tool, sub);
                    cx.notify();
                }))
                .child(icon_id_styled(
                    resolve_icon_id(glyph),
                    13.0,
                    if active {
                        IconStyle::Filled
                    } else {
                        IconStyle::Outline
                    },
                    if active {
                        chrome.accent_primary
                    } else {
                        chrome.fg_muted
                    },
                )),
        );
    }

    let body = match view.active_drawer_tool {
        srx_kit::ToolId::BackgroundTasks => render_agents_body(view, cx).into_any_element(),
        srx_kit::ToolId::Plugins => render_plugins_body(view, cx).into_any_element(),
        srx_kit::ToolId::BlockStack => render_block_stack_body(view, cx).into_any_element(),
        srx_kit::ToolId::Browser => div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .debug_selector(|| "insp-browser-body".to_owned())
            .child(view.render_browser_panel(cx))
            .into_any_element(),
        srx_kit::ToolId::Media => div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .debug_selector(|| "insp-media-body".to_owned())
            .child(view.render_preview_panel(cx))
            .into_any_element(),
        _ => match view.review_sub_tab {
            ReviewSubTab::Files => crate::gpui::rail::render_explorer_body(view, cx),
            ReviewSubTab::Approvals => render_approvals_body(view, cx).into_any_element(),
            ReviewSubTab::Diff => render_diff_body(view, cx).into_any_element(),
            ReviewSubTab::Plan => render_plan_body(view, cx).into_any_element(),
            ReviewSubTab::Debug => render_debug_body(view, cx).into_any_element(),
            ReviewSubTab::Tests => render_tests_body(view, cx).into_any_element(),
            ReviewSubTab::Notebooks => render_notebooks_body(view, cx).into_any_element(),
        },
    };

    let is_diff_tab = view.active_drawer_tool == srx_kit::ToolId::Review
        && view.review_sub_tab == ReviewSubTab::Diff;
    let body_wrap = if is_diff_tab {
        div()
            .id("inspector-diff-host")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .p(px(card_pad))
            .gap(px(item_gap))
            .child(body)
            .into_any_element()
    } else {
        div()
            .id("inspector-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .p(px(card_pad))
            .gap(px(item_gap))
            .overflow_y_scroll()
            .track_scroll(&view.inspector_scroll)
            .child(body)
            .into_any_element()
    };

    div()
        .id("inspector-panel")
        .debug_selector(|| "inspector-panel".to_owned())
        .flex()
        .flex_col()
        .w(px(effective_width_px))
        .flex_shrink_0()
        .min_h_0()
        .overflow_hidden()
        .when(top_bar_overlaid, |el| el.pt(px(40.0)))
        .rounded(px(card_r.max(10.0)))
        .bg(morph_chrome_bg_palette_opacity(
            spec,
            intent,
            view.shell.chrome_opacity_effective_pct,
        ))
        .border_1()
        .border_color(surface_raised_rim_ref(false, theme_id, chrome))
        .when(
            !theme_id.is_high_contrast() && allows_elevation_shadow_ref(theme_id),
            |el| el.shadow_md(),
        )
        .child(seg)
        .child(body_wrap)
}

fn render_approvals_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let cap = cedar_capsule_palette(spec);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let ctrl_r = morph_control_radius_px(intent);
    let hc = theme_id.is_high_contrast();
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
    let mut col = div().flex().flex_col().gap_2();

    if live.approvals.is_empty() && live.gates.is_empty() {
        return col.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No pending approvals or decision gates."),
        );
    }

    for ap in &live.approvals {
        let id_ok = ap.id.clone();
        let id_session = ap.id.clone();
        let id_deny = ap.id.clone();
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(card_r))
                .bg(rgba8(cap.bg()))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(rgba8(cap.border()))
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
                .when(!kiosk && ap.status == "pending", |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                div()
                                    .id(SharedString::from(format!("insp-ap-ok-{}", ap.id)))
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8(chrome.status_pass))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_inverse))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.decide_approval(id_ok.clone(), true);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Approve"),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("insp-ap-session-{}", ap.id)))
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8(cap.bg()))
                                    .border_1()
                                    .border_color(rgba8(cap.border()))
                                    .text_xs()
                                    .text_color(rgba8(cap.fg()))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.decide_approval_with_note(
                                            id_session.clone(),
                                            true,
                                            Some("allow_for_session".to_owned()),
                                        );
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Allow session"),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("insp-ap-deny-{}", ap.id)))
                                    .px_2()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8(chrome.status_fail))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_inverse))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.decide_approval(id_deny.clone(), false);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Deny"),
                            ),
                    )
                }),
        );
    }

    for gate in &live.gates {
        let gid = gate.id.clone();
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(card_r))
                .bg(rgba8(cap.bg()))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(rgba8(cap.border()))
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
                            .id(SharedString::from(format!("insp-gate-ok-{}", gate.id)))
                            .px_2()
                            .py_1()
                            .rounded(px(ctrl_r))
                            .bg(rgba8(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.resolve_gate(gid.clone(), "approve".to_owned());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Approve Gate"),
                    )
                }),
        );
    }
    col
}

fn render_diff_comments_section(
    view: &SharbhDesktopView,
    card_r: f32,
    chip_r: f32,
    border: srx_icons::theme::Rgba8,
    kiosk: bool,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> Option<gpui::AnyElement> {
    if view.oc.diff_comments.is_empty() && !view.oc.diff_comment_composer_open {
        return None;
    }
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let mut box_el = div()
        .id("insp-diff-comments")
        .debug_selector(|| "insp-diff-comments".to_owned())
        .flex()
        .flex_col()
        .gap_1()
        .p_2()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_elevated))
        .border_1()
        .border_color(rgba8(border))
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_muted))
                .child(format!("REVIEW COMMENTS ({})", view.oc.diff_comments.len())),
        );
    if view.oc.diff_comment_composer_open && !kiosk {
        let input_focused = view.active_input == crate::gpui_app::InputTarget::OcDiffComment;
        let draft_display = view
            .ime_state
            .display_with_preedit(&view.oc.diff_comment_draft);
        let target_label = format!(
            "{}:L{}",
            if view.oc.diff_comment_target_path.is_empty() {
                "workspace"
            } else {
                view.oc.diff_comment_target_path.as_str()
            },
            view.oc.diff_comment_target_line.max(1)
        );
        box_el = box_el.child(
            div()
                .id("insp-diff-comment-form")
                .debug_selector(|| "insp-diff-comment-form".to_owned())
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(border))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(target_label),
                )
                .child(
                    div()
                        .id("insp-diff-comment-input")
                        .debug_selector(|| "insp-diff-comment-input".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(if input_focused {
                            chrome.focus_ring
                        } else {
                            border
                        }))
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(crate::gpui_app::InputTarget::OcDiffComment);
                            cx.notify();
                        }))
                        .child({
                            let guard = DropPasteGuard::new();
                            let bounds_slot = if input_focused {
                                view.ime_state.bounds_cell()
                            } else {
                                Rc::new(Cell::new(None))
                            };
                            SrxTextInput {
                                id: "diff-comment",
                                guard: &guard,
                                text: &draft_display,
                                placeholder: "Add hash-anchored review comment...",
                                focused: input_focused,
                                fg: rgba8(chrome.fg_primary),
                                muted: rgba8(chrome.fg_muted),
                                caret_bg: rgba8(chrome.accent_primary),
                                bounds_slot,
                            }
                            .render()
                        }),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .id("insp-diff-comment-submit")
                                .debug_selector(|| "insp-diff-comment-submit".to_owned())
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.accent_primary))
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.oc_submit_diff_comment().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Post"),
                        )
                        .child(
                            div()
                                .id("insp-diff-comment-cancel")
                                .debug_selector(|| "insp-diff-comment-cancel".to_owned())
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8(border))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.oc_close_diff_comment_composer();
                                    cx.notify();
                                }))
                                .child("Cancel"),
                        ),
                ),
        );
    }
    for (idx, comment) in view.oc.diff_comments.iter().take(32).enumerate() {
        let cid = comment.annotation_id.clone();
        let send_cid = comment.annotation_id.clone();
        let resolved = comment.resolved;
        let eff_start = comment.anchored_line_start.unwrap_or(comment.line_start);
        let eff_end = comment.anchored_line_end.unwrap_or(comment.line_end);
        let b3_short: String = comment.line_blake3_prefix_hex.chars().take(8).collect();
        let anchor_label = match comment.anchor_status.as_deref() {
            Some("relocated") => format!("relocated L{eff_start}"),
            Some("orphaned") => "orphaned".to_owned(),
            Some("exact") => "exact".to_owned(),
            _ => "anchored".to_owned(),
        };
        let is_orphaned = comment.anchor_status.as_deref() == Some("orphaned");
        box_el = box_el.child(
            div()
                .flex()
                .flex_col()
                .min_w_0()
                .gap_1()
                .p_2()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(border))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .min_w_0()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .min_w_0()
                                .text_xs()
                                .text_color(rgba8(if is_orphaned {
                                    chrome.status_warn
                                } else {
                                    chrome.fg_muted
                                }))
                                .child(format!(
                                    "{}:{}-{} [{}] #{} · {}",
                                    comment.file_path,
                                    eff_start,
                                    eff_end,
                                    anchor_label,
                                    b3_short,
                                    comment.author
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_shrink_0()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8(if resolved {
                                            chrome.status_pass
                                        } else {
                                            chrome.status_warn
                                        }))
                                        .child(if resolved { "Resolved" } else { "Open" }),
                                )
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "insp-diff-comment-send-{idx}"
                                            )))
                                            .debug_selector(move || {
                                                format!("insp-diff-comment-send-{idx}")
                                            })
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_elevated))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_xs()
                                            .whitespace_nowrap()
                                            .text_color(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.oc_send_diff_comment_to_agent(
                                                    send_cid.clone(),
                                                );
                                                cx.notify();
                                            }))
                                            .child("Send to Agent"),
                                    )
                                })
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "insp-diff-comment-toggle-{idx}"
                                            )))
                                            .debug_selector(move || {
                                                format!("insp-diff-comment-toggle-{idx}")
                                            })
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_elevated))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_xs()
                                            .whitespace_nowrap()
                                            .text_color(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.oc_toggle_resolve_diff_comment(cid.clone());
                                                cx.notify();
                                            }))
                                            .child(if resolved { "Reopen" } else { "Resolve" }),
                                    )
                                }),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(comment.body.clone()),
                ),
        );
    }
    Some(box_el.into_any_element())
}

fn render_diff_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = surface_divider_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let kiosk = view.shell.is_kiosk_tv();
    let projection = VirtualDiffProjection::from_review(
        &view.shell.diff_review,
        view.show_boilerplate_hunks,
        view.diff_truncated,
    );
    let total_rows = projection.total_rows();
    let high_cnt = projection.high_risk_count();
    let boil_cnt = projection.boilerplate_count();
    let hunks = &view.shell.diff_review.hunks;
    let mut col = div().flex().flex_col().flex_1().min_h_0().min_w_0().gap_2();
    col = col.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .flex_wrap()
            .gap_1()
            .child(
                div()
                    .id("insp-diff-load")
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.load_active_session_diff().map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Refresh"),
            )
            .when(!kiosk, |el| {
                let mode_label = match view.oc.settings.diff_mode {
                    crate::opencode_desk::DiffViewMode::Unified => "Unified",
                    crate::opencode_desk::DiffViewMode::Split => "Split",
                };
                el.child(
                    div()
                        .id("insp-diff-mode")
                        .debug_selector(|| "insp-diff-mode".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.oc_toggle_diff_mode();
                            cx.notify();
                        }))
                        .child(mode_label),
                )
                .child({
                    let multi_label = match view.shell.ide().multi_diff.layout {
                        crate::ide::DiffViewLayout::SingleFile => "Single",
                        crate::ide::DiffViewLayout::MultiFile => "Multi",
                    };
                    div()
                        .id("insp-diff-multi")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("diff: toggle multi-file");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(multi_label)
                })
                .child(
                    div()
                        .id("insp-diff-add-comment-toggle")
                        .debug_selector(|| "insp-diff-add-comment-toggle".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .when(view.oc.diff_comment_composer_open, |b| {
                            b.bg(rgba8(chrome.bg_selection))
                        })
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(if view.oc.diff_comment_composer_open {
                            chrome.accent_primary
                        } else {
                            chrome.fg_secondary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.oc.diff_comment_composer_open {
                                this.oc_close_diff_comment_composer();
                            } else {
                                let res = this.oc_open_diff_comment_composer(None, None);
                                this.apply_action_status(res);
                            }
                            cx.notify();
                        }))
                        .child("+ Comment"),
                )
            })
            .when(high_cnt > 0, |el| {
                el.child(
                    div()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.status_warn))
                        .child(format!("{high_cnt} High Risk")),
                )
            })
            .when(boil_cnt > 0, |el| {
                el.child(
                    div()
                        .id("insp-diff-toggle-fold")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_boilerplate_hunks();
                            cx.notify();
                        }))
                        .child(if view.show_boilerplate_hunks {
                            format!("Fold {boil_cnt} auto")
                        } else {
                            format!("Show {boil_cnt} folded")
                        }),
                )
            })
            .when(!kiosk && !hunks.is_empty(), |el| {
                el.child(
                    div()
                        .id("insp-diff-reject-all")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .text_xs()
                        .text_color(rgba8(chrome.status_fail))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.reject_all_agent_hunks();
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child("Reject Agent"),
                )
            }),
    );

    if view.diff_truncated {
        col = col.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .border_1()
                .border_color(rgba8(chrome.status_warn))
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.status_warn))
                .child(format!(
                    "TRUNCATED — showing {} hunk(s) within viewport budget.",
                    projection.hunk_count()
                )),
        );
    }

    if !kiosk && let Some(ptc) = view.shell.ptc_trace.as_ref() {
        let mut ptc_card = div()
            .id("insp-ptc-trace-card")
            .flex()
            .flex_col()
            .gap_1()
            .px_2()
            .py_1()
            .rounded(px(card_r))
            .border_1()
            .border_color(rgba8(border))
            .bg(rgba8(chrome.bg_recessed))
            .text_xs()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!("Code Mode · {}", ptc.status_pill.badge_text)),
            );
        for step in &ptc.steps {
            let status_mark = if step.ok { "+" } else { "!" };
            let step_idx = step.index;
            let mut row = div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                    "[{status_mark}] #{step_idx} {} ({} B)",
                    step.tool_name, step.byte_len
                )));
            if step.spilled_slot_id.is_some() && step.span_preview.is_none() {
                row = row.child(
                    div()
                        .id(("insp-ptc-span", step_idx as usize))
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let res = this.ptc_load_step_span(step_idx);
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child("Load span"),
                );
            }
            ptc_card = ptc_card.child(row);
            if let Some(preview) = step.span_preview.as_deref() {
                let suffix = if step.span_truncated { " [trunc]" } else { "" };
                ptc_card = ptc_card.child(
                    div()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("{preview}{suffix}")),
                );
            }
        }
        let paths = view.shell.ptc_diff_drawer_paths();
        if !paths.is_empty() {
            ptc_card = ptc_card.child(
                div()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("Paths: {}", paths.join(", "))),
            );
        }
        if let Some(banner) = ptc.approval_banner.as_ref() {
            let rev_tag = if banner.non_reversible {
                " [NON-REVERSIBLE]"
            } else {
                ""
            };
            ptc_card = ptc_card
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.status_warn))
                        .child(format!(
                            "Approval{rev_tag}: {} · Origin: {}",
                            banner.tool_name,
                            srx_kit::trust_rank_label(banner.taint_rank)
                        )),
                )
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(banner.esc_micro_hint.clone()),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(
                            div()
                                .id("insp-ptc-approve")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.accent_primary))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.ptc_resume_decision(true);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Allow"),
                        )
                        .child(
                            div()
                                .id("insp-ptc-deny")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_color(rgba8(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.ptc_resume_decision(false);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Deny"),
                        ),
                );
        }
        if ptc.can_rollback()
            && let Some(act) = ptc.rollback_action.as_ref()
        {
            ptc_card = ptc_card.child(
                div()
                    .id("insp-ptc-rollback")
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .border_1()
                    .border_color(rgba8(chrome.status_warn))
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.ptc_rollback_last();
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child(act.label.clone()),
            );
        }
        col = col.child(ptc_card);
    }

    if let Some(toast) = &view.shell.diff_review.active_toast {
        let secs = toast.remaining_ms.div_ceil(1_000);
        col = col.child(
            div()
                .id("insp-diff-undo-toast")
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .px_2()
                .py_1()
                .rounded(px(card_r))
                .border_1()
                .border_color(rgba8(chrome.status_warn))
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!("Rejected agent hunks · UndoToast ({secs}s)")),
                )
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id("insp-diff-undo-restore")
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.accent_primary))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.undo_reject_all();
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Restore"),
                    )
                }),
        );
    }

    let comments_el = render_diff_comments_section(view, card_r, chip_r, border, kiosk, cx);
    if hunks.is_empty() {
        return col
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("Clean worktree (0 hunks)."),
            )
            .when_some(comments_el, |el, c| el.child(c));
    }

    let list_el = uniform_list(
        "insp-diff-virtual-list",
        total_rows,
        cx.processor(|this, range: Range<usize>, _window, cx| {
            let theme_id = this.shell.theme_ref();
            let spec = this.shell.active_palette();
            let chrome = spec.chrome();
            let syn = spec.syntax();
            let diff = spec.diff();
            let border = surface_divider_ref(theme_id, chrome);
            let intent = this.shell.active_effect_intent();
            let chip_r = morph_chip_radius_px(intent);
            let kiosk = this.shell.is_kiosk_tv();
            let projection = VirtualDiffProjection::from_review(
                &this.shell.diff_review,
                this.show_boilerplate_hunks,
                this.diff_truncated,
            );
            projection
                .slice(&this.shell.diff_review, range)
                .into_iter()
                .map(|row| match row.kind {
                    VirtualDiffRowKind::HunkHeader {
                        hunk_index: _,
                        path,
                        risk,
                        line_count,
                        change_id,
                        is_human_edit,
                    } => {
                        let short_id = format_short_change_id(&change_id);
                        let prov_label = match this.oc.provenance_for(&change_id) {
                            Some(prov) => {
                                let short_prompt: String =
                                    prov.prompt_title.chars().take(18).collect();
                                format!("Turn {} · {} · {}", prov.turn_id, short_prompt, short_id)
                            }
                            None => format!("ChangeId · {short_id}"),
                        };
                        let risk_label = standardized_risk_label(risk, false);
                        div()
                            .id(SharedString::from(format!(
                                "insp-hunk-hdr-{}",
                                row.row_index
                            )))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .px_2()
                            .py_1()
                            .border_t_1()
                            .border_color(rgba8(border))
                            .bg(rgba8(chrome.bg_elevated))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .min_w_0()
                                    .child(file_icon(&path, false, false, 12.0, syn, chrome))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .text_ellipsis()
                                            .whitespace_nowrap()
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_primary))
                                            .child(format!("{path} ({line_count})")),
                                    )
                                    .when(risk != DiffHunkRisk::Normal, |el| {
                                        el.child(
                                            div()
                                                .px_1()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgba8(if risk == DiffHunkRisk::High {
                                                    chrome.status_warn
                                                } else {
                                                    chrome.fg_muted
                                                }))
                                                .child(risk_label),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "insp-hunk-prov-{short_id}-{}",
                                                row.row_index
                                            )))
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_1()
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_recessed))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_xs()
                                            .text_color(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.jump_to_change_provenance(change_id);
                                                cx.notify();
                                            }))
                                            .child(icon(
                                                "sharbh-change-id",
                                                10.0,
                                                chrome.accent_primary,
                                            ))
                                            .child(prov_label),
                                    )
                                    .when(!kiosk, |el| {
                                        el.child(
                                            div()
                                                .id(SharedString::from(format!(
                                                    "insp-hunk-accept-{short_id}-{}",
                                                    row.row_index
                                                )))
                                                .px_1()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_xs()
                                                .text_color(rgba8(chrome.status_pass))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let res = this.accept_diff_hunk(change_id);
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Accept"),
                                        )
                                        .when(
                                            !is_human_edit,
                                            |el| {
                                                el.child(
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "insp-hunk-reject-{short_id}-{}",
                                                            row.row_index
                                                        )))
                                                        .px_1()
                                                        .rounded(px(chip_r))
                                                        .bg(rgba8(chrome.bg_recessed))
                                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                        .text_xs()
                                                        .text_color(rgba8(chrome.status_fail))
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                let res = this
                                                                    .reject_diff_hunk(change_id);
                                                                this.apply_action_status(res);
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child("Reject"),
                                                )
                                            },
                                        )
                                    }),
                            )
                            .into_any_element()
                    }
                    VirtualDiffRowKind::FoldedBanner {
                        hunk_index: _,
                        path,
                        line_count,
                        change_id: _,
                    } => div()
                        .id(SharedString::from(format!(
                            "insp-hunk-folded-{}",
                            row.row_index
                        )))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .py_1()
                        .border_t_1()
                        .border_color(rgba8(border))
                        .bg(rgba8(chrome.bg_recessed))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_boilerplate_hunks();
                            cx.notify();
                        }))
                        .child(format!(
                            "{} · {path} ({line_count} lines) — click to expand",
                            standardized_risk_label(DiffHunkRisk::Boilerplate, true)
                        ))
                        .into_any_element(),
                    VirtualDiffRowKind::DiffLine {
                        hunk_index: _,
                        line_index: _,
                        text,
                    } => {
                        let (bg, fg) = if text.starts_with("@@") {
                            (diff.hunk_bg, diff.hunk_fg)
                        } else if text.starts_with('+') {
                            (diff.add_bg, diff.add_fg)
                        } else if text.starts_with('-') {
                            (diff.del_bg, diff.del_fg)
                        } else {
                            (chrome.bg_canvas, chrome.fg_secondary)
                        };
                        div()
                            .px_2()
                            .bg(rgba8(bg))
                            .text_xs()
                            .text_color(rgba8(fg))
                            .child(text)
                            .into_any_element()
                    }
                })
                .collect()
        }),
    )
    .track_scroll(&view.diff_scroll)
    .flex_1()
    .min_h_0();

    col = col.child(
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .rounded(px(card_r))
            .border_1()
            .border_color(rgba8(border))
            .overflow_hidden()
            .child(list_el),
    );
    if let Some(comments_box) = comments_el {
        col = col.child(comments_box);
    }
    let scm_commits = view.shell.ide().scm_graph.visible_commits();
    let timeline_entries = view.shell.ide().timeline.entries();
    if !scm_commits.is_empty() || !timeline_entries.is_empty() {
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(format!(
                            "SCM Graph: {}  ·  Timeline: {}",
                            scm_commits.len(),
                            timeline_entries.len()
                        )),
                )
                .children(scm_commits.into_iter().take(4).map(|c| {
                    div()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("* [lane {}] {} {}", c.lane, c.oid, c.short_message))
                })),
        );
    }
    col
}

fn render_plan_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = surface_divider_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let kiosk = view.shell.is_kiosk_tv();
    let mut col = div().flex().flex_col().gap_2();

    if let Some(review) = &view.shell.proposal_review {
        let sel = review.selected_count();
        let total = review.total_count();
        let tainted = review.has_tainted_sources();
        let mut card = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_elevated))
            .border_1()
            .border_color(rgba8(border))
            .text_xs()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!("Plan Preview ({sel}/{total})")),
                    )
                    .when(tainted, |el| {
                        el.child(
                            div()
                                .text_color(rgba8(cedar_capsule_palette(spec).border()))
                                .child("[TAINTED]"),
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
                                .id("insp-plan-prop-all")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.select_all_proposal_entries();
                                    cx.notify();
                                }))
                                .child("All"),
                        )
                        .child(
                            div()
                                .id("insp-plan-prop-none")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.clear_all_proposal_entries();
                                    cx.notify();
                                }))
                                .child("None"),
                        )
                        .child(
                            div()
                                .id("insp-plan-prop-apply")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(if sel > 0 {
                                    chrome.accent_primary
                                } else {
                                    chrome.bg_recessed
                                }))
                                .text_color(rgba8(if sel > 0 {
                                    chrome.accent_on_primary
                                } else {
                                    chrome.fg_muted
                                }))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.apply_active_proposal();
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Apply"),
                        )
                        .child(
                            div()
                                .id("insp-plan-prop-discard")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.status_fail))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.discard_active_proposal();
                                    cx.notify();
                                }))
                                .child("Discard"),
                        )
                    }),
            );
        if sel > 0 && sel < total {
            card = card.child(
                div()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("Partial selection requires refreshed batch digest before apply."),
            );
        }
        for (idx, entry) in review.batch.entries.iter().take(32).enumerate() {
            let checked = review.is_selected(idx);
            let marker = if checked { "[x]" } else { "[ ]" };
            let label = PlanProposalReviewModel::entry_label(entry);
            card = card.child(
                div()
                    .id(SharedString::from(format!("insp-plan-prop-row-{idx}")))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_1()
                    .py_1()
                    .rounded(px(chip_r))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .when(!kiosk, |el| {
                        el.cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.toggle_proposal_entry(idx);
                                cx.notify();
                            }))
                    })
                    .child(
                        div()
                            .text_color(rgba8(if checked {
                                chrome.accent_primary
                            } else {
                                chrome.fg_muted
                            }))
                            .child(marker),
                    )
                    .child(
                        div()
                            .text_color(rgba8(if checked {
                                chrome.fg_primary
                            } else {
                                chrome.fg_muted
                            }))
                            .child(label),
                    ),
            );
        }
        col = col.child(card);
    }

    col = col.child(
        div()
            .id("insp-plan-load")
            .px_2()
            .py_1()
            .rounded(px(chip_r))
            .bg(rgba8(chrome.bg_elevated))
            .text_xs()
            .text_color(rgba8(chrome.accent_primary))
            .cursor_pointer()
            .on_click(cx.listener(|this, _, _, cx| {
                let res = this.load_plan_graph().map(|_| ());
                this.apply_action_status(res);
                cx.notify();
            }))
            .child("Load Plan Graph"),
    );
    for item in view.plan_items.iter().take(24) {
        let key = item.key.clone();
        col = col.child(
            div()
                .id(SharedString::from(format!("insp-plan-{}", item.key)))
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_elevated))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_plan_item(key.clone());
                    cx.notify();
                }))
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(item.title.clone()),
                )
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(item.status.clone()),
                ),
        );
    }
    col
}

fn render_agents_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let chrome = view.shell.active_palette();
    let chrome = chrome.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
    let mut col = div().flex().flex_col().gap_2();
    if !kiosk {
        col = col.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_1()
                .child(
                    div()
                        .id("insp-new-run")
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.accent_primary))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_on_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.start_run(None).map(|_| ());
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(icon("play", 11.0, chrome.accent_on_primary))
                        .child("New Agent Run"),
                )
                .child(
                    div()
                        .id("insp-preview-orca-yaml")
                        .debug_selector(|| "insp-preview-orca-yaml".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("orca: preview orca.yaml");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child("Preview orca.yaml"),
                )
                .child(
                    div()
                        .id("insp-orca-start-run")
                        .debug_selector(|| "insp-orca-start-run".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("orca: start run");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child("Start Run"),
                )
                .child(
                    div()
                        .id("insp-orca-send-toggle")
                        .debug_selector(|| "insp-orca-send-toggle".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(if view.orca_mailbox_composer_open {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(if view.orca_mailbox_composer_open {
                            chrome.accent_primary
                        } else {
                            chrome.fg_secondary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.orca_mailbox_composer_open {
                                this.orca_close_mailbox_composer();
                            } else {
                                let res = this.orca_open_mailbox_composer();
                                this.apply_action_status(res);
                            }
                            cx.notify();
                        }))
                        .child("Send Mailbox"),
                )
                .child(
                    div()
                        .id("insp-orca-task-toggle")
                        .debug_selector(|| "insp-orca-task-toggle".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(if view.orca_task_composer_open {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(if view.orca_task_composer_open {
                            chrome.accent_primary
                        } else {
                            chrome.fg_secondary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.orca_task_composer_open {
                                this.orca_close_task_composer();
                            } else {
                                let res = this.orca_open_task_composer();
                                this.apply_action_status(res);
                            }
                            cx.notify();
                        }))
                        .child("Add Task"),
                )
                .child(
                    div()
                        .id("insp-orca-gate-toggle")
                        .debug_selector(|| "insp-orca-gate-toggle".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(if view.orca_gate_composer_open {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(if view.orca_gate_composer_open {
                            chrome.accent_primary
                        } else {
                            chrome.fg_secondary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.orca_gate_composer_open {
                                this.orca_close_gate_composer();
                            } else {
                                let res = this.orca_open_gate_composer();
                                this.apply_action_status(res);
                            }
                            cx.notify();
                        }))
                        .child("Add Gate"),
                ),
        );
    }
    if view.orca_mailbox_composer_open && !kiosk {
        let draft_empty = view.orca_mailbox_draft.is_empty();
        let draft_text = if draft_empty {
            "Type Orca mailbox message...".to_owned()
        } else {
            view.orca_mailbox_draft.clone()
        };
        let input_focused = view.active_input == crate::gpui_app::InputTarget::OrcaMailboxBody;
        col = col.child(
            div()
                .id("insp-orca-send-composer")
                .debug_selector(|| "insp-orca-send-composer".to_owned())
                .flex()
                .flex_col()
                .gap_1()
                .px_2()
                .py_1()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .child(
                    div()
                        .id("insp-orca-send-recipient")
                        .debug_selector(|| "insp-orca-send-recipient".to_owned())
                        .px_1()
                        .py(px(1.0))
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_color(rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.orca_cycle_mailbox_recipient().map(|_| ());
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(format!("To: {}", view.orca_mailbox_recipient)),
                )
                .child(
                    div()
                        .id("insp-orca-send-input")
                        .debug_selector(|| "insp-orca-send-input".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(if input_focused {
                            chrome.accent_primary
                        } else {
                            surface_divider_ref(view.shell.theme_ref(), chrome)
                        }))
                        .text_color(rgba8(if draft_empty {
                            chrome.fg_muted
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(crate::gpui_app::InputTarget::OrcaMailboxBody);
                            cx.notify();
                        }))
                        .child(draft_text),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .id("insp-orca-send-submit")
                                .debug_selector(|| "insp-orca-send-submit".to_owned())
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.accent_primary))
                                .text_color(rgba8(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.orca_submit_mailbox_message().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Send"),
                        )
                        .child(
                            div()
                                .id("insp-orca-send-cancel")
                                .debug_selector(|| "insp-orca-send-cancel".to_owned())
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.orca_close_mailbox_composer();
                                    cx.notify();
                                }))
                                .child("Cancel"),
                        ),
                ),
        );
    }
    if view.orca_task_composer_open && !kiosk {
        let draft_empty = view.orca_task_draft.is_empty();
        let draft_text = if draft_empty {
            "Type Orca task title...".to_owned()
        } else {
            view.orca_task_draft.clone()
        };
        let input_focused = view.active_input == crate::gpui_app::InputTarget::OrcaTaskTitle;
        col = col.child(
            div()
                .id("insp-orca-task-composer")
                .debug_selector(|| "insp-orca-task-composer".to_owned())
                .flex()
                .flex_col()
                .gap_1()
                .px_2()
                .py_1()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .child(
                    div()
                        .id("insp-orca-task-input")
                        .debug_selector(|| "insp-orca-task-input".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(if input_focused {
                            chrome.accent_primary
                        } else {
                            surface_divider_ref(view.shell.theme_ref(), chrome)
                        }))
                        .text_color(rgba8(if draft_empty {
                            chrome.fg_muted
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(crate::gpui_app::InputTarget::OrcaTaskTitle);
                            cx.notify();
                        }))
                        .child(draft_text),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .id("insp-orca-task-submit")
                                .debug_selector(|| "insp-orca-task-submit".to_owned())
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.accent_primary))
                                .text_color(rgba8(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.orca_submit_task_composer().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Create Task"),
                        )
                        .child(
                            div()
                                .id("insp-orca-task-cancel")
                                .debug_selector(|| "insp-orca-task-cancel".to_owned())
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.orca_close_task_composer();
                                    cx.notify();
                                }))
                                .child("Cancel"),
                        ),
                ),
        );
    }
    if view.orca_gate_composer_open && !kiosk {
        let draft_empty = view.orca_gate_draft.is_empty();
        let draft_text = if draft_empty {
            "Type Orca decision gate question...".to_owned()
        } else {
            view.orca_gate_draft.clone()
        };
        let input_focused = view.active_input == crate::gpui_app::InputTarget::OrcaGateQuestion;
        col = col.child(
            div()
                .id("insp-orca-gate-composer")
                .debug_selector(|| "insp-orca-gate-composer".to_owned())
                .flex()
                .flex_col()
                .gap_1()
                .px_2()
                .py_1()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .child(
                    div()
                        .id("insp-orca-gate-input")
                        .debug_selector(|| "insp-orca-gate-input".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(if input_focused {
                            chrome.accent_primary
                        } else {
                            surface_divider_ref(view.shell.theme_ref(), chrome)
                        }))
                        .text_color(rgba8(if draft_empty {
                            chrome.fg_muted
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ =
                                this.focus_input(crate::gpui_app::InputTarget::OrcaGateQuestion);
                            cx.notify();
                        }))
                        .child(draft_text),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .id("insp-orca-gate-submit")
                                .debug_selector(|| "insp-orca-gate-submit".to_owned())
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.accent_primary))
                                .text_color(rgba8(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.orca_submit_gate_composer().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Create Gate"),
                        )
                        .child(
                            div()
                                .id("insp-orca-gate-cancel")
                                .debug_selector(|| "insp-orca-gate-cancel".to_owned())
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.orca_close_gate_composer();
                                    cx.notify();
                                }))
                                .child("Cancel"),
                        ),
                ),
        );
    }
    for run in &live.runs {
        let rid_stop = run.id.clone();
        let rid_complete = run.id.clone();
        let rid_complete_stopped = run.id.clone();
        let rid_resume = run.id.clone();
        let rid_inbox = run.id.clone();
        let inbox_sel = format!("insp-run-inbox-{}", run.id);
        col = col.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!("{} ({})", run.name, run.status)),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .id(SharedString::from(format!("insp-run-inbox-{}", run.id)))
                                .debug_selector(move || inbox_sel.clone())
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this
                                        .check_orca_mailbox(
                                            rid_inbox.clone(),
                                            "@all".to_owned(),
                                            false,
                                        )
                                        .map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Inbox"),
                        )
                        .when(!kiosk && run.status == "active", |el| {
                            let stop_sel = format!("insp-stop-{}", run.id);
                            let complete_sel = format!("insp-complete-{}", run.id);
                            el.child(
                                div()
                                    .id(SharedString::from(stop_sel.clone()))
                                    .debug_selector(move || stop_sel.clone())
                                    .text_color(rgba8(chrome.status_fail))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.stop_run(rid_stop.clone()).map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Stop"),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(complete_sel.clone()))
                                    .debug_selector(move || complete_sel.clone())
                                    .text_color(rgba8(chrome.status_pass))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res =
                                            this.complete_run(rid_complete.clone()).map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Complete"),
                            )
                        })
                        .when(!kiosk && run.status == "stopped", |el| {
                            let resume_sel = format!("insp-resume-{}", run.id);
                            let complete_sel = format!("insp-complete-{}", run.id);
                            el.child(
                                div()
                                    .id(SharedString::from(resume_sel.clone()))
                                    .debug_selector(move || resume_sel.clone())
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.resume_run(rid_resume.clone()).map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Resume"),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(complete_sel.clone()))
                                    .debug_selector(move || complete_sel.clone())
                                    .text_color(rgba8(chrome.status_pass))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this
                                            .complete_run(rid_complete_stopped.clone())
                                            .map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Complete"),
                            )
                        }),
                ),
        );
    }
    if !live.tasks.is_empty() {
        let mut tasks_box = div()
            .id("insp-orca-tasks")
            .debug_selector(|| "insp-orca-tasks".to_owned())
            .flex()
            .flex_col()
            .gap_1()
            .pt_1()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(format!("Orca Tasks ({})", live.tasks.len())),
            );
        for task in live.tasks.iter().take(12) {
            let tid_run = task.id.clone();
            let task_run_id = task.run_id.clone();
            let tid_done = task.id.clone();
            let tid_block = task.id.clone();
            let task_sel = format!("insp-task-{}", task.id);
            let run_sel = format!("insp-task-run-{}", task.id);
            let done_sel = format!("insp-task-done-{}", task.id);
            let block_sel = format!("insp-task-block-{}", task.id);
            let title = super::rpc::sanitize_and_redact_orca_text(&task.title);
            let status = task.status;
            let can_run = matches!(
                status,
                srx_proto::OrchTaskStatus::Ready
                    | srx_proto::OrchTaskStatus::Blocked
                    | srx_proto::OrchTaskStatus::Failed
            );
            tasks_box = tasks_box.child(
                div()
                    .id(SharedString::from(task_sel.clone()))
                    .debug_selector(move || task_sel.clone())
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_1()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .text_xs()
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!("{title} ({})", status.as_str())),
                    )
                    .when(
                        !kiosk && status != srx_proto::OrchTaskStatus::Completed,
                        |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .when(can_run, |row| {
                                        row.child(
                                            div()
                                                .id(SharedString::from(run_sel.clone()))
                                                .debug_selector(move || run_sel.clone())
                                                .px_1()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_color(rgba8(chrome.accent_primary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let res = this
                                                        .start_orca_worker(
                                                            task_run_id.clone(),
                                                            tid_run.clone(),
                                                            "claude".to_owned(),
                                                            this.selected_worktree.clone(),
                                                            None,
                                                            None,
                                                        )
                                                        .map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Run"),
                                        )
                                    })
                                    .child(
                                        div()
                                            .id(SharedString::from(done_sel.clone()))
                                            .debug_selector(move || done_sel.clone())
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_recessed))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this
                                                    .update_orca_task(
                                                        tid_done.clone(),
                                                        srx_proto::OrchTaskStatus::Completed,
                                                        None,
                                                    )
                                                    .map(|_| ());
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Done"),
                                    )
                                    .when(status != srx_proto::OrchTaskStatus::Blocked, |row| {
                                        row.child(
                                            div()
                                                .id(SharedString::from(block_sel.clone()))
                                                .debug_selector(move || block_sel.clone())
                                                .px_1()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_color(rgba8(chrome.fg_secondary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let res = this
                                                        .update_orca_task(
                                                            tid_block.clone(),
                                                            srx_proto::OrchTaskStatus::Blocked,
                                                            None,
                                                        )
                                                        .map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Block"),
                                        )
                                    }),
                            )
                        },
                    ),
            );
        }
        col = col.child(tasks_box);
    }
    let mut merged_workers: Vec<&srx_proto::DispatchRecord> = Vec::new();
    let mut seen_dispatches = std::collections::BTreeSet::new();
    for disp in view.last_orca_dispatches.iter().rev() {
        if seen_dispatches.insert(disp.dispatch_id.as_str()) {
            merged_workers.push(disp);
        }
    }
    for disp in live.dispatches.iter().rev() {
        if disp.status == "dispatched" && seen_dispatches.insert(disp.dispatch_id.as_str()) {
            merged_workers.push(disp);
        }
    }
    if !merged_workers.is_empty() {
        let mut workers_box = div()
            .id("insp-orca-workers")
            .debug_selector(|| "insp-orca-workers".to_owned())
            .flex()
            .flex_col()
            .gap_1()
            .pt_1()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(format!("Orca Workers ({})", merged_workers.len())),
            );
        for disp in merged_workers.into_iter().take(8) {
            let did_done = disp.dispatch_id.clone();
            let did_fail = disp.dispatch_id.clone();
            let tid_done = disp.task_id.clone();
            let tid_fail = disp.task_id.clone();
            let worker_sel = format!("insp-worker-{}", disp.dispatch_id);
            let done_sel = format!("insp-worker-done-{}", disp.dispatch_id);
            let fail_sel = format!("insp-worker-fail-{}", disp.dispatch_id);
            let agent = super::rpc::sanitize_and_redact_orca_text(&disp.agent);
            let task_id = super::rpc::sanitize_and_redact_orca_text(&disp.task_id);
            let status = super::rpc::sanitize_and_redact_orca_text(&disp.status);
            let active = disp.status == "dispatched";
            workers_box = workers_box.child(
                div()
                    .id(SharedString::from(worker_sel.clone()))
                    .debug_selector(move || worker_sel.clone())
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_1()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .text_xs()
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!("{agent} · {task_id} ({status})")),
                    )
                    .when(!kiosk && active, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id(SharedString::from(done_sel.clone()))
                                        .debug_selector(move || done_sel.clone())
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this
                                                .finish_orca_worker(
                                                    tid_done.clone(),
                                                    did_done.clone(),
                                                    srx_proto::OrchTaskStatus::Completed,
                                                    "settled from desktop".to_owned(),
                                                )
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Settle"),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(fail_sel.clone()))
                                        .debug_selector(move || fail_sel.clone())
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.status_fail))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this
                                                .finish_orca_worker(
                                                    tid_fail.clone(),
                                                    did_fail.clone(),
                                                    srx_proto::OrchTaskStatus::Failed,
                                                    "failed from desktop".to_owned(),
                                                )
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Fail"),
                                ),
                        )
                    }),
            );
        }
        col = col.child(workers_box);
    }
    if !live.gates.is_empty() {
        let mut gates_box = div()
            .id("insp-orca-gates")
            .debug_selector(|| "insp-orca-gates".to_owned())
            .flex()
            .flex_col()
            .gap_1()
            .pt_1()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(format!("Orca Gates ({} open)", live.open_gate_count)),
            );
        for gate in live.gates.iter().take(8) {
            let gid_approve = gate.id.clone();
            let gid_reject = gate.id.clone();
            let gate_sel = format!("insp-gate-{}", gate.id);
            let approve_sel = format!("insp-gate-approve-{}", gate.id);
            let reject_sel = format!("insp-gate-reject-{}", gate.id);
            let question = super::rpc::sanitize_and_redact_orca_text(&gate.question);
            let status_label = match gate.status {
                srx_proto::GateStatus::Open => "open".to_owned(),
                srx_proto::GateStatus::Resolved => gate
                    .decision
                    .as_deref()
                    .map(super::rpc::sanitize_and_redact_orca_text)
                    .unwrap_or_else(|| "resolved".to_owned()),
            };
            gates_box = gates_box.child(
                div()
                    .id(SharedString::from(gate_sel.clone()))
                    .debug_selector(move || gate_sel.clone())
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_1()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .text_xs()
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!("{question} ({status_label})")),
                    )
                    .when(!kiosk && gate.status == srx_proto::GateStatus::Open, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id(SharedString::from(approve_sel.clone()))
                                        .debug_selector(move || approve_sel.clone())
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this
                                                .resolve_gate(
                                                    gid_approve.clone(),
                                                    "approve".to_owned(),
                                                )
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Approve"),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(reject_sel.clone()))
                                        .debug_selector(move || reject_sel.clone())
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.status_fail))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this
                                                .resolve_gate(
                                                    gid_reject.clone(),
                                                    "reject".to_owned(),
                                                )
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Reject"),
                                ),
                        )
                    }),
            );
        }
        col = col.child(gates_box);
    }
    if let Some(preview) = view.shell.last_orca_import_preview() {
        let theme = super::rpc::sanitize_and_redact_orca_text(
            preview.theme_name.as_deref().unwrap_or("default"),
        );
        let font_size = preview
            .font_size
            .map_or_else(|| "default".to_owned(), |s| s.to_string());
        let ignored = if preview.ignored_unsafe_keys.is_empty() {
            "none".to_owned()
        } else {
            preview
                .ignored_unsafe_keys
                .iter()
                .map(|k| super::rpc::sanitize_and_redact_orca_text(k))
                .collect::<Vec<_>>()
                .join(", ")
        };
        col = col.child(
            div()
                .id("insp-orca-import-preview")
                .debug_selector(|| "insp-orca-import-preview".to_owned())
                .flex()
                .flex_col()
                .gap_1()
                .px_2()
                .py_1()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!(
                            "Orca Import Preview (auto_run_denied={})",
                            preview.auto_run_denied
                        )),
                )
                .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                    "theme={theme} font_size={font_size} ignored_unsafe=[{ignored}]"
                ))),
        );
    }
    if !view.last_orca_mailbox.is_empty() {
        let mut mailbox = div()
            .id("insp-orca-mailbox")
            .debug_selector(|| "insp-orca-mailbox".to_owned())
            .flex()
            .flex_col()
            .gap_1()
            .pt_1()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(format!("Orca Mailbox ({})", view.last_orca_mailbox.len())),
            );
        for msg in view.last_orca_mailbox.iter().rev().take(10) {
            let sender = super::rpc::sanitize_and_redact_orca_text(&msg.sender);
            let recipient = super::rpc::sanitize_and_redact_orca_text(&msg.recipient);
            let body = super::rpc::sanitize_and_redact_orca_text(&msg.body);
            mailbox = mailbox.child(
                div()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!("{sender} -> {recipient}: {body}")),
            );
        }
        col = col.child(mailbox);
    }
    if let Some(summary) = view.last_bg_tasks.as_ref()
        && !summary.entries.is_empty()
    {
        col = col.child(
            div()
                .pt_2()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_secondary))
                .child(format!(
                    "Background Tasks ({} active, {} failed)",
                    summary.active_count, summary.failed_count
                )),
        );
        for entry in &summary.entries {
            let kind_label = match entry.kind {
                srx_proto::BgTaskRollupKind::Run => "run",
                srx_proto::BgTaskRollupKind::Task => "task",
                srx_proto::BgTaskRollupKind::Schedule => "sched",
                srx_proto::BgTaskRollupKind::Subagent => "agent",
                srx_proto::BgTaskRollupKind::Process => "proc",
            };
            let fg = if entry.failed {
                chrome.status_fail
            } else {
                chrome.fg_primary
            };
            col = col.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .text_xs()
                    .child(
                        div()
                            .text_color(rgba8(fg))
                            .child(format!("[{kind_label}] {}", entry.label)),
                    )
                    .child(
                        div()
                            .text_color(rgba8(if entry.failed {
                                chrome.status_fail
                            } else {
                                chrome.fg_muted
                            }))
                            .child(entry.state.clone()),
                    ),
            );
        }
    }
    let dap_state = if view.zed_dap.active {
        if view.zed_dap.paused {
            "paused"
        } else {
            "running"
        }
    } else {
        "idle"
    };
    let repl_trust = if matches!(
        view.zed_repl.trust,
        crate::zed_runtime::ReplTrustState::Trusted { .. }
    ) {
        "trusted"
    } else {
        "untrusted"
    };
    let follow_label = view
        .zed_collab
        .following_peer
        .as_deref()
        .unwrap_or("not following");
    let mute_label = if view.zed_collab.local_muted {
        "muted"
    } else {
        "live"
    };
    col = col.child(
        div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_elevated))
            .text_xs()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child("Thread & Editor Workbench"),
            )
            .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                "Keymap: {} · Theme: {} · Snippets: {}",
                view.zed_delta.settings.base_keymap.label(),
                view.zed_delta.settings.theme.mode.label(),
                view.zed_delta.snippets.entries().len()
            )))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                        "Thread: {} · {} ops · {} vwt · {} comments",
                        view.zed_delta.settings.layout_style.label(),
                        view.zed_delta.ops().len(),
                        view.zed_delta.worktrees().len(),
                        view.zed_delta.open_comments_for_active_thread().len()
                    )))
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("insp-zed-delta-fork")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res =
                                                this.execute_palette_action("delta: fork worktree");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Fork"),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-delta-switch")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("delta: switch worktree");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Switch"),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-delta-rewind")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("delta: rewind worktree");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Rewind"),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-delta-share")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("delta: share thread link");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Share"),
                                ),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                        "Agent Profile: {} ({} notes)",
                        view.oc.agent_profile.label(),
                        view.zed_agent.transcript().len()
                    )))
                    .when(!kiosk, |el| {
                        let pred_label = format!("Edit Pred: {}", view.zed_prediction.mode.label());
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("insp-zed-pred-mode")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("prediction: toggle mode");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child(pred_label),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-agent-cycle")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res =
                                                this.execute_palette_action("agent: cycle profile");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Cycle"),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-agent-note")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res =
                                                this.execute_palette_action("agent: append note");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Note"),
                                )
                                .when(!view.zed_agent.transcript().is_empty(), |row| {
                                    row.child(
                                        div()
                                            .id("insp-zed-agent-clear")
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(chrome.fg_muted))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "agent: clear transcript",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Clear"),
                                    )
                                }),
                        )
                    }),
            )
            .children(view.zed_agent.transcript().iter().rev().take(3).map(|msg| {
                let suffix = if msg.mentions.is_empty() {
                    String::new()
                } else {
                    format!(" +{} @", msg.mentions.len())
                };
                let line = format!("[{}] {}{}", msg.role, msg.text, suffix);
                div()
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(line)
            }))
            .when(!kiosk, |el| {
                if let Some(draft) = view.zed_inline.draft() {
                    let label = format!("Inline (gen {}): {}", draft.generation, draft.prompt);
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(label),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        div()
                                            .id("insp-zed-inline-accept")
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(chrome.accent_primary))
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
                                            .id("insp-zed-inline-regen")
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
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
                                            .id("insp-zed-inline-reject")
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(chrome.fg_muted))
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
                            ),
                    )
                } else {
                    el.child(
                        div().flex().flex_row().items_center().gap_1().child(
                            div()
                                .id("insp-zed-inline-start")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this
                                        .execute_palette_action("editor: inline assistant start");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Inline"),
                        ),
                    )
                }
            })
            .when(!kiosk && view.zed_prediction.active().is_some(), |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .id("insp-zed-pred-accept")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("prediction: accept full");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Accept"),
                        )
                        .child(
                            div()
                                .id("insp-zed-pred-word")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("prediction: accept next word");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Word"),
                        )
                        .child(
                            div()
                                .id("insp-zed-pred-line")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("prediction: accept next line");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Line"),
                        )
                        .child(
                            div()
                                .id("insp-zed-pred-dismiss")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.fg_muted))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("prediction: dismiss");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Dismiss"),
                        ),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                        "DAP: {dap_state} ({} bp)",
                        view.zed_dap.breakpoints().len()
                    )))
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .id("insp-zed-dap-step")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("debug: step over");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Step"),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                        "REPL: {repl_trust} ({} cells) · Remote: {} sessions",
                        view.zed_repl.cells().len(),
                        view.zed_remote.sessions().len()
                    )))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id("insp-zed-repl-trust")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res =
                                                this.execute_palette_action("repl: grant trust");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Trust"),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-repl-run")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.execute_palette_action("repl: run cell");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Run"),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-repl-interrupt")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res =
                                                this.execute_palette_action("repl: interrupt");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Int"),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-repl-restart")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.execute_palette_action("repl: restart");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Restart"),
                                )
                            })
                            .child(
                                div()
                                    .id("insp-zed-remote-sync")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.execute_palette_action("remote: list");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Sync"),
                            ),
                    ),
            )
            .children(view.zed_repl.cells().iter().rev().take(3).map(|c| {
                let summary: String = c.output.chars().take(48).collect();
                div()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("  #{} {summary}", c.id))
            }))
            .children(
                view.zed_remote
                    .sessions()
                    .iter()
                    .take(4)
                    .enumerate()
                    .map(|(idx, s)| {
                        let state = if s.connected { "connected" } else { "idle" };
                        let ports_suffix = if s.forwarded_ports.is_empty() {
                            String::new()
                        } else {
                            format!(" (+{} ports)", s.forwarded_ports.len())
                        };
                        let toggle_label = if s.connected { "Disconnect" } else { "Connect" };
                        let toggle_entry = s.clone();
                        let toggle_id = s.id.clone();
                        let was_connected = s.connected;
                        let port_id = s.id.clone();
                        let remove_id = s.id.clone();
                        let ports = s.forwarded_ports.clone();
                        let session_id_for_ports = s.id.clone();
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(div().text_color(rgba8(chrome.fg_muted)).child(format!(
                                        "  {} · {} · {state}{ports_suffix}",
                                        s.label, s.transport
                                    )))
                                    .when(!kiosk, |el| {
                                        el.child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .gap_1()
                                                .child(
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "insp-zed-remote-toggle-{idx}"
                                                        )))
                                                        .px_1()
                                                        .rounded(px(chip_r))
                                                        .hover(|st| st.bg(rgba8(chrome.bg_hover)))
                                                        .text_color(rgba8(chrome.accent_primary))
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                let k = this.shell.is_kiosk_tv();
                                                                let res = if was_connected {
                                                                    this.zed_remote
                                                                        .disconnect(&toggle_id, k)
                                                                } else {
                                                                    this.zed_remote.connect(
                                                                        toggle_entry.clone(),
                                                                        k,
                                                                    )
                                                                };
                                                                this.apply_action_status(res);
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child(toggle_label),
                                                )
                                                .child(
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "insp-zed-remote-port-{idx}"
                                                        )))
                                                        .px_1()
                                                        .rounded(px(chip_r))
                                                        .hover(|st| st.bg(rgba8(chrome.bg_hover)))
                                                        .text_color(rgba8(chrome.accent_primary))
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                let k = this.shell.is_kiosk_tv();
                                                                let res =
                                                                    this.zed_remote.forward_port(
                                                                        &port_id, 8080, k,
                                                                    );
                                                                this.apply_action_status(res);
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child("+8080"),
                                                )
                                                .child(
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "insp-zed-remote-remove-{idx}"
                                                        )))
                                                        .px_1()
                                                        .rounded(px(chip_r))
                                                        .hover(|st| {
                                                            st.text_color(rgba8(chrome.status_fail))
                                                        })
                                                        .text_color(rgba8(chrome.fg_muted))
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                let res = this
                                                                    .remove_remote_session(
                                                                        &remove_id,
                                                                    );
                                                                this.apply_action_status(res);
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child("×"),
                                                ),
                                        )
                                    }),
                            )
                            .when(!ports.is_empty(), |el| {
                                el.child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_1()
                                        .pl_2()
                                        .children(ports.into_iter().take(4).map(|port| {
                                            let unfwd_id = session_id_for_ports.clone();
                                            div()
                                                .id(SharedString::from(format!(
                                                    "insp-zed-remote-unfwd-{idx}-{port}"
                                                )))
                                                .px_1()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_canvas))
                                                .text_color(rgba8(chrome.fg_muted))
                                                .when(!kiosk, |e| {
                                                    e.hover(|st| {
                                                        st.text_color(rgba8(chrome.status_fail))
                                                    })
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        let res = this
                                                            .unforward_remote_port(&unfwd_id, port);
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    }))
                                                })
                                                .child(format!(":{port} ×"))
                                        })),
                                )
                            })
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                        "Collab: {} peers · {follow_label} · {mute_label}",
                        view.zed_collab.peers().len()
                    )))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .id("insp-zed-collab-follow")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("collab: toggle follow");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Follow"),
                            )
                            .when(!kiosk, |el| {
                                let in_room = view.zed_collab.active_room_id.is_some();
                                let room_label = if in_room { "Leave" } else { "Join" };
                                let room_action = if in_room {
                                    "collab: leave room"
                                } else {
                                    "collab: join room"
                                };
                                el.child(
                                    div()
                                        .id("insp-zed-collab-room")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.execute_palette_action(room_action);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child(room_label),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-collab-mute")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res =
                                                this.execute_palette_action("collab: toggle mute");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Mute"),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-collab-deafen")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("collab: toggle deafen");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Deafen"),
                                )
                                .when(in_room, |el| {
                                    let share_label = if view.zed_collab.screen_share_active {
                                        "Stop Share"
                                    } else {
                                        "Share"
                                    };
                                    el.when(view.zed_collab.in_call, |el| {
                                        el.child(
                                            div()
                                                .id("insp-zed-collab-share")
                                                .px_1()
                                                .rounded(px(chip_r))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_color(rgba8(
                                                    if view.zed_collab.screen_share_active {
                                                        chrome.status_pass
                                                    } else {
                                                        chrome.accent_primary
                                                    },
                                                ))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let res = this.execute_palette_action(
                                                        "collab: toggle screen share",
                                                    );
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child(share_label),
                                        )
                                    })
                                    .child(
                                        div()
                                            .id("insp-zed-collab-create-channel")
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "collab: create channel",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("+ Channel"),
                                    )
                                })
                            }),
                    ),
            )
            .when(!view.zed_collab.channels().is_empty(), |el| {
                el.children(view.zed_collab.channels().values().take(4).enumerate().map(
                    |(idx, ch)| {
                        let ch_id = ch.id.clone();
                        let del_ch_id = ch.id.clone();
                        let active =
                            view.zed_collab.active_channel_id.as_deref() == Some(ch_id.as_str());
                        let prefix = if active { "*" } else { " " };
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!(
                                        "insp-zed-collab-channel-{idx}"
                                    )))
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .text_color(rgba8(if active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res =
                                            this.zed_collab.select_channel(&ch_id).map(|_| {
                                                this.status_message = format!(
                                                    "Switched collab channel to '{ch_id}'."
                                                );
                                            });
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(format!("{prefix} #{} · {}", ch.name, ch.notes_doc_id)),
                            )
                            .when(!kiosk, |row| {
                                row.child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "insp-zed-collab-channel-del-{idx}"
                                        )))
                                        .px_1()
                                        .hover(|s| s.text_color(rgba8(chrome.status_fail)))
                                        .text_color(rgba8(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.delete_collab_channel_by_id(&del_ch_id);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("×"),
                                )
                            })
                    },
                ))
            })
            .children(
                view.zed_collab
                    .peers()
                    .values()
                    .take(6)
                    .enumerate()
                    .map(|(idx, peer)| {
                        let pid = peer.peer_id.clone();
                        let del_pid = peer.peer_id.clone();
                        let is_following =
                            view.zed_collab.following_peer.as_deref() == Some(pid.as_str());
                        let voice = if peer.deafened {
                            "deafened"
                        } else if peer.muted {
                            "muted"
                        } else {
                            "live"
                        };
                        let follow_tag = if is_following { " [following]" } else { "" };
                        let row_text = format!(
                            "  {} · {}:{} [{voice}]{follow_tag}",
                            peer.display_name, peer.doc_path, peer.line
                        );
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!("insp-zed-collab-peer-{idx}")))
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .text_color(rgba8(if is_following {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = if is_following {
                                            this.zed_collab.unfollow();
                                            this.status_message = format!("Unfollowed peer {pid}.");
                                            Ok(())
                                        } else {
                                            this.follow_and_jump_to_peer(&pid)
                                        };
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(row_text),
                            )
                            .when(!kiosk, |row| {
                                row.child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "insp-zed-collab-peer-del-{idx}"
                                        )))
                                        .px_1()
                                        .hover(|s| s.text_color(rgba8(chrome.status_fail)))
                                        .text_color(rgba8(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.remove_collab_peer_by_id(&del_pid);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("×"),
                                )
                            })
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                        "Tasks: {} · Debug: {} · {}",
                        view.zed_delta.tasks.len(),
                        view.zed_delta.debug_configs.len(),
                        if view.zed_delta.workspace_trusted {
                            "Trusted"
                        } else {
                            "Untrusted"
                        }
                    )))
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("insp-zed-trust")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = if this.zed_delta.workspace_trusted {
                                                this.revoke_zed_workspace_trust()
                                            } else {
                                                let k = this.shell.is_kiosk_tv();
                                                let r = this.zed_delta.grant_workspace_trust(k);
                                                if r.is_ok() {
                                                    this.shell.set_workspace_trusted(true);
                                                }
                                                r
                                            };
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child(if view.zed_delta.workspace_trusted {
                                            "Revoke"
                                        } else {
                                            "Trust"
                                        }),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-task")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.execute_palette_action("task: spawn");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Run Task"),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-debug")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res =
                                                this.execute_palette_action("debugger: start");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Debug F4"),
                                ),
                        )
                    }),
            )
            .when(!kiosk, |el| {
                let wrap_label = format!("Wrap: {:?}", view.zed_delta.settings.soft_wrap);
                let save_label = format!("Save: {:?}", view.zed_delta.settings.autosave);
                let fmt_label = format!("Fmt: {:?}", view.zed_delta.settings.format_on_save);
                let ws_label = format!("WS: {:?}", view.zed_delta.settings.show_whitespaces);
                let cursor_label = format!("Cursor: {:?}", view.zed_delta.settings.cursor_shape);
                let tabs_label = if view.zed_delta.settings.hard_tabs {
                    "Tabs: Hard"
                } else {
                    "Tabs: Spaces"
                };
                let hints_label = if view.zed_delta.settings.inlay_hints_enabled {
                    "Hints: On"
                } else {
                    "Hints: Off"
                };
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .id("insp-zed-soft-wrap")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("zed: cycle soft wrap");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(wrap_label),
                        )
                        .child(
                            div()
                                .id("insp-zed-autosave")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("zed: cycle autosave");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(save_label),
                        )
                        .child(
                            div()
                                .id("insp-zed-format-on-save")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("zed: cycle format on save");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(fmt_label),
                        )
                        .child(
                            div()
                                .id("insp-zed-whitespaces")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("zed: cycle show whitespaces");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(ws_label),
                        )
                        .child(
                            div()
                                .id("insp-zed-cursor-shape")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("zed: cycle cursor shape");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(cursor_label),
                        )
                        .child(
                            div()
                                .id("insp-zed-hard-tabs")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("zed: toggle hard tabs");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(tabs_label),
                        )
                        .child(
                            div()
                                .id("insp-zed-inlay-hints")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("zed: toggle inlay hints");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(hints_label),
                        ),
                )
            })
            .when(
                !kiosk
                    && (!view.zed_delta.tasks.is_empty()
                        || !view.zed_delta.debug_configs.is_empty()),
                |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1()
                            .children(view.zed_delta.tasks.iter().take(4).enumerate().map(
                                |(idx, task)| {
                                    let lbl = task.label.clone();
                                    let chip_lbl = format!("T: {}", task.label);
                                    div()
                                        .id(SharedString::from(format!("insp-zed-task-item-{idx}")))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_canvas))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.run_zed_task_by_label(&lbl);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child(chip_lbl)
                                },
                            ))
                            .children(view.zed_delta.debug_configs.iter().take(4).enumerate().map(
                                |(idx, cfg)| {
                                    let lbl = cfg.label.clone();
                                    let chip_lbl = format!("D: {}", cfg.label);
                                    div()
                                        .id(SharedString::from(format!(
                                            "insp-zed-debug-item-{idx}"
                                        )))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_canvas))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.start_zed_debug_by_label(&lbl);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child(chip_lbl)
                                },
                            )),
                    )
                },
            )
            .when(
                !kiosk && !view.zed_delta.snippets.entries().is_empty(),
                |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1()
                            .children(
                                view.zed_delta
                                    .snippets
                                    .entries()
                                    .iter()
                                    .take(4)
                                    .enumerate()
                                    .map(|(idx, entry)| {
                                        let query_name = entry.name.clone();
                                        let display = entry.prefixes.first().unwrap_or(&entry.name);
                                        let chip_lbl = format!("S: {display}");
                                        div()
                                            .id(SharedString::from(format!(
                                                "insp-zed-snippet-item-{idx}"
                                            )))
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_canvas))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(chrome.fg_secondary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this
                                                    .insert_zed_snippet_by_query(Some(&query_name));
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(chip_lbl)
                                    }),
                            ),
                    )
                },
            )
            .child({
                let active_rel = view
                    .workspace
                    .active_doc
                    .as_ref()
                    .map(|d| d.rel_path.as_str());
                let (snap_count, recent_snaps): (usize, Vec<(u64, String)>) = active_rel
                    .and_then(|rel| view.shell.ide().buffers.get(rel))
                    .map(|b| {
                        let all = b.local_history.list();
                        let count = all.len();
                        let recent = all
                            .into_iter()
                            .rev()
                            .take(3)
                            .map(|s| (s.id, s.label.clone()))
                            .collect();
                        (count, recent)
                    })
                    .unwrap_or((0, Vec::new()));
                div()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(div().text_color(rgba8(chrome.fg_secondary)).child({
                                let tl_count = view.shell.ide().timeline.entries().len();
                                if tl_count > 0 {
                                    format!("History: {snap_count} snap(s) · {tl_count} tl")
                                } else {
                                    format!("History: {snap_count} snap(s)")
                                }
                            }))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        div()
                                            .id("insp-history-timeline")
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this
                                                    .execute_palette_action("timeline: refresh");
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Timeline"),
                                    )
                                    .when(!kiosk, |el| {
                                        el.child(
                                            div()
                                                .id("insp-history-snapshot")
                                                .px_1()
                                                .rounded(px(chip_r))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_color(rgba8(chrome.accent_primary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let res = this.execute_palette_action(
                                                        "history: record snapshot",
                                                    );
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Snapshot"),
                                        )
                                    }),
                            ),
                    )
                    .children(
                        recent_snaps
                            .into_iter()
                            .enumerate()
                            .map(|(idx, (sid, lbl))| {
                                div()
                                    .id(SharedString::from(format!("insp-history-snap-{idx}")))
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .text_color(rgba8(chrome.fg_muted))
                                    .when(!kiosk, |el| {
                                        el.hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.restore_local_history_snapshot(sid);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                    })
                                    .child(format!("#{sid} {lbl}"))
                            }),
                    )
            })
            .child({
                let saved_layouts: Vec<String> = view
                    .shell
                    .ide()
                    .named_layouts
                    .list()
                    .into_iter()
                    .map(|l| l.name.clone())
                    .collect();
                let layout_count = saved_layouts.len();
                div()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(format!("Layouts: {layout_count}")),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id("insp-layout-save")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.save_named_layout(None).map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("+ Save"),
                                )
                            }),
                    )
                    .when(!saved_layouts.is_empty(), |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .items_center()
                                .gap_1()
                                .children(saved_layouts.into_iter().take(4).enumerate().map(
                                    |(idx, lname)| {
                                        let restore_name = lname.clone();
                                        let delete_name = lname.clone();
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap_0p5()
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_canvas))
                                            .child(
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "insp-layout-restore-{idx}"
                                                    )))
                                                    .hover(|s| {
                                                        s.text_color(rgba8(chrome.accent_primary))
                                                    })
                                                    .text_color(rgba8(chrome.fg_secondary))
                                                    .when(!kiosk, |e| {
                                                        e.cursor_pointer().on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                let res = this
                                                                    .restore_named_layout(Some(
                                                                        &restore_name,
                                                                    ))
                                                                    .map(|_| ());
                                                                this.apply_action_status(res);
                                                                cx.notify();
                                                            },
                                                        ))
                                                    })
                                                    .child(lname),
                                            )
                                            .when(!kiosk, |e| {
                                                e.child(
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "insp-layout-delete-{idx}"
                                                        )))
                                                        .px_0p5()
                                                        .hover(|s| {
                                                            s.text_color(rgba8(chrome.status_fail))
                                                        })
                                                        .text_color(rgba8(chrome.fg_muted))
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                let res = this
                                                                    .delete_named_layout(Some(
                                                                        &delete_name,
                                                                    ))
                                                                    .map(|_| ());
                                                                this.apply_action_status(res);
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child("×"),
                                                )
                                            })
                                    },
                                )),
                        )
                    })
            })
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .child(
                        div()
                            .id("insp-delta-blame")
                            .px_1()
                            .rounded(px(chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.execute_palette_action("delta: inspect blame");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Blame"),
                    )
                    .child(
                        div()
                            .id("insp-delta-sync")
                            .px_1()
                            .rounded(px(chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.sync_delta_from_daemon().map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Sync"),
                    ),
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
                                .id("insp-delta-fork")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("delta: fork worktree");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Fork"),
                        )
                        .child(
                            div()
                                .id("insp-delta-switch")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("delta: switch worktree");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Switch"),
                        )
                        .child(
                            div()
                                .id("insp-delta-rewind")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("delta: rewind worktree");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Rewind"),
                        )
                        .child(
                            div()
                                .id("insp-delta-comment")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("delta: add comment");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Comment"),
                        )
                        .child(
                            div()
                                .id("insp-delta-share")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("delta: share thread link");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Share"),
                        ),
                )
            })
            .children(
                view.zed_delta
                    .worktrees()
                    .values()
                    .take(4)
                    .enumerate()
                    .map(|(idx, wt)| {
                        let wt_id = wt.id.clone();
                        let wt_del_id = wt.id.clone();
                        let can_delete = !kiosk && wt.id != "vwt-main";
                        let is_active = wt.id == view.zed_delta.active_worktree_id;
                        let active_mark = if is_active { "*" } else { " " };
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!("insp-delta-wt-{idx}")))
                                    .flex_1()
                                    .min_w_0()
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .text_color(rgba8(if is_active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .when(!kiosk, |el| {
                                        el.hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.switch_delta_worktree_by_id(&wt_id);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                    })
                                    .child(format!(
                                        "{active_mark} {} ({}) head={}",
                                        wt.id, wt.name, wt.head_op_id
                                    )),
                            )
                            .when(can_delete, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("insp-delta-vwt-del-{idx}")))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.delete_delta_worktree_by_id(&wt_del_id);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("×"),
                                )
                            })
                    }),
            )
            .children(
                view.zed_delta
                    .open_comments_for_active_thread()
                    .into_iter()
                    .take(4)
                    .enumerate()
                    .map(|(idx, c)| {
                        let cid = c.id;
                        let jump_path = c.file_path.clone();
                        let jump_line = c.line_1based.saturating_sub(1);
                        let label = format!("{}:{} {}", c.file_path, c.line_1based, c.body);
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!(
                                        "insp-delta-comment-jump-{idx}"
                                    )))
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .hover(|s| s.text_color(rgba8(chrome.accent_primary)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let same = this
                                            .workspace
                                            .active_doc
                                            .as_ref()
                                            .is_some_and(|d| d.rel_path == jump_path);
                                        let res = if !same && !jump_path.is_empty() {
                                            this.open_workspace_file(&jump_path)
                                                .and_then(|_| this.select_editor_line(jump_line))
                                        } else {
                                            this.select_editor_line(jump_line)
                                        };
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(label),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "insp-delta-comment-resolve-{idx}"
                                        )))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.resolve_delta_comment_by_id(cid);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Resolve"),
                                )
                            })
                    }),
            )
            .children(
                view.zed_delta
                    .resolved_comments_for_active_thread()
                    .into_iter()
                    .rev()
                    .take(4)
                    .enumerate()
                    .map(|(idx, c)| {
                        let cid = c.id;
                        let jump_path = c.file_path.clone();
                        let jump_line = c.line_1based.saturating_sub(1);
                        let label =
                            format!("[resolved] {}:{} {}", c.file_path, c.line_1based, c.body);
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!(
                                        "insp-delta-resolved-jump-{idx}"
                                    )))
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .hover(|s| s.text_color(rgba8(chrome.accent_primary)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let same = this
                                            .workspace
                                            .active_doc
                                            .as_ref()
                                            .is_some_and(|d| d.rel_path == jump_path);
                                        let res = if !same && !jump_path.is_empty() {
                                            this.open_workspace_file(&jump_path)
                                                .and_then(|_| this.select_editor_line(jump_line))
                                        } else {
                                            this.select_editor_line(jump_line)
                                        };
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(label),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "insp-delta-comment-reopen-{idx}"
                                        )))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.reopen_delta_comment_by_id(cid);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Reopen"),
                                )
                            })
                    }),
            )
            .children(
                view.zed_delta
                    .recent_ops_for_active_thread(4)
                    .into_iter()
                    .enumerate()
                    .map(|(idx, op)| {
                        let op_id = op.op_id;
                        let jump_path = op.file_path.clone();
                        let jump_line = op.line_start.saturating_sub(1);
                        let label =
                            format!("#{op_id} {}:{} {}", op.file_path, op.line_start, op.summary);
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!("insp-delta-op-jump-{idx}")))
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .hover(|s| s.text_color(rgba8(chrome.accent_primary)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let same = this
                                            .workspace
                                            .active_doc
                                            .as_ref()
                                            .is_some_and(|d| d.rel_path == jump_path);
                                        let res = if !same && !jump_path.is_empty() {
                                            this.open_workspace_file(&jump_path)
                                                .and_then(|_| this.select_editor_line(jump_line))
                                        } else {
                                            this.select_editor_line(jump_line)
                                        };
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(label),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "insp-delta-op-rewind-{idx}"
                                        )))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.rewind_delta_worktree_to_op(op_id);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Rewind"),
                                )
                            })
                    }),
            ),
    );
    col
}

fn render_debug_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let chrome = view.shell.active_palette();
    let chrome = chrome.chrome();
    let chip_r = morph_chip_radius_px(view.shell.active_effect_intent());
    let kiosk = view.shell.is_kiosk_tv();
    let dbg = &view.shell.subsystems().debug;
    let dap = &view.zed_dap;
    let mut col = div().flex().flex_col().gap_2();

    let status_label = if dap.active {
        if dap.paused { "paused" } else { "running" }
    } else {
        "idle"
    };
    let status_header = match &dap.session_id {
        Some(sid) => format!("DAP: {status_label} ({sid})"),
        None => format!("DAP: {status_label} ({:?})", dbg.status),
    };
    col = col.child(
        div()
            .flex()
            .flex_col()
            .gap_1()
            .text_xs()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(status_header),
            )
            .when(!kiosk, |el| {
                let buttons = [
                    ("insp-debug-start", "Start F4", "debugger: start", true),
                    (
                        "insp-debug-continue",
                        "Continue F5",
                        "debug: continue",
                        false,
                    ),
                    ("insp-debug-pause", "Pause", "debug: pause", false),
                    (
                        "insp-debug-step-over",
                        "Step Over",
                        "debug: step over",
                        false,
                    ),
                    (
                        "insp-debug-step-into",
                        "Step Into",
                        "debug: step into",
                        false,
                    ),
                    ("insp-debug-step-out", "Step Out", "debug: step out", false),
                    ("insp-debug-stop", "Stop", "debug: stop", false),
                    (
                        "insp-debug-refresh",
                        "Refresh",
                        "debug: refresh stack",
                        false,
                    ),
                    ("insp-debug-eval", "Eval", "debug: evaluate", false),
                    (
                        "insp-debug-add-bp",
                        "+ BP",
                        "debug: toggle breakpoint",
                        true,
                    ),
                ];
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_1()
                        .children(buttons.into_iter().map(|(id, label, action, accent)| {
                            div()
                                .id(id)
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_elevated))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(if accent {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_secondary
                                }))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.execute_palette_action(action);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(label)
                        })),
                )
            }),
    );

    let bp_count = if dap.breakpoints().is_empty() {
        dbg.breakpoints.len()
    } else {
        dap.breakpoints().len()
    };
    col = col.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .text_xs()
            .child(div().text_color(rgba8(chrome.fg_muted)).child(format!(
                "Breakpoints: {bp_count}  ·  Frames: {}  ·  Variables: {}  ·  Watch: {}",
                dap.call_stack.len(),
                dap.variables.len(),
                dap.watch().len()
            )))
            .when(!kiosk && bp_count > 0, |el| {
                el.child(
                    div()
                        .id("insp-debug-clear-bps")
                        .px_1()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_color(rgba8(chrome.fg_muted))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("debug: clear breakpoints");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child("Clear BPs"),
                )
            }),
    );

    if !dap.call_stack.is_empty() {
        col = col.child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_secondary))
                .child("Call Stack"),
        );
        for frame in dap.call_stack.iter().take(12) {
            let fid = frame.id;
            let rel_path = frame.rel_path.clone();
            let line_idx = frame.line_1based.saturating_sub(1);
            let label = if rel_path.is_empty() {
                format!("#{fid} {}", frame.name)
            } else {
                format!("#{fid} {} ({rel_path}:{})", frame.name, frame.line_1based)
            };
            col = col.child(
                div()
                    .id(SharedString::from(format!("insp-dap-frame-{fid}")))
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !rel_path.is_empty() {
                            let same = this
                                .workspace
                                .active_doc
                                .as_ref()
                                .is_some_and(|d| d.rel_path == rel_path);
                            if !same {
                                let _ = this.open_workspace_file(&rel_path);
                            }
                        }
                        let res = this.select_editor_line(line_idx);
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
    }

    if !dap.variables.is_empty() {
        col = col.child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_secondary))
                .child("Variables"),
        );
        for var in dap.variables.iter().take(16) {
            let text = if var.ty.is_empty() {
                format!("{} = {}", var.name, var.value)
            } else {
                format!("{}: {} = {}", var.name, var.ty, var.value)
            };
            col = col.child(
                div()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_canvas))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(text),
            );
        }
    }

    if !dap.watch().is_empty() {
        col = col.child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_secondary))
                .child("Watch"),
        );
        for (idx, w) in dap.watch().iter().take(8).enumerate() {
            let val = w.last_value.as_deref().unwrap_or("pending");
            let eval_expr = w.expression.clone();
            let del_expr = w.expression.clone();
            col = col.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_canvas))
                    .text_xs()
                    .child(
                        div()
                            .id(SharedString::from(format!("insp-dap-watch-eval-{idx}")))
                            .text_color(rgba8(chrome.fg_secondary))
                            .when(!kiosk, |el| {
                                el.hover(|s| s.text_color(rgba8(chrome.accent_primary)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.evaluate_dap_watch(&eval_expr);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                            })
                            .child(format!("{} = {val}", w.expression)),
                    )
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .id(SharedString::from(format!("insp-dap-watch-del-{idx}")))
                                .px_1()
                                .hover(|s| s.text_color(rgba8(chrome.status_fail)))
                                .text_color(rgba8(chrome.fg_muted))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.remove_dap_watch(&del_expr);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("×"),
                        )
                    }),
            );
        }
    }

    if !dap.breakpoints().is_empty() {
        for bp in dap.breakpoints().iter().take(12) {
            let bp_id = bp.id;
            let line = bp.line_1based;
            let state = if bp.enabled { "ON" } else { "OFF" };
            col = col.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .text_xs()
                    .child(
                        div()
                            .id(SharedString::from(format!("insp-dap-bp-jump-{bp_id}")))
                            .text_color(rgba8(chrome.fg_primary))
                            .hover(|s| s.text_color(rgba8(chrome.accent_primary)))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.jump_to_dap_breakpoint(bp_id);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(format!("{}:{line}", bp.rel_path)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!("insp-dap-bp-{bp_id}")))
                                    .px_1()
                                    .text_color(rgba8(if bp.enabled {
                                        chrome.status_pass
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            move |this, _, _, cx| {
                                                let res = this
                                                    .toggle_dap_breakpoint_by_id(bp_id)
                                                    .map(|_| ());
                                                this.apply_action_status(res);
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child(state),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("insp-dap-bp-del-{bp_id}")))
                                        .px_1()
                                        .hover(|s| s.text_color(rgba8(chrome.status_fail)))
                                        .text_color(rgba8(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res = this.remove_dap_breakpoint(bp_id);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("×"),
                                )
                            }),
                    ),
            );
        }
    } else {
        for bp in dbg.breakpoints.iter().take(12) {
            let bp_id = bp.id;
            let state = if bp.enabled { "ON" } else { "OFF" };
            col = col.child(
                div()
                    .id(SharedString::from(format!("insp-bp-{bp_id}")))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .text_xs()
                    .when(!kiosk, |el| {
                        el.cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let _ = this.shell.subsystems_mut().debug.toggle_breakpoint(bp_id);
                                cx.notify();
                            }))
                    })
                    .child(
                        div()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!("{}:{}", bp.path, bp.line)),
                    )
                    .child(
                        div()
                            .text_color(rgba8(if bp.enabled {
                                chrome.status_pass
                            } else {
                                chrome.fg_muted
                            }))
                            .child(state),
                    ),
            );
        }
    }

    if !dap.console().is_empty() || !dbg.console_lines.is_empty() {
        col = col.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .text_xs()
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_secondary))
                        .child("Console (Scrubbed)"),
                )
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id("insp-debug-clear-console")
                            .px_1()
                            .rounded(px(chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(chrome.fg_muted))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.execute_palette_action("debug: clear console");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Clear"),
                    )
                }),
        );
        let lines: Vec<String> = if !dap.console().is_empty() {
            dap.console().iter().rev().take(6).cloned().collect()
        } else {
            dbg.console_lines.iter().rev().take(6).cloned().collect()
        };
        for line in lines {
            col = col.child(
                div()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_canvas))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(line),
            );
        }
    }
    col
}

fn render_tests_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let chrome = view.shell.active_palette();
    let chrome = chrome.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let kiosk = view.shell.is_kiosk_tv();
    let tests = &view.shell.subsystems().tests;
    let visible = tests.visible_cases();
    let cov_bps = tests.model.coverage.coverage_pct_bps("").unwrap_or(0);
    let mut col = div().flex().flex_col().gap_2();

    col = col.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .text_xs()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!(
                        "Tests: {}  ·  Cov: {}.{:02}%",
                        visible.len(),
                        cov_bps / 100,
                        cov_bps % 100
                    )),
            )
            .when(!kiosk, |el| {
                el.child(
                    div()
                        .id("insp-tests-watch")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(if tests.continuous_watch {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this
                                .shell
                                .dispatch_subsystem_action(
                                    crate::subsystems::SubsystemAction::TestToggleWatch,
                                )
                                .map(|_| ());
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(if tests.continuous_watch {
                            "Watch: ON"
                        } else {
                            "Watch: OFF"
                        }),
                )
            }),
    );

    col = col.child(
        div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_1()
            .text_xs()
            .child(
                div()
                    .id("insp-tests-discover")
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_color(rgba8(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this.execute_palette_action("tests: discover");
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Discover"),
            )
            .when(!kiosk, |el| {
                el.child(
                    div()
                        .id("insp-tests-run-all")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("tests: run all");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child("Run All"),
                )
                .child(
                    div()
                        .id("insp-tests-run-failed")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_color(rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("tests: run failed");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child("Run Failed"),
                )
                .child(
                    div()
                        .id("insp-tests-rerun-last")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_color(rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("tests: rerun last");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child("Rerun"),
                )
            }),
    );

    if let Some(run) = &tests.active_run {
        let state_label = if run.alive {
            "Running...".to_owned()
        } else if let Some(code) = run.exit_code {
            format!("Exit {code}")
        } else {
            "Finished".to_owned()
        };
        col = col.child(
            div()
                .id("insp-tests-run-status")
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .text_color(rgba8(if run.failed_count > 0 {
                    chrome.status_fail
                } else if run.alive {
                    chrome.accent_primary
                } else {
                    chrome.status_pass
                }))
                .child(format!(
                    "{state_label} · {} passed · {} failed · {} skipped",
                    run.passed_count, run.failed_count, run.ignored_count
                )),
        );
    }

    if !tests.filter_query.is_empty() {
        let filter_label = format!("Filter: {}", tests.filter_query);
        col = col.child(
            div()
                .id("insp-tests-active-query")
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_2()
                .py_0p5()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_selection))
                .text_xs()
                .text_color(rgba8(chrome.accent_primary))
                .child(filter_label)
                .child(
                    div()
                        .id("insp-tests-clear-query")
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.set_test_filter_query("");
                            cx.notify();
                        }))
                        .child("×"),
                ),
        );
    }

    let active_filter = tests.status_filter;
    col = col.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap_1()
            .text_xs()
            .children(
                [
                    ("insp-tests-filter-all", "All", "tests: filter all", None),
                    (
                        "insp-tests-filter-failed",
                        "Failed",
                        "tests: filter failed",
                        Some(srx_editor::TestCaseStatus::Failed),
                    ),
                    (
                        "insp-tests-filter-passed",
                        "Passed",
                        "tests: filter passed",
                        Some(srx_editor::TestCaseStatus::Passed),
                    ),
                ]
                .into_iter()
                .map(|(id, label, action, filter_val)| {
                    let is_active = active_filter == filter_val;
                    div()
                        .id(id)
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(if is_active {
                            chrome.bg_selection
                        } else {
                            chrome.bg_canvas
                        }))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_color(rgba8(if is_active {
                            chrome.accent_primary
                        } else {
                            chrome.fg_muted
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let res = this.execute_palette_action(action);
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(label)
                }),
            ),
    );

    if let Some(peek) = &tests.active_peek {
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(chrome.status_fail))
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
                                .text_color(rgba8(chrome.status_fail))
                                .child(format!("Failure: {}", peek.test_id)),
                        )
                        .child(
                            div()
                                .id("insp-tests-clear-peek")
                                .px_1()
                                .hover(|s| s.text_color(rgba8(chrome.fg_primary)))
                                .text_color(rgba8(chrome.fg_muted))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.shell.subsystems_mut().tests.clear_peek();
                                    cx.notify();
                                }))
                                .child("×"),
                        ),
                )
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(peek.message.clone()),
                ),
        );
    }

    for (idx, case) in visible.into_iter().take(16).enumerate() {
        let color = match case.status {
            srx_editor::TestCaseStatus::Passed => chrome.status_pass,
            srx_editor::TestCaseStatus::Failed => chrome.status_fail,
            srx_editor::TestCaseStatus::Skipped => chrome.status_warn,
            srx_editor::TestCaseStatus::Unknown => chrome.fg_muted,
        };
        let jump_id = case.id.clone();
        let run_id = case.id.clone();
        col = col.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .child(
                    div()
                        .id(SharedString::from(format!("insp-tests-jump-{idx}")))
                        .text_color(rgba8(chrome.fg_primary))
                        .hover(|s| s.text_color(rgba8(chrome.accent_primary)))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let res = this.jump_to_test_case(&jump_id);
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(format!("{}::{}", case.suite, case.name)),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .text_color(rgba8(color))
                                .child(format!("{:?}", case.status)),
                        )
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id(SharedString::from(format!("insp-tests-run-{idx}")))
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.run_test_case_by_id(&run_id);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Run"),
                            )
                        }),
                ),
        );
    }
    col
}

fn render_notebooks_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let chrome = view.shell.active_palette();
    let chrome = chrome.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let kiosk = view.shell.is_kiosk_tv();
    let nb = &view.shell.subsystems().notebook;
    let repl_trusted = matches!(
        view.zed_repl.trust,
        crate::zed_runtime::ReplTrustState::Trusted { .. }
    );
    let repl_status = match &view.zed_repl.session_id {
        Some(sid) => format!(
            "REPL: {} · {sid} · {} output(s)",
            if repl_trusted { "Trusted" } else { "Untrusted" },
            view.zed_repl.cells().len()
        ),
        None => format!(
            "REPL: {} · {} output(s)",
            if repl_trusted { "Trusted" } else { "Untrusted" },
            view.zed_repl.cells().len()
        ),
    };
    let repl_cells = view
        .workspace
        .active_doc
        .as_ref()
        .map(|doc| {
            use srx_editor::TextBuffer as _;
            let text = doc
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
                .unwrap_or_default();
            crate::zed_runtime::list_repl_cell_ranges(&text)
        })
        .unwrap_or_default();
    let mut col = div().flex().flex_col().gap_2();

    col = col.child(
        div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_elevated))
            .text_xs()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(repl_status),
            )
            .when(!kiosk, |el| {
                let trust_action = if repl_trusted {
                    ("Revoke", "repl: revoke trust")
                } else {
                    ("Trust", "repl: grant trust")
                };
                let btns = [
                    (
                        "insp-nb-repl-trust",
                        trust_action.0,
                        trust_action.1,
                        !repl_trusted,
                    ),
                    ("insp-nb-repl-run", "Run Cell", "repl: run cell", true),
                    (
                        "insp-nb-repl-run-sel",
                        "Run Selection",
                        "repl: run selection",
                        true,
                    ),
                    (
                        "insp-nb-repl-interrupt",
                        "Interrupt",
                        "repl: interrupt",
                        false,
                    ),
                    ("insp-nb-repl-restart", "Restart", "repl: restart", false),
                    ("insp-nb-repl-clear", "Clear", "repl: clear outputs", false),
                ];
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap_1()
                        .children(btns.into_iter().map(|(id, label, action, accent)| {
                            div()
                                .id(id)
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_canvas))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(if accent {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_secondary
                                }))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.execute_palette_action(action);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(label)
                        })),
                )
            }),
    );

    if !repl_cells.is_empty() {
        col = col.child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_secondary))
                .child(format!("Fenced Cells ({})", repl_cells.len())),
        );
        for (idx, cell) in repl_cells.into_iter().take(12).enumerate() {
            let line_0 = cell.start_line_0based;
            let label = format!("#{} {} (L{})", cell.index_1based, cell.title, line_0 + 1);
            col = col.child(
                div()
                    .id(SharedString::from(format!("insp-nb-repl-cell-{idx}")))
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_canvas))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let res = this.select_editor_line(line_0);
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
    }

    if !view.zed_repl.cells().is_empty() {
        col = col.child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_secondary))
                .child("REPL Outputs"),
        );
        for cell in view.zed_repl.cells().iter().rev().take(6) {
            let state = if cell.completed { "done" } else { "running" };
            let summary: String = cell.output.chars().take(160).collect();
            col = col.child(
                div()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_canvas))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(format!("#{} [{state}] {summary}", cell.id)),
            );
        }
    }

    match &nb.document {
        Some(doc) => {
            col = col.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded(px(card_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .text_xs()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!(
                                "Kernel: {}  ·  {} cells",
                                doc.kernel_name,
                                doc.cells.len()
                            )),
                    )
                    .child(
                        div()
                            .text_color(rgba8(chrome.status_warn))
                            .child("Read-only (BLAKE3 trust grant required to execute)"),
                    ),
            );
            for item in nb.outline.iter().take(16) {
                col = col.child(
                    div()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(format!("{}. {}", item.cell_index + 1, item.title)),
                );
            }
            if !nb.variables.is_empty() {
                col = col.child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_secondary))
                        .child("Variables"),
                );
                for var in nb.variables.iter().take(8) {
                    col = col.child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("{}: {} = {}", var.name, var.type_name, var.summary)),
                    );
                }
            }
        }
        None => {
            col = col.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("No notebook open. Open an .ipynb file read-only to inspect cells."),
            );
        }
    }
    col
}

fn render_block_stack_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let chrome = view.shell.active_palette();
    let chrome = chrome.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let border = surface_divider_ref(view.shell.theme_ref(), chrome);
    let refs = &view.outliner.block_stack.refs;

    let mut col = div().flex().flex_col().gap_2().child(
        div()
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgba8(chrome.fg_primary))
            .child(format!("BlockStack ({})", refs.len())),
    );
    if refs.is_empty() {
        return col.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("Pin pages or blocks here for side-by-side reference."),
        );
    }
    for (idx, item) in refs.iter().enumerate() {
        let slug = item.slug.clone();
        let rel_path = item.rel_path.clone();
        let explicit_uuid = item.explicit_uuid.clone();
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(border))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_primary))
                                .child(item.title.clone()),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_1()
                                .child(
                                    div()
                                        .id(SharedString::from(format!("bstack-focus-{idx}")))
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_canvas))
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if rel_path.is_empty() {
                                                this.open_outliner_slug(
                                                    &slug,
                                                    explicit_uuid.clone(),
                                                );
                                            } else {
                                                this.open_outliner_page_by_rel_path(
                                                    rel_path.clone(),
                                                    explicit_uuid.clone(),
                                                );
                                            }
                                            cx.notify();
                                        }))
                                        .child("Open"),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("bstack-up-{idx}")))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.outliner.block_stack.move_up(idx);
                                            cx.notify();
                                        }))
                                        .child("↑"),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("bstack-rm-{idx}")))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let _ = this.outliner.block_stack.remove(idx);
                                            cx.notify();
                                        }))
                                        .child("×"),
                                ),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(item.preview_redacted.clone()),
                ),
        );
    }
    col
}

fn render_plugins_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let chrome = view.shell.active_palette();
    let chrome = chrome.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let kiosk = view.shell.is_kiosk_tv();
    let plugins = view.shell.subsystems().plugins.visible_plugins();
    let mut col = div().flex().flex_col().gap_2();

    col = col.child(
        div()
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgba8(chrome.fg_primary))
            .child(format!("WASI 0.3 Plugins ({})", plugins.len())),
    );

    if plugins.is_empty() {
        col = col.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No plugins listed. Signed manifests required before install."),
        );
    } else {
        for entry in plugins.into_iter().take(16) {
            let pid = entry.plugin_id.clone();
            let installed = entry.installed;
            let enabled = entry.enabled;
            let verified = entry.signature_verified;
            let caps = if entry.capabilities.is_empty() {
                "none".to_owned()
            } else {
                entry.capabilities.join(", ")
            };
            col = col.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded(px(card_r))
                    .bg(rgba8(chrome.bg_elevated))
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
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child(format!("{} v{}", entry.display_name, entry.version)),
                            )
                            .child(
                                div()
                                    .text_color(rgba8(if verified {
                                        chrome.status_pass
                                    } else {
                                        chrome.status_fail
                                    }))
                                    .child(if verified { "Signed" } else { "Unsigned" }),
                            ),
                    )
                    .child(
                        div()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("caps: {caps} · fuel: {}", entry.max_fuel)),
                    )
                    .when(!kiosk, |el| {
                        let btn_label = if !installed {
                            "Install"
                        } else if enabled {
                            "Disable"
                        } else {
                            "Enable"
                        };
                        el.child(
                            div()
                                .id(SharedString::from(format!("insp-plugin-{pid}")))
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_canvas))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let action = if !installed {
                                        crate::subsystems::SubsystemAction::PluginInstall {
                                            plugin_id: pid.clone(),
                                        }
                                    } else {
                                        crate::subsystems::SubsystemAction::PluginSetEnabled {
                                            plugin_id: pid.clone(),
                                            enabled: !enabled,
                                        }
                                    };
                                    let res =
                                        this.shell.dispatch_subsystem_action(action).map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(btn_label),
                        )
                    }),
            );
        }
    }

    let mkt = &view.shell.subsystems().marketplace;
    let active_tap = mkt.active_tap().to_owned();
    let visible_rows = mkt.visible_rows();
    let selected_shard = mkt.selected_shard.clone();
    col = col.child(
        div()
            .mt_2()
            .pt_2()
            .border_t_1()
            .border_color(rgba8(surface_divider_ref(view.shell.theme_ref(), chrome)))
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!(
                        "Verified Marketplace [{}] ({} · v{} · rev {})",
                        active_tap,
                        visible_rows.len(),
                        mkt.snapshot_version,
                        mkt.revocation_epoch
                    )),
            )
            .child(
                div()
                    .id("insp-market-sync")
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.refresh_marketplace();
                        cx.notify();
                    }))
                    .child("Sync Hub"),
            ),
    );

    let mut tap_row = div().flex().flex_row().flex_wrap().gap_1();
    for (label, tap_opt, elem_id) in [
        ("Sharbh (hub)", None, "insp-market-tap-hub"),
        ("Shulni", Some("shulni"), "insp-market-tap-shulni"),
        ("Prangri", Some("prangri"), "insp-market-tap-prangri"),
    ] {
        let tap_key = tap_opt.unwrap_or(srx_proto::HUB_DEFAULT_TAP_ID);
        let active = active_tap == tap_key;
        let next_tap = tap_opt.map(str::to_owned);
        tap_row = tap_row.child(
            div()
                .id(elem_id)
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .text_xs()
                .bg(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.bg_elevated
                }))
                .text_color(rgba8(if active {
                    chrome.bg_canvas
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    let _ = this.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::MarketplaceSelectTap {
                            tap: next_tap.clone(),
                        },
                    );
                    this.refresh_marketplace();
                    cx.notify();
                }))
                .child(label),
        );
    }
    col = col.child(tap_row);

    if !mkt.shards.is_empty() {
        let mut chip_row = div().flex().flex_row().flex_wrap().gap_1();
        let all_active = selected_shard.is_none();
        chip_row = chip_row.child(
            div()
                .id("insp-market-shard-all")
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .text_xs()
                .bg(rgba8(if all_active {
                    chrome.accent_primary
                } else {
                    chrome.bg_elevated
                }))
                .text_color(rgba8(if all_active {
                    chrome.bg_canvas
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    let _ = this.shell.dispatch_subsystem_action(
                        crate::subsystems::SubsystemAction::MarketplaceSelectShard {
                            shard_id: None,
                        },
                    );
                    this.refresh_marketplace();
                    cx.notify();
                }))
                .child("All"),
        );
        for shard in mkt.shards.iter().take(8) {
            let sid = shard.shard_id.clone();
            let active = selected_shard.as_deref() == Some(sid.as_str());
            chip_row = chip_row.child(
                div()
                    .id(SharedString::from(format!("insp-market-shard-{sid}")))
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .text_xs()
                    .bg(rgba8(if active {
                        chrome.accent_primary
                    } else {
                        chrome.bg_elevated
                    }))
                    .text_color(rgba8(if active {
                        chrome.bg_canvas
                    } else {
                        chrome.fg_muted
                    }))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let _ = this.shell.dispatch_subsystem_action(
                            crate::subsystems::SubsystemAction::MarketplaceSelectShard {
                                shard_id: Some(sid.clone()),
                            },
                        );
                        this.refresh_marketplace();
                        cx.notify();
                    }))
                    .child(shard.shard_id.clone()),
            );
        }
        col = col.child(chip_row);
    }

    if visible_rows.is_empty() {
        let empty_msg = if active_tap == srx_proto::HUB_DEFAULT_TAP_ID {
            "No verified Hub listings cached. Click Sync Hub or run srx hub search.".to_owned()
        } else {
            format!(
                "No verified {active_tap} listings cached. Click Sync Hub or run srx hub sync --brand {active_tap}."
            )
        };
        col = col.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child(empty_msg),
        );
    } else {
        for row in visible_rows.into_iter().take(12) {
            let badge = format!("{} · {} · {}", row.trust_tier, row.status, row.license_spdx);
            let mut card = div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_elevated))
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
                                .text_color(rgba8(chrome.fg_primary))
                                .child(format!("{} v{}", row.id, row.version)),
                        )
                        .child(
                            div()
                                .text_color(rgba8(if row.trust_tier == "blocked" {
                                    chrome.status_fail
                                } else if row.status == "yanked" {
                                    chrome.status_warn
                                } else {
                                    chrome.status_pass
                                }))
                                .child(badge),
                        ),
                );
            if !row.summary.is_empty() {
                card = card.child(
                    div()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(row.summary.clone()),
                );
            }
            card = card.child(match row.install_command.as_deref() {
                Some(cmd) => div()
                    .text_color(rgba8(chrome.accent_primary))
                    .child(cmd.to_owned()),
                None => div()
                    .text_color(rgba8(chrome.status_fail))
                    .child("Install blocked by policy".to_owned()),
            });
            col = col.child(card);
        }
    }
    col = col.child(crate::gpui::plugins::render_live_daemon_plugins_section(
        view, cx,
    ));
    col
}
