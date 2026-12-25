//! Collapsible right Agent / Diff / Plan / Approvals inspector (`design/workbench.md`).

use crate::antigravity::format_short_change_id;
use crate::gpui::assets::{file_icon, icon, icon_id_styled, resolve_icon_id};
use crate::gpui::tokens::{cedar_capsule, chrome_border, rgba8};
use crate::gpui_app::{InspectorTab, SharbhDesktopView};
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_icons::IconStyle;
use srx_kit::{DiffHunkRisk, PlanProposalReviewModel};
use srx_proto::GateStatus;

/// Renders the collapsible 328 px right contextual inspector panel.
pub fn render_inspector(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_id();
    let spec = view.shell.active_theme();
    let chrome = spec.chrome();
    let border = chrome_border(theme_id, chrome);
    let live = view.shell.live_state();
    let pending = live
        .pending_approval_count
        .saturating_add(live.open_gate_count);

    let tabs: [(InspectorTab, &str, &str); 8] = [
        (InspectorTab::Approvals, "shield", "Approvals"),
        (InspectorTab::Diff, "diff", "Diff"),
        (InspectorTab::Plan, "layers", "Plan"),
        (InspectorTab::Agents, "play", "Agents"),
        (InspectorTab::Debug, "alert", "Debug"),
        (InspectorTab::Tests, "check", "Tests"),
        (InspectorTab::Notebooks, "code", "Notebooks"),
        (InspectorTab::Plugins, "layers", "Plugins"),
    ];

    let mut seg = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap_1()
        .p_2()
        .border_b_1()
        .border_color(rgba8(border));
    for (tab, glyph, label) in tabs {
        let active = view.inspector_tab == tab;
        let show_cnt = tab == InspectorTab::Approvals && pending > 0;
        let txt = if show_cnt {
            format!("{label} ({pending})")
        } else {
            label.to_owned()
        };
        seg = seg.child(
            div()
                .id(SharedString::from(format!("insp-tab-{label}")))
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgba8(if active {
                    chrome.bg_selection
                } else {
                    chrome.bg_recessed
                }))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .when(active, |el| el.font_weight(FontWeight::SEMIBOLD))
                .text_color(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.inspector_tab = tab;
                    cx.notify();
                }))
                .child(icon_id_styled(
                    resolve_icon_id(glyph),
                    12.0,
                    if active {
                        IconStyle::Filled
                    } else {
                        IconStyle::Outline
                    },
                    if show_cnt {
                        cedar_capsule(spec).border()
                    } else if active {
                        chrome.accent_primary
                    } else {
                        chrome.fg_muted
                    },
                ))
                .child(txt),
        );
    }

    let body = match view.inspector_tab {
        InspectorTab::Approvals => render_approvals_body(view, cx).into_any_element(),
        InspectorTab::Diff => render_diff_body(view, cx).into_any_element(),
        InspectorTab::Plan => render_plan_body(view, cx).into_any_element(),
        InspectorTab::Agents => render_agents_body(view, cx).into_any_element(),
        InspectorTab::Debug => render_debug_body(view, cx).into_any_element(),
        InspectorTab::Tests => render_tests_body(view, cx).into_any_element(),
        InspectorTab::Notebooks => render_notebooks_body(view, cx).into_any_element(),
        InspectorTab::Plugins => render_plugins_body(view, cx).into_any_element(),
    };

    div()
        .flex()
        .flex_col()
        .w(px(view.inspector_width_px))
        .flex_shrink_0()
        .min_h_0()
        .bg(rgba8(chrome.bg_recessed))
        .child(seg)
        .child(
            div()
                .id("inspector-scroll")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .p_3()
                .gap_2()
                .overflow_y_scroll()
                .track_scroll(&view.inspector_scroll)
                .child(body),
        )
}

fn render_approvals_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_id();
    let spec = view.shell.active_theme();
    let chrome = spec.chrome();
    let cap = cedar_capsule(spec);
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
        let id_deny = ap.id.clone();
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded_md()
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
                                    .rounded_sm()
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
                                    .id(SharedString::from(format!("insp-ap-deny-{}", ap.id)))
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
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
                .rounded_md()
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
                            .rounded_sm()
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

fn render_diff_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_id();
    let spec = view.shell.active_theme();
    let chrome = spec.chrome();
    let syn = spec.syntax();
    let diff = spec.diff();
    let border = chrome_border(theme_id, chrome);
    let hunks = &view.shell.diff_review.hunks;
    let ordered = view.shell.diff_review.prioritized_hunk_indices();
    let high_cnt = view.shell.diff_review.high_risk_count();
    let boil_cnt = view.shell.diff_review.boilerplate_count();
    let mut col = div().flex().flex_col().gap_2();
    col = col.child(
        div()
            .flex()
            .flex_row()
            .items_center()
            .flex_wrap()
            .gap_2()
            .child(
                div()
                    .id("insp-diff-load")
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8(chrome.bg_elevated))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.accent_primary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let res = this
                            .load_selected_worktree_diff_via_daemon(false)
                            .map(|_| ());
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child("Refresh Diff"),
            )
            .when(high_cnt > 0, |el| {
                el.child(
                    div()
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(rgba8(chrome.bg_elevated))
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.status_warn))
                        .child(format!("{high_cnt} high-risk")),
                )
            })
            .when(boil_cnt > 0, |el| {
                el.child(
                    div()
                        .id("insp-diff-toggle-fold")
                        .px_2()
                        .py_1()
                        .rounded_sm()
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
            .when(!view.shell.is_kiosk_tv() && !hunks.is_empty(), |el| {
                el.child(
                    div()
                        .id("insp-diff-reject-all")
                        .px_2()
                        .py_1()
                        .rounded_sm()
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

    if hunks.is_empty() {
        return col.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("Clean worktree (0 hunks)."),
        );
    }

    for (idx, risk) in ordered.into_iter().take(12) {
        let Some(hunk) = hunks.get(idx) else {
            continue;
        };
        let collapsed = risk == DiffHunkRisk::Boilerplate && !view.show_boilerplate_hunks;
        let change_id = hunk.change_id;
        let short_id = format_short_change_id(&change_id);
        let prov_label = match view.ag.provenance_for(&change_id) {
            Some(prov) => {
                let short_prompt: String = prov.prompt_title.chars().take(18).collect();
                format!("Turn {} · {} · {}", prov.turn_id, short_prompt, short_id)
            }
            None => format!("ChangeId · {short_id}"),
        };
        let mut lines = div().flex().flex_col();
        for line in hunk.text.lines().take(12) {
            let (bg, fg) = if line.starts_with("@@") {
                (diff.hunk_bg, diff.hunk_fg)
            } else if line.starts_with('+') {
                (diff.add_bg, diff.add_fg)
            } else if line.starts_with('-') {
                (diff.del_bg, diff.del_fg)
            } else {
                (chrome.bg_canvas, chrome.fg_secondary)
            };
            lines = lines.child(
                div()
                    .px_2()
                    .bg(rgba8(bg))
                    .text_xs()
                    .text_color(rgba8(fg))
                    .child(line.to_owned()),
            );
        }
        col = col.child(
            div()
                .flex()
                .flex_col()
                .rounded_md()
                .border_1()
                .border_color(rgba8(border))
                .overflow_hidden()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .px_2()
                        .py_1()
                        .bg(rgba8(chrome.bg_elevated))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .min_w_0()
                                .child(file_icon(&hunk.path, false, false, 12.0, syn, chrome))
                                .child(
                                    div()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_primary))
                                        .child(hunk.path.clone()),
                                )
                                .when(risk != DiffHunkRisk::Normal, |el| {
                                    el.child(
                                        div()
                                            .px_1()
                                            .rounded_sm()
                                            .bg(rgba8(chrome.bg_recessed))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgba8(if risk == DiffHunkRisk::High {
                                                chrome.status_warn
                                            } else {
                                                chrome.fg_muted
                                            }))
                                            .child(format!("[{}]", risk.label())),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("insp-hunk-prov-{short_id}")))
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .px_1()
                                .rounded_sm()
                                .bg(rgba8(chrome.bg_recessed))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.jump_to_change_provenance(change_id);
                                    cx.notify();
                                }))
                                .child(icon("sharbh-change-id", 10.0, chrome.accent_primary))
                                .child(prov_label),
                        ),
                )
                .when(!collapsed, |el| el.child(lines)),
        );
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
                .rounded_sm()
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
    let theme_id = view.shell.theme_id();
    let spec = view.shell.active_theme();
    let chrome = spec.chrome();
    let border = chrome_border(theme_id, chrome);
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
            .rounded_sm()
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
                                .text_color(rgba8(cedar_capsule(spec).border()))
                                .child("[TAINTED]"),
                        )
                    }),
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
                                .id("insp-plan-prop-all")
                                .px_2()
                                .py_1()
                                .rounded_sm()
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
                                .rounded_sm()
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
                                .rounded_sm()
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
                                .rounded_sm()
                                .bg(rgba8(chrome.bg_recessed))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.status_fail))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.discard_active_proposal();
                                    cx.notify();
                                }))
                                .child("Discard"),
                        ),
                )
            });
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
                    .rounded_sm()
                    .when(!kiosk, |el| {
                        el.hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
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
            .rounded_sm()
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
                .rounded_sm()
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
    let chrome = view.shell.active_theme().chrome();
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
    let mut col = div().flex().flex_col().gap_2();
    if !kiosk {
        col = col.child(
            div()
                .id("insp-new-run")
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .px_2()
                .py_1()
                .rounded_sm()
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
        );
    }
    for run in &live.runs {
        let rid = run.id.clone();
        col = col.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!("{} ({})", run.name, run.status)),
                )
                .when(!kiosk && run.status == "active", |el| {
                    el.child(
                        div()
                            .id(SharedString::from(format!("insp-stop-{}", run.id)))
                            .text_color(rgba8(chrome.status_fail))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.stop_run(rid.clone()).map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Stop"),
                    )
                }),
        );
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
            .rounded_sm()
            .bg(rgba8(chrome.bg_elevated))
            .text_xs()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child("Zed & Delta Workbench"),
            )
            .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                "Keymap: {} · Theme: {} · Snippets: {}",
                view.zed_delta.settings.base_keymap.label(),
                view.zed_delta.settings.theme.mode.label(),
                view.zed_delta.snippets.entries().len()
            )))
            .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                "Delta: {} · {} ops · {} vwt · {} comments",
                view.zed_delta.settings.layout_style.label(),
                view.zed_delta.ops().len(),
                view.zed_delta.worktrees().len(),
                view.zed_delta.open_comments_for_active_thread().len()
            )))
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
                            .child(format!("Agent Profile: {}", view.zed_agent.profile.label())),
                    )
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .id("insp-zed-agent-cycle")
                                .px_1()
                                .rounded_sm()
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("agent: cycle profile");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Cycle"),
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
                        "DAP: {dap_state} ({} bp)",
                        view.zed_dap.breakpoints().len()
                    )))
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .id("insp-zed-dap-step")
                                .px_1()
                                .rounded_sm()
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
                                    .rounded_sm()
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
                                el.child(
                                    div()
                                        .id("insp-zed-collab-mute")
                                        .px_1()
                                        .rounded_sm()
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
                            }),
                    ),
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
                                        .rounded_sm()
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.zed_delta.grant_workspace_trust(false);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Trust"),
                                )
                                .child(
                                    div()
                                        .id("insp-zed-task")
                                        .px_1()
                                        .rounded_sm()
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
                                        .rounded_sm()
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
                                .rounded_sm()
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
                                .id("insp-delta-comment")
                                .px_1()
                                .rounded_sm()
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
                                .rounded_sm()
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
            }),
    );
    col
}

fn render_debug_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let chrome = view.shell.active_theme().chrome();
    let kiosk = view.shell.is_kiosk_tv();
    let dbg = &view.shell.subsystems().debug;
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
                    .child(format!("DAP Status: {:?}", dbg.status)),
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
                                .id("insp-debug-step-over")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8(chrome.bg_elevated))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("debug: step over");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Step Over"),
                        )
                        .child(
                            div()
                                .id("insp-debug-add-bp")
                                .px_2()
                                .py_1()
                                .rounded_sm()
                                .bg(rgba8(chrome.bg_elevated))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("debug: toggle breakpoint");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("+ Breakpoint"),
                        ),
                )
            }),
    );

    col = col.child(
        div()
            .text_xs()
            .text_color(rgba8(chrome.fg_muted))
            .child(format!(
                "Breakpoints: {}  ·  Variables: {}  ·  Stack: {}",
                dbg.breakpoints.len(),
                dbg.variables.len(),
                dbg.call_stack.len()
            )),
    );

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
                .rounded_sm()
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

    if !dbg.console_lines.is_empty() {
        col = col.child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_secondary))
                .child("Console (Scrubbed)"),
        );
        for line in dbg.console_lines.iter().rev().take(6) {
            col = col.child(
                div()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgba8(chrome.bg_canvas))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .child(line.clone()),
            );
        }
    }
    col
}

fn render_tests_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let chrome = view.shell.active_theme().chrome();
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
                        .rounded_sm()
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

    if let Some(peek) = &tests.active_peek {
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded_sm()
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(chrome.status_fail))
                .text_xs()
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.status_fail))
                        .child(format!("Failure: {}", peek.test_id)),
                )
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(peek.message.clone()),
                ),
        );
    }

    for case in visible.into_iter().take(16) {
        let color = match case.status {
            srx_editor::TestCaseStatus::Passed => chrome.status_pass,
            srx_editor::TestCaseStatus::Failed => chrome.status_fail,
            srx_editor::TestCaseStatus::Skipped => chrome.status_warn,
            srx_editor::TestCaseStatus::Unknown => chrome.fg_muted,
        };
        col = col.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_2()
                .py_1()
                .rounded_sm()
                .bg(rgba8(chrome.bg_elevated))
                .text_xs()
                .child(
                    div()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!("{}::{}", case.suite, case.name)),
                )
                .child(
                    div()
                        .text_color(rgba8(color))
                        .child(format!("{:?}", case.status)),
                ),
        );
    }
    col
}

fn render_notebooks_body(
    view: &SharbhDesktopView,
    _cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let chrome = view.shell.active_theme().chrome();
    let nb = &view.shell.subsystems().notebook;
    let mut col = div().flex().flex_col().gap_2();

    match &nb.document {
        Some(doc) => {
            col = col.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded_sm()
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
                        .rounded_sm()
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

fn render_plugins_body(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let chrome = view.shell.active_theme().chrome();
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
                    .rounded_sm()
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
                                .rounded_sm()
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
    let visible_rows = mkt.visible_rows();
    let selected_shard = mkt.selected_shard.clone();
    col = col.child(
        div()
            .mt_2()
            .pt_2()
            .border_t_1()
            .border_color(rgba8(chrome.border_subtle))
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
                        "Verified Hub Marketplace ({} · v{} · rev {})",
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
                    .rounded_sm()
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

    if !mkt.shards.is_empty() {
        let mut chip_row = div().flex().flex_row().flex_wrap().gap_1();
        let all_active = selected_shard.is_none();
        chip_row = chip_row.child(
            div()
                .id("insp-market-shard-all")
                .px_2()
                .py_1()
                .rounded_sm()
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
                    .rounded_sm()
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
        col = col.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No verified Hub listings cached. Click Sync Hub or run srx hub search."),
        );
    } else {
        for row in visible_rows.into_iter().take(12) {
            let badge = format!("{} · {} · {}", row.trust_tier, row.status, row.license_spdx);
            let mut card = div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded_sm()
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
