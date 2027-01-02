//! Interactive Desktop GPUI Pi Roam main stage (`Home`, `Canvas`, `Widgets`, `Inbox`, `StepsInfo`, `Plugins`, `Docs`).

use crate::gpui::rail::render_roam_text_field;
use crate::gpui::state::{InputTarget, rgba8_to_gpui};
use crate::gpui_app::SharbhDesktopView;
use crate::roam::RoamStagePanel;
use gpui::{AnyElement, Context, FontWeight, SharedString, div, prelude::*, px};
use srx_kit::{RoamSessionInfoTab, sanitize_presenter_text};
use srx_proto::{RoamCanvasTool, RoamPluginVerdict, RoamThingKind};

fn clean_text(raw: &str) -> String {
    sanitize_presenter_text(raw)
}

/// Renders the interactive `MainStageOverlay::Roam` surface.
pub(crate) fn render_roam_stage(
    view: &mut SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> AnyElement {
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let chip_r = crate::gpui::tokens::morph_control_radius_px(view.shell.active_effect_intent());
    let kiosk = view.shell.is_kiosk_tv();
    let active_panel = view.roam.stage_panel;
    let pending_inbox = view.roam.workspace.pending_inbox_count();
    let active_place_id = view.roam.workspace.active_place_id.clone();
    let active_place_title = clean_text(view.roam.active_place_title());
    let mode_label = match view.settings_desk.model.roam_chat_mode_default.as_str() {
        "people" => "Chat: People (@srx)",
        "agent" => "Chat: Agent",
        _ => "Chat: Auto",
    };

    // Appbar tab strip
    let mut appbar = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap_2()
        .px_3()
        .py_2()
        .border_b_1()
        .border_color(rgba8_to_gpui(chrome.bg_recessed));

    let mut tabs = div().flex().flex_row().flex_wrap().items_center().gap_1();
    let tab_defs: [(Option<RoamStagePanel>, &'static str, String); 9] = [
        (Some(RoamStagePanel::Home), "home", "Home".to_owned()),
        (None, "coding", "Coding".to_owned()),
        (Some(RoamStagePanel::Canvas), "canvas", "Canvas".to_owned()),
        (
            Some(RoamStagePanel::Widgets),
            "widgets",
            "Widgets".to_owned(),
        ),
        (
            Some(RoamStagePanel::Inbox),
            "inbox",
            if pending_inbox > 0 {
                format!("Inbox ({pending_inbox})")
            } else {
                "Inbox".to_owned()
            },
        ),
        (
            Some(RoamStagePanel::Invites),
            "invites",
            format!("Invites ({})", view.roam.workspace.invites.len()),
        ),
        (
            Some(RoamStagePanel::StepsInfo),
            "steps-info",
            "Steps & Info".to_owned(),
        ),
        (
            Some(RoamStagePanel::Plugins),
            "plugins",
            format!("Plugins ({})", view.roam.plugins.len()),
        ),
        (Some(RoamStagePanel::Docs), "docs", "Docs".to_owned()),
    ];
    for (target, slug, label) in tab_defs {
        let is_active = target == Some(active_panel);
        tabs = tabs.child(
            div()
                .id(SharedString::from(format!("roam-stage-tab-{slug}")))
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8_to_gpui(if is_active {
                    chrome.bg_selection
                } else {
                    chrome.bg_elevated
                }))
                .text_xs()
                .text_color(rgba8_to_gpui(if is_active {
                    chrome.accent_primary
                } else {
                    chrome.fg_secondary
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    match target {
                        Some(panel) => this.roam_open_stage_panel(panel),
                        None => this.roam_open_coding_workbench(),
                    }
                    cx.notify();
                }))
                .child(label),
        );
    }

    let controls = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .child(
            div()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.fg_secondary))
                .child(format!("Place: {active_place_title}")),
        )
        .child(
            div()
                .id("roam-stage-chat-mode")
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8_to_gpui(chrome.bg_elevated))
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.accent_primary))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    let res = this.roam_cycle_chat_mode().map(|_| ());
                    this.apply_action_status(res);
                    cx.notify();
                }))
                .child(mode_label),
        )
        .child(
            div()
                .id("roam-stage-sync")
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8_to_gpui(chrome.bg_elevated))
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.fg_primary))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.refresh_roam_from_daemon();
                    cx.notify();
                }))
                .child("Sync"),
        );

    appbar = appbar.child(tabs).child(controls);

    let mut body = div()
        .id("roam-stage-scroll")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .p_3()
        .gap_3();

    match active_panel {
        RoamStagePanel::Home => {
            body = body.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .rounded(px(chip_r))
                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!("Welcome to {active_place_title}")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_muted))
                            .child(format!(
                                "Places: {} · Pending Inbox: {} · Presence: {} · Onboarding: {}%",
                                view.roam.workspace.places.len(),
                                pending_inbox,
                                view.roam.workspace.presence.len(),
                                view.roam.workspace.onboarding_percent(),
                            )),
                    ),
            );

            // Inherited Instructions rules
            let instructions: Vec<_> = view
                .roam
                .effective_things_for_active_place()
                .into_iter()
                .filter(|rt| rt.thing.kind == RoamThingKind::Instructions)
                .collect();
            let mut rules_box = div().flex().flex_col().gap_1().child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child(format!("EFFECTIVE INSTRUCTIONS ({})", instructions.len())),
            );
            if instructions.is_empty() {
                rules_box = rules_box.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("No inherited Instructions yet. Add a Rule from the Roam rail."),
                );
            } else {
                for rt in instructions.iter().take(8) {
                    let badge = rt
                        .inherited_from
                        .as_deref()
                        .map(|src| format!(" [from {src}]"))
                        .unwrap_or_default();
                    rules_box = rules_box.child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8_to_gpui(chrome.bg_recessed))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!("{}{badge}", clean_text(&rt.thing.title))),
                    );
                }
            }
            body = body.child(rules_box);

            // Places overview cards
            let mut places_row = div().flex().flex_row().flex_wrap().gap_2();
            for p in view
                .roam
                .workspace
                .places
                .iter()
                .filter(|p| !p.archived)
                .take(12)
            {
                let pid = p.place_id.clone();
                let is_sel = pid == active_place_id;
                let title = clean_text(&p.title);
                places_row = places_row.child(
                    div()
                        .id(SharedString::from(format!("roam-home-place-{pid}")))
                        .px_2p5()
                        .py_1p5()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(if is_sel {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .text_xs()
                        .text_color(rgba8_to_gpui(if is_sel {
                            chrome.accent_primary
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.roam.select_place(&pid);
                            this.refresh_roam_from_daemon();
                            cx.notify();
                        }))
                        .child(title),
                );
            }
            body = body
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("PLACES"),
                )
                .child(places_row);

            // Pending Inbox preview
            let pending_items: Vec<_> = view
                .roam
                .workspace
                .inbox
                .iter()
                .filter(|i| i.status == "pending")
                .take(5)
                .cloned()
                .collect();
            if !pending_items.is_empty() {
                let mut inbox_box = div().flex().flex_col().gap_1().child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child(format!("PENDING INBOX ({})", pending_inbox)),
                );
                for item in pending_items {
                    let rid_ok = item.request_id.clone();
                    let rid_no = item.request_id.clone();
                    let mut row = div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(chrome.bg_recessed))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .child(format!("[{:?}] {}", item.kind, clean_text(&item.title))),
                        );
                    if !kiosk {
                        row = row.child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_1()
                                .child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "roam-home-approve-{}",
                                            item.request_id
                                        )))
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res =
                                                this.roam_respond_inbox_live(&rid_ok, "submitted");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Approve"),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "roam-home-decline-{}",
                                            item.request_id
                                        )))
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res =
                                                this.roam_respond_inbox_live(&rid_no, "declined");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Decline"),
                                ),
                        );
                    }
                    inbox_box = inbox_box.child(row);
                }
                body = body.child(inbox_box);
            }

            // Craft Your Sharbh onboarding card
            let cur_step = usize::from(view.roam.workspace.onboarding.current_step.min(11));
            let step_title = srx_kit::ROAM_ONBOARDING_STEPS
                .get(cur_step)
                .copied()
                .unwrap_or("Explore Sharbh");
            let mut onb_card = div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .p_2()
                .rounded(px(chip_r))
                .bg(rgba8_to_gpui(chrome.bg_recessed))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "Craft Your Sharbh ({}/12 · {}%): {step_title}",
                            cur_step + 1,
                            view.roam.workspace.onboarding_percent()
                        )),
                );
            if !kiosk {
                onb_card = onb_card.child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1()
                        .child(
                            div()
                                .id("roam-onb-complete")
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.roam_complete_onboarding_step_live().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Complete Step"),
                        )
                        .child(
                            div()
                                .id("roam-onb-reset")
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_muted))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.roam_reset_onboarding_live();
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Reset"),
                        ),
                );
            }
            body = body.child(onb_card);
        }
        RoamStagePanel::Canvas => {
            let mut tool_row = div().flex().flex_row().flex_wrap().gap_1();
            for (tool, label) in [
                (RoamCanvasTool::Pen, "Pen"),
                (RoamCanvasTool::Box, "Box"),
                (RoamCanvasTool::Ellipse, "Ellipse"),
                (RoamCanvasTool::Line, "Line"),
                (RoamCanvasTool::Arrow, "Arrow"),
                (RoamCanvasTool::Text, "Text"),
                (RoamCanvasTool::Eraser, "Eraser"),
            ] {
                let is_sel = view.roam.canvas_tool == tool;
                tool_row = tool_row.child(
                    div()
                        .id(SharedString::from(format!("roam-canvas-tool-{label}")))
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(if is_sel {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .text_xs()
                        .text_color(rgba8_to_gpui(if is_sel {
                            chrome.accent_primary
                        } else {
                            chrome.fg_secondary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.roam.canvas_tool = tool;
                            cx.notify();
                        }))
                        .child(label),
                );
            }
            body = body.child(tool_row);

            if !kiosk {
                body = body.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(render_roam_text_field(
                            view,
                            "roam-stage-canvas-input",
                            InputTarget::RoamCanvasDraft,
                            &view.roam.canvas_draft,
                            "Canvas note or label...",
                            chip_r,
                            cx,
                        ))
                        .child(
                            div()
                                .id("roam-canvas-add")
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.roam_submit_canvas_draft().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Add"),
                        )
                        .child(
                            div()
                                .id("roam-canvas-undo")
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.roam_undo_canvas_live().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Undo"),
                        ),
                );
            }

            body = body.child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child(format!("CANVAS OPS ({})", view.roam.canvas_ops.len())),
            );
            if view.roam.canvas_ops.is_empty() {
                body = body.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("No canvas items yet for this Place."),
                );
            } else {
                for op in view.roam.canvas_ops.iter().take(48) {
                    body = body.child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8_to_gpui(chrome.bg_recessed))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!(
                                "#{} [{:?}] {} — {}",
                                clean_text(&op.op_id),
                                op.tool,
                                clean_text(&op.author_id),
                                clean_text(&op.payload_json)
                            )),
                    );
                }
            }
        }
        RoamStagePanel::Widgets => {
            if !kiosk {
                body = body.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(render_roam_text_field(
                            view,
                            "roam-stage-widget-input",
                            InputTarget::RoamThingDraft,
                            &view.roam.thing_draft,
                            "New widget title...",
                            chip_r,
                            cx,
                        ))
                        .child(
                            div()
                                .id("roam-stage-widget-add")
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this
                                        .roam_submit_thing_draft(RoamThingKind::Widget)
                                        .map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("+ Widget"),
                        ),
                );
            }
            let widgets: Vec<_> = view
                .roam
                .effective_things_for_active_place()
                .into_iter()
                .filter(|rt| rt.thing.kind == RoamThingKind::Widget)
                .collect();
            body = body.child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child(format!("WIDGETS ({})", widgets.len())),
            );
            if widgets.is_empty() {
                body = body.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("No Widgets yet for this Place."),
                );
            } else {
                for rt in widgets.iter().take(24) {
                    let from = rt
                        .inherited_from
                        .as_deref()
                        .map(|src| format!(" [from {src}]"))
                        .unwrap_or_default();
                    body = body.child(
                        div()
                            .p_2()
                            .rounded(px(chip_r))
                            .bg(rgba8_to_gpui(chrome.bg_recessed))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!("{}{from}", clean_text(&rt.thing.title))),
                    );
                }
            }
        }
        RoamStagePanel::Inbox => {
            body = body.child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child(format!(
                        "UNIFIED REQUEST INBOX (total={} pending={pending_inbox})",
                        view.roam.workspace.inbox.len()
                    )),
            );
            if view.roam.workspace.inbox.is_empty() {
                body = body.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("No inbox items."),
                );
            } else {
                let items = view.roam.workspace.inbox.clone();
                for item in items.iter().take(48) {
                    let is_pending = item.status == "pending";
                    let rid_ok = item.request_id.clone();
                    let rid_no = item.request_id.clone();
                    let mut row = div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .p_2()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(chrome.bg_recessed))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .child(format!(
                                    "[{}] {:?}: {}",
                                    clean_text(&item.status),
                                    item.kind,
                                    clean_text(&item.title)
                                )),
                        );
                    if !kiosk && is_pending {
                        row = row.child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_1()
                                .child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "roam-inbox-ok-{}",
                                            item.request_id
                                        )))
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res =
                                                this.roam_respond_inbox_live(&rid_ok, "submitted");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Approve"),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "roam-inbox-no-{}",
                                            item.request_id
                                        )))
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                                        .text_xs()
                                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let res =
                                                this.roam_respond_inbox_live(&rid_no, "declined");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Decline"),
                                ),
                        );
                    }
                    body = body.child(row);
                }
            }
        }
        RoamStagePanel::Invites => {
            if !kiosk {
                body = body.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(render_roam_text_field(
                            view,
                            "roam-stage-principal-input",
                            InputTarget::RoamPrincipalDraft,
                            &view.roam.principal_draft,
                            "Principal ID...",
                            chip_r,
                            cx,
                        ))
                        .child(
                            div()
                                .id("roam-stage-set-editor")
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.roam_set_editor_role_live();
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Set Editor"),
                        )
                        .child(
                            div()
                                .id("roam-stage-invite-create")
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8_to_gpui(chrome.bg_elevated))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.roam_create_invite_live().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("+ Participant Invite"),
                        ),
                );
            }
            let now_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0);
            body = body.child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                    .child(format!("INVITES ({})", view.roam.workspace.invites.len())),
            );
            if view.roam.workspace.invites.is_empty() {
                body = body.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("No invite links created yet."),
                );
            } else {
                let invites = view.roam.workspace.invites.clone();
                for inv in invites.iter().take(32) {
                    let badge = crate::gpui::plugins::roam_invite_status_badge(inv, now_ns)
                        .unwrap_or("[active]");
                    let redeemable = crate::gpui::plugins::roam_invite_redeemable(inv, now_ns);
                    let slug = inv.slug.clone();
                    let inv_id = inv.invite_id.clone();
                    let mut row = div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .p_2()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(chrome.bg_recessed))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .child(format!(
                                    "/r/{} ({}/{}) {badge} · {:?} on {}",
                                    clean_text(&inv.slug),
                                    inv.used_count,
                                    inv.max_uses,
                                    inv.role,
                                    clean_text(&inv.scope_place_id)
                                )),
                        );
                    if !kiosk {
                        let mut acts = div().flex().flex_row().gap_1();
                        if redeemable {
                            acts = acts.child(
                                div()
                                    .id(SharedString::from(format!(
                                        "roam-inv-redeem-{}",
                                        inv.invite_id
                                    )))
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.roam_redeem_invite_live(&slug);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Redeem"),
                            );
                        }
                        if inv.revoked_ns.is_none() {
                            acts = acts.child(
                                div()
                                    .id(SharedString::from(format!(
                                        "roam-inv-revoke-{}",
                                        inv.invite_id
                                    )))
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8_to_gpui(chrome.bg_elevated))
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.roam_revoke_invite_live(&inv_id);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Revoke"),
                            );
                        }
                        row = row.child(acts);
                    }
                    body = body.child(row);
                }
            }
        }
        RoamStagePanel::StepsInfo => {
            let mut info_tabs = div().flex().flex_row().flex_wrap().gap_1();
            for tab in RoamSessionInfoTab::ALL {
                let is_sel = view.roam.info_tab == tab;
                info_tabs = info_tabs.child(
                    div()
                        .id(SharedString::from(format!("roam-info-tab-{:?}", tab)))
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(if is_sel {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .text_xs()
                        .text_color(rgba8_to_gpui(if is_sel {
                            chrome.accent_primary
                        } else {
                            chrome.fg_secondary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.roam.info_tab = tab;
                            cx.notify();
                        }))
                        .child(tab.label()),
                );
            }
            body = body.child(info_tabs);
            if let Some(ref info) = view.roam.steps_info {
                let active_body = match view.roam.info_tab {
                    RoamSessionInfoTab::Overview => &info.overview,
                    RoamSessionInfoTab::Trace => &info.trace_summary,
                    RoamSessionInfoTab::Prompt => &info.prompt_summary,
                    RoamSessionInfoTab::Context => &info.context_summary,
                    RoamSessionInfoTab::Data => &info.data_summary,
                    RoamSessionInfoTab::Tasks => &info.tasks_summary,
                };
                body = body.child(
                    div()
                        .p_2()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_primary))
                        .child(format!(
                            "{}: {}",
                            view.roam.info_tab.label(),
                            clean_text(active_body)
                        )),
                );
                body = body.child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child(format!(
                            "STEPS ({} · session={})",
                            info.steps.len(),
                            clean_text(&info.session_id)
                        )),
                );
                for s in info.steps.iter().take(48) {
                    body = body.child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8_to_gpui(chrome.bg_recessed))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(format!(
                                "#{} [{}] {} ({}ms)",
                                s.step_index,
                                clean_text(&s.status),
                                clean_text(&s.label),
                                s.duration_ms
                            )),
                    );
                }
            } else {
                body = body.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("No session steps loaded yet. Click Sync to refresh from srxd."),
                );
            }
        }
        RoamStagePanel::Plugins => {
            let active_n = view
                .roam
                .plugins
                .iter()
                .filter(|p| p.verdict == RoamPluginVerdict::Active)
                .count();
            let off_n = view
                .roam
                .plugins
                .iter()
                .filter(|p| p.verdict == RoamPluginVerdict::Off)
                .count();
            let refused_n = view
                .roam
                .plugins
                .iter()
                .filter(|p| p.verdict == RoamPluginVerdict::Refused)
                .count();
            let mut hdr = div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child(format!(
                            "PLUGINS (active={active_n} off={off_n} refused={refused_n})"
                        )),
                );
            if !kiosk {
                hdr = hdr.child(
                    div()
                        .id("roam-plugins-apply")
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.roam_apply_plugins_live().map(|_| ());
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child("Apply Plugins"),
                );
            }
            body = body.child(hdr);

            let plugins = view.roam.plugins.clone();
            for p in plugins.iter().take(64) {
                let pname_doc = p.name.clone();
                let pname_tog = p.name.clone();
                let next_enabled = !p.enabled;
                let row = div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .p_2()
                    .rounded(px(chip_r))
                    .bg(rgba8_to_gpui(chrome.bg_recessed))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8_to_gpui(chrome.fg_primary))
                                    .child(format!(
                                        "{} [{:?} · {:?}]",
                                        clean_text(&p.name),
                                        p.source,
                                        p.verdict
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8_to_gpui(chrome.fg_muted))
                                    .child(clean_text(&p.description)),
                            ),
                    );
                let mut actions = div().flex().flex_row().gap_1().child(
                    div()
                        .id(SharedString::from(format!("roam-plugin-doc-{}", p.name)))
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.roam_load_doc_live(Some(pname_doc.clone()), false);
                            this.roam.stage_panel = RoamStagePanel::Docs;
                            cx.notify();
                        }))
                        .child("Docs"),
                );
                if !kiosk && !p.required {
                    actions = actions.child(
                        div()
                            .id(SharedString::from(format!("roam-plugin-tog-{}", p.name)))
                            .px_2()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .bg(rgba8_to_gpui(chrome.bg_elevated))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.roam_toggle_plugin_live(&pname_tog, next_enabled);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(if p.enabled { "Disable" } else { "Enable" }),
                    );
                }
                body = body.child(row.child(actions));
            }
        }
        RoamStagePanel::Docs => {
            let mut nav = div().flex().flex_row().flex_wrap().gap_1();
            for (doc_opt, label) in [
                (None, "All Docs"),
                (Some("roam.plugins"), "Plugins Guide"),
                (Some("roam.apps"), "Apps Guide"),
                (Some("roam.places"), "Places Guide"),
            ] {
                let is_sel = view.roam.active_doc_id.as_deref() == doc_opt;
                nav = nav.child(
                    div()
                        .id(SharedString::from(format!("roam-doc-quick-{label}")))
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(if is_sel {
                            chrome.bg_selection
                        } else {
                            chrome.bg_elevated
                        }))
                        .text_xs()
                        .text_color(rgba8_to_gpui(if is_sel {
                            chrome.accent_primary
                        } else {
                            chrome.fg_secondary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.roam_load_doc_live(doc_opt.map(str::to_owned), false);
                            cx.notify();
                        }))
                        .child(label),
                );
            }
            if let Some(ref selected_id) = view.roam.active_doc_id {
                let id_clone = selected_id.clone();
                let next_outline = !view.roam.active_doc_outline;
                nav = nav.child(
                    div()
                        .id("roam-doc-outline-toggle")
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8_to_gpui(chrome.bg_elevated))
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.roam_load_doc_live(Some(id_clone.clone()), next_outline);
                            cx.notify();
                        }))
                        .child(if next_outline { "Outline" } else { "Full Doc" }),
                );
            }
            body = body.child(nav);

            if let Some(ref resp) = view.roam.active_doc_resp {
                if !resp.body.is_empty() {
                    body = body.child(
                        div()
                            .p_2()
                            .rounded(px(chip_r))
                            .bg(rgba8_to_gpui(chrome.bg_recessed))
                            .text_xs()
                            .text_color(rgba8_to_gpui(chrome.fg_primary))
                            .child(clean_text(&resp.body)),
                    );
                } else if view.roam.active_doc_outline && !resp.headings.is_empty() {
                    for h in resp.headings.iter().take(48) {
                        body = body.child(
                            div()
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .child(clean_text(h)),
                        );
                    }
                } else {
                    let docs = resp.docs.clone();
                    for d in docs.iter().take(64) {
                        let doc_id = d.id.clone();
                        body = body.child(
                            div()
                                .id(SharedString::from(format!("roam-doc-row-{}", d.id)))
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8_to_gpui(chrome.bg_recessed))
                                .text_xs()
                                .text_color(rgba8_to_gpui(chrome.fg_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.roam_load_doc_live(Some(doc_id.clone()), false);
                                    cx.notify();
                                }))
                                .child(format!(
                                    "{} — {} ({})",
                                    clean_text(&d.id),
                                    clean_text(&d.title),
                                    clean_text(&d.state)
                                )),
                        );
                    }
                }
            } else {
                body = body.child(
                    div()
                        .text_xs()
                        .text_color(rgba8_to_gpui(chrome.fg_muted))
                        .child("Click Sync or select a guide above to load Roam docs."),
                );
            }
        }
    }

    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .child(appbar)
        .child(body)
        .into_any_element()
}
