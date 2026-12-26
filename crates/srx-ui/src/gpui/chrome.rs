//! Unified macOS titlebar and calm 24 px status bar (`design/workbench.md`).

use crate::gpui::assets::{icon, icon_id_styled, resolve_icon_id};
use crate::gpui::tokens::{
    MACOS_TRAFFIC_LIGHT_INSET, STATUSBAR_H, TITLEBAR_H, cedar_capsule_palette, chrome_border_ref,
    morph_chip_radius_px, morph_chrome_bg_palette, morph_control_radius_px, rgba8,
    tv_capsule_palette, zone1_accent_border_ref,
};
use crate::gpui_app::{InspectorTab, SettingsSection, SharbhDesktopView, native_backend_label};
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, WindowControlArea, div, prelude::FluentBuilder, px,
};
use srx_editor::ModalEngine;
use srx_icons::IconStyle;
use srx_kit::WorkspaceMode;
use std::path::Path;

/// Renders the minimal 40 px unified titlebar with progressive disclosure.
pub fn render_titlebar(
    view: &SharbhDesktopView,
    is_fullscreen: bool,
    viewport_w: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let compact_bar = viewport_w < 1040.0;
    let narrow_bar = viewport_w < 768.0;
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = chrome_border_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let chip_r = morph_chip_radius_px(intent);
    let pill_r = morph_control_radius_px(intent);
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
    let dm = view.effective_density_metrics();
    let (diff_add, diff_del) = view.diff_line_counts();
    let term_count = live.sessions.len();
    let pending = live
        .pending_approval_count
        .saturating_add(live.open_gate_count);
    let conn_col = if live.connected {
        chrome.status_pass
    } else {
        chrome.status_warn
    };
    let ws_name = view
        .workspace
        .root
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("sharbh");
    let ws_label = truncate_titlebar_label(ws_name, 14);
    let branch = view
        .selected_worktree
        .as_deref()
        .and_then(|id| live.worktrees.iter().find(|w| w.id == id))
        .map(|w| w.branch.as_str())
        .unwrap_or("main");
    let branch_label = truncate_titlebar_label(branch, 14);
    let left_pad = if cfg!(target_os = "macos") && !is_fullscreen {
        MACOS_TRAFFIC_LIGHT_INSET
    } else {
        12.0
    };
    let split_icon = if view.terminal_drawer_open
        && !view.terminal_maximized
        && view.terminal_split_axis == srx_kit::PaneSplitAxis::Vertical
    {
        "split-v"
    } else {
        "split-h"
    };

    div()
        .id("titlebar")
        .debug_selector(|| "titlebar".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .h(px(TITLEBAR_H))
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .pl(px(left_pad))
        .pr_3()
        .bg(morph_chrome_bg_palette(spec, intent))
        .border_b_1()
        .border_color(rgba8(zone1_accent_border_ref(theme_id, chrome, intent)))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .flex_shrink_0()
                .gap_2()
                .child(icon("sharbh-mono", 16.0, chrome.accent_primary))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(ws_label),
                )
                .when(!compact_bar, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .py_1()
                            .rounded(px(pill_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(icon("git-branch", 12.0, chrome.fg_muted))
                            .child(branch_label),
                    )
                })
                .child(
                    div()
                        .w(px(8.0))
                        .h(px(8.0))
                        .rounded_full()
                        .bg(rgba8(conn_col)),
                )
                .when(kiosk, |el| {
                    let cap = tv_capsule_palette(spec);
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .py_1()
                            .rounded_md()
                            .bg(rgba8(cap.bg()))
                            .border_1()
                            .border_color(rgba8(cap.border()))
                            .text_xs()
                            .text_color(rgba8(cap.fg()))
                            .child(icon("shield", 12.0, cap.fg()))
                            .child("[TV READ-ONLY]"),
                    )
                }),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(8.0))
                .h_full()
                .window_control_area(WindowControlArea::Drag),
        )
        .child(
            div()
                .id("btn-titlebar-palette")
                .debug_selector(|| "btn-titlebar-palette".to_owned())
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_shrink_0()
                .min_w(px(110.0))
                .max_w(px(320.0))
                .w(px(if compact_bar { 132.0 } else { 180.0 }))
                .h(px(28.0))
                .px_3()
                .rounded(px(pill_r))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border))
                .hover(|s| {
                    s.bg(rgba8(chrome.bg_hover))
                        .border_color(rgba8(chrome.border_default))
                })
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_palette();
                    cx.notify();
                }))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon("search", 12.0, chrome.fg_muted))
                        .child("Search..."),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(icon("command", 11.0, chrome.fg_muted))
                        .child("K"),
                ),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(8.0))
                .h_full()
                .window_control_area(WindowControlArea::Drag),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .flex_shrink_0()
                .min_w_0()
                .overflow_hidden()
                .gap(px(dm.item_gap_px as f32))
                .when(!kiosk && !compact_bar, |el| {
                    let thread_active = view.shell.layout.mode == WorkspaceMode::ThreadFirst;
                    let ide_active = !thread_active;
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .p(px(2.0))
                            .rounded(px(pill_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .child(
                                div()
                                    .id("btn-mode-thread")
                                    .debug_selector(|| "btn-mode-thread".to_owned())
                                    .px_2()
                                    .py(px(2.0))
                                    .rounded(px(chip_r))
                                    .bg(rgba8(if thread_active {
                                        chrome.bg_selection
                                    } else {
                                        chrome.bg_elevated
                                    }))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .when(thread_active, |b| b.font_weight(FontWeight::SEMIBOLD))
                                    .text_color(rgba8(if thread_active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.set_workspace_mode(WorkspaceMode::ThreadFirst);
                                        cx.notify();
                                    }))
                                    .child("Thread"),
                            )
                            .child(
                                div()
                                    .id("btn-mode-ide")
                                    .debug_selector(|| "btn-mode-ide".to_owned())
                                    .px_2()
                                    .py(px(2.0))
                                    .rounded(px(chip_r))
                                    .bg(rgba8(if ide_active {
                                        chrome.bg_selection
                                    } else {
                                        chrome.bg_elevated
                                    }))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .when(ide_active, |b| b.font_weight(FontWeight::SEMIBOLD))
                                    .text_color(rgba8(if ide_active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.set_workspace_mode(WorkspaceMode::IdeFull);
                                        cx.notify();
                                    }))
                                    .child("IDE"),
                            ),
                    )
                    .when(ide_active, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .p(px(2.0))
                                .rounded(px(pill_r))
                                .bg(rgba8(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8(border))
                                .child(canvas_tool_btn(
                                    "btn-tool-terminal",
                                    "Terminal",
                                    view.terminal_drawer_open
                                        && view.active_stage_overlay.is_none(),
                                    chip_r,
                                    chrome,
                                    cx.listener(|this, _, _, cx| {
                                        this.toggle_terminal_drawer_pill();
                                        cx.notify();
                                    }),
                                ))
                                .child(canvas_tool_btn(
                                    "btn-tool-review",
                                    "Review",
                                    view.inspector_open && view.inspector_tab == InspectorTab::Diff,
                                    chip_r,
                                    chrome,
                                    cx.listener(|this, _, _, cx| {
                                        let _ = this.open_tool(srx_kit::ToolId::Review);
                                        cx.notify();
                                    }),
                                ))
                                .child(canvas_tool_btn(
                                    "btn-tool-files",
                                    "Files",
                                    view.active_stage_overlay.is_none()
                                        && view.shell.layout.mode == WorkspaceMode::IdeFull,
                                    chip_r,
                                    chrome,
                                    cx.listener(|this, _, _, cx| {
                                        this.set_workspace_mode(WorkspaceMode::IdeFull);
                                        this.close_stage_overlay();
                                        cx.notify();
                                    }),
                                )),
                        )
                    })
                })
                .child({
                    let active_pending = pending > 0;
                    let cap = cedar_capsule_palette(spec);
                    let (bg, border_col, fg, label) = if active_pending {
                        (
                            cap.bg(),
                            cap.border(),
                            cap.fg(),
                            format!("{pending} pending · Alt+A"),
                        )
                    } else {
                        (
                            chrome.bg_elevated,
                            border,
                            chrome.fg_muted,
                            "0 pending".to_owned(),
                        )
                    };
                    div()
                        .id("btn-titlebar-approval-beacon")
                        .debug_selector(|| "btn-titlebar-approval-beacon".to_owned())
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(dm.capsule_gap_px as f32))
                        .h(px(28.0))
                        .px(px(dm.capsule_pad_px as f32))
                        .rounded(px(pill_r))
                        .bg(rgba8(bg))
                        .border_1()
                        .border_color(rgba8(border_col))
                        .text_xs()
                        .when(active_pending, |b| b.font_weight(FontWeight::SEMIBOLD))
                        .text_color(rgba8(fg))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_approval_capsule();
                            cx.notify();
                        }))
                        .child(icon("shield", 12.0, fg))
                        .child(label)
                })
                .when_some(
                    multiplayer_pill_label(
                        view.zed_collab.peers().len(),
                        view.zed_collab.in_call,
                        view.zed_collab.following_peer.as_deref(),
                    ),
                    |el, label| {
                        let accent =
                            crate::gpui::code::parse_hex_rgba8(view.zed_delta.player_color_hex(0))
                                .map(|[r, g, b, a]| srx_icons::theme::Rgba8 { r, g, b, a })
                                .unwrap_or(chrome.accent_primary);
                        let muted = view.zed_collab.local_muted;
                        let deafened = view.zed_collab.local_deafened;
                        let following = view.zed_collab.following_peer.is_some();
                        el.child(
                            div()
                                .id("btn-titlebar-multiplayer-pill")
                                .debug_selector(|| "btn-titlebar-multiplayer-pill".to_owned())
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(dm.capsule_gap_px as f32))
                                .h(px(28.0))
                                .px(px(dm.capsule_pad_px as f32))
                                .rounded(px(pill_r))
                                .bg(rgba8(chrome.bg_elevated))
                                .border_1()
                                .border_color(rgba8(accent))
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(accent))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_inspector(Some(InspectorTab::Agents));
                                    cx.notify();
                                }))
                                .child(label)
                                .when(!kiosk, |pill| {
                                    pill.child(
                                        div()
                                            .id("mp-pill-follow")
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(if following {
                                                chrome.accent_primary
                                            } else {
                                                chrome.fg_secondary
                                            }))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                cx.stop_propagation();
                                                let res = this.execute_palette_action(
                                                    "collab: toggle follow",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(if following { "Unfollow" } else { "Follow" }),
                                    )
                                    .child(
                                        div()
                                            .id("mp-pill-mute")
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(if muted {
                                                chrome.status_warn
                                            } else {
                                                chrome.fg_secondary
                                            }))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                cx.stop_propagation();
                                                let res = this
                                                    .execute_palette_action("collab: toggle mute");
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(if muted { "Unmute" } else { "Mute" }),
                                    )
                                    .child(
                                        div()
                                            .id("mp-pill-deafen")
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(if deafened {
                                                chrome.status_warn
                                            } else {
                                                chrome.fg_secondary
                                            }))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                cx.stop_propagation();
                                                let res = this.execute_palette_action(
                                                    "collab: toggle deafen",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Deafen"),
                                    )
                                    .child(
                                        div()
                                            .id("mp-pill-leave")
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_color(rgba8(chrome.status_fail))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                cx.stop_propagation();
                                                let res = this
                                                    .execute_palette_action("collab: leave room");
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Leave"),
                                    )
                                }),
                        )
                    },
                )
                .child(drawer_pill(
                    "btn-rail-toggle",
                    "panel-left",
                    "Sidebar",
                    !view.sidebar_collapsed,
                    pill_r,
                    dm.row_px as f32,
                    dm.row_py as f32,
                    chrome,
                    border,
                    cx.listener(|this, _, _, cx| {
                        this.sidebar_collapsed = !this.sidebar_collapsed;
                        this.persist_workbench_layout();
                        cx.notify();
                    }),
                ))
                .when(!narrow_bar, |el| {
                    el.child(drawer_pill(
                        "btn-inspector-toggle",
                        "diff",
                        &format!("Diff +{diff_add}/-{diff_del}"),
                        view.inspector_open && view.inspector_tab == InspectorTab::Diff,
                        pill_r,
                        dm.row_px as f32,
                        dm.row_py as f32,
                        chrome,
                        border,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_inspector(Some(InspectorTab::Diff));
                            cx.notify();
                        }),
                    ))
                })
                .when(!kiosk && !compact_bar, |el| {
                    let badges = view.tool_badge_counts();
                    let tools_label = if badges.failed_tasks > 0 {
                        format!("Tools · !{}", badges.failed_tasks)
                    } else if badges.active_tasks > 0 {
                        format!("Tools · {}", badges.active_tasks)
                    } else {
                        "Tools".to_owned()
                    };
                    el.child(
                        div()
                            .id("btn-titlebar-tools")
                            .debug_selector(|| "btn-titlebar-tools".to_owned())
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(dm.capsule_gap_px as f32))
                            .h(px(28.0))
                            .px(px(dm.row_px as f32))
                            .rounded(px(pill_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(if badges.failed_tasks > 0 {
                                chrome.status_fail
                            } else {
                                border
                            }))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(if badges.failed_tasks > 0 {
                                chrome.status_fail
                            } else {
                                chrome.fg_secondary
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_palette();
                                cx.notify();
                            }))
                            .child(icon(
                                "layers",
                                12.0,
                                if badges.failed_tasks > 0 {
                                    chrome.status_fail
                                } else {
                                    chrome.fg_muted
                                },
                            ))
                            .child(tools_label),
                    )
                })
                .when(!kiosk && !narrow_bar, |el| {
                    el.child(drawer_pill(
                        "btn-new-pty",
                        "terminal",
                        &format!("Term ({term_count})"),
                        view.terminal_drawer_open,
                        pill_r,
                        dm.row_px as f32,
                        dm.row_py as f32,
                        chrome,
                        border,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_terminal_drawer_pill();
                            cx.notify();
                        }),
                    ))
                })
                .when(!compact_bar, |el| {
                    el.child(icon_btn(
                        "btn-split-cycle",
                        split_icon,
                        view.terminal_drawer_open,
                        pill_r,
                        chrome,
                        cx.listener(|this, _, _, cx| {
                            this.cycle_center_split();
                            cx.notify();
                        }),
                    ))
                })
                .child(icon_btn(
                    "btn-settings-toggle",
                    "settings",
                    view.settings_open,
                    pill_r,
                    chrome,
                    cx.listener(|this, _, _, cx| {
                        this.open_settings();
                        cx.notify();
                    }),
                )),
        )
}

fn truncate_titlebar_label(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = raw.chars().take(keep).collect();
    out.push('…');
    out
}

#[allow(clippy::too_many_arguments)]
fn drawer_pill(
    id: &'static str,
    glyph: &'static str,
    label: &str,
    active: bool,
    radius_px: f32,
    pad_x: f32,
    pad_y: f32,
    chrome: &srx_icons::theme::ChromeTokens,
    border: srx_icons::theme::Rgba8,
    handler: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let fg = if active {
        chrome.accent_primary
    } else {
        chrome.fg_secondary
    };
    div()
        .id(id)
        .debug_selector(move || id.to_owned())
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .h(px(28.0))
        .px(px(pad_x))
        .py(px(pad_y.min(4.0)))
        .rounded(px(radius_px))
        .bg(if active {
            rgba8(chrome.bg_selection)
        } else {
            rgba8(chrome.bg_elevated)
        })
        .border_1()
        .border_color(rgba8(border))
        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
        .text_xs()
        .when(active, |el| el.font_weight(FontWeight::SEMIBOLD))
        .text_color(rgba8(fg))
        .cursor_pointer()
        .on_click(handler)
        .child(icon_id_styled(
            resolve_icon_id(glyph),
            13.0,
            if active {
                IconStyle::Filled
            } else {
                IconStyle::Outline
            },
            fg,
        ))
        .child(label.to_owned())
}

fn icon_btn(
    id: &'static str,
    glyph: &'static str,
    active: bool,
    radius_px: f32,
    chrome: &srx_icons::theme::ChromeTokens,
    handler: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let fg = if active {
        chrome.accent_primary
    } else {
        chrome.fg_secondary
    };
    div()
        .id(id)
        .debug_selector(move || id.to_owned())
        .flex()
        .items_center()
        .justify_center()
        .w(px(28.0))
        .h(px(28.0))
        .rounded(px(radius_px))
        .bg(if active {
            rgba8(chrome.bg_selection)
        } else {
            rgba8(chrome.bg_recessed)
        })
        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
        .cursor_pointer()
        .on_click(handler)
        .child(icon_id_styled(
            resolve_icon_id(glyph),
            15.0,
            if active {
                IconStyle::Filled
            } else {
                IconStyle::Outline
            },
            fg,
        ))
}

/// Renders the calm 24 px bottom status bar with sealed pending-approval signal.
pub fn render_status_bar(
    view: &SharbhDesktopView,
    narrow_desktop: bool,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = chrome_border_ref(theme_id, chrome);
    let status_intent = view.shell.active_effect_intent();
    let status_chip_r = morph_chip_radius_px(status_intent);
    let live = view.shell.live_state();
    let dm = view.effective_density_metrics();
    let mesh_badge = view.shell.mesh_banner.badge_label();
    let mesh_alert = view.shell.mesh_banner.is_alert();
    let id_badge = view.shell.identity_view.badge_label();
    let id_airgap = view.shell.identity_view.is_airgap_paused();
    let blob_badge = view.shell.blob_view.badge_label();
    let blob_truncated = view.shell.blob_view.truncated;
    let valid_slot_count = crate::gpui::plugins::validated_plugin_slots(&live.plugin_slots).len();
    let trust_trusted = view.shell.subsystems().workspace_trust.trusted;
    let active_profile = view
        .shell
        .subsystems()
        .workspace_trust
        .active_profile
        .clone();
    let diag_err_count = view
        .shell
        .ide()
        .lsp_overlay
        .diagnostics
        .iter()
        .filter(|d| d.severity <= 1)
        .count();
    let diag_warn_count = view
        .shell
        .ide()
        .lsp_overlay
        .diagnostics
        .iter()
        .filter(|d| d.severity == 2)
        .count();
    let cursor_meta = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| format!("Ln {}, Col 1", d.cursor_line + 1))
        .unwrap_or_else(|| "Ln 1, Col 1".to_owned());
    let locale_tag = view.shell.ide().i18n.active_locale().as_str().to_owned();
    let zen_active = view.shell.ide().zen_mode.active;
    let usage_chip = view.tasks_tool.usage.as_ref().map(|u| {
        srx_kit::format_ambient_usage_badge(
            u.prompt_tokens,
            u.completion_tokens,
            u.total_usd_micros,
            u.task_usd_cap_micros,
            &u.circuit_breaker_state,
        )
    });
    let quota_chip = live
        .quota_summary
        .as_ref()
        .map(crate::shell::DesktopShell::format_quota_pill_label);
    let alert_slot_label: Option<String> = if let Some(ref q) = live.quota_summary
        && q.quarantined_accounts > 0
    {
        Some(format!("{} acct quarantined", q.quarantined_accounts))
    } else if live.egress_tier == Some(srx_proto::EgressTier::AirgapLocal) {
        Some("AirgapLocal".to_owned())
    } else {
        None
    };
    let shell_meta = view
        .selected_session
        .as_deref()
        .and_then(|id| live.sessions.iter().find(|s| s.session_id == id))
        .map(|s| {
            let short = Path::new(&s.program)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("sh");
            let dims = view
                .terminal_emulators
                .get(&s.session_id)
                .map(|t| format!("{}x{}", t.cols(), t.rows()))
                .unwrap_or_else(|| "120x28".to_owned());
            format!("{short} · {dims}")
        })
        .unwrap_or_else(|| "no shell".to_owned());

    div()
        .id("status-bar")
        .debug_selector(|| "status-bar".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .h(px(STATUSBAR_H))
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .px_3()
        .bg(rgba8(chrome.bg_recessed))
        .border_t_1()
        .border_color(rgba8(border))
        .text_xs()
        .text_color(rgba8(chrome.fg_muted))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .flex_shrink_0()
                .gap_3()
                .child(native_backend_label())
                .child(shell_meta)
                .child(
                    div()
                        .id("status-trust-badge")
                        .debug_selector(|| "status-trust-badge".to_owned())
                        .px_1()
                        .rounded(px(status_chip_r))
                        .text_color(rgba8(if trust_trusted {
                            chrome.status_pass
                        } else {
                            chrome.status_warn
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("workspace: toggle trust");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(if trust_trusted {
                            "Trusted"
                        } else {
                            "Restricted"
                        }),
                )
                .child(
                    div()
                        .id("status-problems-count")
                        .debug_selector(|| "status-problems-count".to_owned())
                        .px_1()
                        .rounded(px(status_chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_color(rgba8(if diag_err_count > 0 {
                            chrome.status_fail
                        } else if diag_warn_count > 0 {
                            chrome.status_warn
                        } else {
                            chrome.fg_muted
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("panel: problems");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(format!("{diag_err_count}E {diag_warn_count}W")),
                )
                .when(zen_active, |el| {
                    el.child(div().text_color(rgba8(chrome.accent_primary)).child("ZEN"))
                }),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .text_ellipsis()
                .whitespace_nowrap()
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgba8(chrome.fg_secondary))
                .child(view.status_message.clone()),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .flex_shrink_0()
                .min_w_0()
                .overflow_hidden()
                .gap(px(dm.item_gap_px as f32))
                .when(live.plugins_safe_mode, |el| {
                    el.child(
                        div()
                            .id("status-plugins-safe-mode")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded(px(status_chip_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(chrome.status_warn))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.status_warn))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_inspector(Some(InspectorTab::Plugins));
                                cx.notify();
                            }))
                            .child(icon("package", 11.0, chrome.status_warn))
                            .child("Plugins: SAFE"),
                    )
                })
                .when(valid_slot_count > 0, |el| {
                    el.child(
                        div()
                            .id("status-plugin-slots")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded(px(status_chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(chrome.fg_secondary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_inspector(Some(InspectorTab::Plugins));
                                cx.notify();
                            }))
                            .child(icon("package", 11.0, chrome.accent_primary))
                            .child(format!("{valid_slot_count} slots")),
                    )
                })
                .when_some(mesh_badge, |el, label| {
                    el.child(
                        div()
                            .id("status-mesh-badge")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded(px(status_chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(if mesh_alert {
                                chrome.status_warn
                            } else {
                                chrome.accent_primary
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_settings_section(SettingsSection::Diagnostics);
                                cx.notify();
                            }))
                            .child(icon(
                                "layers",
                                11.0,
                                if mesh_alert {
                                    chrome.status_warn
                                } else {
                                    chrome.accent_primary
                                },
                            ))
                            .child(label),
                    )
                })
                .when_some(id_badge, |el, label| {
                    el.child(
                        div()
                            .id("status-identity-badge")
                            .debug_selector(|| "status-identity-badge".to_owned())
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded(px(status_chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(if id_airgap {
                                chrome.status_warn
                            } else {
                                chrome.accent_primary
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_identity_popover();
                                cx.notify();
                            }))
                            .child(icon(
                                "shield",
                                11.0,
                                if id_airgap {
                                    chrome.status_warn
                                } else {
                                    chrome.accent_primary
                                },
                            ))
                            .child(label),
                    )
                })
                .when_some(blob_badge, |el, label| {
                    el.child(
                        div()
                            .id("status-blob-badge")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded(px(status_chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(if blob_truncated {
                                chrome.status_warn
                            } else {
                                chrome.accent_primary
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_settings_section(SettingsSection::Diagnostics);
                                cx.notify();
                            }))
                            .child(icon(
                                "package",
                                11.0,
                                if blob_truncated {
                                    chrome.status_warn
                                } else {
                                    chrome.accent_primary
                                },
                            ))
                            .child(label),
                    )
                })
                .when_some(alert_slot_label, |el, label| {
                    el.child(
                        div()
                            .id("status-alert-slot")
                            .debug_selector(|| "status-alert-slot".to_owned())
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded(px(status_chip_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(chrome.status_warn))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.status_warn))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_settings_section(SettingsSection::Diagnostics);
                                cx.notify();
                            }))
                            .child(icon("shield", 11.0, chrome.status_warn))
                            .child(label),
                    )
                })
                .when_some(quota_chip.or(usage_chip), |el, (label, alert)| {
                    el.child(
                        div()
                            .id("status-quota-pill")
                            .debug_selector(|| "status-quota-pill".to_owned())
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded(px(status_chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(if alert {
                                chrome.status_warn
                            } else {
                                chrome.fg_muted
                            }))
                            .when(alert, |b| b.font_weight(FontWeight::SEMIBOLD))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_quota_popover();
                                cx.notify();
                            }))
                            .child(label),
                    )
                })
                .child(
                    div()
                        .id("status-profile-badge")
                        .px_1()
                        .rounded(px(status_chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("profile: cycle");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(active_profile),
                )
                .when(!narrow_desktop && view.workspace.active_doc.is_none(), |el| {
                    el.child(cursor_meta)
                })
                .when(!narrow_desktop, |el| {
                    el.child("UTF-8 · LF · 4").child(locale_tag)
                })
                .child(
                    div()
                        .id("status-morph-chip")
                        .debug_selector(|| "status-morph-chip".to_owned())
                        .flex()
                        .flex_row()
                        .items_center()
                        .px_2()
                        .rounded(px(status_chip_r))
                        .when(
                            srx_kit::tier_capabilities(status_intent.profile).has_p3_material,
                            |el| {
                                el.bg(rgba8(chrome.accent_primary))
                                    .text_color(rgba8(chrome.accent_on_primary))
                                    .font_weight(FontWeight::SEMIBOLD)
                            },
                        )
                        .when(
                            matches!(status_intent.profile, srx_proto::FidelityProfile::Balanced),
                            |el| {
                                el.bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                            },
                        )
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_morph_popover();
                            cx.notify();
                        }))
                        .child(view.shell.morph_status_chip(narrow_desktop)),
                )
                .when_some(view.workspace.active_doc.as_ref(), |el, doc| {
                    let km = match doc.modal.mode() {
                        srx_editor::KeymapMode::Cua
                            if view.keymap_preset == srx_kit::KeymapPreset::Sublime =>
                        {
                            "Sublime"
                        }
                        srx_editor::KeymapMode::Cua => "Std",
                        srx_editor::KeymapMode::Vim => "Vim",
                        srx_editor::KeymapMode::Helix => "Helix",
                    };
                    let rec = if doc.is_macro_recording() {
                        " · [REC]"
                    } else {
                        ""
                    };
                    el.child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                        "Ln {}, Col {} · {km}{rec}",
                        doc.cursor_line + 1,
                        doc.cursor_col + 1
                    )))
                })
                .when(!narrow_desktop, |el| {
                    el.child(
                        div()
                            .id("status-zed-agent")
                            .px_1()
                            .rounded(px(status_chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(chrome.fg_secondary))
                            .when(!view.shell.is_kiosk_tv(), |el| {
                                el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("agent: cycle profile");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                            })
                            .child(format!("Agent: {}", view.oc.agent_profile.label())),
                    )
                    .child(
                        div()
                            .id("status-zed-delta")
                            .px_1()
                            .rounded(px(status_chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res =
                                    this.execute_palette_action("zed: toggle layout style");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(format!(
                                "Worktree: {} ({} ops)",
                                view.zed_delta.active_worktree_id,
                                view.zed_delta.ops().len()
                            )),
                    )
                    .child(view.shell.theme_ref().slug())
                    .child(if cfg!(target_os = "macos") {
                        "Cmd+K  Cmd+\\"
                    } else {
                        "Ctrl+K  Ctrl+\\"
                    })
                }),
        )
}

fn canvas_tool_btn(
    id: &'static str,
    label: &'static str,
    active: bool,
    chip_r: f32,
    chrome: &srx_icons::theme::ChromeTokens,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .debug_selector(move || id.to_owned())
        .px_2()
        .py(px(2.0))
        .rounded(px(chip_r))
        .bg(rgba8(if active {
            chrome.bg_selection
        } else {
            chrome.bg_elevated
        }))
        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
        .text_xs()
        .when(active, |b| b.font_weight(FontWeight::SEMIBOLD))
        .text_color(rgba8(if active {
            chrome.accent_primary
        } else {
            chrome.fg_muted
        }))
        .cursor_pointer()
        .on_click(on_click)
        .child(label)
}

/// Formats the compact titlebar Multiplayer Thread pill label, or `None` when idle.
pub(crate) fn multiplayer_pill_label(
    peer_count: usize,
    in_call: bool,
    following_peer: Option<&str>,
) -> Option<String> {
    if peer_count == 0 && !in_call {
        return None;
    }
    if let Some(target) = following_peer {
        return Some(format!(
            "Multiplayer · {peer_count} peers · following {target}"
        ));
    }
    if peer_count == 1 {
        Some("Multiplayer · 1 peer".to_owned())
    } else if peer_count == 0 {
        Some("Multiplayer · call active".to_owned())
    } else {
        Some(format!("Multiplayer · {peer_count} peers"))
    }
}

#[cfg(test)]
mod multiplayer_pill_tests {
    use super::multiplayer_pill_label;

    #[test]
    fn hidden_until_peer_joins_or_call_active() {
        assert_eq!(multiplayer_pill_label(0, false, None), None);
        assert_eq!(
            multiplayer_pill_label(0, true, None),
            Some("Multiplayer · call active".to_owned())
        );
        assert_eq!(
            multiplayer_pill_label(1, false, None),
            Some("Multiplayer · 1 peer".to_owned())
        );
        assert_eq!(
            multiplayer_pill_label(3, true, Some("alice")),
            Some("Multiplayer · 3 peers · following alice".to_owned())
        );
    }
}
