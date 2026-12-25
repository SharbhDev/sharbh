//! Unified macOS titlebar and calm 24 px status bar (`design/workbench.md`).

use crate::gpui::assets::{icon, icon_id_styled, resolve_icon_id};
use crate::gpui::tokens::{
    MACOS_TRAFFIC_LIGHT_INSET, STATUSBAR_H, TITLEBAR_H, cedar_capsule, chrome_border, rgba8,
    tv_capsule,
};
use crate::gpui_app::{
    CenterSplitMode, InspectorTab, SettingsSection, SharbhDesktopView, native_backend_label,
};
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
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_id();
    let spec = view.shell.active_theme();
    let chrome = spec.chrome();
    let border = chrome_border(theme_id, chrome);
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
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
    let branch = view
        .selected_worktree
        .as_deref()
        .and_then(|id| live.worktrees.iter().find(|w| w.id == id))
        .map(|w| w.branch.as_str())
        .unwrap_or("main");
    let left_pad = if cfg!(target_os = "macos") && !is_fullscreen {
        MACOS_TRAFFIC_LIGHT_INSET
    } else {
        12.0
    };
    let split_icon = match view.center_split {
        CenterSplitMode::Stacked => "split-v",
        _ => "split-h",
    };

    div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .h(px(TITLEBAR_H))
        .pl(px(left_pad))
        .pr_3()
        .bg(rgba8(chrome.bg_recessed))
        .border_b_1()
        .border_color(rgba8(border))
        .window_control_area(WindowControlArea::Drag)
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(icon("sharbh-mono", 16.0, chrome.accent_primary))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(ws_name.to_owned()),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .py_1()
                        .rounded_md()
                        .bg(rgba8(chrome.bg_elevated))
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(icon("git-branch", 12.0, chrome.fg_muted))
                        .child(branch.to_owned()),
                )
                .child(
                    div()
                        .w(px(8.0))
                        .h(px(8.0))
                        .rounded_full()
                        .bg(rgba8(conn_col)),
                )
                .when(kiosk, |el| {
                    let cap = tv_capsule(spec);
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
                .id("btn-titlebar-palette")
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .w(px(320.0))
                .h(px(28.0))
                .px_3()
                .rounded_md()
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
                        .child("Search files & commands..."),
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
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .when(!kiosk, |el| {
                    let thread_active = view.shell.layout.mode == WorkspaceMode::ThreadFirst;
                    let ide_active = !thread_active;
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .p(px(2.0))
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .child(
                                div()
                                    .id("btn-mode-thread")
                                    .px_2()
                                    .py(px(2.0))
                                    .rounded_sm()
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
                                    .px_2()
                                    .py(px(2.0))
                                    .rounded_sm()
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
                })
                .when(pending > 0, |el| {
                    let cap = cedar_capsule(spec);
                    el.child(
                        div()
                            .id("btn-titlebar-approval-beacon")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .h(px(28.0))
                            .px_2()
                            .rounded_md()
                            .bg(rgba8(cap.bg()))
                            .border_1()
                            .border_color(rgba8(cap.border()))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(cap.fg()))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_approval_capsule();
                                cx.notify();
                            }))
                            .child(icon("shield", 12.0, cap.fg()))
                            .child(format!("{pending} pending · Alt+A")),
                    )
                })
                .child(icon_btn(
                    "btn-rail-toggle",
                    "panel-left",
                    !view.sidebar_collapsed,
                    chrome,
                    cx.listener(|this, _, _, cx| {
                        this.sidebar_collapsed = !this.sidebar_collapsed;
                        this.persist_workbench_layout();
                        cx.notify();
                    }),
                ))
                .child(icon_btn(
                    "btn-split-cycle",
                    split_icon,
                    view.center_split != CenterSplitMode::CodeOnly,
                    chrome,
                    cx.listener(|this, _, _, cx| {
                        this.cycle_center_split();
                        cx.notify();
                    }),
                ))
                .when(!kiosk, |el| {
                    el.child(icon_btn(
                        "btn-new-pty",
                        "terminal",
                        false,
                        chrome,
                        cx.listener(|this, _, _, cx| {
                            this.new_terminal_and_focus();
                            cx.notify();
                        }),
                    ))
                })
                .child({
                    let active = view.inspector_open;
                    let col = if pending > 0 {
                        cedar_capsule(spec).border()
                    } else if active {
                        chrome.accent_primary
                    } else {
                        chrome.fg_secondary
                    };
                    div()
                        .id("btn-inspector-toggle")
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .h(px(28.0))
                        .px_2()
                        .rounded_md()
                        .bg(if active {
                            rgba8(chrome.bg_selection)
                        } else {
                            rgba8(chrome.bg_recessed)
                        })
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_inspector(None);
                            cx.notify();
                        }))
                        .child(icon_id_styled(
                            resolve_icon_id("panel-right"),
                            15.0,
                            if active {
                                IconStyle::Filled
                            } else {
                                IconStyle::Outline
                            },
                            col,
                        ))
                        .when(pending > 0, |b| {
                            let cap = cedar_capsule(spec);
                            b.child(
                                div()
                                    .px_1()
                                    .rounded_sm()
                                    .bg(rgba8(cap.bg()))
                                    .border_1()
                                    .border_color(rgba8(cap.border()))
                                    .text_xs()
                                    .text_color(rgba8(cap.fg()))
                                    .child(format!("{pending}")),
                            )
                        })
                })
                .child(icon_btn(
                    "btn-settings-toggle",
                    "settings",
                    view.settings_open,
                    chrome,
                    cx.listener(|this, _, _, cx| {
                        this.open_settings();
                        cx.notify();
                    }),
                )),
        )
}

fn icon_btn(
    id: &'static str,
    glyph: &'static str,
    active: bool,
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
        .flex()
        .items_center()
        .justify_center()
        .w(px(28.0))
        .h(px(28.0))
        .rounded_md()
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
    let theme_id = view.shell.theme_id();
    let spec = view.shell.active_theme();
    let chrome = spec.chrome();
    let border = chrome_border(theme_id, chrome);
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
    let mesh_badge = view.shell.mesh_banner.badge_label();
    let mesh_alert = view.shell.mesh_banner.is_alert();
    let id_badge = view.shell.identity_view.badge_label();
    let id_airgap = view.shell.identity_view.is_airgap_paused();
    let pending = live
        .pending_approval_count
        .saturating_add(live.open_gate_count);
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
    let usage_chip = view.ag.usage.as_ref().map(|u| {
        srx_kit::format_ambient_usage_badge(
            u.prompt_tokens,
            u.completion_tokens,
            u.total_usd_micros,
            u.task_usd_cap_micros,
            &u.circuit_breaker_state,
        )
    });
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
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .h(px(STATUSBAR_H))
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
                .gap_3()
                .child(native_backend_label())
                .child(shell_meta)
                .child(
                    div()
                        .id("status-trust-badge")
                        .px_1()
                        .rounded_sm()
                        .text_color(rgba8(if trust_trusted {
                            chrome.status_pass
                        } else {
                            chrome.status_warn
                        }))
                        .when(!kiosk, |el| {
                            el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                let res = this.execute_palette_action("workspace: toggle trust");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                        })
                        .child(if trust_trusted {
                            "Trusted"
                        } else {
                            "Restricted"
                        }),
                )
                .child(
                    div()
                        .id("status-problems-count")
                        .px_1()
                        .rounded_sm()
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
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgba8(chrome.fg_secondary))
                .child(view.status_message.clone()),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .when(pending > 0, |el| {
                    let cap = cedar_capsule(spec);
                    el.child(
                        div()
                            .id("status-pending-approvals")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded_sm()
                            .bg(rgba8(cap.bg()))
                            .border_1()
                            .border_color(rgba8(cap.border()))
                            .text_color(rgba8(cap.fg()))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_approval_capsule();
                                cx.notify();
                            }))
                            .child(icon("shield", 11.0, cap.fg()))
                            .child(format!("{pending} pending")),
                    )
                })
                .when(live.plugins_safe_mode, |el| {
                    el.child(
                        div()
                            .id("status-plugins-safe-mode")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded_sm()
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
                            .rounded_sm()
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
                            .rounded_sm()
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
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded_sm()
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(if id_airgap {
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
                .when_some(usage_chip, |el, (label, alert)| {
                    el.child(
                        div()
                            .id("status-usage-gauge")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_2()
                            .rounded_sm()
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(if alert {
                                chrome.status_warn
                            } else {
                                chrome.fg_muted
                            }))
                            .when(alert, |b| b.font_weight(FontWeight::SEMIBOLD))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_settings_section(SettingsSection::Diagnostics);
                                cx.notify();
                            }))
                            .child(label),
                    )
                })
                .child(
                    div()
                        .id("status-profile-badge")
                        .px_1()
                        .rounded_sm()
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .when(!kiosk, |el| {
                            el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                let res = this.execute_palette_action("profile: cycle");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                        })
                        .child(active_profile),
                )
                .child(cursor_meta)
                .child("UTF-8 · LF · 4")
                .child(locale_tag)
                .child(
                    div()
                        .id("status-morph-chip")
                        .flex()
                        .flex_row()
                        .items_center()
                        .px_2()
                        .rounded_sm()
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
                        srx_editor::KeymapMode::Cua => "Std",
                        srx_editor::KeymapMode::Vim => "Vim",
                        srx_editor::KeymapMode::Helix => "Helix",
                    };
                    el.child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                        "Ln {}, Col {} · {km}",
                        doc.cursor_line + 1,
                        doc.cursor_col + 1
                    )))
                })
                .child(
                    div()
                        .id("status-zed-agent")
                        .px_1()
                        .rounded_sm()
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_color(rgba8(chrome.fg_secondary))
                        .when(!kiosk, |el| {
                            el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                let res = this.execute_palette_action("agent: cycle profile");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                        })
                        .child(format!("Agent: {}", view.zed_agent.profile.label())),
                )
                .child(
                    div()
                        .id("status-zed-delta")
                        .px_1()
                        .rounded_sm()
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_color(rgba8(chrome.accent_primary))
                        .when(!kiosk, |el| {
                            el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                let res = this.execute_palette_action("zed: toggle layout style");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                        })
                        .child(format!(
                            "Delta: {} ({} ops)",
                            view.zed_delta.active_worktree_id,
                            view.zed_delta.ops().len()
                        )),
                )
                .child(view.shell.theme_id().slug())
                .child("Cmd+K  Cmd+\\"),
        )
}
