//! Progressive-disclosure `Cmd+K` Command Palette and `Settings` modal overlays.

use crate::fonts::default_sidecar_font_dirs;
use crate::gpui::assets::icon;
use crate::gpui::tokens::{
    allows_elevation_shadow_for_intent, chrome_border, rgba8, zone1_accent_border, zone1_overlay_bg,
};
use crate::gpui_app::{DesktopTab, SettingsSection, SharbhDesktopView};
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_icons::theme::ThemeId;
use srx_kit::BackdropMode;
use srx_proto::FidelityProfile;

/// Renders the centered `Cmd+K` Command Palette overlay.
pub fn render_palette(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_id();
    let spec = view.shell.active_theme();
    let chrome = spec.chrome();
    let border = chrome_border(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let shadows_allowed = allows_elevation_shadow_for_intent(theme_id, intent);
    let hc = theme_id.is_high_contrast();
    let pal_display = view.ime_state.display_with_preedit(&view.palette_query);
    let entries = view.filtered_palette_entries();

    let mut list = div().flex().flex_col().gap_1().p_2();
    for (idx, (label, hint, glyph)) in entries.iter().take(12).enumerate() {
        let is_sel = idx == view.palette_selected;
        list = list.child(
            div()
                .id(SharedString::from(format!("pal-item-{idx}")))
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_3()
                .py_2()
                .rounded_md()
                .bg(rgba8(if is_sel {
                    chrome.bg_selection
                } else {
                    chrome.bg_overlay
                }))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.execute_palette_index(idx);
                    cx.notify();
                }))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(
                            glyph,
                            13.0,
                            if is_sel {
                                chrome.accent_primary
                            } else {
                                chrome.fg_muted
                            },
                        ))
                        .child(
                            div()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(label.clone()),
                        ),
                )
                .child(div().text_color(rgba8(chrome.fg_muted)).child(hint.clone())),
        );
    }

    div()
        .id("palette-scrim")
        .absolute()
        .inset_0()
        .flex()
        .flex_col()
        .items_center()
        .pt(px(80.0))
        .bg(gpui::Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: 0.55,
        })
        .on_click(cx.listener(|this, _, _, cx| {
            this.close_overlays();
            cx.notify();
        }))
        .child(
            div()
                .id("palette-card")
                .debug_selector(|| "palette-card".to_owned())
                .flex()
                .flex_col()
                .w(px(560.0))
                .rounded_lg()
                .bg(zone1_overlay_bg(theme_id, spec, intent))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(rgba8(border))
                .when(shadows_allowed, |el| el.shadow_lg())
                .overflow_hidden()
                .on_click(|_, _, cx| {
                    cx.stop_propagation();
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py_3()
                        .border_b_1()
                        .border_color(rgba8(chrome.focus_ring))
                        .child(icon("search", 14.0, chrome.accent_primary))
                        .child(
                            div()
                                .flex_1()
                                .text_sm()
                                .text_color(rgba8(if pal_display.is_empty() {
                                    chrome.fg_muted
                                } else {
                                    chrome.fg_primary
                                }))
                                .child(if pal_display.is_empty() {
                                    "Type a command or file name...".to_owned()
                                } else {
                                    format!("{pal_display}|")
                                }),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .child("ESC"),
                        ),
                )
                .child(list),
        )
}

/// Renders the `Settings` modal containing themes, fonts, CVD, pairing, diagnostics, and report.
pub fn render_settings(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_id();
    let spec = view.shell.active_theme();
    let chrome = spec.chrome();
    let border = chrome_border(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let shadows_allowed = allows_elevation_shadow_for_intent(theme_id, intent);
    let hc = theme_id.is_high_contrast();
    let sections: [(SettingsSection, &str); 10] = [
        (SettingsSection::Appearance, "Appearance"),
        (SettingsSection::Editor, "Editor"),
        (SettingsSection::Agent, "Agent"),
        (SettingsSection::Plugins, "Plugins"),
        (SettingsSection::Keybindings, "Keybindings"),
        (SettingsSection::ProfilesTrust, "Profiles & Trust"),
        (SettingsSection::ImportVsCode, "Import VS Code"),
        (SettingsSection::Pairing, "Pairing"),
        (SettingsSection::Diagnostics, "Diagnostics"),
        (SettingsSection::Report, "Report"),
    ];

    let mut nav = div()
        .flex()
        .flex_col()
        .gap_1()
        .w(px(160.0))
        .p_3()
        .border_r_1()
        .border_color(rgba8(border));
    for (sec, label) in sections {
        let active = view.settings_section == sec;
        nav = nav.child(
            div()
                .id(SharedString::from(format!("set-sec-{label}")))
                .px_3()
                .py_2()
                .rounded_md()
                .bg(rgba8(if active {
                    chrome.bg_selection
                } else {
                    chrome.bg_overlay
                }))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .when(active, |el| el.font_weight(FontWeight::SEMIBOLD))
                .text_color(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.fg_secondary
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.settings_section = sec;
                    cx.notify();
                }))
                .child(label),
        );
    }

    let search_active = !view.ag.settings_search.trim().is_empty();
    let body = if search_active {
        let hits = view.ag.filtered_settings();
        let mut results = div().flex().flex_col().gap_2();
        if hits.is_empty() {
            results = results.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("No matching settings."),
            );
        } else {
            for (sec, key, val) in hits {
                results = results.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .p_2()
                        .rounded_sm()
                        .bg(rgba8(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .child(
                            div()
                                .text_color(rgba8(chrome.fg_primary))
                                .child(format!("{sec:?} · {key}")),
                        )
                        .child(div().text_color(rgba8(chrome.fg_secondary)).child(val)),
                );
            }
        }
        results.into_any_element()
    } else {
        match view.settings_section {
            SettingsSection::Editor => {
                let mut keymap_row = div().flex().flex_row().gap_2();
                for (label, cmd) in [
                    ("Std", "editor: keymap standard"),
                    ("Vim", "editor: keymap vim"),
                    ("Helix", "editor: keymap helix"),
                ] {
                    keymap_row = keymap_row.child(
                        div()
                            .id(SharedString::from(format!("set-keymap-{label}")))
                            .px_3()
                            .py_1()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.execute_palette_action(cmd);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(label),
                    );
                }
                let kiosk = view.shell.is_kiosk_tv();
                let scope_row = div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .id("set-scope-user")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8(
                                if view.settings_scope == srx_kit::SettingScope::UserGlobal {
                                    chrome.bg_selection
                                } else {
                                    chrome.bg_elevated
                                },
                            ))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_settings_scope(srx_kit::SettingScope::UserGlobal);
                                cx.notify();
                            }))
                            .child("User"),
                    )
                    .child(
                        div()
                            .id("set-scope-workspace")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8(
                                if view.settings_scope == srx_kit::SettingScope::Workspace {
                                    chrome.bg_selection
                                } else {
                                    chrome.bg_elevated
                                },
                            ))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_settings_scope(srx_kit::SettingScope::Workspace);
                                cx.notify();
                            }))
                            .child("Workspace"),
                    )
                    .child(
                        div()
                            .id("set-toggle-modified")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8(if view.settings_modified_only {
                                chrome.bg_selection
                            } else {
                                chrome.bg_elevated
                            }))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.toggle_settings_modified_only();
                                cx.notify();
                            }))
                            .child("Modified Only"),
                    )
                    .child(
                        div()
                            .id("set-toggle-raw")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8(if view.settings_raw_view {
                                chrome.bg_selection
                            } else {
                                chrome.bg_elevated
                            }))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.toggle_settings_raw_view();
                                cx.notify();
                            }))
                            .child("Raw View"),
                    );
                let mut schema_rows = div().flex().flex_col().gap_1();
                for item in view.shell.ide().settings_search.search("") {
                    let eff = view.shell.ide().settings_search.effective(&item.key);
                    let is_modified = eff.is_some_and(|v| v != &item.default_value);
                    if view.settings_modified_only && !is_modified {
                        continue;
                    }
                    let key_owned = item.key.clone();
                    let cur_bool = match eff {
                        Some(srx_kit::SettingValue::Bool(b)) => *b,
                        _ => false,
                    };
                    let val_label = if view.settings_raw_view {
                        format!("{key_owned}: {cur_bool}")
                    } else if item.security_sensitive {
                        format!("{} (locked)", if cur_bool { "ON" } else { "OFF" })
                    } else if cur_bool {
                        "ON".to_owned()
                    } else {
                        "OFF".to_owned()
                    };
                    schema_rows = schema_rows.child(
                        div()
                            .id(SharedString::from(format!("set-item-{}", item.key)))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .p_2()
                            .rounded_sm()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .when(!kiosk, |el| {
                                el.cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.set_ide_setting_bool(&key_owned, !cur_bool);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                            })
                            .child(div().text_color(rgba8(chrome.fg_primary)).child(
                                if view.settings_raw_view {
                                    item.key.clone()
                                } else {
                                    item.title.clone()
                                },
                            ))
                            .child(
                                div()
                                    .text_color(rgba8(if item.security_sensitive {
                                        chrome.status_warn
                                    } else {
                                        chrome.accent_primary
                                    }))
                                    .child(val_label),
                            ),
                    );
                }
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_muted))
                            .child("EDITOR & KEYMAP"),
                    )
                    .child(keymap_row)
                    .child(scope_row)
                    .child(schema_rows)
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                div()
                                    .id("set-zed-base-keymap")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "zed: cycle base keymap",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child(format!(
                                        "Base Keymap: {}",
                                        view.zed_delta.settings.base_keymap.label()
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-zed-rel-lines")
                                    .px_2()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(
                                        if view.zed_delta.settings.relative_line_numbers {
                                            chrome.accent_primary
                                        } else {
                                            chrome.fg_secondary
                                        },
                                    ))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "zed: toggle relative line numbers",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child(if view.zed_delta.settings.relative_line_numbers {
                                        "Rel#: On"
                                    } else {
                                        "Rel#: Off"
                                    }),
                            )
                            .child(
                                div()
                                    .id("set-zed-blame")
                                    .px_2()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(if view.zed_delta.show_agent_blame {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_secondary
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("zed: toggle inline blame");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(if view.zed_delta.show_agent_blame {
                                        "Blame: On"
                                    } else {
                                        "Blame: Off"
                                    }),
                            )
                            .child(
                                div()
                                    .id("set-zed-layout")
                                    .px_2()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("zed: toggle layout style");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(format!(
                                        "Layout: {}",
                                        view.zed_delta.settings.layout_style.label()
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-zed-tab-size")
                                    .px_2()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
                                                this.zed_delta.settings.tab_size =
                                                    if this.zed_delta.settings.tab_size == 2 {
                                                        4
                                                    } else {
                                                        2
                                                    };
                                                this.status_message = format!(
                                                    "Tab size: {}",
                                                    this.zed_delta.settings.tab_size
                                                );
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child(format!("Tab: {}", view.zed_delta.settings.tab_size)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .id("set-zed-import")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "zed: import workspace config",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child("Import .zed/ Configs"),
                            )
                            .child(div().text_xs().text_color(rgba8(chrome.fg_muted)).child(
                                format!(
                                    "{} tasks · {} debug · {} snippets · {} keys · {} stripped",
                                    view.zed_delta.tasks.len(),
                                    view.zed_delta.debug_configs.len(),
                                    view.zed_delta.snippets.entries().len(),
                                    view.zed_delta.keymap_bindings.len(),
                                    view.zed_delta.ignored_unsafe_keys.len()
                                ),
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(format!(
                                "Active Font: {}",
                                view.shell.font_profile().effective.as_str()
                            )),
                    )
                    .into_any_element()
            }
            SettingsSection::Agent => {
                let kiosk = view.shell.is_kiosk_tv();
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_muted))
                            .child("AGENT & PERMISSIONS"),
                    )
                    .child(
                        div()
                            .id("set-cycle-preset")
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.shell.is_kiosk_tv() {
                                    let next = this.ag.cycle_permission_preset();
                                    this.status_message = format!("Permission preset: {next:?}");
                                    cx.notify();
                                }
                            }))
                            .child(format!(
                                "Permission Preset: {:?}",
                                view.ag.settings_model.preset
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(format!(
                                "Sandbox: {}  ·  Internet: {:?}  ·  PR Base: {}",
                                if view.ag.settings_model.sandbox_enabled {
                                    "On"
                                } else {
                                    "Off"
                                },
                                view.ag.settings_model.internet_access,
                                view.ag.settings_model.default_pr_base_branch
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_muted))
                            .child("T3 CODE THREAD HUB DEFAULTS"),
                    )
                    .child(
                        div()
                            .id("set-t3-provider")
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.shell.is_kiosk_tv() {
                                    const PROVIDERS: [&str; 7] = [
                                        "claude",
                                        "codex",
                                        "opencode",
                                        "cursor",
                                        "grok",
                                        "antigravity",
                                        "local",
                                    ];
                                    let idx = PROVIDERS
                                        .iter()
                                        .position(|&p| {
                                            p == this.ag.settings_model.default_thread_provider
                                        })
                                        .unwrap_or(0);
                                    let next = PROVIDERS[(idx + 1) % PROVIDERS.len()];
                                    this.ag.settings_model.default_thread_provider =
                                        next.to_owned();
                                    this.status_message =
                                        format!("Default thread provider: {next}");
                                    this.persist_settings_to_daemon();
                                    cx.notify();
                                }
                            }))
                            .child(format!(
                                "Default Thread Provider: {}",
                                view.ag.settings_model.default_thread_provider
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                div()
                                    .id("set-t3-env")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            let next =
                                                if this.ag.settings_model.default_thread_env_mode
                                                    == "worktree"
                                                {
                                                    "local"
                                                } else {
                                                    "worktree"
                                                };
                                            this.ag.settings_model.default_thread_env_mode =
                                                next.to_owned();
                                            this.status_message =
                                                format!("Default thread env: {next}");
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Env: {}",
                                        view.ag.settings_model.default_thread_env_mode
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-delivery")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            let next =
                                                if this.ag.settings_model.default_prompt_delivery
                                                    == "steer"
                                                {
                                                    "queue"
                                                } else {
                                                    "steer"
                                                };
                                            this.ag.settings_model.default_prompt_delivery =
                                                next.to_owned();
                                            this.status_message =
                                                format!("Prompt delivery: {next}");
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Prompt Delivery: {}",
                                        view.ag.settings_model.default_prompt_delivery
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-autockpt")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            this.ag.settings_model.auto_checkpoint_per_turn =
                                                !this.ag.settings_model.auto_checkpoint_per_turn;
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Auto Checkpoint: {}",
                                        if view.ag.settings_model.auto_checkpoint_per_turn {
                                            "On"
                                        } else {
                                            "Off"
                                        }
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-hooks")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            this.ag.settings_model.t3_untrusted_hooks_blocked =
                                                !this.ag.settings_model.t3_untrusted_hooks_blocked;
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Untrusted t3.json Hooks: {}",
                                        if view.ag.settings_model.t3_untrusted_hooks_blocked {
                                            "Blocked (Fail-Closed)"
                                        } else {
                                            "Warn Only"
                                        }
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-quota")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            this.ag.settings_model.show_byo_quota_telemetry =
                                                !this.ag.settings_model.show_byo_quota_telemetry;
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "BYO Quota Telemetry: {}",
                                        if view.ag.settings_model.show_byo_quota_telemetry {
                                            "On"
                                        } else {
                                            "Off"
                                        }
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-pr-base")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            let next = match this
                                                .ag
                                                .settings_model
                                                .default_pr_base_branch
                                                .as_str()
                                            {
                                                "main" => "develop",
                                                "develop" => "release",
                                                _ => "main",
                                            };
                                            this.ag.settings_model.default_pr_base_branch =
                                                next.to_owned();
                                            this.status_message =
                                                format!("Default PR base branch: {next}");
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "PR Base: {}",
                                        view.ag.settings_model.default_pr_base_branch
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-port-offset")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            let next = match this
                                                .ag
                                                .settings_model
                                                .control_plane_port_offset
                                            {
                                                0 => 10,
                                                10 => 100,
                                                _ => 0,
                                            };
                                            this.ag.settings_model.control_plane_port_offset = next;
                                            let eff = this
                                                .ag
                                                .settings_model
                                                .control_plane_port
                                                .saturating_add(next);
                                            this.status_message =
                                                format!("Control-plane port: 127.0.0.1:{eff}");
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Port: {}",
                                        view.ag.settings_model.control_plane_port.saturating_add(
                                            view.ag.settings_model.control_plane_port_offset
                                        )
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-device-approval")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            this.ag
                                                .settings_model
                                                .require_approval_for_new_devices = !this
                                                .ag
                                                .settings_model
                                                .require_approval_for_new_devices;
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Device Approval: {}",
                                        if view.ag.settings_model.require_approval_for_new_devices {
                                            "Required (Fail-Closed)"
                                        } else {
                                            "Optional"
                                        }
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .id("set-zed-agent-profile")
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .when(!kiosk, |el| {
                                el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("agent: cycle profile");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                            })
                            .child(format!(
                                "Zed Agent Profile: {}",
                                view.zed_agent.profile.label()
                            )),
                    )
                    .child(
                        div()
                            .id("set-zed-trust")
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(if view.zed_delta.workspace_trusted {
                                chrome.status_pass
                            } else {
                                chrome.status_warn
                            }))
                            .when(!kiosk, |el| {
                                el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                    let r1 = this.zed_delta.grant_workspace_trust(false);
                                    let r2 = this.zed_repl.grant_trust("settings", false);
                                    this.apply_action_status(r1.and(r2));
                                    cx.notify();
                                }))
                            })
                            .child(if view.zed_delta.workspace_trusted {
                                "Workspace Trust: Trusted"
                            } else {
                                "Workspace Trust: Untrusted (Fail-Closed)"
                            }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!(
                                "Delta: {} · {} ops · Zero Zed/Delta Cloud",
                                view.zed_delta.active_worktree_id,
                                view.zed_delta.ops().len()
                            )),
                    )
                    .into_any_element()
            }
            SettingsSection::Appearance => {
                let mut themes_grid = div().flex().flex_wrap().gap_1();
                for tid in ThemeId::ALL {
                    let active = view.shell.theme_id() == tid;
                    themes_grid = themes_grid.child(
                        div()
                            .id(SharedString::from(format!("set-theme-{}", tid.slug())))
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8(if active {
                                chrome.accent_primary
                            } else {
                                chrome.bg_elevated
                            }))
                            .border_1()
                            .border_color(rgba8(chrome.border_subtle))
                            .text_xs()
                            .text_color(rgba8(if active {
                                chrome.accent_on_primary
                            } else {
                                chrome.fg_primary
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let cvd = this.shell.is_cvd_safe();
                                this.shell.set_theme(tid, cvd);
                                this.status_message = format!("Theme: {}", tid.slug());
                                cx.notify();
                            }))
                            .child(tid.slug()),
                    );
                }
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("THEMES (22 TRINITY + HIGH CONTRAST)"),
                    )
                    .child(themes_grid)
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                div()
                                    .id("set-toggle-cvd")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(if view.shell.is_cvd_safe() {
                                        chrome.accent_primary
                                    } else {
                                        chrome.bg_elevated
                                    }))
                                    .text_xs()
                                    .text_color(rgba8(if view.shell.is_cvd_safe() {
                                        chrome.accent_on_primary
                                    } else {
                                        chrome.fg_primary
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_cvd_safe();
                                        cx.notify();
                                    }))
                                    .child(if view.shell.is_cvd_safe() {
                                        "CVD-Safe: On"
                                    } else {
                                        "CVD-Safe: Off"
                                    }),
                            )
                            .child(
                                div()
                                    .id("set-zed-theme-mode")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("zed: cycle theme mode");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(format!(
                                        "Zed Theme Mode: {}",
                                        view.zed_delta.settings.theme.mode.label()
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-cycle-font")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgba8(chrome.bg_elevated))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let dirs = default_sidecar_font_dirs(
                                            std::env::current_exe().ok().as_deref(),
                                        );
                                        this.cycle_font_profile(&dirs);
                                        cx.notify();
                                    }))
                                    .child(format!(
                                        "Font: {}",
                                        view.shell.font_profile().effective.as_str()
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child("ADAPTIVE FIDELITY & BACKDROP"),
                            )
                            .child({
                                let mut row = div().flex().flex_wrap().gap_1();
                                let levels: [(&str, &str, bool, u8, Option<FidelityProfile>); 6] = [
                                    ("set-morph-auto", "Auto", true, 100, None),
                                    (
                                        "set-morph-f0",
                                        "F0",
                                        false,
                                        0,
                                        Some(FidelityProfile::Terminal),
                                    ),
                                    (
                                        "set-morph-f1",
                                        "F1",
                                        false,
                                        20,
                                        Some(FidelityProfile::Embedded),
                                    ),
                                    ("set-morph-f2", "F2", false, 40, Some(FidelityProfile::Flat)),
                                    (
                                        "set-morph-f3",
                                        "F3",
                                        false,
                                        60,
                                        Some(FidelityProfile::Balanced),
                                    ),
                                    (
                                        "set-morph-f4",
                                        "F4",
                                        false,
                                        100,
                                        Some(FidelityProfile::Full),
                                    ),
                                ];
                                for (id, label, auto, pct, pref) in levels {
                                    let active = if auto {
                                        view.shell.morph_slider.auto
                                    } else {
                                        !view.shell.morph_slider.auto
                                            && view.shell.morph_slider.preferred_profile == pref
                                    };
                                    row = row.child(
                                        div()
                                            .id(id)
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8(if active {
                                                chrome.accent_primary
                                            } else {
                                                chrome.bg_elevated
                                            }))
                                            .border_1()
                                            .border_color(rgba8(border))
                                            .text_xs()
                                            .text_color(rgba8(if active {
                                                chrome.accent_on_primary
                                            } else {
                                                chrome.fg_primary
                                            }))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.apply_morph_slider_change(auto, pct, pref);
                                                cx.notify();
                                            }))
                                            .child(label),
                                    );
                                }
                                row
                            })
                            .child({
                                let mut row = div().flex().flex_wrap().gap_1();
                                for (id, label, mode) in [
                                    ("set-backdrop-auto", "Auto", BackdropMode::Auto),
                                    ("set-backdrop-vibrancy", "Vibrancy", BackdropMode::Vibrancy),
                                    ("set-backdrop-opaque", "Opaque", BackdropMode::Opaque),
                                ] {
                                    let active = view.shell.host_snapshot.backdrop_mode == mode;
                                    row = row.child(
                                        div()
                                            .id(id)
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .bg(rgba8(if active {
                                                chrome.accent_primary
                                            } else {
                                                chrome.bg_elevated
                                            }))
                                            .border_1()
                                            .border_color(rgba8(border))
                                            .text_xs()
                                            .text_color(rgba8(if active {
                                                chrome.accent_on_primary
                                            } else {
                                                chrome.fg_primary
                                            }))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.apply_backdrop_mode_change(mode);
                                                cx.notify();
                                            }))
                                            .child(label),
                                    );
                                }
                                row
                            }),
                    )
                    .into_any_element()
            }
            SettingsSection::Pairing => {
                let kiosk = view.shell.is_kiosk_tv();
                let mut dev_list = div().flex().flex_col().gap_1();
                for dev in view.shell.live_state().paired_devices.iter().take(8) {
                    let id_revoke = dev.id.clone();
                    let id_approve = dev.id.clone();
                    let (dev_state, dev_color) = if dev.revoked {
                        ("revoked", chrome.status_fail)
                    } else if !dev.approved {
                        ("pending approval", chrome.status_warn)
                    } else {
                        ("active", chrome.status_pass)
                    };
                    dev_list = dev_list.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_color(rgba8(chrome.fg_primary))
                                            .child(format!("{} · {}", dev.surface, dev.id)),
                                    )
                                    .child(div().text_color(rgba8(dev_color)).child(dev_state)),
                            )
                            .when(!kiosk && !dev.revoked, |el| {
                                el.child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .gap_1()
                                        .when(!dev.approved, |row| {
                                            row.child(
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "set-approve-{}",
                                                        dev.id
                                                    )))
                                                    .px_2()
                                                    .py_1()
                                                    .rounded_sm()
                                                    .bg(rgba8(chrome.status_pass))
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgba8(chrome.fg_inverse))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        let res = this
                                                            .approve_pair(id_approve.clone())
                                                            .map(|_| ());
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    }))
                                                    .child("Approve"),
                                            )
                                        })
                                        .child(
                                            div()
                                                .id(SharedString::from(format!(
                                                    "set-revoke-{}",
                                                    dev.id
                                                )))
                                                .px_2()
                                                .py_1()
                                                .rounded_sm()
                                                .bg(rgba8(chrome.status_fail))
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgba8(chrome.fg_inverse))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let res = this.revoke_pair(id_revoke.clone());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Revoke"),
                                        ),
                                )
                            }),
                    );
                }
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_muted))
                            .child("DEVICE PAIRING & CONTROL PLANE"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(format!(
                                "Control-Plane Bind: 127.0.0.1:{} (offset +{})",
                                view.ag.settings_model.control_plane_port,
                                view.ag.settings_model.control_plane_port_offset
                            )),
                    )
                    .child(
                        div()
                            .id("set-require-pair-approval")
                            .px_3()
                            .py_1()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.shell.is_kiosk_tv() {
                                    this.ag.settings_model.require_approval_for_new_devices =
                                        !this.ag.settings_model.require_approval_for_new_devices;
                                    this.persist_settings_to_daemon();
                                    cx.notify();
                                }
                            }))
                            .child(format!(
                                "Require Approval For New Devices: {}",
                                if view.ag.settings_model.require_approval_for_new_devices {
                                    "On (Fail-Closed)"
                                } else {
                                    "Off"
                                }
                            )),
                    )
                    .child(dev_list)
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .id("set-open-pairing-tab")
                                .px_3()
                                .py_2()
                                .rounded_md()
                                .bg(rgba8(chrome.accent_primary))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.select_tab(DesktopTab::Pairing);
                                    this.close_overlays();
                                    cx.notify();
                                }))
                                .child("Open Full Pairing Console"),
                        )
                    })
                    .into_any_element()
            }
            SettingsSection::Plugins => {
                let live = view.shell.live_state();
                let valid_slots =
                    crate::gpui::plugins::validated_plugin_slots(&live.plugin_slots).len();
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("WASI PLUGINS & VALIDATED UI SLOTS"),
                    )
                    .child(
                        div()
                            .p_3()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(format!(
                                "Safe Mode: {}  ·  Installed: {}  ·  Active UI Slots: {}",
                                if live.plugins_safe_mode { "ON" } else { "OFF" },
                                live.plugins.len(),
                                valid_slots
                            )),
                    )
                    .child(
                        div()
                            .id("set-open-plugins-inspector")
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgba8(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_inspector(Some(crate::gpui_app::InspectorTab::Plugins));
                                this.close_overlays();
                                cx.notify();
                            }))
                            .child("Open Plugins Inspector"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .p_3()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("CLI Commands:")
                            .child("srx plugin install <ref>")
                            .child("srx plugin approve <id>")
                            .child("srx plugin doctor"),
                    )
                    .into_any_element()
            }
            SettingsSection::Keybindings => {
                let kiosk = view.shell.is_kiosk_tv();
                let kb = &view.shell.ide().keybindings_editor;
                let mut list = div().flex().flex_col().gap_2().child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!(
                            "KEYBINDINGS & DX  ·  Active Keymap: {:?}  ·  {} bindings",
                            view.shell.keymap_mode,
                            kb.rows().len()
                        )),
                );
                for (idx, row) in kb.rows().iter().enumerate().take(18) {
                    let conflicts = kb.detect_conflicts(&row.key_chord, row.when_clause.as_deref());
                    let has_conflict = conflicts.len() > 1;
                    let is_user = row.source == "user";
                    let cmd_reset = row.command_id.clone();
                    list = list.child(
                        div()
                            .id(SharedString::from(format!("kb-row-{idx}")))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .p_2()
                            .rounded_sm()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(if has_conflict {
                                chrome.status_warn
                            } else {
                                border
                            }))
                            .text_xs()
                            .child(div().text_color(rgba8(chrome.fg_secondary)).child(format!(
                                "{}{}",
                                row.command_id,
                                if has_conflict { " [CONFLICT]" } else { "" }
                            )))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgba8(chrome.accent_primary))
                                            .child(row.key_chord.clone()),
                                    )
                                    .when(is_user && !kiosk, |el| {
                                        el.child(
                                            div()
                                                .id(SharedString::from(format!("kb-reset-{idx}")))
                                                .px_1()
                                                .rounded_sm()
                                                .text_color(rgba8(chrome.fg_muted))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if !this.shell.is_kiosk_tv() {
                                                        let _ = this
                                                            .shell
                                                            .ide_mut()
                                                            .keybindings_editor
                                                            .reset_override(&cmd_reset);
                                                        cx.notify();
                                                    }
                                                }))
                                                .child("Reset"),
                                        )
                                    }),
                            ),
                    );
                }
                list.into_any_element()
            }
            SettingsSection::ProfilesTrust => {
                let kiosk = view.shell.is_kiosk_tv();
                let trust = &view.shell.subsystems().workspace_trust;
                let active_locale = view.shell.ide().i18n.active_locale().as_str().to_owned();
                let mut locales = div().flex().flex_row().gap_2();
                for tag in ["en", "de-DE", "fr-FR", "ja-JP"] {
                    let active = active_locale == tag;
                    locales = locales.child(
                        div()
                            .id(SharedString::from(format!("set-locale-{tag}")))
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgba8(if active {
                                chrome.bg_selection
                            } else {
                                chrome.bg_elevated
                            }))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.set_ui_locale(tag);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(tag),
                    );
                }
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_muted))
                            .child("PROFILES, LOCALE & WORKSPACE TRUST"),
                    )
                    .child(
                        div()
                            .id("set-profile-cycle")
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.execute_palette_action("profile: cycle");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(format!(
                                "Active Profile: {} (click to cycle)",
                                trust.active_profile
                            )),
                    )
                    .child(
                        div()
                            .id("set-trust-toggle")
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(if trust.trusted {
                                chrome.status_pass
                            } else {
                                chrome.status_warn
                            }))
                            .text_xs()
                            .text_color(rgba8(if trust.trusted {
                                chrome.status_pass
                            } else {
                                chrome.status_warn
                            }))
                            .when(!kiosk, |el| {
                                el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("workspace: toggle trust");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                            })
                            .child(if trust.trusted {
                                "Workspace Trust: Trusted (click for Restricted)"
                            } else {
                                "Workspace Trust: Restricted Mode (fail-closed)"
                            }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("UI Locale: {active_locale}")),
                    )
                    .child(locales)
                    .into_any_element()
            }
            SettingsSection::ImportVsCode => {
                let kiosk = view.shell.is_kiosk_tv();
                let mut col = div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_muted))
                            .child("PASSIVE VS CODE IMPORT"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child("Reads .vscode/settings.json and keybindings.json passively. Blocks telemetry/security keys and denies task auto-run."),
                    )
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .id("set-import-vscode-run")
                                .px_3()
                                .py_2()
                                .rounded_md()
                                .bg(rgba8(chrome.accent_primary))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("settings: import vscode");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Scan & Import .vscode/"),
                        )
                    });
                if let Some(sum) = &view.vscode_import_summary {
                    col = col.child(
                        div()
                            .p_2()
                            .rounded_sm()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!(
                                "Settings: {} imported / {} ignored · Blocked: {} · Keybindings: {} · Tasks: {} · Workspaces: {}",
                                sum.settings_imported,
                                sum.settings_ignored,
                                sum.blocked_security_keys.len(),
                                sum.keybindings_imported,
                                sum.tasks_detected,
                                sum.workspace_files_detected
                            )),
                    );
                }
                col.into_any_element()
            }
            SettingsSection::Diagnostics => {
                let kiosk = view.shell.is_kiosk_tv();
                let mesh = &view.shell.mesh_banner;
                let mesh_summary = if let Some(reason) = mesh.hold_reason {
                    format!("Hold ({reason:?})  ·  Peers: {}", mesh.peers.len())
                } else if mesh.enabled && mesh.paused_until_ns.is_some() {
                    format!("Paused  ·  Peers: {}", mesh.peers.len())
                } else if mesh.enabled {
                    format!("Enabled  ·  Peers: {}", mesh.peers.len())
                } else {
                    "Off (0 MiB idle RSS)".to_owned()
                };
                let mut peer_list = div().flex().flex_col().gap_1();
                for peer in &mesh.peers {
                    peer_list = peer_list.child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(format!(
                                "{}  ·  {:?}  ·  {}",
                                peer.peer_short_id,
                                peer.trust_tier,
                                if peer.online { "online" } else { "offline" }
                            )),
                    );
                }
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("DAEMON & WORKER DIAGNOSTICS"),
                    )
                    .child(
                        div()
                            .id("set-sync-daemon")
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgba8(chrome.bg_elevated))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.refresh_daemon();
                                cx.notify();
                            }))
                            .child("Sync Daemon State"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(format!(
                                "Worktrees: {}  ·  Sessions: {}  ·  Runs: {}",
                                view.shell.live_state().worktrees.len(),
                                view.shell.live_state().sessions.len(),
                                view.shell.live_state().runs.len()
                            )),
                    )
                    .child(
                        div()
                            .pt_2()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("COMPUTE & INFERENCE MESH"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(mesh_summary),
                    )
                    .child(peer_list)
                    .when(!kiosk, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_row()
                                .gap_2()
                                .child(
                                    div()
                                        .id("set-mesh-enable")
                                        .px_3()
                                        .py_1()
                                        .rounded_md()
                                        .bg(rgba8(chrome.bg_elevated))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .shell
                                                .dispatch_live_action(
                                                    crate::daemon::DesktopLiveAction::MeshIntent(
                                                        srx_kit::MeshUiIntent::EnableMesh,
                                                    ),
                                                )
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Enable Mesh"),
                                )
                                .child(
                                    div()
                                        .id("set-mesh-pause")
                                        .px_3()
                                        .py_1()
                                        .rounded_md()
                                        .bg(rgba8(chrome.bg_elevated))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .shell
                                                .dispatch_live_action(
                                                    crate::daemon::DesktopLiveAction::MeshIntent(
                                                        srx_kit::MeshUiIntent::PauseDonor {
                                                            duration_secs: 1_800,
                                                        },
                                                    ),
                                                )
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Pause 30m"),
                                )
                                .child(
                                    div()
                                        .id("set-mesh-evict")
                                        .px_3()
                                        .py_1()
                                        .rounded_md()
                                        .bg(rgba8(chrome.bg_elevated))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .shell
                                                .dispatch_live_action(
                                                    crate::daemon::DesktopLiveAction::MeshIntent(
                                                        srx_kit::MeshUiIntent::CancelHold,
                                                    ),
                                                )
                                                .map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Evict & Cooldown"),
                                ),
                        )
                    })
                    .into_any_element()
            }
            SettingsSection::Report => div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child("SANITIZED REPORT & DIAGNOSTICS"),
                )
                .child(
                    div()
                        .id("set-open-report-tab")
                        .px_3()
                        .py_2()
                        .rounded_md()
                        .bg(rgba8(chrome.bg_elevated))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.select_tab(DesktopTab::Report);
                            this.close_overlays();
                            cx.notify();
                        }))
                        .child("Open Report & Worker Probes"),
                )
                .into_any_element(),
        }
    };

    let search_display = view
        .ime_state
        .display_with_preedit(&view.ag.settings_search);

    div()
        .id("settings-scrim")
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(gpui::Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: 0.55,
        })
        .on_click(cx.listener(|this, _, _, cx| {
            this.close_overlays();
            cx.notify();
        }))
        .child(
            div()
                .id("settings-card")
                .debug_selector(|| "settings-card".to_owned())
                .flex()
                .flex_col()
                .w(px(680.0))
                .h(px(440.0))
                .rounded_lg()
                .bg(zone1_overlay_bg(theme_id, spec, intent))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(rgba8(border))
                .when(shadows_allowed, |el| el.shadow_lg())
                .overflow_hidden()
                .on_click(|_, _, cx| {
                    cx.stop_propagation();
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px_4()
                        .py_3()
                        .border_b_1()
                        .border_color(rgba8(border))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_primary))
                                .child("Settings"),
                        )
                        .child(
                            div()
                                .id("settings-close")
                                .p_1()
                                .rounded_sm()
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.close_overlays();
                                    cx.notify();
                                }))
                                .child(icon("x", 14.0, chrome.fg_muted)),
                        ),
                )
                .child(
                    div()
                        .id("settings-search-box")
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py_2()
                        .border_b_1()
                        .border_color(rgba8(chrome.focus_ring))
                        .bg(rgba8(chrome.bg_canvas))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(crate::gpui_app::InputTarget::SettingsSearch);
                            cx.notify();
                        }))
                        .child(icon("search", 13.0, chrome.accent_primary))
                        .child(
                            div()
                                .flex_1()
                                .text_xs()
                                .text_color(rgba8(if search_display.is_empty() {
                                    chrome.fg_muted
                                } else {
                                    chrome.fg_primary
                                }))
                                .child(if search_display.is_empty() {
                                    "Search settings (theme, sandbox, keymap)...".to_owned()
                                } else {
                                    format!("{search_display}|")
                                }),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_1()
                        .min_h_0()
                        .child(nav)
                        .child(div().flex().flex_col().flex_1().p_4().child(body)),
                ),
        )
}

/// Renders the anchored bottom-right adaptive fidelity popover (`OverlayKind::MorphPopover`).
pub fn render_morph_popover(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let spec = view.shell.active_theme();
    let chrome = spec.chrome();
    let theme_id = view.shell.theme_id();
    let intent = view.shell.active_effect_intent();
    let shadows_allowed = allows_elevation_shadow_for_intent(theme_id, intent);
    let border = zone1_accent_border(theme_id, chrome, intent);
    let levels: [(&str, &str, bool, u8, Option<FidelityProfile>); 6] = [
        ("morph-pop-auto", "Auto", true, 100, None),
        (
            "morph-pop-f0",
            "F0",
            false,
            0,
            Some(FidelityProfile::Terminal),
        ),
        (
            "morph-pop-f1",
            "F1",
            false,
            20,
            Some(FidelityProfile::Embedded),
        ),
        ("morph-pop-f2", "F2", false, 40, Some(FidelityProfile::Flat)),
        (
            "morph-pop-f3",
            "F3",
            false,
            60,
            Some(FidelityProfile::Balanced),
        ),
        (
            "morph-pop-f4",
            "F4",
            false,
            100,
            Some(FidelityProfile::Full),
        ),
    ];
    let mut level_row = div().flex().flex_row().gap_1();
    for (id, label, auto, pct, pref) in levels {
        let active = if auto {
            view.shell.morph_slider.auto
        } else {
            !view.shell.morph_slider.auto && view.shell.morph_slider.preferred_profile == pref
        };
        level_row = level_row.child(
            div()
                .id(id)
                .flex_1()
                .py_1()
                .rounded_sm()
                .bg(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.bg_elevated
                }))
                .border_1()
                .border_color(rgba8(border))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgba8(if active {
                    chrome.accent_on_primary
                } else {
                    chrome.fg_primary
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.apply_morph_slider_change(auto, pct, pref);
                    cx.notify();
                }))
                .child(label),
        );
    }

    let mut backdrop_row = div().flex().flex_row().gap_1();
    for (id, label, mode) in [
        ("morph-backdrop-auto", "Auto", BackdropMode::Auto),
        (
            "morph-backdrop-vibrancy",
            "Vibrancy",
            BackdropMode::Vibrancy,
        ),
        ("morph-backdrop-opaque", "Opaque", BackdropMode::Opaque),
    ] {
        let active = view.shell.host_snapshot.backdrop_mode == mode;
        backdrop_row = backdrop_row.child(
            div()
                .id(id)
                .flex_1()
                .py_1()
                .rounded_sm()
                .bg(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.bg_elevated
                }))
                .border_1()
                .border_color(rgba8(border))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .text_color(rgba8(if active {
                    chrome.accent_on_primary
                } else {
                    chrome.fg_primary
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.apply_backdrop_mode_change(mode);
                    cx.notify();
                }))
                .child(label),
        );
    }

    div()
        .id("morph-popover-overlay")
        .absolute()
        .bottom(px(34.0))
        .right(px(12.0))
        .w(px(340.0))
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded_lg()
        .bg(zone1_overlay_bg(theme_id, spec, intent))
        .border_1()
        .border_color(rgba8(border))
        .when(shadows_allowed, |el| el.shadow_lg())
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
                        .child("Adaptive Fidelity (Morph)"),
                )
                .child(
                    div()
                        .id("morph-pop-close")
                        .px_1()
                        .rounded_sm()
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.close_overlays();
                            cx.notify();
                        }))
                        .child(icon("x", 13.0, chrome.fg_muted)),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_secondary))
                .child(view.shell.morph_summary_line()),
        )
        .child(level_row)
        .child(backdrop_row)
        .child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("Backdrop applies on next window open."),
        )
}
