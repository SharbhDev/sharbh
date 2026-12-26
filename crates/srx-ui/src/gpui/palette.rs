//! Progressive-disclosure `Cmd+K` Command Palette and `Settings` modal overlays.

use crate::fonts::default_sidecar_font_dirs;
use crate::gpui::assets::icon;
use crate::gpui::tokens::{
    UiDensity, allows_elevation_shadow_for_intent_ref, chrome_border_ref, morph_card_radius_px,
    morph_chip_radius_px, rgba8, zone1_accent_border_ref, zone1_overlay_bg_palette,
};
use crate::gpui_app::{MainStageOverlay, SettingsSection, SharbhDesktopView};
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px, uniform_list,
};
use srx_kit::BackdropMode;
use srx_proto::FidelityProfile;
use std::ops::Range;

/// Renders the centered `Cmd+K` Command Palette overlay.
pub fn render_palette(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let intent = view.shell.active_effect_intent();
    let dm = view.effective_density_metrics();
    let shadows_allowed = allows_elevation_shadow_for_intent_ref(theme_id, intent);
    let hc = theme_id.is_high_contrast();
    let pal_display = view.ime_state.display_with_preedit(&view.palette_query);
    let entries = std::rc::Rc::new(view.filtered_palette_entries());
    let entry_count = entries.len();
    let (viewport_w, viewport_h) = view.viewport_size_px();
    let top_pad = if viewport_h < 640.0 { 24.0 } else { 64.0 };
    let card_w = 560.0_f32.min((viewport_w - 32.0).max(280.0));
    let max_card_h = (viewport_h - top_pad - 24.0).max(200.0);
    let pad = dm.item_gap_px as f32;
    let max_list_h = (max_card_h - 48.0 - pad * 2.0).max(96.0);
    let list_h = ((entry_count.max(1) as f32) * 34.0).min(max_list_h);

    let list_body = if entry_count == 0 {
        div()
            .p(px(pad))
            .text_xs()
            .text_color(rgba8(chrome.fg_muted))
            .child("No commands or files match.")
            .into_any_element()
    } else {
        let entries_for_list = std::rc::Rc::clone(&entries);
        let list_el = uniform_list(
            "palette-list",
            entry_count,
            cx.processor(move |this, range: Range<usize>, _window, cx| {
                let spec = this.shell.active_palette();
                let chrome = spec.chrome();
                let intent = this.shell.active_effect_intent();
                let row_r = morph_card_radius_px(intent).min(8.0);
                let end = range.end.min(entries_for_list.len());
                let start = range.start.min(end);
                entries_for_list[start..end]
                    .iter()
                    .enumerate()
                    .map(|(offset, (label, hint, glyph))| {
                        let idx = start + offset;
                        let is_sel = idx == this.palette_selected;
                        div()
                            .id(SharedString::from(format!("pal-item-{idx}")))
                            .debug_selector(move || format!("pal-item-{idx}"))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .w_full()
                            .min_w_0()
                            .gap_2()
                            .px_3()
                            .py_2()
                            .rounded(px(row_r))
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
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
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
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .text_ellipsis()
                                            .whitespace_nowrap()
                                            .text_color(rgba8(chrome.fg_primary))
                                            .child(label.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(hint.clone()),
                            )
                            .into_any_element()
                    })
                    .collect()
            }),
        )
        .track_scroll(&view.palette_scroll)
        .w_full()
        .h(px(list_h));
        div()
            .id("palette-list-wrap")
            .debug_selector(|| "palette-list-wrap".to_owned())
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .p(px(pad))
            .overflow_hidden()
            .child(list_el)
            .into_any_element()
    };

    div()
        .id("palette-scrim")
        .absolute()
        .inset_0()
        .flex()
        .flex_col()
        .items_center()
        .pt(px(top_pad))
        .px_4()
        .pb_4()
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
                .w(px(card_w))
                .max_h(px(max_card_h))
                .rounded(px(morph_card_radius_px(intent)))
                .bg(zone1_overlay_bg_palette(spec, intent))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(rgba8(zone1_accent_border_ref(theme_id, chrome, intent)))
                .when(shadows_allowed, |el| el.shadow_lg())
                .overflow_hidden()
                .on_click(|_, _, cx| {
                    cx.stop_propagation();
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_shrink_0()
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
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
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
                                .flex_shrink_0()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .child("ESC"),
                        ),
                )
                .child(list_body),
        )
}

/// Renders the `Settings` modal containing themes, fonts, CVD, pairing, diagnostics, and report.
pub fn render_settings(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = chrome_border_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent).min(10.0);
    let chip_r = morph_chip_radius_px(intent);
    let dm = view.effective_density_metrics();
    let shadows_allowed = allows_elevation_shadow_for_intent_ref(theme_id, intent);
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

    let (viewport_w, viewport_h) = view.viewport_size_px();
    let card_w = 680.0_f32.min((viewport_w - 32.0).max(320.0));
    let card_h = 520.0_f32.min((viewport_h - 32.0).max(240.0));
    let nav_w = if card_w < 520.0 { 136.0 } else { 160.0 };

    let mut nav = div()
        .id("settings-nav-scroll")
        .debug_selector(|| "settings-nav-scroll".to_owned())
        .flex()
        .flex_col()
        .flex_shrink_0()
        .min_h_0()
        .overflow_y_scroll()
        .track_scroll(&view.settings_nav_scroll)
        .gap_1()
        .w(px(nav_w))
        .p_2()
        .border_r_1()
        .border_color(rgba8(border));
    for (sec, label) in sections {
        let active = view.settings_section == sec;
        nav = nav.child(
            div()
                .id(SharedString::from(format!("set-sec-{label}")))
                .debug_selector(move || format!("set-sec-{label}"))
                .flex_shrink_0()
                .px_3()
                .py(px(6.0))
                .rounded(px(card_r))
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
                .whitespace_nowrap()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.settings_section = sec;
                    cx.notify();
                }))
                .child(label),
        );
    }

    let search_active = !view.settings_desk.search.trim().is_empty();
    let body = if search_active {
        let hits = view.settings_desk.filtered_settings();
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
                        .rounded(px(chip_r))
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
                            .rounded(px(card_r))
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
                            .rounded(px(chip_r))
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
                            .rounded(px(chip_r))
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
                            .rounded(px(chip_r))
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
                            .rounded(px(chip_r))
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
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.set_ide_setting_bool(&key_owned, !cur_bool);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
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
                                    .rounded(px(card_r))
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
                                    .rounded(px(card_r))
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
                                    .rounded(px(card_r))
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
                                    .rounded(px(card_r))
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
                                    .rounded(px(card_r))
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
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this
                                            .execute_palette_action("zed: import workspace config");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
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
                            .rounded(px(card_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.shell.is_kiosk_tv() {
                                    let next = this.settings_desk.cycle_permission_preset();
                                    this.status_message = format!("Permission preset: {next:?}");
                                    cx.notify();
                                }
                            }))
                            .child(format!(
                                "Permission Preset: {:?}",
                                view.settings_desk.model.preset
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(format!(
                                "Sandbox: {}  ·  Internet: {:?}  ·  PR Base: {}",
                                if view.settings_desk.model.sandbox_enabled {
                                    "On"
                                } else {
                                    "Off"
                                },
                                view.settings_desk.model.internet_access,
                                view.settings_desk.model.default_pr_base_branch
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
                            .rounded(px(card_r))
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
                                            p == this.settings_desk.model.default_thread_provider
                                        })
                                        .unwrap_or(0);
                                    let next = PROVIDERS[(idx + 1) % PROVIDERS.len()];
                                    this.settings_desk.model.default_thread_provider =
                                        next.to_owned();
                                    this.status_message =
                                        format!("Default thread provider: {next}");
                                    this.persist_settings_to_daemon();
                                    cx.notify();
                                }
                            }))
                            .child(format!(
                                "Default Thread Provider: {}",
                                view.settings_desk.model.default_thread_provider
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
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            let next =
                                                if this.settings_desk.model.default_thread_env_mode
                                                    == "worktree"
                                                {
                                                    "local"
                                                } else {
                                                    "worktree"
                                                };
                                            this.settings_desk.model.default_thread_env_mode =
                                                next.to_owned();
                                            this.status_message =
                                                format!("Default thread env: {next}");
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Env: {}",
                                        view.settings_desk.model.default_thread_env_mode
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-delivery")
                                    .px_3()
                                    .py_1()
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            let next =
                                                if this.settings_desk.model.default_prompt_delivery
                                                    == "steer"
                                                {
                                                    "queue"
                                                } else {
                                                    "steer"
                                                };
                                            this.settings_desk.model.default_prompt_delivery =
                                                next.to_owned();
                                            this.status_message =
                                                format!("Prompt delivery: {next}");
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Prompt Delivery: {}",
                                        view.settings_desk.model.default_prompt_delivery
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-autockpt")
                                    .px_3()
                                    .py_1()
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            this.settings_desk.model.auto_checkpoint_per_turn =
                                                !this.settings_desk.model.auto_checkpoint_per_turn;
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Auto Checkpoint: {}",
                                        if view.settings_desk.model.auto_checkpoint_per_turn {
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
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            this.settings_desk.model.t3_untrusted_hooks_blocked =
                                                !this
                                                    .settings_desk
                                                    .model
                                                    .t3_untrusted_hooks_blocked;
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Untrusted t3.json Hooks: {}",
                                        if view.settings_desk.model.t3_untrusted_hooks_blocked {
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
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            this.settings_desk.model.show_byo_quota_telemetry =
                                                !this.settings_desk.model.show_byo_quota_telemetry;
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "BYO Quota Telemetry: {}",
                                        if view.settings_desk.model.show_byo_quota_telemetry {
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
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            let next = match this
                                                .settings_desk
                                                .model
                                                .default_pr_base_branch
                                                .as_str()
                                            {
                                                "main" => "develop",
                                                "develop" => "release",
                                                _ => "main",
                                            };
                                            this.settings_desk.model.default_pr_base_branch =
                                                next.to_owned();
                                            this.status_message =
                                                format!("Default PR base branch: {next}");
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "PR Base: {}",
                                        view.settings_desk.model.default_pr_base_branch
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-port")
                                    .px_3()
                                    .py_1()
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            let next =
                                                match this.settings_desk.model.control_plane_port {
                                                    3773 => 3873,
                                                    3873 => 4773,
                                                    _ => 3773,
                                                };
                                            this.settings_desk.model.control_plane_port = next;
                                            let eff = next.saturating_add(
                                                this.settings_desk.model.control_plane_port_offset,
                                            );
                                            this.status_message =
                                                format!("Control-plane port: 127.0.0.1:{eff}");
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Base Port: {}",
                                        view.settings_desk.model.control_plane_port
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-port-offset")
                                    .px_3()
                                    .py_1()
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            let next = match this
                                                .settings_desk
                                                .model
                                                .control_plane_port_offset
                                            {
                                                0 => 10,
                                                10 => 100,
                                                _ => 0,
                                            };
                                            this.settings_desk.model.control_plane_port_offset =
                                                next;
                                            let eff = this
                                                .settings_desk
                                                .model
                                                .control_plane_port
                                                .saturating_add(next);
                                            this.status_message =
                                                format!("Control-plane port: 127.0.0.1:{eff}");
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Port Offset: +{} (:{})",
                                        view.settings_desk.model.control_plane_port_offset,
                                        view.settings_desk.model.control_plane_port.saturating_add(
                                            view.settings_desk.model.control_plane_port_offset
                                        )
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-t3-device-approval")
                                    .px_3()
                                    .py_1()
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(border))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if !this.shell.is_kiosk_tv() {
                                            this.settings_desk
                                                .model
                                                .require_approval_for_new_devices = !this
                                                .settings_desk
                                                .model
                                                .require_approval_for_new_devices;
                                            this.persist_settings_to_daemon();
                                            cx.notify();
                                        }
                                    }))
                                    .child(format!(
                                        "Device Approval: {}",
                                        if view.settings_desk.model.require_approval_for_new_devices
                                        {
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
                            .rounded(px(card_r))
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
                                view.oc.agent_profile.label()
                            )),
                    )
                    .child(
                        div()
                            .id("set-zed-trust")
                            .px_3()
                            .py_2()
                            .rounded(px(card_r))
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
                                    let k = this.shell.is_kiosk_tv();
                                    let r1 = this.zed_delta.grant_workspace_trust(k);
                                    if r1.is_ok() {
                                        this.shell.set_workspace_trusted(true);
                                    }
                                    let r2 = this.zed_repl.grant_trust("settings", k);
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
                                "Thread: {} · {} ops · Zero Zed/Delta Cloud",
                                view.zed_delta.active_worktree_id,
                                view.zed_delta.ops().len()
                            )),
                    )
                    .into_any_element()
            }
            SettingsSection::Appearance => {
                let active_ref = view.shell.theme_ref();
                let mut trinity_grid = div().flex().flex_wrap().gap_1();
                let mut community_grid = div().flex().flex_wrap().gap_1();
                for tref in srx_icons::community::ThemeRef::all_catalog()
                    .iter()
                    .copied()
                {
                    let active = active_ref == tref;
                    let pal = srx_icons::community::palette_for(tref, view.shell.is_cvd_safe());
                    let slug = tref.slug();
                    let pill = div()
                        .id(SharedString::from(format!("set-theme-{slug}")))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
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
                            this.shell.set_theme_ref(tref, cvd);
                            this.status_message = format!("Theme: {}", tref.slug());
                            cx.notify();
                        }))
                        .child(
                            div()
                                .w(px(8.0))
                                .h(px(8.0))
                                .rounded_full()
                                .bg(rgba8(pal.chrome().accent_primary)),
                        )
                        .child(slug);
                    match tref {
                        srx_icons::community::ThemeRef::Builtin(_) => {
                            trinity_grid = trinity_grid.child(pill);
                        }
                        srx_icons::community::ThemeRef::Community(_) => {
                            community_grid = community_grid.child(pill);
                        }
                    }
                }
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("SHARBH TRINITY (22)"),
                    )
                    .child(trinity_grid)
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("COMMUNITY OPEN SOURCE (40)"),
                    )
                    .child(community_grid)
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
                                    .rounded(px(card_r))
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
                                    .rounded(px(card_r))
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
                                    .rounded(px(card_r))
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
                                let active_auto = view.shell.morph_slider.auto;
                                let eff = view.shell.active_effect_intent().profile;
                                let status_line = if active_auto {
                                    format!("Auto · {} {}", eff.short_code(), eff.label())
                                } else {
                                    format!("Manual · {} {}", eff.short_code(), eff.label())
                                };
                                let mut rail = div().flex().flex_row().gap_1();
                                for profile in FidelityProfile::ALL {
                                    let id = match profile {
                                        FidelityProfile::Plain => "set-morph-f0",
                                        FidelityProfile::Solid => "set-morph-f1",
                                        FidelityProfile::Flat => "set-morph-f2",
                                        FidelityProfile::Balanced => "set-morph-f3",
                                        FidelityProfile::Layered => "set-morph-f4",
                                        FidelityProfile::Optical => "set-morph-f5",
                                    };
                                    let active = !active_auto
                                        && view.shell.morph_slider.preferred_profile
                                            == Some(profile);
                                    let pct = profile.default_level_pct();
                                    rail = rail.child(
                                        div()
                                            .id(id)
                                            .flex_1()
                                            .px_2()
                                            .py_1()
                                            .rounded(px(chip_r))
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
                                                this.apply_morph_slider_change(
                                                    false,
                                                    pct,
                                                    Some(profile),
                                                );
                                                cx.notify();
                                            }))
                                            .child(profile.short_code()),
                                    );
                                }
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .justify_between()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .id("set-morph-auto")
                                                    .px_2()
                                                    .py_1()
                                                    .rounded(px(chip_r))
                                                    .bg(rgba8(if active_auto {
                                                        chrome.accent_primary
                                                    } else {
                                                        chrome.bg_elevated
                                                    }))
                                                    .border_1()
                                                    .border_color(rgba8(border))
                                                    .text_xs()
                                                    .text_color(rgba8(if active_auto {
                                                        chrome.accent_on_primary
                                                    } else {
                                                        chrome.fg_primary
                                                    }))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.apply_morph_slider_change(
                                                            true, 100, None,
                                                        );
                                                        cx.notify();
                                                    }))
                                                    .child("Auto"),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .child(status_line),
                                            ),
                                    )
                                    .child(rail)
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
                                            .rounded(px(chip_r))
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
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child("UI DENSITY"),
                            )
                            .child({
                                let kiosk = view.shell.is_kiosk_tv();
                                let eff = view.effective_density().effective;
                                let mut row =
                                    div().flex().flex_row().gap(px(dm.item_gap_px as f32));
                                for (id, label, preset) in [
                                    ("set-density-compact", "Compact", UiDensity::Compact),
                                    ("set-density-normal", "Normal", UiDensity::Normal),
                                    (
                                        "set-density-comfortable",
                                        "Comfortable",
                                        UiDensity::Comfortable,
                                    ),
                                ] {
                                    let active = eff == preset;
                                    row = row.child(
                                        div()
                                            .id(id)
                                            .px(px(dm.row_px as f32))
                                            .py(px(dm.row_py as f32))
                                            .rounded(px(chip_r))
                                            .bg(rgba8(if active {
                                                chrome.accent_primary
                                            } else {
                                                chrome.bg_elevated
                                            }))
                                            .border_1()
                                            .border_color(rgba8(border))
                                            .text_xs()
                                            .when(active, |b| b.font_weight(FontWeight::SEMIBOLD))
                                            .text_color(rgba8(if active {
                                                chrome.accent_on_primary
                                            } else if kiosk {
                                                chrome.fg_muted
                                            } else {
                                                chrome.fg_primary
                                            }))
                                            .when(!kiosk, |b| {
                                                b.cursor_pointer().on_click(cx.listener(
                                                    move |this, _, _, cx| {
                                                        let res =
                                                            this.set_ui_density(preset).map(|_| ());
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    },
                                                ))
                                            })
                                            .child(label),
                                    );
                                }
                                row
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(if view.shell.is_kiosk_tv() {
                                        "TV kiosk locks spacing to Comfortable."
                                    } else {
                                        "Changes spacing between panels and rows. Font size stays the same."
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .id("set-content-width-toggle")
                            .px(px(dm.row_px as f32))
                            .py(px(dm.row_py as f32))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings_desk.compact_width = !this.settings_desk.compact_width;
                                cx.notify();
                            }))
                            .child(if view.settings_desk.compact_width {
                                "Content Width: Narrow"
                            } else {
                                "Content Width: Wide"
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
                            .rounded(px(chip_r))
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
                                                    .rounded(px(chip_r))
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
                                                .rounded(px(chip_r))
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
                                view.settings_desk.model.control_plane_port,
                                view.settings_desk.model.control_plane_port_offset
                            )),
                    )
                    .child(
                        div()
                            .id("set-require-pair-approval")
                            .px_3()
                            .py_1()
                            .rounded(px(card_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.shell.is_kiosk_tv() {
                                    this.settings_desk.model.require_approval_for_new_devices =
                                        !this.settings_desk.model.require_approval_for_new_devices;
                                    this.persist_settings_to_daemon();
                                    cx.notify();
                                }
                            }))
                            .child(format!(
                                "Require Approval For New Devices: {}",
                                if view.settings_desk.model.require_approval_for_new_devices {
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
                                .rounded(px(card_r))
                                .bg(rgba8(chrome.accent_primary))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_on_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.open_settings_section(SettingsSection::Pairing);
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
                            .rounded(px(card_r))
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
                            .rounded(px(card_r))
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
                            .rounded(px(card_r))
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
                            .rounded(px(chip_r))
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
                                    .when(is_user, |el| {
                                        el.child(
                                            div()
                                                .id(SharedString::from(format!("kb-reset-{idx}")))
                                                .px_1()
                                                .rounded(px(chip_r))
                                                .text_color(rgba8(chrome.fg_muted))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let _ = this
                                                        .shell
                                                        .ide_mut()
                                                        .keybindings_editor
                                                        .reset_override(&cmd_reset);
                                                    cx.notify();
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
                            .rounded(px(chip_r))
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
                            .rounded(px(card_r))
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
                            .rounded(px(card_r))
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
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.execute_palette_action("workspace: toggle trust");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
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
                    .child(
                        div()
                            .id("set-import-vscode-run")
                            .px_3()
                            .py_2()
                            .rounded(px(card_r))
                            .bg(rgba8(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.execute_palette_action("settings: import vscode");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Scan & Import .vscode/"),
                    );
                if let Some(sum) = &view.vscode_import_summary {
                    col = col.child(
                        div()
                            .p_2()
                            .rounded(px(chip_r))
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
                            .rounded(px(card_r))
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
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                div()
                                    .id("set-mesh-enable")
                                    .px_3()
                                    .py_1()
                                    .rounded(px(card_r))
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
                                    .rounded(px(card_r))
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
                                    .rounded(px(card_r))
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
                        .rounded(px(card_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_stage_overlay(MainStageOverlay::Report);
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
        .display_with_preedit(&view.settings_desk.search);

    div()
        .id("settings-scrim")
        .absolute()
        .inset_0()
        .p_4()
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
                .w(px(card_w))
                .h(px(card_h))
                .rounded(px(morph_card_radius_px(intent)))
                .bg(zone1_overlay_bg_palette(spec, intent))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(rgba8(zone1_accent_border_ref(theme_id, chrome, intent)))
                .when(shadows_allowed, |el| el.shadow_lg())
                .overflow_hidden()
                .on_click(|_, _, cx| {
                    cx.stop_propagation();
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_shrink_0()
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
                                .rounded(px(chip_r))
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
                        .flex_shrink_0()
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
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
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
                    div().flex().flex_row().flex_1().min_h_0().child(nav).child(
                        div()
                            .id("settings-body-scroll")
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .overflow_y_scroll()
                            .p(px(dm.card_pad_px as f32))
                            .child(body),
                    ),
                ),
        )
}

/// Renders the anchored bottom-right adaptive fidelity popover (`OverlayKind::MorphPopover`).
pub fn render_morph_popover(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let theme_id = view.shell.theme_ref();
    let intent = view.shell.active_effect_intent();
    let chip_r = morph_chip_radius_px(intent);
    let shadows_allowed = allows_elevation_shadow_for_intent_ref(theme_id, intent);
    let border = zone1_accent_border_ref(theme_id, chrome, intent);
    let active_auto = view.shell.morph_slider.auto;
    let eff = intent.profile;
    let mode_caption = if active_auto {
        format!("Auto · {} {}", eff.short_code(), eff.label())
    } else {
        format!("Manual · {} {}", eff.short_code(), eff.label())
    };
    let auto_row = div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            div()
                .id("morph-pop-auto")
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8(if active_auto {
                    chrome.accent_primary
                } else {
                    chrome.bg_elevated
                }))
                .border_1()
                .border_color(rgba8(border))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgba8(if active_auto {
                    chrome.accent_on_primary
                } else {
                    chrome.fg_primary
                }))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.apply_morph_slider_change(true, 100, None);
                    cx.notify();
                }))
                .child("Auto"),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child(mode_caption),
        );

    let mut rail_row = div().flex().flex_row().gap_1();
    for profile in FidelityProfile::ALL {
        let id = match profile {
            FidelityProfile::Plain => "morph-pop-f0",
            FidelityProfile::Solid => "morph-pop-f1",
            FidelityProfile::Flat => "morph-pop-f2",
            FidelityProfile::Balanced => "morph-pop-f3",
            FidelityProfile::Layered => "morph-pop-f4",
            FidelityProfile::Optical => "morph-pop-f5",
        };
        let active = !active_auto && view.shell.morph_slider.preferred_profile == Some(profile);
        let pct = profile.default_level_pct();
        rail_row = rail_row.child(
            div()
                .id(id)
                .flex_1()
                .py_1()
                .rounded(px(chip_r))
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
                    this.apply_morph_slider_change(false, pct, Some(profile));
                    cx.notify();
                }))
                .child(profile.short_code()),
        );
    }
    let level_row = div()
        .flex()
        .flex_col()
        .gap_1()
        .child(auto_row)
        .child(rail_row);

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
                .rounded(px(chip_r))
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

    let breaker_label = if view.shell.shader_breaker.is_tripped() {
        "tripped"
    } else {
        "armed"
    };
    let offscreen_kib = view.shell.offscreen_targets.allocated_bytes() / 1024;
    let reclaims = view.shell.offscreen_targets.reclaim_count();
    let phase_b_line = format!(
        "Shader breaker: {breaker_label} · Offscreen: {offscreen_kib} KiB (reclaims: {reclaims})"
    );

    let (viewport_w, viewport_h) = view.viewport_size_px();
    let pop_w = 340.0_f32.min((viewport_w - 24.0).max(220.0));
    let max_pop_h = (viewport_h - 48.0).max(160.0);

    div()
        .id("morph-popover-scrim")
        .debug_selector(|| "morph-popover-scrim".to_owned())
        .absolute()
        .inset_0()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(cx.listener(|this, _, _, cx| {
            this.close_overlays();
            cx.notify();
        }))
        .child(
            div()
                .id("morph-popover-overlay")
                .debug_selector(|| "morph-popover-overlay".to_owned())
                .absolute()
                .bottom(px(34.0))
                .right(px(12.0))
                .w(px(pop_w))
                .max_h(px(max_pop_h))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(morph_card_radius_px(intent)))
                .bg(zone1_overlay_bg_palette(spec, intent))
                .border_1()
                .border_color(rgba8(border))
                .when(shadows_allowed, |el| el.shadow_lg())
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(|_, _, cx| {
                    cx.stop_propagation();
                })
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
                                .rounded(px(chip_r))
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
                        .child(phase_b_line),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child("Backdrop applies on next window open."),
                ),
        )
}

/// Formats a positive nanosecond delta into a compact human-readable ETA.
pub(crate) fn format_duration_remaining(target_ns: i64, now_ns: i64) -> Option<String> {
    let delta_ns = target_ns.checked_sub(now_ns)?;
    if delta_ns <= 0 {
        return None;
    }
    let total_secs = (delta_ns / 1_000_000_000).max(1);
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    if days > 0 {
        Some(format!("{days}d {hours}h"))
    } else if hours > 0 {
        Some(format!("{hours}h {mins}m"))
    } else if mins > 0 {
        Some(format!("{mins}m {secs}s"))
    } else {
        Some(format!("{secs}s"))
    }
}

/// Builds a structured exhaustion summary when no credential pool account is currently available.
pub(crate) fn pool_exhaustion_summary(
    pool: &srx_proto::PoolStatusResp,
    summary: Option<&srx_proto::QuotaSummaryResp>,
    now_ns: i64,
) -> Option<String> {
    if pool.accounts.is_empty() {
        return None;
    }
    let mut quarantined = 0usize;
    let mut cooldown = 0usize;
    let mut reauth = 0usize;
    let mut draining = 0usize;
    let mut exhausted = 0usize;
    let mut earliest_ns: Option<i64> = None;

    for acct in &pool.accounts {
        let acct_windows: Vec<_> = summary
            .map(|s| {
                s.windows
                    .iter()
                    .filter(|w| w.account_fp == acct.account_fp)
                    .collect()
            })
            .unwrap_or_default();
        let all_windows_empty = !acct_windows.is_empty() && acct_windows.iter().all(|w| {
            let req_empty =
                matches!((w.remaining_requests, w.limit_requests), (Some(0), Some(lim)) if lim > 0);
            let tok_empty =
                matches!((w.remaining_tokens, w.limit_tokens), (Some(0), Some(lim)) if lim > 0);
            req_empty || tok_empty
        });

        if acct.status == "active" && !acct.draining && !all_windows_empty {
            return None;
        }
        match acct.status.as_str() {
            "quarantined" => quarantined += 1,
            "cooldown" => cooldown += 1,
            "reauth_required" => reauth += 1,
            _ if acct.draining => draining += 1,
            _ => exhausted += 1,
        }
        if let Some(cd) = acct.cooldown_until_ns
            && cd > now_ns
        {
            earliest_ns = Some(earliest_ns.map_or(cd, |cur| cur.min(cd)));
        }
        for w in acct_windows {
            if let Some(reset) = w.reset_at_ns
                && reset > now_ns
            {
                earliest_ns = Some(earliest_ns.map_or(reset, |cur| cur.min(reset)));
            }
        }
    }

    let mut parts = Vec::new();
    if cooldown > 0 {
        parts.push(format!("{cooldown} cooldown"));
    }
    if quarantined > 0 {
        parts.push(format!("{quarantined} quarantined"));
    }
    if reauth > 0 {
        parts.push(format!("{reauth} re-auth"));
    }
    if draining > 0 {
        parts.push(format!("{draining} draining"));
    }
    if exhausted > 0 {
        parts.push(format!("{exhausted} exhausted"));
    }
    let breakdown = if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    };
    let eta_suffix = earliest_ns
        .and_then(|t| format_duration_remaining(t, now_ns))
        .map(|eta| format!(" · earliest reset in {eta}"))
        .unwrap_or_default();
    Some(format!(
        "All {} accounts unavailable{breakdown}{eta_suffix}",
        pool.accounts.len()
    ))
}

/// Formats trust ring, fault count, reason code, draining flag, and cooldown ETA for one account row.
pub(crate) fn account_fault_summary(acct: &srx_proto::PoolAccountStatusDto, now_ns: i64) -> String {
    let mut parts = vec![
        format!("ring {}", acct.trust_ring),
        format!("faults {}/3", acct.consecutive_faults),
    ];
    if let Some(reason) = acct.reason_code.as_deref()
        && !reason.is_empty()
    {
        parts.push(reason.to_owned());
    }
    if acct.draining {
        parts.push("draining".to_owned());
    }
    if let Some(cd) = acct.cooldown_until_ns
        && let Some(eta) = format_duration_remaining(cd, now_ns)
    {
        parts.push(format!("cooldown {eta}"));
    }
    parts.join(" · ")
}

/// Renders the anchored bottom-right Subscription Quota and Account Pool popover.
pub fn render_quota_popover(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let theme_id = view.shell.theme_ref();
    let intent = view.shell.active_effect_intent();
    let chip_r = morph_chip_radius_px(intent);
    let shadows_allowed = allows_elevation_shadow_for_intent_ref(theme_id, intent);
    let border = zone1_accent_border_ref(theme_id, chrome, intent);
    let live = view.shell.live_state();
    let rev = live
        .quota_summary
        .as_ref()
        .map(|q| q.quota_revision)
        .or_else(|| live.pool_status.as_ref().map(|p| p.quota_revision))
        .unwrap_or(0);
    let sys_now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0);
    let latest_updated_ns = live
        .quota_summary
        .as_ref()
        .into_iter()
        .flat_map(|q| q.windows.iter().map(|w| w.updated_ns))
        .chain(
            live.pool_status
                .as_ref()
                .into_iter()
                .flat_map(|p| p.accounts.iter().map(|a| a.updated_ns)),
        )
        .max()
        .unwrap_or(0);
    let now_ns = sys_now_ns.max(latest_updated_ns);

    let mut win_row = div().flex().flex_row().gap_1();
    for (id, label, key) in [
        ("quota-win-burst", "Burst", "burst"),
        ("quota-win-5h", "5h", "rolling_5h"),
        ("quota-win-7d", "7d", "rolling_7d"),
        ("quota-win-30d", "30d", "rolling_30d"),
    ] {
        let active = view.quota_panel.selected_window == key;
        let win_owned = key.to_owned();
        win_row = win_row.child(
            div()
                .id(id)
                .flex_1()
                .py_1()
                .rounded(px(chip_r))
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
                    this.select_quota_window(&win_owned);
                    cx.notify();
                }))
                .child(label),
        );
    }

    let mut windows_col = div().flex().flex_col().gap_1();
    if let Some(q) = live.quota_summary.as_ref()
        && !q.windows.is_empty()
    {
        let filtered: Vec<_> = q
            .windows
            .iter()
            .filter(|w| w.window_kind == view.quota_panel.selected_window)
            .collect();
        let display_list: Vec<_> = if filtered.is_empty() {
            q.windows.iter().collect()
        } else {
            filtered
        };
        for w in display_list.into_iter().take(6) {
            let pct_txt = match (w.remaining_requests, w.limit_requests) {
                (Some(rem), Some(lim)) if lim > 0 => {
                    let pct = (rem.saturating_mul(100)) / lim;
                    format!("{pct}% ({rem}/{lim})")
                }
                _ => match (w.remaining_tokens, w.limit_tokens) {
                    (Some(rem), Some(lim)) if lim > 0 => {
                        let pct = (rem.saturating_mul(100)) / lim;
                        format!("{pct}% tok")
                    }
                    _ => "tracking".to_owned(),
                },
            };
            let src = match w.source.as_str() {
                "official_header" => "Measured",
                "reconciled" => "Reconciled",
                _ => "Estimated",
            };
            let age_suffix = if view.quota_panel.show_provenance_age {
                format!(" · {}ms", w.staleness_ms)
            } else {
                String::new()
            };
            let reset_suffix = w
                .reset_at_ns
                .and_then(|t| format_duration_remaining(t, now_ns))
                .map(|eta| format!(" · resets in {eta}"))
                .unwrap_or_default();
            let fg = if w.draining {
                chrome.status_warn
            } else {
                chrome.fg_primary
            };
            windows_col = windows_col.child(
                div()
                    .flex()
                    .flex_col()
                    .p_2()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(if w.draining {
                        chrome.status_warn
                    } else {
                        border
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .justify_between()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(fg))
                            .child(format!(
                                "{} · {} ({})",
                                w.provider, w.handle_label, w.account_fp
                            ))
                            .child(pct_txt),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!(
                                "{} · {src}{age_suffix}{reset_suffix}",
                                w.window_kind
                            )),
                    ),
            );
        }
    } else {
        windows_col = windows_col.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No rolling quota windows reported yet."),
        );
    }

    let exhausted_banner = live
        .pool_status
        .as_ref()
        .and_then(|pool| pool_exhaustion_summary(pool, live.quota_summary.as_ref(), now_ns));

    let scope_row = if view.shell.is_kiosk_tv() {
        None
    } else {
        let mut row = div().flex().flex_row().gap_1();
        for (id, scope) in [
            (
                "quota-scope-pin-thread",
                crate::gpui_app::QuotaOverrideScope::PinThread,
            ),
            (
                "quota-scope-next-turn",
                crate::gpui_app::QuotaOverrideScope::NextTurn,
            ),
            (
                "quota-scope-default",
                crate::gpui_app::QuotaOverrideScope::SetDefault,
            ),
        ] {
            let active = view.quota_override_scope == scope;
            row = row.child(
                div()
                    .id(id)
                    .flex_1()
                    .py_1()
                    .px_1()
                    .rounded(px(chip_r))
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
                        chrome.fg_secondary
                    }))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.set_quota_override_scope(scope);
                        cx.notify();
                    }))
                    .child(scope.label()),
            );
        }
        Some(row)
    };

    let mut accounts_col = div().flex().flex_col().gap_1();
    if let Some(pool) = live.pool_status.as_ref()
        && !pool.accounts.is_empty()
    {
        for (idx, acct) in pool.accounts.iter().take(6).enumerate() {
            let status_fg = match acct.status.as_str() {
                "quarantined" => chrome.status_fail,
                "cooldown" | "reauth_required" => chrome.status_warn,
                _ if acct.draining => chrome.status_warn,
                _ => chrome.status_pass,
            };
            let mut row = div()
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(format!(
                            "{} · {} ({})",
                            acct.provider, acct.handle_label, acct.account_fp
                        ))
                        .child(
                            div()
                                .text_color(rgba8(status_fg))
                                .child(acct.status.clone()),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(account_fault_summary(acct, now_ns)),
                );
            if view.shell.is_kiosk_tv() {
                row = row.child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child("Read-only TV kiosk — pool actions disabled."),
                );
            } else {
                let (drain_id, drain_label, drain_action) = if acct.draining {
                    ("undrain", "Undrain", "undrain")
                } else {
                    ("drain", "Drain", "drain")
                };
                let reset_label = if acct.status != "active" || acct.consecutive_faults > 0 {
                    "Test & Restore"
                } else {
                    "Reset"
                };
                let switch_label = view.quota_override_scope.short_label();
                let mut btns = div().flex().flex_row().gap_1();
                for (act_id, label, action) in [
                    (drain_id, drain_label, drain_action),
                    ("reset", reset_label, "reset"),
                ] {
                    let prov = acct.provider.clone();
                    let fp = acct.account_fp.clone();
                    let act = action.to_owned();
                    btns = btns.child(
                        div()
                            .id(SharedString::from(format!("btn-pool-{act_id}-{idx}")))
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_canvas))
                            .border_1()
                            .border_color(rgba8(border))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.run_quota_pool_action(&act, &prov, &fp);
                                cx.notify();
                            }))
                            .child(label),
                    );
                }
                let prov = acct.provider.clone();
                let fp = acct.account_fp.clone();
                btns = btns.child(
                    div()
                        .id(SharedString::from(format!("btn-pool-switch-{idx}")))
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.accent_primary))
                        .border_1()
                        .border_color(rgba8(border))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_on_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.run_scoped_quota_switch(&prov, &fp);
                            cx.notify();
                        }))
                        .child(switch_label),
                );
                row = row.child(btns);
            }
            accounts_col = accounts_col.child(row);
        }
    } else {
        accounts_col = accounts_col.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No credential pool accounts registered."),
        );
    }

    let (viewport_w, viewport_h) = view.viewport_size_px();
    let pop_w = 380.0_f32.min((viewport_w - 24.0).max(240.0));
    let max_pop_h = (viewport_h - 48.0).max(180.0);

    div()
        .id("quota-popover-scrim")
        .debug_selector(|| "quota-popover-scrim".to_owned())
        .absolute()
        .inset_0()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(cx.listener(|this, _, _, cx| {
            this.close_overlays();
            cx.notify();
        }))
        .child(
            div()
                .id("quota-popover-overlay")
                .debug_selector(|| "quota-popover-overlay".to_owned())
                .absolute()
                .bottom(px(34.0))
                .right(px(12.0))
                .w(px(pop_w))
                .max_h(px(max_pop_h))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(morph_card_radius_px(intent)))
                .bg(zone1_overlay_bg_palette(spec, intent))
                .border_1()
                .border_color(rgba8(border))
                .when(shadows_allowed, |el| el.shadow_lg())
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(|_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgba8(chrome.fg_primary))
                                        .child("Subscription Quota & Pool"),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .child(format!("rev {rev}")),
                                ),
                        )
                        .child(
                            div()
                                .id("btn-quota-popover-close")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.close_overlays();
                                    cx.notify();
                                }))
                                .child(icon("x", 13.0, chrome.fg_muted)),
                        ),
                )
                .child(win_row)
                .child(windows_col)
                .when_some(exhausted_banner, |el, msg| {
                    el.child(
                        div()
                            .id("quota-exhausted-banner")
                            .p_2()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(chrome.status_fail))
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgba8(chrome.status_warn))
                            .child(msg),
                    )
                })
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_secondary))
                        .child("Account Pool"),
                )
                .when_some(scope_row, |el, row| el.child(row))
                .child(accounts_col),
        )
}

/// Renders the read-only Sovereign Identity detail popover anchored bottom-right.
pub fn render_identity_popover(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let theme_id = view.shell.theme_ref();
    let intent = view.shell.active_effect_intent();
    let chip_r = morph_chip_radius_px(intent);
    let shadows_allowed = allows_elevation_shadow_for_intent_ref(theme_id, intent);
    let border = zone1_accent_border_ref(theme_id, chrome, intent);
    let lines = view.shell.identity_detail_lines();

    let mut rows = div().flex().flex_col().gap_1();
    for line in lines {
        rows = rows.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_secondary))
                .child(line),
        );
    }

    let (viewport_w, viewport_h) = view.viewport_size_px();
    let pop_w = 380.0_f32.min((viewport_w - 24.0).max(240.0));
    let max_pop_h = (viewport_h - 48.0).max(160.0);

    div()
        .id("identity-popover-scrim")
        .debug_selector(|| "identity-popover-scrim".to_owned())
        .absolute()
        .inset_0()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(cx.listener(|this, _, _, cx| {
            this.close_overlays();
            cx.notify();
        }))
        .child(
            div()
                .id("identity-popover-overlay")
                .debug_selector(|| "identity-popover-overlay".to_owned())
                .absolute()
                .bottom(px(34.0))
                .right(px(12.0))
                .w(px(pop_w))
                .max_h(px(max_pop_h))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(morph_card_radius_px(intent)))
                .bg(zone1_overlay_bg_palette(spec, intent))
                .border_1()
                .border_color(rgba8(border))
                .when(shadows_allowed, |el| el.shadow_lg())
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(|_, _, cx| cx.stop_propagation())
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
                                .child("Sharbh Identity (Read-Only)"),
                        )
                        .child(
                            div()
                                .id("btn-identity-popover-close")
                                .px_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.close_overlays();
                                    cx.notify();
                                }))
                                .child(icon("x", 13.0, chrome.fg_muted)),
                        ),
                )
                .child(rows),
        )
}
