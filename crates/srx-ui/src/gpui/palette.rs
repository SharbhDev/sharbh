//! Progressive-disclosure `Cmd+K` Command Palette and `Settings` modal overlays.

use crate::fonts::default_sidecar_font_dirs;
use crate::gpui::assets::icon;
use crate::gpui::tokens::{
    UiDensity, allows_elevation_shadow_for_intent_ref, morph_card_radius_px, morph_chip_radius_px,
    rgba8, surface_divider_ref, surface_overlay_hairline_ref, zone1_overlay_bg_palette,
};
use crate::gpui::widgets::{ModalConfig, SrxTextInput, render_clamped_modal};
use crate::gpui_app::{MainStageOverlay, SettingsSection, SharbhDesktopView};
use crate::security::DropPasteGuard;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_kit::{BackdropMode, ModalLayoutModel};
use srx_proto::FidelityProfile;
use std::cell::Cell;
use std::rc::Rc;

/// Renders the centered `Cmd+K` Command Palette overlay.
pub fn render_palette(
    view: &SharbhDesktopView,
    viewport_w: u32,
    viewport_h: u32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let intent = view.shell.active_effect_intent();
    let row_r = morph_card_radius_px(intent).min(8.0);
    let dm = view.effective_density_metrics();
    let shadows_allowed = allows_elevation_shadow_for_intent_ref(theme_id, intent);
    let hc = theme_id.is_high_contrast();
    let pal_display = view.ime_state.display_with_preedit(&view.palette_query);
    let entries = view.filtered_palette_entries();

    let mut list = div()
        .id("palette-list-scroll")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .gap(px((dm.item_gap_px / 2).max(2) as f32))
        .p(px(dm.item_gap_px as f32));
    let start = view.palette_selected.saturating_sub(9);
    for (idx, (label, hint, glyph)) in entries.iter().enumerate().skip(start).take(10) {
        let is_sel = idx == view.palette_selected;
        list = list.child(
            div()
                .id(SharedString::from(format!("pal-item-{idx}")))
                .debug_selector(move || format!("pal-item-{idx}"))
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_3()
                .py_1p5()
                .rounded(px(row_r))
                .when(is_sel, |el| el.bg(rgba8(chrome.bg_selection)))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_sm()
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
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(hint.clone()),
                ),
        );
    }

    let guard = DropPasteGuard::new();
    let header = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .px_4()
        .py_3()
        .when(hc, |el| {
            el.border_b_1().border_color(rgba8(chrome.border_default))
        })
        .child(icon("search", 14.0, chrome.accent_primary))
        .child(
            div().flex_1().min_w_0().text_sm().child(
                SrxTextInput {
                    id: "palette-query",
                    guard: &guard,
                    text: &pal_display,
                    placeholder: "Type a command or file name...",
                    focused: true,
                    fg: rgba8(chrome.fg_primary),
                    muted: rgba8(chrome.fg_muted),
                    caret_bg: rgba8(chrome.accent_primary),
                    bounds_slot: view.ime_state.bounds_cell(),
                }
                .render(),
            ),
        )
        .child(
            div()
                .px_1p5()
                .py_0p5()
                .rounded(px(4.0))
                .bg(rgba8(chrome.bg_recessed))
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("ESC"),
        );

    render_clamped_modal(
        ModalConfig {
            id: "palette",
            card_selector: Some("palette-card"),
            layout: ModalLayoutModel {
                desired_w: 560,
                desired_h: 460,
                margin_px: 16,
                dismissible_by_scrim: true,
            },
            viewport_w,
            viewport_h,
            bg: zone1_overlay_bg_palette(spec, intent),
            border: surface_overlay_hairline_ref(theme_id, chrome),
            border_px: if hc { 2.0 } else { 1.0 },
            radius_px: morph_card_radius_px(intent),
            shadow: shadows_allowed,
            top_padding_px: Some(28.0),
            fixed_height: false,
            body_scrollable: false,
            on_dismiss: Some("palette"),
        },
        header.into_any_element(),
        list.into_any_element(),
        cx.listener(|this, _, _, cx| {
            this.close_overlays();
            cx.notify();
        }),
    )
}

/// Renders the centered floating Sublime Goto Anything overlay (`Cmd+P`, `Cmd+R`, `Ctrl+G`, `#`).
pub fn render_goto_anything(
    view: &SharbhDesktopView,
    viewport_w: u32,
    viewport_h: u32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let intent = view.shell.active_effect_intent();
    let row_r = morph_card_radius_px(intent).min(8.0);
    let dm = view.effective_density_metrics();
    let shadows_allowed = allows_elevation_shadow_for_intent_ref(theme_id, intent);
    let hc = theme_id.is_high_contrast();
    let query_display = view
        .ime_state
        .display_with_preedit(&view.workspace.quick_open_query);
    let items = view.goto_anything_items(32);

    let mut list = div()
        .id("goto-anything-list")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .gap(px((dm.item_gap_px / 2).max(2) as f32))
        .p(px(dm.item_gap_px as f32));
    if items.is_empty() {
        list = list.child(
            div()
                .px_3()
                .py_2()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No matching files, symbols, or lines."),
        );
    } else {
        let clamped_sel = view.quick_open_selected.min(items.len().saturating_sub(1));
        let start = clamped_sel.saturating_sub(11);
        for (idx, item) in items.iter().enumerate().skip(start).take(12) {
            let is_sel = idx == clamped_sel;
            list = list.child(
                div()
                    .id(SharedString::from(format!("goto-item-{idx}")))
                    .debug_selector(move || format!("goto-item-{idx}"))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_3()
                    .py_1p5()
                    .rounded(px(row_r))
                    .when(is_sel, |el| el.bg(rgba8(chrome.bg_selection)))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_sm()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let res = this.execute_goto_anything_index(idx, true);
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .min_w_0()
                            .gap_2()
                            .child(icon(
                                item.icon,
                                13.0,
                                if is_sel {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_muted
                                },
                            ))
                            .child(
                                div()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child(item.label.clone()),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(item.hint.clone()),
                    ),
            );
        }
    }

    let guard = DropPasteGuard::new();
    let header = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .px_4()
        .py_3()
        .when(hc, |el| {
            el.border_b_1().border_color(rgba8(chrome.border_default))
        })
        .child(icon("search", 14.0, chrome.accent_primary))
        .child(
            div().flex_1().min_w_0().text_sm().child(
                SrxTextInput {
                    id: "goto-anything-query",
                    guard: &guard,
                    text: &query_display,
                    placeholder: "Goto Anything: file, @symbol, :line, #word...",
                    focused: true,
                    fg: rgba8(chrome.fg_primary),
                    muted: rgba8(chrome.fg_muted),
                    caret_bg: rgba8(chrome.accent_primary),
                    bounds_slot: view.ime_state.bounds_cell(),
                }
                .render(),
            ),
        )
        .child(
            div()
                .px_1p5()
                .py_0p5()
                .rounded(px(4.0))
                .bg(rgba8(chrome.bg_recessed))
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("ESC"),
        );

    render_clamped_modal(
        ModalConfig {
            id: "goto-anything",
            card_selector: Some("goto-anything-card"),
            layout: ModalLayoutModel {
                desired_w: 580,
                desired_h: 440,
                margin_px: 16,
                dismissible_by_scrim: true,
            },
            viewport_w,
            viewport_h,
            bg: zone1_overlay_bg_palette(spec, intent),
            border: surface_overlay_hairline_ref(theme_id, chrome),
            border_px: if hc { 2.0 } else { 1.0 },
            radius_px: morph_card_radius_px(intent),
            shadow: shadows_allowed,
            top_padding_px: Some(28.0),
            fixed_height: false,
            body_scrollable: false,
            on_dismiss: Some("goto-anything"),
        },
        header.into_any_element(),
        list.into_any_element(),
        cx.listener(|this, _, _, cx| {
            this.active_input = crate::gpui_app::InputTarget::None;
            this.quick_open_selected = 0;
            cx.notify();
        }),
    )
}

/// Renders the `Settings` modal containing themes, fonts, CVD, pairing, diagnostics, and report.
pub fn render_settings(
    view: &SharbhDesktopView,
    viewport_w: u32,
    viewport_h: u32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = crate::gpui::tokens::surface_divider_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent).min(10.0);
    let chip_r = morph_chip_radius_px(intent);
    let dm = view.effective_density_metrics();
    let shadows_allowed = allows_elevation_shadow_for_intent_ref(theme_id, intent);
    let hc = theme_id.is_high_contrast();
    let kiosk = view.shell.is_kiosk_tv();
    let ctrl_style = crate::gpui::widgets::ControlStyle::from_chrome(chrome, card_r, hc, kiosk)
        .with_focus_modality(view.shell.focus_modality);
    let sections: [(SettingsSection, &str); 11] = [
        (SettingsSection::Appearance, "Appearance"),
        (SettingsSection::Editor, "Editor"),
        (SettingsSection::Agent, "Agent"),
        (SettingsSection::OpenCode, "OpenCode"),
        (SettingsSection::Plugins, "Plugins"),
        (SettingsSection::Keybindings, "Keybindings"),
        (SettingsSection::ProfilesTrust, "Profiles & Trust"),
        (SettingsSection::ImportVsCode, "Import VS Code"),
        (SettingsSection::Pairing, "Pairing"),
        (SettingsSection::Diagnostics, "Diagnostics"),
        (SettingsSection::Report, "Report"),
    ];

    let mut nav = div()
        .id("settings-nav-scroll")
        .flex()
        .flex_col()
        .flex_shrink_0()
        .min_h_0()
        .overflow_y_scroll()
        .gap_0p5()
        .w(px(160.0))
        .p_2()
        .bg(rgba8(chrome.bg_recessed))
        .when(hc, |el| el.border_r_1().border_color(rgba8(border)));
    for (sec, label) in sections {
        let active = view.settings_section == sec;
        nav = nav.child(
            div()
                .id(SharedString::from(format!("set-sec-{label}")))
                .debug_selector(move || format!("set-sec-{label}"))
                .px_2p5()
                .py_1p5()
                .rounded(px(card_r))
                .when(active, |el| el.bg(rgba8(chrome.bg_selection)))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .when(active, |el| el.font_weight(FontWeight::MEDIUM))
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
                let badge = srx_kit::sync_scope_badge(srx_kit::setting_sync_scope(sec, key));
                results = results.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .p_2()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .when(hc, |el| el.border_1().border_color(rgba8(border)))
                        .text_xs()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_color(rgba8(chrome.fg_primary))
                                        .child(format!("{sec:?} · {key}")),
                                )
                                .child(div().text_color(rgba8(chrome.fg_muted)).child(badge)),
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
                            .bg(rgba8(chrome.bg_canvas))
                            .when(hc, |el| el.border_1().border_color(rgba8(border)))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .when(!kiosk, |el| {
                                el.cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.execute_palette_action(cmd);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                            })
                            .child(label),
                    );
                }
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
                        crate::gpui::widgets::render_toggle_div(
                            "settings-modified",
                            &srx_kit::ToggleModel::checkbox(
                                3,
                                "Modified Only",
                                view.settings_modified_only,
                            ),
                            &ctrl_style,
                        )
                        .id("set-toggle-modified")
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.toggle_settings_modified_only();
                            cx.notify();
                        })),
                    )
                    .child(
                        crate::gpui::widgets::render_toggle_div(
                            "settings-raw",
                            &srx_kit::ToggleModel::checkbox(4, "Raw View", view.settings_raw_view),
                            &ctrl_style,
                        )
                        .id("set-toggle-raw")
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.toggle_settings_raw_view();
                            cx.notify();
                        })),
                    );
                let mut schema_rows = div().flex().flex_col().gap_1();
                for (idx, item) in view
                    .shell
                    .ide()
                    .settings_search
                    .search("")
                    .into_iter()
                    .enumerate()
                {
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
                    let label = if view.settings_raw_view {
                        format!("{key_owned}: {cur_bool}")
                    } else {
                        item.title.clone()
                    };
                    let mut toggle_model =
                        srx_kit::ToggleModel::switch((idx + 10) as u64, label, cur_bool)
                            .with_disabled(kiosk || item.security_sensitive);
                    if item.security_sensitive {
                        toggle_model = toggle_model.with_detail("locked");
                    }
                    schema_rows = schema_rows.child(
                        crate::gpui::widgets::render_toggle_div(
                            format!("ide-setting-{}", item.key),
                            &toggle_model,
                            &ctrl_style,
                        )
                        .id(SharedString::from(format!("set-item-{}", item.key)))
                        .justify_between()
                        .text_xs()
                        .when(!kiosk, |el| {
                            el.cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.set_ide_setting_bool(&key_owned, !cur_bool);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                        }),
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
                                    .bg(rgba8(chrome.bg_canvas))
                                    .when(hc, |el| el.border_1().border_color(rgba8(border)))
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
                                    .bg(rgba8(chrome.bg_canvas))
                                    .when(hc, |el| el.border_1().border_color(rgba8(border)))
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
                                    .bg(rgba8(chrome.bg_canvas))
                                    .when(hc, |el| el.border_1().border_color(rgba8(border)))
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
                                    .bg(rgba8(chrome.bg_canvas))
                                    .when(hc, |el| el.border_1().border_color(rgba8(border)))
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
                                    .id("set-zed-project-panel-dock")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_canvas))
                                    .when(hc, |el| el.border_1().border_color(rgba8(border)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "zed: toggle project panel dock",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child(format!(
                                        "File Tree: {}",
                                        view.zed_delta.settings.project_panel_dock.label()
                                    )),
                            )
                            .child(
                                div()
                                    .id("set-zed-tab-size")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_canvas))
                                    .when(hc, |el| el.border_1().border_color(rgba8(border)))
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
                                    .bg(rgba8(chrome.bg_canvas))
                                    .when(hc, |el| el.border_1().border_color(rgba8(border)))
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
                    .child(
                        div()
                            .id("set-prangri-editor-font-size")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.step_editor_font_size();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_numeric_stepper_div(
                                "editor-font-size",
                                &view.settings_desk.prangri.editor_font_stepper,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-editor-eol-mode")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.cycle_editor_eol_mode();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_segmented_control_div(
                                "editor-eol-mode",
                                &view.settings_desk.prangri.editor_eol_mode,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-editor-split")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .nudge_editor_split_divider(kiosk)
                                {
                                    cx.notify();
                                }
                            }))
                            .child({
                                let divider = view
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .editor_split_divider
                                    .clone()
                                    .with_disabled(kiosk);
                                crate::gpui::widgets::render_split_divider_div(
                                    "editor-pane-ratio",
                                    &divider,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-editor-cmd")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings_desk.prangri.activate_editor_command();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_command_bar_div(
                                "editor-quick-actions",
                                &view.settings_desk.prangri.editor_command_bar,
                                4,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-editor-bento")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.extra.step_editor_bento();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_bento_grid_div(
                                "editor-feature-bento",
                                &view.settings_desk.prangri.extra.editor_feature_bento,
                                &ctrl_style,
                            )),
                    )
                    .into_any_element()
            }
            SettingsSection::Agent => div()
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
                                this.settings_desk.model.default_thread_provider = next.to_owned();
                                this.status_message = format!("Default thread provider: {next}");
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
                                        this.status_message = format!("Default thread env: {next}");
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
                                        this.status_message = format!("Prompt delivery: {next}");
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
                                            !this.settings_desk.model.t3_untrusted_hooks_blocked;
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
                                .id("set-roam-all-things")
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
                                        this.settings_desk.model.roam_show_all_things =
                                            !this.settings_desk.model.roam_show_all_things;
                                        this.roam.workspace.show_all_things =
                                            this.settings_desk.model.roam_show_all_things;
                                        this.persist_settings_to_daemon();
                                        this.refresh_roam_from_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam All Things: {}",
                                    if view.settings_desk.model.roam_show_all_things {
                                        "Shown"
                                    } else {
                                        "Content First"
                                    }
                                )),
                        )
                        .child(
                            div()
                                .id("set-roam-widgets-sandbox")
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
                                        this.settings_desk.model.roam_widgets_sandbox_only =
                                            !this.settings_desk.model.roam_widgets_sandbox_only;
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam Widgets Sandbox: {}",
                                    if view.settings_desk.model.roam_widgets_sandbox_only {
                                        "Strict (0 B JS)"
                                    } else {
                                        "Relaxed"
                                    }
                                )),
                        )
                        .child(
                            div()
                                .id("set-roam-start-app")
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
                                        this.settings_desk.model.roam_start_app =
                                            if this.settings_desk.model.roam_start_app == "home" {
                                                "coding".to_owned()
                                            } else {
                                                "home".to_owned()
                                            };
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam Start App: {}",
                                    view.settings_desk.model.roam_start_app
                                )),
                        )
                        .child(
                            div()
                                .id("set-roam-chat-mode")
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
                                        let (mode_str, chat_mode) = match this
                                            .settings_desk
                                            .model
                                            .roam_chat_mode_default
                                            .as_str()
                                        {
                                            "auto" => ("people", srx_proto::RoamChatMode::People),
                                            "people" => ("agent", srx_proto::RoamChatMode::Agent),
                                            _ => ("auto", srx_proto::RoamChatMode::Auto),
                                        };
                                        this.settings_desk.model.roam_chat_mode_default =
                                            mode_str.to_owned();
                                        this.roam.set_chat_mode(chat_mode);
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam Chat Mode: {}",
                                    view.settings_desk.model.roam_chat_mode_default
                                )),
                        )
                        .child(
                            div()
                                .id("set-roam-place-inherit")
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
                                        this.settings_desk.model.roam_place_inherit_default =
                                            !this.settings_desk.model.roam_place_inherit_default;
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam Inherit Things: {}",
                                    if view.settings_desk.model.roam_place_inherit_default {
                                        "On"
                                    } else {
                                        "Off"
                                    }
                                )),
                        )
                        .child(
                            div()
                                .id("set-roam-a2a")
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
                                        this.settings_desk.model.roam_a2a_enabled =
                                            !this.settings_desk.model.roam_a2a_enabled;
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam A2A: {}",
                                    if view.settings_desk.model.roam_a2a_enabled {
                                        "Enabled"
                                    } else {
                                        "Off (Fail-Closed)"
                                    }
                                )),
                        )
                        .child(
                            div()
                                .id("set-roam-canvas-follow")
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
                                        this.settings_desk.model.roam_canvas_follow_enabled =
                                            !this.settings_desk.model.roam_canvas_follow_enabled;
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam Canvas Follow: {}",
                                    if view.settings_desk.model.roam_canvas_follow_enabled {
                                        "On"
                                    } else {
                                        "Off"
                                    }
                                )),
                        )
                        .child(
                            div()
                                .id("set-roam-detail-level")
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
                                        let cur =
                                            this.settings_desk.model.roam_transcript_detail_level;
                                        this.settings_desk.model.roam_transcript_detail_level =
                                            if cur >= 4 { 1 } else { cur.saturating_add(1) };
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam Detail Level: {}",
                                    view.settings_desk.model.roam_transcript_detail_level
                                )),
                        )
                        .child(
                            div()
                                .id("set-roam-text-zoom")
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
                                        this.settings_desk.model.roam_text_zoom_pct =
                                            match this.settings_desk.model.roam_text_zoom_pct {
                                                75 => 100,
                                                100 => 125,
                                                125 => 150,
                                                150 => 175,
                                                _ => 75,
                                            };
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam Text Zoom: {}%",
                                    view.settings_desk.model.roam_text_zoom_pct
                                )),
                        )
                        .child(
                            div()
                                .id("set-roam-backup-target")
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
                                        this.settings_desk.model.roam_backup_target = match this
                                            .settings_desk
                                            .model
                                            .roam_backup_target
                                            .as_str()
                                        {
                                            "disabled" => "local_dir",
                                            "local_dir" => "relay_encrypted",
                                            _ => "disabled",
                                        }
                                        .to_owned();
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam Backup Target: {}",
                                    view.settings_desk.model.roam_backup_target
                                )),
                        )
                        .child(
                            div()
                                .id("set-roam-onboarding-completed")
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
                                        this.settings_desk.model.roam_onboarding_completed =
                                            !this.settings_desk.model.roam_onboarding_completed;
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Roam Onboarding: {}",
                                    if view.settings_desk.model.roam_onboarding_completed {
                                        "Done"
                                    } else {
                                        "Pending"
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
                                .id("set-ag-work-mode")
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
                                        this.settings_desk.model.work_mode =
                                            if this.settings_desk.model.work_mode
                                                == "knowledge_work"
                                            {
                                                "software_engineering".to_owned()
                                            } else {
                                                "knowledge_work".to_owned()
                                            };
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Work Mode: {}",
                                    if view.settings_desk.model.work_mode == "knowledge_work" {
                                        "Knowledge Work"
                                    } else {
                                        "Software Engineering"
                                    }
                                )),
                        )
                        .child(
                            div()
                                .id("set-ag-browser-tab-muted")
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
                                        this.settings_desk.model.browser_tab_muted =
                                            !this.settings_desk.model.browser_tab_muted;
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Browser Tab Audio: {}",
                                    if view.settings_desk.model.browser_tab_muted {
                                        "Muted"
                                    } else {
                                        "On"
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
                                        let next = match this.settings_desk.model.control_plane_port
                                        {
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
                                        this.settings_desk.model.control_plane_port_offset = next;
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
                                        this.settings_desk.model.require_approval_for_new_devices =
                                            !this
                                                .settings_desk
                                                .model
                                                .require_approval_for_new_devices;
                                        this.persist_settings_to_daemon();
                                        cx.notify();
                                    }
                                }))
                                .child(format!(
                                    "Device Approval: {}",
                                    if view.settings_desk.model.require_approval_for_new_devices {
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
                .child(
                    div()
                        .id("set-prangri-agent-board")
                        .text_xs()
                        .min_w_0()
                        .w_full()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.settings_desk.prangri.advance_agent_board_card() {
                                cx.notify();
                            }
                        }))
                        .child(crate::gpui::widgets::render_kanban_board_div(
                            "agent-task-board",
                            &view.settings_desk.prangri.agent_task_board,
                            3,
                            &ctrl_style,
                        )),
                )
                .child(
                    div()
                        .id("set-prangri-agent-brief")
                        .text_xs()
                        .min_w_0()
                        .w_full()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.settings_desk.prangri.extra.scroll_agent_policy_brief();
                            cx.notify();
                        }))
                        .child(crate::gpui::widgets::render_markdown_viewer_div(
                            "agent-policy-brief",
                            &view.settings_desk.prangri.extra.agent_policy_brief,
                            4,
                            &ctrl_style,
                        )),
                )
                .child(
                    div()
                        .id("set-prangri-agent-cta")
                        .text_xs()
                        .min_w_0()
                        .w_full()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.settings_desk.prangri.extra.toggle_agent_cta_action();
                            cx.notify();
                        }))
                        .child(crate::gpui::widgets::render_island_cta_card_div(
                            "agent-island-cta",
                            &view.settings_desk.prangri.extra.agent_island_cta,
                            &ctrl_style,
                        )),
                )
                .into_any_element(),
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
                            chrome.bg_recessed
                        }))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .when(active, |el| el.font_weight(FontWeight::MEDIUM))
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
                let active_builtin = match active_ref {
                    srx_icons::community::ThemeRef::Builtin(id) => id,
                    srx_icons::community::ThemeRef::Community(_) => {
                        srx_icons::theme::ThemeId::SharbhDark
                    }
                };
                let mut theme_picker = srx_kit::ThemePickerModel::new(
                    1,
                    "Active Theme",
                    active_builtin,
                    view.shell.is_cvd_safe(),
                );
                let polarity = match view.zed_delta.settings.theme.mode {
                    srx_kit::ZedThemeMode::System => srx_kit::ThemePolarityMode::System,
                    srx_kit::ZedThemeMode::Light => srx_kit::ThemePolarityMode::Light,
                    srx_kit::ZedThemeMode::Dark => srx_kit::ThemePolarityMode::Dark,
                };
                theme_picker.set_polarity(polarity);
                let cvd_toggle =
                    srx_kit::ToggleModel::switch(2, "CVD-Safe Palette", view.shell.is_cvd_safe());
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        crate::gpui::widgets::render_theme_picker_div(
                            "settings-appearance",
                            &theme_picker,
                            &ctrl_style,
                        )
                        .text_xs(),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                crate::gpui::widgets::render_toggle_div(
                                    "cvd-safe",
                                    &cvd_toggle,
                                    &ctrl_style,
                                )
                                .id("set-toggle-cvd")
                                .text_xs()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_cvd_safe();
                                    cx.notify();
                                })),
                            )
                            .child(
                                div()
                                    .id("set-zed-theme-mode")
                                    .px_3()
                                    .py_1()
                                    .rounded(px(card_r))
                                    .bg(rgba8(chrome.bg_canvas))
                                    .when(hc, |el| el.border_1().border_color(rgba8(border)))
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
                            ),
                    )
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
                    .child(
                        div()
                            .id("set-prangri-scrim-range")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.settings_desk.prangri.step_scrim_range() {
                                    cx.notify();
                                }
                            }))
                            .child(crate::gpui::widgets::render_range_slider_div(
                                "appearance-scrim-range",
                                &view.settings_desk.prangri.scrim_range,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-font-preset")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.cycle_font_preset();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_combobox_div(
                                "appearance-font-family",
                                &view.settings_desk.prangri.font_preset_combo,
                                4,
                                view.approval_capsule_open,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-appearance-hint")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.extra.toggle_appearance_hint();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_tooltip_popover_div(
                                "appearance-hint",
                                &view.settings_desk.prangri.extra.appearance_hint_tip,
                                view.approval_capsule_open,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-accent-swatches")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.cycle_accent_swatch();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_color_swatch_picker_div(
                                "appearance-accent-swatches",
                                &view.settings_desk.prangri.accent_swatches,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-token-notes")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings_desk.prangri.toggle_token_notes();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_collapsible_section_div(
                                "appearance-token-notes",
                                &view.settings_desk.prangri.token_notes,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-contrast-band")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings_desk.prangri.step_contrast_band();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_dual_range_slider_div(
                                "appearance-contrast-band",
                                &view.settings_desk.prangri.contrast_band,
                                &ctrl_style,
                            )),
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
                            .bg(rgba8(chrome.bg_canvas))
                            .when(hc, |el| el.border_1().border_color(rgba8(border)))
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
                    .when(!kiosk, |el| {
                        let pair_qr_uri = view.oc.last_pair_qr_uri.clone();
                        el.child(
                            div()
                                .id("set-pair-generate-qr")
                                .debug_selector(|| "set-pair-generate-qr".to_owned())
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
                                    this.oc_create_pair_qr();
                                    cx.notify();
                                }))
                                .child("Generate Mobile Pair QR"),
                        )
                        .when_some(pair_qr_uri, |card_el, uri| {
                            let rows =
                                crate::opencode_desk::OpenCodeDeskState::pairing_qr_rows(&uri);
                            let mut matrix = div()
                                .id("set-pair-qr-matrix")
                                .debug_selector(|| "set-pair-qr-matrix".to_owned())
                                .flex()
                                .flex_col()
                                .min_w_0()
                                .overflow_x_hidden();
                            for row in rows {
                                matrix = matrix.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_primary))
                                        .child(row),
                                );
                            }
                            card_el.child(
                                div()
                                    .id("set-pair-qr-card")
                                    .debug_selector(|| "set-pair-qr-card".to_owned())
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .min_w_0()
                                    .overflow_x_hidden()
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
                                            .gap_2()
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .child("MOBILE PAIRING QR"),
                                            )
                                            .child(
                                                div()
                                                    .id("set-pair-qr-dismiss")
                                                    .debug_selector(|| {
                                                        "set-pair-qr-dismiss".to_owned()
                                                    })
                                                    .px_2()
                                                    .py_0p5()
                                                    .rounded(px(chip_r))
                                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.oc.last_pair_qr_uri = None;
                                                        cx.notify();
                                                    }))
                                                    .child("Dismiss"),
                                            ),
                                    )
                                    .child(matrix)
                                    .child(
                                        div()
                                            .id("set-pair-qr-uri")
                                            .debug_selector(|| "set-pair-qr-uri".to_owned())
                                            .min_w_0()
                                            .overflow_x_hidden()
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_secondary))
                                            .child(uri),
                                    ),
                            )
                        })
                    })
                    .child(dev_list)
                    .child(
                        div()
                            .id("set-prangri-pairing-expiry")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this.settings_desk.prangri.step_pairing_expiry_day(kiosk) {
                                    cx.notify();
                                }
                            }))
                            .child({
                                let expiry = view
                                    .settings_desk
                                    .prangri
                                    .pairing_expiry_date
                                    .clone()
                                    .with_disabled(kiosk);
                                crate::gpui::widgets::render_calendar_grid_div(
                                    "pairing-expiry-date",
                                    &expiry,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-pairing-cutoff")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this.settings_desk.prangri.step_pairing_cutoff_time(kiosk) {
                                    cx.notify();
                                }
                            }))
                            .child({
                                let cutoff = view
                                    .settings_desk
                                    .prangri
                                    .pairing_cutoff_time
                                    .clone()
                                    .with_disabled(kiosk);
                                crate::gpui::widgets::render_time_input_div(
                                    "pairing-window-cutoff",
                                    &cutoff,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-pairing-pin")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .step_pairing_pin_digit(kiosk)
                                {
                                    cx.notify();
                                }
                            }))
                            .child({
                                let pin = view
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .pairing_verify_code
                                    .clone()
                                    .with_disabled(kiosk);
                                crate::gpui::widgets::render_pin_code_input_div(
                                    "pairing-verify-code",
                                    &pin,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-pairing-token")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let k = this.shell.is_kiosk_tv();
                                this.settings_desk.prangri.activate_pairing_token(k);
                                cx.notify();
                            }))
                            .child({
                                let chip = view
                                    .settings_desk
                                    .prangri
                                    .pairing_token
                                    .clone()
                                    .with_disabled(kiosk);
                                crate::gpui::widgets::render_copyable_code_chip_div(
                                    "pairing-token-chip",
                                    &chip,
                                    &ctrl_style,
                                )
                            }),
                    )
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
                let guide = srx_kit::AccordionGroupModel::new(
                    1,
                    "Plugin Posture",
                    vec![
                        srx_kit::AccordionSection::new(
                            1,
                            "Runtime Posture",
                            format!(
                                "Safe Mode: {}  ·  Installed: {}  ·  Active UI Slots: {}",
                                if live.plugins_safe_mode { "ON" } else { "OFF" },
                                live.plugins.len(),
                                valid_slots
                            ),
                            true,
                        ),
                        srx_kit::AccordionSection::new(
                            2,
                            "CLI Commands",
                            "srx plugin install <ref> · approve <id> · doctor",
                            true,
                        ),
                    ],
                    true,
                );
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
                    .child(div().text_xs().min_w_0().w_full().child(
                        crate::gpui::widgets::render_accordion_group(
                            "settings-plugins-guide",
                            &guide,
                            &ctrl_style,
                        ),
                    ))
                    .child(
                        div()
                            .id("set-prangri-plugin-chips")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this
                                    .settings_desk
                                    .prangri
                                    .toggle_next_plugin_capability(kiosk)
                                    .is_some()
                                {
                                    cx.notify();
                                }
                            }))
                            .child(crate::gpui::widgets::render_chip_group_div(
                                "plugin-capabilities",
                                &view.settings_desk.prangri.plugin_capabilities,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-plugin-menu")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .step_plugin_quick_menu()
                                    .is_some()
                                {
                                    cx.notify();
                                }
                            }))
                            .child(crate::gpui::widgets::render_context_menu_div(
                                "plugin-quick-actions",
                                &view.settings_desk.prangri.extra.plugin_quick_menu,
                                view.approval_capsule_open,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-plugins-empty")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .toggle_plugins_empty_focus(kiosk)
                                {
                                    cx.notify();
                                }
                            }))
                            .child({
                                let empty_plugins = view
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .plugins_empty_card
                                    .clone()
                                    .with_action_disabled(kiosk);
                                crate::gpui::widgets::render_empty_state_card_div(
                                    "plugins-catalog",
                                    &empty_plugins,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-trust-rating")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this
                                    .settings_desk
                                    .prangri
                                    .cycle_publisher_trust_rating(kiosk)
                                {
                                    cx.notify();
                                }
                            }))
                            .child({
                                let trust_rating = view
                                    .settings_desk
                                    .prangri
                                    .publisher_trust_rating
                                    .clone()
                                    .with_read_only(kiosk);
                                crate::gpui::widgets::render_rating_control_div(
                                    "plugins-trust-score",
                                    &trust_rating,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-plugin-tags")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .cycle_plugin_capability_tag(kiosk)
                                {
                                    cx.notify();
                                }
                            }))
                            .child({
                                let tags = view
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .plugin_capability_tags
                                    .clone()
                                    .with_disabled(kiosk);
                                crate::gpui::widgets::render_tag_input_div(
                                    "plugins-capability-tags",
                                    &tags,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-cap-shuttle")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let k = this.shell.is_kiosk_tv();
                                this.settings_desk.prangri.shuttle_next_capability(k);
                                cx.notify();
                            }))
                            .child({
                                let shuttle = view
                                    .settings_desk
                                    .prangri
                                    .capability_shuttle
                                    .clone()
                                    .with_disabled(kiosk);
                                crate::gpui::widgets::render_transfer_list_div(
                                    "plugins-capability-shuttle",
                                    &shuttle,
                                    4,
                                    &ctrl_style,
                                )
                            }),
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
                                this.toggle_inspector(Some(srx_kit::ToolId::Plugins));
                                this.close_overlays();
                                cx.notify();
                            }))
                            .child("Open Plugins Inspector"),
                    )
                    .into_any_element()
            }
            SettingsSection::Keybindings => {
                let kb = &view.shell.ide().keybindings_editor;
                let mut filter_field = srx_kit::TextFieldModel::new(
                    7,
                    "Keybinding Filter",
                    "Filter keybindings via Search above...",
                    256,
                );
                if !view.settings_desk.search.is_empty() {
                    filter_field.set_focused(true);
                    let _ = filter_field.insert_str(&view.settings_desk.search);
                }
                let search_active =
                    view.active_input == crate::gpui_app::InputTarget::SettingsSearch;
                filter_field.set_focused(search_active);
                if search_active && let Some(pre) = &view.ime_state.preedit {
                    let _ = filter_field.set_preedit(&pre.text, &[]);
                }
                let split_preview = srx_kit::SplitTabStripModel::new(
                    8,
                    "Keymap Layout",
                    vec![
                        srx_kit::SplitTabItem::new(1, "Keymap"),
                        srx_kit::SplitTabItem::new(2, "Bindings"),
                    ],
                    srx_kit::SplitTabOrientation::Row,
                    (view.split_ratio * 10_000.0).round() as u16,
                );
                let mut list = div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .w_full()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!(
                                "KEYBINDINGS & DX  ·  Active Keymap: {:?}  ·  {} bindings",
                                view.shell.keymap_mode,
                                kb.rows().len()
                            )),
                    )
                    .child(
                        div().text_xs().min_w_0().w_full().child(
                            crate::gpui::widgets::SrxTextField {
                                model: &filter_field,
                                fg: ctrl_style.fg,
                                muted: ctrl_style.muted,
                                accent: ctrl_style.accent,
                                border: ctrl_style.border,
                                danger: ctrl_style.danger,
                                radius_px: ctrl_style.radius_px,
                                high_contrast: ctrl_style.high_contrast,
                                tv_10ft: ctrl_style.tv_10ft,
                                focus_modality: ctrl_style.focus_modality,
                            }
                            .render(),
                        ),
                    )
                    .child(
                        div().text_xs().min_w_0().w_full().child(
                            crate::gpui::widgets::render_split_tab_strip(
                                "settings-split-preview",
                                &split_preview,
                                460,
                                &ctrl_style,
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(format!("Keymap: {:?}", view.shell.keymap_mode))
                                    .into_any_element(),
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(format!(
                                        "Split: {}%",
                                        split_preview.committed_ratio_bp() / 100
                                    ))
                                    .into_any_element(),
                            ),
                        ),
                    )
                    .child(
                        div()
                            .id("set-prangri-kb-search")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .toggle_keybindings_search_case();
                                cx.notify();
                            }))
                            .child({
                                let row_count = kb.rows().len().min(u32::MAX as usize) as u32;
                                let search_bar = view
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .keybindings_search_bar
                                    .clone()
                                    .with_query(view.settings_desk.search.clone())
                                    .with_matches(u32::from(row_count > 0), row_count);
                                crate::gpui::widgets::render_search_filter_bar_div(
                                    "keybindings-search",
                                    &search_bar,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-kb-hotkey")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .toggle_hotkey_recording(kiosk)
                                {
                                    cx.notify();
                                }
                            }))
                            .child({
                                let recorder = view
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .keybindings_hotkey_recorder
                                    .clone()
                                    .with_disabled(kiosk);
                                crate::gpui::widgets::render_hotkey_recorder_div(
                                    "keybindings-capture",
                                    &recorder,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-kb-flow")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.extra.advance_dispatch_flow();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_pipeline_flow_diagram_div(
                                "keybindings-dispatch-flow",
                                &view.settings_desk.prangri.extra.keybindings_dispatch_flow,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-kb-sheet")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.extra.toggle_keybindings_sheet();
                                cx.notify();
                            }))
                            .child({
                                let entries: Vec<srx_kit::ShortcutEntry> = kb
                                    .rows()
                                    .iter()
                                    .take(12)
                                    .enumerate()
                                    .map(|(i, row)| {
                                        srx_kit::ShortcutEntry::new(
                                            (i + 1) as u64,
                                            row.source.as_str(),
                                            row.key_chord.as_str(),
                                            row.command_id.as_str(),
                                        )
                                    })
                                    .collect();
                                let mut sheet = srx_kit::ShortcutHelpSheetModel::new(
                                    18,
                                    "Shortcut Reference",
                                    entries,
                                    view.settings_desk
                                        .prangri
                                        .extra
                                        .keybindings_shortcut_sheet
                                        .is_open(),
                                );
                                if !view.settings_desk.search.is_empty() {
                                    sheet.set_filter_query(&view.settings_desk.search);
                                }
                                crate::gpui::widgets::render_shortcut_help_sheet_div(
                                    "keybindings-sheet",
                                    &sheet,
                                    8,
                                    view.approval_capsule_open,
                                    &ctrl_style,
                                )
                            }),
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
                                    .when(is_user && !kiosk, |el| {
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
                            .when(!kiosk, |el| {
                                el.cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.set_ui_locale(tag);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                            })
                            .child(tag),
                    );
                }
                let trust_toggle =
                    srx_kit::ToggleModel::switch(3, "Workspace Trust", trust.trusted)
                        .with_disabled(kiosk)
                        .with_detail(if trust.trusted {
                            "Trusted"
                        } else {
                            "Restricted"
                        });
                let locale_opts = ["en", "de-DE", "fr-FR", "ja-JP"];
                let selected_locale_idx = locale_opts
                    .iter()
                    .position(|&tag| tag == active_locale)
                    .unwrap_or(0);
                let locale_select = srx_kit::SelectModel::new(
                    4,
                    "UI Locale",
                    "Choose locale",
                    locale_opts
                        .iter()
                        .enumerate()
                        .map(|(i, tag)| srx_kit::ActionItemModel::new((i + 1) as u64, *tag, ""))
                        .collect(),
                )
                .with_selected(selected_locale_idx)
                .with_disabled(kiosk);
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
                            .bg(rgba8(chrome.bg_canvas))
                            .when(hc, |el| el.border_1().border_color(rgba8(border)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .when(!kiosk, |el| {
                                el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("profile: cycle");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                            })
                            .child(format!(
                                "Active Profile: {} (click to cycle)",
                                trust.active_profile
                            )),
                    )
                    .child(
                        crate::gpui::widgets::render_toggle_div(
                            "workspace-trust",
                            &trust_toggle,
                            &ctrl_style,
                        )
                        .id("set-trust-toggle")
                        .text_xs()
                        .when(!kiosk, |el| {
                            el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                let res = this.execute_palette_action("workspace: toggle trust");
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                        }),
                    )
                    .child(div().text_xs().min_w_0().w_full().child(
                        crate::gpui::widgets::render_select(
                            "settings-locale",
                            &locale_select,
                            &ctrl_style,
                        ),
                    ))
                    .child(
                        div()
                            .id("set-prangri-trust-radio")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this
                                    .settings_desk
                                    .prangri
                                    .cycle_trust_posture(kiosk)
                                    .is_some()
                                {
                                    cx.notify();
                                }
                            }))
                            .child(crate::gpui::widgets::render_radio_group_div(
                                "trust-mode-radio",
                                &view.settings_desk.prangri.trust_posture_radio,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-trust-banner")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .toggle_trust_posture_banner();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_alert_banner_div(
                                "trust-posture-banner",
                                &view.settings_desk.prangri.extra.trust_posture_banner,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-trust-tabs")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.settings_desk.prangri.cycle_trust_policy_tab() {
                                    cx.notify();
                                }
                            }))
                            .child({
                                let mut trust_tabs =
                                    view.settings_desk.prangri.trust_policy_tabs.clone();
                                trust_tabs.set_page_lines(
                                    0,
                                    vec![format!(
                                        "Active locale: {active_locale} · Workspace trust enforced."
                                    )],
                                );
                                crate::gpui::widgets::render_tab_panel_container_div(
                                    "trust-policies",
                                    &trust_tabs,
                                    4,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-trust-badge")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .cycle_trust_operator_status();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_avatar_badge_div(
                                "trust-operator-badge",
                                &view.settings_desk.prangri.extra.trust_operator_badge,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-trust-link")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.settings_desk.prangri.extra.activate_trust_docs_link() {
                                    cx.notify();
                                }
                            }))
                            .child(crate::gpui::widgets::render_link_button_div(
                                "trust-docs-link",
                                &view.settings_desk.prangri.extra.trust_docs_link,
                                &ctrl_style,
                            )),
                    )
                    .child(locales)
                    .into_any_element()
            }
            SettingsSection::ImportVsCode => {
                let manifest_tree = srx_kit::TreeViewModel::new(
                    5,
                    "VS Code Manifest",
                    vec![
                        srx_kit::TreeNodeModel::branch(1, None, 0, ".vscode", true),
                        srx_kit::TreeNodeModel::leaf(2, Some(0), 1, "settings.json (passive)"),
                        srx_kit::TreeNodeModel::leaf(3, Some(0), 1, "keybindings.json (passive)"),
                        srx_kit::TreeNodeModel::leaf(4, Some(0), 1, "tasks.json (auto-run denied)")
                            .with_disabled(true),
                    ],
                );
                let mut col = div()
                    .flex()
                    .flex_col()
                    .w_full()
                    .min_w_0()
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
                        div().text_xs().min_w_0().w_full().child(
                            crate::gpui::widgets::render_tree_view(
                                "settings-vscode-manifest",
                                &manifest_tree,
                                &ctrl_style,
                            ),
                        ),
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
                            .when(!kiosk, |el| {
                                el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("settings: import vscode");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                            })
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
                col = col.child(
                    div()
                        .id("set-prangri-import-wizard")
                        .text_xs()
                        .min_w_0()
                        .w_full()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.settings_desk.prangri.advance_import_wizard() {
                                cx.notify();
                            }
                        }))
                        .child(crate::gpui::widgets::render_stepper_wizard_div(
                            "import-vscode-steps",
                            &view.settings_desk.prangri.import_vscode_wizard,
                            &ctrl_style,
                        )),
                );
                col = col.child(
                    div()
                        .id("set-prangri-vscode-drop")
                        .text_xs()
                        .min_w_0()
                        .w_full()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let kiosk = this.shell.is_kiosk_tv();
                            if this
                                .settings_desk
                                .prangri
                                .extra
                                .toggle_vscode_drop_sample(kiosk)
                            {
                                cx.notify();
                            }
                        }))
                        .child({
                            let zone = view
                                .settings_desk
                                .prangri
                                .extra
                                .vscode_drop_zone
                                .clone()
                                .with_disabled(kiosk);
                            crate::gpui::widgets::render_file_drop_zone_div(
                                "import-vscode-drop",
                                &zone,
                                4,
                                &ctrl_style,
                            )
                        }),
                );
                col = col.child(
                    div()
                        .id("set-prangri-json-tree")
                        .text_xs()
                        .min_w_0()
                        .w_full()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings_desk.prangri.toggle_vscode_json_root();
                            cx.notify();
                        }))
                        .child(crate::gpui::widgets::render_json_tree_inspector_div(
                            "import-vscode-json-tree",
                            &view.settings_desk.prangri.vscode_json_tree,
                            4,
                            &ctrl_style,
                        )),
                );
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
                let mesh_sev = if mesh.hold_reason.is_some() {
                    srx_kit::ToastSeverity::Warn
                } else if mesh.enabled && mesh.paused_until_ns.is_none() {
                    srx_kit::ToastSeverity::Pass
                } else {
                    srx_kit::ToastSeverity::Info
                };
                let diag_bar = srx_kit::StatusToastBarModel::new(
                    1,
                    "Diagnostics",
                    vec![
                        srx_kit::StatusSegment::new(
                            1,
                            format!("Worktrees: {}", view.shell.live_state().worktrees.len()),
                            srx_kit::ToastSeverity::Info,
                        ),
                        srx_kit::StatusSegment::new(
                            2,
                            format!("Sessions: {}", view.shell.live_state().sessions.len()),
                            srx_kit::ToastSeverity::Info,
                        ),
                        srx_kit::StatusSegment::new(
                            3,
                            format!("Runs: {}", view.shell.live_state().runs.len()),
                            srx_kit::ToastSeverity::Info,
                        ),
                        srx_kit::StatusSegment::new(4, format!("Mesh: {mesh_summary}"), mesh_sev),
                    ],
                );
                let peer_rows: Vec<srx_kit::TableRow> = if mesh.peers.is_empty() {
                    vec![
                        srx_kit::TableRow::new(
                            0,
                            vec!["No peers".to_owned(), "-".to_owned(), "idle".to_owned()],
                        )
                        .with_disabled(true),
                    ]
                } else {
                    mesh.peers
                        .iter()
                        .enumerate()
                        .map(|(idx, peer)| {
                            srx_kit::TableRow::new(
                                (idx + 1) as u64,
                                vec![
                                    peer.peer_short_id.clone(),
                                    format!("{:?}", peer.trust_tier),
                                    if peer.online { "online" } else { "offline" }.to_owned(),
                                ],
                            )
                        })
                        .collect()
                };
                let peer_table = srx_kit::DataTableModel::new(
                    2,
                    "Mesh Peers",
                    vec![
                        srx_kit::TableColumn::new(1, "Peer", 12),
                        srx_kit::TableColumn::new(2, "Trust", 10),
                        srx_kit::TableColumn::new(3, "Status", 8),
                    ],
                    peer_rows,
                );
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
                    .child(div().text_xs().min_w_0().child(
                        crate::gpui::widgets::render_status_toast_bar(
                            "diagnostics-summary",
                            &diag_bar,
                            0,
                            view.approval_capsule_open,
                            &ctrl_style,
                        ),
                    ))
                    .child(
                        div()
                            .pt_2()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("COMPUTE & INFERENCE MESH"),
                    )
                    .child(crate::gpui::widgets::render_data_table(
                        "diagnostics-mesh-peers",
                        &peer_table,
                        8,
                        &ctrl_style,
                    ))
                    .child(
                        div()
                            .id("set-prangri-diag-log")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .toggle_diagnostics_log_follow();
                                cx.notify();
                            }))
                            .child({
                                let mut diag_logs = view
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .diagnostics_log_stream
                                    .clone();
                                diag_logs.push_entry(srx_kit::LogEntry::new(
                                    1,
                                    1,
                                    srx_kit::LogLevel::Info,
                                    "theme",
                                    format!("Active theme: {:?}", view.shell.theme_id()),
                                ));
                                diag_logs.push_entry(srx_kit::LogEntry::new(
                                    2,
                                    2,
                                    srx_kit::LogLevel::Info,
                                    "font",
                                    format!(
                                        "Active font: {}",
                                        view.shell.font_profile().effective.as_str()
                                    ),
                                ));
                                diag_logs.push_entry(srx_kit::LogEntry::new(
                                    3,
                                    3,
                                    srx_kit::LogLevel::Info,
                                    "mesh",
                                    format!("Observed {} mesh peer(s)", peer_table.rows().len()),
                                ));
                                crate::gpui::widgets::render_log_stream_viewer_div(
                                    "diagnostics-log",
                                    &diag_logs,
                                    6,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-diag-props")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .step_diagnostics_property()
                                    .is_some()
                                {
                                    cx.notify();
                                }
                            }))
                            .child(crate::gpui::widgets::render_property_inspector_div(
                                "diagnostics-properties",
                                &view.settings_desk.prangri.extra.diagnostics_properties,
                                6,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-diagnostics-pages")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.advance_diagnostics_page();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_pagination_bar_div(
                                "diagnostics-pages",
                                &view.settings_desk.prangri.diagnostics_pages,
                                36,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-diag-kpi")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.extra.record_frame_kpi_sample();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_kpi_stat_card_div(
                                "diagnostics-frame-kpi",
                                &view.settings_desk.prangri.extra.diagnostics_frame_kpi,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-diag-term")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .toggle_probe_terminal_follow();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_terminal_pane_div(
                                "diagnostics-probe-output",
                                &view.settings_desk.prangri.extra.diagnostics_probe_terminal,
                                4,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-diag-bars")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .step_diagnostics_latency_bar();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_metric_bar_chart_div(
                                "diagnostics-latency-bars",
                                &view.settings_desk.prangri.extra.diagnostics_latency_bars,
                                4,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-diag-skel")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.extra.toggle_probe_loading();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_skeleton_placeholder_div(
                                "diagnostics-probe-loading",
                                &view.settings_desk.prangri.extra.diagnostics_probe_loading,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-diag-vram")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.extra.step_vram_gauge();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_meter_gauge_div(
                                "diagnostics-vram-gauge",
                                &view.settings_desk.prangri.extra.diagnostics_vram_gauge,
                                &ctrl_style,
                            )),
                    )
                    .child(div().text_xs().min_w_0().w_full().child({
                        let strip = srx_kit::RadialGaugeStripModel::new(
                            58,
                            "Runtime Health Strip",
                            vec![
                                srx_kit::GaugeMetric::new(
                                    1,
                                    "0 Hz",
                                    "Idle Draw",
                                    "Dormant",
                                    100,
                                    srx_kit::GaugeTone::Ok,
                                ),
                                srx_kit::GaugeMetric::new(
                                    2,
                                    "78/78",
                                    "Catalog",
                                    "Full parity",
                                    100,
                                    srx_kit::GaugeTone::Accent,
                                ),
                            ],
                        );
                        crate::gpui::widgets::render_radial_gauge_strip_div(
                            "diagnostics-radial-strip",
                            &strip,
                            &ctrl_style,
                        )
                    }))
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
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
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
                                            },
                                        ))
                                    })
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
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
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
                                            },
                                        ))
                                    })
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
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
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
                                            },
                                        ))
                                    })
                                    .child("Evict & Cooldown"),
                            ),
                    )
                    .into_any_element()
            }
            SettingsSection::OpenCode => {
                render_opencode_settings(view, chrome, border, card_r, chip_r, cx)
                    .into_any_element()
            }
            SettingsSection::Report => {
                let report_sheet = srx_kit::DialogSheetModel::new(
                    6,
                    "Sanitized Diagnostic Bundle",
                    "Redacts secrets before exporting worker probes.",
                    vec![
                        srx_kit::ActionItemModel::new(1, "Probes", ""),
                        srx_kit::ActionItemModel::new(2, "Redacted", ""),
                    ],
                    true,
                );
                div()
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
                    .child(div().text_xs().min_w_0().w_full().child(
                        crate::gpui::widgets::render_dialog_sheet(
                            "settings-report-sheet",
                            &report_sheet,
                            viewport_w,
                            view.approval_capsule_open,
                            &ctrl_style,
                        ),
                    ))
                    .child(
                        div()
                            .id("set-prangri-report-notes")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let kiosk = this.shell.is_kiosk_tv();
                                if this
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .toggle_report_note_stamp(kiosk)
                                {
                                    cx.notify();
                                }
                            }))
                            .child({
                                let notes = view
                                    .settings_desk
                                    .prangri
                                    .extra
                                    .report_incident_notes
                                    .clone()
                                    .with_disabled(kiosk);
                                crate::gpui::widgets::render_text_area_div(
                                    "report-notes",
                                    &notes,
                                    4,
                                    &ctrl_style,
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("set-prangri-report-drawer")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.toggle_report_export_drawer();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_drawer_sheet_div(
                                "report-export-drawer",
                                &view.settings_desk.prangri.report_export_drawer,
                                4,
                                view.approval_capsule_open,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-report-alerts")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.cycle_report_alerts_filter();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_notification_center_div(
                                "report-alerts-inbox",
                                &view.settings_desk.prangri.report_alerts_inbox,
                                4,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-report-timeline")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.settings_desk.prangri.extra.step_audit_timeline();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_timeline_feed_div(
                                "report-audit-timeline",
                                &view.settings_desk.prangri.extra.report_audit_timeline,
                                4,
                                &ctrl_style,
                            )),
                    )
                    .child(
                        div()
                            .id("set-prangri-runtime-matrix")
                            .text_xs()
                            .min_w_0()
                            .w_full()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings_desk.prangri.cycle_runtime_matrix();
                                cx.notify();
                            }))
                            .child(crate::gpui::widgets::render_comparison_matrix_div(
                                "report-runtime-matrix",
                                &view.settings_desk.prangri.runtime_matrix,
                                &ctrl_style,
                            )),
                    )
                    .into_any_element()
            }
        }
    };

    let search_display = view
        .ime_state
        .display_with_preedit(&view.settings_desk.search);
    let search_focused = view.active_input == crate::gpui_app::InputTarget::SettingsSearch;
    let search_bounds = if search_focused {
        view.ime_state.bounds_cell()
    } else {
        Rc::new(Cell::new(None))
    };
    let guard = DropPasteGuard::new();

    let header = div()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_4()
                .py_3()
                .when(hc, |el| el.border_b_1().border_color(rgba8(border)))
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
                .items_center()
                .gap_2()
                .px_4()
                .py_2()
                .when(hc, |el| el.border_b_1().border_color(rgba8(border)))
                .bg(rgba8(chrome.bg_canvas))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    let _ = this.focus_input(crate::gpui_app::InputTarget::SettingsSearch);
                    cx.notify();
                }))
                .child(icon("search", 13.0, chrome.accent_primary))
                .child(
                    div().flex_1().min_w_0().text_xs().child(
                        SrxTextInput {
                            id: "settings-search",
                            guard: &guard,
                            text: &search_display,
                            placeholder: "Search settings (theme, sandbox, keymap)...",
                            focused: search_focused,
                            fg: rgba8(chrome.fg_primary),
                            muted: rgba8(chrome.fg_muted),
                            caret_bg: rgba8(chrome.accent_primary),
                            bounds_slot: search_bounds,
                        }
                        .render(),
                    ),
                ),
        );

    let content = div()
        .flex()
        .flex_row()
        .flex_1()
        .w_full()
        .min_w_0()
        .min_h_0()
        .child(nav)
        .child(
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
        );

    render_clamped_modal(
        ModalConfig {
            id: "settings",
            card_selector: Some("settings-card"),
            layout: ModalLayoutModel {
                desired_w: 680,
                desired_h: 480,
                margin_px: 16,
                dismissible_by_scrim: true,
            },
            viewport_w,
            viewport_h,
            bg: zone1_overlay_bg_palette(spec, intent),
            border: surface_overlay_hairline_ref(theme_id, chrome),
            border_px: if hc { 2.0 } else { 1.0 },
            radius_px: morph_card_radius_px(intent),
            shadow: shadows_allowed,
            top_padding_px: None,
            fixed_height: true,
            body_scrollable: false,
            on_dismiss: Some("settings"),
        },
        header.into_any_element(),
        content.into_any_element(),
        cx.listener(|this, _, _, cx| {
            this.close_overlays();
            cx.notify();
        }),
    )
}

#[derive(Clone, Copy)]
struct OcChipStyle<'a> {
    chrome: &'a srx_icons::theme::ChromeTokens,
    border: srx_icons::theme::Rgba8,
    card_r: f32,
    kiosk: bool,
}

fn oc_settings_chip(
    id: &'static str,
    label: String,
    style: OcChipStyle<'_>,
    cx: &mut Context<'_, SharbhDesktopView>,
    on_click: impl Fn(&mut SharbhDesktopView) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .debug_selector(move || id.to_owned())
        .px_2()
        .py_1()
        .rounded(px(style.card_r))
        .bg(rgba8(style.chrome.bg_canvas))
        .when(style.border.a > 0, |el| {
            el.border_1().border_color(rgba8(style.border))
        })
        .text_xs()
        .text_color(rgba8(if style.kiosk {
            style.chrome.fg_muted
        } else {
            style.chrome.fg_primary
        }))
        .when(!style.kiosk, |el| {
            el.hover(|s| s.bg(rgba8(style.chrome.bg_hover)))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    on_click(this);
                    cx.notify();
                }))
        })
        .child(label)
}

fn render_opencode_settings(
    view: &SharbhDesktopView,
    chrome: &srx_icons::theme::ChromeTokens,
    border: srx_icons::theme::Rgba8,
    card_r: f32,
    chip_r: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    use crate::opencode_desk::OpenCodeSettingsPage;

    let kiosk = view.shell.is_kiosk_tv();
    let chip_style = OcChipStyle {
        chrome,
        border,
        card_r,
        kiosk,
    };
    let active_page = view.oc.settings.active_page;

    let mut page_bar = div()
        .id("oc-settings-pages")
        .debug_selector(|| "oc-settings-pages".to_owned())
        .flex()
        .flex_row()
        .flex_wrap()
        .gap_1();
    for page in OpenCodeSettingsPage::ALL {
        let active = page == active_page;
        let slug = page.slug();
        let id = format!("oc-set-page-{slug}");
        let dbg = id.clone();
        page_bar = page_bar.child(
            div()
                .id(SharedString::from(id))
                .debug_selector(move || dbg.clone())
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8(if active {
                    chrome.bg_selection
                } else {
                    chrome.bg_elevated
                }))
                .border_1()
                .border_color(rgba8(if active {
                    chrome.accent_primary
                } else {
                    border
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
                    this.oc_select_settings_page(page);
                    cx.notify();
                }))
                .child(page.label()),
        );
    }

    let header = div()
        .id("oc-set-header")
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_primary))
                .child(active_page.label()),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child(active_page.description()),
        );

    let mut controls = div()
        .id("oc-set-controls")
        .debug_selector(|| "oc-set-controls".to_owned())
        .flex()
        .flex_row()
        .flex_wrap()
        .gap_2();
    match active_page {
        OpenCodeSettingsPage::General => {
            controls = controls
                .child(oc_settings_chip(
                    "oc-set-agent-mode",
                    format!("Agent: {}", view.oc.agent_mode),
                    chip_style,
                    cx,
                    |this| this.oc_cycle_agent_mode(),
                ))
                .child(oc_settings_chip(
                    "oc-set-delivery-mode",
                    format!("Delivery: {:?}", view.oc.delivery_mode),
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_toggle_delivery_mode();
                    },
                ))
                .child(oc_settings_chip(
                    "oc-set-sync-srxd",
                    "Sync srxd".to_owned(),
                    chip_style,
                    cx,
                    |this| this.oc_refresh_all(),
                ));
        }
        OpenCodeSettingsPage::Appearance => {
            controls = controls
                .child(oc_settings_chip(
                    "oc-set-diff-mode",
                    format!("Diff: {}", view.oc.settings.diff_mode.label()),
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_toggle_diff_mode();
                    },
                ))
                .child(oc_settings_chip(
                    "oc-set-cvd-safe",
                    if view.shell.is_cvd_safe() {
                        "CVD-Safe: On".to_owned()
                    } else {
                        "CVD-Safe: Off".to_owned()
                    },
                    chip_style,
                    cx,
                    |this| {
                        this.toggle_cvd_safe();
                        this.oc.settings.cvd_safe = this.shell.is_cvd_safe();
                    },
                ));
        }
        OpenCodeSettingsPage::Providers => {
            controls = controls.child(oc_settings_chip(
                "oc-set-sync-providers",
                "Sync Providers".to_owned(),
                chip_style,
                cx,
                |this| this.oc_refresh_all(),
            ));
        }
        OpenCodeSettingsPage::Models => {
            controls = controls
                .child(oc_settings_chip(
                    "oc-set-reasoning",
                    format!("Reasoning: {}", view.oc.settings.reasoning_effort.label()),
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_cycle_reasoning_effort();
                    },
                ))
                .child(oc_settings_chip(
                    "oc-set-compaction",
                    format!("Compaction: {}%", view.oc.settings.compaction_buffer_pct),
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_cycle_compaction_buffer();
                    },
                ));
        }
        OpenCodeSettingsPage::Agents => {
            controls = controls.child(oc_settings_chip(
                "oc-set-agent-mode",
                format!("Agent: {}", view.oc.agent_mode),
                chip_style,
                cx,
                |this| this.oc_cycle_agent_mode(),
            ));
        }
        OpenCodeSettingsPage::Permissions => {
            controls = controls.child(oc_settings_chip(
                "oc-set-perm-preset",
                format!("Preset: {:?}", view.settings_desk.model.preset),
                chip_style,
                cx,
                |this| {
                    let next = this.settings_desk.cycle_permission_preset();
                    this.status_message = format!("Permission preset: {next:?}");
                },
            ));
        }
        OpenCodeSettingsPage::Timeline => {
            controls = controls
                .child(oc_settings_chip(
                    "oc-set-two-phase-revert",
                    if view.oc.settings.two_phase_revert {
                        "Two-Phase Revert: On".to_owned()
                    } else {
                        "Two-Phase Revert: Off".to_owned()
                    },
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_toggle_two_phase_revert();
                    },
                ))
                .child(oc_settings_chip(
                    "oc-set-show-thinking",
                    if view.oc.show_thinking {
                        "Thinking: On".to_owned()
                    } else {
                        "Thinking: Off".to_owned()
                    },
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_toggle_show_thinking();
                    },
                ))
                .child(oc_settings_chip(
                    "oc-set-diff-mode",
                    format!("Diff: {}", view.oc.settings.diff_mode.label()),
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_toggle_diff_mode();
                    },
                ));
        }
        OpenCodeSettingsPage::Shortcuts => {
            controls = controls
                .child(oc_settings_chip(
                    "oc-set-send-shortcut",
                    format!("Send: {}", view.oc.settings.send_shortcut),
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_toggle_send_shortcut();
                    },
                ))
                .child(oc_settings_chip(
                    "oc-set-keymap-mode",
                    format!("Keymap: {:?}", view.oc.keymap_mode),
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_cycle_keymap_mode();
                    },
                ));
        }
        OpenCodeSettingsPage::Servers => {
            controls = controls
                .child(oc_settings_chip(
                    "oc-set-sync-servers",
                    "Sync Machines".to_owned(),
                    chip_style,
                    cx,
                    |this| this.oc_refresh_all(),
                ))
                .child(oc_settings_chip(
                    "oc-set-pair-qr",
                    "Generate Pair QR".to_owned(),
                    chip_style,
                    cx,
                    |this| this.oc_create_pair_qr(),
                ));
        }
        OpenCodeSettingsPage::Worktrees => {
            controls = controls.child(oc_settings_chip(
                "oc-set-sync-worktrees",
                "Sync Worktrees".to_owned(),
                chip_style,
                cx,
                |this| this.oc_refresh_all(),
            ));
        }
        OpenCodeSettingsPage::Mcp => {
            controls = controls.child(oc_settings_chip(
                "oc-set-sync-mcp",
                "Sync MCP".to_owned(),
                chip_style,
                cx,
                |this| this.oc_refresh_all(),
            ));
        }
        OpenCodeSettingsPage::Notifications => {
            controls = controls
                .child(oc_settings_chip(
                    "oc-set-notifications",
                    if view.oc.settings.notifications_enabled {
                        "Notifications: On".to_owned()
                    } else {
                        "Notifications: Off".to_owned()
                    },
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_toggle_notifications();
                    },
                ))
                .child(oc_settings_chip(
                    "oc-set-voice-gate",
                    if view.oc.settings.voice_safety_gate {
                        "Voice Gate: On".to_owned()
                    } else {
                        "Voice Gate: Off".to_owned()
                    },
                    chip_style,
                    cx,
                    |this| {
                        let _ = this.oc_toggle_voice_safety_gate();
                    },
                ));
        }
        OpenCodeSettingsPage::Secrets => {
            controls = controls.child(oc_settings_chip(
                "oc-set-sync-secrets",
                "Sync Auth Refs".to_owned(),
                chip_style,
                cx,
                |this| this.oc_refresh_all(),
            ));
        }
        OpenCodeSettingsPage::About => {
            controls = controls.child(oc_settings_chip(
                "oc-set-next-tip",
                "Next DX Tip".to_owned(),
                chip_style,
                cx,
                |this| {
                    this.status_message = this.oc.next_dx_tip().to_owned();
                },
            ));
        }
    }

    let mut interactive_rows = div().flex().flex_col().gap_1().min_w_0();
    let mut has_interactive_rows = false;
    if active_page == OpenCodeSettingsPage::Servers && !view.shell.is_kiosk_tv() {
        has_interactive_rows = true;
        let add_focused = view.active_input == crate::gpui_app::InputTarget::OcMachineAdd;
        let add_text = if view.oc.machine_add_draft.is_empty() {
            "label ssh|wsl|relay|iroh host".to_owned()
        } else {
            view.oc.machine_add_draft.clone()
        };
        interactive_rows = interactive_rows.child(
            div()
                .id("oc-set-machine-add-bar")
                .debug_selector(|| "oc-set-machine-add-bar".to_owned())
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .min_w_0()
                .child(
                    div()
                        .id("oc-set-machine-add-input")
                        .debug_selector(|| "oc-set-machine-add-input".to_owned())
                        .flex_1()
                        .min_w_0()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8(if add_focused {
                            chrome.accent_primary
                        } else {
                            border
                        }))
                        .text_xs()
                        .text_color(rgba8(if view.oc.machine_add_draft.is_empty() {
                            chrome.fg_muted
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(crate::gpui_app::InputTarget::OcMachineAdd);
                            cx.notify();
                        }))
                        .child(add_text),
                )
                .child(
                    div()
                        .id("oc-set-machine-add-save")
                        .debug_selector(|| "oc-set-machine-add-save".to_owned())
                        .flex_shrink_0()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_selection))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.oc_submit_machine_add();
                            cx.notify();
                        }))
                        .child("Add"),
                ),
        );
        for (idx, m) in view.oc.machines.iter().take(16).enumerate() {
            has_interactive_rows = true;
            let rm_label = m.label.clone();
            let rm_transport = m.transport.clone();
            let rm_host = m.host.clone();
            interactive_rows = interactive_rows.child(
                div()
                    .id(SharedString::from(format!("oc-set-machine-row-{idx}")))
                    .debug_selector(move || format!("oc-set-machine-row-{idx}"))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .min_w_0()
                    .p_2()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(border))
                    .child(
                        div()
                            .min_w_0()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!("{} · {} ({})", m.label, m.transport, m.host)),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("oc-set-machine-rm-{idx}")))
                            .debug_selector(move || format!("oc-set-machine-rm-{idx}"))
                            .flex_shrink_0()
                            .px_2()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let _ = this.oc_manage_machine(
                                    "remove",
                                    rm_label.clone(),
                                    rm_transport.clone(),
                                    rm_host.clone(),
                                );
                                cx.notify();
                            }))
                            .child("Remove"),
                    ),
            );
        }
    } else if active_page == OpenCodeSettingsPage::Secrets && !view.shell.is_kiosk_tv() {
        has_interactive_rows = true;
        let auth_focused = view.active_input == crate::gpui_app::InputTarget::OcAuthAdd;
        let auth_text = if view.oc.auth_add_draft.is_empty() {
            "provider label keychain://...".to_owned()
        } else {
            view.oc.auth_add_draft.clone()
        };
        interactive_rows = interactive_rows.child(
            div()
                .id("oc-set-auth-add-bar")
                .debug_selector(|| "oc-set-auth-add-bar".to_owned())
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .min_w_0()
                .child(
                    div()
                        .id("oc-set-auth-add-input")
                        .debug_selector(|| "oc-set-auth-add-input".to_owned())
                        .flex_1()
                        .min_w_0()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8(if auth_focused {
                            chrome.accent_primary
                        } else {
                            border
                        }))
                        .text_xs()
                        .text_color(rgba8(if view.oc.auth_add_draft.is_empty() {
                            chrome.fg_muted
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(crate::gpui_app::InputTarget::OcAuthAdd);
                            cx.notify();
                        }))
                        .child(auth_text),
                )
                .child(
                    div()
                        .id("oc-set-auth-add-save")
                        .debug_selector(|| "oc-set-auth-add-save".to_owned())
                        .flex_shrink_0()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_selection))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.oc_submit_auth_add();
                            cx.notify();
                        }))
                        .child("Save Ref"),
                ),
        );
        for (idx, acct) in view.oc.auth_accounts.iter().take(16).enumerate() {
            has_interactive_rows = true;
            let sw_prov = acct.provider.clone();
            let sw_lbl = acct.handle_label.clone();
            let lo_prov = acct.provider.clone();
            let lo_lbl = acct.handle_label.clone();
            interactive_rows = interactive_rows.child(
                div()
                    .id(SharedString::from(format!("oc-set-auth-row-{idx}")))
                    .debug_selector(move || format!("oc-set-auth-row-{idx}"))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .min_w_0()
                    .p_2()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(border))
                    .child(
                        div()
                            .min_w_0()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!(
                                "{} / {} [{}]",
                                acct.provider, acct.handle_label, acct.status
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .flex_shrink_0()
                            .child(
                                div()
                                    .id(SharedString::from(format!("oc-set-auth-switch-{idx}")))
                                    .debug_selector(move || format!("oc-set-auth-switch-{idx}"))
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_selection))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.oc_auth_provider(
                                            "switch",
                                            sw_prov.clone(),
                                            sw_lbl.clone(),
                                            None,
                                        );
                                        cx.notify();
                                    }))
                                    .child("Switch"),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("oc-set-auth-logout-{idx}")))
                                    .debug_selector(move || format!("oc-set-auth-logout-{idx}"))
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.oc_auth_provider(
                                            "logout",
                                            lo_prov.clone(),
                                            lo_lbl.clone(),
                                            None,
                                        );
                                        cx.notify();
                                    }))
                                    .child("Logout"),
                            ),
                    ),
            );
        }
    } else if active_page == OpenCodeSettingsPage::Models && !view.shell.is_kiosk_tv() {
        has_interactive_rows = true;
        let model_focused = view.active_input == crate::gpui_app::InputTarget::OcModelAdd;
        let model_text = if view.oc.model_add_draft.is_empty() {
            "provider/model-id".to_owned()
        } else {
            view.oc.model_add_draft.clone()
        };
        interactive_rows = interactive_rows.child(
            div()
                .id("oc-set-model-add-bar")
                .debug_selector(|| "oc-set-model-add-bar".to_owned())
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .min_w_0()
                .child(
                    div()
                        .id("oc-set-model-add-input")
                        .debug_selector(|| "oc-set-model-add-input".to_owned())
                        .flex_1()
                        .min_w_0()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8(if model_focused {
                            chrome.accent_primary
                        } else {
                            border
                        }))
                        .text_xs()
                        .text_color(rgba8(if view.oc.model_add_draft.is_empty() {
                            chrome.fg_muted
                        } else {
                            chrome.fg_primary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(crate::gpui_app::InputTarget::OcModelAdd);
                            cx.notify();
                        }))
                        .child(model_text),
                )
                .child(
                    div()
                        .id("oc-set-model-add-save")
                        .debug_selector(|| "oc-set-model-add-save".to_owned())
                        .flex_shrink_0()
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_selection))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.oc_submit_model_add();
                            cx.notify();
                        }))
                        .child("Use Model"),
                ),
        );
        let mut models: Vec<String> = Vec::new();
        for m in view
            .oc
            .settings
            .favorite_models
            .iter()
            .chain(view.oc.settings.recent_models.iter())
        {
            if !models.contains(m) {
                models.push(m.clone());
            }
            if models.len() >= 8 {
                break;
            }
        }
        for (idx, model) in models.into_iter().enumerate() {
            has_interactive_rows = true;
            let is_active = view.oc.selected_model == model;
            let is_fav = view.oc.settings.favorite_models.contains(&model);
            let use_model = model.clone();
            let fav_model = model.clone();
            interactive_rows = interactive_rows.child(
                div()
                    .id(SharedString::from(format!("oc-set-model-row-{idx}")))
                    .debug_selector(move || format!("oc-set-model-row-{idx}"))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .min_w_0()
                    .p_2()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(border))
                    .child(
                        div()
                            .min_w_0()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(model),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .flex_shrink_0()
                            .child(
                                div()
                                    .id(SharedString::from(format!("oc-set-model-use-{idx}")))
                                    .debug_selector(move || format!("oc-set-model-use-{idx}"))
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .when(is_active, |el| el.bg(rgba8(chrome.bg_selection)))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(if is_active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_secondary
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.oc_select_model(use_model.clone());
                                        cx.notify();
                                    }))
                                    .child(if is_active { "Active" } else { "Use" }),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("oc-set-model-fav-{idx}")))
                                    .debug_selector(move || format!("oc-set-model-fav-{idx}"))
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(if is_fav {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.oc_toggle_favorite_model(fav_model.clone());
                                        cx.notify();
                                    }))
                                    .child(if is_fav { "★" } else { "☆" }),
                            ),
                    ),
            );
        }
    }

    let mut rows = div()
        .id("oc-set-rows")
        .debug_selector(|| "oc-set-rows".to_owned())
        .flex()
        .flex_col()
        .gap_1();
    for line in view.oc.settings_detail_rows(active_page) {
        rows = rows.child(
            div()
                .p_2()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border))
                .text_xs()
                .text_color(rgba8(chrome.fg_secondary))
                .child(line),
        );
    }

    div()
        .flex()
        .flex_col()
        .gap_3()
        .child(page_bar)
        .child(header)
        .child(controls)
        .when(has_interactive_rows, |el| el.child(interactive_rows))
        .child(rows)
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
    let border = surface_divider_ref(theme_id, chrome);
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
    let pass_label = if intent.shader_pass == srx_kit::ShaderPassId::DualKawaseModalBlurQuarterRes {
        "DualKawase"
    } else {
        "Off"
    };
    let offscreen_kib = view.shell.offscreen_targets.allocated_bytes() / 1024;
    let reclaims = view.shell.offscreen_targets.reclaim_count();
    let phase_b_line = format!(
        "Pass: {pass_label} · Breaker: {breaker_label} · Offscreen: {offscreen_kib} KiB (reclaims: {reclaims})"
    );
    let requested_opacity = view
        .shell
        .chrome_opacity_requested_pct
        .unwrap_or(srx_kit::DEFAULT_CHROME_OPACITY_PCT);
    let effective_opacity = view.shell.chrome_opacity_effective_pct;
    let opacity_reason = view
        .shell
        .chrome_opacity_clamp_reason
        .as_deref()
        .unwrap_or("none");
    let opacity_line = format!(
        "Chrome opacity: Requested {requested_opacity}% · Effective {effective_opacity}% · Clamp: {opacity_reason}"
    );
    let pause_chip_label = view.shell.fx_pause_chip_label();
    let reopen_required = view.shell.chrome_opacity_reopen_required;
    let optical_on = view.shell.phase_b_optical_enabled;
    let optical_toggle = div()
        .id("morph-phase-b-toggle")
        .px_2()
        .py_1()
        .rounded(px(chip_r))
        .bg(rgba8(if optical_on {
            chrome.accent_primary
        } else {
            chrome.bg_elevated
        }))
        .border_1()
        .border_color(rgba8(border))
        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
        .text_xs()
        .text_color(rgba8(if optical_on {
            chrome.accent_on_primary
        } else {
            chrome.fg_primary
        }))
        .cursor_pointer()
        .on_click(cx.listener(|this, _, _, cx| {
            this.toggle_phase_b_optical();
            cx.notify();
        }))
        .child(if optical_on {
            "Optical Blur: On"
        } else {
            "Optical Blur: Off"
        });

    div()
        .id("morph-popover-scrim")
        .absolute()
        .inset_0()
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
                .w(px(340.0))
                .max_w_full()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(morph_card_radius_px(intent)))
                .bg(zone1_overlay_bg_palette(spec, intent))
                .border_1()
                .border_color(surface_overlay_hairline_ref(theme_id, chrome))
                .when(shadows_allowed, |el| el.shadow_lg())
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
                .when_some(pause_chip_label, |el, label| {
                    el.child(
                        div()
                            .id("morph-pop-fx-paused")
                            .debug_selector(|| "morph-pop-fx-paused".to_owned())
                            .px_2()
                            .py(px(2.0))
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(chrome.status_warn))
                            .text_xs()
                            .text_color(rgba8(chrome.status_warn))
                            .child(label),
                    )
                })
                .child(
                    div()
                        .id("morph-pop-chrome-opacity")
                        .debug_selector(|| "morph-pop-chrome-opacity".to_owned())
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(opacity_line),
                )
                .when(reopen_required, |el| {
                    el.child(
                        div()
                            .id("morph-pop-reopen-required")
                            .debug_selector(|| "morph-pop-reopen-required".to_owned())
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(chrome.status_warn))
                            .text_xs()
                            .text_color(rgba8(chrome.status_warn))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, window, cx| {
                                #[cfg(feature = "gpui-native")]
                                {
                                    let snap = this.window_reopen_session_snapshot();
                                    crate::gpui::window::reopen_native_window_preserving_sessions(
                                        snap, window, cx,
                                    );
                                }
                                #[cfg(not(feature = "gpui-native"))]
                                {
                                    let _ = (this, window, cx);
                                }
                            }))
                            .child("Reopen Required — click to reopen and keep sessions"),
                    )
                })
                .child(level_row)
                .child(backdrop_row)
                .child(optical_toggle)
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
    srx_proto::format_quota_duration_remaining(target_ns, now_ns)
}

/// Builds a structured exhaustion summary when no credential pool account is currently available.
pub(crate) fn pool_exhaustion_summary(
    pool: &srx_proto::PoolStatusResp,
    summary: Option<&srx_proto::QuotaSummaryResp>,
    now_ns: i64,
) -> Option<String> {
    srx_proto::format_pool_exhaustion_summary(pool, summary, now_ns)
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
    let border = surface_divider_ref(theme_id, chrome);
    let quota_ctrl_style = crate::gpui::widgets::ControlStyle::from_chrome(
        chrome,
        chip_r,
        theme_id.is_high_contrast(),
        view.shell.is_kiosk_tv(),
    )
    .with_focus_modality(view.shell.focus_modality);
    let live = view.shell.live_state();
    let show_telemetry = view.settings_desk.model.show_byo_quota_telemetry;
    let usage = view
        .tasks_tool
        .usage
        .as_ref()
        .or(live.usage_summary.as_ref());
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
    if !show_telemetry {
        windows_col = windows_col.child(
            div()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("BYO quota telemetry hidden in Settings."),
        );
    } else if let Some(q) = live.quota_summary.as_ref()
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
        for (idx, w) in display_list.into_iter().take(6).enumerate() {
            let expired = srx_proto::is_quota_window_expired(w, now_ns);
            let (pct_txt, meter_bps, tracking_tag) = if expired {
                ("reset (awaiting sync)".to_owned(), 0, Some("reset"))
            } else {
                match (w.remaining_requests, w.limit_requests) {
                    (Some(rem), Some(lim)) if lim > 0 => {
                        let pct = (rem.saturating_mul(100)) / lim;
                        let bps = ((rem.min(lim) as u128 * 10_000) / lim as u128) as u16;
                        (format!("{pct}% ({rem}/{lim})"), bps, None)
                    }
                    _ => match (w.remaining_tokens, w.limit_tokens) {
                        (Some(rem), Some(lim)) if lim > 0 => {
                            let pct = (rem.saturating_mul(100)) / lim;
                            let bps = ((rem.min(lim) as u128 * 10_000) / lim as u128) as u16;
                            (format!("{pct}% tok"), bps, None)
                        }
                        _ => ("tracking".to_owned(), 0, Some("tracking")),
                    },
                }
            };
            let mut meter = srx_kit::ProgressMeterModel::new(
                (idx + 1) as u64,
                format!("{} · {}", w.provider, w.handle_label),
                meter_bps,
            );
            if let Some(tag) = tracking_tag {
                meter = meter.with_status_tag(tag);
            }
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
            let reset_suffix = if expired {
                " · reset".to_owned()
            } else {
                w.reset_at_ns
                    .and_then(|t| format_duration_remaining(t, now_ns))
                    .map(|eta| format!(" · resets in {eta}"))
                    .unwrap_or_default()
            };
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
                        crate::gpui::widgets::render_progress_meter_div(
                            format!("quota-window-{idx}"),
                            &meter,
                            &quota_ctrl_style,
                        )
                        .text_xs(),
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
            let eff_status = srx_proto::effective_pool_account_status(acct, now_ns);
            let active_override = view.oc.active_session_id.as_deref().and_then(|sid| {
                pool.session_overrides.iter().find(|ov| {
                    ov.session_id == sid
                        && ov.provider.eq_ignore_ascii_case(&acct.provider)
                        && ov.account_fp == acct.account_fp
                })
            });
            let status_fg = match eff_status {
                "quarantined" => chrome.status_fail,
                "cooldown" | "reauth_required" | "auth_expired" => chrome.status_warn,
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
                                .child(eff_status.to_owned()),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(account_fault_summary(acct, now_ns)),
                );
            if let Some(ov) = active_override {
                let ov_label = if ov.scope == "next_turn" {
                    "Queued: Next turn"
                } else {
                    "Pinned: This thread"
                };
                row = row.child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.status_warn))
                        .child(ov_label),
                );
            }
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
                let reset_label =
                    if !matches!(eff_status, "active" | "healthy") || acct.consecutive_faults > 0 {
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
                if active_override.is_some() {
                    let prov = acct.provider.clone();
                    let fp = acct.account_fp.clone();
                    btns = btns.child(
                        div()
                            .id(SharedString::from(format!("btn-pool-unpin-{idx}")))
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
                                this.run_quota_pool_unpin(&prov, &fp);
                                cx.notify();
                            }))
                            .child("Unpin"),
                    );
                }
                row = row.child(btns);
                let mut ring_btns = div().flex().flex_row().gap_1();
                for ring in ["local", "org_zdr", "personal", "mesh"] {
                    let active_ring = acct.trust_ring == ring;
                    let prov = acct.provider.clone();
                    let fp = acct.account_fp.clone();
                    ring_btns = ring_btns.child(
                        div()
                            .id(SharedString::from(format!("btn-pool-ring-{ring}-{idx}")))
                            .px_1()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(if active_ring {
                                chrome.accent_primary
                            } else {
                                chrome.bg_canvas
                            }))
                            .border_1()
                            .border_color(rgba8(border))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(if active_ring {
                                chrome.accent_on_primary
                            } else {
                                chrome.fg_secondary
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.run_quota_pool_set_ring(&prov, &fp, ring);
                                cx.notify();
                            }))
                            .child(ring),
                    );
                }
                row = row.child(ring_btns);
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

    div()
        .id("quota-popover-overlay")
        .debug_selector(|| "quota-popover-overlay".to_owned())
        .absolute()
        .bottom(px(34.0))
        .right(px(12.0))
        .w(px(380.0))
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded(px(morph_card_radius_px(intent)))
        .bg(zone1_overlay_bg_palette(spec, intent))
        .border_1()
        .border_color(surface_overlay_hairline_ref(theme_id, chrome))
        .when(shadows_allowed, |el| el.shadow_lg())
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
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
        .child({
            let mut card = div()
                .id("quota-cost-telemetry")
                .debug_selector(|| "quota-cost-telemetry".to_owned())
                .flex()
                .flex_col()
                .gap_1()
                .p_2()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border));
            if !show_telemetry {
                card = card.child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child("BYO quota & cost telemetry hidden in Settings."),
                );
            } else if let Some(u) = usage {
                let (header, detail, alert) = format_quota_cost_telemetry(u);
                card = card
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .justify_between()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_primary))
                            .child("Local Cost & Usage")
                            .child(
                                div()
                                    .text_color(rgba8(if alert {
                                        chrome.status_warn
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .child(header),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(if alert {
                                chrome.status_warn
                            } else {
                                chrome.fg_secondary
                            }))
                            .child(detail),
                    );
            } else {
                card = card
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_primary))
                            .child("Local Cost & Usage"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child("Awaiting daemon usage summary."),
                    );
            }
            card
        })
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
        .child(accounts_col)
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

    let actions_section = if view.shell.is_kiosk_tv() {
        div()
            .text_xs()
            .text_color(rgba8(chrome.fg_muted))
            .child("Read-only TV kiosk — identity actions disabled.")
    } else {
        let mut col = div().flex().flex_col().gap_1();
        for (idx, dev) in view.shell.identity_detail.devices.iter().enumerate() {
            if dev.revoked
                || dev.node_id_hex.len() != 64
                || !dev.node_id_hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            let target_hex = dev.node_id_hex.clone();
            let label = format!("Revoke {}", dev.device_label);
            col = col.child(
                div()
                    .id(("btn-identity-revoke-device", idx))
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .border_1()
                    .border_color(rgba8(surface_divider_ref(theme_id, chrome)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let _ = this.revoke_identity_device_from_popover(&target_hex);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        for (idx, fed) in view.shell.identity_detail.federation.iter().enumerate() {
            if fed.revoked
                || fed.attestation_id_hex.len() != 64
                || !fed
                    .attestation_id_hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            let target_hex = fed.attestation_id_hex.clone();
            let label = format!("Revoke {}", fed.attestation_id_short);
            col = col.child(
                div()
                    .id(("btn-identity-revoke-fed", idx))
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .border_1()
                    .border_color(rgba8(surface_divider_ref(theme_id, chrome)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_primary))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let _ = this.revoke_identity_federation_from_popover(&target_hex);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        col
    };

    div()
        .id("identity-popover-overlay")
        .debug_selector(|| "identity-popover-overlay".to_owned())
        .absolute()
        .bottom(px(34.0))
        .right(px(12.0))
        .w(px(380.0))
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded(px(morph_card_radius_px(intent)))
        .bg(zone1_overlay_bg_palette(spec, intent))
        .border_1()
        .border_color(surface_overlay_hairline_ref(theme_id, chrome))
        .when(shadows_allowed, |el| el.shadow_lg())
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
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
        .child(rows)
        .child(actions_section)
}

pub(crate) fn format_quota_cost_telemetry(
    u: &srx_proto::UsageSummaryResp,
) -> (String, String, bool) {
    let (badge_label, alert) = srx_kit::format_ambient_usage_badge(
        u.prompt_tokens,
        u.completion_tokens,
        u.total_usd_micros,
        u.task_usd_cap_micros,
        &u.circuit_breaker_state,
    );
    let model = if u.active_model.trim().is_empty() {
        "default"
    } else {
        u.active_model.trim()
    };
    let header = format!("{model} · breaker: {}", u.circuit_breaker_state);
    let detail = format!(
        "{badge_label} · {} in / {} out tok",
        u.prompt_tokens, u.completion_tokens
    );
    (header, detail, alert)
}

#[cfg(test)]
mod quota_telemetry_tests {
    use super::format_quota_cost_telemetry;

    #[test]
    fn formats_local_cost_and_usage_normal_and_warning_states() {
        let normal = srx_proto::UsageSummaryResp {
            active_model: "gpt-5".to_owned(),
            prompt_tokens: 1_200,
            completion_tokens: 300,
            total_usd_micros: 125_000,
            task_usd_cap_micros: 500_000,
            campaign_usd_cap_micros: 2_000_000,
            active_sessions: 1,
            active_schedules: 0,
            circuit_breaker_state: "closed".to_owned(),
        };
        let (hdr, detail, alert) = format_quota_cost_telemetry(&normal);
        assert_eq!(hdr, "gpt-5 · breaker: closed");
        assert!(detail.contains("1200 in / 300 out tok"), "{detail}");
        assert!(!alert);

        let high = srx_proto::UsageSummaryResp {
            active_model: "   ".to_owned(),
            total_usd_micros: 450_000,
            circuit_breaker_state: "open".to_owned(),
            ..normal
        };
        let (hdr_hi, _, alert_hi) = format_quota_cost_telemetry(&high);
        assert_eq!(hdr_hi, "default · breaker: open");
        assert!(alert_hi);
    }
}
