//! Unified macOS titlebar and calm 24 px status bar (`design/workbench.md`).

use crate::gpui::assets::{icon, icon_id_styled, resolve_icon_id, sharbh_brand_icon_image};
use crate::gpui::tokens::{
    MACOS_TRAFFIC_LIGHT_INSET, STATUSBAR_H, TITLEBAR_H, allows_elevation_shadow_ref,
    cedar_capsule_palette, morph_chip_radius_px, morph_chrome_bg_palette_opacity,
    morph_control_radius_px, morph_inner_radius_px, morph_pill_radius_px, pill_padding_metrics,
    rgba8, surface_divider_ref, surface_overlay_hairline_ref, tv_capsule_palette,
    zone1_accent_border_ref,
};
use crate::gpui::widgets::{OverflowBarEntry, hover_tooltip, render_overflow_bar};
use crate::gpui_app::{ReviewSubTab, SettingsSection, SharbhDesktopView, native_backend_label};
use gpui::{
    AnyElement, Context, Decorations, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, Window, WindowControlArea, div, img,
    prelude::FluentBuilder, px,
};
use srx_editor::ModalEngine;
use srx_icons::IconStyle;
use srx_kit::{
    ResolvedWindowControls, ToastItem, ToastSeverity, WindowChromePlatform, WindowDecorationMode,
    WorkspaceMode, sanitize_presenter_text,
};
use std::path::Path;

const MAX_STATUS_MESSAGE_CHARS: usize = 160;
const MAX_STATUS_BADGE_CHARS: usize = 64;
const MAX_MULTIPLAYER_PEER_CHARS: usize = 32;
const MAX_TRANSIENT_TOAST_CHARS: usize = 96;

/// Live platform window-chrome snapshot captured during `Render::render` (`design/canvas.md` Stage 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowChromeState {
    pub platform: WindowChromePlatform,
    pub decorations: WindowDecorationMode,
    pub is_fullscreen: bool,
    pub is_maximized: bool,
}

impl WindowChromeState {
    /// Returns the compile-time target platform family.
    #[must_use]
    pub const fn current_platform() -> WindowChromePlatform {
        if cfg!(target_os = "macos") {
            WindowChromePlatform::MacOs
        } else if cfg!(target_os = "windows") {
            WindowChromePlatform::Windows
        } else if cfg!(target_os = "linux") {
            WindowChromePlatform::Linux
        } else {
            WindowChromePlatform::Other
        }
    }

    /// Maps GPUI's [`Decorations`] enum to `srx_kit`'s platform-independent mode.
    #[must_use]
    pub const fn map_gpui_decorations(decorations: Decorations) -> WindowDecorationMode {
        match decorations {
            Decorations::Server => WindowDecorationMode::Server,
            Decorations::Client { .. } => WindowDecorationMode::Client,
        }
    }

    /// Captures live chrome metadata from the active GPUI [`Window`].
    #[must_use]
    pub fn from_window(window: &Window) -> Self {
        Self {
            platform: Self::current_platform(),
            decorations: Self::map_gpui_decorations(window.window_decorations()),
            is_fullscreen: window.is_fullscreen(),
            is_maximized: window.is_maximized(),
        }
    }
}

/// Renders the clickable macOS fullscreen top-left reveal anchor (`design/canvas.md` Stage 4).
pub fn render_macos_fullscreen_reveal_anchor(
    view: &SharbhDesktopView,
    controls: &ResolvedWindowControls,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> Option<AnyElement> {
    if !controls.show_macos_fullscreen_reveal_anchor {
        return None;
    }
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    Some(
        div()
            .id("btn-macos-fullscreen-reveal")
            .debug_selector(|| "btn-macos-fullscreen-reveal".to_owned())
            .flex_shrink_0()
            .w(px(28.0))
            .h(px(28.0))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(4.0))
            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
            .cursor_pointer()
            .on_click(cx.listener(|this, _, _, cx| {
                this.toggle_fullscreen_reveal_anchor();
                cx.notify();
            }))
            .child(icon("chevron-down", 13.0, chrome.fg_secondary))
            .into_any_element(),
    )
}

/// Renders Windows 11 (`Max` always visible, `0 ms` `Min`/`Close` wake) and Linux CSD caption buttons.
///
/// Returns `None` on macOS, kiosk TV, and Linux tiling WMs (`Decorations::Server`).
pub fn render_platform_window_controls(
    view: &SharbhDesktopView,
    controls: &ResolvedWindowControls,
    is_maximized: bool,
    height_px: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> Option<AnyElement> {
    if !controls.show_min_button && !controls.show_max_button && !controls.show_close_button {
        return None;
    }
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let max_fg = if controls.windows_resting_low_chroma_max {
        chrome.fg_secondary
    } else {
        chrome.fg_primary
    };
    let mut row = div()
        .id("window-caption-controls")
        .debug_selector(|| "window-caption-controls".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .flex_shrink_0()
        .h(px(height_px))
        .on_hover(cx.listener(|this, hovered: &bool, _, cx| {
            if this.caption_zone_hovered != *hovered {
                this.caption_zone_hovered = *hovered;
                cx.notify();
            }
        }));
    if controls.show_min_button {
        row = row.child(
            div()
                .id("btn-window-min")
                .debug_selector(|| "btn-window-min".to_owned())
                .w(px(36.0))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .text_sm()
                .text_color(rgba8(chrome.fg_secondary))
                .hover(|s| {
                    s.bg(rgba8(chrome.bg_hover))
                        .text_color(rgba8(chrome.fg_primary))
                })
                .cursor_pointer()
                .window_control_area(WindowControlArea::Min)
                .on_click(|_, window, _| {
                    window.minimize_window();
                })
                .child("−"),
        );
    }
    if controls.show_max_button {
        row = row.child(
            div()
                .id("btn-window-max")
                .debug_selector(|| "btn-window-max".to_owned())
                .w(px(36.0))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(rgba8(max_fg))
                .hover(|s| {
                    s.bg(rgba8(chrome.bg_hover))
                        .text_color(rgba8(chrome.fg_primary))
                })
                .cursor_pointer()
                .window_control_area(WindowControlArea::Max)
                .on_click(|_, window, _| {
                    window.zoom_window();
                })
                .child(if is_maximized { "❐" } else { "□" }),
        );
    }
    if controls.show_close_button {
        row = row.child(
            div()
                .id("btn-window-close")
                .debug_selector(|| "btn-window-close".to_owned())
                .w(px(36.0))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .hover(|s| s.bg(rgba8(chrome.status_fail)))
                .cursor_pointer()
                .window_control_area(WindowControlArea::Close)
                .on_click(|_, window, _| {
                    window.remove_window();
                })
                .child(icon("x", 12.0, chrome.fg_primary)),
        );
    }
    Some(row.into_any_element())
}

/// Renders the minimal 40 px unified titlebar with progressive disclosure.
pub fn render_titlebar(
    view: &SharbhDesktopView,
    win_chrome: WindowChromeState,
    viewport_w: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let compact_bar = viewport_w < 1040.0;
    let narrow_bar = viewport_w < 768.0;
    let ide_active = view.shell.layout.mode == WorkspaceMode::IdeFull;
    let tight_ide = ide_active && viewport_w < 1480.0;
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = surface_divider_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let inner_r = morph_inner_radius_px(intent);
    let pill_r = morph_control_radius_px(intent);
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
    let dm = view.effective_density_metrics();
    let pill_badge_r = morph_pill_radius_px(intent);
    let pill_pad = pill_padding_metrics(view.effective_density().effective);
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
    let ws_label = sanitize_chrome_inline(ws_name, 14, "sharbh");
    let branch = view
        .selected_worktree
        .as_deref()
        .and_then(|id| live.worktrees.iter().find(|w| w.id == id))
        .map(|w| w.branch.as_str())
        .unwrap_or("main");
    let branch_label = sanitize_chrome_inline(branch, 14, "main");
    let win_controls = view.resolved_window_controls(
        win_chrome.platform,
        win_chrome.decorations,
        win_chrome.is_fullscreen,
        true,
    );
    let left_pad = if win_controls.reserve_macos_traffic_lights {
        MACOS_TRAFFIC_LIGHT_INSET
    } else {
        12.0
    };
    let macos_fs_anchor = render_macos_fullscreen_reveal_anchor(view, &win_controls, cx);
    let platform_win_controls = render_platform_window_controls(
        view,
        &win_controls,
        win_chrome.is_maximized,
        TITLEBAR_H,
        cx,
    );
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
        .when(platform_win_controls.is_none(), |el| el.pr_3())
        .bg(morph_chrome_bg_palette_opacity(
            spec,
            intent,
            view.shell.chrome_opacity_effective_pct,
        ))
        .when(theme_id.is_high_contrast(), |el| {
            el.border_b_1()
                .border_color(rgba8(zone1_accent_border_ref(theme_id, chrome, intent)))
        })
        .when(
            !theme_id.is_high_contrast() && allows_elevation_shadow_ref(theme_id),
            |el| el.shadow_sm(),
        )
        .when_some(macos_fs_anchor, |el, anchor| el.child(anchor))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .flex_shrink_0()
                .gap_2()
                .child(if let Some(brand_img) = sharbh_brand_icon_image() {
                    img(brand_img)
                        .w(px(18.0))
                        .h(px(18.0))
                        .rounded(px(4.0))
                        .into_any_element()
                } else {
                    icon("sharbh-mark", 16.0, chrome.accent_primary).into_any_element()
                })
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(ws_label),
                )
                .when(!compact_bar && !tight_ide, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px(px(f32::from(pill_pad.badge_px)))
                            .py(px(f32::from(pill_pad.badge_py)))
                            .rounded(px(pill_badge_r))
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
                            .rounded(px(morph_chip_radius_px(intent)))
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
                .min_w(px(80.0))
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
                .justify_center()
                .flex_shrink_0()
                .w(px(28.0))
                .h(px(28.0))
                .rounded(px(pill_r))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .cursor_pointer()
                .tooltip(hover_tooltip(
                    "Command Palette (⌘K)",
                    "Search commands, files, sessions, and actions.",
                    chrome,
                    border,
                ))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_palette();
                    cx.notify();
                }))
                .child(icon("search", 13.0, chrome.fg_muted)),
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
                .gap(px(if tight_ide {
                    4.0
                } else {
                    dm.item_gap_px as f32
                }))
                .when(!kiosk && !compact_bar, |el| {
                    let thread_active = view.shell.layout.mode == WorkspaceMode::ThreadFirst;
                    let ide_active = !thread_active;
                    let thread_fg = if thread_active {
                        chrome.accent_primary
                    } else {
                        chrome.fg_muted
                    };
                    let ide_fg = if ide_active {
                        chrome.accent_primary
                    } else {
                        chrome.fg_muted
                    };
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .p(px(2.0))
                            .rounded(px(pill_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .child(
                                div()
                                    .id("btn-mode-thread")
                                    .debug_selector(|| "btn-mode-thread".to_owned())
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_center()
                                    .min_w(px(28.0))
                                    .h(px(24.0))
                                    .rounded(px(inner_r))
                                    .when(thread_active, |b| b.bg(rgba8(chrome.bg_selection)))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .cursor_pointer()
                                    .tooltip(hover_tooltip(
                                        "Focus Mode",
                                        "Show the thread-first agent conversation workspace.",
                                        chrome,
                                        border,
                                    ))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.set_workspace_mode(WorkspaceMode::ThreadFirst);
                                        cx.notify();
                                    }))
                                    .child(icon("message-square", 13.0, thread_fg)),
                            )
                            .child(
                                div()
                                    .id("btn-mode-ide")
                                    .debug_selector(|| "btn-mode-ide".to_owned())
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_center()
                                    .min_w(px(28.0))
                                    .h(px(24.0))
                                    .rounded(px(inner_r))
                                    .when(ide_active, |b| b.bg(rgba8(chrome.bg_selection)))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .cursor_pointer()
                                    .tooltip(hover_tooltip(
                                        "IDE Mode",
                                        "Show the full IDE layout with code editor, explorer, and inspector.",
                                        chrome,
                                        border,
                                    ))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.set_workspace_mode(WorkspaceMode::IdeFull);
                                        cx.notify();
                                    }))
                                    .child(icon("columns", 13.0, ide_fg)),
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
                                .bg(rgba8(chrome.bg_recessed))
                                .child(canvas_tool_btn(
                                    "btn-tool-terminal",
                                    "terminal",
                                    "Terminal",
                                    false,
                                    view.terminal_drawer_open
                                        && view.active_stage_overlay.is_none(),
                                    inner_r,
                                    chrome,
                                    cx.listener(|this, _, _, cx| {
                                        this.toggle_terminal_drawer_pill();
                                        cx.notify();
                                    }),
                                ))
                                .child(canvas_tool_btn(
                                    "btn-tool-review",
                                    "diff",
                                    "Review",
                                    false,
                                    view.inspector_open
                                        && view.active_drawer_tool == srx_kit::ToolId::Review
                                        && view.review_sub_tab == ReviewSubTab::Diff,
                                    inner_r,
                                    chrome,
                                    cx.listener(|this, _, _, cx| {
                                        let _ = this.open_tool(srx_kit::ToolId::Review);
                                        cx.notify();
                                    }),
                                ))
                                .child(canvas_tool_btn(
                                    "btn-tool-browser",
                                    "globe",
                                    "Browser",
                                    false,
                                    view.inspector_open
                                        && view.active_drawer_tool == srx_kit::ToolId::Browser,
                                    inner_r,
                                    chrome,
                                    cx.listener(|this, _, _, cx| {
                                        let _ = this.open_tool(srx_kit::ToolId::Browser);
                                        let _ = this
                                            .focus_input(crate::gpui_app::InputTarget::BrowserUrl);
                                        cx.notify();
                                    }),
                                ))
                                .child(canvas_tool_btn(
                                    "btn-tool-files",
                                    "folder",
                                    "Files",
                                    false,
                                    view.active_stage_overlay.is_none()
                                        && view.shell.layout.mode == WorkspaceMode::IdeFull,
                                    inner_r,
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
                    let show_label = active_pending
                        || view.workbench_surface_cfg.chrome_posture
                            == srx_kit::ChromePosture::Pinned;
                    let cap = cedar_capsule_palette(spec);
                    let (fg, label) = if active_pending {
                        (cap.fg(), format!("{pending} pending · Alt+A"))
                    } else {
                        (chrome.fg_muted, "0 pending".to_owned())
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
                        .when(active_pending, |b| {
                            b.bg(rgba8(cap.bg()))
                                .border_1()
                                .border_color(rgba8(cap.border()))
                                .font_weight(FontWeight::SEMIBOLD)
                        })
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(fg))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_approval_capsule();
                            cx.notify();
                        }))
                        .child(icon("shield", 12.0, fg))
                        .when(show_label, |el| el.child(label))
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
                                    this.toggle_inspector(Some(srx_kit::ToolId::BackgroundTasks));
                                    cx.notify();
                                }))
                                .child(label)
                                .when(!kiosk, |pill| {
                                    pill.child(
                                        div()
                                            .id("mp-pill-follow")
                                            .px_1()
                                            .rounded(px(inner_r))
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
                                            .rounded(px(inner_r))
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
                                            .rounded(px(inner_r))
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
                                            .rounded(px(inner_r))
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
                    view.workbench_surface_cfg.chrome_posture == srx_kit::ChromePosture::Pinned,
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
                .child(drawer_pill(
                    "btn-outliner-toggle",
                    "layers",
                    "Notes",
                    view.workbench_surface_cfg.chrome_posture == srx_kit::ChromePosture::Pinned,
                    view.outliner.active,
                    pill_r,
                    dm.row_px as f32,
                    dm.row_py as f32,
                    chrome,
                    border,
                    cx.listener(|this, _, _, cx| {
                        if this.outliner.active {
                            this.outliner.active = false;
                        } else {
                            this.open_journal_view();
                        }
                        cx.notify();
                    }),
                ))
                .when(!narrow_bar, |el| {
                    el.child(drawer_pill(
                        "btn-inspector-toggle",
                        "diff",
                        &format!("Diff +{diff_add}/-{diff_del}"),
                        view.workbench_surface_cfg.chrome_posture == srx_kit::ChromePosture::Pinned,
                        view.inspector_open
                            && view.active_drawer_tool == srx_kit::ToolId::Review
                            && view.review_sub_tab == ReviewSubTab::Diff,
                        pill_r,
                        dm.row_px as f32,
                        dm.row_py as f32,
                        chrome,
                        border,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_inspector(Some(srx_kit::ToolId::Review));
                            cx.notify();
                        }),
                    ))
                })
                .when(!kiosk && !narrow_bar, |el| {
                    el.child(drawer_pill(
                        "btn-browser-toggle",
                        "globe",
                        "Browser",
                        view.workbench_surface_cfg.chrome_posture == srx_kit::ChromePosture::Pinned,
                        view.inspector_open && view.active_drawer_tool == srx_kit::ToolId::Browser,
                        pill_r,
                        dm.row_px as f32,
                        dm.row_py as f32,
                        chrome,
                        border,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_inspector(Some(srx_kit::ToolId::Browser));
                            if this.inspector_open
                                && this.active_drawer_tool == srx_kit::ToolId::Browser
                            {
                                let _ = this.focus_input(crate::gpui_app::InputTarget::BrowserUrl);
                            }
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
                            .when(badges.failed_tasks > 0, |b| {
                                b.bg(rgba8(chrome.bg_elevated))
                                    .border_1()
                                    .border_color(rgba8(chrome.status_fail))
                            })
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
                        view.workbench_surface_cfg.chrome_posture == srx_kit::ChromePosture::Pinned,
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
                        border,
                        "Cycle Split Layout",
                        "Switch center pane split and terminal drawer layout.",
                        cx.listener(|this, _, _, cx| {
                            this.cycle_center_split();
                            cx.notify();
                        }),
                    ))
                })
                .when(!kiosk, |el| {
                    let top_bar_pinned = !(view.workbench_surface_cfg.chrome_posture
                        == srx_kit::ChromePosture::Canvas
                        && view.tab_strip.visibility == srx_kit::TabStripVisibility::AutoHide);
                    let (pin_title, pin_detail) = if top_bar_pinned {
                        (
                            "Auto-Hide Top Bar",
                            "Hide the top bar at rest and reveal it on hover.",
                        )
                    } else {
                        ("Pin Top Bar", "Keep the top bar permanently visible.")
                    };
                    el.child(icon_btn(
                        "btn-titlebar-pin-top-bar",
                        "pin",
                        top_bar_pinned,
                        pill_r,
                        chrome,
                        border,
                        pin_title,
                        pin_detail,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_top_bar_pin();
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
                    border,
                    "Settings",
                    "Open appearance, agent, and workspace settings.",
                    cx.listener(|this, _, _, cx| {
                        this.open_settings();
                        cx.notify();
                    }),
                )),
        )
        .when_some(platform_win_controls, |el, ctrls| el.child(ctrls))
}

fn truncate_titlebar_label(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let clean = sanitize_presenter_text(raw);
    if clean.chars().count() <= max_chars {
        return clean;
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = clean.chars().take(keep).collect();
    out.push('…');
    out
}

pub(crate) fn sanitize_chrome_inline(raw: &str, max_chars: usize, fallback: &str) -> String {
    let clean = truncate_titlebar_label(raw, max_chars);
    if clean.is_empty() {
        fallback.to_owned()
    } else {
        clean
    }
}

pub(crate) fn build_transient_status_toast(message: &str) -> ToastItem {
    let text = truncate_titlebar_label(message, MAX_TRANSIENT_TOAST_CHARS);
    ToastItem::new(1, text, ToastSeverity::Info, 0, 3_000)
}

#[allow(clippy::too_many_arguments)]
fn drawer_pill(
    id: &'static str,
    glyph: &'static str,
    label: &str,
    show_label: bool,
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
        .justify_center()
        .gap_1()
        .min_w(px(28.0))
        .h(px(28.0))
        .when(show_label, |el| el.px(px(pad_x)).py(px(pad_y.min(4.0))))
        .rounded(px(radius_px))
        .when(active, |el| {
            el.bg(rgba8(chrome.bg_selection))
                .border_1()
                .border_color(rgba8(border))
        })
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
        .when(show_label, |el| el.child(label.to_owned()))
}

#[allow(clippy::too_many_arguments)]
fn icon_btn(
    id: &'static str,
    glyph: &'static str,
    active: bool,
    radius_px: f32,
    chrome: &srx_icons::theme::ChromeTokens,
    border: srx_icons::theme::Rgba8,
    tooltip_title: &'static str,
    tooltip_detail: &'static str,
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
        .tooltip(hover_tooltip(tooltip_title, tooltip_detail, chrome, border))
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

/// Returns a concise Sublime-style syntax display label for `rel_path`.
pub(crate) fn syntax_display_name(rel_path: &str) -> &'static str {
    let lower = rel_path.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    if !lower.contains('.') {
        return "Plain Text";
    }
    match ext {
        "rs" => "Rust",
        "ts" | "tsx" | "mts" | "cts" => "TypeScript",
        "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
        "py" | "pyi" => "Python",
        "go" => "Go",
        "md" | "markdown" => "Markdown",
        "json" | "jsonc" => "JSON",
        "toml" => "TOML",
        "yaml" | "yml" => "YAML",
        "html" | "htm" => "HTML",
        "css" | "scss" => "CSS",
        "sql" => "SQL",
        "sh" | "bash" | "zsh" => "Shell",
        "c" | "h" => "C",
        "cc" | "cpp" | "cxx" | "hpp" => "C++",
        "zig" => "Zig",
        "xml" => "XML",
        "csv" => "CSV",
        "tsv" | "tab" => "TSV",
        _ => "Plain Text",
    }
}

/// Formats the Sublime status bar cursor/selection/keymap indicator for `doc`.
pub(crate) fn format_cursor_status_label(
    doc: &crate::workspace::EditorDocument,
    keymap_label: &str,
) -> String {
    let cursor_count = doc.cursors.selections.len();
    let selected_chars: u64 = doc
        .cursors
        .selections
        .iter()
        .map(|s| {
            let (a, b) = s.ordered();
            b.0.saturating_sub(a.0)
        })
        .sum();
    let mut out = format!("Ln {}, Col {}", doc.cursor_line + 1, doc.cursor_col + 1);
    if cursor_count > 1 {
        out.push_str(&format!(" ({cursor_count} cursors)"));
    }
    if selected_chars > 0 {
        out.push_str(&format!(" ({selected_chars} sel)"));
    }
    out.push_str(&format!(" · {keymap_label}"));
    if doc.is_macro_recording() {
        out.push_str(" · [REC]");
    }
    out
}

/// Renders the calm 24 px bottom status bar with sealed pending-approval signal.
pub fn render_status_bar(
    view: &SharbhDesktopView,
    viewport_w: u32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let narrow_desktop = viewport_w < 768;
    let right_budget_px = viewport_w.saturating_sub(540).max(180);
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = surface_divider_ref(theme_id, chrome);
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
    let scm_branch = view.scm.branch.clone();
    let scm_staged = view.scm.staged.len();
    let scm_unstaged = view.scm.unstaged.len();
    let has_workspace_root = view.workspace.root.is_some();
    let cursor_meta = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| format!("Ln {}, Col 1", d.cursor_line + 1))
        .unwrap_or_else(|| "Ln 1, Col 1".to_owned());
    let locale_tag = view.shell.ide().i18n.active_locale().as_str().to_owned();
    let zen_active = view.shell.ide().zen_mode.active;
    let kiosk = view.shell.is_kiosk_tv();
    let usage_chip = if view.settings_desk.model.show_byo_quota_telemetry {
        view.tasks_tool
            .usage
            .as_ref()
            .or(live.usage_summary.as_ref())
            .map(|u| {
                srx_kit::format_ambient_usage_badge(
                    u.prompt_tokens,
                    u.completion_tokens,
                    u.total_usd_micros,
                    u.task_usd_cap_micros,
                    &u.circuit_breaker_state,
                )
            })
    } else {
        None
    };
    let (quota_chip, alert_slot_label) = resolve_status_quota_and_alert(view);
    let shell_meta = view
        .selected_session
        .as_deref()
        .and_then(|id| live.sessions.iter().find(|s| s.session_id == id))
        .map(|s| {
            let short = Path::new(&s.program)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("sh");
            let clean_short = sanitize_chrome_inline(short, 24, "sh");
            let dims = view
                .terminal_emulators
                .get(&s.session_id)
                .map(|t| format!("{}x{}", t.cols(), t.rows()))
                .unwrap_or_else(|| "120x28".to_owned());
            format!("{clean_short} · {dims}")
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
        .bg(morph_chrome_bg_palette_opacity(
            &view.shell.active_palette(),
            view.shell.active_effect_intent(),
            view.shell.chrome_opacity_effective_pct,
        ))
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
                .when(!scm_branch.is_empty() || has_workspace_root, |el| {
                    let branch_base = if scm_branch.is_empty() {
                        "git".to_owned()
                    } else {
                        sanitize_chrome_inline(&scm_branch, 28, "git")
                    };
                    let mut label = branch_base;
                    if scm_staged > 0 {
                        label.push_str(&format!(" +{scm_staged}"));
                    }
                    if scm_unstaged > 0 {
                        label.push_str(&format!(" ~{scm_unstaged}"));
                    }
                    el.child(
                        div()
                            .id("status-git-branch")
                            .debug_selector(|| "status-git-branch".to_owned())
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .px_1()
                            .rounded(px(status_chip_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_color(rgba8(chrome.fg_secondary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.set_activity_bar_view(
                                    crate::gpui_app::ActivityBarView::SourceControl,
                                );
                                cx.notify();
                            }))
                            .child(icon("git-branch", 11.0, chrome.fg_secondary))
                            .child(truncate_titlebar_label(&label, MAX_STATUS_BADGE_CHARS)),
                    )
                })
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
                .child(truncate_titlebar_label(
                    &view.status_message,
                    MAX_STATUS_MESSAGE_CHARS,
                )),
        )
        .child({
            let mut right_entries: Vec<OverflowBarEntry> = Vec::new();
            if live.plugins_safe_mode {
                right_entries.push(OverflowBarEntry {
                    id: "plugins-safe",
                    min_width_px: 100,
                    priority: 1,
                    element: div()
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
                            this.toggle_inspector(Some(srx_kit::ToolId::Plugins));
                            cx.notify();
                        }))
                        .child(icon("package", 11.0, chrome.status_warn))
                        .child("Plugins: SAFE")
                        .into_any_element(),
                });
            }
            if valid_slot_count > 0 {
                right_entries.push(OverflowBarEntry {
                    id: "plugin-slots",
                    min_width_px: 68,
                    priority: 4,
                    element: div()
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
                            this.toggle_inspector(Some(srx_kit::ToolId::Plugins));
                            cx.notify();
                        }))
                        .child(icon("package", 11.0, chrome.accent_primary))
                        .child(format!("{valid_slot_count} slots"))
                        .into_any_element(),
                });
            }
            if !narrow_desktop || view.shell.standalone_app_mode().is_some() {
                let posture_label = view.shell.posture_badge_label();
                let posture_text = if let Some(mode) = view.shell.standalone_app_mode() {
                    format!("{posture_label} ({})", mode.as_str())
                } else {
                    posture_label.to_owned()
                };
                let posture_text = truncate_titlebar_label(&posture_text, MAX_STATUS_BADGE_CHARS);
                let is_standalone = view.shell.standalone_app_mode().is_some();
                right_entries.push(OverflowBarEntry {
                    id: "posture-badge",
                    min_width_px: 132,
                    priority: if is_standalone { 1 } else { 5 },
                    element: div()
                        .id("status-posture-badge")
                        .debug_selector(|| "status-posture-badge".to_owned())
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .rounded(px(status_chip_r))
                        .text_color(rgba8(if is_standalone {
                            chrome.status_warn
                        } else {
                            chrome.fg_muted
                        }))
                        .child(posture_text)
                        .into_any_element(),
                });
            }
            if let Some(label) = mesh_badge {
                right_entries.push(OverflowBarEntry {
                    id: "mesh-badge",
                    min_width_px: 84,
                    priority: 4,
                    element: div()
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
                        .child(truncate_titlebar_label(&label, MAX_STATUS_BADGE_CHARS))
                        .into_any_element(),
                });
            }
            if let Some(label) = id_badge {
                right_entries.push(OverflowBarEntry {
                    id: "identity-badge",
                    min_width_px: 88,
                    priority: 1,
                    element: div()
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
                        .child(truncate_titlebar_label(&label, MAX_STATUS_BADGE_CHARS))
                        .into_any_element(),
                });
            }
            if let Some(label) = blob_badge {
                right_entries.push(OverflowBarEntry {
                    id: "blob-badge",
                    min_width_px: 80,
                    priority: 4,
                    element: div()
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
                        .child(truncate_titlebar_label(&label, MAX_STATUS_BADGE_CHARS))
                        .into_any_element(),
                });
            }
            if let Some(label) = alert_slot_label {
                right_entries.push(OverflowBarEntry {
                    id: "alert-slot",
                    min_width_px: 104,
                    priority: 1,
                    element: div()
                        .id("status-alert-slot")
                        .debug_selector(|| "status-alert-slot".to_owned())
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .px_2()
                        .rounded(px(status_chip_r))
                        .bg(rgba8(chrome.bg_elevated))
                        .when(theme_id.is_high_contrast(), |el| {
                            el.border_1().border_color(rgba8(chrome.status_warn))
                        })
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.status_warn))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_settings_section(SettingsSection::Diagnostics);
                            cx.notify();
                        }))
                        .child(icon("shield", 11.0, chrome.status_warn))
                        .child(truncate_titlebar_label(&label, MAX_STATUS_BADGE_CHARS))
                        .into_any_element(),
                });
            }
            if let Some((label, alert)) = quota_chip.or(usage_chip) {
                right_entries.push(OverflowBarEntry {
                    id: "quota-pill",
                    min_width_px: 96,
                    priority: 2,
                    element: div()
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
                        .child(truncate_titlebar_label(&label, MAX_STATUS_BADGE_CHARS))
                        .into_any_element(),
                });
            }
            right_entries.push(OverflowBarEntry {
                id: "profile-badge",
                min_width_px: 64,
                priority: 3,
                element: div()
                    .id("status-profile-badge")
                    .px_1()
                    .rounded(px(status_chip_r))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .when(!kiosk, |el| {
                        el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                            let res = this.execute_palette_action("profile: cycle");
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                    })
                    .child(sanitize_chrome_inline(&active_profile, 32, "default"))
                    .into_any_element(),
            });
            if view.workspace.active_doc.is_none() {
                right_entries.push(OverflowBarEntry {
                    id: "cursor-meta",
                    min_width_px: 112,
                    priority: 5,
                    element: div().child(cursor_meta).into_any_element(),
                });
                right_entries.push(OverflowBarEntry {
                    id: "encoding",
                    min_width_px: 72,
                    priority: 7,
                    element: div().child("UTF-8 · LF").into_any_element(),
                });
            }
            if let Some(doc) = view.workspace.active_doc.as_ref() {
                let indent_label = doc.indentation_label();
                let next_spaces = !doc.indentation.use_spaces;
                let eol_label = match doc.buffer.encoding().line_ending {
                    srx_editor::LineEnding::Lf => "UTF-8 · LF",
                    srx_editor::LineEnding::Crlf => "UTF-8 · CRLF",
                };
                let syntax_label = syntax_display_name(&doc.rel_path);
                right_entries.push(OverflowBarEntry {
                    id: "indent",
                    min_width_px: 68,
                    priority: 6,
                    element: div()
                        .id("status-indent")
                        .px_1()
                        .rounded(px(status_chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .when(!kiosk, |el| {
                            el.cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res =
                                        this.convert_active_indentation(next_spaces).map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                        })
                        .child(indent_label)
                        .into_any_element(),
                });
                right_entries.push(OverflowBarEntry {
                    id: "encoding",
                    min_width_px: 78,
                    priority: 7,
                    element: div()
                        .id("status-eol")
                        .px_1()
                        .rounded(px(status_chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .when(!kiosk, |el| {
                            el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                let res = this.toggle_active_line_ending().map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                        })
                        .child(eol_label)
                        .into_any_element(),
                });
                right_entries.push(OverflowBarEntry {
                    id: "syntax",
                    min_width_px: 64,
                    priority: 7,
                    element: div()
                        .id("status-syntax")
                        .px_1()
                        .child(syntax_label)
                        .into_any_element(),
                });
            }
            right_entries.push(OverflowBarEntry {
                id: "locale",
                min_width_px: 40,
                priority: 7,
                element: div()
                    .child(truncate_titlebar_label(&locale_tag, MAX_STATUS_BADGE_CHARS))
                    .into_any_element(),
            });
            right_entries.push(OverflowBarEntry {
                id: "morph-chip",
                min_width_px: if narrow_desktop { 56 } else { 84 },
                priority: 0,
                element: div()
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
                        |el| el.text_color(rgba8(chrome.fg_secondary)),
                    )
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_morph_popover();
                        cx.notify();
                    }))
                    .child(view.shell.morph_status_chip(narrow_desktop))
                    .into_any_element(),
            });
            if let Some(doc) = view.workspace.active_doc.as_ref() {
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
                let label = format_cursor_status_label(doc, km);
                right_entries.push(OverflowBarEntry {
                    id: "cursor-meta",
                    min_width_px: 112,
                    priority: 5,
                    element: div()
                        .id("status-cursor-meta")
                        .px_1()
                        .rounded(px(status_chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_color(rgba8(chrome.fg_secondary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_goto_line();
                            cx.notify();
                        }))
                        .child(label)
                        .into_any_element(),
                });
            }
            right_entries.push(OverflowBarEntry {
                id: "theme-slug",
                min_width_px: 84,
                priority: 8,
                element: div()
                    .child(truncate_titlebar_label(
                        view.shell.theme_ref().slug(),
                        MAX_STATUS_BADGE_CHARS,
                    ))
                    .into_any_element(),
            });
            right_entries.push(OverflowBarEntry {
                id: "shortcut-hint",
                min_width_px: 104,
                priority: 9,
                element: div()
                    .child(if cfg!(target_os = "macos") {
                        "Cmd+K  Cmd+\\"
                    } else {
                        "Ctrl+K  Ctrl+\\"
                    })
                    .into_any_element(),
            });
            render_overflow_bar(
                "status-right",
                right_budget_px,
                dm.item_gap_px.into(),
                right_entries,
            )
            .flex_shrink_0()
        })
}

#[allow(clippy::too_many_arguments)]
fn canvas_tool_btn(
    id: &'static str,
    glyph: &'static str,
    label: &'static str,
    show_label: bool,
    active: bool,
    chip_r: f32,
    chrome: &srx_icons::theme::ChromeTokens,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let fg = if active {
        chrome.accent_primary
    } else {
        chrome.fg_muted
    };
    div()
        .id(id)
        .debug_selector(move || id.to_owned())
        .flex()
        .flex_row()
        .items_center()
        .justify_center()
        .gap_1()
        .min_w(px(28.0))
        .h(px(24.0))
        .when(show_label, |b| b.px_2())
        .rounded(px(chip_r))
        .when(active, |b| {
            b.bg(rgba8(chrome.bg_selection))
                .font_weight(FontWeight::SEMIBOLD)
        })
        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
        .text_xs()
        .text_color(rgba8(fg))
        .cursor_pointer()
        .on_click(on_click)
        .when(!show_label, |b| b.child(icon(glyph, 13.0, fg)))
        .when(show_label, |b| b.child(label))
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
        let clean_target = sanitize_chrome_inline(target, MAX_MULTIPLAYER_PEER_CHARS, "peer");
        return Some(format!(
            "Multiplayer · {peer_count} peers · following {clean_target}"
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

pub(crate) fn resolve_status_quota_and_alert(
    view: &SharbhDesktopView,
) -> (Option<(String, bool)>, Option<String>) {
    let live = view.shell.live_state();
    let show_quota = view.settings_desk.model.show_byo_quota_telemetry;
    let sys_now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0);
    let latest_updated_ns = live
        .quota_summary
        .iter()
        .flat_map(|q| q.windows.iter().map(|w| w.updated_ns))
        .chain(
            live.pool_status
                .iter()
                .flat_map(|p| p.accounts.iter().map(|a| a.updated_ns)),
        )
        .max()
        .unwrap_or(0);
    let now_ns = sys_now_ns.max(latest_updated_ns);
    let pool_exhausted = if show_quota {
        live.pool_status.as_ref().and_then(|pool| {
            crate::gpui::palette::pool_exhaustion_summary(pool, live.quota_summary.as_ref(), now_ns)
        })
    } else {
        None
    };
    let quota_chip = if !show_quota {
        None
    } else if pool_exhausted.is_some() {
        Some(("Quota: Exhausted".to_owned(), true))
    } else {
        live.quota_summary
            .as_ref()
            .map(|q| crate::shell::DesktopShell::format_quota_pill_label_at(q, now_ns))
    };
    let alert_slot_label = if pool_exhausted.is_some() {
        Some("Quota Exhausted".to_owned())
    } else if show_quota
        && let Some(ref q) = live.quota_summary
        && q.quarantined_accounts > 0
    {
        Some(format!("{} acct quarantined", q.quarantined_accounts))
    } else if live.egress_tier == Some(srx_proto::EgressTier::AirgapLocal) {
        Some("AirgapLocal".to_owned())
    } else {
        None
    };
    (quota_chip, alert_slot_label)
}

/// Renders the minimal `28 px` pure-canvas drag strip (`design/minimal.md`).
///
/// Keeps macOS traffic-light clearance, optional `1 px` high-contrast hairline (`auto_hc` /
/// `AccessKit`), and a width-isolated `Zone-0` beacon whenever `policy.zone0_pierced` is `true`.
pub fn render_canvas_drag_strip(
    view: &SharbhDesktopView,
    win_chrome: WindowChromeState,
    viewport_w: f32,
    policy: &srx_kit::ResolvedChromePolicy,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let border = surface_divider_ref(theme_id, chrome);
    let kiosk = view.shell.is_kiosk_tv();
    let win_controls = view.resolved_window_controls(
        win_chrome.platform,
        win_chrome.decorations,
        win_chrome.is_fullscreen,
        false,
    );
    let left_pad = if win_controls.reserve_macos_traffic_lights {
        MACOS_TRAFFIC_LIGHT_INSET
    } else {
        12.0
    };
    let macos_fs_anchor = render_macos_fullscreen_reveal_anchor(view, &win_controls, cx);
    let platform_win_controls =
        render_platform_window_controls(view, &win_controls, win_chrome.is_maximized, 28.0, cx);
    let live = view.shell.live_state();
    let pending = live
        .pending_approval_count
        .saturating_add(live.open_gate_count);
    let raw_lock = (policy.pin_reasons & srx_kit::Zone0PinReason::PtyRawLockActive.bit()) != 0;
    let cloud_egress = (policy.pin_reasons & srx_kit::Zone0PinReason::CloudEgressActive.bit()) != 0;
    let offline_err = (policy.pin_reasons & srx_kit::Zone0PinReason::OfflineError.bit()) != 0;
    let policy_trust_blocked =
        (policy.pin_reasons & srx_kit::Zone0PinReason::PolicyOrTrustBlocked.bit()) != 0;
    let capture_autonomy =
        (policy.pin_reasons & srx_kit::Zone0PinReason::LiveCaptureOrAutonomy.bit()) != 0;
    let quota_degraded =
        (policy.pin_reasons & srx_kit::Zone0PinReason::QuotaOrBreakerDegraded.bit()) != 0;

    let mut beacon_slot = div()
        .flex()
        .flex_row()
        .items_center()
        .justify_end()
        .gap_2()
        .flex_shrink_0();

    if policy.zone0_pierced {
        let cap = if theme_id.is_high_contrast() {
            cedar_capsule_palette(&spec)
        } else {
            tv_capsule_palette(&spec)
        };
        let mut pills: Vec<gpui::AnyElement> = Vec::new();
        if pending > 0 || view.approval_capsule_open {
            pills.push(
                div()
                    .id("canvas-zone0-approval-beacon")
                    .debug_selector(|| "canvas-zone0-approval-beacon".to_owned())
                    .px_2()
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(rgba8(cap.bg()))
                    .border_1()
                    .border_color(rgba8(cap.border()))
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(cap.fg()))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.approval_beacon_popover_open = !this.approval_beacon_popover_open;
                        if this.approval_beacon_popover_open && this.approval_capsule_open {
                            this.approval_beacon_popover_open = false;
                            this.open_approval_capsule();
                        }
                        cx.notify();
                    }))
                    .child(format!(
                        "{} approval{} (Alt+A)",
                        pending.max(1),
                        if pending == 1 { "" } else { "s" }
                    ))
                    .into_any_element(),
            );
        }
        if raw_lock {
            pills.push(
                div()
                    .id("canvas-zone0-rawlock-beacon")
                    .debug_selector(|| "canvas-zone0-rawlock-beacon".to_owned())
                    .px_2()
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(rgba8(cap.bg()))
                    .border_1()
                    .border_color(rgba8(cap.border()))
                    .text_xs()
                    .text_color(rgba8(cap.fg()))
                    .child("PTY RAW · Shift+Esc")
                    .into_any_element(),
            );
        }
        if policy_trust_blocked {
            pills.push(
                div()
                    .id("canvas-zone0-policy-beacon")
                    .debug_selector(|| "canvas-zone0-policy-beacon".to_owned())
                    .px_2()
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(chrome.status_fail))
                    .text_xs()
                    .text_color(rgba8(chrome.status_fail))
                    .child("Policy · trust")
                    .into_any_element(),
            );
        }
        if offline_err {
            pills.push(
                div()
                    .id("canvas-zone0-offline-beacon")
                    .debug_selector(|| "canvas-zone0-offline-beacon".to_owned())
                    .px_2()
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(chrome.status_fail))
                    .text_xs()
                    .text_color(rgba8(chrome.status_fail))
                    .child("Offline error")
                    .into_any_element(),
            );
        }
        if capture_autonomy {
            pills.push(
                div()
                    .id("canvas-zone0-capture-beacon")
                    .debug_selector(|| "canvas-zone0-capture-beacon".to_owned())
                    .px_2()
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(chrome.status_warn))
                    .text_xs()
                    .text_color(rgba8(chrome.status_warn))
                    .child("Live · autonomy")
                    .into_any_element(),
            );
        }
        if quota_degraded {
            pills.push(
                div()
                    .id("canvas-zone0-quota-beacon")
                    .debug_selector(|| "canvas-zone0-quota-beacon".to_owned())
                    .px_2()
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(chrome.status_warn))
                    .text_xs()
                    .text_color(rgba8(chrome.status_warn))
                    .child("Quota · degraded")
                    .into_any_element(),
            );
        }
        if cloud_egress {
            pills.push(
                div()
                    .id("canvas-zone0-egress-beacon")
                    .debug_selector(|| "canvas-zone0-egress-beacon".to_owned())
                    .px_2()
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(chrome.status_warn))
                    .text_xs()
                    .text_color(rgba8(chrome.status_warn))
                    .child("Cloud egress")
                    .into_any_element(),
            );
        }
        if viewport_w < 960.0 && pills.len() > 1 {
            let overflow = pills.len() - 1;
            if let Some(first) = pills.into_iter().next() {
                beacon_slot = beacon_slot.child(first).child(
                    div()
                        .id("canvas-zone0-overflow")
                        .debug_selector(|| "canvas-zone0-overflow".to_owned())
                        .px_2()
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(rgba8(chrome.bg_elevated))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(format!("+{overflow}")),
                );
            }
        } else {
            beacon_slot = beacon_slot.children(pills);
        }
    }

    let mut anchors = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_1p5()
        .flex_shrink_0();
    let intent = view.shell.active_effect_intent();
    let pill_bg =
        morph_chrome_bg_palette_opacity(&spec, intent, view.shell.chrome_opacity_effective_pct);
    let pill_border = surface_overlay_hairline_ref(theme_id, chrome);
    if !kiosk && view.window_controls_revealed() {
        anchors = anchors
            .child(
                div()
                    .id("canvas-anchor-sidebar")
                    .debug_selector(|| "canvas-anchor-sidebar".to_owned())
                    .w(px(28.0))
                    .h(px(28.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded_full()
                    .bg(pill_bg)
                    .border_1()
                    .border_color(pill_border)
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .tooltip(hover_tooltip(
                        "Files & Sidebar",
                        "Toggle the left workspace file and session sidebar.",
                        chrome,
                        border,
                    ))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.sidebar_collapsed = !this.sidebar_collapsed;
                        this.persist_workbench_layout();
                        cx.notify();
                    }))
                    .child(icon("sidebar-left", 13.0, chrome.fg_secondary)),
            )
            .child(
                div()
                    .id("canvas-anchor-posture")
                    .debug_selector(|| "canvas-anchor-posture".to_owned())
                    .w(px(28.0))
                    .h(px(28.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded_full()
                    .bg(pill_bg)
                    .border_1()
                    .border_color(pill_border)
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .tooltip(hover_tooltip(
                        "Surface & Transparency",
                        "Adjust backdrop vibrancy, opacity, and chrome posture.",
                        chrome,
                        border,
                    ))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.open_morph_popover();
                        cx.notify();
                    }))
                    .child(icon("shield", 13.0, chrome.fg_secondary)),
            )
            .child(
                div()
                    .id("canvas-anchor-palette")
                    .debug_selector(|| "canvas-anchor-palette".to_owned())
                    .w(px(28.0))
                    .h(px(28.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded_full()
                    .bg(pill_bg)
                    .border_1()
                    .border_color(pill_border)
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .tooltip(hover_tooltip(
                        "Command Palette (⌘K)",
                        "Search commands, files, sessions, and actions.",
                        chrome,
                        border,
                    ))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.open_palette();
                        cx.notify();
                    }))
                    .child(icon("search", 13.0, chrome.fg_secondary)),
            )
            .child(
                div()
                    .id("canvas-anchor-new-terminal")
                    .debug_selector(|| "canvas-anchor-new-terminal".to_owned())
                    .w(px(28.0))
                    .h(px(28.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded_full()
                    .bg(pill_bg)
                    .border_1()
                    .border_color(pill_border)
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .tooltip(hover_tooltip(
                        "New Terminal",
                        "Open and focus a new interactive shell terminal.",
                        chrome,
                        border,
                    ))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.new_terminal_and_focus();
                        cx.notify();
                    }))
                    .child(icon("plus", 13.0, chrome.fg_secondary)),
            );
    }

    let strip_expanded =
        view.window_controls_revealed() || policy.zone0_pierced || policy.restore_hc_hairlines;

    div()
        .id("canvas-drag-strip")
        .debug_selector(|| "canvas-drag-strip".to_owned())
        .w_full()
        .h(if strip_expanded { px(36.0) } else { px(8.0) })
        .pl(px(left_pad))
        .when(platform_win_controls.is_none(), |el| el.pr_3())
        .flex()
        .flex_row()
        .items_center()
        .when(policy.restore_hc_hairlines, |el| {
            el.bg(rgba8(chrome.bg_canvas))
                .border_b_1()
                .border_color(rgba8(border))
        })
        .when_some(macos_fs_anchor, |el, anchor| el.child(anchor))
        .child(anchors)
        .child(
            div()
                .flex_1()
                .min_w(px(80.0))
                .flex_shrink_0()
                .self_start()
                .h(px(8.0))
                .window_control_area(WindowControlArea::Drag),
        )
        .child(beacon_slot)
        .when_some(platform_win_controls, |el, ctrls| el.child(ctrls))
}

/// Renders the calm matte turn-0 discoverability hint chip (`design/minimal.md` FMEA mitigation).
///
/// Mounted strictly on `bg_overlay` outer bottom-right margin (`0 px` reflow, zero timers).
pub fn render_canvas_turn0_hint_chip(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let hairline = surface_overlay_hairline_ref(theme_id, chrome);
    let label = if cfg!(target_os = "macos") {
        "Cmd+Shift+P Palette  ·  Alt+S Status  ·  ×"
    } else {
        "Ctrl+Shift+P Palette  ·  Alt+S Status  ·  ×"
    };
    div()
        .id("canvas-turn0-hint-chip")
        .px_2()
        .py(px(3.0))
        .rounded(px(6.0))
        .bg(rgba8(chrome.bg_overlay))
        .border_1()
        .border_color(hairline)
        .when(allows_elevation_shadow_ref(theme_id), |el| el.shadow_md())
        .text_xs()
        .text_color(rgba8(chrome.fg_muted))
        .cursor_pointer()
        .on_click(cx.listener(|this, _, _, cx| {
            this.dismiss_canvas_turn0_hint();
            cx.notify();
        }))
        .child(label)
}

/// Renders an out-of-flow transient toast for `view.status_message` (`0 px` reflow, `3 s` TTL).
pub fn render_transient_status_toast(
    view: &SharbhDesktopView,
    message: &str,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let hairline = surface_overlay_hairline_ref(theme_id, chrome);
    let chip_r = morph_chip_radius_px(view.shell.active_effect_intent());
    let toast = build_transient_status_toast(message);
    div()
        .id("transient-status-toast")
        .debug_selector(|| "transient-status-toast".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .max_w(px(420.0))
        .px_2p5()
        .py(px(5.0))
        .rounded(px(chip_r))
        .bg(rgba8(chrome.bg_overlay))
        .border_1()
        .border_color(hairline)
        .when(allows_elevation_shadow_ref(theme_id), |el| el.shadow_md())
        .text_xs()
        .text_color(rgba8(chrome.fg_primary))
        .cursor_pointer()
        .on_click(cx.listener(|this, _, _, cx| {
            this.dismiss_status_toast();
            cx.notify();
        }))
        .child(icon("info", 12.0, chrome.fg_muted))
        .child(toast.message)
        .child(icon("x", 11.0, chrome.fg_muted))
}

#[cfg(test)]
mod multiplayer_pill_tests {
    use super::{
        MAX_MULTIPLAYER_PEER_CHARS, MAX_TRANSIENT_TOAST_CHARS, build_transient_status_toast,
        multiplayer_pill_label, resolve_status_quota_and_alert, sanitize_chrome_inline,
        truncate_titlebar_label,
    };
    use crate::gpui_app::SharbhDesktopView;
    use srx_icons::theme::ThemeId;
    use srx_kit::ToastSeverity;

    #[test]
    fn status_bar_quota_chip_respects_toggle_exhaustion_and_active_account() {
        let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
        let now_ns = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
        )
        .unwrap_or(i64::MAX);
        let quota = srx_proto::QuotaSummaryResp {
            quota_revision: 3,
            active_provider: Some("anthropic".to_owned()),
            active_account_fp: Some("fp-second".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: vec![
                srx_proto::QuotaWindowStatusDto {
                    account_fp: "fp-first".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "first".to_owned(),
                    window_kind: "rolling_5h".to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: "local_ledger".to_owned(),
                    draining: false,
                    limit_requests: Some(100),
                    remaining_requests: Some(80),
                    limit_tokens: Some(100_000),
                    remaining_tokens: Some(80_000),
                    reset_at_ns: None,
                    staleness_ms: 10,
                    updated_ns: now_ns,
                },
                srx_proto::QuotaWindowStatusDto {
                    account_fp: "fp-second".to_owned(),
                    provider: "anthropic".to_owned(),
                    handle_label: "second".to_owned(),
                    window_kind: "rolling_7d".to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: "official_header".to_owned(),
                    draining: false,
                    limit_requests: Some(100),
                    remaining_requests: Some(25),
                    limit_tokens: Some(100_000),
                    remaining_tokens: Some(25_000),
                    reset_at_ns: None,
                    staleness_ms: 10,
                    updated_ns: now_ns,
                },
            ],
        };
        let mut live = view.shell.live_state().clone();
        live.quota_summary = Some(quota.clone());
        view.shell.set_live_state_for_test(live.clone());
        view.settings_desk.model.show_byo_quota_telemetry = true;

        let (chip, alert) = resolve_status_quota_and_alert(&view);
        assert_eq!(chip, Some(("7d: 25k tok (Measured)".to_owned(), false)));
        assert_eq!(alert, None);

        // Exhausted pool with zero quarantined accounts triggers exhaustion chip and alert.
        live.pool_status = Some(srx_proto::PoolStatusResp {
            quota_revision: 3,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp-second".to_owned(),
                provider: "anthropic".to_owned(),
                handle_label: "second".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "cooldown".to_owned(),
                draining: false,
                reason_code: Some("429_rate_limit".to_owned()),
                consecutive_faults: 2,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: Some(now_ns + 600_000_000_000),
                updated_ns: now_ns,
            }],
            session_overrides: Vec::new(),
        });
        view.shell.set_live_state_for_test(live.clone());
        let (chip, alert) = resolve_status_quota_and_alert(&view);
        assert_eq!(chip, Some(("Quota: Exhausted".to_owned(), true)));
        assert_eq!(alert, Some("Quota Exhausted".to_owned()));

        // Disabling telemetry suppresses quota chip and alert while keeping AirgapLocal.
        live.egress_tier = Some(srx_proto::EgressTier::AirgapLocal);
        live.usage_summary = Some(srx_proto::UsageSummaryResp {
            active_model: "gpt-5".to_owned(),
            prompt_tokens: 1_200,
            completion_tokens: 300,
            total_usd_micros: 125_000,
            task_usd_cap_micros: 500_000,
            campaign_usd_cap_micros: 2_000_000,
            active_sessions: 1,
            active_schedules: 0,
            circuit_breaker_state: "closed".to_owned(),
        });
        view.shell.set_live_state_for_test(live);
        view.settings_desk.model.show_byo_quota_telemetry = false;
        let (chip, alert) = resolve_status_quota_and_alert(&view);
        assert_eq!(chip, None);
        assert_eq!(alert, Some("AirgapLocal".to_owned()));
    }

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

    #[test]
    fn chrome_helpers_sanitize_hostile_labels_peers_and_toasts() {
        let dirty = "\x1b[31mBob\x1b[0m\x1b]0;title\x07\u{202E}\n";
        assert_eq!(truncate_titlebar_label(dirty, 0), "");
        assert_eq!(truncate_titlebar_label(dirty, 14), "Bob");
        assert_eq!(
            sanitize_chrome_inline("\x1b[0m\u{202E}", 14, "main"),
            "main"
        );

        let long_raw = format!("\x1b[31m{}\u{202E}", "a".repeat(20));
        let truncated = truncate_titlebar_label(&long_raw, 10);
        assert_eq!(truncated.chars().count(), 10);
        assert!(truncated.ends_with('…'));
        assert!(!truncated.contains('\x1b'));
        assert!(!truncated.contains('\u{202E}'));

        assert_eq!(
            multiplayer_pill_label(2, false, Some(dirty)),
            Some("Multiplayer · 2 peers · following Bob".to_owned())
        );
        assert_eq!(
            multiplayer_pill_label(2, false, Some("\x1b[0m\u{202E}")),
            Some("Multiplayer · 2 peers · following peer".to_owned())
        );
        let long_peer = "p".repeat(MAX_MULTIPLAYER_PEER_CHARS + 8);
        let pill = multiplayer_pill_label(2, false, Some(&long_peer)).unwrap_or_default();
        assert!(pill.ends_with('…'));

        let long_toast = format!("{dirty}{}", "m".repeat(MAX_TRANSIENT_TOAST_CHARS + 20));
        let toast = build_transient_status_toast(&long_toast);
        assert_eq!(toast.severity, ToastSeverity::Info);
        assert_eq!(toast.ttl_ms, 3_000);
        assert!(!toast.message.contains('\x1b'));
        assert!(!toast.message.contains('\u{202E}'));
        assert_eq!(toast.message.chars().count(), MAX_TRANSIENT_TOAST_CHARS);
        assert!(toast.message.ends_with('…'));
    }
}
