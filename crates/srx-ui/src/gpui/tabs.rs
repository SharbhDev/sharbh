//! Integrated `40 px` top bar, auto-hide edge hot-zone, and 2-finger swipe tab controller.
//!
//! All geometry math delegates to `srx_kit::tabs` (`ChromeLayoutSolver`, `TabStripState`,
//! `evaluate_two_finger_swipe`) so desktop, web, mobile, and TUI share one source of truth.

use crate::gpui::assets::icon;
use crate::gpui::tokens::{morph_chrome_bg_palette_opacity, rgba8, surface_divider_ref};
use crate::gpui::widgets::hover_tooltip;
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, WindowControlArea, div, prelude::FluentBuilder, px,
};
use srx_kit::{
    APPROVAL_BEACON_SLOT_PX, BASE_TOP_BAR_HEIGHT_PX, ChromeLayoutInput, ChromeLayoutSolver,
    EDGE_HOT_ZONE_PX, HOVER_CLOSE_DELAY_MS, HOVER_OPEN_DELAY_MS, SwipeDecision,
    TabStripOrientation, TabStripRevealTrigger, TabStripState, TabStripVisibility, WorkspaceMode,
    evaluate_two_finger_swipe,
};

/// Tracks horizontal 2-finger scroll gestures with hysteresis for reveal/dismiss of the strip.
#[derive(Debug, Default, Clone)]
pub struct TwoFingerSwipeTracker {
    accum_dx_px: f32,
}

impl TwoFingerSwipeTracker {
    /// Resets accumulated horizontal scroll delta.
    pub fn reset(&mut self) {
        self.accum_dx_px = 0.0;
    }

    /// Feeds one horizontal/vertical scroll sample and applies any thresholded decision.
    pub fn on_scroll(
        &mut self,
        dx_px: f32,
        dy_px: f32,
        gestures_enabled: bool,
        strip: &mut TabStripState,
    ) -> SwipeDecision {
        if !gestures_enabled {
            self.reset();
            return SwipeDecision::Ignore;
        }
        self.accum_dx_px += dx_px;
        let decision = evaluate_two_finger_swipe(
            0.0,
            self.accum_dx_px,
            dy_px,
            false,
            false,
            strip.safety_capsule_open,
            strip.kiosk_tv,
            strip.revealed,
        );
        match decision {
            SwipeDecision::Reveal if !strip.revealed => {
                let _ = strip.toggle_reveal(TabStripRevealTrigger::TwoFingerSwipe);
                self.reset();
            }
            SwipeDecision::Dismiss if strip.revealed => {
                let _ = strip.dismiss_reveal();
                self.reset();
            }
            SwipeDecision::Reveal | SwipeDecision::Dismiss => {
                self.reset();
            }
            SwipeDecision::Ignore => {}
        }
        decision
    }
}

/// Edge hover hot-zone state machine (`8 px`, `150 ms` open, `300 ms` close; off in macOS FS).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EdgeHotZoneState {
    pub pointer_in_zone: bool,
    pub enter_at_ms: Option<u64>,
    pub exit_at_ms: Option<u64>,
}

impl EdgeHotZoneState {
    /// Updates pointer proximity inside the `8 px` top/left hot-zone.
    ///
    /// Returns `true` when visibility changed on `strip`.
    pub fn update_pointer(
        &mut self,
        pointer_pos_px: f32,
        now_ms: u64,
        is_macos: bool,
        is_fullscreen: bool,
        strip: &mut TabStripState,
    ) -> bool {
        self.update_pointer_with_revealed_extent(
            pointer_pos_px,
            BASE_TOP_BAR_HEIGHT_PX + 4.0,
            now_ms,
            is_macos,
            is_fullscreen,
            strip,
        )
    }

    /// Updates pointer proximity with an expanded stay-open zone while `strip.revealed` is `true`.
    ///
    /// Enters reveal when `pointer_pos_px <= EDGE_HOT_ZONE_PX` and keeps the revealed strip open
    /// while `pointer_pos_px <= revealed_extent_px.max(EDGE_HOT_ZONE_PX)`.
    pub fn update_pointer_with_revealed_extent(
        &mut self,
        pointer_pos_px: f32,
        revealed_extent_px: f32,
        now_ms: u64,
        is_macos: bool,
        is_fullscreen: bool,
        strip: &mut TabStripState,
    ) -> bool {
        if (is_macos && is_fullscreen) || strip.visibility != TabStripVisibility::AutoHide {
            self.pointer_in_zone = false;
            self.enter_at_ms = None;
            self.exit_at_ms = None;
            return false;
        }
        let threshold_px = if strip.revealed {
            revealed_extent_px.max(EDGE_HOT_ZONE_PX)
        } else {
            EDGE_HOT_ZONE_PX
        };
        let in_zone = pointer_pos_px <= threshold_px;
        if in_zone {
            self.pointer_in_zone = true;
            self.exit_at_ms = None;
            let enter = *self.enter_at_ms.get_or_insert(now_ms);
            if !strip.revealed && now_ms.saturating_sub(enter) >= HOVER_OPEN_DELAY_MS {
                return strip.toggle_reveal(TabStripRevealTrigger::EdgeHover);
            }
        } else {
            self.pointer_in_zone = false;
            self.enter_at_ms = None;
            if strip.revealed {
                let exit = *self.exit_at_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(exit) >= HOVER_CLOSE_DELAY_MS {
                    return strip.dismiss_reveal();
                }
            } else {
                self.exit_at_ms = None;
            }
        }
        false
    }
}

/// Applies `Cmd+B` / `Ctrl+B` session-strip toggle through `TabStripState`.
pub fn toggle_strip_shortcut(strip: &mut TabStripState) -> bool {
    match strip.visibility {
        TabStripVisibility::AutoHide => strip.toggle_reveal(TabStripRevealTrigger::Keyboard),
        TabStripVisibility::Pinned => strip.toggle_reveal(TabStripRevealTrigger::Keyboard),
    }
}

/// Builds the ordered `(session_id, label)` tab list and active index for the integrated top bar.
pub fn build_top_bar_tabs(
    oc: &crate::opencode_desk::OpenCodeDeskState,
) -> (Vec<(String, String)>, usize) {
    let filtered = oc.filtered_sessions();
    let tabs: Vec<(String, String)> = if filtered.is_empty() {
        vec![(String::new(), "Session".to_owned())]
    } else {
        filtered
            .into_iter()
            .take(12)
            .map(|s| {
                let clean_title = srx_kit::sanitize_presenter_text(s.title.trim());
                let raw = if clean_title.is_empty() {
                    let clean_id = srx_kit::sanitize_presenter_text(s.session_id.trim());
                    if clean_id.is_empty() {
                        "Session".to_owned()
                    } else {
                        clean_id
                    }
                } else {
                    clean_title
                };
                let label = if raw.chars().count() > 20 {
                    let prefix: String = raw.chars().take(19).collect();
                    format!("{prefix}…")
                } else {
                    raw
                };
                (s.session_id.clone(), label)
            })
            .collect()
    };
    let active_idx = oc
        .active_session_id
        .as_deref()
        .and_then(|sid| tabs.iter().position(|(id, _)| id == sid))
        .unwrap_or(0);
    (tabs, active_idx)
}

/// Renders the quiet integrated `40 px` top bar with drag corridor, pill collapse,
/// width-isolated Approval Beacon slot, and `Files`/`Diff`/`Terminal` drawer toggles.
pub fn render_integrated_top_bar(
    view: &SharbhDesktopView,
    viewport_width_px: f32,
    win_chrome: crate::gpui::chrome::WindowChromeState,
    orientation: TabStripOrientation,
    tabs: &[(String, String)],
    active_idx: usize,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let border = surface_divider_ref(theme_id, chrome);
    let live = view.shell.live_state();
    let pending = live
        .pending_approval_count
        .saturating_add(live.open_gate_count);
    let is_fullscreen = win_chrome.is_fullscreen;
    let layout = ChromeLayoutSolver::solve(ChromeLayoutInput {
        viewport_width_px,
        rail_width_px: view.rail_width_px,
        fixed_right_chrome_px: APPROVAL_BEACON_SLOT_PX + 420.0,
        dynamic_type_scale: view.dynamic_type_scale.clamp(1.0, 2.0),
        is_macos: matches!(win_chrome.platform, srx_kit::WindowChromePlatform::MacOs),
        is_fullscreen,
        main_stage_is_split: false,
        tab_count: tabs.len(),
        orientation,
        visibility: view.tab_strip.visibility,
    });
    let kiosk = view.shell.is_kiosk_tv();
    let win_controls = view.resolved_window_controls(
        win_chrome.platform,
        win_chrome.decorations,
        win_chrome.is_fullscreen,
        true,
    );
    let top_bar_h = layout.top_bar_height_px.max(BASE_TOP_BAR_HEIGHT_PX);
    let macos_fs_anchor =
        crate::gpui::chrome::render_macos_fullscreen_reveal_anchor(view, &win_controls, cx);
    let platform_win_controls = crate::gpui::chrome::render_platform_window_controls(
        view,
        &win_controls,
        win_chrome.is_maximized,
        top_bar_h,
        cx,
    );

    let mut tabs_row = div().flex().flex_row().items_center().gap_1().min_w_0();
    if orientation == TabStripOrientation::Horizontal
        && view.tab_strip.visibility == TabStripVisibility::AutoHide
        && !kiosk
    {
        let active_label = tabs
            .get(active_idx)
            .map(|(_, label)| {
                let clean = srx_kit::sanitize_presenter_text(label);
                if clean.is_empty() {
                    "Session".to_owned()
                } else {
                    clean
                }
            })
            .unwrap_or_else(|| "Session".to_owned());
        tabs_row = tabs_row.child(
            div()
                .id("top-bar-autohide-pill")
                .debug_selector(|| "top-bar-autohide-pill".to_owned())
                .px_2()
                .py_1()
                .rounded(px(6.0))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgba8(chrome.fg_primary))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    let _ = this
                        .tab_strip
                        .toggle_reveal(TabStripRevealTrigger::Keyboard);
                    cx.notify();
                }))
                .child(SharedString::from(format!(
                    "{active_label} ({})",
                    tabs.len()
                ))),
        );
    } else if layout.collapsed_to_pill {
        let active_label = tabs
            .get(active_idx)
            .map(|(_, label)| {
                let clean = srx_kit::sanitize_presenter_text(label);
                if clean.is_empty() {
                    "Session".to_owned()
                } else {
                    clean
                }
            })
            .unwrap_or_else(|| "Session".to_owned());
        tabs_row = tabs_row.child(
            div()
                .id("top-bar-pill-tab")
                .debug_selector(|| "top-bar-pill-tab".to_owned())
                .px_2()
                .py_1()
                .rounded(px(6.0))
                .bg(rgba8(chrome.bg_elevated))
                .border_1()
                .border_color(rgba8(border))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgba8(chrome.fg_primary))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.toggle_tab_strip_orientation();
                    cx.notify();
                }))
                .child(SharedString::from(format!(
                    "{active_label} ({})",
                    tabs.len()
                ))),
        );
        if tabs.len() > 1 && !kiosk {
            tabs_row = tabs_row.child(
                div()
                    .id("top-bar-pill-overflow")
                    .debug_selector(|| "top-bar-pill-overflow".to_owned())
                    .px_1p5()
                    .py_1()
                    .rounded(px(6.0))
                    .bg(rgba8(chrome.bg_elevated))
                    .border_1()
                    .border_color(rgba8(border))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.tab_overflow_open = !this.tab_overflow_open;
                        cx.notify();
                    }))
                    .child("▾"),
            );
        }
    } else {
        for (idx, (sid, label)) in tabs.iter().take(layout.visible_tabs).enumerate() {
            let is_active = idx == active_idx;
            let click_sid = sid.clone();
            tabs_row = tabs_row.child(
                div()
                    .id(SharedString::from(format!("top-bar-tab-{idx}")))
                    .debug_selector(move || format!("top-bar-tab-{idx}"))
                    .px_2()
                    .py_1()
                    .rounded(px(6.0))
                    .when(is_active, |el| {
                        el.bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(border))
                    })
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .font_weight(if is_active {
                        FontWeight::MEDIUM
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(rgba8(if is_active {
                        chrome.fg_primary
                    } else {
                        chrome.fg_muted
                    }))
                    .cursor_pointer()
                    .when(!click_sid.is_empty(), |el| {
                        el.on_click(cx.listener(move |this, _, _, cx| {
                            this.oc_switch_session(click_sid.clone());
                            cx.notify();
                        }))
                    })
                    .child(SharedString::from({
                        let clean = srx_kit::sanitize_presenter_text(label);
                        if clean.is_empty() {
                            "Session".to_owned()
                        } else {
                            clean
                        }
                    })),
            );
        }
        if layout.overflow_tabs > 0 {
            tabs_row = tabs_row.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("+{}", layout.overflow_tabs)),
            );
        }
    }
    if !kiosk {
        tabs_row = tabs_row.child(
            div()
                .id("top-bar-new-session")
                .debug_selector(|| "top-bar-new-session".to_owned())
                .w(px(26.0))
                .h(px(26.0))
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(6.0))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .cursor_pointer()
                .tooltip(hover_tooltip(
                    "New Session",
                    "Start a new agent thread in this workspace.",
                    chrome,
                    border,
                ))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.oc_create_session();
                    cx.notify();
                }))
                .child(icon("plus", 13.0, chrome.fg_secondary)),
        );
    }

    let beacon_slot = div()
        .id("btn-titlebar-approval-beacon")
        .debug_selector(|| "btn-titlebar-approval-beacon".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .justify_end()
        .w(px(APPROVAL_BEACON_SLOT_PX))
        .h(px(26.0))
        .flex_shrink_0()
        .when(pending > 0, |el| {
            el.child(
                div()
                    .id("top-bar-approval-beacon")
                    .debug_selector(|| "top-bar-approval-beacon".to_owned())
                    .px_2()
                    .py_1()
                    .rounded(px(6.0))
                    .bg(rgba8(chrome.status_warn))
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.bg_canvas))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.approval_beacon_popover_open = !this.approval_beacon_popover_open;
                        cx.notify();
                    }))
                    .child(format!("{pending} pending")),
            )
        });

    let is_thread = view.shell.layout.mode == WorkspaceMode::ThreadFirst;
    let is_ide = view.shell.layout.mode == WorkspaceMode::IdeFull;
    let (tabs_mode_title, tabs_mode_detail) = match orientation {
        TabStripOrientation::Horizontal => (
            "Horizontal Tabs",
            "Switch session tabs between the top bar and vertical side rail.",
        ),
        TabStripOrientation::Vertical => (
            "Vertical Tabs",
            "Switch session tabs between the top bar and vertical side rail.",
        ),
    };
    let show_autohide_dot = !kiosk
        && view.tab_strip.visibility == TabStripVisibility::AutoHide
        && !view.tab_strip.revealed
        && (pending > 0 || view.last_chat_error.is_some());
    let divider = || {
        div()
            .w(px(1.0))
            .h(px(14.0))
            .mx_0p5()
            .bg(rgba8(border))
            .flex_shrink_0()
    };
    let drawer_toggles = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .flex_shrink_0()
        .when(show_autohide_dot, |el| {
            el.child(
                div()
                    .id("top-bar-autohide-dot")
                    .debug_selector(|| "top-bar-autohide-dot".to_owned())
                    .w(px(8.0))
                    .h(px(8.0))
                    .rounded(px(4.0))
                    .bg(rgba8(chrome.status_warn)),
            )
        })
        .when(!kiosk, |el| {
            el.child(
                div()
                    .id("top-bar-toggle-orientation")
                    .w(px(28.0))
                    .h(px(26.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(6.0))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .tooltip(hover_tooltip(
                        tabs_mode_title,
                        tabs_mode_detail,
                        chrome,
                        border,
                    ))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_tab_strip_orientation();
                        cx.notify();
                    }))
                    .child(icon("layers", 13.0, chrome.fg_muted)),
            )
            .child(divider())
        })
        .child({
            let thread_fg = if is_thread {
                chrome.fg_primary
            } else {
                chrome.fg_muted
            };
            let ide_fg = if is_ide {
                chrome.fg_primary
            } else {
                chrome.fg_muted
            };
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_0p5()
                .p_0p5()
                .rounded(px(7.0))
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
                        .rounded(px(5.0))
                        .when(is_thread, |el| el.bg(rgba8(chrome.bg_elevated)))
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
                        .rounded(px(5.0))
                        .when(is_ide, |el| el.bg(rgba8(chrome.bg_elevated)))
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
                )
        })
        .child(divider())
        .child({
            let files_fg = if !view.sidebar_collapsed {
                chrome.accent_primary
            } else {
                chrome.fg_muted
            };
            div().debug_selector(|| "btn-rail-toggle".to_owned()).child(
                div()
                    .id("top-bar-toggle-files")
                    .debug_selector(|| "top-bar-toggle-files".to_owned())
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_center()
                    .min_w(px(28.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .when(!view.sidebar_collapsed, |el| {
                        el.bg(rgba8(chrome.bg_selection))
                    })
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
                        this.sync_tab_strip_guards();
                        let _ = toggle_strip_shortcut(&mut this.tab_strip);
                        this.persist_workbench_layout();
                        cx.notify();
                    }))
                    .child(icon("sidebar-left", 13.0, files_fg)),
            )
        })
        .child({
            let diff_fg = if view.inspector_open {
                chrome.accent_primary
            } else {
                chrome.fg_muted
            };
            div()
                .debug_selector(|| "btn-inspector-toggle".to_owned())
                .child(
                    div()
                        .id("top-bar-toggle-diff")
                        .debug_selector(|| "top-bar-toggle-diff".to_owned())
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_center()
                        .min_w(px(28.0))
                        .h(px(26.0))
                        .rounded(px(6.0))
                        .when(view.inspector_open, |el| el.bg(rgba8(chrome.bg_selection)))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .tooltip(hover_tooltip(
                            "Review Diff",
                            "Toggle the right Git diff and code review inspector.",
                            chrome,
                            border,
                        ))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_inspector(Some(srx_kit::ToolId::Review));
                            cx.notify();
                        }))
                        .child(icon("diff", 13.0, diff_fg)),
                )
        })
        .when(!kiosk, |el| {
            let term_fg = if view.terminal_drawer_open {
                chrome.accent_primary
            } else {
                chrome.fg_muted
            };
            el.child(
                div()
                    .id("top-bar-toggle-terminal")
                    .debug_selector(|| "top-bar-toggle-terminal".to_owned())
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_center()
                    .min_w(px(28.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .when(view.terminal_drawer_open, |el| {
                        el.bg(rgba8(chrome.bg_selection))
                    })
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .tooltip(hover_tooltip(
                        "Terminal",
                        "Toggle the bottom interactive shell terminal drawer.",
                        chrome,
                        border,
                    ))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_terminal_drawer();
                        if this.terminal_drawer_open {
                            this.start_live_stream_loop(cx);
                        }
                        cx.notify();
                    }))
                    .child(icon("terminal", 13.0, term_fg)),
            )
            .child({
                let browser_active =
                    view.inspector_open && view.active_drawer_tool == srx_kit::ToolId::Browser;
                let browser_fg = if browser_active {
                    chrome.accent_primary
                } else {
                    chrome.fg_muted
                };
                div()
                    .id("top-bar-toggle-browser")
                    .debug_selector(|| "top-bar-toggle-browser".to_owned())
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_center()
                    .min_w(px(28.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .when(browser_active, |el| el.bg(rgba8(chrome.bg_selection)))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .tooltip(hover_tooltip(
                        "Browser",
                        "Open the built-in isolated browser panel.",
                        chrome,
                        border,
                    ))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_inspector(Some(srx_kit::ToolId::Browser));
                        if this.inspector_open
                            && this.active_drawer_tool == srx_kit::ToolId::Browser
                        {
                            if this.browser_tool.url.trim().is_empty() {
                                this.browser_tool.url = "https://sharbh.dev".to_owned();
                            }
                            let _ = this.focus_input(crate::gpui_app::InputTarget::BrowserUrl);
                            if this.shell.live_state().connected {
                                this.browser_open_active();
                            }
                        }
                        cx.notify();
                    }))
                    .child(icon("globe", 13.0, browser_fg))
            })
        })
        .child(divider())
        .when(!kiosk, |el| {
            el.child(
                div()
                    .id("canvas-anchor-posture")
                    .debug_selector(|| "canvas-anchor-posture".to_owned())
                    .w(px(28.0))
                    .h(px(26.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(6.0))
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
                    .child(icon("shield", 13.0, chrome.fg_muted)),
            )
        })
        .child(
            div()
                .debug_selector(|| "canvas-anchor-palette".to_owned())
                .flex()
                .items_center()
                .justify_center()
                .min_w(px(28.0))
                .h(px(26.0))
                .child(
                    div()
                        .id("btn-titlebar-palette")
                        .debug_selector(|| "btn-titlebar-palette".to_owned())
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_center()
                        .min_w(px(28.0))
                        .h(px(26.0))
                        .rounded(px(6.0))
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
                ),
        )
        .when(!kiosk, |el| {
            el.child(
                div()
                    .id("btn-titlebar-tools")
                    .debug_selector(|| "btn-titlebar-tools".to_owned())
                    .flex()
                    .items_center()
                    .justify_center()
                    .min_w(px(28.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .tooltip(hover_tooltip(
                        "Tools",
                        "Open workspace tools and quick actions.",
                        chrome,
                        border,
                    ))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.open_palette();
                        cx.notify();
                    }))
                    .child(icon("wrench", 13.0, chrome.fg_muted)),
            )
        })
        .when(!kiosk, |el| {
            let top_bar_pinned = !(view.workbench_surface_cfg.chrome_posture
                == srx_kit::ChromePosture::Canvas
                && view.tab_strip.visibility == TabStripVisibility::AutoHide);
            let (pin_title, pin_detail) = if top_bar_pinned {
                (
                    "Auto-Hide Top Bar",
                    "Hide the top bar at rest and reveal it on hover.",
                )
            } else {
                ("Pin Top Bar", "Keep the top bar permanently visible.")
            };
            el.child(
                div()
                    .id("btn-titlebar-pin-top-bar")
                    .debug_selector(|| "btn-titlebar-pin-top-bar".to_owned())
                    .flex()
                    .items_center()
                    .justify_center()
                    .min_w(px(28.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .when(top_bar_pinned, |el| el.bg(rgba8(chrome.bg_selection)))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .tooltip(hover_tooltip(pin_title, pin_detail, chrome, border))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_top_bar_pin();
                        cx.notify();
                    }))
                    .child(icon(
                        "pin",
                        12.0,
                        if top_bar_pinned {
                            chrome.accent_primary
                        } else {
                            chrome.fg_muted
                        },
                    )),
            )
        })
        .child(
            div()
                .id("btn-settings-toggle")
                .debug_selector(|| "btn-settings-toggle".to_owned())
                .min_w(px(28.0))
                .h(px(26.0))
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(6.0))
                .when(view.settings_open, |el| el.bg(rgba8(chrome.bg_selection)))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .cursor_pointer()
                .tooltip(hover_tooltip(
                    "Settings",
                    "Open appearance, agent, and workspace settings.",
                    chrome,
                    border,
                ))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_settings();
                    cx.notify();
                }))
                .child(icon("settings", 12.0, chrome.fg_muted)),
        );

    div()
        .id("integrated-top-bar")
        .debug_selector(|| "titlebar".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .h(px(top_bar_h))
        .w_full()
        .pl(px(layout.left_inset_px))
        .when(platform_win_controls.is_none(), |el| el.pr_3())
        .bg(morph_chrome_bg_palette_opacity(
            &spec,
            view.shell.active_effect_intent(),
            view.shell.chrome_opacity_effective_pct,
        ))
        .when(theme_id.is_high_contrast(), |el| {
            el.border_b_1().border_color(rgba8(border))
        })
        .when(
            crate::gpui::tokens::allows_elevation_shadow_ref(theme_id),
            |el| el.shadow_sm(),
        )
        .when_some(macos_fs_anchor, |el, anchor| el.child(anchor))
        .child(tabs_row)
        // Dedicated draggable titlebar spacer corridor (`>= 80 px`).
        .child(
            div()
                .id("top-bar-drag-corridor")
                .flex_1()
                .min_w(px(layout.drag_corridor_px))
                .h_full()
                .window_control_area(WindowControlArea::Drag),
        )
        .child(beacon_slot)
        .child(drawer_toggles)
        .when_some(platform_win_controls, |el, ctrls| el.child(ctrls))
}

#[cfg(not(any(test, feature = "gpui-headless")))]
pub(crate) fn default_user_surface_config_path() -> Option<std::path::PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(
            std::path::PathBuf::from(xdg)
                .join("srx")
                .join("config.toml"),
        );
    }
    std::env::var_os("HOME").filter(|h| !h.is_empty()).map(|h| {
        std::path::PathBuf::from(h)
            .join(".config")
            .join("srx")
            .join("config.toml")
    })
}

impl SharbhDesktopView {
    /// Attaches a user-global `config.toml` path and restores saved workbench preferences.
    pub fn attach_user_surface_config_path(&mut self, path: std::path::PathBuf) {
        let cfg = crate::state::load_user_surface_config(&path).unwrap_or_default();
        self.sync_tab_strip_guards();
        self.tab_strip.set_orientation(cfg.tabs_orientation);
        self.tab_strip.set_visibility(if cfg.tabs_auto_hide {
            TabStripVisibility::AutoHide
        } else {
            TabStripVisibility::Pinned
        });
        self.chat_composer_model
            .set_send_on_enter(cfg.send_on_enter);
        self.workbench_surface_cfg = cfg;
        self.user_surface_config_path = Some(path);
    }

    fn persist_user_surface_config(&self) {
        if let Some(path) = self.user_surface_config_path.as_deref() {
            let _ = crate::state::save_user_surface_config(path, &self.workbench_surface_cfg);
        }
    }

    /// Synchronizes kiosk and `SafetyCapsule` lock flags onto `tab_strip` and `chat_stream`.
    pub fn sync_tab_strip_guards(&mut self) {
        self.tab_strip.kiosk_tv = self.shell.is_kiosk_tv();
        self.tab_strip.safety_capsule_open = self.approval_capsule_open;
        self.chat_stream.set_visibility(self.window_dormant, false);
    }

    /// Evaluates one horizontal 2-finger trackpad scroll sample against `tab_strip`.
    pub fn apply_tab_strip_scroll(&mut self, dx_px: f32, dy_px: f32) -> srx_kit::SwipeDecision {
        self.sync_tab_strip_guards();
        self.swipe_tracker.on_scroll(
            dx_px,
            dy_px,
            self.workbench_surface_cfg.gestures_enabled,
            &mut self.tab_strip,
        )
    }

    /// Toggles session-strip orientation between vertical and horizontal.
    pub fn toggle_tab_strip_orientation(&mut self) {
        let next = match self.tab_strip.orientation {
            TabStripOrientation::Vertical => TabStripOrientation::Horizontal,
            TabStripOrientation::Horizontal => TabStripOrientation::Vertical,
        };
        self.tab_overflow_open = false;
        self.sync_tab_strip_guards();
        self.tab_strip.set_orientation(next);
        self.workbench_surface_cfg.tabs_orientation = self.tab_strip.orientation;
        self.persist_user_surface_config();
    }

    /// Toggles auto-hide behavior on the session strip.
    pub fn toggle_tab_strip_auto_hide(&mut self) {
        let next = match self.tab_strip.visibility {
            TabStripVisibility::Pinned => TabStripVisibility::AutoHide,
            TabStripVisibility::AutoHide => TabStripVisibility::Pinned,
        };
        self.sync_tab_strip_guards();
        self.tab_strip.set_visibility(next);
        self.workbench_surface_cfg.tabs_auto_hide =
            self.tab_strip.visibility == TabStripVisibility::AutoHide;
        self.persist_user_surface_config();
    }

    /// Toggles the top bar between resting auto-hide (`Canvas`) and permanently visible (`Pinned`).
    pub fn toggle_top_bar_pin(&mut self) {
        let currently_auto_hide = self.workbench_surface_cfg.chrome_posture
            == srx_kit::ChromePosture::Canvas
            && self.tab_strip.visibility == TabStripVisibility::AutoHide;
        if currently_auto_hide {
            let _ = self.set_chrome_posture(srx_kit::ChromePosture::Pinned);
            self.window_controls_hovered = false;
            self.caption_zone_hovered = false;
            self.top_hover_watcher_active = false;
        } else {
            let _ = self.set_chrome_posture(srx_kit::ChromePosture::Canvas);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swipe_tracker_respects_gestures_flag_kiosk_and_capsule() {
        let mut tracker = TwoFingerSwipeTracker::default();
        let mut strip = TabStripState {
            visibility: TabStripVisibility::AutoHide,
            ..Default::default()
        };

        assert_eq!(
            tracker.on_scroll(32.0, 2.0, false, &mut strip),
            SwipeDecision::Ignore
        );
        assert!(!strip.revealed);

        assert_eq!(
            tracker.on_scroll(32.0, 2.0, true, &mut strip),
            SwipeDecision::Reveal
        );
        assert!(strip.revealed);

        // Capsule lock prevents dismiss.
        strip.safety_capsule_open = true;
        assert_eq!(
            tracker.on_scroll(-40.0, 2.0, true, &mut strip),
            SwipeDecision::Ignore
        );
        assert!(strip.revealed);

        strip.safety_capsule_open = false;
        assert_eq!(
            tracker.on_scroll(-40.0, 2.0, true, &mut strip),
            SwipeDecision::Dismiss
        );
        assert!(!strip.revealed);
    }

    #[test]
    fn edge_hot_zone_applies_open_close_delays_and_disables_in_macos_fullscreen() {
        let mut zone = EdgeHotZoneState::default();
        let mut strip = TabStripState {
            visibility: TabStripVisibility::AutoHide,
            ..Default::default()
        };

        // Disabled in macOS fullscreen.
        assert!(!zone.update_pointer(2.0, 0, true, true, &mut strip));
        assert!(!zone.update_pointer(2.0, 500, true, true, &mut strip));
        assert!(!strip.revealed);

        // Opens after 150 ms inside 8 px hot-zone.
        assert!(!zone.update_pointer(4.0, 100, true, false, &mut strip));
        assert!(!zone.update_pointer(4.0, 200, true, false, &mut strip));
        assert!(zone.update_pointer(4.0, 250, true, false, &mut strip));
        assert!(strip.revealed);

        // Closes after 300 ms outside hot-zone.
        assert!(!zone.update_pointer(50.0, 300, true, false, &mut strip));
        assert!(!zone.update_pointer(50.0, 599, true, false, &mut strip));
        assert!(zone.update_pointer(50.0, 600, true, false, &mut strip));
        assert!(!strip.revealed);
    }

    #[test]
    fn edge_hot_zone_stays_revealed_within_revealed_extent() {
        let mut zone = EdgeHotZoneState::default();
        let mut strip = TabStripState {
            visibility: TabStripVisibility::AutoHide,
            ..Default::default()
        };

        // Open horizontal top bar via 8 px edge hot-zone.
        assert!(!zone.update_pointer_with_revealed_extent(4.0, 44.0, 0, true, false, &mut strip));
        assert!(zone.update_pointer_with_revealed_extent(4.0, 44.0, 150, true, false, &mut strip));
        assert!(strip.revealed);

        // Moving inside the revealed 44 px bar keeps it open indefinitely.
        assert!(
            !zone.update_pointer_with_revealed_extent(28.0, 44.0, 200, true, false, &mut strip)
        );
        assert!(
            !zone.update_pointer_with_revealed_extent(28.0, 44.0, 900, true, false, &mut strip)
        );
        assert!(strip.revealed);

        // Moving past 44 px closes after the exit delay.
        assert!(
            !zone.update_pointer_with_revealed_extent(60.0, 44.0, 1000, true, false, &mut strip)
        );
        assert!(
            zone.update_pointer_with_revealed_extent(60.0, 44.0, 1300, true, false, &mut strip)
        );
        assert!(!strip.revealed);

        // Vertical rail extent (240 px) keeps the floating rail open at x = 180 px.
        assert!(
            !zone.update_pointer_with_revealed_extent(2.0, 240.0, 2000, true, false, &mut strip)
        );
        assert!(
            zone.update_pointer_with_revealed_extent(2.0, 240.0, 2150, true, false, &mut strip)
        );
        assert!(strip.revealed);
        assert!(
            !zone.update_pointer_with_revealed_extent(180.0, 240.0, 2800, true, false, &mut strip)
        );
        assert!(strip.revealed);
        assert!(
            !zone.update_pointer_with_revealed_extent(260.0, 240.0, 3000, true, false, &mut strip)
        );
        assert!(
            zone.update_pointer_with_revealed_extent(260.0, 240.0, 3300, true, false, &mut strip)
        );
        assert!(!strip.revealed);
    }

    #[test]
    fn build_top_bar_tabs_sanitizes_hostile_titles_and_falls_back_cleanly() {
        let mut oc = crate::opencode_desk::OpenCodeDeskState::default();
        let make = |id: &str, title: &str| srx_proto::ChatSessionRecord {
            session_id: id.to_owned(),
            parent_session_id: None,
            repo_id: "r1".to_owned(),
            title: title.to_owned(),
            agent_mode: "build".to_owned(),
            autonomy_mode: "auto".to_owned(),
            sandbox_tier: "strict".to_owned(),
            egress_tier: "none".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        };
        oc.sessions.push(make(
            "s-1",
            "\x1b[31mFix\x1b[0m\x1b]0;title\x07\u{202E}tab\n",
        ));
        oc.sessions.push(make("s-2", "\x1b[31m\x1b[0m\u{202E}\n"));
        oc.sessions.push(make("\x1b[31m\n", "\x1b[0m\n"));

        let (tabs, active_idx) = build_top_bar_tabs(&oc);
        assert_eq!(active_idx, 0);
        assert_eq!(tabs.len(), 3);
        assert_eq!(tabs[0].1, "Fixtab");
        assert_eq!(tabs[1].1, "s-2");
        assert_eq!(tabs[2].1, "Session");
        for (_, label) in &tabs {
            assert!(!label.contains('\x1b'));
            assert!(!label.contains('\u{202E}'));
            assert!(!label.contains('\n'));
        }
    }
}
