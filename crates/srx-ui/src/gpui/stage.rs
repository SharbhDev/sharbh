//! Center stage and floating stage overlay presenters backed by `srx-kit` models.

use crate::gpui::splits::{ResizeHandle, render_horizontal_sash, render_vertical_sash};
use crate::gpui::state::{MainStageOverlay, ReviewSubTab, SettingsSection, rgba8_to_gpui};
use crate::gpui::widgets::{ControlStyle, render_empty_state_card_div};
use crate::gpui_app::SharbhDesktopView;
use crate::state::{MAX_SPLIT_RATIO, MIN_SPLIT_RATIO};
use gpui::{AnyElement, Context, SharedString, canvas, div, prelude::*, px, relative};
use srx_icons::community::ThemeRef;
use srx_icons::theme::{ChromeTokens, Rgba8, ThemeId};
use srx_kit::{
    ActionItemModel, ActionListModel, ActionListOrientation, DialogSheetModel, EmptyStateCardModel,
    ToastSeverity, WorkspaceMode, sanitize_presenter_text,
};

const MAX_STAGE_TAB_ITEMS: usize = 64;
const MAX_STAGE_TAB_LABEL_CHARS: usize = 64;

pub(crate) fn sanitize_stage_label(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let clean = sanitize_presenter_text(raw);
    if clean.is_empty() {
        return "Session".to_owned();
    }
    if clean.chars().count() > max_chars {
        let prefix: String = clean.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{prefix}…")
    } else {
        clean
    }
}

pub(crate) fn build_tab_overflow_empty_card() -> EmptyStateCardModel {
    EmptyStateCardModel::new(
        1,
        ToastSeverity::Info,
        "No sessions open",
        "Create a session to switch tabs.",
    )
}

/// Builds a horizontal `srx-kit` [`ActionListModel`] backing the auto-hide tab overlay.
#[must_use]
pub(crate) fn build_autohide_tab_list(
    tabs: &[(String, String)],
    active_idx: usize,
) -> ActionListModel {
    let items: Vec<ActionItemModel> = tabs
        .iter()
        .take(MAX_STAGE_TAB_ITEMS)
        .enumerate()
        .map(|(idx, (_sid, label))| {
            let clean_label = sanitize_stage_label(label, MAX_STAGE_TAB_LABEL_CHARS);
            ActionItemModel::new((idx + 1) as u64, clean_label, "")
        })
        .collect();
    let mut model = ActionListModel::new(
        1,
        "Auto-Hide Tabs",
        items,
        ActionListOrientation::Horizontal,
    );
    if active_idx < model.items().len() {
        let _ = model.activate_index(active_idx);
    }
    model
}

/// Builds a vertical `srx-kit` [`ActionListModel`] backing the tab overflow menu.
#[must_use]
pub(crate) fn build_tab_overflow_list(
    tabs: &[(String, String)],
    active_idx: usize,
) -> ActionListModel {
    let items: Vec<ActionItemModel> = tabs
        .iter()
        .take(MAX_STAGE_TAB_ITEMS)
        .enumerate()
        .map(|(idx, (_sid, label))| {
            let clean_label = sanitize_stage_label(label, MAX_STAGE_TAB_LABEL_CHARS);
            ActionItemModel::new((idx + 1) as u64, clean_label, "")
        })
        .collect();
    let mut model =
        ActionListModel::new(2, "Overflow Tabs", items, ActionListOrientation::Vertical);
    if active_idx < model.items().len() {
        let _ = model.activate_index(active_idx);
    }
    model
}

/// Builds an `srx-kit` [`DialogSheetModel`] backing the approval beacon popover.
#[must_use]
pub(crate) fn build_approval_popover_sheet(
    pending_approvals: usize,
    open_gates: usize,
    has_jump_session: bool,
) -> DialogSheetModel {
    let total = pending_approvals.saturating_add(open_gates);
    let mut actions = Vec::with_capacity(3);
    if has_jump_session {
        actions.push(ActionItemModel::new(1, "Jump to Session", ""));
    }
    actions.push(ActionItemModel::new(2, "SafetyCapsule (Alt+A)", ""));
    actions.push(ActionItemModel::new(3, "Close", ""));
    DialogSheetModel::new(
        1,
        format!("{total} pending approval(s)"),
        format!("{pending_approvals} approval(s) · {open_gates} gate(s)"),
        actions,
        true,
    )
}

fn wrap_stage_surface_card(
    view: &SharbhDesktopView,
    chrome: &ChromeTokens,
    card_r: f32,
    hc_border: Rgba8,
    inner_pad_px: f32,
    child: AnyElement,
) -> AnyElement {
    let palette = view.shell.active_palette();
    let intent = view.shell.active_effect_intent();
    let transparent_outer = intent.blur_enabled
        && !palette.is_high_contrast
        && !palette.theme_ref.true_black_canvas()
        && view.shell.chrome_opacity_effective_pct < 100;
    let card_bg = crate::gpui::tokens::morph_canvas_bg_palette(
        &palette,
        intent,
        view.shell.chrome_opacity_effective_pct,
    );
    div()
        .flex()
        .flex_col()
        .min_w_0()
        .min_h_0()
        .flex_1()
        .p_2()
        .when(!transparent_outer, |el| {
            el.bg(crate::gpui::tokens::rgba8(chrome.bg_recessed))
        })
        .child(
            div()
                .flex()
                .flex_col()
                .min_w_0()
                .min_h_0()
                .flex_1()
                .rounded(px(card_r))
                .overflow_hidden()
                .bg(card_bg)
                .border_1()
                .border_color(crate::gpui::tokens::rgba8(hc_border))
                .when(inner_pad_px > 0.0, |el| el.p(px(inner_pad_px)))
                .child(child),
        )
        .into_any_element()
}

fn render_split_stage_with_terminal(
    view: &mut SharbhDesktopView,
    chrome: &ChromeTokens,
    sash_line: Rgba8,
    primary_pane: AnyElement,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> AnyElement {
    let palette = view.shell.active_palette();
    let intent = view.shell.active_effect_intent();
    let transparent_outer = intent.blur_enabled
        && !palette.is_high_contrast
        && !palette.theme_ref.true_black_canvas()
        && view.shell.chrome_opacity_effective_pct < 100;
    let stage_bg = if transparent_outer {
        gpui::Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: 0.0,
        }
    } else {
        crate::gpui::tokens::rgba8(chrome.bg_recessed)
    };
    let stacked = view.terminal_split_axis == srx_kit::PaneSplitAxis::Vertical;
    let ratio = view.split_ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
    let entity = cx.entity().downgrade();
    let size_observer = canvas(
        move |bounds, _, cx| {
            let w = f32::from(bounds.size.width);
            let h = f32::from(bounds.size.height);
            if w > 1.0 && h > 1.0 {
                let _ = entity.update(cx, |view, _| {
                    view.center_stage_size_px = (w, h);
                });
            }
        },
        |_, _, _, _| {},
    )
    .absolute()
    .inset_0();
    let is_ide_full = view.shell.layout.mode == WorkspaceMode::IdeFull;
    let mut stage = div()
        .relative()
        .flex()
        .min_w_0()
        .min_h_0()
        .flex_1()
        .when(!is_ide_full, |el| el.p_2())
        .bg(stage_bg);
    stage = if stacked {
        stage.flex_col()
    } else {
        stage.flex_row()
    };
    stage = stage.child(size_observer);
    let active_split = view.active_resize == Some(ResizeHandle::CenterSplit);
    if !view.terminal_drawer_open {
        stage.child(primary_pane)
    } else if view.terminal_maximized {
        stage.child(crate::gpui::pty::render_terminal_pane(view, cx))
    } else if stacked {
        stage
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_basis(relative(ratio))
                    .flex_shrink_0()
                    .min_w_0()
                    .min_h_0()
                    .when(!is_ide_full, |el| el.pb_1())
                    .child(primary_pane),
            )
            .child(render_horizontal_sash(
                "sash-center-split",
                ResizeHandle::CenterSplit,
                active_split,
                chrome.accent_primary,
                sash_line,
                cx,
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .when(!is_ide_full, |el| el.pt_1())
                    .child(crate::gpui::pty::render_terminal_pane(view, cx)),
            )
    } else {
        stage
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_basis(relative(ratio))
                    .flex_shrink_0()
                    .min_w_0()
                    .min_h_0()
                    .when(!is_ide_full, |el| el.pr_1())
                    .child(primary_pane),
            )
            .child(render_vertical_sash(
                "sash-center-split",
                ResizeHandle::CenterSplit,
                active_split,
                chrome.accent_primary,
                sash_line,
                cx,
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .when(!is_ide_full, |el| el.pl_1())
                    .child(crate::gpui::pty::render_terminal_pane(view, cx)),
            )
    }
    .into_any_element()
}

/// Renders the primary center stage (outliner, thread stage, split code/PTY, or secondary subview).
pub(crate) fn render_center_stage(
    view: &mut SharbhDesktopView,
    chrome: &ChromeTokens,
    sash_line: Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> AnyElement {
    let card_r = crate::gpui::tokens::morph_card_radius_px(view.shell.active_effect_intent());
    let hc_border = crate::gpui::tokens::surface_divider_ref(view.shell.theme_ref(), chrome);
    match view.active_stage_overlay {
        None if view.outliner.active => {
            let child = crate::gpui::outliner::render_outliner_stage(view, cx).into_any_element();
            wrap_stage_surface_card(view, chrome, card_r, hc_border, 0.0, child)
        }
        None if view.shell.layout.mode == WorkspaceMode::ThreadFirst => {
            let thread_bg = crate::gpui::tokens::morph_canvas_bg_palette(
                &view.shell.active_palette(),
                view.shell.active_effect_intent(),
                view.shell.chrome_opacity_effective_pct,
            );
            let thread_card = div()
                .flex()
                .flex_col()
                .min_w_0()
                .min_h_0()
                .flex_1()
                .rounded(px(card_r))
                .overflow_hidden()
                .bg(thread_bg)
                .border_1()
                .border_color(crate::gpui::tokens::rgba8(hc_border))
                .p(px(12.0))
                .child(crate::gpui::thread::render_thread_stage(view, cx))
                .into_any_element();
            render_split_stage_with_terminal(view, chrome, sash_line, thread_card, cx)
        }
        None => {
            let code_pane = crate::gpui::code::render_code_pane(view, cx).into_any_element();
            render_split_stage_with_terminal(view, chrome, sash_line, code_pane, cx)
        }
        Some(other) => {
            let child = render_secondary_overlay_stage(view, other, chrome, sash_line, cx);
            wrap_stage_surface_card(view, chrome, card_r, hc_border, 0.0, child)
        }
    }
}

fn render_secondary_overlay_stage(
    view: &mut SharbhDesktopView,
    other: MainStageOverlay,
    chrome: &ChromeTokens,
    sash_line: Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> AnyElement {
    let secondary = match other {
        MainStageOverlay::Board => view.render_board_overlay(cx).into_any_element(),
        MainStageOverlay::Roadmap => view.render_roadmap_overlay(cx).into_any_element(),
        MainStageOverlay::Proposals => view.render_proposals_overlay(cx).into_any_element(),
        MainStageOverlay::Report => view.render_report_overlay(cx).into_any_element(),
        MainStageOverlay::Eval => view.render_eval_overlay(cx).into_any_element(),
        MainStageOverlay::Roam => crate::gpui::roam_stage::render_roam_stage(view, cx),
    };
    let dock_label = match other {
        MainStageOverlay::Proposals | MainStageOverlay::Roadmap => Some("Dock in Inspector"),
        MainStageOverlay::Report => Some("Open in Settings Overlay"),
        _ => None,
    };
    let ctrl_r = crate::gpui::tokens::morph_control_radius_px(view.shell.active_effect_intent());
    let header_left = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .child(
            div()
                .id("btn-back-to-workbench")
                .flex()
                .flex_row()
                .items_center()
                .gap_1()
                .px_2()
                .py_1()
                .rounded(px(ctrl_r))
                .bg(rgba8_to_gpui(chrome.bg_elevated))
                .hover(|s| s.bg(rgba8_to_gpui(chrome.bg_hover)))
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.accent_primary))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.close_stage_overlay();
                    cx.notify();
                }))
                .child(crate::gpui::assets::icon(
                    "chevron-left",
                    12.0,
                    chrome.accent_primary,
                ))
                .child("Workbench"),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgba8_to_gpui(chrome.fg_muted))
                .child("/"),
        )
        .child(
            div()
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(rgba8_to_gpui(chrome.fg_primary))
                .child(other.label()),
        );
    let header_right = dock_label.map(|label| {
        div()
            .id("btn-dock-secondary-tab")
            .px_2()
            .py_1()
            .rounded(px(ctrl_r))
            .bg(rgba8_to_gpui(chrome.bg_elevated))
            .hover(|s| s.bg(rgba8_to_gpui(chrome.bg_hover)))
            .text_xs()
            .text_color(rgba8_to_gpui(chrome.accent_primary))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                match other {
                    MainStageOverlay::Proposals | MainStageOverlay::Roadmap => {
                        this.inspector_open = true;
                        this.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Plan));
                    }
                    MainStageOverlay::Report => {
                        this.open_settings_section(SettingsSection::Report);
                    }
                    _ => {}
                }
                this.close_stage_overlay();
                cx.notify();
            }))
            .child(label)
            .into_any_element()
    });
    crate::gpui::subview::render_subview_shell_with_header(
        "workbench-subview",
        rgba8_to_gpui(sash_line),
        header_left.into_any_element(),
        header_right,
        secondary,
    )
    .into_any_element()
}

/// Renders floating stage overlays (auto-hide rail/tabs, approval beacon popover, tab overflow).
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_stage_floating_overlays(
    view: &mut SharbhDesktopView,
    is_fullscreen: bool,
    viewport_w_f32: f32,
    clamped_rail_px: u32,
    theme_id: ThemeRef,
    chrome: &ChromeTokens,
    sash_line: Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> Vec<AnyElement> {
    let mut out = Vec::new();
    let vertical_autohide_overlay = view.shell.layout.mode == WorkspaceMode::ThreadFirst
        && view.tab_strip.orientation == srx_kit::TabStripOrientation::Vertical
        && view.tab_strip.visibility == srx_kit::TabStripVisibility::AutoHide
        && view.tab_strip.revealed
        && !view.shell.is_kiosk_tv();
    if vertical_autohide_overlay {
        out.extend(render_vertical_autohide_rail(
            view,
            is_fullscreen,
            viewport_w_f32,
            clamped_rail_px,
            theme_id,
            chrome,
            sash_line,
            cx,
        ));
    }

    let horizontal_autohide_overlay = view.shell.layout.mode == WorkspaceMode::ThreadFirst
        && view.tab_strip.orientation == srx_kit::TabStripOrientation::Horizontal
        && view.tab_strip.visibility == srx_kit::TabStripVisibility::AutoHide
        && view.tab_strip.revealed
        && !view.shell.is_kiosk_tv();
    if horizontal_autohide_overlay {
        out.extend(render_horizontal_autohide_tabs(
            view, theme_id, chrome, sash_line, cx,
        ));
    }

    if view.approval_beacon_popover_open && !view.approval_capsule_open && !view.shell.is_kiosk_tv()
    {
        out.push(render_approval_beacon_popover(view, chrome, cx));
    }

    if view.tab_overflow_open
        && view.shell.layout.mode == WorkspaceMode::ThreadFirst
        && !view.shell.is_kiosk_tv()
    {
        out.push(render_tab_overflow_menu(view, chrome, sash_line, cx));
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn render_vertical_autohide_rail(
    view: &mut SharbhDesktopView,
    is_fullscreen: bool,
    viewport_w_f32: f32,
    clamped_rail_px: u32,
    theme_id: ThemeRef,
    chrome: &ChromeTokens,
    _sash_line: Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> Vec<AnyElement> {
    let mut out = Vec::new();
    let chrome_layout = srx_kit::ChromeLayoutSolver::solve(srx_kit::ChromeLayoutInput {
        viewport_width_px: viewport_w_f32,
        rail_width_px: view.rail_width_px,
        fixed_right_chrome_px: srx_kit::APPROVAL_BEACON_SLOT_PX + 420.0,
        dynamic_type_scale: view.dynamic_type_scale.clamp(1.0, 2.0),
        is_macos: cfg!(target_os = "macos"),
        is_fullscreen,
        main_stage_is_split: view.inspector_open,
        tab_count: view.oc.sessions.len(),
        orientation: view.tab_strip.orientation,
        visibility: view.tab_strip.visibility,
    });
    if chrome_layout.use_slide_over {
        let use_scrim =
            !theme_id.is_high_contrast() && theme_id != ThemeRef::Builtin(ThemeId::ShunyaDark);
        out.push(
            div()
                .id("workbench-autohide-backdrop")
                .debug_selector(|| "workbench-autohide-backdrop".to_owned())
                .absolute()
                .inset_0()
                .when(use_scrim, |el| {
                    el.bg(gpui::Rgba {
                        r: 0.0,
                        g: 0.0,
                        b: 0.0,
                        a: 0.28,
                    })
                })
                .on_click(cx.listener(|this, _, _, cx| {
                    let _ = this.tab_strip.dismiss_reveal();
                    cx.notify();
                }))
                .into_any_element(),
        );
    }
    let overlay_rail_px = if clamped_rail_px > 0 {
        clamped_rail_px as f32
    } else {
        view.rail_width_px
            .max(srx_kit::DESKTOP_DEFAULT_RAIL_WIDTH_PX as f32)
    };
    let card_r = crate::gpui::tokens::morph_card_radius_px(view.shell.active_effect_intent());
    let dock_right = view.project_panel_on_right();
    out.push(
        div()
            .id("workbench-autohide-rail-overlay")
            .debug_selector(|| "workbench-autohide-rail-overlay".to_owned())
            .absolute()
            .top_2()
            .bottom_2()
            .when(dock_right, |el| el.right_2())
            .when(!dock_right, |el| el.left_2())
            .flex()
            .flex_row()
            .overflow_hidden()
            .rounded(px(card_r))
            .bg(crate::gpui::tokens::rgba8(chrome.bg_overlay))
            .border_1()
            .border_color(crate::gpui::tokens::surface_overlay_hairline_ref(
                theme_id, chrome,
            ))
            .shadow_lg()
            .child(crate::gpui::rail::render_rail(view, overlay_rail_px, cx))
            .into_any_element(),
    );
    out
}

fn render_horizontal_autohide_tabs(
    view: &mut SharbhDesktopView,
    theme_id: ThemeRef,
    chrome: &ChromeTokens,
    _sash_line: Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> Vec<AnyElement> {
    let (h_tabs, h_active_idx) = crate::gpui::tabs::build_top_bar_tabs(&view.oc);
    let model = build_autohide_tab_list(&h_tabs, h_active_idx);
    let use_scrim =
        !theme_id.is_high_contrast() && theme_id != ThemeRef::Builtin(ThemeId::ShunyaDark);
    let backdrop = div()
        .id("workbench-autohide-h-backdrop")
        .debug_selector(|| "workbench-autohide-h-backdrop".to_owned())
        .absolute()
        .inset_0()
        .when(use_scrim, |el| {
            el.bg(gpui::Rgba {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.18,
            })
        })
        .on_click(cx.listener(|this, _, _, cx| {
            let _ = this.tab_strip.dismiss_reveal();
            cx.notify();
        }))
        .into_any_element();

    let card_r = crate::gpui::tokens::morph_card_radius_px(view.shell.active_effect_intent());
    let mut strip = div()
        .id("workbench-autohide-horizontal-overlay")
        .debug_selector(|| "workbench-autohide-horizontal-overlay".to_owned())
        .absolute()
        .top_2()
        .left_3()
        .right_3()
        .px_3()
        .py_2()
        .rounded(px(card_r))
        .bg(crate::gpui::tokens::rgba8(chrome.bg_overlay))
        .border_1()
        .border_color(crate::gpui::tokens::surface_overlay_hairline_ref(
            theme_id, chrome,
        ))
        .shadow_lg()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap_1p5();
    for (idx, item) in model.items().iter().take(MAX_STAGE_TAB_ITEMS).enumerate() {
        let is_active = model.focused_index() == Some(idx);
        let click_sid = h_tabs
            .get(idx)
            .map(|(sid, _)| sid.clone())
            .unwrap_or_default();
        strip = strip.child(
            div()
                .id(SharedString::from(format!("wb-autohide-h-tab-{idx}")))
                .debug_selector(move || format!("wb-autohide-h-tab-{idx}"))
                .px_2()
                .py_1()
                .rounded(px(6.0))
                .when(is_active, |el| {
                    el.bg(crate::gpui::tokens::rgba8(chrome.bg_selection))
                })
                .hover(|s| s.bg(crate::gpui::tokens::rgba8(chrome.bg_hover)))
                .text_xs()
                .text_color(crate::gpui::tokens::rgba8(if is_active {
                    chrome.accent_primary
                } else {
                    chrome.fg_primary
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    if !click_sid.is_empty() {
                        this.oc_switch_session(click_sid.clone());
                    }
                    let _ = this.tab_strip.dismiss_reveal();
                    cx.notify();
                }))
                .child(SharedString::from(sanitize_stage_label(
                    &item.label,
                    MAX_STAGE_TAB_LABEL_CHARS,
                ))),
        );
    }
    strip = strip.child(
        div()
            .id("wb-autohide-h-new")
            .debug_selector(|| "wb-autohide-h-new".to_owned())
            .px_2()
            .py_1()
            .rounded(px(6.0))
            .hover(|s| s.bg(crate::gpui::tokens::rgba8(chrome.bg_hover)))
            .text_xs()
            .text_color(crate::gpui::tokens::rgba8(chrome.fg_secondary))
            .cursor_pointer()
            .on_click(cx.listener(|this, _, _, cx| {
                this.oc_create_session();
                let _ = this.tab_strip.dismiss_reveal();
                cx.notify();
            }))
            .child("+"),
    );
    vec![backdrop, strip.into_any_element()]
}

fn render_approval_beacon_popover(
    view: &mut SharbhDesktopView,
    chrome: &ChromeTokens,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> AnyElement {
    let live = view.shell.live_state();
    let jump_sid = view
        .oc
        .active_session_id
        .clone()
        .or_else(|| view.oc.sessions.first().map(|s| s.session_id.clone()));
    let sheet = build_approval_popover_sheet(
        live.pending_approval_count,
        live.open_gate_count,
        jump_sid.is_some(),
    );
    let intent = view.shell.active_effect_intent();
    let card_r = crate::gpui::tokens::morph_card_radius_px(intent);
    let ctrl_r = crate::gpui::tokens::morph_control_radius_px(intent);
    let mut actions = div()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap_1p5()
        .pt_0p5();
    let mut action_idx = 0usize;
    if let Some(sid) = jump_sid {
        let label = sanitize_presenter_text(
            sheet
                .actions()
                .items()
                .get(action_idx)
                .map(|i| i.label.as_str())
                .unwrap_or("Jump to Session"),
        );
        action_idx += 1;
        actions = actions.child(
            div()
                .id("wb-approval-jump-session")
                .debug_selector(|| "wb-approval-jump-session".to_owned())
                .px_2p5()
                .py_1()
                .rounded(px(ctrl_r))
                .bg(crate::gpui::tokens::rgba8(chrome.bg_recessed))
                .hover(|s| s.bg(crate::gpui::tokens::rgba8(chrome.bg_hover)))
                .text_xs()
                .text_color(crate::gpui::tokens::rgba8(chrome.fg_primary))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.oc_switch_session(sid.clone());
                    this.approval_beacon_popover_open = false;
                    cx.notify();
                }))
                .child(SharedString::from(label)),
        );
    }
    let open_label = sanitize_presenter_text(
        sheet
            .actions()
            .items()
            .get(action_idx)
            .map(|i| i.label.as_str())
            .unwrap_or("SafetyCapsule (Alt+A)"),
    );
    let close_label = sanitize_presenter_text(
        sheet
            .actions()
            .items()
            .get(action_idx + 1)
            .map(|i| i.label.as_str())
            .unwrap_or("Close"),
    );
    actions = actions
        .child(
            div()
                .id("wb-approval-open-capsule")
                .debug_selector(|| "wb-approval-open-capsule".to_owned())
                .px_2p5()
                .py_1()
                .rounded(px(ctrl_r))
                .bg(crate::gpui::tokens::rgba8(chrome.status_warn))
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(crate::gpui::tokens::rgba8(chrome.bg_canvas))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.approval_beacon_popover_open = false;
                    this.open_approval_capsule();
                    cx.notify();
                }))
                .child(SharedString::from(open_label)),
        )
        .child(
            div()
                .id("wb-approval-popover-close")
                .debug_selector(|| "wb-approval-popover-close".to_owned())
                .px_2()
                .py_1()
                .rounded(px(ctrl_r))
                .hover(|s| s.bg(crate::gpui::tokens::rgba8(chrome.bg_hover)))
                .text_xs()
                .text_color(crate::gpui::tokens::rgba8(chrome.fg_secondary))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.approval_beacon_popover_open = false;
                    cx.notify();
                }))
                .child(SharedString::from(close_label)),
        );
    div()
        .id("workbench-approval-popover")
        .debug_selector(|| "workbench-approval-popover".to_owned())
        .absolute()
        .top(px(72.0))
        .right_3()
        .min_w(px(260.0))
        .max_w(px(360.0))
        .p_3()
        .rounded(px(card_r))
        .bg(crate::gpui::tokens::rgba8(chrome.bg_overlay))
        .border_1()
        .border_color(crate::gpui::tokens::surface_overlay_hairline_ref(
            view.shell.theme_ref(),
            chrome,
        ))
        .shadow_lg()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_1p5()
                .child(crate::gpui::assets::icon(
                    "shield",
                    13.0,
                    chrome.status_warn,
                ))
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(crate::gpui::tokens::rgba8(chrome.fg_primary))
                        .child(SharedString::from(sanitize_presenter_text(sheet.title()))),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(crate::gpui::tokens::rgba8(chrome.fg_muted))
                .child(SharedString::from(sanitize_presenter_text(sheet.body()))),
        )
        .child(actions)
        .into_any_element()
}

fn render_tab_overflow_menu(
    view: &mut SharbhDesktopView,
    chrome: &ChromeTokens,
    _sash_line: Rgba8,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> AnyElement {
    let (overflow_tabs, overflow_active_idx) = crate::gpui::tabs::build_top_bar_tabs(&view.oc);
    let model = build_tab_overflow_list(&overflow_tabs, overflow_active_idx);
    let intent = view.shell.active_effect_intent();
    let card_r = crate::gpui::tokens::morph_card_radius_px(intent);
    let ctrl_r = crate::gpui::tokens::morph_control_radius_px(intent);
    let mut menu = div()
        .id("workbench-tab-overflow-menu")
        .debug_selector(|| "workbench-tab-overflow-menu".to_owned())
        .absolute()
        .top_1()
        .left_3()
        .min_w(px(180.0))
        .max_w(px(280.0))
        .p_1()
        .rounded(px(card_r))
        .bg(crate::gpui::tokens::rgba8(chrome.bg_overlay))
        .border_1()
        .border_color(crate::gpui::tokens::surface_overlay_hairline_ref(
            view.shell.theme_ref(),
            chrome,
        ))
        .shadow_lg()
        .flex()
        .flex_col()
        .gap_0p5();
    if model.items().is_empty() {
        let widget_style = ControlStyle::from_chrome(
            chrome,
            card_r,
            view.shell.theme_ref().is_high_contrast(),
            view.shell.is_kiosk_tv(),
        );
        menu = menu.child(render_empty_state_card_div(
            "wb-overflow-empty",
            &build_tab_overflow_empty_card(),
            &widget_style,
        ));
    } else {
        for (idx, item) in model.items().iter().take(MAX_STAGE_TAB_ITEMS).enumerate() {
            let is_active = model.focused_index() == Some(idx);
            let click_sid = overflow_tabs
                .get(idx)
                .map(|(sid, _)| sid.clone())
                .unwrap_or_default();
            menu = menu.child(
                div()
                    .id(SharedString::from(format!("wb-overflow-tab-{idx}")))
                    .debug_selector(move || format!("wb-overflow-tab-{idx}"))
                    .px_2()
                    .py_1()
                    .rounded(px(ctrl_r))
                    .when(is_active, |el| {
                        el.bg(crate::gpui::tokens::rgba8(chrome.bg_selection))
                    })
                    .hover(|s| s.bg(crate::gpui::tokens::rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(crate::gpui::tokens::rgba8(if is_active {
                        chrome.accent_primary
                    } else {
                        chrome.fg_primary
                    }))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !click_sid.is_empty() {
                            this.oc_switch_session(click_sid.clone());
                        }
                        this.tab_overflow_open = false;
                        cx.notify();
                    }))
                    .child(SharedString::from(sanitize_stage_label(
                        &item.label,
                        MAX_STAGE_TAB_LABEL_CHARS,
                    ))),
            );
        }
    }
    menu.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_widget_models_sanitize_labels_and_track_selection() {
        let tabs = vec![
            ("s1".to_owned(), "One\x1b[31m".to_owned()),
            ("s2".to_owned(), "Two".to_owned()),
        ];
        let h_list = build_autohide_tab_list(&tabs, 1);
        assert_eq!(h_list.orientation(), ActionListOrientation::Horizontal);
        assert_eq!(h_list.focused_index(), Some(1));
        assert_eq!(h_list.items()[0].label, "One");

        let overflow = build_tab_overflow_list(&tabs, 0);
        assert_eq!(overflow.orientation(), ActionListOrientation::Vertical);
        assert_eq!(overflow.focused_index(), Some(0));
        assert_eq!(overflow.items().len(), 2);

        let sheet_with_jump = build_approval_popover_sheet(2, 1, true);
        assert_eq!(sheet_with_jump.title(), "3 pending approval(s)");
        assert_eq!(sheet_with_jump.actions().items().len(), 3);
        assert_eq!(
            sheet_with_jump.actions().items()[0].label,
            "Jump to Session"
        );

        let sheet_no_jump = build_approval_popover_sheet(0, 1, false);
        assert_eq!(sheet_no_jump.title(), "1 pending approval(s)");
        assert_eq!(sheet_no_jump.actions().items().len(), 2);
        assert_eq!(
            sheet_no_jump.actions().items()[0].label,
            "SafetyCapsule (Alt+A)"
        );
    }

    #[test]
    fn stage_tab_lists_bound_items_sanitize_bidi_and_render_empty_overflow_card() {
        let dirty_empty = "\x1b[0m\u{202E}\n";
        let dirty_long = format!(
            "\x1b[31m{}\u{202E}",
            "t".repeat(MAX_STAGE_TAB_LABEL_CHARS + 12)
        );
        let mut tabs: Vec<(String, String)> = Vec::new();
        tabs.push(("s0".to_owned(), dirty_empty.to_owned()));
        tabs.push(("s1".to_owned(), dirty_long));
        for idx in 2..(MAX_STAGE_TAB_ITEMS + 20) {
            tabs.push((format!("s{idx}"), format!("Tab {idx}")));
        }

        let h_list = build_autohide_tab_list(&tabs, MAX_STAGE_TAB_ITEMS + 5);
        assert_eq!(h_list.items().len(), MAX_STAGE_TAB_ITEMS);
        assert_eq!(h_list.focused_index(), Some(0));
        assert_eq!(h_list.items()[0].label, "Session");
        assert!(!h_list.items()[1].label.contains('\x1b'));
        assert!(!h_list.items()[1].label.contains('\u{202E}'));
        assert_eq!(
            h_list.items()[1].label.chars().count(),
            MAX_STAGE_TAB_LABEL_CHARS
        );
        assert!(h_list.items()[1].label.ends_with('…'));

        let overflow = build_tab_overflow_list(&tabs, 0);
        assert_eq!(overflow.items().len(), MAX_STAGE_TAB_ITEMS);
        assert_eq!(overflow.items()[0].label, "Session");

        let palette =
            srx_icons::community::palette_for(ThemeRef::Builtin(ThemeId::SharbhDark), false);
        let style = ControlStyle::from_chrome(palette.chrome(), 6.0, false, false);
        let card = build_tab_overflow_empty_card();
        let _ = render_empty_state_card_div("wb-overflow-empty-test", &card, &style);
    }
}
