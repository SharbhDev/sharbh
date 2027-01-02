//! Left worktree and collapsible file tree rail (`design/workbench.md`, `design/icons.md`).

use crate::gpui::assets::{file_icon, icon};
use crate::gpui::tokens::{
    morph_card_radius_px, morph_chip_radius_px, morph_chrome_bg_palette_opacity, rgba8,
    surface_divider_ref, surface_pane_border_ref,
};
use crate::gpui::widgets::{
    ControlStyle, SrxTextInput, render_alert_banner_div, render_empty_state_card_div,
};
use crate::gpui_app::{ActivityBarView, ExplorerInlineOp, InputTarget, SharbhDesktopView};
use crate::security::DropPasteGuard;
use gpui::{
    AnyElement, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, MouseDownEvent,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, div, prelude::FluentBuilder,
    px, uniform_list,
};
use srx_kit::{AlertBannerModel, EmptyStateCardModel, ToastSeverity, sanitize_presenter_text};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

const MAX_TREE_ROWS: usize = crate::workspace::MAX_WORKSPACE_FILES;
const MAX_FLAT_FILTER_ROWS: usize = 512;
const MAX_RAIL_WORKTREES: usize = 32;
const MAX_RAIL_SCM_FILES: usize = 64;
const MAX_RAIL_DEBUG_ITEMS: usize = 64;
const MAX_RAIL_TEST_CASES: usize = 64;
const MAX_RAIL_LABEL_CHARS: usize = 128;
const MAX_RAIL_TEXT_CHARS: usize = 256;
const MAX_RAIL_ERROR_CHARS: usize = 512;

pub(crate) fn sanitize_rail_inline(raw: &str, max_chars: usize, fallback: &str) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let clean = sanitize_presenter_text(raw);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    if trimmed.chars().count() > max_chars {
        let prefix: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{prefix}…")
    } else {
        trimmed.to_owned()
    }
}

pub(crate) fn build_rail_explorer_empty_card() -> EmptyStateCardModel {
    EmptyStateCardModel::new(
        80,
        ToastSeverity::Info,
        "No folder open",
        "Open a folder via Cmd+K.",
    )
}

pub(crate) fn build_rail_scm_clean_card() -> EmptyStateCardModel {
    EmptyStateCardModel::new(
        81,
        ToastSeverity::Pass,
        "Working tree clean",
        "No staged or unstaged changes.",
    )
}

pub(crate) fn build_rail_scm_error_banner(err: &str) -> AlertBannerModel {
    AlertBannerModel::new(
        82,
        ToastSeverity::Fail,
        "Source Control error",
        sanitize_rail_inline(
            err,
            MAX_RAIL_ERROR_CHARS,
            "Failed to read repository status.",
        ),
    )
}

pub(crate) fn build_rail_extensions_empty_card() -> EmptyStateCardModel {
    EmptyStateCardModel::new(
        83,
        ToastSeverity::Info,
        "No WASI extensions installed",
        "Select Manage to browse or install WASI extensions.",
    )
}

pub(crate) fn build_rail_testing_empty_card() -> EmptyStateCardModel {
    EmptyStateCardModel::new(
        84,
        ToastSeverity::Info,
        "No test cases discovered",
        "Run tests or refresh to discover test cases.",
    )
}

fn render_rail_session_search(
    view: &SharbhDesktopView,
    chip_r: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let focused = view.active_input == InputTarget::OcSessionSearch;
    let display = if focused {
        view.ime_state.display_with_preedit(&view.oc.session_query)
    } else {
        view.oc.session_query.clone()
    };
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .px_2()
        .child(
            div()
                .id("rail-sess-search")
                .debug_selector(|| "rail-sess-search".to_owned())
                .flex_1()
                .min_w_0()
                .px_2()
                .py_0p5()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_canvas))
                .border_1()
                .border_color(rgba8(surface_pane_border_ref(focused, theme_id, chrome)))
                .text_xs()
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    let _ = this.focus_input(InputTarget::OcSessionSearch);
                    cx.notify();
                }))
                .child({
                    let guard = DropPasteGuard::new();
                    let bounds_slot = if focused {
                        view.ime_state.bounds_cell()
                    } else {
                        Rc::new(Cell::new(None))
                    };
                    SrxTextInput {
                        id: "oc-session-search",
                        guard: &guard,
                        text: &display,
                        placeholder: "Filter sessions...",
                        focused,
                        fg: rgba8(chrome.fg_primary),
                        muted: rgba8(chrome.fg_muted),
                        caret_bg: rgba8(chrome.accent_primary),
                        bounds_slot,
                    }
                    .render()
                }),
        )
        .when(!view.oc.session_query.is_empty(), |el| {
            el.child(
                div()
                    .id("rail-sess-search-clear")
                    .debug_selector(|| "rail-sess-search-clear".to_owned())
                    .flex_shrink_0()
                    .px_1()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.oc.session_query.clear();
                        cx.notify();
                    }))
                    .child("×"),
            )
        })
}

pub(crate) fn render_roam_text_field(
    view: &SharbhDesktopView,
    id: &'static str,
    target: InputTarget,
    value: &str,
    placeholder: &'static str,
    chip_r: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let focused = view.active_input == target;
    let display = if focused {
        view.ime_state.display_with_preedit(value)
    } else {
        value.to_owned()
    };
    div()
        .id(SharedString::from(format!("roam-field-{id}")))
        .flex_1()
        .min_w_0()
        .px_2()
        .py_0p5()
        .rounded(px(chip_r))
        .bg(rgba8(chrome.bg_canvas))
        .border_1()
        .border_color(rgba8(surface_pane_border_ref(focused, theme_id, chrome)))
        .text_xs()
        .cursor_pointer()
        .on_click(cx.listener(move |this, _, _, cx| {
            let res = this.focus_input(target);
            this.apply_action_status(res);
            cx.notify();
        }))
        .child({
            let guard = DropPasteGuard::new();
            let bounds_slot = if focused {
                view.ime_state.bounds_cell()
            } else {
                Rc::new(Cell::new(None))
            };
            SrxTextInput {
                id,
                guard: &guard,
                text: &display,
                placeholder,
                focused,
                fg: rgba8(chrome.fg_primary),
                muted: rgba8(chrome.fg_muted),
                caret_bg: rgba8(chrome.accent_primary),
                bounds_slot,
            }
            .render()
        })
}

/// One visible directory or file row rendered in the explorer rail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerTreeRow {
    pub path: String,
    pub name: String,
    pub depth: usize,
    pub is_dir: bool,
    pub is_collapsed: bool,
}

#[derive(Default)]
struct DirNode {
    dirs: BTreeMap<String, DirNode>,
    files: BTreeMap<String, String>,
}

fn emit_dir_rows(
    node: &DirNode,
    prefix: &str,
    depth: usize,
    collapsed_dirs: &BTreeSet<String>,
    out: &mut Vec<ExplorerTreeRow>,
) {
    for (dir_name, child) in &node.dirs {
        if out.len() >= MAX_TREE_ROWS {
            return;
        }
        let dir_path = if prefix.is_empty() {
            dir_name.clone()
        } else {
            format!("{prefix}/{dir_name}")
        };
        let is_collapsed = collapsed_dirs.contains(&dir_path);
        out.push(ExplorerTreeRow {
            path: dir_path.clone(),
            name: dir_name.clone(),
            depth,
            is_dir: true,
            is_collapsed,
        });
        if !is_collapsed {
            emit_dir_rows(child, &dir_path, depth + 1, collapsed_dirs, out);
        }
    }
    for (file_name, full_path) in &node.files {
        if out.len() >= MAX_TREE_ROWS {
            return;
        }
        out.push(ExplorerTreeRow {
            path: full_path.clone(),
            name: file_name.clone(),
            depth,
            is_dir: false,
            is_collapsed: false,
        });
    }
}

/// Maximum directory nesting depth allocated on the explorer tree (`#1058`).
const MAX_EXPLORER_TREE_DEPTH: usize = 32;

/// Builds deterministic sorted explorer rows (directories before files, respecting collapsed dirs).
#[must_use]
pub fn build_explorer_tree_rows(
    paths: &[String],
    collapsed_dirs: &BTreeSet<String>,
    flat_filter_active: bool,
) -> Vec<ExplorerTreeRow> {
    build_explorer_tree_rows_with_dirs(paths, &BTreeSet::new(), collapsed_dirs, flat_filter_active)
}

/// Builds explorer rows including tracked empty directories created from the Explorer UI.
#[must_use]
pub fn build_explorer_tree_rows_with_dirs(
    paths: &[String],
    extra_dirs: &BTreeSet<String>,
    collapsed_dirs: &BTreeSet<String>,
    flat_filter_active: bool,
) -> Vec<ExplorerTreeRow> {
    if flat_filter_active {
        return paths
            .iter()
            .take(MAX_FLAT_FILTER_ROWS)
            .map(|rel| ExplorerTreeRow {
                path: rel.clone(),
                name: rel
                    .split(['/', '\\'])
                    .rfind(|s| !s.is_empty())
                    .unwrap_or(rel.as_str())
                    .to_owned(),
                depth: 0,
                is_dir: false,
                is_collapsed: false,
            })
            .collect();
    }

    let mut root = DirNode::default();
    for dir in extra_dirs {
        let segs: Vec<&str> = dir.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            continue;
        }
        let walk = segs.len().min(MAX_EXPLORER_TREE_DEPTH);
        let mut cursor = &mut root;
        for &seg in segs.iter().take(walk) {
            cursor = cursor.dirs.entry(seg.to_owned()).or_default();
        }
    }
    for rel in paths {
        let segs: Vec<&str> = rel.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            continue;
        }
        let norm = segs.join("/");
        let dir_count = segs.len().saturating_sub(1);
        let walk_dirs = dir_count.min(MAX_EXPLORER_TREE_DEPTH);
        let mut cursor = &mut root;
        for &seg in segs.iter().take(walk_dirs) {
            cursor = cursor.dirs.entry(seg.to_owned()).or_default();
        }
        let leaf_name = if dir_count > MAX_EXPLORER_TREE_DEPTH {
            segs[MAX_EXPLORER_TREE_DEPTH..].join("/")
        } else {
            segs[dir_count].to_owned()
        };
        cursor.files.insert(leaf_name, norm);
    }

    let mut out = Vec::new();
    emit_dir_rows(&root, "", 0, collapsed_dirs, &mut out);
    out
}

/// Renders the collapsible 248 px worktree and explorer rail.
pub fn render_rail(
    view: &SharbhDesktopView,
    effective_width_px: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = surface_divider_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let row_r = chip_r.min(6.0);
    let dm = view.effective_density_metrics();
    let row_px = dm.row_px as f32;
    let row_py = dm.row_py as f32;
    let item_gap = dm.item_gap_px as f32;
    let section_gap = dm.section_gap_px as f32;
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
    let widget_style =
        ControlStyle::from_chrome(chrome, card_r, theme_id.is_high_contrast(), kiosk);
    let selected_wt = view.selected_worktree.clone();
    let active_rel = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| d.rel_path.clone());

    let mut wt_list = div().flex().flex_col().gap_1();
    if live.worktrees.is_empty() {
        wt_list = wt_list.child(
            div()
                .px_2()
                .py_1()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No worktrees"),
        );
    } else {
        let main_sel = selected_wt.is_none();
        wt_list = wt_list.child(
            div()
                .id("rail-wt-main-repo")
                .debug_selector(|| "rail-wt-main-repo".to_owned())
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .px(px(row_px))
                .py(px(row_py))
                .rounded(px(morph_card_radius_px(intent).min(8.0)))
                .when(main_sel, |el| {
                    el.bg(rgba8(chrome.bg_selection))
                        .border_l_2()
                        .border_color(rgba8(chrome.accent_primary))
                })
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.clear_selected_worktree();
                    cx.notify();
                }))
                .child(icon(
                    "folder",
                    13.0,
                    if main_sel {
                        chrome.accent_primary
                    } else {
                        chrome.fg_muted
                    },
                ))
                .child(
                    div()
                        .text_xs()
                        .when(main_sel, |el| el.font_weight(FontWeight::MEDIUM))
                        .text_color(rgba8(chrome.fg_primary))
                        .child("Main Repo"),
                ),
        );
        for wt in live.worktrees.iter().take(MAX_RAIL_WORKTREES) {
            let wt_id = wt.id.clone();
            let wt_status_id = wt.id.clone();
            let wt_term_id = wt.id.clone();
            let wt_slug_display = sanitize_rail_inline(&wt.slug, MAX_RAIL_LABEL_CHARS, "worktree");
            let wt_branch_display =
                sanitize_rail_inline(&wt.branch, MAX_RAIL_LABEL_CHARS, "detached");
            let next_state = SharbhDesktopView::next_worktree_card_state(wt.card_state);
            let is_sel = selected_wt.as_deref() == Some(wt.id.as_str());
            let term_count = live
                .sessions
                .iter()
                .filter(|s| s.worktree_id.as_deref() == Some(wt.id.as_str()))
                .count();
            let (card_label, card_fg) = match wt.card_state {
                srx_proto::WorktreeCardState::Todo => ("Todo", chrome.fg_muted),
                srx_proto::WorktreeCardState::InProgress => ("In Progress", chrome.accent_primary),
                srx_proto::WorktreeCardState::InReview => ("In Review", chrome.status_warn),
                srx_proto::WorktreeCardState::Completed => ("Done", chrome.status_pass),
            };
            wt_list = wt_list.child(
                div()
                    .id(SharedString::from(format!("rail-wt-{}", wt.id)))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .px(px(row_px))
                    .py(px(row_py))
                    .rounded(px(morph_card_radius_px(intent).min(8.0)))
                    .when(is_sel, |el| {
                        el.bg(rgba8(chrome.bg_selection))
                            .border_l_2()
                            .border_color(rgba8(chrome.accent_primary))
                    })
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_worktree(wt_id.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .min_w_0()
                            .child(icon(
                                "git-branch",
                                13.0,
                                if is_sel {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_muted
                                },
                            ))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_xs()
                                            .when(is_sel, |el| el.font_weight(FontWeight::MEDIUM))
                                            .text_color(rgba8(chrome.fg_primary))
                                            .child(wt_slug_display),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_muted))
                                            .child(wt_branch_display),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!("rail-wt-state-{}", wt.id)))
                                    .px_1()
                                    .py(px(1.0))
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .text_xs()
                                    .text_color(rgba8(card_fg))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer()
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                let res = this.update_worktree_card_state(
                                                    wt_status_id.clone(),
                                                    next_state,
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                    })
                                    .child(card_label),
                            )
                            .when(term_count > 0, |el| {
                                el.child(
                                    div()
                                        .px_1()
                                        .py(px(1.0))
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.status_pass))
                                        .child(format!("{term_count} term")),
                                )
                            })
                            .when(!kiosk && is_sel, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("rail-wt-term-{}", wt.id)))
                                        .px_1()
                                        .py(px(1.0))
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            let res =
                                                this.spawn_worktree_terminal(wt_term_id.clone());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Term"),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("rail-wt-rm-{}", wt.id)))
                                        .px_1()
                                        .py(px(1.0))
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(chrome.status_fail))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            let res = this.remove_selected_worktree(false);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("×"),
                                )
                            }),
                    ),
            );
        }
        if live.worktrees.len() > MAX_RAIL_WORKTREES {
            wt_list = wt_list.child(
                div()
                    .px_2()
                    .py_0p5()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!(
                        "... {} more worktree(s)",
                        live.worktrees.len().saturating_sub(MAX_RAIL_WORKTREES)
                    )),
            );
        }
    }

    let mut filters = div().flex().flex_row().flex_wrap().gap_1().px_1();
    for (label, query) in [
        ("All", ""),
        (".rs", ".rs"),
        (".md", ".md"),
        ("TOML", ".toml"),
    ] {
        let active = view.workspace.quick_open_query == query;
        let q = query.to_owned();
        filters = filters.child(
            div()
                .id(SharedString::from(format!("rail-filter-{label}")))
                .px_2()
                .py_1()
                .rounded(px(morph_chip_radius_px(intent)))
                .bg(rgba8(if active {
                    chrome.bg_selection
                } else {
                    chrome.bg_recessed
                }))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .when(active, |el| el.font_weight(FontWeight::MEDIUM))
                .text_color(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_quick_open_query(q.clone());
                    cx.notify();
                }))
                .child(label),
        );
    }

    let flat_filter_active = !view.workspace.quick_open_query.is_empty();
    let match_limit = if flat_filter_active {
        MAX_FLAT_FILTER_ROWS
    } else {
        view.workspace.files.len().max(256)
    };
    let matched_paths: Vec<String> = view
        .workspace
        .quick_open_results(match_limit)
        .into_iter()
        .map(|(entry, _)| entry.rel_path.clone())
        .collect();
    let total_files = view.workspace.files.len();
    let matched_count = matched_paths.len();
    let rows = Rc::new(build_explorer_tree_rows_with_dirs(
        &matched_paths,
        &view.explorer_empty_dirs,
        &view.collapsed_dirs,
        flat_filter_active,
    ));

    let mut git_status_by_path: BTreeMap<String, char> = BTreeMap::new();
    for item in &view.scm.unstaged {
        let ch = if item.untracked {
            'U'
        } else {
            item.worktree_status
        };
        git_status_by_path.insert(item.path.clone(), ch);
    }
    for item in &view.scm.staged {
        git_status_by_path
            .entry(item.path.clone())
            .or_insert(item.index_status);
    }
    let git_status_rc = Rc::new(git_status_by_path);
    let is_ide_full = view.shell.layout.mode == srx_kit::WorkspaceMode::IdeFull;

    let mut file_list = div()
        .flex()
        .flex_col()
        .when(is_ide_full, |el| el.flex_1().min_h_0());
    if rows.is_empty() {
        file_list = file_list.child(render_empty_state_card_div(
            "rail-explorer-empty",
            &build_rail_explorer_empty_card(),
            &widget_style,
        ));
    } else {
        let row_count = rows.len();
        let rows_for_list = Rc::clone(&rows);
        let active_rel_for_list = active_rel.clone();
        let selected_rel_for_list = view.explorer_selected_path.clone();
        let git_map_for_list = Rc::clone(&git_status_rc);
        let list_h = (row_count.min(18) as f32 * 22.0).clamp(110.0, 396.0);
        let explorer_ul = uniform_list(
            "rail-explorer-list",
            row_count,
            cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                let p_spec = this.shell.active_palette();
                let p_chrome = p_spec.chrome();
                let p_syn = p_spec.syntax();
                let guide_color = srx_icons::theme::Rgba8 {
                    r: p_chrome.fg_muted.r,
                    g: p_chrome.fg_muted.g,
                    b: p_chrome.fg_muted.b,
                    a: 44,
                };
                let mut items = Vec::with_capacity(range.len());
                for idx in range {
                    let Some(row) = rows_for_list.get(idx) else {
                        continue;
                    };
                    let is_selected =
                        selected_rel_for_list.as_deref() == Some(row.path.as_str());
                    let pad_left = 8.0 + (row.depth.min(24) as f32) * 12.0;
                    let guides = (0..row.depth.min(24)).map(|level| {
                        div()
                            .absolute()
                            .top_0()
                            .bottom_0()
                            .left(px(12.0 + level as f32 * 12.0))
                            .w(px(1.0))
                            .bg(rgba8(guide_color))
                    });
                    if row.is_dir {
                        let dir_path = row.path.clone();
                        let sel_dir = row.path.clone();
                        let ren_dir = row.path.clone();
                        let del_dir = row.path.clone();
                        let ctx_dir = row.path.clone();
                        let chevron = if row.is_collapsed {
                            "chevron-right"
                        } else {
                            "chevron-down"
                        };
                        items.push(
                            div()
                                .id(SharedString::from(format!("rail-dir-{}", row.path)))
                                .relative()
                                .flex()
                                .flex_row()
                                .items_center()
                                .min_w_0()
                                .h(px(22.0))
                                .gap_1()
                                .pl(px(pad_left))
                                .pr_2()
                                .rounded_none()
                                .when(is_selected, |el| el.bg(rgba8(p_chrome.bg_selection)))
                                .hover(|s| s.bg(rgba8(p_chrome.bg_hover)))
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Right,
                                    cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                        cx.stop_propagation();
                                        this.open_context_menu(
                                            crate::gpui::context_menu::ContextMenuTarget::FileTreeRow {
                                                rel_path: ctx_dir.clone(),
                                                is_dir: true,
                                            },
                                            f32::from(ev.position.x),
                                            f32::from(ev.position.y),
                                        );
                                        cx.notify();
                                    }),
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.explorer_selected_path = Some(sel_dir.clone());
                                    this.toggle_dir_collapsed(&dir_path);
                                    cx.notify();
                                }))
                                .children(guides)
                                .child(
                                    div()
                                        .w(px(14.0))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .flex_shrink_0()
                                        .child(icon(chevron, 11.0, p_chrome.fg_muted)),
                                )
                                .child(file_icon(
                                    &row.path,
                                    true,
                                    !row.is_collapsed,
                                    14.0,
                                    p_syn,
                                    p_chrome,
                                ))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .text_size(px(13.0))
                                        .text_color(rgba8(if is_selected {
                                            p_chrome.fg_primary
                                        } else {
                                            p_chrome.fg_secondary
                                        }))
                                        .child(sanitize_rail_inline(
                                            &row.name,
                                            MAX_RAIL_LABEL_CHARS,
                                            "dir",
                                        )),
                                )
                                .when(!kiosk && is_selected, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "rail-rename-{idx}"
                                            )))
                                            .px_1()
                                            .rounded(px(2.0))
                                            .text_size(px(11.0))
                                            .text_color(rgba8(p_chrome.fg_muted))
                                            .hover(|s| s.bg(rgba8(p_chrome.bg_recessed)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                let res =
                                                    this.begin_explorer_rename(&ren_dir, true);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Ren"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("rail-del-{idx}")))
                                            .px_1()
                                            .rounded(px(2.0))
                                            .text_size(px(11.0))
                                            .text_color(rgba8(p_chrome.status_fail))
                                            .hover(|s| s.bg(rgba8(p_chrome.bg_recessed)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                let res =
                                                    this.request_explorer_delete(&del_dir, true);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("×"),
                                    )
                                }),
                        );
                    } else {
                        let rel = row.path.clone();
                        let sel_file = row.path.clone();
                        let ren_file = row.path.clone();
                        let del_file = row.path.clone();
                        let ctx_file = row.path.clone();
                        let is_active =
                            active_rel_for_list.as_deref() == Some(row.path.as_str());
                        let git_badge = git_map_for_list.get(&row.path).copied();
                        let git_color = git_badge.map(|ch| match ch {
                            'M' => p_chrome.status_warn,
                            'A' | 'U' => p_chrome.status_pass,
                            'D' => p_chrome.status_fail,
                            _ => p_chrome.accent_primary,
                        });
                        let label_color = git_color.unwrap_or(if is_active || is_selected {
                            p_chrome.fg_primary
                        } else {
                            p_chrome.fg_secondary
                        });
                        items.push(
                            div()
                                .id(SharedString::from(format!("rail-file-{}", row.path)))
                                .relative()
                                .flex()
                                .flex_row()
                                .items_center()
                                .min_w_0()
                                .h(px(22.0))
                                .gap_1()
                                .pl(px(pad_left))
                                .pr_2()
                                .rounded_none()
                                .when(is_active || is_selected, |el| {
                                    el.bg(rgba8(p_chrome.bg_selection))
                                })
                                .hover(|s| s.bg(rgba8(p_chrome.bg_hover)))
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Right,
                                    cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                        cx.stop_propagation();
                                        this.open_context_menu(
                                            crate::gpui::context_menu::ContextMenuTarget::FileTreeRow {
                                                rel_path: ctx_file.clone(),
                                                is_dir: false,
                                            },
                                            f32::from(ev.position.x),
                                            f32::from(ev.position.y),
                                        );
                                        cx.notify();
                                    }),
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.explorer_selected_path = Some(sel_file.clone());
                                    let res = this.open_workspace_file(&rel);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .children(guides)
                                .child(div().w(px(14.0)).flex_shrink_0())
                                .child(file_icon(
                                    &row.path, false, false, 14.0, p_syn, p_chrome,
                                ))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .text_size(px(13.0))
                                        .text_color(rgba8(label_color))
                                        .child(sanitize_rail_inline(
                                            &row.name,
                                            MAX_RAIL_LABEL_CHARS,
                                            "file",
                                        )),
                                )
                                .when_some(git_badge.zip(git_color), |el, (ch, col)| {
                                    el.child(
                                        div()
                                            .flex_shrink_0()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgba8(col))
                                            .child(ch.to_string()),
                                    )
                                })
                                .when(!kiosk && (is_selected || is_active), |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "rail-rename-{idx}"
                                            )))
                                            .px_1()
                                            .rounded(px(2.0))
                                            .text_size(px(11.0))
                                            .text_color(rgba8(p_chrome.fg_muted))
                                            .hover(|s| s.bg(rgba8(p_chrome.bg_recessed)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                let res =
                                                    this.begin_explorer_rename(&ren_file, false);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Ren"),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("rail-del-{idx}")))
                                            .px_1()
                                            .rounded(px(2.0))
                                            .text_size(px(11.0))
                                            .text_color(rgba8(p_chrome.status_fail))
                                            .hover(|s| s.bg(rgba8(p_chrome.bg_recessed)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                let res =
                                                    this.request_explorer_delete(&del_file, false);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("×"),
                                    )
                                }),
                        );
                    }
                }
                items
            }),
        );
        if is_ide_full {
            file_list = file_list.child(
                explorer_ul
                    .flex_1()
                    .min_h_0()
                    .size_full()
                    .track_scroll(&view.explorer_scroll),
            );
        } else {
            file_list = file_list.child(
                explorer_ul
                    .w_full()
                    .h(px(list_h))
                    .track_scroll(&view.explorer_scroll),
            );
        }
        if !flat_filter_active
            && let Some(notice) =
                crate::gpui::widgets::tree_truncation_label(matched_count, total_files)
        {
            file_list = file_list.child(
                div()
                    .px_2()
                    .py_1()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(notice),
            );
        }
    }

    let mut file_list_slot = Some(file_list);
    let mut sess_list = div().flex().flex_col().gap_1();
    let mut visible_sessions = view.oc.filtered_sessions();
    if let Some(wt_id) = selected_wt.as_deref() {
        visible_sessions.sort_by_key(|s| usize::from(s.worktree_id.as_deref() != Some(wt_id)));
    }
    let total_sessions = visible_sessions.len();
    if visible_sessions.is_empty() {
        sess_list = sess_list.child(
            div()
                .px_2()
                .py_1()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No sessions"),
        );
    } else {
        for (idx, sess) in visible_sessions.into_iter().take(32).enumerate() {
            let sid = sess.session_id.clone();
            let pin_sid = sid.clone();
            let up_sid = sid.clone();
            let down_sid = sid.clone();
            let restore_sid = sid.clone();
            let is_sel = view.oc.active_session_id.as_deref() == Some(sid.as_str());
            let is_archived = sess.archived || view.oc.archived_session_ids.contains(&sid);
            let pin_pos = view.oc.pinned_ids.iter().position(|p| p == &sid);
            let pin_count = view.oc.pinned_ids.len();
            let is_pinned = pin_pos.is_some();
            let title = if sess.title.is_empty() {
                sanitize_rail_inline(&sid, MAX_RAIL_LABEL_CHARS, "Session")
            } else {
                sanitize_rail_inline(&sess.title, MAX_RAIL_LABEL_CHARS, "Session")
            };
            let agent_mode_display =
                sanitize_rail_inline(&sess.agent_mode, MAX_RAIL_LABEL_CHARS, "agent");
            let mut subtitle = if is_archived {
                format!("{agent_mode_display} · Archived")
            } else {
                agent_mode_display
            };
            if sess.worktree_id.is_some() {
                subtitle.push_str(" · wt");
            }
            sess_list = sess_list.child(
                div()
                    .id(SharedString::from(format!("rail-sess-{idx}")))
                    .debug_selector(move || format!("rail-sess-{idx}"))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap(px(item_gap))
                    .px(px(row_px))
                    .py(px(row_py))
                    .rounded(px(morph_card_radius_px(intent).min(8.0)))
                    .when(is_sel, |el| {
                        el.bg(rgba8(chrome.bg_selection))
                            .border_l_2()
                            .border_color(rgba8(chrome.accent_primary))
                    })
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.oc_switch_session(sid.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .text_xs()
                                    .when(is_sel, |el| el.font_weight(FontWeight::MEDIUM))
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(subtitle),
                            ),
                    )
                    .when(!kiosk, |el| {
                        let mut actions = div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .flex_shrink_0()
                            .gap_1();
                        if is_archived {
                            actions = actions.child(
                                div()
                                    .id(SharedString::from(format!("rail-sess-restore-{idx}")))
                                    .debug_selector(move || format!("rail-sess-restore-{idx}"))
                                    .flex_shrink_0()
                                    .px_1()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .hover(|s| s.bg(rgba8(chrome.bg_selection)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.oc_unarchive_session(restore_sid.clone());
                                        cx.notify();
                                    }))
                                    .child("Restore"),
                            );
                        } else {
                            if pin_pos.is_some_and(|p| p > 0) && pin_count > 1 {
                                actions = actions.child(
                                    div()
                                        .id(SharedString::from(format!("rail-sess-pin-up-{idx}")))
                                        .debug_selector(move || format!("rail-sess-pin-up-{idx}"))
                                        .flex_shrink_0()
                                        .px_1()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .hover(|s| s.bg(rgba8(chrome.bg_selection)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.oc_move_pin_up(up_sid.clone());
                                            cx.notify();
                                        }))
                                        .child("↑"),
                                );
                            }
                            if pin_pos.is_some_and(|p| p + 1 < pin_count) && pin_count > 1 {
                                actions = actions.child(
                                    div()
                                        .id(SharedString::from(format!("rail-sess-pin-down-{idx}")))
                                        .debug_selector(move || format!("rail-sess-pin-down-{idx}"))
                                        .flex_shrink_0()
                                        .px_1()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .hover(|s| s.bg(rgba8(chrome.bg_selection)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.oc_move_pin_down(down_sid.clone());
                                            cx.notify();
                                        }))
                                        .child("↓"),
                                );
                            }
                            actions = actions.child(
                                div()
                                    .id(SharedString::from(format!("rail-sess-pin-{idx}")))
                                    .debug_selector(move || format!("rail-sess-pin-{idx}"))
                                    .flex_shrink_0()
                                    .px_1()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(if is_pinned {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .hover(|s| s.bg(rgba8(chrome.bg_selection)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.oc_toggle_pin(pin_sid.clone());
                                        cx.notify();
                                    }))
                                    .child(if is_pinned { "Pinned" } else { "Pin" }),
                            );
                        }
                        el.child(actions)
                    }),
            );
        }
    }

    let thread_filter = if view.oc.thread_provider_filter.is_empty() {
        "all"
    } else {
        view.oc.thread_provider_filter.as_str()
    };
    let visible_threads: Vec<&srx_proto::ThreadRecord> = view
        .oc
        .threads
        .iter()
        .filter(|t| view.oc.show_archived || t.status != srx_proto::ThreadStatus::Archived)
        .filter(|t| thread_filter == "all" || t.provider.eq_ignore_ascii_case(thread_filter))
        .collect();
    let total_threads = visible_threads.len();
    let mut thread_list = div().flex().flex_col().gap_1();
    if visible_threads.is_empty() {
        thread_list = thread_list.child(
            div()
                .px_2()
                .py_1()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No threads"),
        );
    } else {
        for (idx, thread) in visible_threads.into_iter().take(16).enumerate() {
            let tid = thread.id.clone();
            let is_sel = view.oc.active_thread_id.as_deref() == Some(tid.as_str());
            let title = if thread.title.is_empty() {
                sanitize_rail_inline(&tid, MAX_RAIL_LABEL_CHARS, "Thread")
            } else {
                sanitize_rail_inline(&thread.title, MAX_RAIL_LABEL_CHARS, "Thread")
            };
            let status_tag = match thread.status {
                srx_proto::ThreadStatus::Settled => " [settled]",
                srx_proto::ThreadStatus::Archived => " [archived]",
                _ => "",
            };
            let meta = format!(
                "{}/{} · t{} · q{}{status_tag}",
                sanitize_rail_inline(&thread.provider, 64, "provider"),
                sanitize_rail_inline(&thread.model, 64, "model"),
                thread.turn_count,
                thread.queued_count
            );
            thread_list = thread_list.child(
                div()
                    .id(SharedString::from(format!("rail-thread-{idx}")))
                    .debug_selector(move || format!("rail-thread-{idx}"))
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .px(px(row_px))
                    .py(px(row_py))
                    .rounded(px(morph_card_radius_px(intent).min(8.0)))
                    .when(is_sel, |el| {
                        el.bg(rgba8(chrome.bg_selection))
                            .border_l_2()
                            .border_color(rgba8(chrome.accent_primary))
                    })
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_t3_thread(tid.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .text_xs()
                            .when(is_sel, |el| el.font_weight(FontWeight::MEDIUM))
                            .text_color(rgba8(chrome.fg_primary))
                            .child(title),
                    )
                    .child(
                        div()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(meta),
                    ),
            );
        }
    }
    let show_thread_actions = !kiosk && !view.oc.threads.is_empty();
    let thread_quick_strip = show_thread_actions.then(|| {
        let mut strip = div()
            .id("rail-thread-actions")
            .debug_selector(|| "rail-thread-actions".to_owned())
            .flex()
            .flex_row()
            .flex_wrap()
            .gap_1()
            .px_1();
        let active_is_settled = view
            .oc
            .active_thread_id
            .as_deref()
            .and_then(|aid| view.oc.threads.iter().find(|t| t.id == aid))
            .is_some_and(|t| t.status == srx_proto::ThreadStatus::Settled);
        let settle_label = if active_is_settled {
            "Unsettle"
        } else {
            "Settle"
        };
        for (id, label, kind) in [
            ("rail-thread-swap", "Swap", 0u8),
            ("rail-thread-ckpt", "Ckpt", 1u8),
            ("rail-thread-handoff", "Handoff", 2u8),
            ("rail-thread-settle", settle_label, 5u8),
            ("rail-thread-archive", "Archive", 3u8),
            ("rail-thread-pr", "PR", 4u8),
        ] {
            strip = strip.child(
                div()
                    .id(id)
                    .debug_selector(move || id.to_owned())
                    .px_1()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let res = match kind {
                            0 => this.cycle_active_thread_provider().map(|_| ()),
                            1 => this
                                .checkpoint_active_thread("manual checkpoint".to_owned())
                                .map(|_| ()),
                            2 => {
                                let next = this.next_t3_provider().to_owned();
                                this.handoff_active_thread(next).map(|_| ())
                            }
                            3 => this.archive_active_thread().map(|_| ()),
                            5 => {
                                if active_is_settled {
                                    this.unsettle_active_thread().map(|_| ())
                                } else {
                                    this.settle_active_thread().map(|_| ())
                                }
                            }
                            _ => this.draft_selected_worktree_pr().map(|_| ()),
                        };
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        strip
    });

    let mut logseq_nav = div()
        .flex()
        .flex_col()
        .gap_1()
        .when(view.outliner.active, |el| {
            el.pb_2().when(theme_id.is_high_contrast(), |el| {
                el.border_b_1().border_color(rgba8(border))
            })
        })
        .when(!view.outliner.active, |el| {
            el.pt_2().when(theme_id.is_high_contrast(), |el| {
                el.border_t_1().border_color(rgba8(border))
            })
        })
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_2()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(if view.outliner.active {
                            chrome.accent_primary
                        } else {
                            chrome.fg_muted
                        }))
                        .child("LOGSEQ"),
                ),
        );
    for (id, label, tab_kind) in [
        ("rail-logseq-journals", "Journals", 0u8),
        ("rail-logseq-pages", "All Pages", 4u8),
        ("rail-logseq-srs", "Flashcards", 1u8),
        ("rail-logseq-graph", "Graph", 2u8),
        ("rail-logseq-board", "Whiteboard", 3u8),
    ] {
        let active_row = view.outliner.active
            && matches!(
                (tab_kind, view.outliner.active_tab),
                (0, crate::gpui::outliner::DesktopOutlinerTab::Notes)
                    | (4, crate::gpui::outliner::DesktopOutlinerTab::AllPages)
                    | (1, crate::gpui::outliner::DesktopOutlinerTab::Srs)
                    | (2, crate::gpui::outliner::DesktopOutlinerTab::Graph)
                    | (3, crate::gpui::outliner::DesktopOutlinerTab::Whiteboard)
            );
        logseq_nav = logseq_nav.child(
            div()
                .id(id)
                .debug_selector(move || id.to_owned())
                .px(px(row_px))
                .py(px(row_py))
                .rounded(px(row_r))
                .when(active_row, |el| {
                    el.bg(rgba8(chrome.bg_selection))
                        .border_l_2()
                        .border_color(rgba8(chrome.accent_primary))
                })
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .text_color(rgba8(if active_row {
                    chrome.fg_primary
                } else {
                    chrome.fg_secondary
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    if !this.outliner.active || tab_kind == 0 {
                        this.open_journal_view();
                    }
                    match tab_kind {
                        4 => {
                            this.outliner
                                .select_tab(crate::gpui::outliner::DesktopOutlinerTab::AllPages);
                            this.request_outliner_page_list();
                        }
                        1 => {
                            this.outliner
                                .select_tab(crate::gpui::outliner::DesktopOutlinerTab::Srs);
                            this.request_outliner_srs_due();
                        }
                        2 => {
                            this.outliner
                                .select_tab(crate::gpui::outliner::DesktopOutlinerTab::Graph);
                            this.request_outliner_graph_layout();
                        }
                        3 => {
                            this.outliner
                                .select_tab(crate::gpui::outliner::DesktopOutlinerTab::Whiteboard);
                        }
                        _ => {}
                    }
                    cx.notify();
                }))
                .child(label),
        );
    }
    if !view.outliner.favorites.is_empty() {
        logseq_nav = logseq_nav.child(
            div()
                .px_2()
                .pt_1()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_muted))
                .child("FAVORITES"),
        );
        for (idx, fav) in view.outliner.favorites.iter().take(8).enumerate() {
            let fav_slug = fav.clone();
            logseq_nav = logseq_nav.child(
                div()
                    .id(SharedString::from(format!("rail-logseq-fav-{idx}")))
                    .px(px(row_px))
                    .py_0p5()
                    .rounded(px(row_r))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_outliner_slug(&fav_slug, None);
                        cx.notify();
                    }))
                    .child(format!(
                        "★ {}",
                        sanitize_rail_inline(fav, MAX_RAIL_LABEL_CHARS, "Favorite")
                    )),
            );
        }
    }
    if !view.outliner.recent_pages.is_empty() {
        logseq_nav = logseq_nav.child(
            div()
                .px_2()
                .pt_1()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_muted))
                .child("RECENT"),
        );
        for (idx, rel_path) in view.outliner.recent_pages.iter().take(6).enumerate() {
            let rel = rel_path.clone();
            let label = rel_path
                .rsplit('/')
                .next()
                .unwrap_or(rel_path.as_str())
                .strip_suffix(".md")
                .or_else(|| {
                    rel_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(rel_path.as_str())
                        .strip_suffix(".org")
                })
                .unwrap_or(rel_path.as_str())
                .to_owned();
            logseq_nav = logseq_nav.child(
                div()
                    .id(SharedString::from(format!("rail-logseq-recent-{idx}")))
                    .px(px(row_px))
                    .py_0p5()
                    .rounded(px(row_r))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_outliner_page_by_rel_path(rel.clone(), None);
                        cx.notify();
                    }))
                    .child(sanitize_rail_inline(&label, MAX_RAIL_LABEL_CHARS, "Page")),
            );
        }
    }
    if view.outliner.active && !view.outliner.page_list.is_empty() {
        logseq_nav = logseq_nav.child(
            div()
                .px_2()
                .pt_1()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_muted))
                .child("PAGES"),
        );
        for (idx, p) in view.outliner.page_list.iter().take(12).enumerate() {
            let rel = p.rel_path.clone();
            let is_cur = p.rel_path == view.outliner.active_rel_path;
            logseq_nav = logseq_nav.child(
                div()
                    .id(SharedString::from(format!("rail-logseq-page-{idx}")))
                    .px(px(row_px))
                    .py_0p5()
                    .rounded(px(row_r))
                    .when(is_cur, |el| el.bg(rgba8(chrome.bg_selection)))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(if is_cur {
                        chrome.fg_primary
                    } else {
                        chrome.fg_secondary
                    }))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_outliner_page_by_rel_path(rel.clone(), None);
                        cx.notify();
                    }))
                    .child(sanitize_rail_inline(&p.title, MAX_RAIL_LABEL_CHARS, "Page")),
            );
        }
    }

    let (top_logseq, bottom_logseq) = if view.outliner.active {
        (Some(logseq_nav), None)
    } else {
        (None, Some(logseq_nav))
    };

    let scroll_body = div()
        .id("rail-scroll-area")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .gap(px(section_gap))
        .p(px(item_gap))
        .overflow_y_scroll()
        .track_scroll(&view.rail_scroll)
        .when_some(top_logseq, |el, nav| el.child(nav))
        .child(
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
                        .px_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child(if total_threads > 0 {
                                    format!("THREADS ({total_threads})")
                                } else {
                                    "THREADS".to_owned()
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("rail-thread-filter")
                                        .debug_selector(|| "rail-thread-filter".to_owned())
                                        .px_1()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(if thread_filter == "all" {
                                            chrome.fg_muted
                                        } else {
                                            chrome.accent_primary
                                        }))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let _ = this.cycle_thread_provider_filter();
                                            cx.notify();
                                        }))
                                        .child(thread_filter.to_owned()),
                                )
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id("rail-new-thread")
                                            .debug_selector(|| "rail-new-thread".to_owned())
                                            .p_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let provider = this
                                                    .settings_desk
                                                    .model
                                                    .default_thread_provider
                                                    .clone();
                                                let title =
                                                    format!("Thread {}", this.oc.threads.len() + 1);
                                                let res = this
                                                    .create_t3_thread(
                                                        title,
                                                        provider,
                                                        "default".to_owned(),
                                                    )
                                                    .map(|_| ());
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(icon("plus", 12.0, chrome.fg_secondary)),
                                    )
                                }),
                        ),
                )
                .when_some(thread_quick_strip, |el, strip| el.child(strip))
                .child(thread_list),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .pt_2()
                .when(theme_id.is_high_contrast(), |el| {
                    el.border_t_1().border_color(rgba8(border))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child(if total_sessions > 0 {
                                    format!("SESSIONS ({total_sessions})")
                                } else {
                                    "SESSIONS".to_owned()
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("rail-toggle-archived")
                                        .debug_selector(|| "rail-toggle-archived".to_owned())
                                        .px_1()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(if view.oc.show_archived {
                                            chrome.accent_primary
                                        } else {
                                            chrome.fg_muted
                                        }))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.oc_toggle_show_archived();
                                            cx.notify();
                                        }))
                                        .child("Archived"),
                                )
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id("rail-new-session")
                                            .debug_selector(|| "rail-new-session".to_owned())
                                            .p_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.oc_create_session();
                                                cx.notify();
                                            }))
                                            .child(icon("plus", 12.0, chrome.fg_secondary)),
                                    )
                                }),
                        ),
                )
                .when(
                    !kiosk && (!view.oc.sessions.is_empty() || !view.oc.session_query.is_empty()),
                    |el| el.child(render_rail_session_search(view, chip_r, cx)),
                )
                .child(sess_list),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .pt_2()
                .when(theme_id.is_high_contrast(), |el| {
                    el.border_t_1().border_color(rgba8(border))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child("WORKTREES"),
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
                                            .id("rail-new-wt-cow")
                                            .debug_selector(|| "rail-new-wt-cow".to_owned())
                                            .px_1()
                                            .py(px(1.0))
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_secondary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this.create_quick_worktree_cow();
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("CoW"),
                                    )
                                    .child(
                                        div()
                                            .id("rail-new-wt")
                                            .p_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this.create_quick_worktree();
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(icon("plus", 12.0, chrome.fg_secondary)),
                                    ),
                            )
                        }),
                )
                .child(wt_list),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .pt_2()
                .when(theme_id.is_high_contrast(), |el| {
                    el.border_t_1().border_color(rgba8(border))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_1()
                        .min_w_0()
                        .px_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child({
                                    let root_cnt =
                                        view.shell.subsystems().workspace_trust.roots.len();
                                    if root_cnt > 1 {
                                        format!("EXPLORER ({root_cnt})")
                                    } else {
                                        "EXPLORER".to_owned()
                                    }
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .min_w_0()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("rail-trust-badge")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .whitespace_nowrap()
                                        .text_color(rgba8(
                                            if view.shell.subsystems().workspace_trust.trusted {
                                                chrome.status_pass
                                            } else {
                                                chrome.status_warn
                                            },
                                        ))
                                        .when(!kiosk, |el| {
                                            el.cursor_pointer().on_click(cx.listener(
                                                |this, _, _, cx| {
                                                    let res = this.execute_palette_action(
                                                        "workspace: toggle trust",
                                                    );
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                },
                                            ))
                                        })
                                        .child(
                                            if view.shell.subsystems().workspace_trust.trusted {
                                                "Trusted"
                                            } else {
                                                "Restricted"
                                            },
                                        ),
                                )
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id("rail-explorer-new-file")
                                            .debug_selector(|| "rail-explorer-new-file".to_owned())
                                            .px_1()
                                            .py_0p5()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_xs()
                                            .whitespace_nowrap()
                                            .text_color(rgba8(chrome.fg_secondary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let parent = this
                                                    .explorer_selected_path
                                                    .as_deref()
                                                    .and_then(|p| {
                                                        p.rsplit_once('/').map(|(d, _)| d)
                                                    })
                                                    .map(str::to_owned);
                                                let res =
                                                    this.begin_explorer_new_file(parent.as_deref());
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("+File"),
                                    )
                                    .child(
                                        div()
                                            .id("rail-explorer-new-folder")
                                            .debug_selector(|| {
                                                "rail-explorer-new-folder".to_owned()
                                            })
                                            .px_1()
                                            .py_0p5()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_xs()
                                            .whitespace_nowrap()
                                            .text_color(rgba8(chrome.fg_secondary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let parent = this
                                                    .explorer_selected_path
                                                    .as_deref()
                                                    .and_then(|p| {
                                                        p.rsplit_once('/').map(|(d, _)| d)
                                                    })
                                                    .map(str::to_owned);
                                                let res = this
                                                    .begin_explorer_new_folder(parent.as_deref());
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("+Dir"),
                                    )
                                })
                                .child(
                                    div()
                                        .id("rail-rescan")
                                        .p_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.rescan_workspace().map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child(icon("refresh", 12.0, chrome.fg_muted)),
                                ),
                        ),
                )
                .when_some(view.explorer_inline_op.clone(), |el, op| {
                    let focused = view.active_input == InputTarget::ExplorerInline;
                    let bar = match op {
                        ExplorerInlineOp::ConfirmDelete { target_rel, .. } => div()
                            .id("rail-explorer-inline-bar")
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_elevated))
                            .border_1()
                            .border_color(rgba8(chrome.status_fail))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child(format!(
                                        "Delete {}?",
                                        sanitize_rail_inline(
                                            &target_rel,
                                            MAX_RAIL_LABEL_CHARS,
                                            "item"
                                        )
                                    )),
                            )
                            .child(
                                div()
                                    .id("rail-explorer-inline-ok")
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.status_fail))
                                    .text_xs()
                                    .text_color(rgba8(chrome.bg_canvas))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.commit_explorer_inline();
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Delete"),
                            )
                            .child(
                                div()
                                    .id("rail-explorer-inline-cancel")
                                    .px_1()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.cancel_explorer_inline();
                                        cx.notify();
                                    }))
                                    .child("Cancel"),
                            ),
                        ExplorerInlineOp::NewFile { .. }
                        | ExplorerInlineOp::NewFolder { .. }
                        | ExplorerInlineOp::Rename { .. } => {
                            let placeholder = match &op {
                                ExplorerInlineOp::NewFile { .. } => "new-file.rs",
                                ExplorerInlineOp::NewFolder { .. } => "new-folder",
                                _ => "new-name",
                            };
                            let display = if focused {
                                view.ime_state
                                    .display_with_preedit(&view.explorer_inline_buf)
                            } else {
                                view.explorer_inline_buf.clone()
                            };
                            let guard = DropPasteGuard::new();
                            let bounds_slot = if focused {
                                view.ime_state.bounds_cell()
                            } else {
                                Rc::new(Cell::new(None))
                            };
                            div()
                                .id("rail-explorer-inline-bar")
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_canvas))
                                .border_1()
                                .border_color(rgba8(surface_pane_border_ref(
                                    focused, theme_id, chrome,
                                )))
                                .child(
                                    div().flex_1().min_w_0().text_xs().child(
                                        SrxTextInput {
                                            id: "explorer-inline-input",
                                            guard: &guard,
                                            text: &display,
                                            placeholder,
                                            focused,
                                            fg: rgba8(chrome.fg_primary),
                                            muted: rgba8(chrome.fg_muted),
                                            caret_bg: rgba8(chrome.accent_primary),
                                            bounds_slot,
                                        }
                                        .render(),
                                    ),
                                )
                                .child(
                                    div()
                                        .id("rail-explorer-inline-ok")
                                        .px_1()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.commit_explorer_inline();
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("OK"),
                                )
                                .child(
                                    div()
                                        .id("rail-explorer-inline-cancel")
                                        .px_1()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.cancel_explorer_inline();
                                            cx.notify();
                                        }))
                                        .child("×"),
                                )
                        }
                    };
                    el.child(bar)
                })
                .child(filters)
                .when(!is_ide_full, |el| {
                    el.when_some(file_list_slot.take(), |el, fl| el.child(fl))
                }),
        )
        .when(
            view.active_input == InputTarget::WorkspaceSearch
                || !view.workspace.workspace_search_query.is_empty()
                || !view.workspace.workspace_search_matches.is_empty(),
            |el| {
                let match_count = view.workspace.workspace_search_matches.len();
                let cs = view.workspace.workspace_search_case_sensitive;
                let query_focused = view.active_input == InputTarget::WorkspaceSearch;
                let replace_focused = view.active_input == InputTarget::EditorReplace;
                let clean_query = sanitize_rail_inline(
                    &view.workspace.workspace_search_query,
                    MAX_RAIL_TEXT_CHARS,
                    "",
                );
                let clean_replace =
                    sanitize_rail_inline(&view.editor_replace_buf, MAX_RAIL_TEXT_CHARS, "");
                let query_text = if clean_query.is_empty() {
                    if query_focused {
                        "Find: |".to_owned()
                    } else {
                        "Find: click to type...".to_owned()
                    }
                } else if query_focused {
                    format!("Find: {clean_query}|")
                } else {
                    format!("Find: {clean_query}")
                };
                let replace_text = if clean_replace.is_empty() {
                    if replace_focused {
                        "Replace: |".to_owned()
                    } else {
                        "Replace: click to type...".to_owned()
                    }
                } else if replace_focused {
                    format!("Replace: {clean_replace}|")
                } else {
                    format!("Replace: {clean_replace}")
                };
                let mut hits = div().flex().flex_col().gap_0p5();
                for (idx, hit) in view
                    .workspace
                    .workspace_search_matches
                    .iter()
                    .take(16)
                    .enumerate()
                {
                    let label = format!(
                        "{}:{} {}",
                        sanitize_rail_inline(&hit.rel_path, MAX_RAIL_LABEL_CHARS, "file"),
                        hit.line,
                        sanitize_rail_inline(hit.preview.trim(), MAX_RAIL_TEXT_CHARS, "")
                    );
                    hits = hits.child(
                        div()
                            .id(SharedString::from(format!("rail-search-hit-{idx}")))
                            .debug_selector(move || format!("rail-search-hit-{idx}"))
                            .px_2()
                            .py_0p5()
                            .rounded(px(row_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.open_workspace_search_hit(idx);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(label),
                    );
                }
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .pt_2()
                        .when(theme_id.is_high_contrast(), |el| {
                            el.border_t_1().border_color(rgba8(border))
                        })
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .px_2()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgba8(chrome.fg_muted))
                                        .child(format!("PROJECT SEARCH ({match_count})")),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            div()
                                                .id("rail-search-case")
                                                .debug_selector(|| "rail-search-case".to_owned())
                                                .px_1()
                                                .py_0p5()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_xs()
                                                .text_color(rgba8(if cs {
                                                    chrome.accent_primary
                                                } else {
                                                    chrome.fg_muted
                                                }))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let _ = this.toggle_workspace_search_case();
                                                    cx.notify();
                                                }))
                                                .child("Aa"),
                                        )
                                        .child(
                                            div()
                                                .id("rail-search-run")
                                                .debug_selector(|| "rail-search-run".to_owned())
                                                .px_1()
                                                .py_0p5()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_xs()
                                                .text_color(rgba8(chrome.accent_primary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let res =
                                                        this.run_workspace_search().map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Run"),
                                        )
                                        .when(!kiosk && match_count > 0, |actions| {
                                            actions.child(
                                                div()
                                                    .id("rail-search-replace-all")
                                                    .debug_selector(|| {
                                                        "rail-search-replace-all".to_owned()
                                                    })
                                                    .px_1()
                                                    .py_0p5()
                                                    .rounded(px(chip_r))
                                                    .bg(rgba8(chrome.bg_recessed))
                                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.accent_primary))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        let res = this
                                                            .replace_all_in_project_workspace()
                                                            .map(|_| ());
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    }))
                                                    .child("Replace All"),
                                            )
                                        })
                                        .child(
                                            div()
                                                .id("rail-search-clear")
                                                .debug_selector(|| "rail-search-clear".to_owned())
                                                .px_1()
                                                .py_0p5()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_xs()
                                                .text_color(rgba8(chrome.fg_muted))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.clear_workspace_search();
                                                    cx.notify();
                                                }))
                                                .child("×"),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .id("rail-search-query-focus")
                                .debug_selector(|| "rail-search-query-focus".to_owned())
                                .mx_2()
                                .px_2()
                                .py_0p5()
                                .rounded(px(row_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .border_1()
                                .border_color(rgba8(if query_focused {
                                    chrome.accent_primary
                                } else {
                                    border
                                }))
                                .text_xs()
                                .text_color(rgba8(if query_focused {
                                    chrome.fg_primary
                                } else {
                                    chrome.fg_secondary
                                }))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.focus_input(InputTarget::WorkspaceSearch);
                                    cx.notify();
                                }))
                                .child(query_text),
                        )
                        .when(!kiosk, |panel| {
                            panel.child(
                                div()
                                    .id("rail-search-replace-focus")
                                    .debug_selector(|| "rail-search-replace-focus".to_owned())
                                    .mx_2()
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(row_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .border_1()
                                    .border_color(rgba8(if replace_focused {
                                        chrome.accent_primary
                                    } else {
                                        border
                                    }))
                                    .text_xs()
                                    .text_color(rgba8(if replace_focused {
                                        chrome.fg_primary
                                    } else {
                                        chrome.fg_secondary
                                    }))
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.focus_input(InputTarget::EditorReplace);
                                        cx.notify();
                                    }))
                                    .child(replace_text),
                            )
                        })
                        .child(hits),
                )
            },
        )
        .when_some(bottom_logseq, |el, nav| el.child(nav));

    let health_col = if live.connected {
        chrome.status_pass
    } else {
        chrome.status_warn
    };
    let footer = div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .px_3()
        .py_2()
        .when(theme_id.is_high_contrast(), |el| {
            el.border_t_1().border_color(rgba8(border))
        })
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .id("rail-open-settings")
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .hover(|s| s.text_color(rgba8(chrome.fg_primary)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_settings();
                            cx.notify();
                        }))
                        .child(icon("settings", 13.0, chrome.fg_muted))
                        .child("Settings"),
                )
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id("rail-open-pair")
                            .debug_selector(|| "rail-open-pair".to_owned())
                            .px_1()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.oc_create_pair_qr();
                                cx.notify();
                            }))
                            .child("Pair"),
                    )
                }),
        )
        .child(
            div()
                .w(px(8.0))
                .h(px(8.0))
                .rounded_full()
                .bg(rgba8(health_col)),
        );

    let dock_right = view.project_panel_on_right();
    let mut activity_bar = div()
        .id("activity-bar")
        .debug_selector(|| "activity-bar".to_owned())
        .flex()
        .flex_col()
        .items_center()
        .w(px(48.0))
        .h_full()
        .flex_shrink_0()
        .py_1()
        .gap_0()
        .bg(rgba8(chrome.bg_recessed))
        .when(dock_right, |el| el.border_l_1())
        .when(!dock_right, |el| el.border_r_1())
        .border_color(rgba8(border));
    for item in ActivityBarView::ALL {
        let is_active = view.activity_bar_view == item;
        activity_bar = activity_bar.child(
            div()
                .id(SharedString::from(format!("activity-bar-{}", item.slug())))
                .debug_selector(move || format!("activity-bar-{}", item.slug()))
                .flex()
                .items_center()
                .justify_center()
                .w(px(48.0))
                .h(px(48.0))
                .rounded_none()
                .when(is_active, |el| {
                    el.when(dock_right, |el| el.border_r_2())
                        .when(!dock_right, |el| el.border_l_2())
                        .border_color(rgba8(chrome.accent_primary))
                })
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_activity_bar_view(item);
                    cx.notify();
                }))
                .child(icon(
                    item.icon_name(),
                    20.0,
                    if is_active {
                        chrome.fg_primary
                    } else {
                        chrome.fg_muted
                    },
                )),
        );
    }

    let active_sidebar_body: AnyElement = match view.activity_bar_view {
        ActivityBarView::Explorer if is_ide_full => {
            let root_title = view
                .workspace
                .root
                .as_deref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_uppercase())
                .unwrap_or_else(|| "WORKSPACE".to_owned());
            let open_docs: Vec<(String, String, bool)> = view
                .workspace
                .open_docs
                .keys()
                .take(8)
                .map(|rel| {
                    let name = rel.rsplit('/').next().unwrap_or(rel.as_str()).to_owned();
                    let dirty = view.workspace.has_unsaved_edits(rel);
                    (rel.clone(), name, dirty)
                })
                .collect();
            let syn = spec.syntax();
            let inline_op = view.explorer_inline_op.clone();
            let inline_focused = view.active_input == InputTarget::ExplorerInline;
            let inline_display = if inline_focused {
                view.ime_state
                    .display_with_preedit(&view.explorer_inline_buf)
            } else {
                view.explorer_inline_buf.clone()
            };
            div()
                .id("rscode-explorer-panel")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .bg(rgba8(chrome.bg_recessed))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .h(px(35.0))
                        .px_3()
                        .text_size(px(11.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_muted))
                        .child("EXPLORER"),
                )
                .when(!open_docs.is_empty(), |el| {
                    let mut open_sec = div().flex().flex_col().flex_shrink_0().child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .h(px(22.0))
                            .px_2()
                            .border_t_1()
                            .border_color(rgba8(border))
                            .text_size(px(11.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgba8(chrome.fg_primary))
                            .child(icon("chevron-down", 11.0, chrome.fg_muted))
                            .child("OPEN EDITORS"),
                    );
                    for (rel, name, dirty) in open_docs {
                        let is_act = active_rel.as_deref() == Some(rel.as_str());
                        let rel_open = rel.clone();
                        let rel_close = rel.clone();
                        open_sec = open_sec.child(
                            div()
                                .id(SharedString::from(format!("rail-open-{rel}")))
                                .flex()
                                .flex_row()
                                .items_center()
                                .h(px(22.0))
                                .pl_4()
                                .pr_2()
                                .gap_1p5()
                                .when(is_act, |el| el.bg(rgba8(chrome.bg_selection)))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.open_workspace_file(&rel_open);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(file_icon(&rel, false, false, 14.0, syn, chrome))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .text_size(px(13.0))
                                        .text_color(rgba8(if is_act {
                                            chrome.fg_primary
                                        } else {
                                            chrome.fg_secondary
                                        }))
                                        .child(name),
                                )
                                .when(dirty, |el| {
                                    el.child(
                                        div()
                                            .w(px(6.0))
                                            .h(px(6.0))
                                            .rounded_full()
                                            .bg(rgba8(chrome.fg_primary)),
                                    )
                                })
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "rail-open-close-{rel}"
                                            )))
                                            .p_0p5()
                                            .hover(|s| s.bg(rgba8(chrome.bg_recessed)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.close_editor_tab(&rel_close);
                                                cx.notify();
                                            }))
                                            .child(icon("x", 10.0, chrome.fg_muted)),
                                    )
                                }),
                        );
                    }
                    el.child(open_sec)
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .flex_shrink_0()
                        .h(px(22.0))
                        .px_2()
                        .border_t_1()
                        .border_color(rgba8(border))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .min_w_0()
                                .child(icon("chevron-down", 11.0, chrome.fg_muted))
                                .child(
                                    div()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .text_size(px(11.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(rgba8(chrome.fg_primary))
                                        .child(root_title),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .flex_shrink_0()
                                .gap_0p5()
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id("rail-explorer-new-file")
                                            .debug_selector(|| "rail-explorer-new-file".to_owned())
                                            .p_0p5()
                                            .rounded(px(2.0))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let parent = this
                                                    .explorer_selected_path
                                                    .as_deref()
                                                    .and_then(|p| {
                                                        p.rsplit_once('/').map(|(d, _)| d)
                                                    })
                                                    .map(str::to_owned);
                                                let res =
                                                    this.begin_explorer_new_file(parent.as_deref());
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(icon("plus", 12.0, chrome.fg_muted)),
                                    )
                                    .child(
                                        div()
                                            .id("rail-explorer-new-folder")
                                            .debug_selector(|| {
                                                "rail-explorer-new-folder".to_owned()
                                            })
                                            .p_0p5()
                                            .rounded(px(2.0))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let parent = this
                                                    .explorer_selected_path
                                                    .as_deref()
                                                    .and_then(|p| {
                                                        p.rsplit_once('/').map(|(d, _)| d)
                                                    })
                                                    .map(str::to_owned);
                                                let res = this
                                                    .begin_explorer_new_folder(parent.as_deref());
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(icon("folder", 12.0, chrome.fg_muted)),
                                    )
                                })
                                .child(
                                    div()
                                        .id("rail-explorer-refresh")
                                        .p_0p5()
                                        .rounded(px(2.0))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.rescan_workspace().map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child(icon("refresh", 12.0, chrome.fg_muted)),
                                )
                                .child(
                                    div()
                                        .id("rail-explorer-collapse-all")
                                        .p_0p5()
                                        .rounded(px(2.0))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let dirs: Vec<String> = this
                                                .workspace
                                                .files
                                                .iter()
                                                .filter_map(|e| {
                                                    e.rel_path
                                                        .rsplit_once('/')
                                                        .map(|(d, _)| d.to_owned())
                                                })
                                                .collect();
                                            for d in dirs {
                                                this.collapsed_dirs.insert(d);
                                            }
                                            cx.notify();
                                        }))
                                        .child(icon("chevron-right", 12.0, chrome.fg_muted)),
                                ),
                        ),
                )
                .when_some(inline_op, |el, op| {
                    let bar = match op {
                        ExplorerInlineOp::ConfirmDelete { target_rel, .. } => div()
                            .id("rail-explorer-inline-bar")
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .px_2()
                            .py_1()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_y_1()
                            .border_color(rgba8(chrome.status_fail))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child(format!("Delete {target_rel}?")),
                            )
                            .child(
                                div()
                                    .id("rail-explorer-inline-ok")
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded(px(2.0))
                                    .bg(rgba8(chrome.status_fail))
                                    .text_xs()
                                    .text_color(rgba8(chrome.bg_canvas))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.commit_explorer_inline();
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Delete"),
                            )
                            .child(
                                div()
                                    .id("rail-explorer-inline-cancel")
                                    .px_1()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.cancel_explorer_inline();
                                        cx.notify();
                                    }))
                                    .child("×"),
                            ),
                        ExplorerInlineOp::NewFile { .. }
                        | ExplorerInlineOp::NewFolder { .. }
                        | ExplorerInlineOp::Rename { .. } => {
                            let placeholder = match &op {
                                ExplorerInlineOp::NewFile { .. } => "new-file.rs",
                                ExplorerInlineOp::NewFolder { .. } => "new-folder",
                                _ => "new-name",
                            };
                            let guard = DropPasteGuard::new();
                            let bounds_slot = if inline_focused {
                                view.ime_state.bounds_cell()
                            } else {
                                Rc::new(Cell::new(None))
                            };
                            div()
                                .id("rail-explorer-inline-bar")
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .px_2()
                                .py_0p5()
                                .bg(rgba8(chrome.bg_canvas))
                                .border_y_1()
                                .border_color(rgba8(surface_pane_border_ref(
                                    inline_focused,
                                    theme_id,
                                    chrome,
                                )))
                                .child(
                                    div().flex_1().min_w_0().text_xs().child(
                                        SrxTextInput {
                                            id: "explorer-inline-input",
                                            guard: &guard,
                                            text: &inline_display,
                                            placeholder,
                                            focused: inline_focused,
                                            fg: rgba8(chrome.fg_primary),
                                            muted: rgba8(chrome.fg_muted),
                                            caret_bg: rgba8(chrome.accent_primary),
                                            bounds_slot,
                                        }
                                        .render(),
                                    ),
                                )
                                .child(
                                    div()
                                        .id("rail-explorer-inline-ok")
                                        .px_1()
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.commit_explorer_inline();
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("OK"),
                                )
                                .child(
                                    div()
                                        .id("rail-explorer-inline-cancel")
                                        .px_1()
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.cancel_explorer_inline();
                                            cx.notify();
                                        }))
                                        .child("×"),
                                )
                        }
                    };
                    el.child(bar)
                })
                .when_some(file_list_slot.take(), |el, fl| el.child(fl))
                .into_any_element()
        }
        ActivityBarView::Explorer => scroll_body.into_any_element(),
        ActivityBarView::Search => {
            let match_count = view.workspace.workspace_search_matches.len();
            let cs = view.workspace.workspace_search_case_sensitive;
            let focused = view.active_input == InputTarget::WorkspaceSearch;
            let display = if focused {
                view.ime_state
                    .display_with_preedit(&view.workspace.workspace_search_query)
            } else {
                view.workspace.workspace_search_query.clone()
            };
            let guard = DropPasteGuard::new();
            let bounds_slot = if focused {
                view.ime_state.bounds_cell()
            } else {
                Rc::new(Cell::new(None))
            };
            let mut hits = div().flex().flex_col().gap_0p5();
            for (idx, hit) in view
                .workspace
                .workspace_search_matches
                .iter()
                .take(64)
                .enumerate()
            {
                hits = hits.child(
                    div()
                        .id(SharedString::from(format!("ab-search-hit-{idx}")))
                        .px_2()
                        .py_0p5()
                        .rounded(px(row_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let res = this.open_workspace_search_hit(idx);
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(format!(
                            "{}:{} {}",
                            sanitize_rail_inline(&hit.rel_path, MAX_RAIL_LABEL_CHARS, "file"),
                            hit.line,
                            sanitize_rail_inline(hit.preview.trim(), MAX_RAIL_TEXT_CHARS, "")
                        )),
                );
            }
            div()
                .id("activity-panel-search")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_2()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("SEARCH ({match_count})")),
                )
                .child(
                    div()
                        .id("ab-search-input-box")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(surface_pane_border_ref(focused, theme_id, chrome)))
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            let _ = this.focus_input(InputTarget::WorkspaceSearch);
                            cx.notify();
                        }))
                        .child(
                            SrxTextInput {
                                id: "ab-workspace-search",
                                guard: &guard,
                                text: &display,
                                placeholder: "Search workspace...",
                                focused,
                                fg: rgba8(chrome.fg_primary),
                                muted: rgba8(chrome.fg_muted),
                                caret_bg: rgba8(chrome.accent_primary),
                                bounds_slot,
                            }
                            .render(),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .id("ab-search-case")
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .text_xs()
                                .text_color(rgba8(if cs {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_muted
                                }))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.toggle_workspace_search_case();
                                    cx.notify();
                                }))
                                .child("Aa"),
                        )
                        .child(
                            div()
                                .id("ab-search-run")
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.run_workspace_search().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Run"),
                        )
                        .when(!kiosk && match_count > 0, |el| {
                            el.child(
                                div()
                                    .id("ab-search-replace-all")
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.replace_all_in_project_workspace().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Replace All"),
                            )
                        }),
                )
                .child(hits)
                .into_any_element()
        }
        ActivityBarView::SourceControl => {
            let staged_files = view.scm.staged.clone();
            let unstaged_files = view.scm.unstaged.clone();
            let branch = view.scm.branch.clone();
            let scm_err = view.scm.last_error.clone();
            let commits = view.shell.ide().scm_graph.visible_commits();
            let commit_focused = view.active_input == InputTarget::ScmCommitMessage;
            let commit_display = if commit_focused {
                view.ime_state
                    .display_with_preedit(&view.scm.commit_message)
            } else {
                view.scm.commit_message.clone()
            };
            let mut list = div()
                .id("activity-panel-scm")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_2()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_1()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgba8(chrome.fg_muted))
                                        .child("SOURCE CONTROL"),
                                )
                                .when(!branch.is_empty(), |el| {
                                    el.child(
                                        div()
                                            .px_1()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_recessed))
                                            .text_xs()
                                            .text_color(rgba8(chrome.accent_primary))
                                            .overflow_hidden()
                                            .text_ellipsis()
                                            .whitespace_nowrap()
                                            .child(sanitize_rail_inline(
                                                &branch,
                                                MAX_RAIL_LABEL_CHARS,
                                                "HEAD",
                                            )),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .flex_shrink_0()
                                .gap_1()
                                .child(
                                    div()
                                        .id("ab-scm-refresh")
                                        .p_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.scm_refresh();
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child(icon("refresh", 12.0, chrome.fg_muted)),
                                )
                                .child(
                                    div()
                                        .id("ab-scm-open-review")
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.set_drawer_view(
                                                srx_kit::ToolId::Review,
                                                Some(crate::gpui_app::ReviewSubTab::Diff),
                                            );
                                            this.inspector_open = true;
                                            cx.notify();
                                        }))
                                        .child("Diff"),
                                ),
                        ),
                );
            if let Some(ref err) = scm_err {
                list = list.child(render_alert_banner_div(
                    "rail-scm-error",
                    &build_rail_scm_error_banner(err),
                    &widget_style,
                ));
            }
            if !kiosk {
                let guard = DropPasteGuard::new();
                let bounds_slot = if commit_focused {
                    view.ime_state.bounds_cell()
                } else {
                    Rc::new(Cell::new(None))
                };
                list = list
                    .child(
                        div()
                            .id("ab-scm-commit-box")
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_canvas))
                            .border_1()
                            .border_color(rgba8(surface_pane_border_ref(
                                commit_focused,
                                theme_id,
                                chrome,
                            )))
                            .text_xs()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let _ = this.focus_input(InputTarget::ScmCommitMessage);
                                cx.notify();
                            }))
                            .child(
                                SrxTextInput {
                                    id: "scm-commit-input",
                                    guard: &guard,
                                    text: &commit_display,
                                    placeholder: "Commit message (Enter to commit)",
                                    focused: commit_focused,
                                    fg: rgba8(chrome.fg_primary),
                                    muted: rgba8(chrome.fg_muted),
                                    caret_bg: rgba8(chrome.accent_primary),
                                    bounds_slot,
                                }
                                .render(),
                            ),
                    )
                    .child(
                        div()
                            .id("ab-scm-commit")
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(if staged_files.is_empty() {
                                chrome.bg_recessed
                            } else {
                                chrome.accent_primary
                            }))
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgba8(if staged_files.is_empty() {
                                chrome.fg_muted
                            } else {
                                chrome.bg_canvas
                            }))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.scm_commit_staged().map(|_| ());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(format!("Commit ({})", staged_files.len())),
                    );
            }
            if !staged_files.is_empty() {
                list = list.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .pt_1()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("STAGED ({})", staged_files.len())),
                        )
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id("ab-scm-unstage-all")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.scm_unstage_all();
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Unstage All"),
                            )
                        }),
                );
                for (idx, item) in staged_files.iter().take(MAX_RAIL_SCM_FILES).enumerate() {
                    let diff_rel = item.path.clone();
                    let unstage_rel = item.path.clone();
                    list = list.child(
                        div()
                            .id(SharedString::from(format!("ab-scm-staged-{idx}")))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .px_2()
                            .py_0p5()
                            .rounded(px(row_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.scm_open_file_diff(&diff_rel, true, false);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(rgba8(chrome.status_pass))
                                    .child(format!(
                                        "{} {}",
                                        item.index_status,
                                        sanitize_rail_inline(
                                            &item.path,
                                            MAX_RAIL_LABEL_CHARS,
                                            "file"
                                        )
                                    )),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("ab-scm-unstage-{idx}")))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .text_color(rgba8(chrome.fg_muted))
                                        .hover(|s| s.bg(rgba8(chrome.bg_recessed)))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            let res = this.scm_unstage_file(&unstage_rel);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("-"),
                                )
                            }),
                    );
                }
                if staged_files.len() > MAX_RAIL_SCM_FILES {
                    list = list.child(
                        div()
                            .px_2()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!(
                                "... {} more staged file(s)",
                                staged_files.len().saturating_sub(MAX_RAIL_SCM_FILES)
                            )),
                    );
                }
            }
            if !unstaged_files.is_empty() {
                list = list.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .pt_1()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("CHANGES ({})", unstaged_files.len())),
                        )
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id("ab-scm-stage-all")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.scm_stage_all();
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Stage All"),
                            )
                        }),
                );
                for (idx, item) in unstaged_files.iter().take(MAX_RAIL_SCM_FILES).enumerate() {
                    let diff_rel = item.path.clone();
                    let stage_rel = item.path.clone();
                    let discard_rel = item.path.clone();
                    let is_untracked = item.untracked;
                    let badge = if is_untracked {
                        'U'
                    } else {
                        item.worktree_status
                    };
                    list = list.child(
                        div()
                            .id(SharedString::from(format!("ab-scm-dirty-{idx}")))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .px_2()
                            .py_0p5()
                            .rounded(px(row_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.scm_open_file_diff(&diff_rel, false, is_untracked);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(format!(
                                        "{badge} {}",
                                        sanitize_rail_inline(
                                            &item.path,
                                            MAX_RAIL_LABEL_CHARS,
                                            "file"
                                        )
                                    )),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("ab-scm-discard-{idx}")))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .text_color(rgba8(chrome.status_warn))
                                        .hover(|s| s.bg(rgba8(chrome.bg_recessed)))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            let res =
                                                this.scm_discard_file(&discard_rel, is_untracked);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("↺"),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("ab-scm-stage-{idx}")))
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .text_color(rgba8(chrome.accent_primary))
                                        .hover(|s| s.bg(rgba8(chrome.bg_recessed)))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            let res = this.scm_stage_file(&stage_rel);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("+"),
                                )
                            }),
                    );
                }
                if unstaged_files.len() > MAX_RAIL_SCM_FILES {
                    list = list.child(
                        div()
                            .px_2()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!(
                                "... {} more changed file(s)",
                                unstaged_files.len().saturating_sub(MAX_RAIL_SCM_FILES)
                            )),
                    );
                }
            }
            if staged_files.is_empty() && unstaged_files.is_empty() && scm_err.is_none() {
                list = list.child(render_empty_state_card_div(
                    "rail-scm-clean",
                    &build_rail_scm_clean_card(),
                    &widget_style,
                ));
            }
            if !commits.is_empty() {
                list = list.child(
                    div()
                        .pt_2()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("COMMITS ({})", commits.len())),
                );
                for c in commits.into_iter().take(20) {
                    let short_oid: String =
                        sanitize_presenter_text(&c.oid).chars().take(7).collect();
                    list = list.child(
                        div()
                            .px_2()
                            .py_0p5()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .child(format!(
                                "{short_oid} {}",
                                sanitize_rail_inline(
                                    &c.short_message,
                                    MAX_RAIL_TEXT_CHARS,
                                    "commit"
                                )
                            )),
                    );
                }
            }
            list.into_any_element()
        }
        ActivityBarView::RunDebug => {
            let status_lbl = if view.zed_dap.active {
                if view.zed_dap.paused {
                    "Paused"
                } else {
                    "Running"
                }
            } else {
                "Idle"
            };
            let bps: Vec<_> = view
                .zed_dap
                .breakpoints()
                .iter()
                .take(32)
                .cloned()
                .collect();
            let frames: Vec<_> = view.zed_dap.call_stack.iter().take(32).cloned().collect();
            let vars: Vec<_> = view.zed_dap.variables.iter().take(32).cloned().collect();
            let watches: Vec<_> = view.zed_dap.watch().iter().take(16).cloned().collect();
            let mut panel = div()
                .id("activity-panel-debug")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_2()
                .gap_2()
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
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("RUN & DEBUG · {status_lbl}")),
                        )
                        .child(
                            div()
                                .id("ab-debug-console")
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("panel: debug console");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Console"),
                        ),
                )
                .when(!kiosk, |el| {
                    el.child(
                        div().flex().flex_row().flex_wrap().gap_1().children(
                            [
                                ("Continue", "debug: continue"),
                                ("Pause", "debug: pause"),
                                ("Over", "debug: step over"),
                                ("Into", "debug: step into"),
                                ("Out", "debug: step out"),
                                ("Stop", "debug: stop"),
                                ("+ BP", "debug: toggle breakpoint"),
                                ("Stack", "debug: refresh stack"),
                            ]
                            .into_iter()
                            .map(|(lbl, action)| {
                                div()
                                    .id(SharedString::from(format!("ab-debug-{lbl}")))
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.execute_palette_action(action);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(lbl)
                            }),
                        ),
                    )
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
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("BREAKPOINTS ({})", bps.len())),
                        )
                        .when(!kiosk && !bps.is_empty(), |el| {
                            el.child(
                                div()
                                    .id("ab-bp-clear")
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("debug: clear breakpoints");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Clear"),
                            )
                        }),
                );
            let total_bps = bps.len();
            for (idx, bp) in bps.into_iter().take(MAX_RAIL_DEBUG_ITEMS).enumerate() {
                let bp_id = bp.id;
                let bp_path = bp.rel_path.clone();
                let bp_line = bp.line_1based;
                let state_tag = if bp.enabled { "[on]" } else { "[off]" };
                panel = panel.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_1()
                        .child(
                            div()
                                .id(SharedString::from(format!("ab-bp-{idx}")))
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_xs()
                                .text_color(rgba8(if bp.enabled {
                                    chrome.fg_primary
                                } else {
                                    chrome.fg_muted
                                }))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.open_workspace_location(
                                        &bp_path,
                                        bp_line.saturating_sub(1),
                                        0,
                                    );
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(format!(
                                    "{state_tag} {}:{bp_line}",
                                    sanitize_rail_inline(
                                        &bp.rel_path,
                                        MAX_RAIL_LABEL_CHARS,
                                        "file"
                                    )
                                )),
                        )
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id(SharedString::from(format!("ab-bp-rm-{idx}")))
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this
                                            .zed_dap
                                            .remove_breakpoint(bp_id, false)
                                            .map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("x"),
                            )
                        }),
                );
            }
            if total_bps > MAX_RAIL_DEBUG_ITEMS {
                panel = panel.child(
                    div()
                        .px_1()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!(
                            "... {} more breakpoint(s)",
                            total_bps.saturating_sub(MAX_RAIL_DEBUG_ITEMS)
                        )),
                );
            }
            panel = panel.child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("CALL STACK ({})", frames.len())),
            );
            let total_frames = frames.len();
            for (idx, frame) in frames.into_iter().take(MAX_RAIL_DEBUG_ITEMS).enumerate() {
                let f_path = frame.rel_path.clone();
                let f_line = frame.line_1based;
                let can_jump = !f_path.is_empty();
                panel = panel.child(
                    div()
                        .id(SharedString::from(format!("ab-frame-{idx}")))
                        .px_1()
                        .py_0p5()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .when(can_jump, |el| {
                            el.cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.open_workspace_location(
                                        &f_path,
                                        f_line.saturating_sub(1),
                                        0,
                                    );
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                        })
                        .child(format!(
                            "{} · {}:{f_line}",
                            sanitize_rail_inline(&frame.name, MAX_RAIL_LABEL_CHARS, "frame"),
                            sanitize_rail_inline(&frame.rel_path, MAX_RAIL_LABEL_CHARS, "file")
                        )),
                );
            }
            if total_frames > MAX_RAIL_DEBUG_ITEMS {
                panel = panel.child(
                    div()
                        .px_1()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!(
                            "... {} more frame(s)",
                            total_frames.saturating_sub(MAX_RAIL_DEBUG_ITEMS)
                        )),
                );
            }
            panel = panel.child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("VARIABLES ({})", vars.len())),
            );
            let total_vars = vars.len();
            for var in vars.into_iter().take(MAX_RAIL_DEBUG_ITEMS) {
                panel = panel.child(
                    div()
                        .px_1()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .child(format!(
                            "{}: {} = {}",
                            sanitize_rail_inline(&var.name, MAX_RAIL_LABEL_CHARS, "var"),
                            sanitize_rail_inline(&var.ty, 64, "unknown"),
                            sanitize_rail_inline(&var.value, MAX_RAIL_TEXT_CHARS, "")
                        )),
                );
            }
            if total_vars > MAX_RAIL_DEBUG_ITEMS {
                panel = panel.child(
                    div()
                        .px_1()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!(
                            "... {} more variable(s)",
                            total_vars.saturating_sub(MAX_RAIL_DEBUG_ITEMS)
                        )),
                );
            }
            panel = panel.child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("WATCH ({})", watches.len())),
            );
            let total_watches = watches.len();
            for w in watches.into_iter().take(MAX_RAIL_DEBUG_ITEMS) {
                let val = sanitize_rail_inline(
                    w.last_value.as_deref().unwrap_or("—"),
                    MAX_RAIL_TEXT_CHARS,
                    "—",
                );
                panel = panel.child(
                    div()
                        .px_1()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .child(format!(
                            "{} = {val}",
                            sanitize_rail_inline(&w.expression, MAX_RAIL_LABEL_CHARS, "expr")
                        )),
                );
            }
            if total_watches > MAX_RAIL_DEBUG_ITEMS {
                panel = panel.child(
                    div()
                        .px_1()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!(
                            "... {} more watch(es)",
                            total_watches.saturating_sub(MAX_RAIL_DEBUG_ITEMS)
                        )),
                );
            }
            panel.into_any_element()
        }
        ActivityBarView::Testing => {
            let tests_state = &view.shell.subsystems().tests;
            let all_cases = tests_state.model.filter(None, "");
            let passed_count = all_cases
                .iter()
                .filter(|c| c.status == srx_editor::TestCaseStatus::Passed)
                .count();
            let failed_count = all_cases
                .iter()
                .filter(|c| c.status == srx_editor::TestCaseStatus::Failed)
                .count();
            let skipped_count = all_cases
                .iter()
                .filter(|c| c.status == srx_editor::TestCaseStatus::Skipped)
                .count();
            let active_filter = tests_state.status_filter;
            let watch_on = tests_state.continuous_watch;
            let active_peek = tests_state.active_peek.clone();
            let cases: Vec<_> = tests_state
                .visible_cases()
                .into_iter()
                .take(64)
                .cloned()
                .collect();
            let total = cases.len();
            let mut list = div()
                .id("activity-panel-testing")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_2()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_1()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("TESTING ({total})")),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("ab-tests-discover")
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.execute_palette_action(
                                                "tests: discover workspace",
                                            );
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Discover"),
                                )
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id("ab-tests-run-all")
                                            .px_1p5()
                                            .py_0p5()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_recessed))
                                            .text_xs()
                                            .text_color(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res =
                                                    this.execute_palette_action("tests: run all");
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Run"),
                                    )
                                    .child(
                                        div()
                                            .id("ab-tests-run-failed")
                                            .px_1p5()
                                            .py_0p5()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_recessed))
                                            .text_xs()
                                            .text_color(rgba8(chrome.status_warn))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this
                                                    .execute_palette_action("tests: run failed");
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Failed"),
                                    )
                                    .child(
                                        div()
                                            .id("ab-tests-watch")
                                            .px_1p5()
                                            .py_0p5()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(if watch_on {
                                                chrome.bg_selection
                                            } else {
                                                chrome.bg_recessed
                                            }))
                                            .text_xs()
                                            .text_color(rgba8(if watch_on {
                                                chrome.accent_primary
                                            } else {
                                                chrome.fg_muted
                                            }))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this
                                                    .execute_palette_action("tests: toggle watch");
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Watch"),
                                    )
                                }),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!(
                            "{passed_count} pass · {failed_count} fail · {skipped_count} skip"
                        )),
                )
                .child(
                    div().flex().flex_row().items_center().gap_1().children(
                        [
                            (None, "All", "tests: filter all"),
                            (
                                Some(srx_editor::TestCaseStatus::Failed),
                                "Failed",
                                "tests: filter failed",
                            ),
                            (
                                Some(srx_editor::TestCaseStatus::Passed),
                                "Passed",
                                "tests: filter passed",
                            ),
                        ]
                        .into_iter()
                        .map(|(flt, lbl, action)| {
                            let active = active_filter == flt;
                            div()
                                .id(SharedString::from(format!("ab-tests-filter-{lbl}")))
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(if active {
                                    chrome.bg_selection
                                } else {
                                    chrome.bg_recessed
                                }))
                                .text_xs()
                                .text_color(rgba8(if active {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_muted
                                }))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.execute_palette_action(action);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(lbl)
                        }),
                    ),
                );
            let total_cases = cases.len();
            if total_cases == 0 {
                list = list.child(render_empty_state_card_div(
                    "rail-testing-empty",
                    &build_rail_testing_empty_card(),
                    &widget_style,
                ));
            }
            for (idx, case) in cases.into_iter().take(MAX_RAIL_TEST_CASES).enumerate() {
                let mark = match case.status {
                    srx_editor::TestCaseStatus::Passed => "PASS",
                    srx_editor::TestCaseStatus::Failed => "FAIL",
                    srx_editor::TestCaseStatus::Skipped => "SKIP",
                    srx_editor::TestCaseStatus::Unknown => "----",
                };
                let mark_color = match case.status {
                    srx_editor::TestCaseStatus::Passed => chrome.status_pass,
                    srx_editor::TestCaseStatus::Failed => chrome.status_fail,
                    srx_editor::TestCaseStatus::Skipped => chrome.status_warn,
                    srx_editor::TestCaseStatus::Unknown => chrome.fg_secondary,
                };
                let case_id = case.id.clone();
                let case_path = case.file_path.clone();
                let case_line = case.line;
                list = list.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_1()
                        .child(
                            div()
                                .id(SharedString::from(format!("ab-test-jump-{idx}")))
                                .flex_1()
                                .min_w_0()
                                .px_1()
                                .py_0p5()
                                .text_xs()
                                .text_color(rgba8(mark_color))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.open_workspace_location(
                                        &case_path,
                                        case_line.saturating_sub(1) as usize,
                                        0,
                                    );
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(format!(
                                    "[{mark}] {}",
                                    sanitize_rail_inline(&case.name, MAX_RAIL_LABEL_CHARS, "test")
                                )),
                        )
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id(SharedString::from(format!("ab-test-run-{idx}")))
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.run_test_case_by_id(&case_id);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Run"),
                            )
                        }),
                );
            }
            if total_cases > MAX_RAIL_TEST_CASES {
                list = list.child(
                    div()
                        .px_1()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!(
                            "... {} more test(s)",
                            total_cases.saturating_sub(MAX_RAIL_TEST_CASES)
                        )),
                );
            }
            if let Some(peek) = active_peek {
                list = list.child(
                    div()
                        .id("ab-test-peek")
                        .flex()
                        .flex_col()
                        .gap_1()
                        .p_2()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .border_1()
                        .border_color(rgba8(chrome.status_fail))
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
                                        .text_color(rgba8(chrome.status_fail))
                                        .child("Failure Peek"),
                                )
                                .child(
                                    div()
                                        .id("ab-test-peek-dismiss")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.shell.subsystems_mut().tests.clear_peek();
                                            cx.notify();
                                        }))
                                        .child("Dismiss"),
                                ),
                        )
                        .child(div().text_xs().text_color(rgba8(chrome.fg_primary)).child(
                            sanitize_rail_inline(
                                &peek.message,
                                MAX_RAIL_ERROR_CHARS,
                                "Test failed",
                            ),
                        ))
                        .when_some(peek.expected, |el, exp| {
                            el.child(div().text_xs().text_color(rgba8(chrome.status_pass)).child(
                                format!(
                                    "expected: {}",
                                    sanitize_rail_inline(&exp, MAX_RAIL_TEXT_CHARS, "")
                                ),
                            ))
                        })
                        .when_some(peek.actual, |el, act| {
                            el.child(div().text_xs().text_color(rgba8(chrome.status_fail)).child(
                                format!(
                                    "actual: {}",
                                    sanitize_rail_inline(&act, MAX_RAIL_TEXT_CHARS, "")
                                ),
                            ))
                        }),
                );
            }
            list.into_any_element()
        }
        ActivityBarView::Extensions => {
            let exts = view.zed_extensions.extensions();
            let mut list = div()
                .id("activity-panel-extensions")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_2()
                .gap_2()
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
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("EXTENSIONS ({})", exts.len())),
                        )
                        .child(
                            div()
                                .id("ab-ext-settings")
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.open_settings_section(
                                        crate::gpui_app::SettingsSection::Plugins,
                                    );
                                    cx.notify();
                                }))
                                .child("Manage"),
                        ),
                );
            if exts.is_empty() {
                list = list.child(render_empty_state_card_div(
                    "rail-extensions-empty",
                    &build_rail_extensions_empty_card(),
                    &widget_style,
                ));
            } else {
                for ext in exts.iter().take(64) {
                    list = list.child(
                        div()
                            .px_2()
                            .py_0p5()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(format!(
                                "{} v{}",
                                sanitize_rail_inline(&ext.id, MAX_RAIL_LABEL_CHARS, "extension"),
                                sanitize_rail_inline(&ext.version, 64, "0.0.0")
                            )),
                    );
                }
            }
            list.into_any_element()
        }
        ActivityBarView::Roam => {
            let pending_inbox = view.roam.pending_inbox_count();
            let show_all = view.roam.workspace.show_all_things;
            let active_place = view.roam.workspace.active_place_id.clone();
            let resolved = view.roam.effective_things_for_active_place();

            let mut panel = div()
                .id("activity-panel-roam")
                .debug_selector(|| "activity-panel-roam".to_owned())
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_2()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_1()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child("ROAM"),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("ab-roam-all-toggle")
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.roam.toggle_show_all_things();
                                            this.settings_desk.model.roam_show_all_things =
                                                this.roam.workspace.show_all_things;
                                            this.persist_settings_to_daemon();
                                            this.refresh_roam_from_daemon();
                                            cx.notify();
                                        }))
                                        .child(if show_all { "All" } else { "Content" }),
                                )
                                .child(
                                    div()
                                        .id("ab-roam-refresh")
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.refresh_roam_from_daemon();
                                            cx.notify();
                                        }))
                                        .child("Sync"),
                                )
                                .child(
                                    div()
                                        .id("ab-roam-inspector")
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.roam_open_stage_panel(
                                                crate::roam::RoamStagePanel::Inbox,
                                            );
                                            cx.notify();
                                        }))
                                        .child(if pending_inbox > 0 {
                                            format!("Inbox ({pending_inbox})")
                                        } else {
                                            "Inbox".to_owned()
                                        }),
                                ),
                        ),
                );

            let mut app_row = div().flex().flex_row().flex_wrap().gap_1();
            for (app, app_id, label) in [
                (crate::roam::RoamMainApp::Home, "home", "Home"),
                (crate::roam::RoamMainApp::Coding, "coding", "Coding"),
                (crate::roam::RoamMainApp::Canvas, "canvas", "Canvas"),
                (crate::roam::RoamMainApp::Widgets, "widgets", "Widgets"),
            ] {
                let is_active = view.roam.main_app == app;
                app_row = app_row.child(
                    div()
                        .id(SharedString::from(format!("ab-roam-app-{app_id}")))
                        .px_1p5()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(if is_active {
                            chrome.bg_selection
                        } else {
                            chrome.bg_recessed
                        }))
                        .text_xs()
                        .text_color(rgba8(if is_active {
                            chrome.accent_primary
                        } else {
                            chrome.fg_secondary
                        }))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            match app {
                                crate::roam::RoamMainApp::Home => {
                                    this.roam_open_stage_panel(crate::roam::RoamStagePanel::Home);
                                }
                                crate::roam::RoamMainApp::Coding => {
                                    this.roam_open_coding_workbench();
                                }
                                crate::roam::RoamMainApp::Canvas => {
                                    this.roam_open_stage_panel(crate::roam::RoamStagePanel::Canvas);
                                }
                                crate::roam::RoamMainApp::Widgets => {
                                    this.roam_open_stage_panel(
                                        crate::roam::RoamStagePanel::Widgets,
                                    );
                                }
                            }
                            cx.notify();
                        }))
                        .child(label),
                );
            }
            panel = panel.child(app_row);

            // Places section with editable input
            panel = panel
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("PLACES ({})", view.roam.workspace.places.len())),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(render_roam_text_field(
                            view,
                            "roam-place-input",
                            InputTarget::RoamPlaceDraft,
                            &view.roam.place_draft,
                            "New place title...",
                            chip_r,
                            cx,
                        ))
                        .child(
                            div()
                                .id("ab-roam-place-add")
                                .flex_shrink_0()
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.roam_submit_place_draft().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("+ Place"),
                        ),
                );
            for place in view.roam.workspace.places.iter().take(24) {
                let pid = place.place_id.clone();
                let is_sel = place.place_id == active_place;
                let suffix = if place.archived {
                    " [archived]"
                } else if place.pinned {
                    " [pinned]"
                } else {
                    ""
                };
                panel = panel.child(
                    div()
                        .id(SharedString::from(format!(
                            "ab-roam-place-{}",
                            place.place_id
                        )))
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .when(is_sel, |el| el.bg(rgba8(chrome.bg_selection)))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .text_xs()
                        .text_color(rgba8(if is_sel {
                            chrome.accent_primary
                        } else {
                            chrome.fg_secondary
                        }))
                        .cursor_pointer()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.roam.select_place(&pid);
                            this.refresh_roam_from_daemon();
                            cx.notify();
                        }))
                        .child(format!(
                            "{}{suffix}",
                            sanitize_rail_inline(&place.title, MAX_RAIL_LABEL_CHARS, "Place")
                        )),
                );
            }

            // Effective Things section with editable input
            panel = panel
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("EFFECTIVE THINGS ({})", resolved.len())),
                )
                .child(div().flex().flex_row().items_center().gap_1().child(
                    render_roam_text_field(
                        view,
                        "roam-thing-input",
                        InputTarget::RoamThingDraft,
                        &view.roam.thing_draft,
                        "Note, rule, or widget...",
                        chip_r,
                        cx,
                    ),
                ))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_1()
                        .child(
                            div()
                                .id("ab-roam-thing-note")
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this
                                        .roam_submit_thing_draft(srx_proto::RoamThingKind::Document)
                                        .map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("+ Note"),
                        )
                        .child(
                            div()
                                .id("ab-roam-thing-rule")
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this
                                        .roam_submit_thing_draft(
                                            srx_proto::RoamThingKind::Instructions,
                                        )
                                        .map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("+ Rule"),
                        )
                        .child(
                            div()
                                .id("ab-roam-thing-widget")
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this
                                        .roam_submit_thing_draft(srx_proto::RoamThingKind::Widget)
                                        .map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("+ Widget"),
                        ),
                );
            for rt in resolved.iter().take(24) {
                let origin = rt
                    .inherited_from
                    .as_deref()
                    .map(|src| {
                        format!(
                            " [from {}]",
                            sanitize_rail_inline(src, MAX_RAIL_LABEL_CHARS, "place")
                        )
                    })
                    .unwrap_or_default();
                panel = panel.child(
                    div()
                        .px_2()
                        .py_0p5()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .child(format!(
                            "{} ({:?}){origin}",
                            sanitize_rail_inline(&rt.thing.title, MAX_RAIL_LABEL_CHARS, "Thing"),
                            rt.thing.kind
                        )),
                );
            }

            // Search section with editable input
            panel = panel
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_muted))
                        .child("MESSAGE SEARCH"),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(render_roam_text_field(
                            view,
                            "roam-search-input",
                            InputTarget::RoamSearchQuery,
                            &view.roam.search_query,
                            "Search messages...",
                            chip_r,
                            cx,
                        ))
                        .child(
                            div()
                                .id("ab-roam-search-go")
                                .flex_shrink_0()
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.roam_submit_search_query().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Go"),
                        ),
                );
            for hit in view.roam.search_hits.iter().take(8) {
                panel = panel.child(
                    div()
                        .px_2()
                        .py_0p5()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .child(format!(
                            "{}: {}",
                            sanitize_rail_inline(&hit.sender_label, MAX_RAIL_LABEL_CHARS, "sender"),
                            sanitize_rail_inline(&hit.snippet, MAX_RAIL_TEXT_CHARS, "")
                        )),
                );
            }

            // Handoff section with editable input
            panel = panel
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_muted))
                        .child("HANDOFF & RESET"),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(render_roam_text_field(
                            view,
                            "roam-handoff-input",
                            InputTarget::RoamHandoffDraft,
                            &view.roam.handoff_draft,
                            "Handoff summary...",
                            chip_r,
                            cx,
                        ))
                        .child(
                            div()
                                .id("ab-roam-handoff-go")
                                .flex_shrink_0()
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.roam_submit_handoff_draft();
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Reset"),
                        ),
                );

            if let Some(info) = &view.roam.steps_info {
                panel = panel.child(
                    div()
                        .id("ab-roam-steps-summary")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_recessed))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.roam_open_stage_panel(crate::roam::RoamStagePanel::StepsInfo);
                            cx.notify();
                        }))
                        .child(format!(
                            "Steps ({}) · {}",
                            info.steps.len(),
                            info.context_summary
                        )),
                );
            }

            panel = panel.child(
                div()
                    .flex()
                    .flex_row()
                    .gap_1()
                    .child(
                        div()
                            .id("ab-roam-open-plugins")
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.roam_open_stage_panel(crate::roam::RoamStagePanel::Plugins);
                                cx.notify();
                            }))
                            .child(format!("Plugins ({})", view.roam.plugins.len())),
                    )
                    .child(
                        div()
                            .id("ab-roam-open-docs")
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.roam_open_stage_panel(crate::roam::RoamStagePanel::Docs);
                                cx.notify();
                            }))
                            .child("Docs"),
                    )
                    .child(
                        div()
                            .id("ab-roam-open-invites")
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.roam_open_stage_panel(crate::roam::RoamStagePanel::Invites);
                                cx.notify();
                            }))
                            .child("Invites"),
                    ),
            );

            panel.into_any_element()
        }
    };

    let sidebar_col = div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .child(active_sidebar_body)
        .child(footer);

    let root = div()
        .flex()
        .flex_row()
        .w(px(effective_width_px))
        .h_full()
        .flex_shrink_0()
        .min_h_0()
        .bg(morph_chrome_bg_palette_opacity(
            spec,
            intent,
            view.shell.chrome_opacity_effective_pct,
        ));
    if dock_right {
        root.child(sidebar_col).child(activity_bar)
    } else {
        root.child(activity_bar).child(sidebar_col)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_tree_sorts_dirs_before_files_and_collapses_descendants() {
        let paths = vec![
            "Cargo.toml".to_owned(),
            "src/lib.rs".to_owned(),
            "src/sub/mod.rs".to_owned(),
            "README.md".to_owned(),
        ];
        let mut collapsed = BTreeSet::new();

        let expanded = build_explorer_tree_rows(&paths, &collapsed, false);
        let keys: Vec<(&str, usize, bool)> = expanded
            .iter()
            .map(|r| (r.path.as_str(), r.depth, r.is_dir))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("src", 0, true),
                ("src/sub", 1, true),
                ("src/sub/mod.rs", 2, false),
                ("src/lib.rs", 1, false),
                ("Cargo.toml", 0, false),
                ("README.md", 0, false),
            ]
        );

        collapsed.insert("src".to_owned());
        let after_collapse = build_explorer_tree_rows(&paths, &collapsed, false);
        assert!(
            after_collapse
                .iter()
                .any(|r| r.path == "src" && r.is_collapsed)
        );
        assert!(!after_collapse.iter().any(|r| r.path == "src/lib.rs"));
        assert!(!after_collapse.iter().any(|r| r.path == "src/sub"));

        collapsed.remove("src");
        let reopened = build_explorer_tree_rows(&paths, &collapsed, false);
        assert_eq!(reopened.len(), expanded.len());

        let flat = build_explorer_tree_rows(&paths, &collapsed, true);
        assert_eq!(flat.len(), 4);
        assert!(flat.iter().all(|r| r.depth == 0 && !r.is_dir));
    }

    #[test]
    fn explorer_tree_normalizes_slashes_and_bounds_depth_1058() {
        let deep = format!(
            "{}/leaf.rs",
            (0..256)
                .map(|i| format!("d{i}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        let paths = vec![
            "src//nested///lib.rs".to_owned(),
            r"win\sub\main.rs".to_owned(),
            deep,
        ];
        let rows = build_explorer_tree_rows(&paths, &BTreeSet::new(), false);
        assert!(rows.iter().all(|r| !r.name.is_empty()));
        assert!(rows.iter().any(|r| r.path == "src/nested/lib.rs"));
        assert!(rows.iter().any(|r| r.path == "win/sub/main.rs"));
        assert!(rows.iter().all(|r| r.depth <= MAX_EXPLORER_TREE_DEPTH));

        let flat = build_explorer_tree_rows(&paths[..2], &BTreeSet::new(), true);
        assert_eq!(flat[0].name, "lib.rs");
        assert_eq!(flat[1].name, "main.rs");
    }

    #[test]
    fn sanitize_rail_inline_scrubs_controls_trims_and_truncates() {
        let dirty = "\x1b[31m\u{202E}evil\x1b]0;title\x07rail\x1b[0m";
        let clean = sanitize_rail_inline(dirty, 32, "fallback");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202E}'));
        assert!(clean.contains("evil"));
        assert!(clean.contains("rail"));

        assert_eq!(sanitize_rail_inline("   ", 32, "fallback"), "fallback");
        assert_eq!(
            sanitize_rail_inline("\x1b[31m\x1b[0m", 32, "fallback"),
            "fallback"
        );
        assert_eq!(sanitize_rail_inline("abcdef", 0, "fallback"), "");

        let long = "x".repeat(20);
        let truncated = sanitize_rail_inline(&long, 8, "fallback");
        assert_eq!(truncated.chars().count(), 8);
        assert!(truncated.ends_with('…'));
    }

    #[test]
    fn rail_empty_cards_and_scm_error_banner_render_via_prangri_presenters() {
        let palette = srx_icons::community::palette_for(
            srx_icons::community::ThemeRef::Builtin(srx_icons::theme::ThemeId::SharbhDark),
            false,
        );
        let style = ControlStyle::from_chrome(palette.chrome(), 6.0, false, false);

        let explorer = build_rail_explorer_empty_card();
        assert_eq!(explorer.title(), "No folder open");
        let _ = render_empty_state_card_div("t-rail-explorer-empty", &explorer, &style);

        let scm_clean = build_rail_scm_clean_card();
        assert_eq!(scm_clean.title(), "Working tree clean");
        let _ = render_empty_state_card_div("t-rail-scm-clean", &scm_clean, &style);

        let scm_err = build_rail_scm_error_banner("\x1b[31mgit failed\x1b[0m");
        assert_eq!(scm_err.title(), "Source Control error");
        assert!(!scm_err.message().contains('\x1b'));
        assert!(scm_err.message().contains("git failed"));
        let _ = render_alert_banner_div("t-rail-scm-error", &scm_err, &style);

        let blank_err = build_rail_scm_error_banner("   ");
        assert_eq!(blank_err.message(), "Failed to read repository status.");

        let exts = build_rail_extensions_empty_card();
        assert_eq!(exts.title(), "No WASI extensions installed");
        let _ = render_empty_state_card_div("t-rail-ext-empty", &exts, &style);

        let tests = build_rail_testing_empty_card();
        assert_eq!(tests.title(), "No test cases discovered");
        let _ = render_empty_state_card_div("t-rail-tests-empty", &tests, &style);
    }
}
