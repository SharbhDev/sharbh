//! Left worktree and collapsible file tree rail (`design/workbench.md`, `design/icons.md`).

use crate::gpui::assets::{file_icon, icon};
use crate::gpui::tokens::{
    chrome_border_ref, morph_card_radius_px, morph_chip_radius_px, morph_chrome_bg_palette, rgba8,
};
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px, uniform_list,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;

const EXPLORER_ROW_MIN_H_PX: f32 = 22.0;
const EXPLORER_INDENT_FALLBACK_RAIL_W: f32 = 180.0;
const EXPLORER_INDENT_CHROME_RESERVE_PX: f32 = 108.0;
const EXPLORER_INDENT_MIN_FILE_PX: f32 = 20.0;
const EXPLORER_INDENT_MAX_FILE_PX: f32 = 96.0;
const EXPLORER_INDENT_STEP_PX: f32 = 12.0;
const EXPLORER_INDENT_MIN_DIR_PX: f32 = 8.0;
const EXPLORER_INDENT_MAX_DEPTH: usize = 64;

/// Computes clamped left padding in pixels for one explorer row.
#[must_use]
pub fn explorer_row_indent_px(depth: usize, is_dir: bool, rail_width_px: f32) -> f32 {
    let safe_rail_w = if rail_width_px.is_finite() {
        rail_width_px
    } else {
        EXPLORER_INDENT_FALLBACK_RAIL_W
    };
    let max_file_indent = (safe_rail_w - EXPLORER_INDENT_CHROME_RESERVE_PX)
        .clamp(EXPLORER_INDENT_MIN_FILE_PX, EXPLORER_INDENT_MAX_FILE_PX);
    let max_indent = if is_dir {
        (max_file_indent - EXPLORER_INDENT_STEP_PX).max(EXPLORER_INDENT_MIN_DIR_PX)
    } else {
        max_file_indent
    };
    let base = if is_dir {
        EXPLORER_INDENT_MIN_DIR_PX
    } else {
        EXPLORER_INDENT_MIN_FILE_PX
    };
    let clamped_depth = depth.min(EXPLORER_INDENT_MAX_DEPTH) as f32;
    (base + clamped_depth * EXPLORER_INDENT_STEP_PX).min(max_indent)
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
        out.push(ExplorerTreeRow {
            path: full_path.clone(),
            name: file_name.clone(),
            depth,
            is_dir: false,
            is_collapsed: false,
        });
    }
}

/// Builds deterministic sorted explorer rows (directories before files, respecting collapsed dirs).
#[must_use]
pub fn build_explorer_tree_rows(
    paths: &[String],
    collapsed_dirs: &BTreeSet<String>,
    flat_filter_active: bool,
) -> Vec<ExplorerTreeRow> {
    if flat_filter_active {
        return paths
            .iter()
            .map(|rel| ExplorerTreeRow {
                path: rel.clone(),
                name: rel.rsplit('/').next().unwrap_or(rel.as_str()).to_owned(),
                depth: 0,
                is_dir: false,
                is_collapsed: false,
            })
            .collect();
    }

    let mut root = DirNode::default();
    for rel in paths {
        let trimmed = rel.trim_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        let mut segments = trimmed.split('/').peekable();
        let mut cursor = &mut root;
        while let Some(seg) = segments.next() {
            if segments.peek().is_some() {
                cursor = cursor.dirs.entry(seg.to_owned()).or_default();
            } else {
                cursor.files.insert(seg.to_owned(), trimmed.to_owned());
            }
        }
    }

    let mut out = Vec::new();
    emit_dir_rows(&root, "", 0, collapsed_dirs, &mut out);
    out
}

/// Renders the collapsible 248 px worktree and explorer rail.
pub fn render_rail(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let border = chrome_border_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let chip_r = morph_chip_radius_px(intent);
    let row_r = chip_r.min(6.0);
    let dm = view.effective_density_metrics();
    let row_px = dm.row_px as f32;
    let row_py = dm.row_py as f32;
    let item_gap = dm.item_gap_px as f32;
    let section_gap = dm.section_gap_px as f32;
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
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
        for wt in &live.worktrees {
            let wt_id = wt.id.clone();
            let is_sel = selected_wt.as_deref() == Some(wt.id.as_str());
            let bg = if is_sel {
                chrome.bg_selection
            } else {
                chrome.bg_recessed
            };
            wt_list = wt_list.child(
                div()
                    .id(SharedString::from(format!("rail-wt-{}", wt.id)))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .w_full()
                    .min_w_0()
                    .overflow_hidden()
                    .gap(px(item_gap))
                    .px(px(row_px))
                    .py(px(row_py))
                    .rounded(px(morph_card_radius_px(intent).min(8.0)))
                    .bg(rgba8(bg))
                    .when(is_sel, |el| {
                        el.border_l_2().border_color(rgba8(chrome.accent_primary))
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
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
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
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .text_ellipsis()
                                            .text_xs()
                                            .when(is_sel, |el| el.font_weight(FontWeight::MEDIUM))
                                            .text_color(rgba8(chrome.fg_primary))
                                            .child(wt.slug.clone()),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .text_ellipsis()
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_muted))
                                            .child(wt.branch.clone()),
                                    ),
                            ),
                    ),
            );
        }
    }

    let mut filters = div()
        .id("rail-filter-bar")
        .debug_selector(|| "rail-filter-bar".to_owned())
        .flex()
        .flex_row()
        .flex_wrap()
        .flex_shrink_0()
        .min_w_0()
        .gap_1()
        .px_1();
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
                .debug_selector(move || format!("rail-filter-{label}"))
                .flex_shrink_0()
                .whitespace_nowrap()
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

    let files_len = view.workspace.files.len();
    let first_path = view
        .workspace
        .files
        .first()
        .map(|f| f.rel_path.as_str())
        .unwrap_or("");
    let last_path = view
        .workspace
        .files
        .last()
        .map(|f| f.rel_path.as_str())
        .unwrap_or("");
    let query_str = view.workspace.quick_open_query.as_str();
    let rows = {
        let mut cache = view.explorer_rows_cache.borrow_mut();
        let query_changed = cache.query != query_str;
        let hit = !query_changed
            && cache.files_len == files_len
            && cache.first_path == first_path
            && cache.last_path == last_path
            && cache.collapsed_dirs == view.collapsed_dirs;
        if hit {
            Rc::clone(&cache.rows)
        } else {
            let flat_filter_active = !query_str.is_empty();
            let matched_paths: Vec<String> = if flat_filter_active {
                view.workspace
                    .quick_open_results(files_len.max(1))
                    .into_iter()
                    .map(|(entry, _)| entry.rel_path)
                    .collect()
            } else {
                view.workspace
                    .files
                    .iter()
                    .map(|entry| entry.rel_path.clone())
                    .collect()
            };
            let built = Rc::new(build_explorer_tree_rows(
                &matched_paths,
                &view.collapsed_dirs,
                flat_filter_active,
            ));
            if query_changed || cache.files_len != files_len {
                view.rail_tree_scroll
                    .scroll_to_item(0, gpui::ScrollStrategy::Top);
            }
            cache.files_len = files_len;
            cache.first_path = first_path.to_owned();
            cache.last_path = last_path.to_owned();
            cache.query = query_str.to_owned();
            cache.collapsed_dirs = view.collapsed_dirs.clone();
            cache.rows = Rc::clone(&built);
            built
        }
    };
    let row_count = rows.len();
    let row_h = (16.0 + row_py * 2.0).max(EXPLORER_ROW_MIN_H_PX);
    let scan_banner_text = if view.workspace.scan_truncated_files {
        Some(format!(
            "Workspace scan stopped at {} files",
            crate::workspace::MAX_WORKSPACE_FILES
        ))
    } else if view.workspace.scan_truncated_depth {
        Some(format!(
            "Workspace scan stopped at depth {}",
            crate::workspace::MAX_SCAN_DEPTH
        ))
    } else {
        None
    };

    let file_list = if row_count == 0 {
        let empty_label = if !view.workspace.files.is_empty() && !query_str.is_empty() {
            "No matching files."
        } else {
            "Open a folder with Cmd+K"
        };
        div()
            .flex_1()
            .min_h_0()
            .px_2()
            .py_1()
            .text_xs()
            .text_color(rgba8(chrome.fg_muted))
            .child(empty_label)
            .into_any_element()
    } else {
        let rows_for_list = Rc::clone(&rows);
        let active_rel_for_list = active_rel.clone();
        uniform_list(
            "rail-explorer-list",
            row_count,
            cx.processor(move |this, range: Range<usize>, _window, cx| {
                let spec = this.shell.active_palette();
                let chrome = spec.chrome();
                let syn = spec.syntax();
                let rail_w = if this.rail_width_px.is_finite() {
                    this.rail_width_px
                } else {
                    EXPLORER_INDENT_FALLBACK_RAIL_W
                };
                let slice = rows_for_list.get(range).unwrap_or(&[]);
                let mut out = Vec::with_capacity(slice.len());
                for row in slice {
                    let pad_left = explorer_row_indent_px(row.depth, row.is_dir, rail_w);
                    if row.is_dir {
                        let dir_path = row.path.clone();
                        let dbg_path = row.path.clone();
                        let chevron = if row.is_collapsed {
                            "chevron-right"
                        } else {
                            "chevron-down"
                        };
                        out.push(
                            div()
                                .id(SharedString::from(format!("rail-dir-{}", row.path)))
                                .debug_selector(move || format!("rail-dir-{dbg_path}"))
                                .flex()
                                .flex_row()
                                .items_center()
                                .h(px(row_h))
                                .w_full()
                                .min_w_0()
                                .overflow_hidden()
                                .gap_1()
                                .pl(px(pad_left))
                                .pr(px(row_px))
                                .rounded(px(row_r))
                                .bg(rgba8(chrome.bg_recessed))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.toggle_dir_collapsed(&dir_path);
                                    cx.notify();
                                }))
                                .child(icon(chevron, 12.0, chrome.fg_muted))
                                .child(file_icon(
                                    &row.path,
                                    true,
                                    !row.is_collapsed,
                                    13.0,
                                    syn,
                                    chrome,
                                ))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .child(row.name.clone()),
                                )
                                .into_any_element(),
                        );
                    } else {
                        let rel = row.path.clone();
                        let dbg_path = row.path.clone();
                        let is_active = active_rel_for_list.as_deref() == Some(row.path.as_str());
                        out.push(
                            div()
                                .id(SharedString::from(format!("rail-file-{}", row.path)))
                                .debug_selector(move || format!("rail-file-{dbg_path}"))
                                .flex()
                                .flex_row()
                                .items_center()
                                .h(px(row_h))
                                .w_full()
                                .min_w_0()
                                .overflow_hidden()
                                .gap_2()
                                .pl(px(pad_left))
                                .pr(px(row_px))
                                .rounded(px(row_r))
                                .bg(rgba8(if is_active {
                                    chrome.bg_selection
                                } else {
                                    chrome.bg_recessed
                                }))
                                .when(is_active, |el| {
                                    el.border_l_2().border_color(rgba8(chrome.accent_primary))
                                })
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.open_workspace_file(&rel);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(file_icon(&row.path, false, false, 13.0, syn, chrome))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .text_xs()
                                        .when(is_active, |el| el.font_weight(FontWeight::MEDIUM))
                                        .text_color(rgba8(if is_active {
                                            chrome.fg_primary
                                        } else {
                                            chrome.fg_secondary
                                        }))
                                        .child(row.name.clone()),
                                )
                                .into_any_element(),
                        );
                    }
                }
                out
            }),
        )
        .flex_1()
        .h_full()
        .min_h_0()
        .track_scroll(&view.rail_tree_scroll)
        .into_any_element()
    };

    let worktrees_section = div()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .min_w_0()
        .gap_1()
        .p(px(item_gap))
        .border_b_1()
        .border_color(rgba8(border))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .min_w_0()
                .px_2()
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_muted))
                        .child("WORKTREES"),
                )
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id("rail-new-wt")
                            .flex_shrink_0()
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
                    )
                }),
        )
        .child(
            div()
                .id("rail-scroll-area")
                .flex()
                .flex_col()
                .max_h(px(140.0))
                .min_w_0()
                .overflow_y_scroll()
                .track_scroll(&view.rail_scroll)
                .child(wt_list),
        );

    let explorer_section = div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .gap(px(section_gap.min(6.0)))
        .p(px(item_gap))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .min_w_0()
                .gap_1()
                .px_2()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_muted))
                        .child({
                            let root_cnt = view.shell.subsystems().workspace_trust.roots.len();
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
                        .items_center()
                        .flex_shrink_0()
                        .gap_1()
                        .child(
                            div()
                                .id("rail-trust-badge")
                                .flex_shrink_0()
                                .whitespace_nowrap()
                                .px_1()
                                .rounded(px(chip_r))
                                .text_xs()
                                .text_color(rgba8(
                                    if view.shell.subsystems().workspace_trust.trusted {
                                        chrome.status_pass
                                    } else {
                                        chrome.status_warn
                                    },
                                ))
                                .when(!kiosk, |el| {
                                    el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("workspace: toggle trust");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                })
                                .child(if view.shell.subsystems().workspace_trust.trusted {
                                    "Trusted"
                                } else {
                                    "Restricted"
                                }),
                        )
                        .child(
                            div()
                                .id("rail-rescan")
                                .flex_shrink_0()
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
        .child(filters)
        .when_some(scan_banner_text, |el, msg| {
            el.child(
                div()
                    .id("rail-scan-cap-banner")
                    .debug_selector(|| "rail-scan-cap-banner".to_owned())
                    .flex_shrink_0()
                    .px_2()
                    .py_1()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_elevated))
                    .text_xs()
                    .text_color(rgba8(chrome.status_warn))
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .child(msg),
            )
        })
        .child(file_list);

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
        .flex_shrink_0()
        .px_3()
        .py_2()
        .border_t_1()
        .border_color(rgba8(border))
        .child(
            div()
                .id("rail-open-settings")
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .min_w_0()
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
        .child(
            div()
                .w(px(8.0))
                .h(px(8.0))
                .flex_shrink_0()
                .rounded_full()
                .bg(rgba8(health_col)),
        );

    let safe_rail_w = if view.rail_width_px.is_finite() {
        view.rail_width_px
    } else {
        EXPLORER_INDENT_FALLBACK_RAIL_W
    };
    div()
        .id("rail-pane")
        .debug_selector(|| "workbench-rail".to_owned())
        .flex()
        .flex_col()
        .w(px(safe_rail_w))
        .flex_shrink_0()
        .min_h_0()
        .overflow_hidden()
        .bg(morph_chrome_bg_palette(spec, intent))
        .child(worktrees_section)
        .child(explorer_section)
        .child(footer)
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
    fn explorer_tree_preserves_all_rows_past_legacy_128_and_64_limits() {
        let paths: Vec<String> = (0..300)
            .map(|i| format!("dir_{:02}/file_{i:03}.rs", i / 20))
            .collect();
        let collapsed = BTreeSet::new();

        let tree_rows = build_explorer_tree_rows(&paths, &collapsed, false);
        let file_rows = tree_rows.iter().filter(|r| !r.is_dir).count();
        assert_eq!(file_rows, 300);
        assert!(tree_rows.len() > 300);

        let flat_rows = build_explorer_tree_rows(&paths, &collapsed, true);
        assert_eq!(flat_rows.len(), 300);
    }

    #[test]
    fn explorer_indent_clamps_deep_nesting_inside_narrow_rail() {
        let narrow = 180.0;
        let deep_file = explorer_row_indent_px(15, false, narrow);
        let deep_dir = explorer_row_indent_px(15, true, narrow);
        assert!(deep_file <= 72.0, "deep file indent must stay <= 72 px");
        assert!(deep_dir < deep_file, "dir indent stays left of file indent");
        assert_eq!(explorer_row_indent_px(0, false, narrow), 20.0);
        assert_eq!(explorer_row_indent_px(0, true, narrow), 8.0);

        // Non-finite and negative widths plus extreme depths stay finite and clamped.
        for bad_w in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -50.0, 0.0] {
            let fi = explorer_row_indent_px(50, false, bad_w);
            let di = explorer_row_indent_px(usize::MAX, true, bad_w);
            assert!(fi.is_finite() && (20.0..=96.0).contains(&fi));
            assert!(di.is_finite() && (8.0..=84.0).contains(&di));
            assert!(di < fi);
        }
    }
}
