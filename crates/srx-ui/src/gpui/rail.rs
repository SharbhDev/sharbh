//! Left worktree and collapsible file tree rail (`design/workbench.md`, `design/icons.md`).

use crate::gpui::assets::{file_icon, icon};
use crate::gpui::tokens::{
    chrome_border_ref, morph_card_radius_px, morph_chip_radius_px, morph_chrome_bg_palette, rgba8,
};
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_TREE_ROWS: usize = 128;
const MAX_FLAT_FILTER_ROWS: usize = 64;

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
            .take(MAX_FLAT_FILTER_ROWS)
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
    effective_width_px: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let syn = spec.syntax();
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
                                            .child(wt.slug.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_muted))
                                            .child(wt.branch.clone()),
                                    ),
                            ),
                    ),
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
    let match_limit = if flat_filter_active { 64 } else { 256 };
    let matched_paths: Vec<String> = view
        .workspace
        .quick_open_results(match_limit)
        .into_iter()
        .map(|(entry, _)| entry.rel_path.clone())
        .collect();
    let total_files = view.workspace.files.len();
    let matched_count = matched_paths.len();
    let rows = build_explorer_tree_rows(&matched_paths, &view.collapsed_dirs, flat_filter_active);

    let mut file_list = div().flex().flex_col().gap_1();
    if rows.is_empty() {
        file_list = file_list.child(
            div()
                .px_2()
                .py_1()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("Open a folder via Cmd+K"),
        );
    } else {
        for row in rows {
            if row.is_dir {
                let dir_path = row.path.clone();
                let pad_left = crate::gpui::widgets::clamped_tree_indent_px(8.0, 12.0, row.depth);
                let chevron = if row.is_collapsed {
                    "chevron-right"
                } else {
                    "chevron-down"
                };
                file_list = file_list.child(
                    div()
                        .id(SharedString::from(format!("rail-dir-{}", row.path)))
                        .flex()
                        .flex_row()
                        .items_center()
                        .min_w_0()
                        .gap_1()
                        .pl(px(pad_left))
                        .pr(px(row_px))
                        .py(px(row_py))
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
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgba8(chrome.fg_secondary))
                                .child(row.name),
                        ),
                );
            } else {
                let rel = row.path.clone();
                let is_active = active_rel.as_deref() == Some(row.path.as_str());
                let pad_left = crate::gpui::widgets::clamped_tree_indent_px(20.0, 12.0, row.depth);
                file_list = file_list.child(
                    div()
                        .id(SharedString::from(format!("rail-file-{}", row.path)))
                        .flex()
                        .flex_row()
                        .items_center()
                        .min_w_0()
                        .gap_2()
                        .pl(px(pad_left))
                        .pr(px(row_px))
                        .py(px(row_py))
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
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_xs()
                                .when(is_active, |el| el.font_weight(FontWeight::MEDIUM))
                                .text_color(rgba8(if is_active {
                                    chrome.fg_primary
                                } else {
                                    chrome.fg_secondary
                                }))
                                .child(row.name),
                        ),
                );
            }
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

    let mut sess_list = div().flex().flex_col().gap_1();
    let visible_sessions = view.oc.filtered_sessions();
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
            let is_sel = view.oc.active_session_id.as_deref() == Some(sid.as_str());
            let is_pinned = view.oc.pinned_ids.iter().any(|p| p == &sid);
            let title = if sess.title.is_empty() {
                sid.clone()
            } else {
                sess.title.clone()
            };
            let bg = if is_sel {
                chrome.bg_selection
            } else {
                chrome.bg_recessed
            };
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
                    .bg(rgba8(bg))
                    .when(is_sel, |el| {
                        el.border_l_2().border_color(rgba8(chrome.accent_primary))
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
                                    .child(sess.agent_mode.clone()),
                            ),
                    )
                    .when(!kiosk, |el| {
                        el.child(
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
                        )
                    }),
            );
        }
    }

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
                .child(sess_list),
        )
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
                                .child("WORKTREES"),
                        )
                        .when(!kiosk, |el| {
                            el.child(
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
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("rail-trust-badge")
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
                .child(filters)
                .child(file_list),
        );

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
        .border_t_1()
        .border_color(rgba8(border))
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

    div()
        .flex()
        .flex_col()
        .w(px(effective_width_px))
        .flex_shrink_0()
        .min_h_0()
        .bg(morph_chrome_bg_palette(spec, intent))
        .child(scroll_body)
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
}
