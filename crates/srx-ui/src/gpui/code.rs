//! Syntax-highlighted multi-tab code pane rendered with `StyledText` and `SyntaxTokens`.

use crate::gpui::assets::{file_icon, icon};
use crate::gpui::tokens::{
    TERM_FONT_PX, TERM_LINE_H, chrome_border_ref, hsla8, morph_card_radius_px,
    morph_chip_radius_px, morph_chrome_bg_palette, pane_border_ref, resolve_mono_font, rgba8,
    zone1_accent_border_ref,
};
use crate::gpui_app::{InputTarget, SharbhDesktopView};
use crate::workspace::GutterMarkKind;
use gpui::{
    Context, FontWeight, HighlightStyle, Hsla, InteractiveElement, IntoElement,
    ListHorizontalSizingBehavior, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, StyledText, div, prelude::FluentBuilder, px, uniform_list,
};
use srx_editor::{BufferRev, KeymapMode, ModalEngine, TextBuffer};
use std::collections::{BTreeMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::ops::Range;

/// Maximum cached `(rel_path, BufferRev, annotations_rev)` line-decoration maps.
pub const MAX_DECORATION_CACHE_ENTRIES: usize = 64;

/// Cache key combining path, buffer revision, and annotation/peer-cursor revision.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LineDecorationCacheKey {
    pub rel_path: String,
    pub buffer_rev: BufferRev,
    pub annotations_rev: u64,
}

/// Pre-indexed line decorations for O(1) lookup inside `uniform_list`.
#[derive(Debug, Clone, Default)]
pub struct LineDecorationMap {
    pub open_comment_lines: BTreeMap<usize, bool>,
    pub breakpoints: BTreeMap<usize, bool>,
    pub blame_by_line: BTreeMap<usize, String>,
    pub peers_by_line: BTreeMap<usize, (String, [u8; 4])>,
}

/// Bounded LRU cache of [`LineDecorationMap`] entries.
#[derive(Debug, Default)]
pub struct LineDecorationCache {
    entries: BTreeMap<LineDecorationCacheKey, LineDecorationMap>,
    order: VecDeque<LineDecorationCacheKey>,
    hits: u64,
    misses: u64,
}

impl LineDecorationCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn hits(&self) -> u64 {
        self.hits
    }

    pub fn misses(&self) -> u64 {
        self.misses
    }

    /// Returns a cached map or populates and evicts LRU entries past [`MAX_DECORATION_CACHE_ENTRIES`].
    pub fn get_or_insert_with(
        &mut self,
        key: LineDecorationCacheKey,
        build: impl FnOnce() -> LineDecorationMap,
    ) -> LineDecorationMap {
        if let Some(existing) = self.entries.get(&key).cloned() {
            self.hits = self.hits.saturating_add(1);
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
            self.order.push_back(key);
            return existing;
        }
        self.misses = self.misses.saturating_add(1);
        let built = build();
        while self.entries.len() >= MAX_DECORATION_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, built.clone());
        built
    }
}

/// Computes a deterministic hash over comments, breakpoints, blame toggle, and remote peer cursors.
pub(crate) fn compute_annotations_rev(view: &SharbhDesktopView, rel_path: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    view.zed_delta.show_agent_blame.hash(&mut hasher);
    view.zed_delta.ops().len().hash(&mut hasher);
    for c in view.zed_delta.comments_for_file(rel_path) {
        c.id.hash(&mut hasher);
        c.line_1based.hash(&mut hasher);
        c.resolved.hash(&mut hasher);
    }
    for bp in view.zed_dap.breakpoints() {
        if bp.rel_path == rel_path {
            bp.line_1based.hash(&mut hasher);
            bp.enabled.hash(&mut hasher);
        }
    }
    for (idx, p) in view
        .zed_collab
        .remote_cursors_for_doc(rel_path)
        .iter()
        .enumerate()
    {
        idx.hash(&mut hasher);
        p.peer_id.hash(&mut hasher);
        p.display_name.hash(&mut hasher);
        p.line.hash(&mut hasher);
        p.col.hash(&mut hasher);
    }
    hasher.finish()
}

/// Renders the Zed-style syntax-highlighted multi-tab code pane.
pub fn render_code_pane(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let syn = spec.syntax();
    let border = chrome_border_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let chrome_bg = morph_chrome_bg_palette(spec, intent);
    let z1_border = zone1_accent_border_ref(theme_id, chrome, intent);
    let is_code_focused = matches!(
        view.active_input,
        InputTarget::EditorCanvas | InputTarget::EditorLine | InputTarget::EditorFind
    );
    let kiosk = view.shell.is_kiosk_tv();
    let mono = resolve_mono_font(view.shell.font_profile());
    let active_rel = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| d.rel_path.clone());

    let mut tab_strip = div()
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .h(px(32.0))
        .px_2()
        .bg(chrome_bg)
        .border_b_1()
        .border_color(rgba8(z1_border));

    for rel in &view.open_tabs {
        let is_active = active_rel.as_deref() == Some(rel.as_str());
        let name = rel.rsplit('/').next().unwrap_or(rel.as_str()).to_owned();
        let rel_open = rel.clone();
        let rel_close = rel.clone();
        let rel_dbg = rel.clone();
        let is_dirty = is_active && view.workspace.active_doc.as_ref().is_some_and(|d| d.dirty);
        tab_strip = tab_strip.child(
            div()
                .id(SharedString::from(format!("code-tab-{rel}")))
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .bg(rgba8(if is_active {
                    chrome.bg_canvas
                } else {
                    chrome.bg_recessed
                }))
                .when(is_active, |el| {
                    el.border_b_2().border_color(rgba8(chrome.accent_primary))
                })
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .when(is_active, |el| el.font_weight(FontWeight::SEMIBOLD))
                .text_color(rgba8(if is_active {
                    chrome.fg_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    let res = this.open_workspace_file(&rel_open);
                    this.apply_action_status(res);
                    cx.notify();
                }))
                .child(file_icon(rel, false, false, 12.0, syn, chrome))
                .child(if is_dirty { format!("{name} *") } else { name })
                .child(
                    div()
                        .id(SharedString::from(format!("code-tab-close-{rel}")))
                        .debug_selector(move || format!("code-tab-close-{rel_dbg}"))
                        .p_1()
                        .rounded(px(chip_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.close_editor_tab(&rel_close);
                            cx.notify();
                        }))
                        .child(icon("x", 10.0, chrome.fg_muted)),
                ),
        );
    }

    let body = match &view.workspace.active_doc {
        Some(doc) => {
            let line_count = doc.line_count();
            let cursor_line = doc.cursor_line;
            let find_focused = view.active_input == InputTarget::EditorFind;
            let line_edit_focused = view.active_input == InputTarget::EditorLine;
            let canvas_focused = view.active_input == InputTarget::EditorCanvas;
            let breadcrumbs = doc.breadcrumbs().join(" › ");
            let keymap_label = match doc.modal.mode() {
                KeymapMode::Cua => "Std",
                KeymapMode::Vim => "Vim",
                KeymapMode::Helix => "Helix",
            };
            let next_keymap_action = match doc.modal.mode() {
                KeymapMode::Cua => "editor: keymap vim",
                KeymapMode::Vim => "editor: keymap helix",
                KeymapMode::Helix => "editor: keymap standard",
            };
            let pane_count = view.workspace.splits.root.pane_count();
            let lsp_diag_count = view.shell.ide().lsp_overlay.diagnostics.len();
            let ide_tab_pinned = view.shell.ide().grid.active_tab().is_some_and(|t| t.pinned);
            let zen_active = view.shell.ide().zen_mode.active;
            let (quick_diff_count, conflict_count) = view
                .shell
                .ide()
                .buffers
                .get(&doc.rel_path)
                .map(|b| {
                    let qd = b.quick_diff.marks().len();
                    let cf = b.merge_doc.as_ref().map_or(0, |m| m.unresolved_count());
                    (qd, cf)
                })
                .unwrap_or((0, 0));

            let toolbar = div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .h(px(28.0))
                .px_3()
                .bg(rgba8(chrome.bg_canvas))
                .border_b_1()
                .border_color(rgba8(border))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!("{breadcrumbs}  ·  {line_count} lines"))
                        .when(lsp_diag_count > 0, |el| {
                            el.child(
                                div()
                                    .text_color(rgba8(chrome.status_warn))
                                    .child(format!("LSP: {lsp_diag_count}")),
                            )
                        })
                        .when(quick_diff_count > 0, |el| {
                            el.child(
                                div()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .child(format!("±{quick_diff_count}")),
                            )
                        })
                        .when(conflict_count > 0, |el| {
                            el.child(
                                div()
                                    .text_color(rgba8(chrome.status_fail))
                                    .child(format!("Conflicts: {conflict_count}")),
                            )
                        }),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id("code-btn-pin")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(if ide_tab_pinned {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_secondary
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this
                                            .shell
                                            .dispatch_ide_action(
                                                crate::ide::IdeAction::TogglePinActiveTab,
                                            )
                                            .map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(if ide_tab_pinned { "Pinned" } else { "Pin" }),
                            )
                            .child(
                                div()
                                    .id("code-btn-zen")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(if zen_active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_secondary
                                    }))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.toggle_zen_mode().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(if zen_active { "Exit Zen" } else { "Zen" }),
                            )
                        })
                        .child(
                            div()
                                .id("code-btn-keymap")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.accent_primary))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.execute_palette_action(next_keymap_action);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(keymap_label),
                        )
                        .child(
                            div()
                                .id("code-btn-agent-profile")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .when(!kiosk, |el| {
                                    el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("agent: cycle profile");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                })
                                .child(format!("Agent: {}", view.oc.agent_profile.label())),
                        )
                        .child(
                            div()
                                .id("code-btn-layout-style")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("zed: toggle layout style");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(view.zed_delta.settings.layout_style.label()),
                        )
                        .child(
                            div()
                                .id("code-btn-rel-lines")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(
                                    if view.zed_delta.settings.relative_line_numbers {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    },
                                ))
                                .when(!kiosk, |el| {
                                    el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.execute_palette_action(
                                            "zed: toggle relative line numbers",
                                        );
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                })
                                .child("Rel#"),
                        )
                        .child(
                            div()
                                .id("code-btn-inline-blame")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(if view.zed_delta.show_agent_blame {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_muted
                                }))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res =
                                        this.execute_palette_action("zed: toggle inline blame");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Blame"),
                        )
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id("code-btn-undo")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.execute_palette_action("editor: undo");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Undo"),
                            )
                            .child(
                                div()
                                    .id("code-btn-redo")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.execute_palette_action("editor: redo");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Redo"),
                            )
                        })
                        .child(
                            div()
                                .id("code-btn-fold")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("editor: toggle fold");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Fold"),
                        )
                        .child(
                            div()
                                .id("code-btn-split")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.execute_palette_action("workspace: split right");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(format!("Split ({pane_count})")),
                        )
                        .child(
                            div()
                                .id("code-btn-find")
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.focus_input(InputTarget::EditorFind);
                                    cx.notify();
                                }))
                                .child(icon("search", 11.0, chrome.fg_muted))
                                .child("Find"),
                        )
                        .when(!kiosk && doc.dirty, |el| {
                            el.child(
                                div()
                                    .id("code-btn-revert")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.revert_active_document();
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Revert"),
                            )
                            .child(
                                div()
                                    .id("code-btn-save")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.accent_primary))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_on_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.save_active_document().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Save"),
                            )
                        }),
                );

            let find_bar = if find_focused || !view.editor_find_buf.is_empty() {
                let find_display = if find_focused {
                    view.ime_state.display_with_preedit(&view.editor_find_buf)
                } else {
                    view.editor_find_buf.clone()
                };
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_1()
                    .bg(rgba8(chrome.bg_elevated))
                    .border_b_1()
                    .border_color(rgba8(chrome.border_subtle))
                    .child(
                        div()
                            .flex_1()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!(
                                "Find: {find_display}{}",
                                if find_focused { "|" } else { "" }
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("{} hits", doc.search_matches.len())),
                    )
                    .into_any_element()
            } else {
                div().into_any_element()
            };

            let edit_bar = if !kiosk && line_edit_focused {
                let line_display = view.ime_state.display_with_preedit(&view.editor_line_buf);
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_1()
                    .bg(rgba8(chrome.bg_elevated))
                    .border_b_1()
                    .border_color(rgba8(chrome.accent_primary))
                    .child(
                        div()
                            .flex_1()
                            .font_family(mono.clone())
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!("L{}: {line_display}|", cursor_line + 1)),
                    )
                    .child(
                        div()
                            .id("code-btn-apply-line")
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.accent_primary))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_on_primary))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                let res = this.commit_editor_line();
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Apply"),
                    )
                    .into_any_element()
            } else {
                div().into_any_element()
            };

            let visible_count = doc.visible_line_count();
            // Find the widest visible line so horizontal scroll fits long lines.
            let widest_vis_idx = {
                let scan_limit = doc.line_count().min(2_048);
                let mut best_vis = 0usize;
                let mut best_len = 0u64;
                for buf_ln in 0..scan_limit {
                    if let Some(vis) = doc.folds.buffer_to_visible_line(buf_ln as u64)
                        && let Some(r) = doc.buffer.line_byte_range(buf_ln as u64)
                    {
                        let len = r.end.0.saturating_sub(r.start.0);
                        if len > best_len {
                            best_len = len;
                            best_vis = vis as usize;
                        }
                    }
                }
                // Also inspect a local window around cursor_line for files beyond 2,048 lines.
                if doc.cursor_line >= scan_limit {
                    let win_start = doc.cursor_line.saturating_sub(64);
                    let win_end = (doc.cursor_line + 64).min(doc.line_count());
                    for buf_ln in win_start..win_end {
                        if let Some(vis) = doc.folds.buffer_to_visible_line(buf_ln as u64)
                            && let Some(r) = doc.buffer.line_byte_range(buf_ln as u64)
                        {
                            let len = r.end.0.saturating_sub(r.start.0);
                            if len > best_len {
                                best_len = len;
                                best_vis = vis as usize;
                            }
                        }
                    }
                }
                (visible_count > 0).then_some(best_vis.min(visible_count.saturating_sub(1)))
            };
            let list_el = uniform_list(
                "code-scroll-viewport",
                visible_count,
                cx.processor(|this, range: Range<usize>, _window, cx| {
                    let Some(doc) = this.workspace.active_doc.as_ref() else {
                        return Vec::new();
                    };
                    let spec = this.shell.active_palette();
                    let chrome = spec.chrome();
                    let syn = spec.syntax();
                    let peer_chip_r = morph_chip_radius_px(this.shell.active_effect_intent());
                    let rel_path = doc.rel_path.clone();
                    let cursor_line = doc.cursor_line;
                    let cursor_col = doc.cursor_col;
                    let show_caret = this.active_input == InputTarget::EditorCanvas;
                    let sel_bg = hsla8(chrome.accent_primary).opacity(0.30);
                    let row_kiosk = this.shell.is_kiosk_tv();
                    let rel_nums = this.zed_delta.settings.relative_line_numbers;
                    let show_git_gutter = this.zed_delta.settings.git_gutter;
                    let show_blame = this.zed_delta.show_agent_blame;
                    let prediction_ghost = this
                        .zed_prediction
                        .active()
                        .filter(|p| p.rel_path == rel_path)
                        .map(|p| p.replacement.lines().next().unwrap_or("").to_owned());
                    let cache_key = LineDecorationCacheKey {
                        rel_path: rel_path.clone(),
                        buffer_rev: doc.buffer.rev(),
                        annotations_rev: compute_annotations_rev(this, &rel_path),
                    };
                    let cache_handle = this.code_decoration_cache_handle();
                    let deco = cache_handle.borrow_mut().get_or_insert_with(cache_key, || {
                        let mut map = LineDecorationMap::default();
                        for c in this.zed_delta.comments_for_file(&rel_path) {
                            if !c.resolved {
                                map.open_comment_lines.insert(c.line_1based, true);
                            }
                        }
                        for bp in this.zed_dap.breakpoints() {
                            if bp.rel_path == rel_path {
                                map.breakpoints.insert(bp.line_1based, bp.enabled);
                            }
                        }
                        if show_blame {
                            for line_1based in 1..=doc.line_count() {
                                if let Some(op) =
                                    this.zed_delta.agent_blame_at(&rel_path, line_1based)
                                {
                                    map.blame_by_line.insert(
                                        line_1based,
                                        format!(
                                            "  // {} · {}",
                                            op.author.short_label(),
                                            op.summary
                                        ),
                                    );
                                }
                            }
                        }
                        for (i, p) in this
                            .zed_collab
                            .remote_cursors_for_doc(&rel_path)
                            .iter()
                            .enumerate()
                        {
                            let color = parse_hex_rgba8(this.zed_delta.player_color_hex(i))
                                .unwrap_or_else(|| {
                                    let fallback = match i % 3 {
                                        0 => chrome.accent_primary,
                                        1 => chrome.status_pass,
                                        _ => chrome.status_warn,
                                    };
                                    [fallback.r, fallback.g, fallback.b, fallback.a]
                                });
                            map.peers_by_line
                                .entry(p.line)
                                .or_insert_with(|| (p.display_name.clone(), color));
                        }
                        map
                    });
                    let lines = doc.visible_lines_with_folds(range.start, range.len());
                    let mut rows = Vec::with_capacity(lines.len());
                    for (line_no, text, is_fold_start, is_collapsed) in lines {
                        let line_idx = line_no.saturating_sub(1);
                        let is_cursor = line_idx == cursor_line;
                        let gutter_mark = show_git_gutter
                            .then(|| doc.gutter_marks.get(&line_no).copied())
                            .flatten();
                        let gutter_color = match gutter_mark {
                            Some(GutterMarkKind::Added) => chrome.status_pass,
                            Some(GutterMarkKind::Modified) => chrome.status_warn,
                            Some(GutterMarkKind::Deleted) => chrome.status_fail,
                            None => chrome.bg_canvas,
                        };
                        let has_open_comment = deco.open_comment_lines.contains_key(&line_no);
                        let bp_state = deco.breakpoints.get(&line_no).copied();
                        let has_bookmark = doc.is_line_bookmarked(line_no);
                        let (bp_glyph, bp_color) = match bp_state {
                            Some(true) => ("●", chrome.status_fail),
                            Some(false) => ("○", chrome.fg_muted),
                            None if has_bookmark => ("◆", chrome.accent_primary),
                            None if has_open_comment => ("◆", chrome.accent_primary),
                            None => (" ", chrome.fg_muted),
                        };
                        let line_num_text = if rel_nums && !is_cursor {
                            format!("{:>4}", cursor_line.abs_diff(line_idx))
                        } else {
                            format!("{line_no:>4}")
                        };
                        let blame_eol = deco.blame_by_line.get(&line_no).cloned();
                        let peer_here = deco.peers_by_line.get(&line_no).map(|(name, c)| {
                            (
                                name.clone(),
                                srx_icons::theme::Rgba8 {
                                    r: c[0],
                                    g: c[1],
                                    b: c[2],
                                    a: c[3],
                                },
                            )
                        });
                        let ghost_here = is_cursor.then(|| prediction_ghost.clone()).flatten();
                        let rel_bp = rel_path.clone();
                        let qd_mark = this.shell.ide().buffers.get(&rel_path).and_then(|b| {
                            u32::try_from(line_no)
                                .ok()
                                .and_then(|ln| b.quick_diff.mark_at(ln))
                        });
                        let (qd_glyph, qd_color) = match qd_mark {
                            Some(crate::ide::QuickDiffMark::Added) => ("+", chrome.status_pass),
                            Some(crate::ide::QuickDiffMark::Modified) => {
                                ("~", chrome.accent_primary)
                            }
                            Some(crate::ide::QuickDiffMark::Deleted) => ("-", chrome.status_fail),
                            None => (" ", chrome.fg_muted),
                        };
                        let fold_glyph = if is_fold_start {
                            if is_collapsed { "▸" } else { "▾" }
                        } else {
                            " "
                        };
                        let spans = doc.cached_syntax_highlights_for_line(line_idx, &text);
                        let syntax_highlights: Vec<_> = spans
                            .into_iter()
                            .map(|(r, role)| {
                                (
                                    r,
                                    HighlightStyle {
                                        color: Some(hsla8(role.color(syn))),
                                        ..HighlightStyle::default()
                                    },
                                )
                            })
                            .collect();
                        let sel_ranges = line_selection_byte_ranges(doc, line_idx, &text);
                        let highlights = merge_syntax_and_selection_highlights(
                            &text,
                            syntax_highlights,
                            &sel_ranges,
                            sel_bg,
                        );
                        let code_content = if is_cursor && show_caret {
                            let caret_byte = text
                                .char_indices()
                                .nth(cursor_col)
                                .map(|(b, _)| b)
                                .unwrap_or(text.len());
                            let (before_hl, after_hl) =
                                split_highlights_at(&highlights, caret_byte, text.len());
                            let before_text = text[..caret_byte].to_owned();
                            let after_text = text[caret_byte..].to_owned();
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .when(!before_text.is_empty(), |el| {
                                    el.child(
                                        StyledText::new(before_text).with_highlights(before_hl),
                                    )
                                })
                                .child(
                                    div().relative().w(px(0.0)).h(px(TERM_LINE_H - 2.0)).child(
                                        div()
                                            .id("code-editor-caret")
                                            .debug_selector(|| "code-editor-caret".to_owned())
                                            .absolute()
                                            .left_0()
                                            .top_0()
                                            .w(px(2.0))
                                            .h_full()
                                            .bg(rgba8(chrome.accent_primary)),
                                    ),
                                )
                                .when(!after_text.is_empty(), |el| {
                                    el.child(StyledText::new(after_text).with_highlights(after_hl))
                                })
                                .into_any_element()
                        } else {
                            StyledText::new(text)
                                .with_highlights(highlights)
                                .into_any_element()
                        };
                        rows.push(
                            div()
                                .id(SharedString::from(format!("code-ln-{line_no}")))
                                .debug_selector(move || format!("code-ln-{line_no}"))
                                .flex()
                                .flex_row()
                                .h(px(TERM_LINE_H))
                                .px_2()
                                .whitespace_nowrap()
                                .bg(rgba8(if is_cursor {
                                    chrome.bg_selection
                                } else {
                                    chrome.bg_canvas
                                }))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    let res = this.select_editor_line(line_idx);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(div().w(px(3.0)).h_full().mr_1().bg(rgba8(gutter_color)))
                                .child(
                                    div()
                                        .id(SharedString::from(format!("code-bp-{line_no}")))
                                        .debug_selector(move || format!("code-bp-{line_no}"))
                                        .w(px(12.0))
                                        .text_color(rgba8(bp_color))
                                        .when(!row_kiosk, |el| {
                                            el.cursor_pointer()
                                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                    cx.stop_propagation();
                                                })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    let res = this
                                                        .toggle_breakpoint_at_line(&rel_bp, line_no)
                                                        .map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                        })
                                        .child(bp_glyph),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("code-fold-{line_no}")))
                                        .debug_selector(move || format!("code-fold-{line_no}"))
                                        .w(px(14.0))
                                        .text_color(rgba8(chrome.fg_muted))
                                        .when(is_fold_start, |el| {
                                            el.cursor_pointer()
                                                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                    cx.stop_propagation();
                                                })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    if let Some(d) =
                                                        this.workspace.active_doc.as_mut()
                                                    {
                                                        let _ =
                                                            d.folds.toggle_fold(line_idx as u64);
                                                    }
                                                    cx.notify();
                                                }))
                                        })
                                        .child(fold_glyph),
                                )
                                .child(
                                    div()
                                        .w(px(10.0))
                                        .text_color(rgba8(qd_color))
                                        .child(qd_glyph),
                                )
                                .child(
                                    div()
                                        .w(px(40.0))
                                        .pr_3()
                                        .text_color(rgba8(if is_cursor {
                                            chrome.fg_secondary
                                        } else {
                                            chrome.fg_muted
                                        }))
                                        .child(line_num_text),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .flex_1()
                                        .gap_2()
                                        .text_color(rgba8(chrome.fg_primary))
                                        .child(code_content)
                                        .when_some(ghost_here, |el, ghost| {
                                            el.child(
                                                div()
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .child(ghost),
                                            )
                                        })
                                        .when_some(blame_eol, |el, blame| {
                                            el.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .child(blame),
                                            )
                                        })
                                        .when_some(peer_here, |el, (name, col)| {
                                            el.child(
                                                div()
                                                    .px_1()
                                                    .rounded(px(peer_chip_r))
                                                    .bg(rgba8(col))
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.accent_on_primary))
                                                    .child(name),
                                            )
                                        }),
                                ),
                        );
                    }
                    rows
                }),
            )
            .with_width_from_item(widest_vis_idx)
            .with_horizontal_sizing_behavior(ListHorizontalSizingBehavior::Unconstrained)
            .flex_1()
            .h_full()
            .track_scroll(&view.code_scroll);

            let lines_el = div()
                .id("code-scroll-container")
                .debug_selector(|| "code-scroll-container".to_owned())
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_hidden()
                .py_2()
                .font_family(mono)
                .text_size(px(TERM_FONT_PX))
                .border_1()
                .border_color(rgba8(if canvas_focused {
                    chrome.accent_primary
                } else {
                    chrome.bg_canvas
                }))
                .on_click(cx.listener(|this, _, _, cx| {
                    let res = this.focus_input(InputTarget::EditorCanvas);
                    this.apply_action_status(res);
                    cx.notify();
                }))
                .child(list_el);

            let inline_assistant_bar = if let Some(draft) = view.zed_inline.draft() {
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_3()
                    .py_1()
                    .bg(rgba8(chrome.bg_elevated))
                    .border_b_1()
                    .border_color(rgba8(chrome.accent_primary))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_primary))
                            .child(format!(
                                "Inline Assistant (gen {}): {}",
                                draft.generation, draft.prompt
                            )),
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
                                        .id("code-inline-accept")
                                        .px_2()
                                        .py_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.accent_primary))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_on_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.execute_palette_action(
                                                "editor: inline assistant accept",
                                            );
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Accept"),
                                )
                                .child(
                                    div()
                                        .id("code-inline-reject")
                                        .px_2()
                                        .py_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.execute_palette_action(
                                                "editor: inline assistant reject",
                                            );
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Reject"),
                                ),
                        )
                    })
                    .into_any_element()
            } else {
                div().into_any_element()
            };

            let show_ide_overlay = view.ide_assist.ide_completion.is_active()
                || view.ide_assist.inline_command.is_some()
                || view.ide_assist.inline_diff.is_some()
                || !view.ide_assist.code_lenses.is_empty();
            let sticky_items: Vec<String> = if view.sticky_scroll_visible {
                view.shell
                    .ide()
                    .buffers
                    .get(&doc.rel_path)
                    .map(|b| {
                        b.sticky_headers(u32::try_from(cursor_line).unwrap_or(0))
                            .into_iter()
                            .map(|h| h.preview)
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let ide_symbols = view.shell.ide().lsp_overlay.doc_symbols.clone();
            let preview_mode = view.preview_mode;
            let preview_strip =
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .h(px(24.0))
                    .px_3()
                    .bg(chrome_bg)
                    .border_b_1()
                    .border_color(rgba8(z1_border))
                    .child(
                        div().flex().flex_row().items_center().gap_1().children(
                            [
                                (
                                    "Markdown",
                                    crate::subsystems::PreviewSurfaceMode::Markdown,
                                    "preview: markdown sync",
                                ),
                                (
                                    "PDF",
                                    crate::subsystems::PreviewSurfaceMode::Pdf,
                                    "preview: visual pdf",
                                ),
                                (
                                    "Media",
                                    crate::subsystems::PreviewSurfaceMode::Media,
                                    "preview: media carousel",
                                ),
                                (
                                    "Browser",
                                    crate::subsystems::PreviewSurfaceMode::Browser,
                                    "preview: simple browser",
                                ),
                            ]
                            .into_iter()
                            .map(|(lbl, mode, action)| {
                                let active = preview_mode == mode;
                                div()
                                    .id(SharedString::from(format!("code-preview-{lbl}")))
                                    .px_2()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(if active {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .when(active, |el| el.font_weight(FontWeight::SEMIBOLD))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            move |this, _, _, cx| {
                                                let res = this.execute_palette_action(action);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child(lbl)
                            }),
                        ),
                    )
                    .child(div().flex().flex_row().items_center().gap_2().child(
                        match preview_mode {
                            crate::subsystems::PreviewSurfaceMode::Markdown => {
                                let sync = &view.shell.subsystems().markdown_sync;
                                let lbl = format!(
                                    "MD Sync {} · L{}",
                                    if sync.enabled { "ON" } else { "OFF" },
                                    sync.active_source_line
                                );
                                div()
                                    .id("code-md-sync-toggle")
                                    .text_xs()
                                    .text_color(rgba8(if sync.enabled {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer().on_click(cx.listener(
                                            |this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "preview: toggle markdown sync",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            },
                                        ))
                                    })
                                    .child(lbl)
                                    .into_any_element()
                            }
                            crate::subsystems::PreviewSurfaceMode::Pdf => {
                                let pdf = &view.shell.subsystems().pdf_viewer;
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(
                                        div()
                                            .id("code-pdf-prev")
                                            .px_1()
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "preview: pdf prev page",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Prev"),
                                    )
                                    .child(format!("p.{}/{}", pdf.current_page, pdf.total_pages))
                                    .child(
                                        div()
                                            .id("code-pdf-next")
                                            .px_1()
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "preview: pdf next page",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("Next"),
                                    )
                                    .child(
                                        div()
                                            .id("code-pdf-zout")
                                            .px_1()
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this.execute_palette_action(
                                                    "preview: pdf zoom out",
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("-"),
                                    )
                                    .child(format!("{}%", pdf.zoom_pct))
                                    .child(
                                        div()
                                            .id("code-pdf-zin")
                                            .px_1()
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this
                                                    .execute_palette_action("preview: pdf zoom in");
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("+"),
                                    )
                                    .into_any_element()
                            }
                            crate::subsystems::PreviewSurfaceMode::Media => {
                                let mc = &view.shell.subsystems().media_carousel;
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(format!("Media ({} items)", mc.len()))
                                    .when(!kiosk, |el| {
                                        el.child(
                                            div()
                                                .id("code-media-next")
                                                .px_1()
                                                .text_color(rgba8(chrome.accent_primary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let res = this.execute_palette_action(
                                                        "preview: media next",
                                                    );
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Next"),
                                        )
                                    })
                                    .into_any_element()
                            }
                            crate::subsystems::PreviewSurfaceMode::Browser => {
                                let br = &view.shell.subsystems().simple_browser;
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(
                                        br.current_url
                                            .clone()
                                            .unwrap_or_else(|| "PreviewUrlGuard ready".to_owned()),
                                    )
                                    .into_any_element()
                            }
                        },
                    ));

            let lsp_overlay = &view.shell.ide().lsp_overlay;
            let show_lsp_popup = lsp_overlay.hover_card.is_some()
                || lsp_overlay.signature_help.is_some()
                || !lsp_overlay.completions.is_empty()
                || !lsp_overlay.code_actions.is_empty();
            let lsp_popup_summary = if let Some(ref h) = lsp_overlay.hover_card {
                format!("Hover: {h}")
            } else if let Some(ref s) = lsp_overlay.signature_help {
                format!("Sig: {s}")
            } else if !lsp_overlay.completions.is_empty() {
                format!("{} completions", lsp_overlay.completions.len())
            } else {
                format!("{} code actions", lsp_overlay.code_actions.len())
            };

            let side_strip = if view.minimap_visible || view.outline_visible {
                let mut strip = div()
                    .flex()
                    .flex_col()
                    .w(px(140.0))
                    .flex_shrink_0()
                    .p_2()
                    .gap_1()
                    .bg(chrome_bg)
                    .border_l_1()
                    .border_color(rgba8(border));
                if view.outline_visible {
                    strip = strip.child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_secondary))
                            .child(format!("Outline ({})", ide_symbols.len())),
                    );
                    for sym in ide_symbols.iter().take(10) {
                        strip = strip.child(
                            div()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .child(format!("L{} {}", sym.line + 1, sym.name)),
                        );
                    }
                }
                if view.minimap_visible {
                    strip = strip.child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("Minimap · {line_count}L")),
                    );
                }
                Some(strip)
            } else {
                None
            };

            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .child(toolbar)
                .when(view.breadcrumbs_visible, |el| {
                    el.child(
                        div()
                            .px_3()
                            .py_1()
                            .bg(rgba8(chrome.bg_canvas))
                            .border_b_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(breadcrumbs.clone()),
                    )
                })
                .when(!sticky_items.is_empty(), |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_col()
                            .px_3()
                            .py_1()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_b_1()
                            .border_color(rgba8(border))
                            .children(sticky_items.into_iter().map(|t| {
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(t)
                            })),
                    )
                })
                .child(preview_strip)
                .when(conflict_count > 0 && !kiosk, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .px_3()
                            .py_1()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_b_1()
                            .border_color(rgba8(chrome.status_fail))
                            .text_xs()
                            .child(
                                div()
                                    .text_color(rgba8(chrome.status_fail))
                                    .child(format!("3-Way Merge: {conflict_count} unresolved")),
                            )
                            .child(
                                div().flex().flex_row().items_center().gap_2().children(
                                    [
                                        ("Accept Ours", "editor: resolve conflict ours"),
                                        ("Accept Theirs", "editor: resolve conflict theirs"),
                                        ("Accept Both", "editor: resolve conflict both"),
                                    ]
                                    .into_iter()
                                    .map(|(lbl, act)| {
                                        div()
                                            .id(SharedString::from(format!("merge-{lbl}")))
                                            .px_2()
                                            .rounded(px(chip_r))
                                            .bg(rgba8(chrome.bg_canvas))
                                            .text_color(rgba8(chrome.accent_primary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let res = this.execute_palette_action(act);
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(lbl)
                                    }),
                                ),
                            ),
                    )
                })
                .when(show_lsp_popup, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .px_3()
                            .py_1()
                            .bg(rgba8(chrome.bg_elevated))
                            .border_b_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .child(
                                div()
                                    .text_color(rgba8(chrome.fg_secondary))
                                    .child(lsp_popup_summary.clone()),
                            )
                            .child(
                                div()
                                    .id("code-lsp-dismiss")
                                    .px_2()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("lsp: dismiss popups");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Dismiss"),
                            ),
                    )
                })
                .child(find_bar)
                .child(edit_bar)
                .child(inline_assistant_bar)
                .when(show_ide_overlay, |el| {
                    el.child(view.render_ide_overlay_bar(cx))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_1()
                        .min_h_0()
                        .child(lines_el)
                        .when_some(side_strip, |el, s| el.child(s)),
                )
        }
        None => div()
            .flex()
            .flex_col()
            .flex_1()
            .items_center()
            .justify_center()
            .gap_3()
            .child(icon("code", 24.0, chrome.fg_muted))
            .child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("Select a file in the Explorer or press Cmd+K"),
            ),
    };

    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_canvas))
        .border_1()
        .border_color(rgba8(pane_border_ref(is_code_focused, theme_id, chrome)))
        .overflow_hidden()
        .when(view.show_editor_tab_strip(), |el| el.child(tab_strip))
        .child(body)
}

fn line_selection_byte_ranges(
    doc: &crate::workspace::EditorDocument,
    line_idx: usize,
    line_text: &str,
) -> Vec<Range<usize>> {
    let Some(line_range) = doc.buffer.line_byte_range(line_idx as u64) else {
        return Vec::new();
    };
    let line_start = line_range.start.0;
    let line_end = line_start.saturating_add(line_text.len() as u64);
    let mut out = Vec::new();
    for sel in &doc.cursors.selections {
        if sel.is_empty() {
            continue;
        }
        let (start_c, end_c) = sel.ordered();
        let Ok(start_b) = doc.buffer.char_to_byte(start_c) else {
            continue;
        };
        let Ok(end_b) = doc.buffer.char_to_byte(end_c) else {
            continue;
        };
        let overlap_start = start_b.0.max(line_start);
        let overlap_end = end_b.0.min(line_end);
        if overlap_start < overlap_end {
            let mut rel_s = (overlap_start - line_start) as usize;
            let mut rel_e = (overlap_end - line_start) as usize;
            rel_s = rel_s.min(line_text.len());
            rel_e = rel_e.min(line_text.len());
            while rel_s > 0 && !line_text.is_char_boundary(rel_s) {
                rel_s -= 1;
            }
            while rel_e < line_text.len() && !line_text.is_char_boundary(rel_e) {
                rel_e += 1;
            }
            if rel_s < rel_e {
                out.push(rel_s..rel_e);
            }
        }
    }
    out
}

fn merge_syntax_and_selection_highlights(
    text: &str,
    mut syntax: Vec<(Range<usize>, HighlightStyle)>,
    selection_ranges: &[Range<usize>],
    sel_bg: Hsla,
) -> Vec<(Range<usize>, HighlightStyle)> {
    if selection_ranges.is_empty() {
        return syntax;
    }
    let len = text.len();
    syntax.sort_unstable_by_key(|(r, _)| (r.start, r.end));
    let mut sels: Vec<Range<usize>> = selection_ranges
        .iter()
        .filter(|r| r.start < r.end && r.end <= len)
        .cloned()
        .collect();
    sels.sort_unstable_by_key(|r| (r.start, r.end));

    let mut cuts: Vec<usize> = Vec::with_capacity(syntax.len() * 2 + sels.len() * 2);
    for (r, _) in &syntax {
        if r.start <= len && text.is_char_boundary(r.start) {
            cuts.push(r.start);
        }
        if r.end <= len && text.is_char_boundary(r.end) {
            cuts.push(r.end);
        }
    }
    for r in &sels {
        if r.start <= len && text.is_char_boundary(r.start) {
            cuts.push(r.start);
        }
        if r.end <= len && text.is_char_boundary(r.end) {
            cuts.push(r.end);
        }
    }
    cuts.sort_unstable();
    cuts.dedup();
    let mut merged = Vec::with_capacity(cuts.len());
    let mut syn_idx = 0usize;
    let mut sel_idx = 0usize;
    for pair in cuts.windows(2) {
        let s = pair[0];
        let e = pair[1];
        if s >= e {
            continue;
        }
        while syn_idx < syntax.len() && syntax[syn_idx].0.end <= s {
            syn_idx += 1;
        }
        while sel_idx < sels.len() && sels[sel_idx].end <= s {
            sel_idx += 1;
        }
        let mut style = syntax
            .get(syn_idx)
            .filter(|(r, _)| r.start <= s && r.end >= e)
            .map(|(_, st)| *st)
            .unwrap_or_default();
        let selected = sels
            .get(sel_idx)
            .is_some_and(|r| r.start <= s && r.end >= e);
        if selected {
            style.background_color = Some(sel_bg);
        }
        if style != HighlightStyle::default() {
            merged.push((s..e, style));
        }
    }
    merged
}

fn split_highlights_at(
    highlights: &[(Range<usize>, HighlightStyle)],
    split_byte: usize,
    total_len: usize,
) -> (
    Vec<(Range<usize>, HighlightStyle)>,
    Vec<(Range<usize>, HighlightStyle)>,
) {
    let mut before = Vec::new();
    let mut after = Vec::new();
    let split = split_byte.min(total_len);
    for (r, st) in highlights {
        if r.start < split {
            let b_end = r.end.min(split);
            if r.start < b_end {
                before.push((r.start..b_end, *st));
            }
        }
        if r.end > split {
            let a_start = r.start.max(split) - split;
            let a_end = r.end.min(total_len) - split;
            if a_start < a_end {
                after.push((a_start..a_end, *st));
            }
        }
    }
    (before, after)
}

pub(crate) fn parse_hex_rgba8(hex: &str) -> Option<[u8; 4]> {
    let raw = hex.strip_prefix('#')?;
    match raw.len() {
        6 => {
            let r = u8::from_str_radix(&raw[0..2], 16).ok()?;
            let g = u8::from_str_radix(&raw[2..4], 16).ok()?;
            let b = u8::from_str_radix(&raw[4..6], 16).ok()?;
            Some([r, g, b, 0xFF])
        }
        8 => {
            let r = u8::from_str_radix(&raw[0..2], 16).ok()?;
            let g = u8::from_str_radix(&raw[2..4], 16).ok()?;
            let b = u8::from_str_radix(&raw[4..6], 16).ok()?;
            let a = u8::from_str_radix(&raw[6..8], 16).ok()?;
            Some([r, g, b, a])
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::parse_hex_rgba8;

    #[test]
    fn parse_hex_rgba8_accepts_rgb_and_rgba_and_rejects_invalid() {
        assert_eq!(parse_hex_rgba8("#3b82f6"), Some([0x3b, 0x82, 0xf6, 0xFF]));
        assert_eq!(parse_hex_rgba8("#10b98180"), Some([0x10, 0xb9, 0x81, 0x80]));
        assert_eq!(parse_hex_rgba8("3b82f6"), None);
        assert_eq!(parse_hex_rgba8("#fff"), None);
        assert_eq!(parse_hex_rgba8("#zzzzzz"), None);
    }

    #[test]
    fn line_decoration_cache_invalidates_on_annotations_rev_and_evicts_lru() {
        use super::{
            LineDecorationCache, LineDecorationCacheKey, LineDecorationMap,
            MAX_DECORATION_CACHE_ENTRIES,
        };
        use srx_editor::BufferRev;

        let mut cache = LineDecorationCache::new();
        let rev = BufferRev(7);
        let k1 = LineDecorationCacheKey {
            rel_path: "src/lib.rs".to_owned(),
            buffer_rev: rev,
            annotations_rev: 1,
        };
        let k2 = LineDecorationCacheKey {
            rel_path: "src/lib.rs".to_owned(),
            buffer_rev: rev,
            annotations_rev: 2,
        };

        let first = cache.get_or_insert_with(k1.clone(), || LineDecorationMap {
            open_comment_lines: [(3, true)].into_iter().collect(),
            ..LineDecorationMap::default()
        });
        assert_eq!(first.open_comment_lines.get(&3), Some(&true));
        let _ = cache.get_or_insert_with(k1, LineDecorationMap::default);
        assert_eq!(cache.hits(), 1);
        assert_eq!(cache.misses(), 1);

        // Static BufferRev with new annotations_rev forces rebuild.
        let second = cache.get_or_insert_with(k2, || LineDecorationMap {
            peers_by_line: [(5, ("alice".to_owned(), [0x3b, 0x82, 0xf6, 0xff]))]
                .into_iter()
                .collect(),
            ..LineDecorationMap::default()
        });
        assert!(second.peers_by_line.contains_key(&5));
        assert_eq!(cache.misses(), 2);

        // Fill past MAX_DECORATION_CACHE_ENTRIES and confirm bounded LRU size.
        for i in 0..(MAX_DECORATION_CACHE_ENTRIES + 10) {
            let key = LineDecorationCacheKey {
                rel_path: format!("f{i}.rs"),
                buffer_rev: BufferRev(i as u64),
                annotations_rev: 0,
            };
            let _ = cache.get_or_insert_with(key, LineDecorationMap::default);
        }
        assert_eq!(cache.len(), MAX_DECORATION_CACHE_ENTRIES);
    }

    #[test]
    fn merge_and_split_highlights_remain_sorted_non_overlapping_and_boundary_safe() {
        use super::{merge_syntax_and_selection_highlights, split_highlights_at};
        use gpui::{HighlightStyle, hsla};

        let text = "fn αβ() {}";
        let kw = HighlightStyle {
            color: Some(hsla(0.6, 0.8, 0.6, 1.0)),
            ..HighlightStyle::default()
        };
        let sel_bg = hsla(0.55, 0.7, 0.5, 0.3);
        let merged = merge_syntax_and_selection_highlights(
            text,
            vec![(0..2, kw)],
            &[1..5], // overlaps end of "fn" and start of " α"
            sel_bg,
        );
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].0, 0..1);
        assert_eq!(merged[0].1.background_color, None);
        assert_eq!(merged[1].0, 1..2);
        assert_eq!(merged[1].1.color, kw.color);
        assert_eq!(merged[1].1.background_color, Some(sel_bg));
        assert_eq!(merged[2].0, 2..5);
        assert_eq!(merged[2].1.background_color, Some(sel_bg));

        // Verify merged ranges stay strictly sorted, disjoint, and on char boundaries.
        let mut prev_end = 0usize;
        for (r, _) in &merged {
            assert!(r.start >= prev_end);
            assert!(r.start < r.end);
            assert!(text.is_char_boundary(r.start));
            assert!(text.is_char_boundary(r.end));
            prev_end = r.end;
        }

        // Split at char boundary 3 ("fn " | "αβ() {}").
        let (before, after) = split_highlights_at(&merged, 3, text.len());
        assert_eq!(before.last().map(|(r, _)| r.end), Some(3));
        assert_eq!(after.first().map(|(r, _)| r.clone()), Some(0..2));
    }
}
