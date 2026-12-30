//! Syntax-highlighted multi-tab code pane rendered with `StyledText` and `SyntaxTokens`.

use crate::gpui::assets::{file_icon, icon};
use crate::gpui::tokens::{
    TERM_FONT_PX, TERM_LINE_H, chrome_border_ref, hsla8, morph_card_radius_px,
    morph_chip_radius_px, morph_chrome_bg_palette, pane_border_ref, resolve_mono_font, rgba8,
    zone1_accent_border_ref,
};
use crate::gpui::widgets::SrxTextInput;
use crate::gpui_app::{InputTarget, SharbhDesktopView};
use crate::security::DropPasteGuard;
use crate::workspace::GutterMarkKind;
use gpui::{
    Context, FontStyle, FontWeight, HighlightStyle, InteractiveElement, IntoElement, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, StyledText, div, prelude::FluentBuilder, px,
    uniform_list,
};
use srx_editor::{BufferRev, TextBuffer};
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
    pub diagnostics_by_line: BTreeMap<usize, (u8, String)>,
    pub inlay_hints_by_line: BTreeMap<usize, String>,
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

/// Computes a deterministic hash over comments, breakpoints, blame toggle, remote peer cursors,
/// and LSP inline diagnostics/inlay hints.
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
    let lsp_overlay = &view.shell.ide().lsp_overlay;
    for d in &lsp_overlay.diagnostics {
        if d.path == rel_path {
            d.line.hash(&mut hasher);
            d.severity.hash(&mut hasher);
            d.message.hash(&mut hasher);
        }
    }
    for h in &lsp_overlay.inlay_hints {
        h.line.hash(&mut hasher);
        h.character.hash(&mut hasher);
        h.label.hash(&mut hasher);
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
        InputTarget::EditorCanvas
            | InputTarget::EditorLine
            | InputTarget::EditorFind
            | InputTarget::EditorReplace
    );
    let kiosk = view.shell.is_kiosk_tv();
    let mono = resolve_mono_font(view.shell.font_profile());
    let active_rel = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| d.rel_path.clone());

    let mut tab_strip = div()
        .id("code-tab-strip")
        .debug_selector(|| "code-tab-strip".to_owned())
        .flex()
        .flex_row()
        .items_center()
        .flex_shrink_0()
        .min_w_0()
        .overflow_x_scroll()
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
        let is_dirty = view.workspace.has_unsaved_edits(rel);
        tab_strip = tab_strip.child(
            div()
                .id(SharedString::from(format!("code-tab-{rel}")))
                .flex()
                .flex_row()
                .flex_shrink_0()
                .items_center()
                .gap_2()
                .px_2()
                .py_1()
                .rounded(px(chip_r))
                .when(is_active, |el| {
                    el.bg(rgba8(chrome.bg_canvas))
                        .border_b_2()
                        .border_color(rgba8(chrome.accent_primary))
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
                .when(!kiosk, |el| {
                    el.child(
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
                    )
                }),
        );
    }

    let body = match &view.workspace.active_doc {
        Some(doc) => {
            let line_count = doc.line_count();
            let cursor_line = doc.cursor_line;
            let find_focused = view.active_input == InputTarget::EditorFind;
            let replace_focused = view.active_input == InputTarget::EditorReplace;
            let line_edit_focused = view.active_input == InputTarget::EditorLine;
            let canvas_focused = view.active_input == InputTarget::EditorCanvas;
            let raw_crumbs = doc.breadcrumbs();
            let crumb_trail = srx_kit::CrumbTrailModel::new(
                1,
                "Editor Breadcrumbs",
                raw_crumbs
                    .iter()
                    .enumerate()
                    .map(|(i, seg)| srx_kit::CrumbSegment::new((i + 1) as u64, seg.as_str()))
                    .collect(),
            );
            let crumb_style = crate::gpui::widgets::ControlStyle::from_chrome(
                chrome,
                chip_r,
                theme_id.is_high_contrast(),
                kiosk,
            )
            .with_focus_modality(view.shell.focus_modality);
            let rel_lower = doc.rel_path.to_ascii_lowercase();
            let show_preview_strip = rel_lower.ends_with(".md")
                || rel_lower.ends_with(".markdown")
                || rel_lower.ends_with(".pdf")
                || view.preview_mode != crate::subsystems::PreviewSurfaceMode::Markdown
                || view.shell.subsystems().markdown_sync.enabled;
            let wrap_enabled = view.word_wrap;
            let pane_count = view.workspace.splits.root.pane_count();
            let focused_pane_id = view.workspace.splits.focused_pane_id;
            let lsp_diag_count = view.shell.ide().lsp_overlay.diagnostics.len();
            let mut lsp_diag_rows: Vec<(u8, String, u32, String)> = view
                .shell
                .ide()
                .lsp_overlay
                .diagnostics
                .iter()
                .map(|d| (d.severity, d.path.clone(), d.line, d.message.clone()))
                .collect();
            lsp_diag_rows.sort_by(|a, b| a.1.cmp(&b.1).then(a.2.cmp(&b.2)));
            lsp_diag_rows.truncate(4);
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
                .min_w_0()
                .overflow_hidden()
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
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .gap_2()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .child(format!("{line_count} lines")),
                        )
                        .when(lsp_diag_count > 0, |el| {
                            el.child(
                                div()
                                    .id("code-btn-lsp-diag")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_color(rgba8(chrome.status_warn))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("lsp: next diagnostic");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(format!("LSP: {lsp_diag_count}")),
                            )
                        })
                        .when(quick_diff_count > 0, |el| {
                            el.child(
                                div()
                                    .id("code-btn-quick-diff")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("editor: next git hunk");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(format!("±{quick_diff_count}")),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id("code-btn-revert-hunk")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("editor: revert git hunk");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Revert Hunk"),
                                )
                            })
                        })
                        .when(conflict_count > 0, |el| {
                            el.child(
                                div()
                                    .id("code-btn-conflicts")
                                    .px_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_color(rgba8(chrome.status_fail))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("editor: next conflict");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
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
                                .id("code-btn-wrap")
                                .flex_shrink_0()
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(if wrap_enabled {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_muted
                                }))
                                .when(!kiosk, |el| {
                                    el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.toggle_word_wrap().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                })
                                .child(if wrap_enabled { "Wrap" } else { "NoWrap" }),
                        )
                        .child(
                            div()
                                .id("code-btn-split")
                                .flex_shrink_0()
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_secondary))
                                .when(!kiosk, |el| {
                                    el.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                        let res =
                                            this.execute_palette_action("workspace: split right");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                })
                                .child(format!("Split ({pane_count})")),
                        )
                        .when(pane_count > 1, |el| {
                            el.child(
                                div()
                                    .id("code-btn-focus-pane")
                                    .px_2()
                                    .py_1()
                                    .rounded(px(chip_r))
                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this
                                            .execute_palette_action("workspace: focus next pane");
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child(format!("Pane #{focused_pane_id}")),
                            )
                            .when(!kiosk, |el| {
                                el.child(
                                    div()
                                        .id("code-btn-close-pane")
                                        .px_2()
                                        .py_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this
                                                .execute_palette_action("workspace: close pane");
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Close Pane"),
                                )
                            })
                        })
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

            let find_bar = if find_focused
                || replace_focused
                || !view.editor_find_buf.is_empty()
                || !view.editor_replace_buf.is_empty()
            {
                let find_display = if find_focused {
                    view.ime_state.display_with_preedit(&view.editor_find_buf)
                } else {
                    view.editor_find_buf.clone()
                };
                let repl_display = if replace_focused {
                    view.ime_state
                        .display_with_preedit(&view.editor_replace_buf)
                } else {
                    view.editor_replace_buf.clone()
                };
                let case_on = view.editor_find_case_sensitive;
                let regex_on = view.editor_find_regex;
                let word_on = view.editor_find_whole_word;
                let preserve_on = view.editor_replace_preserve_case;
                let chip_fg = |on: bool| {
                    if on {
                        chrome.accent_primary
                    } else {
                        chrome.fg_muted
                    }
                };
                let find_row = div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_1()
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
                            .id("find-toggle-case")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chip_fg(case_on)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.editor_find_case_sensitive = !this.editor_find_case_sensitive;
                                let q = this.editor_find_buf.clone();
                                this.search_active_document(&q);
                                cx.notify();
                            }))
                            .child("Aa"),
                    )
                    .child(
                        div()
                            .id("find-toggle-regex")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chip_fg(regex_on)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.editor_find_regex = !this.editor_find_regex;
                                let q = this.editor_find_buf.clone();
                                this.search_active_document(&q);
                                cx.notify();
                            }))
                            .child(".*"),
                    )
                    .child(
                        div()
                            .id("find-toggle-word")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chip_fg(word_on)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.editor_find_whole_word = !this.editor_find_whole_word;
                                let q = this.editor_find_buf.clone();
                                this.search_active_document(&q);
                                cx.notify();
                            }))
                            .child("\\b"),
                    )
                    .child(
                        div()
                            .id("find-toggle-preserve")
                            .px_1()
                            .text_xs()
                            .cursor_pointer()
                            .text_color(rgba8(chip_fg(preserve_on)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.editor_replace_preserve_case =
                                    !this.editor_replace_preserve_case;
                                cx.notify();
                            }))
                            .child("Ab"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("{} hits", doc.search_matches.len())),
                    );
                let mut bar = div()
                    .flex()
                    .flex_col()
                    .bg(rgba8(chrome.bg_elevated))
                    .border_b_1()
                    .border_color(rgba8(chrome.border_subtle))
                    .child(find_row);
                if !kiosk && (replace_focused || !view.editor_replace_buf.is_empty()) {
                    bar = bar.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_3()
                            .pb_1()
                            .child(
                                div()
                                    .flex_1()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child(format!(
                                        "Replace: {repl_display}{}",
                                        if replace_focused { "|" } else { "" }
                                    )),
                            )
                            .child(
                                div()
                                    .id("editor-replace-next-btn")
                                    .px_2()
                                    .text_xs()
                                    .cursor_pointer()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.replace_next_in_active_doc().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Replace"),
                            )
                            .child(
                                div()
                                    .id("editor-replace-all-btn")
                                    .px_2()
                                    .text_xs()
                                    .cursor_pointer()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let res = this.replace_all_in_active_doc().map(|_| ());
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("All"),
                            ),
                    );
                }
                bar.into_any_element()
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
                    .child({
                        let cursor_count = doc.cursors.selections.len();
                        let guard = DropPasteGuard::new();
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .font_family(mono.clone())
                            .text_xs()
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(format!("L{}:", cursor_line + 1)),
                            )
                            .child(
                                SrxTextInput {
                                    id: "editor-line",
                                    guard: &guard,
                                    text: &line_display,
                                    placeholder: "",
                                    focused: true,
                                    fg: rgba8(chrome.fg_primary),
                                    muted: rgba8(chrome.fg_muted),
                                    caret_bg: rgba8(chrome.accent_primary),
                                    bounds_slot: view.ime_state.bounds_cell(),
                                }
                                .render(),
                            )
                            .when(cursor_count > 1, |el| {
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .child(format!("({cursor_count} cursors)")),
                                )
                            })
                    })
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
                    let active_cursor_lines = doc.active_cursor_lines();
                    let row_kiosk = this.shell.is_kiosk_tv();
                    let code_colors = this.active_sublime_code_colors();
                    let code_fg = code_colors.map_or(chrome.fg_primary, |(fg, _)| fg);
                    let code_bg = code_colors.map_or(chrome.bg_canvas, |(_, bg)| bg);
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
                        let lsp_overlay = &this.shell.ide().lsp_overlay;
                        for d in &lsp_overlay.diagnostics {
                            if d.path == rel_path {
                                let ln = (d.line as usize).saturating_add(1);
                                let replace = map
                                    .diagnostics_by_line
                                    .get(&ln)
                                    .is_none_or(|(prev_sev, _)| d.severity < *prev_sev);
                                if replace {
                                    map.diagnostics_by_line
                                        .insert(ln, (d.severity, d.message.clone()));
                                }
                            }
                        }
                        for h in &lsp_overlay.inlay_hints {
                            let ln = (h.line as usize).saturating_add(1);
                            map.inlay_hints_by_line
                                .entry(ln)
                                .and_modify(|s| {
                                    s.push(' ');
                                    s.push_str(&h.label);
                                })
                                .or_insert_with(|| h.label.clone());
                        }
                        map
                    });
                    let lines = doc.visible_lines_with_folds(range.start, range.len());
                    let mut rows = Vec::with_capacity(lines.len());
                    for (line_no, text, is_fold_start, is_collapsed) in lines {
                        let line_idx = line_no.saturating_sub(1);
                        let is_cursor =
                            line_idx == cursor_line || active_cursor_lines.contains(&line_idx);
                        let gutter_mark = show_git_gutter
                            .then(|| doc.gutter_marks.get(&line_no).copied())
                            .flatten();
                        let gutter_color = match gutter_mark {
                            Some(GutterMarkKind::Added) => chrome.status_pass,
                            Some(GutterMarkKind::Modified) => chrome.status_warn,
                            Some(GutterMarkKind::Deleted) => chrome.status_fail,
                            None => code_bg,
                        };
                        let has_open_comment = deco.open_comment_lines.contains_key(&line_no);
                        let bp_state = deco.breakpoints.get(&line_no).copied();
                        let diag_here = deco.diagnostics_by_line.get(&line_no).cloned();
                        let hint_here = deco.inlay_hints_by_line.get(&line_no).cloned();
                        let has_bookmark = doc.is_line_bookmarked(line_no);
                        let (bp_glyph, bp_color) = match bp_state {
                            Some(true) => ("●", chrome.status_fail),
                            Some(false) => ("○", chrome.fg_muted),
                            None if diag_here.as_ref().is_some_and(|(s, _)| *s == 1) => {
                                ("E", chrome.status_fail)
                            }
                            None if diag_here.as_ref().is_some_and(|(s, _)| *s == 2) => {
                                ("W", chrome.status_warn)
                            }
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
                        let highlights: Vec<_> = spans
                            .into_iter()
                            .map(|(r, role)| {
                                let style = match this.active_sublime_token_style(role, code_bg) {
                                    Some(tok) => HighlightStyle {
                                        color: Some(hsla8(srx_icons::theme::Rgba8 {
                                            r: tok.foreground_rgb[0],
                                            g: tok.foreground_rgb[1],
                                            b: tok.foreground_rgb[2],
                                            a: 255,
                                        })),
                                        font_weight: tok.bold.then_some(FontWeight::BOLD),
                                        font_style: tok.italic.then_some(FontStyle::Italic),
                                        ..HighlightStyle::default()
                                    },
                                    None => HighlightStyle {
                                        color: Some(hsla8(role.color(syn))),
                                        ..HighlightStyle::default()
                                    },
                                };
                                (r, style)
                            })
                            .collect();
                        rows.push(
                            div()
                                .id(SharedString::from(format!("code-ln-{line_no}")))
                                .flex()
                                .flex_row()
                                .min_h(px(TERM_LINE_H))
                                .px_2()
                                .when(!this.word_wrap, |el| el.whitespace_nowrap())
                                .bg(rgba8(if is_cursor {
                                    chrome.bg_selection
                                } else {
                                    code_bg
                                }))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let res = this.select_editor_line(line_idx);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(div().w(px(3.0)).h_full().mr_1().bg(rgba8(gutter_color)))
                                .child(
                                    div()
                                        .id(SharedString::from(format!("code-bp-{line_no}")))
                                        .w(px(12.0))
                                        .text_color(rgba8(bp_color))
                                        .when(!row_kiosk, |el| {
                                            el.cursor_pointer().on_click(cx.listener(
                                                move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    let res = this
                                                        .toggle_breakpoint_at_line(&rel_bp, line_no)
                                                        .map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                },
                                            ))
                                        })
                                        .child(bp_glyph),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("code-fold-{line_no}")))
                                        .w(px(14.0))
                                        .text_color(rgba8(chrome.fg_muted))
                                        .cursor_pointer()
                                        .when(is_fold_start, |el| {
                                            el.on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                if let Some(d) = this.workspace.active_doc.as_mut()
                                                {
                                                    d.cursor_line = line_idx;
                                                    d.sync_cursor_state_from_line_col();
                                                    let _ = d.toggle_fold_at_cursor();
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
                                        .w(px(((doc.line_count().max(1).ilog10() as f32 + 1.0)
                                            * 8.0
                                            + 16.0)
                                            .max(40.0)))
                                        .flex_shrink_0()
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
                                        .text_color(rgba8(code_fg))
                                        .child(StyledText::new(text).with_highlights(highlights))
                                        .when_some(ghost_here, |el, ghost| {
                                            el.child(
                                                div()
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .child(ghost),
                                            )
                                        })
                                        .when_some(hint_here, |el, hint| {
                                            el.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.fg_muted))
                                                    .child(hint),
                                            )
                                        })
                                        .when_some(diag_here, |el, (sev, msg)| {
                                            let short: String = msg.chars().take(80).collect();
                                            let fg = if sev == 1 {
                                                chrome.status_fail
                                            } else {
                                                chrome.status_warn
                                            };
                                            el.child(
                                                div()
                                                    .px_1()
                                                    .rounded(px(peer_chip_r))
                                                    .text_xs()
                                                    .text_color(rgba8(fg))
                                                    .child(short),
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
            .flex_1()
            .h_full()
            .track_scroll(&view.code_scroll);

            let code_bg_override = view.active_sublime_code_colors().map(|(_, bg)| bg);
            let lines_el = div()
                .id("code-scroll-container")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_hidden()
                .when_some(code_bg_override, |el, bg| el.bg(rgba8(bg)))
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
                let preview_line: String = draft
                    .proposed_text
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or(&draft.proposed_text)
                    .chars()
                    .take(64)
                    .collect();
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
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .child(div().text_xs().text_color(rgba8(chrome.fg_primary)).child(
                                format!(
                                    "Inline Assistant (gen {}): {}",
                                    draft.generation, draft.prompt
                                ),
                            ))
                            .when(!preview_line.is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .child(format!("Preview: {preview_line}")),
                                )
                            }),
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
                                        .id("code-inline-regen")
                                        .px_2()
                                        .py_1()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.accent_primary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.execute_palette_action(
                                                "editor: inline assistant regenerate",
                                            );
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Regen"),
                                )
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
                                            .when(!kiosk, |el| {
                                                el.cursor_pointer().on_click(cx.listener(
                                                    |this, _, _, cx| {
                                                        let res = this.execute_palette_action(
                                                            "preview: pdf prev page",
                                                        );
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    },
                                                ))
                                            })
                                            .child("Prev"),
                                    )
                                    .child(format!("p.{}/{}", pdf.current_page, pdf.total_pages))
                                    .child(
                                        div()
                                            .id("code-pdf-next")
                                            .px_1()
                                            .when(!kiosk, |el| {
                                                el.cursor_pointer().on_click(cx.listener(
                                                    |this, _, _, cx| {
                                                        let res = this.execute_palette_action(
                                                            "preview: pdf next page",
                                                        );
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    },
                                                ))
                                            })
                                            .child("Next"),
                                    )
                                    .child(
                                        div()
                                            .id("code-pdf-zout")
                                            .px_1()
                                            .when(!kiosk, |el| {
                                                el.cursor_pointer().on_click(cx.listener(
                                                    |this, _, _, cx| {
                                                        let res = this.execute_palette_action(
                                                            "preview: pdf zoom out",
                                                        );
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    },
                                                ))
                                            })
                                            .child("-"),
                                    )
                                    .child(format!("{}%", pdf.zoom_pct))
                                    .child(
                                        div()
                                            .id("code-pdf-zin")
                                            .px_1()
                                            .when(!kiosk, |el| {
                                                el.cursor_pointer().on_click(cx.listener(
                                                    |this, _, _, cx| {
                                                        let res = this.execute_palette_action(
                                                            "preview: pdf zoom in",
                                                        );
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    },
                                                ))
                                            })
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
                || !lsp_overlay.code_actions.is_empty()
                || !lsp_overlay.rename_preview.is_empty()
                || !lsp_overlay.call_hierarchy.is_empty()
                || !lsp_overlay.type_hierarchy.is_empty();
            let lsp_popup_summary = if let Some(ref h) = lsp_overlay.hover_card {
                format!("Hover: {h}")
            } else if let Some(ref s) = lsp_overlay.signature_help {
                format!("Sig: {s}")
            } else if !lsp_overlay.completions.is_empty() {
                format!("{} completions", lsp_overlay.completions.len())
            } else if !lsp_overlay.rename_preview.is_empty() {
                format!("{} rename preview(s)", lsp_overlay.rename_preview.len())
            } else if !lsp_overlay.call_hierarchy.is_empty() {
                format!(
                    "{} call hierarchy node(s)",
                    lsp_overlay.call_hierarchy.len()
                )
            } else if !lsp_overlay.type_hierarchy.is_empty() {
                format!(
                    "{} type hierarchy node(s)",
                    lsp_overlay.type_hierarchy.len()
                )
            } else {
                format!("{} code actions", lsp_overlay.code_actions.len())
            };
            let lsp_completion_cursor = lsp_overlay.completion_cursor;
            let lsp_completions: Vec<(usize, String, Option<String>)> = lsp_overlay
                .completions
                .iter()
                .take(8)
                .enumerate()
                .map(|(i, c)| (i, c.label.clone(), c.detail.clone()))
                .collect();
            let lsp_code_actions: Vec<(usize, String, bool)> = if lsp_completions.is_empty() {
                lsp_overlay
                    .code_actions
                    .iter()
                    .take(6)
                    .enumerate()
                    .map(|(i, a)| (i, a.title.clone(), a.is_preferred))
                    .collect()
            } else {
                Vec::new()
            };
            let lsp_rename_preview: Vec<(String, u32, String, String)> = lsp_overlay
                .rename_preview
                .iter()
                .take(6)
                .map(|r| {
                    (
                        r.path.clone(),
                        r.line,
                        r.old_text.clone(),
                        r.new_text.clone(),
                    )
                })
                .collect();
            let lsp_call_hierarchy: Vec<(String, Option<String>, String, u32, u16)> = lsp_overlay
                .call_hierarchy
                .iter()
                .take(6)
                .map(|n| {
                    (
                        n.name.clone(),
                        n.detail.clone(),
                        n.path.clone(),
                        n.line,
                        n.depth,
                    )
                })
                .collect();
            let lsp_type_hierarchy: Vec<(String, Option<String>, String, u32, u16)> = lsp_overlay
                .type_hierarchy
                .iter()
                .take(6)
                .map(|n| {
                    (
                        n.name.clone(),
                        n.detail.clone(),
                        n.path.clone(),
                        n.line,
                        n.depth,
                    )
                })
                .collect();

            let show_minimap =
                view.minimap_visible && (!view.terminal_drawer_open || view.terminal_maximized);
            let side_strip = if show_minimap || view.outline_visible {
                let mut strip = div()
                    .flex()
                    .flex_col()
                    .w(px(116.0))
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
                    for (idx, sym) in ide_symbols.iter().take(10).enumerate() {
                        let sym_path = sym.path.clone();
                        let sym_line = sym.line as usize;
                        strip = strip.child(
                            div()
                                .id(SharedString::from(format!("code-outline-{idx}")))
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .hover(|s| s.text_color(rgba8(chrome.accent_primary)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let same = this
                                        .workspace
                                        .active_doc
                                        .as_ref()
                                        .is_some_and(|d| d.rel_path == sym_path);
                                    if !same && !sym_path.is_empty() {
                                        let _ = this.open_workspace_file(&sym_path);
                                    }
                                    let res = this.select_editor_line(sym_line);
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(format!("L{} {}", sym.line + 1, sym.name)),
                        );
                    }
                }
                if show_minimap {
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
                .when(lsp_diag_count > 0, |el| {
                    let mut bar = div()
                        .flex()
                        .flex_col()
                        .gap_0p5()
                        .px_3()
                        .py_1()
                        .bg(rgba8(chrome.bg_elevated))
                        .border_b_1()
                        .border_color(rgba8(border))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .text_xs()
                                .child(
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgba8(chrome.status_warn))
                                        .child(format!("Diagnostics ({lsp_diag_count})")),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            div()
                                                .id("code-diag-prev")
                                                .px_1()
                                                .rounded(px(chip_r))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_color(rgba8(chrome.accent_primary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let res = this.execute_palette_action(
                                                        "lsp: prev diagnostic",
                                                    );
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Prev"),
                                        )
                                        .child(
                                            div()
                                                .id("code-diag-next")
                                                .px_1()
                                                .rounded(px(chip_r))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_color(rgba8(chrome.accent_primary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let res = this.execute_palette_action(
                                                        "lsp: next diagnostic",
                                                    );
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Next"),
                                        ),
                                ),
                        );
                    for (idx, (sev, path, line, message)) in
                        lsp_diag_rows.clone().into_iter().enumerate()
                    {
                        let tag = match sev {
                            1 => "E",
                            2 => "W",
                            _ => "I",
                        };
                        let row_color = if sev == 1 {
                            chrome.status_fail
                        } else if sev == 2 {
                            chrome.status_warn
                        } else {
                            chrome.fg_muted
                        };
                        let row_path = path.clone();
                        let row_line = line as usize;
                        bar = bar.child(
                            div()
                                .id(SharedString::from(format!("code-diag-row-{idx}")))
                                .text_xs()
                                .text_color(rgba8(row_color))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let same = this
                                        .workspace
                                        .active_doc
                                        .as_ref()
                                        .is_some_and(|d| d.rel_path == row_path);
                                    let res = if !same && !row_path.is_empty() {
                                        this.open_workspace_file(&row_path)
                                            .and_then(|_| this.select_editor_line(row_line))
                                    } else {
                                        this.select_editor_line(row_line)
                                    };
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(format!("[{tag}] {path}:{} {message}", line + 1)),
                        );
                    }
                    el.child(bar)
                })
                .when(view.breadcrumbs_visible, |el| {
                    el.child(
                        crate::gpui::widgets::render_crumb_trail_div(
                            "editor-breadcrumbs",
                            &crumb_trail,
                            64,
                            &crumb_style,
                        )
                        .text_xs(),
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
                .when(show_preview_strip, |el| el.child(preview_strip))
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
                                        ("Prev", "code-conflict-prev", "editor: prev conflict"),
                                        ("Next", "code-conflict-next", "editor: next conflict"),
                                        (
                                            "Accept Ours",
                                            "merge-Accept Ours",
                                            "editor: resolve conflict ours",
                                        ),
                                        (
                                            "Accept Theirs",
                                            "merge-Accept Theirs",
                                            "editor: resolve conflict theirs",
                                        ),
                                        (
                                            "Accept Both",
                                            "merge-Accept Both",
                                            "editor: resolve conflict both",
                                        ),
                                    ]
                                    .into_iter()
                                    .map(|(lbl, id, act)| {
                                        div()
                                            .id(SharedString::from(id))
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
                    let mut popup = div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .px_3()
                        .py_1()
                        .bg(rgba8(chrome.bg_elevated))
                        .border_b_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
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
                        );
                    for (idx, label, detail) in lsp_completions.clone() {
                        let is_selected = idx == lsp_completion_cursor;
                        let text = match detail {
                            Some(d) => format!("{label}  {d}"),
                            None => label,
                        };
                        popup = popup.child(
                            div()
                                .id(SharedString::from(format!("code-lsp-comp-{idx}")))
                                .px_2()
                                .rounded(px(chip_r))
                                .bg(rgba8(if is_selected {
                                    chrome.bg_selection
                                } else {
                                    chrome.bg_elevated
                                }))
                                .text_color(rgba8(if is_selected {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_primary
                                }))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.shell.ide_mut().lsp_overlay.completion_cursor = idx;
                                    let res = this.execute_palette_action("lsp: accept completion");
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child(text),
                        );
                    }
                    for (idx, title, preferred) in lsp_code_actions.clone() {
                        let prefix = if preferred { "★ " } else { "" };
                        popup = popup.child(
                            div()
                                .id(SharedString::from(format!("code-lsp-act-{idx}")))
                                .px_2()
                                .rounded(px(chip_r))
                                .text_color(rgba8(if preferred {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_secondary
                                }))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .when(!kiosk, |el| {
                                    el.cursor_pointer().on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            let res = this.apply_lsp_code_action(idx).map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        },
                                    ))
                                })
                                .child(format!("{prefix}{title}")),
                        );
                    }
                    for (idx, (path, line, old_text, new_text)) in
                        lsp_rename_preview.clone().into_iter().enumerate()
                    {
                        let row_path = path.clone();
                        let target_line = line as usize;
                        popup = popup.child(
                            div()
                                .id(SharedString::from(format!("code-lsp-rename-{idx}")))
                                .px_2()
                                .rounded(px(chip_r))
                                .text_color(rgba8(chrome.fg_secondary))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let same = this
                                        .workspace
                                        .active_doc
                                        .as_ref()
                                        .is_some_and(|d| d.rel_path == row_path);
                                    if !same && !row_path.is_empty() {
                                        let _ = this.open_workspace_file(&row_path);
                                    }
                                    let _ = this.select_editor_line(target_line);
                                    this.workspace.editor_scroll_line =
                                        target_line.saturating_sub(4);
                                    cx.notify();
                                }))
                                .child(format!(
                                    "{path}:{} {old_text} -> {new_text}",
                                    line.saturating_add(1)
                                )),
                        );
                    }
                    if !kiosk && !lsp_rename_preview.is_empty() {
                        popup = popup.child(
                            div()
                                .id("code-lsp-rename-apply")
                                .px_2()
                                .py_0p5()
                                .rounded(px(chip_r))
                                .text_color(rgba8(chrome.accent_primary))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let res = this.apply_lsp_rename_preview().map(|_| ());
                                    this.apply_action_status(res);
                                    cx.notify();
                                }))
                                .child("Apply Rename"),
                        );
                    }
                    for (idx, (name, detail, path, line, depth)) in
                        lsp_call_hierarchy.clone().into_iter().enumerate()
                    {
                        let row_path = path.clone();
                        let target_line = line as usize;
                        let indent = if depth > 0 { "  " } else { "" };
                        let tag = detail.as_deref().unwrap_or("call");
                        popup = popup.child(
                            div()
                                .id(SharedString::from(format!("code-lsp-call-hier-{idx}")))
                                .px_2()
                                .rounded(px(chip_r))
                                .text_color(rgba8(chrome.fg_secondary))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let same = this
                                        .workspace
                                        .active_doc
                                        .as_ref()
                                        .is_some_and(|d| d.rel_path == row_path);
                                    if !same && !row_path.is_empty() {
                                        let _ = this.open_workspace_file(&row_path);
                                    }
                                    let _ = this.select_editor_line(target_line);
                                    this.workspace.editor_scroll_line =
                                        target_line.saturating_sub(4);
                                    cx.notify();
                                }))
                                .child(format!(
                                    "{indent}{name} [{tag}] ({path}:{})",
                                    line.saturating_add(1)
                                )),
                        );
                    }
                    for (idx, (name, detail, path, line, depth)) in
                        lsp_type_hierarchy.clone().into_iter().enumerate()
                    {
                        let row_path = path.clone();
                        let target_line = line as usize;
                        let indent = if depth > 0 { "  " } else { "" };
                        let tag = detail.as_deref().unwrap_or("type");
                        popup = popup.child(
                            div()
                                .id(SharedString::from(format!("code-lsp-type-hier-{idx}")))
                                .px_2()
                                .rounded(px(chip_r))
                                .text_color(rgba8(chrome.fg_secondary))
                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let same = this
                                        .workspace
                                        .active_doc
                                        .as_ref()
                                        .is_some_and(|d| d.rel_path == row_path);
                                    if !same && !row_path.is_empty() {
                                        let _ = this.open_workspace_file(&row_path);
                                    }
                                    let _ = this.select_editor_line(target_line);
                                    this.workspace.editor_scroll_line =
                                        target_line.saturating_sub(4);
                                    cx.notify();
                                }))
                                .child(format!(
                                    "{indent}{name} [{tag}] ({path}:{})",
                                    line.saturating_add(1)
                                )),
                        );
                    }
                    el.child(popup)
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

    let inner = div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .when(view.show_editor_tab_strip(), |el| el.child(tab_strip))
        .child(body);

    crate::gpui::widgets::render_focus_stable_panel(
        "code-pane",
        is_code_focused,
        1.0,
        rgba8(pane_border_ref(false, theme_id, chrome)),
        rgba8(pane_border_ref(true, theme_id, chrome)),
        inner.into_any_element(),
    )
    .rounded(px(card_r))
    .bg(rgba8(chrome.bg_canvas))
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
}
