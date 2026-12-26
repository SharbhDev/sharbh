//! Peer `MainStage` Outliner view (`PaneKind::DocsOutline`, `design/outliner.md` Wave 2B).
//!
//! Virtualizes dual-grammar `BlockTree` rendering via `FenwickHeightIndex`, renders static
//! click-to-focus embed cards (zero shell/PTY execution), caches flat queries (`<= 64` entries),
//! and pauses auto-save when `LinearSecretMatcher` flags a secret or `expected_blake3` conflicts.

use crate::gpui::tokens::{chrome_border_ref, morph_card_radius_px, morph_chip_radius_px, rgba8};
use crate::gpui_app::{InspectorTab, SharbhDesktopView};
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_editor::outliner::{
    BlockPreview, BlockTree, DocumentGrammar, InlineSpan, live_preview_for_block, parse_outliner,
};
use srx_editor::{FenwickHeightIndex, TextEdit};
use srx_kit::{BlockStackRef, BlockStackState, NeighborTreeModel};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{GraphBacklinkHit, GraphQueryResp, GraphStatusResp};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Maximum cached flat `{{query ...}}` responses keyed by `(graph_rev, expr)`.
pub const MAX_OUTLINER_QUERY_CACHE: usize = 64;

/// Active sub-tab displayed inside the GPUI peer Outliner stage (`v0.4.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DesktopOutlinerTab {
    #[default]
    Notes,
    Srs,
    Graph,
    Whiteboard,
}

/// State held by [`SharbhDesktopView`] for the peer Outliner view.
///
/// Starts dormant (`active: false`) so `ThreadFirst` cold-start spawns zero `srx-index` workers.
pub struct DesktopOutlinerState {
    pub active: bool,
    pub active_tab: DesktopOutlinerTab,
    pub vault_root: Option<PathBuf>,
    pub active_rel_path: String,
    pub active_slug: String,
    pub source_text: String,
    pub source_blake3: [u8; 32],
    pub block_tree: BlockTree,
    pub focused_block_idx: usize,
    pub raw_source_mode: bool,
    pub collapsed_blocks: BTreeSet<usize>,
    pub heights: FenwickHeightIndex,
    pub block_stack: BlockStackState,
    pub neighbors: Option<NeighborTreeModel>,
    pub backlinks: Vec<GraphBacklinkHit>,
    pub query_cache: BTreeMap<(u64, String), GraphQueryResp>,
    pub graph_status: Option<GraphStatusResp>,
    pub open_task_count: usize,
    pub auto_save_paused_reason: Option<String>,
    pub conflict_banner: Option<String>,
    pub embed_focus_target: Option<String>,
    pub srs_due_cards: Vec<srx_proto::SrsCardEntry>,
    pub srs_due_total: u64,
    pub selected_srs_idx: usize,
    pub srs_last_rating_note: Option<String>,
    pub force_layout: Option<srx_proto::GraphForceLayoutResp>,
    pub active_whiteboard_slug: Option<String>,
    pub active_whiteboard: Option<srx_kit::WhiteboardDocument>,
    pub active_pdf_stem: Option<String>,
    pub active_pdf_annots: Option<srx_kit::PdfAnnotationSidecar>,
    pub live_embed_opt_in: bool,
    pub active_live_embeds: usize,
}

impl Default for DesktopOutlinerState {
    fn default() -> Self {
        let empty = parse_outliner("", false, "");
        Self {
            active: false,
            active_tab: DesktopOutlinerTab::Notes,
            vault_root: None,
            active_rel_path: String::new(),
            active_slug: String::new(),
            source_text: String::new(),
            source_blake3: *blake3::hash(b"").as_bytes(),
            block_tree: empty,
            focused_block_idx: 0,
            raw_source_mode: false,
            collapsed_blocks: BTreeSet::new(),
            heights: FenwickHeightIndex::new(0, 1),
            block_stack: BlockStackState::new(),
            neighbors: None,
            backlinks: Vec::new(),
            query_cache: BTreeMap::new(),
            graph_status: None,
            open_task_count: 0,
            auto_save_paused_reason: None,
            conflict_banner: None,
            embed_focus_target: None,
            srs_due_cards: Vec::new(),
            srs_due_total: 0,
            selected_srs_idx: 0,
            srs_last_rating_note: None,
            force_layout: None,
            active_whiteboard_slug: None,
            active_whiteboard: None,
            active_pdf_stem: None,
            active_pdf_annots: None,
            live_embed_opt_in: false,
            active_live_embeds: 0,
        }
    }
}

impl DesktopOutlinerState {
    /// Loads Markdown source into the dual-grammar `BlockTree` and refreshes `FenwickHeightIndex`.
    pub fn load_document(&mut self, rel_path: impl Into<String>, text: impl Into<String>) {
        let rel = rel_path.into();
        let src = text.into();
        let slug = rel
            .rsplit('/')
            .next()
            .unwrap_or(&rel)
            .strip_suffix(".md")
            .unwrap_or(&rel)
            .to_ascii_lowercase();
        let tree = parse_outliner(&rel, true, &src);
        let open_tasks = tree
            .blocks
            .iter()
            .filter(|b| {
                b.task_state.is_some_and(|t| {
                    matches!(
                        t.as_keyword(),
                        "TODO" | "DOING" | "NOW" | "LATER" | "WAITING"
                    )
                })
            })
            .count();
        self.source_blake3 = *blake3::hash(src.as_bytes()).as_bytes();
        self.active_rel_path = rel;
        self.active_slug = slug;
        self.source_text = src;
        self.block_tree = tree;
        self.open_task_count = open_tasks;
        self.focused_block_idx = self
            .focused_block_idx
            .min(self.block_tree.blocks.len().saturating_sub(1));
        self.rebuild_heights();
    }

    /// Rebuilds per-block heights (`0` for descendants of a collapsed block, `1` otherwise).
    pub fn rebuild_heights(&mut self) {
        let mut hidden_below_depth: Option<u16> = None;
        let mut heights = Vec::with_capacity(self.block_tree.blocks.len());
        for (idx, block) in self.block_tree.blocks.iter().enumerate() {
            if let Some(d) = hidden_below_depth {
                if block.depth > d {
                    heights.push(0);
                    continue;
                }
                hidden_below_depth = None;
            }
            heights.push(1);
            if self.collapsed_blocks.contains(&idx) {
                hidden_below_depth = Some(block.depth);
            }
        }
        self.heights.rebuild_from_heights(&heights);
    }

    /// Toggles collapse state on block `idx` and updates `FenwickHeightIndex`.
    pub fn toggle_collapse(&mut self, idx: usize) {
        if idx >= self.block_tree.blocks.len() {
            return;
        }
        if !self.collapsed_blocks.remove(&idx) {
            self.collapsed_blocks.insert(idx);
        }
        self.rebuild_heights();
    }

    /// Applies a UTF-8 byte-range edit while pausing auto-save if `LinearSecretMatcher` hits.
    pub fn apply_outliner_edit(&mut self, edit: TextEdit) -> Result<(), String> {
        let start = edit.range.start.0 as usize;
        let end = edit.range.end.0 as usize;
        if start > end || end > self.source_text.len() {
            return Err("outliner edit byte range out of bounds".to_owned());
        }
        if !self.source_text.is_char_boundary(start) || !self.source_text.is_char_boundary(end) {
            return Err("outliner edit splits UTF-8 code point".to_owned());
        }
        let mut next = self.source_text.clone();
        next.replace_range(start..end, &edit.replacement);
        if matches!(
            LinearSecretMatcher::default().scan(next.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            self.auto_save_paused_reason =
                Some("Secret detected; auto-save paused until removed.".to_owned());
            return Err("secret_detected".to_owned());
        }
        self.auto_save_paused_reason = None;
        self.conflict_banner = None;
        let rel = self.active_rel_path.clone();
        self.load_document(rel, next);
        Ok(())
    }

    /// Detects static click-to-focus embed cards (never spawns shells or PTYs directly).
    pub fn classify_static_embed(body: &str) -> Option<(&'static str, String)> {
        let trimmed = body.trim();
        for (prefix, label) in [
            ("{{embed-code ", "Code Embed"),
            ("{{embed-thread ", "Thread Embed"),
            ("{{embed-terminal ", "Terminal Embed"),
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix)
                && let Some(target) = rest.strip_suffix("}}")
            {
                return Some((label, target.trim().to_owned()));
            }
        }
        None
    }

    /// Inserts a flat query response into the bounded 64-entry cache keyed by `(graph_rev, expr)`.
    pub fn cache_query_result(&mut self, graph_rev: u64, expr: String, resp: GraphQueryResp) {
        if self.query_cache.len() >= MAX_OUTLINER_QUERY_CACHE
            && let Some(oldest) = self.query_cache.keys().next().cloned()
        {
            self.query_cache.remove(&oldest);
        }
        self.query_cache.insert((graph_rev, expr), resp);
    }

    /// Pins a page or block reference at the top of `ToolId::BlockStack`.
    pub fn push_block_stack(&mut self, item: BlockStackRef) {
        self.block_stack.push_dedup(item);
    }

    /// Updates cached due `#card` SRS review entries (`FF-238`).
    pub fn set_srs_due(&mut self, cards: Vec<srx_proto::SrsCardEntry>, due_total: u64) {
        self.srs_due_cards = cards;
        self.srs_due_total = due_total;
        self.selected_srs_idx = self
            .selected_srs_idx
            .min(self.srs_due_cards.len().saturating_sub(1));
    }

    /// Switches the active GPUI outliner tab (`Notes`, `SRS`, `Graph`, `Whiteboard`).
    pub fn select_tab(&mut self, tab: DesktopOutlinerTab) {
        self.active_tab = tab;
    }

    /// Records a local optimistic SRS review rating and advances the selected card cursor.
    pub fn record_local_srs_rating(&mut self, rating: srx_proto::SrsRating) {
        if let Some(card) = self.srs_due_cards.get_mut(self.selected_srs_idx) {
            card.last_rating = Some(rating);
            card.repetitions = match rating {
                srx_proto::SrsRating::Again => 0,
                _ => card.repetitions.saturating_add(1),
            };
            if rating == srx_proto::SrsRating::Again {
                card.lapses = card.lapses.saturating_add(1);
            }
            self.srs_last_rating_note = Some(format!(
                "Rated '{}' ({rating:?}); sync pending via CMD_SRS_RECORD_REVIEW",
                card.slug
            ));
            if self.selected_srs_idx + 1 < self.srs_due_cards.len() {
                self.selected_srs_idx += 1;
            }
        }
    }

    /// Loads a parsed YAML whiteboard document into the `Whiteboard` tab (`FF-239`).
    pub fn load_whiteboard(&mut self, slug: String, doc: srx_kit::WhiteboardDocument) {
        self.active_whiteboard_slug = Some(slug);
        self.active_whiteboard = Some(doc);
    }

    /// Loads a read-only PDF annotation sidecar into the `Whiteboard` tab (`FF-239`).
    pub fn load_pdf_annotations(&mut self, stem: String, sidecar: srx_kit::PdfAnnotationSidecar) {
        self.active_pdf_stem = Some(stem);
        self.active_pdf_annots = Some(sidecar);
    }

    /// Updates the deterministic Graph View force layout (`FF-235`).
    pub fn set_force_layout(&mut self, layout: srx_proto::GraphForceLayoutResp) {
        self.force_layout = Some(layout);
    }

    /// Evaluates opt-in live embed upgrade on `DesktopGui` (`FF-236`, cap `<= 2`).
    pub fn try_open_live_embed(
        &mut self,
        kind: srx_policy::LiveEmbedKind,
        cedar_verdict: srx_policy::PolicyVerdict,
    ) -> srx_policy::LiveEmbedVerdict {
        let verdict = srx_policy::evaluate_live_embed_policy(&srx_policy::LiveEmbedRequest {
            surface: srx_proto::SurfaceKind::DesktopGui,
            kind,
            user_global_opt_in: self.live_embed_opt_in,
            cedar_verdict,
            active_live_embeds: self.active_live_embeds,
        });
        if verdict == srx_policy::LiveEmbedVerdict::LivePermitted {
            self.active_live_embeds = self.active_live_embeds.saturating_add(1);
        }
        verdict
    }

    /// Activates the outliner from a validated `SrxRefUri::Note` jump target.
    pub fn open_note_ref(&mut self, uri: &srx_kit::SrxRefUri) -> Result<String, String> {
        let srx_kit::SrxRefUri::Note { page, block_id } = uri else {
            return Err("outliner accepts only srx-ref://note/ targets".to_owned());
        };
        let rel_path = if page.starts_with("journals/") || page.starts_with("pages/") {
            if page.ends_with(".md") {
                page.clone()
            } else {
                format!("{page}.md")
            }
        } else if page.ends_with(".md") {
            format!("pages/{page}")
        } else {
            format!("pages/{page}.md")
        };
        self.active = true;
        let loaded_from_disk = if let Some(root) = self.vault_root.as_deref() {
            let candidate = root.join(&rel_path);
            let meta_ok = std::fs::symlink_metadata(&candidate)
                .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink());
            if meta_ok && let Ok(text) = std::fs::read_to_string(&candidate) {
                self.load_document(rel_path.clone(), text);
                true
            } else {
                false
            }
        } else {
            false
        };
        if !loaded_from_disk && self.active_rel_path != rel_path {
            self.active_rel_path = rel_path.clone();
            self.active_slug = rel_path
                .rsplit('/')
                .next()
                .unwrap_or(&rel_path)
                .strip_suffix(".md")
                .unwrap_or(&rel_path)
                .to_ascii_lowercase();
        }
        self.embed_focus_target = block_id.clone();
        if let Some(target_id) = block_id.as_deref()
            && let Some(idx) = self
                .block_tree
                .blocks
                .iter()
                .position(|b| b.explicit_uuid.as_deref() == Some(target_id))
        {
            self.focused_block_idx = idx;
        }
        Ok(rel_path)
    }
}

/// Formats styled inline spans into compact plain text for Live-Preview display.
fn render_spans_plain(spans: &[InlineSpan]) -> String {
    let mut out = String::new();
    for span in spans {
        match span {
            InlineSpan::Text(s)
            | InlineSpan::Bold(s)
            | InlineSpan::Italic(s)
            | InlineSpan::Code(s)
            | InlineSpan::Url(s) => out.push_str(s),
            InlineSpan::WikiLink(s) => {
                out.push_str("[[");
                out.push_str(s);
                out.push_str("]]");
            }
            InlineSpan::Tag(s) => {
                out.push('#');
                out.push_str(s);
            }
            InlineSpan::BlockRef(s) => {
                out.push_str("((");
                out.push_str(s);
                out.push_str("))");
            }
            InlineSpan::EmbedCode(s) => {
                out.push_str("[code: ");
                out.push_str(s);
                out.push(']');
            }
            InlineSpan::EmbedThread(s) => {
                out.push_str("[thread: ");
                out.push_str(s);
                out.push(']');
            }
            InlineSpan::EmbedTerminal(s) => {
                out.push_str("[terminal: ");
                out.push_str(s);
                out.push(']');
            }
        }
    }
    out
}

/// Renders the peer `MainStage` Outliner view (`PaneKind::DocsOutline`).
pub fn render_outliner_stage(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let palette = view.shell.active_palette();
    let chrome = palette.chrome();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let border = chrome_border_ref(theme_id, chrome);
    let state = &view.outliner;
    let grammar_label = match state.block_tree.grammar {
        DocumentGrammar::BulletOutliner => "BulletOutliner",
        DocumentGrammar::ProseSections => "ProseSections",
        DocumentGrammar::OrgOutliner => "OrgOutliner",
    };

    let header = div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .px_3()
        .py_2()
        .rounded(px(card_r))
        .bg(rgba8(chrome.bg_recessed))
        .border_1()
        .border_color(rgba8(border))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child(if state.active_rel_path.is_empty() {
                            "Daily Journal".to_owned()
                        } else {
                            state.active_rel_path.clone()
                        }),
                )
                .child(
                    div()
                        .px_2()
                        .py_0p5()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_selection))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .child(grammar_label),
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
                        .id("outliner-tab-notes")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(if state.active_tab == DesktopOutlinerTab::Notes {
                            chrome.bg_selection
                        } else {
                            chrome.bg_canvas
                        }))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.select_tab(DesktopOutlinerTab::Notes);
                            cx.notify();
                        }))
                        .child("Notes"),
                )
                .child(
                    div()
                        .id("outliner-tab-srs")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(if state.active_tab == DesktopOutlinerTab::Srs {
                            chrome.bg_selection
                        } else {
                            chrome.bg_canvas
                        }))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.select_tab(DesktopOutlinerTab::Srs);
                            cx.notify();
                        }))
                        .child(format!("SRS ({})", state.srs_due_total)),
                )
                .child(
                    div()
                        .id("outliner-tab-graph")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(if state.active_tab == DesktopOutlinerTab::Graph {
                            chrome.bg_selection
                        } else {
                            chrome.bg_canvas
                        }))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.select_tab(DesktopOutlinerTab::Graph);
                            cx.notify();
                        }))
                        .child("Graph"),
                )
                .child(
                    div()
                        .id("outliner-tab-board")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(
                            if state.active_tab == DesktopOutlinerTab::Whiteboard {
                                chrome.bg_selection
                            } else {
                                chrome.bg_canvas
                            },
                        ))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.select_tab(DesktopOutlinerTab::Whiteboard);
                            cx.notify();
                        }))
                        .child("Board"),
                )
                .child(
                    div()
                        .id("outliner-raw-toggle")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.raw_source_mode = !this.outliner.raw_source_mode;
                            cx.notify();
                        }))
                        .child(if state.raw_source_mode { "Live" } else { "Raw" }),
                )
                .child(
                    div()
                        .id("outliner-blockstack-btn")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.inspector_open = true;
                            this.inspector_tab = InspectorTab::BlockStack;
                            cx.notify();
                        }))
                        .child(format!("BlockStack ({})", state.block_stack.refs.len())),
                )
                .child(
                    div()
                        .id("outliner-back-thread")
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.outliner.active = false;
                            cx.notify();
                        }))
                        .child("Thread"),
                ),
        );

    let mut body = div().flex().flex_col().gap_2().flex_1().min_h_0().p_3();
    body = body.child(header);

    if state.active_tab == DesktopOutlinerTab::Srs {
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8(border))
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!(
                        "SRS Review Queue — {} due ({} loaded)",
                        state.srs_due_total,
                        state.srs_due_cards.len()
                    )),
            );
        if let Some(note) = &state.srs_last_rating_note {
            panel = panel.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.accent_primary))
                    .child(note.clone()),
            );
        }
        if let Some(card) = state.srs_due_cards.get(state.selected_srs_idx) {
            panel = panel
                .child(
                    div()
                        .text_sm()
                        .text_color(rgba8(chrome.fg_primary))
                        .child(card.prompt_redacted.clone()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_muted))
                        .child(format!(
                            "{} | ease {} bp | interval {} d | reps {} | lapses {}",
                            card.slug,
                            card.ease_bp,
                            card.interval_days,
                            card.repetitions,
                            card.lapses
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(
                            div()
                                .id("srs-rate-again")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_canvas))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.outliner
                                        .record_local_srs_rating(srx_proto::SrsRating::Again);
                                    cx.notify();
                                }))
                                .child("Again"),
                        )
                        .child(
                            div()
                                .id("srs-rate-hard")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_canvas))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.outliner
                                        .record_local_srs_rating(srx_proto::SrsRating::Hard);
                                    cx.notify();
                                }))
                                .child("Hard"),
                        )
                        .child(
                            div()
                                .id("srs-rate-good")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_canvas))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.outliner
                                        .record_local_srs_rating(srx_proto::SrsRating::Good);
                                    cx.notify();
                                }))
                                .child("Good"),
                        )
                        .child(
                            div()
                                .id("srs-rate-easy")
                                .px_2()
                                .py_1()
                                .rounded(px(chip_r))
                                .bg(rgba8(chrome.bg_canvas))
                                .border_1()
                                .border_color(rgba8(border))
                                .text_xs()
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.outliner
                                        .record_local_srs_rating(srx_proto::SrsRating::Easy);
                                    cx.notify();
                                }))
                                .child("Easy"),
                        ),
                );
        } else {
            panel = panel.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("No #card items due."),
            );
        }
        return body.child(panel);
    }

    if state.active_tab == DesktopOutlinerTab::Graph {
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8(border));
        if let Some(layout) = &state.force_layout {
            panel = panel.child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!(
                        "Force Graph — {} nodes, {} edges, {} iters (rev {})",
                        layout.nodes.len(),
                        layout.edges.len(),
                        layout.iterations_run,
                        layout.graph_rev
                    )),
            );
            for node in layout.nodes.iter().take(24) {
                panel = panel.child(div().text_xs().text_color(rgba8(chrome.fg_primary)).child(
                    format!(
                        "• {} ({}) deg={} [{}, {}] bp",
                        node.title, node.slug, node.degree, node.x_bp, node.y_bp
                    ),
                ));
            }
            for edge in layout.edges.iter().take(16) {
                if let (Some(src), Some(dst)) = (
                    layout.nodes.get(usize::from(edge.src_idx)),
                    layout.nodes.get(usize::from(edge.dst_idx)),
                ) {
                    panel = panel.child(
                        div()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("  {} -> {} ({})", src.slug, dst.slug, edge.kind)),
                    );
                }
            }
        } else {
            panel = panel.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("Graph layout dormant. Trigger CMD_GRAPH_FORCE_LAYOUT to populate."),
            );
        }
        return body.child(panel);
    }

    if state.active_tab == DesktopOutlinerTab::Whiteboard {
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8(border));
        if let Some(doc) = &state.active_whiteboard {
            panel = panel.child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!(
                        "Whiteboard: {} ({} shapes)",
                        doc.title,
                        doc.shapes.len()
                    )),
            );
            for shape in doc.shapes.iter().take(24) {
                panel = panel.child(div().text_xs().text_color(rgba8(chrome.fg_primary)).child(
                    format!(
                        "• [{}] {} ({}, {}) {} -> {}",
                        shape.kind.as_str(),
                        shape.id,
                        shape.x_bp,
                        shape.y_bp,
                        shape.label,
                        shape.target
                    ),
                ));
            }
        } else {
            panel = panel.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child("No whiteboard loaded (whiteboards/<slug>.srx-board.yaml)."),
            );
        }
        if let Some(sidecar) = &state.active_pdf_annots {
            panel = panel.child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!(
                        "PDF Sidecar (source PDF read-only): {} ({} annotations)",
                        sidecar.pdf_stem,
                        sidecar.annotations.len()
                    )),
            );
            for a in sidecar.annotations.iter().take(16) {
                panel = panel.child(div().text_xs().text_color(rgba8(chrome.fg_muted)).child(
                    format!("  p{} [{}] {}", a.page, a.kind.as_str(), a.note_redacted),
                ));
            }
        }
        return body.child(panel);
    }

    if let Some(reason) = &state.auto_save_paused_reason {
        body = body.child(
            div()
                .px_3()
                .py_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(chrome.accent_primary))
                .text_xs()
                .text_color(rgba8(chrome.fg_primary))
                .child(format!("AUTO-SAVE PAUSED: {reason}")),
        );
    }
    if let Some(conflict) = &state.conflict_banner {
        body = body.child(
            div()
                .px_3()
                .py_2()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(chrome.accent_primary))
                .text_xs()
                .text_color(rgba8(chrome.fg_primary))
                .child(format!("CONFLICT: {conflict}")),
        );
    }

    let mut blocks_col = div().flex().flex_col().gap_1().flex_1().min_h_0();
    if state.raw_source_mode {
        blocks_col = blocks_col.child(
            div()
                .p_3()
                .rounded(px(card_r))
                .bg(rgba8(chrome.bg_recessed))
                .border_1()
                .border_color(rgba8(border))
                .text_xs()
                .text_color(rgba8(chrome.fg_primary))
                .child(state.source_text.clone()),
        );
    } else if state.block_tree.blocks.is_empty() {
        blocks_col = blocks_col.child(
            div()
                .p_3()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("Empty page. Open a marked vault or press Cmd+Shift+J to return."),
        );
    } else {
        let mut hidden_below_depth: Option<u16> = None;
        for (idx, block) in state.block_tree.blocks.iter().enumerate() {
            if let Some(d) = hidden_below_depth {
                if block.depth > d {
                    continue;
                }
                hidden_below_depth = None;
            }
            let collapsed = state.collapsed_blocks.contains(&idx);
            if collapsed {
                hidden_below_depth = Some(block.depth);
            }
            let focused = idx == state.focused_block_idx;
            let raw_start = block.content_range.start.0 as usize;
            let raw_end = (block.content_range.end.0 as usize).min(state.source_text.len());
            let raw_body = state
                .source_text
                .get(raw_start..raw_end)
                .unwrap_or("")
                .to_owned();
            let display = match live_preview_for_block(&state.source_text, block, focused, false) {
                BlockPreview::Raw(s) => s.to_owned(),
                BlockPreview::Rendered(spans) => render_spans_plain(spans),
            };
            let indent_px = f32::from(block.depth.min(8)) * 16.0;
            let embed = DesktopOutlinerState::classify_static_embed(&raw_body);

            let mut row = div()
                .id(SharedString::from(format!("outliner-block-{idx}")))
                .flex()
                .flex_col()
                .gap_1()
                .pl(px(8.0 + indent_px))
                .pr_2()
                .py_1()
                .rounded(px(chip_r))
                .when(focused, |el| {
                    el.bg(rgba8(chrome.bg_selection))
                        .border_1()
                        .border_color(rgba8(chrome.accent_primary))
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.outliner.focused_block_idx = idx;
                    cx.notify();
                }));

            let mut line = div().flex().flex_row().items_center().gap_2();
            line = line.child(
                div()
                    .id(SharedString::from(format!("outliner-fold-{idx}")))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.outliner.toggle_collapse(idx);
                        cx.stop_propagation();
                        cx.notify();
                    }))
                    .child(if collapsed { "▸" } else { "▾" }),
            );
            line = line.child(
                div()
                    .flex_1()
                    .text_sm()
                    .text_color(rgba8(chrome.fg_primary))
                    .child(display),
            );
            row = row.child(line);

            if !block.properties.is_empty() {
                let mut prop_bar = div().flex().flex_row().flex_wrap().gap_1().pl_4();
                for prop in &block.properties {
                    prop_bar = prop_bar.child(
                        div()
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .border_1()
                            .border_color(rgba8(border))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(format!("{}: {}", prop.key, prop.value)),
                    );
                }
                row = row.child(prop_bar);
            }

            if let Some((label, target)) = embed {
                let target_clone = target.clone();
                row = row.child(
                    div()
                        .id(SharedString::from(format!("outliner-embed-{idx}")))
                        .px_2()
                        .py_1()
                        .rounded(px(chip_r))
                        .bg(rgba8(chrome.bg_canvas))
                        .border_1()
                        .border_color(rgba8(border))
                        .text_xs()
                        .text_color(rgba8(chrome.accent_primary))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.outliner.embed_focus_target = Some(target_clone.clone());
                            this.status_message = format!("Focused {label}: {target_clone}");
                            cx.stop_propagation();
                            cx.notify();
                        }))
                        .child(format!("[{label}] {target} (click to focus)")),
                );
            }

            blocks_col = blocks_col.child(row);
        }
    }

    body = body.child(blocks_col);

    if !state.backlinks.is_empty() {
        let mut bl = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_recessed))
            .border_1()
            .border_color(rgba8(border))
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(chrome.fg_primary))
                    .child(format!("Backlinks ({})", state.backlinks.len())),
            );
        for hit in state.backlinks.iter().take(8) {
            bl = bl.child(
                div()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(format!("{} — {}", hit.src_slug, hit.snippet_redacted)),
            );
        }
        body = body.child(bl);
    }

    body.child(crate::gpui::neighbors::render_neighbors_strip(view, cx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_editor::{ByteOffset, HeightIndex};
    use srx_proto::TrustRank;

    #[test]
    fn loads_dual_grammar_folds_heights_pauses_secrets_and_caps_query_cache() {
        let mut st = DesktopOutlinerState::default();
        st.load_document(
            "journals/2026_12_26.md",
            "- TODO Ship outliner #core\n  - Child note\n    owner:: sarvex\n- DONE Old item\n",
        );
        assert_eq!(st.block_tree.grammar, DocumentGrammar::BulletOutliner);
        assert_eq!(st.open_task_count, 1);
        assert_eq!(
            st.heights.total_height_px(),
            st.block_tree.blocks.len() as u64
        );

        st.toggle_collapse(0);
        assert!(st.heights.total_height_px() < st.block_tree.blocks.len() as u64);

        // Secret pauses auto-save and leaves source unchanged.
        let before = st.source_text.clone();
        let res = st.apply_outliner_edit(TextEdit {
            range: ByteOffset(0)..ByteOffset(0),
            replacement: "ghp_1234567890abcdef1234567890abcdef1234\n".to_owned(),
        });
        assert!(res.is_err());
        assert!(st.auto_save_paused_reason.is_some());
        assert_eq!(st.source_text, before);

        // Static embeds classify without execution.
        assert_eq!(
            DesktopOutlinerState::classify_static_embed("{{embed-code src/lib.rs}}"),
            Some(("Code Embed", "src/lib.rs".to_owned()))
        );
        assert_eq!(
            DesktopOutlinerState::classify_static_embed("{{embed-thread t-42}}"),
            Some(("Thread Embed", "t-42".to_owned()))
        );
        assert_eq!(
            DesktopOutlinerState::classify_static_embed("{{embed-terminal pty-1}}"),
            Some(("Terminal Embed", "pty-1".to_owned()))
        );
        assert_eq!(
            DesktopOutlinerState::classify_static_embed("plain bullet"),
            None
        );

        // Query cache stays bounded at 64 entries.
        for i in 0..(MAX_OUTLINER_QUERY_CACHE + 10) {
            st.cache_query_result(
                1,
                format!("{{{{query (tag t{i})}}}}"),
                GraphQueryResp {
                    graph_rev: 1,
                    rows: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                    cas_overflow_digest: None,
                    diagnostic: None,
                },
            );
        }
        assert_eq!(st.query_cache.len(), MAX_OUTLINER_QUERY_CACHE);

        let _ = TrustRank::OperatorSigned;
    }

    #[test]
    fn open_note_ref_activates_outliner_and_rejects_other_variants() {
        let mut st = DesktopOutlinerState::default();
        assert!(!st.active);
        let note = srx_kit::SrxRefUri::Note {
            page: "Architecture".to_owned(),
            block_id: Some("blk-1".to_owned()),
        };
        let rel = st
            .open_note_ref(&note)
            .unwrap_or_else(|e| panic!("note ref failed: {e}"));
        assert_eq!(rel, "pages/Architecture.md");
        assert!(st.active);
        assert_eq!(st.active_slug, "architecture");
        assert_eq!(st.embed_focus_target.as_deref(), Some("blk-1"));

        let tool_ref = srx_kit::SrxRefUri::Tool {
            tool: srx_kit::ToolId::Review,
        };
        assert!(st.open_note_ref(&tool_ref).is_err());
    }

    #[test]
    fn v040_live_embed_defaults_static_and_enforces_cap_two() {
        let mut st = DesktopOutlinerState::default();
        assert!(!st.live_embed_opt_in);
        assert_eq!(
            st.try_open_live_embed(
                srx_policy::LiveEmbedKind::Terminal,
                srx_policy::PolicyVerdict::Permit
            ),
            srx_policy::LiveEmbedVerdict::StaticDefault
        );
        st.live_embed_opt_in = true;
        assert_eq!(
            st.try_open_live_embed(
                srx_policy::LiveEmbedKind::Terminal,
                srx_policy::PolicyVerdict::Permit
            ),
            srx_policy::LiveEmbedVerdict::LivePermitted
        );
        assert_eq!(
            st.try_open_live_embed(
                srx_policy::LiveEmbedKind::AgentThread,
                srx_policy::PolicyVerdict::Permit
            ),
            srx_policy::LiveEmbedVerdict::LivePermitted
        );
        assert!(matches!(
            st.try_open_live_embed(
                srx_policy::LiveEmbedKind::Terminal,
                srx_policy::PolicyVerdict::Permit
            ),
            srx_policy::LiveEmbedVerdict::Denied(_)
        ));
    }

    #[test]
    fn v040_tabs_srs_rating_whiteboard_and_pdf_state_work() {
        let mut st = DesktopOutlinerState::default();
        assert_eq!(st.active_tab, DesktopOutlinerTab::Notes);
        st.select_tab(DesktopOutlinerTab::Srs);
        assert_eq!(st.active_tab, DesktopOutlinerTab::Srs);

        st.set_srs_due(
            vec![
                srx_proto::SrsCardEntry {
                    block_id: 1,
                    slug: "a".to_owned(),
                    rel_path: "pages/a.md".to_owned(),
                    ord: 0,
                    prompt_redacted: "Q1".to_owned(),
                    ease_bp: 2500,
                    interval_days: 1,
                    repetitions: 0,
                    lapses: 0,
                    due_epoch_s: 1_700_000_000,
                    last_rating: None,
                },
                srx_proto::SrsCardEntry {
                    block_id: 2,
                    slug: "b".to_owned(),
                    rel_path: "pages/b.md".to_owned(),
                    ord: 0,
                    prompt_redacted: "Q2".to_owned(),
                    ease_bp: 2500,
                    interval_days: 1,
                    repetitions: 1,
                    lapses: 0,
                    due_epoch_s: 1_700_000_000,
                    last_rating: None,
                },
            ],
            2,
        );
        st.record_local_srs_rating(srx_proto::SrsRating::Good);
        assert_eq!(st.srs_due_cards[0].repetitions, 1);
        assert_eq!(st.selected_srs_idx, 1);
        assert!(st.srs_last_rating_note.is_some());

        st.select_tab(DesktopOutlinerTab::Whiteboard);
        st.load_whiteboard(
            "arch".to_owned(),
            srx_kit::WhiteboardDocument {
                version: 1,
                title: "Arch".to_owned(),
                shapes: Vec::new(),
            },
        );
        st.load_pdf_annotations(
            "paper".to_owned(),
            srx_kit::PdfAnnotationSidecar {
                version: 1,
                pdf_stem: "paper".to_owned(),
                annotations: Vec::new(),
            },
        );
        assert_eq!(st.active_whiteboard_slug.as_deref(), Some("arch"));
        assert!(st.active_whiteboard.is_some());
        assert_eq!(st.active_pdf_stem.as_deref(), Some("paper"));
        assert!(st.active_pdf_annots.is_some());
    }
}
