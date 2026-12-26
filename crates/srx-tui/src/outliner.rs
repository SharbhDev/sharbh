//! Ratatui Outliner view (`< 30 MiB` RSS, `design/outliner.md` Wave 2B).
//!
//! Renders side-by-side `BlockStack` and 1–2 hop neighbor explorer on `>= 100` cols,
//! or a centered modal overlay at narrower widths (`80x24`).

use crate::app::TuiApp;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use srx_editor::TextEdit;
use srx_editor::outliner::{
    BlockPreview, BlockTree, DocumentGrammar, InlineSpan, indent_block_edit,
    live_preview_for_block, outdent_block_edit, parse_outliner, toggle_task_edit,
};
use srx_icons::theme::OutputCapability;
use srx_kit::{BlockStackState, NeighborTreeModel};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::GraphBacklinkHit;
use std::collections::BTreeSet;

/// Minimum terminal width for the side-by-side `BlockStack` + neighbors sidebar.
pub const TUI_OUTLINER_SIDEBAR_MIN_COLS: u16 = 100;

/// Active sub-view shown inside the `srx-tui` outliner surface (`v0.4.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuiOutlinerViewMode {
    #[default]
    Outliner,
    Srs,
    Graph,
}

/// Interactive state for the `srx-tui` peer Outliner surface.
///
/// Starts dormant (`active: false`) so cold start allocates no graph worker resources.
pub struct TuiOutlinerState {
    pub active: bool,
    pub view_mode: TuiOutlinerViewMode,
    pub active_slug: String,
    pub active_rel_path: String,
    pub source_text: String,
    pub block_tree: BlockTree,
    pub focused_block: usize,
    pub raw_mode: bool,
    pub collapsed: BTreeSet<usize>,
    pub block_stack: BlockStackState,
    pub block_stack_modal_open: bool,
    pub neighbors: Option<NeighborTreeModel>,
    pub backlinks: Vec<GraphBacklinkHit>,
    pub srs_due_total: u64,
    pub srs_cards: Vec<srx_proto::SrsCardEntry>,
    pub graph_layout: Option<srx_proto::GraphForceLayoutResp>,
    pub status_banner: Option<String>,
}

impl Default for TuiOutlinerState {
    fn default() -> Self {
        Self {
            active: false,
            view_mode: TuiOutlinerViewMode::Outliner,
            active_slug: String::new(),
            active_rel_path: String::new(),
            source_text: String::new(),
            block_tree: parse_outliner("", false, ""),
            focused_block: 0,
            raw_mode: false,
            collapsed: BTreeSet::new(),
            block_stack: BlockStackState::new(),
            block_stack_modal_open: false,
            neighbors: None,
            backlinks: Vec::new(),
            srs_due_total: 0,
            srs_cards: Vec::new(),
            graph_layout: None,
            status_banner: None,
        }
    }
}

impl TuiOutlinerState {
    /// Loads a Markdown buffer into the dual-grammar `BlockTree`.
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
        self.active_rel_path = rel;
        self.active_slug = slug;
        self.source_text = src;
        self.block_tree = tree;
        self.focused_block = self
            .focused_block
            .min(self.block_tree.blocks.len().saturating_sub(1));
    }

    /// Loads a starter daily journal buffer when opening `/journal` on an empty state.
    pub fn ensure_default_document(&mut self) {
        if self.active_rel_path.is_empty() {
            self.load_document(
                "journals/today.md",
                "- TODO Review daily notes #journal\n  - [[Architecture]]\n  owner:: dev\n",
            );
        }
    }

    /// Moves focus one block up.
    pub fn move_focus_up(&mut self) {
        self.focused_block = self.focused_block.saturating_sub(1);
    }

    /// Moves focus one block down.
    pub fn move_focus_down(&mut self) {
        if self.focused_block + 1 < self.block_tree.blocks.len() {
            self.focused_block += 1;
        }
    }

    /// Toggles collapse state on the focused block.
    pub fn toggle_collapse(&mut self) {
        if self.focused_block >= self.block_tree.blocks.len() {
            return;
        }
        if !self.collapsed.remove(&self.focused_block) {
            self.collapsed.insert(self.focused_block);
        }
    }

    /// Toggles the `BlockStack` + neighbors modal overlay (used below `100` cols).
    pub fn toggle_block_stack_modal(&mut self) {
        self.block_stack_modal_open = !self.block_stack_modal_open;
    }

    /// Applies one UTF-8 byte-range edit while pausing on `LinearSecretMatcher` hits.
    pub fn apply_text_edit(&mut self, edit: TextEdit) -> Result<(), String> {
        let start = edit.range.start.0 as usize;
        let end = edit.range.end.0 as usize;
        if start > end || end > self.source_text.len() {
            return Err("outliner edit out of bounds".to_owned());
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
            self.status_banner = Some("AUTO-SAVE PAUSED: secret detected".to_owned());
            return Err("secret_detected".to_owned());
        }
        self.status_banner = None;
        let rel = self.active_rel_path.clone();
        self.load_document(rel, next);
        Ok(())
    }

    /// Cycles task marker on the focused block (`TODO`/`DONE`).
    pub fn toggle_task_current(&mut self) -> bool {
        let Some(edit) = toggle_task_edit(&self.source_text, &self.block_tree, self.focused_block)
        else {
            return false;
        };
        self.apply_text_edit(edit).is_ok()
    }

    /// Indents the focused `BulletOutliner` block by two spaces.
    pub fn indent_current(&mut self) -> bool {
        let Some(edit) = indent_block_edit(&self.block_tree, self.focused_block) else {
            return false;
        };
        self.apply_text_edit(edit).is_ok()
    }

    /// Outdents the focused `BulletOutliner` block by up to two spaces.
    pub fn outdent_current(&mut self) -> bool {
        let Some(edit) =
            outdent_block_edit(&self.source_text, &self.block_tree, self.focused_block)
        else {
            return false;
        };
        self.apply_text_edit(edit).is_ok()
    }

    /// Activates the TUI outliner from a validated `SrxRefUri::Note` jump target.
    pub fn open_note_ref(&mut self, uri: &srx_kit::SrxRefUri) -> Result<String, String> {
        let srx_kit::SrxRefUri::Note { page, block_id } = uri else {
            return Err("tui outliner accepts only srx-ref://note/ targets".to_owned());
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
        self.active_rel_path = rel_path.clone();
        self.active_slug = rel_path
            .rsplit('/')
            .next()
            .unwrap_or(&rel_path)
            .strip_suffix(".md")
            .unwrap_or(&rel_path)
            .to_ascii_lowercase();
        if let Some(target_id) = block_id.as_deref()
            && let Some(idx) = self
                .block_tree
                .blocks
                .iter()
                .position(|b| b.explicit_uuid.as_deref() == Some(target_id))
        {
            self.focused_block = idx;
        }
        self.status_banner = Some(match block_id.as_deref() {
            Some(id) => format!("Opened {rel_path}#{id}"),
            None => format!("Opened {rel_path}"),
        });
        Ok(rel_path)
    }
}

fn spans_to_plain(spans: &[InlineSpan]) -> String {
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
            InlineSpan::EmbedCode(s) => out.push_str(&format!("[embed-code: {s}]")),
            InlineSpan::EmbedThread(s) => out.push_str(&format!("[embed-thread: {s}]")),
            InlineSpan::EmbedTerminal(s) => out.push_str(&format!("[embed-terminal: {s}]")),
        }
    }
    out
}

fn build_sidebar_lines(state: &TuiOutlinerState) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        format!("BlockStack ({})", state.block_stack.refs.len()),
        Style::default().add_modifier(Modifier::BOLD),
    )));
    if state.block_stack.refs.is_empty() {
        lines.push(Line::from("  (empty)"));
    } else {
        for item in state.block_stack.refs.iter().take(12) {
            lines.push(Line::from(format!(
                "  • {} — {}",
                item.title, item.preview_redacted
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Neighbors (1-2 hops)",
        Style::default().add_modifier(Modifier::BOLD),
    )));
    if let Some(model) = &state.neighbors {
        for node in model.nodes.iter().take(12) {
            lines.push(Line::from(format!("  h{} {}", node.hop, node.title)));
        }
    } else {
        lines.push(Line::from("  (dormant)"));
    }
    if !state.backlinks.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Backlinks ({})", state.backlinks.len()),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        for hit in state.backlinks.iter().take(8) {
            lines.push(Line::from(format!("  ← {}", hit.src_slug)));
        }
    }
    lines
}

/// Renders the peer Outliner view inside `area`.
pub fn render_outliner_pane(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let state = &app.outliner;
    let ascii_only = app.output_cap == OutputCapability::NoColor;
    match state.view_mode {
        TuiOutlinerViewMode::Srs => {
            let mut lines = Vec::new();
            if state.srs_cards.is_empty() {
                lines.push(Line::from("No #card items due."));
            } else {
                for card in state.srs_cards.iter().take(20) {
                    lines.push(Line::from(format!(
                        "• [{}] ease={}bp int={}d — {}",
                        card.slug, card.ease_bp, card.interval_days, card.prompt_redacted
                    )));
                }
            }
            lines.push(Line::from(""));
            lines.push(Line::from(
                "1:Again 2:Hard 3:Good 4:Easy | /outliner | /graph | Esc:Back",
            ));
            let widget = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(format!(" SRS Review Queue (due {}) ", state.srs_due_total))
                        .borders(Borders::ALL)
                        .border_type(crate::render::tui_border_type_for_morph(
                            app.morph_slider.active_profile,
                            true,
                            ascii_only,
                        )),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(widget, area);
            return;
        }
        TuiOutlinerViewMode::Graph => {
            let mut lines = Vec::new();
            let title = if let Some(layout) = &state.graph_layout {
                for node in layout.nodes.iter().take(20) {
                    lines.push(Line::from(format!(
                        "• {} ({}) deg={} [{}, {}] bp",
                        node.title, node.slug, node.degree, node.x_bp, node.y_bp
                    )));
                }
                for edge in layout.edges.iter().take(12) {
                    if let (Some(src), Some(dst)) = (
                        layout.nodes.get(usize::from(edge.src_idx)),
                        layout.nodes.get(usize::from(edge.dst_idx)),
                    ) {
                        lines.push(Line::from(format!("  {} -> {}", src.slug, dst.slug)));
                    }
                }
                format!(
                    " Knowledge Graph ({} nodes, {} edges) ",
                    layout.nodes.len(),
                    layout.edges.len()
                )
            } else {
                lines.push(Line::from(
                    "Graph layout dormant. Run srx notes graph to populate.",
                ));
                " Knowledge Graph (dormant) ".to_owned()
            };
            lines.push(Line::from(""));
            lines.push(Line::from("/outliner | /srs | Esc:Back"));
            let widget = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(title)
                        .borders(Borders::ALL)
                        .border_type(crate::render::tui_border_type_for_morph(
                            app.morph_slider.active_profile,
                            true,
                            ascii_only,
                        )),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(widget, area);
            return;
        }
        TuiOutlinerViewMode::Outliner => {}
    }

    let wide = area.width >= TUI_OUTLINER_SIDEBAR_MIN_COLS;
    let (main_area, sidebar_area) = if wide {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
            .split(area);
        (cols[0], Some(cols[1]))
    } else {
        (area, None)
    };

    let grammar = match state.block_tree.grammar {
        DocumentGrammar::BulletOutliner => "Bullet",
        DocumentGrammar::ProseSections => "Prose",
        DocumentGrammar::OrgOutliner => "Org",
    };
    let title = format!(
        " Outliner: {} [{} | {}] ",
        if state.active_rel_path.is_empty() {
            "empty"
        } else {
            &state.active_rel_path
        },
        grammar,
        if state.raw_mode { "Raw" } else { "Live" }
    );

    let mut lines: Vec<Line<'static>> = Vec::new();
    if let Some(banner) = &state.status_banner {
        lines.push(Line::from(Span::styled(
            banner.clone(),
            Style::default().add_modifier(Modifier::BOLD),
        )));
    }
    if state.block_tree.blocks.is_empty() {
        lines.push(Line::from("Empty page. Press Esc to return."));
    } else {
        let mut hidden_below_depth: Option<u16> = None;
        for (idx, block) in state.block_tree.blocks.iter().enumerate() {
            if let Some(d) = hidden_below_depth {
                if block.depth > d {
                    continue;
                }
                hidden_below_depth = None;
            }
            let collapsed = state.collapsed.contains(&idx);
            if collapsed {
                hidden_below_depth = Some(block.depth);
            }
            let focused = idx == state.focused_block;
            let text =
                match live_preview_for_block(&state.source_text, block, focused, state.raw_mode) {
                    BlockPreview::Raw(s) => s.to_owned(),
                    BlockPreview::Rendered(spans) => spans_to_plain(spans),
                };
            let indent = "  ".repeat(usize::from(block.depth.min(6)));
            let marker = if collapsed { "▸" } else { "•" };
            let prefix = if focused { "> " } else { "  " };
            let style = if focused {
                Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
            } else {
                Style::default()
            };
            lines.push(Line::from(Span::styled(
                format!("{prefix}{indent}{marker} {text}"),
                style,
            )));
            for prop in &block.properties {
                lines.push(Line::from(format!(
                    "    {indent}[{}: {}]",
                    prop.key, prop.value
                )));
            }
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(
        "j/k:Move Tab/S-Tab:Indent Space:Task Enter:Fold r:Raw b:Stack Esc:Back",
    ));

    let main_widget = Paragraph::new(lines)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_type(crate::render::tui_border_type_for_morph(
                    app.morph_slider.active_profile,
                    !state.block_stack_modal_open,
                    ascii_only,
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(main_widget, main_area);

    if let Some(sb) = sidebar_area {
        let sb_widget = Paragraph::new(build_sidebar_lines(state))
            .block(
                Block::default()
                    .title(" BlockStack & Neighbors ")
                    .borders(Borders::ALL)
                    .border_type(crate::render::tui_border_type_for_morph(
                        app.morph_slider.active_profile,
                        false,
                        ascii_only,
                    )),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(sb_widget, sb);
    } else if state.block_stack_modal_open {
        let modal_w = area.width.saturating_sub(6).max(20);
        let modal_h = area.height.saturating_sub(4).max(8);
        let modal_area = Rect {
            x: area.x + area.width.saturating_sub(modal_w) / 2,
            y: area.y + area.height.saturating_sub(modal_h) / 2,
            width: modal_w,
            height: modal_h,
        };
        frame.render_widget(Clear, modal_area);
        let modal_widget = Paragraph::new(build_sidebar_lines(state))
            .block(
                Block::default()
                    .title(" BlockStack & Neighbors (b/Esc close) ")
                    .borders(Borders::ALL)
                    .border_type(crate::render::tui_border_type_for_morph(
                        app.morph_slider.active_profile,
                        true,
                        ascii_only,
                    )),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(modal_widget, modal_area);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use srx_editor::ByteOffset;

    fn render_text(app: &TuiApp, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("term: {e}"));
        terminal
            .draw(|f| render_outliner_pane(f, f.area(), app))
            .unwrap_or_else(|e| panic!("draw: {e}"));
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                if let Some(cell) = buf.cell((x, y)) {
                    out.push_str(cell.symbol());
                }
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_side_by_side_at_120x36_and_modal_at_80x24() {
        let mut app = TuiApp::new();
        app.outliner.active = true;
        app.outliner.load_document(
            "journals/2026_12_26.md",
            "- TODO Ship TUI outliner #core\n  - Nested note\n  owner:: dev\n",
        );
        app.outliner.block_stack.push_dedup(srx_kit::BlockStackRef {
            slug: "spec".to_owned(),
            rel_path: "pages/Spec.md".to_owned(),
            ord: 0,
            explicit_uuid: None,
            title: "Spec".to_owned(),
            preview_redacted: "Pinned ref".to_owned(),
        });

        let wide = render_text(&app, 120, 36);
        assert!(wide.contains("Outliner: journals/2026_12_26.md"));
        assert!(wide.contains("BlockStack & Neighbors"));
        assert!(wide.contains("Spec"));

        let narrow_closed = render_text(&app, 80, 24);
        assert!(narrow_closed.contains("Outliner: journals/2026_12_26.md"));
        assert!(!narrow_closed.contains("b/Esc close"));

        app.outliner.toggle_block_stack_modal();
        let narrow_open = render_text(&app, 80, 24);
        assert!(narrow_open.contains("b/Esc close"));
        assert!(narrow_open.contains("Pinned ref"));
    }

    #[test]
    fn task_toggle_indent_outdent_and_secret_pause_work() {
        let mut st = TuiOutlinerState::default();
        st.load_document("journals/today.md", "- TODO Write tests\n");
        assert!(st.toggle_task_current());
        assert!(st.source_text.contains("DONE") || st.source_text.contains("DOING"));
        assert!(st.indent_current());
        assert!(st.source_text.starts_with("  - "));
        assert!(st.outdent_current());
        assert!(st.source_text.starts_with("- "));

        let before = st.source_text.clone();
        let err = st.apply_text_edit(TextEdit {
            range: ByteOffset(0)..ByteOffset(0),
            replacement: "ghp_1234567890abcdef1234567890abcdef1234 ".to_owned(),
        });
        assert!(err.is_err());
        assert!(st.status_banner.is_some());
        assert_eq!(st.source_text, before);
    }

    #[test]
    fn outliner_borders_morph_between_rounded_and_plain() {
        let mut app = TuiApp::new();
        app.outliner.active = true;
        app.outliner
            .load_document("journals/morph.md", "- TODO Check border morph\n");

        app.morph_slider.active_profile = srx_proto::FidelityProfile::Optical;
        app.output_cap = OutputCapability::TrueColor;
        let full = render_text(&app, 120, 30);
        assert!(
            full.contains('╭'),
            "expected rounded corners for F5 Optical"
        );

        app.output_cap = OutputCapability::NoColor;
        let nocolor = render_text(&app, 120, 30);
        assert!(
            nocolor.contains('┌'),
            "expected plain corners for NoColor ASCII mode"
        );
        assert!(
            !nocolor.contains('╭'),
            "did not expect rounded corners in NoColor mode"
        );

        app.output_cap = OutputCapability::TrueColor;
        app.morph_slider.active_profile = srx_proto::FidelityProfile::Flat;
        let flat = render_text(&app, 120, 30);
        assert!(
            flat.contains('┌'),
            "expected plain corners for F2 Flat profile"
        );
        assert!(
            !flat.contains('╭'),
            "did not expect rounded corners for F2 Flat profile"
        );

        app.morph_slider.active_profile = srx_proto::FidelityProfile::Optical;
        app.outliner.toggle_block_stack_modal();
        let modal_full = render_text(&app, 80, 24);
        assert!(
            modal_full.contains('╭'),
            "expected rounded corners for F5 modal"
        );
    }

    #[test]
    fn open_note_ref_activates_tui_outliner_and_rejects_other_variants() {
        let mut st = TuiOutlinerState::default();
        assert!(!st.active);
        let note = srx_kit::SrxRefUri::Note {
            page: "journals/2026_12_26".to_owned(),
            block_id: Some("b-9".to_owned()),
        };
        let rel = st
            .open_note_ref(&note)
            .unwrap_or_else(|e| panic!("tui note ref failed: {e}"));
        assert_eq!(rel, "journals/2026_12_26.md");
        assert!(st.active);
        assert_eq!(st.active_slug, "2026_12_26");
        assert_eq!(
            st.status_banner.as_deref(),
            Some("Opened journals/2026_12_26.md#b-9")
        );

        let pty = srx_kit::SrxRefUri::Pty {
            session_id: "pty-1".to_owned(),
        };
        assert!(st.open_note_ref(&pty).is_err());
    }

    #[test]
    fn tui_outliner_switches_between_srs_and_graph_modes() {
        let mut st = TuiOutlinerState::default();
        assert_eq!(st.view_mode, TuiOutlinerViewMode::Outliner);
        st.view_mode = TuiOutlinerViewMode::Srs;
        assert_eq!(st.view_mode, TuiOutlinerViewMode::Srs);
        st.view_mode = TuiOutlinerViewMode::Graph;
        assert_eq!(st.view_mode, TuiOutlinerViewMode::Graph);
    }

    #[test]
    fn renders_srs_and_graph_views_at_80x24_and_120x30() {
        let mut app = TuiApp::new();
        app.outliner.active = true;
        app.outliner.view_mode = TuiOutlinerViewMode::Srs;
        app.outliner.srs_due_total = 1;
        app.outliner.srs_cards = vec![srx_proto::SrsCardEntry {
            block_id: 7,
            slug: "sm2".to_owned(),
            rel_path: "pages/sm2.md".to_owned(),
            ord: 0,
            prompt_redacted: "Define ease factor".to_owned(),
            ease_bp: 2500,
            interval_days: 6,
            repetitions: 2,
            lapses: 0,
            due_epoch_s: 1_700_000_000,
            last_rating: None,
        }];
        let srs_80 = render_text(&app, 80, 24);
        assert!(srs_80.contains("SRS Review Queue (due 1)"));
        assert!(srs_80.contains("Define ease factor"));
        assert!(srs_80.contains("1:Again 2:Hard 3:Good 4:Easy"));

        app.outliner.view_mode = TuiOutlinerViewMode::Graph;
        app.outliner.graph_layout = Some(srx_proto::GraphForceLayoutResp {
            graph_rev: 3,
            iterations_run: 20,
            truncated: false,
            nodes: vec![
                srx_proto::GraphLayoutNode {
                    slug: "alpha".to_owned(),
                    title: "Alpha".to_owned(),
                    grammar: 0,
                    degree: 1,
                    x_bp: 1000,
                    y_bp: 2000,
                },
                srx_proto::GraphLayoutNode {
                    slug: "beta".to_owned(),
                    title: "Beta".to_owned(),
                    grammar: 1,
                    degree: 1,
                    x_bp: 8000,
                    y_bp: 7000,
                },
            ],
            edges: vec![srx_proto::GraphLayoutEdge {
                src_idx: 0,
                dst_idx: 1,
                kind: "page".to_owned(),
            }],
        });
        let graph_120 = render_text(&app, 120, 30);
        assert!(graph_120.contains("Knowledge Graph (2 nodes, 1 edges)"));
        assert!(graph_120.contains("Alpha (alpha)"));
        assert!(graph_120.contains("alpha -> beta"));
    }
}
