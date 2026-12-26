//! Unconditional `wasm32`-clean Outliner DTOs and view models (zero `srx-editor` linkage).

use serde::{Deserialize, Serialize};
use srx_proto::{GraphForceLayoutResp, GraphNeighborsResp};

/// Maximum references retained in the `BlockStack` right-drawer stack.
pub const MAX_BLOCK_STACK_REFS: usize = 32;

/// Action requested through a cross-surface `OutlinerFrameRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutlinerFrameAction {
    OpenJournal,
    OpenPage,
    Query,
    Backlinks,
    Neighbors,
    AppendBlock,
    PatchBlock,
}

/// Cross-surface Outliner request DTO (`srx-web`, `srx-mobile`, `srx-ui`, `srx-tui`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerFrameRequest {
    pub vault_root: String,
    pub action: OutlinerFrameAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_expr: Option<String>,
    #[serde(default)]
    pub include_unlinked: bool,
    #[serde(default)]
    pub depth: u8,
    #[serde(default)]
    pub limit: u32,
}

/// Cross-surface Outliner summary response DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerFrameResponse {
    pub graph_rev: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    pub blocks_rendered: u32,
    pub backlink_count: u32,
    pub neighbor_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// One pinned reference card inside `ToolId::BlockStack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockStackRef {
    pub slug: String,
    pub rel_path: String,
    pub ord: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_uuid: Option<String>,
    pub title: String,
    pub preview_redacted: String,
}

/// Ordered, deduplicated `BlockStack` drawer state bounded by [`MAX_BLOCK_STACK_REFS`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockStackState {
    pub refs: Vec<BlockStackRef>,
}

impl BlockStackState {
    /// Creates an empty `BlockStack` state.
    pub const fn new() -> Self {
        Self { refs: Vec::new() }
    }

    /// Inserts `item` at the top, deduplicating by `(slug, ord)` and capping length.
    pub fn push_dedup(&mut self, item: BlockStackRef) {
        self.refs
            .retain(|r| !(r.slug == item.slug && r.ord == item.ord));
        self.refs.insert(0, item);
        if self.refs.len() > MAX_BLOCK_STACK_REFS {
            self.refs.truncate(MAX_BLOCK_STACK_REFS);
        }
    }

    /// Removes the card at `idx` if present.
    pub fn remove(&mut self, idx: usize) -> Option<BlockStackRef> {
        if idx < self.refs.len() {
            Some(self.refs.remove(idx))
        } else {
            None
        }
    }

    /// Moves card `idx` one slot closer to the top.
    pub fn move_up(&mut self, idx: usize) -> bool {
        if idx > 0 && idx < self.refs.len() {
            self.refs.swap(idx, idx - 1);
            true
        } else {
            false
        }
    }

    /// Moves card `idx` one slot closer to the bottom.
    pub fn move_down(&mut self, idx: usize) -> bool {
        if idx + 1 < self.refs.len() {
            self.refs.swap(idx, idx + 1);
            true
        } else {
            false
        }
    }
}

/// One node rendered inside the 1–2 hop neighbor explorer tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeighborTreeNode {
    pub slug: String,
    pub title: String,
    pub hop: u8,
    pub grammar: u8,
}

/// One directed edge rendered inside the 1–2 hop neighbor explorer tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeighborTreeEdge {
    pub src_slug: String,
    pub dst_slug: String,
    pub kind: String,
}

/// Cross-surface 1–2 hop neighbor explorer tree model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeighborTreeModel {
    pub center_slug: String,
    pub max_depth: u8,
    pub nodes: Vec<NeighborTreeNode>,
    pub edges: Vec<NeighborTreeEdge>,
    pub truncated: bool,
}

impl NeighborTreeModel {
    /// Converts a daemon `GraphNeighborsResp` into a surface-ready tree model.
    pub fn from_proto(
        resp: &GraphNeighborsResp,
        center_slug: impl Into<String>,
        max_depth: u8,
    ) -> Self {
        Self {
            center_slug: center_slug.into(),
            max_depth: max_depth.clamp(1, 2),
            nodes: resp
                .nodes
                .iter()
                .map(|n| NeighborTreeNode {
                    slug: n.slug.clone(),
                    title: n.title.clone(),
                    hop: n.hop,
                    grammar: n.grammar,
                })
                .collect(),
            edges: resp
                .edges
                .iter()
                .map(|e| NeighborTreeEdge {
                    src_slug: e.src_slug.clone(),
                    dst_slug: e.dst_slug.clone(),
                    kind: e.kind.clone(),
                })
                .collect(),
            truncated: resp.has_more,
        }
    }
}

/// Cross-surface summary metrics for an SRS `#card` review deck (`FF-234`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrsDeckSummary {
    pub due_total: u64,
    pub shown_count: u32,
    pub has_more: bool,
    pub lapsed_count: u32,
}

/// Escapes untrusted text for safe inline SVG emission (`0 B JS`, zero HTML/XML injection).
fn escape_svg_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_control() {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a deterministic `0 B JS` escaped SVG from a `GraphForceLayoutResp` (`FF-235`).
pub fn render_force_graph_svg(layout: &GraphForceLayoutResp, width: u32, height: u32) -> String {
    use std::fmt::Write;

    let w = width.clamp(120, 4_096);
    let h = height.clamp(120, 4_096);
    let pad = 24u32;
    let span_w = w.saturating_sub(pad.saturating_mul(2)).max(1);
    let span_h = h.saturating_sub(pad.saturating_mul(2)).max(1);

    let map_x = |x_bp: u16| -> u32 {
        let clamped = u32::from(x_bp.min(10_000));
        pad + (clamped.saturating_mul(span_w)) / 10_000
    };
    let map_y = |y_bp: u16| -> u32 {
        let clamped = u32::from(y_bp.min(10_000));
        pad + (clamped.saturating_mul(span_h)) / 10_000
    };

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"Sharbh knowledge graph\">"
    );
    let _ = writeln!(
        svg,
        "<rect width=\"{w}\" height=\"{h}\" fill=\"#0f1117\" />"
    );

    for edge in &layout.edges {
        if let (Some(src), Some(dst)) = (
            layout.nodes.get(usize::from(edge.src_idx)),
            layout.nodes.get(usize::from(edge.dst_idx)),
        ) {
            let x1 = map_x(src.x_bp);
            let y1 = map_y(src.y_bp);
            let x2 = map_x(dst.x_bp);
            let y2 = map_y(dst.y_bp);
            let _ = writeln!(
                svg,
                "<line x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\" stroke=\"#4b5563\" stroke-width=\"1.2\" />"
            );
        }
    }

    for node in &layout.nodes {
        let cx = map_x(node.x_bp);
        let cy = map_y(node.y_bp);
        let radius = 6u32.saturating_add(node.degree.min(10));
        let fill = match node.grammar {
            2 => "#f59e0b",
            1 => "#38bdf8",
            _ => "#a78bfa",
        };
        let label = escape_svg_text(&node.title);
        let slug = escape_svg_text(&node.slug);
        let _ = writeln!(
            svg,
            "<g data-slug=\"{slug}\"><circle cx=\"{cx}\" cy=\"{cy}\" r=\"{radius}\" fill=\"{fill}\" /><text x=\"{}\" y=\"{}\" fill=\"#e5e7eb\" font-size=\"11\" font-family=\"ui-sans-serif,system-ui,sans-serif\">{label}</text></g>",
            cx.saturating_add(radius).saturating_add(4),
            cy.saturating_add(4),
        );
    }

    svg.push_str("</svg>\n");
    svg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outliner_dtos_round_trip_and_deny_unknown_fields() {
        let req = OutlinerFrameRequest {
            vault_root: "/vault".to_owned(),
            action: OutlinerFrameAction::Query,
            target: None,
            query_expr: Some("{{query (task TODO)}}".to_owned()),
            include_unlinked: false,
            depth: 1,
            limit: 50,
        };
        let encoded = serde_json::to_string(&req).unwrap_or_default();
        assert!(!encoded.contains("target"));
        assert_eq!(
            serde_json::from_str::<OutlinerFrameRequest>(&encoded).ok(),
            Some(req)
        );
        let bad = r#"{"vault_root":"/v","action":"open_journal","extra":1}"#;
        assert!(serde_json::from_str::<OutlinerFrameRequest>(bad).is_err());

        let resp = OutlinerFrameResponse {
            graph_rev: 9,
            active_slug: Some("daily".to_owned()),
            rel_path: Some("journals/2026_12_26.md".to_owned()),
            blocks_rendered: 12,
            backlink_count: 3,
            neighbor_count: 4,
            diagnostic: None,
        };
        let resp_json = serde_json::to_string(&resp).unwrap_or_default();
        assert_eq!(
            serde_json::from_str::<OutlinerFrameResponse>(&resp_json).ok(),
            Some(resp)
        );
    }

    #[test]
    fn block_stack_state_deduplicates_reorders_and_bounds() {
        let mut stack = BlockStackState::new();
        for idx in 0..(MAX_BLOCK_STACK_REFS + 5) {
            stack.push_dedup(BlockStackRef {
                slug: format!("p{idx}"),
                rel_path: format!("pages/p{idx}.md"),
                ord: 0,
                explicit_uuid: None,
                title: format!("Page {idx}"),
                preview_redacted: "body".to_owned(),
            });
        }
        assert_eq!(stack.refs.len(), MAX_BLOCK_STACK_REFS);
        assert_eq!(stack.refs[0].slug, format!("p{}", MAX_BLOCK_STACK_REFS + 4));

        let dup = stack.refs[3].clone();
        let dup_slug = dup.slug.clone();
        stack.push_dedup(dup);
        assert_eq!(stack.refs.len(), MAX_BLOCK_STACK_REFS);
        assert_eq!(stack.refs[0].slug, dup_slug);

        assert!(stack.move_down(0));
        assert_eq!(stack.refs[1].slug, dup_slug);
        assert!(stack.move_up(1));
        assert_eq!(stack.refs[0].slug, dup_slug);
        assert!(stack.remove(0).is_some());
        assert_eq!(stack.refs.len(), MAX_BLOCK_STACK_REFS - 1);
    }

    #[test]
    fn render_force_graph_svg_escapes_untrusted_labels_and_emits_zero_js() {
        let layout = GraphForceLayoutResp {
            graph_rev: 3,
            iterations_run: 40,
            truncated: false,
            nodes: vec![
                srx_proto::GraphLayoutNode {
                    slug: "a\" onload=\"alert(1)".to_owned(),
                    title: "<script>alert('xss')</script> & more".to_owned(),
                    grammar: 1,
                    degree: 2,
                    x_bp: 1_000,
                    y_bp: 2_000,
                },
                srx_proto::GraphLayoutNode {
                    slug: "b".to_owned(),
                    title: "Beta".to_owned(),
                    grammar: 2,
                    degree: 1,
                    x_bp: 8_000,
                    y_bp: 7_500,
                },
            ],
            edges: vec![srx_proto::GraphLayoutEdge {
                src_idx: 0,
                dst_idx: 1,
                kind: "page".to_owned(),
            }],
        };

        let svg = render_force_graph_svg(&layout, 640, 480);
        assert!(svg.starts_with("<svg "));
        assert!(svg.ends_with("</svg>\n"));
        assert!(!svg.contains("<script>"));
        assert!(!svg.contains("onload=\"alert"));
        assert!(svg.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt; &amp; more"));
        assert!(svg.contains("a&quot; onload=&quot;alert(1)"));
        assert!(svg.contains("<line "));
        assert!(svg.contains("<circle "));
    }
}
