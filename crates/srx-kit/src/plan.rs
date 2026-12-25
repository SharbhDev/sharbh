//! `PlanBoardModel`, deterministic DAG layout, and Mermaid sanitizer (`VER-SURF-60`).

use crate::SurfaceError;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Hard node cap for lean `plan/` DAG rendering (`specs/surfaces.md` Section 6.7).
pub const MAX_PLAN_DAG_NODES: usize = 250;
/// Hard edge cap for parsed Mermaid DAG flowcharts.
pub const MAX_PLAN_DAG_EDGES: usize = 1_024;
/// Hard byte cap for Mermaid DAG source (`32 KiB`).
pub const MAX_PLAN_DAG_BYTES: usize = 32 * 1024;

/// One task node inside [`PlanBoardModel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanNode {
    pub id: String,
    pub label: String,
    pub epic: String,
    pub status: String,
}

/// Directed dependency edge inside [`PlanBoardModel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanEdge {
    pub from: String,
    pub to: String,
    pub cycle_conflict: bool,
}

/// Deterministic layer/column coordinate assigned to one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaidOutNode {
    pub id: String,
    pub layer: usize,
    pub order: usize,
}

/// Cached layout output keyed by `(topology_digest, direction_lr, collapsed_epics_hash)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanDagLayout {
    pub cache_key: ([u8; 32], bool, [u8; 32]),
    pub nodes: Vec<LaidOutNode>,
    pub cycle_edges: usize,
    pub auto_collapsed: bool,
}

/// Pan/zoom viewport bounds in canvas coordinates (`zoom_bps`: `10_000 = 1.0x`, `FF-129`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanViewport {
    pub pan_x: i32,
    pub pan_y: i32,
    pub zoom_bps: u16,
    pub width: u32,
    pub height: u32,
}

impl Default for PlanViewport {
    fn default() -> Self {
        Self {
            pan_x: 0,
            pan_y: 0,
            zoom_bps: 10_000,
            width: 1280,
            height: 720,
        }
    }
}

/// Screen-space bounding rectangle for one laid-out DAG node (`FF-129`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanNodeRect {
    pub id: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub layer: usize,
    pub order: usize,
    pub status: String,
    pub epic: String,
    pub label: String,
}

/// Integer canvas point along an orthogonal Manhattan edge route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManhattanPoint {
    pub x: i32,
    pub y: i32,
}

/// Orthogonal Manhattan-routed dependency edge (`FF-129`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedPlanEdge {
    pub from: String,
    pub to: String,
    pub waypoints: Vec<ManhattanPoint>,
    pub cycle_conflict: bool,
}

/// Frustum-culled slice of the Plan DAG canvas ready for `PartView` paint (`FF-129`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisiblePlanFrame {
    pub visible_nodes: Vec<PlanNodeRect>,
    pub visible_edges: Vec<RoutedPlanEdge>,
    pub total_nodes: usize,
    pub culled_nodes: usize,
    pub auto_collapsed: bool,
}

/// Canonical Kanban column identifiers (`FF-129`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KanbanColumnKind {
    Todo,
    InProgress,
    Blocked,
    Done,
}

/// Four-column headless Kanban projection over [`PlanBoardModel`] (`FF-129`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KanbanBoardView {
    pub todo: Vec<PlanNode>,
    pub in_progress: Vec<PlanNode>,
    pub blocked: Vec<PlanNode>,
    pub done: Vec<PlanNode>,
}

/// Headless Kanban and task DAG model (`VER-SURF-60`).
#[derive(Debug, Default)]
pub struct PlanBoardModel {
    pub nodes: Vec<PlanNode>,
    pub edges: Vec<PlanEdge>,
    cached: Option<PlanDagLayout>,
}

impl PlanBoardModel {
    /// Creates an empty plan board.
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes a deterministic Sugiyama-style layered layout with cycle detection.
    pub fn compute_layout(
        &mut self,
        direction_lr: bool,
        collapsed_epics: &[String],
    ) -> PlanDagLayout {
        let key = (
            self.topology_digest(),
            direction_lr,
            hash_strings(collapsed_epics),
        );
        if let Some(cached) = &self.cached
            && cached.cache_key == key
        {
            return cached.clone();
        }

        let auto_collapsed = self.nodes.len() > MAX_PLAN_DAG_NODES;
        let mut layers: BTreeMap<String, usize> =
            self.nodes.iter().map(|n| (n.id.clone(), 0usize)).collect();

        // Bounded longest-path layering detects cycles without infinite loops.
        let max_iters = self.nodes.len().clamp(1, MAX_PLAN_DAG_NODES);
        for _ in 0..max_iters {
            let mut changed = false;
            for edge in &self.edges {
                let Some(from_layer) = layers.get(&edge.from).copied() else {
                    continue;
                };
                if let Some(to_layer) = layers.get_mut(&edge.to)
                    && from_layer + 1 > *to_layer
                    && from_layer + 1 < max_iters + 1
                {
                    *to_layer = from_layer + 1;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        let mut cycle_edges = 0usize;
        for edge in &mut self.edges {
            let (Some(from_l), Some(to_l)) = (
                layers.get(&edge.from).copied(),
                layers.get(&edge.to).copied(),
            ) else {
                edge.cycle_conflict = false;
                continue;
            };
            if edge.from == edge.to || from_l >= to_l {
                edge.cycle_conflict = true;
                cycle_edges += 1;
            } else {
                edge.cycle_conflict = false;
            }
        }

        let mut per_layer_counts: BTreeMap<usize, usize> = BTreeMap::new();
        let mut laid_out = Vec::with_capacity(self.nodes.len());
        for node in &self.nodes {
            let layer = layers.get(&node.id).copied().unwrap_or(0);
            let order = per_layer_counts.entry(layer).or_insert(0);
            laid_out.push(LaidOutNode {
                id: node.id.clone(),
                layer,
                order: *order,
            });
            *order += 1;
        }

        let layout = PlanDagLayout {
            cache_key: key,
            nodes: laid_out,
            cycle_edges,
            auto_collapsed,
        };
        self.cached = Some(layout.clone());
        layout
    }

    /// Computes orthogonal Manhattan-routed edges and pixel bounding boxes for non-collapsed epics (`FF-129`).
    pub fn compute_manhattan_routes(
        &mut self,
        direction_lr: bool,
        collapsed_epics: &[String],
    ) -> (Vec<PlanNodeRect>, Vec<RoutedPlanEdge>) {
        const NODE_W: i32 = 180;
        const NODE_H: i32 = 64;
        const GAP_X: i32 = 48;
        const GAP_Y: i32 = 28;

        let layout = self.compute_layout(direction_lr, collapsed_epics);
        let mut node_map: BTreeMap<&str, &PlanNode> = BTreeMap::new();
        for node in &self.nodes {
            node_map.insert(node.id.as_str(), node);
        }

        let mut rects = Vec::with_capacity(layout.nodes.len());
        let mut rect_index: BTreeMap<String, usize> = BTreeMap::new();
        for laid in &layout.nodes {
            let Some(meta) = node_map.get(laid.id.as_str()).copied() else {
                continue;
            };
            if !meta.epic.is_empty() && collapsed_epics.iter().any(|e| e == &meta.epic) {
                continue;
            }
            let (col, row) = if direction_lr {
                (laid.layer as i32, laid.order as i32)
            } else {
                (laid.order as i32, laid.layer as i32)
            };
            let x = col.saturating_mul(NODE_W + GAP_X);
            let y = row.saturating_mul(NODE_H + GAP_Y);
            let idx = rects.len();
            rect_index.insert(meta.id.clone(), idx);
            rects.push(PlanNodeRect {
                id: meta.id.clone(),
                x,
                y,
                width: NODE_W,
                height: NODE_H,
                layer: laid.layer,
                order: laid.order,
                status: meta.status.clone(),
                epic: meta.epic.clone(),
                label: meta.label.clone(),
            });
        }

        let mut routed = Vec::with_capacity(self.edges.len());
        for edge in &self.edges {
            let (Some(&fi), Some(&ti)) = (rect_index.get(&edge.from), rect_index.get(&edge.to))
            else {
                continue;
            };
            let a = &rects[fi];
            let b = &rects[ti];
            let waypoints = if direction_lr {
                let start_x = a.x.saturating_add(a.width);
                let start_y = a.y.saturating_add(a.height / 2);
                let end_x = b.x;
                let end_y = b.y.saturating_add(b.height / 2);
                let mid_x = start_x.saturating_add(end_x.saturating_sub(start_x) / 2);
                vec![
                    ManhattanPoint {
                        x: start_x,
                        y: start_y,
                    },
                    ManhattanPoint {
                        x: mid_x,
                        y: start_y,
                    },
                    ManhattanPoint { x: mid_x, y: end_y },
                    ManhattanPoint { x: end_x, y: end_y },
                ]
            } else {
                let start_x = a.x.saturating_add(a.width / 2);
                let start_y = a.y.saturating_add(a.height);
                let end_x = b.x.saturating_add(b.width / 2);
                let end_y = b.y;
                let mid_y = start_y.saturating_add(end_y.saturating_sub(start_y) / 2);
                vec![
                    ManhattanPoint {
                        x: start_x,
                        y: start_y,
                    },
                    ManhattanPoint {
                        x: start_x,
                        y: mid_y,
                    },
                    ManhattanPoint { x: end_x, y: mid_y },
                    ManhattanPoint { x: end_x, y: end_y },
                ]
            };
            routed.push(RoutedPlanEdge {
                from: edge.from.clone(),
                to: edge.to.clone(),
                waypoints,
                cycle_conflict: edge.cycle_conflict,
            });
        }

        (rects, routed)
    }

    /// Performs deterministic AABB frustum culling for the interactive DAG canvas (`FF-129`).
    pub fn cull_viewport(
        &mut self,
        viewport: PlanViewport,
        direction_lr: bool,
        collapsed_epics: &[String],
    ) -> VisiblePlanFrame {
        let zoom = i64::from(viewport.zoom_bps.clamp(1_000, 40_000));
        let inv_w =
            (i64::from(viewport.width) * 10_000 / zoom).clamp(1, i64::from(i32::MAX)) as i32;
        let inv_h =
            (i64::from(viewport.height) * 10_000 / zoom).clamp(1, i64::from(i32::MAX)) as i32;
        let min_x = viewport.pan_x;
        let min_y = viewport.pan_y;
        let max_x = min_x.saturating_add(inv_w);
        let max_y = min_y.saturating_add(inv_h);

        let (rects, edges) = self.compute_manhattan_routes(direction_lr, collapsed_epics);
        let total_nodes = rects.len();
        let mut visible_nodes = Vec::new();
        let mut visible_ids: BTreeMap<String, ()> = BTreeMap::new();
        for rect in rects {
            let rx2 = rect.x.saturating_add(rect.width);
            let ry2 = rect.y.saturating_add(rect.height);
            let intersects = rect.x <= max_x && rx2 >= min_x && rect.y <= max_y && ry2 >= min_y;
            if intersects {
                visible_ids.insert(rect.id.clone(), ());
                visible_nodes.push(rect);
            }
        }
        let culled_nodes = total_nodes.saturating_sub(visible_nodes.len());
        let visible_edges = edges
            .into_iter()
            .filter(|e| visible_ids.contains_key(&e.from) || visible_ids.contains_key(&e.to))
            .collect();
        let auto_collapsed = self.nodes.len() > MAX_PLAN_DAG_NODES;

        VisiblePlanFrame {
            visible_nodes,
            visible_edges,
            total_nodes,
            culled_nodes,
            auto_collapsed,
        }
    }

    /// Groups plan nodes into four canonical Kanban columns (`FF-129`).
    pub fn kanban_view(&self) -> KanbanBoardView {
        let mut view = KanbanBoardView::default();
        for node in &self.nodes {
            match node.status.trim().to_ascii_lowercase().as_str() {
                "done" | "complete" | "completed" => view.done.push(node.clone()),
                "in-progress" | "in_progress" | "wip" | "active" => {
                    view.in_progress.push(node.clone());
                }
                "blocked" | "blk" | "failed" => view.blocked.push(node.clone()),
                _ => view.todo.push(node.clone()),
            }
        }
        view
    }

    fn topology_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update((self.nodes.len() as u64).to_le_bytes());
        for n in &self.nodes {
            hasher.update((n.id.len() as u64).to_le_bytes());
            hasher.update(n.id.as_bytes());
        }
        hasher.update((self.edges.len() as u64).to_le_bytes());
        for e in &self.edges {
            hasher.update((e.from.len() as u64).to_le_bytes());
            hasher.update(e.from.as_bytes());
            hasher.update((e.to.len() as u64).to_le_bytes());
            hasher.update(e.to.as_bytes());
        }
        let d = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }
}

/// Strips dangerous Mermaid directives (`click`, `href`, `%%{init}%%`, URLs, raw HTML) (`VER-SURF-60`).
pub fn sanitize_mermaid_block(raw: &str) -> Result<String, SurfaceError> {
    if raw.len() > MAX_PLAN_DAG_BYTES {
        return Err(SurfaceError::PlanCapExceeded {
            detail: format!("Mermaid block {} B exceeds 32 KiB", raw.len()),
        });
    }
    let mut kept = Vec::new();
    for line in raw.lines() {
        if line.chars().any(|c| {
            (c.is_control() && c != '\t')
                || crate::secret_compat::is_bidi_or_invisible_control(c)
                || matches!(c, '\u{E0000}'..='\u{E007F}')
        }) {
            continue;
        }
        let trimmed = line.trim();
        let blocked = is_dangerous_mermaid_segment(trimmed)
            || trimmed
                .split(';')
                .any(|seg| is_dangerous_mermaid_segment(seg.trim()));
        if blocked {
            continue;
        }
        kept.push(line);
    }
    Ok(kept.join("\n"))
}

fn strip_mermaid_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix("```mermaid") {
        let body = after_open
            .strip_prefix('\r')
            .unwrap_or(after_open)
            .strip_prefix('\n')
            .unwrap_or(after_open);
        if let Some(end) = body.rfind("```") {
            return body[..end].trim();
        }
        return body.trim();
    }
    if let Some(after_open) = trimmed.strip_prefix("```") {
        let body = after_open
            .strip_prefix('\r')
            .unwrap_or(after_open)
            .strip_prefix('\n')
            .unwrap_or(after_open);
        if let Some(end) = body.rfind("```") {
            return body[..end].trim();
        }
        return body.trim();
    }
    trimmed
}

fn extract_status_and_label(raw_label: &str) -> (String, String) {
    let trimmed = raw_label.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((tag, after)) = rest.split_once(']')
    {
        let status = tag.trim().to_ascii_lowercase();
        let label = after.trim();
        if !status.is_empty() {
            return (
                status,
                if label.is_empty() {
                    trimmed.to_owned()
                } else {
                    label.to_owned()
                },
            );
        }
    }
    ("todo".to_owned(), trimmed.to_owned())
}

fn parse_mermaid_node_token(raw_token: &str) -> Option<(String, Option<String>, Option<String>)> {
    let token = raw_token.trim().trim_end_matches(';').trim();
    if token.is_empty() {
        return None;
    }
    // Strip leading Mermaid edge label suffix like `|text|`.
    let token = if let Some(rest) = token.strip_prefix('|')
        && let Some((_, after)) = rest.split_once('|')
    {
        after.trim()
    } else {
        token
    };
    let (id_part, label_part) = if let Some(idx) = token.find('[') {
        let rest = &token[idx + 1..];
        let inner = rest.strip_suffix(']').unwrap_or(rest);
        let unquoted = inner
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or_else(|| inner.trim());
        (&token[..idx], Some(unquoted))
    } else if let Some(idx) = token.find('(') {
        let rest = &token[idx + 1..];
        let inner = rest.strip_suffix(')').unwrap_or(rest);
        let unquoted = inner
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or_else(|| inner.trim());
        (&token[..idx], Some(unquoted))
    } else {
        (token, None)
    };
    let id = id_part.trim().to_owned();
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    if let Some(lbl) = label_part {
        let (status, clean_label) = extract_status_and_label(lbl);
        let bounded_label = if clean_label.len() <= 256 {
            clean_label
        } else {
            let mut end = 256;
            while end > 0 && !clean_label.is_char_boundary(end) {
                end -= 1;
            }
            clean_label[..end].to_owned()
        };
        Some((id, Some(bounded_label), Some(status)))
    } else {
        Some((id, None, None))
    }
}

fn upsert_mermaid_node(
    nodes: &mut Vec<PlanNode>,
    index: &mut BTreeMap<String, usize>,
    id: String,
    label: Option<String>,
    status: Option<String>,
) {
    if let Some(&idx) = index.get(&id) {
        if let Some(existing) = nodes.get_mut(idx) {
            if let Some(lbl) = label {
                existing.label = lbl;
            }
            if let Some(st) = status {
                existing.status = st;
            }
        }
        return;
    }
    if nodes.len() >= MAX_PLAN_DAG_NODES {
        return;
    }
    let idx = nodes.len();
    nodes.push(PlanNode {
        id: id.clone(),
        label: label.unwrap_or_else(|| id.clone()),
        epic: String::new(),
        status: status.unwrap_or_else(|| "todo".to_owned()),
    });
    index.insert(id, idx);
}

fn find_mermaid_edge_op(line: &str) -> Option<(usize, usize)> {
    let mut in_quotes = false;
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes {
            if bytes[i..].starts_with(b"-.->") {
                return Some((i, 4));
            }
            if bytes[i..].starts_with(b"-->") || bytes[i..].starts_with(b"==>") {
                return Some((i, 3));
            }
        }
        i += 1;
    }
    None
}

/// Parses a sanitized Mermaid flowchart (raw or fenced) into a bounded [`PlanBoardModel`].
pub fn parse_mermaid_flowchart_to_board(raw: &str) -> Result<PlanBoardModel, SurfaceError> {
    if raw.len() > MAX_PLAN_DAG_BYTES {
        return Err(SurfaceError::PlanCapExceeded {
            detail: format!("Mermaid block {} B exceeds 32 KiB", raw.len()),
        });
    }
    let unfenced = strip_mermaid_fence(raw);
    let sanitized = sanitize_mermaid_block(unfenced)?;
    let mut nodes: Vec<PlanNode> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    let mut edges: Vec<PlanEdge> = Vec::new();

    for line in sanitized.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty()
            || trimmed.starts_with("%%")
            || lower.starts_with("flowchart ")
            || lower == "flowchart"
            || lower.starts_with("graph ")
            || lower == "graph"
            || lower.starts_with("subgraph ")
            || lower == "end"
            || lower.starts_with("direction ")
            || lower.starts_with("classdef ")
            || lower.starts_with("class ")
            || lower.starts_with("style ")
            || lower.starts_with("linkstyle ")
        {
            continue;
        }

        if let Some((pos, len)) = find_mermaid_edge_op(trimmed) {
            let lhs = trimmed[..pos].trim();
            let rhs = trimmed[pos + len..].trim();
            if let (Some((from_id, from_lbl, from_st)), Some((to_id, to_lbl, to_st))) =
                (parse_mermaid_node_token(lhs), parse_mermaid_node_token(rhs))
            {
                upsert_mermaid_node(&mut nodes, &mut index, from_id.clone(), from_lbl, from_st);
                upsert_mermaid_node(&mut nodes, &mut index, to_id.clone(), to_lbl, to_st);
                if index.contains_key(&from_id)
                    && index.contains_key(&to_id)
                    && edges.len() < MAX_PLAN_DAG_EDGES
                {
                    edges.push(PlanEdge {
                        from: from_id,
                        to: to_id,
                        cycle_conflict: false,
                    });
                }
            }
        } else if let Some((id, lbl, st)) = parse_mermaid_node_token(trimmed) {
            upsert_mermaid_node(&mut nodes, &mut index, id, lbl, st);
        }
    }

    Ok(PlanBoardModel {
        nodes,
        edges,
        cached: None,
    })
}

fn is_dangerous_mermaid_segment(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let stripped_arrows = segment
        .replace("-.->", "")
        .replace("-->", "")
        .replace("==>", "")
        .replace("->", "");
    lower == "click"
        || lower.starts_with("click ")
        || lower.starts_with("click\t")
        || compact.contains("%%{")
        || lower.contains("href")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("data:")
        || compact.contains("file:")
        || compact.contains("http://")
        || compact.contains("https://")
        || compact.contains("ftp://")
        || compact.contains("onerror=")
        || compact.contains("onload=")
        || compact.contains("url(")
        || compact.contains("expression(")
        || compact.contains("@import")
        || compact.contains("xlink:")
        || lower.contains("callback")
        || compact.contains("&#")
        || compact.contains("&lt;")
        || compact.contains("&gt;")
        || ((lower.starts_with("classdef")
            || lower.starts_with("style")
            || lower.starts_with("linkstyle"))
            && (lower.contains("http") || compact.contains("url(")))
        || segment.contains('<')
        || stripped_arrows.contains('>')
}

fn hash_strings(items: &[String]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update((items.len() as u64).to_le_bytes());
    for item in items {
        hasher.update((item.len() as u64).to_le_bytes());
        hasher.update(item.as_bytes());
    }
    let d = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Operator action on an interactive `PlanProposalBatch` diff review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalReviewAction {
    ApplyAll,
    SelectIndices(Vec<usize>),
    Discard,
}

/// Headless diff-review controller for `PlanProposalBatch` across TUI and Desktop surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanProposalReviewModel {
    pub batch: srx_proto::PlanProposalBatch,
    pub selected: Vec<bool>,
    pub cursor: usize,
    pub expanded_alias: Option<(String, String)>,
    pub declassification: Option<srx_proto::DeclassificationReceipt>,
}

impl PlanProposalReviewModel {
    /// Initializes review state with every proposal entry selected by default.
    pub fn new(
        batch: srx_proto::PlanProposalBatch,
        expanded_alias: Option<(String, String)>,
    ) -> Self {
        let count = batch.entries.len();
        Self {
            batch,
            selected: vec![true; count],
            cursor: 0,
            expanded_alias,
            declassification: None,
        }
    }

    /// Returns the number of currently selected proposal entries.
    pub fn selected_count(&self) -> usize {
        self.selected.iter().filter(|&&s| s).count()
    }

    /// Returns the total number of proposal entries.
    pub fn total_count(&self) -> usize {
        self.batch.entries.len()
    }

    /// Returns `true` when the entry at `index` is selected.
    pub fn is_selected(&self, index: usize) -> bool {
        self.selected.get(index).copied().unwrap_or(false)
    }

    /// Selects every proposal entry.
    pub fn select_all(&mut self) {
        self.selected.fill(true);
    }

    /// Clears selection on every proposal entry.
    pub fn clear_all(&mut self) {
        self.selected.fill(false);
    }

    /// Moves the keyboard cursor by `delta`, wrapping across `0..len`.
    pub fn move_cursor(&mut self, delta: isize) -> usize {
        let len = self.batch.entries.len();
        if len == 0 {
            self.cursor = 0;
            return 0;
        }
        let next = (self.cursor as isize + delta).rem_euclid(len as isize) as usize;
        self.cursor = next;
        next
    }

    /// Toggles selection at the current keyboard cursor and returns the new state.
    pub fn toggle_cursor(&mut self) -> bool {
        self.toggle_entry(self.cursor)
    }

    /// Formats a sanitized, single-line summary label for one proposal entry.
    pub fn entry_label(entry: &srx_proto::PlanProposalEntry) -> String {
        fn sanitize_inline(raw: &str, max_chars: usize) -> String {
            let clean: String = raw
                .chars()
                .filter(|c| {
                    !c.is_control()
                        && !crate::secret_compat::is_bidi_or_invisible_control(*c)
                        && !matches!(*c, '\u{E0000}'..='\u{E007F}')
                })
                .collect();
            let trimmed = clean.trim();
            if trimmed.chars().count() > max_chars {
                let mut out: String = trimmed.chars().take(max_chars).collect();
                out.push_str("...");
                out
            } else {
                trimmed.to_owned()
            }
        }

        fn short_item_id(id: srx_proto::PlanItemId) -> String {
            format!(
                "{:02x}{:02x}{:02x}{:02x}",
                id.0[0], id.0[1], id.0[2], id.0[3]
            )
        }

        match &entry.op {
            srx_proto::PlanOp::CreateTask {
                key, kind, title, ..
            } => {
                let kind_str = match kind {
                    srx_proto::PlanKind::Epic => "epic",
                    srx_proto::PlanKind::Task => "task",
                    srx_proto::PlanKind::Bug => "bug",
                    srx_proto::PlanKind::Chore => "chore",
                };
                format!(
                    "Create {kind_str} {}: {}",
                    sanitize_inline(key, 24),
                    sanitize_inline(title, 64)
                )
            }
            srx_proto::PlanOp::SetScalarField {
                id,
                field,
                value_json,
            } => {
                let field_str = match field {
                    srx_proto::PlanScalarField::Title => "title",
                    srx_proto::PlanScalarField::Status => "status",
                    srx_proto::PlanScalarField::Priority => "priority",
                    srx_proto::PlanScalarField::Epic => "epic",
                    srx_proto::PlanScalarField::Labels => "labels",
                };
                format!(
                    "Set {field_str} on {} = {}",
                    short_item_id(*id),
                    sanitize_inline(value_json, 40)
                )
            }
            srx_proto::PlanOp::AddDep { id, blocker } => {
                format!(
                    "Add dep {} -> {}",
                    short_item_id(*id),
                    short_item_id(*blocker)
                )
            }
            srx_proto::PlanOp::RemoveDep { id, blocker } => {
                format!(
                    "Remove dep {} -x {}",
                    short_item_id(*id),
                    short_item_id(*blocker)
                )
            }
            srx_proto::PlanOp::PatchBody { id, body_diff } => {
                format!("Patch body {} ({} B)", short_item_id(*id), body_diff.len())
            }
        }
    }

    /// Renders sanitized checklist lines with cursor marker and selection checkboxes.
    pub fn render_checklist_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .render_diff_summary()
            .lines()
            .map(str::to_owned)
            .collect();
        for (idx, entry) in self.batch.entries.iter().enumerate() {
            let marker = if idx == self.cursor { ">" } else { " " };
            let check = if self.is_selected(idx) { "x" } else { " " };
            lines.push(format!(
                "{marker} [{check}] {}. {}",
                idx + 1,
                Self::entry_label(entry)
            ));
        }
        lines
    }

    /// Toggles selection for `index` and returns the new selection state.
    pub fn toggle_entry(&mut self, index: usize) -> bool {
        if let Some(flag) = self.selected.get_mut(index) {
            *flag = !*flag;
            *flag
        } else {
            false
        }
    }

    /// Returns `true` when any proposal input originated from a tainted external scout.
    pub fn has_tainted_sources(&self) -> bool {
        !self.batch.tainted_sources.is_empty()
    }

    /// Returns `true` when tainted sources still require a [`srx_proto::DeclassificationReceipt`].
    pub fn requires_declassification(&self) -> bool {
        self.has_tainted_sources() && self.declassification.is_none()
    }

    /// Records operator confirmation for tainted external inputs.
    pub fn confirm_declassification(&mut self, receipt: srx_proto::DeclassificationReceipt) {
        self.declassification = Some(receipt);
    }

    /// Returns all currently selected proposal entries.
    pub fn selected_entries(&self) -> Vec<srx_proto::PlanProposalEntry> {
        self.batch
            .entries
            .iter()
            .zip(&self.selected)
            .filter_map(|(entry, &sel)| if sel { Some(entry.clone()) } else { None })
            .collect()
    }

    /// Builds a validated apply request, failing closed if declassification or re-hashing is missing.
    pub fn build_apply_request(
        &self,
        refreshed_batch: Option<srx_proto::PlanProposalBatch>,
    ) -> Result<srx_proto::PlanProposalApplyRequest, SurfaceError> {
        let selected_count = self.selected.iter().filter(|&&s| s).count();
        if selected_count == 0 {
            return Err(SurfaceError::Platform(
                "no proposal entries selected".to_owned(),
            ));
        }
        let all_selected = selected_count == self.selected.len();
        let batch = match refreshed_batch {
            Some(b) => {
                if b.entries.len() != selected_count {
                    return Err(SurfaceError::Platform(
                        "recomputed batch entry count does not match selection".to_owned(),
                    ));
                }
                if self
                    .batch
                    .tainted_sources
                    .iter()
                    .any(|src| !b.tainted_sources.contains(src))
                {
                    return Err(SurfaceError::Platform(
                        "recomputed batch dropped tainted_sources".to_owned(),
                    ));
                }
                b
            }
            None if all_selected => self.batch.clone(),
            None => {
                return Err(SurfaceError::Platform(
                    "recomputed batch required after selection edit".to_owned(),
                ));
            }
        };
        if !batch.tainted_sources.is_empty() {
            let Some(receipt) = &self.declassification else {
                return Err(SurfaceError::Platform(
                    "declassification receipt required for tainted_sources".to_owned(),
                ));
            };
            if receipt.receipt_id == [0u8; 16]
                || receipt.signature == [0u8; 64]
                || receipt.approved_by.trim().is_empty()
                || receipt.destination_scope.trim().is_empty()
                || receipt.expires_ns <= 0
                || !batch.tainted_sources.contains(&receipt.source_digest)
            {
                return Err(SurfaceError::Platform(
                    "declassification receipt invalid or mismatched".to_owned(),
                ));
            }
        }
        Ok(srx_proto::PlanProposalApplyRequest {
            batch,
            declassification: self.declassification.clone(),
        })
    }

    /// Renders a deterministic ASD-STE100 summary for diff-review headers.
    pub fn render_diff_summary(&self) -> String {
        let total = self.batch.entries.len();
        let selected = self.selected.iter().filter(|&&s| s).count();
        let tainted = self.batch.tainted_sources.len();
        let declass_state = if !self.has_tainted_sources() {
            "not-required"
        } else if self.declassification.is_some() {
            "confirmed"
        } else {
            "required"
        };
        let mut lines = vec![format!(
            "Proposal review: selected={selected}/{total} tainted_sources={tainted} declassification={declass_state}"
        )];
        if let Some((alias, expanded)) = &self.expanded_alias {
            let clean_alias: String = alias
                .chars()
                .filter(|c| {
                    !c.is_control() && !crate::secret_compat::is_bidi_or_invisible_control(*c)
                })
                .collect();
            let clean_expanded: String = expanded
                .chars()
                .filter(|c| {
                    !c.is_control() && !crate::secret_compat::is_bidi_or_invisible_control(*c)
                })
                .collect();
            lines.push(format!(
                "Expanded alias: /{clean_alias} -> {clean_expanded}"
            ));
        }
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mermaid_fenced_and_raw_extracts_status_and_edges() {
        let fenced = "\
```mermaid
flowchart TD
    n_alpha[\"[DONE] Alpha task\"]
    n_beta[\"[IN-PROGRESS] Beta task\"]
    n_alpha --> n_beta
    click n_alpha \"javascript:alert(1)\"
    <script>alert(1)</script>
```";
        let mut board = parse_mermaid_flowchart_to_board(fenced)
            .unwrap_or_else(|e| panic!("fenced parse failed: {e}"));
        assert_eq!(board.nodes.len(), 2);
        assert_eq!(board.edges.len(), 1);
        assert_eq!(board.nodes[0].id, "n_alpha");
        assert_eq!(board.nodes[0].status, "done");
        assert_eq!(board.nodes[0].label, "Alpha task");
        assert_eq!(board.nodes[1].id, "n_beta");
        assert_eq!(board.nodes[1].status, "in-progress");
        assert_eq!(board.nodes[1].label, "Beta task");
        let layout = board.compute_layout(false, &[]);
        assert_eq!(layout.cycle_edges, 0);
        assert_eq!(layout.nodes[0].layer, 0);
        assert_eq!(layout.nodes[1].layer, 1);

        let raw = "flowchart LR\na[\"[TODO] A\"] --> b[\"[BLOCKED] B\"]\n";
        let mut raw_board =
            parse_mermaid_flowchart_to_board(raw).unwrap_or_else(|e| panic!("raw parse: {e}"));
        assert_eq!(raw_board.nodes.len(), 2);
        assert_eq!(raw_board.edges.len(), 1);
        assert_eq!(raw_board.nodes[0].status, "todo");
        assert_eq!(raw_board.nodes[1].status, "blocked");
        let raw_layout = raw_board.compute_layout(true, &[]);
        assert_eq!(raw_layout.cycle_edges, 0);
        assert_eq!(raw_layout.nodes[1].layer, 1);
    }

    #[test]
    fn parse_mermaid_detects_cycles_without_looping() {
        let cyclic = "\
flowchart TD
    a[\"[TODO] A\"] --> b[\"[TODO] B\"]
    b --> a
";
        let mut board = parse_mermaid_flowchart_to_board(cyclic)
            .unwrap_or_else(|e| panic!("cyclic parse: {e}"));
        let layout = board.compute_layout(false, &[]);
        assert!(layout.cycle_edges >= 1);
        assert!(board.edges.iter().any(|e| e.cycle_conflict));
    }

    #[test]
    fn proposal_checklist_toggles_cursor_select_clear_and_sanitizes_labels() {
        let id_a =
            srx_proto::PlanItemId([0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let id_b =
            srx_proto::PlanItemId([0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let batch = srx_proto::PlanProposalBatch {
            entries: vec![
                srx_proto::PlanProposalEntry {
                    expected_blake3: None,
                    op: srx_proto::PlanOp::CreateTask {
                        id: id_a,
                        key: "t-1\x1b[31m".to_owned(),
                        kind: srx_proto::PlanKind::Task,
                        title: "Build\u{202E} checklist\nnow".to_owned(),
                        priority: None,
                        epic: None,
                        depends_on: Vec::new(),
                        labels: Vec::new(),
                        body_cas: None,
                    },
                },
                srx_proto::PlanProposalEntry {
                    expected_blake3: None,
                    op: srx_proto::PlanOp::SetScalarField {
                        id: id_a,
                        field: srx_proto::PlanScalarField::Status,
                        value_json: "\"todo\"".to_owned(),
                    },
                },
                srx_proto::PlanProposalEntry {
                    expected_blake3: None,
                    op: srx_proto::PlanOp::AddDep {
                        id: id_a,
                        blocker: id_b,
                    },
                },
                srx_proto::PlanProposalEntry {
                    expected_blake3: None,
                    op: srx_proto::PlanOp::RemoveDep {
                        id: id_a,
                        blocker: id_b,
                    },
                },
                srx_proto::PlanProposalEntry {
                    expected_blake3: None,
                    op: srx_proto::PlanOp::PatchBody {
                        id: id_b,
                        body_diff: "+line".to_owned(),
                    },
                },
            ],
            tainted_sources: Vec::new(),
            bundle_blake3: srx_proto::ContentDigest([0u8; 32]),
        };

        let mut model = PlanProposalReviewModel::new(batch, None);
        assert_eq!(model.total_count(), 5);
        assert_eq!(model.selected_count(), 5);
        assert_eq!(model.cursor, 0);

        let first_label = PlanProposalReviewModel::entry_label(&model.batch.entries[0]);
        assert!(!first_label.contains('\x1b'));
        assert!(!first_label.contains('\u{202E}'));
        assert!(!first_label.contains('\n'));
        assert!(first_label.starts_with("Create task t-1"));

        assert_eq!(model.move_cursor(-1), 4);
        assert_eq!(model.move_cursor(1), 0);
        assert_eq!(model.move_cursor(1), 1);
        assert!(!model.toggle_cursor());
        assert!(!model.is_selected(1));
        assert_eq!(model.selected_count(), 4);

        let lines = model.render_checklist_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("> [ ] 2. Set status on aabbccdd"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("Add dep aabbccdd -> 11223344"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("Remove dep aabbccdd -x 11223344"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("Patch body 11223344 (5 B)"))
        );

        model.clear_all();
        assert_eq!(model.selected_count(), 0);
        model.select_all();
        assert_eq!(model.selected_count(), 5);
    }
}

#[cfg(test)]
mod plan_hardening_tests {
    use super::*;

    #[test]
    fn parse_mermaid_handles_multibyte_utf8_labels_without_panicking() {
        let src = "flowchart LR\n  A[αβγ] --> B[δεζ]\n  B -.-> C[日本語]\n";
        let Ok(board) = parse_mermaid_flowchart_to_board(src) else {
            panic!("utf8 mermaid should parse");
        };
        assert_eq!(board.nodes.len(), 3);
        assert_eq!(board.edges.len(), 2);
    }

    #[test]
    fn sanitize_mermaid_drops_urls_event_handlers_and_unicode_tags() {
        let raw = "flowchart TD\nA[ok] --> B[fine]\nC[https://evil.example] --> D\nE[x\u{E0001}] --> F\nG[onerror=alert(1)]\n";
        let Ok(clean) = sanitize_mermaid_block(raw) else {
            panic!("sanitize should succeed");
        };
        assert!(clean.contains("A[ok] --> B[fine]"));
        assert!(!clean.contains("evil.example"));
        assert!(!clean.contains('\u{E0001}'));
        assert!(!clean.contains("onerror="));
    }
}
