use crate::ingest::{SUBTRACK_DEFS, ToolRow};
use crate::markdown::html_escape;
use std::collections::BTreeMap;

/// Minimal inline geometric Sharbh crest (Trishula + Chandra crescent + swept blades).
/// Zero `<style>` tags, zero inline `style=`, zero nested `<svg>`.
pub fn render_hero_crest_svg() -> &'static str {
    r#"<svg class="hero-crest" viewBox="0 0 120 120" width="56" height="56" role="img" aria-label="Sharbh Trishula and Crescent crest">
  <rect class="crest-tile" x="8" y="8" width="104" height="104" rx="24" fill="none" stroke-width="1.5"/>
  <path class="crest-stroke crest-wing" d="M48 68 C34 58 24 46 18 34 C25 52 35 66 48 76" fill="none" stroke-width="2" stroke-linecap="round" pathLength="100"/>
  <path class="crest-stroke crest-wing" d="M72 68 C86 58 96 46 102 34 C95 52 85 66 72 76" fill="none" stroke-width="2" stroke-linecap="round" pathLength="100"/>
  <path class="crest-stroke crest-steel" d="M60 18 L60 98" fill="none" stroke-width="2.6" stroke-linecap="round" pathLength="100"/>
  <path class="crest-stroke crest-steel" d="M44 36 C44 50 51 54 60 54 C69 54 76 50 76 36" fill="none" stroke-width="2.4" stroke-linecap="round" pathLength="100"/>
  <path class="crest-stroke crest-moon" d="M45 64 C48 76 53 81 60 81 C67 81 72 76 75 64" fill="none" stroke-width="2.4" stroke-linecap="round" pathLength="100"/>
</svg>"#
}

/// Static flat hairline inline-SVG topology of the six native surfaces, `srxd`, and gates.
/// Zero `<style>` tags, zero inline `style=`, zero animations, zero nested `<svg>`.
pub fn render_ipc_topology_static_svg() -> &'static str {
    r#"<svg class="ed-topo-svg" viewBox="0 0 960 340" width="960" height="340" role="img" aria-label="Sharbh srxd local daemon, six native surfaces, Cedar policy gate, CAS undo store, and blind relay architecture">
  <line class="ed-topo-wire" x1="95" y1="84" x2="95" y2="136"/>
  <line class="ed-topo-wire" x1="249" y1="84" x2="249" y2="136"/>
  <line class="ed-topo-wire" x1="403" y1="84" x2="403" y2="136"/>
  <line class="ed-topo-wire" x1="557" y1="84" x2="557" y2="136"/>
  <line class="ed-topo-wire" x1="711" y1="84" x2="711" y2="136"/>
  <line class="ed-topo-wire" x1="865" y1="84" x2="865" y2="136"/>
  <line class="ed-topo-wire" x1="170" y1="214" x2="170" y2="256"/>
  <line class="ed-topo-wire" x1="480" y1="214" x2="480" y2="256"/>
  <line class="ed-topo-wire" x1="790" y1="214" x2="790" y2="256"/>
  <g class="ed-topo-node"><rect x="24" y="24" width="142" height="60" rx="4"/><text x="95" y="50" text-anchor="middle" class="ed-topo-title">CLI (srx)</text><text x="95" y="69" text-anchor="middle" class="ed-topo-sub">Local UDS / Pipe</text></g>
  <g class="ed-topo-node"><rect x="178" y="24" width="142" height="60" rx="4"/><text x="249" y="50" text-anchor="middle" class="ed-topo-title">TUI (srx-tui)</text><text x="249" y="69" text-anchor="middle" class="ed-topo-sub">PTY Session Mux</text></g>
  <g class="ed-topo-node"><rect x="332" y="24" width="142" height="60" rx="4"/><text x="403" y="50" text-anchor="middle" class="ed-topo-title">Desktop GUI</text><text x="403" y="69" text-anchor="middle" class="ed-topo-sub">GPU Editor + SHM</text></g>
  <g class="ed-topo-node"><rect x="486" y="24" width="142" height="60" rx="4"/><text x="557" y="50" text-anchor="middle" class="ed-topo-title">Web Surface</text><text x="557" y="69" text-anchor="middle" class="ed-topo-sub">Zero Trust Relay</text></g>
  <g class="ed-topo-node"><rect x="640" y="24" width="142" height="60" rx="4"/><text x="711" y="50" text-anchor="middle" class="ed-topo-title">Mobile / Tablet</text><text x="711" y="69" text-anchor="middle" class="ed-topo-sub">QUIC + QR Pair</text></g>
  <g class="ed-topo-node"><rect x="794" y="24" width="142" height="60" rx="4"/><text x="865" y="50" text-anchor="middle" class="ed-topo-title">TV Kiosk</text><text x="865" y="69" text-anchor="middle" class="ed-topo-sub">Read-Only LAN</text></g>
  <g class="ed-topo-core"><rect x="24" y="136" width="912" height="78" rx="4"/><text x="480" y="169" text-anchor="middle" class="ed-topo-core-title">srxd — Local Workspace Daemon</text><text x="480" y="194" text-anchor="middle" class="ed-topo-sub">Typed IPC  ·  Zero Host Keys in Child Env  ·  Local-First Pure Rust</text></g>
  <g class="ed-topo-node"><rect x="24" y="256" width="292" height="64" rx="4"/><text x="170" y="284" text-anchor="middle" class="ed-topo-title">Cedar Policy Gate</text><text x="170" y="304" text-anchor="middle" class="ed-topo-sub">Fail-Closed · Tier 1–3 Sandbox</text></g>
  <g class="ed-topo-node"><rect x="334" y="256" width="292" height="64" rx="4"/><text x="480" y="284" text-anchor="middle" class="ed-topo-title">CAS /undo Store</text><text x="480" y="304" text-anchor="middle" class="ed-topo-sub">Per-Turn Snapshots · Audit Log</text></g>
  <g class="ed-topo-node"><rect x="644" y="256" width="292" height="64" rx="4"/><text x="790" y="284" text-anchor="middle" class="ed-topo-title">Secret Proxy (srx-proxy)</text><text x="790" y="304" text-anchor="middle" class="ed-topo-sub">Scoped Host Injection · Blind Relay</text></g>
</svg>"#
}

/// Symmetric 3-tier inline-SVG IPC and blind-relay bus (`0 B JS`, CSS `stroke-dashoffset` flow).
/// Top: 6 equal-width surfaces -> Center: full-width `srxd` rail -> Bottom: 3 equal-width pillars.
pub fn render_ipc_topology_svg() -> &'static str {
    r#"<svg class="topo-svg" viewBox="0 0 960 400" width="960" height="400" role="img" aria-label="Sharbh symmetric three-tier srxd IPC and blind-relay topology">
  <!-- Top tier vertical conduits (6 equal-width surfaces -> srxd) -->
  <path class="ipc-wire wire-cli" d="M95 82 V156" fill="none" stroke-width="1.6"/>
  <path class="ipc-packet pkt-gold wire-cli" pathLength="100" d="M95 82 V156" fill="none" stroke-width="2.6"/>
  <path class="ipc-wire wire-tui" d="M249 82 V156" fill="none" stroke-width="1.6"/>
  <path class="ipc-packet pkt-gold pkt-d2 wire-tui" pathLength="100" d="M249 82 V156" fill="none" stroke-width="2.6"/>
  <path class="ipc-wire wire-gui" d="M403 82 V156" fill="none" stroke-width="1.6"/>
  <path class="ipc-packet pkt-gold pkt-d3 wire-gui" pathLength="100" d="M403 82 V156" fill="none" stroke-width="2.6"/>
  <path class="ipc-wire wire-web" d="M557 82 V156" fill="none" stroke-width="1.6"/>
  <path class="ipc-packet pkt-info pkt-d2 wire-web" pathLength="100" d="M557 82 V156" fill="none" stroke-width="2.6"/>
  <path class="ipc-wire wire-mob" d="M711 82 V156" fill="none" stroke-width="1.6"/>
  <path class="ipc-packet pkt-info pkt-d4 wire-mob" pathLength="100" d="M711 82 V156" fill="none" stroke-width="2.6"/>
  <path class="ipc-wire wire-tv" d="M865 82 V156" fill="none" stroke-width="1.6"/>
  <path class="ipc-packet pkt-ok pkt-d5 wire-tv" pathLength="100" d="M865 82 V156" fill="none" stroke-width="2.6"/>
  <!-- Bottom tier vertical conduits (srxd -> 3 equal-width enforcement/storage/relay pillars) -->
  <path class="ipc-wire wire-core" d="M170 242 V304" fill="none" stroke-width="1.8"/>
  <path class="ipc-packet pkt-ok pkt-d2 wire-core" pathLength="100" d="M170 242 V304" fill="none" stroke-width="2.8"/>
  <path class="ipc-wire wire-cas" d="M480 242 V304" fill="none" stroke-width="1.8"/>
  <path class="ipc-packet pkt-gold pkt-d3 wire-cas" pathLength="100" d="M480 242 V304" fill="none" stroke-width="2.8"/>
  <path class="ipc-wire wire-relay" d="M790 242 V304" fill="none" stroke-width="1.8"/>
  <path class="ipc-packet pkt-info pkt-d4 wire-relay" pathLength="100" d="M790 242 V304" fill="none" stroke-width="2.8"/>
  <!-- Top tier: 6 equal-width surfaces (width=142, gap=12, x=24..936) -->
  <g class="topo-node topo-node-cli"><rect x="24" y="24" width="142" height="58" rx="10"/><text x="95" y="49" text-anchor="middle" class="topo-title">CLI (srx)</text><text x="95" y="67" text-anchor="middle" class="topo-sub">Local UDS / Pipe</text></g>
  <g class="topo-node topo-node-tui"><rect x="178" y="24" width="142" height="58" rx="10"/><text x="249" y="49" text-anchor="middle" class="topo-title">TUI (srx-tui)</text><text x="249" y="67" text-anchor="middle" class="topo-sub">PTY Session Mux</text></g>
  <g class="topo-node topo-node-gui"><rect x="332" y="24" width="142" height="58" rx="10"/><text x="403" y="49" text-anchor="middle" class="topo-title">Desktop GUI</text><text x="403" y="67" text-anchor="middle" class="topo-sub">GPU Editor + SHM</text></g>
  <g class="topo-node topo-node-web"><rect x="486" y="24" width="142" height="58" rx="10"/><text x="557" y="49" text-anchor="middle" class="topo-title">app.sharbh.dev</text><text x="557" y="67" text-anchor="middle" class="topo-sub">Zero Trust Web</text></g>
  <g class="topo-node topo-node-mob"><rect x="640" y="24" width="142" height="58" rx="10"/><text x="711" y="49" text-anchor="middle" class="topo-title">Mobile / Tablet</text><text x="711" y="67" text-anchor="middle" class="topo-sub">QUIC + QR Pair</text></g>
  <g class="topo-node topo-node-tv"><rect x="794" y="24" width="142" height="58" rx="10"/><text x="865" y="49" text-anchor="middle" class="topo-title">TV Kiosk</text><text x="865" y="67" text-anchor="middle" class="topo-sub">Read-Only LAN</text></g>
  <!-- Center tier: full-width sovereign kernel rail -->
  <g class="topo-node topo-core"><rect x="24" y="156" width="912" height="86" rx="14"/><text x="480" y="191" text-anchor="middle" class="topo-core-title">srxd — Sovereign Workspace Daemon</text><text x="480" y="218" text-anchor="middle" class="topo-badge">Typed IPC  ·  Zero Host Keys in Child Env  ·  Local-First Runtime</text></g>
  <!-- Bottom tier: 3 equal-width pillars (width=292, gap=18, x=24..936) -->
  <g class="topo-node topo-node-core"><rect x="24" y="304" width="292" height="72" rx="12"/><text x="170" y="335" text-anchor="middle" class="topo-title">Cedar Policy Gate</text><text x="170" y="357" text-anchor="middle" class="topo-sub">Fail-Closed · Tier 1–3 Sandbox</text></g>
  <g class="topo-node topo-node-cas"><rect x="334" y="304" width="292" height="72" rx="12"/><text x="480" y="335" text-anchor="middle" class="topo-title">CAS /undo Store</text><text x="480" y="357" text-anchor="middle" class="topo-sub">HolisticCheckpoint · Monotonic Audit</text></g>
  <g class="topo-node topo-node-relay"><rect x="644" y="304" width="292" height="72" rx="12"/><text x="790" y="335" text-anchor="middle" class="topo-title">srx-relay → app.sharbh.dev</text><text x="790" y="357" text-anchor="middle" class="topo-sub">Tunnel Live · E2EE v0.3.0</text></g>
</svg>"#
}

/// Theme-aware proportional verdict distribution stacked bar (`vbar-*` CSS classes).
pub fn render_verdict_bar_svg(sup: usize, fnd: usize, int: usize, dis: usize) -> String {
    let total = (sup + fnd + int + dis).max(1) as f64;
    let w_sup = ((sup as f64 / total) * 1000.0).round() as u32;
    let w_fnd = ((fnd as f64 / total) * 1000.0).round() as u32;
    let w_int = ((int as f64 / total) * 1000.0).round() as u32;
    let x_fnd = w_sup;
    let x_int = x_fnd + w_fnd;
    let x_dis = x_int + w_int;
    let w_dis = 1000u32.saturating_sub(x_dis);
    format!(
        "<svg class=\"verdict-bar-svg\" viewBox=\"0 0 1000 22\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"Tool verdict distribution\">\
<rect class=\"vbar-sup\" x=\"0\" y=\"0\" width=\"{w_sup}\" height=\"22\"/>\
<rect class=\"vbar-fnd\" x=\"{x_fnd}\" y=\"0\" width=\"{w_fnd}\" height=\"22\"/>\
<rect class=\"vbar-int\" x=\"{x_int}\" y=\"0\" width=\"{w_int}\" height=\"22\"/>\
<rect class=\"vbar-dis\" x=\"{x_dis}\" y=\"0\" width=\"{w_dis}\" height=\"22\"/>\
</svg>"
    )
}

/// Clickable 20-subtrack × 4-verdict stacked heatmap SVG generated from live `ToolRow` data.
pub fn render_subtrack_heatmap_svg(
    tools: &[ToolRow],
    prefix: &str,
    href: &dyn Fn(&str) -> String,
) -> String {
    let mut counts: BTreeMap<&str, (usize, usize, usize, usize)> = BTreeMap::new();
    for (id, _) in SUBTRACK_DEFS {
        counts.insert(*id, (0, 0, 0, 0));
    }
    for t in tools {
        let entry = counts.entry(t.subtrack_id).or_insert((0, 0, 0, 0));
        match t.verdict_code {
            "sup" => entry.0 += 1,
            "fnd" => entry.1 += 1,
            "int" => entry.2 += 1,
            _ => entry.3 += 1,
        }
    }
    let max_row = counts
        .values()
        .map(|(a, b, c, d)| a + b + c + d)
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let bar_x = 250.0f64;
    let bar_max_w = 515.0f64;
    let row_h = 22usize;
    let height = SUBTRACK_DEFS.len() * row_h + 24;

    let mut out = format!(
        "<svg class=\"heatmap-svg\" viewBox=\"0 0 840 {height}\" width=\"840\" height=\"{height}\" role=\"group\" aria-label=\"20-subtrack tool verdict heatmap\">\n"
    );
    for (idx, (id, label)) in SUBTRACK_DEFS.iter().enumerate() {
        let (sup, fnd, int, dis) = counts.get(id).copied().unwrap_or((0, 0, 0, 0));
        let sum = sup + fnd + int + dis;
        let y = 10 + idx * row_h;
        let w_sup = ((sup as f64 / max_row) * bar_max_w).round() as u32;
        let w_fnd = ((fnd as f64 / max_row) * bar_max_w).round() as u32;
        let w_int = ((int as f64 / max_row) * bar_max_w).round() as u32;
        let w_dis = ((dis as f64 / max_row) * bar_max_w).round() as u32;
        let x1 = bar_x as u32;
        let x2 = x1 + w_sup;
        let x3 = x2 + w_fnd;
        let x4 = x3 + w_int;
        let track_url = href(&format!("{prefix}/track/{id}/"));
        let title_attr = format!(
            "{label}: {sum} tools ({sup} Supersede, {fnd} Foundation, {int} Interop, {dis} Disqualified)"
        );
        out.push_str(&format!(
            "<a href=\"{}\"><g class=\"hm-row\"><title>{}</title>\
<rect class=\"hm-bg\" x=\"4\" y=\"{y}\" width=\"832\" height=\"18\" rx=\"4\"/>\
<text class=\"hm-label\" x=\"12\" y=\"{}\">{}</text>\
<rect class=\"vbar-sup\" x=\"{x1}\" y=\"{}\" width=\"{w_sup}\" height=\"12\" rx=\"2\"/>\
<rect class=\"vbar-fnd\" x=\"{x2}\" y=\"{}\" width=\"{w_fnd}\" height=\"12\"/>\
<rect class=\"vbar-int\" x=\"{x3}\" y=\"{}\" width=\"{w_int}\" height=\"12\"/>\
<rect class=\"vbar-dis\" x=\"{x4}\" y=\"{}\" width=\"{w_dis}\" height=\"12\" rx=\"2\"/>\
<text class=\"hm-count\" x=\"824\" y=\"{}\" text-anchor=\"end\">{sum}</text>\
</g></a>\n",
            html_escape(&track_url),
            html_escape(&title_attr),
            y + 13,
            html_escape(label),
            y + 3,
            y + 3,
            y + 3,
            y + 3,
            y + 13
        ));
    }
    out.push_str("</svg>\n");
    out
}

/// Hard node cap matching `srx-kit` `PlanBoardModel` (`VER-SURF-60`).
pub const MAX_MERMAID_NODES: usize = 250;
/// Hard edge cap preventing quadratic fanout DoS (`VER-SURF-60`).
pub const MAX_MERMAID_EDGES: usize = 2_000;
/// Hard byte cap for Mermaid DAG source (`32 KiB`, `VER-SURF-60`).
pub const MAX_MERMAID_BYTES: usize = 32 * 1024;

/// Axis-aligned bounding box of a laid-out Mermaid node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutRect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

/// Returns `true` if two bounding boxes overlap (strictly positive intersection area).
pub fn rects_overlap(a: LayoutRect, b: LayoutRect) -> bool {
    a.x < b.x.saturating_add(b.w)
        && a.x.saturating_add(a.w) > b.x
        && a.y < b.y.saturating_add(b.h)
        && a.y.saturating_add(a.h) > b.y
}

fn is_forbidden_mermaid_char(c: char) -> bool {
    (c.is_control() && c != '\t')
        || srx_docgen::is_invisible_format(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// Strips dangerous Mermaid directives (`click`, `href`, `%%{init}%%`, URLs, raw HTML) (`VER-SURF-60`).
/// Returns `None` if `raw` exceeds `MAX_MERMAID_BYTES`.
pub fn sanitize_mermaid_block(raw: &str) -> Option<String> {
    if raw.len() > MAX_MERMAID_BYTES {
        return None;
    }
    let mut kept = Vec::new();
    for line in raw.lines() {
        if line.chars().any(is_forbidden_mermaid_char) {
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
    Some(kept.join("\n"))
}

fn is_dangerous_mermaid_segment(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    let stripped_arrows = segment
        .replace("-.->", "")
        .replace("-->", "")
        .replace("==>", "")
        .replace("->", "");
    lower == "click"
        || lower.starts_with("click ")
        || lower.starts_with("click\t")
        || lower.starts_with("%%{")
        || lower.contains("href")
        || lower.contains("javascript:")
        || lower.contains("vbscript:")
        || lower.contains("data:")
        || lower.contains("url(")
        || lower.contains("callback")
        || lower.contains("&#")
        || ((lower.starts_with("classdef")
            || lower.starts_with("style")
            || lower.starts_with("linkstyle"))
            && (lower.contains("http") || lower.contains("url(")))
        || segment.contains('<')
        || stripped_arrows.contains('>')
}

#[derive(Debug, Clone)]
struct FlowEdge {
    from: usize,
    to: usize,
    dashed: bool,
    cycle: bool,
}

#[derive(Debug, Clone)]
struct FlowSubgraph {
    label: String,
    members: Vec<usize>,
}

/// Pure-Rust Sugiyama layered DAG compiler for Mermaid flowcharts (`VER-SURF-60`).
/// Returns laid-out node bounding boxes (for zero-overlap verification) and inline SVG.
pub fn compile_mermaid_layout(src: &str) -> Option<(Vec<LayoutRect>, String)> {
    let clean = sanitize_mermaid_block(src)?;
    let mut lines = clean
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("%%"));
    let header = lines.next()?;
    let h_upper = header.to_ascii_uppercase();
    let is_lr = if h_upper.starts_with("FLOWCHART LR")
        || h_upper.starts_with("FLOWCHART RL")
        || h_upper.starts_with("GRAPH LR")
        || h_upper.starts_with("GRAPH RL")
    {
        true
    } else if h_upper.starts_with("FLOWCHART TD")
        || h_upper.starts_with("FLOWCHART TB")
        || h_upper.starts_with("GRAPH TD")
        || h_upper.starts_with("GRAPH TB")
    {
        false
    } else {
        return None;
    };

    let mut nodes: Vec<(String, String)> = Vec::new();
    let mut edges: Vec<FlowEdge> = Vec::new();
    let mut subgraphs: Vec<FlowSubgraph> = Vec::new();
    let mut sg_stack: Vec<usize> = Vec::new();

    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("classdef ")
            || lower.starts_with("style ")
            || lower.starts_with("linkstyle ")
            || lower.starts_with("class ")
            || lower.starts_with("direction ")
        {
            continue;
        }
        if lower.starts_with("subgraph ") {
            let rest = line[9..].trim();
            let (_id, lbl) = parse_node_token(rest);
            let idx = subgraphs.len();
            subgraphs.push(FlowSubgraph {
                label: lbl,
                members: Vec::new(),
            });
            sg_stack.push(idx);
            continue;
        }
        if lower == "end" {
            sg_stack.pop();
            continue;
        }

        let segments = split_edge_segments(line);
        if segments.len() == 1 {
            // Standalone node declaration (e.g., P4["Plane 04: Six Surfaces"]).
            for part in split_fanout(segments[0].1) {
                let _ = upsert_node_tracked(&mut nodes, part, &mut subgraphs, &sg_stack);
                if nodes.len() > MAX_MERMAID_NODES {
                    return None;
                }
            }
            continue;
        }

        let mut prev_group: Vec<usize> = Vec::new();
        for (i, (sep, raw_part)) in segments.iter().enumerate() {
            let cleaned = strip_edge_label(raw_part);
            let mut cur_group = Vec::new();
            for part in split_fanout(cleaned) {
                if let Some(id) = upsert_node_tracked(&mut nodes, part, &mut subgraphs, &sg_stack) {
                    if nodes.len() > MAX_MERMAID_NODES {
                        return None;
                    }
                    cur_group.push(id);
                }
            }
            if i > 0 {
                let dashed = *sep == "-.->";
                for &from in &prev_group {
                    for &to in &cur_group {
                        if edges.len() >= MAX_MERMAID_EDGES {
                            return None;
                        }
                        edges.push(FlowEdge {
                            from,
                            to,
                            dashed,
                            cycle: false,
                        });
                    }
                }
            }
            prev_group = cur_group;
        }
    }

    let n = nodes.len();
    if n == 0 || n > MAX_MERMAID_NODES {
        return None;
    }

    // 1. Bounded longest-path layering + cycle edge detection.
    let mut layer = vec![0usize; n];
    let max_iters = n.clamp(1, MAX_MERMAID_NODES);
    for _ in 0..max_iters {
        let mut changed = false;
        for e in &edges {
            let cand = layer[e.from] + 1;
            if cand > layer[e.to] && cand <= max_iters {
                layer[e.to] = cand;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for e in &mut edges {
        if e.from == e.to || layer[e.from] >= layer[e.to] {
            e.cycle = true;
        }
    }
    let max_layer = layer.iter().copied().max().unwrap_or(0);
    let num_layers = max_layer + 1;

    // 2. Barycenter crossing reduction (2 deterministic forward/backward sweeps).
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); num_layers];
    for (idx, &l) in layer.iter().enumerate() {
        layers[l].push(idx);
    }
    layers.retain(|g| !g.is_empty());
    let num_layers = layers.len();
    let max_layer = num_layers.saturating_sub(1);
    for (l_idx, group) in layers.iter().enumerate() {
        for &nid in group {
            layer[nid] = l_idx;
        }
    }
    let mut pos_in_layer = vec![0usize; n];
    let refresh_pos = |ls: &[Vec<usize>], pos: &mut [usize]| {
        for group in ls {
            for (rank, &nid) in group.iter().enumerate() {
                pos[nid] = rank;
            }
        }
    };
    refresh_pos(&layers, &mut pos_in_layer);

    for _ in 0..2 {
        for l in 1..num_layers {
            layers[l].sort_by(|&a, &b| {
                let ba = barycenter(a, l - 1, &edges, &layer, &pos_in_layer, false);
                let bb = barycenter(b, l - 1, &edges, &layer, &pos_in_layer, false);
                ba.total_cmp(&bb).then_with(|| a.cmp(&b))
            });
            refresh_pos(&layers, &mut pos_in_layer);
        }
        for l in (0..max_layer).rev() {
            layers[l].sort_by(|&a, &b| {
                let ba = barycenter(a, l + 1, &edges, &layer, &pos_in_layer, true);
                let bb = barycenter(b, l + 1, &edges, &layer, &pos_in_layer, true);
                ba.total_cmp(&bb).then_with(|| a.cmp(&b))
            });
            refresh_pos(&layers, &mut pos_in_layer);
        }
    }

    // 3. Dynamic sizing & guaranteed zero-overlap coordinates.
    let max_line_chars = if is_lr { 26 } else { 32 };
    let wrapped_labels: Vec<Vec<String>> = nodes
        .iter()
        .map(|(_, l)| wrap_node_label(l, max_line_chars, 4))
        .collect();
    let heights: Vec<usize> = wrapped_labels
        .iter()
        .map(|lines| (24 + lines.len() * 16).max(44))
        .collect();
    let max_w = if is_lr { 300 } else { 340 };
    let widths: Vec<usize> = wrapped_labels
        .iter()
        .map(|lines| {
            let longest = lines.iter().map(|s| s.chars().count()).max().unwrap_or(0);
            (longest * 8 + 32).clamp(124, max_w)
        })
        .collect();

    let mut rects = vec![
        LayoutRect {
            x: 0,
            y: 0,
            w: 0,
            h: 44,
        };
        n
    ];

    let pad = 24usize;
    let (svg_w, svg_h) = if !is_lr {
        let gap_x = 24usize;
        let gap_y = 48usize;
        let row_widths: Vec<usize> = layers
            .iter()
            .map(|group| {
                if group.is_empty() {
                    0
                } else {
                    group.iter().map(|&id| widths[id]).sum::<usize>()
                        + gap_x * group.len().saturating_sub(1)
                }
            })
            .collect();
        let row_heights: Vec<usize> = layers
            .iter()
            .map(|group| group.iter().map(|&id| heights[id]).max().unwrap_or(44))
            .collect();
        let max_row_w = row_widths.iter().copied().max().unwrap_or(160);
        let total_w = max_row_w + pad * 2;
        let mut y = pad;
        for (l_idx, group) in layers.iter().enumerate() {
            let row_h = row_heights[l_idx];
            let mut x = (total_w - row_widths[l_idx]) / 2;
            for &nid in group {
                let ny = y + (row_h - heights[nid]) / 2;
                rects[nid] = LayoutRect {
                    x,
                    y: ny,
                    w: widths[nid],
                    h: heights[nid],
                };
                x += widths[nid] + gap_x;
            }
            y += row_h + gap_y;
        }
        let total_h = if num_layers == 0 {
            pad * 2
        } else {
            y - gap_y + pad
        };
        (total_w, total_h)
    } else {
        let gap_x = 48usize;
        let gap_y = 22usize;
        let col_widths: Vec<usize> = layers
            .iter()
            .map(|group| group.iter().map(|&id| widths[id]).max().unwrap_or(112))
            .collect();
        let col_heights: Vec<usize> = layers
            .iter()
            .map(|group| {
                if group.is_empty() {
                    0
                } else {
                    group.iter().map(|&id| heights[id]).sum::<usize>()
                        + gap_y * group.len().saturating_sub(1)
                }
            })
            .collect();
        let max_col_h = col_heights.iter().copied().max().unwrap_or(44);
        let total_h = max_col_h + pad * 2;
        let mut x = pad;
        for (l_idx, group) in layers.iter().enumerate() {
            let col_w = col_widths[l_idx];
            let mut y = (total_h - col_heights[l_idx]) / 2;
            for &nid in group {
                let nx = x + (col_w - widths[nid]) / 2;
                rects[nid] = LayoutRect {
                    x: nx,
                    y,
                    w: widths[nid],
                    h: heights[nid],
                };
                y += heights[nid] + gap_y;
            }
            x += col_w + gap_x;
        }
        let total_w = x - gap_x + pad;
        (total_w, total_h)
    };

    // 4. Emit pure-geometry SVG (zero <defs>, zero duplicate IDs, zero inline style=").
    let svg_cls = if svg_w > 780 {
        "mmd-svg mmd-svg--scroll"
    } else {
        "mmd-svg"
    };
    let mut out = format!(
        "<svg class=\"{svg_cls}\" viewBox=\"0 0 {svg_w} {svg_h}\" width=\"{svg_w}\" height=\"{svg_h}\" role=\"img\" aria-label=\"Flowchart diagram\">\n"
    );

    // Optional subgraph frames (only drawn if padded box avoids non-member nodes).
    for sg in &subgraphs {
        if sg.members.is_empty() {
            continue;
        }
        let min_x = sg
            .members
            .iter()
            .map(|&i| rects[i].x)
            .min()
            .unwrap_or(0)
            .saturating_sub(12);
        let min_y = sg
            .members
            .iter()
            .map(|&i| rects[i].y)
            .min()
            .unwrap_or(0)
            .saturating_sub(20);
        let max_x = sg
            .members
            .iter()
            .map(|&i| rects[i].x + rects[i].w)
            .max()
            .unwrap_or(0)
            + 12;
        let max_y = sg
            .members
            .iter()
            .map(|&i| rects[i].y + rects[i].h)
            .max()
            .unwrap_or(0)
            + 10;
        let gbox = LayoutRect {
            x: min_x,
            y: min_y,
            w: max_x.saturating_sub(min_x),
            h: max_y.saturating_sub(min_y),
        };
        let collides_foreign =
            (0..n).any(|idx| !sg.members.contains(&idx) && rects_overlap(gbox, rects[idx]));
        if !collides_foreign {
            out.push_str(&format!(
                "<g class=\"mmd-group\"><rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"12\"/><text x=\"{}\" y=\"{}\">{}</text></g>\n",
                gbox.x,
                gbox.y,
                gbox.w,
                gbox.h,
                gbox.x + 10,
                gbox.y + 13,
                html_escape(&truncate_label(&sg.label, 28))
            ));
        }
    }

    // Cubic Bezier edges + pure-geometry arrowheads.
    for e in &edges {
        let a = rects[e.from];
        let b = rects[e.to];
        let is_dashed = e.dashed || e.cycle;
        let edge_cls = if is_dashed {
            "mmd-edge mmd-edge--dashed"
        } else {
            "mmd-edge"
        };
        let arr_cls = if is_dashed {
            "mmd-arrow mmd-arrow--dashed"
        } else {
            "mmd-arrow"
        };
        if !is_lr {
            let x1 = a.x + a.w / 2;
            let y1 = a.y + a.h;
            let x2 = b.x + b.w / 2;
            let y2 = b.y;
            let mid_y = (y1 as isize + y2 as isize) / 2;
            out.push_str(&format!(
                "<path class=\"{edge_cls}\" d=\"M{x1} {y1} C{x1} {mid_y}, {x2} {mid_y}, {x2} {y2}\"/>\n"
            ));
            let ay = y2.saturating_sub(6);
            out.push_str(&format!(
                "<polygon class=\"{arr_cls}\" points=\"{x2},{y2} {},{ay} {},{ay}\"/>\n",
                x2.saturating_sub(4),
                x2.saturating_add(4)
            ));
        } else {
            let x1 = a.x + a.w;
            let y1 = a.y + a.h / 2;
            let x2 = b.x;
            let y2 = b.y + b.h / 2;
            let mid_x = (x1 as isize + x2 as isize) / 2;
            out.push_str(&format!(
                "<path class=\"{edge_cls}\" d=\"M{x1} {y1} C{mid_x} {y1}, {mid_x} {y2}, {x2} {y2}\"/>\n"
            ));
            let ax = x2.saturating_sub(6);
            out.push_str(&format!(
                "<polygon class=\"{arr_cls}\" points=\"{x2},{y2} {ax},{} {ax},{}\"/>\n",
                y2.saturating_sub(4),
                y2.saturating_add(4)
            ));
        }
    }

    for (idx, lines) in wrapped_labels.iter().enumerate() {
        let r = rects[idx];
        let cx = r.x + r.w / 2;
        let text_svg = if lines.len() <= 1 {
            let line = lines.first().map(String::as_str).unwrap_or("");
            format!(
                "<text x=\"{cx}\" y=\"{}\" text-anchor=\"middle\">{}</text>",
                r.y + r.h / 2 + 4,
                html_escape(line)
            )
        } else {
            let line_h = 15usize;
            let total_text_h = (lines.len() - 1) * line_h;
            let first_y = r.y + (r.h.saturating_sub(total_text_h)) / 2 + 4;
            let mut tspans = String::new();
            for (li, line) in lines.iter().enumerate() {
                let dy = if li == 0 { 0 } else { line_h };
                tspans.push_str(&format!(
                    "<tspan x=\"{cx}\" dy=\"{dy}\">{}</tspan>",
                    html_escape(line)
                ));
            }
            format!("<text x=\"{cx}\" y=\"{first_y}\" text-anchor=\"middle\">{tspans}</text>")
        };
        out.push_str(&format!(
            "<g class=\"mmd-node\"><rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"9\"/>{text_svg}</g>\n",
            r.x, r.y, r.w, r.h,
        ));
    }
    out.push_str("</svg>\n");
    Some((rects, out))
}

/// Pure-Rust compiler for Mermaid `flowchart` / `graph` blocks (delegates to Sugiyama engine).
pub fn render_mermaid_flowchart_svg(src: &str) -> Option<String> {
    compile_mermaid_layout(src).map(|(_, svg)| svg)
}

fn barycenter(
    node: usize,
    adj_layer: usize,
    edges: &[FlowEdge],
    layer: &[usize],
    pos_in_layer: &[usize],
    use_outgoing: bool,
) -> f64 {
    let mut sum = 0usize;
    let mut count = 0usize;
    for e in edges {
        let neighbor = if use_outgoing && e.from == node && layer[e.to] == adj_layer {
            Some(e.to)
        } else if !use_outgoing && e.to == node && layer[e.from] == adj_layer {
            Some(e.from)
        } else {
            None
        };
        if let Some(nb) = neighbor {
            sum += pos_in_layer[nb];
            count += 1;
        }
    }
    if count == 0 {
        pos_in_layer[node] as f64
    } else {
        sum as f64 / count as f64
    }
}

fn split_edge_segments(line: &str) -> Vec<(&'static str, &str)> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut bracket_depth = 0usize;
    let mut start = 0usize;
    let mut pending_sep: &'static str = "";
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes {
            match b {
                b'[' | b'(' | b'{' => {
                    bracket_depth += 1;
                    i += 1;
                    continue;
                }
                b']' | b')' | b'}' => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    i += 1;
                    continue;
                }
                _ => {}
            }
            if bracket_depth == 0 && matches!(b, b'-' | b'=') {
                let tail = &line[i..];
                let mut matched = false;
                for sep in ["-.->", "==>", "-->", "---"] {
                    if tail.starts_with(sep) {
                        out.push((pending_sep, line[start..i].trim()));
                        pending_sep = sep;
                        i += sep.len();
                        start = i;
                        matched = true;
                        break;
                    }
                }
                if matched {
                    continue;
                }
            }
        }
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    out.push((pending_sep, line[start..].trim()));
    out
}

fn split_fanout(raw: &str) -> Vec<&str> {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut bracket_depth = 0usize;
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes {
            match b {
                b'[' | b'(' | b'{' => bracket_depth += 1,
                b']' | b')' | b'}' => bracket_depth = bracket_depth.saturating_sub(1),
                b'&' if bracket_depth == 0 => {
                    let s = raw[start..i].trim();
                    if !s.is_empty() {
                        out.push(s);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    let tail = raw[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn strip_edge_label(raw: &str) -> &str {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('|')
        && let Some(end) = rest.find('|')
    {
        return rest[end + 1..].trim();
    }
    s
}

fn parse_node_token(raw: &str) -> (String, String) {
    let s = raw.trim();
    if s.is_empty() {
        return (String::new(), String::new());
    }
    let split_pos = s.find(['[', '(', '{']);
    if let Some(pos) = split_pos {
        let id = s[..pos].trim();
        let rest = s[pos..].trim();
        let inner = rest
            .strip_prefix("([")
            .and_then(|t| t.strip_suffix("])"))
            .or_else(|| rest.strip_prefix("((").and_then(|t| t.strip_suffix("))")))
            .or_else(|| rest.strip_prefix('[').and_then(|t| t.strip_suffix(']')))
            .or_else(|| rest.strip_prefix('(').and_then(|t| t.strip_suffix(')')))
            .or_else(|| rest.strip_prefix('{').and_then(|t| t.strip_suffix('}')))
            .unwrap_or(rest);
        let label = inner.trim().trim_matches('"').trim();
        if !id.is_empty() {
            return (
                id.to_owned(),
                if label.is_empty() {
                    id.to_owned()
                } else {
                    label.to_owned()
                },
            );
        }
        return (label.to_owned(), label.to_owned());
    }
    let clean = s.trim_matches('"').trim();
    (clean.to_owned(), clean.to_owned())
}

fn upsert_node_tracked(
    nodes: &mut Vec<(String, String)>,
    raw: &str,
    subgraphs: &mut [FlowSubgraph],
    sg_stack: &[usize],
) -> Option<usize> {
    let (id, label) = parse_node_token(raw);
    if id.is_empty() {
        return None;
    }
    let idx = if let Some(pos) = nodes.iter().position(|(k, _)| k == &id) {
        if nodes[pos].1 == id && label != id {
            nodes[pos].1 = label;
        }
        pos
    } else {
        let new_idx = nodes.len();
        nodes.push((id, label));
        new_idx
    };
    if let Some(&active_sg) = sg_stack.last()
        && !subgraphs[active_sg].members.contains(&idx)
    {
        subgraphs[active_sg].members.push(idx);
    }
    Some(idx)
}

fn wrap_node_label(s: &str, max_line_chars: usize, max_lines: usize) -> Vec<String> {
    if max_line_chars == 0 || max_lines == 0 {
        return vec![String::new()];
    }
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    let words: Vec<&str> = s.split_whitespace().collect();
    if words.is_empty() {
        return vec![String::new()];
    }
    let mut wi = 0usize;
    while wi < words.len() {
        let word = words[wi];
        if lines.len() + 1 == max_lines {
            let mut rest = String::new();
            if !current.is_empty() {
                rest.push_str(&current);
                rest.push(' ');
            }
            rest.push_str(&words[wi..].join(" "));
            lines.push(truncate_label(&rest, max_line_chars));
            return lines;
        }
        let word_len = word.chars().count();
        if current.is_empty() {
            if word_len <= max_line_chars {
                current.push_str(word);
                wi += 1;
            } else {
                let mut chars = word.chars();
                let chunk: String = chars.by_ref().take(max_line_chars).collect();
                let rem: String = chars.collect();
                lines.push(chunk);
                if rem.is_empty() {
                    wi += 1;
                } else {
                    // Push remainder as the start of next line without skipping remaining words.
                    let mut rest_words = vec![rem.as_str()];
                    rest_words.extend_from_slice(&words[wi + 1..]);
                    let mut next = wrap_node_label(
                        &rest_words.join(" "),
                        max_line_chars,
                        max_lines.saturating_sub(lines.len()),
                    );
                    lines.append(&mut next);
                    return lines;
                }
            }
        } else if current.chars().count() + 1 + word_len <= max_line_chars {
            current.push(' ');
            current.push_str(word);
            wi += 1;
        } else {
            lines.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let p: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{p}…")
}

/// Reactive inline SVG for Cedar Policy Gatekeeper Console.
pub fn render_cedar_shield_svg() -> &'static str {
    r#"<svg class="cedar-shield-svg" viewBox="0 0 380 108" width="380" height="108" role="img" aria-label="Cedar Policy Gatekeeper shield state">
  <rect class="cs-box" x="10" y="30" width="96" height="48" rx="10"/>
  <text x="58" y="51" text-anchor="middle" class="topo-title">srx-agent</text>
  <text x="58" y="67" text-anchor="middle" class="topo-sub">Tool Request</text>
  <line class="cs-beam" pathLength="100" x1="106" y1="54" x2="162" y2="54" stroke-width="2.5"/>
  <path class="cs-shield" d="M190 16 L222 28 V54 C222 72 208 86 190 93 C172 86 158 72 158 54 V28 Z"/>
  <text x="190" y="58" text-anchor="middle" class="topo-title">GATE</text>
  <line class="cs-out" pathLength="100" x1="222" y1="54" x2="274" y2="54" stroke-width="2.5"/>
  <rect class="cs-box" x="274" y="30" width="96" height="48" rx="10"/>
  <text x="322" y="51" text-anchor="middle" class="topo-title">Host / Net</text>
  <text x="322" y="67" text-anchor="middle" class="topo-sub">Fail-Closed</text>
  <line class="cs-audit" pathLength="100" x1="190" y1="93" x2="190" y2="106" stroke-width="2"/>
</svg>"#
}

/// Reactive inline SVG concentric rings for Trishula 3-Axis Containment Deck.
pub fn render_trishula_rings_svg() -> &'static str {
    r#"<svg class="trishula-svg" viewBox="0 0 260 260" width="260" height="260" role="img" aria-label="Trishula concentric containment rings">
  <circle class="tr-egress" cx="130" cy="130" r="108" fill="none" stroke-width="4" pathLength="100"/>
  <circle class="tr-sandbox" cx="130" cy="130" r="76" fill="none" stroke-width="4" pathLength="100"/>
  <circle class="tr-autonomy" cx="130" cy="130" r="42" fill="none" stroke-width="3.5" pathLength="100"/>
  <circle class="tr-core" cx="130" cy="130" r="14"/>
  <text x="130" y="16" text-anchor="middle" class="topo-badge">EGRESS</text>
  <text x="130" y="48" text-anchor="middle" class="topo-badge">SANDBOX</text>
  <text x="130" y="82" text-anchor="middle" class="topo-badge">AUTONOMY</text>
  <text x="130" y="135" text-anchor="middle" class="tr-core-lbl">AGENT</text>
</svg>"#
}

/// Reactive inline SVG commit DAG for CAS Time-Travel `/undo` Console.
pub fn render_cas_dag_svg() -> &'static str {
    r#"<svg class="dag-svg" viewBox="0 0 640 130" width="640" height="130" role="img" aria-label="CAS HolisticCheckpoint DAG timeline">
  <line class="dag-edge" x1="70" y1="54" x2="190" y2="54" stroke-width="2.5"/>
  <line class="dag-edge" x1="190" y1="54" x2="320" y2="54" stroke-width="2.5"/>
  <line class="dag-edge dag-edge-undo" x1="320" y1="54" x2="450" y2="54" stroke-width="2.5"/>
  <path class="dag-edge dag-edge-branch" d="M190 54 C240 54, 250 102, 320 102 L560 102" fill="none" stroke-width="2.2"/>
  <g class="dag-node dag-c0"><circle cx="70" cy="54" r="15"/><text x="70" y="59" text-anchor="middle">C0</text><text x="70" y="84" text-anchor="middle" class="topo-sub">Human</text></g>
  <g class="dag-node dag-c1"><circle cx="190" cy="54" r="15"/><text x="190" y="59" text-anchor="middle">C1</text><text x="190" y="84" text-anchor="middle" class="topo-sub">Clean</text></g>
  <g class="dag-node dag-c2"><circle cx="320" cy="54" r="15"/><text x="320" y="59" text-anchor="middle">C2</text><text x="320" y="84" text-anchor="middle" class="topo-sub">Rogue</text></g>
  <g class="dag-node dag-c3"><circle cx="450" cy="54" r="15"/><text x="450" y="59" text-anchor="middle">C3</text><text x="450" y="84" text-anchor="middle" class="topo-sub">/undo</text></g>
  <g class="dag-node dag-b1"><circle cx="560" cy="102" r="15"/><text x="560" y="107" text-anchor="middle">B1</text><text x="560" y="126" text-anchor="middle" class="topo-sub">Branch</text></g>
</svg>"#
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_MERMAID_EDGES, compile_mermaid_layout, rects_overlap, render_ipc_topology_svg,
        sanitize_mermaid_block,
    };

    #[test]
    fn mermaid_multiline_wrapping_avoids_truncation_and_overlap() {
        let src = r#"flowchart TD
            A["Two-Gate Triage and Trust Ladder"] --> B["Cedar AgentPolicyGate + Origin Scope"]
        "#;
        let Some((rects, svg)) = compile_mermaid_layout(src) else {
            panic!("should compile flowchart");
        };
        assert!(
            svg.contains("<tspan "),
            "expected wrapped tspan lines: {svg}"
        );
        assert!(
            !svg.contains('…'),
            "did not expect ellipsis truncation: {svg}"
        );
        assert!(svg.contains("Trust Ladder"));
        assert!(svg.contains("Origin"));
        assert!(svg.contains("Scope"));
        assert!(!rects_overlap(rects[0], rects[1]));
    }

    #[test]
    fn mermaid_wide_lr_enables_horizontal_scroll_class() {
        let src = r#"flowchart LR
            A["Query Sources"] --> B["Two-Gate Triage and Trust Ladder"]
            B --> C["Local Full-Text Cache (.srx/research-cache)"]
            C --> D["Claim Extraction"]
            D --> E["Cross-Check Citations"]
            E --> F["PRISMA-S Receipt"]
            F --> G["Catalog & Brief Sync"]
        "#;
        let Some((rects, svg)) = compile_mermaid_layout(src) else {
            panic!("should compile LR flowchart");
        };
        assert!(
            svg.contains("class=\"mmd-svg mmd-svg--scroll\""),
            "expected scroll class on wide LR svg"
        );
        assert!(!svg.contains("style=\""), "inline styles are forbidden");
        assert!(!svg.contains("<defs"), "defs are forbidden");
        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                assert!(
                    !rects_overlap(rects[i], rects[j]),
                    "rects {i} and {j} overlap"
                );
            }
        }
    }

    #[test]
    fn mermaid_handles_multibyte_utf8_without_panicking_and_blocks_invisibles() {
        let src = "flowchart LR\n  α_node[α — β] --> γ_node[γ → δ]\n  cl\u{200B}ick α_node \"javascript:alert(1)\"\n  A --> B\u{E0041}";
        let cleaned = sanitize_mermaid_block(src).unwrap_or_default();
        assert!(!cleaned.contains("javascript:"));
        assert!(!cleaned.contains('\u{200B}'));
        assert!(!cleaned.contains('\u{E0041}'));
        let layout = compile_mermaid_layout(src);
        assert!(layout.is_some());
        if let Some((rects, svg)) = layout {
            assert_eq!(rects.len(), 2);
            assert!(svg.contains("α — β"));
        }
    }

    #[test]
    fn mermaid_rejects_quadratic_fanout_exceeding_edge_cap() {
        let lhs = (0..60)
            .map(|i| format!("L{i}"))
            .collect::<Vec<_>>()
            .join(" & ");
        let rhs = (0..60)
            .map(|i| format!("R{i}"))
            .collect::<Vec<_>>()
            .join(" & ");
        const { assert!(60 * 60 > MAX_MERMAID_EDGES) };
        let src = format!("flowchart LR\n  {lhs} --> {rhs}\n");
        assert!(compile_mermaid_layout(&src).is_none());
    }

    #[test]
    fn ipc_topology_text_fits_inside_node_rects() {
        let svg = render_ipc_topology_svg();
        for line in svg.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with("<g class=\"topo-node") {
                continue;
            }
            let Some(w_start) = trimmed.find("width=\"") else {
                continue;
            };
            let rest = &trimmed[w_start + 7..];
            let Some(w_end) = rest.find('"') else {
                continue;
            };
            let rect_w: f64 = rest[..w_end].parse().unwrap_or(0.0);
            let mut scan = trimmed;
            while let Some(t_pos) = scan.find("<text ") {
                scan = &scan[t_pos..];
                let Some(gt) = scan.find('>') else { break };
                let Some(close) = scan.find("</text>") else {
                    break;
                };
                let label = &scan[gt + 1..close];
                let char_px = if scan[..gt].contains("topo-core-title") {
                    11.5
                } else if scan[..gt].contains("topo-title") {
                    7.4
                } else {
                    6.4
                };
                let est = label.chars().count() as f64 * char_px + 20.0;
                assert!(
                    est <= rect_w,
                    "SVG text '{label}' est width {est:.1}px exceeds rect width {rect_w:.1}px"
                );
                scan = &scan[close + 7..];
            }
        }
    }

    #[test]
    fn cyclic_lr_compacts_empty_layers_to_pad() {
        let src = "flowchart LR\nA[Start] --> B[Middle]\nB --> C[End]\nC --> A\n";
        let Some((rects, _svg)) = compile_mermaid_layout(src) else {
            panic!("should compile cyclic LR flowchart");
        };
        let min_x = rects.iter().map(|r| r.x).min().unwrap_or(usize::MAX);
        assert_eq!(
            min_x, 24,
            "leftmost node must sit at pad=24 with no empty columns"
        );
    }

    #[test]
    fn mermaid_handles_utf8_caps_fanout_and_blocks_invisibles() {
        let utf8 = "flowchart LR\nA[\"Café → 🦀\"] --> B[\"日本語\"]\n";
        let Some((rects, svg)) = compile_mermaid_layout(utf8) else {
            panic!("utf8 flowchart should compile");
        };
        assert_eq!(rects.len(), 2);
        assert!(svg.contains("Café → 🦀"));
        assert!(svg.contains("日本語"));

        let lhs = (0..60)
            .map(|i| format!("L{i}"))
            .collect::<Vec<_>>()
            .join(" & ");
        let rhs = (0..60)
            .map(|i| format!("R{i}"))
            .collect::<Vec<_>>()
            .join(" & ");
        let fanout = format!("flowchart TD\n{lhs} --> {rhs}\n");
        assert!(compile_mermaid_layout(&fanout).is_none());

        let dirty = "flowchart TD\n\
A[\"tag\u{E0041}\"] --> B[\"ok\"]\n\
C[\"hf\u{3164}\"] --> B\n\
D[\"zw\u{200B}\"] --> B\n\
E[\"vs\u{FE0F}\"] --> B\n\
F[\"bd\u{202E}\"] --> B\n\
G[\"clean\"] --> H[\"node\"]\n";
        let clean = super::sanitize_mermaid_block(dirty).unwrap_or_default();
        assert!(!clean.contains("tag"));
        assert!(!clean.contains("hf"));
        assert!(!clean.contains("zw"));
        assert!(!clean.contains("vs"));
        assert!(!clean.contains("bd"));
        assert!(clean.contains("G[\"clean\"] --> H[\"node\"]"));
    }

    #[test]
    fn adr0034_mermaid_rejects_deprecated_format_and_interlinear_scalars() {
        for ch in ['\u{206A}', '\u{FFF9}', '\u{FE0F}'] {
            assert!(
                super::is_forbidden_mermaid_char(ch),
                "missing U+{:04X}",
                ch as u32
            );
        }
        assert!(!super::is_forbidden_mermaid_char('\t'));
    }
}
