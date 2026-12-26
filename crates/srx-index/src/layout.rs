//! Deterministic bounded Fruchterman-Reingold force-directed Graph View layout (`FF-235`).
//!
//! Seeds initial positions from `BLAKE3(vault_id || slug)` (zero system RNG), caps nodes at `500`,
//! edges at `2,000`, and iterations at `120`, and emits integer coordinates in `0..=10_000` bp.

use crate::graph::next_graph_rev;
use crate::store::SqliteSearchIndex;
use crate::types::IndexError;
use rusqlite::params;
use srx_proto::{GraphForceLayoutResp, GraphLayoutEdge, GraphLayoutNode};
use std::collections::BTreeMap;

/// Hard ceiling on nodes laid out in one Graph View frame.
pub const MAX_LAYOUT_NODES: u32 = 500;
/// Hard ceiling on edges included in one Graph View frame.
pub const MAX_LAYOUT_EDGES: u32 = 2_000;
/// Hard ceiling on Fruchterman-Reingold relaxation iterations.
pub const MAX_LAYOUT_ITERATIONS: u16 = 120;
/// Maximum normalized integer basis-point coordinate.
pub const LAYOUT_COORD_MAX_BP: u16 = 10_000;

fn storage_err(err: rusqlite::Error) -> IndexError {
    IndexError::Storage {
        detail: err.to_string(),
    }
}

fn seed_pos(vault_id: &[u8; 32], slug: &str) -> (f64, f64) {
    let mut hasher = blake3::Hasher::new();
    hasher.update(vault_id);
    hasher.update(slug.as_bytes());
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    let rx = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let ry = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
    let x = f64::from(rx) / f64::from(u32::MAX);
    let y = f64::from(ry) / f64::from(u32::MAX);
    (x.clamp(0.05, 0.95), y.clamp(0.05, 0.95))
}

/// Computes a deterministic integer-normalized force layout for pages in `vault_id`.
pub fn compute_force_layout(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    max_nodes: u32,
    max_edges: u32,
    iterations: u16,
) -> Result<GraphForceLayoutResp, IndexError> {
    let rev = next_graph_rev(idx, vault_id)?;
    let node_cap = usize::try_from(max_nodes.clamp(1, MAX_LAYOUT_NODES)).unwrap_or(500);
    let edge_cap = usize::try_from(max_edges.clamp(0, MAX_LAYOUT_EDGES)).unwrap_or(2_000);
    let iter_cap = iterations.min(MAX_LAYOUT_ITERATIONS);

    let conn = idx.lock_conn()?;
    let mut stmt = conn
        .prepare(
            "SELECT slug, title, grammar
             FROM graph_pages
             WHERE vault_id = ?1
             ORDER BY slug ASC
             LIMIT ?2",
        )
        .map_err(storage_err)?;
    let rows = stmt
        .query_map(
            params![&vault_id[..], i64::try_from(node_cap + 1).unwrap_or(501)],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .map_err(storage_err)?;

    let mut raw_nodes: Vec<(String, String, u8)> = Vec::new();
    for item in rows {
        let (slug, title, grammar) = item.map_err(storage_err)?;
        raw_nodes.push((
            slug,
            title,
            u8::try_from(grammar.clamp(0, 255)).unwrap_or(0),
        ));
    }
    let mut truncated = raw_nodes.len() > node_cap;
    if truncated {
        raw_nodes.truncate(node_cap);
    }

    if raw_nodes.is_empty() {
        return Ok(GraphForceLayoutResp {
            graph_rev: rev,
            iterations_run: 0,
            truncated: false,
            nodes: Vec::new(),
            edges: Vec::new(),
        });
    }

    let mut index_by_slug: BTreeMap<String, usize> = BTreeMap::new();
    for (i, (slug, _, _)) in raw_nodes.iter().enumerate() {
        index_by_slug.insert(slug.to_ascii_lowercase(), i);
    }

    let mut edges: Vec<GraphLayoutEdge> = Vec::new();
    let mut degrees: Vec<u32> = vec![0; raw_nodes.len()];
    if edge_cap > 0 {
        let mut estmt = conn
            .prepare(
                "SELECT p.slug, l.dst_key, l.dst_kind
                 FROM graph_links l
                 JOIN graph_blocks b ON b.block_id = l.src_block_id AND b.vault_id = l.vault_id
                 JOIN graph_pages p ON p.page_id = b.page_id AND p.vault_id = l.vault_id
                 WHERE l.vault_id = ?1 AND l.dst_kind IN ('page','tag','alias')
                 ORDER BY p.slug ASC, l.dst_key ASC",
            )
            .map_err(storage_err)?;
        let erows = estmt
            .query_map(params![&vault_id[..]], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(storage_err)?;
        for item in erows {
            let (src_slug, dst_key, kind) = item.map_err(storage_err)?;
            let Some(&src_i) = index_by_slug.get(&src_slug.to_ascii_lowercase()) else {
                continue;
            };
            let Some(&dst_i) = index_by_slug.get(&dst_key.to_ascii_lowercase()) else {
                continue;
            };
            if src_i == dst_i {
                continue;
            }
            if edges.len() >= edge_cap {
                truncated = true;
                break;
            }
            degrees[src_i] = degrees[src_i].saturating_add(1);
            degrees[dst_i] = degrees[dst_i].saturating_add(1);
            edges.push(GraphLayoutEdge {
                src_idx: u16::try_from(src_i).unwrap_or(u16::MAX),
                dst_idx: u16::try_from(dst_i).unwrap_or(u16::MAX),
                kind,
            });
        }
    }

    let n = raw_nodes.len();
    let mut pos: Vec<(f64, f64)> = raw_nodes
        .iter()
        .map(|(slug, _, _)| seed_pos(vault_id, slug))
        .collect();

    if n > 1 && iter_cap > 0 {
        let k = (1.0 / (n as f64)).sqrt().max(0.05);
        let mut disp: Vec<(f64, f64)> = vec![(0.0, 0.0); n];
        for step in 0..iter_cap {
            disp.fill((0.0, 0.0));
            for i in 0..n {
                for j in (i + 1)..n {
                    let dx = pos[i].0 - pos[j].0;
                    let dy = pos[i].1 - pos[j].1;
                    let dist = (dx * dx + dy * dy).sqrt().max(0.0001);
                    let rep = (k * k) / dist;
                    let fx = (dx / dist) * rep;
                    let fy = (dy / dist) * rep;
                    disp[i].0 += fx;
                    disp[i].1 += fy;
                    disp[j].0 -= fx;
                    disp[j].1 -= fy;
                }
            }
            for e in &edges {
                let s = usize::from(e.src_idx);
                let d = usize::from(e.dst_idx);
                if s >= n || d >= n {
                    continue;
                }
                let dx = pos[s].0 - pos[d].0;
                let dy = pos[s].1 - pos[d].1;
                let dist = (dx * dx + dy * dy).sqrt().max(0.0001);
                let att = (dist * dist) / k;
                let fx = (dx / dist) * att;
                let fy = (dy / dist) * att;
                disp[s].0 -= fx;
                disp[s].1 -= fy;
                disp[d].0 += fx;
                disp[d].1 += fy;
            }
            let temp = 0.12 * (1.0 - f64::from(step) / f64::from(iter_cap));
            for i in 0..n {
                let dlen = (disp[i].0 * disp[i].0 + disp[i].1 * disp[i].1)
                    .sqrt()
                    .max(0.0001);
                let move_len = dlen.min(temp);
                pos[i].0 = (pos[i].0 + (disp[i].0 / dlen) * move_len).clamp(0.0, 1.0);
                pos[i].1 = (pos[i].1 + (disp[i].1 / dlen) * move_len).clamp(0.0, 1.0);
            }
        }
    }

    let (mut min_x, mut max_x, mut min_y, mut max_y) = (1.0_f64, 0.0_f64, 1.0_f64, 0.0_f64);
    for &(x, y) in &pos {
        min_x = min_x.min(x);
        max_x = max_x.max(x);
        min_y = min_y.min(y);
        max_y = max_y.max(y);
    }
    let span_x = (max_x - min_x).max(0.0001);
    let span_y = (max_y - min_y).max(0.0001);

    let mut nodes = Vec::with_capacity(n);
    for (i, (slug, title, grammar)) in raw_nodes.into_iter().enumerate() {
        let (x_bp, y_bp) = if n == 1 {
            (5_000, 5_000)
        } else {
            let nx = ((pos[i].0 - min_x) / span_x) * 9_000.0 + 500.0;
            let ny = ((pos[i].1 - min_y) / span_y) * 9_000.0 + 500.0;
            (
                (nx.round() as i64).clamp(0, i64::from(LAYOUT_COORD_MAX_BP)) as u16,
                (ny.round() as i64).clamp(0, i64::from(LAYOUT_COORD_MAX_BP)) as u16,
            )
        };
        nodes.push(GraphLayoutNode {
            slug,
            title,
            grammar,
            degree: degrees[i],
            x_bp,
            y_bp,
        });
    }

    Ok(GraphForceLayoutResp {
        graph_rev: rev,
        iterations_run: if n > 1 { iter_cap } else { 0 },
        truncated,
        nodes,
        edges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::index_vault_text;
    use srx_onnx::OfflineEmbedder;
    use srx_proto::TrustRank;
    use std::sync::Arc;

    #[test]
    fn force_layout_is_deterministic_bounded_and_reports_truncation() {
        let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
            .unwrap_or_else(|e| panic!("open: {e}"));
        let vault_id = *blake3::hash(b"layout-vault").as_bytes();
        let empty = compute_force_layout(&idx, &vault_id, 50, 100, 20)
            .unwrap_or_else(|e| panic!("empty: {e}"));
        assert!(empty.nodes.is_empty());

        for (p, body) in [
            ("pages/alpha.md", "- Links to [[beta]]\n"),
            ("pages/beta.md", "- Links to [[gamma]]\n"),
            ("pages/gamma.md", "- Links to [[alpha]]\n"),
        ] {
            index_vault_text(
                &idx,
                &vault_id,
                p,
                true,
                body,
                1,
                *blake3::hash(body.as_bytes()).as_bytes(),
                TrustRank::RepoUnverified,
            )
            .unwrap_or_else(|e| panic!("idx {p}: {e}"));
        }

        let r1 = compute_force_layout(&idx, &vault_id, 50, 100, 40)
            .unwrap_or_else(|e| panic!("r1: {e}"));
        let r2 = compute_force_layout(&idx, &vault_id, 50, 100, 40)
            .unwrap_or_else(|e| panic!("r2: {e}"));
        assert_eq!(r1, r2);
        assert_eq!(r1.nodes.len(), 3);
        assert_eq!(r1.edges.len(), 3);
        assert!(!r1.truncated);
        assert!(
            r1.nodes
                .iter()
                .all(|n| n.x_bp <= LAYOUT_COORD_MAX_BP && n.y_bp <= LAYOUT_COORD_MAX_BP)
        );

        let capped = compute_force_layout(&idx, &vault_id, 2, 1, 10)
            .unwrap_or_else(|e| panic!("capped: {e}"));
        assert_eq!(capped.nodes.len(), 2);
        assert!(capped.truncated);
    }
}
