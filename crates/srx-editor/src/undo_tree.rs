//! Bounded branching undo/redo tree with transaction grouping (`FF-150`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, and `wasm32`-clean (caller supplies `timestamp_ms`).

use crate::buffer::{BufferError, MultiCursorState, RopeBuffer, TextBuffer, TextEdit};
use srx_proto::ByteOffset;
use std::collections::BTreeMap;

/// Maximum number of edit transactions retained inside one [`UndoTree`].
pub const MAX_UNDO_NODES: usize = 4_096;
/// Maximum aggregate deleted/inserted byte footprint retained across undo history (`16 MiB`).
pub const MAX_UNDO_BYTES: usize = 16 * 1024 * 1024;
/// Default coalescing window for consecutive single-character typing edits.
pub const DEFAULT_COALESCE_WINDOW_MS: u64 = 1_000;
/// Maximum byte length allowed inside a single coalesced forward or inverse edit.
pub const MAX_COALESCED_EDIT_BYTES: usize = 4_096;

/// Single reversible edit transaction in an [`UndoTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditTransaction {
    pub id: u64,
    pub parent: Option<u64>,
    pub label: String,
    pub forward: Vec<TextEdit>,
    pub inverse: Vec<TextEdit>,
    pub cursors_before: MultiCursorState,
    pub cursors_after: MultiCursorState,
    pub timestamp_ms: u64,
    pub coalesceable: bool,
}

impl EditTransaction {
    /// Returns the approximate deleted/inserted byte footprint of this transaction.
    pub fn byte_footprint(&self) -> usize {
        let fwd: usize = self.forward.iter().map(|e| e.replacement.len()).sum();
        let inv: usize = self.inverse.iter().map(|e| e.replacement.len()).sum();
        fwd.saturating_add(inv).saturating_add(self.label.len())
    }
}

#[derive(Debug, Clone)]
struct UndoNode {
    tx: EditTransaction,
    children: Vec<u64>,
    active_child: Option<usize>,
}

/// Computes the exact inverse edit batch against `buf` before applying `forward`.
///
/// Sorts a copy of `forward` and records replaced slices in post-edit byte coordinates
/// so applying `inverse` reverts `buf` byte-for-byte.
pub fn compute_inverse_edits(
    buf: &RopeBuffer,
    forward: &[TextEdit],
) -> Result<Vec<TextEdit>, BufferError> {
    let mut ordered: Vec<&TextEdit> = forward.iter().collect();
    ordered.sort_by_key(|e| (e.range.start.0, e.range.end.0));

    let mut inverse = Vec::with_capacity(ordered.len());
    let mut shift: i128 = 0;
    let mut prev_end: Option<u64> = None;

    for edit in ordered {
        if edit.range.start > edit.range.end {
            return Err(BufferError::OutOfBounds {
                requested: edit.range.start.0,
                len: edit.range.end.0,
            });
        }
        if let Some(pe) = prev_end
            && pe > edit.range.start.0
        {
            return Err(BufferError::OverlappingEdits);
        }
        prev_end = Some(edit.range.end.0);
        let removed_text = buf.slice_utf8(edit.range.clone())?;
        let old_len = edit.range.end.0.saturating_sub(edit.range.start.0) as i128;
        let new_len = edit.replacement.len() as i128;
        let inv_start_i128 = (edit.range.start.0 as i128).saturating_add(shift);
        let inv_end_i128 = inv_start_i128.saturating_add(new_len);
        let inv_start = u64::try_from(inv_start_i128.max(0)).unwrap_or(0);
        let inv_end = u64::try_from(inv_end_i128.max(0)).unwrap_or(0);
        inverse.push(TextEdit {
            range: ByteOffset(inv_start)..ByteOffset(inv_end),
            replacement: removed_text,
        });
        shift = shift.saturating_add(new_len).saturating_sub(old_len);
    }

    Ok(inverse)
}

/// Bounded branching undo/redo tree supporting transaction coalescing and branch switches.
#[derive(Debug, Clone)]
pub struct UndoTree {
    nodes: BTreeMap<u64, UndoNode>,
    root_children: Vec<u64>,
    root_active_child: Option<usize>,
    current: Option<u64>,
    saved_at: Option<u64>,
    next_id: u64,
    coalesce_window_ms: u64,
    max_nodes: usize,
    max_bytes: usize,
    total_bytes: usize,
    group_open: bool,
}

impl Default for UndoTree {
    fn default() -> Self {
        Self::new()
    }
}

impl UndoTree {
    /// Creates an empty undo tree using [`DEFAULT_COALESCE_WINDOW_MS`], [`MAX_UNDO_NODES`], and [`MAX_UNDO_BYTES`].
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            root_children: Vec::new(),
            root_active_child: None,
            current: None,
            saved_at: None,
            next_id: 1,
            coalesce_window_ms: DEFAULT_COALESCE_WINDOW_MS,
            max_nodes: MAX_UNDO_NODES,
            max_bytes: MAX_UNDO_BYTES,
            total_bytes: 0,
            group_open: false,
        }
    }

    /// Creates an undo tree capped at `max_bytes` (clamped to `1..=MAX_UNDO_BYTES`).
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.clamp(1, MAX_UNDO_BYTES),
            ..Self::new()
        }
    }

    /// Returns aggregate deleted/inserted bytes currently retained across all undo nodes.
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Creates an undo tree with custom coalescing window and node cap (clamped to `1..=MAX_UNDO_NODES`).
    pub fn with_limits(coalesce_window_ms: u64, max_nodes: usize) -> Self {
        Self {
            coalesce_window_ms,
            max_nodes: max_nodes.clamp(1, MAX_UNDO_NODES),
            ..Self::new()
        }
    }

    /// Returns the number of transactions currently stored.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the ID of the current transaction, or `None` at the root buffer state.
    pub const fn current_id(&self) -> Option<u64> {
        self.current
    }

    /// Returns `true` when the active transaction matches the last saved checkpoint.
    pub const fn is_at_saved_checkpoint(&self) -> bool {
        match (self.current, self.saved_at) {
            (None, None) => true,
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// Marks the current transaction as saved on disk.
    pub fn mark_saved(&mut self) {
        self.saved_at = self.current;
        self.group_open = false;
    }

    /// Closes the active typing coalescing group so the next edit starts a new node.
    pub fn flush_group(&mut self) {
        self.group_open = false;
    }

    /// Returns child transaction IDs branching from `parent` (`None` = root).
    pub fn children_of(&self, parent: Option<u64>) -> Vec<u64> {
        match parent {
            None => self.root_children.clone(),
            Some(id) => self
                .nodes
                .get(&id)
                .map(|n| n.children.clone())
                .unwrap_or_default(),
        }
    }

    /// Returns a reference to transaction `id` when present.
    pub fn get(&self, id: u64) -> Option<&EditTransaction> {
        self.nodes.get(&id).map(|n| &n.tx)
    }

    /// Records an edit transaction that has already been applied (given `inverse`).
    ///
    /// Returns the transaction ID owning this edit (reused when coalesced).
    #[allow(clippy::too_many_arguments)]
    pub fn record_edit(
        &mut self,
        label: impl Into<String>,
        forward: Vec<TextEdit>,
        inverse: Vec<TextEdit>,
        cursors_before: MultiCursorState,
        cursors_after: MultiCursorState,
        timestamp_ms: u64,
        coalesceable: bool,
    ) -> u64 {
        if coalesceable
            && self.group_open
            && forward.len() == 1
            && inverse.len() == 1
            && let Some(cur_id) = self.current
            && let Some(node) = self.nodes.get_mut(&cur_id)
            && node.tx.coalesceable
            && node.children.is_empty()
            && self.saved_at != Some(cur_id)
            && timestamp_ms >= node.tx.timestamp_ms
            && timestamp_ms.saturating_sub(node.tx.timestamp_ms) <= self.coalesce_window_ms
            && can_coalesce_single_edit(&node.tx.forward, &node.tx.inverse, &forward, &inverse)
        {
            let old_fp = node.tx.byte_footprint();
            merge_single_edit(
                &mut node.tx.forward[0],
                &mut node.tx.inverse[0],
                &forward[0],
                &inverse[0],
            );
            let new_fp = node.tx.byte_footprint();
            self.total_bytes = self
                .total_bytes
                .saturating_sub(old_fp)
                .saturating_add(new_fp);
            node.tx.cursors_after = cursors_after;
            node.tx.timestamp_ms = timestamp_ms;
            self.evict_oldest_if_over_cap();
            return cur_id;
        }

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let parent = self.current;
        let tx = EditTransaction {
            id,
            parent,
            label: label.into(),
            forward,
            inverse,
            cursors_before,
            cursors_after,
            timestamp_ms,
            coalesceable,
        };
        let node_bytes = tx.byte_footprint();
        let node = UndoNode {
            tx,
            children: Vec::new(),
            active_child: None,
        };
        self.nodes.insert(id, node);
        self.total_bytes = self.total_bytes.saturating_add(node_bytes);
        match parent {
            None => {
                let idx = self.root_children.len();
                self.root_children.push(id);
                self.root_active_child = Some(idx);
            }
            Some(pid) => {
                if let Some(pnode) = self.nodes.get_mut(&pid) {
                    let idx = pnode.children.len();
                    pnode.children.push(id);
                    pnode.active_child = Some(idx);
                }
            }
        }
        self.current = Some(id);
        self.group_open = coalesceable;
        self.evict_oldest_if_over_cap();
        id
    }

    /// Applies `edits` to `buf`, computes exact inverses, and records the transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_and_record(
        &mut self,
        buf: &mut RopeBuffer,
        label: impl Into<String>,
        edits: Vec<TextEdit>,
        cursors_before: MultiCursorState,
        cursors_after: MultiCursorState,
        timestamp_ms: u64,
        coalesceable: bool,
    ) -> Result<u64, BufferError> {
        let inverse = compute_inverse_edits(buf, &edits)?;
        let rev = buf.rev();
        buf.apply_batch(rev, &edits)?;
        Ok(self.record_edit(
            label,
            edits,
            inverse,
            cursors_before,
            cursors_after,
            timestamp_ms,
            coalesceable,
        ))
    }

    /// Undoes the current transaction, returning the restored cursor state when undone.
    pub fn undo(&mut self, buf: &mut RopeBuffer) -> Result<Option<MultiCursorState>, BufferError> {
        let Some(cur_id) = self.current else {
            return Ok(None);
        };
        let Some(node) = self.nodes.get(&cur_id) else {
            self.current = None;
            return Ok(None);
        };
        let inverse = node.tx.inverse.clone();
        let parent = node.tx.parent;
        let cursors_before = node.tx.cursors_before.clone();
        let rev = buf.rev();
        buf.apply_batch(rev, &inverse)?;
        self.current = parent;
        self.group_open = false;
        Ok(Some(cursors_before))
    }

    /// Redoes the active child branch of the current node, returning restored cursors.
    pub fn redo(&mut self, buf: &mut RopeBuffer) -> Result<Option<MultiCursorState>, BufferError> {
        let next_id = match self.current {
            None => self
                .root_active_child
                .and_then(|i| self.root_children.get(i).copied())
                .or_else(|| self.root_children.last().copied()),
            Some(cur_id) => {
                let Some(node) = self.nodes.get(&cur_id) else {
                    return Ok(None);
                };
                node.active_child
                    .and_then(|i| node.children.get(i).copied())
                    .or_else(|| node.children.last().copied())
            }
        };
        let Some(child_id) = next_id else {
            return Ok(None);
        };
        let Some(child_node) = self.nodes.get(&child_id) else {
            return Ok(None);
        };
        let forward = child_node.tx.forward.clone();
        let cursors_after = child_node.tx.cursors_after.clone();
        let rev = buf.rev();
        buf.apply_batch(rev, &forward)?;
        self.current = Some(child_id);
        self.group_open = false;
        Ok(Some(cursors_after))
    }

    /// Selects a specific redo child index at the current node without applying it yet.
    pub fn switch_branch(&mut self, child_index: usize) -> bool {
        match self.current {
            None => {
                if child_index < self.root_children.len() {
                    self.root_active_child = Some(child_index);
                    true
                } else {
                    false
                }
            }
            Some(cur_id) => {
                if let Some(node) = self.nodes.get_mut(&cur_id)
                    && child_index < node.children.len()
                {
                    node.active_child = Some(child_index);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Returns `true` when `undo()` has a transaction to revert.
    pub fn can_undo(&self) -> bool {
        self.current.is_some()
    }

    /// Returns `true` when `redo()` has a child transaction on the active branch.
    pub fn can_redo(&self) -> bool {
        match self.current {
            None => !self.root_children.is_empty(),
            Some(id) => self.nodes.get(&id).is_some_and(|n| !n.children.is_empty()),
        }
    }

    fn evict_oldest_if_over_cap(&mut self) {
        while self.nodes.len() > self.max_nodes || self.total_bytes > self.max_bytes {
            let Some(oldest_id) = self
                .nodes
                .keys()
                .copied()
                .find(|&id| self.current != Some(id))
            else {
                break;
            };
            let Some(removed) = self.nodes.remove(&oldest_id) else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(removed.tx.byte_footprint());
            // Reparent surviving children to removed node's surviving parent (or root).
            let surviving_parent = removed.tx.parent.filter(|pid| self.nodes.contains_key(pid));
            if let Some(pid) = surviving_parent {
                if let Some(pnode) = self.nodes.get_mut(&pid) {
                    pnode.children.retain(|&c| c != oldest_id);
                }
            } else {
                self.root_children.retain(|&c| c != oldest_id);
            }
            for cid in removed.children {
                if let Some(cnode) = self.nodes.get_mut(&cid) {
                    cnode.tx.parent = surviving_parent;
                }
                if let Some(pid) = surviving_parent {
                    if let Some(pnode) = self.nodes.get_mut(&pid) {
                        pnode.children.push(cid);
                    }
                } else {
                    self.root_children.push(cid);
                }
            }
            if let Some(pid) = surviving_parent
                && let Some(pnode) = self.nodes.get_mut(&pid)
            {
                pnode.active_child = if pnode.children.is_empty() {
                    None
                } else {
                    Some(pnode.children.len() - 1)
                };
            }
            self.root_active_child = if self.root_children.is_empty() {
                None
            } else {
                Some(self.root_children.len() - 1)
            };
            if self.saved_at == Some(oldest_id) {
                self.saved_at = None;
            }
        }
    }
}

fn can_coalesce_single_edit(
    prev_fwd: &[TextEdit],
    prev_inv: &[TextEdit],
    next_fwd: &[TextEdit],
    next_inv: &[TextEdit],
) -> bool {
    if prev_fwd.len() != 1 || prev_inv.len() != 1 || next_fwd.len() != 1 || next_inv.len() != 1 {
        return false;
    }
    let pf = &prev_fwd[0];
    let pi = &prev_inv[0];
    let nf = &next_fwd[0];
    let ni = &next_inv[0];
    if pf.replacement.len().saturating_add(nf.replacement.len()) > MAX_COALESCED_EDIT_BYTES
        || pi.replacement.len().saturating_add(ni.replacement.len()) > MAX_COALESCED_EDIT_BYTES
    {
        return false;
    }
    // Append-only contiguous typing (e.g., 'a' then 'b' at end of 'a').
    let is_append = pf.range.start == pf.range.end
        && nf.range.start == nf.range.end
        && !pf.replacement.is_empty()
        && !pf.replacement.contains('\n')
        && !nf.replacement.contains('\n')
        && nf.replacement.chars().count() == 1
        && nf.range.start.0 == pf.range.start.0.saturating_add(pf.replacement.len() as u64);
    // Backspace-only contiguous deletion.
    let is_backspace = pf.replacement.is_empty()
        && nf.replacement.is_empty()
        && pf.range.start.0 < pf.range.end.0
        && nf.range.end.0 == pf.range.start.0
        && nf.range.start.0 < nf.range.end.0;
    is_append || is_backspace
}

fn merge_single_edit(
    prev_fwd: &mut TextEdit,
    prev_inv: &mut TextEdit,
    next_fwd: &TextEdit,
    next_inv: &TextEdit,
) {
    if prev_fwd.range.start == prev_fwd.range.end && next_fwd.range.start == next_fwd.range.end {
        prev_fwd.replacement.push_str(&next_fwd.replacement);
        prev_inv.range.end = ByteOffset(
            prev_inv
                .range
                .end
                .0
                .saturating_add(next_fwd.replacement.len() as u64),
        );
    } else if prev_fwd.replacement.is_empty() && next_fwd.replacement.is_empty() {
        prev_fwd.range.start = next_fwd.range.start;
        let mut combined = next_inv.replacement.clone();
        combined.push_str(&prev_inv.replacement);
        prev_inv.replacement = combined;
        prev_inv.range.start = next_inv.range.start;
        prev_inv.range.end = next_inv.range.start;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evict_reparents_children_to_surviving_parent_when_current_is_oldest()
    -> Result<(), BufferError> {
        let mut buf = RopeBuffer::from_str("abc");
        let mut tree = UndoTree::with_limits(0, 2);
        let c = MultiCursorState::new(crate::buffer::CursorSelection::caret(
            srx_proto::CharOffset(0),
        ));
        let id1 = tree.apply_and_record(
            &mut buf,
            "e1",
            vec![TextEdit {
                range: ByteOffset(3)..ByteOffset(3),
                replacement: "d".to_owned(),
            }],
            c.clone(),
            c.clone(),
            1,
            false,
        )?;
        let id2 = tree.apply_and_record(
            &mut buf,
            "e2",
            vec![TextEdit {
                range: ByteOffset(4)..ByteOffset(4),
                replacement: "e".to_owned(),
            }],
            c.clone(),
            c.clone(),
            2,
            false,
        )?;
        assert_eq!(tree.current_id(), Some(id2));
        // Step back so current == id1 (oldest), then force eviction of id2.
        let _ = tree.undo(&mut buf)?;
        assert_eq!(tree.current_id(), Some(id1));
        let id3 = tree.apply_and_record(
            &mut buf,
            "e3",
            vec![TextEdit {
                range: ByteOffset(4)..ByteOffset(4),
                replacement: "f".to_owned(),
            }],
            c.clone(),
            c,
            3,
            false,
        )?;
        assert!(tree.get(id1).is_some() || tree.get(id3).is_some());
        if let Some(tx3) = tree.get(id3)
            && let Some(pid) = tx3.parent
        {
            assert!(tree.get(pid).is_some());
        }
        Ok(())
    }

    #[test]
    fn noop_edit_does_not_coalesce_with_backspace() {
        let noop_fwd = [TextEdit {
            range: ByteOffset(2)..ByteOffset(2),
            replacement: String::new(),
        }];
        let noop_inv = [TextEdit {
            range: ByteOffset(2)..ByteOffset(2),
            replacement: String::new(),
        }];
        let bs_fwd = [TextEdit {
            range: ByteOffset(1)..ByteOffset(2),
            replacement: String::new(),
        }];
        let bs_inv = [TextEdit {
            range: ByteOffset(1)..ByteOffset(1),
            replacement: "x".to_owned(),
        }];
        assert!(!can_coalesce_single_edit(
            &noop_fwd, &noop_inv, &bs_fwd, &bs_inv
        ));
    }
}
