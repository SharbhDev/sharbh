//! Clean-room convergent CRDT store with undo barriers and anti-bomb guards
//! (`FF-105`, `COL-01`, `CLB-01`, `CLB-10`).

use crate::{ChangeId, CollabError, CrdtStore, hex_encode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum encoded CRDT delta frame size (`512 KiB`, `CLB-10`).
pub const MAX_DELTA_FRAME_BYTES: usize = 512 * 1024;
/// Maximum operation count permitted inside one CRDT delta frame (`CLB-10`).
pub const MAX_DELTA_OPS: usize = 10_000;
/// Maximum allowed expansion ratio between wire bytes and declared uncompressed size (`CLB-10`).
pub const MAX_EXPANSION_RATIO: usize = 16;
/// Idle RSS ceiling above which `compact` increments diagnostic eviction counters.
pub const IDLE_RSS_COMPACT_BYTES: usize = 40 * 1024 * 1024;
/// Canonical ordered pins document ID (`specs/collab.md` §3.2).
pub const PINS_DOC_ID: &str = "srx:pins:v1";
/// Maximum permitted length for a CRDT `doc_id`.
pub const MAX_DOC_ID_BYTES: usize = 256;
/// Maximum permitted length for a pin `thread_id`.
pub const MAX_PIN_ID_BYTES: usize = 256;
/// Maximum permitted ordered pins inside `srx:pins:v1`.
pub const MAX_PINS: usize = 256;
/// Maximum distinct documents tracked inside [`LocalCrdtStore`].
pub const MAX_CRDT_DOCS: usize = 256;
/// Maximum distinct operations stored inside one CRDT document.
pub const MAX_OPS_PER_DOC: usize = 16_384;
/// Maximum blocked/tombstoned inverse operation IDs stored inside one CRDT document.
pub const MAX_BLOCKED_OPS_PER_DOC: usize = 16_384;
/// Maximum UTF-8 byte length permitted for a CRDT operation key.
pub const MAX_CRDT_KEY_BYTES: usize = 1_024;
/// Maximum UTF-8 byte length permitted for a CRDT operation value.
pub const MAX_CRDT_VALUE_BYTES: usize = 256 * 1024;

fn validate_crdt_key(key: &str) -> Result<(), CollabError> {
    if key.trim().is_empty()
        || key.len() > MAX_CRDT_KEY_BYTES
        || key
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(CollabError::Transport("invalid CRDT key".to_owned()));
    }
    Ok(())
}

fn validate_crdt_op(op: &CrdtOp) -> Result<(), CollabError> {
    if op.inverse_of == Some(op.op_id) {
        return Err(CollabError::Transport(
            "CRDT op cannot be inverse of itself".to_owned(),
        ));
    }
    validate_crdt_key(&op.key)?;
    if let Some(ref val) = op.value
        && val.len() > MAX_CRDT_VALUE_BYTES
    {
        return Err(CollabError::CrdtRssBudgetExceeded {
            rss_bytes: val.len(),
            limit_bytes: MAX_CRDT_VALUE_BYTES,
        });
    }
    Ok(())
}

fn validate_doc_id(doc_id: &str) -> Result<(), CollabError> {
    if doc_id
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
        || doc_id.trim().is_empty()
        || doc_id.trim() != doc_id
        || doc_id.len() > MAX_DOC_ID_BYTES
    {
        return Err(CollabError::Transport("invalid doc_id".to_owned()));
    }
    Ok(())
}

fn ensure_doc_capacity(docs: &BTreeMap<String, DocState>, doc_id: &str) -> Result<(), CollabError> {
    if !docs.contains_key(doc_id) && docs.len() >= MAX_CRDT_DOCS {
        return Err(CollabError::Transport(format!(
            "CRDT document count exceeds {MAX_CRDT_DOCS}"
        )));
    }
    Ok(())
}

/// One deterministic convergent CRDT operation ordered by `(lamport, peer_id, op_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrdtOp {
    pub op_id: [u8; 32],
    pub lamport: u64,
    pub peer_id: [u8; 32],
    pub key: String,
    pub value: Option<String>,
    pub inverse_of: Option<[u8; 32]>,
    pub deleted: bool,
}

impl CrdtOp {
    fn sort_key(&self) -> (u64, [u8; 32], [u8; 32]) {
        (self.lamport, self.peer_id, self.op_id)
    }
}

/// Wire delta frame guarded by size, op-count, and expansion-ratio limits (`CLB-10`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrdtDeltaFrame {
    pub version: u8,
    pub declared_uncompressed_bytes: usize,
    pub ops: Vec<CrdtOp>,
}

impl CrdtDeltaFrame {
    /// Validates anti-bomb ceilings before mutating any CRDT document state.
    pub fn validate(&self, wire_len: usize) -> Result<(), CollabError> {
        if self.version != 1 {
            return Err(CollabError::Transport(format!(
                "unsupported CRDT delta version {}",
                self.version
            )));
        }
        if wire_len > MAX_DELTA_FRAME_BYTES {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: wire_len,
                limit_bytes: MAX_DELTA_FRAME_BYTES,
            });
        }
        if self.ops.len() > MAX_DELTA_OPS {
            return Err(CollabError::Transport(format!(
                "CRDT delta op count {} exceeds {MAX_DELTA_OPS}",
                self.ops.len()
            )));
        }
        let max_uncompressed = wire_len.max(1).saturating_mul(MAX_EXPANSION_RATIO);
        if self.declared_uncompressed_bytes > max_uncompressed {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: self.declared_uncompressed_bytes,
                limit_bytes: max_uncompressed,
            });
        }
        let actual_ops_bytes = self
            .ops
            .iter()
            .map(|o| {
                96usize
                    .saturating_add(o.key.len())
                    .saturating_add(o.value.as_ref().map_or(0, String::len))
            })
            .fold(0usize, usize::saturating_add);
        if actual_ops_bytes > max_uncompressed {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: actual_ops_bytes,
                limit_bytes: max_uncompressed,
            });
        }
        for op in &self.ops {
            validate_crdt_op(op)?;
        }
        Ok(())
    }
}

#[derive(Default, Clone, Debug)]
struct DocState {
    ops: BTreeMap<[u8; 32], CrdtOp>,
    // Ops blocked by an explicit undo barrier / compensating rollback (CLB-01).
    blocked_ops: BTreeSet<[u8; 32]>,
    // Deterministic Lamport-ordered LWW values per key.
    latest: BTreeMap<String, CrdtOp>,
    pins: Vec<String>,
    undo_barrier_lamport: u64,
}

impl DocState {
    fn check_incoming_capacity(&self, ops: &[CrdtOp]) -> Result<(), CollabError> {
        let mut new_ops = BTreeSet::new();
        let mut new_blocked = BTreeSet::new();
        for op in ops {
            if !self.blocked_ops.contains(&op.op_id) {
                if !self.ops.contains_key(&op.op_id) {
                    new_ops.insert(op.op_id);
                }
                if let Some(target_id) = op.inverse_of
                    && !self.blocked_ops.contains(&target_id)
                {
                    new_blocked.insert(target_id);
                }
                if self.undo_barrier_lamport > 0
                    && op.lamport <= self.undo_barrier_lamport
                    && op.inverse_of.is_none()
                {
                    new_blocked.insert(op.op_id);
                }
            }
        }
        let projected_ops = self.ops.len().saturating_add(new_ops.len());
        if projected_ops > MAX_OPS_PER_DOC {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: projected_ops,
                limit_bytes: MAX_OPS_PER_DOC,
            });
        }
        let projected_blocked = self.blocked_ops.len().saturating_add(new_blocked.len());
        if projected_blocked > MAX_BLOCKED_OPS_PER_DOC {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: projected_blocked,
                limit_bytes: MAX_BLOCKED_OPS_PER_DOC,
            });
        }
        Ok(())
    }

    fn estimated_bytes(&self) -> usize {
        let ops_bytes = self
            .ops
            .values()
            .map(|o| {
                96usize
                    .saturating_add(o.key.len())
                    .saturating_add(o.value.as_ref().map_or(0, String::len))
            })
            .fold(0usize, usize::saturating_add);
        let barrier_bytes = self.blocked_ops.len().saturating_mul(32);
        ops_bytes.saturating_add(barrier_bytes)
    }

    fn apply_op(&mut self, op: CrdtOp) {
        if self.blocked_ops.contains(&op.op_id) {
            return;
        }
        if let Some(target_id) = op.inverse_of {
            // Compensating inverse op suppresses the target op even on delayed replay.
            self.blocked_ops.insert(target_id);
            self.ops.remove(&target_id);
            if self
                .latest
                .get(&op.key)
                .is_some_and(|cur| cur.op_id == target_id)
            {
                self.recompute_key(&op.key);
            }
        }
        if self.undo_barrier_lamport > 0
            && op.lamport <= self.undo_barrier_lamport
            && op.inverse_of.is_none()
        {
            self.blocked_ops.insert(op.op_id);
            return;
        }

        let op_id = op.op_id;
        let key = op.key.clone();
        self.ops.insert(op_id, op.clone());
        match self.latest.get(&key) {
            Some(existing) if existing.sort_key() >= op.sort_key() => {}
            _ => {
                self.latest.insert(key, op);
            }
        }
    }

    fn recompute_key(&mut self, key: &str) {
        let best = self
            .ops
            .values()
            .filter(|o| o.key == key && !self.blocked_ops.contains(&o.op_id))
            .max_by_key(|o| o.sort_key())
            .cloned();
        match best {
            Some(op) => {
                self.latest.insert(key.to_owned(), op);
            }
            None => {
                self.latest.remove(key);
            }
        }
    }

    fn visible_map(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (k, op) in &self.latest {
            if !op.deleted
                && let Some(ref val) = op.value
            {
                out.insert(k.clone(), val.clone());
            }
        }
        out
    }
}

/// Thread-safe clean-room convergent CRDT store implementing [`CrdtStore`].
#[derive(Default)]
pub struct LocalCrdtStore {
    docs: Mutex<BTreeMap<String, DocState>>,
    compactions_count: AtomicU64,
}

impl LocalCrdtStore {
    /// Creates an empty in-memory CRDT store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns total compactions triggered so far.
    pub fn compactions_count(&self) -> u64 {
        self.compactions_count.load(Ordering::Relaxed)
    }

    fn lock_docs(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, DocState>>, CollabError> {
        self.docs
            .lock()
            .map_err(|_| CollabError::Storage("CRDT store mutex poisoned".to_owned()))
    }

    /// Applies one op directly and returns whether it became visible.
    pub fn apply_op(&self, doc_id: &str, op: CrdtOp) -> Result<(), CollabError> {
        validate_doc_id(doc_id)?;
        validate_crdt_op(&op)?;
        let mut docs = self.lock_docs()?;
        ensure_doc_capacity(&docs, doc_id)?;
        if let Some(existing) = docs.get(doc_id) {
            existing.check_incoming_capacity(std::slice::from_ref(&op))?;
        }
        let state = docs.entry(doc_id.to_owned()).or_default();
        state.apply_op(op);
        Ok(())
    }

    /// Records a monotonic undo barrier so stale ops at or below `lamport` cannot resurrect (`CLB-01`).
    pub fn record_undo_barrier(&self, doc_id: &str, lamport: u64) -> Result<(), CollabError> {
        validate_doc_id(doc_id)?;
        let mut docs = self.lock_docs()?;
        ensure_doc_capacity(&docs, doc_id)?;
        let state = docs.entry(doc_id.to_owned()).or_default();
        state.undo_barrier_lamport = state.undo_barrier_lamport.max(lamport);
        Ok(())
    }

    /// Applies a compensating inverse op that suppresses `target_op_id` permanently (`CLB-01`).
    pub fn apply_compensating_rollback(
        &self,
        doc_id: &str,
        inverse_op_id: [u8; 32],
        target_op_id: [u8; 32],
        key: &str,
        lamport: u64,
        peer_id: [u8; 32],
    ) -> Result<(), CollabError> {
        self.apply_op(
            doc_id,
            CrdtOp {
                op_id: inverse_op_id,
                lamport,
                peer_id,
                key: key.to_owned(),
                value: None,
                inverse_of: Some(target_op_id),
                deleted: true,
            },
        )
    }

    /// Returns the deterministic materialized key-value view of `doc_id`.
    pub fn snapshot_map(&self, doc_id: &str) -> Result<BTreeMap<String, String>, CollabError> {
        let docs = self.lock_docs()?;
        Ok(docs
            .get(doc_id)
            .map(DocState::visible_map)
            .unwrap_or_default())
    }

    /// Moves or inserts a pinned thread ID inside `srx:pins:v1` (`LoroMovableList` semantics).
    pub fn move_pin(&self, thread_id: &str, index: usize) -> Result<Vec<String>, CollabError> {
        if thread_id.trim().is_empty()
            || thread_id.trim() != thread_id
            || thread_id.len() > MAX_PIN_ID_BYTES
            || thread_id
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(CollabError::Transport("invalid pin thread_id".to_owned()));
        }
        let mut docs = self.lock_docs()?;
        ensure_doc_capacity(&docs, PINS_DOC_ID)?;
        let state = docs.entry(PINS_DOC_ID.to_owned()).or_default();
        let existed = state.pins.iter().any(|p| p == thread_id);
        if !existed && state.pins.len() >= MAX_PINS {
            return Err(CollabError::Transport(format!(
                "pin count exceeds {MAX_PINS}"
            )));
        }
        state.pins.retain(|p| p != thread_id);
        let pos = index.min(state.pins.len());
        state.pins.insert(pos, thread_id.to_owned());
        Ok(state.pins.clone())
    }

    /// Returns the ordered pinned thread IDs in `srx:pins:v1`.
    pub fn list_pins(&self) -> Result<Vec<String>, CollabError> {
        let docs = self.lock_docs()?;
        Ok(docs
            .get(PINS_DOC_ID)
            .map(|d| d.pins.clone())
            .unwrap_or_default())
    }

    /// Exports live visible entries for `doc_id` as a `CLB-10`-validated `CrdtDeltaFrame`.
    ///
    /// Named `export_shallow_snapshot_frame` so `CrdtStore::export_shallow_snapshot` is not shadowed.
    pub fn export_shallow_snapshot_frame(&self, doc_id: &str) -> Result<Vec<u8>, CollabError> {
        validate_doc_id(doc_id)?;
        let docs = self.lock_docs()?;
        let ops: Vec<CrdtOp> = docs
            .get(doc_id)
            .map(|d| d.latest.values().filter(|o| !o.deleted).cloned().collect())
            .unwrap_or_default();
        if ops.len() > MAX_DELTA_OPS {
            return Err(CollabError::Transport(format!(
                "shallow snapshot op count {} exceeds {MAX_DELTA_OPS}",
                ops.len()
            )));
        }
        let raw_ops = serde_json::to_vec(&ops)
            .map_err(|e| CollabError::Transport(format!("encode snapshot ops: {e}")))?;
        let frame = CrdtDeltaFrame {
            version: 1,
            declared_uncompressed_bytes: raw_ops.len(),
            ops,
        };
        let encoded = serde_json::to_vec(&frame)
            .map_err(|e| CollabError::Transport(format!("encode snapshot frame: {e}")))?;
        frame.validate(encoded.len())?;
        Ok(encoded)
    }

    /// Imports a shallow snapshot (`CrdtDeltaFrame` or `{doc_id, change_id, entries}` JSON)
    /// into `doc_id` under `CLB-10` caps and returns the number of applied operations.
    pub fn import_shallow_snapshot(
        &self,
        doc_id: &str,
        bytes: &[u8],
    ) -> Result<usize, CollabError> {
        validate_doc_id(doc_id)?;
        if bytes.len() > MAX_DELTA_FRAME_BYTES {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: bytes.len(),
                limit_bytes: MAX_DELTA_FRAME_BYTES,
            });
        }
        if let Ok(frame) = serde_json::from_slice::<CrdtDeltaFrame>(bytes) {
            frame.validate(bytes.len())?;
            let count = frame.ops.len();
            let mut docs = self.lock_docs()?;
            ensure_doc_capacity(&docs, doc_id)?;
            if let Some(existing) = docs.get(doc_id) {
                existing.check_incoming_capacity(&frame.ops)?;
            } else if count > MAX_OPS_PER_DOC {
                return Err(CollabError::CrdtRssBudgetExceeded {
                    rss_bytes: count,
                    limit_bytes: MAX_OPS_PER_DOC,
                });
            }
            let state = docs.entry(doc_id.to_owned()).or_default();
            for op in frame.ops {
                state.apply_op(op);
            }
            return Ok(count);
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct LegacyShallowSnapshot {
            doc_id: String,
            change_id: String,
            entries: BTreeMap<String, String>,
        }
        let snap: LegacyShallowSnapshot = serde_json::from_slice(bytes)
            .map_err(|e| CollabError::Transport(format!("invalid shallow snapshot JSON: {e}")))?;
        if snap.doc_id != doc_id {
            return Err(CollabError::Transport(
                "shallow snapshot doc_id mismatch".to_owned(),
            ));
        }
        if snap.change_id.len() > 256
            || snap
                .change_id
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(CollabError::Transport(
                "invalid shallow snapshot change_id".to_owned(),
            ));
        }
        if snap.entries.len() > MAX_DELTA_OPS {
            return Err(CollabError::Transport(format!(
                "shallow snapshot entry count {} exceeds {MAX_DELTA_OPS}",
                snap.entries.len()
            )));
        }
        let mut incoming = Vec::with_capacity(snap.entries.len());
        let mut total_bytes = 0usize;
        for (key, value) in snap.entries {
            validate_crdt_key(&key)?;
            if value.len() > MAX_CRDT_VALUE_BYTES {
                return Err(CollabError::CrdtRssBudgetExceeded {
                    rss_bytes: value.len(),
                    limit_bytes: MAX_CRDT_VALUE_BYTES,
                });
            }
            total_bytes = total_bytes
                .saturating_add(key.len())
                .saturating_add(value.len());
            if total_bytes > MAX_DELTA_FRAME_BYTES {
                return Err(CollabError::CrdtRssBudgetExceeded {
                    rss_bytes: total_bytes,
                    limit_bytes: MAX_DELTA_FRAME_BYTES,
                });
            }
            let op_id = *blake3::hash(format!("{doc_id}\0{key}\0{value}").as_bytes()).as_bytes();
            incoming.push(CrdtOp {
                op_id,
                lamport: 1,
                peer_id: [0u8; 32],
                key,
                value: Some(value),
                inverse_of: None,
                deleted: false,
            });
        }
        let count = incoming.len();
        let mut docs = self.lock_docs()?;
        ensure_doc_capacity(&docs, doc_id)?;
        if let Some(existing) = docs.get(doc_id) {
            existing.check_incoming_capacity(&incoming)?;
        } else if count > MAX_OPS_PER_DOC {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: count,
                limit_bytes: MAX_OPS_PER_DOC,
            });
        }
        let state = docs.entry(doc_id.to_owned()).or_default();
        for op in incoming {
            state.apply_op(op);
        }
        Ok(count)
    }
}

impl CrdtStore for LocalCrdtStore {
    fn doc_open(&self, doc_id: &str) -> Result<(), CollabError> {
        validate_doc_id(doc_id)?;
        let mut docs = self.lock_docs()?;
        ensure_doc_capacity(&docs, doc_id)?;
        docs.entry(doc_id.to_owned()).or_default();
        Ok(())
    }

    fn apply_delta(&self, doc_id: &str, bytes: &[u8]) -> Result<(), CollabError> {
        validate_doc_id(doc_id)?;
        if bytes.len() > MAX_DELTA_FRAME_BYTES {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: bytes.len(),
                limit_bytes: MAX_DELTA_FRAME_BYTES,
            });
        }
        let frame: CrdtDeltaFrame = serde_json::from_slice(bytes)
            .map_err(|e| CollabError::Transport(format!("invalid CRDT delta JSON: {e}")))?;
        frame.validate(bytes.len())?;

        let mut docs = self.lock_docs()?;
        ensure_doc_capacity(&docs, doc_id)?;
        if let Some(existing) = docs.get(doc_id) {
            existing.check_incoming_capacity(&frame.ops)?;
        }
        let state = docs.entry(doc_id.to_owned()).or_default();
        for op in frame.ops {
            state.apply_op(op);
        }
        Ok(())
    }

    fn export_delta(&self, doc_id: &str, since_version: &[u8]) -> Result<Vec<u8>, CollabError> {
        validate_doc_id(doc_id)?;
        let min_lamport = if since_version.is_empty() {
            0
        } else if since_version.len() == 8 {
            let arr: [u8; 8] = since_version
                .try_into()
                .map_err(|_| CollabError::Transport("invalid version bytes".to_owned()))?;
            u64::from_le_bytes(arr)
        } else {
            return Err(CollabError::Transport(
                "since_version must be empty or 8 bytes".to_owned(),
            ));
        };
        let docs = self.lock_docs()?;
        let ops: Vec<CrdtOp> = docs
            .get(doc_id)
            .map(|d| {
                d.ops
                    .values()
                    .filter(|o| o.lamport >= min_lamport)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if ops.len() > MAX_DELTA_OPS {
            return Err(CollabError::Transport(format!(
                "export op count {} exceeds {MAX_DELTA_OPS}",
                ops.len()
            )));
        }
        let raw_ops = serde_json::to_vec(&ops)
            .map_err(|e| CollabError::Transport(format!("encode ops: {e}")))?;
        let frame = CrdtDeltaFrame {
            version: 1,
            declared_uncompressed_bytes: raw_ops.len(),
            ops,
        };
        let encoded = serde_json::to_vec(&frame)
            .map_err(|e| CollabError::Transport(format!("encode delta frame: {e}")))?;
        frame.validate(encoded.len())?;
        Ok(encoded)
    }

    fn export_shallow_snapshot(
        &self,
        doc_id: &str,
        change_id: ChangeId,
    ) -> Result<Vec<u8>, CollabError> {
        validate_doc_id(doc_id)?;
        let docs = self.lock_docs()?;
        let map = docs
            .get(doc_id)
            .map(DocState::visible_map)
            .unwrap_or_default();
        serde_json::to_vec(&serde_json::json!({
            "doc_id": doc_id,
            "change_id": hex_encode(&change_id.0),
            "entries": map,
        }))
        .map_err(|e| CollabError::Transport(format!("encode shallow snapshot: {e}")))
    }

    fn export_interop_json(&self, doc_id: &str) -> Result<Vec<u8>, CollabError> {
        validate_doc_id(doc_id)?;
        let map = self.snapshot_map(doc_id)?;
        serde_json::to_vec(&map)
            .map_err(|e| CollabError::Transport(format!("encode interop JSON: {e}")))
    }

    fn compact(&self, doc_id: &str, target_rss_bytes: usize) -> Result<usize, CollabError> {
        validate_doc_id(doc_id)?;
        let mut docs = self.lock_docs()?;
        let Some(state) = docs.get_mut(doc_id) else {
            return Ok(0);
        };
        let active_ids: BTreeSet<[u8; 32]> = state.latest.values().map(|o| o.op_id).collect();
        state
            .ops
            .retain(|id, op| active_ids.contains(id) && !op.deleted);
        let after = state.estimated_bytes();
        self.compactions_count.fetch_add(1, Ordering::Relaxed);
        if after > target_rss_bytes {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: after,
                limit_bytes: target_rss_bytes,
            });
        }
        Ok(after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_undo_barrier_respects_max_crdt_docs_cap() {
        let store = LocalCrdtStore::new();
        for i in 0..MAX_CRDT_DOCS {
            assert!(store.record_undo_barrier(&format!("doc-{i}"), 1).is_ok());
        }
        assert!(store.record_undo_barrier("doc-overflow", 1).is_err());
    }

    #[test]
    fn move_pin_and_doc_id_reject_invisible_and_untrimmed_and_export_rejects_bad_version() {
        let store = LocalCrdtStore::new();
        for bad_pin in [" pin-1", "pin-1 ", "pin\u{202E}1", "pin\u{200B}1"] {
            assert!(store.move_pin(bad_pin, 0).is_err());
        }
        assert!(store.doc_open(" doc ").is_err());
        assert!(store.export_delta("doc-1", &[1, 2, 3]).is_err());

        let unknown_field = br#"{"doc_id":"doc-1","change_id":"aa","entries":{},"extra":true}"#;
        assert!(
            store
                .import_shallow_snapshot("doc-1", unknown_field)
                .is_err()
        );
    }
}
