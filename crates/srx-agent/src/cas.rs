//! Lossless in-memory CAS store and `FileTurnCheckpoint` undo ledger (`V-AGT-02`).

use crate::{AgentError, BlobDigest, CasStore};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_proto::ContentDigest;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

/// Default byte budget for in-memory CAS storage (`64 MiB`).
pub const DEFAULT_MAX_CAS_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum number of distinct blobs stored in [`MemoryCasStore`].
pub const DEFAULT_MAX_CAS_BLOBS: usize = 65_536;
/// Maximum total checkpoint entries tracked across all turns in [`CheckpointLedger`].
pub const MAX_CHECKPOINT_ENTRIES: usize = 4_096;

#[derive(Debug, Default)]
struct CasInner {
    blobs: BTreeMap<BlobDigest, Vec<u8>>,
    total_bytes: u64,
}

/// Lossless content-addressed store that supports byte-exact `read_cas_span`.
#[derive(Debug)]
pub struct MemoryCasStore {
    inner: RwLock<CasInner>,
    max_bytes: u64,
}

impl Default for MemoryCasStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryCasStore {
    /// Creates an empty in-memory CAS store with [`DEFAULT_MAX_CAS_BYTES`] capacity.
    pub fn new() -> Self {
        Self::with_max_bytes(DEFAULT_MAX_CAS_BYTES)
    }

    /// Creates an empty in-memory CAS store bounded to `max_bytes`.
    pub fn with_max_bytes(max_bytes: u64) -> Self {
        Self {
            inner: RwLock::new(CasInner::default()),
            max_bytes: max_bytes.max(1),
        }
    }

    /// Computes SHA-256 digest and stores raw bytes synchronously.
    pub fn put_sync(&self, bytes: &[u8]) -> Result<BlobDigest, AgentError> {
        let digest = sha256_blob(bytes);
        let mut guard = self.inner.write().map_err(|_| AgentError::PolicyDenied {
            reason: "cas lock poisoned".to_owned(),
        })?;
        if guard.blobs.contains_key(&digest) {
            return Ok(digest);
        }
        if guard.blobs.len() >= DEFAULT_MAX_CAS_BLOBS {
            return Err(AgentError::PolicyDenied {
                reason: "cas blob count quota exceeded".to_owned(),
            });
        }
        let next_total = guard.total_bytes.saturating_add(bytes.len() as u64);
        if next_total > self.max_bytes {
            return Err(AgentError::PolicyDenied {
                reason: "cas byte quota exceeded".to_owned(),
            });
        }
        guard.blobs.insert(digest, bytes.to_vec());
        guard.total_bytes = next_total;
        Ok(digest)
    }

    /// Returns total bytes currently stored in this CAS instance.
    pub fn total_bytes(&self) -> u64 {
        self.inner.read().map(|g| g.total_bytes).unwrap_or(0)
    }

    /// Reads an exact byte slice `[offset, offset + len)` from the stored blob.
    pub fn read_span_sync(
        &self,
        hash: BlobDigest,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, AgentError> {
        let guard = self.inner.read().map_err(|_| AgentError::PolicyDenied {
            reason: "cas lock poisoned".to_owned(),
        })?;
        let data = guard.blobs.get(&hash).ok_or(AgentError::CasNotFound)?;
        let start = usize::try_from(offset)
            .unwrap_or(data.len())
            .min(data.len());
        let end = start.saturating_add(len as usize).min(data.len());
        Ok(data[start..end].to_vec())
    }
}

#[async_trait]
impl CasStore for MemoryCasStore {
    async fn put(&self, bytes: &[u8]) -> Result<BlobDigest, AgentError> {
        self.put_sync(bytes)
    }

    async fn read_cas_span(
        &self,
        hash: BlobDigest,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, AgentError> {
        self.read_span_sync(hash, offset, len)
    }
}

const MAX_CHECKPOINT_PATH_BYTES: usize = 4_096;

fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_valid_checkpoint_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_CHECKPOINT_PATH_BYTES
        && path.trim() == path
        && !path
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
        && !path.split(['/', '\\']).any(|seg| seg == "..")
}

/// Pre-image snapshot saved before a file edit turn (`/undo [turn_id]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTurnCheckpoint {
    pub turn_id: u64,
    pub path: String,
    pub pre_image_digest: BlobDigest,
}

/// Durable ledger that maps turns to CAS pre-image checkpoints.
#[derive(Debug, Default)]
pub struct CheckpointLedger {
    entries: BTreeMap<u64, Vec<FileTurnCheckpoint>>,
}

impl CheckpointLedger {
    /// Creates an empty checkpoint ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the pre-image bytes for `(turn_id, path)` inside `cas`.
    pub fn record(
        &mut self,
        cas: &MemoryCasStore,
        turn_id: u64,
        path: impl Into<String>,
        pre_image_bytes: &[u8],
    ) -> Result<FileTurnCheckpoint, AgentError> {
        let path_str = path.into();
        if !is_valid_checkpoint_path(&path_str) {
            return Err(AgentError::PolicyDenied {
                reason: "checkpoint path is invalid, traverses parent, or contains control/invisible characters"
                    .to_owned(),
            });
        }
        let total: usize = self.entries.values().map(Vec::len).sum();
        if total >= MAX_CHECKPOINT_ENTRIES {
            return Err(AgentError::PolicyDenied {
                reason: "checkpoint ledger capacity exceeded".to_owned(),
            });
        }
        let pre_image_digest = cas.put_sync(pre_image_bytes)?;
        let cp = FileTurnCheckpoint {
            turn_id,
            path: path_str,
            pre_image_digest,
        };
        self.entries.entry(turn_id).or_default().push(cp.clone());
        Ok(cp)
    }

    /// Restores all pre-image file bytes captured for `turn_id` (`/undo [turn_id]`).
    ///
    /// If one turn edits a file more than one time, this method returns the
    /// earliest pre-image bytes. Undo then restores the pre-turn state.
    pub fn undo_turn(
        &self,
        cas: &MemoryCasStore,
        turn_id: u64,
    ) -> Result<Vec<(String, Vec<u8>)>, AgentError> {
        let list = self
            .entries
            .get(&turn_id)
            .ok_or(AgentError::CheckpointNotFound { turn_id })?;
        let mut seen = BTreeSet::new();
        let mut restored = Vec::with_capacity(list.len());
        for cp in list {
            if !seen.insert(cp.path.clone()) {
                continue;
            }
            let bytes = cas.read_span_sync(cp.pre_image_digest, 0, u32::MAX)?;
            restored.push((cp.path.clone(), bytes));
        }
        Ok(restored)
    }

    /// Returns all recorded checkpoints in deterministic turn order.
    pub fn all_checkpoints(&self) -> Vec<FileTurnCheckpoint> {
        self.entries
            .values()
            .flat_map(|list| list.iter().cloned())
            .collect()
    }

    /// Replaces ledger entries from a persisted checkpoint list, filtering invalid/excess entries.
    pub fn restore_checkpoints(&mut self, items: Vec<FileTurnCheckpoint>) {
        self.entries.clear();
        let mut count = 0usize;
        for cp in items {
            if count >= MAX_CHECKPOINT_ENTRIES {
                break;
            }
            if !is_valid_checkpoint_path(&cp.path) || cp.pre_image_digest.0.0 == [0u8; 32] {
                continue;
            }
            self.entries.entry(cp.turn_id).or_default().push(cp);
            count += 1;
        }
    }
}

/// Computes the canonical SHA-256 [`BlobDigest`] for `bytes`.
pub fn sha256_blob(bytes: &[u8]) -> BlobDigest {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    BlobDigest(ContentDigest(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_ledger_rejects_traversal_invisibles_and_bounds_restore() {
        let cas = MemoryCasStore::new();
        let mut ledger = CheckpointLedger::new();
        for bad in [
            "../secret.rs",
            "src\\..\\secret.rs",
            " src/lib.rs",
            "src/\u{202E}lib.rs",
            "src/\u{E0041}lib.rs",
        ] {
            assert!(ledger.record(&cas, 1, bad, b"x").is_err());
        }

        let valid_digest = sha256_blob(b"ok");
        let mut items = vec![
            FileTurnCheckpoint {
                turn_id: 1,
                path: "../escape.rs".to_owned(),
                pre_image_digest: valid_digest,
            },
            FileTurnCheckpoint {
                turn_id: 1,
                path: "src/zero.rs".to_owned(),
                pre_image_digest: BlobDigest(ContentDigest([0u8; 32])),
            },
        ];
        for i in 0..(MAX_CHECKPOINT_ENTRIES + 5) {
            items.push(FileTurnCheckpoint {
                turn_id: 2,
                path: format!("src/f_{i}.rs"),
                pre_image_digest: valid_digest,
            });
        }
        ledger.restore_checkpoints(items);
        let all = ledger.all_checkpoints();
        assert_eq!(all.len(), MAX_CHECKPOINT_ENTRIES);
        assert!(all.iter().all(|cp| cp.turn_id == 2));
    }
}
