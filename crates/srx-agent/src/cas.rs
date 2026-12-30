//! Lossless in-memory CAS store and `FileTurnCheckpoint` undo ledger (`V-AGT-02`).

use crate::keys::ScopedKeys;
use crate::{AgentError, BlobDigest, CasStore, prompt::cached_secret_matcher};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::SecretMatcher;
use srx_proto::{ContentDigest, SessionId};
use srx_store::{CheckpointKeyStore, TurnCheckpointStore};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default byte budget for in-memory CAS storage (`64 MiB`).
pub const DEFAULT_MAX_CAS_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum number of distinct blobs stored in [`MemoryCasStore`].
pub const DEFAULT_MAX_CAS_BLOBS: usize = 65_536;
/// Maximum total checkpoint entries tracked across all turns in [`CheckpointLedger`].
pub const MAX_CHECKPOINT_ENTRIES: usize = 4_096;
/// Maximum byte length allowed for one checkpoint path.
pub const MAX_CHECKPOINT_PATH_BYTES: usize = 4_096;

use srx_proto::is_invisible_format as is_bidi_or_invisible;

fn is_valid_checkpoint_path(path: &str) -> bool {
    use std::path::{Component, Path};
    if path.trim().is_empty()
        || path.trim() != path
        || path.len() > MAX_CHECKPOINT_PATH_BYTES
        || path.starts_with('/')
        || path.contains('\\')
        || path
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return false;
    }
    !Path::new(path).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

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

/// Pre-image snapshot saved before a file edit turn (`/undo [turn_id]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTurnCheckpoint {
    pub turn_id: u64,
    pub path: String,
    pub pre_image_digest: BlobDigest,
}

#[derive(Debug)]
struct DurableCheckpoints {
    store: TurnCheckpointStore,
    session_id: SessionId,
    /// Durable turn of the current prompt. `None` until the first edit.
    turn: Option<u64>,
}

/// Ledger that maps turns to CAS pre-image checkpoints.
///
/// With a durable store attached, each edit also persists for `/undo` after a restart.
#[derive(Debug, Default)]
pub struct CheckpointLedger {
    entries: BTreeMap<u64, Vec<FileTurnCheckpoint>>,
    durable: Option<DurableCheckpoints>,
}

pub(crate) fn checkpoint_store_error(err: impl std::fmt::Display) -> AgentError {
    AgentError::PolicyDenied {
        reason: err.to_string(),
    }
}

/// Opens the durable checkpoint store of `workspace_root` under `state_dir`.
///
/// Each canonical workspace has its own directory: `<state_dir>/undo/<sha256 prefix>`.
/// `keys` holds the blob encryption key. Production passes [`crate::os_checkpoint_keys`].
pub fn open_turn_checkpoints(
    state_dir: &Path,
    workspace_root: &Path,
    keys: Arc<dyn CheckpointKeyStore>,
) -> Result<TurnCheckpointStore, AgentError> {
    let root = std::fs::canonicalize(workspace_root).map_err(checkpoint_store_error)?;
    let key: String = sha256_blob(root.as_os_str().as_encoded_bytes()).0.0[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut dir: PathBuf = state_dir.join("undo");
    dir.push(&key);
    let keys = Arc::new(ScopedKeys { scope: key, keys });
    TurnCheckpointStore::open(&dir, keys).map_err(checkpoint_store_error)
}

impl CheckpointLedger {
    /// Creates an empty checkpoint ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a durable store. Later [`Self::record_edit`] calls persist to it.
    pub fn attach_durable(&mut self, store: TurnCheckpointStore, session_id: SessionId) {
        self.durable = Some(DurableCheckpoints {
            store,
            session_id,
            turn: None,
        });
    }

    /// Returns the attached durable store.
    pub fn durable_store(&self) -> Option<&TurnCheckpointStore> {
        self.durable.as_ref().map(|d| &d.store)
    }

    /// Starts a new durable turn. One user prompt is one turn.
    pub fn begin_turn(&mut self) {
        if let Some(durable) = self.durable.as_mut() {
            durable.turn = None;
        }
    }

    /// Checkpoints one edit before the caller writes `post_image` to `path`.
    ///
    /// `pre_image = None` means that the edit creates the file. An error means
    /// that the caller must not write the file.
    pub fn record_edit(
        &mut self,
        cas: &MemoryCasStore,
        turn_id: u64,
        path: &str,
        pre_image: Option<&[u8]>,
        post_image: &[u8],
    ) -> Result<(), AgentError> {
        if let Some(durable) = self.durable.as_mut() {
            // The database must not hold credentials (`K-INV-12`).
            if cached_secret_matcher().redact(path).0 != path {
                return Err(AgentError::SecretBlocked);
            }
            let now_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            let turn = durable
                .store
                .record(
                    durable.session_id.0,
                    durable.turn,
                    path,
                    pre_image,
                    sha256_blob(post_image).0.0,
                    now_ns,
                )
                .map_err(checkpoint_store_error)?;
            durable.turn = Some(turn);
        }
        if let Some(bytes) = pre_image {
            self.record(cas, turn_id, path, bytes)?;
        }
        Ok(())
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
                reason: "checkpoint path must be a safe relative path without control or BiDi characters".to_owned(),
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

    /// Replaces ledger entries from a persisted checkpoint list, dropping unsafe paths and enforcing [`MAX_CHECKPOINT_ENTRIES`].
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
    fn checkpoint_serde_and_restore_reject_unknown_fields_whitespace_and_zero_digest() {
        let unknown = r#"{"turn_id":1,"path":"src/lib.rs","pre_image_digest":[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"extra":true}"#;
        assert!(serde_json::from_str::<FileTurnCheckpoint>(unknown).is_err());

        assert!(!is_valid_checkpoint_path(" src/lib.rs"));
        assert!(!is_valid_checkpoint_path("src/lib.rs "));

        let mut ledger = CheckpointLedger::default();
        ledger.restore_checkpoints(vec![
            FileTurnCheckpoint {
                turn_id: 1,
                path: "src/zero.rs".to_owned(),
                pre_image_digest: BlobDigest(ContentDigest([0u8; 32])),
            },
            FileTurnCheckpoint {
                turn_id: 1,
                path: " src/ws.rs".to_owned(),
                pre_image_digest: sha256_blob(b"ok"),
            },
            FileTurnCheckpoint {
                turn_id: 1,
                path: "src/ok.rs".to_owned(),
                pre_image_digest: sha256_blob(b"ok"),
            },
        ]);
        let kept = ledger.all_checkpoints();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].path, "src/ok.rs");
    }
}
