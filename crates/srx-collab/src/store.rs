//! `srx-collab.db` SQLite WAL foundation and `KernelOfflineSyncReplay` (`W-13`, `user_version = 3`).

use crate::{
    CollabError, ConflictPolicy, ContentDigest, EgressTier, IdempotencyKey, OfflineMutationKind,
    OfflineSyncReplay,
};
use rusqlite::{Connection, OpenFlags, params};
use srx_store::{KernelStore, SyncQueueEntry, SyncQueueState, SyncQueueStore};
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

fn validate_db_path(path: &Path) -> Result<(), CollabError> {
    let lossy = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || path.file_name().is_none()
        || lossy != lossy.trim()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || lossy
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(CollabError::Storage(
            "collab db path must be non-empty without traversal, padding, control, or BiDi chars"
                .to_owned(),
        ));
    }
    Ok(())
}

fn reject_sidecars(base: &Path) -> Result<(), CollabError> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = sidecar_path(base, suffix);
        if let Ok(meta) = std::fs::symlink_metadata(&sidecar)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(CollabError::Storage(format!(
                "collab db sidecar '{}' must be a regular non-symlink file",
                sidecar.display()
            )));
        }
    }
    Ok(())
}

/// Canonicalizes an existing parent directory (so OS symlinks like macOS `/var -> /private/var`
/// work under `SQLITE_OPEN_NOFOLLOW`) while keeping the leaf filename untouched.
fn resolve_nofollow_db_path(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                canon_parent.join(name)
            } else {
                path.to_path_buf()
            }
        }
        _ => path.to_path_buf(),
    }
}
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Maximum permitted serialized CRDT snapshot size in `srx-collab.db` (`16 MiB`).
pub const MAX_COLLAB_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
const MAX_DB_DOC_ID_BYTES: usize = 256;

const COLLAB_DB_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS crdt_snapshots (
    doc_id TEXT PRIMARY KEY,
    snapshot_bytes BLOB NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS cob_ops (
    op_id BLOB PRIMARY KEY CHECK (length(op_id) = 32),
    kind TEXT NOT NULL CHECK (kind IN ('Doc','Plan','Review')),
    object_id TEXT NOT NULL,
    author_pubkey BLOB NOT NULL CHECK (length(author_pubkey) = 32),
    payload_cbor BLOB NOT NULL,
    sshsig_armor TEXT NOT NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS peer_identities (
    node_id BLOB PRIMARY KEY CHECK (length(node_id) = 32),
    device_label TEXT NOT NULL,
    surface TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS mailbox_entries (
    sender_node_id BLOB NOT NULL CHECK (length(sender_node_id) = 32),
    epoch INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    recipient_node_id BLOB NOT NULL CHECK (length(recipient_node_id) = 32),
    mls_ciphertext BLOB NOT NULL,
    expires_ns INTEGER NOT NULL,
    PRIMARY KEY (sender_node_id, epoch, seq)
) STRICT;

CREATE TABLE IF NOT EXISTS blob_manifest_files (
    manifest_root BLOB NOT NULL CHECK (length(manifest_root) = 32),
    file_idx INTEGER NOT NULL CHECK (file_idx >= 0),
    rel_path TEXT NOT NULL CHECK (length(rel_path) > 0 AND length(rel_path) <= 4096),
    byte_len INTEGER NOT NULL CHECK (byte_len >= 0),
    cas_digest BLOB NOT NULL CHECK (length(cas_digest) = 32),
    torrent_meta_blake3 BLOB NULL CHECK (torrent_meta_blake3 IS NULL OR length(torrent_meta_blake3) = 32),
    PRIMARY KEY (manifest_root, file_idx)
) STRICT;
"#;

/// Persisted file-tree row in `srx-collab.db` supporting deterministic `.torrent` export
/// and multi-file `srx-sys::NativeCowClone` checkout (`ADR-0016`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobManifestFileRow {
    pub manifest_root: [u8; 32],
    pub file_idx: u32,
    pub rel_path: String,
    pub byte_len: u64,
    pub cas_digest: [u8; 32],
    pub torrent_meta_blake3: Option<[u8; 32]>,
}

/// Single-writer `srx-collab.db` WAL database storing CRDT snapshots, COBs, peers, and mailboxes.
pub struct CollabDb {
    conn: Mutex<Connection>,
}

impl CollabDb {
    /// Opens an in-memory `srx-collab.db` store.
    pub fn open_in_memory() -> Result<Self, CollabError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| CollabError::Storage(format!("open in-memory collab db: {e}")))?;
        Self::init(conn, true)
    }

    /// Opens a symlink-safe `srx-collab.db` file (`0600` on Unix).
    pub fn open(path: &Path) -> Result<Self, CollabError> {
        validate_db_path(path)?;
        let mut pre_meta: Option<std::fs::Metadata> = None;
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(CollabError::Storage(format!(
                        "collab db path '{}' must be a regular non-symlink file",
                        path.display()
                    )));
                }
                pre_meta = Some(meta);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(CollabError::Storage(format!("stat collab db: {e}"))),
        }
        reject_sidecars(path)?;
        let resolved = resolve_nofollow_db_path(path);
        reject_sidecars(&resolved)?;
        #[cfg(unix)]
        {
            use std::fs::OpenOptions;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
            let open_existing_regular = |target: &Path| -> Result<std::fs::File, CollabError> {
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(target)
                    .map_err(|e| CollabError::Storage(format!("open collab db nofollow: {e}")))?;
                let meta = file
                    .metadata()
                    .map_err(|e| CollabError::Storage(format!("stat collab db handle: {e}")))?;
                if !meta.file_type().is_file() {
                    return Err(CollabError::Storage(format!(
                        "collab db path '{}' must be a regular file",
                        path.display()
                    )));
                }
                if let Some(prev) = &pre_meta
                    && (meta.dev() != prev.dev() || meta.ino() != prev.ino())
                {
                    return Err(CollabError::Storage(format!(
                        "collab db path '{}' changed during open (TOCTOU detected)",
                        path.display()
                    )));
                }
                Ok(file)
            };
            let file = if pre_meta.is_none() {
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&resolved)
                {
                    Ok(file) => file,
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                        open_existing_regular(&resolved)?
                    }
                    Err(e) => return Err(CollabError::Storage(format!("create collab db: {e}"))),
                }
            } else {
                open_existing_regular(&resolved)?
            };
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| CollabError::Storage(format!("chmod 0600 collab db: {e}")))?;
        }
        #[cfg(not(unix))]
        let _ = pre_meta;
        let conn = Connection::open_with_flags(
            &resolved,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| CollabError::Storage(format!("open collab db: {e}")))?;
        let db = Self::init(conn, false)?;
        #[cfg(unix)]
        {
            use std::fs::OpenOptions;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            for suffix in ["-wal", "-shm", "-journal"] {
                let sidecar = sidecar_path(&resolved, suffix);
                match OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&sidecar)
                {
                    Ok(file) => {
                        let meta = file.metadata().map_err(|e| {
                            CollabError::Storage(format!(
                                "stat collab sidecar '{}': {e}",
                                sidecar.display()
                            ))
                        })?;
                        if !meta.file_type().is_file() {
                            return Err(CollabError::Storage(format!(
                                "collab sidecar '{}' is not a regular file",
                                sidecar.display()
                            )));
                        }
                        file.set_permissions(std::fs::Permissions::from_mode(0o600))
                            .map_err(|e| {
                                CollabError::Storage(format!(
                                    "chmod 0600 collab sidecar '{}': {e}",
                                    sidecar.display()
                                ))
                            })?;
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(CollabError::Storage(format!(
                            "open collab sidecar '{}' nofollow: {e}",
                            sidecar.display()
                        )));
                    }
                }
            }
        }
        Ok(db)
    }

    fn init(conn: Connection, is_memory: bool) -> Result<Self, CollabError> {
        let wal = if is_memory {
            ""
        } else {
            "PRAGMA journal_mode = WAL;\n"
        };
        conn.execute_batch(&format!(
            "{wal}PRAGMA foreign_keys = ON;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n\
             PRAGMA synchronous = FULL;\n\
             {COLLAB_DB_DDL}"
        ))
        .map_err(|e| CollabError::Storage(format!("init collab db: {e}")))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CollabError> {
        self.conn
            .lock()
            .map_err(|_| CollabError::Storage("collab db mutex poisoned".to_owned()))
    }

    /// Saves or updates a CRDT snapshot blob for `doc_id`.
    pub fn save_snapshot(
        &self,
        doc_id: &str,
        bytes: &[u8],
        updated_ns: i64,
    ) -> Result<(), CollabError> {
        if doc_id
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
            || doc_id.is_empty()
            || doc_id != doc_id.trim()
            || doc_id.len() > MAX_DB_DOC_ID_BYTES
        {
            return Err(CollabError::Storage("invalid snapshot doc_id".to_owned()));
        }
        if bytes.len() > MAX_COLLAB_SNAPSHOT_BYTES {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: bytes.len(),
                limit_bytes: MAX_COLLAB_SNAPSHOT_BYTES,
            });
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO crdt_snapshots (doc_id, snapshot_bytes, updated_ns)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(doc_id) DO UPDATE SET
                snapshot_bytes = excluded.snapshot_bytes,
                updated_ns = excluded.updated_ns",
            params![doc_id, bytes, updated_ns],
        )
        .map_err(|e| CollabError::Storage(format!("save_snapshot: {e}")))?;
        Ok(())
    }

    /// Loads the stored CRDT snapshot blob for `doc_id`.
    pub fn load_snapshot(&self, doc_id: &str) -> Result<Option<Vec<u8>>, CollabError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT snapshot_bytes FROM crdt_snapshots WHERE doc_id = ?1")
            .map_err(|e| CollabError::Storage(format!("prepare load_snapshot: {e}")))?;
        let mut rows = stmt
            .query(params![doc_id])
            .map_err(|e| CollabError::Storage(format!("query load_snapshot: {e}")))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| CollabError::Storage(format!("row load_snapshot: {e}")))?
        {
            Ok(Some(row.get::<_, Vec<u8>>(0).map_err(|e| {
                CollabError::Storage(format!("get snapshot_bytes: {e}"))
            })?))
        } else {
            Ok(None)
        }
    }

    /// Persists a peer identity with monotonic revocation (`revoked` never clears back to `0`).
    pub fn upsert_peer(
        &self,
        node_id: &[u8; 32],
        device_label: &str,
        surface: &str,
        revoked: bool,
        updated_ns: i64,
    ) -> Result<(), CollabError> {
        if node_id == &[0u8; 32] {
            return Err(CollabError::Storage(
                "zero node_id rejected in upsert_peer".to_owned(),
            ));
        }
        if device_label
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
            || device_label.is_empty()
            || device_label != device_label.trim()
            || device_label.len() > 256
        {
            return Err(CollabError::Storage("invalid device_label".to_owned()));
        }
        if surface
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
            || surface.is_empty()
            || surface != surface.trim()
            || surface.len() > 64
        {
            return Err(CollabError::Storage("invalid surface".to_owned()));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO peer_identities (node_id, device_label, surface, revoked, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(node_id) DO UPDATE SET
                device_label = excluded.device_label,
                surface = excluded.surface,
                revoked = MAX(peer_identities.revoked, excluded.revoked),
                updated_ns = excluded.updated_ns",
            params![
                node_id.as_slice(),
                device_label,
                surface,
                i64::from(revoked),
                updated_ns
            ],
        )
        .map_err(|e| CollabError::Storage(format!("upsert_peer: {e}")))?;
        Ok(())
    }

    /// Returns persisted revocation status for `node_id`, or `Ok(None)` if unknown.
    pub fn is_peer_revoked(&self, node_id: &[u8; 32]) -> Result<Option<bool>, CollabError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT revoked FROM peer_identities WHERE node_id = ?1")
            .map_err(|e| CollabError::Storage(format!("prepare is_peer_revoked: {e}")))?;
        let mut rows = stmt
            .query(params![node_id.as_slice()])
            .map_err(|e| CollabError::Storage(format!("query is_peer_revoked: {e}")))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| CollabError::Storage(format!("row is_peer_revoked: {e}")))?
        {
            let flag: i64 = row
                .get(0)
                .map_err(|e| CollabError::Storage(format!("get revoked: {e}")))?;
            Ok(Some(flag != 0))
        } else {
            Ok(None)
        }
    }

    /// Replaces the persisted file-tree rows for one `manifest_root` atomically (`ADR-0016`).
    pub fn put_blob_manifest_files(&self, rows: &[BlobManifestFileRow]) -> Result<(), CollabError> {
        let Some(first) = rows.first() else {
            return Err(CollabError::Storage(
                "blob manifest file list must not be empty".to_owned(),
            ));
        };
        if rows.len() > srx_proto::MAX_BLOB_FILE_COUNT as usize {
            return Err(CollabError::Storage(format!(
                "blob manifest file count exceeds {}",
                srx_proto::MAX_BLOB_FILE_COUNT
            )));
        }
        let root = first.manifest_root;
        if root == [0u8; 32] {
            return Err(CollabError::Storage(
                "blob manifest_root must not be all zeros".to_owned(),
            ));
        }
        let mut seen_idx = std::collections::BTreeSet::new();
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            if row.manifest_root != root {
                return Err(CollabError::Storage(
                    "all blob manifest rows must share one manifest_root".to_owned(),
                ));
            }
            if row.cas_digest == [0u8; 32] {
                return Err(CollabError::Storage(
                    "blob cas_digest must not be all zeros".to_owned(),
                ));
            }
            if row.torrent_meta_blake3 == Some([0u8; 32]) {
                return Err(CollabError::Storage(
                    "blob torrent_meta_blake3 must not be all zeros".to_owned(),
                ));
            }
            if !seen_idx.insert(row.file_idx) {
                return Err(CollabError::Storage(format!(
                    "duplicate blob file_idx {}",
                    row.file_idx
                )));
            }
            let clean = crate::bencode::validate_torrent_rel_path(&row.rel_path)?;
            entries.push(crate::bencode::Bep52FileEntry {
                rel_path: clean,
                byte_len: row.byte_len,
                pieces_root: row.torrent_meta_blake3,
            });
        }
        crate::bencode::validate_file_list_collisions(&entries)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| CollabError::Storage(format!("begin put_blob_manifest_files: {e}")))?;
        tx.execute(
            "DELETE FROM blob_manifest_files WHERE manifest_root = ?1",
            params![root.as_slice()],
        )
        .map_err(|e| CollabError::Storage(format!("clear blob_manifest_files: {e}")))?;
        for (row, entry) in rows.iter().zip(entries.iter()) {
            let byte_len_i = i64::try_from(row.byte_len)
                .map_err(|_| CollabError::Storage("byte_len exceeds i64".to_owned()))?;
            let meta_slice = row.torrent_meta_blake3.as_ref().map(<[u8; 32]>::as_slice);
            tx.execute(
                "INSERT INTO blob_manifest_files (
                    manifest_root, file_idx, rel_path, byte_len, cas_digest, torrent_meta_blake3
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    row.manifest_root.as_slice(),
                    i64::from(row.file_idx),
                    entry.rel_path,
                    byte_len_i,
                    row.cas_digest.as_slice(),
                    meta_slice,
                ],
            )
            .map_err(|e| CollabError::Storage(format!("insert blob_manifest_files: {e}")))?;
        }
        tx.commit()
            .map_err(|e| CollabError::Storage(format!("commit put_blob_manifest_files: {e}")))?;
        Ok(())
    }

    /// Lists persisted file-tree rows for `manifest_root` ordered by `file_idx ASC`.
    pub fn list_blob_manifest_files(
        &self,
        manifest_root: &[u8; 32],
    ) -> Result<Vec<BlobManifestFileRow>, CollabError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT manifest_root, file_idx, rel_path, byte_len, cas_digest, torrent_meta_blake3
                 FROM blob_manifest_files
                 WHERE manifest_root = ?1
                 ORDER BY file_idx ASC",
            )
            .map_err(|e| CollabError::Storage(format!("prepare list_blob_manifest_files: {e}")))?;
        let rows = stmt
            .query_map(params![manifest_root.as_slice()], |r| {
                let root_v: Vec<u8> = r.get(0)?;
                let idx: i64 = r.get(1)?;
                let rel_path: String = r.get(2)?;
                let byte_len: i64 = r.get(3)?;
                let cas_v: Vec<u8> = r.get(4)?;
                let meta_v: Option<Vec<u8>> = r.get(5)?;
                Ok((root_v, idx, rel_path, byte_len, cas_v, meta_v))
            })
            .map_err(|e| CollabError::Storage(format!("query list_blob_manifest_files: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            let (root_v, idx, rel_path, byte_len, cas_v, meta_v) =
                item.map_err(|e| CollabError::Storage(format!("row blob_manifest_files: {e}")))?;
            let mr: [u8; 32] = root_v
                .try_into()
                .map_err(|_| CollabError::Storage("invalid manifest_root len".to_owned()))?;
            let cd: [u8; 32] = cas_v
                .try_into()
                .map_err(|_| CollabError::Storage("invalid cas_digest len".to_owned()))?;
            let meta = match meta_v {
                Some(b) => Some(
                    b.try_into()
                        .map_err(|_| CollabError::Storage("invalid meta digest len".to_owned()))?,
                ),
                None => None,
            };
            let file_idx = u32::try_from(idx)
                .map_err(|_| CollabError::Storage("invalid file_idx".to_owned()))?;
            let byte_len_u = u64::try_from(byte_len)
                .map_err(|_| CollabError::Storage("invalid byte_len".to_owned()))?;
            out.push(BlobManifestFileRow {
                manifest_root: mr,
                file_idx,
                rel_path,
                byte_len: byte_len_u,
                cas_digest: cd,
                torrent_meta_blake3: meta,
            });
        }
        Ok(out)
    }

    /// Counts user tables in `srx-collab.db` (`5` tables expected).
    pub fn table_count(&self) -> Result<usize, CollabError> {
        let conn = self.lock()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| CollabError::Storage(format!("table_count: {e}")))?;
        Ok(usize::try_from(count).unwrap_or(0))
    }
}

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Live `OfflineSyncReplay` backed by `sync_queue` in `srx-kernel.db` (`user_version = 3`, `W-13`).
pub struct KernelOfflineSyncReplay<'a> {
    store: &'a KernelStore,
}

impl<'a> KernelOfflineSyncReplay<'a> {
    pub const fn new(store: &'a KernelStore) -> Self {
        Self { store }
    }
}

impl OfflineSyncReplay for KernelOfflineSyncReplay<'_> {
    fn enqueue_mutation(
        &self,
        kind: OfflineMutationKind,
        idempotency_key: &IdempotencyKey,
        payload_digest: &ContentDigest,
        policy: ConflictPolicy,
    ) -> Result<(), CollabError> {
        let entry = SyncQueueEntry {
            queue_id: Uuid::now_v7(),
            idempotency_key: *idempotency_key,
            target_kind: kind.as_str().to_owned(),
            payload_digest: *payload_digest,
            payload_json: "{}".to_owned(),
            conflict_policy: policy,
            state: SyncQueueState::Pending,
            created_ns: now_unix_ns(),
            synced_ns: None,
        };
        self.store
            .enqueue_sync_item(&entry)
            .map_err(|e| CollabError::Storage(e.to_string()))?;
        Ok(())
    }

    fn replay_pending(&self, tier: EgressTier) -> Result<u64, CollabError> {
        // Airplane-mode / AirgapLocal keeps mutations queued with zero egress.
        if tier == EgressTier::AirgapLocal {
            return Ok(0);
        }
        let pending = self
            .store
            .list_sync_items(Some(SyncQueueState::Pending), 1000)
            .map_err(|e| CollabError::Storage(e.to_string()))?;
        let now_ns = now_unix_ns();
        let mut replayed = 0u64;
        for item in pending {
            let next_state = match item.conflict_policy {
                ConflictPolicy::Ours | ConflictPolicy::Theirs | ConflictPolicy::BranchIsolate => {
                    SyncQueueState::Synced
                }
                ConflictPolicy::PromptHuman => SyncQueueState::Conflict,
            };
            if self
                .store
                .transition_sync_item(item.queue_id, next_state, now_ns)
                .map_err(|e| CollabError::Storage(e.to_string()))?
            {
                replayed += 1;
            }
        }
        Ok(replayed)
    }

    fn resolve_conflict(
        &self,
        op_id: &[u8; 32],
        policy: ConflictPolicy,
    ) -> Result<(), CollabError> {
        if op_id == &[0u8; 32] {
            return Err(CollabError::Storage(
                "zero op_id rejected in resolve_conflict".to_owned(),
            ));
        }
        let id_bytes: [u8; 16] = op_id[..16]
            .try_into()
            .map_err(|_| CollabError::Storage("invalid op_id slice".to_owned()))?;
        let queue_id = Uuid::from_bytes(id_bytes);
        let next_state = match policy {
            ConflictPolicy::PromptHuman => SyncQueueState::Conflict,
            ConflictPolicy::Ours | ConflictPolicy::Theirs | ConflictPolicy::BranchIsolate => {
                SyncQueueState::Synced
            }
        };
        self.store
            .resolve_sync_item(queue_id, policy, next_state, now_unix_ns())
            .map_err(|e| CollabError::Storage(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collab_db_rejects_zero_peer_padded_fields_and_zero_meta_digest() -> Result<(), String> {
        assert!(validate_db_path(Path::new(" /tmp/collab.db")).is_err());
        assert!(validate_db_path(Path::new("/")).is_err());

        let db = CollabDb::open_in_memory().map_err(|e| e.to_string())?;
        assert!(db.save_snapshot(" doc-1", b"x", 1).is_err());
        assert!(
            db.upsert_peer(&[0u8; 32], "dev", "DesktopGui", false, 1)
                .is_err()
        );
        assert!(
            db.upsert_peer(&[1u8; 32], " dev", "DesktopGui", false, 1)
                .is_err()
        );
        assert!(
            db.upsert_peer(&[1u8; 32], "dev", "DesktopGui ", false, 1)
                .is_err()
        );

        let bad_row = BlobManifestFileRow {
            manifest_root: [1u8; 32],
            file_idx: 0,
            rel_path: "src/lib.rs".to_owned(),
            byte_len: 10,
            cas_digest: [2u8; 32],
            torrent_meta_blake3: Some([0u8; 32]),
        };
        assert!(db.put_blob_manifest_files(&[bad_row]).is_err());
        Ok(())
    }
}
