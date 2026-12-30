//! Single-writer SQLite FTS5 + vector RRF store (`srx-index.db`, `specs/agent.md` §3.1).

use crate::embed::{EmbedError, EmbeddingProvider};
use crate::scip::{
    ReverseQueryLimits, ReverseReachabilityOutcome, ScipDocument, ScipGraphSummary,
    query_reverse_protected_reachability_in_graph, resolve_cross_file_edges,
    scan_workspace_scip_documents,
};
use crate::types::{
    CODE_GRAPH_MAX_INLINE_TOKENS, CanonicalFact, CasSpanStore, CodeGraphQueryKind,
    CodeGraphRequest, CodeGraphResponse, CodemapNode, DEFAULT_MIN_VECTOR_COSINE, GraphCompleteness,
    INDEX_SCHEMA_VERSION, IndexError, MAX_CAS_BLOB_BYTES, MAX_GRAPH_TRAVERSAL_NODES,
    MAX_INDEX_BLOB_BYTES, MAX_SEARCH_LIMIT, RRF_K, SearchHit, SearchIndex, TranscriptImportRecord,
};
use crate::vault::{
    AiVaultSearchHit, MAX_VAULT_SNIPPET_BYTES, VaultImportResult,
    parse_external_conversation_bytes, read_safe_external_conversation_file,
    truncate_vault_snippet,
};
use async_trait::async_trait;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use srx_index_sys::{
    SQLITE_VEC_VERSION, cosine_similarity, decode_f32_le, encode_f32_le, ensure_vec_registered,
};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{ContentDigest, Oid, RepoHashAlgo, TrustRank};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
pub(crate) use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

const MAX_FTS_QUERY_TOKENS: usize = 64;
const MAX_FTS_TOKEN_CHARS: usize = 128;

pub(crate) use srx_proto::is_invisible_format as is_bidi_override;

fn validate_db_path(path: &Path) -> Result<(), IndexError> {
    let raw = path.to_string_lossy();
    let untrimmed_leaf = path.file_name().is_some_and(|n| {
        let s = n.to_string_lossy();
        s.trim() != s
    });
    if path.as_os_str().is_empty()
        || raw.trim() != raw
        || untrimmed_leaf
        || raw.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err(IndexError::InvalidInput(
            "database path must be non-empty, trimmed, and free of control or invisible chars"
                .to_owned(),
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(IndexError::InvalidInput(
            "database path must not contain parent traversal".to_owned(),
        ));
    }
    Ok(())
}

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

fn reject_if_symlink_or_nonfile(path: &Path) -> Result<(), IndexError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(IndexError::InvalidInput(format!(
            "refusing symlink or non-regular file: {}",
            path.display()
        )));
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

fn open_sqlite_nofollow_0600(
    path: &Path,
) -> Result<(Connection, PathBuf, srx_store::DbCustodyLock), IndexError> {
    validate_db_path(path)?;
    let wal_path = sidecar_path(path, "-wal");
    let shm_path = sidecar_path(path, "-shm");
    let journal_path = sidecar_path(path, "-journal");
    reject_if_symlink_or_nonfile(path)?;
    reject_if_symlink_or_nonfile(&wal_path)?;
    reject_if_symlink_or_nonfile(&shm_path)?;
    reject_if_symlink_or_nonfile(&journal_path)?;

    let custody_lock =
        srx_store::DbCustodyLock::acquire(path).map_err(|e| IndexError::Storage {
            detail: e.to_string(),
        })?;
    srx_store::prepare_db_and_sidecars_0600(path).map_err(|e| IndexError::Storage {
        detail: e.to_string(),
    })?;

    let resolved = resolve_nofollow_db_path(path);
    reject_if_symlink_or_nonfile(&resolved)?;
    reject_if_symlink_or_nonfile(&sidecar_path(&resolved, "-wal"))?;
    reject_if_symlink_or_nonfile(&sidecar_path(&resolved, "-shm"))?;
    reject_if_symlink_or_nonfile(&sidecar_path(&resolved, "-journal"))?;

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&resolved, flags).map_err(storage_err)?;
    Ok((conn, resolved, custody_lock))
}

fn is_valid_token(value: &str) -> bool {
    !value.trim().is_empty()
        && !value
            .chars()
            .any(|c| char::is_control(c) || is_bidi_override(c))
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS index_meta (
    id                      INTEGER PRIMARY KEY CHECK (id = 1),
    index_schema_version    INTEGER NOT NULL,
    sqlite_vec_version      TEXT NOT NULL,
    embedding_model         TEXT NOT NULL DEFAULT 'BAAI/bge-small-en-v1.5',
    embedding_model_license TEXT NOT NULL DEFAULT 'MIT',
    embedding_dim           INTEGER NOT NULL DEFAULT 384 CHECK (embedding_dim > 0),
    merkle_root_sha256      BLOB NOT NULL CHECK (length(merkle_root_sha256) = 32),
    rebuilt_ns              INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS doc_chunks (
    chunk_id      INTEGER PRIMARY KEY,
    file_id       TEXT NOT NULL,
    symbol_id     TEXT,
    line_start    INTEGER NOT NULL,
    line_end      INTEGER NOT NULL,
    content_hash  BLOB NOT NULL CHECK (length(content_hash) = 32),
    trust_rank    INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    event_ns      INTEGER NOT NULL,
    retired       INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
    body          TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_doc_chunks_file
    ON doc_chunks (file_id, chunk_id);

CREATE VIRTUAL TABLE IF NOT EXISTS doc_fts USING fts5(
    file_id,
    symbol_id,
    body,
    content='doc_chunks',
    content_rowid='chunk_id',
    tokenize='porter unicode61'
);

CREATE TABLE IF NOT EXISTS doc_vec_store (
    chunk_id  INTEGER PRIMARY KEY REFERENCES doc_chunks(chunk_id) ON DELETE CASCADE,
    embedding BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS scip_edges (
    from_symbol TEXT NOT NULL,
    to_symbol   TEXT NOT NULL,
    edge_kind   TEXT NOT NULL,
    weight      REAL NOT NULL,
    PRIMARY KEY (from_symbol, to_symbol, edge_kind)
) STRICT;

CREATE TABLE IF NOT EXISTS scip_symbols (
    symbol_id TEXT PRIMARY KEY,
    kind      TEXT NOT NULL,
    file_id   TEXT NOT NULL,
    line      INTEGER NOT NULL CHECK (line >= 1),
    signature TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS transcript_imports (
    import_id     INTEGER PRIMARY KEY,
    source_tool   TEXT NOT NULL CHECK (length(source_tool) > 0),
    session_key   TEXT NOT NULL,
    turn_index    INTEGER NOT NULL CHECK (turn_index >= 0),
    source_digest BLOB NOT NULL CHECK (length(source_digest) = 32),
    trust_rank    INTEGER NOT NULL DEFAULT 0 CHECK (trust_rank = 0),
    scrubbed      INTEGER NOT NULL DEFAULT 1 CHECK (scrubbed = 1),
    body          TEXT NOT NULL,
    imported_ns   INTEGER NOT NULL,
    UNIQUE (source_tool, session_key, turn_index)
) STRICT;

CREATE VIRTUAL TABLE IF NOT EXISTS transcript_fts USING fts5(
    source_tool,
    session_key,
    body,
    content='transcript_imports',
    content_rowid='import_id',
    tokenize='porter unicode61'
);

CREATE TABLE IF NOT EXISTS cas_blobs (
    digest   BLOB PRIMARY KEY CHECK (length(digest) = 32),
    byte_len INTEGER NOT NULL CHECK (byte_len >= 0),
    body     BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS graph_pages (
    vault_id    BLOB NOT NULL CHECK (length(vault_id) = 32),
    page_id     INTEGER PRIMARY KEY,
    slug        TEXT NOT NULL,
    title       TEXT NOT NULL,
    namespace   TEXT,
    grammar     INTEGER NOT NULL CHECK (grammar IN (0, 1, 2)),
    rel_path    TEXT NOT NULL,
    mtime_ns    INTEGER NOT NULL,
    blake3      BLOB NOT NULL CHECK (length(blake3) = 32),
    trust_rank  INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    UNIQUE (vault_id, slug)
) STRICT;

CREATE TABLE IF NOT EXISTS graph_blocks (
    vault_id      BLOB NOT NULL CHECK (length(vault_id) = 32),
    block_id      INTEGER PRIMARY KEY,
    page_id       INTEGER NOT NULL REFERENCES graph_pages(page_id) ON DELETE CASCADE,
    parent_id     INTEGER,
    ord           INTEGER NOT NULL,
    explicit_uuid TEXT,
    body_redacted TEXT NOT NULL,
    task_state    TEXT,
    priority      INTEGER,
    due_ns        INTEGER,
    trust_rank    INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_graph_blocks_page_ord
    ON graph_blocks (page_id, ord);
CREATE INDEX IF NOT EXISTS idx_graph_blocks_uuid
    ON graph_blocks (vault_id, explicit_uuid);

CREATE TABLE IF NOT EXISTS graph_links (
    vault_id     BLOB NOT NULL CHECK (length(vault_id) = 32),
    src_block_id INTEGER NOT NULL REFERENCES graph_blocks(block_id) ON DELETE CASCADE,
    dst_kind     TEXT NOT NULL CHECK (dst_kind IN ('page','tag','alias','block','plan')),
    dst_key      TEXT NOT NULL,
    PRIMARY KEY (src_block_id, dst_kind, dst_key)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_graph_links_dst
    ON graph_links (vault_id, dst_kind, dst_key);

CREATE TABLE IF NOT EXISTS graph_props (
    vault_id  BLOB NOT NULL CHECK (length(vault_id) = 32),
    block_id  INTEGER NOT NULL REFERENCES graph_blocks(block_id) ON DELETE CASCADE,
    prop_key  TEXT NOT NULL,
    prop_type TEXT NOT NULL CHECK (prop_type IN ('text','number','date','bool','url','ref')),
    text_val  TEXT,
    num_val   REAL,
    PRIMARY KEY (block_id, prop_key)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_graph_props_lookup
    ON graph_props (vault_id, prop_key, prop_type, text_val);

CREATE TABLE IF NOT EXISTS graph_srs_cards (
    vault_id       BLOB NOT NULL CHECK (length(vault_id) = 32),
    block_id       INTEGER NOT NULL REFERENCES graph_blocks(block_id) ON DELETE CASCADE,
    ease_bp        INTEGER NOT NULL CHECK (ease_bp BETWEEN 1300 AND 3500),
    interval_days  INTEGER NOT NULL CHECK (interval_days BETWEEN 0 AND 36500),
    repetitions    INTEGER NOT NULL CHECK (repetitions >= 0),
    lapses         INTEGER NOT NULL CHECK (lapses >= 0),
    due_epoch_s    INTEGER NOT NULL,
    last_rating    TEXT CHECK (last_rating IN ('again','hard','good','easy')),
    PRIMARY KEY (vault_id, block_id)
) STRICT;
"#;

/// Thread-safe SQLite FTS5 + vector RRF search index (`srx-index.db`).
pub struct SqliteSearchIndex {
    conn: Mutex<Connection>,
    _custody_lock: Option<srx_store::DbCustodyLock>,
    db_path: Option<std::path::PathBuf>,
    embedder: Arc<dyn EmbeddingProvider>,
    indexed_tree_oid: Mutex<Oid>,
    completeness: Mutex<GraphCompleteness>,
}

impl SqliteSearchIndex {
    /// Opens or creates an on-disk `srx-index.db` (`0600` on Unix) under
    /// [`srx_store::DbCustodyLock`] with WAL and foreign keys enabled.
    pub fn open(path: &Path, embedder: Arc<dyn EmbeddingProvider>) -> Result<Self, IndexError> {
        let _ = ensure_vec_registered();
        let (conn, resolved, custody_lock) = open_sqlite_nofollow_0600(path)?;
        let idx = Self::init(
            conn,
            false,
            Some(resolved.clone()),
            embedder,
            Some(custody_lock),
        )?;
        srx_store::verify_sidecars_0600_lstat(&resolved).map_err(|e| IndexError::Storage {
            detail: e.to_string(),
        })?;
        Ok(idx)
    }

    /// Opens an existing `srx-index.db`, rebuilding atomically on corruption, truncation, or stamp mismatch (`V-IDX-02`).
    ///
    /// Returns `(index, rebuilt)`.
    pub fn open_or_rebuild(
        path: &Path,
        embedder: Arc<dyn EmbeddingProvider>,
    ) -> Result<(Self, bool), IndexError> {
        validate_db_path(path)?;
        let wal_path = sidecar_path(path, "-wal");
        let shm_path = sidecar_path(path, "-shm");
        let journal_path = sidecar_path(path, "-journal");
        reject_if_symlink_or_nonfile(path)?;
        reject_if_symlink_or_nonfile(&wal_path)?;
        reject_if_symlink_or_nonfile(&shm_path)?;
        reject_if_symlink_or_nonfile(&journal_path)?;

        let healthy = match Self::open(path, Arc::clone(&embedder)) {
            Ok(idx) => {
                let quick_ok = idx.quick_check_ok();
                let stamp_ok = idx.verify_schema_stamp_sync().unwrap_or(false);
                if quick_ok && stamp_ok {
                    return Ok((idx, false));
                }
                drop(idx);
                false
            }
            Err(IndexError::Storage { .. }) => false,
            Err(other) => return Err(other),
        };
        let _ = healthy;

        static REBUILD_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = REBUILD_SEQ.fetch_add(1, Ordering::Relaxed);
        let shadow_name = format!(".rebuild.{}.{seq}", std::process::id());
        let shadow_path = sidecar_path(path, &shadow_name);
        let shadow_wal = sidecar_path(&shadow_path, "-wal");
        let shadow_shm = sidecar_path(&shadow_path, "-shm");
        let shadow_journal = sidecar_path(&shadow_path, "-journal");
        reject_if_symlink_or_nonfile(&shadow_path)?;
        reject_if_symlink_or_nonfile(&shadow_wal)?;
        reject_if_symlink_or_nonfile(&shadow_shm)?;
        reject_if_symlink_or_nonfile(&shadow_journal)?;
        let _ = std::fs::remove_file(&shadow_path);
        let _ = std::fs::remove_file(&shadow_wal);
        let _ = std::fs::remove_file(&shadow_shm);
        let _ = std::fs::remove_file(&shadow_journal);

        match Self::open(&shadow_path, Arc::clone(&embedder)) {
            Ok(shadow) => drop(shadow),
            Err(err) => {
                let _ = std::fs::remove_file(&shadow_path);
                let _ = std::fs::remove_file(&shadow_wal);
                let _ = std::fs::remove_file(&shadow_shm);
                let _ = std::fs::remove_file(&shadow_journal);
                return Err(err);
            }
        }
        let _ = std::fs::remove_file(&shadow_wal);
        let _ = std::fs::remove_file(&shadow_shm);
        let _ = std::fs::remove_file(&shadow_journal);
        reject_if_symlink_or_nonfile(&wal_path)?;
        reject_if_symlink_or_nonfile(&shm_path)?;
        reject_if_symlink_or_nonfile(&journal_path)?;
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&shm_path);
        let _ = std::fs::remove_file(&journal_path);

        reject_if_symlink_or_nonfile(path)?;
        std::fs::rename(&shadow_path, path).map_err(|e| IndexError::Storage {
            detail: format!("atomic shadow swap failed: {e}"),
        })?;
        let rebuilt = Self::open(path, embedder)?;
        Ok((rebuilt, true))
    }

    fn quick_check_ok(&self) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
            .is_ok_and(|res| res.eq_ignore_ascii_case("ok"))
    }

    /// Opens an in-memory `srx-index.db` instance for tests and smoke checks.
    pub fn open_in_memory(embedder: Arc<dyn EmbeddingProvider>) -> Result<Self, IndexError> {
        let _ = ensure_vec_registered();
        let conn = Connection::open_in_memory().map_err(storage_err)?;
        Self::init(conn, true, None, embedder, None)
    }

    /// Returns the resolved on-disk database path when not opened in memory.
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    pub(crate) fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, IndexError> {
        self.conn.lock().map_err(|_| IndexError::Storage {
            detail: "sqlite mutex poisoned".to_owned(),
        })
    }

    /// Opens a dedicated read-only query connection for on-disk flat `{{query ...}}` execution.
    pub(crate) fn open_readonly_query_conn(&self) -> Result<Option<Connection>, IndexError> {
        let Some(path) = self.db_path.as_deref() else {
            return Ok(None);
        };
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags).map_err(storage_err)?;
        conn.execute_batch(
            "PRAGMA query_only = ON;\n\
             PRAGMA temp_store = FILE;\n\
             PRAGMA busy_timeout = 2000;\n\
             PRAGMA trusted_schema = OFF;",
        )
        .map_err(storage_err)?;
        Ok(Some(conn))
    }

    fn init(
        conn: Connection,
        is_memory: bool,
        db_path: Option<std::path::PathBuf>,
        embedder: Arc<dyn EmbeddingProvider>,
        custody_lock: Option<srx_store::DbCustodyLock>,
    ) -> Result<Self, IndexError> {
        let mut pragmas = String::from(
            "PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n\
             PRAGMA foreign_keys = ON;\n\
             PRAGMA synchronous = NORMAL;\n",
        );
        if !is_memory {
            pragmas.insert_str(0, "PRAGMA journal_mode = WAL;\n");
        }
        conn.execute_batch(&pragmas).map_err(storage_err)?;
        conn.execute_batch(SCHEMA_SQL).map_err(storage_err)?;
        // Drop legacy FTS5 triggers so explicit Rust FTS5 writes remain triggerless (V-IDX-09).
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS doc_chunks_ai;
             DROP TRIGGER IF EXISTS doc_chunks_ad;
             DROP TRIGGER IF EXISTS doc_chunks_au;
             DROP TRIGGER IF EXISTS transcript_imports_ai;
             DROP TRIGGER IF EXISTS transcript_imports_ad;
             DROP TRIGGER IF EXISTS transcript_imports_au;",
        )
        .map_err(storage_err)?;
        let embed_dim = i64::try_from(embedder.embedding_dim())
            .map_err(|_| IndexError::InvalidInput("embedding_dim exceeds i64".to_owned()))?;
        if embed_dim <= 0 {
            return Err(IndexError::InvalidInput(
                "embedding_dim must be greater than 0".to_owned(),
            ));
        }
        let zero_root = [0u8; 32];
        let existing: Option<u32> = conn
            .query_row(
                "SELECT index_schema_version FROM index_meta WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_err)?;
        if existing.is_none() {
            conn.execute(
                "INSERT INTO index_meta (id, index_schema_version, sqlite_vec_version, embedding_model, embedding_model_license, embedding_dim, merkle_root_sha256, rebuilt_ns)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, 0)",
                params![
                    INDEX_SCHEMA_VERSION,
                    SQLITE_VEC_VERSION,
                    embedder.model_id(),
                    embedder.model_license(),
                    embed_dim,
                    &zero_root[..],
                ],
            )
            .map_err(storage_err)?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            _custody_lock: custody_lock,
            db_path,
            embedder,
            indexed_tree_oid: Mutex::new(Oid {
                algo: RepoHashAlgo::Sha256,
                bytes: [0u8; 32],
            }),
            completeness: Mutex::new(GraphCompleteness::Complete),
        })
    }

    /// Updates the indexed tree OID and graph completeness stamp (`V-IDX-06`).
    pub fn set_graph_stamp(
        &self,
        tree_oid: Oid,
        completeness: GraphCompleteness,
    ) -> Result<(), IndexError> {
        *self.indexed_tree_oid.lock().map_err(|_| lock_err())? = tree_oid;
        *self.completeness.lock().map_err(|_| lock_err())? = completeness;
        Ok(())
    }

    /// Overwrites the stored schema version (used by fault tests to trigger rebuild detection).
    pub fn set_schema_version_for_test(&self, version: u32) -> Result<(), IndexError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "UPDATE index_meta SET index_schema_version = ?1 WHERE id = 1",
            params![version],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    /// Overwrites the stored `sqlite-vec` version stamp (used by `V-IDX-02` fault tests).
    pub fn set_vec_version_for_test(&self, version: &str) -> Result<(), IndexError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "UPDATE index_meta SET sqlite_vec_version = ?1 WHERE id = 1",
            params![version],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    /// Overwrites the stored embedding model stamp (used by `V-IDX-02` fault tests).
    pub fn set_embedding_model_for_test(&self, model: &str) -> Result<(), IndexError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "UPDATE index_meta SET embedding_model = ?1 WHERE id = 1",
            params![model],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    /// Checks all four stamp columns (`index_schema_version`, `sqlite_vec_version`, `embedding_model`, `embedding_dim`).
    pub fn verify_schema_stamp_sync(&self) -> Result<bool, IndexError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let row: Option<(u32, String, String, i64)> = conn
            .query_row(
                "SELECT index_schema_version, sqlite_vec_version, embedding_model, embedding_dim FROM index_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let expected_dim = i64::try_from(self.embedder.embedding_dim()).unwrap_or(-1);
        let expected_model = self.embedder.model_id();
        Ok(matches!(
            row,
            Some((ver, vec_ver, model, dim))
                if ver == INDEX_SCHEMA_VERSION
                    && vec_ver == SQLITE_VEC_VERSION
                    && model == expected_model
                    && dim == expected_dim
        ))
    }

    /// Retires active chunks for `key` so superseded facts never leak into search (`V-IDX-08`).
    pub fn retire_key(&self, key: &str) -> Result<u64, IndexError> {
        if !is_valid_token(key) {
            return Err(IndexError::InvalidInput(
                "key must be non-empty and free of control characters".to_owned(),
            ));
        }
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_err)?;
        let rows: Vec<(i64, Option<String>, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT chunk_id, symbol_id, body FROM doc_chunks WHERE file_id = ?1 AND retired = 0",
                )
                .map_err(storage_err)?;
            let mapped = stmt
                .query_map(params![key], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(storage_err)?;
            let mut collected = Vec::new();
            for item in mapped {
                collected.push(item.map_err(storage_err)?);
            }
            collected
        };
        let count = rows.len() as u64;
        for (chunk_id, symbol_id, body) in rows {
            tx.execute(
                "INSERT INTO doc_fts(doc_fts, rowid, file_id, symbol_id, body)
                 VALUES ('delete', ?1, ?2, ?3, ?4)",
                params![chunk_id, key, symbol_id, body],
            )
            .map_err(storage_err)?;
            tx.execute(
                "DELETE FROM doc_vec_store WHERE chunk_id = ?1",
                params![chunk_id],
            )
            .map_err(storage_err)?;
            tx.execute(
                "UPDATE doc_chunks SET retired = 1 WHERE chunk_id = ?1",
                params![chunk_id],
            )
            .map_err(storage_err)?;
        }
        tx.commit().map_err(storage_err)?;
        Ok(count)
    }

    /// Rebuilds the index from canonical `srx-kernel.db` facts and transcripts (`V-IDX-08`).
    pub async fn rebuild_from_canonical(
        &self,
        facts: &[CanonicalFact],
        transcripts: &[TranscriptImportRecord],
    ) -> Result<(), IndexError> {
        self.rebuild_all().await?;
        for fact in facts {
            self.index_blob(&fact.key, &fact.text, fact.trust_rank, fact.event_ns)
                .await?;
        }
        for rec in transcripts {
            self.import_transcript(rec)?;
        }
        Ok(())
    }

    /// Validates every fact against `min(prompt_input_ranks)` before rebuilding the index (`SRX-ASSURE-04`).
    pub async fn rebuild_from_canonical_checked(
        &self,
        facts: &[CanonicalFact],
        prompt_input_ranks: &[TrustRank],
        transcripts: &[TranscriptImportRecord],
    ) -> Result<(), IndexError> {
        for fact in facts {
            fact.check_non_amplifying(prompt_input_ranks)?;
        }
        self.rebuild_from_canonical(facts, transcripts).await
    }

    /// Computes canonical BLAKE3 digest and stores raw bytes idempotently in `cas_blobs`.
    pub fn put_cas_blob_sync(&self, bytes: &[u8]) -> Result<ContentDigest, IndexError> {
        if bytes.len() > MAX_CAS_BLOB_BYTES {
            return Err(IndexError::InvalidInput(format!(
                "cas blob exceeds {MAX_CAS_BLOB_BYTES} bytes"
            )));
        }
        let digest = ContentDigest::compute(bytes);
        let byte_len = i64::try_from(bytes.len())
            .map_err(|_| IndexError::InvalidInput("cas blob length exceeds i64".to_owned()))?;
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT OR IGNORE INTO cas_blobs (digest, byte_len, body) VALUES (?1, ?2, ?3)",
            params![&digest.0[..], byte_len, bytes],
        )
        .map_err(storage_err)?;
        Ok(digest)
    }

    /// Verifies digest integrity and returns exact raw bytes `[offset, min(offset + len, blob_len))`.
    pub fn read_cas_span_sync(
        &self,
        digest: ContentDigest,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, IndexError> {
        let row: Option<(i64, Vec<u8>)> = {
            let conn = self.conn.lock().map_err(|_| lock_err())?;
            conn.query_row(
                "SELECT byte_len, body FROM cas_blobs WHERE digest = ?1",
                params![&digest.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(storage_err)?
        };
        let Some((byte_len, body)) = row else {
            return Err(IndexError::CasNotFound);
        };
        let stored_len = u64::try_from(byte_len).map_err(|_| IndexError::CasIntegrityMismatch)?;
        let actual_len = u64::try_from(body.len()).map_err(|_| IndexError::CasIntegrityMismatch)?;
        if stored_len != actual_len || ContentDigest::compute(&body) != digest {
            return Err(IndexError::CasIntegrityMismatch);
        }
        if offset > actual_len {
            return Err(IndexError::CasSpanOutOfBounds {
                offset,
                blob_len: actual_len,
            });
        }
        let start = usize::try_from(offset).map_err(|_| IndexError::CasSpanOutOfBounds {
            offset,
            blob_len: actual_len,
        })?;
        let end = start.saturating_add(len as usize).min(body.len());
        Ok(body[start..end].to_vec())
    }

    /// Returns the stored byte length of a CAS blob or [`IndexError::CasNotFound`].
    pub fn cas_blob_len_sync(&self, digest: ContentDigest) -> Result<u64, IndexError> {
        let row: Option<i64> = {
            let conn = self.conn.lock().map_err(|_| lock_err())?;
            conn.query_row(
                "SELECT byte_len FROM cas_blobs WHERE digest = ?1",
                params![&digest.0[..]],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage_err)?
        };
        let Some(byte_len) = row else {
            return Err(IndexError::CasNotFound);
        };
        u64::try_from(byte_len).map_err(|_| IndexError::CasIntegrityMismatch)
    }

    /// Returns the number of stored blobs in `cas_blobs`.
    pub fn cas_blob_count(&self) -> Result<u64, IndexError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM cas_blobs", [], |r| r.get(0))
            .map_err(storage_err)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Overwrites the stored bytes of a CAS blob (used by integrity fault tests).
    pub fn corrupt_cas_blob_for_test(
        &self,
        digest: ContentDigest,
        bad_body: &[u8],
    ) -> Result<(), IndexError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "UPDATE cas_blobs SET body = ?1 WHERE digest = ?2",
            params![bad_body, &digest.0[..]],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    /// Inserts or replaces a directed `SCIP` symbol edge used by `Codemap` and `CodeGraph`.
    pub fn add_scip_edge(
        &self,
        from_symbol: &str,
        to_symbol: &str,
        edge_kind: &str,
        weight: f32,
    ) -> Result<(), IndexError> {
        if !is_valid_token(from_symbol) || !is_valid_token(to_symbol) || !is_valid_token(edge_kind)
        {
            return Err(IndexError::InvalidInput(
                "edge symbols and edge_kind must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }
        if !weight.is_finite() || weight < 0.0 {
            return Err(IndexError::InvalidInput(
                "edge weight must be finite and non-negative".to_owned(),
            ));
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        conn.execute(
            "INSERT OR REPLACE INTO scip_edges (from_symbol, to_symbol, edge_kind, weight)
             VALUES (?1, ?2, ?3, ?4)",
            params![from_symbol, to_symbol, edge_kind, f64::from(weight)],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    /// Imports an opt-in local transcript after `K-INV-12` secret checking (`W-14`).
    pub fn import_transcript(&self, rec: &TranscriptImportRecord) -> Result<(), IndexError> {
        if !is_valid_token(&rec.source_tool) || !is_valid_token(&rec.session_key) {
            return Err(IndexError::InvalidInput(
                "source_tool and session_key must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }
        if rec.body.len() > MAX_INDEX_BLOB_BYTES {
            return Err(IndexError::InvalidInput(format!(
                "transcript body exceeds {MAX_INDEX_BLOB_BYTES} bytes"
            )));
        }
        let matcher = LinearSecretMatcher::default();
        for field in [
            rec.source_tool.as_bytes(),
            rec.session_key.as_bytes(),
            rec.body.as_bytes(),
        ] {
            if let ScrubStatus::SecretFound { .. } = matcher.scan(field) {
                return Err(IndexError::SecretBlocked);
            }
        }
        let digest = sha256_bytes(rec.body.as_bytes());
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_err)?;
        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT import_id, body FROM transcript_imports
                 WHERE source_tool = ?1 AND session_key = ?2 AND turn_index = ?3",
                params![rec.source_tool, rec.session_key, i64::from(rec.turn_index)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(storage_err)?;
        if let Some((old_id, old_body)) = existing {
            tx.execute(
                "INSERT INTO transcript_fts(transcript_fts, rowid, source_tool, session_key, body)
                 VALUES ('delete', ?1, ?2, ?3, ?4)",
                params![old_id, rec.source_tool, rec.session_key, old_body],
            )
            .map_err(storage_err)?;
            tx.execute(
                "DELETE FROM transcript_imports WHERE import_id = ?1",
                params![old_id],
            )
            .map_err(storage_err)?;
        }
        tx.execute(
            "INSERT INTO transcript_imports
             (source_tool, session_key, turn_index, source_digest, trust_rank, scrubbed, body, imported_ns)
             VALUES (?1, ?2, ?3, ?4, 0, 1, ?5, ?6)",
            params![
                rec.source_tool,
                rec.session_key,
                i64::from(rec.turn_index),
                &digest[..],
                rec.body,
                rec.imported_ns,
            ],
        )
        .map_err(storage_err)?;
        let import_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO transcript_fts(rowid, source_tool, session_key, body)
             VALUES (?1, ?2, ?3, ?4)",
            params![import_id, rec.source_tool, rec.session_key, rec.body],
        )
        .map_err(storage_err)?;
        tx.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Loads normalized non-truncated `SCIP` export signature hashes for `file_id` (`ADR-0040`).
    pub fn load_scip_export_hashes(
        &self,
        file_id: &str,
    ) -> Result<crate::scip::ExportSignatureSnapshot, IndexError> {
        if !crate::scip::is_supported_scip_file(file_id) {
            return Ok(crate::scip::ExportSignatureSnapshot {
                file_id: file_id.to_owned(),
                hashes: BTreeMap::new(),
                completeness: srx_proto::GraphCompleteness::UnsupportedLang,
            });
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT symbol_id, kind, signature
                 FROM scip_symbols
                 WHERE file_id = ?1
                 ORDER BY symbol_id ASC",
            )
            .map_err(storage_err)?;
        let iter = stmt
            .query_map(params![file_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(storage_err)?;
        let mut hashes = BTreeMap::new();
        let mut any_truncated = false;
        for row in iter {
            let (symbol_id, kind_s, signature) = row.map_err(storage_err)?;
            let kind = crate::scip::ScipSymbolKind::from_str_lossy(&kind_s);
            let (digest, truncated) =
                crate::scip::hash_export_signature(kind, &symbol_id, &signature);
            if truncated {
                any_truncated = true;
            }
            hashes.insert(symbol_id, digest);
        }
        if hashes.len() >= crate::scip::MAX_SCIP_SYMBOLS_PER_FILE {
            any_truncated = true;
        }
        let completeness = if any_truncated {
            srx_proto::GraphCompleteness::Truncated
        } else {
            srx_proto::GraphCompleteness::Exact
        };
        Ok(crate::scip::ExportSignatureSnapshot {
            file_id: file_id.to_owned(),
            hashes,
            completeness,
        })
    }

    /// Atomically replaces `scip_symbols` and `scip_edges` from extracted `SCIP` documents (`FF-017`).
    pub fn ingest_scip_documents(
        &self,
        tree_oid: Oid,
        docs: &[ScipDocument],
        truncated: bool,
    ) -> Result<ScipGraphSummary, IndexError> {
        let (symbols, edges) = resolve_cross_file_edges(docs);
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_err)?;
        tx.execute_batch("DELETE FROM scip_symbols; DELETE FROM scip_edges;")
            .map_err(storage_err)?;
        for sym in &symbols {
            tx.execute(
                "INSERT OR REPLACE INTO scip_symbols (symbol_id, kind, file_id, line, signature)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    sym.symbol_id,
                    sym.kind.as_str(),
                    sym.file_id,
                    i64::from(sym.line.max(1)),
                    sym.signature,
                ],
            )
            .map_err(storage_err)?;
        }
        for edge in &edges {
            if !edge.weight.is_finite() || edge.weight < 0.0 {
                continue;
            }
            tx.execute(
                "INSERT OR REPLACE INTO scip_edges (from_symbol, to_symbol, edge_kind, weight)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    edge.from_symbol,
                    edge.to_symbol,
                    edge.edge_kind,
                    f64::from(edge.weight),
                ],
            )
            .map_err(storage_err)?;
        }
        tx.commit().map_err(storage_err)?;
        drop(conn);

        let completeness = if truncated {
            GraphCompleteness::Partial
        } else {
            GraphCompleteness::Complete
        };
        self.set_graph_stamp(tree_oid, completeness)?;
        Ok(ScipGraphSummary {
            files_indexed: docs.len(),
            symbols_indexed: symbols.len(),
            edges_indexed: edges.len(),
            completeness,
        })
    }

    /// Scans a confined workspace root and ingests a full `SCIP` semantic call graph (`FF-017`).
    pub fn index_workspace_scip(
        &self,
        root: &Path,
        tree_oid: Oid,
    ) -> Result<ScipGraphSummary, IndexError> {
        let (docs, truncated) = scan_workspace_scip_documents(root)?;
        self.ingest_scip_documents(tree_oid, &docs, truncated)
    }

    /// Runs a bounded reverse transitive caller reachability report over indexed SCIP data (`RFC-A`).
    pub fn query_reverse_protected_reachability_report(
        &self,
        symbols: &[String],
        touched_files: &[String],
        protected_roots: &[String],
        limits: ReverseQueryLimits,
    ) -> Result<ReverseReachabilityOutcome, IndexError> {
        let base_completeness = *self.completeness.lock().map_err(|_| lock_err())?;
        let edges = self.load_edges()?;
        let raw_symbols = self.load_symbol_map()?;
        let symbol_files: BTreeMap<String, String> = raw_symbols
            .into_iter()
            .map(|(sym_id, (_kind, file_id, _line))| (sym_id, file_id))
            .collect();
        Ok(query_reverse_protected_reachability_in_graph(
            symbols,
            touched_files,
            protected_roots,
            &symbol_files,
            &edges,
            base_completeness,
            limits,
        ))
    }

    /// Returns `(reached_protected_roots, completeness)` for bounded reverse SCIP callers (`RFC-A`).
    pub fn query_reverse_protected_reachability(
        &self,
        symbols: &[String],
        protected_roots: &[String],
        limits: ReverseQueryLimits,
    ) -> Result<(Vec<String>, srx_proto::GraphCompleteness), IndexError> {
        let outcome = self.query_reverse_protected_reachability_report(
            symbols,
            &[],
            protected_roots,
            limits,
        )?;
        Ok((outcome.reached_protected_roots, outcome.completeness))
    }

    fn load_symbol_map(&self) -> Result<BTreeMap<String, (String, String, u32)>, IndexError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare("SELECT symbol_id, kind, file_id, line FROM scip_symbols")
            .map_err(storage_err)?;
        let rows = stmt
            .query_map([], |r| {
                let id: String = r.get(0)?;
                let kind: String = r.get(1)?;
                let file_id: String = r.get(2)?;
                let line: i64 = r.get(3)?;
                Ok((id, kind, file_id, u32::try_from(line.max(1)).unwrap_or(1)))
            })
            .map_err(storage_err)?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (id, kind, file_id, line) = row.map_err(storage_err)?;
            out.insert(id, (kind, file_id, line));
        }
        Ok(out)
    }

    /// Imports a user-selected external conversation file safely with secret scrubbing (`FF-005`, `FF-119`).
    pub fn import_external_conversation_file(
        &self,
        source_tool: &str,
        session_key: &str,
        path: &Path,
        imported_ns: i64,
    ) -> Result<VaultImportResult, IndexError> {
        let raw_bytes = read_safe_external_conversation_file(path)?;
        let (records, secret_redactions) =
            parse_external_conversation_bytes(source_tool, session_key, &raw_bytes, imported_ns)?;
        let bundle_bytes = serde_json::to_vec(&records).map_err(|e| IndexError::Storage {
            detail: format!("serialize scrubbed conversation bundle: {e}"),
        })?;
        if bundle_bytes.len() > MAX_CAS_BLOB_BYTES {
            return Err(IndexError::InvalidInput(format!(
                "scrubbed conversation bundle exceeds {MAX_CAS_BLOB_BYTES} bytes"
            )));
        }
        let cas_digest = self.put_cas_blob_sync(&bundle_bytes)?;
        for rec in &records {
            self.import_transcript(rec)?;
        }
        let mut hasher = Sha256::new();
        hasher.update(b"srx.vault.manifest.v1");
        hasher.update(source_tool.trim().as_bytes());
        hasher.update([0]);
        hasher.update(session_key.trim().as_bytes());
        hasher.update([0]);
        hasher.update(cas_digest.0);
        let digest = hasher.finalize();
        let mut manifest_id = [0u8; 16];
        manifest_id.copy_from_slice(&digest[..16]);

        let effective_tool = records
            .first()
            .map(|r| r.source_tool.clone())
            .unwrap_or_else(|| source_tool.trim().to_owned());
        let effective_session = records
            .first()
            .map(|r| r.session_key.clone())
            .unwrap_or_else(|| session_key.trim().to_owned());
        Ok(VaultImportResult {
            manifest_id,
            source_tool: effective_tool,
            session_key: effective_session,
            cas_digest,
            turns_imported: records.len(),
            secret_redactions,
            trust_rank: TrustRank::UntrustedExternal,
        })
    }

    /// Searches multi-CLI `ai-vault` transcripts via FTS5, always tagged `TrustRank::UntrustedExternal` (`FF-005`).
    pub fn search_ai_vault(
        &self,
        query: &str,
        source_tool_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AiVaultSearchHit>, IndexError> {
        if let Some(tool) = source_tool_filter
            && (!is_valid_token(tool) || tool.len() > 64)
        {
            return Err(IndexError::InvalidInput(
                "source_tool_filter must be 1..=64 bytes and free of control or BiDi characters"
                    .to_owned(),
            ));
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped_limit =
            i64::try_from(limit.min(MAX_SEARCH_LIMIT)).unwrap_or(MAX_SEARCH_LIMIT as i64);
        let fts_query = sanitize_fts_query(query);
        if fts_query.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut hits = Vec::new();
        let map_row =
            |r: &rusqlite::Row<'_>| -> rusqlite::Result<(String, String, i64, String, i64)> {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            };
        let collected: Vec<(String, String, i64, String, i64)> = match source_tool_filter {
            Some(tool) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT t.source_tool, t.session_key, t.turn_index, t.body, t.imported_ns
                         FROM transcript_fts f
                         JOIN transcript_imports t ON t.import_id = f.rowid
                         WHERE transcript_fts MATCH ?1 AND t.source_tool = ?2
                         ORDER BY bm25(transcript_fts), t.imported_ns DESC
                         LIMIT ?3",
                    )
                    .map_err(storage_err)?;
                let rows = stmt
                    .query_map(params![fts_query, tool, capped_limit], map_row)
                    .map_err(storage_err)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(storage_err)?
            }
            None => {
                let mut stmt = conn
                    .prepare(
                        "SELECT t.source_tool, t.session_key, t.turn_index, t.body, t.imported_ns
                         FROM transcript_fts f
                         JOIN transcript_imports t ON t.import_id = f.rowid
                         WHERE transcript_fts MATCH ?1
                         ORDER BY bm25(transcript_fts), t.imported_ns DESC
                         LIMIT ?2",
                    )
                    .map_err(storage_err)?;
                let rows = stmt
                    .query_map(params![fts_query, capped_limit], map_row)
                    .map_err(storage_err)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(storage_err)?
            }
        };
        for (source_tool, session_key, turn_idx, body, imported_ns) in collected {
            hits.push(AiVaultSearchHit {
                source_tool,
                session_key,
                turn_index: u32::try_from(turn_idx.max(0)).unwrap_or(0),
                snippet: truncate_vault_snippet(&body, MAX_VAULT_SNIPPET_BYTES),
                trust_rank: TrustRank::UntrustedExternal,
                imported_ns,
            });
        }
        Ok(hits)
    }

    /// Searches imported local transcripts via `transcript_fts`.
    pub fn search_transcripts(&self, query: &str, limit: usize) -> Result<Vec<String>, IndexError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped_limit =
            i64::try_from(limit.min(MAX_SEARCH_LIMIT)).unwrap_or(MAX_SEARCH_LIMIT as i64);
        let fts_query = sanitize_fts_query(query);
        if fts_query.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT t.body FROM transcript_fts f
                 JOIN transcript_imports t ON t.import_id = f.rowid
                 WHERE transcript_fts MATCH ?1
                 LIMIT ?2",
            )
            .map_err(storage_err)?;
        let rows = stmt
            .query_map(params![fts_query, capped_limit], |r| r.get::<_, String>(0))
            .map_err(storage_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(storage_err)?);
        }
        Ok(out)
    }

    /// Returns stored chunk and vector counts for diagnostics.
    pub fn counts(&self) -> Result<(u64, u64), IndexError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let chunks: i64 = conn
            .query_row("SELECT COUNT(*) FROM doc_chunks", [], |r| r.get(0))
            .map_err(storage_err)?;
        let vecs: i64 = conn
            .query_row("SELECT COUNT(*) FROM doc_vec_store", [], |r| r.get(0))
            .map_err(storage_err)?;
        Ok((chunks.max(0) as u64, vecs.max(0) as u64))
    }
}

#[async_trait]
impl SearchIndex for SqliteSearchIndex {
    async fn index_blob(
        &self,
        key: &str,
        text: &str,
        trust_rank: TrustRank,
        event_ns: i64,
    ) -> Result<(), IndexError> {
        if !is_valid_token(key) {
            return Err(IndexError::InvalidInput(
                "key must be non-empty and free of control characters".to_owned(),
            ));
        }
        if crate::overlay::is_excluded_index_path(key) {
            return Err(IndexError::InvalidInput(
                "path excluded from index".to_owned(),
            ));
        }
        if text.len() > MAX_INDEX_BLOB_BYTES {
            return Err(IndexError::InvalidInput(format!(
                "blob exceeds {MAX_INDEX_BLOB_BYTES} bytes"
            )));
        }
        let hash = sha256_bytes(text.as_bytes());
        let line_count = u32::try_from(text.lines().count().max(1)).unwrap_or(u32::MAX);
        let expected_dim = self.embedder.embedding_dim();
        let maybe_vec = match self.embedder.embed_text(text) {
            Ok(v) => {
                if v.len() != expected_dim || !v.iter().all(|x| x.is_finite()) {
                    return Err(IndexError::Storage {
                        detail: "embedder returned invalid vector dimension or non-finite value"
                            .to_owned(),
                    });
                }
                Some(encode_f32_le(&v))
            }
            // Gracefully degrade to FTS5-only when model weights are absent.
            Err(EmbedError::WeightsMissing { .. }) => None,
            Err(other) => {
                return Err(IndexError::Storage {
                    detail: other.to_string(),
                });
            }
        };

        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_err)?;
        tx.execute(
            "INSERT INTO doc_chunks (file_id, symbol_id, line_start, line_end, content_hash, trust_rank, event_ns, retired, body)
             VALUES (?1, NULL, 1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![
                key,
                i64::from(line_count),
                &hash[..],
                i64::from(trust_rank as u8),
                event_ns,
                text,
            ],
        )
        .map_err(storage_err)?;
        let chunk_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO doc_fts(rowid, file_id, symbol_id, body)
             VALUES (?1, ?2, NULL, ?3)",
            params![chunk_id, key, text],
        )
        .map_err(storage_err)?;
        if let Some(blob) = maybe_vec {
            tx.execute(
                "INSERT OR REPLACE INTO doc_vec_store (chunk_id, embedding) VALUES (?1, ?2)",
                params![chunk_id, blob],
            )
            .map_err(storage_err)?;
        }
        tx.commit().map_err(storage_err)?;
        Ok(())
    }

    async fn search_rrf(
        &self,
        query: &str,
        limit: usize,
        min_score: f32,
    ) -> Result<Vec<SearchHit>, IndexError> {
        self.search_rrf_with_floors(query, limit, min_score, DEFAULT_MIN_VECTOR_COSINE)
            .await
    }

    async fn build_codemap(
        &self,
        root_symbol: &str,
        depth: u8,
    ) -> Result<Vec<CodemapNode>, IndexError> {
        let edges = self.load_edges()?;
        let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut all_nodes: BTreeSet<String> = BTreeSet::new();
        for (from, to, _) in &edges {
            adj.entry(from.clone()).or_default().push(to.clone());
            all_nodes.insert(from.clone());
            all_nodes.insert(to.clone());
        }
        if !all_nodes.contains(root_symbol) {
            return Ok(Vec::new());
        }

        // BFS neighborhood bounded by depth and MAX_GRAPH_TRAVERSAL_NODES.
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(root_symbol.to_owned());
        queue.push_back((root_symbol.to_owned(), 0u8));
        'bfs: while let Some((node, d)) = queue.pop_front() {
            if d >= depth {
                continue;
            }
            if let Some(nexts) = adj.get(&node) {
                for nxt in nexts {
                    if visited.len() >= MAX_GRAPH_TRAVERSAL_NODES {
                        break 'bfs;
                    }
                    if visited.insert(nxt.clone()) {
                        queue.push_back((nxt.clone(), d + 1));
                    }
                }
            }
        }

        // Deterministic PageRank over the visited subgraph.
        let n = visited.len().max(1) as f32;
        let mut ranks: BTreeMap<String, f32> =
            visited.iter().map(|s| (s.clone(), 1.0_f32 / n)).collect();
        let damping = 0.85_f32;
        for _ in 0..8 {
            let mut next_ranks: BTreeMap<String, f32> = visited
                .iter()
                .map(|s| (s.clone(), (1.0_f32 - damping) / n))
                .collect();
            for src in &visited {
                let outs: Vec<&String> = adj
                    .get(src)
                    .into_iter()
                    .flatten()
                    .filter(|dst| visited.contains(*dst))
                    .collect();
                if outs.is_empty() {
                    continue;
                }
                let share = damping * ranks.get(src).copied().unwrap_or(0.0) / outs.len() as f32;
                for dst in outs {
                    if let Some(entry) = next_ranks.get_mut(dst) {
                        *entry += share;
                    }
                }
            }
            ranks = next_ranks;
        }

        let mut nodes: Vec<CodemapNode> = ranks
            .into_iter()
            .map(|(symbol_id, pagerank)| CodemapNode {
                kind: "symbol".to_owned(),
                file_id: symbol_id.clone(),
                symbol_id,
                line: 1,
                pagerank,
            })
            .collect();
        nodes.sort_by(|a, b| {
            b.pagerank
                .total_cmp(&a.pagerank)
                .then_with(|| a.symbol_id.cmp(&b.symbol_id))
        });
        Ok(nodes)
    }

    async fn query_code_graph(
        &self,
        req: &CodeGraphRequest,
    ) -> Result<CodeGraphResponse, IndexError> {
        let indexed_tree_oid = *self.indexed_tree_oid.lock().map_err(|_| lock_err())?;
        let base_completeness = *self.completeness.lock().map_err(|_| lock_err())?;
        let completeness = if req
            .expected_tree_oid
            .is_some_and(|exp| exp != indexed_tree_oid)
        {
            GraphCompleteness::Stale
        } else {
            base_completeness
        };

        let all_edges = self.load_edges()?;
        let symbol_map = self.load_symbol_map()?;
        let mut known_symbols = BTreeSet::new();
        for sym in symbol_map.keys() {
            known_symbols.insert(sym.as_str());
        }
        for (from, to, _) in &all_edges {
            known_symbols.insert(from.as_str());
            known_symbols.insert(to.as_str());
        }

        let make_node = |sym: &str| -> CodemapNode {
            if let Some((kind, file_id, line)) = symbol_map.get(sym) {
                CodemapNode {
                    symbol_id: sym.to_owned(),
                    kind: kind.clone(),
                    file_id: file_id.clone(),
                    line: *line,
                    pagerank: 1.0,
                }
            } else {
                CodemapNode {
                    symbol_id: sym.to_owned(),
                    kind: "symbol".to_owned(),
                    file_id: sym.to_owned(),
                    line: 1,
                    pagerank: 1.0,
                }
            }
        };

        let mut reachability_unknown = false;
        let mut nodes = Vec::new();
        let mut edges = Vec::new();

        match req.kind {
            CodeGraphQueryKind::GraphStatus => {
                // Status returns metadata only.
            }
            CodeGraphQueryKind::GraphSymbol => match req.symbol.as_deref() {
                Some(sym) if !sym.is_empty() && known_symbols.contains(sym) => {
                    nodes.push(make_node(sym));
                }
                _ => {
                    reachability_unknown = true;
                }
            },
            CodeGraphQueryKind::GraphNeighbors => match req.symbol.as_deref() {
                Some(sym) if !sym.is_empty() && known_symbols.contains(sym) => {
                    let mut seen_nodes = BTreeSet::new();
                    if symbol_map.contains_key(sym) && seen_nodes.insert(sym.to_owned()) {
                        nodes.push(make_node(sym));
                    }
                    for edge in &all_edges {
                        if edge.0 == sym || edge.1 == sym {
                            edges.push(edge.clone());
                            for end in [&edge.0, &edge.1] {
                                if nodes.len() < MAX_GRAPH_TRAVERSAL_NODES
                                    && symbol_map.contains_key(end.as_str())
                                    && seen_nodes.insert(end.clone())
                                {
                                    nodes.push(make_node(end));
                                }
                            }
                        }
                    }
                }
                _ => {
                    reachability_unknown = true;
                }
            },
            CodeGraphQueryKind::GraphPath | CodeGraphQueryKind::GraphReachability => {
                let src = req.symbol.as_deref().unwrap_or("");
                let dst = req.target.as_deref().unwrap_or("");
                // Never claim an unindexed symbol is unreachable (V-IDX-06).
                if !known_symbols.contains(src) || !known_symbols.contains(dst) {
                    reachability_unknown = true;
                } else {
                    let (found_edges, truncated) = bfs_path(&all_edges, src, dst, req.max_depth);
                    edges = found_edges;
                    if edges.is_empty() && truncated {
                        reachability_unknown = true;
                    }
                    let mut seen_nodes = BTreeSet::new();
                    for edge in &edges {
                        for end in [&edge.0, &edge.1] {
                            if nodes.len() < MAX_GRAPH_TRAVERSAL_NODES
                                && symbol_map.contains_key(end.as_str())
                                && seen_nodes.insert(end.clone())
                            {
                                nodes.push(make_node(end));
                            }
                        }
                    }
                }
            }
        }

        let node_tokens = |n: &CodemapNode| n.symbol_id.len() / 4 + 8;
        let edge_tokens = |(a, b, c): &GraphEdge| (a.len() + b.len() + c.len()) / 4 + 4;
        let total_tokens = nodes.iter().map(node_tokens).sum::<usize>()
            + edges.iter().map(edge_tokens).sum::<usize>();
        let mut cas_overflow = false;
        let mut cas_overflow_digest = None;
        let est_tokens = if total_tokens > CODE_GRAPH_MAX_INLINE_TOKENS {
            cas_overflow = true;
            let overflow_bytes =
                serde_json::to_vec(&(&nodes, &edges)).map_err(|e| IndexError::Storage {
                    detail: format!("serialize code graph overflow: {e}"),
                })?;
            if overflow_bytes.len() <= MAX_CAS_BLOB_BYTES {
                cas_overflow_digest = Some(self.put_cas_blob_sync(&overflow_bytes)?);
            }
            let mut kept_tokens = 0usize;
            let mut keep_nodes = 0usize;
            for node in &nodes {
                let t = node_tokens(node);
                if kept_tokens.saturating_add(t) > CODE_GRAPH_MAX_INLINE_TOKENS {
                    break;
                }
                kept_tokens += t;
                keep_nodes += 1;
            }
            nodes.truncate(keep_nodes);
            let mut keep_edges = 0usize;
            for edge in &edges {
                let t = edge_tokens(edge);
                if kept_tokens.saturating_add(t) > CODE_GRAPH_MAX_INLINE_TOKENS {
                    break;
                }
                kept_tokens += t;
                keep_edges += 1;
            }
            edges.truncate(keep_edges);
            kept_tokens
        } else {
            total_tokens
        };

        Ok(CodeGraphResponse {
            indexed_tree_oid,
            completeness,
            inline_token_estimate: est_tokens,
            cas_overflow,
            cas_overflow_digest,
            reachability_unknown,
            nodes,
            edges,
        })
    }

    async fn verify_schema_stamp(&self) -> Result<bool, IndexError> {
        self.verify_schema_stamp_sync()
    }

    async fn rebuild_all(&self) -> Result<(), IndexError> {
        let embed_dim = i64::try_from(self.embedder.embedding_dim())
            .map_err(|_| IndexError::InvalidInput("embedding_dim exceeds i64".to_owned()))?;
        let zero_root = [0u8; 32];
        let mut conn = self.conn.lock().map_err(|_| lock_err())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_err)?;
        tx.execute_batch(
            "DELETE FROM doc_vec_store;
             DELETE FROM doc_chunks;
             INSERT INTO doc_fts(doc_fts) VALUES ('delete-all');
             DELETE FROM scip_symbols;
             DELETE FROM scip_edges;
             DELETE FROM transcript_imports;
             INSERT INTO transcript_fts(transcript_fts) VALUES ('delete-all');
             DELETE FROM cas_blobs;",
        )
        .map_err(storage_err)?;
        tx.execute(
            "INSERT OR REPLACE INTO index_meta (id, index_schema_version, sqlite_vec_version, embedding_model, embedding_model_license, embedding_dim, merkle_root_sha256, rebuilt_ns)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![
                INDEX_SCHEMA_VERSION,
                SQLITE_VEC_VERSION,
                self.embedder.model_id(),
                self.embedder.model_license(),
                embed_dim,
                &zero_root[..],
            ],
        )
        .map_err(storage_err)?;
        tx.commit().map_err(storage_err)?;
        Ok(())
    }
}

#[async_trait]
impl CasSpanStore for SqliteSearchIndex {
    async fn put_cas_blob(&self, bytes: &[u8]) -> Result<ContentDigest, IndexError> {
        self.put_cas_blob_sync(bytes)
    }

    async fn read_cas_span(
        &self,
        digest: ContentDigest,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, IndexError> {
        self.read_cas_span_sync(digest, offset, len)
    }

    async fn cas_blob_len(&self, digest: ContentDigest) -> Result<u64, IndexError> {
        self.cas_blob_len_sync(digest)
    }
}

impl SqliteSearchIndex {
    /// Hybrid FTS5 + vector search applying a pre-RRF cosine similarity abstention floor (`V-IDX-07`).
    pub async fn search_rrf_with_floors(
        &self,
        query: &str,
        limit: usize,
        min_score: f32,
        min_vector_cosine: f32,
    ) -> Result<Vec<SearchHit>, IndexError> {
        if !min_score.is_finite() || !min_vector_cosine.is_finite() {
            return Err(IndexError::InvalidInput(
                "min_score and min_vector_cosine must be finite".to_owned(),
            ));
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped_limit = limit.min(MAX_SEARCH_LIMIT);
        let candidate_limit = capped_limit.saturating_mul(4);
        let candidate_limit_i64 = i64::try_from(candidate_limit).unwrap_or(i64::MAX);
        let fts_query = sanitize_fts_query(query);
        let query_vec = match self.embedder.embed_text(query) {
            Ok(v)
                if v.len() == self.embedder.embedding_dim() && v.iter().all(|x| x.is_finite()) =>
            {
                Some(v)
            }
            _ => None,
        };

        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut rrf_scores: BTreeMap<i64, f32> = BTreeMap::new();

        // 1. FTS5 lexical ranking.
        if !fts_query.is_empty() {
            let mut stmt = conn
                .prepare(
                    "SELECT c.chunk_id
                     FROM doc_fts f
                     JOIN doc_chunks c ON c.chunk_id = f.rowid
                     WHERE doc_fts MATCH ?1 AND c.retired = 0
                     ORDER BY bm25(doc_fts)
                     LIMIT ?2",
                )
                .map_err(storage_err)?;
            let rows = stmt
                .query_map(params![fts_query, candidate_limit_i64], |r| {
                    r.get::<_, i64>(0)
                })
                .map_err(storage_err)?;
            for (rank, row) in rows.enumerate() {
                let id = row.map_err(storage_err)?;
                *rrf_scores.entry(id).or_insert(0.0) += 1.0_f32 / (RRF_K + rank as f32 + 1.0_f32);
            }
        }

        // 2. Vector cosine ranking gated by pre-RRF abstention floor (V-IDX-07).
        if let Some(qvec) = query_vec {
            let mut stmt = conn
                .prepare(
                    "SELECT v.chunk_id, v.embedding
                     FROM doc_vec_store v
                     JOIN doc_chunks c ON c.chunk_id = v.chunk_id
                     WHERE c.retired = 0",
                )
                .map_err(storage_err)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
                .map_err(storage_err)?;
            let mut scored: Vec<(i64, f32)> = Vec::new();
            for row in rows {
                let (id, blob) = row.map_err(storage_err)?;
                if let Ok(vec) = decode_f32_le(&blob)
                    && let Ok(sim) = cosine_similarity(&qvec, &vec)
                    && sim.is_finite()
                    && sim >= min_vector_cosine
                {
                    scored.push((id, sim));
                }
            }
            scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            for (rank, (id, _)) in scored.into_iter().take(candidate_limit).enumerate() {
                *rrf_scores.entry(id).or_insert(0.0) += 1.0_f32 / (RRF_K + rank as f32 + 1.0_f32);
            }
        }

        let mut ranked: Vec<(i64, f32)> = rrf_scores
            .into_iter()
            .filter(|(_, s)| *s >= min_score)
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(capped_limit);

        let mut hits = Vec::with_capacity(ranked.len());
        for (chunk_id, rrf_score) in ranked {
            let row = conn
                .query_row(
                    "SELECT file_id, symbol_id, line_start, line_end, trust_rank, body
                     FROM doc_chunks WHERE chunk_id = ?1",
                    params![chunk_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, String>(5)?,
                        ))
                    },
                )
                .map_err(storage_err)?;
            let snippet = truncate_snippet(&row.5, 160);
            hits.push(SearchHit {
                file_id: row.0,
                symbol_id: row.1,
                line_start: row.2.max(1) as u32,
                line_end: row.3.max(1) as u32,
                snippet,
                rrf_score,
                trust_rank: trust_rank_from_i64(row.4),
            });
        }
        Ok(hits)
    }

    fn load_edges(&self) -> Result<Vec<(String, String, String)>, IndexError> {
        let conn = self.conn.lock().map_err(|_| lock_err())?;
        let mut stmt = conn
            .prepare("SELECT from_symbol, to_symbol, edge_kind FROM scip_edges")
            .map_err(storage_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(storage_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(storage_err)?);
        }
        Ok(out)
    }
}

type GraphEdge = (String, String, String);

fn bfs_path(
    all_edges: &[GraphEdge],
    src: &str,
    dst: &str,
    max_depth: u8,
) -> (Vec<GraphEdge>, bool) {
    if src == dst {
        return (Vec::new(), false);
    }
    let mut adj: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
    for edge in all_edges {
        adj.entry(edge.0.as_str()).or_default().push(edge);
    }
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut parent: BTreeMap<&str, &GraphEdge> = BTreeMap::new();
    let mut queue: VecDeque<(&str, u8)> = VecDeque::new();
    let mut truncated = false;
    visited.insert(src);
    queue.push_back((src, 0));
    while let Some((cur, depth)) = queue.pop_front() {
        if cur == dst {
            let mut path = Vec::new();
            let mut cursor = dst;
            while let Some(&edge) = parent.get(cursor) {
                path.push(edge.clone());
                cursor = edge.0.as_str();
                if cursor == src {
                    break;
                }
            }
            path.reverse();
            return (path, false);
        }
        if depth >= max_depth {
            continue;
        }
        if let Some(outgoing) = adj.get(cur) {
            for &edge in outgoing {
                let next = edge.1.as_str();
                if visited.contains(next) {
                    continue;
                }
                if visited.len() >= MAX_GRAPH_TRAVERSAL_NODES {
                    truncated = true;
                    break;
                }
                visited.insert(next);
                parent.insert(next, edge);
                queue.push_back((next, depth + 1));
            }
        }
    }
    (Vec::new(), truncated)
}

fn sanitize_fts_query(raw: &str) -> String {
    raw.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty())
        .take(MAX_FTS_QUERY_TOKENS)
        .map(|tok| {
            let capped: String = tok.chars().take(MAX_FTS_TOKEN_CHARS).collect();
            format!("\"{capped}\"")
        })
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn truncate_snippet(body: &str, max_chars: usize) -> String {
    let mut out: String = body.chars().take(max_chars).collect();
    if body.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn trust_rank_from_i64(raw: i64) -> TrustRank {
    match raw {
        1 => TrustRank::RepoUnverified,
        2 => TrustRank::ToolOutput,
        3 => TrustRank::VerifiedArtifact,
        4 => TrustRank::OperatorSigned,
        _ => TrustRank::UntrustedExternal,
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn storage_err(err: rusqlite::Error) -> IndexError {
    IndexError::Storage {
        detail: err.to_string(),
    }
}

fn lock_err() -> IndexError {
    IndexError::Storage {
        detail: "index mutex poisoned".to_owned(),
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn bidi_override_blocks_unicode_tags_and_invisible_fillers() {
        for bad in [
            "path\u{E0061}.db",
            "tok\u{00AD}en",
            "tok\u{034F}en",
            "tok\u{180E}en",
            "tok\u{FFA0}en",
        ] {
            assert!(!is_valid_token(bad));
            assert!(validate_db_path(Path::new(bad)).is_err());
        }
        assert!(is_valid_token("valid_symbol_name"));
    }

    #[test]
    fn bfs_path_reports_truncation_and_preserves_already_queued_target() {
        // Fan-out exceeding MAX_GRAPH_TRAVERSAL_NODES with target queued early.
        let mut edges: Vec<GraphEdge> = Vec::new();
        edges.push(("src".to_owned(), "dst".to_owned(), "calls".to_owned()));
        for i in 0..(MAX_GRAPH_TRAVERSAL_NODES + 8) {
            edges.push(("src".to_owned(), format!("n{i}"), "calls".to_owned()));
        }
        let (path, truncated) = bfs_path(&edges, "src", "dst", 2);
        assert_eq!(path.len(), 1);
        assert!(!truncated);

        // Target unreachable because cap was exhausted before reaching it -> truncated = true.
        let (miss, was_truncated) = bfs_path(&edges, "src", "unreachable_past_cap", 2);
        assert!(miss.is_empty());
        assert!(was_truncated);
    }

    #[test]
    fn open_enforces_exclusive_custody_lock_until_drop() {
        let dir =
            std::env::temp_dir().join(format!("srx-index-custody-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("srx-index.db");
        let embedder: Arc<dyn EmbeddingProvider> =
            Arc::new(crate::embed::OfflineEmbedder::unavailable());

        let first = SqliteSearchIndex::open(&db, Arc::clone(&embedder))
            .unwrap_or_else(|e| panic!("first open: {e}"));
        let second = SqliteSearchIndex::open(&db, Arc::clone(&embedder));
        assert!(second.is_err(), "second simultaneous open must fail closed");

        drop(first);
        let reopened = SqliteSearchIndex::open(&db, Arc::clone(&embedder));
        assert!(reopened.is_ok(), "reopen after drop must succeed");
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reverse_protected_reachability_queries_persisted_scip_graph() {
        let dir =
            std::env::temp_dir().join(format!("srx-index-rev-reach-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("srx-index.db");
        let embedder: Arc<dyn EmbeddingProvider> =
            Arc::new(crate::embed::OfflineEmbedder::unavailable());

        let idx = SqliteSearchIndex::open(&db, embedder).unwrap_or_else(|e| panic!("open: {e}"));
        let leaf_doc = crate::scip::extract_scip_document(
            "crates/srx-lint/src/helper.rs",
            "pub fn parse_flag() -> bool { true }\n",
        );
        let protected_doc = crate::scip::extract_scip_document(
            "crates/srx-policy/src/guard.rs",
            "pub fn check() -> bool { parse_flag() }\n",
        );
        let oid = Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0x42; 32],
        };
        let summary = idx
            .ingest_scip_documents(oid, &[leaf_doc, protected_doc], false)
            .unwrap_or_else(|e| panic!("ingest: {e}"));
        assert_eq!(summary.completeness, GraphCompleteness::Complete);

        let (hits, completeness) = idx
            .query_reverse_protected_reachability(
                &["scip:crates/srx-lint/src/helper.rs#parse_flag".to_owned()],
                &[],
                ReverseQueryLimits::default(),
            )
            .unwrap_or_else(|e| panic!("reverse query: {e}"));
        assert_eq!(completeness, srx_proto::GraphCompleteness::Exact);
        assert_eq!(hits, vec!["crates/srx-policy/src/guard.rs".to_owned()]);

        let report = idx
            .query_reverse_protected_reachability_report(
                &["scip:crates/srx-lint/src/helper.rs#parse_flag".to_owned()],
                &["crates/srx-lint/src/helper.rs".to_owned()],
                &[],
                ReverseQueryLimits::default(),
            )
            .unwrap_or_else(|e| panic!("reverse report: {e}"));
        assert_eq!(report.call_chain.len(), 2);

        drop(idx);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
