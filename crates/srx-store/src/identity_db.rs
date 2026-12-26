//! Non-rewindable SQLite WAL store for `srx-identity.db` (`design/identity.md`).

use crate::ddl::{apply_pragmas, chmod_sidecars_0600_nofollow, open_db_nofollow};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use srx_kernel::KernelError;
use srx_proto::{FederationKind, IdLogEntry, IdLogKind, SignerRole, VaultId};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Schema version (`PRAGMA user_version`) for `srx-identity.db` (`ADR-0025`).
pub const IDENTITY_V1_USER_VERSION: u32 = 1;
const MAX_IDENTITY_KEY_BYTES: usize = 8_192;
const MAX_ID_LOG_PARENTS: usize = 64;
const MAX_ID_LOG_PAYLOAD_BYTES: usize = 65_536;
const MAX_VAULT_WRAPS_PER_EPOCH: usize = 256;
const MAX_DEK_STANZA_BYTES: usize = 16_384;

/// Schema version (`PRAGMA user_version`) for `srx-identity.db` (`ADR-0027`, Vaults `0..=4` + tombstones).
pub const IDENTITY_V2_USER_VERSION: u32 = 2;

/// Schema version (`PRAGMA user_version`) for `srx-identity.db` (`ADR-0031`, `federated_bindings`).
pub const IDENTITY_V3_USER_VERSION: u32 = 3;

/// Non-rewindable `STRICT` DDL for `srx-identity.db` `v3` (`6` tables, `5` `ABORT` triggers).
pub const IDENTITY_V3_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS identity_root (
    srx_id BLOB PRIMARY KEY CHECK(length(srx_id) = 32),
    genesis_pk BLOB NOT NULL,
    pk_rec_x25519 BLOB NOT NULL CHECK(length(pk_rec_x25519) = 32),
    min_envelope_ver INTEGER NOT NULL DEFAULT 1,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS id_log_entries (
    entry_hash BLOB PRIMARY KEY CHECK(length(entry_hash) = 32),
    parent_hashes_jcs TEXT NOT NULL,
    kind INTEGER NOT NULL,
    signer_role INTEGER NOT NULL,
    signer_pk BLOB NOT NULL,
    payload_jcs TEXT NOT NULL,
    sig BLOB NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS trg_id_log_no_update
BEFORE UPDATE ON id_log_entries
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db id_log_entries is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_id_log_no_delete
BEFORE DELETE ON id_log_entries
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db id_log_entries is append-only');
END;

CREATE TABLE IF NOT EXISTS vault_epochs (
    vault_id INTEGER PRIMARY KEY CHECK(vault_id IN (0, 1, 2, 3, 4)),
    current_epoch INTEGER NOT NULL,
    envelope_ver INTEGER NOT NULL,
    last_head_hash BLOB NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS vault_dek_wraps (
    vault_id INTEGER NOT NULL,
    vault_epoch INTEGER NOT NULL,
    recipient_id BLOB NOT NULL CHECK(length(recipient_id) = 32),
    stanza_bytes BLOB NOT NULL,
    PRIMARY KEY (vault_id, vault_epoch, recipient_id)
) STRICT;

CREATE TABLE IF NOT EXISTS vault_purge_tombstones (
    chunk_hash BLOB PRIMARY KEY CHECK(length(chunk_hash) = 32),
    vault_epoch INTEGER NOT NULL,
    purged_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS trg_purge_tombstones_no_update
BEFORE UPDATE ON vault_purge_tombstones
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db vault_purge_tombstones is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_purge_tombstones_no_delete
BEFORE DELETE ON vault_purge_tombstones
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db vault_purge_tombstones is append-only');
END;

CREATE TABLE IF NOT EXISTS federated_bindings (
    attestation_id BLOB PRIMARY KEY CHECK(length(attestation_id) = 32),
    kind INTEGER NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    audience TEXT NOT NULL,
    jwks_kid TEXT NOT NULL,
    did_web TEXT,
    issued_ns INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0, 1))
) STRICT;

CREATE TRIGGER IF NOT EXISTS trg_federated_bindings_no_delete
BEFORE DELETE ON federated_bindings
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db federated_bindings is revoke-only');
END;
"#;

const IDENTITY_V2_TO_V3_MIGRATION: &str = r#"
CREATE TABLE IF NOT EXISTS federated_bindings (
    attestation_id BLOB PRIMARY KEY CHECK(length(attestation_id) = 32),
    kind INTEGER NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    audience TEXT NOT NULL,
    jwks_kid TEXT NOT NULL,
    did_web TEXT,
    issued_ns INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0, 1))
) STRICT;

CREATE TRIGGER IF NOT EXISTS trg_federated_bindings_no_delete
BEFORE DELETE ON federated_bindings
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db federated_bindings is revoke-only');
END;
"#;

/// Non-rewindable `STRICT` DDL for `srx-identity.db` `v2` (`5` tables, `4` `ABORT` triggers).
pub const IDENTITY_V2_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS identity_root (
    srx_id BLOB PRIMARY KEY CHECK(length(srx_id) = 32),
    genesis_pk BLOB NOT NULL,
    pk_rec_x25519 BLOB NOT NULL CHECK(length(pk_rec_x25519) = 32),
    min_envelope_ver INTEGER NOT NULL DEFAULT 1,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS id_log_entries (
    entry_hash BLOB PRIMARY KEY CHECK(length(entry_hash) = 32),
    parent_hashes_jcs TEXT NOT NULL,
    kind INTEGER NOT NULL,
    signer_role INTEGER NOT NULL,
    signer_pk BLOB NOT NULL,
    payload_jcs TEXT NOT NULL,
    sig BLOB NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS trg_id_log_no_update
BEFORE UPDATE ON id_log_entries
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db id_log_entries is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_id_log_no_delete
BEFORE DELETE ON id_log_entries
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db id_log_entries is append-only');
END;

CREATE TABLE IF NOT EXISTS vault_epochs (
    vault_id INTEGER PRIMARY KEY CHECK(vault_id IN (0, 1, 2, 3, 4)),
    current_epoch INTEGER NOT NULL,
    envelope_ver INTEGER NOT NULL,
    last_head_hash BLOB NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS vault_dek_wraps (
    vault_id INTEGER NOT NULL,
    vault_epoch INTEGER NOT NULL,
    recipient_id BLOB NOT NULL CHECK(length(recipient_id) = 32),
    stanza_bytes BLOB NOT NULL,
    PRIMARY KEY (vault_id, vault_epoch, recipient_id)
) STRICT;

CREATE TABLE IF NOT EXISTS vault_purge_tombstones (
    chunk_hash BLOB PRIMARY KEY CHECK(length(chunk_hash) = 32),
    vault_epoch INTEGER NOT NULL,
    purged_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS trg_purge_tombstones_no_update
BEFORE UPDATE ON vault_purge_tombstones
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db vault_purge_tombstones is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_purge_tombstones_no_delete
BEFORE DELETE ON vault_purge_tombstones
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db vault_purge_tombstones is append-only');
END;
"#;

const IDENTITY_V1_TO_V2_MIGRATION: &str = r#"
CREATE TABLE vault_epochs_v2 (
    vault_id INTEGER PRIMARY KEY CHECK(vault_id IN (0, 1, 2, 3, 4)),
    current_epoch INTEGER NOT NULL,
    envelope_ver INTEGER NOT NULL,
    last_head_hash BLOB NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;
INSERT INTO vault_epochs_v2 (vault_id, current_epoch, envelope_ver, last_head_hash, updated_ns)
SELECT vault_id, current_epoch, envelope_ver, last_head_hash, updated_ns FROM vault_epochs;
DROP TABLE vault_epochs;
ALTER TABLE vault_epochs_v2 RENAME TO vault_epochs;
CREATE TABLE IF NOT EXISTS vault_purge_tombstones (
    chunk_hash BLOB PRIMARY KEY CHECK(length(chunk_hash) = 32),
    vault_epoch INTEGER NOT NULL,
    purged_ns INTEGER NOT NULL
) STRICT;
CREATE TRIGGER IF NOT EXISTS trg_purge_tombstones_no_update
BEFORE UPDATE ON vault_purge_tombstones
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db vault_purge_tombstones is append-only');
END;
CREATE TRIGGER IF NOT EXISTS trg_purge_tombstones_no_delete
BEFORE DELETE ON vault_purge_tombstones
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db vault_purge_tombstones is append-only');
END;
"#;

/// Non-rewindable `STRICT` DDL for `srx-identity.db` (`4` tables, `2` `ABORT` triggers).
pub const IDENTITY_V1_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS identity_root (
    srx_id BLOB PRIMARY KEY CHECK(length(srx_id) = 32),
    genesis_pk BLOB NOT NULL,
    pk_rec_x25519 BLOB NOT NULL CHECK(length(pk_rec_x25519) = 32),
    min_envelope_ver INTEGER NOT NULL DEFAULT 1,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS id_log_entries (
    entry_hash BLOB PRIMARY KEY CHECK(length(entry_hash) = 32),
    parent_hashes_jcs TEXT NOT NULL,
    kind INTEGER NOT NULL,
    signer_role INTEGER NOT NULL,
    signer_pk BLOB NOT NULL,
    payload_jcs TEXT NOT NULL,
    sig BLOB NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS trg_id_log_no_update
BEFORE UPDATE ON id_log_entries
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db id_log_entries is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_id_log_no_delete
BEFORE DELETE ON id_log_entries
BEGIN
    SELECT RAISE(ABORT, 'srx-identity.db id_log_entries is append-only');
END;

CREATE TABLE IF NOT EXISTS vault_epochs (
    vault_id INTEGER PRIMARY KEY CHECK(vault_id IN (0, 1)),
    current_epoch INTEGER NOT NULL,
    envelope_ver INTEGER NOT NULL,
    last_head_hash BLOB NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS vault_dek_wraps (
    vault_id INTEGER NOT NULL,
    vault_epoch INTEGER NOT NULL,
    recipient_id BLOB NOT NULL CHECK(length(recipient_id) = 32),
    stanza_bytes BLOB NOT NULL,
    PRIMARY KEY (vault_id, vault_epoch, recipient_id)
) STRICT;
"#;

/// Row stored in `identity_root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityRootRow {
    pub srx_id: [u8; 32],
    pub genesis_pk: Vec<u8>,
    pub pk_rec_x25519: [u8; 32],
    pub min_envelope_ver: u16,
    pub created_ns: i64,
}

/// Row stored in `vault_epochs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEpochRow {
    pub vault_id: VaultId,
    pub current_epoch: u64,
    pub envelope_ver: u16,
    pub last_head_hash: [u8; 32],
    pub updated_ns: i64,
}

/// Row stored in `vault_dek_wraps`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultDekWrapRow {
    pub vault_id: VaultId,
    pub vault_epoch: u64,
    pub recipient_id: [u8; 32],
    pub stanza_bytes: Vec<u8>,
}

/// Row stored in `vault_purge_tombstones` (`ADR-0027`, Vault `4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultPurgeTombstoneRow {
    pub chunk_hash: [u8; 32],
    pub vault_epoch: u64,
    pub purged_ns: i64,
}

/// Row stored in `federated_bindings` (`ADR-0031`, revoke-only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedBindingRow {
    pub attestation_id: [u8; 32],
    pub kind: FederationKind,
    pub issuer: String,
    pub subject: String,
    pub audience: String,
    pub jwks_kid: String,
    pub did_web: Option<String>,
    pub issued_ns: i64,
    pub expires_ns: i64,
    pub revoked: bool,
}

/// Validates a non-default isolated profile slug (`[a-z0-9][a-z0-9_-]{0,31}`).
pub fn validate_profile_slug(slug: &str) -> Result<String, KernelError> {
    if slug.is_empty() || slug.len() > 32 {
        return Err(KernelError::Storage(
            "ID_PROFILE_ISOLATION_VIOLATION: profile slug must be 1..=32 ASCII bytes".to_owned(),
        ));
    }
    if slug == "default" {
        return Err(KernelError::Storage(
            "ID_PROFILE_ISOLATION_VIOLATION: profile slug 'default' is reserved".to_owned(),
        ));
    }
    let bytes = slug.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(KernelError::Storage(
            "ID_PROFILE_ISOLATION_VIOLATION: profile slug must start with lowercase letter or digit"
                .to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(KernelError::Storage(
            "ID_PROFILE_ISOLATION_VIOLATION: profile slug contains forbidden characters".to_owned(),
        ));
    }
    Ok(slug.to_owned())
}

/// Resolves an isolated profile state directory under `base_dir` while rejecting symlinks.
pub fn resolve_profile_state_dir(base_dir: &Path, slug: &str) -> Result<PathBuf, KernelError> {
    reject_symlink_dir(base_dir, "base state_dir")?;
    if slug == "default" {
        return Ok(base_dir.to_path_buf());
    }
    let clean = validate_profile_slug(slug)?;
    let profiles_root = base_dir.join("profiles");
    reject_symlink_dir(&profiles_root, "profiles root")?;
    let target = profiles_root.join(clean);
    reject_symlink_dir(&target, "profile state_dir")?;
    Ok(target)
}

fn reject_symlink_dir(path: &Path, label: &str) -> Result<(), KernelError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(KernelError::Storage(format!(
                    "ID_PROFILE_ISOLATION_VIOLATION: {label} must be a real non-symlink directory"
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(KernelError::Storage(format!("stat {label}: {e}"))),
    }
}

/// Single-writer SQLite WAL store for `srx-identity.db` (outside `HolisticCheckpoint`).
pub struct IdentityStore {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
}

impl IdentityStore {
    /// Opens or initializes an on-disk `srx-identity.db` with `O_NOFOLLOW` and mode `0600`.
    pub fn open(path: &Path) -> Result<Self, KernelError> {
        let conn = open_db_nofollow(path)?;
        let store = Self::init(conn, false, Some(path.to_path_buf()))?;
        chmod_sidecars_0600_nofollow(path)?;
        Ok(store)
    }

    /// Opens an in-memory `srx-identity.db` for isolated unit tests.
    pub fn open_in_memory() -> Result<Self, KernelError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| KernelError::Storage(format!("open in-memory identity db: {e}")))?;
        Self::init(conn, true, None)
    }

    fn init(conn: Connection, is_memory: bool, path: Option<PathBuf>) -> Result<Self, KernelError> {
        apply_pragmas(&conn, 4_096, is_memory)?;
        let ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read identity user_version: {e}")))?;
        if ver > IDENTITY_V3_USER_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported identity user_version {ver}; max supported is {IDENTITY_V3_USER_VERSION}"
            )));
        }
        if ver == 0 {
            conn.execute_batch(IDENTITY_V3_DDL)
                .map_err(|e| KernelError::Storage(format!("apply identity v3 ddl: {e}")))?;
            conn.pragma_update(None, "user_version", IDENTITY_V3_USER_VERSION)
                .map_err(|e| KernelError::Storage(format!("set identity v3 user_version: {e}")))?;
        } else if ver == IDENTITY_V1_USER_VERSION {
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| KernelError::Storage(format!("begin identity v1->v3 tx: {e}")))?;
            tx.execute_batch(IDENTITY_V1_TO_V2_MIGRATION)
                .map_err(|e| KernelError::Storage(format!("migrate identity v1->v2: {e}")))?;
            tx.execute_batch(IDENTITY_V2_TO_V3_MIGRATION)
                .map_err(|e| KernelError::Storage(format!("migrate identity v2->v3: {e}")))?;
            tx.pragma_update(None, "user_version", IDENTITY_V3_USER_VERSION)
                .map_err(|e| KernelError::Storage(format!("set identity v3 user_version: {e}")))?;
            tx.commit()
                .map_err(|e| KernelError::Storage(format!("commit identity v1->v3 tx: {e}")))?;
        } else if ver == IDENTITY_V2_USER_VERSION {
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| KernelError::Storage(format!("begin identity v2->v3 tx: {e}")))?;
            tx.execute_batch(IDENTITY_V2_TO_V3_MIGRATION)
                .map_err(|e| KernelError::Storage(format!("migrate identity v2->v3: {e}")))?;
            tx.pragma_update(None, "user_version", IDENTITY_V3_USER_VERSION)
                .map_err(|e| KernelError::Storage(format!("set identity v3 user_version: {e}")))?;
            tx.commit()
                .map_err(|e| KernelError::Storage(format!("commit identity v2->v3 tx: {e}")))?;
        } else {
            conn.execute_batch(IDENTITY_V3_DDL)
                .map_err(|e| KernelError::Storage(format!("ensure identity v3 ddl: {e}")))?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            path,
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, KernelError> {
        self.conn
            .lock()
            .map_err(|_| KernelError::Storage("identity db mutex poisoned".to_owned()))
    }

    /// Initializes the single `identity_root` row if absent; rejects conflicting roots.
    pub fn init_root(&self, row: &IdentityRootRow) -> Result<(), KernelError> {
        if row.srx_id == [0u8; 32] {
            return Err(KernelError::Storage(
                "identity srx_id must not be all-zero".to_owned(),
            ));
        }
        if row.pk_rec_x25519 == [0u8; 32] {
            return Err(KernelError::Storage(
                "identity pk_rec_x25519 must not be all-zero".to_owned(),
            ));
        }
        if row.min_envelope_ver == 0 {
            return Err(KernelError::Storage(
                "identity min_envelope_ver must be at least 1".to_owned(),
            ));
        }
        if row.genesis_pk.is_empty() || row.genesis_pk.len() > MAX_IDENTITY_KEY_BYTES {
            return Err(KernelError::Storage(
                "identity genesis_pk length out of bounds".to_owned(),
            ));
        }
        let conn = self.lock()?;
        let existing: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT srx_id, genesis_pk, pk_rec_x25519 FROM identity_root LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query identity_root: {e}")))?;
        if let Some((srx_id, genesis_pk, pk_rec)) = existing {
            if srx_id.as_slice() == row.srx_id
                && genesis_pk == row.genesis_pk
                && pk_rec.as_slice() == row.pk_rec_x25519
            {
                return Ok(());
            }
            return Err(KernelError::Storage(
                "identity_root already initialized with different key material".to_owned(),
            ));
        }
        conn.execute(
            "INSERT INTO identity_root (srx_id, genesis_pk, pk_rec_x25519, min_envelope_ver, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                row.srx_id.as_slice(),
                row.genesis_pk.as_slice(),
                row.pk_rec_x25519.as_slice(),
                i64::from(row.min_envelope_ver),
                row.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert identity_root: {e}")))?;
        Ok(())
    }

    /// Reads the stored `identity_root` row, if initialized.
    pub fn root(&self) -> Result<Option<IdentityRootRow>, KernelError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT srx_id, genesis_pk, pk_rec_x25519, min_envelope_ver, created_ns
                 FROM identity_root LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("select identity_root: {e}")))?;
        let Some((srx_b, genesis_pk, pk_rec_b, min_ver, created_ns)) = row else {
            return Ok(None);
        };
        Ok(Some(IdentityRootRow {
            srx_id: vec_to_32(&srx_b)?,
            genesis_pk,
            pk_rec_x25519: vec_to_32(&pk_rec_b)?,
            min_envelope_ver: u16::try_from(min_ver)
                .map_err(|_| KernelError::Storage("invalid min_envelope_ver".to_owned()))?,
            created_ns,
        }))
    }

    /// Appends one signed entry to `id_log_entries` (idempotent on exact duplicate hash).
    pub fn append_id_log(&self, entry: &IdLogEntry) -> Result<(), KernelError> {
        if entry.entry_hash == [0u8; 32] {
            return Err(KernelError::Storage(
                "id_log entry_hash must not be all-zero".to_owned(),
            ));
        }
        if entry.parent_hashes.len() > MAX_ID_LOG_PARENTS {
            return Err(KernelError::Storage(
                "id_log parent_hashes exceeds limit".to_owned(),
            ));
        }
        if entry.signer_pk.is_empty() || entry.signer_pk.len() > MAX_IDENTITY_KEY_BYTES {
            return Err(KernelError::Storage(
                "id_log signer_pk length out of bounds".to_owned(),
            ));
        }
        if entry.sig.is_empty() || entry.sig.len() > MAX_IDENTITY_KEY_BYTES {
            return Err(KernelError::Storage(
                "id_log signature length out of bounds".to_owned(),
            ));
        }
        if entry.payload_jcs.len() > MAX_ID_LOG_PAYLOAD_BYTES {
            return Err(KernelError::Storage(
                "id_log payload_jcs exceeds size cap".to_owned(),
            ));
        }
        let parent_hashes_hex: Vec<String> =
            entry.parent_hashes.iter().map(encode_hex_32).collect();
        let parent_hashes_jcs = serde_json::to_string(&parent_hashes_hex)
            .map_err(|e| KernelError::Storage(format!("encode parent_hashes_jcs: {e}")))?;
        let conn = self.lock()?;
        type ExistingIdLogRow = (String, i64, i64, Vec<u8>, String, Vec<u8>);
        let existing: Option<ExistingIdLogRow> = conn
            .query_row(
                "SELECT parent_hashes_jcs, kind, signer_role, signer_pk, payload_jcs, sig
                 FROM id_log_entries WHERE entry_hash = ?1",
                params![entry.entry_hash.as_slice()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("check id_log_entries: {e}")))?;
        if let Some((p_jcs, kind, role, pk, payload, sig)) = existing {
            if p_jcs == parent_hashes_jcs
                && kind == i64::from(entry.kind as u8)
                && role == i64::from(entry.signer_role as u8)
                && pk == entry.signer_pk
                && payload == entry.payload_jcs
                && sig == entry.sig
            {
                return Ok(());
            }
            return Err(KernelError::Storage(
                "conflicting id_log_entries row for identical entry_hash".to_owned(),
            ));
        }
        conn.execute(
            "INSERT INTO id_log_entries
             (entry_hash, parent_hashes_jcs, kind, signer_role, signer_pk, payload_jcs, sig)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.entry_hash.as_slice(),
                parent_hashes_jcs,
                i64::from(entry.kind as u8),
                i64::from(entry.signer_role as u8),
                entry.signer_pk.as_slice(),
                entry.payload_jcs,
                entry.sig.as_slice(),
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert id_log_entries: {e}")))?;
        Ok(())
    }

    /// Lists all `id_log_entries` rows ordered by `entry_hash`.
    pub fn list_id_log(&self) -> Result<Vec<IdLogEntry>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT entry_hash, parent_hashes_jcs, kind, signer_role, signer_pk, payload_jcs, sig
                 FROM id_log_entries ORDER BY entry_hash ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_id_log: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Vec<u8>>(6)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_id_log: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (hash_b, parents_jcs, kind_i, role_i, signer_pk, payload_jcs, sig) =
                row.map_err(|e| KernelError::Storage(format!("read id_log row: {e}")))?;
            let parent_hex: Vec<String> = serde_json::from_str(&parents_jcs)
                .map_err(|e| KernelError::Storage(format!("decode parent_hashes_jcs: {e}")))?;
            let mut parent_hashes = Vec::with_capacity(parent_hex.len());
            for h in &parent_hex {
                parent_hashes.push(decode_hex_32(h)?);
            }
            let kind_u8 = u8::try_from(kind_i)
                .map_err(|_| KernelError::Storage("invalid id_log kind".to_owned()))?;
            let role_u8 = u8::try_from(role_i)
                .map_err(|_| KernelError::Storage("invalid id_log signer_role".to_owned()))?;
            out.push(IdLogEntry {
                entry_hash: vec_to_32(&hash_b)?,
                parent_hashes,
                kind: IdLogKind::from_wire(kind_u8)
                    .ok_or_else(|| KernelError::Storage(format!("unknown IdLogKind {kind_u8}")))?,
                signer_role: SignerRole::from_wire(role_u8)
                    .ok_or_else(|| KernelError::Storage(format!("unknown SignerRole {role_u8}")))?,
                signer_pk,
                payload_jcs,
                sig,
            });
        }
        Ok(out)
    }

    /// Reads the current epoch row for one vault.
    pub fn vault_epoch(&self, vault_id: VaultId) -> Result<Option<VaultEpochRow>, KernelError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT current_epoch, envelope_ver, last_head_hash, updated_ns
                 FROM vault_epochs WHERE vault_id = ?1",
                params![i64::from(vault_id as u8)],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query vault_epochs: {e}")))?;
        let Some((cur_epoch, env_ver, head_b, updated_ns)) = row else {
            return Ok(None);
        };
        Ok(Some(VaultEpochRow {
            vault_id,
            current_epoch: u64::try_from(cur_epoch)
                .map_err(|_| KernelError::Storage("invalid current_epoch".to_owned()))?,
            envelope_ver: u16::try_from(env_ver)
                .map_err(|_| KernelError::Storage("invalid envelope_ver".to_owned()))?,
            last_head_hash: vec_to_32(&head_b)?,
            updated_ns,
        }))
    }

    /// Monotonically advances a vault epoch and stores its recipient DEK stanzas atomically.
    pub fn rotate_vault_epoch(
        &self,
        vault_id: VaultId,
        new_epoch: u64,
        envelope_ver: u16,
        last_head_hash: [u8; 32],
        updated_ns: i64,
        wraps: &[([u8; 32], Vec<u8>)],
    ) -> Result<(), KernelError> {
        if new_epoch == 0 {
            return Err(KernelError::Storage(
                "vault new_epoch must be greater than zero".to_owned(),
            ));
        }
        if envelope_ver == 0 {
            return Err(KernelError::Storage(
                "vault envelope_ver must be greater than zero".to_owned(),
            ));
        }
        if last_head_hash == [0u8; 32] {
            return Err(KernelError::Storage(
                "vault last_head_hash must not be all-zero".to_owned(),
            ));
        }
        if wraps.len() > MAX_VAULT_WRAPS_PER_EPOCH {
            return Err(KernelError::Storage(
                "vault wraps exceed per-epoch limit".to_owned(),
            ));
        }
        for (recipient_id, stanza_bytes) in wraps {
            if *recipient_id == [0u8; 32] {
                return Err(KernelError::Storage(
                    "vault wrap recipient_id must not be all-zero".to_owned(),
                ));
            }
            if stanza_bytes.is_empty() || stanza_bytes.len() > MAX_DEK_STANZA_BYTES {
                return Err(KernelError::Storage(
                    "vault wrap stanza_bytes length out of bounds".to_owned(),
                ));
            }
        }
        let new_epoch_i64 = i64::try_from(new_epoch)
            .map_err(|_| KernelError::Storage("vault_epoch overflows i64".to_owned()))?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin vault epoch tx: {e}")))?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT current_epoch FROM vault_epochs WHERE vault_id = ?1",
                params![i64::from(vault_id as u8)],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read current vault epoch: {e}")))?;
        if let Some(prev) = existing
            && new_epoch_i64 <= prev
        {
            return Err(KernelError::Storage(format!(
                "ID_EPOCH_ROLLBACK_REJECTED: new_epoch {new_epoch} must exceed {prev}"
            )));
        }
        tx.execute(
            "INSERT INTO vault_epochs (vault_id, current_epoch, envelope_ver, last_head_hash, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(vault_id) DO UPDATE SET
               current_epoch = excluded.current_epoch,
               envelope_ver = excluded.envelope_ver,
               last_head_hash = excluded.last_head_hash,
               updated_ns = excluded.updated_ns",
            params![
                i64::from(vault_id as u8),
                new_epoch_i64,
                i64::from(envelope_ver),
                last_head_hash.as_slice(),
                updated_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert vault_epochs: {e}")))?;
        for (recipient_id, stanza_bytes) in wraps {
            tx.execute(
                "INSERT INTO vault_dek_wraps (vault_id, vault_epoch, recipient_id, stanza_bytes)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    i64::from(vault_id as u8),
                    new_epoch_i64,
                    recipient_id.as_slice(),
                    stanza_bytes.as_slice(),
                ],
            )
            .map_err(|e| KernelError::Storage(format!("insert vault_dek_wraps: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit vault epoch tx: {e}")))?;
        Ok(())
    }

    /// Reads one recipient DEK stanza for `(vault_id, vault_epoch, recipient_id)`.
    pub fn get_dek_wrap(
        &self,
        vault_id: VaultId,
        vault_epoch: u64,
        recipient_id: [u8; 32],
    ) -> Result<Option<Vec<u8>>, KernelError> {
        let epoch_i64 = i64::try_from(vault_epoch)
            .map_err(|_| KernelError::Storage("vault_epoch overflows i64".to_owned()))?;
        let conn = self.lock()?;
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT stanza_bytes FROM vault_dek_wraps
                 WHERE vault_id = ?1 AND vault_epoch = ?2 AND recipient_id = ?3",
                params![
                    i64::from(vault_id as u8),
                    epoch_i64,
                    recipient_id.as_slice()
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query vault_dek_wraps: {e}")))?;
        Ok(bytes)
    }

    /// Lists all recipient DEK wrap rows for `(vault_id, vault_epoch)`.
    pub fn list_dek_wraps(
        &self,
        vault_id: VaultId,
        vault_epoch: u64,
    ) -> Result<Vec<VaultDekWrapRow>, KernelError> {
        let epoch_i64 = i64::try_from(vault_epoch)
            .map_err(|_| KernelError::Storage("vault_epoch overflows i64".to_owned()))?;
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT recipient_id, stanza_bytes FROM vault_dek_wraps
                 WHERE vault_id = ?1 AND vault_epoch = ?2 ORDER BY recipient_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_dek_wraps: {e}")))?;
        let rows = stmt
            .query_map(params![i64::from(vault_id as u8), epoch_i64], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| KernelError::Storage(format!("query list_dek_wraps: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (rec_b, stanza_bytes) =
                row.map_err(|e| KernelError::Storage(format!("read vault_dek_wrap row: {e}")))?;
            out.push(VaultDekWrapRow {
                vault_id,
                vault_epoch,
                recipient_id: vec_to_32(&rec_b)?,
                stanza_bytes,
            });
        }
        Ok(out)
    }

    /// Rotates `pk_rec_x25519` and enforces monotonic `min_envelope_ver` (`ADR-0027`).
    pub fn update_recovery_key(
        &self,
        pk_rec_x25519: [u8; 32],
        min_envelope_ver: u16,
    ) -> Result<(), KernelError> {
        if pk_rec_x25519 == [0u8; 32] {
            return Err(KernelError::Storage(
                "pk_rec_x25519 must not be all-zero".to_owned(),
            ));
        }
        let conn = self.lock()?;
        let current_ver: Option<i64> = conn
            .query_row(
                "SELECT min_envelope_ver FROM identity_root LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read min_envelope_ver: {e}")))?;
        let Some(cur) = current_ver else {
            return Err(KernelError::Storage(
                "identity_root is not initialized".to_owned(),
            ));
        };
        if i64::from(min_envelope_ver) < cur {
            return Err(KernelError::Storage(format!(
                "refusing to downgrade min_envelope_ver from {cur} to {min_envelope_ver}"
            )));
        }
        conn.execute(
            "UPDATE identity_root SET pk_rec_x25519 = ?1, min_envelope_ver = ?2",
            params![pk_rec_x25519.as_slice(), i64::from(min_envelope_ver)],
        )
        .map_err(|e| KernelError::Storage(format!("update recovery key: {e}")))?;
        Ok(())
    }

    /// Records an immutable Vault `4` chunk purge tombstone (idempotent).
    pub fn record_purge_tombstone(
        &self,
        chunk_hash: [u8; 32],
        vault_epoch: u64,
        purged_ns: i64,
    ) -> Result<(), KernelError> {
        if chunk_hash == [0u8; 32] {
            return Err(KernelError::Storage(
                "purge tombstone chunk_hash must not be all-zero".to_owned(),
            ));
        }
        if vault_epoch == 0 {
            return Err(KernelError::Storage(
                "purge tombstone vault_epoch must be positive".to_owned(),
            ));
        }
        let epoch_i64 = i64::try_from(vault_epoch)
            .map_err(|_| KernelError::Storage("vault_epoch overflows i64".to_owned()))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO vault_purge_tombstones (chunk_hash, vault_epoch, purged_ns)
             VALUES (?1, ?2, ?3)",
            params![chunk_hash.as_slice(), epoch_i64, purged_ns],
        )
        .map_err(|e| KernelError::Storage(format!("insert purge tombstone: {e}")))?;
        Ok(())
    }

    /// Returns `true` if `chunk_hash` has an immutable purge tombstone.
    pub fn is_chunk_purged(&self, chunk_hash: [u8; 32]) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM vault_purge_tombstones WHERE chunk_hash = ?1 LIMIT 1",
                params![chunk_hash.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query purge tombstone: {e}")))?;
        Ok(found.is_some())
    }

    /// Lists all recorded Vault `4` purge tombstones ordered by `purged_ns`.
    pub fn list_purge_tombstones(&self) -> Result<Vec<VaultPurgeTombstoneRow>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT chunk_hash, vault_epoch, purged_ns
                 FROM vault_purge_tombstones ORDER BY purged_ns ASC, chunk_hash ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_purge_tombstones: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_purge_tombstones: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (hash_b, epoch_i64, purged_ns) =
                row.map_err(|e| KernelError::Storage(format!("read tombstone row: {e}")))?;
            out.push(VaultPurgeTombstoneRow {
                chunk_hash: vec_to_32(&hash_b)?,
                vault_epoch: u64::try_from(epoch_i64)
                    .map_err(|_| KernelError::Storage("negative tombstone epoch".to_owned()))?,
                purged_ns,
            });
        }
        Ok(out)
    }

    /// Records a verified stateless federation binding idempotently (`ADR-0031`).
    pub fn record_federated_binding(&self, row: &FederatedBindingRow) -> Result<(), KernelError> {
        if row.attestation_id == [0u8; 32] {
            return Err(KernelError::Storage(
                "federated binding attestation_id must not be all-zero".to_owned(),
            ));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO federated_bindings
                (attestation_id, kind, issuer, subject, audience, jwks_kid, did_web, issued_ns, expires_ns, revoked)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(attestation_id) DO NOTHING",
            params![
                row.attestation_id.as_slice(),
                i64::from(row.kind as u8),
                row.issuer,
                row.subject,
                row.audience,
                row.jwks_kid,
                row.did_web,
                row.issued_ns,
                row.expires_ns,
                i64::from(u8::from(row.revoked)),
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert federated_binding: {e}")))?;
        Ok(())
    }

    /// Lists all recorded federated bindings ordered by `issued_ns` and `attestation_id`.
    pub fn list_federated_bindings(&self) -> Result<Vec<FederatedBindingRow>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT attestation_id, kind, issuer, subject, audience, jwks_kid, did_web, issued_ns, expires_ns, revoked
                 FROM federated_bindings ORDER BY issued_ns ASC, attestation_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_federated_bindings: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_federated_bindings: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (
                id_b,
                kind_i,
                issuer,
                subject,
                audience,
                jwks_kid,
                did_web,
                issued_ns,
                expires_ns,
                revoked_i,
            ) =
                row.map_err(|e| KernelError::Storage(format!("read federated_binding row: {e}")))?;
            let kind_u8 = u8::try_from(kind_i)
                .map_err(|_| KernelError::Storage("invalid federation kind".to_owned()))?;
            out.push(FederatedBindingRow {
                attestation_id: vec_to_32(&id_b)?,
                kind: FederationKind::from_wire(kind_u8).ok_or_else(|| {
                    KernelError::Storage(format!("unknown FederationKind {kind_u8}"))
                })?,
                issuer,
                subject,
                audience,
                jwks_kid,
                did_web,
                issued_ns,
                expires_ns,
                revoked: revoked_i != 0,
            });
        }
        Ok(out)
    }

    /// Marks a federated binding revoked without deleting it (idempotent).
    pub fn revoke_federated_binding(&self, attestation_id: [u8; 32]) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE federated_bindings SET revoked = 1 WHERE attestation_id = ?1",
                params![attestation_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("revoke federated_binding: {e}")))?;
        Ok(changed > 0)
    }

    /// Unlinks the local identity by removing `srx-identity.db` and SQLite sidecars.
    ///
    /// Live SQL `DELETE` statements on `id_log_entries` stay blocked by `ABORT` triggers.
    pub fn clear_unlink(path: &Path) -> Result<(), KernelError> {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let target = if suffix.is_empty() {
                path.to_path_buf()
            } else {
                let mut os = path.as_os_str().to_os_string();
                os.push(suffix);
                PathBuf::from(os)
            };
            match fs::symlink_metadata(&target) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(KernelError::Storage(format!(
                            "refusing to unlink non-regular file '{}'",
                            target.display()
                        )));
                    }
                    srx_sys::remove_regular_file_nofollow(&target, "identity db").map_err(|e| {
                        KernelError::Storage(format!("remove '{}' failed: {e}", target.display()))
                    })?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(KernelError::Storage(format!(
                        "stat '{}' failed: {e}",
                        target.display()
                    )));
                }
            }
        }
        Ok(())
    }

    /// Returns the backing file path when opened on disk.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Executes raw SQL solely for trigger-enforcement tests.
    #[doc(hidden)]
    pub fn raw_exec_for_test(&self, sql: &str) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        conn.execute(sql, [])
            .map_err(|e| KernelError::Storage(e.to_string()))
    }
}

fn vec_to_32(bytes: &[u8]) -> Result<[u8; 32], KernelError> {
    bytes
        .try_into()
        .map_err(|_| KernelError::Storage(format!("expected 32-byte blob, found {}", bytes.len())))
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], KernelError> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(KernelError::Storage(
            "expected 64 lowercase hex chars".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = nibble(raw[idx * 2])?;
        let lo = nibble(raw[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn nibble(b: u8) -> Result<u8, KernelError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(KernelError::Storage("invalid hex digit".to_owned())),
    }
}

#[cfg(test)]
mod identity_db_hardening_tests {
    use super::*;

    #[test]
    fn identity_store_rejects_zero_keys_zero_epochs_and_oversized_payloads() {
        let store =
            IdentityStore::open_in_memory().unwrap_or_else(|e| panic!("open_in_memory: {e}"));

        assert!(
            store
                .init_root(&IdentityRootRow {
                    srx_id: [0u8; 32],
                    genesis_pk: vec![1u8; 32],
                    pk_rec_x25519: [2u8; 32],
                    min_envelope_ver: 1,
                    created_ns: 1,
                })
                .is_err()
        );
        assert!(
            store
                .init_root(&IdentityRootRow {
                    srx_id: [1u8; 32],
                    genesis_pk: vec![1u8; 32],
                    pk_rec_x25519: [0u8; 32],
                    min_envelope_ver: 1,
                    created_ns: 1,
                })
                .is_err()
        );
        assert!(
            store
                .init_root(&IdentityRootRow {
                    srx_id: [1u8; 32],
                    genesis_pk: vec![1u8; 32],
                    pk_rec_x25519: [2u8; 32],
                    min_envelope_ver: 0,
                    created_ns: 1,
                })
                .is_err()
        );

        let bad_entry = IdLogEntry {
            entry_hash: [0u8; 32],
            parent_hashes: vec![],
            kind: IdLogKind::Genesis,
            signer_role: SignerRole::OfflineRoot,
            signer_pk: vec![1u8; 32],
            payload_jcs: "{}".to_owned(),
            sig: vec![2u8; 64],
        };
        assert!(store.append_id_log(&bad_entry).is_err());

        let mut empty_sig = bad_entry;
        empty_sig.entry_hash = [7u8; 32];
        empty_sig.sig = Vec::new();
        assert!(store.append_id_log(&empty_sig).is_err());

        assert!(
            store
                .rotate_vault_epoch(VaultId::AppearanceWallboard, 0, 1, [1u8; 32], 1, &[])
                .is_err()
        );
        assert!(
            store
                .rotate_vault_epoch(
                    VaultId::AppearanceWallboard,
                    1,
                    1,
                    [1u8; 32],
                    1,
                    &[([0u8; 32], vec![1])],
                )
                .is_err()
        );
        assert!(
            store
                .rotate_vault_epoch(
                    VaultId::AppearanceWallboard,
                    1,
                    1,
                    [1u8; 32],
                    1,
                    &[([2u8; 32], Vec::new())],
                )
                .is_err()
        );
    }
}
