//! Sole DDL owner and WAL single-writer store for `srx-oracle.db` (`specs/pty.md` §3.5).

use crate::{AuthorView, OracleError, OracleReceipt, ProbeLiveness, types::is_valid_identifier};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use srx_proto::{
    Bucket, ChangeId, ContentDigest, EvidenceTier, Oid, ProtoVersion, RepoHashAlgo, Sha384Digest,
    UnknownReason, Verdict, VerificationEnvelope, VerificationStatus,
};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

fn reject_if_symlink_or_nonfile(path: &Path) -> Result<(), OracleError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(OracleError::CustodySymlinkRejected {
            rel_path: path.display().to_string(),
        });
    }
    Ok(())
}

fn validate_db_path(path: &Path) -> Result<(), OracleError> {
    if path.as_os_str().is_empty()
        || path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(OracleError::IsolationCheckFailed {
            reason: "oracle db path must be non-empty without parent traversal, control, or invisible chars".to_owned(),
        });
    }
    Ok(())
}

fn verify_oracle_tables(conn: &Connection) -> Result<(), OracleError> {
    let table_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'table'
               AND name IN ('probe_budgets', 'probe_executions', 'detector_liveness')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("verify oracle schema tables failed: {e}"),
        })?;
    if table_count != 3 {
        return Err(OracleError::IsolationCheckFailed {
            reason: format!("corrupt srx-oracle.db schema: expected 3 tables, found {table_count}"),
        });
    }
    Ok(())
}

/// Exact 3-table `STRICT` schema for `srx-oracle.db` (`specs/pty.md` Section 3.5).
pub const ORACLE_V1_DDL: &str = r#"
CREATE TABLE probe_budgets (
    suite_id            TEXT PRIMARY KEY,
    campaign_id         BLOB NOT NULL CHECK (length(campaign_id) = 16),
    rule_pack_sha256    BLOB NOT NULL CHECK (length(rule_pack_sha256) = 32),
    max_probes          INTEGER NOT NULL CHECK (max_probes >= 0),
    probes_consumed     INTEGER NOT NULL CHECK (probes_consumed >= 0 AND probes_consumed <= max_probes),
    updated_ns          INTEGER NOT NULL
) STRICT;

CREATE TABLE probe_executions (
    receipt_id              BLOB PRIMARY KEY CHECK (length(receipt_id) = 16),
    run_id                  BLOB NOT NULL CHECK (length(run_id) = 16),
    suite_id                TEXT NOT NULL REFERENCES probe_budgets(suite_id),
    candidate_bundle_sha256 BLOB NOT NULL CHECK (length(candidate_bundle_sha256) = 32),
    pre_tree_sha384         BLOB NOT NULL CHECK (length(pre_tree_sha384) = 48),
    post_tree_sha384        BLOB CHECK (post_tree_sha384 IS NULL OR length(post_tree_sha384) = 48),
    read_only_verified      INTEGER NOT NULL DEFAULT 0 CHECK (read_only_verified IN (0, 1)),
    bucket                  TEXT NOT NULL CHECK (bucket IN ('deterministic', 'non_deterministic')),
    envelope_json           TEXT,
    status                  TEXT NOT NULL CHECK (status IN ('reserved', 'completed', 'crashed')),
    eval_ns                 INTEGER NOT NULL,
    mirrored_to_audit       INTEGER NOT NULL DEFAULT 0 CHECK (mirrored_to_audit IN (0, 1))
) STRICT;

CREATE TABLE detector_liveness (
    detector_id         TEXT PRIMARY KEY,
    detector_version    TEXT NOT NULL,
    clean_control_ok    INTEGER NOT NULL CHECK (clean_control_ok IN (0, 1)),
    planted_positive_ok INTEGER NOT NULL CHECK (planted_positive_ok IN (0, 1)),
    checked_ns          INTEGER NOT NULL
) STRICT;
"#;

/// Maximum number of receipts accepted by query or acknowledgement batches.
pub const MAX_RECEIPT_QUERY_LIMIT: usize = 1024;

/// Single-writer SQLite adapter owning `srx-oracle.db` with pre-execution budget decrement.
pub struct OracleStore {
    conn: Mutex<Connection>,
}

/// Canonicalizes an existing parent directory (so OS symlinks like macOS `/var -> /private/var`
/// work under `SQLITE_OPEN_NOFOLLOW`) while keeping the leaf filename untouched.
fn resolve_nofollow_db_path(path: &Path) -> std::path::PathBuf {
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

impl OracleStore {
    /// Opens or initializes an on-disk `srx-oracle.db` (`0600` on Unix) and recovers stale rows.
    pub fn open(path: &Path, now_ns: i64) -> Result<Self, OracleError> {
        validate_db_path(path)?;
        let wal_path = sidecar_path(path, "-wal");
        let shm_path = sidecar_path(path, "-shm");
        let journal_path = sidecar_path(path, "-journal");
        reject_if_symlink_or_nonfile(path)?;
        reject_if_symlink_or_nonfile(&wal_path)?;
        reject_if_symlink_or_nonfile(&shm_path)?;
        reject_if_symlink_or_nonfile(&journal_path)?;

        let resolved = resolve_nofollow_db_path(path);
        let conn = Connection::open_with_flags(
            &resolved,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("open srx-oracle.db failed: {e}"),
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            reject_if_symlink_or_nonfile(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |e| OracleError::IsolationCheckFailed {
                    reason: format!("set_permissions 0600 on srx-oracle.db failed: {e}"),
                },
            )?;
        }
        let store = Self::init(conn, false, now_ns)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for sidecar in [&wal_path, &shm_path, &journal_path] {
                match std::fs::symlink_metadata(sidecar) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                            return Err(OracleError::CustodySymlinkRejected {
                                rel_path: sidecar.display().to_string(),
                            });
                        }
                        std::fs::set_permissions(sidecar, std::fs::Permissions::from_mode(0o600))
                            .map_err(|e| OracleError::IsolationCheckFailed {
                            reason: format!(
                                "set_permissions 0600 on {} failed: {e}",
                                sidecar.display()
                            ),
                        })?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(OracleError::IsolationCheckFailed {
                            reason: format!("stat {} failed: {e}", sidecar.display()),
                        });
                    }
                }
            }
        }
        Ok(store)
    }

    /// Opens an existing on-disk `srx-oracle.db` in strict read-only mode without creating files.
    pub fn open_read_only(path: &Path) -> Result<Self, OracleError> {
        validate_db_path(path)?;
        let meta =
            std::fs::symlink_metadata(path).map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("inspect srx-oracle.db failed: {e}"),
            })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(OracleError::CustodySymlinkRejected {
                rel_path: path.display().to_string(),
            });
        }
        let wal_path = sidecar_path(path, "-wal");
        let shm_path = sidecar_path(path, "-shm");
        let journal_path = sidecar_path(path, "-journal");
        reject_if_symlink_or_nonfile(&wal_path)?;
        reject_if_symlink_or_nonfile(&shm_path)?;
        reject_if_symlink_or_nonfile(&journal_path)?;

        let resolved = resolve_nofollow_db_path(path);
        let conn = Connection::open_with_flags(
            &resolved,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("open read-only srx-oracle.db failed: {e}"),
        })?;
        conn.execute_batch(
            "PRAGMA query_only = ON;\n\
             PRAGMA foreign_keys = ON;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n",
        )
        .map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("read-only pragma setup failed: {e}"),
        })?;
        let ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("read user_version failed: {e}"),
            })?;
        if ver == 0 {
            return Err(OracleError::IsolationCheckFailed {
                reason: "uninitialized srx-oracle.db".to_owned(),
            });
        }
        if ver > 1 {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("unsupported future oracle user_version {ver}"),
            });
        }
        verify_oracle_tables(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Opens an in-memory `srx-oracle.db` for unit and integration tests.
    pub fn open_in_memory(now_ns: i64) -> Result<Self, OracleError> {
        let conn = Connection::open_in_memory().map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("open memory srx-oracle.db failed: {e}"),
        })?;
        Self::init(conn, true, now_ns)
    }

    fn init(mut conn: Connection, is_memory: bool, now_ns: i64) -> Result<Self, OracleError> {
        let mut pragmas = String::from(
            "PRAGMA foreign_keys = ON;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n\
             PRAGMA synchronous = FULL;\n",
        );
        if !is_memory {
            pragmas.insert_str(0, "PRAGMA journal_mode = WAL;\n");
        }
        conn.execute_batch(&pragmas)
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("pragma setup failed: {e}"),
            })?;
        let ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("read user_version failed: {e}"),
            })?;
        if ver > 1 {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("unsupported future oracle user_version {ver}"),
            });
        }
        if ver == 0 {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| OracleError::IsolationCheckFailed {
                    reason: format!("begin oracle v1 migration: {e}"),
                })?;
            tx.execute_batch(&format!("{ORACLE_V1_DDL}\nPRAGMA user_version = 1;"))
                .map_err(|e| OracleError::IsolationCheckFailed {
                    reason: format!("oracle v1 migration failed: {e}"),
                })?;
            tx.commit().map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("commit oracle v1 migration: {e}"),
            })?;
        } else {
            verify_oracle_tables(&conn)?;
        }
        let store = Self {
            conn: Mutex::new(conn),
        };
        let _ = store.recover_stale_reserved(now_ns)?;
        Ok(store)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, OracleError> {
        self.conn
            .lock()
            .map_err(|_| OracleError::IsolationCheckFailed {
                reason: "oracle db mutex poisoned".to_owned(),
            })
    }

    /// Transitions any interrupted `'reserved'` rows to `'crashed'` without refunding budget.
    pub fn recover_stale_reserved(&self, now_ns: i64) -> Result<u64, OracleError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("begin recovery tx: {e}"),
            })?;
        let rows: Vec<([u8; 16], Vec<u8>)> = {
            let mut stmt = tx
                .prepare("SELECT receipt_id, pre_tree_sha384 FROM probe_executions WHERE status = 'reserved'")
                .map_err(|e| OracleError::IsolationCheckFailed {
                    reason: format!("prepare recovery query: {e}"),
                })?;
            let iter = stmt
                .query_map([], |r| {
                    let rid: Vec<u8> = r.get(0)?;
                    let pre: Vec<u8> = r.get(1)?;
                    let mut rid_arr = [0u8; 16];
                    if rid.len() == 16 {
                        rid_arr.copy_from_slice(&rid);
                    }
                    Ok((rid_arr, pre))
                })
                .map_err(|e| OracleError::IsolationCheckFailed {
                    reason: format!("query reserved rows: {e}"),
                })?;
            let mut out = Vec::new();
            for item in iter {
                out.push(item.map_err(|e| OracleError::IsolationCheckFailed {
                    reason: format!("read reserved row: {e}"),
                })?);
            }
            out
        };

        let mut recovered = 0u64;
        for (receipt_id, pre_bytes) in rows {
            let mut pre = [0u8; 48];
            if pre_bytes.len() == 48 {
                pre.copy_from_slice(&pre_bytes);
            }
            let envelope = VerificationEnvelope {
                schema_version: ProtoVersion::CURRENT,
                envelope_id: receipt_id,
                change_id: ChangeId([0u8; 16]),
                tree_oid: Oid {
                    algo: RepoHashAlgo::Sha256,
                    bytes: [0u8; 32],
                },
                pre_tree_sha384: Sha384Digest(pre),
                post_tree_sha384: Sha384Digest(pre),
                bucket: Bucket::Deterministic,
                tier: EvidenceTier::Unverified,
                status: VerificationStatus::Error {
                    code: "OracleCrash".to_owned(),
                    detail: "probe interrupted before completion".to_owned(),
                },
                verdict: Verdict::Unknown {
                    reason: UnknownReason::InternalError,
                },
                verifier_id: "srx-oracle".to_owned(),
                tool_version: env!("CARGO_PKG_VERSION").to_owned(),
                eval_utc: "1970-01-01T00:00:00Z".to_owned(),
                duration_ms: 0,
                evidence_digest: ContentDigest([0u8; 32]),
                read_only_verified: false,
                summary: "probe interrupted before completion".to_owned(),
            };
            let env_json = serde_json::to_string(&envelope).map_err(|e| {
                OracleError::IsolationCheckFailed {
                    reason: format!("serialize crash envelope: {e}"),
                }
            })?;
            tx.execute(
                "UPDATE probe_executions
                 SET status = 'crashed', envelope_json = ?1, read_only_verified = 0, eval_ns = ?2
                 WHERE receipt_id = ?3 AND status = 'reserved'",
                params![env_json, now_ns, receipt_id.as_slice()],
            )
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("mark crashed row: {e}"),
            })?;
            recovered += 1;
        }
        tx.commit().map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("commit recovery tx: {e}"),
        })?;
        Ok(recovered)
    }

    /// Registers or keeps an existing probe budget for `suite_id`.
    pub fn register_budget(
        &self,
        suite_id: &str,
        campaign_id: [u8; 16],
        rule_pack_sha256: [u8; 32],
        max_probes: u32,
        now_ns: i64,
    ) -> Result<(), OracleError> {
        if !is_valid_identifier(suite_id) {
            return Err(OracleError::BarrierSchemaViolation);
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO probe_budgets
             (suite_id, campaign_id, rule_pack_sha256, max_probes, probes_consumed, updated_ns)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            params![
                suite_id,
                campaign_id.as_slice(),
                rule_pack_sha256.as_slice(),
                i64::from(max_probes),
                now_ns
            ],
        )
        .map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("register_budget failed: {e}"),
        })?;
        Ok(())
    }

    /// Returns `(probes_consumed, probes_remaining)` for `suite_id`.
    pub fn budget_status(&self, suite_id: &str) -> Result<(u32, u32), OracleError> {
        if !is_valid_identifier(suite_id) {
            return Err(OracleError::BarrierSchemaViolation);
        }
        let conn = self.lock()?;
        let row: Option<(i64, i64)> = conn
            .query_row(
                "SELECT probes_consumed, max_probes FROM probe_budgets WHERE suite_id = ?1",
                params![suite_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("query budget failed: {e}"),
            })?;
        let Some((consumed, max)) = row else {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("unknown probe suite `{suite_id}`"),
            });
        };
        let consumed_u32 =
            u32::try_from(consumed).map_err(|_| OracleError::IsolationCheckFailed {
                reason: "corrupt probes_consumed value".to_owned(),
            })?;
        let remaining_i64 =
            max.checked_sub(consumed)
                .ok_or_else(|| OracleError::IsolationCheckFailed {
                    reason: "corrupt budget subtraction overflow".to_owned(),
                })?;
        let remaining_u32 =
            u32::try_from(remaining_i64).map_err(|_| OracleError::IsolationCheckFailed {
                reason: "corrupt probes_remaining value".to_owned(),
            })?;
        Ok((consumed_u32, remaining_u32))
    }

    /// Records the latest two-halves detector liveness self-test outcome.
    pub fn record_liveness(
        &self,
        liveness: &ProbeLiveness,
        now_ns: i64,
    ) -> Result<(), OracleError> {
        if !is_valid_identifier(&liveness.detector_id)
            || !is_valid_identifier(&liveness.detector_version)
        {
            return Err(OracleError::BarrierSchemaViolation);
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO detector_liveness
             (detector_id, detector_version, clean_control_ok, planted_positive_ok, checked_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(detector_id) DO UPDATE SET
               detector_version = excluded.detector_version,
               clean_control_ok = excluded.clean_control_ok,
               planted_positive_ok = excluded.planted_positive_ok,
               checked_ns = excluded.checked_ns",
            params![
                liveness.detector_id,
                liveness.detector_version,
                i64::from(liveness.clean_control_ok),
                i64::from(liveness.planted_positive_ok),
                now_ns,
            ],
        )
        .map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("record_liveness failed: {e}"),
        })?;
        Ok(())
    }

    /// Atomically decrements budget and commits a `'reserved'` row BEFORE probe execution.
    pub fn reserve_probe(
        &self,
        receipt_id: [u8; 16],
        view: &AuthorView,
        pre_tree_sha384: Sha384Digest,
        bucket: Bucket,
        now_ns: i64,
    ) -> Result<(u32, u32), OracleError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("begin reserve tx: {e}"),
            })?;

        let row: Option<(i64, i64)> = tx
            .query_row(
                "SELECT probes_consumed, max_probes FROM probe_budgets WHERE suite_id = ?1",
                params![view.requested_suite_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("read budget in reserve tx: {e}"),
            })?;
        let Some((consumed, max_probes)) = row else {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("unknown probe suite `{}`", view.requested_suite_id),
            });
        };
        if consumed >= max_probes {
            return Err(OracleError::ProbeBudgetExhausted {
                suite_id: view.requested_suite_id.clone(),
            });
        }

        let new_consumed =
            consumed
                .checked_add(1)
                .ok_or_else(|| OracleError::IsolationCheckFailed {
                    reason: "budget increment overflow".to_owned(),
                })?;
        let new_consumed_u32 =
            u32::try_from(new_consumed).map_err(|_| OracleError::IsolationCheckFailed {
                reason: "corrupt probes_consumed value".to_owned(),
            })?;
        let remaining_i64 = max_probes.checked_sub(new_consumed).ok_or_else(|| {
            OracleError::IsolationCheckFailed {
                reason: "budget subtraction overflow".to_owned(),
            }
        })?;
        let remaining_u32 =
            u32::try_from(remaining_i64).map_err(|_| OracleError::IsolationCheckFailed {
                reason: "corrupt probes_remaining value".to_owned(),
            })?;
        tx.execute(
            "UPDATE probe_budgets SET probes_consumed = ?1, updated_ns = ?2 WHERE suite_id = ?3",
            params![new_consumed, now_ns, view.requested_suite_id],
        )
        .map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("decrement budget: {e}"),
        })?;

        let bucket_str = match bucket {
            Bucket::Deterministic => "deterministic",
            Bucket::NonDeterministic => "non_deterministic",
        };
        tx.execute(
            "INSERT INTO probe_executions
             (receipt_id, run_id, suite_id, candidate_bundle_sha256, pre_tree_sha384,
              post_tree_sha384, read_only_verified, bucket, envelope_json, status, eval_ns,
              mirrored_to_audit)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, 0, ?6, NULL, 'reserved', ?7, 0)",
            params![
                receipt_id.as_slice(),
                view.run_id.as_slice(),
                view.requested_suite_id,
                view.candidate_bundle_sha256.0.as_slice(),
                pre_tree_sha384.0.as_slice(),
                bucket_str,
                now_ns,
            ],
        )
        .map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("insert reserved probe: {e}"),
        })?;

        tx.commit().map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("commit reserve tx: {e}"),
        })?;
        Ok((new_consumed_u32, remaining_u32))
    }

    /// Transitions a `'reserved'` row to `'crashed'` after a probe or post-custody error.
    pub fn fail_probe(
        &self,
        receipt_id: [u8; 16],
        eval_utc: &str,
        code: &str,
        detail: &str,
        now_ns: i64,
    ) -> Result<(), OracleError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("begin fail_probe tx: {e}"),
            })?;
        let pre_bytes: Option<Vec<u8>> = tx
            .query_row(
                "SELECT pre_tree_sha384 FROM probe_executions
                 WHERE receipt_id = ?1 AND status = 'reserved'",
                params![receipt_id.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("read reserved row for fail_probe: {e}"),
            })?;
        let Some(pre_bytes) = pre_bytes else {
            return Err(OracleError::IsolationCheckFailed {
                reason: "fail_probe expected 1 reserved row".to_owned(),
            });
        };
        if pre_bytes.len() != 48 {
            return Err(OracleError::IsolationCheckFailed {
                reason: "corrupt pre_tree_sha384 length".to_owned(),
            });
        }
        let mut pre = [0u8; 48];
        pre.copy_from_slice(&pre_bytes);
        let envelope = VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: receipt_id,
            change_id: ChangeId([0u8; 16]),
            tree_oid: Oid {
                algo: RepoHashAlgo::Sha256,
                bytes: [0u8; 32],
            },
            pre_tree_sha384: Sha384Digest(pre),
            post_tree_sha384: Sha384Digest(pre),
            bucket: Bucket::Deterministic,
            tier: EvidenceTier::Unverified,
            status: VerificationStatus::Error {
                code: code.to_owned(),
                detail: detail.to_owned(),
            },
            verdict: Verdict::Unknown {
                reason: UnknownReason::InternalError,
            },
            verifier_id: "srx-oracle".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            eval_utc: eval_utc.to_owned(),
            duration_ms: 0,
            evidence_digest: ContentDigest([0u8; 32]),
            read_only_verified: false,
            summary: detail.to_owned(),
        };
        let env_json =
            serde_json::to_string(&envelope).map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("serialize fail_probe envelope: {e}"),
            })?;
        let updated = tx
            .execute(
                "UPDATE probe_executions
                 SET status = 'crashed', envelope_json = ?1, read_only_verified = 0, eval_ns = ?2
                 WHERE receipt_id = ?3 AND status = 'reserved'",
                params![env_json, now_ns, receipt_id.as_slice()],
            )
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("update fail_probe row: {e}"),
            })?;
        if updated != 1 {
            return Err(OracleError::IsolationCheckFailed {
                reason: "fail_probe expected 1 reserved row".to_owned(),
            });
        }
        tx.commit().map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("commit fail_probe tx: {e}"),
        })?;
        Ok(())
    }

    /// Completes a previously reserved execution row with post-tree custody and verdict envelope.
    pub fn complete_probe(
        &self,
        receipt_id: [u8; 16],
        post_tree_sha384: Sha384Digest,
        read_only_verified: bool,
        envelope: &VerificationEnvelope,
        now_ns: i64,
    ) -> Result<(), OracleError> {
        let bucket_str = match envelope.bucket {
            Bucket::Deterministic => "deterministic",
            Bucket::NonDeterministic => "non_deterministic",
        };
        let env_json =
            serde_json::to_string(envelope).map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("serialize envelope: {e}"),
            })?;
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE probe_executions
                 SET post_tree_sha384 = ?1, read_only_verified = ?2, bucket = ?3,
                     envelope_json = ?4, status = 'completed', eval_ns = ?5
                 WHERE receipt_id = ?6 AND status = 'reserved'",
                params![
                    post_tree_sha384.0.as_slice(),
                    i64::from(read_only_verified),
                    bucket_str,
                    env_json,
                    now_ns,
                    receipt_id.as_slice(),
                ],
            )
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("complete_probe failed: {e}"),
            })?;
        if updated != 1 {
            return Err(OracleError::IsolationCheckFailed {
                reason: "complete_probe expected 1 reserved row".to_owned(),
            });
        }
        Ok(())
    }

    /// Lists unmirrored completed/crashed receipts for idempotent mirroring into `srx-audit.db`.
    pub fn pending_receipts(&self, limit: usize) -> Result<Vec<OracleReceipt>, OracleError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit.min(MAX_RECEIPT_QUERY_LIMIT)).unwrap_or(i64::MAX);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT e.receipt_id, e.run_id, e.suite_id, e.pre_tree_sha384, e.post_tree_sha384,
                        e.read_only_verified, e.bucket, e.envelope_json, e.eval_ns,
                        b.probes_consumed, b.max_probes
                 FROM probe_executions e
                 JOIN probe_budgets b ON b.suite_id = e.suite_id
                 WHERE e.mirrored_to_audit = 0 AND e.status IN ('completed', 'crashed')
                 ORDER BY e.eval_ns ASC, e.receipt_id ASC
                 LIMIT ?1",
            )
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("prepare pending_receipts: {e}"),
            })?;
        let rows = stmt
            .query_map(params![limit_i64], read_raw_receipt_row)
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("query pending_receipts: {e}"),
            })?;

        let mut out = Vec::new();
        for item in rows {
            let raw = item.map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("read receipt row: {e}"),
            })?;
            out.push(decode_receipt_row(raw)?);
        }
        Ok(out)
    }

    /// Lists unmirrored completed/crashed receipts scoped to one `suite_id`.
    pub fn pending_receipts_for_suite(
        &self,
        suite_id: &str,
        limit: usize,
    ) -> Result<Vec<OracleReceipt>, OracleError> {
        if !is_valid_identifier(suite_id) {
            return Err(OracleError::BarrierSchemaViolation);
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit.min(MAX_RECEIPT_QUERY_LIMIT)).unwrap_or(i64::MAX);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT e.receipt_id, e.run_id, e.suite_id, e.pre_tree_sha384, e.post_tree_sha384,
                        e.read_only_verified, e.bucket, e.envelope_json, e.eval_ns,
                        b.probes_consumed, b.max_probes
                 FROM probe_executions e
                 JOIN probe_budgets b ON b.suite_id = e.suite_id
                 WHERE e.suite_id = ?1 AND e.mirrored_to_audit = 0 AND e.status IN ('completed', 'crashed')
                 ORDER BY e.eval_ns ASC, e.receipt_id ASC
                 LIMIT ?2",
            )
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("prepare pending_receipts_for_suite: {e}"),
            })?;
        let rows = stmt
            .query_map(params![suite_id, limit_i64], read_raw_receipt_row)
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("query pending_receipts_for_suite: {e}"),
            })?;

        let mut out = Vec::new();
        for item in rows {
            let raw = item.map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("read receipt row: {e}"),
            })?;
            out.push(decode_receipt_row(raw)?);
        }
        Ok(out)
    }

    /// Marks receipts as mirrored into `srx-audit.db` idempotently.
    pub fn ack_receipts(&self, receipt_ids: &[[u8; 16]]) -> Result<(), OracleError> {
        if receipt_ids.len() > MAX_RECEIPT_QUERY_LIMIT {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!(
                    "ack_receipts batch exceeds maximum of {MAX_RECEIPT_QUERY_LIMIT} receipt IDs"
                ),
            });
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("begin ack tx: {e}"),
            })?;
        for id in receipt_ids {
            tx.execute(
                "UPDATE probe_executions SET mirrored_to_audit = 1 WHERE receipt_id = ?1",
                params![id.as_slice()],
            )
            .map_err(|e| OracleError::IsolationCheckFailed {
                reason: format!("ack receipt failed: {e}"),
            })?;
        }
        tx.commit().map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("commit ack tx: {e}"),
        })?;
        Ok(())
    }

    /// Inserts a synthetic `'reserved'` row directly for crash-recovery testing.
    #[doc(hidden)]
    pub fn insert_raw_reserved_for_test(
        &self,
        receipt_id: [u8; 16],
        run_id: [u8; 16],
        suite_id: &str,
        pre_tree_sha384: Sha384Digest,
        now_ns: i64,
    ) -> Result<(), OracleError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE probe_budgets SET probes_consumed = probes_consumed + 1 WHERE suite_id = ?1",
            params![suite_id],
        )
        .map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("test increment: {e}"),
        })?;
        conn.execute(
            "INSERT INTO probe_executions
             (receipt_id, run_id, suite_id, candidate_bundle_sha256, pre_tree_sha384,
              post_tree_sha384, read_only_verified, bucket, envelope_json, status, eval_ns,
              mirrored_to_audit)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, 0, 'deterministic', NULL, 'reserved', ?6, 0)",
            params![
                receipt_id.as_slice(),
                run_id.as_slice(),
                suite_id,
                [0u8; 32].as_slice(),
                pre_tree_sha384.0.as_slice(),
                now_ns,
            ],
        )
        .map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("test reserved insert: {e}"),
        })?;
        Ok(())
    }
}

type RawReceiptRow = (
    Vec<u8>,
    Vec<u8>,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    i64,
    String,
    String,
    i64,
    i64,
    i64,
);

fn read_raw_receipt_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawReceiptRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
    ))
}

fn decode_receipt_row(raw: RawReceiptRow) -> Result<OracleReceipt, OracleError> {
    let (rid, run_id, suite_id, pre, post, ro, bucket_s, env_json, eval_ns, consumed, max_p) = raw;
    let mut rid_arr = [0u8; 16];
    let mut run_arr = [0u8; 16];
    let mut pre_arr = [0u8; 48];
    if rid.len() != 16 || run_id.len() != 16 || pre.len() != 48 {
        return Err(OracleError::IsolationCheckFailed {
            reason: "corrupt receipt digest lengths".to_owned(),
        });
    }
    rid_arr.copy_from_slice(&rid);
    run_arr.copy_from_slice(&run_id);
    pre_arr.copy_from_slice(&pre);
    let mut post_arr = pre_arr;
    if let Some(p) = post {
        if p.len() != 48 {
            return Err(OracleError::IsolationCheckFailed {
                reason: "corrupt post_tree_sha384 length".to_owned(),
            });
        }
        post_arr.copy_from_slice(&p);
    }
    let envelope: VerificationEnvelope =
        serde_json::from_str(&env_json).map_err(|e| OracleError::IsolationCheckFailed {
            reason: format!("decode envelope_json: {e}"),
        })?;
    let bucket = match bucket_s.as_str() {
        "deterministic" => Bucket::Deterministic,
        "non_deterministic" => Bucket::NonDeterministic,
        other => {
            return Err(OracleError::IsolationCheckFailed {
                reason: format!("corrupt bucket value `{other}`"),
            });
        }
    };
    let consumed_u32 = u32::try_from(consumed).map_err(|_| OracleError::IsolationCheckFailed {
        reason: "corrupt probes_consumed value".to_owned(),
    })?;
    let remaining_u32 = max_p
        .checked_sub(consumed)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| OracleError::IsolationCheckFailed {
            reason: "corrupt probes_remaining value".to_owned(),
        })?;
    Ok(OracleReceipt {
        receipt_id: rid_arr,
        run_id: run_arr,
        suite_id,
        pre_tree_sha384: Sha384Digest(pre_arr),
        post_tree_sha384: Sha384Digest(post_arr),
        read_only_verified: ro == 1,
        bucket,
        eval_utc: crate::EvalUtc(envelope.eval_utc.clone()),
        envelope,
        probes_consumed_total: consumed_u32,
        probes_remaining: remaining_u32,
        recorded_ns: eval_ns,
    })
}

#[cfg(test)]
mod store_sidecar_hardening_tests {
    use super::*;

    #[test]
    fn validate_db_path_rejects_traversal_and_unicode_tags() {
        assert!(validate_db_path(Path::new("/tmp/a/../srx-oracle.db")).is_err());
        assert!(validate_db_path(Path::new("/tmp/srx\u{E0061}.db")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn open_rejects_symlinked_wal_sidecar() {
        let dir =
            std::env::temp_dir().join(format!("srx-oracle-sidecar-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let decoy = dir.join("decoy.txt");
        assert!(std::fs::write(&decoy, b"decoy").is_ok());
        let db = dir.join("srx-oracle.db");
        let wal = sidecar_path(&db, "-wal");
        assert!(std::os::unix::fs::symlink(&decoy, &wal).is_ok());

        let err = OracleStore::open(&db, 1_000_000_000);
        assert!(matches!(
            err,
            Err(OracleError::CustodySymlinkRejected { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
