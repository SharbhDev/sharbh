//! Append-only hash-chained `srx-audit.db` store and monotonic circuit breaker ledger.

use crate::ddl::{
    AUDIT_V1_DDL, apply_pragmas, chmod_sidecars_0600_nofollow, is_invisible_format,
    open_db_nofollow, open_db_read_only_nofollow,
};
use crate::{ComputeReceiptRow, RouteDecisionEvent};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use srx_kernel::{
    AuditCategory, AuditEvent, AuditLedger, AuditOutboxEntry, BreakerConfig, BreakerKind,
    BreakerLedger, BreakerState, BreakerStatus, CampaignId, ChangeId, Generation, KernelError,
    MicroUsd, OutboxSeq, Sha256Digest, SwarmComputeReceiptInput, SwarmVerifyReceiptInput, TaskId,
    WorkerId, canonicalize_json_str, to_jcs,
};
use std::path::Path;
use std::sync::Mutex;
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

/// Maximum rows returned by [`AuditStore::recent_events`].
pub const MAX_RECENT_AUDIT_EVENTS: usize = 256;
/// Maximum permitted `payload_jcs` size for one audit event (`1 MiB`).
pub const MAX_AUDIT_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Maximum permitted `ext_jcs` size for one audit event or receipt (`64 KiB`).
pub const MAX_AUDIT_EXT_JCS_BYTES: usize = 64 * 1024;
/// Maximum rows returned by [`AuditStore::export_verified`].
pub const MAX_AUDIT_EXPORT_ROWS: usize = 10_000;
/// Current schema version for [`AuditExportReport`].
pub const AUDIT_EXPORT_SCHEMA_VERSION: u32 = 1;

/// Canonical append-only hash-chained tables inside `srx-audit.db`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditTable {
    AuditEvents,
    BreakerEvents,
    OracleReceipts,
    Attestations,
    Tombstones,
    ComputeReceipts,
    VerifyReceipts,
}

impl AuditTable {
    /// All seven hash-chained audit tables in canonical order.
    pub const ALL: [AuditTable; 7] = [
        Self::AuditEvents,
        Self::BreakerEvents,
        Self::OracleReceipts,
        Self::Attestations,
        Self::Tombstones,
        Self::ComputeReceipts,
        Self::VerifyReceipts,
    ];

    /// Returns the SQLite table name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuditEvents => "audit_events",
            Self::BreakerEvents => "breaker_events",
            Self::OracleReceipts => "oracle_receipts",
            Self::Attestations => "attestations",
            Self::Tombstones => "tombstones",
            Self::ComputeReceipts => "compute_receipts",
            Self::VerifyReceipts => "verify_receipts",
        }
    }

    /// Parses a `snake_case` SQLite table name into an [`AuditTable`].
    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "audit_events" => Ok(Self::AuditEvents),
            "breaker_events" => Ok(Self::BreakerEvents),
            "oracle_receipts" => Ok(Self::OracleReceipts),
            "attestations" => Ok(Self::Attestations),
            "tombstones" => Ok(Self::Tombstones),
            "compute_receipts" => Ok(Self::ComputeReceipts),
            "verify_receipts" => Ok(Self::VerifyReceipts),
            other => Err(KernelError::Storage(format!(
                "unknown audit table `{other}`; expected one of audit_events, breaker_events, oracle_receipts, attestations, tombstones, compute_receipts, verify_receipts"
            ))),
        }
    }
}

/// Filter parameters for [`AuditStore::export_verified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExportQuery {
    /// Selected tables (empty selects all seven tables in [`AuditTable::ALL`] order).
    pub tables: Vec<AuditTable>,
    /// Inclusive lower sequence bound (normalized to at least `1`).
    pub since_seq: u64,
    /// Optional inclusive upper sequence bound.
    pub until_seq: Option<u64>,
    /// Optional 32-char lowercase hex `ChangeId` filter.
    pub change_id_hex: Option<String>,
    /// Maximum rows to return (clamped to `1..=MAX_AUDIT_EXPORT_ROWS`).
    pub max_rows: usize,
}

impl Default for AuditExportQuery {
    fn default() -> Self {
        Self {
            tables: Vec::new(),
            since_seq: 1,
            until_seq: None,
            change_id_hex: None,
            max_rows: 1_000,
        }
    }
}

/// Verified integrity summary for one hash-chained `srx-audit.db` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTableSummary {
    pub table: AuditTable,
    pub row_count: u64,
    pub head_seq: u64,
    pub head_hash_hex: String,
}

/// One hash-chain-verified row emitted by [`AuditStore::export_verified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExportRow {
    pub table: AuditTable,
    pub seq: u64,
    pub created_ns: i64,
    pub prev_row_hash_hex: String,
    pub row_hash_hex: String,
    pub record: serde_json::Value,
}

/// Verified multi-table export bundle produced by [`AuditStore::export_verified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExportReport {
    pub schema_version: u32,
    pub tables: Vec<AuditTableSummary>,
    pub rows: Vec<AuditExportRow>,
    pub truncated: bool,
}

fn checked_i64(field: &str, value: u64) -> Result<i64, KernelError> {
    i64::try_from(value)
        .map_err(|_| KernelError::Storage(format!("{field} exceeds i64::MAX ({value})")))
}

pub(crate) fn require_clean_text(field: &str, value: &str) -> Result<(), KernelError> {
    if value
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
        || value.trim().is_empty()
        || value.len() > 1_024
    {
        return Err(KernelError::Storage(format!(
            "{field} must be 1..=1024 bytes and free of control or BiDi characters"
        )));
    }
    Ok(())
}

/// Single-writer SQLite adapter for append-only `srx-audit.db`.
pub struct AuditStore {
    conn: Mutex<Connection>,
    breaker_cfg: BreakerConfig,
}

impl AuditStore {
    /// Opens or initializes an on-disk `srx-audit.db` file with append-only `ABORT` triggers.
    pub fn open(path: &Path, breaker_cfg: BreakerConfig) -> Result<Self, KernelError> {
        let conn = open_db_nofollow(path)?;
        let store = Self::init(conn, false, breaker_cfg)?;
        chmod_sidecars_0600_nofollow(path)?;
        Ok(store)
    }

    /// Opens an existing on-disk `srx-audit.db` strictly read-only without running DDL.
    ///
    /// Rejects missing files, symlinks, non-regular files, and uninitialized or future schemas.
    pub fn open_read_only(path: &Path) -> Result<Self, KernelError> {
        let conn = open_db_read_only_nofollow(path)?;
        conn.pragma_update(None, "query_only", "ON")
            .map_err(|e| KernelError::Storage(format!("set query_only pragma failed: {e}")))?;
        conn.busy_timeout(std::time::Duration::from_millis(2000))
            .map_err(|e| KernelError::Storage(format!("set busy_timeout failed: {e}")))?;
        let current_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read audit user_version failed: {e}")))?;
        if current_ver != 1 {
            return Err(KernelError::Storage(format!(
                "unsupported audit user_version {current_ver}; expected 1"
            )));
        }
        Ok(Self {
            conn: Mutex::new(conn),
            breaker_cfg: BreakerConfig::default(),
        })
    }

    /// Returns up to `limit` (clamped to `1..=MAX_RECENT_AUDIT_EVENTS`) recent events in ascending `seq` order.
    pub fn recent_events(
        &self,
        limit: usize,
        category: Option<AuditCategory>,
    ) -> Result<Vec<AuditEvent>, KernelError> {
        let effective_limit = limit.clamp(1, MAX_RECENT_AUDIT_EVENTS) as i64;
        let conn = self.lock()?;
        let mut out = Vec::new();
        if let Some(cat) = category {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, event_id, category, actor, payload_jcs, prev_row_hash, row_hash, created_ns
                     FROM audit_events WHERE category = ?1 ORDER BY seq DESC LIMIT ?2",
                )
                .map_err(|e| KernelError::Storage(format!("prepare recent_events: {e}")))?;
            let rows = stmt
                .query_map(params![audit_category_name(cat), effective_limit], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, i64>(7)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query recent_events: {e}")))?;
            for row in rows {
                let (seq, eid, cat_s, actor, payload_jcs, prev_b, row_b, created_ns) =
                    row.map_err(|e| KernelError::Storage(format!("read recent_event row: {e}")))?;
                out.push(AuditEvent {
                    seq: seq as u64,
                    event_id: bytes_to_uuid(&eid)?,
                    category: parse_audit_category(&cat_s)?,
                    actor,
                    payload_jcs,
                    prev_row_hash: Sha256Digest(bytes_to_32(&prev_b)?),
                    row_hash: Sha256Digest(bytes_to_32(&row_b)?),
                    created_ns,
                });
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, event_id, category, actor, payload_jcs, prev_row_hash, row_hash, created_ns
                     FROM audit_events ORDER BY seq DESC LIMIT ?1",
                )
                .map_err(|e| KernelError::Storage(format!("prepare recent_events: {e}")))?;
            let rows = stmt
                .query_map(params![effective_limit], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, i64>(7)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query recent_events: {e}")))?;
            for row in rows {
                let (seq, eid, cat_s, actor, payload_jcs, prev_b, row_b, created_ns) =
                    row.map_err(|e| KernelError::Storage(format!("read recent_event row: {e}")))?;
                out.push(AuditEvent {
                    seq: seq as u64,
                    event_id: bytes_to_uuid(&eid)?,
                    category: parse_audit_category(&cat_s)?,
                    actor,
                    payload_jcs,
                    prev_row_hash: Sha256Digest(bytes_to_32(&prev_b)?),
                    row_hash: Sha256Digest(bytes_to_32(&row_b)?),
                    created_ns,
                });
            }
        }
        out.reverse();
        Ok(out)
    }

    /// Opens an in-memory `srx-audit.db` instance for tests.
    pub fn open_in_memory(breaker_cfg: BreakerConfig) -> Result<Self, KernelError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| KernelError::Storage(format!("open memory audit db failed: {e}")))?;
        Self::init(conn, true, breaker_cfg)
    }

    /// Returns the configured [`BreakerConfig`] caps for this audit store.
    pub fn breaker_config(&self) -> &BreakerConfig {
        &self.breaker_cfg
    }

    /// Returns the worst-case active [`BreakerStatus`] across all `(scope_id, kind)` streams.
    pub fn aggregate_breaker_status(&self) -> Result<BreakerStatus, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT b.status
                 FROM breaker_events b
                 INNER JOIN (
                     SELECT scope_id, kind, MAX(seq) AS max_seq
                     FROM breaker_events
                     GROUP BY scope_id, kind
                 ) latest ON b.seq = latest.max_seq",
            )
            .map_err(|e| KernelError::Storage(format!("prepare aggregate_breaker_status: {e}")))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| KernelError::Storage(format!("query aggregate_breaker_status: {e}")))?;
        let mut worst = BreakerStatus::Closed;
        for row in rows {
            let status_str = row
                .map_err(|e| KernelError::Storage(format!("row aggregate_breaker_status: {e}")))?;
            match parse_breaker_status(&status_str)? {
                BreakerStatus::Open => return Ok(BreakerStatus::Open),
                BreakerStatus::HalfOpen => worst = BreakerStatus::HalfOpen,
                BreakerStatus::Closed => {}
            }
        }
        Ok(worst)
    }

    fn init(
        conn: Connection,
        is_memory: bool,
        breaker_cfg: BreakerConfig,
    ) -> Result<Self, KernelError> {
        apply_pragmas(&conn, 2048, is_memory)?;
        let current_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read audit user_version failed: {e}")))?;
        if current_ver > 1 {
            return Err(KernelError::Storage(format!(
                "unsupported future audit user_version {current_ver}"
            )));
        }
        if current_ver == 0 {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| KernelError::Storage(format!("audit init begin failed: {e}")))?;
            let result = (|| -> Result<(), KernelError> {
                let live_ver: u32 = conn
                    .pragma_query_value(None, "user_version", |row| row.get(0))
                    .map_err(|e| {
                        KernelError::Storage(format!("read audit user_version failed: {e}"))
                    })?;
                if live_ver > 1 {
                    return Err(KernelError::Storage(format!(
                        "unsupported future audit user_version {live_ver}"
                    )));
                }
                if live_ver == 0 {
                    conn.execute_batch(&format!("{AUDIT_V1_DDL}\nPRAGMA user_version = 1;"))
                        .map_err(|e| {
                            KernelError::Storage(format!("audit v1 migration failed: {e}"))
                        })?;
                }
                Ok(())
            })();
            match result {
                Ok(()) => conn
                    .execute_batch("COMMIT;")
                    .map_err(|e| KernelError::Storage(format!("audit init commit failed: {e}")))?,
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(e);
                }
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
            breaker_cfg,
        })
    }

    /// Returns the number of user tables in `srx-audit.db` (must equal `7`).
    pub fn table_count(&self) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("count audit tables: {e}")))?;
        Ok(n as usize)
    }

    /// Returns the number of triggers in `srx-audit.db` (must equal `14`).
    pub fn trigger_count(&self) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'trigger'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("count audit triggers: {e}")))?;
        Ok(n as usize)
    }

    /// Executes raw SQL inside tests to verify `ABORT` triggers and tamper detection.
    pub fn execute_raw(&self, sql: &str) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        conn.execute(sql, [])
            .map_err(|e| KernelError::Storage(format!("sql aborted: {e}")))
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, KernelError> {
        self.conn
            .lock()
            .map_err(|_| KernelError::Storage("audit db mutex poisoned".into()))
    }

    fn latest_breaker(
        conn: &Connection,
        scope_id: &str,
        kind: BreakerKind,
    ) -> Result<Option<(BreakerStatus, f64, u32)>, KernelError> {
        let row: Option<(String, f64, i64)> = conn
            .query_row(
                "SELECT status, current_value, sample_count FROM breaker_events
                 WHERE scope_id = ?1 AND kind = ?2
                 ORDER BY seq DESC LIMIT 1",
                params![scope_id, kind.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query breaker: {e}")))?;
        match row {
            Some((s, val, cnt)) => Ok(Some((parse_breaker_status(&s)?, val, cnt as u32))),
            None => Ok(None),
        }
    }

    fn latest_attempt_cap_status(
        conn: &Connection,
        task_id: TaskId,
    ) -> Result<Option<BreakerStatus>, KernelError> {
        let exact = task_id.0.to_string();
        let gen_prefix = format!("{}:g%", task_id.0);
        let status: Option<String> = conn
            .query_row(
                "SELECT status FROM breaker_events
                 WHERE kind = 'AttemptCap' AND (scope_id = ?1 OR scope_id LIKE ?2)
                 ORDER BY seq DESC LIMIT 1",
                params![exact, gen_prefix],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query AttemptCap breaker: {e}")))?;
        status.map(|s| parse_breaker_status(&s)).transpose()
    }

    #[allow(clippy::too_many_arguments)]
    fn append_breaker_event(
        conn: &Connection,
        scope_id: &str,
        kind: BreakerKind,
        status: BreakerStatus,
        current_value: f64,
        threshold_value: f64,
        sample_count: u32,
        delta: serde_json::Value,
        now_ns: i64,
    ) -> Result<BreakerState, KernelError> {
        let prev_hash = conn
            .query_row(
                "SELECT row_hash FROM breaker_events ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("breaker head hash: {e}")))?
            .map(|b| bytes_to_32(&b))
            .transpose()?
            .unwrap_or([0u8; 32]);

        let event_id = Uuid::now_v7();
        let delta_jcs = to_jcs(&delta)?;
        let row_jcs = to_jcs(&json!({
            "event_id": event_id.to_string(),
            "scope_id": scope_id,
            "kind": kind.as_str(),
            "status": status.as_str(),
            "current_value": current_value,
            "threshold_value": threshold_value,
            "sample_count": sample_count,
            "delta_jcs": delta_jcs,
            "created_ns": now_ns
        }))?;
        let row_hash = compute_row_hash(&prev_hash, &row_jcs);

        conn.execute(
            "INSERT INTO breaker_events (
                event_id, scope_id, kind, status, current_value, threshold_value,
                sample_count, delta_jcs, prev_row_hash, row_hash, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                event_id.as_bytes().as_slice(),
                scope_id,
                kind.as_str(),
                status.as_str(),
                current_value,
                threshold_value,
                i64::from(sample_count),
                delta_jcs,
                prev_hash.as_slice(),
                row_hash.as_slice(),
                now_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert breaker_event: {e}")))?;

        Ok(BreakerState {
            scope_id: scope_id.to_owned(),
            kind,
            status,
            current_value,
            threshold_value,
            sample_count,
            trip_reason: if status == BreakerStatus::Open {
                Some(delta_jcs)
            } else {
                None
            },
            updated_ns: now_ns,
        })
    }

    /// Appends an `audit_events` row carrying canonical `ext_jcs` metadata.
    pub fn append_event_with_ext(
        &self,
        entry: &AuditOutboxEntry,
        ext_jcs: &str,
    ) -> Result<AuditEvent, KernelError> {
        require_clean_text("actor", &entry.actor)?;
        if entry.payload_jcs.len() > MAX_AUDIT_PAYLOAD_BYTES {
            return Err(KernelError::Storage(format!(
                "audit payload_jcs exceeds {MAX_AUDIT_PAYLOAD_BYTES} bytes"
            )));
        }
        if ext_jcs.len() > MAX_AUDIT_EXT_JCS_BYTES {
            return Err(KernelError::Storage(format!(
                "audit ext_jcs exceeds {MAX_AUDIT_EXT_JCS_BYTES} bytes"
            )));
        }
        let norm_ext = normalize_ext_jcs(ext_jcs)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin audit tx failed: {e}")))?;
        let existing: Option<RawAuditRowWithExt> = tx
            .query_row(
                "SELECT seq, event_id, category, actor, payload_jcs, ext_jcs, prev_row_hash, row_hash, created_ns
                 FROM audit_events WHERE event_id = ?1",
                params![entry.event_id.as_bytes().as_slice()],
                |r| {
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
                    ))
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("lookup audit_event: {e}")))?;

        if let Some((seq, eid, cat, actor, payload_jcs, stored_ext, prev_b, row_b, created_ns)) =
            existing
        {
            let parsed_cat = parse_audit_category(&cat)?;
            if parsed_cat != entry.category
                || actor != entry.actor
                || payload_jcs != entry.payload_jcs
                || stored_ext != norm_ext
            {
                return Err(KernelError::Storage(format!(
                    "audit event_id conflict for {}",
                    entry.event_id
                )));
            }
            tx.commit()
                .map_err(|e| KernelError::Storage(format!("commit audit tx failed: {e}")))?;
            return Ok(AuditEvent {
                seq: seq as u64,
                event_id: bytes_to_uuid(&eid)?,
                category: parsed_cat,
                actor,
                payload_jcs,
                prev_row_hash: Sha256Digest(bytes_to_32(&prev_b)?),
                row_hash: Sha256Digest(bytes_to_32(&row_b)?),
                created_ns,
            });
        }

        let prev_hash = tx
            .query_row(
                "SELECT row_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("audit head hash: {e}")))?
            .map(|b| bytes_to_32(&b))
            .transpose()?
            .unwrap_or([0u8; 32]);

        let cat_str = format!("{:?}", entry.category);
        let row_jcs = audit_row_jcs_with_ext(
            &entry.event_id,
            &cat_str,
            &entry.actor,
            &entry.payload_jcs,
            &norm_ext,
            entry.created_ns,
        )?;
        let row_hash = compute_row_hash(&prev_hash, &row_jcs);

        tx.execute(
            "INSERT INTO audit_events (event_id, category, actor, payload_jcs, ext_jcs, prev_row_hash, row_hash, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                entry.event_id.as_bytes().as_slice(),
                cat_str,
                entry.actor,
                entry.payload_jcs,
                norm_ext,
                prev_hash.as_slice(),
                row_hash.as_slice(),
                entry.created_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert audit_event: {e}")))?;

        let seq = tx.last_insert_rowid() as u64;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit audit tx failed: {e}")))?;
        Ok(AuditEvent {
            seq,
            event_id: entry.event_id,
            category: entry.category,
            actor: entry.actor.clone(),
            payload_jcs: entry.payload_jcs.clone(),
            prev_row_hash: Sha256Digest(prev_hash),
            row_hash: Sha256Digest(row_hash),
            created_ns: entry.created_ns,
        })
    }

    /// Appends one hash-chained row into `verify_receipts` (zero `ALTER TABLE`).
    pub fn record_verify_receipt(
        &self,
        input: &SwarmVerifyReceiptInput,
    ) -> Result<(u64, Sha256Digest), KernelError> {
        require_clean_text("lane", &input.lane)?;
        require_clean_text("bucket", &input.bucket)?;
        require_clean_text("status_tag", &input.status_tag)?;
        require_clean_text("verdict", &input.verdict)?;
        require_clean_text("attribution", &input.attribution)?;
        let norm_ext = normalize_ext_jcs(&input.ext_jcs)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin verify_receipt tx: {e}")))?;
        let prev_hash = tx
            .query_row(
                "SELECT row_hash FROM verify_receipts ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("verify_receipts head hash: {e}")))?
            .map(|b| bytes_to_32(&b))
            .transpose()?
            .unwrap_or([0u8; 32]);

        let row_jcs = to_jcs(&json!({
            "envelope_id": input.envelope_id.to_string(),
            "change_id": hex_lower(&input.change_id.0),
            "lane": input.lane,
            "bucket": input.bucket,
            "evidence_tier": input.evidence_tier,
            "assurance_rank": input.assurance_rank,
            "disposition": input.disposition,
            "status_tag": input.status_tag,
            "verdict": input.verdict,
            "attribution": input.attribution,
            "read_only_ok": input.read_only_ok,
            "pre_tree_sha384": hex_lower(&input.pre_tree_sha384.0),
            "post_tree_sha384": hex_lower(&input.post_tree_sha384.0),
            "ext_jcs": norm_ext,
            "created_ns": input.created_ns
        }))?;
        let row_hash = compute_row_hash(&prev_hash, &row_jcs);

        tx.execute(
            "INSERT INTO verify_receipts (
                envelope_id, change_id, lane, bucket, evidence_tier, assurance_rank, disposition,
                status_tag, verdict, attribution, read_only_ok, pre_tree_sha384, post_tree_sha384,
                ext_jcs, prev_row_hash, row_hash, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                input.envelope_id.as_bytes().as_slice(),
                input.change_id.0.as_slice(),
                input.lane,
                input.bucket,
                i64::from(input.evidence_tier),
                i64::from(input.assurance_rank),
                i64::from(input.disposition),
                input.status_tag,
                input.verdict,
                input.attribution,
                i64::from(input.read_only_ok),
                input.pre_tree_sha384.0.as_slice(),
                input.post_tree_sha384.0.as_slice(),
                norm_ext,
                prev_hash.as_slice(),
                row_hash.as_slice(),
                input.created_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert verify_receipt: {e}")))?;

        let seq = tx.last_insert_rowid() as u64;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit verify_receipt tx: {e}")))?;
        Ok((seq, Sha256Digest(row_hash)))
    }

    /// Appends one hash-chained row into `compute_receipts` (zero `ALTER TABLE`).
    pub fn record_compute_receipt(
        &self,
        input: &SwarmComputeReceiptInput,
    ) -> Result<(u64, Sha256Digest), KernelError> {
        require_clean_text("leg_id", &input.leg_id)?;
        require_clean_text("class", &input.class)?;
        require_clean_text("target_id", &input.target_id)?;
        require_clean_text("target_kind", &input.target_kind)?;
        require_clean_text("platform_os", &input.platform_os)?;
        require_clean_text("platform_arch", &input.platform_arch)?;
        let norm_ext = normalize_ext_jcs(&input.ext_jcs)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin compute_receipt tx: {e}")))?;
        let prev_hash = tx
            .query_row(
                "SELECT row_hash FROM compute_receipts ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("compute_receipts head hash: {e}")))?
            .map(|b| bytes_to_32(&b))
            .transpose()?
            .unwrap_or([0u8; 32]);

        let row_jcs = to_jcs(&json!({
            "receipt_id": input.receipt_id.to_string(),
            "idempotency_key": hex_lower(&input.idempotency_key.0),
            "leg_id": input.leg_id,
            "request_digest": hex_lower(&input.request_digest.0),
            "change_id": hex_lower(&input.change_id.0),
            "class": input.class,
            "target_id": input.target_id,
            "target_kind": input.target_kind,
            "platform_os": input.platform_os,
            "platform_arch": input.platform_arch,
            "input_digest": hex_lower(&input.input_digest.0),
            "output_digest": input.output_digest.as_ref().map(|d| hex_lower(&d.0)),
            "exit_code": input.exit_code,
            "availability_hold": input.availability_hold,
            "duration_ms": input.duration_ms,
            "llm_ms": input.llm_ms,
            "remote_compute_ms": input.remote_compute_ms,
            "queue_ms": input.queue_ms,
            "human_wait_ms": input.human_wait_ms,
            "local_tool_ms": input.local_tool_ms,
            "cost_micro_usd": input.cost_micro_usd.0,
            "ext_jcs": norm_ext,
            "created_ns": input.created_ns
        }))?;
        let row_hash = compute_row_hash(&prev_hash, &row_jcs);

        tx.execute(
            "INSERT INTO compute_receipts (
                receipt_id, idempotency_key, leg_id, request_digest, change_id, class, target_id,
                target_kind, platform_os, platform_arch, input_digest, output_digest, exit_code,
                availability_hold, duration_ms, llm_ms, remote_compute_ms, queue_ms, human_wait_ms,
                local_tool_ms, cost_micro_usd, ext_jcs, prev_row_hash, row_hash, created_ns
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18, ?19,
                ?20, ?21, ?22, ?23, ?24, ?25
             )",
            params![
                input.receipt_id.as_bytes().as_slice(),
                input.idempotency_key.0.as_slice(),
                input.leg_id,
                input.request_digest.0.as_slice(),
                input.change_id.0.as_slice(),
                input.class,
                input.target_id,
                input.target_kind,
                input.platform_os,
                input.platform_arch,
                input.input_digest.0.as_slice(),
                input.output_digest.as_ref().map(|d| d.0.as_slice()),
                input.exit_code.map(i64::from),
                i64::from(input.availability_hold),
                checked_i64("duration_ms", input.duration_ms)?,
                checked_i64("llm_ms", input.llm_ms)?,
                checked_i64("remote_compute_ms", input.remote_compute_ms)?,
                checked_i64("queue_ms", input.queue_ms)?,
                checked_i64("human_wait_ms", input.human_wait_ms)?,
                checked_i64("local_tool_ms", input.local_tool_ms)?,
                checked_i64("cost_micro_usd", input.cost_micro_usd.0)?,
                norm_ext,
                prev_hash.as_slice(),
                row_hash.as_slice(),
                input.created_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert compute_receipt: {e}")))?;

        let seq = tx.last_insert_rowid() as u64;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit compute_receipt tx: {e}")))?;
        Ok((seq, Sha256Digest(row_hash)))
    }

    /// Appends one local-first inference route decision event (`AuditCategory::PolicyDecision`).
    pub fn append_route_decision(
        &self,
        actor: &str,
        event: &RouteDecisionEvent,
        now_ns: i64,
    ) -> Result<u64, KernelError> {
        let payload_jcs = to_jcs(&json!({
            "trace_id": hex_lower(&event.trace_id),
            "span_id": hex_lower(&event.span_id),
            "intent": event.intent,
            "egress_tier": event.egress_tier,
            "engine_kind": event.engine_kind,
            "model_sha256": event.model_sha256,
            "reason": event.reason,
        }))?;
        let ext_jcs = to_jcs(&json!({
            "trace_id": hex_lower(&event.trace_id),
            "span_id": hex_lower(&event.span_id),
        }))?;
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(0),
            event_id: Uuid::now_v7(),
            category: AuditCategory::PolicyDecision,
            actor: actor.to_owned(),
            payload_jcs,
            created_ns: now_ns,
        };
        Ok(self.append_event_with_ext(&entry, &ext_jcs)?.seq)
    }

    /// Appends one worker health/crash event (`AuditCategory::WorkerHealth`) with `ext_jcs`.
    pub fn append_worker_crash(
        &self,
        actor: &str,
        worker_id: WorkerId,
        reason: &str,
        ext_jcs: &str,
        now_ns: i64,
    ) -> Result<u64, KernelError> {
        let payload_jcs = to_jcs(&json!({
            "worker_id": worker_id.0.to_string(),
            "reason": reason,
        }))?;
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(0),
            event_id: Uuid::now_v7(),
            category: AuditCategory::WorkerHealth,
            actor: actor.to_owned(),
            payload_jcs,
            created_ns: now_ns,
        };
        Ok(self.append_event_with_ext(&entry, ext_jcs)?.seq)
    }

    /// Idempotently appends one LLM `compute_receipts` row and returns its `seq`.
    pub fn append_compute_receipt(&self, row: &ComputeReceiptRow) -> Result<u64, KernelError> {
        require_clean_text("target_id", &row.target_id)?;
        let duration_i64 = checked_i64("duration_ms", row.duration_ms)?;
        let llm_i64 = checked_i64("llm_ms", row.llm_ms)?;
        let cost_i64 = checked_i64("cost_micro_usd", row.cost_micro_usd)?;
        let norm_ext = normalize_ext_jcs(&row.ext_jcs)?;
        let class = "llm";
        let target_kind = "engine";
        let leg_id = "primary";
        let platform_os = std::env::consts::OS;
        let platform_arch = std::env::consts::ARCH;

        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin append_compute_receipt tx: {e}")))?;

        let prev_hash = tx
            .query_row(
                "SELECT row_hash FROM compute_receipts ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("compute_receipts head hash: {e}")))?
            .map(|b| bytes_to_32(&b))
            .transpose()?
            .unwrap_or([0u8; 32]);

        let row_jcs = to_jcs(&json!({
            "receipt_id": Uuid::from_bytes(row.receipt_id).to_string(),
            "idempotency_key": hex_lower(&row.idempotency_key),
            "leg_id": leg_id,
            "request_digest": hex_lower(&row.request_digest),
            "change_id": hex_lower(&row.change_id),
            "class": class,
            "target_id": row.target_id,
            "target_kind": target_kind,
            "platform_os": platform_os,
            "platform_arch": platform_arch,
            "input_digest": hex_lower(&row.input_digest),
            "output_digest": serde_json::Value::Null,
            "exit_code": serde_json::Value::Null,
            "availability_hold": false,
            "duration_ms": row.duration_ms,
            "llm_ms": row.llm_ms,
            "remote_compute_ms": 0u64,
            "queue_ms": 0u64,
            "human_wait_ms": 0u64,
            "local_tool_ms": 0u64,
            "cost_micro_usd": row.cost_micro_usd,
            "ext_jcs": norm_ext,
            "created_ns": row.created_ns
        }))?;
        let row_hash = compute_row_hash(&prev_hash, &row_jcs);

        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO compute_receipts (
                    receipt_id, idempotency_key, leg_id, request_digest, change_id, class, target_id,
                    target_kind, platform_os, platform_arch, input_digest, output_digest, exit_code,
                    availability_hold, duration_ms, llm_ms, remote_compute_ms, queue_ms, human_wait_ms,
                    local_tool_ms, cost_micro_usd, ext_jcs, prev_row_hash, row_hash, created_ns
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                    ?8, ?9, ?10, ?11, NULL, NULL,
                    0, ?12, ?13, 0, 0, 0,
                    0, ?14, ?15, ?16, ?17, ?18
                 )",
                params![
                    row.receipt_id.as_slice(),
                    row.idempotency_key.as_slice(),
                    leg_id,
                    row.request_digest.as_slice(),
                    row.change_id.as_slice(),
                    class,
                    row.target_id,
                    target_kind,
                    platform_os,
                    platform_arch,
                    row.input_digest.as_slice(),
                    duration_i64,
                    llm_i64,
                    cost_i64,
                    norm_ext,
                    prev_hash.as_slice(),
                    row_hash.as_slice(),
                    row.created_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("append compute_receipt: {e}")))?;

        let seq: i64 = if inserted > 0 {
            tx.last_insert_rowid()
        } else {
            tx.query_row(
                "SELECT seq FROM compute_receipts WHERE idempotency_key = ?1 AND leg_id = ?2",
                params![row.idempotency_key.as_slice(), leg_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("lookup duplicate compute_receipt: {e}")))?
            .ok_or_else(|| {
                KernelError::Storage(
                    "duplicate receipt_id yielded zero rows for (idempotency_key, leg_id)".into(),
                )
            })?
        };
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit append_compute_receipt tx: {e}")))?;
        Ok(seq as u64)
    }

    /// Returns the latest `availability_hold` flag recorded for `change_id`.
    pub fn latest_compute_availability_hold(
        &self,
        change_id: ChangeId,
    ) -> Result<Option<bool>, KernelError> {
        let conn = self.lock()?;
        let val: Option<i64> = conn
            .query_row(
                "SELECT availability_hold FROM compute_receipts
                 WHERE change_id = ?1 ORDER BY seq DESC LIMIT 1",
                params![change_id.0.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query availability_hold: {e}")))?;
        Ok(val.map(|v| v != 0))
    }

    /// Appends one hash-chained row into `oracle_receipts`.
    pub fn record_oracle_receipt(
        &self,
        receipt_id: Uuid,
        campaign_id: CampaignId,
        suite_id: &str,
        verdict_jcs: &str,
        ext_jcs: &str,
        created_ns: i64,
    ) -> Result<(u64, Sha256Digest), KernelError> {
        if receipt_id.is_nil() || campaign_id.0.is_nil() {
            return Err(KernelError::Storage(
                "oracle_receipt IDs must not be nil".to_owned(),
            ));
        }
        if created_ns <= 0 {
            return Err(KernelError::Storage(
                "oracle_receipt created_ns must be positive".to_owned(),
            ));
        }
        require_clean_text("suite_id", suite_id)?;
        let norm_verdict = normalize_payload_jcs("verdict_jcs", verdict_jcs)?;
        let norm_ext = normalize_ext_jcs(ext_jcs)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin oracle_receipt tx: {e}")))?;
        let prev_hash = tx
            .query_row(
                "SELECT row_hash FROM oracle_receipts ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("oracle_receipts head hash: {e}")))?
            .map(|b| bytes_to_32(&b))
            .transpose()?
            .unwrap_or([0u8; 32]);
        let row_jcs = oracle_receipt_row_jcs(
            &receipt_id,
            &campaign_id.0,
            suite_id,
            &norm_verdict,
            &norm_ext,
            created_ns,
        )?;
        let row_hash = compute_row_hash(&prev_hash, &row_jcs);
        tx.execute(
            "INSERT INTO oracle_receipts (
                receipt_id, campaign_id, suite_id, verdict_jcs, ext_jcs,
                prev_row_hash, row_hash, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                receipt_id.as_bytes().as_slice(),
                campaign_id.0.as_bytes().as_slice(),
                suite_id,
                norm_verdict,
                norm_ext,
                prev_hash.as_slice(),
                row_hash.as_slice(),
                created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert oracle_receipt: {e}")))?;
        let seq = tx.last_insert_rowid() as u64;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit oracle_receipt tx: {e}")))?;
        Ok((seq, Sha256Digest(row_hash)))
    }

    /// Appends one hash-chained row into `attestations`.
    pub fn record_attestation(
        &self,
        attestation_id: Uuid,
        subject_digest: Sha256Digest,
        dsse_envelope_jcs: &str,
        ext_jcs: &str,
        created_ns: i64,
    ) -> Result<(u64, Sha256Digest), KernelError> {
        if attestation_id.is_nil() {
            return Err(KernelError::Storage(
                "attestation_id must not be nil".to_owned(),
            ));
        }
        if subject_digest.0 == [0u8; 32] {
            return Err(KernelError::Storage(
                "attestation subject_digest must not be all zeros".to_owned(),
            ));
        }
        if created_ns <= 0 {
            return Err(KernelError::Storage(
                "attestation created_ns must be positive".to_owned(),
            ));
        }
        let norm_envelope = normalize_payload_jcs("dsse_envelope_jcs", dsse_envelope_jcs)?;
        let norm_ext = normalize_ext_jcs(ext_jcs)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin attestation tx: {e}")))?;
        let prev_hash = tx
            .query_row(
                "SELECT row_hash FROM attestations ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("attestations head hash: {e}")))?
            .map(|b| bytes_to_32(&b))
            .transpose()?
            .unwrap_or([0u8; 32]);
        let row_jcs = attestation_row_jcs(
            &attestation_id,
            &subject_digest.0,
            &norm_envelope,
            &norm_ext,
            created_ns,
        )?;
        let row_hash = compute_row_hash(&prev_hash, &row_jcs);
        tx.execute(
            "INSERT INTO attestations (
                attestation_id, subject_digest, dsse_envelope_jcs, ext_jcs,
                prev_row_hash, row_hash, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                attestation_id.as_bytes().as_slice(),
                subject_digest.0.as_slice(),
                norm_envelope,
                norm_ext,
                prev_hash.as_slice(),
                row_hash.as_slice(),
                created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert attestation: {e}")))?;
        let seq = tx.last_insert_rowid() as u64;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit attestation tx: {e}")))?;
        Ok((seq, Sha256Digest(row_hash)))
    }

    /// Appends one hash-chained row into `tombstones`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_tombstone(
        &self,
        tombstone_id: Uuid,
        target_table: &str,
        target_event_id: Uuid,
        reason: &str,
        actor: &str,
        ext_jcs: &str,
        created_ns: i64,
    ) -> Result<(u64, Sha256Digest), KernelError> {
        if tombstone_id.is_nil() || target_event_id.is_nil() {
            return Err(KernelError::Storage(
                "tombstone IDs must not be nil".to_owned(),
            ));
        }
        if created_ns <= 0 {
            return Err(KernelError::Storage(
                "tombstone created_ns must be positive".to_owned(),
            ));
        }
        let parsed_table = AuditTable::parse(target_table)?;
        require_clean_text("reason", reason)?;
        require_clean_text("actor", actor)?;
        let norm_ext = normalize_ext_jcs(ext_jcs)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin tombstone tx: {e}")))?;
        let prev_hash = tx
            .query_row(
                "SELECT row_hash FROM tombstones ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("tombstones head hash: {e}")))?
            .map(|b| bytes_to_32(&b))
            .transpose()?
            .unwrap_or([0u8; 32]);
        let row_jcs = tombstone_row_jcs(
            &tombstone_id,
            parsed_table.as_str(),
            &target_event_id,
            reason,
            actor,
            &norm_ext,
            created_ns,
        )?;
        let row_hash = compute_row_hash(&prev_hash, &row_jcs);
        tx.execute(
            "INSERT INTO tombstones (
                tombstone_id, target_table, target_event_id, reason, actor,
                ext_jcs, prev_row_hash, row_hash, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                tombstone_id.as_bytes().as_slice(),
                parsed_table.as_str(),
                target_event_id.as_bytes().as_slice(),
                reason,
                actor,
                norm_ext,
                prev_hash.as_slice(),
                row_hash.as_slice(),
                created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert tombstone: {e}")))?;
        let seq = tx.last_insert_rowid() as u64;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit tombstone tx: {e}")))?;
        Ok((seq, Sha256Digest(row_hash)))
    }

    /// Verifies the full genesis-to-head hash chain for one `srx-audit.db` table.
    pub fn verify_table_chain(&self, table: AuditTable) -> Result<AuditTableSummary, KernelError> {
        let conn = self.lock()?;
        verify_table_chain_conn(&conn, table)
    }

    /// Verifies the full genesis-to-head hash chain for all seven `srx-audit.db` tables.
    pub fn verify_all_chains(&self) -> Result<Vec<AuditTableSummary>, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| KernelError::Storage(format!("begin verify_all_chains snapshot: {e}")))?;
        let mut summaries = Vec::with_capacity(AuditTable::ALL.len());
        for table in AuditTable::ALL {
            summaries.push(verify_table_chain_conn(&tx, table)?);
        }
        Ok(summaries)
    }

    /// Verifies every selected table's complete hash chain and exports matching rows.
    ///
    /// Fails closed before emitting any row if any selected table has a sequence gap or hash mismatch.
    pub fn export_verified(
        &self,
        query: &AuditExportQuery,
    ) -> Result<AuditExportReport, KernelError> {
        if query.tables.len() > 64 {
            return Err(KernelError::Storage(
                "export query tables count exceeds limit 64".to_owned(),
            ));
        }
        let since_seq = query.since_seq.max(1);
        if since_seq > i64::MAX as u64 {
            return Err(KernelError::Storage(
                "since_seq exceeds i64::MAX".to_owned(),
            ));
        }
        if let Some(until) = query.until_seq {
            if until > i64::MAX as u64 {
                return Err(KernelError::Storage(
                    "until_seq exceeds i64::MAX".to_owned(),
                ));
            }
            if until < since_seq {
                return Err(KernelError::Storage(format!(
                    "until_seq ({until}) must be >= since_seq ({since_seq})"
                )));
            }
        }
        let change_filter = match query.change_id_hex.as_deref() {
            Some(raw) => Some((raw.to_owned(), parse_change_id_hex(raw)?)),
            None => None,
        };
        let effective_max = query.max_rows.clamp(1, MAX_AUDIT_EXPORT_ROWS);
        let selected = resolve_export_tables(&query.tables);
        let upper = query.until_seq.unwrap_or(i64::MAX as u64);

        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| KernelError::Storage(format!("begin export_verified snapshot: {e}")))?;
        let mut summaries = Vec::with_capacity(selected.len());
        for &table in &selected {
            summaries.push(verify_table_chain_conn(&tx, table)?);
        }

        let mut rows = Vec::new();
        let mut truncated = false;
        for &table in &selected {
            if truncated {
                break;
            }
            export_table_rows(
                &tx,
                table,
                since_seq,
                upper,
                change_filter.as_ref().map(|(s, b)| (s.as_str(), b)),
                effective_max,
                &mut rows,
                &mut truncated,
            )?;
        }

        Ok(AuditExportReport {
            schema_version: AUDIT_EXPORT_SCHEMA_VERSION,
            tables: summaries,
            rows,
            truncated,
        })
    }
}

fn resolve_export_tables(requested: &[AuditTable]) -> Vec<AuditTable> {
    if requested.is_empty() {
        return AuditTable::ALL.to_vec();
    }
    let mut out = Vec::with_capacity(requested.len());
    for &t in requested {
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

fn parse_change_id_hex(raw: &str) -> Result<[u8; 16], KernelError> {
    if raw.len() != 32
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(KernelError::Storage(
            "change_id_hex must be exactly 32 lowercase hexadecimal characters".to_owned(),
        ));
    }
    let mut out = [0u8; 16];
    let bytes = raw.as_bytes();
    for i in 0..16 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, KernelError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(10 + (b - b'a')),
        _ => Err(KernelError::Storage(
            "invalid lowercase hexadecimal digit".to_owned(),
        )),
    }
}

fn normalize_payload_jcs(field: &str, raw: &str) -> Result<String, KernelError> {
    if raw.len() > MAX_AUDIT_PAYLOAD_BYTES {
        return Err(KernelError::Storage(format!(
            "{field} exceeds {MAX_AUDIT_PAYLOAD_BYTES} bytes"
        )));
    }
    let canonical = canonicalize_json_str(raw.trim())?;
    if canonical.len() > MAX_AUDIT_PAYLOAD_BYTES {
        return Err(KernelError::Storage(format!(
            "{field} exceeds {MAX_AUDIT_PAYLOAD_BYTES} bytes"
        )));
    }
    Ok(canonical)
}

fn oracle_receipt_row_jcs(
    receipt_id: &Uuid,
    campaign_id: &Uuid,
    suite_id: &str,
    verdict_jcs: &str,
    ext_jcs: &str,
    created_ns: i64,
) -> Result<String, KernelError> {
    to_jcs(&json!({
        "receipt_id": receipt_id.to_string(),
        "campaign_id": campaign_id.to_string(),
        "suite_id": suite_id,
        "verdict_jcs": verdict_jcs,
        "ext_jcs": ext_jcs,
        "created_ns": created_ns
    }))
}

fn attestation_row_jcs(
    attestation_id: &Uuid,
    subject_digest: &[u8; 32],
    dsse_envelope_jcs: &str,
    ext_jcs: &str,
    created_ns: i64,
) -> Result<String, KernelError> {
    to_jcs(&json!({
        "attestation_id": attestation_id.to_string(),
        "subject_digest": hex_lower(subject_digest),
        "dsse_envelope_jcs": dsse_envelope_jcs,
        "ext_jcs": ext_jcs,
        "created_ns": created_ns
    }))
}

fn tombstone_row_jcs(
    tombstone_id: &Uuid,
    target_table: &str,
    target_event_id: &Uuid,
    reason: &str,
    actor: &str,
    ext_jcs: &str,
    created_ns: i64,
) -> Result<String, KernelError> {
    to_jcs(&json!({
        "tombstone_id": tombstone_id.to_string(),
        "target_table": target_table,
        "target_event_id": target_event_id.to_string(),
        "reason": reason,
        "actor": actor,
        "ext_jcs": ext_jcs,
        "created_ns": created_ns
    }))
}

#[allow(clippy::too_many_arguments)]
fn breaker_row_jcs_with_ext(
    event_id: &Uuid,
    scope_id: &str,
    kind: &str,
    status: &str,
    current_value: f64,
    threshold_value: f64,
    sample_count: u32,
    delta_jcs: &str,
    ext_jcs: &str,
    created_ns: i64,
) -> Result<String, KernelError> {
    if ext_jcs == "{}" {
        to_jcs(&json!({
            "event_id": event_id.to_string(),
            "scope_id": scope_id,
            "kind": kind,
            "status": status,
            "current_value": current_value,
            "threshold_value": threshold_value,
            "sample_count": sample_count,
            "delta_jcs": delta_jcs,
            "created_ns": created_ns
        }))
    } else {
        to_jcs(&json!({
            "event_id": event_id.to_string(),
            "scope_id": scope_id,
            "kind": kind,
            "status": status,
            "current_value": current_value,
            "threshold_value": threshold_value,
            "sample_count": sample_count,
            "delta_jcs": delta_jcs,
            "ext_jcs": ext_jcs,
            "created_ns": created_ns
        }))
    }
}

fn check_chain_step(
    table: AuditTable,
    expected_seq: u64,
    seq: i64,
    prev_b: &[u8],
    row_b: &[u8],
    expected_prev: &[u8; 32],
    row_jcs: &str,
) -> Result<[u8; 32], KernelError> {
    if seq < 0 || seq as u64 != expected_seq {
        return Err(KernelError::Storage(format!(
            "{} hash chain sequence gap: expected {expected_seq}, got {seq}",
            table.as_str()
        )));
    }
    let prev = bytes_to_32(prev_b)?;
    let stored = bytes_to_32(row_b)?;
    if !bool::from(prev.ct_eq(expected_prev)) {
        return Err(KernelError::Storage(format!(
            "{} hash chain prev_row_hash mismatch at seq {seq}",
            table.as_str()
        )));
    }
    let computed = compute_row_hash(&prev, row_jcs);
    if !bool::from(computed.ct_eq(&stored)) {
        return Err(KernelError::Storage(format!(
            "{} hash chain row_hash mismatch at seq {seq}",
            table.as_str()
        )));
    }
    Ok(stored)
}

fn bytes_to_48(raw: &[u8]) -> Result<[u8; 48], KernelError> {
    raw.try_into()
        .map_err(|_| KernelError::Storage("expected 48-byte blob".into()))
}

fn bytes_to_16(raw: &[u8]) -> Result<[u8; 16], KernelError> {
    raw.try_into()
        .map_err(|_| KernelError::Storage("expected 16-byte blob".into()))
}

fn checked_u64(field: &str, value: i64) -> Result<u64, KernelError> {
    u64::try_from(value).map_err(|_| KernelError::Storage(format!("{field} is negative ({value})")))
}

fn verify_table_chain_conn(
    conn: &Connection,
    table: AuditTable,
) -> Result<AuditTableSummary, KernelError> {
    let mut expected_prev = [0u8; 32];
    let mut row_count = 0u64;
    let mut head_seq = 0u64;

    match table {
        AuditTable::AuditEvents => {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, event_id, category, actor, payload_jcs, ext_jcs, prev_row_hash, row_hash, created_ns
                     FROM audit_events ORDER BY seq ASC",
                )
                .map_err(|e| KernelError::Storage(format!("prepare verify audit_events: {e}")))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query verify audit_events: {e}")))?;
            for (expected_seq, row) in (1u64..).zip(rows) {
                let (seq, eid, cat, actor, payload_jcs, ext_jcs, prev_b, row_b, created_ns) =
                    row.map_err(|e| KernelError::Storage(format!("read audit_events row: {e}")))?;
                let event_id = bytes_to_uuid(&eid)?;
                let jcs = audit_row_jcs_with_ext(
                    &event_id,
                    &cat,
                    &actor,
                    &payload_jcs,
                    &ext_jcs,
                    created_ns,
                )?;
                expected_prev = check_chain_step(
                    table,
                    expected_seq,
                    seq,
                    &prev_b,
                    &row_b,
                    &expected_prev,
                    &jcs,
                )?;
                head_seq = seq as u64;
                row_count += 1;
            }
        }
        AuditTable::BreakerEvents => {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, event_id, scope_id, kind, status, current_value, threshold_value,
                            sample_count, delta_jcs, ext_jcs, prev_row_hash, row_hash, created_ns
                     FROM breaker_events ORDER BY seq ASC",
                )
                .map_err(|e| KernelError::Storage(format!("prepare verify breaker_events: {e}")))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, f64>(5)?,
                        r.get::<_, f64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, Vec<u8>>(10)?,
                        r.get::<_, Vec<u8>>(11)?,
                        r.get::<_, i64>(12)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query verify breaker_events: {e}")))?;
            for (expected_seq, row) in (1u64..).zip(rows) {
                let (
                    seq,
                    eid,
                    scope_id,
                    kind,
                    status,
                    current_value,
                    threshold_value,
                    sample_count,
                    delta_jcs,
                    ext_jcs,
                    prev_b,
                    row_b,
                    created_ns,
                ) =
                    row.map_err(|e| KernelError::Storage(format!("read breaker_events row: {e}")))?;
                let event_id = bytes_to_uuid(&eid)?;
                if !current_value.is_finite() || !threshold_value.is_finite() {
                    return Err(KernelError::Storage(format!(
                        "breaker_events contains non-finite float at seq {seq}"
                    )));
                }
                let sample_u32 = u32::try_from(sample_count).map_err(|_| {
                    KernelError::Storage(format!(
                        "breaker sample_count out of range: {sample_count}"
                    ))
                })?;
                let jcs = breaker_row_jcs_with_ext(
                    &event_id,
                    &scope_id,
                    &kind,
                    &status,
                    current_value,
                    threshold_value,
                    sample_u32,
                    &delta_jcs,
                    &ext_jcs,
                    created_ns,
                )?;
                expected_prev = check_chain_step(
                    table,
                    expected_seq,
                    seq,
                    &prev_b,
                    &row_b,
                    &expected_prev,
                    &jcs,
                )?;
                head_seq = seq as u64;
                row_count += 1;
            }
        }
        AuditTable::OracleReceipts => {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, receipt_id, campaign_id, suite_id, verdict_jcs, ext_jcs,
                            prev_row_hash, row_hash, created_ns
                     FROM oracle_receipts ORDER BY seq ASC",
                )
                .map_err(|e| {
                    KernelError::Storage(format!("prepare verify oracle_receipts: {e}"))
                })?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query verify oracle_receipts: {e}")))?;
            for (expected_seq, row) in (1u64..).zip(rows) {
                let (seq, rid, cid, suite_id, verdict_jcs, ext_jcs, prev_b, row_b, created_ns) =
                    row.map_err(|e| {
                        KernelError::Storage(format!("read oracle_receipts row: {e}"))
                    })?;
                let jcs = oracle_receipt_row_jcs(
                    &bytes_to_uuid(&rid)?,
                    &bytes_to_uuid(&cid)?,
                    &suite_id,
                    &verdict_jcs,
                    &ext_jcs,
                    created_ns,
                )?;
                expected_prev = check_chain_step(
                    table,
                    expected_seq,
                    seq,
                    &prev_b,
                    &row_b,
                    &expected_prev,
                    &jcs,
                )?;
                head_seq = seq as u64;
                row_count += 1;
            }
        }
        AuditTable::Attestations => {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, attestation_id, subject_digest, dsse_envelope_jcs, ext_jcs,
                            prev_row_hash, row_hash, created_ns
                     FROM attestations ORDER BY seq ASC",
                )
                .map_err(|e| KernelError::Storage(format!("prepare verify attestations: {e}")))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, i64>(7)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query verify attestations: {e}")))?;
            for (expected_seq, row) in (1u64..).zip(rows) {
                let (seq, aid, subject_b, env_jcs, ext_jcs, prev_b, row_b, created_ns) =
                    row.map_err(|e| KernelError::Storage(format!("read attestations row: {e}")))?;
                let jcs = attestation_row_jcs(
                    &bytes_to_uuid(&aid)?,
                    &bytes_to_32(&subject_b)?,
                    &env_jcs,
                    &ext_jcs,
                    created_ns,
                )?;
                expected_prev = check_chain_step(
                    table,
                    expected_seq,
                    seq,
                    &prev_b,
                    &row_b,
                    &expected_prev,
                    &jcs,
                )?;
                head_seq = seq as u64;
                row_count += 1;
            }
        }
        AuditTable::Tombstones => {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, tombstone_id, target_table, target_event_id, reason, actor,
                            ext_jcs, prev_row_hash, row_hash, created_ns
                     FROM tombstones ORDER BY seq ASC",
                )
                .map_err(|e| KernelError::Storage(format!("prepare verify tombstones: {e}")))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, Vec<u8>>(8)?,
                        r.get::<_, i64>(9)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query verify tombstones: {e}")))?;
            for (expected_seq, row) in (1u64..).zip(rows) {
                let (
                    seq,
                    tid,
                    target_table,
                    target_eid,
                    reason,
                    actor,
                    ext_jcs,
                    prev_b,
                    row_b,
                    created_ns,
                ) = row.map_err(|e| KernelError::Storage(format!("read tombstones row: {e}")))?;
                let jcs = tombstone_row_jcs(
                    &bytes_to_uuid(&tid)?,
                    &target_table,
                    &bytes_to_uuid(&target_eid)?,
                    &reason,
                    &actor,
                    &ext_jcs,
                    created_ns,
                )?;
                expected_prev = check_chain_step(
                    table,
                    expected_seq,
                    seq,
                    &prev_b,
                    &row_b,
                    &expected_prev,
                    &jcs,
                )?;
                head_seq = seq as u64;
                row_count += 1;
            }
        }
        AuditTable::ComputeReceipts => {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, receipt_id, idempotency_key, leg_id, request_digest, change_id,
                            class, target_id, target_kind, platform_os, platform_arch, input_digest,
                            output_digest, exit_code, availability_hold, duration_ms, llm_ms,
                            remote_compute_ms, queue_ms, human_wait_ms, local_tool_ms,
                            cost_micro_usd, ext_jcs, prev_row_hash, row_hash, created_ns
                     FROM compute_receipts ORDER BY seq ASC",
                )
                .map_err(|e| {
                    KernelError::Storage(format!("prepare verify compute_receipts: {e}"))
                })?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, Vec<u8>>(11)?,
                        r.get::<_, Option<Vec<u8>>>(12)?,
                        r.get::<_, Option<i64>>(13)?,
                        r.get::<_, i64>(14)?,
                        r.get::<_, i64>(15)?,
                        r.get::<_, i64>(16)?,
                        r.get::<_, i64>(17)?,
                        r.get::<_, i64>(18)?,
                        r.get::<_, i64>(19)?,
                        r.get::<_, i64>(20)?,
                        r.get::<_, i64>(21)?,
                        r.get::<_, String>(22)?,
                        r.get::<_, Vec<u8>>(23)?,
                        r.get::<_, Vec<u8>>(24)?,
                        r.get::<_, i64>(25)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query verify compute_receipts: {e}")))?;
            for (expected_seq, row) in (1u64..).zip(rows) {
                let (
                    seq,
                    rid,
                    ikey,
                    leg_id,
                    req_d,
                    cid,
                    class,
                    target_id,
                    target_kind,
                    platform_os,
                    platform_arch,
                    in_d,
                    out_d,
                    exit_code,
                    availability_hold,
                    duration_ms,
                    llm_ms,
                    remote_compute_ms,
                    queue_ms,
                    human_wait_ms,
                    local_tool_ms,
                    cost_micro_usd,
                    ext_jcs,
                    prev_b,
                    row_b,
                    created_ns,
                ) = row
                    .map_err(|e| KernelError::Storage(format!("read compute_receipts row: {e}")))?;
                let output_hex = out_d
                    .as_deref()
                    .map(|b| bytes_to_32(b).map(|d| hex_lower(&d)))
                    .transpose()?;
                let exit_i32 = exit_code
                    .map(|v| {
                        i32::try_from(v).map_err(|_| {
                            KernelError::Storage(format!("compute exit_code out of range: {v}"))
                        })
                    })
                    .transpose()?;
                let jcs = to_jcs(&json!({
                    "receipt_id": bytes_to_uuid(&rid)?.to_string(),
                    "idempotency_key": hex_lower(&bytes_to_16(&ikey)?),
                    "leg_id": leg_id,
                    "request_digest": hex_lower(&bytes_to_32(&req_d)?),
                    "change_id": hex_lower(&bytes_to_16(&cid)?),
                    "class": class,
                    "target_id": target_id,
                    "target_kind": target_kind,
                    "platform_os": platform_os,
                    "platform_arch": platform_arch,
                    "input_digest": hex_lower(&bytes_to_32(&in_d)?),
                    "output_digest": output_hex,
                    "exit_code": exit_i32,
                    "availability_hold": availability_hold != 0,
                    "duration_ms": checked_u64("duration_ms", duration_ms)?,
                    "llm_ms": checked_u64("llm_ms", llm_ms)?,
                    "remote_compute_ms": checked_u64("remote_compute_ms", remote_compute_ms)?,
                    "queue_ms": checked_u64("queue_ms", queue_ms)?,
                    "human_wait_ms": checked_u64("human_wait_ms", human_wait_ms)?,
                    "local_tool_ms": checked_u64("local_tool_ms", local_tool_ms)?,
                    "cost_micro_usd": checked_u64("cost_micro_usd", cost_micro_usd)?,
                    "ext_jcs": ext_jcs,
                    "created_ns": created_ns
                }))?;
                expected_prev = check_chain_step(
                    table,
                    expected_seq,
                    seq,
                    &prev_b,
                    &row_b,
                    &expected_prev,
                    &jcs,
                )?;
                head_seq = seq as u64;
                row_count += 1;
            }
        }
        AuditTable::VerifyReceipts => {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, envelope_id, change_id, lane, bucket, evidence_tier,
                            assurance_rank, disposition, status_tag, verdict, attribution,
                            read_only_ok, pre_tree_sha384, post_tree_sha384, ext_jcs,
                            prev_row_hash, row_hash, created_ns
                     FROM verify_receipts ORDER BY seq ASC",
                )
                .map_err(|e| {
                    KernelError::Storage(format!("prepare verify verify_receipts: {e}"))
                })?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, i64>(11)?,
                        r.get::<_, Vec<u8>>(12)?,
                        r.get::<_, Vec<u8>>(13)?,
                        r.get::<_, String>(14)?,
                        r.get::<_, Vec<u8>>(15)?,
                        r.get::<_, Vec<u8>>(16)?,
                        r.get::<_, i64>(17)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query verify verify_receipts: {e}")))?;
            for (expected_seq, row) in (1u64..).zip(rows) {
                let (
                    seq,
                    eid,
                    cid,
                    lane,
                    bucket,
                    evidence_tier,
                    assurance_rank,
                    disposition,
                    status_tag,
                    verdict,
                    attribution,
                    read_only_ok,
                    pre_b,
                    post_b,
                    ext_jcs,
                    prev_b,
                    row_b,
                    created_ns,
                ) = row
                    .map_err(|e| KernelError::Storage(format!("read verify_receipts row: {e}")))?;
                let jcs = to_jcs(&json!({
                    "envelope_id": bytes_to_uuid(&eid)?.to_string(),
                    "change_id": hex_lower(&bytes_to_16(&cid)?),
                    "lane": lane,
                    "bucket": bucket,
                    "evidence_tier": evidence_tier,
                    "assurance_rank": assurance_rank,
                    "disposition": disposition,
                    "status_tag": status_tag,
                    "verdict": verdict,
                    "attribution": attribution,
                    "read_only_ok": read_only_ok != 0,
                    "pre_tree_sha384": hex_lower(&bytes_to_48(&pre_b)?),
                    "post_tree_sha384": hex_lower(&bytes_to_48(&post_b)?),
                    "ext_jcs": ext_jcs,
                    "created_ns": created_ns
                }))?;
                expected_prev = check_chain_step(
                    table,
                    expected_seq,
                    seq,
                    &prev_b,
                    &row_b,
                    &expected_prev,
                    &jcs,
                )?;
                head_seq = seq as u64;
                row_count += 1;
            }
        }
    }

    Ok(AuditTableSummary {
        table,
        row_count,
        head_seq,
        head_hash_hex: hex_lower(&expected_prev),
    })
}

#[allow(clippy::too_many_arguments)]
fn push_export_row(
    rows: &mut Vec<AuditExportRow>,
    max_rows: usize,
    truncated: &mut bool,
    table: AuditTable,
    seq: u64,
    created_ns: i64,
    prev_b: &[u8],
    row_b: &[u8],
    record: serde_json::Value,
) -> Result<(), KernelError> {
    if rows.len() >= max_rows {
        *truncated = true;
        return Ok(());
    }
    rows.push(AuditExportRow {
        table,
        seq,
        created_ns,
        prev_row_hash_hex: hex_lower(&bytes_to_32(prev_b)?),
        row_hash_hex: hex_lower(&bytes_to_32(row_b)?),
        record,
    });
    Ok(())
}

fn checked_seq_u64(seq: i64) -> Result<u64, KernelError> {
    u64::try_from(seq).map_err(|_| KernelError::Storage(format!("negative audit seq: {seq}")))
}

#[allow(clippy::too_many_arguments)]
fn export_table_rows(
    conn: &Connection,
    table: AuditTable,
    since_seq: u64,
    until_seq: u64,
    change_filter: Option<(&str, &[u8; 16])>,
    max_rows: usize,
    out: &mut Vec<AuditExportRow>,
    truncated: &mut bool,
) -> Result<(), KernelError> {
    let lo = since_seq as i64;
    let hi = until_seq as i64;
    match table {
        AuditTable::AuditEvents => {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, event_id, category, actor, payload_jcs, ext_jcs,
                            prev_row_hash, row_hash, created_ns
                     FROM audit_events WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC",
                )
                .map_err(|e| KernelError::Storage(format!("prepare export audit_events: {e}")))?;
            let iter = stmt
                .query_map(params![lo, hi], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query export audit_events: {e}")))?;
            for item in iter {
                let (seq, eid, cat, actor, payload_jcs, ext_jcs, prev_b, row_b, created_ns) = item
                    .map_err(|e| KernelError::Storage(format!("read export audit_events: {e}")))?;
                if let Some((cid_hex, _)) = change_filter
                    && !payload_jcs.contains(cid_hex)
                    && !ext_jcs.contains(cid_hex)
                {
                    continue;
                }
                push_export_row(
                    out,
                    max_rows,
                    truncated,
                    table,
                    checked_seq_u64(seq)?,
                    created_ns,
                    &prev_b,
                    &row_b,
                    json!({
                        "event_id": bytes_to_uuid(&eid)?.to_string(),
                        "category": cat,
                        "actor": actor,
                        "payload_jcs": payload_jcs,
                        "ext_jcs": ext_jcs,
                    }),
                )?;
                if *truncated {
                    return Ok(());
                }
            }
        }
        AuditTable::BreakerEvents => {
            if change_filter.is_some() {
                return Ok(());
            }
            let mut stmt = conn
                .prepare(
                    "SELECT seq, event_id, scope_id, kind, status, current_value, threshold_value,
                            sample_count, delta_jcs, ext_jcs, prev_row_hash, row_hash, created_ns
                     FROM breaker_events WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC",
                )
                .map_err(|e| KernelError::Storage(format!("prepare export breaker_events: {e}")))?;
            let iter = stmt
                .query_map(params![lo, hi], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, f64>(5)?,
                        r.get::<_, f64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, Vec<u8>>(10)?,
                        r.get::<_, Vec<u8>>(11)?,
                        r.get::<_, i64>(12)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query export breaker_events: {e}")))?;
            for item in iter {
                let (
                    seq,
                    eid,
                    scope_id,
                    kind,
                    status,
                    current_value,
                    threshold_value,
                    sample_count,
                    delta_jcs,
                    ext_jcs,
                    prev_b,
                    row_b,
                    created_ns,
                ) = item.map_err(|e| {
                    KernelError::Storage(format!("read export breaker_events: {e}"))
                })?;
                if !current_value.is_finite() || !threshold_value.is_finite() {
                    return Err(KernelError::Storage(format!(
                        "breaker_events contains non-finite float at seq {seq}"
                    )));
                }
                push_export_row(
                    out,
                    max_rows,
                    truncated,
                    table,
                    checked_seq_u64(seq)?,
                    created_ns,
                    &prev_b,
                    &row_b,
                    json!({
                        "event_id": bytes_to_uuid(&eid)?.to_string(),
                        "scope_id": scope_id,
                        "kind": kind,
                        "status": status,
                        "current_value": current_value,
                        "threshold_value": threshold_value,
                        "sample_count": sample_count,
                        "delta_jcs": delta_jcs,
                        "ext_jcs": ext_jcs,
                    }),
                )?;
                if *truncated {
                    return Ok(());
                }
            }
        }
        AuditTable::OracleReceipts => {
            if change_filter.is_some() {
                return Ok(());
            }
            let mut stmt = conn
                .prepare(
                    "SELECT seq, receipt_id, campaign_id, suite_id, verdict_jcs, ext_jcs,
                            prev_row_hash, row_hash, created_ns
                     FROM oracle_receipts WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC",
                )
                .map_err(|e| {
                    KernelError::Storage(format!("prepare export oracle_receipts: {e}"))
                })?;
            let iter = stmt
                .query_map(params![lo, hi], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query export oracle_receipts: {e}")))?;
            for item in iter {
                let (seq, rid, cid, suite_id, verdict_jcs, ext_jcs, prev_b, row_b, created_ns) =
                    item.map_err(|e| {
                        KernelError::Storage(format!("read export oracle_receipts: {e}"))
                    })?;
                push_export_row(
                    out,
                    max_rows,
                    truncated,
                    table,
                    checked_seq_u64(seq)?,
                    created_ns,
                    &prev_b,
                    &row_b,
                    json!({
                        "receipt_id": bytes_to_uuid(&rid)?.to_string(),
                        "campaign_id": bytes_to_uuid(&cid)?.to_string(),
                        "suite_id": suite_id,
                        "verdict_jcs": verdict_jcs,
                        "ext_jcs": ext_jcs,
                    }),
                )?;
                if *truncated {
                    return Ok(());
                }
            }
        }
        AuditTable::Attestations => {
            if change_filter.is_some() {
                return Ok(());
            }
            let mut stmt = conn
                .prepare(
                    "SELECT seq, attestation_id, subject_digest, dsse_envelope_jcs, ext_jcs,
                            prev_row_hash, row_hash, created_ns
                     FROM attestations WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC",
                )
                .map_err(|e| KernelError::Storage(format!("prepare export attestations: {e}")))?;
            let iter = stmt
                .query_map(params![lo, hi], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, i64>(7)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query export attestations: {e}")))?;
            for item in iter {
                let (seq, aid, subject_b, env_jcs, ext_jcs, prev_b, row_b, created_ns) = item
                    .map_err(|e| KernelError::Storage(format!("read export attestations: {e}")))?;
                push_export_row(
                    out,
                    max_rows,
                    truncated,
                    table,
                    checked_seq_u64(seq)?,
                    created_ns,
                    &prev_b,
                    &row_b,
                    json!({
                        "attestation_id": bytes_to_uuid(&aid)?.to_string(),
                        "subject_digest": hex_lower(&bytes_to_32(&subject_b)?),
                        "dsse_envelope_jcs": env_jcs,
                        "ext_jcs": ext_jcs,
                    }),
                )?;
                if *truncated {
                    return Ok(());
                }
            }
        }
        AuditTable::Tombstones => {
            if change_filter.is_some() {
                return Ok(());
            }
            let mut stmt = conn
                .prepare(
                    "SELECT seq, tombstone_id, target_table, target_event_id, reason, actor,
                            ext_jcs, prev_row_hash, row_hash, created_ns
                     FROM tombstones WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC",
                )
                .map_err(|e| KernelError::Storage(format!("prepare export tombstones: {e}")))?;
            let iter = stmt
                .query_map(params![lo, hi], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, Vec<u8>>(8)?,
                        r.get::<_, i64>(9)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query export tombstones: {e}")))?;
            for item in iter {
                let (
                    seq,
                    tid,
                    target_table,
                    target_eid,
                    reason,
                    actor,
                    ext_jcs,
                    prev_b,
                    row_b,
                    created_ns,
                ) =
                    item.map_err(|e| KernelError::Storage(format!("read export tombstones: {e}")))?;
                push_export_row(
                    out,
                    max_rows,
                    truncated,
                    table,
                    checked_seq_u64(seq)?,
                    created_ns,
                    &prev_b,
                    &row_b,
                    json!({
                        "tombstone_id": bytes_to_uuid(&tid)?.to_string(),
                        "target_table": target_table,
                        "target_event_id": bytes_to_uuid(&target_eid)?.to_string(),
                        "reason": reason,
                        "actor": actor,
                        "ext_jcs": ext_jcs,
                    }),
                )?;
                if *truncated {
                    return Ok(());
                }
            }
        }
        AuditTable::ComputeReceipts => {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, receipt_id, idempotency_key, leg_id, request_digest, change_id,
                            class, target_id, target_kind, platform_os, platform_arch, input_digest,
                            output_digest, exit_code, availability_hold, duration_ms, llm_ms,
                            remote_compute_ms, queue_ms, human_wait_ms, local_tool_ms,
                            cost_micro_usd, ext_jcs, prev_row_hash, row_hash, created_ns
                     FROM compute_receipts WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC",
                )
                .map_err(|e| {
                    KernelError::Storage(format!("prepare export compute_receipts: {e}"))
                })?;
            let iter = stmt
                .query_map(params![lo, hi], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, Vec<u8>>(11)?,
                        r.get::<_, Option<Vec<u8>>>(12)?,
                        r.get::<_, Option<i64>>(13)?,
                        r.get::<_, i64>(14)?,
                        r.get::<_, i64>(15)?,
                        r.get::<_, i64>(16)?,
                        r.get::<_, i64>(17)?,
                        r.get::<_, i64>(18)?,
                        r.get::<_, i64>(19)?,
                        r.get::<_, i64>(20)?,
                        r.get::<_, i64>(21)?,
                        r.get::<_, String>(22)?,
                        r.get::<_, Vec<u8>>(23)?,
                        r.get::<_, Vec<u8>>(24)?,
                        r.get::<_, i64>(25)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query export compute_receipts: {e}")))?;
            for item in iter {
                let (
                    seq,
                    rid,
                    ikey,
                    leg_id,
                    req_d,
                    cid,
                    class,
                    target_id,
                    target_kind,
                    platform_os,
                    platform_arch,
                    in_d,
                    out_d,
                    exit_code,
                    availability_hold,
                    duration_ms,
                    llm_ms,
                    remote_compute_ms,
                    queue_ms,
                    human_wait_ms,
                    local_tool_ms,
                    cost_micro_usd,
                    ext_jcs,
                    prev_b,
                    row_b,
                    created_ns,
                ) = item.map_err(|e| {
                    KernelError::Storage(format!("read export compute_receipts: {e}"))
                })?;
                let cid_bytes = bytes_to_16(&cid)?;
                if let Some((_, want)) = change_filter
                    && cid_bytes != *want
                {
                    continue;
                }
                let output_hex = out_d
                    .as_deref()
                    .map(|b| bytes_to_32(b).map(|d| hex_lower(&d)))
                    .transpose()?;
                push_export_row(
                    out,
                    max_rows,
                    truncated,
                    table,
                    checked_seq_u64(seq)?,
                    created_ns,
                    &prev_b,
                    &row_b,
                    json!({
                        "receipt_id": bytes_to_uuid(&rid)?.to_string(),
                        "idempotency_key": hex_lower(&bytes_to_16(&ikey)?),
                        "leg_id": leg_id,
                        "request_digest": hex_lower(&bytes_to_32(&req_d)?),
                        "change_id": hex_lower(&cid_bytes),
                        "class": class,
                        "target_id": target_id,
                        "target_kind": target_kind,
                        "platform_os": platform_os,
                        "platform_arch": platform_arch,
                        "input_digest": hex_lower(&bytes_to_32(&in_d)?),
                        "output_digest": output_hex,
                        "exit_code": exit_code,
                        "availability_hold": availability_hold != 0,
                        "duration_ms": checked_u64("duration_ms", duration_ms)?,
                        "llm_ms": checked_u64("llm_ms", llm_ms)?,
                        "remote_compute_ms": checked_u64("remote_compute_ms", remote_compute_ms)?,
                        "queue_ms": checked_u64("queue_ms", queue_ms)?,
                        "human_wait_ms": checked_u64("human_wait_ms", human_wait_ms)?,
                        "local_tool_ms": checked_u64("local_tool_ms", local_tool_ms)?,
                        "cost_micro_usd": checked_u64("cost_micro_usd", cost_micro_usd)?,
                        "ext_jcs": ext_jcs,
                    }),
                )?;
                if *truncated {
                    return Ok(());
                }
            }
        }
        AuditTable::VerifyReceipts => {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, envelope_id, change_id, lane, bucket, evidence_tier,
                            assurance_rank, disposition, status_tag, verdict, attribution,
                            read_only_ok, pre_tree_sha384, post_tree_sha384, ext_jcs,
                            prev_row_hash, row_hash, created_ns
                     FROM verify_receipts WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC",
                )
                .map_err(|e| {
                    KernelError::Storage(format!("prepare export verify_receipts: {e}"))
                })?;
            let iter = stmt
                .query_map(params![lo, hi], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, i64>(11)?,
                        r.get::<_, Vec<u8>>(12)?,
                        r.get::<_, Vec<u8>>(13)?,
                        r.get::<_, String>(14)?,
                        r.get::<_, Vec<u8>>(15)?,
                        r.get::<_, Vec<u8>>(16)?,
                        r.get::<_, i64>(17)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query export verify_receipts: {e}")))?;
            for item in iter {
                let (
                    seq,
                    eid,
                    cid,
                    lane,
                    bucket,
                    evidence_tier,
                    assurance_rank,
                    disposition,
                    status_tag,
                    verdict,
                    attribution,
                    read_only_ok,
                    pre_b,
                    post_b,
                    ext_jcs,
                    prev_b,
                    row_b,
                    created_ns,
                ) = item.map_err(|e| {
                    KernelError::Storage(format!("read export verify_receipts: {e}"))
                })?;
                let cid_bytes = bytes_to_16(&cid)?;
                if let Some((_, want)) = change_filter
                    && cid_bytes != *want
                {
                    continue;
                }
                push_export_row(
                    out,
                    max_rows,
                    truncated,
                    table,
                    checked_seq_u64(seq)?,
                    created_ns,
                    &prev_b,
                    &row_b,
                    json!({
                        "envelope_id": bytes_to_uuid(&eid)?.to_string(),
                        "change_id": hex_lower(&cid_bytes),
                        "lane": lane,
                        "bucket": bucket,
                        "evidence_tier": evidence_tier,
                        "assurance_rank": assurance_rank,
                        "disposition": disposition,
                        "status_tag": status_tag,
                        "verdict": verdict,
                        "attribution": attribution,
                        "read_only_ok": read_only_ok != 0,
                        "pre_tree_sha384": hex_lower(&bytes_to_48(&pre_b)?),
                        "post_tree_sha384": hex_lower(&bytes_to_48(&post_b)?),
                        "ext_jcs": ext_jcs,
                    }),
                )?;
                if *truncated {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

fn compute_row_hash(prev_hash: &[u8; 32], row_jcs: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash);
    hasher.update(row_jcs.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn normalize_ext_jcs(raw: &str) -> Result<String, KernelError> {
    if raw.len() > MAX_AUDIT_EXT_JCS_BYTES {
        return Err(KernelError::Storage(format!(
            "audit ext_jcs exceeds {MAX_AUDIT_EXT_JCS_BYTES} bytes"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("{}".into());
    }
    let canonical = canonicalize_json_str(trimmed)?;
    if canonical.len() > MAX_AUDIT_EXT_JCS_BYTES {
        return Err(KernelError::Storage(format!(
            "audit ext_jcs exceeds {MAX_AUDIT_EXT_JCS_BYTES} bytes"
        )));
    }
    if !canonical.starts_with('{') {
        return Err(KernelError::Storage("ext_jcs must be a JSON object".into()));
    }
    if canonical.contains(srx_kernel::FINOPS_EXT_JCS_KEY) {
        srx_kernel::FinOpsExtV1::extract_from_ext_jcs(&canonical)?;
    }
    Ok(canonical)
}

fn audit_row_jcs_with_ext(
    event_id: &Uuid,
    category: &str,
    actor: &str,
    payload_jcs: &str,
    ext_jcs: &str,
    created_ns: i64,
) -> Result<String, KernelError> {
    if ext_jcs == "{}" {
        to_jcs(&json!({
            "event_id": event_id.to_string(),
            "category": category,
            "actor": actor,
            "payload_jcs": payload_jcs,
            "created_ns": created_ns
        }))
    } else {
        to_jcs(&json!({
            "event_id": event_id.to_string(),
            "category": category,
            "actor": actor,
            "payload_jcs": payload_jcs,
            "ext_jcs": ext_jcs,
            "created_ns": created_ns
        }))
    }
}

type RawAuditRowWithExt = (
    i64,
    Vec<u8>,
    String,
    String,
    String,
    String,
    Vec<u8>,
    Vec<u8>,
    i64,
);

impl AuditLedger for AuditStore {
    fn append_idempotent(&self, entry: &AuditOutboxEntry) -> Result<AuditEvent, KernelError> {
        self.append_event_with_ext(entry, "{}")
    }

    fn verify_chain(&self, from_seq: u64, to_seq: Option<u64>) -> Result<u64, KernelError> {
        if from_seq > i64::MAX as u64 {
            return Err(KernelError::Storage("from_seq exceeds i64::MAX".to_owned()));
        }
        if to_seq.is_some_and(|end| from_seq > end) {
            return Ok(0);
        }
        let conn = self.lock()?;
        let mut expected_prev = if from_seq <= 1 {
            [0u8; 32]
        } else {
            let b: Vec<u8> = conn
                .query_row(
                    "SELECT row_hash FROM audit_events WHERE seq = ?1",
                    params![(from_seq - 1) as i64],
                    |r| r.get(0),
                )
                .map_err(|e| KernelError::Storage(format!("anchor hash missing: {e}")))?;
            bytes_to_32(&b)?
        };

        let upper = to_seq.unwrap_or(i64::MAX as u64).min(i64::MAX as u64);
        let mut stmt = conn
            .prepare(
                "SELECT seq, event_id, category, actor, payload_jcs, ext_jcs, prev_row_hash, row_hash, created_ns
                 FROM audit_events WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare verify_chain: {e}")))?;
        let rows = stmt
            .query_map(params![from_seq as i64, upper as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Vec<u8>>(6)?,
                    r.get::<_, Vec<u8>>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query verify_chain: {e}")))?;

        let mut verified = 0u64;
        for (expected_seq, row) in (from_seq.max(1)..).zip(rows) {
            let (seq, eid, cat, actor, payload_jcs, ext_jcs, prev_b, row_b, created_ns) =
                row.map_err(|e| KernelError::Storage(format!("read chain row: {e}")))?;
            if seq < 0 || seq as u64 != expected_seq {
                return Err(KernelError::Storage(format!(
                    "hash chain sequence gap: expected {expected_seq}, got {seq}"
                )));
            }
            let prev = bytes_to_32(&prev_b)?;
            let stored = bytes_to_32(&row_b)?;
            if !bool::from(prev.ct_eq(&expected_prev)) {
                return Err(KernelError::Storage(format!(
                    "hash chain prev_row_hash mismatch at seq {seq}"
                )));
            }
            let event_id = bytes_to_uuid(&eid)?;
            let jcs = audit_row_jcs_with_ext(
                &event_id,
                &cat,
                &actor,
                &payload_jcs,
                &ext_jcs,
                created_ns,
            )?;
            let computed = compute_row_hash(&prev, &jcs);
            if !bool::from(computed.ct_eq(&stored)) {
                return Err(KernelError::Storage(format!(
                    "hash chain row_hash mismatch at seq {seq}"
                )));
            }
            expected_prev = stored;
            verified += 1;
        }
        Ok(verified)
    }

    fn head_hash(&self) -> Result<(u64, Sha256Digest), KernelError> {
        let conn = self.lock()?;
        let row: Option<(i64, Vec<u8>)> = conn
            .query_row(
                "SELECT seq, row_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("head_hash query: {e}")))?;
        match row {
            Some((seq, bytes)) => Ok((seq as u64, Sha256Digest(bytes_to_32(&bytes)?))),
            None => Ok((0, Sha256Digest([0u8; 32]))),
        }
    }
}

impl BreakerLedger for AuditStore {
    fn check_dispatch_allowed(
        &self,
        campaign_id: CampaignId,
        task_id: TaskId,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        if let Some(BreakerStatus::Open) = Self::latest_attempt_cap_status(&conn, task_id)? {
            return Err(KernelError::BreakerOpen(BreakerKind::AttemptCap));
        }
        let camp = campaign_id.0.to_string();
        let task = task_id.0.to_string();
        for (scope, kind) in [
            (task.as_str(), BreakerKind::TaskUsdCap),
            (camp.as_str(), BreakerKind::CampaignUsdCap),
            (camp.as_str(), BreakerKind::SystemicFaultStreak),
            (camp.as_str(), BreakerKind::RollingCleanRate),
        ] {
            if let Some((BreakerStatus::Open, _, _)) = Self::latest_breaker(&conn, scope, kind)? {
                return Err(KernelError::BreakerOpen(kind));
            }
        }
        Ok(())
    }

    fn record_attempt(
        &self,
        task_id: TaskId,
        generation: Generation,
        now_ns: i64,
    ) -> Result<BreakerState, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin record_attempt tx: {e}")))?;
        let scope = format!("{}:g{}", task_id.0, generation.0);
        let (prev_status, prev) = Self::latest_breaker(&tx, &scope, BreakerKind::AttemptCap)?
            .map(|(s, v, _)| (s, v))
            .unwrap_or((BreakerStatus::Closed, 0.0));
        let next = prev + 1.0;
        let threshold = f64::from(self.breaker_cfg.attempt_cap);
        let status = if prev_status == BreakerStatus::Open || next >= threshold {
            BreakerStatus::Open
        } else {
            BreakerStatus::Closed
        };
        let state = Self::append_breaker_event(
            &tx,
            &scope,
            BreakerKind::AttemptCap,
            status,
            next,
            threshold,
            next as u32,
            json!({"delta": 1}),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit record_attempt tx: {e}")))?;
        Ok(state)
    }

    fn record_spend(
        &self,
        campaign_id: CampaignId,
        task_id: TaskId,
        cost: MicroUsd,
        now_ns: i64,
    ) -> Result<Vec<BreakerState>, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin record_spend tx: {e}")))?;
        let task_scope = task_id.0.to_string();
        let camp_scope = campaign_id.0.to_string();

        let (prev_task_status, prev_task) =
            Self::latest_breaker(&tx, &task_scope, BreakerKind::TaskUsdCap)?
                .map(|(s, v, _)| (s, v))
                .unwrap_or((BreakerStatus::Closed, 0.0));
        let next_task = prev_task + cost.0 as f64;
        let task_thr = self.breaker_cfg.task_usd_cap.0 as f64;
        let task_status = if prev_task_status == BreakerStatus::Open || next_task >= task_thr {
            BreakerStatus::Open
        } else {
            BreakerStatus::Closed
        };
        let t_state = Self::append_breaker_event(
            &tx,
            &task_scope,
            BreakerKind::TaskUsdCap,
            task_status,
            next_task,
            task_thr,
            1,
            json!({"cost_micro_usd": cost.0}),
            now_ns,
        )?;

        let (prev_camp_status, prev_camp) =
            Self::latest_breaker(&tx, &camp_scope, BreakerKind::CampaignUsdCap)?
                .map(|(s, v, _)| (s, v))
                .unwrap_or((BreakerStatus::Closed, 0.0));
        let next_camp = prev_camp + cost.0 as f64;
        let camp_thr = self.breaker_cfg.campaign_usd_cap.0 as f64;
        let camp_status = if prev_camp_status == BreakerStatus::Open || next_camp >= camp_thr {
            BreakerStatus::Open
        } else {
            BreakerStatus::Closed
        };
        let c_state = Self::append_breaker_event(
            &tx,
            &camp_scope,
            BreakerKind::CampaignUsdCap,
            camp_status,
            next_camp,
            camp_thr,
            1,
            json!({"cost_micro_usd": cost.0}),
            now_ns,
        )?;

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit record_spend tx: {e}")))?;
        Ok(vec![t_state, c_state])
    }

    fn record_fault(
        &self,
        campaign_id: CampaignId,
        is_rate_limit: bool,
        reason: &str,
        now_ns: i64,
    ) -> Result<BreakerState, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin record_fault tx: {e}")))?;
        let scope = campaign_id.0.to_string();
        let (prev_status, prev_val, prev_samples) = Self::latest_breaker(
            &tx,
            &scope,
            BreakerKind::SystemicFaultStreak,
        )?
        .unwrap_or((BreakerStatus::Closed, 0.0, 0));
        if is_rate_limit {
            return Ok(BreakerState {
                scope_id: scope,
                kind: BreakerKind::SystemicFaultStreak,
                status: prev_status,
                current_value: prev_val,
                threshold_value: f64::from(self.breaker_cfg.systemic_fault_streak),
                sample_count: prev_samples,
                trip_reason: None,
                updated_ns: now_ns,
            });
        }
        let next = prev_val + 1.0;
        let threshold = f64::from(self.breaker_cfg.systemic_fault_streak);
        let status = if prev_status == BreakerStatus::Open || next >= threshold {
            BreakerStatus::Open
        } else {
            BreakerStatus::Closed
        };
        let state = Self::append_breaker_event(
            &tx,
            &scope,
            BreakerKind::SystemicFaultStreak,
            status,
            next,
            threshold,
            prev_samples + 1,
            json!({"reason": reason}),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit record_fault tx: {e}")))?;
        Ok(state)
    }

    fn clear_fault_streak(&self, campaign_id: CampaignId, now_ns: i64) -> Result<(), KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin clear_fault_streak tx: {e}")))?;
        let scope = campaign_id.0.to_string();
        if let Some((BreakerStatus::Open, _, _)) =
            Self::latest_breaker(&tx, &scope, BreakerKind::SystemicFaultStreak)?
        {
            return Err(KernelError::BreakerOpen(BreakerKind::SystemicFaultStreak));
        }
        Self::append_breaker_event(
            &tx,
            &scope,
            BreakerKind::SystemicFaultStreak,
            BreakerStatus::Closed,
            0.0,
            f64::from(self.breaker_cfg.systemic_fault_streak),
            0,
            json!({"event": "clean_reset"}),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit clear_fault_streak tx: {e}")))?;
        Ok(())
    }

    fn record_task_outcome(
        &self,
        campaign_id: CampaignId,
        clean: bool,
        now_ns: i64,
    ) -> Result<BreakerState, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin record_task_outcome tx: {e}")))?;
        let scope = campaign_id.0.to_string();
        let already_open = matches!(
            Self::latest_breaker(&tx, &scope, BreakerKind::RollingCleanRate)?,
            Some((BreakerStatus::Open, _, _))
        );
        let past: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT delta_jcs FROM breaker_events
                     WHERE scope_id = ?1 AND kind = 'RollingCleanRate'
                     ORDER BY seq DESC LIMIT ?2",
                )
                .map_err(|e| KernelError::Storage(format!("prepare clean window: {e}")))?;
            stmt.query_map(
                params![
                    scope,
                    i64::from(self.breaker_cfg.rolling_window_n.saturating_sub(1))
                ],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("query clean window: {e}")))?
            .filter_map(Result::ok)
            .collect()
        };

        let mut total = 1u32;
        let mut clean_count = u32::from(clean);
        for d in past {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&d) {
                if val
                    .get("operator_reset")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    break;
                }
                if let Some(c) = val.get("clean").and_then(serde_json::Value::as_bool) {
                    total += 1;
                    if c {
                        clean_count += 1;
                    }
                }
            }
        }
        let rate = f64::from(clean_count) / f64::from(total);
        let status = if already_open
            || (total >= self.breaker_cfg.rolling_min_samples
                && rate < self.breaker_cfg.rolling_clean_rate_min)
        {
            BreakerStatus::Open
        } else {
            BreakerStatus::Closed
        };
        let state = Self::append_breaker_event(
            &tx,
            &scope,
            BreakerKind::RollingCleanRate,
            status,
            rate,
            self.breaker_cfg.rolling_clean_rate_min,
            total,
            json!({"clean": clean}),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit record_task_outcome tx: {e}")))?;
        Ok(state)
    }

    fn operator_reset(
        &self,
        scope_id: &str,
        kind: BreakerKind,
        actor: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<BreakerState, KernelError> {
        require_clean_text("scope_id", scope_id)?;
        require_clean_text("actor", actor)?;
        require_clean_text("reason", reason)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin operator_reset tx: {e}")))?;
        let threshold = match kind {
            BreakerKind::AttemptCap => f64::from(self.breaker_cfg.attempt_cap),
            BreakerKind::TaskUsdCap => self.breaker_cfg.task_usd_cap.0 as f64,
            BreakerKind::CampaignUsdCap => self.breaker_cfg.campaign_usd_cap.0 as f64,
            BreakerKind::SystemicFaultStreak => f64::from(self.breaker_cfg.systemic_fault_streak),
            BreakerKind::RollingCleanRate => self.breaker_cfg.rolling_clean_rate_min,
        };
        let state = Self::append_breaker_event(
            &tx,
            scope_id,
            kind,
            BreakerStatus::Closed,
            0.0,
            threshold,
            0,
            json!({"operator_reset": true, "actor": actor, "reason": reason}),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit operator_reset tx: {e}")))?;
        Ok(state)
    }
}

fn bytes_to_uuid(raw: &[u8]) -> Result<Uuid, KernelError> {
    Uuid::from_slice(raw).map_err(|e| KernelError::Storage(format!("invalid uuid blob: {e}")))
}

fn bytes_to_32(raw: &[u8]) -> Result<[u8; 32], KernelError> {
    raw.try_into()
        .map_err(|_| KernelError::Storage("expected 32-byte blob".into()))
}

fn parse_breaker_status(s: &str) -> Result<BreakerStatus, KernelError> {
    match s {
        "Closed" => Ok(BreakerStatus::Closed),
        "Open" => Ok(BreakerStatus::Open),
        "HalfOpen" => Ok(BreakerStatus::HalfOpen),
        other => Err(KernelError::Storage(format!(
            "unknown BreakerStatus `{other}`"
        ))),
    }
}

fn audit_category_name(cat: AuditCategory) -> &'static str {
    match cat {
        AuditCategory::TaskLifecycle => "TaskLifecycle",
        AuditCategory::LeaseEvent => "LeaseEvent",
        AuditCategory::CheckpointEvent => "CheckpointEvent",
        AuditCategory::BreakerEvent => "BreakerEvent",
        AuditCategory::OracleReceipt => "OracleReceipt",
        AuditCategory::PolicyDecision => "PolicyDecision",
        AuditCategory::InboxEvent => "InboxEvent",
        AuditCategory::WorkerHealth => "WorkerHealth",
        AuditCategory::OperatorOverride => "OperatorOverride",
        AuditCategory::ConfigDrift => "ConfigDrift",
        AuditCategory::Attestation => "Attestation",
        AuditCategory::Tombstone => "Tombstone",
        AuditCategory::BlobTransfer => "BlobTransfer",
        AuditCategory::PluginEvent => "PluginEvent",
        AuditCategory::OfflineTransfer => "OfflineTransfer",
        AuditCategory::ProximityDtn => "ProximityDtn",
        AuditCategory::MeshEvent => "MeshEvent",
        AuditCategory::ProtectedHumanSave => "ProtectedHumanSave",
        AuditCategory::IdentityEvent => "IdentityEvent",
    }
}

fn parse_audit_category(s: &str) -> Result<AuditCategory, KernelError> {
    match s {
        "TaskLifecycle" => Ok(AuditCategory::TaskLifecycle),
        "LeaseEvent" => Ok(AuditCategory::LeaseEvent),
        "CheckpointEvent" => Ok(AuditCategory::CheckpointEvent),
        "BreakerEvent" => Ok(AuditCategory::BreakerEvent),
        "OracleReceipt" => Ok(AuditCategory::OracleReceipt),
        "PolicyDecision" => Ok(AuditCategory::PolicyDecision),
        "InboxEvent" => Ok(AuditCategory::InboxEvent),
        "WorkerHealth" => Ok(AuditCategory::WorkerHealth),
        "OperatorOverride" => Ok(AuditCategory::OperatorOverride),
        "ConfigDrift" => Ok(AuditCategory::ConfigDrift),
        "Attestation" => Ok(AuditCategory::Attestation),
        "Tombstone" => Ok(AuditCategory::Tombstone),
        "BlobTransfer" => Ok(AuditCategory::BlobTransfer),
        "PluginEvent" => Ok(AuditCategory::PluginEvent),
        "OfflineTransfer" => Ok(AuditCategory::OfflineTransfer),
        "ProximityDtn" => Ok(AuditCategory::ProximityDtn),
        "MeshEvent" => Ok(AuditCategory::MeshEvent),
        "ProtectedHumanSave" => Ok(AuditCategory::ProtectedHumanSave),
        "IdentityEvent" => Ok(AuditCategory::IdentityEvent),
        other => Err(KernelError::Storage(format!(
            "unknown AuditCategory `{other}`"
        ))),
    }
}

#[cfg(test)]
mod finops_ext_tests {
    use super::*;
    use srx_kernel::{FinOpsBucket, FinOpsExtV1};
    use std::collections::BTreeMap;

    #[test]
    fn append_compute_receipt_validates_finops_ext_jcs_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("srx-store-finops-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir)?;
        let db_path = dir.join("srx-audit.db");
        let audit = AuditStore::open(&db_path, BreakerConfig::default())?;

        let mut billing_tags = BTreeMap::new();
        billing_tags.insert("team".to_owned(), "platform".to_owned());
        let finops = FinOpsExtV1 {
            schema_ver: srx_kernel::FINOPS_EXT_SCHEMA_VER,
            bucket: FinOpsBucket::Llm,
            estimated: false,
            cost_center: Some("eng-101".to_owned()),
            pricing_rev: Some("a".repeat(64)),
            route_attestation_sha256: Some("b".repeat(64)),
            spend_lease_id: Some("01950000-0000-7000-8000-000000000001".to_owned()),
            traceparent: Some("00-01010101010101010101010101010101-0a0b0c0d0e0f1011-01".to_owned()),
            billing_tags,
        };
        let valid_ext = finops.merge_into_ext_jcs(r#"{"mesh_hop":{"hops":1}}"#)?;

        let valid_row = ComputeReceiptRow {
            receipt_id: [10u8; 16],
            idempotency_key: [11u8; 16],
            request_digest: [12u8; 32],
            change_id: [13u8; 16],
            target_id: "llama-server".into(),
            input_digest: [14u8; 32],
            duration_ms: 42,
            llm_ms: 40,
            cost_micro_usd: 100,
            ext_jcs: valid_ext,
            created_ns: 500,
        };
        let seq = audit.append_compute_receipt(&valid_row)?;
        assert_eq!(seq, 1);

        let export = audit.export_verified(&AuditExportQuery {
            tables: vec![AuditTable::ComputeReceipts],
            since_seq: 0,
            until_seq: None,
            change_id_hex: None,
            max_rows: 10,
        })?;
        assert_eq!(export.rows.len(), 1);
        let rec_ext = export.rows[0].record["ext_jcs"]
            .as_str()
            .ok_or("ext_jcs must be a string")?;
        assert_eq!(FinOpsExtV1::extract_from_ext_jcs(rec_ext)?, Some(finops));

        let invalid_row = ComputeReceiptRow {
            receipt_id: [20u8; 16],
            idempotency_key: [21u8; 16],
            ext_jcs: r#"{"srx_finops_v1":{"schema_ver":1,"bucket":"llm","estimated":false,"extra":true}}"#.into(),
            ..valid_row.clone()
        };
        assert!(audit.append_compute_receipt(&invalid_row).is_err());

        let overflow_row = ComputeReceiptRow {
            receipt_id: [30u8; 16],
            idempotency_key: [31u8; 16],
            ext_jcs: format!(r#"{{"pad":"{}"}}"#, "x".repeat(MAX_AUDIT_EXT_JCS_BYTES)),
            ..valid_row.clone()
        };
        assert!(audit.append_compute_receipt(&overflow_row).is_err());

        // u64 values above i64::MAX must fail closed rather than clamping in SQL and breaking hash chain.
        let bad_duration = ComputeReceiptRow {
            receipt_id: [32u8; 16],
            idempotency_key: [33u8; 16],
            duration_ms: (i64::MAX as u64) + 1,
            ..valid_row.clone()
        };
        assert!(audit.append_compute_receipt(&bad_duration).is_err());

        let bad_target = ComputeReceiptRow {
            receipt_id: [34u8; 16],
            idempotency_key: [35u8; 16],
            target_id: "bad\u{202E}target".into(),
            ..valid_row
        };
        assert!(audit.append_compute_receipt(&bad_target).is_err());

        // Chain remains intact after rejected rows.
        assert!(
            audit
                .verify_table_chain(AuditTable::ComputeReceipts)
                .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
