//! Single-writer `srx-kernel.db` store implementing DAG, leases, ports, checkpoints, and `plan_exec_links`.

use crate::audit_db::{MAX_AUDIT_PAYLOAD_BYTES, require_clean_text};
use crate::ddl::{
    DbCustodyLock, KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V1_USER_VERSION, KERNEL_V2_DDL,
    KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL, KERNEL_V2_USER_VERSION, KERNEL_V3_DDL,
    KERNEL_V3_USER_VERSION, KERNEL_V4_DDL, KERNEL_V4_USER_VERSION, KERNEL_V5_DDL,
    KERNEL_V5_USER_VERSION, KERNEL_V6_DDL, KERNEL_V6_USER_VERSION, KERNEL_V7_DDL,
    KERNEL_V7_USER_VERSION, KERNEL_V8_DDL, KERNEL_V8_USER_VERSION, KERNEL_V9_DDL,
    KERNEL_V9_USER_VERSION, KERNEL_V10_DDL, KERNEL_V10_USER_VERSION, KERNEL_V11_DDL,
    KERNEL_V11_USER_VERSION, KERNEL_V12_DDL, KERNEL_V12_USER_VERSION, KERNEL_V13_DDL,
    KERNEL_V13_USER_VERSION, apply_pragmas, is_invisible_format, open_db_nofollow,
    prepare_db_and_sidecars_0600, verify_sidecars_0600_lstat,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::json;
use srx_kernel::{
    AuditOutboxEntry, ByteOffset, CampaignId, ChangeId, CheckpointCoordinator, CheckpointId,
    CheckpointPhase, ConflictPolicy, ContentDigest, DagEdge, DagNode, DagStore, EdgeKind,
    EffectClass, GcReport, Generation, HolisticCheckpoint, IdempotencyKey, IdempotencyOutcome,
    KernelError, LeaseId, LeaseOrigin, LeaseRecord, LeaseState, MAX_SYNC_QUEUE_LIST_LIMIT,
    MicroUsd, NodeKind, NodeState, Oid, OutboxSeq, PluginFaultRecord, PortLease, PortLeaseRegistry,
    PressureLevel, RepoHashAlgo, ResourceGrant, ResourceLeaseBroker, ResourcePriority,
    ResourceRequest, ReworkPolicy, Sha256Digest, SlotDecision, SyncQueueEnqueueOutcome,
    SyncQueueEntry, SyncQueueState, SyncQueueStore, TaskId, TaskLeaseStore, TaskSubmission,
    WORKER_ID_UI_EFFECTS, WorkerHealth, WorkerId, WorkerState, advance_loop_generation,
    apply_plugin_fault, apply_worker_crash, conflict_policy_as_str, has_cycle,
    parse_conflict_policy, to_jcs, validate_plugin_transition, validate_sync_queue_entry,
    validate_workspace_env_ref,
};
use srx_kernel::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    PlanItemId, PlanOverlayMismatch, PluginCrlState, PluginLifecycleState,
    PluginRevocationTargetKind, TrustRank,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const AGED_BATCH_PROMOTE_NS: i64 = 30_000_000_000;
/// Minimum hold duration (`24 h`) before a migration backup may be deleted.
pub const MIGRATION_BACKUP_HOLD_NS: i64 = 24 * 60 * 60 * 1_000_000_000;
/// TTL (`24 h`) before unlocked `.staging/` subdirectories are swept by `run_orphan_gc`.
pub const STAGING_ORPHAN_TTL_NS: i64 = 24 * 60 * 60 * 1_000_000_000;
const MIGRATION_BACKUP_PATH_KEY: &str = "migration_backup_path";
const MIGRATION_COMPLETED_NS_KEY: &str = "migration_completed_ns";
const MAX_AUTOMATION_PROMPT_BYTES: usize = 16 * 1024;
const MAX_LOOP_SNAPSHOT_BYTES: usize = 256 * 1024;
const MAX_USAGE_SUMMARY_DB_BYTES: usize = 4 * 1024;

/// Advisory TTL-leased edit intent row (`file_edit_intents`, `user_version = 2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEditIntentRecord {
    pub intent_id: Uuid,
    pub worktree_id: [u8; 16],
    pub rel_path: String,
    pub holder_session_id: [u8; 16],
    pub intent_kind: String,
    pub expires_ns: i64,
    pub created_ns: i64,
}

/// Persisted local automation row (`local_automations`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAutomationRecord {
    pub automation_id: [u8; 16],
    pub repo_root: String,
    pub cron_expr: String,
    pub prompt_text: String,
    pub autonomy_mode: i64,
    pub egress_tier: i64,
    pub enabled: bool,
    pub last_run_ns: Option<i64>,
    pub created_ns: i64,
}

/// Persisted self-hosted bot trigger row (`bot_triggers`, `user_version = 2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotTriggerRecord {
    pub trigger_id: Uuid,
    pub bot_id: String,
    pub source_kind: String,
    pub filter_expr: String,
    pub autonomy_mode: i64,
    pub enabled: bool,
    pub created_ns: i64,
}

/// Persisted bot `SOUL.md`/`MEMORY.md` index row (`bot_memory_index`, `user_version = 2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotMemoryIndexRecord {
    pub entry_id: Uuid,
    pub bot_id: String,
    pub file_path: String,
    pub trust_rank: u8,
    pub content_sha256: [u8; 32],
    pub updated_ns: i64,
}

/// Persisted unified `/loop` driver snapshot row (`unified_loop_runs`, `user_version = 2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedLoopRunRecord {
    pub task_key: String,
    pub snapshot_json: String,
    pub generation: u32,
    pub terminal: bool,
    pub updated_ns: i64,
}

/// Redacted local usage event row (`local_usage_events`, `user_version = 2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalUsageEventRecord {
    pub event_id: Uuid,
    pub source_tool: String,
    pub session_key: String,
    pub model_id: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub estimated_usd_micros: u64,
    pub redacted_summary: String,
    pub recorded_ns: i64,
}

/// Persisted remote compute cache ledger row (`cache_ledger`, `user_version = 4`, `FF-120`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheLedgerRecord {
    pub target_id: String,
    pub cache_key: String,
    pub owner_marker: String,
    pub bytes: u64,
    pub last_used_ns: i64,
}

/// Persisted cloud VM lease row (`cloud_leases`, `user_version = 4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudLeaseRecord {
    pub lease_id: Uuid,
    pub client_token: String,
    pub provider: String,
    pub instance_id: Option<String>,
    pub region: String,
    pub spend_cap_micro_usd: u64,
    pub state: String,
    pub reap_attempts: u32,
    pub started_ns: i64,
    pub expires_ns: i64,
}

/// Persisted debugger hypothesis row (`debug_hypotheses`, `user_version = 4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugHypothesisRecord {
    pub hypothesis_id: Uuid,
    pub session_id: Uuid,
    pub statement: String,
    pub status: String,
    pub updated_ns: i64,
}

/// Persisted debugger probe row (`debug_probes`, `user_version = 4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugProbeRecord {
    pub probe_id: Uuid,
    pub session_id: Uuid,
    pub file_id: String,
    pub line_no: u32,
    pub is_source_marker: bool,
    pub marker_digest: Option<[u8; 32]>,
    pub removed: bool,
    pub created_ns: i64,
}

/// Durable manifest linking an imported multi-CLI transcript CAS blob (`FF-005`, `trust_rank = 0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedTranscriptManifestRecord {
    pub manifest_id: Uuid,
    pub source_tool: String,
    pub cas_digest: ContentDigest,
    pub trust_rank: TrustRank,
    pub imported_ns: i64,
}

/// Aggregated usage totals per `(source_tool, model_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalUsageTotals {
    pub source_tool: String,
    pub model_id: String,
    pub event_count: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub estimated_usd_micros: u64,
}

/// Active or released CoW worktree lease row (`worktree_leases`, `user_version = 13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeLeaseRow {
    pub lease_id: [u8; 16],
    pub pid: u32,
    pub start_time_ns: u64,
    pub worktree_path: String,
    pub created_ns: i64,
    pub released_ns: Option<i64>,
}

/// Summary returned by [`KernelStore::reap_dead_worktree_leases`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WorktreeReapReport {
    pub inspected: usize,
    pub reaped_lease_ids: Vec<[u8; 16]>,
    pub reaped_paths: Vec<String>,
}

fn validate_worktree_lease_path(path: &str) -> Result<(), KernelError> {
    if path.trim().is_empty()
        || path.len() > 4_096
        || path
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(KernelError::Storage(
            "worktree_path must be 1..=4096 bytes and free of control or BiDi chars".to_owned(),
        ));
    }
    let parsed = Path::new(path);
    if !parsed.is_absolute()
        || parsed
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(KernelError::Storage(
            "worktree_path must be absolute and free of '..' segments".to_owned(),
        ));
    }
    Ok(())
}

/// Attempts an OS Copy-on-Write file clone of `db_path` to `backup_path` after WAL truncation.
/// Returns `false` when CoW cloning is unavailable so the caller falls back to `VACUUM INTO`.
fn try_cow_clone_pre_ddl_backup(conn: &Connection, db_path: &Path, backup_path: &Path) -> bool {
    let checkpoint_ok = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
        r.get::<_, i64>(0)
    });
    if !matches!(checkpoint_ok, Ok(0)) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(db_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("/bin/cp")
        .args(["-c", "-P", "--"])
        .arg(db_path)
        .arg(backup_path)
        .status();
    #[cfg(target_os = "linux")]
    let status = std::process::Command::new("cp")
        .args(["--reflink=always", "-P", "--"])
        .arg(db_path)
        .arg(backup_path)
        .status();
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let status: std::io::Result<std::process::ExitStatus> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "CoW clone unsupported on this OS",
    ));
    match status {
        Ok(s) if s.success() => true,
        _ => {
            let _ = std::fs::remove_file(backup_path);
            false
        }
    }
}

/// Computes the canonical pre-DDL backup path for `db_path` before migrating to `target_version`.
pub fn migration_backup_path_for(db_path: &Path, target_version: u32) -> PathBuf {
    let mut os: OsString = db_path.as_os_str().to_owned();
    os.push(format!(".pre-v{target_version}.bak"));
    PathBuf::from(os)
}

/// Computes the canonical `VACUUM INTO` backup path for `db_path` before migrating to `KERNEL_SCHEMA_VERSION`.
pub fn migration_backup_path(db_path: &Path) -> PathBuf {
    migration_backup_path_for(db_path, KERNEL_SCHEMA_VERSION)
}

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

fn canonical_backup_path_for(db_path: &Path, target_version: u32) -> PathBuf {
    let raw_backup = migration_backup_path_for(db_path, target_version);
    match (raw_backup.parent(), raw_backup.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                canon_parent.join(name)
            } else {
                raw_backup
            }
        }
        _ => raw_backup,
    }
}

fn parse_backup_target_version(file_name: &str) -> Option<u32> {
    let (_, rest) = file_name.rsplit_once(".pre-v")?;
    let ver_str = rest.strip_suffix(".bak")?;
    let ver = ver_str.parse::<u32>().ok()?;
    (2..=KERNEL_SCHEMA_VERSION).contains(&ver).then_some(ver)
}

fn validate_migration_backup_path(
    path: &Path,
    expected_db_path: Option<&Path>,
) -> Result<(), KernelError> {
    if path.as_os_str().is_empty()
        || path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(KernelError::Storage(
            "migration backup path is empty, contains control/BiDi chars, or traverses '..'"
                .to_owned(),
        ));
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(KernelError::Storage(
            "migration backup path has invalid filename".to_owned(),
        ));
    };
    let Some(target_ver) = parse_backup_target_version(file_name) else {
        return Err(KernelError::Storage(format!(
            "migration backup filename must end with '.pre-vN.bak' (2..={KERNEL_SCHEMA_VERSION})"
        )));
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(parent_meta) = std::fs::symlink_metadata(parent)
        && (parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir())
    {
        // Allow OS root symlinked temp directories (e.g., macOS `/var -> /private/var`)
        // only when canonicalizing matches the expected backup path below.
        if expected_db_path.is_none() {
            return Err(KernelError::Storage(
                "migration backup parent must be a real directory".to_owned(),
            ));
        }
    }
    if let Some(db) = expected_db_path {
        let raw_expected = migration_backup_path_for(db, target_ver);
        let canon_expected = canonical_backup_path_for(db, target_ver);
        if path != raw_expected && path != canon_expected {
            return Err(KernelError::Storage(format!(
                "refusing unexpected migration backup path '{}'",
                path.display()
            )));
        }
    }
    Ok(())
}

fn validate_clean_field(field: &str, value: &str, max_bytes: usize) -> Result<(), KernelError> {
    if value
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
        || value.trim().is_empty()
        || value.len() > max_bytes
    {
        return Err(KernelError::Storage(format!(
            "{field} must be 1..={max_bytes} bytes and free of control or BiDi chars"
        )));
    }
    Ok(())
}

/// Rejects an `audit_outbox` row that `srx-audit.db` would refuse at mirror time.
/// Applies the same `actor` and `payload_jcs` rules as `AuditStore::append_event_with_ext`.
fn validate_outbox_entry(actor: &str, payload_jcs: &str) -> Result<(), KernelError> {
    require_clean_text("actor", actor)?;
    if payload_jcs.len() > MAX_AUDIT_PAYLOAD_BYTES {
        return Err(KernelError::Storage(format!(
            "audit payload_jcs exceeds {MAX_AUDIT_PAYLOAD_BYTES} bytes"
        )));
    }
    Ok(())
}

fn validate_rel_intent_path(rel_path: &str) -> Result<(), KernelError> {
    if rel_path
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
        || rel_path.trim().is_empty()
        || rel_path.len() > 1_024
        || rel_path.contains(':')
        || rel_path.contains('\\')
    {
        return Err(KernelError::Storage(
            "file_edit_intents rel_path must be non-empty, <= 1024 bytes, and free of ':', '\\', control, or BiDi chars".to_owned(),
        ));
    }
    if rel_path.starts_with('/') {
        return Err(KernelError::Storage(
            "file_edit_intents rel_path must be relative".to_owned(),
        ));
    }
    if rel_path.split('/').any(|seg| {
        seg.is_empty() || seg == ".." || (seg != "." && (seg.ends_with('.') || seg.ends_with(' ')))
    }) {
        return Err(KernelError::Storage(
            "file_edit_intents rel_path contains unsafe segment".to_owned(),
        ));
    }
    Ok(())
}

/// Retention TTL (`7 d`) for `cas_pins` owned by `'hyperplan_run'`.
pub const HYPERPLAN_CAS_PIN_TTL_NS: i64 = 7 * 24 * 60 * 60 * 1_000_000_000;

/// Active row projected from `resource_grants`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceGrantRow {
    pub grant_id: Uuid,
    pub holder_id: Uuid,
    pub effective_priority: u8,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub codec_slots: u64,
    pub expires_ns: i64,
}

/// Active or historical row linking a durable `plan/` item to an execution task and run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanExecLinkRecord {
    pub plan_item_id: PlanItemId,
    pub workspace_id: [u8; 16],
    pub campaign_id: CampaignId,
    pub task_id: TaskId,
    pub run_id: Uuid,
    pub frontmatter_sha256: Sha256Digest,
    pub content_blake3: ContentDigest,
    pub link_state: String,
    pub linked_ns: i64,
}

/// Single-writer SQLite adapter for `srx-kernel.db`.
pub struct KernelStore {
    pub(crate) conn: Mutex<Connection>,
    db_path: Option<PathBuf>,
    /// Usable host memory budget in bytes (`0` = fail-closed default until probed).
    host_budget_bytes: AtomicU64,
    // Keep last so Rust drops `Connection` before releasing `<db_path>.lock`.
    _custody_lock: Option<DbCustodyLock>,
}

fn system_now_ns() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_nanos()).unwrap_or(i64::MAX)
}

impl KernelStore {
    /// Opens or initializes an on-disk `srx-kernel.db` file with `WAL` and `STRICT` tables.
    pub fn open(path: &Path) -> Result<Self, KernelError> {
        Self::open_at(path, system_now_ns())
    }

    /// Opens or initializes an on-disk `srx-kernel.db` file using `now_ns` for migration backfill.
    pub fn open_at(path: &Path, now_ns: i64) -> Result<Self, KernelError> {
        let custody_lock = DbCustodyLock::acquire(path)?;
        prepare_db_and_sidecars_0600(path)?;
        let conn = open_db_nofollow(path)?;
        Self::init(conn, false, Some(path), now_ns, Some(custody_lock))
    }

    /// Opens an in-memory `srx-kernel.db` instance for unit and integration tests.
    pub fn open_in_memory() -> Result<Self, KernelError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| KernelError::Storage(format!("open memory kernel db failed: {e}")))?;
        Self::init(conn, true, None, system_now_ns(), None)
    }

    /// Updates the usable host memory budget enforced by [`ResourceLeaseBroker::request_slot`].
    pub fn set_host_budget_bytes(&self, usable_bytes: u64) {
        self.host_budget_bytes
            .store(usable_bytes, Ordering::Release);
    }

    fn init(
        conn: Connection,
        is_memory: bool,
        db_path: Option<&Path>,
        now_ns: i64,
        custody_lock: Option<DbCustodyLock>,
    ) -> Result<Self, KernelError> {
        apply_pragmas(&conn, 6144, is_memory)?;
        let current_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if current_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported future user_version {current_ver} (max {KERNEL_SCHEMA_VERSION})"
            )));
        }
        if current_ver < KERNEL_SCHEMA_VERSION {
            let mut backup_path_created: Option<PathBuf> = None;
            if current_ver > 0
                && let Some(path) = db_path
            {
                let backup_path = canonical_backup_path_for(path, KERNEL_SCHEMA_VERSION);
                if let Ok(meta) = std::fs::symlink_metadata(&backup_path) {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(KernelError::Storage(format!(
                            "migration backup path is symlink or non-file: {}",
                            backup_path.display()
                        )));
                    }
                    std::fs::remove_file(&backup_path).map_err(|e| {
                        KernelError::Storage(format!(
                            "remove stale migration backup {} failed: {e}",
                            backup_path.display()
                        ))
                    })?;
                }
                if !try_cow_clone_pre_ddl_backup(&conn, path, &backup_path) {
                    let backup_str = backup_path.to_str().ok_or_else(|| {
                        KernelError::Storage("migration backup path must be valid UTF-8".to_owned())
                    })?;
                    conn.execute("VACUUM INTO ?1", params![backup_str])
                        .map_err(|e| {
                            KernelError::Storage(format!(
                                "VACUUM INTO backup {} failed: {e}",
                                backup_path.display()
                            ))
                        })?;
                }
                #[cfg(unix)]
                {
                    use std::fs::OpenOptions;
                    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                    let bfile = OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                        .open(&backup_path)
                        .map_err(|e| {
                            KernelError::Storage(format!(
                                "open backup {} nofollow failed: {e}",
                                backup_path.display()
                            ))
                        })?;
                    let bmeta = bfile.metadata().map_err(|e| {
                        KernelError::Storage(format!(
                            "stat backup {} failed: {e}",
                            backup_path.display()
                        ))
                    })?;
                    if !bmeta.file_type().is_file() {
                        return Err(KernelError::Storage(format!(
                            "migration backup {} is not a regular file",
                            backup_path.display()
                        )));
                    }
                    bfile
                        .set_permissions(std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| {
                            KernelError::Storage(format!(
                                "set_permissions 0600 on backup {} failed: {e}",
                                backup_path.display()
                            ))
                        })?;
                }
                backup_path_created = Some(backup_path);
            }

            let restore_backup = |conn: Connection,
                                  backup_path_created: Option<PathBuf>,
                                  err: KernelError|
             -> Result<Self, KernelError> {
                let _ = conn.execute_batch("ROLLBACK;");
                drop(conn);
                if let (Some(path), Some(backup_path)) = (db_path, backup_path_created)
                    && std::fs::symlink_metadata(&backup_path)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    let _ = std::fs::remove_file(sidecar_path(path, "-wal"));
                    let _ = std::fs::remove_file(sidecar_path(path, "-shm"));
                    std::fs::rename(&backup_path, path).map_err(|re| {
                        KernelError::Storage(format!(
                            "migration failed ({err}) and backup restore failed: {re}"
                        ))
                    })?;
                }
                Err(err)
            };

            if current_ver == 0 {
                if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                    return restore_backup(
                        conn,
                        backup_path_created,
                        KernelError::Storage(format!("kernel init begin failed: {e}")),
                    );
                }
                let result = (|| -> Result<(), KernelError> {
                    let live_ver: u32 = conn
                        .pragma_query_value(None, "user_version", |row| row.get(0))
                        .map_err(|e| {
                            KernelError::Storage(format!("read user_version failed: {e}"))
                        })?;
                    if live_ver > KERNEL_SCHEMA_VERSION {
                        return Err(KernelError::Storage(format!(
                            "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                        )));
                    }
                    if live_ver == 0 {
                        conn.execute_batch(&format!(
                            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n{KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n{KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n{KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\nPRAGMA user_version = {KERNEL_SCHEMA_VERSION};"
                        ))
                        .map_err(|e| {
                            KernelError::Storage(format!("kernel v13 init failed: {e}"))
                        })?;
                    }
                    Ok(())
                })();
                match result {
                    Ok(()) => {
                        if let Err(e) = conn.execute_batch("COMMIT;") {
                            return restore_backup(
                                conn,
                                backup_path_created,
                                KernelError::Storage(format!("kernel init commit failed: {e}")),
                            );
                        }
                    }
                    Err(e) => return restore_backup(conn, backup_path_created, e),
                }
            } else {
                // Apply one transaction per version bump (`specs/kernel.md` Section 3.10).
                if current_ver == KERNEL_V1_USER_VERSION {
                    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                        return restore_backup(
                            conn,
                            backup_path_created,
                            KernelError::Storage(format!("kernel v1->v2 begin failed: {e}")),
                        );
                    }
                    let result = (|| -> Result<(), KernelError> {
                        let live_ver: u32 = conn
                            .pragma_query_value(None, "user_version", |row| row.get(0))
                            .map_err(|e| {
                                KernelError::Storage(format!("read user_version failed: {e}"))
                            })?;
                        if live_ver > KERNEL_SCHEMA_VERSION {
                            return Err(KernelError::Storage(format!(
                                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                            )));
                        }
                        if live_ver == KERNEL_V1_USER_VERSION {
                            conn.execute_batch(KERNEL_V2_DDL).map_err(|e| {
                                KernelError::Storage(format!("kernel v1->v2 alter failed: {e}"))
                            })?;
                            conn.execute(
                                "UPDATE resource_grants SET granted_ns = ?1",
                                params![now_ns],
                            )
                            .map_err(|e| {
                                KernelError::Storage(format!(
                                    "kernel v1->v2 backfill granted_ns: {e}"
                                ))
                            })?;
                            conn.execute(
                                "UPDATE resource_grants SET state = 'Released' WHERE expires_ns <= ?1",
                                params![now_ns],
                            )
                            .map_err(|e| {
                                KernelError::Storage(format!(
                                    "kernel v1->v2 backfill expired: {e}"
                                ))
                            })?;
                            conn.execute(
                                "UPDATE resource_grants SET state = 'Revoking'
                                 WHERE state = 'Active' AND soft_unload_sent_ns IS NOT NULL",
                                [],
                            )
                            .map_err(|e| {
                                KernelError::Storage(format!(
                                    "kernel v1->v2 backfill revoking: {e}"
                                ))
                            })?;
                            // Deduplicate heavy GPU rows across both Active and Revoking; keep newest.
                            conn.execute(
                                "UPDATE resource_grants SET state = 'Released'
                                 WHERE grant_id IN (
                                     SELECT grant_id FROM (
                                         SELECT grant_id,
                                                ROW_NUMBER() OVER (ORDER BY expires_ns DESC, grant_id DESC) AS rn
                                         FROM resource_grants
                                         WHERE single_gpu_cap = 1
                                           AND gpu_vram_bytes > 536870912
                                           AND state IN ('Active','Revoking')
                                     ) WHERE rn > 1
                                 )",
                                [],
                            )
                            .map_err(|e| {
                                KernelError::Storage(format!(
                                    "kernel v1->v2 deduplicate heavy gpu: {e}"
                                ))
                            })?;
                            conn.execute_batch(&format!(
                                "{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\nPRAGMA user_version = {KERNEL_V2_USER_VERSION};"
                            ))
                            .map_err(|e| {
                                KernelError::Storage(format!("kernel v1->v2 index failed: {e}"))
                            })?;
                        }
                        Ok(())
                    })();
                    match result {
                        Ok(()) => {
                            if let Err(e) = conn.execute_batch("COMMIT;") {
                                return restore_backup(
                                    conn,
                                    backup_path_created,
                                    KernelError::Storage(format!(
                                        "kernel v1->v2 commit failed: {e}"
                                    )),
                                );
                            }
                        }
                        Err(e) => return restore_backup(conn, backup_path_created, e),
                    }
                }

                let ver_after_v2: u32 =
                    match conn.pragma_query_value(None, "user_version", |row| row.get(0)) {
                        Ok(v) => v,
                        Err(e) => {
                            return restore_backup(
                                conn,
                                backup_path_created,
                                KernelError::Storage(format!("read user_version failed: {e}")),
                            );
                        }
                    };
                if ver_after_v2 == KERNEL_V2_USER_VERSION {
                    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                        return restore_backup(
                            conn,
                            backup_path_created,
                            KernelError::Storage(format!("kernel v2->v3 begin failed: {e}")),
                        );
                    }
                    let result = (|| -> Result<(), KernelError> {
                        let live_ver: u32 = conn
                            .pragma_query_value(None, "user_version", |row| row.get(0))
                            .map_err(|e| {
                                KernelError::Storage(format!("read user_version failed: {e}"))
                            })?;
                        if live_ver > KERNEL_SCHEMA_VERSION {
                            return Err(KernelError::Storage(format!(
                                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                            )));
                        }
                        if live_ver == KERNEL_V2_USER_VERSION {
                            conn.execute_batch(&format!(
                                "{KERNEL_V3_DDL}\nPRAGMA user_version = {KERNEL_V3_USER_VERSION};"
                            ))
                            .map_err(|e| {
                                KernelError::Storage(format!("kernel v2->v3 ddl failed: {e}"))
                            })?;
                            if let Some(ref bpath) = backup_path_created {
                                let bstr = bpath.to_string_lossy().into_owned();
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration backup path: {e}"
                                    ))
                                })?;
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration completed_ns: {e}"
                                    ))
                                })?;
                            }
                        }
                        Ok(())
                    })();
                    match result {
                        Ok(()) => {
                            if let Err(e) = conn.execute_batch("COMMIT;") {
                                return restore_backup(
                                    conn,
                                    backup_path_created,
                                    KernelError::Storage(format!(
                                        "kernel v2->v3 commit failed: {e}"
                                    )),
                                );
                            }
                        }
                        Err(e) => return restore_backup(conn, backup_path_created, e),
                    }
                }

                let ver_after_v3: u32 =
                    match conn.pragma_query_value(None, "user_version", |row| row.get(0)) {
                        Ok(v) => v,
                        Err(e) => {
                            return restore_backup(
                                conn,
                                backup_path_created,
                                KernelError::Storage(format!("read user_version failed: {e}")),
                            );
                        }
                    };
                if ver_after_v3 == KERNEL_V3_USER_VERSION {
                    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                        return restore_backup(
                            conn,
                            backup_path_created,
                            KernelError::Storage(format!("kernel v3->v4 begin failed: {e}")),
                        );
                    }
                    let result = (|| -> Result<(), KernelError> {
                        let live_ver: u32 = conn
                            .pragma_query_value(None, "user_version", |row| row.get(0))
                            .map_err(|e| {
                                KernelError::Storage(format!("read user_version failed: {e}"))
                            })?;
                        if live_ver > KERNEL_SCHEMA_VERSION {
                            return Err(KernelError::Storage(format!(
                                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                            )));
                        }
                        if live_ver == KERNEL_V3_USER_VERSION {
                            conn.execute_batch(&format!(
                                "{KERNEL_V4_DDL}\nPRAGMA user_version = {KERNEL_V4_USER_VERSION};"
                            ))
                            .map_err(|e| {
                                KernelError::Storage(format!("kernel v3->v4 ddl failed: {e}"))
                            })?;
                            if let Some(ref bpath) = backup_path_created {
                                let bstr = bpath.to_string_lossy().into_owned();
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration backup path: {e}"
                                    ))
                                })?;
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration completed_ns: {e}"
                                    ))
                                })?;
                            }
                        }
                        Ok(())
                    })();
                    match result {
                        Ok(()) => {
                            if let Err(e) = conn.execute_batch("COMMIT;") {
                                return restore_backup(
                                    conn,
                                    backup_path_created,
                                    KernelError::Storage(format!(
                                        "kernel v3->v4 commit failed: {e}"
                                    )),
                                );
                            }
                        }
                        Err(e) => return restore_backup(conn, backup_path_created, e),
                    }
                }

                let ver_after_v4: u32 =
                    match conn.pragma_query_value(None, "user_version", |row| row.get(0)) {
                        Ok(v) => v,
                        Err(e) => {
                            return restore_backup(
                                conn,
                                backup_path_created,
                                KernelError::Storage(format!("read user_version failed: {e}")),
                            );
                        }
                    };
                if ver_after_v4 == KERNEL_V4_USER_VERSION {
                    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                        return restore_backup(
                            conn,
                            backup_path_created,
                            KernelError::Storage(format!("kernel v4->v5 begin failed: {e}")),
                        );
                    }
                    let result = (|| -> Result<(), KernelError> {
                        let live_ver: u32 = conn
                            .pragma_query_value(None, "user_version", |row| row.get(0))
                            .map_err(|e| {
                                KernelError::Storage(format!("read user_version failed: {e}"))
                            })?;
                        if live_ver > KERNEL_SCHEMA_VERSION {
                            return Err(KernelError::Storage(format!(
                                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                            )));
                        }
                        if live_ver == KERNEL_V4_USER_VERSION {
                            conn.execute_batch(&format!(
                                "{KERNEL_V5_DDL}\nPRAGMA user_version = {KERNEL_V5_USER_VERSION};"
                            ))
                            .map_err(|e| {
                                KernelError::Storage(format!("kernel v4->v5 ddl failed: {e}"))
                            })?;
                            if let Some(ref bpath) = backup_path_created {
                                let bstr = bpath.to_string_lossy().into_owned();
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration backup path: {e}"
                                    ))
                                })?;
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration completed_ns: {e}"
                                    ))
                                })?;
                            }
                        }
                        Ok(())
                    })();
                    match result {
                        Ok(()) => {
                            if let Err(e) = conn.execute_batch("COMMIT;") {
                                return restore_backup(
                                    conn,
                                    backup_path_created,
                                    KernelError::Storage(format!(
                                        "kernel v4->v5 commit failed: {e}"
                                    )),
                                );
                            }
                        }
                        Err(e) => return restore_backup(conn, backup_path_created, e),
                    }
                }
                let ver_after_v5: u32 =
                    match conn.pragma_query_value(None, "user_version", |row| row.get(0)) {
                        Ok(v) => v,
                        Err(e) => {
                            return restore_backup(
                                conn,
                                backup_path_created,
                                KernelError::Storage(format!("read user_version failed: {e}")),
                            );
                        }
                    };
                if ver_after_v5 == KERNEL_V5_USER_VERSION {
                    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                        return restore_backup(
                            conn,
                            backup_path_created,
                            KernelError::Storage(format!("kernel v5->v6 begin failed: {e}")),
                        );
                    }
                    let result = (|| -> Result<(), KernelError> {
                        let live_ver: u32 = conn
                            .pragma_query_value(None, "user_version", |row| row.get(0))
                            .map_err(|e| {
                                KernelError::Storage(format!("read user_version failed: {e}"))
                            })?;
                        if live_ver > KERNEL_SCHEMA_VERSION {
                            return Err(KernelError::Storage(format!(
                                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                            )));
                        }
                        if live_ver == KERNEL_V5_USER_VERSION {
                            conn.execute_batch(&format!(
                                "{KERNEL_V6_DDL}\nPRAGMA user_version = {KERNEL_V6_USER_VERSION};"
                            ))
                            .map_err(|e| {
                                KernelError::Storage(format!("kernel v5->v6 ddl failed: {e}"))
                            })?;
                            if let Some(ref bpath) = backup_path_created {
                                let bstr = bpath.to_string_lossy().into_owned();
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration backup path: {e}"
                                    ))
                                })?;
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration completed_ns: {e}"
                                    ))
                                })?;
                            }
                        }
                        Ok(())
                    })();
                    match result {
                        Ok(()) => {
                            if let Err(e) = conn.execute_batch("COMMIT;") {
                                return restore_backup(
                                    conn,
                                    backup_path_created,
                                    KernelError::Storage(format!(
                                        "kernel v5->v6 commit failed: {e}"
                                    )),
                                );
                            }
                        }
                        Err(e) => return restore_backup(conn, backup_path_created, e),
                    }
                }
                let ver_after_v6: u32 =
                    match conn.pragma_query_value(None, "user_version", |row| row.get(0)) {
                        Ok(v) => v,
                        Err(e) => {
                            return restore_backup(
                                conn,
                                backup_path_created,
                                KernelError::Storage(format!("read user_version failed: {e}")),
                            );
                        }
                    };
                if ver_after_v6 == KERNEL_V6_USER_VERSION {
                    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                        return restore_backup(
                            conn,
                            backup_path_created,
                            KernelError::Storage(format!("kernel v6->v7 begin failed: {e}")),
                        );
                    }
                    let result = (|| -> Result<(), KernelError> {
                        let live_ver: u32 = conn
                            .pragma_query_value(None, "user_version", |row| row.get(0))
                            .map_err(|e| {
                                KernelError::Storage(format!("read user_version failed: {e}"))
                            })?;
                        if live_ver > KERNEL_SCHEMA_VERSION {
                            return Err(KernelError::Storage(format!(
                                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                            )));
                        }
                        if live_ver == KERNEL_V6_USER_VERSION {
                            conn.execute_batch(&format!(
                                "{KERNEL_V7_DDL}\nPRAGMA user_version = {KERNEL_V7_USER_VERSION};"
                            ))
                            .map_err(|e| {
                                KernelError::Storage(format!("kernel v6->v7 ddl failed: {e}"))
                            })?;
                            if let Some(ref bpath) = backup_path_created {
                                let bstr = bpath.to_string_lossy().into_owned();
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration backup path: {e}"
                                    ))
                                })?;
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration completed_ns: {e}"
                                    ))
                                })?;
                            }
                        }
                        Ok(())
                    })();
                    match result {
                        Ok(()) => {
                            if let Err(e) = conn.execute_batch("COMMIT;") {
                                return restore_backup(
                                    conn,
                                    backup_path_created,
                                    KernelError::Storage(format!(
                                        "kernel v6->v7 commit failed: {e}"
                                    )),
                                );
                            }
                        }
                        Err(e) => return restore_backup(conn, backup_path_created, e),
                    }
                }
                let ver_after_v7: u32 = conn
                    .pragma_query_value(None, "user_version", |row| row.get(0))
                    .map_err(|e| {
                        KernelError::Storage(format!("read user_version after v7 failed: {e}"))
                    })?;
                if ver_after_v7 == KERNEL_V7_USER_VERSION {
                    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                        return restore_backup(
                            conn,
                            backup_path_created,
                            KernelError::Storage(format!("kernel v7->v8 begin failed: {e}")),
                        );
                    }
                    let result = (|| -> Result<(), KernelError> {
                        let live_ver: u32 = conn
                            .pragma_query_value(None, "user_version", |row| row.get(0))
                            .map_err(|e| {
                                KernelError::Storage(format!("read user_version failed: {e}"))
                            })?;
                        if live_ver > KERNEL_SCHEMA_VERSION {
                            return Err(KernelError::Storage(format!(
                                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                            )));
                        }
                        if live_ver == KERNEL_V7_USER_VERSION {
                            conn.execute_batch(&format!(
                                "{KERNEL_V8_DDL}\nPRAGMA user_version = {KERNEL_V8_USER_VERSION};"
                            ))
                            .map_err(|e| {
                                KernelError::Storage(format!("kernel v7->v8 ddl failed: {e}"))
                            })?;
                            if let Some(ref bpath) = backup_path_created {
                                let bstr = bpath.to_string_lossy().into_owned();
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration backup path: {e}"
                                    ))
                                })?;
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration completed_ns: {e}"
                                    ))
                                })?;
                            }
                        }
                        Ok(())
                    })();
                    match result {
                        Ok(()) => {
                            if let Err(e) = conn.execute_batch("COMMIT;") {
                                return restore_backup(
                                    conn,
                                    backup_path_created,
                                    KernelError::Storage(format!(
                                        "kernel v7->v8 commit failed: {e}"
                                    )),
                                );
                            }
                        }
                        Err(e) => return restore_backup(conn, backup_path_created, e),
                    }
                }
                let ver_after_v8: u32 = conn
                    .pragma_query_value(None, "user_version", |row| row.get(0))
                    .map_err(|e| {
                        KernelError::Storage(format!("read user_version after v8 failed: {e}"))
                    })?;
                if ver_after_v8 == KERNEL_V8_USER_VERSION {
                    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                        return restore_backup(
                            conn,
                            backup_path_created,
                            KernelError::Storage(format!("kernel v8->v9 begin failed: {e}")),
                        );
                    }
                    let result = (|| -> Result<(), KernelError> {
                        let live_ver: u32 = conn
                            .pragma_query_value(None, "user_version", |row| row.get(0))
                            .map_err(|e| {
                                KernelError::Storage(format!("read user_version failed: {e}"))
                            })?;
                        if live_ver > KERNEL_SCHEMA_VERSION {
                            return Err(KernelError::Storage(format!(
                                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                            )));
                        }
                        if live_ver == KERNEL_V8_USER_VERSION {
                            conn.execute_batch(&format!(
                                "{KERNEL_V9_DDL}\nPRAGMA user_version = {KERNEL_V9_USER_VERSION};"
                            ))
                            .map_err(|e| {
                                KernelError::Storage(format!("kernel v8->v9 ddl failed: {e}"))
                            })?;
                            if let Some(ref bpath) = backup_path_created {
                                let bstr = bpath.to_string_lossy().into_owned();
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration backup path: {e}"
                                    ))
                                })?;
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration completed_ns: {e}"
                                    ))
                                })?;
                            }
                        }
                        Ok(())
                    })();
                    match result {
                        Ok(()) => {
                            if let Err(e) = conn.execute_batch("COMMIT;") {
                                return restore_backup(
                                    conn,
                                    backup_path_created,
                                    KernelError::Storage(format!(
                                        "kernel v8->v9 commit failed: {e}"
                                    )),
                                );
                            }
                        }
                        Err(e) => return restore_backup(conn, backup_path_created, e),
                    }
                }
                let ver_after_v9: u32 = conn
                    .pragma_query_value(None, "user_version", |row| row.get(0))
                    .map_err(|e| {
                        KernelError::Storage(format!("read user_version after v9 failed: {e}"))
                    })?;
                if ver_after_v9 == KERNEL_V9_USER_VERSION {
                    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                        return restore_backup(
                            conn,
                            backup_path_created,
                            KernelError::Storage(format!("kernel v9->v10 begin failed: {e}")),
                        );
                    }
                    let result = (|| -> Result<(), KernelError> {
                        let live_ver: u32 = conn
                            .pragma_query_value(None, "user_version", |row| row.get(0))
                            .map_err(|e| {
                                KernelError::Storage(format!("read user_version failed: {e}"))
                            })?;
                        if live_ver > KERNEL_SCHEMA_VERSION {
                            return Err(KernelError::Storage(format!(
                                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                            )));
                        }
                        if live_ver == KERNEL_V9_USER_VERSION {
                            conn.execute_batch(&format!(
                                "{KERNEL_V10_DDL}\nPRAGMA user_version = {KERNEL_V10_USER_VERSION};"
                            ))
                            .map_err(|e| {
                                KernelError::Storage(format!("kernel v9->v10 ddl failed: {e}"))
                            })?;
                            if let Some(ref bpath) = backup_path_created {
                                let bstr = bpath.to_string_lossy().into_owned();
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration backup path: {e}"
                                    ))
                                })?;
                                conn.execute(
                                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                                )
                                .map_err(|e| {
                                    KernelError::Storage(format!(
                                        "store migration completed_ns: {e}"
                                    ))
                                })?;
                            }
                        }
                        Ok(())
                    })();
                    match result {
                        Ok(()) => {
                            if let Err(e) = conn.execute_batch("COMMIT;") {
                                return restore_backup(
                                    conn,
                                    backup_path_created,
                                    KernelError::Storage(format!(
                                        "kernel v9->v10 commit failed: {e}"
                                    )),
                                );
                            }
                        }
                        Err(e) => return restore_backup(conn, backup_path_created, e),
                    }
                }
            }
            let ver_after_v10: u32 = conn
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(|e| {
                    KernelError::Storage(format!("read user_version after v10 failed: {e}"))
                })?;
            if ver_after_v10 == KERNEL_V10_USER_VERSION {
                if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                    return restore_backup(
                        conn,
                        backup_path_created,
                        KernelError::Storage(format!("kernel v10->v11 begin failed: {e}")),
                    );
                }
                let result = (|| -> Result<(), KernelError> {
                    let live_ver: u32 = conn
                        .pragma_query_value(None, "user_version", |row| row.get(0))
                        .map_err(|e| {
                            KernelError::Storage(format!("read user_version failed: {e}"))
                        })?;
                    if live_ver > KERNEL_SCHEMA_VERSION {
                        return Err(KernelError::Storage(format!(
                            "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                        )));
                    }
                    if live_ver == KERNEL_V10_USER_VERSION {
                        conn.execute_batch(&format!(
                            "{KERNEL_V11_DDL}\nPRAGMA user_version = {KERNEL_V11_USER_VERSION};"
                        ))
                        .map_err(|e| {
                            KernelError::Storage(format!("kernel v10->v11 ddl failed: {e}"))
                        })?;
                        if let Some(ref bpath) = backup_path_created {
                            let bstr = bpath.to_string_lossy().into_owned();
                            conn.execute(
                                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                params![MIGRATION_BACKUP_PATH_KEY, bstr],
                            )
                            .map_err(|e| {
                                KernelError::Storage(format!("store migration backup path: {e}"))
                            })?;
                            conn.execute(
                                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                            )
                            .map_err(|e| {
                                KernelError::Storage(format!("store migration completed_ns: {e}"))
                            })?;
                        }
                    }
                    Ok(())
                })();
                match result {
                    Ok(()) => {
                        if let Err(e) = conn.execute_batch("COMMIT;") {
                            return restore_backup(
                                conn,
                                backup_path_created,
                                KernelError::Storage(format!("kernel v10->v11 commit failed: {e}")),
                            );
                        }
                    }
                    Err(e) => return restore_backup(conn, backup_path_created, e),
                }
            }
            let ver_after_v11: u32 = conn
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(|e| {
                    KernelError::Storage(format!("read user_version after v11 failed: {e}"))
                })?;
            if ver_after_v11 == KERNEL_V11_USER_VERSION {
                if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                    return restore_backup(
                        conn,
                        backup_path_created,
                        KernelError::Storage(format!("kernel v11->v12 begin failed: {e}")),
                    );
                }
                let result = (|| -> Result<(), KernelError> {
                    let live_ver: u32 = conn
                        .pragma_query_value(None, "user_version", |row| row.get(0))
                        .map_err(|e| {
                            KernelError::Storage(format!("read user_version failed: {e}"))
                        })?;
                    if live_ver > KERNEL_SCHEMA_VERSION {
                        return Err(KernelError::Storage(format!(
                            "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                        )));
                    }
                    if live_ver == KERNEL_V11_USER_VERSION {
                        conn.execute_batch(&format!(
                            "{KERNEL_V12_DDL}\nPRAGMA user_version = {KERNEL_V12_USER_VERSION};"
                        ))
                        .map_err(|e| {
                            KernelError::Storage(format!("kernel v11->v12 ddl failed: {e}"))
                        })?;
                        if let Some(ref bpath) = backup_path_created {
                            let bstr = bpath.to_string_lossy().into_owned();
                            conn.execute(
                                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                params![MIGRATION_BACKUP_PATH_KEY, bstr],
                            )
                            .map_err(|e| {
                                KernelError::Storage(format!("store migration backup path: {e}"))
                            })?;
                            conn.execute(
                                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                            )
                            .map_err(|e| {
                                KernelError::Storage(format!("store migration completed_ns: {e}"))
                            })?;
                        }
                    }
                    Ok(())
                })();
                match result {
                    Ok(()) => {
                        if let Err(e) = conn.execute_batch("COMMIT;") {
                            return restore_backup(
                                conn,
                                backup_path_created,
                                KernelError::Storage(format!("kernel v11->v12 commit failed: {e}")),
                            );
                        }
                    }
                    Err(e) => return restore_backup(conn, backup_path_created, e),
                }
            }
            let ver_after_v12: u32 = conn
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(|e| {
                    KernelError::Storage(format!("read user_version after v12 failed: {e}"))
                })?;
            if ver_after_v12 == KERNEL_V12_USER_VERSION {
                if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                    return restore_backup(
                        conn,
                        backup_path_created,
                        KernelError::Storage(format!("kernel v12->v13 begin failed: {e}")),
                    );
                }
                let result = (|| -> Result<(), KernelError> {
                    let live_ver: u32 = conn
                        .pragma_query_value(None, "user_version", |row| row.get(0))
                        .map_err(|e| {
                            KernelError::Storage(format!("read user_version failed: {e}"))
                        })?;
                    if live_ver > KERNEL_SCHEMA_VERSION {
                        return Err(KernelError::Storage(format!(
                            "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                        )));
                    }
                    if live_ver == KERNEL_V12_USER_VERSION {
                        conn.execute_batch(&format!(
                            "{KERNEL_V13_DDL}\nPRAGMA user_version = {KERNEL_V13_USER_VERSION};"
                        ))
                        .map_err(|e| {
                            KernelError::Storage(format!("kernel v12->v13 ddl failed: {e}"))
                        })?;
                        if let Some(ref bpath) = backup_path_created {
                            let bstr = bpath.to_string_lossy().into_owned();
                            conn.execute(
                                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                params![MIGRATION_BACKUP_PATH_KEY, bstr],
                            )
                            .map_err(|e| {
                                KernelError::Storage(format!("store migration backup path: {e}"))
                            })?;
                            conn.execute(
                                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                                params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                            )
                            .map_err(|e| {
                                KernelError::Storage(format!("store migration completed_ns: {e}"))
                            })?;
                        }
                    }
                    Ok(())
                })();
                match result {
                    Ok(()) => {
                        if let Err(e) = conn.execute_batch("COMMIT;") {
                            return restore_backup(
                                conn,
                                backup_path_created,
                                KernelError::Storage(format!("kernel v12->v13 commit failed: {e}")),
                            );
                        }
                    }
                    Err(e) => return restore_backup(conn, backup_path_created, e),
                }
            }
        }
        // Idempotent additive column upgrade for pre-existing `diff_annotations` tables.
        let _ = conn.execute(
            "ALTER TABLE diff_annotations ADD COLUMN resolved INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0, 1))",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE diff_annotations ADD COLUMN author TEXT NOT NULL DEFAULT 'reviewer'",
            [],
        );
        // Idempotent additive column upgrade for pre-existing `sessions` tables.
        let _ = conn.execute(
            "ALTER TABLE sessions ADD COLUMN title TEXT NOT NULL DEFAULT ''",
            [],
        );
        if !is_memory && let Some(path) = db_path {
            verify_sidecars_0600_lstat(path)?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            db_path: db_path.map(Path::to_path_buf),
            host_budget_bytes: AtomicU64::new(0),
            _custody_lock: custody_lock,
        })
    }

    /// Upserts one LLM credential pool account row (`CMD_LLM_POOL_SYNC`).
    #[allow(clippy::too_many_arguments)]
    pub fn sync_llm_account(
        &self,
        account_id: [u8; 16],
        provider: &str,
        handle_label: &str,
        auth_kind: &str,
        status: &str,
        reason_code: Option<&str>,
        consecutive_faults: u8,
        retry_wall_ms: u64,
        cooldown_until_ns: Option<i64>,
        weight: u32,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let retry_i64 = i64::try_from(retry_wall_ms)
            .map_err(|_| KernelError::Storage("retry_wall_ms exceeds i64".into()))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO llm_accounts (
                account_id, provider, handle_label, auth_kind, token_epoch, status,
                reason_code, consecutive_faults, retry_wall_ms, cooldown_until_ns, weight, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(account_id) DO UPDATE SET
                provider = excluded.provider,
                handle_label = excluded.handle_label,
                auth_kind = excluded.auth_kind,
                status = excluded.status,
                reason_code = excluded.reason_code,
                consecutive_faults = excluded.consecutive_faults,
                retry_wall_ms = excluded.retry_wall_ms,
                cooldown_until_ns = excluded.cooldown_until_ns,
                weight = excluded.weight,
                updated_ns = excluded.updated_ns",
            params![
                account_id.as_slice(),
                provider,
                handle_label,
                auth_kind,
                status,
                reason_code,
                i64::from(consecutive_faults),
                retry_i64,
                cooldown_until_ns,
                i64::from(weight),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("sync_llm_account: {e}")))?;
        Ok(())
    }

    /// Resets one quarantined or cooled-down LLM account back to `healthy`.
    pub fn reset_llm_account(
        &self,
        account_id: [u8; 16],
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE llm_accounts
                 SET status = 'healthy', reason_code = NULL, consecutive_faults = 0,
                     retry_wall_ms = 0, cooldown_until_ns = NULL, updated_ns = ?1
                 WHERE account_id = ?2",
                params![now_ns, account_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("reset_llm_account: {e}")))?;
        Ok(updated > 0)
    }

    /// Atomically advances `llm_accounts.token_epoch` when it matches `expected_epoch`.
    pub fn cas_advance_llm_token_epoch(
        &self,
        account_id: [u8; 16],
        expected_epoch: u64,
        now_ns: i64,
    ) -> Result<Option<u64>, KernelError> {
        let expected_i64 = i64::try_from(expected_epoch)
            .map_err(|_| KernelError::Storage("expected_epoch exceeds i64".into()))?;
        let next_i64 = expected_i64
            .checked_add(1)
            .ok_or_else(|| KernelError::Storage("token_epoch overflow".into()))?;
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE llm_accounts
                 SET token_epoch = ?1, updated_ns = ?2
                 WHERE account_id = ?3 AND token_epoch = ?4",
                params![next_i64, now_ns, account_id.as_slice(), expected_i64],
            )
            .map_err(|e| KernelError::Storage(format!("cas_advance_llm_token_epoch: {e}")))?;
        Ok((changed > 0).then_some(expected_epoch + 1))
    }

    fn opt_u64_to_i64(val: Option<u64>, field: &str) -> Result<Option<i64>, KernelError> {
        match val {
            None => Ok(None),
            Some(v) => i64::try_from(v)
                .map(Some)
                .map_err(|_| KernelError::Storage(format!("{field} exceeds i64"))),
        }
    }

    fn validate_quota_text(
        raw: &str,
        max_len: usize,
        allow_whitespace: bool,
        field: &str,
    ) -> Result<(), KernelError> {
        if raw.is_empty()
            || raw.len() > max_len
            || raw.chars().any(|c| {
                c.is_control() || is_invisible_format(c) || (!allow_whitespace && c.is_whitespace())
            })
        {
            return Err(KernelError::Storage(format!("invalid {field}")));
        }
        Ok(())
    }

    /// Upserts one LLM account row while fencing stale writers against `token_epoch`.
    #[allow(clippy::too_many_arguments)]
    pub fn sync_llm_account_with_epoch(
        &self,
        account_id: [u8; 16],
        provider: &str,
        handle_label: &str,
        auth_kind: &str,
        status: &str,
        reason_code: Option<&str>,
        consecutive_faults: u8,
        retry_wall_ms: u64,
        cooldown_until_ns: Option<i64>,
        weight: u32,
        expected_min_epoch: Option<u64>,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        if account_id == [0u8; 16] {
            return Err(KernelError::Storage("account_id must be non-zero".into()));
        }
        Self::validate_quota_text(provider, 64, false, "provider")?;
        Self::validate_quota_text(handle_label, 128, true, "handle_label")?;
        if !matches!(auth_kind, "static_api_key" | "oauth") {
            return Err(KernelError::Storage("invalid auth_kind".into()));
        }
        if !matches!(
            status,
            "healthy" | "cooldown" | "auth_expired" | "quarantined"
        ) {
            return Err(KernelError::Storage("invalid status".into()));
        }
        if let Some(reason) = reason_code {
            Self::validate_quota_text(reason, 128, true, "reason_code")?;
        }
        let retry_i64 = i64::try_from(retry_wall_ms)
            .map_err(|_| KernelError::Storage("retry_wall_ms exceeds i64".into()))?;
        let min_epoch_i64 = Self::opt_u64_to_i64(expected_min_epoch, "expected_min_epoch")?;
        let conn = self.lock()?;
        let changed = match min_epoch_i64 {
            Some(min_epoch) => conn
                .execute(
                    "INSERT INTO llm_accounts (
                        account_id, provider, handle_label, auth_kind, token_epoch, status,
                        reason_code, consecutive_faults, retry_wall_ms, cooldown_until_ns, weight, updated_ns
                     ) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(account_id) DO UPDATE SET
                        provider = excluded.provider,
                        handle_label = excluded.handle_label,
                        auth_kind = excluded.auth_kind,
                        status = excluded.status,
                        reason_code = excluded.reason_code,
                        consecutive_faults = excluded.consecutive_faults,
                        retry_wall_ms = excluded.retry_wall_ms,
                        cooldown_until_ns = excluded.cooldown_until_ns,
                        weight = excluded.weight,
                        updated_ns = excluded.updated_ns
                     WHERE llm_accounts.token_epoch <= ?12",
                    params![
                        account_id.as_slice(),
                        provider,
                        handle_label,
                        auth_kind,
                        status,
                        reason_code,
                        i64::from(consecutive_faults),
                        retry_i64,
                        cooldown_until_ns,
                        i64::from(weight.max(1)),
                        now_ns,
                        min_epoch,
                    ],
                )
                .map_err(|e| KernelError::Storage(format!("sync_llm_account_with_epoch: {e}")))?,
            None => conn
                .execute(
                    "INSERT INTO llm_accounts (
                        account_id, provider, handle_label, auth_kind, token_epoch, status,
                        reason_code, consecutive_faults, retry_wall_ms, cooldown_until_ns, weight, updated_ns
                     ) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(account_id) DO UPDATE SET
                        provider = excluded.provider,
                        handle_label = excluded.handle_label,
                        auth_kind = excluded.auth_kind,
                        status = excluded.status,
                        reason_code = excluded.reason_code,
                        consecutive_faults = excluded.consecutive_faults,
                        retry_wall_ms = excluded.retry_wall_ms,
                        cooldown_until_ns = excluded.cooldown_until_ns,
                        weight = excluded.weight,
                        updated_ns = excluded.updated_ns",
                    params![
                        account_id.as_slice(),
                        provider,
                        handle_label,
                        auth_kind,
                        status,
                        reason_code,
                        i64::from(consecutive_faults),
                        retry_i64,
                        cooldown_until_ns,
                        i64::from(weight.max(1)),
                        now_ns,
                    ],
                )
                .map_err(|e| KernelError::Storage(format!("sync_llm_account_with_epoch: {e}")))?,
        };
        Ok(changed > 0)
    }

    /// Upserts one `llm_account_quota_state` row when `excluded.pool_epoch >= existing.pool_epoch`.
    pub fn upsert_llm_account_quota_state(
        &self,
        row: &LlmAccountQuotaRow,
    ) -> Result<bool, KernelError> {
        if row.account_id == [0u8; 16] {
            return Err(KernelError::Storage("account_id must be non-zero".into()));
        }
        if !matches!(
            row.window_kind.as_str(),
            "burst" | "rolling_5h" | "rolling_7d" | "rolling_30d"
        ) {
            return Err(KernelError::Storage("invalid window_kind".into()));
        }
        if !matches!(
            row.billing_class.as_str(),
            "local_free" | "quota_pack" | "metered_payg" | "enterprise_zdr"
        ) {
            return Err(KernelError::Storage("invalid billing_class".into()));
        }
        if !matches!(
            row.trust_ring.as_str(),
            "local" | "org_zdr" | "personal" | "mesh"
        ) {
            return Err(KernelError::Storage("invalid trust_ring".into()));
        }
        if !matches!(
            row.source.as_str(),
            "official_header" | "local_ledger" | "reconciled"
        ) {
            return Err(KernelError::Storage("invalid source".into()));
        }
        if let Some(ref reason) = row.reason_code {
            Self::validate_quota_text(reason, 128, true, "reason_code")?;
        }
        let limit_requests_i64 = Self::opt_u64_to_i64(row.limit_requests, "limit_requests")?;
        let remaining_requests_i64 =
            Self::opt_u64_to_i64(row.remaining_requests, "remaining_requests")?;
        let limit_tokens_i64 = Self::opt_u64_to_i64(row.limit_tokens, "limit_tokens")?;
        let remaining_tokens_i64 = Self::opt_u64_to_i64(row.remaining_tokens, "remaining_tokens")?;
        let pool_epoch_i64 = i64::try_from(row.pool_epoch)
            .map_err(|_| KernelError::Storage("pool_epoch exceeds i64".into()))?;
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "INSERT INTO llm_account_quota_state (
                    account_id, window_kind, billing_class, trust_ring, source, draining,
                    limit_requests, remaining_requests, limit_tokens, remaining_tokens,
                    reset_at_ns, reason_code, consecutive_faults, weight, pool_epoch,
                    header_parse_fallbacks, updated_ns
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                 ON CONFLICT(account_id, window_kind) DO UPDATE SET
                    billing_class = excluded.billing_class,
                    trust_ring = excluded.trust_ring,
                    source = excluded.source,
                    draining = excluded.draining,
                    limit_requests = excluded.limit_requests,
                    remaining_requests = excluded.remaining_requests,
                    limit_tokens = excluded.limit_tokens,
                    remaining_tokens = excluded.remaining_tokens,
                    reset_at_ns = excluded.reset_at_ns,
                    reason_code = excluded.reason_code,
                    consecutive_faults = excluded.consecutive_faults,
                    weight = excluded.weight,
                    pool_epoch = excluded.pool_epoch,
                    header_parse_fallbacks = excluded.header_parse_fallbacks,
                    updated_ns = excluded.updated_ns
                 WHERE excluded.pool_epoch >= llm_account_quota_state.pool_epoch",
                params![
                    row.account_id.as_slice(),
                    row.window_kind.as_str(),
                    row.billing_class.as_str(),
                    row.trust_ring.as_str(),
                    row.source.as_str(),
                    i64::from(row.draining),
                    limit_requests_i64,
                    remaining_requests_i64,
                    limit_tokens_i64,
                    remaining_tokens_i64,
                    row.reset_at_ns,
                    row.reason_code.as_deref(),
                    i64::from(row.consecutive_faults),
                    i64::from(row.weight.max(1)),
                    pool_epoch_i64,
                    i64::from(row.header_parse_fallbacks),
                    row.updated_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("upsert_llm_account_quota_state: {e}")))?;
        Ok(changed > 0)
    }

    /// Lists all `llm_account_quota_state` rows ordered by `updated_ns DESC`.
    pub fn list_llm_account_quota_states(&self) -> Result<Vec<LlmAccountQuotaRow>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT account_id, window_kind, billing_class, trust_ring, source, draining,
                        limit_requests, remaining_requests, limit_tokens, remaining_tokens,
                        reset_at_ns, reason_code, consecutive_faults, weight, pool_epoch,
                        header_parse_fallbacks, updated_ns
                 FROM llm_account_quota_state
                 ORDER BY updated_ns DESC, account_id ASC, window_kind ASC",
            )
            .map_err(|e| {
                KernelError::Storage(format!("prepare list_llm_account_quota_states: {e}"))
            })?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, i64>(12)?,
                    r.get::<_, i64>(13)?,
                    r.get::<_, i64>(14)?,
                    r.get::<_, i64>(15)?,
                    r.get::<_, i64>(16)?,
                ))
            })
            .map_err(|e| {
                KernelError::Storage(format!("query list_llm_account_quota_states: {e}"))
            })?;
        let mut out = Vec::new();
        for item in rows {
            let (
                aid,
                window_kind,
                billing_class,
                trust_ring,
                source,
                draining,
                lim_req,
                rem_req,
                lim_tok,
                rem_tok,
                reset_at_ns,
                reason_code,
                faults,
                weight,
                pool_epoch,
                fallbacks,
                updated_ns,
            ) = item.map_err(|e| {
                KernelError::Storage(format!("row list_llm_account_quota_states: {e}"))
            })?;
            out.push(LlmAccountQuotaRow {
                account_id: bytes_to_arr16(&aid)?,
                window_kind,
                billing_class,
                trust_ring,
                source,
                draining: draining != 0,
                limit_requests: lim_req.and_then(|v| u64::try_from(v).ok()),
                remaining_requests: rem_req.and_then(|v| u64::try_from(v).ok()),
                limit_tokens: lim_tok.and_then(|v| u64::try_from(v).ok()),
                remaining_tokens: rem_tok.and_then(|v| u64::try_from(v).ok()),
                reset_at_ns,
                reason_code,
                consecutive_faults: u8::try_from(faults.max(0)).unwrap_or(u8::MAX),
                weight: u32::try_from(weight.max(1)).unwrap_or(1),
                pool_epoch: u64::try_from(pool_epoch.max(0)).unwrap_or(0),
                header_parse_fallbacks: u32::try_from(fallbacks.max(0)).unwrap_or(u32::MAX),
                updated_ns,
            });
        }
        Ok(out)
    }

    /// Joins `llm_accounts` with latest `trust_ring` and `draining` from `llm_account_quota_state`.
    pub fn list_llm_pool_hydration(&self) -> Result<Vec<LlmPoolHydrationRow>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT a.account_id, a.provider, a.handle_label, a.auth_kind, a.token_epoch,
                        a.status, a.reason_code, a.consecutive_faults, a.retry_wall_ms,
                        a.cooldown_until_ns, a.weight, a.updated_ns,
                        (SELECT q.trust_ring
                         FROM llm_account_quota_state q
                         WHERE q.account_id = a.account_id
                         ORDER BY q.updated_ns DESC, q.pool_epoch DESC, q.window_kind ASC
                         LIMIT 1),
                        (SELECT q.draining
                         FROM llm_account_quota_state q
                         WHERE q.account_id = a.account_id
                         ORDER BY q.updated_ns DESC, q.pool_epoch DESC, q.window_kind ASC
                         LIMIT 1)
                 FROM llm_accounts a
                 ORDER BY a.provider ASC, a.updated_ns DESC, a.account_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_llm_pool_hydration: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, i64>(11)?,
                    r.get::<_, Option<String>>(12)?,
                    r.get::<_, Option<i64>>(13)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_llm_pool_hydration: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            let (
                aid,
                provider,
                handle_label,
                auth_kind,
                token_epoch,
                status,
                reason_code,
                faults,
                retry_wall_ms,
                cooldown_until_ns,
                weight,
                updated_ns,
                trust_ring,
                draining,
            ) = item
                .map_err(|e| KernelError::Storage(format!("row list_llm_pool_hydration: {e}")))?;
            let default_ring = default_trust_ring(&provider);
            out.push(LlmPoolHydrationRow {
                account_id: bytes_to_arr16(&aid)?,
                provider,
                handle_label,
                auth_kind,
                token_epoch: u64::try_from(token_epoch.max(0)).unwrap_or(0),
                status,
                reason_code,
                consecutive_faults: u8::try_from(faults.max(0)).unwrap_or(u8::MAX),
                retry_wall_ms: u64::try_from(retry_wall_ms.max(0)).unwrap_or(0),
                cooldown_until_ns,
                weight: u32::try_from(weight.max(1)).unwrap_or(1),
                updated_ns,
                trust_ring: trust_ring.unwrap_or_else(|| default_ring.to_owned()),
                draining: draining.unwrap_or(0) != 0,
            });
        }
        Ok(out)
    }

    /// Sets `draining` on quota state rows for `account_id`.
    /// Creates a `'burst'` row with the provider default `trust_ring` when no row exists.
    pub fn set_llm_account_draining(
        &self,
        account_id: [u8; 16],
        draining: bool,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let provider: Option<String> = conn
            .query_row(
                "SELECT provider FROM llm_accounts WHERE account_id = ?1",
                params![account_id.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("check llm_account exists: {e}")))?;
        let Some(provider) = provider else {
            return Ok(false);
        };
        let updated = conn
            .execute(
                "UPDATE llm_account_quota_state SET draining = ?1, updated_ns = ?2 WHERE account_id = ?3",
                params![i64::from(draining), now_ns, account_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("set_llm_account_draining update: {e}")))?;
        if updated == 0 {
            conn.execute(
                "INSERT INTO llm_account_quota_state (
                    account_id, window_kind, draining, trust_ring, updated_ns
                 ) VALUES (?1, 'burst', ?2, ?3, ?4)",
                params![
                    account_id.as_slice(),
                    i64::from(draining),
                    default_trust_ring(&provider),
                    now_ns
                ],
            )
            .map_err(|e| KernelError::Storage(format!("set_llm_account_draining insert: {e}")))?;
        }
        Ok(true)
    }

    /// Sets `trust_ring` on quota state rows for `account_id` (creating a default `'burst'` row if needed).
    pub fn set_llm_account_trust_ring(
        &self,
        account_id: [u8; 16],
        trust_ring: &str,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        if !matches!(trust_ring, "local" | "org_zdr" | "personal" | "mesh") {
            return Err(KernelError::Storage(format!(
                "invalid trust_ring '{trust_ring}'"
            )));
        }
        let conn = self.lock()?;
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM llm_accounts WHERE account_id = ?1",
                params![account_id.as_slice()],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("check llm_account exists: {e}")))?
            .unwrap_or(false);
        if !exists {
            return Ok(false);
        }
        let updated = conn
            .execute(
                "UPDATE llm_account_quota_state SET trust_ring = ?1, updated_ns = ?2 WHERE account_id = ?3",
                params![trust_ring, now_ns, account_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("set_llm_account_trust_ring update: {e}")))?;
        if updated == 0 {
            conn.execute(
                "INSERT INTO llm_account_quota_state (
                    account_id, window_kind, trust_ring, updated_ns
                 ) VALUES (?1, 'burst', ?2, ?3)",
                params![account_id.as_slice(), trust_ring, now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("set_llm_account_trust_ring insert: {e}")))?;
        }
        Ok(true)
    }

    /// Clears crash-loop quarantine for `worker_id` and returns whether a row matched.
    pub fn reset_worker_quarantine(
        &self,
        worker_id: WorkerId,
        _operator_actor: &str,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE worker_health SET state = 'Idle', crash_timestamps_json = '[]', backoff_step = 0,
                    next_eligible_ns = 0, quarantine_reason = NULL, updated_ns = ?1
                 WHERE worker_id = ?2",
                params![now_ns, worker_id.0.as_bytes().as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("reset_worker_quarantine: {e}")))?;
        Ok(updated > 0)
    }

    /// Reads the persisted `worker_health` row for `worker_id`, if present.
    pub fn get_worker_health(
        &self,
        worker_id: WorkerId,
    ) -> Result<Option<WorkerHealth>, KernelError> {
        let conn = self.lock()?;
        let row: Option<(String, String, String, i64, i64, Option<String>)> = conn
            .query_row(
                "SELECT role, state, crash_timestamps_json, backoff_step, next_eligible_ns, quarantine_reason
                 FROM worker_health WHERE worker_id = ?1",
                params![worker_id.0.as_bytes().as_slice()],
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
            .map_err(|e| KernelError::Storage(format!("get_worker_health: {e}")))?;
        let Some((role, state_s, crashes_json, backoff_step, next_eligible_ns, quarantine_reason)) =
            row
        else {
            return Ok(None);
        };
        let state = parse_worker_state(&state_s)?;
        let crash_timestamps_ns: Vec<i64> = serde_json::from_str(&crashes_json)
            .map_err(|e| KernelError::Storage(format!("parse crash_timestamps_json: {e}")))?;
        Ok(Some(WorkerHealth {
            worker_id,
            role,
            state,
            crash_timestamps_ns,
            backoff_step: u8::try_from(backoff_step).unwrap_or(u8::MAX),
            next_eligible_ns,
            quarantine_reason,
        }))
    }

    /// Releases every non-released `resource_grants` row held by `holder_id`.
    pub fn release_holder_grants(&self, holder_id: WorkerId) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE resource_grants SET state = 'Released' WHERE holder_id = ?1 AND state != 'Released'",
                params![holder_id.0.as_bytes().as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("release_holder_grants: {e}")))?;
        Ok(changed as u64)
    }

    /// Returns the live `PRAGMA user_version`.
    pub fn user_version(&self) -> Result<u32, KernelError> {
        let conn = self.lock()?;
        conn.pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("query user_version failed: {e}")))
    }

    /// Returns the count of user tables (excluding `sqlite_*` internals).
    pub fn table_count(&self) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                [],
                |row| row.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("count tables failed: {e}")))?;
        Ok(count as usize)
    }

    /// Executes an arbitrary read-only table check (used by outbox relay and tests).
    pub fn unmirrored_outbox_entries(
        &self,
        limit: usize,
    ) -> Result<Vec<AuditOutboxEntry>, KernelError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT outbox_seq, event_id, category, actor, payload_jcs, created_ns
                 FROM audit_outbox
                 WHERE mirrored_ns IS NULL
                 ORDER BY outbox_seq ASC
                 LIMIT ?1",
            )
            .map_err(|e| KernelError::Storage(format!("prepare outbox query failed: {e}")))?;
        let rows = stmt
            .query_map(params![sql_limit], |row| {
                let seq: i64 = row.get(0)?;
                let eid: Vec<u8> = row.get(1)?;
                let cat: String = row.get(2)?;
                let actor: String = row.get(3)?;
                let payload_jcs: String = row.get(4)?;
                let created_ns: i64 = row.get(5)?;
                Ok((seq, eid, cat, actor, payload_jcs, created_ns))
            })
            .map_err(|e| KernelError::Storage(format!("query outbox failed: {e}")))?;

        let mut out = Vec::new();
        for item in rows {
            let (seq, eid, cat, actor, payload_jcs, created_ns) =
                item.map_err(|e| KernelError::Storage(format!("read outbox row failed: {e}")))?;
            out.push(AuditOutboxEntry {
                outbox_seq: OutboxSeq(seq as u64),
                event_id: bytes_to_uuid(&eid)?,
                category: parse_audit_category(&cat)?,
                actor,
                payload_jcs,
                created_ns,
            });
        }
        Ok(out)
    }

    /// Returns the count of unmirrored `audit_outbox` rows without loading payloads into memory.
    pub fn unmirrored_outbox_count(&self) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_outbox WHERE mirrored_ns IS NULL",
                [],
                |row| row.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("count unmirrored outbox failed: {e}")))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Marks one outbox entry mirrored into `srx-audit.db`.
    pub fn mark_outbox_mirrored(
        &self,
        outbox_seq: OutboxSeq,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE audit_outbox SET mirrored_ns = ?1 WHERE outbox_seq = ?2 AND mirrored_ns IS NULL",
            params![now_ns, outbox_seq.0 as i64],
        )
        .map_err(|e| KernelError::Storage(format!("mark outbox failed: {e}")))?;
        Ok(())
    }

    /// Enqueues an `AuditOutboxEntry` in `audit_outbox` inside `srx-kernel.db`.
    /// Returns the existing `OutboxSeq` if `event_id` matches identical fields.
    /// Rejects an `actor` or `payload_jcs` that `srx-audit.db` would refuse at mirror time.
    pub fn enqueue_audit_outbox(&self, entry: &AuditOutboxEntry) -> Result<OutboxSeq, KernelError> {
        validate_outbox_entry(&entry.actor, &entry.payload_jcs)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin outbox tx failed: {e}")))?;
        let existing: Option<(i64, String, String, String)> = tx
            .query_row(
                "SELECT outbox_seq, category, actor, payload_jcs FROM audit_outbox WHERE event_id = ?1",
                params![entry.event_id.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query outbox event_id failed: {e}")))?;
        if let Some((seq, cat, actor, payload_jcs)) = existing {
            if cat != audit_category_name(entry.category)
                || actor != entry.actor
                || payload_jcs != entry.payload_jcs
            {
                return Err(KernelError::Storage(format!(
                    "outbox event_id conflict for {}",
                    entry.event_id
                )));
            }
            tx.commit()
                .map_err(|e| KernelError::Storage(format!("commit outbox tx failed: {e}")))?;
            return Ok(OutboxSeq(seq as u64));
        }
        tx.execute(
            "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                entry.event_id.as_bytes().as_slice(),
                audit_category_name(entry.category),
                entry.actor,
                entry.payload_jcs,
                entry.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert outbox failed: {e}")))?;
        let seq = tx.last_insert_rowid() as u64;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit outbox tx failed: {e}")))?;
        Ok(OutboxSeq(seq))
    }

    /// Validates and persists one OS-keychain env reference (`KRN-FF-01`).
    pub fn insert_workspace_env_ref(
        &self,
        workspace_id: [u8; 16],
        env_name: &str,
        secret_backend: &str,
        secret_ref: &str,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        validate_workspace_env_ref(secret_backend, secret_ref)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO workspace_env_refs (workspace_id, env_name, secret_backend, secret_ref, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(workspace_id, env_name) DO UPDATE SET
                 secret_backend = excluded.secret_backend,
                 secret_ref = excluded.secret_ref,
                 updated_ns = excluded.updated_ns",
            params![workspace_id.as_slice(), env_name, secret_backend, secret_ref, now_ns],
        )
        .map_err(|e| KernelError::Storage(format!("insert workspace_env_ref failed: {e}")))?;
        Ok(())
    }

    /// Inserts one non-rewindable activity feed event.
    pub fn insert_activity_event(
        &self,
        workspace_id: Option<[u8; 16]>,
        origin_node_id: [u8; 32],
        causal_seq: u64,
        kind: &str,
        summary_text: &str,
        now_ns: i64,
    ) -> Result<i64, KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO activity_events (workspace_id, origin_node_id, causal_seq, kind, summary_text, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                workspace_id.as_ref().map(|w| w.as_slice()),
                origin_node_id.as_slice(),
                causal_seq as i64,
                kind,
                summary_text,
                now_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert activity_event failed: {e}")))?;
        Ok(conn.last_insert_rowid())
    }

    /// Counts rows inside `activity_events` (non-rewindable across checkpoint reverts).
    pub fn activity_event_count(&self) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        let n: i64 = conn
            .query_row("SELECT count(*) FROM activity_events", [], |r| r.get(0))
            .map_err(|e| KernelError::Storage(format!("count activity_events failed: {e}")))?;
        Ok(n as usize)
    }

    /// Seeds a minimal `sessions` + `orchestration_runs` row pair for plan link tests and runtime wiring.
    pub fn insert_session_and_run(
        &self,
        session_id: [u8; 16],
        run_id: Uuid,
        campaign_id: CampaignId,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO sessions (session_id, repo_id, autonomy_mode, agent_mode, sandbox_tier, egress_tier, created_ns, updated_ns)
             VALUES (?1, 'local', 'PairXp', 'Build', 'Tier2OsSandbox', 'AirgapLocal', ?2, ?2)",
            params![session_id.as_slice(), now_ns],
        )
        .map_err(|e| KernelError::Storage(format!("insert session failed: {e}")))?;
        conn.execute(
            "INSERT OR IGNORE INTO orchestration_runs (run_id, campaign_id, workspace_kind, card_status, coordinator_session_id, created_ns, updated_ns)
             VALUES (?1, ?2, 'GitWorktree', 'in_progress', ?3, ?4, ?4)",
            params![
                run_id.as_bytes().as_slice(),
                campaign_id.0.as_bytes().as_slice(),
                session_id.as_slice(),
                now_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert run failed: {e}")))?;
        Ok(())
    }

    /// Inserts or updates a `plan_exec_links` record enforcing single active dispatch per `plan_item_id`.
    pub fn upsert_plan_exec_link(&self, link: &PlanExecLinkRecord) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO plan_exec_links (
                plan_item_id, workspace_id, campaign_id, task_id, run_id,
                frontmatter_sha256, content_blake3, link_state, linked_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                link.plan_item_id.0.as_slice(),
                link.workspace_id.as_slice(),
                link.campaign_id.0.as_bytes().as_slice(),
                link.task_id.0.as_bytes().as_slice(),
                link.run_id.as_bytes().as_slice(),
                link.frontmatter_sha256.0.as_slice(),
                link.content_blake3.0.as_slice(),
                link.link_state,
                link.linked_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert plan_exec_link failed: {e}")))?;
        Ok(())
    }

    /// Returns a [`PlanOverlayMismatch`] when frontmatter or full-content digest drifted from an active link.
    pub fn check_plan_overlay_mismatch(
        &self,
        plan_item_id: PlanItemId,
        actual_frontmatter_sha256: Sha256Digest,
        actual_content_blake3: ContentDigest,
    ) -> Result<Option<PlanOverlayMismatch>, KernelError> {
        let conn = self.lock()?;
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT frontmatter_sha256, content_blake3 FROM plan_exec_links
                 WHERE plan_item_id = ?1 AND link_state = 'Active'",
                params![plan_item_id.0.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query plan_exec_link failed: {e}")))?;

        let Some((fm_bytes, b3_bytes)) = row else {
            return Ok(None);
        };
        let expected_fm = Sha256Digest(bytes_to_32(&fm_bytes)?);
        let expected_b3 = ContentDigest(bytes_to_32(&b3_bytes)?);
        if expected_fm != actual_frontmatter_sha256 || expected_b3 != actual_content_blake3 {
            Ok(Some(PlanOverlayMismatch {
                plan_item_id,
                expected_frontmatter_sha256: expected_fm,
                expected_content_blake3: expected_b3,
                actual_content_blake3,
            }))
        } else {
            Ok(None)
        }
    }

    /// Returns the `link_state` for one `(plan_item_id, task_id)` row.
    pub fn plan_exec_link_state(
        &self,
        plan_item_id: PlanItemId,
        task_id: TaskId,
    ) -> Result<Option<String>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT link_state FROM plan_exec_links WHERE plan_item_id = ?1 AND task_id = ?2",
            params![plan_item_id.0.as_slice(), task_id.0.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("query link_state failed: {e}")))
    }

    /// Claims a task lease with optional `parent_dispatch_id` and bounded `nesting_depth <= 4`.
    pub fn claim_nested_lease(
        &self,
        task_id: TaskId,
        worker_id: WorkerId,
        parent_dispatch_id: Option<Uuid>,
        nesting_depth: u8,
        ttl_ns: i64,
        now_ns: i64,
    ) -> Result<LeaseRecord, KernelError> {
        if nesting_depth > 4 {
            return Err(KernelError::PolicyDenied(format!(
                "nesting_depth {nesting_depth} exceeds max 4"
            )));
        }
        self.claim_lease_inner(
            task_id,
            worker_id,
            parent_dispatch_id,
            nesting_depth,
            ttl_ns,
            now_ns,
        )
    }

    fn claim_lease_inner(
        &self,
        task_id: TaskId,
        worker_id: WorkerId,
        parent_dispatch_id: Option<Uuid>,
        nesting_depth: u8,
        ttl_ns: i64,
        now_ns: i64,
    ) -> Result<LeaseRecord, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin claim tx: {e}")))?;

        let wh: Option<(String, i64)> = tx
            .query_row(
                "SELECT state, next_eligible_ns FROM worker_health WHERE worker_id = ?1",
                params![worker_id.0.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("check worker_health: {e}")))?;
        if let Some((state, next_eligible)) = wh
            && (state == "Quarantined"
                || state == "Evicted"
                || (state == "Backoff" && now_ns < next_eligible))
        {
            return Err(KernelError::WorkerQuarantined(worker_id, next_eligible));
        }

        let generation: i64 = tx
            .query_row(
                "SELECT generation FROM dag_nodes WHERE task_id = ?1",
                params![task_id.0.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("lookup task for lease: {e}")))?;

        let next_fence: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(fencing_token), 0) + 1 FROM task_leases",
                [],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("next fence: {e}")))?;

        let lease_id = LeaseId(Uuid::now_v7());
        let expires_ns = now_ns.saturating_add(ttl_ns);
        let insert = tx.execute(
            "INSERT INTO task_leases (
                lease_id, task_id, worker_id, parent_dispatch_id, nesting_depth,
                generation, fencing_token, acquired_ns, expires_ns, heartbeat_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?8)",
            params![
                lease_id.0.as_bytes().as_slice(),
                task_id.0.as_bytes().as_slice(),
                worker_id.0.as_bytes().as_slice(),
                parent_dispatch_id
                    .as_ref()
                    .map(|id| id.as_bytes().as_slice()),
                i64::from(nesting_depth),
                generation,
                next_fence,
                now_ns,
                expires_ns
            ],
        );
        if let Err(err) = insert {
            if err.to_string().contains("UNIQUE constraint failed") {
                return Err(KernelError::LeaseHeld(task_id));
            }
            return Err(KernelError::Storage(format!("claim_lease insert: {err}")));
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit claim_lease: {e}")))?;
        Ok(LeaseRecord {
            lease_id,
            task_id,
            worker_id,
            generation: Generation(generation as u32),
            fencing_token: next_fence as u64,
            acquired_ns: now_ns,
            expires_ns,
            heartbeat_ns: now_ns,
            released_ns: None,
        })
    }

    /// Reserves spend in `spend_reservations` (survives checkpoint rollback).
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_spend(
        &self,
        leg_id: &str,
        reservation_kind: &str,
        campaign_id: Option<CampaignId>,
        task_id: Option<TaskId>,
        session_id: Option<[u8; 16]>,
        request_id: &str,
        target_id: &str,
        reserved: MicroUsd,
        expires_ns: i64,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO spend_reservations (
                leg_id, reservation_kind, campaign_id, task_id, session_id,
                request_id, target_id, reserved_micro_usd, settled_micro_usd,
                settled_estimated, state, expires_ns, created_ns, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, 0, 'reserved', ?9, ?10, ?10)",
            params![
                leg_id,
                reservation_kind,
                campaign_id.map(|c| c.0.as_bytes().to_vec()),
                task_id.map(|t| t.0.as_bytes().to_vec()),
                session_id.as_ref().map(|s| s.as_slice()),
                request_id,
                target_id,
                reserved.0 as i64,
                expires_ns,
                now_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("reserve_spend failed: {e}")))?;
        Ok(())
    }

    /// Settles an active `spend_reservations` leg without deleting historical spend.
    pub fn settle_spend(
        &self,
        leg_id: &str,
        settled: MicroUsd,
        settled_estimated: bool,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE spend_reservations
                 SET settled_micro_usd = ?1, settled_estimated = ?2, state = 'settled', updated_ns = ?3
                 WHERE leg_id = ?4 AND state = 'reserved'",
                params![settled.0 as i64, i64::from(settled_estimated), now_ns, leg_id],
            )
            .map_err(|e| KernelError::Storage(format!("settle_spend failed: {e}")))?;
        if updated == 0 {
            return Err(KernelError::Storage(format!(
                "spend reservation `{leg_id}` not found or already finalized"
            )));
        }
        Ok(())
    }

    /// Sums reserved or settled micro-USD attributed to `task_id`.
    pub fn sum_task_spend_micro_usd(&self, task_id: TaskId) -> Result<MicroUsd, KernelError> {
        let conn = self.lock()?;
        let total: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(COALESCE(settled_micro_usd, reserved_micro_usd)), 0)
                 FROM spend_reservations
                 WHERE task_id = ?1 AND state IN ('reserved', 'settled')",
                params![task_id.0.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("sum_task_spend failed: {e}")))?;
        Ok(MicroUsd(total.max(0) as u64))
    }

    /// Releases an active `spend_reservations` leg without deleting historical records.
    pub fn release_spend(&self, leg_id: &str, now_ns: i64) -> Result<(), KernelError> {
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE spend_reservations
                 SET state = 'released', updated_ns = ?1
                 WHERE leg_id = ?2 AND state = 'reserved'",
                params![now_ns, leg_id],
            )
            .map_err(|e| KernelError::Storage(format!("release_spend failed: {e}")))?;
        if updated == 0 {
            return Err(KernelError::Storage(format!(
                "spend reservation `{leg_id}` not found or already finalized"
            )));
        }
        Ok(())
    }

    /// Sums reserved or settled micro-USD attributed to `target_id`.
    pub fn sum_target_spend_micro_usd(&self, target_id: &str) -> Result<MicroUsd, KernelError> {
        let conn = self.lock()?;
        let total: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(COALESCE(settled_micro_usd, reserved_micro_usd)), 0)
                 FROM spend_reservations
                 WHERE target_id = ?1 AND state IN ('reserved', 'settled')",
                params![target_id],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("sum_target_spend failed: {e}")))?;
        Ok(MicroUsd(total.max(0) as u64))
    }

    /// Releases expired `'reserved'` legs in `spend_reservations` without touching `'settled'` rows.
    pub fn expire_stale_spend_reservations(&self, now_ns: i64) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE spend_reservations
                 SET state = 'released', updated_ns = ?1
                 WHERE state = 'reserved' AND expires_ns <= ?1",
                params![now_ns],
            )
            .map_err(|e| {
                KernelError::Storage(format!("expire_stale_spend_reservations failed: {e}"))
            })?;
        Ok(updated as u64)
    }

    /// Pins a CAS digest for an owner (for example `'hyperplan_run'`).
    pub fn pin_cas_owner(
        &self,
        digest: ContentDigest,
        owner_kind: &str,
        owner_id: Uuid,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(digest, owner_kind, owner_id) DO UPDATE SET pinned_ns = excluded.pinned_ns",
            params![
                digest.0.as_slice(),
                owner_kind,
                owner_id.as_bytes().as_slice(),
                now_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("pin_cas_owner failed: {e}")))?;
        Ok(())
    }

    /// Removes all `cas_pins` held by `(owner_kind, owner_id)`.
    pub fn unpin_cas_owner(&self, owner_kind: &str, owner_id: Uuid) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let removed = conn
            .execute(
                "DELETE FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
                params![owner_kind, owner_id.as_bytes().as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("unpin_cas_owner failed: {e}")))?;
        Ok(removed as u64)
    }

    /// Removes expired `cas_pins` matching `owner_kind` with `pinned_ns <= cutoff_ns`.
    pub fn sweep_expired_cas_pins(
        &self,
        owner_kind: &str,
        cutoff_ns: i64,
    ) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let removed = conn
            .execute(
                "DELETE FROM cas_pins WHERE owner_kind = ?1 AND pinned_ns <= ?2",
                params![owner_kind, cutoff_ns],
            )
            .map_err(|e| KernelError::Storage(format!("sweep_expired_cas_pins failed: {e}")))?;
        Ok(removed as u64)
    }

    /// Upserts one terminal outcome inside `rolling_clean_window`.
    pub fn record_rolling_clean_terminal(
        &self,
        campaign_id: CampaignId,
        task_id: TaskId,
        clean: bool,
        completed_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO rolling_clean_window (campaign_id, task_id, clean, completed_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(campaign_id, task_id) DO UPDATE SET
                 clean = excluded.clean,
                 completed_ns = excluded.completed_ns",
            params![
                campaign_id.0.as_bytes().as_slice(),
                task_id.0.as_bytes().as_slice(),
                i64::from(clean),
                completed_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("record_rolling_clean_terminal failed: {e}")))?;
        Ok(())
    }

    /// Lists unexpired `resource_grants` active at `now_ns`.
    pub fn list_active_resource_grants(
        &self,
        now_ns: i64,
    ) -> Result<Vec<ResourceGrantRow>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT grant_id, holder_id, effective_priority, cpu_rss_bytes, gpu_vram_bytes, codec_slots, expires_ns
                 FROM resource_grants WHERE state IN ('Active','Revoking') AND expires_ns > ?1
                 ORDER BY effective_priority DESC, expires_ns ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare resource_grants: {e}")))?;
        let rows = stmt
            .query_map(params![now_ns], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query resource_grants: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (gid, hid, prio, cpu, gpu, slots, exp) =
                row.map_err(|e| KernelError::Storage(format!("resource_grant row: {e}")))?;
            out.push(ResourceGrantRow {
                grant_id: bytes_to_uuid(&gid)?,
                holder_id: bytes_to_uuid(&hid)?,
                effective_priority: prio as u8,
                cpu_rss_bytes: cpu.max(0) as u64,
                gpu_vram_bytes: gpu.max(0) as u64,
                codec_slots: slots.max(0) as u64,
                expires_ns: exp,
            });
        }
        Ok(out)
    }

    /// Increments `dag_nodes.generation` and resets `attempt = 0` atomically.
    pub fn advance_node_generation(
        &self,
        task_id: TaskId,
        now_ns: i64,
    ) -> Result<Generation, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin gen tx: {e}")))?;
        let mut node = tx
            .query_row(
                "SELECT task_id, campaign_id, change_id, kind, state, generation, attempt, rework_of,
                        max_generations, max_attempts_per_generation, priority, payload_sha256, created_ns, updated_ns
                 FROM dag_nodes WHERE task_id = ?1",
                params![task_id.0.as_bytes().as_slice()],
                row_to_dag_node,
            )
            .map_err(|e| KernelError::Storage(format!("lookup dag_node for gen advance: {e}")))??;
        let next_gen = advance_loop_generation(&mut node, now_ns)?;
        tx.execute(
            "UPDATE dag_nodes SET generation = ?1, attempt = 0, updated_ns = ?2 WHERE task_id = ?3",
            params![next_gen.0 as i64, now_ns, task_id.0.as_bytes().as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("update dag_node generation: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit gen tx: {e}")))?;
        Ok(next_gen)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, KernelError> {
        self.conn
            .lock()
            .map_err(|_| KernelError::Storage("kernel db mutex poisoned".into()))
    }

    fn enqueue_outbox_tx(
        tx: &rusqlite::Transaction<'_>,
        category: &str,
        actor: &str,
        payload: serde_json::Value,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let event_id = Uuid::now_v7();
        let jcs = to_jcs(&payload)?;
        validate_outbox_entry(actor, &jcs)?;
        tx.execute(
            "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![event_id.as_bytes().as_slice(), category, actor, jcs, now_ns],
        )
        .map_err(|e| KernelError::Storage(format!("insert outbox failed: {e}")))?;
        Ok(())
    }
}

impl DagStore for KernelStore {
    fn submit_task(
        &self,
        sub: &TaskSubmission,
        now_ns: i64,
    ) -> Result<IdempotencyOutcome, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin tx failed: {e}")))?;

        let existing: Option<(Vec<u8>, Vec<u8>, i64)> = tx
            .query_row(
                "SELECT request_sha256, task_id, generation FROM idempotency_keys WHERE idempotency_key = ?1",
                params![sub.idempotency_key.0.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("check idempotency failed: {e}")))?;

        if let Some((sha_raw, tid_raw, generation)) = existing {
            let existing_sha = Sha256Digest(bytes_to_32(&sha_raw)?);
            if existing_sha == sub.request_sha256 {
                return Ok(IdempotencyOutcome::Replayed {
                    task_id: TaskId(bytes_to_uuid(&tid_raw)?),
                    generation: Generation(generation as u32),
                });
            }
            return Ok(IdempotencyOutcome::Conflict {
                existing_sha256: existing_sha,
            });
        }

        // Check DAG acyclicity including existing campaign edges.
        let mut edges_check: Vec<(TaskId, TaskId)> = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT from_task, to_task FROM dag_edges WHERE campaign_id = ?1")
                .map_err(|e| KernelError::Storage(format!("prepare edges failed: {e}")))?;
            let rows = stmt
                .query_map(params![sub.node.campaign_id.0.as_bytes().as_slice()], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|e| KernelError::Storage(format!("query edges failed: {e}")))?;
            for row in rows {
                let (f, t) = row.map_err(|e| KernelError::Storage(format!("edge row: {e}")))?;
                edges_check.push((TaskId(bytes_to_uuid(&f)?), TaskId(bytes_to_uuid(&t)?)));
            }
        }
        for e in &sub.edges {
            edges_check.push((e.from_task, e.to_task));
        }
        if has_cycle(&[sub.node.task_id], &edges_check) {
            return Err(KernelError::DagCycle(sub.node.campaign_id));
        }

        tx.execute(
            "INSERT INTO dag_nodes (
                task_id, campaign_id, change_id, kind, state, generation, attempt, rework_of,
                max_generations, max_attempts_per_generation, priority, payload_sha256, created_ns, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                sub.node.task_id.0.as_bytes().as_slice(),
                sub.node.campaign_id.0.as_bytes().as_slice(),
                sub.node.change_id.0.as_slice(),
                format!("{:?}", sub.node.kind),
                format!("{:?}", sub.node.state),
                sub.node.generation.0 as i64,
                sub.node.attempt as i64,
                sub.node.rework_of.map(|t| t.0.as_bytes().to_vec()),
                sub.node.rework_policy.max_generations as i64,
                sub.node.rework_policy.max_attempts_per_generation as i64,
                sub.node.priority as i64,
                sub.node.payload_sha256.0.as_slice(),
                sub.node.created_ns,
                now_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert dag_node failed: {e}")))?;

        for e in &sub.edges {
            tx.execute(
                "INSERT INTO dag_edges (campaign_id, from_task, to_task, kind, created_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    e.campaign_id.0.as_bytes().as_slice(),
                    e.from_task.0.as_bytes().as_slice(),
                    e.to_task.0.as_bytes().as_slice(),
                    format!("{:?}", e.kind),
                    e.created_ns
                ],
            )
            .map_err(|e| KernelError::Storage(format!("insert dag_edge failed: {e}")))?;
        }

        tx.execute(
            "INSERT INTO idempotency_keys (idempotency_key, request_sha256, task_id, generation, expires_ns, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                sub.idempotency_key.0.as_slice(),
                sub.request_sha256.0.as_slice(),
                sub.node.task_id.0.as_bytes().as_slice(),
                sub.node.generation.0 as i64,
                now_ns.saturating_add(sub.ttl_ns),
                now_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert idempotency_key failed: {e}")))?;

        Self::enqueue_outbox_tx(
            &tx,
            "TaskLifecycle",
            "kernel",
            json!({
                "event": "task_submitted",
                "task_id": sub.node.task_id.0.to_string(),
                "generation": sub.node.generation.0
            }),
            now_ns,
        )?;

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit submit_task failed: {e}")))?;
        Ok(IdempotencyOutcome::Committed {
            task_id: sub.node.task_id,
            generation: sub.node.generation,
        })
    }

    fn get_node(&self, task_id: TaskId) -> Result<Option<DagNode>, KernelError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT task_id, campaign_id, change_id, kind, state, generation, attempt, rework_of,
                        max_generations, max_attempts_per_generation, priority, payload_sha256, created_ns, updated_ns
                 FROM dag_nodes WHERE task_id = ?1",
                params![task_id.0.as_bytes().as_slice()],
                row_to_dag_node,
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_node failed: {e}")))?;
        match row {
            Some(r) => Ok(Some(r?)),
            None => Ok(None),
        }
    }

    fn transition_node(
        &self,
        task_id: TaskId,
        expected: NodeState,
        next: NodeState,
        _lease_id: Option<LeaseId>,
        now_ns: i64,
    ) -> Result<DagNode, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin transition tx: {e}")))?;
        let changed = tx
            .execute(
                "UPDATE dag_nodes SET state = ?1, updated_ns = ?2 WHERE task_id = ?3 AND state = ?4",
                params![
                    format!("{next:?}"),
                    now_ns,
                    task_id.0.as_bytes().as_slice(),
                    format!("{expected:?}")
                ],
            )
            .map_err(|e| KernelError::Storage(format!("update dag_node failed: {e}")))?;
        if changed == 0 {
            return Err(KernelError::Storage(format!(
                "task state mismatch for transition {:?} -> {:?}",
                expected, next
            )));
        }
        Self::enqueue_outbox_tx(
            &tx,
            "TaskLifecycle",
            "kernel",
            json!({
                "event": "task_transition",
                "task_id": task_id.0.to_string(),
                "next": format!("{next:?}")
            }),
            now_ns,
        )?;
        let node = tx
            .query_row(
                "SELECT task_id, campaign_id, change_id, kind, state, generation, attempt, rework_of,
                        max_generations, max_attempts_per_generation, priority, payload_sha256, created_ns, updated_ns
                 FROM dag_nodes WHERE task_id = ?1",
                params![task_id.0.as_bytes().as_slice()],
                row_to_dag_node,
            )
            .map_err(|e| KernelError::Storage(format!("reload dag_node: {e}")))??;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit transition: {e}")))?;
        Ok(node)
    }

    fn spawn_rework(
        &self,
        original_task: TaskId,
        new_node: &DagNode,
        idempotency_key: &IdempotencyKey,
        request_sha256: Sha256Digest,
        now_ns: i64,
    ) -> Result<IdempotencyOutcome, KernelError> {
        let mut node = new_node.clone();
        node.rework_of = Some(original_task);
        let sub = TaskSubmission {
            idempotency_key: *idempotency_key,
            request_sha256,
            ttl_ns: 86_400_000_000_000,
            edges: vec![DagEdge {
                campaign_id: node.campaign_id,
                from_task: original_task,
                to_task: node.task_id,
                kind: EdgeKind::ReworkOf,
                created_ns: now_ns,
            }],
            node,
        };
        self.submit_task(&sub, now_ns)
    }

    fn list_ready(
        &self,
        campaign_id: CampaignId,
        limit: usize,
    ) -> Result<Vec<DagNode>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT task_id, campaign_id, change_id, kind, state, generation, attempt, rework_of,
                        max_generations, max_attempts_per_generation, priority, payload_sha256, created_ns, updated_ns
                 FROM dag_nodes
                 WHERE campaign_id = ?1 AND state = 'Ready'
                 ORDER BY priority DESC, created_ns ASC
                 LIMIT ?2",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_ready: {e}")))?;
        let rows = stmt
            .query_map(
                params![campaign_id.0.as_bytes().as_slice(), limit as i64],
                row_to_dag_node,
            )
            .map_err(|e| KernelError::Storage(format!("query list_ready: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| KernelError::Storage(format!("ready row: {e}")))??);
        }
        Ok(out)
    }
}

impl TaskLeaseStore for KernelStore {
    fn claim_lease(
        &self,
        task_id: TaskId,
        worker_id: WorkerId,
        ttl_ns: i64,
        now_ns: i64,
    ) -> Result<LeaseRecord, KernelError> {
        self.claim_lease_inner(task_id, worker_id, None, 0, ttl_ns, now_ns)
    }

    fn renew_lease(
        &self,
        lease_id: LeaseId,
        fencing_token: u64,
        ttl_ns: i64,
        now_ns: i64,
    ) -> Result<LeaseRecord, KernelError> {
        let conn = self.lock()?;
        let new_expires = now_ns.saturating_add(ttl_ns);
        let updated = conn
            .execute(
                "UPDATE task_leases SET expires_ns = ?1, heartbeat_ns = ?2
                 WHERE lease_id = ?3 AND fencing_token = ?4 AND released_ns IS NULL AND expires_ns >= ?2",
                params![
                    new_expires,
                    now_ns,
                    lease_id.0.as_bytes().as_slice(),
                    fencing_token as i64
                ],
            )
            .map_err(|e| KernelError::Storage(format!("renew_lease: {e}")))?;
        if updated == 0 {
            return Err(KernelError::LeaseFenced(lease_id));
        }
        conn.query_row(
            "SELECT lease_id, task_id, worker_id, generation, fencing_token, acquired_ns, expires_ns, heartbeat_ns, released_ns
             FROM task_leases WHERE lease_id = ?1",
            params![lease_id.0.as_bytes().as_slice()],
            row_to_lease,
        )
        .map_err(|e| KernelError::Storage(format!("reload lease: {e}")))?
    }

    fn release_lease(
        &self,
        lease_id: LeaseId,
        fencing_token: u64,
        outcome: NodeState,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin release tx: {e}")))?;
        let task_raw: Option<Vec<u8>> = tx
            .query_row(
                "SELECT task_id FROM task_leases WHERE lease_id = ?1 AND fencing_token = ?2 AND released_ns IS NULL",
                params![lease_id.0.as_bytes().as_slice(), fencing_token as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("lookup lease: {e}")))?;
        let Some(tid_bytes) = task_raw else {
            return Err(KernelError::LeaseFenced(lease_id));
        };
        tx.execute(
            "UPDATE task_leases SET released_ns = ?1 WHERE lease_id = ?2",
            params![now_ns, lease_id.0.as_bytes().as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("release lease: {e}")))?;
        tx.execute(
            "UPDATE dag_nodes SET state = ?1, updated_ns = ?2 WHERE task_id = ?3",
            params![format!("{outcome:?}"), now_ns, tid_bytes.as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("update node on release: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit release: {e}")))?;
        Ok(())
    }

    fn reclaim_expired(&self, now_ns: i64) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let count = conn
            .execute(
                "UPDATE task_leases SET released_ns = ?1 WHERE released_ns IS NULL AND expires_ns < ?1",
                params![now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("reclaim_expired: {e}")))?;
        Ok(count as u64)
    }

    fn record_worker_crash(
        &self,
        worker_id: WorkerId,
        reason: &str,
        now_ns: i64,
    ) -> Result<WorkerHealth, KernelError> {
        let conn = self.lock()?;
        let existing: Option<(String, String, String, i64, i64, Option<String>)> = conn
            .query_row(
                "SELECT role, state, crash_timestamps_json, backoff_step, next_eligible_ns, quarantine_reason
                 FROM worker_health WHERE worker_id = ?1",
                params![worker_id.0.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query worker_health: {e}")))?;

        let mut health = match existing {
            Some((role, state_s, ts_json, backoff_step, next_eligible_ns, quarantine_reason)) => {
                let crash_timestamps_ns: Vec<i64> = serde_json::from_str(&ts_json)
                    .map_err(|e| KernelError::Storage(format!("parse crash ts: {e}")))?;
                WorkerHealth {
                    worker_id,
                    role,
                    state: parse_worker_state(&state_s)?,
                    crash_timestamps_ns,
                    backoff_step: backoff_step as u8,
                    next_eligible_ns,
                    quarantine_reason,
                }
            }
            None => WorkerHealth {
                worker_id,
                role: "worker".into(),
                state: WorkerState::Idle,
                crash_timestamps_ns: Vec::new(),
                backoff_step: 0,
                next_eligible_ns: 0,
                quarantine_reason: None,
            },
        };

        apply_worker_crash(&mut health, reason, now_ns);
        let ts_json = serde_json::to_string(&health.crash_timestamps_ns)
            .map_err(|e| KernelError::Storage(format!("serialize crash ts: {e}")))?;

        conn.execute(
            "INSERT INTO worker_health (worker_id, role, state, crash_timestamps_json, backoff_step, next_eligible_ns, quarantine_reason, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(worker_id) DO UPDATE SET
                 state = excluded.state,
                 crash_timestamps_json = excluded.crash_timestamps_json,
                 backoff_step = excluded.backoff_step,
                 next_eligible_ns = excluded.next_eligible_ns,
                 quarantine_reason = excluded.quarantine_reason,
                 updated_ns = excluded.updated_ns",
            params![
                worker_id.0.as_bytes().as_slice(),
                health.role,
                format!("{:?}", health.state),
                ts_json,
                i64::from(health.backoff_step),
                health.next_eligible_ns,
                health.quarantine_reason,
                now_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert worker_health: {e}")))?;

        Ok(health)
    }

    fn clear_quarantine(
        &self,
        worker_id: WorkerId,
        _operator_actor: &str,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE worker_health SET state = 'Idle', crash_timestamps_json = '[]', backoff_step = 0,
                next_eligible_ns = 0, quarantine_reason = NULL, updated_ns = ?1
             WHERE worker_id = ?2",
            params![now_ns, worker_id.0.as_bytes().as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("clear_quarantine: {e}")))?;
        Ok(())
    }
}

impl PortLeaseRegistry for KernelStore {
    fn allocate_port(
        &self,
        worktree_id: &str,
        env_var: &str,
        now_ns: i64,
    ) -> Result<PortLease, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin port tx: {e}")))?;

        let mut used = std::collections::BTreeSet::new();
        {
            let mut stmt = tx
                .prepare("SELECT port FROM worktree_ports WHERE released_ns IS NULL")
                .map_err(|e| KernelError::Storage(format!("prepare ports: {e}")))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, i64>(0))
                .map_err(|e| KernelError::Storage(format!("query ports: {e}")))?;
            for r in rows {
                used.insert(r.map_err(|e| KernelError::Storage(format!("port row: {e}")))? as u16);
            }
        }

        let mut selected = None;
        for p in 4100u16..=65535 {
            if !used.contains(&p) {
                selected = Some(p);
                break;
            }
        }
        let port = selected.ok_or_else(|| KernelError::Storage("no free port".into()))?;
        let lease_id = LeaseId(Uuid::now_v7());
        tx.execute(
            "INSERT INTO worktree_ports (lease_id, worktree_id, port, env_var, allocated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                lease_id.0.as_bytes().as_slice(),
                worktree_id,
                i64::from(port),
                env_var,
                now_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert port lease: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit port lease: {e}")))?;
        Ok(PortLease {
            lease_id,
            worktree_id: worktree_id.to_owned(),
            port,
            env_var: env_var.to_owned(),
            allocated_ns: now_ns,
            released_ns: None,
        })
    }

    fn release_port(&self, lease_id: LeaseId, now_ns: i64) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE worktree_ports SET released_ns = ?1 WHERE lease_id = ?2 AND released_ns IS NULL",
            params![now_ns, lease_id.0.as_bytes().as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("release_port: {e}")))?;
        Ok(())
    }

    fn release_worktree(&self, worktree_id: &str, now_ns: i64) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let n = conn
            .execute(
                "UPDATE worktree_ports SET released_ns = ?1 WHERE worktree_id = ?2 AND released_ns IS NULL",
                params![now_ns, worktree_id],
            )
            .map_err(|e| KernelError::Storage(format!("release_worktree: {e}")))?;
        Ok(n as u64)
    }

    fn list_active(&self, worktree_id: &str) -> Result<Vec<PortLease>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT lease_id, worktree_id, port, env_var, allocated_ns, released_ns
                 FROM worktree_ports WHERE worktree_id = ?1 AND released_ns IS NULL ORDER BY port ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_active ports: {e}")))?;
        let rows = stmt
            .query_map(params![worktree_id], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_active ports: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (lid, wt, port, env_var, alloc_ns, rel_ns) =
                row.map_err(|e| KernelError::Storage(format!("port row: {e}")))?;
            out.push(PortLease {
                lease_id: LeaseId(bytes_to_uuid(&lid)?),
                worktree_id: wt,
                port: port as u16,
                env_var,
                allocated_ns: alloc_ns,
                released_ns: rel_ns,
            });
        }
        Ok(out)
    }
}

impl CheckpointCoordinator for KernelStore {
    fn begin_checkpoint(
        &self,
        draft: &HolisticCheckpoint,
        now_ns: i64,
    ) -> Result<HolisticCheckpoint, KernelError> {
        let conn = self.lock()?;
        let db_json = match &draft.db_branch {
            Some(b) => Some(
                serde_json::to_string(b)
                    .map_err(|e| KernelError::Storage(format!("serialize db_branch: {e}")))?,
            ),
            None => None,
        };
        conn.execute(
            "INSERT INTO holistic_checkpoints (
                checkpoint_id, parent_checkpoint_id, campaign_id, change_id, oid_algo, worktree_oid,
                session_log_offset, sqlite_snapshot_id, db_branch_json, effect_class, phase, created_ns, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'Preparing', ?11, ?11)",
            params![
                draft.checkpoint_id.0.as_bytes().as_slice(),
                draft.parent_checkpoint_id.map(|c| c.0.as_bytes().to_vec()),
                draft.campaign_id.0.as_bytes().as_slice(),
                draft.change_id.0.as_slice(),
                i64::from(draft.worktree_oid.algo as u8),
                draft.worktree_oid.bytes.as_slice(),
                draft.session_log_offset.0 as i64,
                draft.sqlite_snapshot_id,
                db_json,
                format!("{:?}", draft.effect_class),
                now_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("begin_checkpoint: {e}")))?;
        let mut out = draft.clone();
        out.phase = CheckpointPhase::Preparing;
        out.created_ns = now_ns;
        out.updated_ns = now_ns;
        Ok(out)
    }

    fn commit_checkpoint(
        &self,
        id: CheckpointId,
        now_ns: i64,
    ) -> Result<HolisticCheckpoint, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin commit cp tx: {e}")))?;
        let changed = tx
            .execute(
                "UPDATE holistic_checkpoints SET phase = 'Committed', updated_ns = ?1
                 WHERE checkpoint_id = ?2 AND phase = 'Preparing'",
                params![now_ns, id.0.as_bytes().as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("commit_checkpoint: {e}")))?;
        if changed == 0 {
            return Err(KernelError::CheckpointNotCommitted(id));
        }
        Self::enqueue_outbox_tx(
            &tx,
            "CheckpointEvent",
            "kernel",
            json!({"event": "committed", "checkpoint_id": id.0.to_string()}),
            now_ns,
        )?;
        let cp = load_checkpoint(&tx, id)?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit cp tx: {e}")))?;
        Ok(cp)
    }

    fn revert_to_checkpoint(
        &self,
        id: CheckpointId,
        actor: &str,
        now_ns: i64,
    ) -> Result<HolisticCheckpoint, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin revert tx: {e}")))?;
        let cp = load_checkpoint(&tx, id)?;
        if cp.phase != CheckpointPhase::Committed {
            return Err(KernelError::CheckpointNotCommitted(id));
        }
        let next_phase = if cp.effect_class == EffectClass::NonReversible {
            CheckpointPhase::Degraded
        } else {
            CheckpointPhase::Reverted
        };
        tx.execute(
            "UPDATE holistic_checkpoints SET phase = ?1, updated_ns = ?2 WHERE checkpoint_id = ?3",
            params![
                format!("{next_phase:?}"),
                now_ns,
                id.0.as_bytes().as_slice()
            ],
        )
        .map_err(|e| KernelError::Storage(format!("update reverted cp: {e}")))?;

        // Transition ONLY the reverted campaign's active plan_exec_links rows to Reverted.
        // All other non-rewindable Section 6.1 tables stay intact.
        tx.execute(
            "UPDATE plan_exec_links SET link_state = 'Reverted'
             WHERE campaign_id = ?1 AND link_state = 'Active'",
            params![cp.campaign_id.0.as_bytes().as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("revert plan_exec_links: {e}")))?;

        Self::enqueue_outbox_tx(
            &tx,
            "CheckpointEvent",
            actor,
            json!({"event": "reverted", "checkpoint_id": id.0.to_string(), "phase": format!("{next_phase:?}")}),
            now_ns,
        )?;
        let out = load_checkpoint(&tx, id)?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit revert tx: {e}")))?;
        Ok(out)
    }

    fn mark_degraded(
        &self,
        id: CheckpointId,
        reason: &str,
        now_ns: i64,
    ) -> Result<HolisticCheckpoint, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin degraded tx: {e}")))?;
        tx.execute(
            "UPDATE holistic_checkpoints SET phase = 'Degraded', updated_ns = ?1 WHERE checkpoint_id = ?2",
            params![now_ns, id.0.as_bytes().as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("mark_degraded: {e}")))?;
        Self::enqueue_outbox_tx(
            &tx,
            "CheckpointEvent",
            "kernel",
            json!({"event": "degraded", "checkpoint_id": id.0.to_string(), "reason": reason}),
            now_ns,
        )?;
        let out = load_checkpoint(&tx, id)?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit degraded tx: {e}")))?;
        Ok(out)
    }

    fn run_orphan_gc(&self, now_ns: i64) -> Result<GcReport, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin gc tx: {e}")))?;
        let cleaned = tx
            .execute(
                "UPDATE holistic_checkpoints SET phase = 'Reverted', updated_ns = ?1
                 WHERE phase IN ('Preparing', 'RollingBack')",
                params![now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("orphan gc update: {e}")))?;
        let pin_cutoff = now_ns.saturating_sub(HYPERPLAN_CAS_PIN_TTL_NS);
        // Protect every CAS digest referenced by a non-Purged plugin in plugins_installed
        // so HolisticCheckpoint rewinds of cas_pins cannot orphan active plugin blobs.
        let mut protected_digests = BTreeSet::new();
        {
            let mut stmt = tx
                .prepare("SELECT bundle_cas_digest FROM plugins_installed WHERE state <> 'Purged'")
                .map_err(|e| KernelError::Storage(format!("orphan gc plugin digests: {e}")))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| KernelError::Storage(format!("orphan gc plugin rows: {e}")))?;
            for row in rows {
                let raw =
                    row.map_err(|e| KernelError::Storage(format!("orphan gc plugin row: {e}")))?;
                if let Some(digest) = decode_prefixed_digest_32(&raw) {
                    protected_digests.insert(digest);
                }
            }
        }
        let mut stale_candidates: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut skipped_active = 0u64;
        {
            let mut stmt = tx
                .prepare(
                    "SELECT digest, owner_id FROM cas_pins
                     WHERE owner_kind = 'hyperplan_run' AND pinned_ns <= ?1",
                )
                .map_err(|e| KernelError::Storage(format!("orphan gc cas_pins query: {e}")))?;
            let rows = stmt
                .query_map(params![pin_cutoff], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|e| KernelError::Storage(format!("orphan gc cas_pins rows: {e}")))?;
            for row in rows {
                let (digest, owner_id) =
                    row.map_err(|e| KernelError::Storage(format!("orphan gc cas_pins row: {e}")))?;
                if digest.len() == 32
                    && let Ok(arr) = <[u8; 32]>::try_from(digest.as_slice())
                    && protected_digests.contains(&arr)
                {
                    skipped_active += 1;
                    continue;
                }
                stale_candidates.push((digest, owner_id));
            }
        }
        let mut removed_pins = 0u64;
        for (digest, owner_id) in stale_candidates {
            let n = tx
                .execute(
                    "DELETE FROM cas_pins
                     WHERE digest = ?1 AND owner_kind = 'hyperplan_run' AND owner_id = ?2",
                    params![digest.as_slice(), owner_id.as_slice()],
                )
                .map_err(|e| KernelError::Storage(format!("orphan gc cas_pins: {e}")))?;
            removed_pins += n as u64;
        }
        let (removed_staging, skipped_locked_staging) =
            sweep_stale_staging_dirs(self.db_path.as_deref(), now_ns);
        let report = GcReport {
            removed_db_branches: 0,
            removed_sqlite_snapshots: cleaned as u64,
            removed_shadow_trees: removed_staging,
            removed_cas_blobs: removed_pins,
            marked_degraded: 0,
            skipped_active: skipped_active.saturating_add(skipped_locked_staging),
        };
        Self::enqueue_outbox_tx(
            &tx,
            "CheckpointEvent",
            "gc",
            json!({
                "event": "orphan_gc",
                "removed_snapshots": report.removed_sqlite_snapshots,
                "removed_shadow_trees": report.removed_shadow_trees,
                "removed_cas_blobs": report.removed_cas_blobs,
                "skipped_active": report.skipped_active
            }),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit gc tx: {e}")))?;
        Ok(report)
    }
}

const MAX_STAGING_SWEEP_ENTRIES: usize = 4_096;

fn sweep_stale_staging_dirs(db_path: Option<&Path>, now_ns: i64) -> (u64, u64) {
    let Some(parent) = db_path.and_then(Path::parent) else {
        return (0, 0);
    };
    let staging_root = parent.join(".staging");
    let Ok(root_meta) = std::fs::symlink_metadata(&staging_root) else {
        return (0, 0);
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return (0, 0);
    }
    let Ok(entries) = std::fs::read_dir(&staging_root) else {
        return (0, 0);
    };
    let mut removed_dirs = 0u64;
    let mut skipped_locked = 0u64;
    for entry in entries.flatten().take(MAX_STAGING_SWEEP_ENTRIES) {
        let child = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        if std::fs::symlink_metadata(child.join(".lock")).is_ok() {
            skipped_locked = skipped_locked.saturating_add(1);
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(elapsed) = modified.duration_since(UNIX_EPOCH) else {
            continue;
        };
        let Ok(modified_ns) = i64::try_from(elapsed.as_nanos()) else {
            continue;
        };
        if now_ns.saturating_sub(modified_ns) >= STAGING_ORPHAN_TTL_NS
            && std::fs::remove_dir_all(&child).is_ok()
        {
            removed_dirs = removed_dirs.saturating_add(1);
        }
    }
    (removed_dirs, skipped_locked)
}

fn load_checkpoint(conn: &Connection, id: CheckpointId) -> Result<HolisticCheckpoint, KernelError> {
    conn.query_row(
        "SELECT checkpoint_id, parent_checkpoint_id, campaign_id, change_id, oid_algo, worktree_oid,
                session_log_offset, sqlite_snapshot_id, db_branch_json, effect_class, phase, created_ns, updated_ns
         FROM holistic_checkpoints WHERE checkpoint_id = ?1",
        params![id.0.as_bytes().as_slice()],
        |r| {
            let cid: Vec<u8> = r.get(0)?;
            let parent: Option<Vec<u8>> = r.get(1)?;
            let camp: Vec<u8> = r.get(2)?;
            let chg: Vec<u8> = r.get(3)?;
            let algo: i64 = r.get(4)?;
            let oid_b: Vec<u8> = r.get(5)?;
            let off: i64 = r.get(6)?;
            let snap: String = r.get(7)?;
            let db_json: Option<String> = r.get(8)?;
            let eff: String = r.get(9)?;
            let phase: String = r.get(10)?;
            let created_ns: i64 = r.get(11)?;
            let updated_ns: i64 = r.get(12)?;
            Ok((cid, parent, camp, chg, algo, oid_b, off, snap, db_json, eff, phase, created_ns, updated_ns))
        },
    )
    .map_err(|e| KernelError::Storage(format!("load checkpoint: {e}")))
    .and_then(|(cid, parent, camp, chg, algo, oid_b, off, snap, db_json, eff, phase, created_ns, updated_ns)| {
        let oid_algo = if algo == 1 { RepoHashAlgo::Sha1 } else { RepoHashAlgo::Sha256 };
        let db_branch = match db_json {
            Some(j) => Some(serde_json::from_str(&j).map_err(|e| KernelError::Storage(format!("db_branch json: {e}")))?),
            None => None,
        };
        Ok(HolisticCheckpoint {
            checkpoint_id: CheckpointId(bytes_to_uuid(&cid)?),
            parent_checkpoint_id: match parent {
                Some(p) => Some(CheckpointId(bytes_to_uuid(&p)?)),
                None => None,
            },
            campaign_id: CampaignId(bytes_to_uuid(&camp)?),
            change_id: ChangeId(bytes_to_16(&chg)?),
            worktree_oid: Oid { algo: oid_algo, bytes: bytes_to_32(&oid_b)? },
            session_log_offset: ByteOffset(off as u64),
            sqlite_snapshot_id: snap,
            db_branch,
            effect_class: if eff == "NonReversible" { EffectClass::NonReversible } else { EffectClass::Reversible },
            phase: parse_checkpoint_phase(&phase)?,
            created_ns,
            updated_ns,
        })
    })
}

fn row_to_dag_node(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<DagNode, KernelError>> {
    let tid: Vec<u8> = r.get(0)?;
    let cid: Vec<u8> = r.get(1)?;
    let chg: Vec<u8> = r.get(2)?;
    let kind_s: String = r.get(3)?;
    let state_s: String = r.get(4)?;
    let generation: i64 = r.get(5)?;
    let att: i64 = r.get(6)?;
    let rework: Option<Vec<u8>> = r.get(7)?;
    let max_gen: i64 = r.get(8)?;
    let max_att: i64 = r.get(9)?;
    let prio: i64 = r.get(10)?;
    let sha: Vec<u8> = r.get(11)?;
    let created_ns: i64 = r.get(12)?;
    let updated_ns: i64 = r.get(13)?;

    Ok((|| {
        Ok(DagNode {
            task_id: TaskId(bytes_to_uuid(&tid)?),
            campaign_id: CampaignId(bytes_to_uuid(&cid)?),
            change_id: ChangeId(bytes_to_16(&chg)?),
            kind: parse_node_kind(&kind_s)?,
            state: parse_node_state(&state_s)?,
            generation: Generation(generation as u32),
            attempt: att as u32,
            rework_of: match rework {
                Some(b) => Some(TaskId(bytes_to_uuid(&b)?)),
                None => None,
            },
            rework_policy: ReworkPolicy {
                max_generations: max_gen as u32,
                max_attempts_per_generation: max_att as u32,
            },
            priority: match prio {
                0 => ResourcePriority::BackgroundIo,
                1 => ResourcePriority::Batch,
                2 => ResourcePriority::Foreground,
                _ => ResourcePriority::Interactive,
            },
            payload_sha256: Sha256Digest(bytes_to_32(&sha)?),
            created_ns,
            updated_ns,
        })
    })())
}

fn row_to_lease(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<LeaseRecord, KernelError>> {
    let lid: Vec<u8> = r.get(0)?;
    let tid: Vec<u8> = r.get(1)?;
    let wid: Vec<u8> = r.get(2)?;
    let generation: i64 = r.get(3)?;
    let fence: i64 = r.get(4)?;
    let acq: i64 = r.get(5)?;
    let exp: i64 = r.get(6)?;
    let hb: i64 = r.get(7)?;
    let rel: Option<i64> = r.get(8)?;
    Ok((|| {
        Ok(LeaseRecord {
            lease_id: LeaseId(bytes_to_uuid(&lid)?),
            task_id: TaskId(bytes_to_uuid(&tid)?),
            worker_id: WorkerId(bytes_to_uuid(&wid)?),
            generation: Generation(generation as u32),
            fencing_token: fence as u64,
            acquired_ns: acq,
            expires_ns: exp,
            heartbeat_ns: hb,
            released_ns: rel,
        })
    })())
}

fn bytes_to_uuid(raw: &[u8]) -> Result<Uuid, KernelError> {
    Uuid::from_slice(raw).map_err(|e| KernelError::Storage(format!("invalid uuid blob: {e}")))
}

fn bytes_to_16(raw: &[u8]) -> Result<[u8; 16], KernelError> {
    raw.try_into()
        .map_err(|_| KernelError::Storage("expected 16-byte blob".into()))
}

fn bytes_to_32(raw: &[u8]) -> Result<[u8; 32], KernelError> {
    raw.try_into()
        .map_err(|_| KernelError::Storage("expected 32-byte blob".into()))
}

fn parse_node_kind(s: &str) -> Result<NodeKind, KernelError> {
    match s {
        "Plan" => Ok(NodeKind::Plan),
        "Edit" => Ok(NodeKind::Edit),
        "Build" => Ok(NodeKind::Build),
        "Verify" => Ok(NodeKind::Verify),
        "OracleProbe" => Ok(NodeKind::OracleProbe),
        "Review" => Ok(NodeKind::Review),
        "RefineryMerge" => Ok(NodeKind::RefineryMerge),
        "Checkpoint" => Ok(NodeKind::Checkpoint),
        "InboxTrigger" => Ok(NodeKind::InboxTrigger),
        other => Err(KernelError::Storage(format!("unknown NodeKind `{other}`"))),
    }
}

fn parse_node_state(s: &str) -> Result<NodeState, KernelError> {
    match s {
        "Pending" => Ok(NodeState::Pending),
        "Ready" => Ok(NodeState::Ready),
        "Leased" => Ok(NodeState::Leased),
        "Succeeded" => Ok(NodeState::Succeeded),
        "Failed" => Ok(NodeState::Failed),
        "Quarantined" => Ok(NodeState::Quarantined),
        "Cancelled" => Ok(NodeState::Cancelled),
        "Skipped" => Ok(NodeState::Skipped),
        other => Err(KernelError::Storage(format!("unknown NodeState `{other}`"))),
    }
}

fn parse_worker_state(s: &str) -> Result<WorkerState, KernelError> {
    match s {
        "Idle" => Ok(WorkerState::Idle),
        "Active" => Ok(WorkerState::Active),
        "Backoff" => Ok(WorkerState::Backoff),
        "Quarantined" => Ok(WorkerState::Quarantined),
        "Evicted" => Ok(WorkerState::Evicted),
        other => Err(KernelError::Storage(format!(
            "unknown WorkerState `{other}`"
        ))),
    }
}

fn parse_checkpoint_phase(s: &str) -> Result<CheckpointPhase, KernelError> {
    match s {
        "Preparing" => Ok(CheckpointPhase::Preparing),
        "Committed" => Ok(CheckpointPhase::Committed),
        "RollingBack" => Ok(CheckpointPhase::RollingBack),
        "Reverted" => Ok(CheckpointPhase::Reverted),
        "Degraded" => Ok(CheckpointPhase::Degraded),
        other => Err(KernelError::Storage(format!(
            "unknown CheckpointPhase `{other}`"
        ))),
    }
}

fn audit_category_name(cat: srx_kernel::AuditCategory) -> &'static str {
    use srx_kernel::AuditCategory;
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

fn parse_audit_category(s: &str) -> Result<srx_kernel::AuditCategory, KernelError> {
    use srx_kernel::AuditCategory;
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

fn query_preemptible_guest_grants(
    tx: &rusqlite::Transaction<'_>,
    gpu_cap_only: bool,
) -> Result<Vec<ResourceGrant>, KernelError> {
    let sql = if gpu_cap_only {
        "SELECT grant_id, holder_id, effective_priority, cpu_rss_bytes, gpu_vram_bytes,
                codec_slots, parent_grant_id, expires_ns, soft_unload_sent_ns,
                granted_ns, pid, state
         FROM resource_grants
         WHERE lease_origin != 0 AND single_gpu_cap = 1 AND state IN ('Active','Revoking')
         ORDER BY effective_priority ASC, granted_ns ASC"
    } else {
        "SELECT grant_id, holder_id, effective_priority, cpu_rss_bytes, gpu_vram_bytes,
                codec_slots, parent_grant_id, expires_ns, soft_unload_sent_ns,
                granted_ns, pid, state
         FROM resource_grants
         WHERE lease_origin != 0 AND state IN ('Active','Revoking')
         ORDER BY effective_priority ASC, granted_ns ASC"
    };
    let mut stmt = tx
        .prepare(sql)
        .map_err(|e| KernelError::Storage(format!("prepare guest victims: {e}")))?;
    let rows = stmt
        .query_map([], |r| {
            let gid: Vec<u8> = r.get(0)?;
            let hid: Vec<u8> = r.get(1)?;
            let prio: i64 = r.get(2)?;
            let cpu: i64 = r.get(3)?;
            let gpu: i64 = r.get(4)?;
            let codecs: i64 = r.get(5)?;
            let parent: Option<Vec<u8>> = r.get(6)?;
            let expires_ns: i64 = r.get(7)?;
            let soft_unload_sent_ns: Option<i64> = r.get(8)?;
            let granted_ns: i64 = r.get(9)?;
            let pid: Option<i64> = r.get(10)?;
            let state_s: String = r.get(11)?;
            Ok((
                gid,
                hid,
                prio,
                cpu,
                gpu,
                codecs,
                parent,
                expires_ns,
                soft_unload_sent_ns,
                granted_ns,
                pid,
                state_s,
            ))
        })
        .map_err(|e| KernelError::Storage(format!("query guest victims: {e}")))?;
    let mut victims = Vec::new();
    for row in rows {
        let (
            gid,
            hid,
            prio,
            cpu,
            gpu,
            codecs,
            parent,
            expires_ns,
            soft_unload_sent_ns,
            granted_ns,
            pid,
            state_s,
        ) = row.map_err(|e| KernelError::Storage(format!("read guest victim row: {e}")))?;
        let gid_arr: [u8; 16] = gid
            .try_into()
            .map_err(|_| KernelError::Storage("invalid grant_id length".into()))?;
        let hid_arr: [u8; 16] = hid
            .try_into()
            .map_err(|_| KernelError::Storage("invalid holder_id length".into()))?;
        let parent_grant_id = match parent {
            Some(bytes) => {
                let arr: [u8; 16] = bytes
                    .try_into()
                    .map_err(|_| KernelError::Storage("invalid parent_grant_id length".into()))?;
                Some(Uuid::from_bytes(arr))
            }
            None => None,
        };
        let cpu_rss_bytes = u64::try_from(cpu).map_err(|_| {
            KernelError::Storage("negative cpu_rss_bytes in resource_grants".into())
        })?;
        let gpu_vram_bytes = u64::try_from(gpu).map_err(|_| {
            KernelError::Storage("negative gpu_vram_bytes in resource_grants".into())
        })?;
        let codec_slots = u32::try_from(codecs)
            .map_err(|_| KernelError::Storage("invalid codec_slots in resource_grants".into()))?;
        victims.push(ResourceGrant {
            grant_id: Uuid::from_bytes(gid_arr),
            holder_id: WorkerId(Uuid::from_bytes(hid_arr)),
            effective_priority: priority_from_i64(prio)?,
            cpu_rss_bytes,
            gpu_vram_bytes,
            codec_slots,
            parent_grant_id,
            expires_ns,
            soft_unload_sent_ns,
            granted_ns,
            pid: pid.and_then(|p| u32::try_from(p).ok()),
            state: parse_lease_state(&state_s)?,
        });
    }
    Ok(victims)
}

fn parse_lease_state(s: &str) -> Result<LeaseState, KernelError> {
    match s {
        "Active" => Ok(LeaseState::Active),
        "Revoking" => Ok(LeaseState::Revoking),
        "Released" => Ok(LeaseState::Released),
        other => Err(KernelError::Storage(format!(
            "unknown LeaseState `{other}`"
        ))),
    }
}

fn priority_from_i64(val: i64) -> Result<ResourcePriority, KernelError> {
    match val {
        0 => Ok(ResourcePriority::BackgroundIo),
        1 => Ok(ResourcePriority::Batch),
        2 => Ok(ResourcePriority::Foreground),
        3 => Ok(ResourcePriority::Interactive),
        other => Err(KernelError::Storage(format!(
            "unknown ResourcePriority `{other}`"
        ))),
    }
}

impl ResourceLeaseBroker for KernelStore {
    fn request_slot(
        &self,
        req: &ResourceRequest,
        now_ns: i64,
    ) -> Result<Option<ResourceGrant>, KernelError> {
        match self.request_slot_or_preempt(req, LeaseOrigin::Local, now_ns)? {
            SlotDecision::Granted(grant) => Ok(Some(grant)),
            SlotDecision::Denied | SlotDecision::PreemptRequired { .. } => Ok(None),
        }
    }

    fn request_slot_or_preempt(
        &self,
        req: &ResourceRequest,
        origin: LeaseOrigin,
        now_ns: i64,
    ) -> Result<SlotDecision, KernelError> {
        const LAPTOP_BUDGET_GATE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
        if req.ttl_ns <= 0 {
            return Ok(SlotDecision::Denied);
        }
        if origin != LeaseOrigin::Local && req.priority != ResourcePriority::BackgroundIo {
            return Ok(SlotDecision::Denied);
        }
        let budget = self.host_budget_bytes.load(Ordering::Acquire);
        if budget == 0 {
            return Ok(SlotDecision::Denied);
        }
        let cpu_i64 = i64::try_from(req.cpu_rss_bytes)
            .map_err(|_| KernelError::Storage("cpu_rss_bytes exceeds i64".into()))?;
        let gpu_i64 = i64::try_from(req.gpu_vram_bytes)
            .map_err(|_| KernelError::Storage("gpu_vram_bytes exceeds i64".into()))?;
        let pid_i64 = req.pid.map(i64::from);

        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin request_slot tx: {e}")))?;

        tx.execute(
            "UPDATE resource_grants SET state = 'Released' WHERE expires_ns <= ?1 AND state != 'Released'",
            params![now_ns],
        )
        .map_err(|e| KernelError::Storage(format!("expire resource_grants: {e}")))?;

        if origin != LeaseOrigin::Local
            && req.gpu_vram_bytes > 0
            && budget <= LAPTOP_BUDGET_GATE_BYTES
        {
            let active_local: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM resource_grants WHERE lease_origin = 0 AND state IN ('Active','Revoking')",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| KernelError::Storage(format!("count active local grants: {e}")))?;
            if active_local > 0 {
                return Ok(SlotDecision::Denied);
            }
        }

        let req_bytes: u128 = u128::from(req.cpu_rss_bytes)
            .checked_add(u128::from(req.gpu_vram_bytes))
            .ok_or_else(|| KernelError::Storage("resource request overflow".into()))?;
        let mut total_used: u128 = req_bytes;
        let mut local_used: u128 = if origin == LeaseOrigin::Local {
            req_bytes
        } else {
            0
        };
        {
            let mut stmt = tx
                .prepare(
                    "SELECT cpu_rss_bytes, gpu_vram_bytes, lease_origin
                     FROM resource_grants
                     WHERE state IN ('Active','Revoking')",
                )
                .map_err(|e| KernelError::Storage(format!("prepare sum grants: {e}")))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("query sum grants: {e}")))?;
            for row in rows {
                let (c, g, row_origin) =
                    row.map_err(|e| KernelError::Storage(format!("row sum: {e}")))?;
                let c_u = u64::try_from(c).map_err(|_| {
                    KernelError::Storage("negative cpu_rss_bytes in resource_grants".into())
                })?;
                let g_u = u64::try_from(g).map_err(|_| {
                    KernelError::Storage("negative gpu_vram_bytes in resource_grants".into())
                })?;
                let row_bytes = u128::from(c_u)
                    .checked_add(u128::from(g_u))
                    .ok_or_else(|| KernelError::Storage("active grant bytes overflow".into()))?;
                total_used = total_used
                    .checked_add(row_bytes)
                    .ok_or_else(|| KernelError::Storage("active grants sum overflow".into()))?;
                if row_origin == 0 {
                    local_used = local_used
                        .checked_add(row_bytes)
                        .ok_or_else(|| KernelError::Storage("local grants sum overflow".into()))?;
                }
            }
        }
        if total_used > u128::from(budget) {
            if origin == LeaseOrigin::Local && local_used <= u128::from(budget) {
                let victims = query_preemptible_guest_grants(&tx, false)?;
                if !victims.is_empty() {
                    return Ok(SlotDecision::PreemptRequired { victims });
                }
            }
            return Ok(SlotDecision::Denied);
        }

        let grant_id = Uuid::now_v7();
        let expires_ns = now_ns.saturating_add(req.ttl_ns);
        // `UiEffects` exemption applies strictly to local leases so guests cannot spoof it.
        let single_gpu_cap =
            if origin == LeaseOrigin::Local && req.holder_id == WORKER_ID_UI_EFFECTS {
                0i64
            } else {
                i64::from(req.single_gpu_cap)
            };
        let insert_res = tx.execute(
            "INSERT INTO resource_grants (
                grant_id, holder_id, effective_priority, cpu_rss_bytes, gpu_vram_bytes,
                codec_slots, parent_grant_id, expires_ns, soft_unload_sent_ns,
                granted_ns, pid, state, single_gpu_cap, lease_origin
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10, 'Active', ?11, ?12)",
            params![
                grant_id.as_bytes().as_slice(),
                req.holder_id.0.as_bytes().as_slice(),
                i64::from(req.priority as u8),
                cpu_i64,
                gpu_i64,
                i64::from(req.codec_slots),
                req.parent_grant_id.map(|u| u.as_bytes().to_vec()),
                expires_ns,
                now_ns,
                pid_i64,
                single_gpu_cap,
                i64::from(origin as u8),
            ],
        );
        match insert_res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                if origin == LeaseOrigin::Local {
                    let victims = query_preemptible_guest_grants(&tx, true)?;
                    if !victims.is_empty() {
                        return Ok(SlotDecision::PreemptRequired { victims });
                    }
                }
                return Ok(SlotDecision::Denied);
            }
            Err(e) => return Err(KernelError::Storage(format!("insert resource_grant: {e}"))),
        }

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit request_slot tx: {e}")))?;

        Ok(SlotDecision::Granted(ResourceGrant {
            grant_id,
            holder_id: req.holder_id,
            effective_priority: req.priority,
            cpu_rss_bytes: req.cpu_rss_bytes,
            gpu_vram_bytes: req.gpu_vram_bytes,
            codec_slots: req.codec_slots,
            parent_grant_id: req.parent_grant_id,
            expires_ns,
            soft_unload_sent_ns: None,
            granted_ns: now_ns,
            pid: req.pid,
            state: LeaseState::Active,
        }))
    }

    fn release_slot(&self, grant_id: Uuid, _now_ns: i64) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE resource_grants SET state = 'Released' WHERE grant_id = ?1",
            params![grant_id.as_bytes().as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("release_slot: {e}")))?;
        Ok(())
    }

    fn update_pressure(
        &self,
        level: PressureLevel,
        now_ns: i64,
    ) -> Result<Vec<WorkerId>, KernelError> {
        let mut max_prio: i64 = match level {
            PressureLevel::Nominal => return Ok(Vec::new()),
            PressureLevel::Elevated => i64::from(ResourcePriority::Batch as u8),
            PressureLevel::Critical => i64::from(ResourcePriority::Foreground as u8),
        };
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin update_pressure tx: {e}")))?;

        // Staged eviction under Critical pressure: revoke BackgroundIo (0) first to spare
        // resident Foreground local LLMs before escalating to Foreground grants.
        if level == PressureLevel::Critical {
            let bg_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM resource_grants
                     WHERE state = 'Active' AND expires_ns > ?1 AND effective_priority = ?2",
                    params![now_ns, i64::from(ResourcePriority::BackgroundIo as u8)],
                    |r| r.get(0),
                )
                .map_err(|e| KernelError::Storage(format!("count background_io grants: {e}")))?;
            if bg_count > 0 {
                max_prio = i64::from(ResourcePriority::BackgroundIo as u8);
            }
        }

        let mut workers = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT holder_id FROM resource_grants
                     WHERE state = 'Active' AND expires_ns > ?1 AND effective_priority <= ?2
                     ORDER BY effective_priority ASC, granted_ns ASC",
                )
                .map_err(|e| KernelError::Storage(format!("prepare pressure holders: {e}")))?;
            let rows = stmt
                .query_map(params![now_ns, max_prio], |r| r.get::<_, Vec<u8>>(0))
                .map_err(|e| KernelError::Storage(format!("query pressure holders: {e}")))?;
            for row in rows {
                let bytes =
                    row.map_err(|e| KernelError::Storage(format!("row pressure holder: {e}")))?;
                workers.push(WorkerId(bytes_to_uuid(&bytes)?));
            }
        }
        tx.execute(
            "UPDATE resource_grants
             SET state = 'Revoking', soft_unload_sent_ns = ?1
             WHERE state = 'Active' AND expires_ns > ?1 AND effective_priority <= ?2",
            params![now_ns, max_prio],
        )
        .map_err(|e| KernelError::Storage(format!("update pressure grants: {e}")))?;

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit update_pressure tx: {e}")))?;
        Ok(workers)
    }

    fn reclaim_expired_donations(&self, now_ns: i64) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE resource_grants SET state = 'Released' WHERE expires_ns <= ?1 AND state != 'Released'",
                params![now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("reclaim_expired_donations: {e}")))?;
        Ok(changed as u64)
    }

    fn promote_aged_batch(&self, now_ns: i64) -> Result<u64, KernelError> {
        let cutoff = now_ns.saturating_sub(AGED_BATCH_PROMOTE_NS);
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE resource_grants
                 SET effective_priority = ?1
                 WHERE state = 'Active' AND lease_origin = 0 AND effective_priority = ?2
                   AND expires_ns > ?3 AND granted_ns <= ?4
                   AND holder_id != ?5",
                params![
                    i64::from(ResourcePriority::Foreground as u8),
                    i64::from(ResourcePriority::Batch as u8),
                    now_ns,
                    cutoff,
                    WORKER_ID_UI_EFFECTS.0.as_bytes().as_slice()
                ],
            )
            .map_err(|e| KernelError::Storage(format!("promote_aged_batch: {e}")))?;
        Ok(changed as u64)
    }

    fn list_active_grants(&self, now_ns: i64) -> Result<Vec<ResourceGrant>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT grant_id, holder_id, effective_priority, cpu_rss_bytes, gpu_vram_bytes,
                        codec_slots, parent_grant_id, expires_ns, soft_unload_sent_ns,
                        granted_ns, pid, state
                 FROM resource_grants
                 WHERE state IN ('Active','Revoking') AND expires_ns > ?1
                 ORDER BY granted_ns ASC, grant_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_active_grants: {e}")))?;
        let rows = stmt
            .query_map(params![now_ns], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                    r.get::<_, String>(11)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_active_grants: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (
                gid,
                hid,
                prio,
                cpu,
                gpu,
                codec,
                parent,
                expires_ns,
                soft_unload_sent_ns,
                granted_ns,
                pid,
                state_s,
            ) = row.map_err(|e| KernelError::Storage(format!("row list_active_grants: {e}")))?;
            let parent_grant_id = parent.map(|b| bytes_to_uuid(&b)).transpose()?;
            out.push(ResourceGrant {
                grant_id: bytes_to_uuid(&gid)?,
                holder_id: WorkerId(bytes_to_uuid(&hid)?),
                effective_priority: priority_from_i64(prio)?,
                cpu_rss_bytes: u64::try_from(cpu).unwrap_or(0),
                gpu_vram_bytes: u64::try_from(gpu).unwrap_or(0),
                codec_slots: u32::try_from(codec).unwrap_or(0),
                parent_grant_id,
                expires_ns,
                soft_unload_sent_ns,
                granted_ns,
                pid: pid.and_then(|p| u32::try_from(p).ok()),
                state: parse_lease_state(&state_s)?,
            });
        }
        Ok(out)
    }
}

impl KernelStore {
    /// Upserts one peer trust policy row in `mesh_peer_trust` (`KERNEL_V7_USER_VERSION = 7`).
    pub fn upsert_mesh_peer_trust(
        &self,
        req: &srx_proto::MeshPeerTrustUpdateReq,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO mesh_peer_trust (
                device_id, trust_tier, allow_compute, allow_infer, max_cache_mib, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(device_id) DO UPDATE SET
                trust_tier = excluded.trust_tier,
                allow_compute = excluded.allow_compute,
                allow_infer = excluded.allow_infer,
                max_cache_mib = excluded.max_cache_mib,
                updated_ns = excluded.updated_ns",
            params![
                req.device_id.as_slice(),
                i64::from(req.trust_tier as u8),
                i64::from(u8::from(req.allow_compute)),
                i64::from(u8::from(req.allow_infer)),
                i64::from(req.max_cache_mib),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_mesh_peer_trust: {e}")))?;
        Ok(())
    }

    /// Lists all rows in `mesh_peer_trust` ordered by `device_id`.
    pub fn list_mesh_peer_trust(
        &self,
    ) -> Result<Vec<srx_proto::MeshPeerTrustUpdateReq>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT device_id, trust_tier, allow_compute, allow_infer, max_cache_mib
                 FROM mesh_peer_trust
                 ORDER BY device_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_mesh_peer_trust: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_mesh_peer_trust: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (id_bytes, tier_raw, allow_compute, allow_infer, max_cache_mib) =
                row.map_err(|e| KernelError::Storage(format!("row list_mesh_peer_trust: {e}")))?;
            let device_id: [u8; 16] = id_bytes.try_into().map_err(|_| {
                KernelError::Storage("invalid mesh_peer_trust device_id length".into())
            })?;
            let trust_tier = match tier_raw {
                1 => srx_proto::MeshTrustTier::PersonalFleet,
                2 => srx_proto::MeshTrustTier::TeamPeer,
                other => {
                    return Err(KernelError::Storage(format!(
                        "invalid mesh_peer_trust trust_tier {other}"
                    )));
                }
            };
            out.push(srx_proto::MeshPeerTrustUpdateReq {
                device_id,
                trust_tier,
                allow_compute: allow_compute != 0,
                allow_infer: allow_infer != 0,
                max_cache_mib: u32::try_from(max_cache_mib).unwrap_or(0),
            });
        }
        Ok(out)
    }

    /// Lists Ed25519 `node_id` keys of all non-revoked `paired_devices` rows.
    pub fn list_active_paired_node_ids(&self) -> Result<Vec<[u8; 32]>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT node_id FROM paired_devices WHERE revoked = 0 ORDER BY device_id ASC")
            .map_err(|e| {
                KernelError::Storage(format!("prepare list_active_paired_node_ids: {e}"))
            })?;
        let rows = stmt
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .map_err(|e| KernelError::Storage(format!("query list_active_paired_node_ids: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row.map_err(|e| {
                KernelError::Storage(format!("row list_active_paired_node_ids: {e}"))
            })?;
            let node_id: [u8; 32] = bytes.try_into().map_err(|_| {
                KernelError::Storage("invalid paired_devices node_id length".into())
            })?;
            out.push(node_id);
        }
        Ok(out)
    }

    /// Releases every active guest (`lease_origin != 0`) row in `resource_grants`.
    pub fn release_active_guest_grants(&self, _now_ns: i64) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE resource_grants SET state = 'Released' WHERE lease_origin != 0 AND state != 'Released'",
                [],
            )
            .map_err(|e| KernelError::Storage(format!("release_active_guest_grants: {e}")))?;
        Ok(changed)
    }

    /// Returns `(backup_path, completed_ns)` if a pre-DDL backup awaits the `24 h` hold gate.
    pub fn pending_migration_backup(&self) -> Result<Option<(String, i64)>, KernelError> {
        let conn = self.lock()?;
        let path: Option<String> = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = ?1",
                params![MIGRATION_BACKUP_PATH_KEY],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read migration_backup_path: {e}")))?;
        let ts_raw: Option<String> = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = ?1",
                params![MIGRATION_COMPLETED_NS_KEY],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read migration_completed_ns: {e}")))?;
        match (path, ts_raw) {
            (Some(p), Some(t)) => {
                let completed_ns = t.parse::<i64>().map_err(|e| {
                    KernelError::Storage(format!("invalid migration_completed_ns '{t}': {e}"))
                })?;
                Ok(Some((p, completed_ns)))
            }
            _ => Ok(None),
        }
    }

    /// Removes the migration backup once `24 h` have elapsed after migration.
    pub fn finalize_migration_backup(&self, now_ns: i64) -> Result<bool, KernelError> {
        let Some((backup_str, completed_ns)) = self.pending_migration_backup()? else {
            return Ok(false);
        };
        if now_ns < completed_ns.saturating_add(MIGRATION_BACKUP_HOLD_NS) {
            return Ok(false);
        }
        let backup_path = Path::new(&backup_str);
        validate_migration_backup_path(backup_path, self.db_path.as_deref())?;
        match std::fs::symlink_metadata(backup_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(KernelError::Storage(format!(
                        "refusing to delete symlink or non-file backup {}",
                        backup_path.display()
                    )));
                }
                std::fs::remove_file(backup_path).map_err(|e| {
                    KernelError::Storage(format!(
                        "remove migration backup {} failed: {e}",
                        backup_path.display()
                    ))
                })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(KernelError::Storage(format!(
                    "inspect migration backup {} failed: {e}",
                    backup_path.display()
                )));
            }
        }
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM schema_meta WHERE key IN (?1, ?2)",
            params![MIGRATION_BACKUP_PATH_KEY, MIGRATION_COMPLETED_NS_KEY],
        )
        .map_err(|e| KernelError::Storage(format!("clear migration backup meta: {e}")))?;
        Ok(true)
    }

    /// Inserts or updates one advisory TTL-leased [`FileEditIntentRecord`].
    pub fn upsert_file_edit_intent(&self, rec: &FileEditIntentRecord) -> Result<(), KernelError> {
        validate_rel_intent_path(&rec.rel_path)?;
        if !matches!(rec.intent_kind.as_str(), "Read" | "Edit" | "Refactor") {
            return Err(KernelError::Storage(format!(
                "invalid intent_kind '{}'",
                rec.intent_kind
            )));
        }
        if rec.expires_ns <= rec.created_ns {
            return Err(KernelError::Storage(
                "file_edit_intents expires_ns must exceed created_ns".to_owned(),
            ));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO file_edit_intents (
                intent_id, worktree_id, rel_path, holder_session_id, intent_kind, expires_ns, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(intent_id) DO UPDATE SET
                rel_path = excluded.rel_path,
                intent_kind = excluded.intent_kind,
                expires_ns = excluded.expires_ns",
            params![
                rec.intent_id.as_bytes().as_slice(),
                rec.worktree_id.as_slice(),
                rec.rel_path,
                rec.holder_session_id.as_slice(),
                rec.intent_kind,
                rec.expires_ns,
                rec.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_file_edit_intent failed: {e}")))?;
        Ok(())
    }

    /// Lists unexpired advisory edit intents for `worktree_id` at `now_ns`.
    pub fn list_active_file_edit_intents(
        &self,
        worktree_id: [u8; 16],
        now_ns: i64,
    ) -> Result<Vec<FileEditIntentRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT intent_id, worktree_id, rel_path, holder_session_id, intent_kind, expires_ns, created_ns
                 FROM file_edit_intents
                 WHERE worktree_id = ?1 AND expires_ns > ?2
                 ORDER BY created_ns ASC, intent_id ASC",
            )
            .map_err(|e| {
                KernelError::Storage(format!("prepare list_active_file_edit_intents: {e}"))
            })?;
        let rows = stmt
            .query_map(params![worktree_id.as_slice(), now_ns], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| {
                KernelError::Storage(format!("query list_active_file_edit_intents: {e}"))
            })?;
        let mut out = Vec::new();
        for row in rows {
            let (iid, wt, rel_path, sess, intent_kind, expires_ns, created_ns) =
                row.map_err(|e| KernelError::Storage(format!("row file_edit_intent: {e}")))?;
            out.push(FileEditIntentRecord {
                intent_id: bytes_to_uuid(&iid)?,
                worktree_id: *bytes_to_uuid(&wt)?.as_bytes(),
                rel_path,
                holder_session_id: *bytes_to_uuid(&sess)?.as_bytes(),
                intent_kind,
                expires_ns,
                created_ns,
            });
        }
        Ok(out)
    }

    /// Releases one advisory edit intent by ID.
    pub fn release_file_edit_intent(&self, intent_id: Uuid) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM file_edit_intents WHERE intent_id = ?1",
            params![intent_id.as_bytes().as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("release_file_edit_intent failed: {e}")))
    }

    /// Prunes expired advisory edit intents at `now_ns`.
    pub fn prune_expired_file_edit_intents(&self, now_ns: i64) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM file_edit_intents WHERE expires_ns <= ?1",
            params![now_ns],
        )
        .map_err(|e| KernelError::Storage(format!("prune_expired_file_edit_intents failed: {e}")))
    }

    /// Inserts or updates one [`LocalAutomationRecord`].
    pub fn upsert_local_automation(&self, rec: &LocalAutomationRecord) -> Result<(), KernelError> {
        validate_clean_field("repo_root", &rec.repo_root, 1_024)?;
        if Path::new(&rec.repo_root)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(KernelError::Storage(
                "local_automations repo_root must not contain '..'".to_owned(),
            ));
        }
        validate_clean_field("cron_expr", &rec.cron_expr, 256)?;
        if rec.prompt_text.trim().is_empty()
            || rec
                .prompt_text
                .chars()
                .any(|c| (c.is_control() && c != '\n' && c != '\t') || is_invisible_format(c))
        {
            return Err(KernelError::Storage(
                "local_automations prompt_text must be non-empty and free of control or BiDi chars"
                    .to_owned(),
            ));
        }
        if rec.prompt_text.len() > MAX_AUTOMATION_PROMPT_BYTES {
            return Err(KernelError::Storage(
                "local_automations prompt_text exceeds 16 KiB".to_owned(),
            ));
        }
        if !(0..=3).contains(&rec.autonomy_mode) || !(0..=2).contains(&rec.egress_tier) {
            return Err(KernelError::Storage(
                "local_automations autonomy_mode or egress_tier out of range".to_owned(),
            ));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO local_automations (
                automation_id, repo_root, cron_expr, prompt_text, autonomy_mode, egress_tier,
                enabled, last_run_ns, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(automation_id) DO UPDATE SET
                repo_root = excluded.repo_root,
                cron_expr = excluded.cron_expr,
                prompt_text = excluded.prompt_text,
                autonomy_mode = excluded.autonomy_mode,
                egress_tier = excluded.egress_tier,
                enabled = excluded.enabled,
                last_run_ns = excluded.last_run_ns",
            params![
                rec.automation_id.as_slice(),
                rec.repo_root,
                rec.cron_expr,
                rec.prompt_text,
                rec.autonomy_mode,
                rec.egress_tier,
                i64::from(rec.enabled),
                rec.last_run_ns,
                rec.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_local_automation failed: {e}")))?;
        Ok(())
    }

    /// Lists all [`LocalAutomationRecord`] rows ordered by creation time.
    pub fn list_local_automations(&self) -> Result<Vec<LocalAutomationRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT automation_id, repo_root, cron_expr, prompt_text, autonomy_mode,
                        egress_tier, enabled, last_run_ns, created_ns
                 FROM local_automations
                 ORDER BY created_ns ASC, automation_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_local_automations: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_local_automations: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (
                aid,
                repo_root,
                cron_expr,
                prompt_text,
                autonomy_mode,
                egress_tier,
                enabled,
                last_run_ns,
                created_ns,
            ) = row.map_err(|e| KernelError::Storage(format!("row local_automations: {e}")))?;
            out.push(LocalAutomationRecord {
                automation_id: *bytes_to_uuid(&aid)?.as_bytes(),
                repo_root,
                cron_expr,
                prompt_text,
                autonomy_mode,
                egress_tier,
                enabled: enabled != 0,
                last_run_ns,
                created_ns,
            });
        }
        Ok(out)
    }

    /// Updates `last_run_ns` for one local automation entry.
    pub fn mark_local_automation_run(
        &self,
        automation_id: [u8; 16],
        run_ns: i64,
    ) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE local_automations SET last_run_ns = ?1 WHERE automation_id = ?2",
            params![run_ns, automation_id.as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("mark_local_automation_run failed: {e}")))
    }

    /// Reads one [`LocalAutomationRecord`] by `automation_id`.
    pub fn get_local_automation(
        &self,
        automation_id: [u8; 16],
    ) -> Result<Option<LocalAutomationRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT automation_id, repo_root, cron_expr, prompt_text, autonomy_mode,
                        egress_tier, enabled, last_run_ns, created_ns
                 FROM local_automations
                 WHERE automation_id = ?1",
            )
            .map_err(|e| KernelError::Storage(format!("prepare get_local_automation: {e}")))?;
        let mut rows = stmt
            .query_map(params![automation_id.as_slice()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query get_local_automation: {e}")))?;
        let Some(row) = rows.next() else {
            return Ok(None);
        };
        let (
            aid,
            repo_root,
            cron_expr,
            prompt_text,
            autonomy_mode,
            egress_tier,
            enabled,
            last_run_ns,
            created_ns,
        ) = row.map_err(|e| KernelError::Storage(format!("row get_local_automation: {e}")))?;
        Ok(Some(LocalAutomationRecord {
            automation_id: *bytes_to_uuid(&aid)?.as_bytes(),
            repo_root,
            cron_expr,
            prompt_text,
            autonomy_mode,
            egress_tier,
            enabled: enabled != 0,
            last_run_ns,
            created_ns,
        }))
    }

    /// Enables or disables one local automation row. Returns `true` if a row changed.
    pub fn set_local_automation_enabled(
        &self,
        automation_id: [u8; 16],
        enabled: bool,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE local_automations SET enabled = ?1 WHERE automation_id = ?2",
                params![i64::from(enabled), automation_id.as_slice()],
            )
            .map_err(|e| {
                KernelError::Storage(format!("set_local_automation_enabled failed: {e}"))
            })?;
        Ok(changed > 0)
    }

    /// Deletes one local automation row. Returns `true` if a row was removed.
    pub fn delete_local_automation(&self, automation_id: [u8; 16]) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let deleted = conn
            .execute(
                "DELETE FROM local_automations WHERE automation_id = ?1",
                params![automation_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("delete_local_automation failed: {e}")))?;
        Ok(deleted > 0)
    }

    /// Saves a [`UnifiedLoopRunRecord`] with generation capped to `1..=50`.
    pub fn save_unified_loop_run(&self, rec: &UnifiedLoopRunRecord) -> Result<(), KernelError> {
        validate_clean_field("task_key", &rec.task_key, 256)?;
        if !(1..=srx_kernel::MAX_LOOP_GENERATIONS).contains(&rec.generation) {
            return Err(KernelError::Storage(format!(
                "unified_loop_runs generation {} exceeds 1..={}",
                rec.generation,
                srx_kernel::MAX_LOOP_GENERATIONS
            )));
        }
        if rec.snapshot_json.len() > MAX_LOOP_SNAPSHOT_BYTES {
            return Err(KernelError::Storage(
                "unified_loop_runs snapshot_json exceeds 256 KiB".to_owned(),
            ));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO unified_loop_runs (task_key, snapshot_json, generation, terminal, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(task_key) DO UPDATE SET
                snapshot_json = excluded.snapshot_json,
                generation = excluded.generation,
                terminal = excluded.terminal,
                updated_ns = excluded.updated_ns",
            params![
                rec.task_key,
                rec.snapshot_json,
                i64::from(rec.generation),
                i64::from(rec.terminal),
                rec.updated_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("save_unified_loop_run failed: {e}")))?;
        Ok(())
    }

    /// Loads one persisted [`UnifiedLoopRunRecord`] by `task_key`.
    pub fn load_unified_loop_run(
        &self,
        task_key: &str,
    ) -> Result<Option<UnifiedLoopRunRecord>, KernelError> {
        let conn = self.lock()?;
        let row: Option<(String, String, i64, i64, i64)> = conn
            .query_row(
                "SELECT task_key, snapshot_json, generation, terminal, updated_ns
                 FROM unified_loop_runs WHERE task_key = ?1",
                params![task_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("load_unified_loop_run failed: {e}")))?;
        Ok(row.map(
            |(tk, snapshot_json, generation, term, updated_ns)| UnifiedLoopRunRecord {
                task_key: tk,
                snapshot_json,
                generation: u32::try_from(generation).unwrap_or(1),
                terminal: term != 0,
                updated_ns,
            },
        ))
    }

    /// Lists all persisted [`UnifiedLoopRunRecord`] rows ordered by `updated_ns DESC`.
    pub fn list_unified_loop_runs(&self) -> Result<Vec<UnifiedLoopRunRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT task_key, snapshot_json, generation, terminal, updated_ns
                 FROM unified_loop_runs
                 ORDER BY updated_ns DESC, task_key ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_unified_loop_runs: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_unified_loop_runs: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (task_key, snapshot_json, generation, term, updated_ns) =
                row.map_err(|e| KernelError::Storage(format!("row unified_loop_runs: {e}")))?;
            out.push(UnifiedLoopRunRecord {
                task_key,
                snapshot_json,
                generation: u32::try_from(generation).unwrap_or(1),
                terminal: term != 0,
                updated_ns,
            });
        }
        Ok(out)
    }

    /// Inserts one idempotent redacted [`LocalUsageEventRecord`].
    ///
    /// Returns `Ok(true)` when inserted, `Ok(false)` when deduplicated on `(source_tool, session_key, recorded_ns)`.
    pub fn record_local_usage_event(
        &self,
        rec: &LocalUsageEventRecord,
    ) -> Result<bool, KernelError> {
        if !matches!(
            rec.source_tool.as_str(),
            "claude" | "codex" | "opencode" | "muse"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid local_usage_events source_tool '{}'",
                rec.source_tool
            )));
        }
        if rec.redacted_summary.len() > MAX_USAGE_SUMMARY_DB_BYTES {
            return Err(KernelError::Storage(
                "local_usage_events redacted_summary exceeds 4 KiB".to_owned(),
            ));
        }
        let in_tok = i64::try_from(rec.input_tokens)
            .map_err(|_| KernelError::Storage("input_tokens exceeds i64".to_owned()))?;
        let out_tok = i64::try_from(rec.output_tokens)
            .map_err(|_| KernelError::Storage("output_tokens exceeds i64".to_owned()))?;
        let cache_tok = i64::try_from(rec.cache_read_tokens)
            .map_err(|_| KernelError::Storage("cache_read_tokens exceeds i64".to_owned()))?;
        let usd = i64::try_from(rec.estimated_usd_micros)
            .map_err(|_| KernelError::Storage("estimated_usd_micros exceeds i64".to_owned()))?;
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO local_usage_events (
                    event_id, source_tool, session_key, model_id, input_tokens, output_tokens,
                    cache_read_tokens, estimated_usd_micros, redacted_summary, recorded_ns
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    rec.event_id.as_bytes().as_slice(),
                    rec.source_tool,
                    rec.session_key,
                    rec.model_id,
                    in_tok,
                    out_tok,
                    cache_tok,
                    usd,
                    rec.redacted_summary,
                    rec.recorded_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("record_local_usage_event failed: {e}")))?;
        Ok(changed > 0)
    }

    /// Queries aggregated local usage totals grouped by `(source_tool, model_id)`.
    pub fn query_local_usage_totals(&self) -> Result<Vec<LocalUsageTotals>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT source_tool, model_id, COUNT(*), SUM(input_tokens), SUM(output_tokens),
                        SUM(cache_read_tokens), SUM(estimated_usd_micros)
                 FROM local_usage_events
                 GROUP BY source_tool, model_id
                 ORDER BY source_tool ASC, model_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare query_local_usage_totals: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query query_local_usage_totals: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (source_tool, model_id, cnt, in_tok, out_tok, cache_tok, usd) =
                row.map_err(|e| KernelError::Storage(format!("row local_usage_totals: {e}")))?;
            out.push(LocalUsageTotals {
                source_tool,
                model_id,
                event_count: u64::try_from(cnt).unwrap_or(0),
                input_tokens: u64::try_from(in_tok).unwrap_or(0),
                output_tokens: u64::try_from(out_tok).unwrap_or(0),
                cache_read_tokens: u64::try_from(cache_tok).unwrap_or(0),
                estimated_usd_micros: u64::try_from(usd).unwrap_or(0),
            });
        }
        Ok(out)
    }

    /// Inserts or updates one [`BotTriggerRecord`] in `bot_triggers`.
    pub fn upsert_bot_trigger(&self, rec: &BotTriggerRecord) -> Result<(), KernelError> {
        const MAX_FILTER_EXPR_BYTES: usize = 4096;
        validate_clean_field("bot_id", &rec.bot_id, 128)?;
        validate_clean_field("filter_expr", &rec.filter_expr, MAX_FILTER_EXPR_BYTES)?;
        if !matches!(
            rec.source_kind.as_str(),
            "webhook" | "schedule" | "slack" | "linear" | "github"
        ) {
            return Err(KernelError::Storage(format!(
                "bot_triggers source_kind '{}' is invalid",
                rec.source_kind
            )));
        }
        if !(0..=3).contains(&rec.autonomy_mode) {
            return Err(KernelError::Storage(
                "bot_triggers autonomy_mode out of range (0..=3)".to_owned(),
            ));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO bot_triggers (
                trigger_id, bot_id, source_kind, filter_expr, autonomy_mode, enabled, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(trigger_id) DO UPDATE SET
                bot_id = excluded.bot_id,
                source_kind = excluded.source_kind,
                filter_expr = excluded.filter_expr,
                autonomy_mode = excluded.autonomy_mode,
                enabled = excluded.enabled",
            params![
                rec.trigger_id.as_bytes().as_slice(),
                rec.bot_id,
                rec.source_kind,
                rec.filter_expr,
                rec.autonomy_mode,
                i64::from(rec.enabled),
                rec.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_bot_trigger failed: {e}")))?;
        Ok(())
    }

    /// Lists [`BotTriggerRecord`] rows ordered by creation time and trigger ID.
    pub fn list_bot_triggers(
        &self,
        bot_id: Option<&str>,
    ) -> Result<Vec<BotTriggerRecord>, KernelError> {
        type RawRow = (Vec<u8>, String, String, String, i64, i64, i64);
        let conn = self.lock()?;
        let mut raw_rows: Vec<RawRow> = Vec::new();
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        };
        match bot_id {
            Some(id) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT trigger_id, bot_id, source_kind, filter_expr, autonomy_mode,
                                enabled, created_ns
                         FROM bot_triggers
                         WHERE bot_id = ?1
                         ORDER BY created_ns ASC, trigger_id ASC",
                    )
                    .map_err(|e| KernelError::Storage(format!("prepare list_bot_triggers: {e}")))?;
                let iter = stmt
                    .query_map(params![id], map_row)
                    .map_err(|e| KernelError::Storage(format!("query list_bot_triggers: {e}")))?;
                for row in iter {
                    raw_rows.push(
                        row.map_err(|e| KernelError::Storage(format!("row bot_triggers: {e}")))?,
                    );
                }
            }
            None => {
                let mut stmt = conn
                    .prepare(
                        "SELECT trigger_id, bot_id, source_kind, filter_expr, autonomy_mode,
                                enabled, created_ns
                         FROM bot_triggers
                         ORDER BY created_ns ASC, trigger_id ASC",
                    )
                    .map_err(|e| KernelError::Storage(format!("prepare list_bot_triggers: {e}")))?;
                let iter = stmt
                    .query_map([], map_row)
                    .map_err(|e| KernelError::Storage(format!("query list_bot_triggers: {e}")))?;
                for row in iter {
                    raw_rows.push(
                        row.map_err(|e| KernelError::Storage(format!("row bot_triggers: {e}")))?,
                    );
                }
            }
        }
        let mut items = Vec::with_capacity(raw_rows.len());
        for (tid, bid, source_kind, filter_expr, autonomy_mode, enabled, created_ns) in raw_rows {
            items.push(BotTriggerRecord {
                trigger_id: bytes_to_uuid(&tid)?,
                bot_id: bid,
                source_kind,
                filter_expr,
                autonomy_mode,
                enabled: enabled != 0,
                created_ns,
            });
        }
        Ok(items)
    }

    /// Updates `enabled` state for one `bot_triggers` row.
    pub fn set_bot_trigger_enabled(
        &self,
        trigger_id: Uuid,
        enabled: bool,
    ) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE bot_triggers SET enabled = ?1 WHERE trigger_id = ?2",
            params![i64::from(enabled), trigger_id.as_bytes().as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("set_bot_trigger_enabled failed: {e}")))
    }

    /// Inserts or updates one [`BotMemoryIndexRecord`] in `bot_memory_index`.
    pub fn upsert_bot_memory_index(&self, rec: &BotMemoryIndexRecord) -> Result<(), KernelError> {
        validate_clean_field("bot_id", &rec.bot_id, 128)?;
        validate_rel_intent_path(&rec.file_path)?;
        if rec.trust_rank > 4 {
            return Err(KernelError::Storage(
                "bot_memory_index trust_rank must be within 0..=4".to_owned(),
            ));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO bot_memory_index (
                entry_id, bot_id, file_path, trust_rank, content_sha256, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(entry_id) DO UPDATE SET
                bot_id = excluded.bot_id,
                file_path = excluded.file_path,
                trust_rank = excluded.trust_rank,
                content_sha256 = excluded.content_sha256,
                updated_ns = excluded.updated_ns",
            params![
                rec.entry_id.as_bytes().as_slice(),
                rec.bot_id,
                rec.file_path,
                i64::from(rec.trust_rank),
                rec.content_sha256.as_slice(),
                rec.updated_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_bot_memory_index failed: {e}")))?;
        Ok(())
    }

    /// Lists [`BotMemoryIndexRecord`] rows for `bot_id` ordered by `updated_ns, entry_id`.
    pub fn list_bot_memory_index(
        &self,
        bot_id: &str,
    ) -> Result<Vec<BotMemoryIndexRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT entry_id, bot_id, file_path, trust_rank, content_sha256, updated_ns
                 FROM bot_memory_index
                 WHERE bot_id = ?1
                 ORDER BY updated_ns ASC, entry_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_bot_memory_index: {e}")))?;
        let rows = stmt
            .query_map(params![bot_id], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_bot_memory_index: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (eid, bid, file_path, rank_i64, digest_vec, updated_ns) =
                row.map_err(|e| KernelError::Storage(format!("row bot_memory_index: {e}")))?;
            let trust_rank = u8::try_from(rank_i64)
                .map_err(|_| KernelError::Storage("bot_memory_index trust_rank invalid".into()))?;
            let content_sha256: [u8; 32] = digest_vec
                .try_into()
                .map_err(|_| KernelError::Storage("bot_memory_index sha256 != 32 bytes".into()))?;
            out.push(BotMemoryIndexRecord {
                entry_id: bytes_to_uuid(&eid)?,
                bot_id: bid,
                file_path,
                trust_rank,
                content_sha256,
                updated_ns,
            });
        }
        Ok(out)
    }

    /// Inserts an idempotent `imported_transcript_manifests` row strictly stamped `TrustRank::UntrustedExternal` (`0`).
    pub fn insert_imported_transcript_manifest(
        &self,
        rec: &ImportedTranscriptManifestRecord,
    ) -> Result<bool, KernelError> {
        if rec.trust_rank != TrustRank::UntrustedExternal {
            return Err(KernelError::Storage(
                "imported_transcript_manifests requires trust_rank = UntrustedExternal (0)"
                    .to_owned(),
            ));
        }
        validate_clean_field("source_tool", &rec.source_tool, 64)?;
        let matcher = LinearSecretMatcher::new();
        let stripped_tool: String = rec
            .source_tool
            .chars()
            .filter(|c| !is_invisible_format(*c))
            .collect();
        let (_, secret_hits) = matcher.redact(&rec.source_tool);
        let (_, stripped_hits) = matcher.redact(&stripped_tool);
        if secret_hits > 0 || stripped_hits > 0 {
            return Err(KernelError::Storage(
                "imported_transcript_manifests source_tool rejected by secret matcher".to_owned(),
            ));
        }
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO imported_transcript_manifests
                 (manifest_id, source_tool, cas_digest, trust_rank, imported_ns)
                 VALUES (?1, ?2, ?3, 0, ?4)",
                params![
                    rec.manifest_id.as_bytes().as_slice(),
                    rec.source_tool,
                    rec.cas_digest.0.as_slice(),
                    rec.imported_ns,
                ],
            )
            .map_err(|e| {
                KernelError::Storage(format!("insert imported_transcript_manifest: {e}"))
            })?;
        Ok(changed > 0)
    }

    /// Lists imported transcript manifests ordered newest-first, capped at `1_000` rows.
    pub fn list_imported_transcript_manifests(
        &self,
        source_tool: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ImportedTranscriptManifestRecord>, KernelError> {
        let cap = i64::try_from(limit.min(1_000)).unwrap_or(1_000);
        if cap == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut out = Vec::new();
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<(Vec<u8>, String, Vec<u8>, i64)> {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        };
        let collected: Vec<(Vec<u8>, String, Vec<u8>, i64)> = match source_tool {
            Some(tool) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT manifest_id, source_tool, cas_digest, imported_ns
                         FROM imported_transcript_manifests
                         WHERE source_tool = ?1
                         ORDER BY imported_ns DESC, manifest_id DESC
                         LIMIT ?2",
                    )
                    .map_err(|e| {
                        KernelError::Storage(format!(
                            "prepare list_imported_transcript_manifests: {e}"
                        ))
                    })?;
                let rows = stmt.query_map(params![tool, cap], map_row).map_err(|e| {
                    KernelError::Storage(format!("query list_imported_transcript_manifests: {e}"))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>().map_err(|e| {
                    KernelError::Storage(format!("row list_imported_transcript_manifests: {e}"))
                })?
            }
            None => {
                let mut stmt = conn
                    .prepare(
                        "SELECT manifest_id, source_tool, cas_digest, imported_ns
                         FROM imported_transcript_manifests
                         ORDER BY imported_ns DESC, manifest_id DESC
                         LIMIT ?1",
                    )
                    .map_err(|e| {
                        KernelError::Storage(format!(
                            "prepare list_imported_transcript_manifests: {e}"
                        ))
                    })?;
                let rows = stmt.query_map(params![cap], map_row).map_err(|e| {
                    KernelError::Storage(format!("query list_imported_transcript_manifests: {e}"))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>().map_err(|e| {
                    KernelError::Storage(format!("row list_imported_transcript_manifests: {e}"))
                })?
            }
        };
        for (id_bytes, tool, digest_bytes, imported_ns) in collected {
            let manifest_id = Uuid::from_slice(&id_bytes)
                .map_err(|e| KernelError::Storage(format!("invalid manifest_id blob: {e}")))?;
            let digest_arr: [u8; 32] = digest_bytes
                .try_into()
                .map_err(|_| KernelError::Storage("invalid cas_digest blob length".to_owned()))?;
            out.push(ImportedTranscriptManifestRecord {
                manifest_id,
                source_tool: tool,
                cas_digest: ContentDigest(digest_arr),
                trust_rank: TrustRank::UntrustedExternal,
                imported_ns,
            });
        }
        Ok(out)
    }
}

type RawSyncQueueRow = (
    Vec<u8>,
    Vec<u8>,
    String,
    Vec<u8>,
    String,
    String,
    String,
    i64,
    Option<i64>,
);

fn decode_sync_queue_row(row: RawSyncQueueRow) -> Result<SyncQueueEntry, KernelError> {
    let (
        queue_id_bytes,
        idem_bytes,
        target_kind,
        digest_bytes,
        payload_json,
        policy_s,
        state_s,
        created_ns,
        synced_ns,
    ) = row;
    let queue_id = bytes_to_uuid(&queue_id_bytes)?;
    let idem_arr: [u8; 16] = idem_bytes
        .try_into()
        .map_err(|_| KernelError::Storage("sync_queue idempotency_key != 16 bytes".to_owned()))?;
    let digest_arr: [u8; 32] = digest_bytes
        .try_into()
        .map_err(|_| KernelError::Storage("sync_queue payload_digest != 32 bytes".to_owned()))?;
    Ok(SyncQueueEntry {
        queue_id,
        idempotency_key: IdempotencyKey(idem_arr),
        target_kind,
        payload_digest: ContentDigest(digest_arr),
        payload_json,
        conflict_policy: parse_conflict_policy(&policy_s)?,
        state: SyncQueueState::from_str_exact(&state_s)?,
        created_ns,
        synced_ns,
    })
}

fn map_sync_queue_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawSyncQueueRow> {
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
}

impl SyncQueueStore for KernelStore {
    fn enqueue_sync_item(
        &self,
        entry: &SyncQueueEntry,
    ) -> Result<SyncQueueEnqueueOutcome, KernelError> {
        validate_sync_queue_entry(entry)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin enqueue_sync_item: {e}")))?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT payload_digest FROM sync_queue WHERE idempotency_key = ?1",
                params![entry.idempotency_key.0.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("check sync_queue idempotency: {e}")))?;
        if let Some(digest_bytes) = existing {
            let digest_arr: [u8; 32] = digest_bytes.try_into().map_err(|_| {
                KernelError::Storage("sync_queue payload_digest != 32 bytes".to_owned())
            })?;
            return if digest_arr == entry.payload_digest.0 {
                tx.commit()
                    .map_err(|e| KernelError::Storage(format!("commit sync_queue replay: {e}")))?;
                Ok(SyncQueueEnqueueOutcome::IdempotentReplay)
            } else {
                Err(KernelError::IdempotencyConflict(entry.idempotency_key))
            };
        }
        tx.execute(
            "INSERT INTO sync_queue (
                queue_id, idempotency_key, target_kind, payload_digest,
                payload_json, conflict_policy, state, created_ns, synced_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                entry.queue_id.as_bytes().as_slice(),
                entry.idempotency_key.0.as_slice(),
                entry.target_kind,
                entry.payload_digest.0.as_slice(),
                entry.payload_json,
                conflict_policy_as_str(entry.conflict_policy),
                entry.state.as_str(),
                entry.created_ns,
                entry.synced_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert sync_queue failed: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit enqueue_sync_item: {e}")))?;
        Ok(SyncQueueEnqueueOutcome::Enqueued)
    }

    fn get_sync_item(&self, queue_id: Uuid) -> Result<Option<SyncQueueEntry>, KernelError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT queue_id, idempotency_key, target_kind, payload_digest,
                        payload_json, conflict_policy, state, created_ns, synced_ns
                 FROM sync_queue
                 WHERE queue_id = ?1",
                params![queue_id.as_bytes().as_slice()],
                map_sync_queue_row,
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_sync_item failed: {e}")))?;
        row.map(decode_sync_queue_row).transpose()
    }

    fn list_sync_items(
        &self,
        state: Option<SyncQueueState>,
        limit: usize,
    ) -> Result<Vec<SyncQueueEntry>, KernelError> {
        let cap = i64::try_from(limit.min(MAX_SYNC_QUEUE_LIST_LIMIT))
            .unwrap_or(MAX_SYNC_QUEUE_LIST_LIMIT as i64);
        if cap == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let raw_rows: Vec<RawSyncQueueRow> = match state {
            Some(st) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT queue_id, idempotency_key, target_kind, payload_digest,
                                payload_json, conflict_policy, state, created_ns, synced_ns
                         FROM sync_queue
                         WHERE state = ?1
                         ORDER BY created_ns ASC, queue_id ASC
                         LIMIT ?2",
                    )
                    .map_err(|e| KernelError::Storage(format!("prepare list_sync_items: {e}")))?;
                let iter = stmt
                    .query_map(params![st.as_str(), cap], map_sync_queue_row)
                    .map_err(|e| KernelError::Storage(format!("query list_sync_items: {e}")))?;
                iter.collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(|e| KernelError::Storage(format!("row list_sync_items: {e}")))?
            }
            None => {
                let mut stmt = conn
                    .prepare(
                        "SELECT queue_id, idempotency_key, target_kind, payload_digest,
                                payload_json, conflict_policy, state, created_ns, synced_ns
                         FROM sync_queue
                         ORDER BY created_ns ASC, queue_id ASC
                         LIMIT ?1",
                    )
                    .map_err(|e| KernelError::Storage(format!("prepare list_sync_items: {e}")))?;
                let iter = stmt
                    .query_map(params![cap], map_sync_queue_row)
                    .map_err(|e| KernelError::Storage(format!("query list_sync_items: {e}")))?;
                iter.collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(|e| KernelError::Storage(format!("row list_sync_items: {e}")))?
            }
        };
        raw_rows.into_iter().map(decode_sync_queue_row).collect()
    }

    fn transition_sync_item(
        &self,
        queue_id: Uuid,
        next_state: SyncQueueState,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let synced_ns = (next_state == SyncQueueState::Synced).then_some(now_ns);
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE sync_queue SET state = ?1, synced_ns = ?2 WHERE queue_id = ?3",
                params![
                    next_state.as_str(),
                    synced_ns,
                    queue_id.as_bytes().as_slice()
                ],
            )
            .map_err(|e| KernelError::Storage(format!("transition_sync_item failed: {e}")))?;
        Ok(changed > 0)
    }

    fn resolve_sync_item(
        &self,
        queue_id: Uuid,
        policy: ConflictPolicy,
        next_state: SyncQueueState,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let synced_ns = (next_state == SyncQueueState::Synced).then_some(now_ns);
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE sync_queue
                 SET conflict_policy = ?1, state = ?2, synced_ns = ?3
                 WHERE queue_id = ?4",
                params![
                    conflict_policy_as_str(policy),
                    next_state.as_str(),
                    synced_ns,
                    queue_id.as_bytes().as_slice(),
                ],
            )
            .map_err(|e| KernelError::Storage(format!("resolve_sync_item failed: {e}")))?;
        Ok(changed > 0)
    }

    fn purge_synced_items_before(&self, before_ns: i64) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM sync_queue
             WHERE state = 'Synced' AND synced_ns IS NOT NULL AND synced_ns < ?1",
            params![before_ns],
        )
        .map_err(|e| KernelError::Storage(format!("purge_synced_items_before failed: {e}")))
    }
}

impl KernelStore {
    /// Upserts one `cache_ledger` entry (`user_version = 4`, `FF-120`).
    pub fn upsert_cache_ledger(&self, rec: &CacheLedgerRecord) -> Result<(), KernelError> {
        validate_clean_field("target_id", &rec.target_id, 256)?;
        validate_clean_field("cache_key", &rec.cache_key, 256)?;
        validate_clean_field("owner_marker", &rec.owner_marker, 256)?;
        let bytes_i64 = i64::try_from(rec.bytes)
            .map_err(|_| KernelError::Storage("cache_ledger bytes exceeds i64".into()))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO cache_ledger (target_id, cache_key, owner_marker, bytes, last_used_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(target_id, cache_key) DO UPDATE SET
                owner_marker = excluded.owner_marker,
                bytes = excluded.bytes,
                last_used_ns = excluded.last_used_ns",
            params![
                rec.target_id,
                rec.cache_key,
                rec.owner_marker,
                bytes_i64,
                rec.last_used_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_cache_ledger failed: {e}")))?;
        Ok(())
    }

    /// Lists `cache_ledger` entries for `target_id` ordered by recency.
    pub fn list_cache_ledger(
        &self,
        target_id: &str,
    ) -> Result<Vec<CacheLedgerRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT target_id, cache_key, owner_marker, bytes, last_used_ns
                 FROM cache_ledger
                 WHERE target_id = ?1
                 ORDER BY last_used_ns DESC, cache_key ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_cache_ledger: {e}")))?;
        let rows = stmt
            .query_map(params![target_id], |r| {
                Ok(CacheLedgerRecord {
                    target_id: r.get(0)?,
                    cache_key: r.get(1)?,
                    owner_marker: r.get(2)?,
                    bytes: r.get::<_, i64>(3)?.max(0) as u64,
                    last_used_ns: r.get(4)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query list_cache_ledger: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| KernelError::Storage(format!("row list_cache_ledger: {e}")))?);
        }
        Ok(out)
    }

    /// Inserts one `cloud_leases` record (`user_version = 4`).
    pub fn insert_cloud_lease(&self, rec: &CloudLeaseRecord) -> Result<(), KernelError> {
        validate_clean_field("client_token", &rec.client_token, 256)?;
        validate_clean_field("provider", &rec.provider, 64)?;
        validate_clean_field("region", &rec.region, 64)?;
        validate_clean_field("state", &rec.state, 64)?;
        if let Some(inst) = rec.instance_id.as_deref() {
            validate_clean_field("instance_id", inst, 256)?;
        }
        if rec.expires_ns < rec.started_ns {
            return Err(KernelError::Storage(
                "cloud_leases expires_ns must be >= started_ns".to_owned(),
            ));
        }
        let spend_i64 = i64::try_from(rec.spend_cap_micro_usd)
            .map_err(|_| KernelError::Storage("spend_cap_micro_usd exceeds i64".into()))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO cloud_leases (
                lease_id, client_token, provider, instance_id, region,
                spend_cap_micro_usd, state, reap_attempts, started_ns, expires_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                rec.lease_id.as_bytes().as_slice(),
                rec.client_token,
                rec.provider,
                rec.instance_id,
                rec.region,
                spend_i64,
                rec.state,
                i64::from(rec.reap_attempts),
                rec.started_ns,
                rec.expires_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert_cloud_lease failed: {e}")))?;
        Ok(())
    }

    /// Updates state and reap attempts for one `cloud_leases` row.
    pub fn update_cloud_lease_state(
        &self,
        lease_id: Uuid,
        state: &str,
        reap_attempts: u32,
        instance_id: Option<&str>,
    ) -> Result<bool, KernelError> {
        validate_clean_field("state", state, 64)?;
        if let Some(inst) = instance_id {
            validate_clean_field("instance_id", inst, 256)?;
        }
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE cloud_leases
                 SET state = ?1, reap_attempts = ?2, instance_id = COALESCE(?3, instance_id)
                 WHERE lease_id = ?4",
                params![
                    state,
                    i64::from(reap_attempts),
                    instance_id,
                    lease_id.as_bytes().as_slice()
                ],
            )
            .map_err(|e| KernelError::Storage(format!("update_cloud_lease_state failed: {e}")))?;
        Ok(changed > 0)
    }

    /// Lists all non-terminated `cloud_leases` rows ordered by expiry.
    pub fn list_active_cloud_leases(&self) -> Result<Vec<CloudLeaseRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT lease_id, client_token, provider, instance_id, region,
                        spend_cap_micro_usd, state, reap_attempts, started_ns, expires_ns
                 FROM cloud_leases
                 WHERE state IN ('provisioning','active','reaping')
                 ORDER BY expires_ns ASC, lease_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_active_cloud_leases: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                let raw_id: Vec<u8> = r.get(0)?;
                let mut arr = [0u8; 16];
                if raw_id.len() == 16 {
                    arr.copy_from_slice(&raw_id);
                }
                Ok(CloudLeaseRecord {
                    lease_id: Uuid::from_bytes(arr),
                    client_token: r.get(1)?,
                    provider: r.get(2)?,
                    instance_id: r.get(3)?,
                    region: r.get(4)?,
                    spend_cap_micro_usd: r.get::<_, i64>(5)?.max(0) as u64,
                    state: r.get(6)?,
                    reap_attempts: u32::try_from(r.get::<_, i64>(7)?.max(0)).unwrap_or(u32::MAX),
                    started_ns: r.get(8)?,
                    expires_ns: r.get(9)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query list_active_cloud_leases: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(
                row.map_err(|e| {
                    KernelError::Storage(format!("row list_active_cloud_leases: {e}"))
                })?,
            );
        }
        Ok(out)
    }

    /// Upserts one `debug_hypotheses` record (`user_version = 4`).
    pub fn upsert_debug_hypothesis(&self, rec: &DebugHypothesisRecord) -> Result<(), KernelError> {
        if rec.statement.trim().is_empty()
            || rec.statement.len() > 4_096
            || rec
                .statement
                .chars()
                .any(|c| (c.is_control() && c != '\n' && c != '\t') || is_invisible_format(c))
        {
            return Err(KernelError::Storage(
                "debug_hypotheses statement must be 1..=4096 bytes and free of control or BiDi chars".to_owned(),
            ));
        }
        validate_clean_field("status", &rec.status, 64)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO debug_hypotheses (hypothesis_id, session_id, statement, status, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(hypothesis_id) DO UPDATE SET
                statement = excluded.statement,
                status = excluded.status,
                updated_ns = excluded.updated_ns",
            params![
                rec.hypothesis_id.as_bytes().as_slice(),
                rec.session_id.as_bytes().as_slice(),
                rec.statement,
                rec.status,
                rec.updated_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_debug_hypothesis failed: {e}")))?;
        Ok(())
    }

    /// Lists `debug_hypotheses` rows for `session_id` ordered by update timestamp.
    pub fn list_debug_hypotheses(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<DebugHypothesisRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT hypothesis_id, session_id, statement, status, updated_ns
                 FROM debug_hypotheses
                 WHERE session_id = ?1
                 ORDER BY updated_ns DESC, hypothesis_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_debug_hypotheses: {e}")))?;
        let rows = stmt
            .query_map(params![session_id.as_bytes().as_slice()], |r| {
                let raw_hid: Vec<u8> = r.get(0)?;
                let raw_sid: Vec<u8> = r.get(1)?;
                let mut hid = [0u8; 16];
                let mut sid = [0u8; 16];
                if raw_hid.len() == 16 {
                    hid.copy_from_slice(&raw_hid);
                }
                if raw_sid.len() == 16 {
                    sid.copy_from_slice(&raw_sid);
                }
                Ok(DebugHypothesisRecord {
                    hypothesis_id: Uuid::from_bytes(hid),
                    session_id: Uuid::from_bytes(sid),
                    statement: r.get(2)?,
                    status: r.get(3)?,
                    updated_ns: r.get(4)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query list_debug_hypotheses: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(
                row.map_err(|e| KernelError::Storage(format!("row list_debug_hypotheses: {e}")))?,
            );
        }
        Ok(out)
    }

    /// Inserts one `debug_probes` record (`user_version = 4`).
    pub fn insert_debug_probe(&self, rec: &DebugProbeRecord) -> Result<(), KernelError> {
        validate_rel_intent_path(&rec.file_id)?;
        let digest_opt: Option<&[u8]> = rec.marker_digest.as_ref().map(|d| d.as_slice());
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO debug_probes (
                probe_id, session_id, file_id, line_no, is_source_marker,
                marker_digest, removed, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.probe_id.as_bytes().as_slice(),
                rec.session_id.as_bytes().as_slice(),
                rec.file_id,
                i64::from(rec.line_no),
                i64::from(rec.is_source_marker),
                digest_opt,
                i64::from(rec.removed),
                rec.created_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert_debug_probe failed: {e}")))?;
        Ok(())
    }

    /// Marks one `debug_probes` row as removed.
    pub fn mark_debug_probe_removed(&self, probe_id: Uuid) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE debug_probes SET removed = 1 WHERE probe_id = ?1",
                params![probe_id.as_bytes().as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("mark_debug_probe_removed failed: {e}")))?;
        Ok(changed > 0)
    }

    /// Lists `debug_probes` rows for `session_id`.
    pub fn list_debug_probes(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<DebugProbeRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT probe_id, session_id, file_id, line_no, is_source_marker,
                        marker_digest, removed, created_ns
                 FROM debug_probes
                 WHERE session_id = ?1
                 ORDER BY created_ns ASC, probe_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_debug_probes: {e}")))?;
        let rows = stmt
            .query_map(params![session_id.as_bytes().as_slice()], |r| {
                let raw_pid: Vec<u8> = r.get(0)?;
                let raw_sid: Vec<u8> = r.get(1)?;
                let raw_digest: Option<Vec<u8>> = r.get(5)?;
                let mut pid = [0u8; 16];
                let mut sid = [0u8; 16];
                if raw_pid.len() == 16 {
                    pid.copy_from_slice(&raw_pid);
                }
                if raw_sid.len() == 16 {
                    sid.copy_from_slice(&raw_sid);
                }
                let marker_digest = raw_digest.and_then(|v| {
                    if v.len() == 32 {
                        let mut d = [0u8; 32];
                        d.copy_from_slice(&v);
                        Some(d)
                    } else {
                        None
                    }
                });
                Ok(DebugProbeRecord {
                    probe_id: Uuid::from_bytes(pid),
                    session_id: Uuid::from_bytes(sid),
                    file_id: r.get(2)?,
                    line_no: u32::try_from(r.get::<_, i64>(3)?.max(1)).unwrap_or(u32::MAX),
                    is_source_marker: r.get::<_, i64>(4)? != 0,
                    marker_digest,
                    removed: r.get::<_, i64>(6)? != 0,
                    created_ns: r.get(7)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query list_debug_probes: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| KernelError::Storage(format!("row list_debug_probes: {e}")))?);
        }
        Ok(out)
    }
}

/// Persisted `sessions` row (`user_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    pub session_id: [u8; 16],
    pub parent_session_id: Option<[u8; 16]>,
    pub repo_id: String,
    pub title: String,
    pub autonomy_mode: String,
    pub agent_mode: String,
    pub sandbox_tier: String,
    pub egress_tier: String,
    pub tainted: bool,
    pub archived_ns: Option<i64>,
    pub created_ns: i64,
    pub updated_ns: i64,
    pub worktree_id: Option<String>,
    pub terminal_session_id: Option<String>,
    pub browser_profile_id: Option<String>,
}

/// Persisted `session_nodes` row (`user_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionNodeRow {
    pub node_id: [u8; 16],
    pub session_id: [u8; 16],
    pub parent_node_id: Option<[u8; 16]>,
    pub turn_index: u32,
    pub trust_rank: u8,
    pub tainted: bool,
    pub payload_cas: [u8; 32],
    pub created_ns: i64,
}

/// Persisted `session_inbox` row (`user_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInboxRow {
    pub inbox_id: i64,
    pub session_id: [u8; 16],
    pub mode: String,
    pub payload_json: String,
    pub trust_rank: u8,
    pub enqueued_ns: i64,
    pub consumed: bool,
}

/// Persisted `thread_pins` row (`user_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadPinRow {
    pub workspace_id: [u8; 16],
    pub thread_id: [u8; 16],
    pub pin_rank: String,
    pub pinned_rev: u64,
    pub updated_ns: i64,
}

/// Persisted `diff_annotations` row (`user_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffAnnotationRow {
    pub annotation_id: [u8; 16],
    pub file_path: String,
    pub base_oid: [u8; 32],
    pub line_start: u32,
    pub line_end: u32,
    pub line_blake3_prefix: [u8; 8],
    pub trust_rank: u8,
    pub author: String,
    pub body: String,
    pub resolved: bool,
    pub created_ns: i64,
    pub session_id: Option<[u8; 16]>,
    pub worktree_id: Option<String>,
}

/// Persisted `llm_accounts` reference row (never stores plaintext secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmAccountRefRow {
    pub account_id: [u8; 16],
    pub provider: String,
    pub handle_label: String,
    pub auth_kind: String,
    pub token_epoch: u64,
    pub status: String,
    pub cooldown_until_ns: Option<i64>,
    pub updated_ns: i64,
}

/// Persisted `llm_account_quota_state` row (`KERNEL_V9_USER_VERSION = 9`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmAccountQuotaRow {
    pub account_id: [u8; 16],
    pub window_kind: String,
    pub billing_class: String,
    pub trust_ring: String,
    pub source: String,
    pub draining: bool,
    pub limit_requests: Option<u64>,
    pub remaining_requests: Option<u64>,
    pub limit_tokens: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub reset_at_ns: Option<i64>,
    pub reason_code: Option<String>,
    pub consecutive_faults: u8,
    pub weight: u32,
    pub pool_epoch: u64,
    pub header_parse_fallbacks: u32,
    pub updated_ns: i64,
}

/// Joined `llm_accounts` + latest `llm_account_quota_state` row for `srx-llm serve` hydration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmPoolHydrationRow {
    pub account_id: [u8; 16],
    pub provider: String,
    pub handle_label: String,
    pub auth_kind: String,
    pub token_epoch: u64,
    pub status: String,
    pub reason_code: Option<String>,
    pub consecutive_faults: u8,
    pub retry_wall_ms: u64,
    pub cooldown_until_ns: Option<i64>,
    pub weight: u32,
    pub updated_ns: i64,
    pub trust_ring: String,
    pub draining: bool,
}

/// Persisted `paired_devices` row (`user_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedDeviceRow {
    pub device_id: [u8; 16],
    pub node_id: [u8; 32],
    pub bio_p256_spki: Option<Vec<u8>>,
    pub surface_kind: u8,
    pub role: u8,
    pub revoked: bool,
    pub revoked_ns: Option<i64>,
    pub paired_ns: i64,
}

fn validate_agent_mode_sql(mode: &str) -> Result<&'static str, KernelError> {
    match mode {
        "Build" | "build" => Ok("Build"),
        "Plan" | "plan" => Ok("Plan"),
        "General" | "general" => Ok("General"),
        "Explore" | "explore" => Ok("Explore"),
        other => Err(KernelError::Storage(format!(
            "invalid agent_mode '{other}'"
        ))),
    }
}

/// Returns the default `trust_ring` for an account with no `llm_account_quota_state` row.
/// A `local` or `ollama` provider maps to `local`. Every other provider maps to `personal`.
fn default_trust_ring(provider: &str) -> &'static str {
    if provider.eq_ignore_ascii_case("local") || provider.eq_ignore_ascii_case("ollama") {
        "local"
    } else {
        "personal"
    }
}

fn bytes_to_arr16(v: &[u8]) -> Result<[u8; 16], KernelError> {
    let mut out = [0u8; 16];
    if v.len() != 16 {
        return Err(KernelError::Storage(format!(
            "expected 16-byte BLOB, got {}",
            v.len()
        )));
    }
    out.copy_from_slice(v);
    Ok(out)
}

fn bytes_to_arr32(v: &[u8]) -> Result<[u8; 32], KernelError> {
    let mut out = [0u8; 32];
    if v.len() != 32 {
        return Err(KernelError::Storage(format!(
            "expected 32-byte BLOB, got {}",
            v.len()
        )));
    }
    out.copy_from_slice(v);
    Ok(out)
}

fn bytes_to_arr8(v: &[u8]) -> Result<[u8; 8], KernelError> {
    let mut out = [0u8; 8];
    if v.len() != 8 {
        return Err(KernelError::Storage(format!(
            "expected 8-byte BLOB, got {}",
            v.len()
        )));
    }
    out.copy_from_slice(v);
    Ok(out)
}

fn reject_secret_in_field(field: &str, value: &str) -> Result<(), KernelError> {
    let matcher = LinearSecretMatcher::default();
    let (_, hits) = matcher.redact(value);
    if hits > 0 {
        return Err(KernelError::Storage(format!(
            "refusing raw secret inside SQLite field '{field}'"
        )));
    }
    Ok(())
}

impl KernelStore {
    /// Creates a durable chat session row in `sessions`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_chat_session(
        &self,
        session_id: [u8; 16],
        parent_session_id: Option<[u8; 16]>,
        repo_id: &str,
        title: &str,
        agent_mode: &str,
        autonomy_mode: &str,
        sandbox_tier: &str,
        egress_tier: &str,
        now_ns: i64,
    ) -> Result<SessionRow, KernelError> {
        let norm_mode = validate_agent_mode_sql(agent_mode)?;
        if repo_id.trim().is_empty() {
            return Err(KernelError::Storage("repo_id must be non-empty".to_owned()));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO sessions (
                session_id, parent_session_id, project_id, repo_id, title,
                autonomy_mode, agent_mode, sandbox_tier, egress_tier,
                tainted, archived_ns, created_ns, updated_ns
            ) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, ?8, 0, NULL, ?9, ?9)",
            params![
                session_id.as_slice(),
                parent_session_id.as_ref().map(|p| p.as_slice()),
                repo_id,
                title,
                autonomy_mode,
                norm_mode,
                sandbox_tier,
                egress_tier,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("create_chat_session: {e}")))?;
        Ok(SessionRow {
            session_id,
            parent_session_id,
            repo_id: repo_id.to_owned(),
            title: title.to_owned(),
            autonomy_mode: autonomy_mode.to_owned(),
            agent_mode: norm_mode.to_owned(),
            sandbox_tier: sandbox_tier.to_owned(),
            egress_tier: egress_tier.to_owned(),
            tainted: false,
            archived_ns: None,
            created_ns: now_ns,
            updated_ns: now_ns,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        })
    }

    /// Updates optional `worktree_id`, `terminal_session_id`, and `browser_profile_id` bindings on one session.
    pub fn update_session_bindings(
        &self,
        session_id: &[u8; 16],
        worktree_id: Option<&str>,
        terminal_session_id: Option<&str>,
        browser_profile_id: Option<&str>,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE sessions
                 SET worktree_id = ?1, terminal_session_id = ?2, browser_profile_id = ?3
                 WHERE session_id = ?4",
                params![
                    worktree_id,
                    terminal_session_id,
                    browser_profile_id,
                    session_id.as_slice(),
                ],
            )
            .map_err(|e| KernelError::Storage(format!("update_session_bindings: {e}")))?;
        Ok(changed > 0)
    }

    /// Lists non-archived chat sessions ordered by most recently updated first.
    pub fn list_chat_sessions(&self, limit: usize) -> Result<Vec<SessionRow>, KernelError> {
        self.list_chat_sessions_with_archived(limit, false)
    }

    /// Lists chat sessions ordered by most recently updated first, optionally including archived rows.
    pub fn list_chat_sessions_with_archived(
        &self,
        limit: usize,
        include_archived: bool,
    ) -> Result<Vec<SessionRow>, KernelError> {
        let lim = i64::try_from(limit.clamp(1, 500)).unwrap_or(500);
        let conn = self.lock()?;
        let sql = if include_archived {
            "SELECT session_id, parent_session_id, repo_id, title, autonomy_mode, agent_mode,
                    sandbox_tier, egress_tier, tainted, archived_ns, created_ns, updated_ns,
                    worktree_id, terminal_session_id, browser_profile_id
             FROM sessions
             ORDER BY updated_ns DESC
             LIMIT ?1"
        } else {
            "SELECT session_id, parent_session_id, repo_id, title, autonomy_mode, agent_mode,
                    sandbox_tier, egress_tier, tainted, archived_ns, created_ns, updated_ns,
                    worktree_id, terminal_session_id, browser_profile_id
             FROM sessions
             WHERE archived_ns IS NULL
             ORDER BY updated_ns DESC
             LIMIT ?1"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("prepare list_chat_sessions: {e}")))?;
        let rows = stmt
            .query_map(params![lim], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Option<Vec<u8>>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)? != 0,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, i64>(11)?,
                    r.get::<_, Option<String>>(12)?,
                    r.get::<_, Option<String>>(13)?,
                    r.get::<_, Option<String>>(14)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_chat_sessions: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            let (
                sid,
                pid,
                repo_id,
                title,
                autonomy_mode,
                agent_mode,
                sandbox_tier,
                egress_tier,
                tainted,
                archived_ns,
                created_ns,
                updated_ns,
                worktree_id,
                terminal_session_id,
                browser_profile_id,
            ) = item.map_err(|e| KernelError::Storage(format!("row list_chat_sessions: {e}")))?;
            out.push(SessionRow {
                session_id: bytes_to_arr16(&sid)?,
                parent_session_id: pid.as_deref().map(bytes_to_arr16).transpose()?,
                repo_id,
                title,
                autonomy_mode,
                agent_mode,
                sandbox_tier,
                egress_tier,
                tainted,
                archived_ns,
                created_ns,
                updated_ns,
                worktree_id,
                terminal_session_id,
                browser_profile_id,
            });
        }
        Ok(out)
    }

    /// Reads one chat session row by ID.
    pub fn get_chat_session(
        &self,
        session_id: [u8; 16],
    ) -> Result<Option<SessionRow>, KernelError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT session_id, parent_session_id, repo_id, title, autonomy_mode, agent_mode,
                        sandbox_tier, egress_tier, tainted, archived_ns, created_ns, updated_ns,
                        worktree_id, terminal_session_id, browser_profile_id
                 FROM sessions WHERE session_id = ?1",
                params![session_id.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, i64>(8)? != 0,
                        r.get::<_, Option<i64>>(9)?,
                        r.get::<_, i64>(10)?,
                        r.get::<_, i64>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, Option<String>>(13)?,
                        r.get::<_, Option<String>>(14)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_chat_session: {e}")))?;
        match row {
            None => Ok(None),
            Some((
                sid,
                pid,
                repo_id,
                title,
                autonomy_mode,
                agent_mode,
                sandbox_tier,
                egress_tier,
                tainted,
                archived_ns,
                created_ns,
                updated_ns,
                worktree_id,
                terminal_session_id,
                browser_profile_id,
            )) => Ok(Some(SessionRow {
                session_id: bytes_to_arr16(&sid)?,
                parent_session_id: pid.as_deref().map(bytes_to_arr16).transpose()?,
                repo_id,
                title,
                autonomy_mode,
                agent_mode,
                sandbox_tier,
                egress_tier,
                tainted,
                archived_ns,
                created_ns,
                updated_ns,
                worktree_id,
                terminal_session_id,
                browser_profile_id,
            })),
        }
    }

    /// Updates `title`, `archived_ns`, and/or `agent_mode` for one chat session.
    pub fn update_chat_session(
        &self,
        session_id: [u8; 16],
        title: Option<&str>,
        archived: Option<bool>,
        agent_mode: Option<&str>,
        now_ns: i64,
    ) -> Result<Option<SessionRow>, KernelError> {
        let norm_mode = agent_mode.map(validate_agent_mode_sql).transpose()?;
        let Some(mut row) = self.get_chat_session(session_id)? else {
            return Ok(None);
        };
        if let Some(t) = title {
            row.title = t.to_owned();
        }
        if let Some(arch) = archived {
            row.archived_ns = if arch { Some(now_ns) } else { None };
        }
        if let Some(m) = norm_mode {
            row.agent_mode = m.to_owned();
        }
        row.updated_ns = now_ns;
        let conn = self.lock()?;
        conn.execute(
            "UPDATE sessions
             SET title = ?1, archived_ns = ?2, agent_mode = ?3, updated_ns = ?4
             WHERE session_id = ?5",
            params![
                row.title,
                row.archived_ns,
                row.agent_mode,
                row.updated_ns,
                session_id.as_slice(),
            ],
        )
        .map_err(|e| KernelError::Storage(format!("update_chat_session: {e}")))?;
        Ok(Some(row))
    }

    /// Updates `repo_id` when moving a chat session to another workspace directory.
    pub fn move_chat_session(
        &self,
        session_id: [u8; 16],
        target_repo_id: &str,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        if target_repo_id.trim().is_empty() {
            return Err(KernelError::Storage(
                "target_repo_id must be non-empty".to_owned(),
            ));
        }
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE sessions SET repo_id = ?1, updated_ns = ?2 WHERE session_id = ?3",
                params![target_repo_id, now_ns, session_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("move_chat_session: {e}")))?;
        Ok(changed > 0)
    }

    /// Soft-archives a chat session in `sessions`.
    pub fn archive_chat_session(
        &self,
        session_id: [u8; 16],
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE sessions SET archived_ns = ?1, updated_ns = ?1 WHERE session_id = ?2",
                params![now_ns, session_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("archive_chat_session: {e}")))?;
        Ok(changed > 0)
    }

    /// Appends one turn node to `session_nodes` and bumps `sessions.updated_ns`.
    #[allow(clippy::too_many_arguments)]
    pub fn append_session_node(
        &self,
        node_id: [u8; 16],
        session_id: [u8; 16],
        parent_node_id: Option<[u8; 16]>,
        turn_index: u32,
        trust_rank: u8,
        tainted: bool,
        payload_cas: [u8; 32],
        now_ns: i64,
    ) -> Result<SessionNodeRow, KernelError> {
        let clamped_rank = trust_rank.min(4);
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO session_nodes (
                node_id, session_id, parent_node_id, turn_index,
                trust_rank, tainted, payload_cas, created_ns
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                node_id.as_slice(),
                session_id.as_slice(),
                parent_node_id.as_ref().map(|p| p.as_slice()),
                i64::from(turn_index),
                i64::from(clamped_rank),
                i64::from(tainted),
                payload_cas.as_slice(),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("append_session_node: {e}")))?;
        let _ = conn.execute(
            "UPDATE sessions SET updated_ns = ?1, tainted = CASE WHEN ?2 = 1 THEN 1 ELSE tainted END
             WHERE session_id = ?3",
            params![now_ns, i64::from(tainted), session_id.as_slice()],
        );
        Ok(SessionNodeRow {
            node_id,
            session_id,
            parent_node_id,
            turn_index,
            trust_rank: clamped_rank,
            tainted,
            payload_cas,
            created_ns: now_ns,
        })
    }

    /// Lists turn nodes for a session ordered by `turn_index ASC`.
    pub fn list_session_nodes(
        &self,
        session_id: [u8; 16],
    ) -> Result<Vec<SessionNodeRow>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT node_id, session_id, parent_node_id, turn_index,
                        trust_rank, tainted, payload_cas, created_ns
                 FROM session_nodes
                 WHERE session_id = ?1
                 ORDER BY turn_index ASC, created_ns ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_session_nodes: {e}")))?;
        let rows = stmt
            .query_map(params![session_id.as_slice()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)? != 0,
                    r.get::<_, Vec<u8>>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_session_nodes: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            let (nid, sid, pid, turn_idx, rank, tainted, cas, created_ns) =
                item.map_err(|e| KernelError::Storage(format!("row list_session_nodes: {e}")))?;
            out.push(SessionNodeRow {
                node_id: bytes_to_arr16(&nid)?,
                session_id: bytes_to_arr16(&sid)?,
                parent_node_id: pid.as_deref().map(bytes_to_arr16).transpose()?,
                turn_index: u32::try_from(turn_idx.max(0)).unwrap_or(u32::MAX),
                trust_rank: u8::try_from(rank.clamp(0, 4)).unwrap_or(0),
                tainted,
                payload_cas: bytes_to_arr32(&cas)?,
                created_ns,
            });
        }
        Ok(out)
    }

    /// Deletes session nodes at or after `min_turn_index` (used on revert commit).
    pub fn truncate_session_nodes_from(
        &self,
        session_id: [u8; 16],
        min_turn_index: u32,
    ) -> Result<u32, KernelError> {
        let conn = self.lock()?;
        let deleted = conn
            .execute(
                "DELETE FROM session_nodes WHERE session_id = ?1 AND turn_index >= ?2",
                params![session_id.as_slice(), i64::from(min_turn_index)],
            )
            .map_err(|e| KernelError::Storage(format!("truncate_session_nodes_from: {e}")))?;
        Ok(u32::try_from(deleted).unwrap_or(u32::MAX))
    }

    /// Enqueues a durable `session_inbox` prompt item (`steer` or `queue`, `FF-022`).
    pub fn enqueue_session_inbox(
        &self,
        session_id: [u8; 16],
        mode: &str,
        payload_json: &str,
        trust_rank: u8,
        now_ns: i64,
    ) -> Result<i64, KernelError> {
        if !matches!(mode, "steer" | "queue") {
            return Err(KernelError::Storage(format!(
                "invalid session_inbox mode '{mode}'"
            )));
        }
        let clamped_rank = trust_rank.min(4);
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO session_inbox (session_id, mode, payload_json, trust_rank, enqueued_ns, consumed)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![
                session_id.as_slice(),
                mode,
                payload_json,
                i64::from(clamped_rank),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("enqueue_session_inbox: {e}")))?;
        Ok(conn.last_insert_rowid())
    }

    /// Lists `session_inbox` entries for a session.
    pub fn list_session_inbox(
        &self,
        session_id: [u8; 16],
        include_consumed: bool,
    ) -> Result<Vec<SessionInboxRow>, KernelError> {
        let conn = self.lock()?;
        let sql = if include_consumed {
            "SELECT inbox_id, session_id, mode, payload_json, trust_rank, enqueued_ns, consumed
             FROM session_inbox WHERE session_id = ?1 ORDER BY inbox_id ASC"
        } else {
            "SELECT inbox_id, session_id, mode, payload_json, trust_rank, enqueued_ns, consumed
             FROM session_inbox WHERE session_id = ?1 AND consumed = 0 ORDER BY inbox_id ASC"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("prepare list_session_inbox: {e}")))?;
        let rows = stmt
            .query_map(params![session_id.as_slice()], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)? != 0,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_session_inbox: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            let (inbox_id, sid, mode, payload_json, rank, enqueued_ns, consumed) =
                item.map_err(|e| KernelError::Storage(format!("row list_session_inbox: {e}")))?;
            out.push(SessionInboxRow {
                inbox_id,
                session_id: bytes_to_arr16(&sid)?,
                mode,
                payload_json,
                trust_rank: u8::try_from(rank.clamp(0, 4)).unwrap_or(0),
                enqueued_ns,
                consumed,
            });
        }
        Ok(out)
    }

    /// Cancels an unconsumed `session_inbox` entry.
    pub fn cancel_session_inbox(
        &self,
        session_id: [u8; 16],
        inbox_id: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "DELETE FROM session_inbox WHERE inbox_id = ?1 AND session_id = ?2 AND consumed = 0",
                params![inbox_id, session_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("cancel_session_inbox: {e}")))?;
        Ok(changed > 0)
    }

    /// Marks one `session_inbox` entry delivered (`consumed = 1`).
    pub fn mark_session_inbox_delivered(
        &self,
        session_id: [u8; 16],
        inbox_id: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE session_inbox SET consumed = 1 WHERE inbox_id = ?1 AND session_id = ?2",
                params![inbox_id, session_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("mark_session_inbox_delivered: {e}")))?;
        Ok(changed > 0)
    }

    /// Lists pinned session/thread order synced across desktop and mobile (`thread_pins`).
    pub fn list_thread_pins(
        &self,
        workspace_id: [u8; 16],
    ) -> Result<Vec<ThreadPinRow>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT workspace_id, thread_id, pin_rank, pinned_rev, updated_ns
                 FROM thread_pins
                 WHERE workspace_id = ?1
                 ORDER BY pin_rank ASC, updated_ns ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_thread_pins: {e}")))?;
        let rows = stmt
            .query_map(params![workspace_id.as_slice()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_thread_pins: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            let (wid, tid, pin_rank, rev, updated_ns) =
                item.map_err(|e| KernelError::Storage(format!("row list_thread_pins: {e}")))?;
            out.push(ThreadPinRow {
                workspace_id: bytes_to_arr16(&wid)?,
                thread_id: bytes_to_arr16(&tid)?,
                pin_rank,
                pinned_rev: u64::try_from(rev.max(0)).unwrap_or(0),
                updated_ns,
            });
        }
        Ok(out)
    }

    /// Atomically replaces the pinned session order for a workspace and returns the new revision.
    pub fn replace_thread_pins(
        &self,
        workspace_id: [u8; 16],
        ordered_thread_ids: &[[u8; 16]],
        now_ns: i64,
    ) -> Result<u64, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin replace_thread_pins: {e}")))?;
        let max_rev: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(pinned_rev), 0) FROM thread_pins WHERE workspace_id = ?1",
                params![workspace_id.as_slice()],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("query max pin rev: {e}")))?;
        let next_rev = max_rev.saturating_add(1);
        tx.execute(
            "DELETE FROM thread_pins WHERE workspace_id = ?1",
            params![workspace_id.as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("delete thread_pins: {e}")))?;
        for (idx, tid) in ordered_thread_ids.iter().enumerate() {
            let rank = format!("{idx:06}");
            tx.execute(
                "INSERT INTO thread_pins (workspace_id, thread_id, pin_rank, pinned_rev, updated_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    workspace_id.as_slice(),
                    tid.as_slice(),
                    rank,
                    next_rev,
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("insert thread_pin: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit replace_thread_pins: {e}")))?;
        Ok(u64::try_from(next_rev.max(0)).unwrap_or(0))
    }

    /// Inserts one hash-anchored diff review comment into `diff_annotations` (`FF-047`).
    pub fn insert_diff_annotation(&self, row: &DiffAnnotationRow) -> Result<(), KernelError> {
        let author = if row.author.trim().is_empty() {
            "reviewer"
        } else {
            row.author.trim()
        };
        reject_secret_in_field("diff_annotations.author", author)?;
        reject_secret_in_field("diff_annotations.body", &row.body)?;
        let line_end = row.line_end.max(row.line_start.max(1));
        let line_start = row.line_start.max(1);
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO diff_annotations (
                annotation_id, file_path, base_oid, line_start, line_end,
                line_blake3_prefix, trust_rank, body, resolved, created_ns,
                session_id, worktree_id, author
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                row.annotation_id.as_slice(),
                row.file_path,
                row.base_oid.as_slice(),
                i64::from(line_start),
                i64::from(line_end),
                row.line_blake3_prefix.as_slice(),
                i64::from(row.trust_rank.min(4)),
                row.body,
                i64::from(row.resolved),
                row.created_ns,
                row.session_id.as_ref().map(|s| s.as_slice()),
                row.worktree_id.as_deref(),
                author,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert_diff_annotation: {e}")))?;
        Ok(())
    }

    /// Updates the persisted `resolved` flag on a hash-anchored diff annotation.
    pub fn set_diff_annotation_resolved(
        &self,
        annotation_id: [u8; 16],
        resolved: bool,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE diff_annotations SET resolved = ?1 WHERE annotation_id = ?2",
                params![i64::from(resolved), annotation_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("set_diff_annotation_resolved: {e}")))?;
        Ok(changed > 0)
    }

    /// Lists hash-anchored diff annotations, optionally filtered by `file_path`.
    pub fn list_diff_annotations(
        &self,
        file_path: Option<&str>,
    ) -> Result<Vec<DiffAnnotationRow>, KernelError> {
        self.list_diff_annotations_filtered(file_path, None, None)
    }

    /// Lists hash-anchored diff annotations filtered by optional `file_path`, `session_id`, and `worktree_id`.
    pub fn list_diff_annotations_filtered(
        &self,
        file_path: Option<&str>,
        session_id: Option<&[u8; 16]>,
        worktree_id: Option<&str>,
    ) -> Result<Vec<DiffAnnotationRow>, KernelError> {
        let conn = self.lock()?;
        let mut out = Vec::new();
        let sql = "SELECT annotation_id, file_path, base_oid, line_start, line_end,
                          line_blake3_prefix, trust_rank, body, resolved, created_ns,
                          session_id, worktree_id, author
                   FROM diff_annotations
                   WHERE (?1 IS NULL OR file_path = ?1)
                     AND (?2 IS NULL OR session_id = ?2)
                     AND (?3 IS NULL OR worktree_id = ?3)
                   ORDER BY line_start ASC, created_ns ASC
                   LIMIT 200";
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("prepare list_diff_annotations: {e}")))?;
        let rows = stmt
            .query_map(
                params![file_path, session_id.map(|s| s.as_slice()), worktree_id,],
                |r: &rusqlite::Row<'_>| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, i64>(8)? != 0,
                        r.get::<_, i64>(9)?,
                        r.get::<_, Option<Vec<u8>>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, String>(12)?,
                    ))
                },
            )
            .map_err(|e| KernelError::Storage(format!("query list_diff_annotations: {e}")))?;
        for item in rows {
            let (aid, fp, oid, ls, le, prefix, rank, body, resolved, created_ns, sid, wid, author) =
                item.map_err(|e| KernelError::Storage(format!("row list_diff_annotations: {e}")))?;
            out.push(DiffAnnotationRow {
                annotation_id: bytes_to_arr16(&aid)?,
                file_path: fp,
                base_oid: bytes_to_arr32(&oid)?,
                line_start: u32::try_from(ls.max(1)).unwrap_or(1),
                line_end: u32::try_from(le.max(1)).unwrap_or(1),
                line_blake3_prefix: bytes_to_arr8(&prefix)?,
                trust_rank: u8::try_from(rank.clamp(0, 4)).unwrap_or(0),
                author,
                body,
                resolved,
                created_ns,
                session_id: sid.as_deref().map(bytes_to_arr16).transpose()?,
                worktree_id: wid,
            });
        }
        Ok(out)
    }

    /// Upserts an OS-keychain-backed `llm_accounts` reference (rejects raw secrets).
    pub fn upsert_llm_account_ref(
        &self,
        account_id: [u8; 16],
        provider: &str,
        handle_label: &str,
        auth_kind: &str,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        reject_secret_in_field("llm_accounts.handle_label", handle_label)?;
        reject_secret_in_field("llm_accounts.auth_kind", auth_kind)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO llm_accounts (
                account_id, provider, handle_label, auth_kind, token_epoch, status, cooldown_until_ns, updated_ns
            ) VALUES (?1, ?2, ?3, ?4, 0, 'healthy', NULL, ?5)
            ON CONFLICT(account_id) DO UPDATE SET
                provider = excluded.provider,
                handle_label = excluded.handle_label,
                auth_kind = excluded.auth_kind,
                status = 'healthy',
                updated_ns = excluded.updated_ns",
            params![account_id.as_slice(), provider, handle_label, auth_kind, now_ns],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_llm_account_ref: {e}")))?;
        Ok(())
    }

    /// Lists all `llm_accounts` references.
    pub fn list_llm_account_refs(&self) -> Result<Vec<LlmAccountRefRow>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT account_id, provider, handle_label, auth_kind, token_epoch, status, cooldown_until_ns, updated_ns
                 FROM llm_accounts ORDER BY provider ASC, updated_ns DESC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_llm_account_refs: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_llm_account_refs: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            let (aid, provider, handle_label, auth_kind, epoch, status, cooldown, updated_ns) =
                item.map_err(|e| KernelError::Storage(format!("row list_llm_account_refs: {e}")))?;
            out.push(LlmAccountRefRow {
                account_id: bytes_to_arr16(&aid)?,
                provider,
                handle_label,
                auth_kind,
                token_epoch: u64::try_from(epoch.max(0)).unwrap_or(0),
                status,
                cooldown_until_ns: cooldown,
                updated_ns,
            });
        }
        Ok(out)
    }

    /// Removes one `llm_accounts` reference by provider and label.
    pub fn remove_llm_account_ref(
        &self,
        provider: &str,
        handle_label: &str,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "DELETE FROM llm_accounts WHERE provider = ?1 AND handle_label = ?2",
                params![provider, handle_label],
            )
            .map_err(|e| KernelError::Storage(format!("remove_llm_account_ref: {e}")))?;
        Ok(changed > 0)
    }

    /// Bumps `updated_ns` on the active account for a provider.
    pub fn set_active_llm_account(
        &self,
        provider: &str,
        handle_label: &str,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE llm_accounts SET updated_ns = ?1, status = 'healthy'
                 WHERE provider = ?2 AND handle_label = ?3",
                params![now_ns, provider, handle_label],
            )
            .map_err(|e| KernelError::Storage(format!("set_active_llm_account: {e}")))?;
        Ok(changed > 0)
    }

    /// Upserts a paired device key/SPKI record in `paired_devices`.
    pub fn upsert_paired_device_key(
        &self,
        device_id: [u8; 16],
        node_id: [u8; 32],
        bio_p256_spki: Option<&[u8]>,
        surface_kind: u8,
        role: u8,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO paired_devices (
                device_id, node_id, bio_p256_spki, surface_kind, role, revoked, revoked_ns, paired_ns
            ) VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL, ?6)
            ON CONFLICT(node_id) DO UPDATE SET
                device_id = excluded.device_id,
                bio_p256_spki = excluded.bio_p256_spki,
                surface_kind = excluded.surface_kind,
                role = excluded.role,
                revoked = 0,
                revoked_ns = NULL,
                paired_ns = excluded.paired_ns",
            params![
                device_id.as_slice(),
                node_id.as_slice(),
                bio_p256_spki,
                i64::from(surface_kind),
                i64::from(role),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_paired_device_key: {e}")))?;
        Ok(())
    }

    /// Reads one paired device record by `device_id`.
    pub fn get_paired_device_key(
        &self,
        device_id: [u8; 16],
    ) -> Result<Option<PairedDeviceRow>, KernelError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT device_id, node_id, bio_p256_spki, surface_kind, role, revoked, revoked_ns, paired_ns
                 FROM paired_devices WHERE device_id = ?1",
                params![device_id.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)? != 0,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_paired_device_key: {e}")))?;
        match row {
            None => Ok(None),
            Some((did, nid, spki, sk, role, revoked, revoked_ns, paired_ns)) => {
                Ok(Some(PairedDeviceRow {
                    device_id: bytes_to_arr16(&did)?,
                    node_id: bytes_to_arr32(&nid)?,
                    bio_p256_spki: spki,
                    surface_kind: u8::try_from(sk.clamp(0, 255)).unwrap_or(0),
                    role: u8::try_from(role.clamp(0, 255)).unwrap_or(0),
                    revoked,
                    revoked_ns,
                    paired_ns,
                }))
            }
        }
    }

    /// Revokes one paired device in `paired_devices`.
    pub fn revoke_paired_device_key(
        &self,
        device_id: [u8; 16],
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE paired_devices SET revoked = 1, revoked_ns = ?1 WHERE device_id = ?2",
                params![now_ns, device_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("revoke_paired_device_key: {e}")))?;
        Ok(changed > 0)
    }

    /// Atomically records and checks freshness of an `approval_nonces` entry (replay protection).
    pub fn consume_approval_nonce(
        &self,
        nonce: [u8; 32],
        request_id: [u8; 16],
        session_id: [u8; 16],
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO approval_nonces (nonce, request_id, session_id, expires_ns, consumed_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    nonce.as_slice(),
                    request_id.as_slice(),
                    session_id.as_slice(),
                    now_ns.saturating_add(300_000_000_000),
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("consume_approval_nonce: {e}")))?;
        Ok(inserted > 0)
    }

    /// Inserts a suspended PTC checkpoint, pins its `CAS` blob, and registers its single-use nonce.
    pub fn insert_ptc_checkpoint(
        &self,
        row: &PtcCheckpointRow,
        max_per_session: u32,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        if max_per_session == 0 {
            return Err(KernelError::Storage(
                "max_per_session must be greater than zero".to_owned(),
            ));
        }
        if now_ns < 0 || row.created_ns < 0 || row.expires_ns <= row.created_ns {
            return Err(KernelError::Storage(
                "ptc checkpoint timestamps must be non-negative with expires_ns > created_ns"
                    .to_owned(),
            ));
        }
        if row.checkpoint_id == [0u8; 16]
            || row.session_id == [0u8; 16]
            || row.cas_digest == [0u8; 32]
            || row.aead_nonce == [0u8; 12]
            || row.approval_nonce == [0u8; 32]
        {
            return Err(KernelError::Storage(
                "ptc checkpoint ids, digests, and nonces must be non-zero".to_owned(),
            ));
        }
        if row.head_oid.is_empty()
            || row.head_oid.len() > MAX_PTC_HEAD_OID_BYTES
            || row
                .head_oid
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(KernelError::Storage(
                "ptc checkpoint head_oid is empty, oversized, or contains unsafe chars".to_owned(),
            ));
        }
        if row.touched_digests_json.len() > MAX_PTC_TOUCHED_DIGESTS_JSON_BYTES {
            return Err(KernelError::Storage(
                "ptc checkpoint touched_digests_json exceeds 64 KiB cap".to_owned(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("insert_ptc_checkpoint begin: {e}")))?;

        let active: i64 = tx
            .query_row(
                "SELECT count(*) FROM ptc_checkpoints
                 WHERE session_id = ?1 AND consumed_ns IS NULL AND expires_ns > ?2",
                params![row.session_id.as_slice(), now_ns],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("count active ptc checkpoints: {e}")))?;
        if active >= i64::from(max_per_session) {
            return Err(KernelError::Storage(format!(
                "active ptc checkpoint limit ({max_per_session}) reached for session"
            )));
        }

        let exec_id_i64 = i64::from_le_bytes(row.exec_id.to_le_bytes());
        tx.execute(
            "INSERT INTO ptc_checkpoints (
                checkpoint_id, session_id, exec_id, resume_seq, cas_digest, aead_nonce,
                approval_nonce, head_oid, touched_digests_json, created_ns, expires_ns, consumed_ns
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL)",
            params![
                row.checkpoint_id.as_slice(),
                row.session_id.as_slice(),
                exec_id_i64,
                i64::from(row.resume_seq),
                row.cas_digest.as_slice(),
                row.aead_nonce.as_slice(),
                row.approval_nonce.as_slice(),
                row.head_oid.as_str(),
                row.touched_digests_json.as_str(),
                row.created_ns,
                row.expires_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert ptc_checkpoints: {e}")))?;

        tx.execute(
            "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                row.cas_digest.as_slice(),
                PTC_CHECKPOINT_CAS_OWNER_KIND,
                row.checkpoint_id.as_slice(),
                row.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert ptc_ckpt cas_pin: {e}")))?;

        tx.execute(
            "INSERT INTO approval_nonces (nonce, request_id, session_id, expires_ns, consumed_ns)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params![
                row.approval_nonce.as_slice(),
                row.checkpoint_id.as_slice(),
                row.session_id.as_slice(),
                row.expires_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert ptc approval_nonce: {e}")))?;

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("insert_ptc_checkpoint commit: {e}")))
    }

    /// Reads one `ptc_checkpoints` row by `checkpoint_id`.
    pub fn get_ptc_checkpoint(
        &self,
        checkpoint_id: [u8; 16],
    ) -> Result<Option<PtcCheckpointRow>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT checkpoint_id, session_id, exec_id, resume_seq, cas_digest, aead_nonce,
                    approval_nonce, head_oid, touched_digests_json, created_ns, expires_ns, consumed_ns
             FROM ptc_checkpoints
             WHERE checkpoint_id = ?1",
            params![checkpoint_id.as_slice()],
            decode_ptc_checkpoint_row,
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get_ptc_checkpoint: {e}")))
    }

    /// Atomically consumes an active unexpired PTC checkpoint and its single-use nonce.
    ///
    /// Returns `Ok(None)` if the checkpoint is missing, mismatched, already consumed, or expired.
    pub fn consume_ptc_checkpoint(
        &self,
        checkpoint_id: [u8; 16],
        session_id: [u8; 16],
        approval_nonce: [u8; 32],
        now_ns: i64,
    ) -> Result<Option<PtcCheckpointRow>, KernelError> {
        if now_ns < 0
            || checkpoint_id == [0u8; 16]
            || session_id == [0u8; 16]
            || approval_nonce == [0u8; 32]
        {
            return Ok(None);
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("consume_ptc_checkpoint begin: {e}")))?;

        let ckpt_updated = tx
            .execute(
                "UPDATE ptc_checkpoints
                 SET consumed_ns = ?1
                 WHERE checkpoint_id = ?2
                   AND session_id = ?3
                   AND approval_nonce = ?4
                   AND consumed_ns IS NULL
                   AND expires_ns > ?1",
                params![
                    now_ns,
                    checkpoint_id.as_slice(),
                    session_id.as_slice(),
                    approval_nonce.as_slice(),
                ],
            )
            .map_err(|e| KernelError::Storage(format!("consume ptc_checkpoints update: {e}")))?;
        if ckpt_updated == 0 {
            return Ok(None);
        }

        let nonce_updated = tx
            .execute(
                "UPDATE approval_nonces
                 SET consumed_ns = ?1
                 WHERE nonce = ?2
                   AND request_id = ?3
                   AND session_id = ?4
                   AND consumed_ns IS NULL
                   AND expires_ns > ?1",
                params![
                    now_ns,
                    approval_nonce.as_slice(),
                    checkpoint_id.as_slice(),
                    session_id.as_slice(),
                ],
            )
            .map_err(|e| KernelError::Storage(format!("consume approval_nonces update: {e}")))?;
        if nonce_updated == 0 {
            return Ok(None);
        }

        tx.execute(
            "DELETE FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
            params![PTC_CHECKPOINT_CAS_OWNER_KIND, checkpoint_id.as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("delete ptc_ckpt cas_pin: {e}")))?;

        let row = tx
            .query_row(
                "SELECT checkpoint_id, session_id, exec_id, resume_seq, cas_digest, aead_nonce,
                        approval_nonce, head_oid, touched_digests_json, created_ns, expires_ns, consumed_ns
                 FROM ptc_checkpoints
                 WHERE checkpoint_id = ?1",
                params![checkpoint_id.as_slice()],
                decode_ptc_checkpoint_row,
            )
            .map_err(|e| KernelError::Storage(format!("reload consumed ptc checkpoint: {e}")))?;

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("consume_ptc_checkpoint commit: {e}")))?;
        Ok(Some(row))
    }

    /// Expires all active PTC checkpoints for `session_id` (e.g. on CRL revocation) and unpins `CAS`.
    pub fn expire_session_ptc_checkpoints(
        &self,
        session_id: [u8; 16],
        now_ns: i64,
    ) -> Result<Vec<[u8; 32]>, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                KernelError::Storage(format!("expire_session_ptc_checkpoints begin: {e}"))
            })?;

        let targets: Vec<([u8; 16], [u8; 32], [u8; 32])> = {
            let mut stmt = tx
                .prepare(
                    "SELECT checkpoint_id, cas_digest, approval_nonce
                     FROM ptc_checkpoints
                     WHERE session_id = ?1 AND consumed_ns IS NULL",
                )
                .map_err(|e| KernelError::Storage(format!("query session ptc checkpoints: {e}")))?;
            let mapped = stmt
                .query_map(params![session_id.as_slice()], |r| {
                    let cid: Vec<u8> = r.get(0)?;
                    let dig: Vec<u8> = r.get(1)?;
                    let non: Vec<u8> = r.get(2)?;
                    Ok((cid, dig, non))
                })
                .map_err(|e| KernelError::Storage(format!("map session ptc checkpoints: {e}")))?;
            let mut out = Vec::new();
            for item in mapped {
                let (cid, dig, non) = item.map_err(|e| {
                    KernelError::Storage(format!("read session ptc checkpoint row: {e}"))
                })?;
                let cid_arr = blob_to_fixed_16(&cid, "checkpoint_id")?;
                let dig_arr = blob_to_fixed_32(&dig, "cas_digest")?;
                let non_arr = blob_to_fixed_32(&non, "approval_nonce")?;
                out.push((cid_arr, dig_arr, non_arr));
            }
            out
        };

        let mut digests = Vec::with_capacity(targets.len());
        for (cid, dig, non) in targets {
            tx.execute(
                "UPDATE ptc_checkpoints SET consumed_ns = ?1 WHERE checkpoint_id = ?2 AND consumed_ns IS NULL",
                params![now_ns, cid.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("expire ptc checkpoint: {e}")))?;
            tx.execute(
                "UPDATE approval_nonces SET consumed_ns = ?1 WHERE nonce = ?2 AND consumed_ns IS NULL",
                params![now_ns, non.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("expire ptc approval_nonce: {e}")))?;
            tx.execute(
                "DELETE FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
                params![PTC_CHECKPOINT_CAS_OWNER_KIND, cid.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("unpin expired ptc checkpoint: {e}")))?;
            digests.push(dig);
        }

        tx.commit().map_err(|e| {
            KernelError::Storage(format!("expire_session_ptc_checkpoints commit: {e}"))
        })?;
        Ok(digests)
    }

    /// Expires all active PTC checkpoints across every session (global CRL revocation) and unpins `CAS`.
    pub fn expire_all_ptc_checkpoints(&self, now_ns: i64) -> Result<Vec<[u8; 32]>, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("expire_all_ptc_checkpoints begin: {e}")))?;

        let targets: Vec<([u8; 16], [u8; 32], [u8; 32])> = {
            let mut stmt = tx
                .prepare(
                    "SELECT checkpoint_id, cas_digest, approval_nonce
                     FROM ptc_checkpoints
                     WHERE consumed_ns IS NULL",
                )
                .map_err(|e| KernelError::Storage(format!("query all ptc checkpoints: {e}")))?;
            let mapped = stmt
                .query_map([], |r| {
                    let cid: Vec<u8> = r.get(0)?;
                    let dig: Vec<u8> = r.get(1)?;
                    let non: Vec<u8> = r.get(2)?;
                    Ok((cid, dig, non))
                })
                .map_err(|e| KernelError::Storage(format!("map all ptc checkpoints: {e}")))?;
            let mut out = Vec::new();
            for item in mapped {
                let (cid, dig, non) = item.map_err(|e| {
                    KernelError::Storage(format!("read all ptc checkpoint row: {e}"))
                })?;
                out.push((
                    blob_to_fixed_16(&cid, "checkpoint_id")?,
                    blob_to_fixed_32(&dig, "cas_digest")?,
                    blob_to_fixed_32(&non, "approval_nonce")?,
                ));
            }
            out
        };

        let mut digests = Vec::with_capacity(targets.len());
        for (cid, dig, non) in targets {
            tx.execute(
                "UPDATE ptc_checkpoints SET consumed_ns = ?1 WHERE checkpoint_id = ?2 AND consumed_ns IS NULL",
                params![now_ns, cid.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("expire ptc checkpoint: {e}")))?;
            tx.execute(
                "UPDATE approval_nonces SET consumed_ns = ?1 WHERE nonce = ?2 AND consumed_ns IS NULL",
                params![now_ns, non.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("expire ptc approval_nonce: {e}")))?;
            tx.execute(
                "DELETE FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
                params![PTC_CHECKPOINT_CAS_OWNER_KIND, cid.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("unpin expired ptc checkpoint: {e}")))?;
            digests.push(dig);
        }

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("expire_all_ptc_checkpoints commit: {e}")))?;
        Ok(digests)
    }

    /// Reaps all expired unconsumed PTC checkpoints (`expires_ns <= now_ns`) and unpins their `CAS`.
    pub fn reap_expired_ptc_checkpoints(&self, now_ns: i64) -> Result<usize, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                KernelError::Storage(format!("reap_expired_ptc_checkpoints begin: {e}"))
            })?;

        let targets: Vec<([u8; 16], [u8; 32])> = {
            let mut stmt = tx
                .prepare(
                    "SELECT checkpoint_id, approval_nonce
                     FROM ptc_checkpoints
                     WHERE consumed_ns IS NULL AND expires_ns <= ?1",
                )
                .map_err(|e| KernelError::Storage(format!("query expired ptc checkpoints: {e}")))?;
            let mapped = stmt
                .query_map(params![now_ns], |r| {
                    let cid: Vec<u8> = r.get(0)?;
                    let non: Vec<u8> = r.get(1)?;
                    Ok((cid, non))
                })
                .map_err(|e| KernelError::Storage(format!("map expired ptc checkpoints: {e}")))?;
            let mut out = Vec::new();
            for item in mapped {
                let (cid, non) = item.map_err(|e| {
                    KernelError::Storage(format!("read expired ptc checkpoint row: {e}"))
                })?;
                out.push((
                    blob_to_fixed_16(&cid, "checkpoint_id")?,
                    blob_to_fixed_32(&non, "approval_nonce")?,
                ));
            }
            out
        };

        let count = targets.len();
        for (cid, non) in targets {
            tx.execute(
                "UPDATE ptc_checkpoints SET consumed_ns = ?1 WHERE checkpoint_id = ?2 AND consumed_ns IS NULL",
                params![now_ns, cid.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("reap ptc checkpoint: {e}")))?;
            tx.execute(
                "UPDATE approval_nonces SET consumed_ns = ?1 WHERE nonce = ?2 AND consumed_ns IS NULL",
                params![now_ns, non.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("reap ptc approval_nonce: {e}")))?;
            tx.execute(
                "DELETE FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
                params![PTC_CHECKPOINT_CAS_OWNER_KIND, cid.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("unpin reaped ptc checkpoint: {e}")))?;
        }

        tx.commit().map_err(|e| {
            KernelError::Storage(format!("reap_expired_ptc_checkpoints commit: {e}"))
        })?;
        Ok(count)
    }

    /// Counts active unexpired PTC checkpoints for `session_id`.
    pub fn count_active_ptc_checkpoints(
        &self,
        session_id: [u8; 16],
        now_ns: i64,
    ) -> Result<u32, KernelError> {
        let conn = self.lock()?;
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM ptc_checkpoints
                 WHERE session_id = ?1 AND consumed_ns IS NULL AND expires_ns > ?2",
                params![session_id.as_slice(), now_ns],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("count_active_ptc_checkpoints: {e}")))?;
        u32::try_from(count).map_err(|_| {
            KernelError::Storage("active ptc checkpoint count overflows u32".to_owned())
        })
    }
}

/// `cas_pins.owner_kind` tag for encrypted `v0.2.0` PTC suspend/resume checkpoints.
pub const PTC_CHECKPOINT_CAS_OWNER_KIND: &str = "ptc_ckpt";
/// `cas_pins.owner_kind` tag for `v0.2.0` sequential PTC mutation pre-images.
pub const PTC_PREIMAGE_CAS_OWNER_KIND: &str = "ptc_preimage";
const MAX_PTC_HEAD_OID_BYTES: usize = 128;
const MAX_PTC_TOUCHED_DIGESTS_JSON_BYTES: usize = 64 * 1024;

/// Row DTO for `ptc_checkpoints` (`KERNEL_V11_DDL`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtcCheckpointRow {
    pub checkpoint_id: [u8; 16],
    pub session_id: [u8; 16],
    pub exec_id: u64,
    pub resume_seq: u32,
    pub cas_digest: [u8; 32],
    pub aead_nonce: [u8; 12],
    pub approval_nonce: [u8; 32],
    pub head_oid: String,
    pub touched_digests_json: String,
    pub created_ns: i64,
    pub expires_ns: i64,
    pub consumed_ns: Option<i64>,
}

fn blob_to_fixed_12(bytes: &[u8], field: &str) -> Result<[u8; 12], KernelError> {
    <[u8; 12]>::try_from(bytes)
        .map_err(|_| KernelError::Storage(format!("invalid {field} length {}", bytes.len())))
}

fn blob_to_fixed_16(bytes: &[u8], field: &str) -> Result<[u8; 16], KernelError> {
    <[u8; 16]>::try_from(bytes)
        .map_err(|_| KernelError::Storage(format!("invalid {field} length {}", bytes.len())))
}

fn blob_to_fixed_32(bytes: &[u8], field: &str) -> Result<[u8; 32], KernelError> {
    <[u8; 32]>::try_from(bytes)
        .map_err(|_| KernelError::Storage(format!("invalid {field} length {}", bytes.len())))
}

fn decode_ptc_checkpoint_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PtcCheckpointRow> {
    let cid: Vec<u8> = r.get(0)?;
    let sid: Vec<u8> = r.get(1)?;
    let exec_id_i64: i64 = r.get(2)?;
    let resume_seq_i64: i64 = r.get(3)?;
    let dig: Vec<u8> = r.get(4)?;
    let nonce12: Vec<u8> = r.get(5)?;
    let app_nonce: Vec<u8> = r.get(6)?;
    let to_sql = |e: KernelError| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            )),
        )
    };
    let resume_seq = u32::try_from(resume_seq_i64).map_err(|_| {
        to_sql(KernelError::Storage(format!(
            "invalid resume_seq {resume_seq_i64}"
        )))
    })?;
    Ok(PtcCheckpointRow {
        checkpoint_id: blob_to_fixed_16(&cid, "checkpoint_id").map_err(to_sql)?,
        session_id: blob_to_fixed_16(&sid, "session_id").map_err(to_sql)?,
        exec_id: u64::from_le_bytes(exec_id_i64.to_le_bytes()),
        resume_seq,
        cas_digest: blob_to_fixed_32(&dig, "cas_digest").map_err(to_sql)?,
        aead_nonce: blob_to_fixed_12(&nonce12, "aead_nonce").map_err(to_sql)?,
        approval_nonce: blob_to_fixed_32(&app_nonce, "approval_nonce").map_err(to_sql)?,
        head_oid: r.get(7)?,
        touched_digests_json: r.get(8)?,
        created_ns: r.get(9)?,
        expires_ns: r.get(10)?,
        consumed_ns: r.get(11)?,
    })
}

/// Persisted installed plugin record (`plugins_installed`, `KERNEL_SCHEMA_VERSION = 5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginInstalledRecord {
    pub plugin_id: String,
    pub bundle_cas_digest: String,
    pub manifest_jcs_sha256: String,
    pub scope: String,
    pub state: PluginLifecycleState,
    pub trust_rank: TrustRank,
    pub license_spdx: String,
    pub source_uri: String,
    pub tap_id: Option<String>,
    pub signer_key_pin: Option<String>,
    pub transpiler_meta_jcs: Option<String>,
    pub installed_ns: i64,
    pub updated_ns: i64,
}

/// Persisted repo-scoped plugin approval record (`plugin_repo_approvals`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginRepoApprovalRecord {
    pub repo_root_hash: [u8; 32],
    pub plugin_id: String,
    pub bundle_cas_digest: String,
    pub capability_set_sha256: String,
    pub signer_key_pin: Option<String>,
    pub approval_surface: String,
    pub approved_by: String,
    pub approved_ns: i64,
}

/// Persisted monotonic plugin revocation tombstone (`plugin_revocations`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginRevocationRecord {
    pub target_kind: PluginRevocationTargetKind,
    pub target_value: String,
    pub epoch: u64,
    pub reason: String,
    pub tap_id: String,
    pub revoked_at_ns: i64,
    pub expires_ns: Option<i64>,
}

/// Persisted sliding-window plugin fault record (`plugin_health`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginHealthRecord {
    pub plugin_id: String,
    pub bundle_cas_digest: String,
    pub crash_count: u32,
    pub window_start_ns: i64,
    pub last_fault_ns: i64,
    pub quarantined_ns: Option<i64>,
    pub last_reason: Option<String>,
}

/// Persisted static Git `Tap` metadata (`plugin_taps`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginTapRecord {
    pub tap_id: String,
    pub root_version: u64,
    pub snapshot_version: u64,
    pub timestamp_version: u64,
    pub crl_epoch: u64,
    pub last_verified_ns: i64,
    pub crl_expires_ns: i64,
    pub trust_root_sha256: String,
}

/// Summary of post-`HolisticCheckpoint` plugin trust reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginReconcileReport {
    pub revoked_count: u64,
    pub demoted_dormant_count: u64,
}

fn decode_prefixed_digest_32(raw: &str) -> Option<[u8; 32]> {
    let hex = raw
        .strip_prefix("blake3:")
        .or_else(|| raw.strip_prefix("sha256:"))?;
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&bytes[idx * 2..idx * 2 + 2]).ok()?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn parse_trust_rank_i64(val: i64) -> Result<TrustRank, KernelError> {
    match val {
        0 => Ok(TrustRank::UntrustedExternal),
        1 => Ok(TrustRank::RepoUnverified),
        2 => Ok(TrustRank::ToolOutput),
        3 => Ok(TrustRank::VerifiedArtifact),
        4 => Ok(TrustRank::OperatorSigned),
        other => Err(KernelError::Storage(format!("invalid trust_rank {other}"))),
    }
}

fn map_plugin_installed_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PluginInstalledRecord> {
    let state_s: String = r.get(4)?;
    let rank_i: i64 = r.get(5)?;
    let state = PluginLifecycleState::from_str_name(&state_s).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown PluginLifecycleState `{state_s}`"),
            )),
        )
    })?;
    let trust_rank = parse_trust_rank_i64(rank_i).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Integer, Box::new(e))
    })?;
    Ok(PluginInstalledRecord {
        plugin_id: r.get(0)?,
        bundle_cas_digest: r.get(1)?,
        manifest_jcs_sha256: r.get(2)?,
        scope: r.get(3)?,
        state,
        trust_rank,
        license_spdx: r.get(6)?,
        source_uri: r.get(7)?,
        tap_id: r.get(8)?,
        signer_key_pin: r.get(9)?,
        transpiler_meta_jcs: r.get(10)?,
        installed_ns: r.get(11)?,
        updated_ns: r.get(12)?,
    })
}

fn is_plugin_revoked_tx(
    conn: &Connection,
    plugin_id: &str,
    bundle_cas_digest: &str,
    signer_key_pin: Option<&str>,
    now_ns: i64,
) -> Result<bool, KernelError> {
    let hit_id: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM plugin_revocations
             WHERE target_kind = 'PluginId' AND target_value = ?1
               AND (expires_ns IS NULL OR expires_ns > ?2)
             LIMIT 1",
            params![plugin_id, now_ns],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("check revocation by id: {e}")))?;
    if hit_id.is_some() {
        return Ok(true);
    }
    let hit_digest: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM plugin_revocations
             WHERE target_kind = 'BundleDigest' AND target_value = ?1
             LIMIT 1",
            params![bundle_cas_digest],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("check revocation by digest: {e}")))?;
    if hit_digest.is_some() {
        return Ok(true);
    }
    if let Some(pin) = signer_key_pin {
        let hit_pin: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM plugin_revocations
                 WHERE target_kind = 'SignerKeyPin' AND target_value = ?1
                   AND (expires_ns IS NULL OR expires_ns > ?2)
                 LIMIT 1",
                params![pin, now_ns],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("check revocation by pin: {e}")))?;
        if hit_pin.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

impl KernelStore {
    /// Inserts or updates a row in `plugins_installed` and emits `AuditCategory::PluginEvent`.
    pub fn upsert_plugin_installed(
        &self,
        rec: &PluginInstalledRecord,
        actor: &str,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        validate_clean_field("plugin_id", &rec.plugin_id, 128)?;
        validate_clean_field("bundle_cas_digest", &rec.bundle_cas_digest, 256)?;
        validate_clean_field("manifest_jcs_sha256", &rec.manifest_jcs_sha256, 256)?;
        validate_clean_field("scope", &rec.scope, 64)?;
        validate_clean_field("license_spdx", &rec.license_spdx, 128)?;
        validate_clean_field("source_uri", &rec.source_uri, 2048)?;
        if let Some(tap_id) = rec.tap_id.as_deref() {
            validate_clean_field("tap_id", tap_id, 128)?;
        }
        if let Some(pin) = rec.signer_key_pin.as_deref() {
            validate_clean_field("signer_key_pin", pin, 256)?;
        }
        validate_clean_field("actor", actor, 128)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin plugin upsert tx: {e}")))?;
        tx.execute(
            "INSERT INTO plugins_installed (
                plugin_id, bundle_cas_digest, manifest_jcs_sha256, scope, state, trust_rank,
                license_spdx, source_uri, tap_id, signer_key_pin, transpiler_meta_jcs,
                installed_ns, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(plugin_id) DO UPDATE SET
                bundle_cas_digest = excluded.bundle_cas_digest,
                manifest_jcs_sha256 = excluded.manifest_jcs_sha256,
                scope = excluded.scope,
                state = excluded.state,
                trust_rank = excluded.trust_rank,
                license_spdx = excluded.license_spdx,
                source_uri = excluded.source_uri,
                tap_id = excluded.tap_id,
                signer_key_pin = excluded.signer_key_pin,
                transpiler_meta_jcs = excluded.transpiler_meta_jcs,
                updated_ns = excluded.updated_ns",
            params![
                rec.plugin_id,
                rec.bundle_cas_digest,
                rec.manifest_jcs_sha256,
                rec.scope,
                rec.state.as_str(),
                rec.trust_rank as i64,
                rec.license_spdx,
                rec.source_uri,
                rec.tap_id,
                rec.signer_key_pin,
                rec.transpiler_meta_jcs,
                rec.installed_ns,
                rec.updated_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert plugins_installed: {e}")))?;
        Self::enqueue_outbox_tx(
            &tx,
            "PluginEvent",
            actor,
            json!({
                "event": "upsert_installed",
                "plugin_id": rec.plugin_id,
                "bundle_cas_digest": rec.bundle_cas_digest,
                "state": rec.state.as_str(),
                "scope": rec.scope,
            }),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit plugin upsert tx: {e}")))?;
        Ok(())
    }

    /// Reads one row from `plugins_installed` by `plugin_id`.
    pub fn get_plugin_installed(
        &self,
        plugin_id: &str,
    ) -> Result<Option<PluginInstalledRecord>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT plugin_id, bundle_cas_digest, manifest_jcs_sha256, scope, state, trust_rank,
                    license_spdx, source_uri, tap_id, signer_key_pin, transpiler_meta_jcs,
                    installed_ns, updated_ns
             FROM plugins_installed WHERE plugin_id = ?1",
            params![plugin_id],
            map_plugin_installed_row,
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get plugin installed: {e}")))
    }

    /// Lists all rows from `plugins_installed` ordered by `plugin_id`.
    pub fn list_plugins_installed(&self) -> Result<Vec<PluginInstalledRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT plugin_id, bundle_cas_digest, manifest_jcs_sha256, scope, state, trust_rank,
                        license_spdx, source_uri, tap_id, signer_key_pin, transpiler_meta_jcs,
                        installed_ns, updated_ns
                 FROM plugins_installed ORDER BY plugin_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list plugins: {e}")))?;
        let rows = stmt
            .query_map([], map_plugin_installed_row)
            .map_err(|e| KernelError::Storage(format!("query list plugins: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("collect list plugins: {e}")))
    }

    /// Transitions an installed plugin's state after validating the FSM edge.
    pub fn transition_plugin_state(
        &self,
        plugin_id: &str,
        next_state: PluginLifecycleState,
        actor: &str,
        now_ns: i64,
    ) -> Result<PluginInstalledRecord, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin plugin transition tx: {e}")))?;
        let current = tx
            .query_row(
                "SELECT plugin_id, bundle_cas_digest, manifest_jcs_sha256, scope, state, trust_rank,
                        license_spdx, source_uri, tap_id, signer_key_pin, transpiler_meta_jcs,
                        installed_ns, updated_ns
                 FROM plugins_installed WHERE plugin_id = ?1",
                params![plugin_id],
                map_plugin_installed_row,
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("load plugin for transition: {e}")))?
            .ok_or_else(|| KernelError::Storage(format!("plugin `{plugin_id}` not installed")))?;
        validate_plugin_transition(current.state, next_state)?;
        if next_state == PluginLifecycleState::Active
            && is_plugin_revoked_tx(
                &tx,
                &current.plugin_id,
                &current.bundle_cas_digest,
                current.signer_key_pin.as_deref(),
                now_ns,
            )?
        {
            return Err(KernelError::PolicyDenied(format!(
                "plugin `{plugin_id}` is revoked"
            )));
        }
        tx.execute(
            "UPDATE plugins_installed SET state = ?1, updated_ns = ?2 WHERE plugin_id = ?3",
            params![next_state.as_str(), now_ns, plugin_id],
        )
        .map_err(|e| KernelError::Storage(format!("update plugin state: {e}")))?;
        Self::enqueue_outbox_tx(
            &tx,
            "PluginEvent",
            actor,
            json!({
                "event": "state_transition",
                "plugin_id": plugin_id,
                "from": current.state.as_str(),
                "to": next_state.as_str(),
            }),
            now_ns,
        )?;
        let mut updated = current;
        updated.state = next_state;
        updated.updated_ns = now_ns;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit plugin transition tx: {e}")))?;
        Ok(updated)
    }

    /// Inserts or updates a repo-scoped plugin approval receipt (`plugin_repo_approvals`).
    pub fn upsert_plugin_repo_approval(
        &self,
        rec: &PluginRepoApprovalRecord,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        validate_clean_field("plugin_id", &rec.plugin_id, 128)?;
        validate_clean_field("bundle_cas_digest", &rec.bundle_cas_digest, 256)?;
        validate_clean_field("capability_set_sha256", &rec.capability_set_sha256, 256)?;
        validate_clean_field("approval_surface", &rec.approval_surface, 64)?;
        validate_clean_field("approved_by", &rec.approved_by, 128)?;
        if let Some(pin) = rec.signer_key_pin.as_deref() {
            validate_clean_field("signer_key_pin", pin, 256)?;
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin plugin approval tx: {e}")))?;
        tx.execute(
            "INSERT INTO plugin_repo_approvals (
                repo_root_hash, plugin_id, bundle_cas_digest, capability_set_sha256,
                signer_key_pin, approval_surface, approved_by, approved_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(repo_root_hash, plugin_id) DO UPDATE SET
                bundle_cas_digest = excluded.bundle_cas_digest,
                capability_set_sha256 = excluded.capability_set_sha256,
                signer_key_pin = excluded.signer_key_pin,
                approval_surface = excluded.approval_surface,
                approved_by = excluded.approved_by,
                approved_ns = excluded.approved_ns",
            params![
                rec.repo_root_hash.as_slice(),
                rec.plugin_id,
                rec.bundle_cas_digest,
                rec.capability_set_sha256,
                rec.signer_key_pin,
                rec.approval_surface,
                rec.approved_by,
                rec.approved_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert plugin_repo_approvals: {e}")))?;
        Self::enqueue_outbox_tx(
            &tx,
            "PluginEvent",
            &rec.approved_by,
            json!({
                "event": "repo_approval",
                "plugin_id": rec.plugin_id,
                "bundle_cas_digest": rec.bundle_cas_digest,
                "approval_surface": rec.approval_surface,
            }),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit plugin approval tx: {e}")))?;
        Ok(())
    }

    /// Reads one row from `plugin_repo_approvals`.
    pub fn get_plugin_repo_approval(
        &self,
        repo_root_hash: [u8; 32],
        plugin_id: &str,
    ) -> Result<Option<PluginRepoApprovalRecord>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT repo_root_hash, plugin_id, bundle_cas_digest, capability_set_sha256,
                    signer_key_pin, approval_surface, approved_by, approved_ns
             FROM plugin_repo_approvals
             WHERE repo_root_hash = ?1 AND plugin_id = ?2",
            params![repo_root_hash.as_slice(), plugin_id],
            |r| {
                let raw_hash: Vec<u8> = r.get(0)?;
                let hash: [u8; 32] = raw_hash.as_slice().try_into().map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Blob,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "repo_root_hash must be 32 bytes",
                        )),
                    )
                })?;
                Ok(PluginRepoApprovalRecord {
                    repo_root_hash: hash,
                    plugin_id: r.get(1)?,
                    bundle_cas_digest: r.get(2)?,
                    capability_set_sha256: r.get(3)?,
                    signer_key_pin: r.get(4)?,
                    approval_surface: r.get(5)?,
                    approved_by: r.get(6)?,
                    approved_ns: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get plugin_repo_approval: {e}")))
    }

    /// Lists all rows from `plugin_repo_approvals`.
    pub fn list_plugin_repo_approvals(&self) -> Result<Vec<PluginRepoApprovalRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT repo_root_hash, plugin_id, bundle_cas_digest, capability_set_sha256,
                        signer_key_pin, approval_surface, approved_by, approved_ns
                 FROM plugin_repo_approvals ORDER BY approved_ns ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list plugin approvals: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                let raw_hash: Vec<u8> = r.get(0)?;
                let hash: [u8; 32] = raw_hash.as_slice().try_into().map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Blob,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "repo_root_hash must be 32 bytes",
                        )),
                    )
                })?;
                Ok(PluginRepoApprovalRecord {
                    repo_root_hash: hash,
                    plugin_id: r.get(1)?,
                    bundle_cas_digest: r.get(2)?,
                    capability_set_sha256: r.get(3)?,
                    signer_key_pin: r.get(4)?,
                    approval_surface: r.get(5)?,
                    approved_by: r.get(6)?,
                    approved_ns: r.get(7)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query list plugin approvals: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("collect list plugin approvals: {e}")))
    }

    /// Persists a monotonic revocation tombstone and marks matching installed plugins `Revoked`.
    ///
    /// Returns the number of `plugins_installed` rows transitioned to `Revoked`.
    pub fn upsert_plugin_revocation(
        &self,
        rec: &PluginRevocationRecord,
        actor: &str,
        now_ns: i64,
    ) -> Result<u64, KernelError> {
        validate_clean_field("target_value", &rec.target_value, 256)?;
        validate_clean_field("reason", &rec.reason, 1024)?;
        validate_clean_field("tap_id", &rec.tap_id, 128)?;
        validate_clean_field("actor", actor, 128)?;
        if rec.target_kind == PluginRevocationTargetKind::BundleDigest && rec.expires_ns.is_some() {
            return Err(KernelError::Storage(
                "BundleDigest revocations never expire".to_owned(),
            ));
        }
        let epoch_i64 = i64::try_from(rec.epoch)
            .map_err(|_| KernelError::Storage("revocation epoch overflows i64".to_owned()))?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin plugin revocation tx: {e}")))?;
        let existing_epoch: Option<i64> = tx
            .query_row(
                "SELECT epoch FROM plugin_revocations
                 WHERE target_kind = ?1 AND target_value = ?2",
                params![rec.target_kind.as_str(), rec.target_value],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query existing revocation epoch: {e}")))?;
        if let Some(prev) = existing_epoch
            && epoch_i64 < prev
        {
            return Err(KernelError::PolicyDenied(format!(
                "revocation epoch rollback denied ({epoch_i64} < {prev})"
            )));
        }
        tx.execute(
            "INSERT INTO plugin_revocations (
                target_kind, target_value, epoch, reason, tap_id, revoked_at_ns, expires_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(target_kind, target_value) DO UPDATE SET
                epoch = excluded.epoch,
                reason = excluded.reason,
                tap_id = excluded.tap_id,
                revoked_at_ns = excluded.revoked_at_ns,
                expires_ns = excluded.expires_ns",
            params![
                rec.target_kind.as_str(),
                rec.target_value,
                epoch_i64,
                rec.reason,
                rec.tap_id,
                rec.revoked_at_ns,
                rec.expires_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert plugin_revocations: {e}")))?;
        let revoked_count = match rec.target_kind {
            PluginRevocationTargetKind::PluginId => tx.execute(
                "UPDATE plugins_installed SET state = 'Revoked', updated_ns = ?1
                 WHERE plugin_id = ?2 AND state NOT IN ('Revoked', 'Uninstalling', 'Purged')",
                params![now_ns, rec.target_value],
            ),
            PluginRevocationTargetKind::BundleDigest => tx.execute(
                "UPDATE plugins_installed SET state = 'Revoked', updated_ns = ?1
                 WHERE bundle_cas_digest = ?2 AND state NOT IN ('Revoked', 'Uninstalling', 'Purged')",
                params![now_ns, rec.target_value],
            ),
            PluginRevocationTargetKind::SignerKeyPin => tx.execute(
                "UPDATE plugins_installed SET state = 'Revoked', updated_ns = ?1
                 WHERE signer_key_pin = ?2 AND state NOT IN ('Revoked', 'Uninstalling', 'Purged')",
                params![now_ns, rec.target_value],
            ),
        }
        .map_err(|e| KernelError::Storage(format!("apply revocation to installed plugins: {e}")))?;
        Self::enqueue_outbox_tx(
            &tx,
            "PluginEvent",
            actor,
            json!({
                "event": "revocation",
                "target_kind": rec.target_kind.as_str(),
                "target_value": rec.target_value,
                "epoch": rec.epoch,
                "revoked_count": revoked_count,
                "reason": rec.reason,
            }),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit plugin revocation tx: {e}")))?;
        Ok(revoked_count as u64)
    }

    /// Lists all rows from `plugin_revocations`.
    pub fn list_plugin_revocations(&self) -> Result<Vec<PluginRevocationRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT target_kind, target_value, epoch, reason, tap_id, revoked_at_ns, expires_ns
                 FROM plugin_revocations ORDER BY epoch DESC, target_kind ASC, target_value ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list revocations: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                let kind_s: String = r.get(0)?;
                let kind = PluginRevocationTargetKind::from_str_name(&kind_s).ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unknown revocation kind `{kind_s}`"),
                        )),
                    )
                })?;
                Ok(PluginRevocationRecord {
                    target_kind: kind,
                    target_value: r.get(1)?,
                    epoch: r.get::<_, i64>(2)? as u64,
                    reason: r.get(3)?,
                    tap_id: r.get(4)?,
                    revoked_at_ns: r.get(5)?,
                    expires_ns: r.get(6)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query list revocations: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("collect list revocations: {e}")))
    }

    /// Returns `true` when the plugin ID, digest, or signer pin matches an active revocation.
    pub fn is_plugin_revoked(
        &self,
        plugin_id: &str,
        bundle_cas_digest: &str,
        signer_key_pin: Option<&str>,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        is_plugin_revoked_tx(&conn, plugin_id, bundle_cas_digest, signer_key_pin, now_ns)
    }

    /// Records a plugin fault in `plugin_health` and quarantines on the 5th fault in `60 s`.
    pub fn record_plugin_fault(
        &self,
        plugin_id: &str,
        bundle_cas_digest: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<(PluginHealthRecord, bool), KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin plugin fault tx: {e}")))?;
        let existing = tx
            .query_row(
                "SELECT crash_count, window_start_ns, last_fault_ns, quarantined_ns, last_reason
                 FROM plugin_health WHERE plugin_id = ?1 AND bundle_cas_digest = ?2",
                params![plugin_id, bundle_cas_digest],
                |r| {
                    Ok(PluginFaultRecord {
                        plugin_id: plugin_id.to_owned(),
                        bundle_cas_digest: bundle_cas_digest.to_owned(),
                        crash_count: r.get::<_, i64>(0)?.max(0) as u32,
                        window_start_ns: r.get(1)?,
                        last_fault_ns: r.get(2)?,
                        quarantined_ns: r.get(3)?,
                        last_reason: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("load plugin_health: {e}")))?;
        let mut fault = existing.unwrap_or_else(|| PluginFaultRecord {
            plugin_id: plugin_id.to_owned(),
            bundle_cas_digest: bundle_cas_digest.to_owned(),
            crash_count: 0,
            window_start_ns: now_ns,
            last_fault_ns: now_ns,
            quarantined_ns: None,
            last_reason: None,
        });
        let quarantined = apply_plugin_fault(&mut fault, now_ns, reason);
        tx.execute(
            "INSERT INTO plugin_health (
                plugin_id, bundle_cas_digest, crash_count, window_start_ns,
                last_fault_ns, quarantined_ns, last_reason
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(plugin_id, bundle_cas_digest) DO UPDATE SET
                crash_count = excluded.crash_count,
                window_start_ns = excluded.window_start_ns,
                last_fault_ns = excluded.last_fault_ns,
                quarantined_ns = excluded.quarantined_ns,
                last_reason = excluded.last_reason",
            params![
                fault.plugin_id,
                fault.bundle_cas_digest,
                fault.crash_count as i64,
                fault.window_start_ns,
                fault.last_fault_ns,
                fault.quarantined_ns,
                fault.last_reason,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert plugin_health: {e}")))?;
        if quarantined {
            tx.execute(
                "UPDATE plugins_installed SET state = 'Quarantined', updated_ns = ?1
                 WHERE plugin_id = ?2 AND bundle_cas_digest = ?3 AND state = 'Active'",
                params![now_ns, plugin_id, bundle_cas_digest],
            )
            .map_err(|e| KernelError::Storage(format!("quarantine plugin: {e}")))?;
        }
        Self::enqueue_outbox_tx(
            &tx,
            "PluginEvent",
            "kernel",
            json!({
                "event": if quarantined { "quarantined" } else { "fault" },
                "plugin_id": plugin_id,
                "bundle_cas_digest": bundle_cas_digest,
                "crash_count": fault.crash_count,
                "reason": reason,
            }),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit plugin fault tx: {e}")))?;
        Ok((
            PluginHealthRecord {
                plugin_id: fault.plugin_id,
                bundle_cas_digest: fault.bundle_cas_digest,
                crash_count: fault.crash_count,
                window_start_ns: fault.window_start_ns,
                last_fault_ns: fault.last_fault_ns,
                quarantined_ns: fault.quarantined_ns,
                last_reason: fault.last_reason,
            },
            quarantined,
        ))
    }

    /// Reads the `plugin_health` record for `(plugin_id, bundle_cas_digest)`.
    pub fn get_plugin_health(
        &self,
        plugin_id: &str,
        bundle_cas_digest: &str,
    ) -> Result<Option<PluginHealthRecord>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT plugin_id, bundle_cas_digest, crash_count, window_start_ns,
                    last_fault_ns, quarantined_ns, last_reason
             FROM plugin_health WHERE plugin_id = ?1 AND bundle_cas_digest = ?2",
            params![plugin_id, bundle_cas_digest],
            |r| {
                Ok(PluginHealthRecord {
                    plugin_id: r.get(0)?,
                    bundle_cas_digest: r.get(1)?,
                    crash_count: r.get::<_, i64>(2)?.max(0) as u32,
                    window_start_ns: r.get(3)?,
                    last_fault_ns: r.get(4)?,
                    quarantined_ns: r.get(5)?,
                    last_reason: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get plugin_health: {e}")))
    }

    /// Clears quarantine for a plugin bundle and moves `Quarantined -> Active`.
    pub fn clear_plugin_quarantine(
        &self,
        plugin_id: &str,
        actor: &str,
        now_ns: i64,
    ) -> Result<PluginInstalledRecord, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin unquarantine tx: {e}")))?;
        let current = tx
            .query_row(
                "SELECT plugin_id, bundle_cas_digest, manifest_jcs_sha256, scope, state, trust_rank,
                        license_spdx, source_uri, tap_id, signer_key_pin, transpiler_meta_jcs,
                        installed_ns, updated_ns
                 FROM plugins_installed WHERE plugin_id = ?1",
                params![plugin_id],
                map_plugin_installed_row,
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("load plugin for unquarantine: {e}")))?
            .ok_or_else(|| KernelError::Storage(format!("plugin `{plugin_id}` not installed")))?;
        if is_plugin_revoked_tx(
            &tx,
            &current.plugin_id,
            &current.bundle_cas_digest,
            current.signer_key_pin.as_deref(),
            now_ns,
        )? {
            return Err(KernelError::PolicyDenied(format!(
                "plugin `{plugin_id}` is revoked"
            )));
        }
        validate_plugin_transition(current.state, PluginLifecycleState::Active)?;
        tx.execute(
            "DELETE FROM plugin_health WHERE plugin_id = ?1 AND bundle_cas_digest = ?2",
            params![current.plugin_id, current.bundle_cas_digest],
        )
        .map_err(|e| KernelError::Storage(format!("clear plugin_health: {e}")))?;
        tx.execute(
            "UPDATE plugins_installed SET state = 'Active', updated_ns = ?1 WHERE plugin_id = ?2",
            params![now_ns, plugin_id],
        )
        .map_err(|e| KernelError::Storage(format!("activate unquarantined plugin: {e}")))?;
        Self::enqueue_outbox_tx(
            &tx,
            "PluginEvent",
            actor,
            json!({
                "event": "unquarantined",
                "plugin_id": plugin_id,
            }),
            now_ns,
        )?;
        let mut updated = current;
        updated.state = PluginLifecycleState::Active;
        updated.updated_ns = now_ns;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit unquarantine tx: {e}")))?;
        Ok(updated)
    }

    /// Inserts or updates a static Git `Tap` row in `plugin_taps`.
    pub fn upsert_plugin_tap(&self, rec: &PluginTapRecord) -> Result<(), KernelError> {
        validate_clean_field("tap_id", &rec.tap_id, 128)?;
        validate_clean_field("trust_root_sha256", &rec.trust_root_sha256, 256)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO plugin_taps (
                tap_id, root_version, snapshot_version, timestamp_version,
                crl_epoch, last_verified_ns, crl_expires_ns, trust_root_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(tap_id) DO UPDATE SET
                root_version = excluded.root_version,
                snapshot_version = excluded.snapshot_version,
                timestamp_version = excluded.timestamp_version,
                crl_epoch = excluded.crl_epoch,
                last_verified_ns = excluded.last_verified_ns,
                crl_expires_ns = excluded.crl_expires_ns,
                trust_root_sha256 = excluded.trust_root_sha256",
            params![
                rec.tap_id,
                rec.root_version as i64,
                rec.snapshot_version as i64,
                rec.timestamp_version as i64,
                rec.crl_epoch as i64,
                rec.last_verified_ns,
                rec.crl_expires_ns,
                rec.trust_root_sha256,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert plugin_taps: {e}")))?;
        Ok(())
    }

    /// Reads one row from `plugin_taps`.
    pub fn get_plugin_tap(&self, tap_id: &str) -> Result<Option<PluginTapRecord>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT tap_id, root_version, snapshot_version, timestamp_version,
                    crl_epoch, last_verified_ns, crl_expires_ns, trust_root_sha256
             FROM plugin_taps WHERE tap_id = ?1",
            params![tap_id],
            |r| {
                Ok(PluginTapRecord {
                    tap_id: r.get(0)?,
                    root_version: r.get::<_, i64>(1)? as u64,
                    snapshot_version: r.get::<_, i64>(2)? as u64,
                    timestamp_version: r.get::<_, i64>(3)? as u64,
                    crl_epoch: r.get::<_, i64>(4)? as u64,
                    last_verified_ns: r.get(5)?,
                    crl_expires_ns: r.get(6)?,
                    trust_root_sha256: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get plugin_tap: {e}")))
    }

    /// Lists all rows from `plugin_taps`.
    pub fn list_plugin_taps(&self) -> Result<Vec<PluginTapRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT tap_id, root_version, snapshot_version, timestamp_version,
                        crl_epoch, last_verified_ns, crl_expires_ns, trust_root_sha256
                 FROM plugin_taps ORDER BY tap_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list plugin_taps: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PluginTapRecord {
                    tap_id: r.get(0)?,
                    root_version: r.get::<_, i64>(1)? as u64,
                    snapshot_version: r.get::<_, i64>(2)? as u64,
                    timestamp_version: r.get::<_, i64>(3)? as u64,
                    crl_epoch: r.get::<_, i64>(4)? as u64,
                    last_verified_ns: r.get(5)?,
                    crl_expires_ns: r.get(6)?,
                    trust_root_sha256: r.get(7)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query list plugin_taps: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("collect list plugin_taps: {e}")))
    }

    /// Evaluates 3-state `crlState` (`Fresh | Stale | UnboundLocal`) for a plugin's bound tap.
    pub fn evaluate_plugin_crl_state(
        &self,
        tap_id: Option<&str>,
        now_ns: i64,
    ) -> Result<PluginCrlState, KernelError> {
        let Some(id) = tap_id else {
            return Ok(PluginCrlState::UnboundLocal);
        };
        match self.get_plugin_tap(id)? {
            Some(tap) if now_ns <= tap.crl_expires_ns => Ok(PluginCrlState::Fresh),
            Some(_) | None => Ok(PluginCrlState::Stale),
        }
    }

    /// Reconciles `plugins_installed` after a `HolisticCheckpoint` restore without rewinding
    /// `plugin_revocations` or `plugin_taps`.
    pub fn reconcile_plugins_after_checkpoint_restore(
        &self,
        repo_root_hash: [u8; 32],
        head_lock_digests: &BTreeMap<String, String>,
        now_ns: i64,
    ) -> Result<PluginReconcileReport, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin reconcile tx: {e}")))?;
        let installed: Vec<PluginInstalledRecord> = {
            let mut stmt = tx
                .prepare(
                    "SELECT plugin_id, bundle_cas_digest, manifest_jcs_sha256, scope, state, trust_rank,
                            license_spdx, source_uri, tap_id, signer_key_pin, transpiler_meta_jcs,
                            installed_ns, updated_ns
                     FROM plugins_installed WHERE state <> 'Purged'",
                )
                .map_err(|e| KernelError::Storage(format!("reconcile query installed: {e}")))?;
            let rows = stmt
                .query_map([], map_plugin_installed_row)
                .map_err(|e| KernelError::Storage(format!("reconcile rows: {e}")))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| KernelError::Storage(format!("reconcile collect: {e}")))?
        };
        let mut revoked_count = 0u64;
        let mut demoted_dormant_count = 0u64;
        for rec in installed {
            if is_plugin_revoked_tx(
                &tx,
                &rec.plugin_id,
                &rec.bundle_cas_digest,
                rec.signer_key_pin.as_deref(),
                now_ns,
            )? {
                if rec.state != PluginLifecycleState::Revoked {
                    tx.execute(
                        "UPDATE plugins_installed SET state = 'Revoked', updated_ns = ?1
                         WHERE plugin_id = ?2",
                        params![now_ns, rec.plugin_id],
                    )
                    .map_err(|e| KernelError::Storage(format!("reconcile revoke: {e}")))?;
                    revoked_count += 1;
                }
                continue;
            }
            if rec.scope == "TrustedRepoHead" && rec.state != PluginLifecycleState::Dormant {
                let lock_matches = head_lock_digests
                    .get(&rec.plugin_id)
                    .is_some_and(|d| d == &rec.bundle_cas_digest);
                let approved_digest: Option<String> = tx
                    .query_row(
                        "SELECT bundle_cas_digest FROM plugin_repo_approvals
                         WHERE repo_root_hash = ?1 AND plugin_id = ?2",
                        params![repo_root_hash.as_slice(), rec.plugin_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| KernelError::Storage(format!("reconcile approval: {e}")))?;
                let approval_matches =
                    approved_digest.as_deref() == Some(rec.bundle_cas_digest.as_str());
                if !lock_matches || !approval_matches {
                    tx.execute(
                        "UPDATE plugins_installed SET state = 'Dormant', updated_ns = ?1
                         WHERE plugin_id = ?2",
                        params![now_ns, rec.plugin_id],
                    )
                    .map_err(|e| KernelError::Storage(format!("reconcile demote: {e}")))?;
                    demoted_dormant_count += 1;
                }
            }
        }
        Self::enqueue_outbox_tx(
            &tx,
            "PluginEvent",
            "kernel",
            json!({
                "event": "checkpoint_reconcile",
                "revoked_count": revoked_count,
                "demoted_dormant_count": demoted_dormant_count,
            }),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit reconcile tx: {e}")))?;
        Ok(PluginReconcileReport {
            revoked_count,
            demoted_dormant_count,
        })
    }

    /// Atomically persists a verified static Sharbh Hub snapshot and its revocations (`FF-170`).
    ///
    /// Rejects any version regression across `root`, `snapshot`, `timestamp`, or `crl_epoch`.
    #[allow(clippy::too_many_arguments)]
    pub fn sync_verified_hub_tap(
        &self,
        tap_id: &str,
        trust_root_sha256: &str,
        root: &srx_proto::TufRootMetadata,
        timestamp: &srx_proto::TufTimestampMetadata,
        snapshot: &srx_proto::TufSnapshotMetadata,
        revocation: &srx_proto::TufRevocationMetadata,
        actor: &str,
        now_ns: i64,
    ) -> Result<HubTapSyncReport, KernelError> {
        validate_clean_field("tap_id", tap_id, 128)?;
        validate_clean_field("trust_root_sha256", trust_root_sha256, 256)?;
        validate_clean_field("actor", actor, 128)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin tap sync tx: {e}")))?;
        let existing: Option<(i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT root_version, snapshot_version, timestamp_version, crl_epoch
                 FROM plugin_taps WHERE tap_id = ?1",
                params![tap_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read existing tap: {e}")))?;
        if let Some((prev_root, prev_snap, prev_ts, prev_epoch)) = existing
            && (i64::try_from(root.version).unwrap_or(i64::MAX) < prev_root
                || i64::try_from(snapshot.version).unwrap_or(i64::MAX) < prev_snap
                || i64::try_from(timestamp.version).unwrap_or(i64::MAX) < prev_ts
                || i64::try_from(revocation.epoch).unwrap_or(i64::MAX) < prev_epoch)
        {
            return Err(KernelError::PolicyDenied(format!(
                "tap `{tap_id}` rollback denied (root={} snap={} ts={} epoch={} < prev=({prev_root},{prev_snap},{prev_ts},{prev_epoch}))",
                root.version, snapshot.version, timestamp.version, revocation.epoch
            )));
        }
        let crl_expires_ns = revocation.expires_utc_secs.saturating_mul(1_000_000_000);
        tx.execute(
            "INSERT INTO plugin_taps (
                tap_id, root_version, snapshot_version, timestamp_version,
                crl_epoch, last_verified_ns, crl_expires_ns, trust_root_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(tap_id) DO UPDATE SET
                root_version = excluded.root_version,
                snapshot_version = excluded.snapshot_version,
                timestamp_version = excluded.timestamp_version,
                crl_epoch = excluded.crl_epoch,
                last_verified_ns = excluded.last_verified_ns,
                crl_expires_ns = excluded.crl_expires_ns,
                trust_root_sha256 = excluded.trust_root_sha256",
            params![
                tap_id,
                i64::try_from(root.version).unwrap_or(i64::MAX),
                i64::try_from(snapshot.version).unwrap_or(i64::MAX),
                i64::try_from(timestamp.version).unwrap_or(i64::MAX),
                i64::try_from(revocation.epoch).unwrap_or(i64::MAX),
                now_ns,
                crl_expires_ns,
                trust_root_sha256,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert plugin_taps sync: {e}")))?;

        let epoch_i64 = i64::try_from(revocation.epoch)
            .map_err(|_| KernelError::Storage("revocation epoch overflows i64".to_owned()))?;
        let mut revocations_applied = 0u64;
        let mut plugins_revoked = 0u64;

        for key_id in &revocation.revoked_key_ids {
            let prev_epoch: Option<i64> = tx
                .query_row(
                    "SELECT epoch FROM plugin_revocations
                     WHERE target_kind = 'SignerKeyPin' AND target_value = ?1",
                    params![key_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read signer rev epoch: {e}")))?;
            if let Some(prev) = prev_epoch
                && epoch_i64 < prev
            {
                return Err(KernelError::PolicyDenied(format!(
                    "signer revocation epoch rollback denied for `{key_id}`"
                )));
            }
            tx.execute(
                "INSERT INTO plugin_revocations (
                    target_kind, target_value, epoch, reason, tap_id, revoked_at_ns, expires_ns
                 ) VALUES ('SignerKeyPin', ?1, ?2, 'tap_revoked_key', ?3, ?4, ?5)
                 ON CONFLICT(target_kind, target_value) DO UPDATE SET
                    epoch = excluded.epoch,
                    tap_id = excluded.tap_id,
                    revoked_at_ns = excluded.revoked_at_ns,
                    expires_ns = excluded.expires_ns",
                params![key_id, epoch_i64, tap_id, now_ns, crl_expires_ns],
            )
            .map_err(|e| KernelError::Storage(format!("upsert signer revocation: {e}")))?;
            revocations_applied += 1;
            let n = tx
                .execute(
                    "UPDATE plugins_installed SET state = 'Revoked', updated_ns = ?1
                     WHERE signer_key_pin = ?2 AND state NOT IN ('Revoked', 'Uninstalling', 'Purged')",
                    params![now_ns, key_id],
                )
                .map_err(|e| KernelError::Storage(format!("revoke plugins by signer: {e}")))?;
            plugins_revoked += n as u64;
        }

        for raw_sha in &revocation.revoked_manifest_sha256s {
            let target = if raw_sha.starts_with("sha256:") || raw_sha.starts_with("blake3:") {
                raw_sha.clone()
            } else {
                format!("sha256:{raw_sha}")
            };
            let prev_epoch: Option<i64> = tx
                .query_row(
                    "SELECT epoch FROM plugin_revocations
                     WHERE target_kind = 'BundleDigest' AND target_value = ?1",
                    params![target],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read digest rev epoch: {e}")))?;
            if let Some(prev) = prev_epoch
                && epoch_i64 < prev
            {
                return Err(KernelError::PolicyDenied(format!(
                    "digest revocation epoch rollback denied for `{target}`"
                )));
            }
            tx.execute(
                "INSERT INTO plugin_revocations (
                    target_kind, target_value, epoch, reason, tap_id, revoked_at_ns, expires_ns
                 ) VALUES ('BundleDigest', ?1, ?2, 'tap_revoked_manifest', ?3, ?4, NULL)
                 ON CONFLICT(target_kind, target_value) DO UPDATE SET
                    epoch = excluded.epoch,
                    tap_id = excluded.tap_id,
                    revoked_at_ns = excluded.revoked_at_ns,
                    expires_ns = NULL",
                params![target, epoch_i64, tap_id, now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("upsert digest revocation: {e}")))?;
            revocations_applied += 1;
            let n = tx
                .execute(
                    "UPDATE plugins_installed SET state = 'Revoked', updated_ns = ?1
                     WHERE (bundle_cas_digest = ?2 OR manifest_jcs_sha256 = ?2)
                       AND state NOT IN ('Revoked', 'Uninstalling', 'Purged')",
                    params![now_ns, target],
                )
                .map_err(|e| KernelError::Storage(format!("revoke plugins by digest: {e}")))?;
            plugins_revoked += n as u64;
        }

        Self::enqueue_outbox_tx(
            &tx,
            "PluginEvent",
            actor,
            json!({
                "event": "tap_sync",
                "tap_id": tap_id,
                "root_version": root.version,
                "snapshot_version": snapshot.version,
                "timestamp_version": timestamp.version,
                "crl_epoch": revocation.epoch,
                "revocations_applied": revocations_applied,
                "plugins_revoked": plugins_revoked,
            }),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit tap sync tx: {e}")))?;
        Ok(HubTapSyncReport {
            tap_id: tap_id.to_owned(),
            root_version: root.version,
            snapshot_version: snapshot.version,
            timestamp_version: timestamp.version,
            crl_epoch: revocation.epoch,
            revocations_applied,
            plugins_revoked,
        })
    }
}

/// Summary of an atomic verified static Hub `Tap` sync into `srx-kernel.db` (`FF-170`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubTapSyncReport {
    pub tap_id: String,
    pub root_version: u64,
    pub snapshot_version: u64,
    pub timestamp_version: u64,
    pub crl_epoch: u64,
    pub revocations_applied: u64,
    pub plugins_revoked: u64,
}

impl KernelStore {
    /// Commits a consumed single-use air-gap export receipt (`ADR-0017`, `KERNEL_V6_USER_VERSION = 6`)
    /// and emits an `AuditCategory::OfflineTransfer` outbox event.
    pub fn consume_export_receipt(&self, rec: &ConsumedReceiptRecord) -> Result<(), KernelError> {
        validate_id_128("receipt_id", &rec.receipt_id)?;
        validate_id_128("issuer_key_id", &rec.issuer_key_id)?;
        if rec.manifest_commitment_hex.len() != 96
            || !rec
                .manifest_commitment_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(KernelError::Storage(
                "manifest_commitment_hex must be exactly 96 ASCII hex chars".into(),
            ));
        }
        if rec.consumed_unix_ns <= 0 {
            return Err(KernelError::Storage(
                "consumed_unix_ns must be positive".into(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin consume_export_receipt: {e}")))?;
        tx.execute(
            "INSERT INTO consumed_receipts (receipt_id, manifest_commitment_hex, issuer_key_id, consumed_unix_ns)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                rec.receipt_id,
                rec.manifest_commitment_hex.to_ascii_lowercase(),
                rec.issuer_key_id,
                rec.consumed_unix_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert consumed_receipts: {e}")))?;
        Self::enqueue_outbox_tx(
            &tx,
            "OfflineTransfer",
            "kernel",
            json!({
                "event": "export_receipt_consumed",
                "receipt_id": rec.receipt_id,
                "issuer_key_id": rec.issuer_key_id,
                "consumed_unix_ns": rec.consumed_unix_ns,
            }),
            rec.consumed_unix_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit consume_export_receipt: {e}")))?;
        Ok(())
    }

    /// Returns `true` if `receipt_id` has already been committed in `consumed_receipts`.
    pub fn is_export_receipt_consumed(&self, receipt_id: &str) -> Result<bool, KernelError> {
        validate_id_128("receipt_id", receipt_id)?;
        let conn = self.lock()?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM consumed_receipts WHERE receipt_id = ?1",
                params![receipt_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query consumed_receipts: {e}")))?;
        Ok(exists.is_some())
    }

    /// Inserts or updates a row in `quarantine_imports` (`ADR-0017`, `KERNEL_V6_USER_VERSION = 6`)
    /// and emits an `AuditCategory::OfflineTransfer` outbox event.
    pub fn upsert_quarantine_import(
        &self,
        rec: &QuarantineImportRecord,
    ) -> Result<(), KernelError> {
        validate_id_128("import_id", &rec.import_id)?;
        validate_id_128("bundle_id", &rec.bundle_id)?;
        if !(1..=3).contains(&rec.lane) {
            return Err(KernelError::Storage("lane must be 1, 2, or 3".into()));
        }
        if !matches!(
            rec.state.as_str(),
            "Staged" | "Verified" | "Promoted" | "Discarded" | "Failed"
        ) {
            return Err(KernelError::Storage(format!(
                "invalid quarantine state `{}`",
                rec.state
            )));
        }
        if rec.created_unix_ns <= 0 || rec.updated_unix_ns <= 0 {
            return Err(KernelError::Storage(
                "quarantine timestamps must be positive".into(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin upsert_quarantine_import: {e}")))?;
        tx.execute(
            "INSERT INTO quarantine_imports (import_id, bundle_id, lane, state, crl_epoch, byte_size, created_unix_ns, updated_unix_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(import_id) DO UPDATE SET
                 lane = excluded.lane,
                 state = excluded.state,
                 crl_epoch = excluded.crl_epoch,
                 byte_size = excluded.byte_size,
                 updated_unix_ns = excluded.updated_unix_ns",
            params![
                rec.import_id,
                rec.bundle_id,
                i64::from(rec.lane),
                rec.state,
                i64::try_from(rec.crl_epoch).map_err(|_| KernelError::Storage("crl_epoch exceeds i64".into()))?,
                i64::try_from(rec.byte_size).map_err(|_| KernelError::Storage("byte_size exceeds i64".into()))?,
                rec.created_unix_ns,
                rec.updated_unix_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert quarantine_imports: {e}")))?;
        Self::enqueue_outbox_tx(
            &tx,
            "OfflineTransfer",
            "kernel",
            json!({
                "event": "quarantine_import_updated",
                "import_id": rec.import_id,
                "bundle_id": rec.bundle_id,
                "lane": rec.lane,
                "state": rec.state,
                "crl_epoch": rec.crl_epoch,
                "byte_size": rec.byte_size,
            }),
            rec.updated_unix_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit upsert_quarantine_import: {e}")))?;
        Ok(())
    }

    /// Loads one quarantine import row by `import_id`.
    pub fn get_quarantine_import(
        &self,
        import_id: &str,
    ) -> Result<Option<QuarantineImportRecord>, KernelError> {
        validate_id_128("import_id", import_id)?;
        let conn = self.lock()?;
        conn.query_row(
            "SELECT import_id, bundle_id, lane, state, crl_epoch, byte_size, created_unix_ns, updated_unix_ns
             FROM quarantine_imports WHERE import_id = ?1",
            params![import_id],
            |r| {
                Ok(QuarantineImportRecord {
                    import_id: r.get(0)?,
                    bundle_id: r.get(1)?,
                    lane: r.get::<_, i64>(2)? as u8,
                    state: r.get(3)?,
                    crl_epoch: r.get::<_, i64>(4)? as u64,
                    byte_size: r.get::<_, i64>(5)? as u64,
                    created_unix_ns: r.get(6)?,
                    updated_unix_ns: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("query quarantine_imports: {e}")))
    }

    /// Lists quarantine import rows, optionally filtered by `state`.
    pub fn list_quarantine_imports(
        &self,
        state_filter: Option<&str>,
    ) -> Result<Vec<QuarantineImportRecord>, KernelError> {
        let conn = self.lock()?;
        let sql = if state_filter.is_some() {
            "SELECT import_id, bundle_id, lane, state, crl_epoch, byte_size, created_unix_ns, updated_unix_ns
             FROM quarantine_imports WHERE state = ?1 ORDER BY updated_unix_ns DESC, import_id ASC"
        } else {
            "SELECT import_id, bundle_id, lane, state, crl_epoch, byte_size, created_unix_ns, updated_unix_ns
             FROM quarantine_imports ORDER BY updated_unix_ns DESC, import_id ASC"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("prepare list quarantine_imports: {e}")))?;
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<QuarantineImportRecord> {
            Ok(QuarantineImportRecord {
                import_id: r.get(0)?,
                bundle_id: r.get(1)?,
                lane: r.get::<_, i64>(2)? as u8,
                state: r.get(3)?,
                crl_epoch: r.get::<_, i64>(4)? as u64,
                byte_size: r.get::<_, i64>(5)? as u64,
                created_unix_ns: r.get(6)?,
                updated_unix_ns: r.get(7)?,
            })
        };
        let rows = if let Some(state) = state_filter {
            stmt.query_map(params![state], map_row)
        } else {
            stmt.query_map([], map_row)
        }
        .map_err(|e| KernelError::Storage(format!("query list quarantine_imports: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(
                row.map_err(|e| KernelError::Storage(format!("read quarantine_imports row: {e}")))?,
            );
        }
        Ok(out)
    }
}

/// Persisted single-use air-gap export receipt (`consumed_receipts`, `ADR-0017`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedReceiptRecord {
    pub receipt_id: String,
    pub manifest_commitment_hex: String,
    pub issuer_key_id: String,
    pub consumed_unix_ns: i64,
}

/// Persisted offline bundle quarantine import state (`quarantine_imports`, `ADR-0017`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineImportRecord {
    pub import_id: String,
    pub bundle_id: String,
    pub lane: u8,
    pub state: String,
    pub crl_epoch: u64,
    pub byte_size: u64,
    pub created_unix_ns: i64,
    pub updated_unix_ns: i64,
}

fn validate_id_128(field: &str, value: &str) -> Result<(), KernelError> {
    if value.is_empty()
        || value.len() > 128
        || value
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(KernelError::Storage(format!(
            "{field} must be 1..=128 bytes with zero control or invisible chars"
        )));
    }
    Ok(())
}

/// Persisted non-rewindable `org_policy_state` row (`KERNEL_V8_USER_VERSION = 8`, `SEAM-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgPolicyStateRow {
    pub org_scope: String,
    pub signer_set_epoch: u64,
    pub policy_epoch: u64,
    pub not_after_ns: i64,
    pub max_wall_ns: u64,
    pub elapsed_wall_ns: u64,
    pub freeze_active: bool,
    pub freeze_epoch: u64,
    pub updated_ns: i64,
}

impl KernelStore {
    /// Reads persisted `org_policy_state` for `org_scope` (`KERNEL_V8_USER_VERSION = 8`).
    pub fn get_org_policy_state(
        &self,
        org_scope: &str,
    ) -> Result<Option<OrgPolicyStateRow>, KernelError> {
        validate_id_128("org_scope", org_scope)?;
        let conn = self.lock()?;
        conn.query_row(
            "SELECT org_scope, signer_set_epoch, policy_epoch, not_after_ns, max_wall_ns,
                    elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns
             FROM org_policy_state WHERE org_scope = ?1",
            params![org_scope],
            |row| {
                let signer_set_epoch: i64 = row.get(1)?;
                let policy_epoch: i64 = row.get(2)?;
                let not_after_ns: i64 = row.get(3)?;
                let max_wall_ns: i64 = row.get(4)?;
                let elapsed_wall_ns: i64 = row.get(5)?;
                let freeze_active: i64 = row.get(6)?;
                let freeze_epoch: i64 = row.get(7)?;
                let updated_ns: i64 = row.get(8)?;
                Ok(OrgPolicyStateRow {
                    org_scope: row.get(0)?,
                    signer_set_epoch: signer_set_epoch.max(0) as u64,
                    policy_epoch: policy_epoch.max(0) as u64,
                    not_after_ns,
                    max_wall_ns: max_wall_ns.max(0) as u64,
                    elapsed_wall_ns: elapsed_wall_ns.max(0) as u64,
                    freeze_active: freeze_active != 0,
                    freeze_epoch: freeze_epoch.max(0) as u64,
                    updated_ns,
                })
            },
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get_org_policy_state: {e}")))
    }

    /// Lists all persisted `org_policy_state` rows ordered by `org_scope ASC`.
    pub fn list_org_policy_states(&self) -> Result<Vec<OrgPolicyStateRow>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT org_scope, signer_set_epoch, policy_epoch, not_after_ns, max_wall_ns,
                        elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns
                 FROM org_policy_state ORDER BY org_scope ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_org_policy_states: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                let signer_set_epoch: i64 = row.get(1)?;
                let policy_epoch: i64 = row.get(2)?;
                let not_after_ns: i64 = row.get(3)?;
                let max_wall_ns: i64 = row.get(4)?;
                let elapsed_wall_ns: i64 = row.get(5)?;
                let freeze_active: i64 = row.get(6)?;
                let freeze_epoch: i64 = row.get(7)?;
                let updated_ns: i64 = row.get(8)?;
                Ok(OrgPolicyStateRow {
                    org_scope: row.get(0)?,
                    signer_set_epoch: signer_set_epoch.max(0) as u64,
                    policy_epoch: policy_epoch.max(0) as u64,
                    not_after_ns,
                    max_wall_ns: max_wall_ns.max(0) as u64,
                    elapsed_wall_ns: elapsed_wall_ns.max(0) as u64,
                    freeze_active: freeze_active != 0,
                    freeze_epoch: freeze_epoch.max(0) as u64,
                    updated_ns,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query list_org_policy_states: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(
                item.map_err(|e| KernelError::Storage(format!("row list_org_policy_states: {e}")))?,
            );
        }
        Ok(out)
    }

    /// Upserts `org_policy_state` enforcing monotonic epochs and sticky freeze precedence.
    pub fn upsert_org_policy_state(&self, row: &OrgPolicyStateRow) -> Result<(), KernelError> {
        validate_id_128("org_scope", &row.org_scope)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin upsert_org_policy_state: {e}")))?;

        let existing: Option<(i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT signer_set_epoch, policy_epoch, freeze_active, freeze_epoch
                 FROM org_policy_state WHERE org_scope = ?1",
                params![row.org_scope],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read existing org_policy_state: {e}")))?;

        if let Some((cur_signer, cur_policy, cur_freeze, cur_freeze_epoch)) = existing {
            let cur_signer = cur_signer.max(0) as u64;
            let cur_policy = cur_policy.max(0) as u64;
            let cur_freeze_epoch = cur_freeze_epoch.max(0) as u64;
            if row.signer_set_epoch < cur_signer {
                return Err(KernelError::Storage(format!(
                    "signer_set_epoch rollback rejected: {} < {cur_signer}",
                    row.signer_set_epoch
                )));
            }
            if row.policy_epoch < cur_policy {
                return Err(KernelError::Storage(format!(
                    "policy_epoch rollback rejected: {} < {cur_policy}",
                    row.policy_epoch
                )));
            }
            if row.freeze_epoch < cur_freeze_epoch {
                return Err(KernelError::Storage(format!(
                    "freeze_epoch rollback rejected: {} < {cur_freeze_epoch}",
                    row.freeze_epoch
                )));
            }
            if cur_freeze != 0 && !row.freeze_active && row.policy_epoch < cur_freeze_epoch {
                return Err(KernelError::Storage(format!(
                    "cannot clear sticky freeze at policy_epoch {} < freeze_epoch {cur_freeze_epoch}",
                    row.policy_epoch
                )));
            }
        }

        let signer_i64 = i64::try_from(row.signer_set_epoch)
            .map_err(|_| KernelError::Storage("signer_set_epoch exceeds i64".into()))?;
        let policy_i64 = i64::try_from(row.policy_epoch)
            .map_err(|_| KernelError::Storage("policy_epoch exceeds i64".into()))?;
        let max_wall_i64 = i64::try_from(row.max_wall_ns)
            .map_err(|_| KernelError::Storage("max_wall_ns exceeds i64".into()))?;
        let elapsed_i64 = i64::try_from(row.elapsed_wall_ns)
            .map_err(|_| KernelError::Storage("elapsed_wall_ns exceeds i64".into()))?;
        let freeze_epoch_i64 = i64::try_from(row.freeze_epoch)
            .map_err(|_| KernelError::Storage("freeze_epoch exceeds i64".into()))?;
        let freeze_i64 = i64::from(row.freeze_active);

        tx.execute(
            "INSERT INTO org_policy_state (
                 org_scope, signer_set_epoch, policy_epoch, not_after_ns, max_wall_ns,
                 elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(org_scope) DO UPDATE SET
                 signer_set_epoch = excluded.signer_set_epoch,
                 policy_epoch = excluded.policy_epoch,
                 not_after_ns = excluded.not_after_ns,
                 max_wall_ns = excluded.max_wall_ns,
                 elapsed_wall_ns = excluded.elapsed_wall_ns,
                 freeze_active = excluded.freeze_active,
                 freeze_epoch = excluded.freeze_epoch,
                 updated_ns = excluded.updated_ns",
            params![
                row.org_scope,
                signer_i64,
                policy_i64,
                row.not_after_ns,
                max_wall_i64,
                elapsed_i64,
                freeze_i64,
                freeze_epoch_i64,
                row.updated_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_org_policy_state: {e}")))?;

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit upsert_org_policy_state: {e}")))
    }

    /// Accumulates monotonic elapsed wall nanoseconds for `org_scope` with saturating addition.
    pub fn record_org_elapsed_wall(
        &self,
        org_scope: &str,
        delta_wall_ns: u64,
        updated_ns: i64,
    ) -> Result<Option<OrgPolicyStateRow>, KernelError> {
        validate_id_128("org_scope", org_scope)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin record_org_elapsed_wall: {e}")))?;

        let existing: Option<(i64, i64, i64, i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT signer_set_epoch, policy_epoch, not_after_ns, max_wall_ns,
                        elapsed_wall_ns, freeze_active, freeze_epoch
                 FROM org_policy_state WHERE org_scope = ?1",
                params![org_scope],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("query org_policy_state elapsed: {e}")))?;

        let Some((signer, policy, not_after_ns, max_wall, elapsed, freeze, freeze_epoch)) =
            existing
        else {
            return Ok(None);
        };

        let next_elapsed = (elapsed.max(0) as u64)
            .saturating_add(delta_wall_ns)
            .min(i64::MAX as u64);
        tx.execute(
            "UPDATE org_policy_state SET elapsed_wall_ns = ?2, updated_ns = ?3 WHERE org_scope = ?1",
            params![org_scope, next_elapsed as i64, updated_ns],
        )
        .map_err(|e| KernelError::Storage(format!("update org_policy_state elapsed: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit record_org_elapsed_wall: {e}")))?;

        Ok(Some(OrgPolicyStateRow {
            org_scope: org_scope.to_owned(),
            signer_set_epoch: signer.max(0) as u64,
            policy_epoch: policy.max(0) as u64,
            not_after_ns,
            max_wall_ns: max_wall.max(0) as u64,
            elapsed_wall_ns: next_elapsed,
            freeze_active: freeze != 0,
            freeze_epoch: freeze_epoch.max(0) as u64,
            updated_ns,
        }))
    }

    /// Inserts an active CoW worktree lease (`worktree_leases`, `user_version = 13`).
    pub fn acquire_worktree_lease(
        &self,
        lease_id: [u8; 16],
        pid: u32,
        start_time_ns: u64,
        worktree_path: &str,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        if lease_id == [0u8; 16] {
            return Err(KernelError::Storage(
                "worktree lease_id must be non-zero".to_owned(),
            ));
        }
        if pid == 0 {
            return Err(KernelError::Storage(
                "worktree lease pid must be greater than zero".to_owned(),
            ));
        }
        if now_ns < 0 {
            return Err(KernelError::Storage(
                "worktree lease created_ns must be non-negative".to_owned(),
            ));
        }
        let start_i64 = i64::try_from(start_time_ns)
            .map_err(|_| KernelError::Storage("start_time_ns exceeds i64".to_owned()))?;
        validate_worktree_lease_path(worktree_path)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO worktree_leases (lease_id, pid, start_time_ns, worktree_path, created_ns, released_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
            params![
                lease_id.as_slice(),
                i64::from(pid),
                start_i64,
                worktree_path,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("acquire_worktree_lease: {e}")))?;
        Ok(())
    }

    /// Marks an active worktree lease as released. Returns `true` if a row changed.
    pub fn release_worktree_lease(
        &self,
        lease_id: [u8; 16],
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE worktree_leases
                 SET released_ns = ?2
                 WHERE lease_id = ?1 AND released_ns IS NULL",
                params![lease_id.as_slice(), now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("release_worktree_lease: {e}")))?;
        Ok(changed > 0)
    }

    /// Lists all active (`released_ns IS NULL`) worktree leases ordered by creation time.
    pub fn list_active_worktree_leases(&self) -> Result<Vec<WorktreeLeaseRow>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT lease_id, pid, start_time_ns, worktree_path, created_ns, released_ns
                 FROM worktree_leases
                 WHERE released_ns IS NULL
                 ORDER BY created_ns ASC, lease_id ASC",
            )
            .map_err(|e| {
                KernelError::Storage(format!("prepare list_active_worktree_leases: {e}"))
            })?;
        let rows = stmt
            .query_map([], |r| {
                let id_vec: Vec<u8> = r.get(0)?;
                let mut lease_id = [0u8; 16];
                if id_vec.len() == 16 {
                    lease_id.copy_from_slice(&id_vec);
                }
                let pid_i64: i64 = r.get(1)?;
                let start_i64: i64 = r.get(2)?;
                Ok(WorktreeLeaseRow {
                    lease_id,
                    pid: u32::try_from(pid_i64.max(0)).unwrap_or(0),
                    start_time_ns: start_i64.max(0) as u64,
                    worktree_path: r.get(3)?,
                    created_ns: r.get(4)?,
                    released_ns: r.get(5)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query list_active_worktree_leases: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| KernelError::Storage(format!("decode worktree_lease: {e}")))?);
        }
        Ok(out)
    }

    /// Reaps active worktree leases whose `(pid, start_time_ns)` no longer matches a live process.
    ///
    /// Evaluates `live_start_time_ns(pid)` outside the SQLite lock, then marks dead or PID-reused
    /// leases released inside one `IMMEDIATE` transaction.
    pub fn reap_dead_worktree_leases<F>(
        &self,
        now_ns: i64,
        mut live_start_time_ns: F,
    ) -> Result<WorktreeReapReport, KernelError>
    where
        F: FnMut(u32) -> Option<u64>,
    {
        let active = self.list_active_worktree_leases()?;
        let mut report = WorktreeReapReport {
            inspected: active.len(),
            reaped_lease_ids: Vec::new(),
            reaped_paths: Vec::new(),
        };
        let mut to_reap = Vec::new();
        for lease in active {
            if live_start_time_ns(lease.pid) != Some(lease.start_time_ns) {
                to_reap.push((lease.lease_id, lease.worktree_path));
            }
        }
        if to_reap.is_empty() {
            return Ok(report);
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin reap_dead_worktree_leases: {e}")))?;
        for (lease_id, worktree_path) in to_reap {
            let updated = tx
                .execute(
                    "UPDATE worktree_leases
                     SET released_ns = ?2
                     WHERE lease_id = ?1 AND released_ns IS NULL",
                    params![lease_id.as_slice(), now_ns],
                )
                .map_err(|e| KernelError::Storage(format!("reap worktree_lease: {e}")))?;
            if updated > 0 {
                report.reaped_lease_ids.push(lease_id);
                report.reaped_paths.push(worktree_path);
            }
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit reap_dead_worktree_leases: {e}")))?;
        Ok(report)
    }
}

#[cfg(test)]
mod local_automation_tests {
    use super::*;

    #[test]
    fn opencode_v010_store_crud_and_secret_rejection() -> Result<(), KernelError> {
        let tmp = std::env::temp_dir().join(format!("srx-store-oc-test-{}.db", Uuid::now_v7()));
        let store = KernelStore::open(&tmp)?;
        let sid = *Uuid::now_v7().as_bytes();
        let sess = store.create_chat_session(
            sid,
            None,
            "repo-a",
            "Initial Title",
            "Build",
            "PairXp",
            "Tier2OsSandbox",
            "AirgapLocal",
            100,
        )?;
        assert_eq!(sess.agent_mode, "Build");
        assert_eq!(sess.title, "Initial Title");
        assert_eq!(store.list_chat_sessions(10)?.len(), 1);
        let updated = store
            .update_chat_session(sid, Some("Renamed Title"), None, Some("Plan"), 150)?
            .unwrap_or_else(|| panic!("expected updated session row"));
        assert_eq!(updated.title, "Renamed Title");
        assert_eq!(updated.agent_mode, "Plan");
        assert!(store.move_chat_session(sid, "repo-b", 200)?);
        assert_eq!(
            store.get_chat_session(sid)?.map(|s| s.repo_id),
            Some("repo-b".to_owned())
        );

        let nid = *Uuid::now_v7().as_bytes();
        store.append_session_node(nid, sid, None, 0, 3, false, [0xAA; 32], 210)?;
        assert_eq!(store.list_session_nodes(sid)?.len(), 1);

        let inbox_id = store.enqueue_session_inbox(sid, "steer", "{\"text\":\"hi\"}", 3, 220)?;
        assert_eq!(store.list_session_inbox(sid, false)?.len(), 1);
        assert!(store.mark_session_inbox_delivered(sid, inbox_id)?);
        assert!(store.list_session_inbox(sid, false)?.is_empty());

        let wid = [0x11; 16];
        let rev = store.replace_thread_pins(wid, &[sid], 230)?;
        assert_eq!(rev, 1);
        assert_eq!(store.list_thread_pins(wid)?.len(), 1);

        let ann = DiffAnnotationRow {
            annotation_id: *Uuid::now_v7().as_bytes(),
            file_path: "src/lib.rs".to_owned(),
            base_oid: [0x22; 32],
            line_start: 5,
            line_end: 8,
            line_blake3_prefix: [0x33; 8],
            trust_rank: 3,
            author: "desktop".to_owned(),
            body: "Check bounds here.".to_owned(),
            resolved: false,
            created_ns: 240,
            session_id: Some(sid),
            worktree_id: Some("wt-main".to_owned()),
        };
        store.insert_diff_annotation(&ann)?;
        let listed = store.list_diff_annotations(Some("src/lib.rs"))?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].author, "desktop");
        assert!(store.set_diff_annotation_resolved(ann.annotation_id, true)?);
        assert!(store.list_diff_annotations(Some("src/lib.rs"))?[0].resolved);
        assert!(store.set_diff_annotation_resolved(ann.annotation_id, false)?);
        assert!(!store.list_diff_annotations(Some("src/lib.rs"))?[0].resolved);

        // Reject plaintext secret in diff annotation body or account label.
        let mut bad_ann = ann.clone();
        bad_ann.annotation_id = *Uuid::now_v7().as_bytes();
        bad_ann.body = "leaked sk-ant-api03-1234567890abcdefghijklmnop".to_owned();
        assert!(store.insert_diff_annotation(&bad_ann).is_err());

        let aid = *Uuid::now_v7().as_bytes();
        store.upsert_llm_account_ref(aid, "openai", "work", "keychain:openai/work", 250)?;
        assert_eq!(store.list_llm_account_refs()?.len(), 1);
        assert!(store.set_active_llm_account("openai", "work", 260)?);
        assert!(store.remove_llm_account_ref("openai", "work")?);

        let did = *Uuid::now_v7().as_bytes();
        store.upsert_paired_device_key(did, [0x44; 32], Some(&[0x04; 65]), 1, 2, 270)?;
        assert!(store.get_paired_device_key(did)?.is_some());
        assert!(store.revoke_paired_device_key(did, 280)?);
        assert_eq!(
            store.get_paired_device_key(did)?.map(|d| d.revoked),
            Some(true)
        );

        let nonce = [0x55; 32];
        assert!(store.consume_approval_nonce(nonce, did, sid, 290)?);
        assert!(!store.consume_approval_nonce(nonce, did, sid, 291)?);

        assert!(store.archive_chat_session(sid, 300)?);
        assert!(store.list_chat_sessions(10)?.is_empty());
        let with_arch = store.list_chat_sessions_with_archived(10, true)?;
        assert_eq!(with_arch.len(), 1);
        assert!(with_arch[0].archived_ns.is_some());
        let restored = store
            .update_chat_session(sid, None, Some(false), None, 310)?
            .unwrap_or_else(|| panic!("expected restored session row"));
        assert!(restored.archived_ns.is_none());
        assert_eq!(store.list_chat_sessions(10)?.len(), 1);

        let _ = std::fs::remove_file(&tmp);
        Ok(())
    }

    #[test]
    fn local_automation_get_toggle_delete_roundtrip() -> Result<(), KernelError> {
        let tmp = std::env::temp_dir().join(format!("srx-store-auto-test-{}.db", Uuid::now_v7()));
        let store = KernelStore::open(&tmp)?;
        let aid = *Uuid::now_v7().as_bytes();
        let rec = LocalAutomationRecord {
            automation_id: aid,
            repo_root: "/tmp/repo".to_owned(),
            cron_expr: "*/5 * * * *".to_owned(),
            prompt_text: "Run checks".to_owned(),
            autonomy_mode: 0,
            egress_tier: 0,
            enabled: true,
            last_run_ns: None,
            created_ns: 1_000,
        };
        store.upsert_local_automation(&rec)?;
        let loaded = store.get_local_automation(aid)?;
        assert_eq!(loaded, Some(rec));

        assert!(store.set_local_automation_enabled(aid, false)?);
        assert_eq!(
            store.get_local_automation(aid)?.map(|r| r.enabled),
            Some(false)
        );

        assert!(store.delete_local_automation(aid)?);
        assert_eq!(store.get_local_automation(aid)?, None);
        assert!(!store.delete_local_automation(aid)?);

        let _ = std::fs::remove_file(&tmp);
        Ok(())
    }
}
