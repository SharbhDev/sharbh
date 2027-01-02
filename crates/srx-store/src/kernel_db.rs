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
    KERNEL_V13_USER_VERSION, KERNEL_V14_DDL, KERNEL_V14_USER_VERSION, KERNEL_V15_DDL,
    KERNEL_V15_USER_VERSION, KERNEL_V16_DDL, KERNEL_V16_USER_VERSION, KERNEL_V17_DDL,
    KERNEL_V17_USER_VERSION, KERNEL_V18_DDL, KERNEL_V18_USER_VERSION, KERNEL_V19_DDL,
    KERNEL_V19_USER_VERSION, KERNEL_V20_DDL, KERNEL_V20_USER_VERSION, KERNEL_V21_DDL,
    KERNEL_V21_USER_VERSION, KERNEL_V22_DDL, KERNEL_V22_USER_VERSION, KERNEL_V23_DDL,
    KERNEL_V23_USER_VERSION, KERNEL_V24_DDL, KERNEL_V24_USER_VERSION, KERNEL_V25_DDL,
    KERNEL_V25_USER_VERSION, KERNEL_V26_DDL, KERNEL_V26_USER_VERSION, KERNEL_V27_DDL,
    KERNEL_V27_USER_VERSION, apply_pragmas, is_invisible_format, open_db_nofollow,
    open_db_read_only_nofollow, prepare_db_and_sidecars_0600, verify_sidecars_0600_lstat,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, BOOTSTRAP_ORG_SCOPE, BootstrapExtV1, ByteOffset,
    CONTRACT_EXT_SCHEMA_VER, CampaignId, ChangeId, CheckpointCoordinator, CheckpointId,
    CheckpointPhase, ConfigLayer, ConflictPolicy, ContentDigest, ContractExtV1, DagEdge, DagNode,
    DagStore, EdgeKind, EffectClass, GcReport, Generation, HAVO_EXT_SCHEMA_VER, HavoExtKind,
    HavoExtV1, HolisticCheckpoint, IdempotencyKey, IdempotencyOutcome, KernelError, LeaseId,
    LeaseOrigin, LeaseRecord, LeaseState, MAX_SYNC_QUEUE_LIST_LIMIT, MicroUsd, NodeKind, NodeState,
    Oid, OutboxSeq, PluginFaultRecord, PortLease, PortLeaseRegistry, PressureLevel,
    REVIEW_PROOF_EXT_SCHEMA_VER, RepoHashAlgo, ResourceGrant, ResourceLeaseBroker,
    ResourcePriority, ResourceRequest, ReviewProofExtV1, ReworkPolicy, Sha256Digest,
    SilentCheckPredicate, SlotDecision, StepFenceState, SyncQueueEnqueueOutcome, SyncQueueEntry,
    SyncQueueState, SyncQueueStore, TWIN_EXT_SCHEMA_VER, TaskId, TaskLeaseStore, TaskSubmission,
    TwinExtV1, WORKER_ID_UI_EFFECTS, WorkerHealth, WorkerId, WorkerState, advance_loop_generation,
    apply_plugin_fault, apply_worker_crash, compute_step_fence_blake3, conflict_policy_as_str,
    has_cycle, parse_conflict_policy, to_jcs, validate_plugin_transition,
    validate_sync_queue_entry, validate_workspace_env_ref,
};
use srx_kernel::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    AUTOCLEAR_GLOBAL_SCOPE_ID, ConflictSeverity, ConflictState, ConflictTier, ContractBatchState,
    ContractRepoDraft, ContractRepoState, ContractStage, ContractTargetKind,
    DismissedFeedbackRecord, EscapeSeverity, EvalStatus, GraphCompleteness, HavoEscapeRecordReq,
    HavoSampleReportReq, HavoSurface, MAX_DISPOSITION_REASON_BYTES, MAX_FREEZE_REASON_BYTES,
    MAX_HAVO_SUMMARY_ROWS, MAX_TASTE_KEY_BYTES, MAX_TASTE_LIST, MAX_TASTE_PRIORS_PER_REPO,
    MAX_TASTE_VALUE_BYTES, MAX_TRIGGER_SENTENCE_BYTES, ObligationKind, PlanItemId,
    PlanOverlayMismatch, PluginCrlState, PluginLifecycleState, PluginRevocationTargetKind,
    ReplayExecMode, ReplayTurnRecordV2, ReproOutcome, Reversibility, ReviewDisposition, ReviewTier,
    ReviewUnitSummary, ScrubMode, SemanticConflict, ShadowOutboxEntry, ShadowOutboxState,
    TasteEventKind, TasteEventRecordReq, TasteEventRecordResp, TasteMutateAction,
    TastePriorMutateReq, TastePriorMutateResp, TastePriorV1, TrustRank, is_bidi_override,
    validate_contract_staging_ref, validate_w3c_traceparent,
};
use srx_sys::OsFs as _;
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
/// Maximum byte length of one `memory_facts.fact_text` entry (`SRX-ASSURE-04`).
pub const MAX_MEMORY_FACT_BYTES: usize = 16 * 1024;
/// Maximum byte length of one `.srx/taste.md` entry body (`SRX-ASSURE-04`).
pub const MAX_TASTE_ENTRY_BYTES: usize = 4 * 1024;

/// Persisted long-term memory fact row (`memory_facts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryFactRecord {
    pub fact_id: Uuid,
    pub repo_id: String,
    pub fact_text: String,
    pub trust_rank: TrustRank,
    pub valid_from_ns: i64,
    pub valid_to_ns: Option<i64>,
    pub retired: bool,
    pub created_ns: i64,
}

fn trust_rank_from_i64(raw: i64) -> Result<TrustRank, KernelError> {
    match raw {
        0 => Ok(TrustRank::UntrustedExternal),
        1 => Ok(TrustRank::RepoUnverified),
        2 => Ok(TrustRank::ToolOutput),
        3 => Ok(TrustRank::VerifiedArtifact),
        4 => Ok(TrustRank::OperatorSigned),
        _ => Err(KernelError::Storage(format!(
            "invalid trust_rank value {raw}; expected 0..=4"
        ))),
    }
}

/// Formats one `.srx/taste.md` markdown entry with propagated trust metadata (`SRX-ASSURE-04`).
pub fn format_taste_markdown_entry(
    body: &str,
    proposed_rank: TrustRank,
    prompt_input_ranks: &[TrustRank],
) -> Result<String, KernelError> {
    let input_min = TrustRank::propagate_min(prompt_input_ranks);
    if TrustRank::is_amplification(proposed_rank, input_min) {
        return Err(KernelError::Storage(format!(
            "taste entry trust_rank {} exceeds min input rank {}",
            proposed_rank as u8, input_min as u8
        )));
    }
    if body.trim().is_empty() || body.len() > MAX_TASTE_ENTRY_BYTES {
        return Err(KernelError::Storage(format!(
            "taste entry body must be 1..={MAX_TASTE_ENTRY_BYTES} bytes"
        )));
    }
    if body
        .chars()
        .any(|c| (c.is_control() && c != '\t') || is_invisible_format(c) || is_bidi_override(c))
    {
        return Err(KernelError::Storage(
            "taste entry body contains control, invisible, or BiDi characters".to_owned(),
        ));
    }
    if body.contains("<!--") || body.contains("-->") {
        return Err(KernelError::Storage(
            "taste entry body must not contain HTML comment delimiters".to_owned(),
        ));
    }
    let (_, secret_hits) = LinearSecretMatcher::new().redact(body);
    if secret_hits > 0 {
        return Err(KernelError::Storage(
            "taste entry body rejected by secret matcher".to_owned(),
        ));
    }
    Ok(format!(
        "<!-- srx-trust: {} -->\n{}\n",
        proposed_rank as u8, body
    ))
}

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

/// Persisted local automation row (`local_automations`, `KERNEL_V20`).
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
    pub timezone: Option<String>,
    pub last_scheduled_utc_ns: Option<i64>,
    pub max_usd_per_day_micro_usd: Option<i64>,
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

/// `cas_pins.owner_kind` label used for `review_units` CAS blobs (`ADR-0040`).
pub const REVIEW_UNIT_CAS_OWNER_KIND: &str = "review_unit";
/// `cas_pins.owner_kind` label used for `eval_runs` report CAS blobs (`ADR-0040`).
pub const EVAL_RUN_CAS_OWNER_KIND: &str = "eval_run";
/// `cas_pins.owner_kind` label used for `review_unit_proofs` CAS blobs (`RFC-A`).
pub const REVIEW_UNIT_PROOF_CAS_OWNER_KIND: &str = "review_unit_proof";
/// `cas_pins.owner_kind` label used for preventive assurance evidence CAS blobs (`SRX-ASSURE`).
pub const ASSURANCE_EVIDENCE_CAS_OWNER_KIND: &str = "assurance_evidence";
/// `cas_pins.owner_kind` label used for cross-repo contract manifest CAS blobs (`RFC-B`).
pub const CONTRACT_BATCH_CAS_OWNER_KIND: &str = "contract_batch";

/// Per-repo update tuple recorded by [`KernelStore::record_contract_batch_verify_cas`].
pub type ContractRepoVerifyUpdate = (
    String,
    ContractRepoState,
    Option<[u8; 32]>,
    Option<[u8; 32]>,
    Option<[u8; 32]>,
);

/// Persisted cross-repo contract batch header (`contract_batches`, `KERNEL_V17_DDL`, `RFC-B`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractBatchRow {
    pub batch_id: [u8; 16],
    pub idempotency_key: [u8; 16],
    pub project_id: [u8; 16],
    pub contract_tx_id: [u8; 16],
    pub target_kind: ContractTargetKind,
    pub stage: ContractStage,
    pub state: ContractBatchState,
    pub summary: String,
    pub skew_ok: bool,
    pub revert_verified: bool,
    pub manifest_cas_blake3: [u8; 32],
    pub traceparent: String,
    pub audit_event_id: Option<[u8; 16]>,
    pub created_ns: i64,
    pub updated_ns: i64,
}

/// Persisted per-repository entry inside a contract batch (`contract_batch_repos`, `KERNEL_V17_DDL`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractBatchRepoRow {
    pub batch_id: [u8; 16],
    pub repo_id: String,
    pub repo_rel_path: String,
    pub target_branch: String,
    pub stage: ContractStage,
    pub state: ContractRepoState,
    pub staging_ref: String,
    pub oid_algo: u8,
    pub expected_tip_oid: Option<[u8; 32]>,
    pub revert_commit_oid: Option<[u8; 32]>,
    pub verifier_digest: Option<[u8; 32]>,
    pub depends_on: Vec<String>,
    pub updated_ns: i64,
}

/// Persisted proof-carrying metadata row (`review_unit_proofs`, `KERNEL_V16_DDL`, `RFC-A`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewUnitProofRow {
    pub review_id: [u8; 16],
    pub repo_id: String,
    pub obligation_kind: ObligationKind,
    pub tier: ReviewTier,
    pub trigger_sentence: String,
    pub touches_protected_root: bool,
    pub graph_completeness: GraphCompleteness,
    pub assertions_dropped: bool,
    pub proof_bundle_cas_blake3: [u8; 32],
    pub walkthrough_cas_blake3: Option<[u8; 32]>,
    pub policy_epoch: u64,
    pub disposition: Option<String>,
    pub disposition_reason: Option<String>,
    pub expires_ns: Option<i64>,
    pub actor_id: Option<String>,
    pub audit_event_id: Option<[u8; 16]>,
    pub updated_ns: i64,
}

/// Effective dual-scope autoclear state read from `org_policy_state` (`RFC-A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoclearStateSnapshot {
    pub global_epoch: u64,
    pub repo_epoch: u64,
    pub global_frozen: bool,
    pub repo_frozen: bool,
    pub effective_frozen: bool,
    pub freeze_epoch: u64,
}

/// Read-only shadow-soak cohort summary aggregated across `review_unit_proofs` (`RFC-A`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CohortSoakRow {
    pub obligation_kind: ObligationKind,
    pub merged_count: u64,
    pub distinct_utc_days: u64,
}

/// Persisted evaluation run row (`eval_runs`, `user_version = 15`, `ADR-0040`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalRunRow {
    pub eval_run_id: [u8; 16],
    pub suite_name: String,
    pub candidate_model: String,
    pub rules_sha256: [u8; 32],
    pub cap_usd_micros: u64,
    pub spent_usd_micros: u64,
    pub tasks_total: u32,
    pub tasks_passed: u32,
    pub conflicts_count: u32,
    pub resume_cursor: u32,
    pub report_cas_blake3: Option<[u8; 32]>,
    pub status: EvalStatus,
    pub created_ns: i64,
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
            let _ = srx_sys::remove_regular_file_nofollow(backup_path, "migration backup");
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

/// Removes orphaned `<db>.pre-v<N>.bak-{wal,shm}` sidecars whose parent `.bak` file no longer exists.
///
/// Refuses symlinks and non-regular files, never removes sidecars for an existing `.bak`, and
/// bounds directory scanning so startup stays fast and fail-closed.
fn prune_orphaned_migration_backup_sidecars(db_path: &Path) {
    const MAX_DIR_ENTRIES: usize = 4_096;
    let Some(db_name) = db_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let Some(raw_parent) = db_path.parent() else {
        return;
    };
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    let prefix = format!("{db_name}.pre-v");
    for entry in entries.take(MAX_DIR_ENTRIES).flatten() {
        let entry_name = entry.file_name();
        let Some(name_str) = entry_name.to_str() else {
            continue;
        };
        if !name_str.starts_with(&prefix) {
            continue;
        }
        let Some(bak_name) = name_str
            .strip_suffix("-wal")
            .or_else(|| name_str.strip_suffix("-shm"))
        else {
            continue;
        };
        if !bak_name.ends_with(".bak") || parse_backup_target_version(bak_name).is_none() {
            continue;
        }
        let bak_path = parent.join(bak_name);
        if !matches!(
            std::fs::symlink_metadata(&bak_path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            continue;
        }
        let entry_path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&entry_path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            let _ = srx_sys::remove_regular_file_nofollow(
                &entry_path,
                "orphaned migration backup sidecar",
            );
        }
    }
}

fn validate_migration_backup_path(
    path: &Path,
    expected_db_path: Option<&Path>,
) -> Result<(), KernelError> {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw.trim() != raw
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(KernelError::Storage(
            "migration backup path is empty, padded, contains control/BiDi chars, or traverses '..'"
                .to_owned(),
        ));
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(KernelError::Storage(
            "migration backup path has invalid filename".to_owned(),
        ));
    };
    if file_name.trim() != file_name {
        return Err(KernelError::Storage(
            "migration backup filename must be trimmed".to_owned(),
        ));
    }
    let Some(target_ver) = parse_backup_target_version(file_name) else {
        return Err(KernelError::Storage(format!(
            "migration backup filename must end with '.pre-vN.bak' (2..={KERNEL_SCHEMA_VERSION})"
        )));
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        crate::ddl::validate_no_symlink_ancestors(parent, "migration backup parent")?;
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
        ensure_no_pending_security_rollback_journal(path)?;
        let custody_lock = DbCustodyLock::acquire(path)?;
        prepare_db_and_sidecars_0600(path)?;
        let conn = open_db_nofollow(path)?;
        let store = Self::init(conn, false, Some(path), now_ns, Some(custody_lock))?;
        prune_orphaned_migration_backup_sidecars(path);
        Ok(store)
    }

    /// Opens an in-memory `srx-kernel.db` instance for unit and integration tests.
    pub fn open_in_memory() -> Result<Self, KernelError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| KernelError::Storage(format!("open memory kernel db failed: {e}")))?;
        Self::init(conn, true, None, system_now_ns(), None)
    }

    /// Opens an existing on-disk `srx-kernel.db` strictly read-only without running DDL.
    ///
    /// Rejects missing files, symlinks, non-regular files, and uninitialized or future schemas.
    pub fn open_read_only(path: &Path) -> Result<Self, KernelError> {
        ensure_no_pending_security_rollback_journal(path)?;
        let conn = open_db_read_only_nofollow(path)?;
        conn.pragma_update(None, "query_only", "ON")
            .map_err(|e| KernelError::Storage(format!("set query_only pragma failed: {e}")))?;
        conn.busy_timeout(std::time::Duration::from_millis(2000))
            .map_err(|e| KernelError::Storage(format!("set busy_timeout failed: {e}")))?;
        let current_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read kernel user_version failed: {e}")))?;
        if current_ver == 0 || current_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported kernel user_version {current_ver}; expected 1..={KERNEL_SCHEMA_VERSION}"
            )));
        }
        Ok(Self {
            conn: Mutex::new(conn),
            db_path: Some(path.to_path_buf()),
            host_budget_bytes: AtomicU64::new(0),
            _custody_lock: None,
        })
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
                    // A failed update keeps its copy. Do not replace it with a copy of a
                    // damaged database, and do not put it back: it can be older than the
                    // chats in the database (#2171).
                    let live_check: String = conn
                        .pragma_query_value(None, "quick_check", |r| r.get(0))
                        .unwrap_or_else(|_| "quick_check failed".to_owned());
                    if live_check != "ok" {
                        return Err(KernelError::Storage(format!(
                            "the chat database did not pass a check, so it was not updated. A copy from before an earlier update is at {}.",
                            backup_path.display()
                        )));
                    }
                    srx_sys::remove_regular_file_nofollow(&backup_path, "stale migration backup")
                        .map_err(|e| {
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
                    srx_sys::harden_regular_file_mode_0600(&backup_path, "migration backup")
                        .map_err(|e| {
                            KernelError::Storage(format!(
                                "harden 0600 on backup {} failed: {e}",
                                backup_path.display()
                            ))
                        })?;
                }
                let backup_file =
                    srx_sys::open_regular_read_nofollow(&backup_path).map_err(|e| {
                        KernelError::Storage(format!(
                            "open backup {} for fsync failed: {e}",
                            backup_path.display()
                        ))
                    })?;
                backup_file.sync_all().map_err(|e| {
                    KernelError::Storage(format!(
                        "sync backup {} failed: {e}",
                        backup_path.display()
                    ))
                })?;
                drop(backup_file);
                backup_path_created = Some(backup_path);
            }

            let restore_backup = |mut conn: Connection,
                                  backup_path_created: Option<PathBuf>,
                                  err: KernelError|
             -> Result<Self, KernelError> {
                let _ = conn.execute_batch("ROLLBACK;");
                if let (Some(_path), Some(backup_path)) = (db_path, backup_path_created)
                    && std::fs::symlink_metadata(&backup_path)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    let _guard =
                        srx_sys::open_regular_read_nofollow(&backup_path).map_err(|re| {
                            KernelError::Storage(format!(
                                "migration failed ({err}) and backup nofollow open failed: {re}"
                            ))
                        })?;
                    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
                    let src = Connection::open_with_flags(&backup_path, flags).map_err(|re| {
                        KernelError::Storage(format!(
                            "migration failed ({err}) and open backup for restore failed: {re}"
                        ))
                    })?;
                    let backup = rusqlite::backup::Backup::new(&src, &mut conn).map_err(|re| {
                        KernelError::Storage(format!(
                            "migration failed ({err}) and init backup restore failed: {re}"
                        ))
                    })?;
                    // `run_to_completion` with a zero sleep busy-spins forever on Busy or
                    // Locked. Step by hand and give up after 10 s without progress.
                    let mut last_progress = std::time::Instant::now();
                    loop {
                        if last_progress.elapsed() >= std::time::Duration::from_secs(10) {
                            return Err(KernelError::Storage(format!(
                                "chat database update failed ({err}) and the restore timed out. A copy from before the update is at {}.",
                                backup_path.display()
                            )));
                        }
                        match backup.step(64) {
                            Ok(rusqlite::backup::StepResult::Done) => break,
                            Ok(rusqlite::backup::StepResult::More) => {
                                last_progress = std::time::Instant::now();
                            }
                            Ok(_) => std::thread::sleep(std::time::Duration::from_millis(25)),
                            Err(re) => {
                                return Err(KernelError::Storage(format!(
                                    "chat database update failed ({err}) and the restore step failed: {re}. A copy from before the update is at {}.",
                                    backup_path.display()
                                )));
                            }
                        }
                    }
                    drop(backup);
                    drop(src);
                    drop(_guard);
                    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
                    // Keep the copy from before the update; a restart of `srxd` must not lose it.
                    // Remove only the copy's transient WAL and SHM sidecars.
                    for suffix in ["-wal", "-shm"] {
                        let mut raw: OsString = backup_path.as_os_str().to_owned();
                        raw.push(suffix);
                        let sidecar = PathBuf::from(raw);
                        if std::fs::symlink_metadata(&sidecar).is_ok() {
                            let _ = srx_sys::remove_regular_file_nofollow(
                                &sidecar,
                                "migration backup sidecar",
                            );
                        }
                    }
                    return Err(KernelError::Storage(format!(
                        "chat database update failed ({err}). The database was put back to the version before the update. A copy from before the update is at {}.",
                        backup_path.display()
                    )));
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
                            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n{KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n{KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\n{KERNEL_V9_DDL}\n{KERNEL_V10_DDL}\n{KERNEL_V11_DDL}\n{KERNEL_V12_DDL}\n{KERNEL_V13_DDL}\n{KERNEL_V14_DDL}\n{KERNEL_V15_DDL}\n{KERNEL_V16_DDL}\nPRAGMA user_version = {KERNEL_V16_USER_VERSION};"
                        ))
                        .map_err(|e| {
                            KernelError::Storage(format!("kernel v16 init failed: {e}"))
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
                if let Err(e) = apply_v17_migration(&conn, None, now_ns) {
                    return restore_backup(conn, backup_path_created, e);
                }
                if let Err(e) = apply_v18_migration(&conn, None, now_ns) {
                    return restore_backup(conn, backup_path_created, e);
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
            let ver_after_v13: u32 = conn
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(|e| {
                    KernelError::Storage(format!("read user_version after v13 failed: {e}"))
                })?;
            if ver_after_v13 == KERNEL_V13_USER_VERSION {
                if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                    return restore_backup(
                        conn,
                        backup_path_created,
                        KernelError::Storage(format!("kernel v13->v14 begin failed: {e}")),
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
                    if live_ver == KERNEL_V13_USER_VERSION {
                        conn.execute_batch(&format!(
                            "{KERNEL_V14_DDL}\nPRAGMA user_version = {KERNEL_V14_USER_VERSION};"
                        ))
                        .map_err(|e| {
                            KernelError::Storage(format!("kernel v13->v14 ddl failed: {e}"))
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
                                KernelError::Storage(format!("kernel v13->v14 commit failed: {e}")),
                            );
                        }
                    }
                    Err(e) => return restore_backup(conn, backup_path_created, e),
                }
            }
            if current_ver < KERNEL_V15_USER_VERSION {
                if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                    return restore_backup(
                        conn,
                        backup_path_created,
                        KernelError::Storage(format!("kernel v14->v15 begin failed: {e}")),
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
                    if live_ver == KERNEL_V14_USER_VERSION {
                        conn.execute_batch(&format!(
                            "{KERNEL_V15_DDL}\nPRAGMA user_version = {KERNEL_V15_USER_VERSION};"
                        ))
                        .map_err(|e| {
                            KernelError::Storage(format!("kernel v14->v15 ddl failed: {e}"))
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
                                KernelError::Storage(format!("kernel v14->v15 commit failed: {e}")),
                            );
                        }
                    }
                    Err(e) => return restore_backup(conn, backup_path_created, e),
                }
            }
            if current_ver < KERNEL_V16_USER_VERSION {
                if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE;") {
                    return restore_backup(
                        conn,
                        backup_path_created,
                        KernelError::Storage(format!("kernel v15->v16 begin failed: {e}")),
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
                    if live_ver == KERNEL_V15_USER_VERSION {
                        conn.execute_batch(&format!(
                            "{KERNEL_V16_DDL}\nPRAGMA user_version = {KERNEL_V16_USER_VERSION};"
                        ))
                        .map_err(|e| {
                            KernelError::Storage(format!("kernel v15->v16 ddl failed: {e}"))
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
                                KernelError::Storage(format!("kernel v15->v16 commit failed: {e}")),
                            );
                        }
                    }
                    Err(e) => return restore_backup(conn, backup_path_created, e),
                }
            }
            if current_ver < KERNEL_V17_USER_VERSION
                && let Err(e) = apply_v17_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
            }
            if current_ver < KERNEL_V18_USER_VERSION
                && let Err(e) = apply_v18_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
            }
            if current_ver < KERNEL_V19_USER_VERSION
                && let Err(e) = apply_v19_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
            }
            if current_ver < KERNEL_V20_USER_VERSION
                && let Err(e) = apply_v20_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
            }
            if current_ver < KERNEL_V21_USER_VERSION
                && let Err(e) = apply_v21_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
            }
            if current_ver < KERNEL_V22_USER_VERSION
                && let Err(e) = apply_v22_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
            }
            if current_ver < KERNEL_V23_USER_VERSION
                && let Err(e) = apply_v23_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
            }
            if current_ver < KERNEL_V24_USER_VERSION
                && let Err(e) = apply_v24_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
            }
            if current_ver < KERNEL_V25_USER_VERSION
                && let Err(e) = apply_v25_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
            }
            if current_ver < KERNEL_V26_USER_VERSION
                && let Err(e) = apply_v26_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
            }
            if current_ver < KERNEL_V27_USER_VERSION
                && let Err(e) = apply_v27_migration(&conn, backup_path_created.as_deref(), now_ns)
            {
                return restore_backup(conn, backup_path_created, e);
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
        if updated > 0 {
            let _ = conn
                .execute(
                    "UPDATE llm_account_quota_state SET draining = 0, updated_ns = ?1 WHERE account_id = ?2",
                    params![now_ns, account_id.as_slice()],
                )
                .map_err(|e| KernelError::Storage(format!("reset_llm_account draining: {e}")))?;
        }
        Ok(updated > 0)
    }

    /// Persists a live cloud transport fault (`cooldown`, `auth_expired`, or `quarantined`)
    /// on one `llm_accounts` row and saturates `consecutive_faults` at `255`.
    pub fn record_llm_account_fault(
        &self,
        account_id: [u8; 16],
        status: &str,
        reason_code: &str,
        cooldown_until_ns: Option<i64>,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        if !matches!(status, "cooldown" | "auth_expired" | "quarantined") {
            return Err(KernelError::Storage(format!(
                "invalid fault status '{status}'"
            )));
        }
        validate_clean_field("reason_code", reason_code, 64)?;
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE llm_accounts
                 SET status = ?1,
                     reason_code = ?2,
                     consecutive_faults = MIN(consecutive_faults + 1, 255),
                     cooldown_until_ns = ?3,
                     updated_ns = ?4
                 WHERE account_id = ?5",
                params![
                    status,
                    reason_code,
                    cooldown_until_ns,
                    now_ns,
                    account_id.as_slice()
                ],
            )
            .map_err(|e| KernelError::Storage(format!("record_llm_account_fault: {e}")))?;
        Ok(updated > 0)
    }

    /// Clears stale fault fields back to `healthy` only when the account row is dirty.
    pub fn clear_llm_account_faults_if_dirty(
        &self,
        account_id: [u8; 16],
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE llm_accounts
                 SET status = 'healthy',
                     reason_code = NULL,
                     consecutive_faults = 0,
                     retry_wall_ms = 0,
                     cooldown_until_ns = NULL,
                     updated_ns = ?1
                 WHERE account_id = ?2
                   AND (status != 'healthy'
                        OR consecutive_faults > 0
                        OR reason_code IS NOT NULL
                        OR cooldown_until_ns IS NOT NULL)",
                params![now_ns, account_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("clear_llm_account_faults_if_dirty: {e}")))?;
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

    /// Returns the highest persisted `pool_epoch` across all `llm_account_quota_state` rows.
    pub fn max_llm_quota_pool_epoch(&self) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let max_ep: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(pool_epoch), 0) FROM llm_account_quota_state",
                [],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("max_llm_quota_pool_epoch: {e}")))?;
        Ok(u64::try_from(max_ep.max(0)).unwrap_or(0))
    }

    /// Returns the highest persisted `pool_epoch` for one `account_id`.
    pub fn max_llm_account_pool_epoch(&self, account_id: [u8; 16]) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let max_ep: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(pool_epoch), 0) FROM llm_account_quota_state WHERE account_id = ?1",
                params![account_id.as_slice()],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("max_llm_account_pool_epoch: {e}")))?;
        Ok(u64::try_from(max_ep.max(0)).unwrap_or(0))
    }

    /// Monotonically advances `pool_epoch` on all quota state rows for `account_id`.
    pub fn stamp_llm_account_pool_epoch(
        &self,
        account_id: [u8; 16],
        pool_epoch: u64,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let epoch_i64 = i64::try_from(pool_epoch)
            .map_err(|_| KernelError::Storage("pool_epoch exceeds i64".into()))?;
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE llm_account_quota_state
                 SET pool_epoch = MAX(pool_epoch, ?1), updated_ns = ?2
                 WHERE account_id = ?3",
                params![epoch_i64, now_ns, account_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("stamp_llm_account_pool_epoch: {e}")))?;
        Ok(changed > 0)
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

    /// Inserts a pairing nonce with `expires_ns`.
    pub fn insert_pairing_nonce(
        &self,
        nonce: &[u8; 32],
        expires_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO pairing_nonces (nonce, expires_ns, consumed_ns) VALUES (?1, ?2, NULL)",
            rusqlite::params![nonce.as_slice(), expires_ns],
        )
        .map_err(|e| KernelError::Storage(format!("insert pairing_nonces: {e}")))?;
        Ok(())
    }

    /// Marks a pairing nonce consumed. Rejects reuse or expiry.
    pub fn consume_pairing_nonce(&self, nonce: &[u8; 32], now_ns: i64) -> Result<(), KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE pairing_nonces SET consumed_ns = ?1
                 WHERE nonce = ?2 AND consumed_ns IS NULL AND expires_ns > ?1",
                rusqlite::params![now_ns, nonce.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("consume pairing_nonces: {e}")))?;
        if changed == 0 {
            return Err(KernelError::Storage(
                "pairing nonce reused or expired".to_owned(),
            ));
        }
        Ok(())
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

    /// Pins a `BLAKE3` assurance evidence blob digest under `ASSURANCE_EVIDENCE_CAS_OWNER_KIND`.
    pub fn pin_assurance_evidence_cas(
        &self,
        digest: ContentDigest,
        owner_id: Uuid,
        pinned_ns: i64,
    ) -> Result<(), KernelError> {
        if pinned_ns <= 0 {
            return Err(KernelError::Storage(
                "assurance evidence cas_pin pinned_ns must be > 0".to_owned(),
            ));
        }
        self.pin_cas_owner(
            digest,
            ASSURANCE_EVIDENCE_CAS_OWNER_KIND,
            owner_id,
            pinned_ns,
        )
    }

    /// Lists all `ContentDigest` pins held by `(owner_kind, owner_id)` ordered by digest.
    pub fn list_cas_pins_by_owner(
        &self,
        owner_kind: &str,
        owner_id: Uuid,
    ) -> Result<Vec<ContentDigest>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT digest FROM cas_pins
                 WHERE owner_kind = ?1 AND owner_id = ?2
                 ORDER BY digest ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_cas_pins_by_owner: {e}")))?;
        let rows = stmt
            .query_map(params![owner_kind, owner_id.as_bytes().as_slice()], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .map_err(|e| KernelError::Storage(format!("query list_cas_pins_by_owner: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let blob =
                row.map_err(|e| KernelError::Storage(format!("row list_cas_pins_by_owner: {e}")))?;
            let bytes: [u8; 32] = blob
                .try_into()
                .map_err(|_| KernelError::Storage("cas_pins digest != 32 bytes".to_owned()))?;
            out.push(ContentDigest(bytes));
        }
        Ok(out)
    }

    /// Evicts oldest unpinned 64-hex `BLAKE3` files under `cas_dir` until total bytes fit `max_bytes` (`KRN-FF-07`).
    ///
    /// Fails closed if `cas_dir` exists as a symlink or non-directory, and removes files via
    /// [`srx_sys::remove_regular_file_nofollow`]. Returns evicted digests in eviction order.
    pub fn evict_unpinned_blake3_artifacts(
        &self,
        cas_dir: &Path,
        max_bytes: u64,
    ) -> Result<Vec<ContentDigest>, KernelError> {
        let raw_cas = cas_dir.to_string_lossy();
        if cas_dir.as_os_str().is_empty()
            || raw_cas.trim() != raw_cas
            || cas_dir
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            || raw_cas
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(KernelError::Storage(
                "cas_dir must be non-empty, trimmed, and free of traversal, control, or BiDi characters"
                    .to_owned(),
            ));
        }
        crate::ddl::validate_no_symlink_ancestors(cas_dir, "cas_dir")?;
        let dir_meta = match std::fs::symlink_metadata(cas_dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(KernelError::Storage(format!(
                    "stat cas_dir `{}` failed: {e}",
                    cas_dir.display()
                )));
            }
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(KernelError::Storage(format!(
                "cas_dir `{}` must be a real non-symlink directory",
                cas_dir.display()
            )));
        }

        let pinned = self.list_active_cas_pin_digests()?;
        let entries = std::fs::read_dir(cas_dir).map_err(|e| {
            KernelError::Storage(format!("read cas_dir `{}` failed: {e}", cas_dir.display()))
        })?;

        let mut total_bytes: u64 = 0;
        let mut unpinned: Vec<(std::time::SystemTime, String, u64, [u8; 32], PathBuf)> = Vec::new();
        for entry in entries {
            let entry = entry
                .map_err(|e| KernelError::Storage(format!("read cas_dir entry failed: {e}")))?;
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            if name.starts_with(".tmp-") {
                continue;
            }
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| {
                KernelError::Storage(format!("stat cas entry `{name}` failed: {e}"))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let Some(digest) = parse_blake3_hex_digest(name) else {
                continue;
            };
            let size = meta.len();
            total_bytes = total_bytes.saturating_add(size);
            if !pinned.contains(&digest) {
                let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                unpinned.push((modified, name.to_owned(), size, digest, path));
            }
        }

        unpinned.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut evicted = Vec::new();
        for (_modified, _name, size, digest, path) in unpinned {
            if total_bytes <= max_bytes {
                break;
            }
            srx_sys::remove_regular_file_nofollow(&path, "cas artifact")
                .map_err(|e| KernelError::Storage(format!("evict cas artifact failed: {e}")))?;
            total_bytes = total_bytes.saturating_sub(size);
            evicted.push(ContentDigest(digest));
        }
        Ok(evicted)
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

    pub(crate) fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, KernelError> {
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

    fn allocate_block(
        &self,
        worktree_id: &str,
        service: &str,
        count: u8,
        owner_pid: u32,
        ttl_secs: u64,
        now_ns: i64,
    ) -> Result<Vec<PortLease>, KernelError> {
        const PORT_POOL_MIN: u16 = 20_000;
        const PORT_POOL_MAX: u16 = 29_999;
        const MAX_HOST_ACTIVE_PORTS: usize = 100;

        if !(1..=10).contains(&count) {
            return Err(KernelError::Storage(
                "allocate_block count must be in 1..=10".to_owned(),
            ));
        }
        if owner_pid == 0 {
            return Err(KernelError::Storage(
                "allocate_block owner_pid must be > 0".to_owned(),
            ));
        }
        if ttl_secs == 0 || ttl_secs > i64::MAX as u64 {
            return Err(KernelError::Storage(
                "allocate_block ttl_secs must be in 1..=i64::MAX".to_owned(),
            ));
        }
        let svc_upper = service.trim().to_ascii_uppercase();
        if svc_upper.is_empty()
            || svc_upper.len() > 32
            || !svc_upper
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(KernelError::Storage(
                "allocate_block service must be 1..=32 ASCII [A-Z0-9_] chars".to_owned(),
            ));
        }
        validate_clean_field("worktree_id", worktree_id, 256)?;

        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin port block tx: {e}")))?;

        let mut used = BTreeSet::new();
        {
            let mut stmt = tx
                .prepare("SELECT port FROM worktree_ports WHERE released_ns IS NULL")
                .map_err(|e| KernelError::Storage(format!("prepare active ports: {e}")))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, i64>(0))
                .map_err(|e| KernelError::Storage(format!("query active ports: {e}")))?;
            for r in rows {
                used.insert(r.map_err(|e| KernelError::Storage(format!("port row: {e}")))? as u16);
            }
        }
        if used.len().saturating_add(usize::from(count)) > MAX_HOST_ACTIVE_PORTS {
            return Err(KernelError::Storage("PORT_POOL_EXHAUSTED".to_owned()));
        }

        let mut chosen = Vec::with_capacity(usize::from(count));
        for p in PORT_POOL_MIN..=PORT_POOL_MAX {
            if chosen.len() == usize::from(count) {
                break;
            }
            if used.contains(&p) {
                continue;
            }
            if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok() {
                chosen.push(p);
            }
        }
        if chosen.len() != usize::from(count) {
            return Err(KernelError::Storage("PORT_POOL_EXHAUSTED".to_owned()));
        }

        let mut out = Vec::with_capacity(chosen.len());
        for (idx, port) in chosen.into_iter().enumerate() {
            let env_var = format!("SRX_{svc_upper}_PORT_{idx}");
            let lease_id = LeaseId(Uuid::now_v7());
            tx.execute(
                "INSERT INTO worktree_ports (lease_id, worktree_id, port, env_var, allocated_ns, owner_pid, ttl_secs)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    lease_id.0.as_bytes().as_slice(),
                    worktree_id,
                    i64::from(port),
                    env_var,
                    now_ns,
                    i64::from(owner_pid),
                    ttl_secs as i64,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("insert port block lease: {e}")))?;
            out.push(PortLease {
                lease_id,
                worktree_id: worktree_id.to_owned(),
                port,
                env_var,
                allocated_ns: now_ns,
                released_ns: None,
            });
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit port block: {e}")))?;
        Ok(out)
    }

    fn reap_expired_ports(&self, now_ns: i64) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let n = conn
            .execute(
                "UPDATE worktree_ports
                 SET released_ns = ?1
                 WHERE released_ns IS NULL
                   AND ttl_secs IS NOT NULL
                   AND (allocated_ns + (ttl_secs * 1000000000)) <= ?1",
                params![now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("reap_expired_ports: {e}")))?;
        Ok(n as u64)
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

fn parse_blake3_hex_digest(name: &str) -> Option<[u8; 32]> {
    let stem = name
        .strip_suffix(".blob")
        .or_else(|| name.strip_suffix(".json"))
        .unwrap_or(name);
    if stem.len() != 64
        || !stem
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in stem.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk.as_slice()).ok()?;
        out[idx] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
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

pub(crate) fn audit_category_name(cat: srx_kernel::AuditCategory) -> &'static str {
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
        self.finalize_migration_backup_with_exempt(now_ns, None)
    }

    /// Removes the migration backup once `24 h` have elapsed, unless it matches `exempt_backup_path`.
    pub fn finalize_migration_backup_with_exempt(
        &self,
        now_ns: i64,
        exempt_backup_path: Option<&Path>,
    ) -> Result<bool, KernelError> {
        let Some((backup_str, completed_ns)) = self.pending_migration_backup()? else {
            return Ok(false);
        };
        if now_ns < completed_ns.saturating_add(MIGRATION_BACKUP_HOLD_NS) {
            return Ok(false);
        }
        let backup_path = Path::new(&backup_str);
        if let Some(exempt) = exempt_backup_path {
            let raw_eq = backup_path == exempt;
            let canon_eq = match (
                std::fs::canonicalize(backup_path),
                std::fs::canonicalize(exempt),
            ) {
                (Ok(a), Ok(b)) => a == b,
                _ => false,
            };
            if raw_eq || canon_eq {
                return Ok(false);
            }
        }
        validate_migration_backup_path(backup_path, self.db_path.as_deref())?;
        match std::fs::symlink_metadata(backup_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(KernelError::Storage(format!(
                        "refusing to delete symlink or non-file backup {}",
                        backup_path.display()
                    )));
                }
                srx_sys::remove_regular_file_nofollow(backup_path, "migration backup").map_err(
                    |e| {
                        KernelError::Storage(format!(
                            "remove migration backup {} failed: {e}",
                            backup_path.display()
                        ))
                    },
                )?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(KernelError::Storage(format!(
                    "inspect migration backup {} failed: {e}",
                    backup_path.display()
                )));
            }
        }
        for suffix in ["-wal", "-shm"] {
            let mut sidecar_os = backup_path.as_os_str().to_os_string();
            sidecar_os.push(suffix);
            let sidecar_path = PathBuf::from(sidecar_os);
            match std::fs::symlink_metadata(&sidecar_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(KernelError::Storage(format!(
                            "refusing to delete symlink or non-file backup sidecar {}",
                            sidecar_path.display()
                        )));
                    }
                    srx_sys::remove_regular_file_nofollow(
                        &sidecar_path,
                        "migration backup sidecar",
                    )
                    .map_err(|e| {
                        KernelError::Storage(format!(
                            "remove migration backup sidecar {} failed: {e}",
                            sidecar_path.display()
                        ))
                    })?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(KernelError::Storage(format!(
                        "inspect migration backup sidecar {} failed: {e}",
                        sidecar_path.display()
                    )));
                }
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
        if let Some(tz) = rec.timezone.as_deref() {
            validate_clean_field("timezone", tz, 64)?;
        }
        if rec.max_usd_per_day_micro_usd.is_some_and(|v| v < 0) {
            return Err(KernelError::Storage(
                "local_automations max_usd_per_day_micro_usd must be >= 0".to_owned(),
            ));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO local_automations (
                automation_id, repo_root, cron_expr, prompt_text, autonomy_mode, egress_tier,
                enabled, last_run_ns, created_ns, timezone, last_scheduled_utc_ns, max_usd_per_day_micro_usd
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(automation_id) DO UPDATE SET
                repo_root = excluded.repo_root,
                cron_expr = excluded.cron_expr,
                prompt_text = excluded.prompt_text,
                autonomy_mode = excluded.autonomy_mode,
                egress_tier = excluded.egress_tier,
                enabled = excluded.enabled,
                last_run_ns = excluded.last_run_ns,
                timezone = excluded.timezone,
                last_scheduled_utc_ns = excluded.last_scheduled_utc_ns,
                max_usd_per_day_micro_usd = excluded.max_usd_per_day_micro_usd",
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
                rec.timezone,
                rec.last_scheduled_utc_ns,
                rec.max_usd_per_day_micro_usd,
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
                        egress_tier, enabled, last_run_ns, created_ns, timezone,
                        last_scheduled_utc_ns, max_usd_per_day_micro_usd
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
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                    r.get::<_, Option<i64>>(11)?,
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
                timezone,
                last_scheduled_utc_ns,
                max_usd_per_day_micro_usd,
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
                timezone,
                last_scheduled_utc_ns,
                max_usd_per_day_micro_usd,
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
                        egress_tier, enabled, last_run_ns, created_ns, timezone,
                        last_scheduled_utc_ns, max_usd_per_day_micro_usd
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
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<i64>>(10)?,
                    r.get::<_, Option<i64>>(11)?,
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
            timezone,
            last_scheduled_utc_ns,
            max_usd_per_day_micro_usd,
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
            timezone,
            last_scheduled_utc_ns,
            max_usd_per_day_micro_usd,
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

    /// Upserts one [`BotMemoryIndexRecord`] after enforcing `trust_rank <= min(prompt_input_ranks)` (`SRX-ASSURE-04`).
    pub fn upsert_bot_memory_index_checked(
        &self,
        rec: &BotMemoryIndexRecord,
        prompt_input_ranks: &[TrustRank],
    ) -> Result<(), KernelError> {
        let proposed = trust_rank_from_i64(i64::from(rec.trust_rank))?;
        let input_min = TrustRank::propagate_min(prompt_input_ranks);
        if TrustRank::is_amplification(proposed, input_min) {
            return Err(KernelError::Storage(format!(
                "bot_memory_index trust_rank {} exceeds min input rank {}",
                proposed as u8, input_min as u8
            )));
        }
        self.upsert_bot_memory_index(rec)
    }

    /// Inserts one [`MemoryFactRecord`] into `memory_facts`, rejecting rank amplification (`SRX-ASSURE-04`).
    pub fn insert_memory_fact_checked(
        &self,
        rec: &MemoryFactRecord,
        prompt_input_ranks: &[TrustRank],
    ) -> Result<(), KernelError> {
        let input_min = TrustRank::propagate_min(prompt_input_ranks);
        if TrustRank::is_amplification(rec.trust_rank, input_min) {
            return Err(KernelError::Storage(format!(
                "memory_facts trust_rank {} exceeds min input rank {}",
                rec.trust_rank as u8, input_min as u8
            )));
        }
        validate_clean_field("repo_id", &rec.repo_id, 256)?;
        if rec.fact_text.trim().is_empty() || rec.fact_text.len() > MAX_MEMORY_FACT_BYTES {
            return Err(KernelError::Storage(format!(
                "memory_facts fact_text must be 1..={MAX_MEMORY_FACT_BYTES} bytes"
            )));
        }
        if rec.fact_text.chars().any(|c| {
            (c.is_control() && c != '\n' && c != '\t')
                || is_invisible_format(c)
                || is_bidi_override(c)
        }) {
            return Err(KernelError::Storage(
                "memory_facts fact_text contains control, invisible, or BiDi characters".to_owned(),
            ));
        }
        if rec.valid_to_ns.is_some_and(|to| to < rec.valid_from_ns) {
            return Err(KernelError::Storage(
                "memory_facts valid_to_ns must be >= valid_from_ns".to_owned(),
            ));
        }
        let (_, secret_hits) = LinearSecretMatcher::new().redact(&rec.fact_text);
        if secret_hits > 0 {
            return Err(KernelError::Storage(
                "memory_facts fact_text rejected by secret matcher".to_owned(),
            ));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO memory_facts (
                fact_id, repo_id, fact_text, trust_rank, valid_from_ns, valid_to_ns, retired, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.fact_id.as_bytes().as_slice(),
                rec.repo_id,
                rec.fact_text,
                i64::from(rec.trust_rank as u8),
                rec.valid_from_ns,
                rec.valid_to_ns,
                i64::from(rec.retired),
                rec.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert_memory_fact_checked failed: {e}")))?;
        Ok(())
    }

    /// Lists [`MemoryFactRecord`] rows for `repo_id` ordered by `created_ns ASC, fact_id ASC`.
    pub fn list_memory_facts(&self, repo_id: &str) -> Result<Vec<MemoryFactRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT fact_id, repo_id, fact_text, trust_rank, valid_from_ns, valid_to_ns, retired, created_ns
                 FROM memory_facts
                 WHERE repo_id = ?1
                 ORDER BY created_ns ASC, fact_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_memory_facts: {e}")))?;
        let rows = stmt
            .query_map(params![repo_id], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_memory_facts: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (
                fid,
                rid,
                fact_text,
                rank_i64,
                valid_from_ns,
                valid_to_ns,
                retired_i64,
                created_ns,
            ) = row.map_err(|e| KernelError::Storage(format!("row memory_facts: {e}")))?;
            out.push(MemoryFactRecord {
                fact_id: bytes_to_uuid(&fid)?,
                repo_id: rid,
                fact_text,
                trust_rank: trust_rank_from_i64(rank_i64)?,
                valid_from_ns,
                valid_to_ns,
                retired: retired_i64 != 0,
                created_ns,
            });
        }
        Ok(out)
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

    /// Lists one keyset-paginated page of chat sessions, newest first.
    ///
    /// Rows are ordered by `updated_ns` descending, then `session_id` descending. A
    /// cursor of `(updated_ns, session_id)` resumes strictly after that row, so a
    /// client reads every session across several calls without gaps or repeats.
    pub fn list_chat_sessions_page(
        &self,
        limit: usize,
        include_archived: bool,
        after: Option<(i64, [u8; 16])>,
    ) -> Result<Vec<SessionRow>, KernelError> {
        let lim = i64::try_from(limit.clamp(1, 512)).unwrap_or(512);
        let (after_ns, after_id) = match after {
            Some((ns, id)) => (ns, id.to_vec()),
            None => (i64::MAX, vec![0xFFu8; 16]),
        };
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT session_id, parent_session_id, repo_id, title, autonomy_mode, agent_mode,
                        sandbox_tier, egress_tier, tainted, archived_ns, created_ns, updated_ns,
                        worktree_id, terminal_session_id, browser_profile_id
                 FROM sessions
                 WHERE (?1 = 1 OR archived_ns IS NULL)
                   AND (updated_ns < ?2 OR (updated_ns = ?2 AND session_id < ?3))
                 ORDER BY updated_ns DESC, session_id DESC
                 LIMIT ?4",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_chat_sessions_page: {e}")))?;
        let rows = stmt
            .query_map(
                params![i64::from(include_archived), after_ns, after_id, lim],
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
            .map_err(|e| KernelError::Storage(format!("query list_chat_sessions_page: {e}")))?;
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
            ) = item
                .map_err(|e| KernelError::Storage(format!("row list_chat_sessions_page: {e}")))?;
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

    /// Counts chat sessions, optionally including archived rows.
    pub fn count_chat_sessions(&self, include_archived: bool) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE (?1 = 1 OR archived_ns IS NULL)",
                params![i64::from(include_archived)],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("count_chat_sessions: {e}")))?;
        Ok(u64::try_from(n).unwrap_or(0))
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

    /// Loads one hash-anchored diff annotation by `annotation_id`.
    pub fn get_diff_annotation(
        &self,
        annotation_id: [u8; 16],
    ) -> Result<Option<DiffAnnotationRow>, KernelError> {
        let conn = self.lock()?;
        let sql = "SELECT annotation_id, file_path, base_oid, line_start, line_end,
                          line_blake3_prefix, trust_rank, body, resolved, created_ns,
                          session_id, worktree_id, author
                   FROM diff_annotations
                   WHERE annotation_id = ?1
                   LIMIT 1";
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("prepare get_diff_annotation: {e}")))?;
        let mut rows = stmt
            .query_map(
                params![annotation_id.as_slice()],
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
            .map_err(|e| KernelError::Storage(format!("query get_diff_annotation: {e}")))?;
        let Some(item) = rows.next() else {
            return Ok(None);
        };
        let (aid, fp, oid, ls, le, prefix, rank, body, resolved, created_ns, sid, wid, author) =
            item.map_err(|e| KernelError::Storage(format!("row get_diff_annotation: {e}")))?;
        Ok(Some(DiffAnnotationRow {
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
        }))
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
                "UPDATE llm_accounts
                 SET updated_ns = ?1, status = 'healthy', reason_code = NULL,
                     consecutive_faults = 0, retry_wall_ms = 0, cooldown_until_ns = NULL
                 WHERE provider = ?2 AND handle_label = ?3",
                params![now_ns, provider, handle_label],
            )
            .map_err(|e| KernelError::Storage(format!("set_active_llm_account: {e}")))?;
        if changed > 0 {
            let _ = conn
                .execute(
                    "UPDATE llm_account_quota_state
                     SET draining = 0, updated_ns = ?1
                     WHERE account_id IN (
                         SELECT account_id FROM llm_accounts WHERE provider = ?2 AND handle_label = ?3
                     )",
                    params![now_ns, provider, handle_label],
                )
                .map_err(|e| {
                    KernelError::Storage(format!("set_active_llm_account draining: {e}"))
                })?;
        }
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

fn strip_prefix_ci<'a>(raw: &'a str, prefix: &str) -> (&'a str, bool) {
    if raw.len() >= prefix.len()
        && raw
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
    {
        (&raw[prefix.len()..], true)
    } else {
        (raw, false)
    }
}

fn hex_decode_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char).to_digit(16)?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

fn sha256_hex_lower(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn strip_signer_pin_prefixes_ci(raw: &str) -> (&str, bool, bool) {
    let (after_sig, has_sig) = strip_prefix_ci(raw, "sigstore:");
    let (bare, has_sha) = strip_prefix_ci(after_sig, "sha256:");
    (bare, has_sig, has_sha)
}

fn is_hex_signer_key_pin(raw: &str) -> bool {
    let (bare, _, _) = strip_signer_pin_prefixes_ci(raw);
    !bare.is_empty() && bare.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_signer_key_pin(raw: &str) -> String {
    if is_hex_signer_key_pin(raw) {
        raw.to_ascii_lowercase()
    } else {
        let (bare, has_prefix) = strip_prefix_ci(raw, "sigstore:");
        if has_prefix {
            format!("sigstore:{bare}")
        } else {
            raw.to_owned()
        }
    }
}

/// Returns `true` when an installed `signer_key_pin` matches a revoked `SignerKeyPin` target.
///
/// Hex pins match case-insensitively across `sigstore:`, `sha256:`, and bare forms, including
/// Ed25519 32-byte public-key hex to SHA-256 fingerprint equivalence. Non-hex subjects match
/// exact-case after stripping an optional case-insensitive `sigstore:` prefix.
fn signer_key_pin_matches(installed_pin: &str, revoked_target: &str) -> bool {
    if is_hex_signer_key_pin(installed_pin) && is_hex_signer_key_pin(revoked_target) {
        let inst_bare = strip_signer_pin_prefixes_ci(installed_pin)
            .0
            .to_ascii_lowercase();
        let rev_bare = strip_signer_pin_prefixes_ci(revoked_target)
            .0
            .to_ascii_lowercase();
        if inst_bare == rev_bare {
            return true;
        }
        if let Some(pk) = hex_decode_32(&inst_bare)
            && sha256_hex_lower(&pk) == rev_bare
        {
            return true;
        }
        if let Some(pk) = hex_decode_32(&rev_bare)
            && sha256_hex_lower(&pk) == inst_bare
        {
            return true;
        }
        return false;
    }
    let (inst_subj, _) = strip_prefix_ci(installed_pin, "sigstore:");
    let (rev_subj, _) = strip_prefix_ci(revoked_target, "sigstore:");
    !inst_subj.is_empty() && inst_subj == rev_subj
}

fn revoke_installed_by_signer_pin_tx(
    tx: &rusqlite::Transaction<'_>,
    target_value: &str,
    now_ns: i64,
) -> Result<u64, KernelError> {
    let mut matched_ids = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT plugin_id, signer_key_pin FROM plugins_installed
                 WHERE signer_key_pin IS NOT NULL
                   AND state NOT IN ('Revoked', 'Uninstalling', 'Purged')",
            )
            .map_err(|e| KernelError::Storage(format!("prepare signer pin scan: {e}")))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| KernelError::Storage(format!("query signer pins: {e}")))?;
        for row in rows {
            let (plugin_id, pin) =
                row.map_err(|e| KernelError::Storage(format!("read signer pin row: {e}")))?;
            if signer_key_pin_matches(&pin, target_value) {
                matched_ids.push(plugin_id);
            }
        }
    }
    let mut updated = 0u64;
    for plugin_id in matched_ids {
        let n = tx
            .execute(
                "UPDATE plugins_installed SET state = 'Revoked', updated_ns = ?1
                 WHERE plugin_id = ?2 AND state NOT IN ('Revoked', 'Uninstalling', 'Purged')",
                params![now_ns, plugin_id],
            )
            .map_err(|e| KernelError::Storage(format!("revoke plugins by signer: {e}")))?;
        updated += n as u64;
    }
    Ok(updated)
}

fn is_hex_digest(raw: &str) -> bool {
    let (after_sha, has_sha) = strip_prefix_ci(raw, "sha256:");
    let bare = if has_sha {
        after_sha
    } else {
        strip_prefix_ci(raw, "blake3:").0
    };
    !bare.is_empty() && bare.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_digest_target(raw: &str) -> String {
    if is_hex_digest(raw) {
        raw.to_ascii_lowercase()
    } else {
        raw.to_owned()
    }
}

/// Returns `(primary, alternate, is_hex)` for `BundleDigest` / `manifest_jcs_sha256` matching.
/// Bridges `sha256:<hex>` and `<hex>` while keeping `blake3:<hex>` distinct.
fn digest_match_forms(raw: &str) -> (String, Option<String>, bool) {
    let is_hex = is_hex_digest(raw);
    let norm = normalize_digest_target(raw);
    if let Some(bare) = norm.strip_prefix("sha256:") {
        let alt = (!bare.is_empty()).then(|| bare.to_owned());
        return (norm, alt, is_hex);
    }
    if norm.starts_with("blake3:") {
        return (norm, None, is_hex);
    }
    let alt = (is_hex && !norm.is_empty()).then(|| format!("sha256:{norm}"));
    (norm, alt, is_hex)
}

fn is_digest_revoked_tx(conn: &Connection, digest: &str) -> Result<bool, KernelError> {
    let (primary, alt, is_hex) = digest_match_forms(digest);
    let hit: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM plugin_revocations
             WHERE target_kind = 'BundleDigest'
               AND (
                   target_value = ?1
                   OR (?2 IS NOT NULL AND target_value = ?2)
                   OR (?3 = 1 AND (LOWER(target_value) = ?1 OR (?2 IS NOT NULL AND LOWER(target_value) = ?2)))
               )
             LIMIT 1",
            params![primary, alt, i64::from(is_hex)],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("check revocation by digest: {e}")))?;
    Ok(hit.is_some())
}

fn is_plugin_revoked_tx(
    conn: &Connection,
    plugin_id: &str,
    bundle_cas_digest: &str,
    manifest_jcs_sha256: Option<&str>,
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
    if is_digest_revoked_tx(conn, bundle_cas_digest)? {
        return Ok(true);
    }
    if let Some(manifest_sha) = manifest_jcs_sha256
        && !manifest_sha.is_empty()
        && is_digest_revoked_tx(conn, manifest_sha)?
    {
        return Ok(true);
    }
    if let Some(pin) = signer_key_pin {
        let mut stmt = conn
            .prepare(
                "SELECT target_value FROM plugin_revocations
                 WHERE target_kind = 'SignerKeyPin'
                   AND (expires_ns IS NULL OR expires_ns > ?1)",
            )
            .map_err(|e| KernelError::Storage(format!("prepare revocation by pin: {e}")))?;
        let rows = stmt
            .query_map(params![now_ns], |r| r.get::<_, String>(0))
            .map_err(|e| KernelError::Storage(format!("check revocation by pin: {e}")))?;
        for row in rows {
            let rev_target =
                row.map_err(|e| KernelError::Storage(format!("read revocation pin row: {e}")))?;
            if signer_key_pin_matches(pin, &rev_target) {
                return Ok(true);
            }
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
        let normalized_bundle = normalize_digest_target(&rec.bundle_cas_digest);
        let normalized_manifest = normalize_digest_target(&rec.manifest_jcs_sha256);
        let normalized_pin = rec.signer_key_pin.as_deref().map(normalize_signer_key_pin);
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
                normalized_bundle,
                normalized_manifest,
                rec.scope,
                rec.state.as_str(),
                rec.trust_rank as i64,
                rec.license_spdx,
                rec.source_uri,
                rec.tap_id,
                normalized_pin,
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
                Some(&current.manifest_jcs_sha256),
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
        let target_value = match rec.target_kind {
            PluginRevocationTargetKind::SignerKeyPin => normalize_signer_key_pin(&rec.target_value),
            PluginRevocationTargetKind::BundleDigest => normalize_digest_target(&rec.target_value),
            PluginRevocationTargetKind::PluginId => rec.target_value.clone(),
        };
        if rec.target_kind == PluginRevocationTargetKind::BundleDigest && rec.expires_ns.is_some() {
            return Err(KernelError::Storage(
                "BundleDigest revocations never expire".to_owned(),
            ));
        }
        if let Some(exp) = rec.expires_ns
            && exp <= 0
        {
            return Err(KernelError::Storage(
                "revocation expires_ns must be positive".to_owned(),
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
                params![rec.target_kind.as_str(), target_value],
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
                target_value,
                epoch_i64,
                rec.reason,
                rec.tap_id,
                rec.revoked_at_ns,
                rec.expires_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert plugin_revocations: {e}")))?;
        let revoked_count: u64 = match rec.target_kind {
            PluginRevocationTargetKind::PluginId => tx
                .execute(
                    "UPDATE plugins_installed SET state = 'Revoked', updated_ns = ?1
                     WHERE plugin_id = ?2 AND state NOT IN ('Revoked', 'Uninstalling', 'Purged')",
                    params![now_ns, target_value],
                )
                .map_err(|e| {
                    KernelError::Storage(format!("apply revocation to installed plugins: {e}"))
                })? as u64,
            PluginRevocationTargetKind::BundleDigest => {
                let (primary, alt, is_hex) = digest_match_forms(&target_value);
                tx.execute(
                    "UPDATE plugins_installed SET state = 'Revoked', updated_ns = ?1
                     WHERE state NOT IN ('Revoked', 'Uninstalling', 'Purged')
                       AND (
                           bundle_cas_digest = ?2
                           OR manifest_jcs_sha256 = ?2
                           OR (?3 IS NOT NULL AND (bundle_cas_digest = ?3 OR manifest_jcs_sha256 = ?3))
                           OR (?4 = 1 AND (
                               LOWER(bundle_cas_digest) = ?2
                               OR LOWER(manifest_jcs_sha256) = ?2
                               OR (?3 IS NOT NULL AND (LOWER(bundle_cas_digest) = ?3 OR LOWER(manifest_jcs_sha256) = ?3))
                           ))
                       )",
                    params![now_ns, primary, alt, i64::from(is_hex)],
                )
                .map_err(|e| {
                    KernelError::Storage(format!("apply revocation to installed plugins: {e}"))
                })? as u64
            }
            PluginRevocationTargetKind::SignerKeyPin => {
                revoke_installed_by_signer_pin_tx(&tx, &target_value, now_ns)?
            }
        };
        Self::enqueue_outbox_tx(
            &tx,
            "PluginEvent",
            actor,
            json!({
                "event": "revocation",
                "target_kind": rec.target_kind.as_str(),
                "target_value": target_value,
                "epoch": rec.epoch,
                "revoked_count": revoked_count,
                "reason": rec.reason,
            }),
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit plugin revocation tx: {e}")))?;
        Ok(revoked_count)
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
        is_plugin_revoked_tx(
            &conn,
            plugin_id,
            bundle_cas_digest,
            None,
            signer_key_pin,
            now_ns,
        )
    }

    /// Returns `true` when the plugin ID, bundle digest, manifest digest, or signer pin matches an active revocation.
    pub fn is_plugin_revoked_with_manifest(
        &self,
        plugin_id: &str,
        bundle_cas_digest: &str,
        manifest_jcs_sha256: Option<&str>,
        signer_key_pin: Option<&str>,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        is_plugin_revoked_tx(
            &conn,
            plugin_id,
            bundle_cas_digest,
            manifest_jcs_sha256,
            signer_key_pin,
            now_ns,
        )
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
            Some(&current.manifest_jcs_sha256),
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
            Some(tap) if now_ns > 0 && tap.crl_expires_ns > 0 && now_ns <= tap.crl_expires_ns => {
                Ok(PluginCrlState::Fresh)
            }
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
                Some(&rec.manifest_jcs_sha256),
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
        if revocation.expires_utc_secs <= 0 {
            return Err(KernelError::Storage(
                "revocation expires_utc_secs must be positive".to_owned(),
            ));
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
            validate_clean_field("revoked_key_id", key_id, 256)?;
            let primary = normalize_signer_key_pin(key_id);
            let prev_epoch: Option<i64> = tx
                .query_row(
                    "SELECT epoch FROM plugin_revocations
                     WHERE target_kind = 'SignerKeyPin' AND target_value = ?1",
                    params![primary],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read signer rev epoch: {e}")))?;
            if let Some(prev) = prev_epoch
                && epoch_i64 < prev
            {
                return Err(KernelError::PolicyDenied(format!(
                    "signer revocation epoch rollback denied for `{primary}`"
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
                params![primary, epoch_i64, tap_id, now_ns, crl_expires_ns],
            )
            .map_err(|e| KernelError::Storage(format!("upsert signer revocation: {e}")))?;
            revocations_applied += 1;
            let n = revoke_installed_by_signer_pin_tx(&tx, &primary, now_ns)?;
            plugins_revoked += n;
        }

        for raw_sha in &revocation.revoked_manifest_sha256s {
            validate_clean_field("revoked_manifest_sha256", raw_sha, 256)?;
            let normalized_sha = normalize_digest_target(raw_sha);
            let target =
                if normalized_sha.starts_with("sha256:") || normalized_sha.starts_with("blake3:") {
                    normalized_sha
                } else {
                    format!("sha256:{normalized_sha}")
                };
            let (primary, alt, is_hex) = digest_match_forms(&target);
            let prev_epoch: Option<i64> = tx
                .query_row(
                    "SELECT epoch FROM plugin_revocations
                     WHERE target_kind = 'BundleDigest' AND target_value = ?1",
                    params![primary],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read digest rev epoch: {e}")))?;
            if let Some(prev) = prev_epoch
                && epoch_i64 < prev
            {
                return Err(KernelError::PolicyDenied(format!(
                    "digest revocation epoch rollback denied for `{primary}`"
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
                params![primary, epoch_i64, tap_id, now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("upsert digest revocation: {e}")))?;
            revocations_applied += 1;
            let n = tx
                .execute(
                    "UPDATE plugins_installed SET state = 'Revoked', updated_ns = ?1
                     WHERE state NOT IN ('Revoked', 'Uninstalling', 'Purged')
                       AND (
                           bundle_cas_digest = ?2
                           OR manifest_jcs_sha256 = ?2
                           OR (?3 IS NOT NULL AND (bundle_cas_digest = ?3 OR manifest_jcs_sha256 = ?3))
                           OR (?4 = 1 AND (
                               LOWER(bundle_cas_digest) = ?2
                               OR LOWER(manifest_jcs_sha256) = ?2
                               OR (?3 IS NOT NULL AND (LOWER(bundle_cas_digest) = ?3 OR LOWER(manifest_jcs_sha256) = ?3))
                           ))
                       )",
                    params![now_ns, primary, alt, i64::from(is_hex)],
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
        if rec.manifest_commitment_hex.bytes().all(|b| b == b'0') {
            return Err(KernelError::Storage(
                "manifest_commitment_hex must not be all zeros".into(),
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
        if rec.updated_unix_ns < rec.created_unix_ns {
            return Err(KernelError::Storage(
                "quarantine updated_unix_ns must not precede created_unix_ns".into(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin upsert_quarantine_import: {e}")))?;
        let existing: Option<(String, String, i64, i64)> = tx
            .query_row(
                "SELECT bundle_id, state, crl_epoch, updated_unix_ns
                 FROM quarantine_imports WHERE import_id = ?1",
                params![rec.import_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read existing quarantine_imports: {e}")))?;
        if let Some((cur_bundle_id, cur_state, cur_crl_epoch, cur_updated_ns)) = existing {
            if cur_bundle_id != rec.bundle_id {
                return Err(KernelError::Storage(format!(
                    "cannot rebind quarantine import `{}` from bundle `{cur_bundle_id}` to `{}`",
                    rec.import_id, rec.bundle_id
                )));
            }
            if matches!(cur_state.as_str(), "Promoted" | "Discarded") && rec.state != cur_state {
                return Err(KernelError::Storage(format!(
                    "cannot transition terminal quarantine state `{cur_state}` to `{}`",
                    rec.state
                )));
            }
            let cur_crl_u64 = cur_crl_epoch.max(0) as u64;
            if rec.crl_epoch < cur_crl_u64 {
                return Err(KernelError::Storage(format!(
                    "quarantine crl_epoch rollback rejected: {} < {cur_crl_u64}",
                    rec.crl_epoch
                )));
            }
            if rec.updated_unix_ns < cur_updated_ns {
                return Err(KernelError::Storage(format!(
                    "quarantine updated_unix_ns rollback rejected: {} < {cur_updated_ns}",
                    rec.updated_unix_ns
                )));
            }
        }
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
        if let Some(state) = state_filter
            && !matches!(
                state,
                "Staged" | "Verified" | "Promoted" | "Discarded" | "Failed"
            )
        {
            return Err(KernelError::Storage(format!(
                "invalid quarantine state filter `{state}`"
            )));
        }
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        if row.not_after_ns <= 0 || row.updated_ns <= 0 {
            return Err(KernelError::Storage(
                "org_policy_state not_after_ns and updated_ns must be positive".into(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin upsert_org_policy_state: {e}")))?;

        let existing: Option<(i64, i64, i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT signer_set_epoch, policy_epoch, freeze_active, freeze_epoch,
                        elapsed_wall_ns, updated_ns
                 FROM org_policy_state WHERE org_scope = ?1",
                params![row.org_scope],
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
            .map_err(|e| KernelError::Storage(format!("read existing org_policy_state: {e}")))?;

        if let Some((
            cur_signer,
            cur_policy,
            cur_freeze,
            cur_freeze_epoch,
            cur_elapsed,
            cur_updated,
        )) = existing
        {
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
            let cur_elapsed = cur_elapsed.max(0) as u64;
            if row.elapsed_wall_ns < cur_elapsed {
                return Err(KernelError::Storage(format!(
                    "elapsed_wall_ns rollback rejected: {} < {cur_elapsed}",
                    row.elapsed_wall_ns
                )));
            }
            if row.updated_ns < cur_updated {
                return Err(KernelError::Storage(format!(
                    "org_policy_state updated_ns rollback rejected: {} < {cur_updated}",
                    row.updated_ns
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

    /// Appends one boundary replay record to `replay_turns_v2` (`ADR-0038`).
    pub fn append_replay_turn_v2(&self, row: &ReplayTurnRecordV2) -> Result<(), KernelError> {
        let turn_seq_i64 = i64::try_from(row.turn_seq)
            .map_err(|_| KernelError::Storage("replay turn_seq exceeds i64".to_owned()))?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO replay_turns_v2 (
                turn_id, session_id, parent_turn_id, turn_seq, exec_mode,
                worktree_oid, tape_cas_digest, env_canon_sha256, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.turn_id.as_slice(),
                row.session_id.as_slice(),
                row.parent_turn_id.as_ref().map(|p| p.as_slice()),
                turn_seq_i64,
                row.exec_mode.as_str(),
                row.worktree_oid.as_slice(),
                row.tape_cas_digest.as_slice(),
                row.env_canon_sha256.as_slice(),
                row.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("append_replay_turn_v2: {e}")))?;
        Ok(())
    }

    /// Lists recorded turns for `session_id` ordered by `turn_seq` (capped at `1024`).
    pub fn list_replay_turns_v2(
        &self,
        session_id: &[u8; 16],
        limit: usize,
    ) -> Result<Vec<ReplayTurnRecordV2>, KernelError> {
        let capped = i64::try_from(limit.min(1_024)).unwrap_or(1_024);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT turn_id, session_id, parent_turn_id, turn_seq, exec_mode,
                        worktree_oid, tape_cas_digest, env_canon_sha256, created_ns
                 FROM replay_turns_v2
                 WHERE session_id = ?1
                 ORDER BY turn_seq ASC
                 LIMIT ?2",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_replay_turns_v2: {e}")))?;
        let rows = stmt
            .query_map(params![session_id.as_slice(), capped], |r| {
                let turn_id_v: Vec<u8> = r.get(0)?;
                let session_id_v: Vec<u8> = r.get(1)?;
                let parent_v: Option<Vec<u8>> = r.get(2)?;
                let turn_seq_i64: i64 = r.get(3)?;
                let mode_str: String = r.get(4)?;
                let worktree_v: Vec<u8> = r.get(5)?;
                let tape_v: Vec<u8> = r.get(6)?;
                let env_v: Vec<u8> = r.get(7)?;
                let created_ns: i64 = r.get(8)?;
                Ok((
                    turn_id_v,
                    session_id_v,
                    parent_v,
                    turn_seq_i64,
                    mode_str,
                    worktree_v,
                    tape_v,
                    env_v,
                    created_ns,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_replay_turns_v2: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            let (t_v, s_v, p_v, seq_i, mode_s, w_v, tape_v, env_v, created_ns) =
                item.map_err(|e| KernelError::Storage(format!("row list_replay_turns_v2: {e}")))?;
            let exec_mode = ReplayExecMode::parse_str(&mode_s).ok_or_else(|| {
                KernelError::Storage(format!("invalid replay exec_mode: {mode_s}"))
            })?;
            let parent_turn_id = match p_v {
                Some(b) => Some(b.try_into().map_err(|_| {
                    KernelError::Storage("corrupt parent_turn_id length".to_owned())
                })?),
                None => None,
            };
            out.push(ReplayTurnRecordV2 {
                turn_id: t_v
                    .try_into()
                    .map_err(|_| KernelError::Storage("corrupt turn_id length".to_owned()))?,
                session_id: s_v
                    .try_into()
                    .map_err(|_| KernelError::Storage("corrupt session_id length".to_owned()))?,
                parent_turn_id,
                turn_seq: u64::try_from(seq_i)
                    .map_err(|_| KernelError::Storage("negative turn_seq".to_owned()))?,
                exec_mode,
                worktree_oid: w_v
                    .try_into()
                    .map_err(|_| KernelError::Storage("corrupt worktree_oid length".to_owned()))?,
                tape_cas_digest: tape_v.try_into().map_err(|_| {
                    KernelError::Storage("corrupt tape_cas_digest length".to_owned())
                })?,
                env_canon_sha256: env_v.try_into().map_err(|_| {
                    KernelError::Storage("corrupt env_canon_sha256 length".to_owned())
                })?,
                created_ns,
            });
        }
        Ok(out)
    }

    /// Queues a pre-injection external call in `shadow_outbox` (`ADR-0038`).
    ///
    /// Fails closed unless `mcp_read_only_hint_ignored == true`, `state == Trapped`,
    /// and `tool_name` is non-empty without control or invisible scalars.
    pub fn enqueue_shadow_outbox(&self, entry: &ShadowOutboxEntry) -> Result<(), KernelError> {
        if !entry.mcp_read_only_hint_ignored {
            return Err(KernelError::Storage(
                "shadow_outbox must ignore untrusted MCP readOnlyHint".to_owned(),
            ));
        }
        if entry.state != ShadowOutboxState::Trapped {
            return Err(KernelError::Storage(
                "shadow_outbox entries must enter in Trapped state".to_owned(),
            ));
        }
        require_clean_text("tool_name", &entry.tool_name)?;
        if entry.tool_name.len() > 256 {
            return Err(KernelError::Storage(
                "tool_name exceeds 256 byte limit".to_owned(),
            ));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO shadow_outbox (
                outbox_id, session_id, branch_id, idempotency_key, tool_name,
                mcp_read_only_hint_ignored, payload_cas_digest, payload_blake3,
                state, approval_receipt_id, created_ns, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                entry.outbox_id.as_slice(),
                entry.session_id.as_slice(),
                entry.branch_id.as_slice(),
                entry.idempotency_key.as_slice(),
                entry.tool_name,
                entry.payload_cas_digest.as_slice(),
                entry.payload_blake3.as_slice(),
                entry.state.as_str(),
                entry.approval_receipt_id.as_ref().map(|r| r.as_slice()),
                entry.created_ns,
                entry.updated_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("enqueue_shadow_outbox: {e}")))?;
        Ok(())
    }

    /// Transitions one `shadow_outbox` row atomically, requiring `approval_receipt_id` for promotion.
    pub fn transition_shadow_outbox_state(
        &self,
        outbox_id: &[u8; 16],
        expected_state: ShadowOutboxState,
        next_state: ShadowOutboxState,
        approval_receipt_id: Option<[u8; 16]>,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        if matches!(
            expected_state,
            ShadowOutboxState::Promoted | ShadowOutboxState::Discarded
        ) {
            return Err(KernelError::Storage(format!(
                "cannot transition out of terminal shadow_outbox state {expected_state:?}"
            )));
        }
        if matches!(
            next_state,
            ShadowOutboxState::Promoting | ShadowOutboxState::Promoted
        ) && approval_receipt_id.is_none()
        {
            return Err(KernelError::Storage(
                "approval_receipt_id is required to promote a shadow_outbox entry".to_owned(),
            ));
        }
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE shadow_outbox
                 SET state = ?1,
                     approval_receipt_id = COALESCE(?2, approval_receipt_id),
                     updated_ns = ?3
                 WHERE outbox_id = ?4 AND state = ?5",
                params![
                    next_state.as_str(),
                    approval_receipt_id.as_ref().map(|r| r.as_slice()),
                    now_ns,
                    outbox_id.as_slice(),
                    expected_state.as_str(),
                ],
            )
            .map_err(|e| KernelError::Storage(format!("transition_shadow_outbox_state: {e}")))?;
        Ok(updated > 0)
    }

    /// Atomically marks all `trapped` sibling-branch outbox rows in `session_id` as `discarded`.
    pub fn discard_sibling_outboxes(
        &self,
        session_id: &[u8; 16],
        keep_branch_id: &[u8; 16],
        now_ns: i64,
    ) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let count = conn
            .execute(
                "UPDATE shadow_outbox
                 SET state = 'discarded', updated_ns = ?1
                 WHERE session_id = ?2 AND branch_id != ?3 AND state = 'trapped'",
                params![now_ns, session_id.as_slice(), keep_branch_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("discard_sibling_outboxes: {e}")))?;
        Ok(count as u64)
    }

    /// Lists `shadow_outbox` rows for `branch_id`, optionally filtered by `state` (capped at `1024`).
    pub fn list_shadow_outbox(
        &self,
        branch_id: &[u8; 16],
        state: Option<ShadowOutboxState>,
        limit: usize,
    ) -> Result<Vec<ShadowOutboxEntry>, KernelError> {
        let capped = i64::try_from(limit.min(1_024)).unwrap_or(1_024);
        let conn = self.lock()?;
        let mut out = Vec::new();
        let sql = if state.is_some() {
            "SELECT outbox_id, session_id, branch_id, idempotency_key, tool_name,
                    mcp_read_only_hint_ignored, payload_cas_digest, payload_blake3,
                    state, approval_receipt_id, created_ns, updated_ns
             FROM shadow_outbox
             WHERE branch_id = ?1 AND state = ?2
             ORDER BY created_ns ASC
             LIMIT ?3"
        } else {
            "SELECT outbox_id, session_id, branch_id, idempotency_key, tool_name,
                    mcp_read_only_hint_ignored, payload_cas_digest, payload_blake3,
                    state, approval_receipt_id, created_ns, updated_ns
             FROM shadow_outbox
             WHERE branch_id = ?1
             ORDER BY created_ns ASC
             LIMIT ?2"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("prepare list_shadow_outbox: {e}")))?;
        let map_row = |r: &rusqlite::Row<'_>| {
            let outbox_v: Vec<u8> = r.get(0)?;
            let session_v: Vec<u8> = r.get(1)?;
            let branch_v: Vec<u8> = r.get(2)?;
            let idem_v: Vec<u8> = r.get(3)?;
            let tool_name: String = r.get(4)?;
            let hint_ignored: i64 = r.get(5)?;
            let cas_v: Vec<u8> = r.get(6)?;
            let blake_v: Vec<u8> = r.get(7)?;
            let state_s: String = r.get(8)?;
            let receipt_v: Option<Vec<u8>> = r.get(9)?;
            let created_ns: i64 = r.get(10)?;
            let updated_ns: i64 = r.get(11)?;
            Ok((
                outbox_v,
                session_v,
                branch_v,
                idem_v,
                tool_name,
                hint_ignored,
                cas_v,
                blake_v,
                state_s,
                receipt_v,
                created_ns,
                updated_ns,
            ))
        };
        let iter = if let Some(st) = state {
            stmt.query_map(params![branch_id.as_slice(), st.as_str(), capped], map_row)
        } else {
            stmt.query_map(params![branch_id.as_slice(), capped], map_row)
        }
        .map_err(|e| KernelError::Storage(format!("query list_shadow_outbox: {e}")))?;
        for item in iter {
            let (
                o_v,
                s_v,
                b_v,
                i_v,
                tool_name,
                hint_ignored,
                cas_v,
                blake_v,
                st_s,
                rec_v,
                created_ns,
                updated_ns,
            ) = item.map_err(|e| KernelError::Storage(format!("row list_shadow_outbox: {e}")))?;
            let parsed_state = ShadowOutboxState::parse_str(&st_s).ok_or_else(|| {
                KernelError::Storage(format!("invalid shadow_outbox state: {st_s}"))
            })?;
            let approval_receipt_id = match rec_v {
                Some(b) => Some(b.try_into().map_err(|_| {
                    KernelError::Storage("corrupt approval_receipt_id length".to_owned())
                })?),
                None => None,
            };
            out.push(ShadowOutboxEntry {
                outbox_id: o_v
                    .try_into()
                    .map_err(|_| KernelError::Storage("corrupt outbox_id length".to_owned()))?,
                session_id: s_v
                    .try_into()
                    .map_err(|_| KernelError::Storage("corrupt session_id length".to_owned()))?,
                branch_id: b_v
                    .try_into()
                    .map_err(|_| KernelError::Storage("corrupt branch_id length".to_owned()))?,
                idempotency_key: i_v.try_into().map_err(|_| {
                    KernelError::Storage("corrupt idempotency_key length".to_owned())
                })?,
                tool_name,
                mcp_read_only_hint_ignored: hint_ignored == 1,
                payload_cas_digest: cas_v.try_into().map_err(|_| {
                    KernelError::Storage("corrupt payload_cas_digest length".to_owned())
                })?,
                payload_blake3: blake_v.try_into().map_err(|_| {
                    KernelError::Storage("corrupt payload_blake3 length".to_owned())
                })?,
                state: parsed_state,
                approval_receipt_id,
                created_ns,
                updated_ns,
            });
        }
        Ok(out)
    }

    /// Upserts one `review_units` row and optionally pins its CAS digests in `cas_pins` (`ADR-0040`).
    pub fn upsert_review_unit(
        &self,
        row: &ReviewUnitSummary,
        pin_cas_ns: Option<i64>,
    ) -> Result<(), KernelError> {
        require_clean_text("change_id", &row.change_id)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin upsert_review_unit tx: {e}")))?;
        tx.execute(
            "INSERT INTO review_units (
                review_id, task_id, change_id, base_commit, intent_groups_cas_blake3,
                latest_receipt_blake3, conflict_state, graph_completeness, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(review_id) DO UPDATE SET
                task_id = excluded.task_id,
                change_id = excluded.change_id,
                base_commit = excluded.base_commit,
                intent_groups_cas_blake3 = excluded.intent_groups_cas_blake3,
                latest_receipt_blake3 = excluded.latest_receipt_blake3,
                conflict_state = excluded.conflict_state,
                graph_completeness = excluded.graph_completeness,
                updated_ns = excluded.updated_ns",
            params![
                row.review_id.as_slice(),
                row.task_id.as_slice(),
                row.change_id,
                row.base_commit.as_slice(),
                row.intent_groups_cas_blake3.as_slice(),
                row.latest_receipt_blake3.as_ref().map(|d| d.as_slice()),
                row.conflict_state.as_str(),
                row.graph_completeness.as_str(),
                row.updated_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_review_unit: {e}")))?;
        if let Some(pin_ns) = pin_cas_ns {
            tx.execute(
                "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(digest, owner_kind, owner_id) DO UPDATE SET pinned_ns = excluded.pinned_ns",
                params![
                    row.intent_groups_cas_blake3.as_slice(),
                    REVIEW_UNIT_CAS_OWNER_KIND,
                    row.review_id.as_slice(),
                    pin_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("pin intent_groups cas: {e}")))?;
            if let Some(ref receipt_digest) = row.latest_receipt_blake3 {
                tx.execute(
                    "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(digest, owner_kind, owner_id) DO UPDATE SET pinned_ns = excluded.pinned_ns",
                    params![
                        receipt_digest.as_slice(),
                        REVIEW_UNIT_CAS_OWNER_KIND,
                        row.review_id.as_slice(),
                        pin_ns,
                    ],
                )
                .map_err(|e| KernelError::Storage(format!("pin latest_receipt cas: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit upsert_review_unit tx: {e}")))?;
        Ok(())
    }

    /// Loads one `review_units` row by `review_id`.
    pub fn get_review_unit(
        &self,
        review_id: &[u8; 16],
    ) -> Result<Option<ReviewUnitSummary>, KernelError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT review_id, task_id, change_id, base_commit, intent_groups_cas_blake3,
                        latest_receipt_blake3, conflict_state, graph_completeness, updated_ns
                 FROM review_units
                 WHERE review_id = ?1",
                params![review_id.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Option<Vec<u8>>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_review_unit: {e}")))?;
        row.map(decode_review_unit_row).transpose()
    }

    /// Lists `review_units` rows, optionally filtered by `task_id` (capped at `1024`).
    pub fn list_review_units(
        &self,
        task_id: Option<&[u8; 16]>,
        limit: usize,
    ) -> Result<Vec<ReviewUnitSummary>, KernelError> {
        let capped = i64::try_from(limit.min(1_024)).unwrap_or(1_024);
        let conn = self.lock()?;
        let sql = if task_id.is_some() {
            "SELECT review_id, task_id, change_id, base_commit, intent_groups_cas_blake3,
                    latest_receipt_blake3, conflict_state, graph_completeness, updated_ns
             FROM review_units
             WHERE task_id = ?1
             ORDER BY updated_ns DESC
             LIMIT ?2"
        } else {
            "SELECT review_id, task_id, change_id, base_commit, intent_groups_cas_blake3,
                    latest_receipt_blake3, conflict_state, graph_completeness, updated_ns
             FROM review_units
             ORDER BY updated_ns DESC
             LIMIT ?1"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("prepare list_review_units: {e}")))?;
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Option<Vec<u8>>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)?,
            ))
        };
        let iter = if let Some(tid) = task_id {
            stmt.query_map(params![tid.as_slice(), capped], map_row)
        } else {
            stmt.query_map(params![capped], map_row)
        }
        .map_err(|e| KernelError::Storage(format!("query list_review_units: {e}")))?;
        let mut out = Vec::new();
        for item in iter {
            let tuple =
                item.map_err(|e| KernelError::Storage(format!("row list_review_units: {e}")))?;
            out.push(decode_review_unit_row(tuple)?);
        }
        Ok(out)
    }

    /// Upserts one `review_unit_proofs` row and pins its CAS digests in `cas_pins` (`RFC-A`).
    pub fn upsert_review_unit_proof(
        &self,
        row: &ReviewUnitProofRow,
        pin_cas_ns: Option<i64>,
    ) -> Result<(), KernelError> {
        require_clean_text("repo_id", &row.repo_id)?;
        if row.repo_id.chars().any(char::is_whitespace) {
            return Err(KernelError::Storage(
                "repo_id must not contain whitespace".to_owned(),
            ));
        }
        validate_autoclear_scope(&format!("autoclear:{}", row.repo_id))?;
        require_clean_text("trigger_sentence", &row.trigger_sentence)?;
        if row.trigger_sentence.len() > MAX_TRIGGER_SENTENCE_BYTES {
            return Err(KernelError::Storage(
                "trigger_sentence exceeds MAX_TRIGGER_SENTENCE_BYTES".to_owned(),
            ));
        }
        if row.policy_epoch < 1 {
            return Err(KernelError::Storage("policy_epoch must be >= 1".to_owned()));
        }
        if row.updated_ns <= 0 {
            return Err(KernelError::Storage("updated_ns must be > 0".to_owned()));
        }
        if pin_cas_ns.is_some_and(|ns| ns <= 0) {
            return Err(KernelError::Storage("pin_cas_ns must be > 0".to_owned()));
        }
        if let Some(ref reason) = row.disposition_reason {
            require_clean_text("disposition_reason", reason)?;
            if reason.len() > MAX_DISPOSITION_REASON_BYTES {
                return Err(KernelError::Storage(
                    "disposition_reason exceeds MAX_DISPOSITION_REASON_BYTES".to_owned(),
                ));
            }
        }
        if let Some(ref actor) = row.actor_id {
            validate_id_128("actor_id", actor)?;
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin upsert_review_unit_proof tx: {e}")))?;
        tx.execute(
            "INSERT INTO review_unit_proofs (
                review_id, repo_id, obligation_kind, tier, trigger_sentence,
                touches_protected_root, graph_completeness, assertions_dropped,
                proof_bundle_cas_blake3, walkthrough_cas_blake3, policy_epoch,
                disposition, disposition_reason, expires_ns, actor_id, audit_event_id, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT(review_id) DO UPDATE SET
                repo_id = excluded.repo_id,
                obligation_kind = excluded.obligation_kind,
                tier = excluded.tier,
                trigger_sentence = excluded.trigger_sentence,
                touches_protected_root = excluded.touches_protected_root,
                graph_completeness = excluded.graph_completeness,
                assertions_dropped = excluded.assertions_dropped,
                proof_bundle_cas_blake3 = excluded.proof_bundle_cas_blake3,
                walkthrough_cas_blake3 = excluded.walkthrough_cas_blake3,
                policy_epoch = excluded.policy_epoch,
                disposition = excluded.disposition,
                disposition_reason = excluded.disposition_reason,
                expires_ns = excluded.expires_ns,
                actor_id = excluded.actor_id,
                audit_event_id = excluded.audit_event_id,
                updated_ns = excluded.updated_ns",
            params![
                row.review_id.as_slice(),
                row.repo_id,
                row.obligation_kind.as_str(),
                row.tier.as_str(),
                row.trigger_sentence,
                i64::from(row.touches_protected_root),
                row.graph_completeness.as_str(),
                i64::from(row.assertions_dropped),
                row.proof_bundle_cas_blake3.as_slice(),
                row.walkthrough_cas_blake3.as_ref().map(|d| d.as_slice()),
                row.policy_epoch as i64,
                row.disposition,
                row.disposition_reason,
                row.expires_ns,
                row.actor_id,
                row.audit_event_id.as_ref().map(|id| id.as_slice()),
                row.updated_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_review_unit_proof: {e}")))?;
        if let Some(pin_ns) = pin_cas_ns {
            tx.execute(
                "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(digest, owner_kind, owner_id) DO UPDATE SET pinned_ns = excluded.pinned_ns",
                params![
                    row.proof_bundle_cas_blake3.as_slice(),
                    REVIEW_UNIT_PROOF_CAS_OWNER_KIND,
                    row.review_id.as_slice(),
                    pin_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("pin proof_bundle cas: {e}")))?;
            if let Some(ref w_digest) = row.walkthrough_cas_blake3 {
                tx.execute(
                    "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(digest, owner_kind, owner_id) DO UPDATE SET pinned_ns = excluded.pinned_ns",
                    params![
                        w_digest.as_slice(),
                        REVIEW_UNIT_PROOF_CAS_OWNER_KIND,
                        row.review_id.as_slice(),
                        pin_ns,
                    ],
                )
                .map_err(|e| KernelError::Storage(format!("pin walkthrough cas: {e}")))?;
            }
        }
        tx.commit().map_err(|e| {
            KernelError::Storage(format!("commit upsert_review_unit_proof tx: {e}"))
        })?;
        Ok(())
    }

    /// Loads one `review_unit_proofs` row by `review_id`.
    pub fn get_review_unit_proof(
        &self,
        review_id: &[u8; 16],
    ) -> Result<Option<ReviewUnitProofRow>, KernelError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT review_id, repo_id, obligation_kind, tier, trigger_sentence,
                        touches_protected_root, graph_completeness, assertions_dropped,
                        proof_bundle_cas_blake3, walkthrough_cas_blake3, policy_epoch,
                        disposition, disposition_reason, expires_ns, actor_id,
                        audit_event_id, updated_ns
                 FROM review_unit_proofs WHERE review_id = ?1",
                params![review_id.as_slice()],
                map_review_unit_proof_row,
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_review_unit_proof: {e}")))?;
        row.map(decode_review_unit_proof_row).transpose()
    }

    /// Lists recent `review_unit_proofs` rows for `repo_id` within `[since_ns, +inf)` (bounded).
    pub fn list_recent_review_proofs(
        &self,
        repo_id: &str,
        since_ns: i64,
        limit: usize,
    ) -> Result<Vec<ReviewUnitProofRow>, KernelError> {
        require_clean_text("repo_id", repo_id)?;
        let capped = i64::try_from(limit.min(256)).unwrap_or(256);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT review_id, repo_id, obligation_kind, tier, trigger_sentence,
                        touches_protected_root, graph_completeness, assertions_dropped,
                        proof_bundle_cas_blake3, walkthrough_cas_blake3, policy_epoch,
                        disposition, disposition_reason, expires_ns, actor_id,
                        audit_event_id, updated_ns
                 FROM review_unit_proofs
                 WHERE repo_id = ?1 AND updated_ns >= ?2
                 ORDER BY updated_ns DESC
                 LIMIT ?3",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_recent_review_proofs: {e}")))?;
        let iter = stmt
            .query_map(
                params![repo_id, since_ns, capped],
                map_review_unit_proof_row,
            )
            .map_err(|e| KernelError::Storage(format!("query list_recent_review_proofs: {e}")))?;
        let mut out = Vec::new();
        for item in iter {
            let tuple = item
                .map_err(|e| KernelError::Storage(format!("row list_recent_review_proofs: {e}")))?;
            out.push(decode_review_unit_proof_row(tuple)?);
        }
        Ok(out)
    }

    /// Counts open human review items (plus expired `AcceptRisk` rows at `now_ns`).
    pub fn count_pending_human_reviews(
        &self,
        repo_id: &str,
        include_shadow_auto_verified: bool,
        now_ns: i64,
    ) -> Result<u32, KernelError> {
        require_clean_text("repo_id", repo_id)?;
        if now_ns <= 0 {
            return Err(KernelError::Storage("now_ns must be > 0".to_owned()));
        }
        let conn = self.lock()?;
        let count: i64 = if include_shadow_auto_verified {
            conn.query_row(
                "SELECT COUNT(*) FROM review_unit_proofs
                 WHERE repo_id = ?1
                   AND (disposition IS NULL OR (disposition = 'AcceptRisk' AND expires_ns <= ?2))",
                params![repo_id, now_ns],
                |r| r.get(0),
            )
        } else {
            conn.query_row(
                "SELECT COUNT(*) FROM review_unit_proofs
                 WHERE repo_id = ?1
                   AND tier <> 'AutoVerified'
                   AND (disposition IS NULL OR (disposition = 'AcceptRisk' AND expires_ns <= ?2))",
                params![repo_id, now_ns],
                |r| r.get(0),
            )
        }
        .map_err(|e| KernelError::Storage(format!("count_pending_human_reviews: {e}")))?;
        Ok(u32::try_from(count.max(0)).unwrap_or(u32::MAX))
    }

    /// Reads dual-scope autoclear epoch and sticky freeze flags from `org_policy_state`.
    pub fn get_effective_autoclear_state(
        &self,
        repo_id: &str,
    ) -> Result<AutoclearStateSnapshot, KernelError> {
        require_clean_text("repo_id", repo_id)?;
        let repo_scope = format!("autoclear:{repo_id}");
        validate_id_128("repo_scope", &repo_scope)?;
        let conn = self.lock()?;
        read_effective_autoclear_state(&conn, &repo_scope)
    }

    /// Freezes autoclear state in `org_policy_state` and enqueues `audit_outbox` atomically.
    pub fn freeze_autoclear_and_enqueue_audit(
        &self,
        scope_id: &str,
        actor: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<(AutoclearStateSnapshot, Uuid), KernelError> {
        validate_autoclear_scope(scope_id)?;
        if now_ns <= 0 {
            return Err(KernelError::Storage("now_ns must be > 0".to_owned()));
        }
        validate_id_128("actor", actor)?;
        require_clean_text("reason", reason)?;
        if reason.len() > MAX_FREEZE_REASON_BYTES {
            return Err(KernelError::Storage(
                "freeze reason exceeds MAX_FREEZE_REASON_BYTES".to_owned(),
            ));
        }
        let scrubbed_reason = LinearSecretMatcher::default().redact(reason).0;
        if scrubbed_reason.len() > MAX_FREEZE_REASON_BYTES {
            return Err(KernelError::Storage(
                "freeze reason exceeds MAX_FREEZE_REASON_BYTES".to_owned(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin freeze_autoclear tx: {e}")))?;
        let existing: Option<(i64, i64)> = tx
            .query_row(
                "SELECT policy_epoch, freeze_epoch FROM org_policy_state WHERE org_scope = ?1",
                params![scope_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read autoclear state: {e}")))?;
        let (next_policy_epoch, next_freeze_epoch) = match existing {
            Some((pe, fe)) => (pe.max(1).saturating_add(1), fe.max(0).saturating_add(1)),
            None => (1, 1),
        };
        tx.execute(
            "INSERT INTO org_policy_state (
                org_scope, signer_set_epoch, policy_epoch, not_after_ns, max_wall_ns,
                elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns
             ) VALUES (?1, 0, ?2, ?3, 0, 0, 1, ?4, ?5)
             ON CONFLICT(org_scope) DO UPDATE SET
                policy_epoch = excluded.policy_epoch,
                freeze_active = 1,
                freeze_epoch = excluded.freeze_epoch,
                updated_ns = excluded.updated_ns",
            params![
                scope_id,
                next_policy_epoch,
                i64::MAX,
                next_freeze_epoch,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert autoclear freeze: {e}")))?;
        let repo_scope = if scope_id == AUTOCLEAR_GLOBAL_SCOPE_ID {
            AUTOCLEAR_GLOBAL_SCOPE_ID
        } else {
            scope_id
        };
        let snap = read_effective_autoclear_state(&tx, repo_scope)?;
        let event_id = Uuid::now_v7();
        let ext = ReviewProofExtV1 {
            schema_ver: REVIEW_PROOF_EXT_SCHEMA_VER,
            review_id: None,
            scope_id: scope_id.to_owned(),
            action: "freeze_autoclear".to_owned(),
            tier: None,
            disposition: None,
            reason: Some(scrubbed_reason),
            global_epoch: snap.global_epoch,
            repo_epoch: snap.repo_epoch,
            frozen: true,
            proof_bundle_blake3: None,
            expires_ns: None,
        };
        let payload_jcs = ext.merge_into_ext_jcs("{}")?;
        tx.execute(
            "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event_id.as_bytes().as_slice(),
                audit_category_name(AuditCategory::OperatorOverride),
                actor,
                payload_jcs,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("enqueue freeze audit_outbox: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit freeze_autoclear tx: {e}")))?;
        Ok((snap, event_id))
    }

    /// Applies one disposition with optimistic CAS preconditions and enqueues `audit_outbox`.
    #[allow(clippy::too_many_arguments)]
    pub fn decide_review_unit_cas_and_enqueue_audit(
        &self,
        review_id: &[u8; 16],
        disposition: &ReviewDisposition,
        actor: &str,
        expected_global_epoch: u64,
        expected_repo_epoch: u64,
        expected_tier: ReviewTier,
        expected_proof_bundle_blake3: &[u8; 32],
        now_ns: i64,
    ) -> Result<Uuid, KernelError> {
        if now_ns <= 0 {
            return Err(KernelError::Storage("now_ns must be > 0".to_owned()));
        }
        validate_id_128("actor", actor)?;
        disposition
            .validate(Some(now_ns))
            .map_err(|msg| KernelError::Storage(msg.to_owned()))?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin decide_review_unit tx: {e}")))?;
        let current = tx
            .query_row(
                "SELECT review_id, repo_id, obligation_kind, tier, trigger_sentence,
                        touches_protected_root, graph_completeness, assertions_dropped,
                        proof_bundle_cas_blake3, walkthrough_cas_blake3, policy_epoch,
                        disposition, disposition_reason, expires_ns, actor_id,
                        audit_event_id, updated_ns
                 FROM review_unit_proofs WHERE review_id = ?1",
                params![review_id.as_slice()],
                map_review_unit_proof_row,
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read review_unit_proof: {e}")))?
            .map(decode_review_unit_proof_row)
            .transpose()?
            .ok_or_else(|| KernelError::Storage("review_unit_proof not found".to_owned()))?;
        let repo_scope = format!("autoclear:{}", current.repo_id);
        validate_autoclear_scope(&repo_scope)?;
        let snap = read_effective_autoclear_state(&tx, &repo_scope)?;
        if snap.global_epoch != expected_global_epoch || snap.repo_epoch != expected_repo_epoch {
            return Err(KernelError::Storage(
                "CAS mismatch: autoclear policy_epoch changed".to_owned(),
            ));
        }
        let expired_accept_risk = current.disposition.as_deref() == Some("AcceptRisk")
            && current.expires_ns.is_some_and(|exp| exp <= now_ns);
        let effective_tier = if expired_accept_risk
            || (snap.effective_frozen && current.tier == ReviewTier::AutoVerified)
        {
            ReviewTier::WalkthroughRequired
        } else {
            current.tier
        };
        if effective_tier != expected_tier {
            return Err(KernelError::Storage(
                "CAS mismatch: review tier changed".to_owned(),
            ));
        }
        if &current.proof_bundle_cas_blake3 != expected_proof_bundle_blake3 {
            return Err(KernelError::Storage(
                "CAS mismatch: proof_bundle_cas_blake3 changed".to_owned(),
            ));
        }
        let mut narrow_contract_ext: Option<ContractExtV1> = None;
        let (disp_reason, expires_ns) = match disposition {
            ReviewDisposition::FixCode | ReviewDisposition::BatchApprove => (None, None),
            ReviewDisposition::AcceptRisk { reason, expires_ns } => {
                let scrubbed = LinearSecretMatcher::default().redact(reason).0;
                if scrubbed.len() > MAX_DISPOSITION_REASON_BYTES {
                    return Err(KernelError::Storage(
                        "disposition_reason exceeds MAX_DISPOSITION_REASON_BYTES".to_owned(),
                    ));
                }
                (Some(scrubbed), Some(*expires_ns))
            }
            ReviewDisposition::BreakGlass { reason } => {
                let scrubbed = LinearSecretMatcher::default().redact(reason).0;
                if scrubbed.len() > MAX_DISPOSITION_REASON_BYTES {
                    return Err(KernelError::Storage(
                        "disposition_reason exceeds MAX_DISPOSITION_REASON_BYTES".to_owned(),
                    ));
                }
                (Some(scrubbed), None)
            }
            ReviewDisposition::NarrowPrecondition {
                contract_batch_id,
                reason,
                precondition_digest,
            } => {
                let batch = query_contract_batch_tx(&tx, contract_batch_id)?.ok_or_else(|| {
                    KernelError::Storage(
                        "contract_batch not found for NarrowPrecondition".to_owned(),
                    )
                })?;
                if !matches!(
                    batch.state,
                    ContractBatchState::Draft | ContractBatchState::Verified
                ) {
                    return Err(KernelError::Storage(format!(
                        "NarrowPrecondition requires Draft or Verified batch, found {}",
                        batch.state.as_str()
                    )));
                }
                let repo_count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM contract_batch_repos WHERE batch_id = ?1",
                        params![contract_batch_id.as_slice()],
                        |r| r.get(0),
                    )
                    .map_err(|e| {
                        KernelError::Storage(format!("count contract_batch_repos: {e}"))
                    })?;
                let scrubbed = LinearSecretMatcher::default().redact(reason).0;
                if scrubbed.len() > MAX_DISPOSITION_REASON_BYTES {
                    return Err(KernelError::Storage(
                        "disposition_reason exceeds MAX_DISPOSITION_REASON_BYTES".to_owned(),
                    ));
                }
                narrow_contract_ext = Some(ContractExtV1 {
                    schema_ver: CONTRACT_EXT_SCHEMA_VER,
                    batch_id: Uuid::from_bytes(batch.batch_id).to_string(),
                    contract_tx_id: Uuid::from_bytes(batch.contract_tx_id).to_string(),
                    traceparent: batch.traceparent,
                    target_kind: batch.target_kind.as_str().to_owned(),
                    stage: batch.stage.as_str().to_owned(),
                    state: batch.state.as_str().to_owned(),
                    action: "narrow_precondition".to_owned(),
                    repo_count: repo_count.clamp(0, i64::from(u16::MAX)) as u16,
                    skew_ok: batch.skew_ok,
                    revert_verified: batch.revert_verified,
                    manifest_cas_blake3: hex_lower(&batch.manifest_cas_blake3),
                    precondition_digest: Some(hex_lower(precondition_digest)),
                    reason: Some(scrubbed.clone()),
                });
                (Some(scrubbed), None)
            }
        };
        let event_id = Uuid::now_v7();
        tx.execute(
            "UPDATE review_unit_proofs
             SET disposition = ?1, disposition_reason = ?2, expires_ns = ?3,
                 actor_id = ?4, audit_event_id = ?5, updated_ns = ?6, tier = ?8
             WHERE review_id = ?7",
            params![
                disposition.as_str(),
                disp_reason,
                expires_ns,
                actor,
                event_id.as_bytes().as_slice(),
                now_ns,
                review_id.as_slice(),
                effective_tier.as_str(),
            ],
        )
        .map_err(|e| KernelError::Storage(format!("update review_unit_proof disposition: {e}")))?;
        let category = if matches!(disposition, ReviewDisposition::BreakGlass { .. }) {
            AuditCategory::OperatorOverride
        } else {
            AuditCategory::PolicyDecision
        };
        let ext = ReviewProofExtV1 {
            schema_ver: REVIEW_PROOF_EXT_SCHEMA_VER,
            review_id: Some(Uuid::from_bytes(*review_id).to_string()),
            scope_id: repo_scope,
            action: "decide".to_owned(),
            tier: Some(effective_tier.as_str().to_owned()),
            disposition: Some(disposition.as_str().to_owned()),
            reason: disp_reason,
            global_epoch: snap.global_epoch,
            repo_epoch: snap.repo_epoch,
            frozen: snap.effective_frozen,
            proof_bundle_blake3: Some(hex_lower(&current.proof_bundle_cas_blake3)),
            expires_ns,
        };
        let mut payload_jcs = ext.merge_into_ext_jcs("{}")?;
        if let Some(contract_ext) = narrow_contract_ext {
            payload_jcs = contract_ext.merge_into_ext_jcs(&payload_jcs)?;
        }
        tx.execute(
            "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event_id.as_bytes().as_slice(),
                audit_category_name(category),
                actor,
                payload_jcs,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("enqueue decide audit_outbox: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit decide_review_unit tx: {e}")))?;
        Ok(event_id)
    }

    /// Computes read-only shadow-soak counts grouped by `obligation_kind` (`RFC-A`).
    pub fn query_cohort_shadow_soak(
        &self,
        repo_id: &str,
    ) -> Result<Vec<CohortSoakRow>, KernelError> {
        require_clean_text("repo_id", repo_id)?;
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT obligation_kind, COUNT(*), COUNT(DISTINCT CAST(updated_ns / 86400000000000 AS INTEGER))
                 FROM review_unit_proofs
                 WHERE repo_id = ?1 AND disposition IS NOT NULL
                 GROUP BY obligation_kind
                 ORDER BY obligation_kind ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare query_cohort_shadow_soak: {e}")))?;
        let iter = stmt
            .query_map(params![repo_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query query_cohort_shadow_soak: {e}")))?;
        let mut out = Vec::new();
        for item in iter {
            let (kind_s, count, days) = item
                .map_err(|e| KernelError::Storage(format!("row query_cohort_shadow_soak: {e}")))?;
            let obligation_kind = ObligationKind::parse_str(&kind_s).ok_or_else(|| {
                KernelError::Storage(format!("invalid obligation_kind: {kind_s}"))
            })?;
            out.push(CohortSoakRow {
                obligation_kind,
                merged_count: count.max(0) as u64,
                distinct_utc_days: days.max(0) as u64,
            });
        }
        Ok(out)
    }

    /// Releases `cas_pins` for terminal `review_unit_proofs` older than retention TTLs (`RFC-A`).
    pub fn release_expired_review_proof_cas_pins(&self, now_ns: i64) -> Result<usize, KernelError> {
        const AUTO_VERIFIED_TTL_NS: i64 = 30 * 86_400 * 1_000_000_000;
        const WALKTHROUGH_TTL_NS: i64 = 90 * 86_400 * 1_000_000_000;
        let auto_cutoff = now_ns.saturating_sub(AUTO_VERIFIED_TTL_NS);
        let walk_cutoff = now_ns.saturating_sub(WALKTHROUGH_TTL_NS);
        let conn = self.lock()?;
        let deleted = conn
            .execute(
                "DELETE FROM cas_pins
                 WHERE owner_kind = ?1
                   AND owner_id IN (
                       SELECT review_id FROM review_unit_proofs
                       WHERE disposition IS NOT NULL
                         AND ((tier = 'AutoVerified' AND updated_ns <= ?2)
                              OR (tier <> 'AutoVerified' AND updated_ns <= ?3))
                   )",
                params![REVIEW_UNIT_PROOF_CAS_OWNER_KIND, auto_cutoff, walk_cutoff],
            )
            .map_err(|e| {
                KernelError::Storage(format!("release_expired_review_proof_cas_pins: {e}"))
            })?;
        Ok(deleted)
    }

    /// Returns all distinct 32-byte digests currently pinned in `cas_pins`.
    pub fn list_active_cas_pin_digests(
        &self,
    ) -> Result<std::collections::BTreeSet<[u8; 32]>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT DISTINCT digest FROM cas_pins")
            .map_err(|e| {
                KernelError::Storage(format!("prepare list_active_cas_pin_digests: {e}"))
            })?;
        let iter = stmt
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .map_err(|e| KernelError::Storage(format!("query list_active_cas_pin_digests: {e}")))?;
        let mut out = std::collections::BTreeSet::new();
        for item in iter {
            let blob = item.map_err(|e| {
                KernelError::Storage(format!("row list_active_cas_pin_digests: {e}"))
            })?;
            if let Ok(arr) = <[u8; 32]>::try_from(blob.as_slice()) {
                out.insert(arr);
            }
        }
        Ok(out)
    }

    /// Creates a cross-repo contract batch idempotently (`KERNEL_V17_DDL`, `RFC-B`).
    ///
    /// Returns `(batch, repos, inserted_new)`. Reusing an existing `idempotency_key` returns
    /// the stored batch with `inserted_new = false`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_contract_batch_idempotent(
        &self,
        idempotency_key: &[u8; 16],
        project_id: &[u8; 16],
        target_kind: ContractTargetKind,
        summary: &str,
        repos: &[ContractRepoDraft],
        manifest_cas_blake3: &[u8; 32],
        traceparent: &str,
        actor: &str,
        now_ns: i64,
    ) -> Result<(ContractBatchRow, Vec<ContractBatchRepoRow>, bool), KernelError> {
        if now_ns <= 0 {
            return Err(KernelError::Storage("now_ns must be > 0".to_owned()));
        }
        if *idempotency_key == [0u8; 16] || *project_id == [0u8; 16] {
            return Err(KernelError::Storage(
                "idempotency_key and project_id must be non-zero".to_owned(),
            ));
        }
        validate_id_128("actor", actor)?;
        validate_w3c_traceparent(traceparent).map_err(|m| KernelError::Storage(m.to_owned()))?;
        require_clean_text("summary", summary)?;
        let scrubbed_summary = LinearSecretMatcher::default().redact(summary).0;
        if scrubbed_summary.len() > 512 {
            return Err(KernelError::Storage(
                "contract batch summary exceeds 512 bytes".to_owned(),
            ));
        }
        if repos.is_empty() || repos.len() > 16 {
            return Err(KernelError::Storage(
                "contract batch repos must contain 1..=16 entries".to_owned(),
            ));
        }
        for repo in repos {
            repo.validate()
                .map_err(|m| KernelError::Storage(m.to_owned()))?;
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin create_contract_batch tx: {e}")))?;
        if let Some(existing_id) = tx
            .query_row(
                "SELECT batch_id FROM contract_batches WHERE idempotency_key = ?1",
                params![idempotency_key.as_slice()],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("lookup contract batch idempotency: {e}")))?
        {
            let batch_id = blob16(&existing_id, "batch_id")?;
            let batch = query_contract_batch_tx(&tx, &batch_id)?.ok_or_else(|| {
                KernelError::Storage("contract batch vanished during idempotent read".to_owned())
            })?;
            let repo_rows = query_contract_batch_repos_tx(&tx, &batch_id)?;
            tx.commit()
                .map_err(|e| KernelError::Storage(format!("commit contract idempotent tx: {e}")))?;
            return Ok((batch, repo_rows, false));
        }

        let batch_id = *Uuid::now_v7().as_bytes();
        let contract_tx_id = *Uuid::now_v7().as_bytes();
        let event_id = Uuid::now_v7();
        let initial_stage = repos[0].stage;
        let staging_ref = format!("refs/heads/srx-contract/{}", Uuid::from_bytes(batch_id));
        validate_contract_staging_ref(&staging_ref)
            .map_err(|m| KernelError::Storage(m.to_owned()))?;

        tx.execute(
            "INSERT INTO contract_batches (
                batch_id, idempotency_key, project_id, contract_tx_id, target_kind,
                stage, state, summary, skew_ok, revert_verified, manifest_cas_blake3,
                traceparent, audit_event_id, created_ns, updated_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, ?9, ?10, ?11, ?12, ?12)",
            params![
                batch_id.as_slice(),
                idempotency_key.as_slice(),
                project_id.as_slice(),
                contract_tx_id.as_slice(),
                target_kind.as_str(),
                initial_stage.as_str(),
                ContractBatchState::Draft.as_str(),
                scrubbed_summary,
                manifest_cas_blake3.as_slice(),
                traceparent,
                event_id.as_bytes().as_slice(),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert contract_batches: {e}")))?;

        for repo in repos {
            let deps_json = serde_json::to_string(&repo.depends_on)
                .map_err(|e| KernelError::Storage(format!("encode depends_on_json: {e}")))?;
            tx.execute(
                "INSERT INTO contract_batch_repos (
                    batch_id, repo_id, repo_rel_path, target_branch, stage, state,
                    staging_ref, oid_algo, expected_tip_oid, revert_commit_oid,
                    verifier_digest, depends_on_json, updated_ns
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, NULL, ?9, ?10)",
                params![
                    batch_id.as_slice(),
                    repo.repo_id,
                    repo.repo_rel_path,
                    repo.target_branch,
                    repo.stage.as_str(),
                    ContractRepoState::Pending.as_str(),
                    staging_ref,
                    i64::from(repo.oid_algo),
                    deps_json,
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("insert contract_batch_repos: {e}")))?;
        }

        tx.execute(
            "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                manifest_cas_blake3.as_slice(),
                CONTRACT_BATCH_CAS_OWNER_KIND,
                batch_id.as_slice(),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("pin contract manifest cas: {e}")))?;

        let ext = ContractExtV1 {
            schema_ver: CONTRACT_EXT_SCHEMA_VER,
            batch_id: Uuid::from_bytes(batch_id).to_string(),
            contract_tx_id: Uuid::from_bytes(contract_tx_id).to_string(),
            traceparent: traceparent.to_owned(),
            target_kind: target_kind.as_str().to_owned(),
            stage: initial_stage.as_str().to_owned(),
            state: ContractBatchState::Draft.as_str().to_owned(),
            action: "create".to_owned(),
            repo_count: repos.len() as u16,
            skew_ok: false,
            revert_verified: false,
            manifest_cas_blake3: hex_lower(manifest_cas_blake3),
            precondition_digest: None,
            reason: None,
        };
        let payload_jcs = ext.merge_into_ext_jcs("{}")?;
        tx.execute(
            "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event_id.as_bytes().as_slice(),
                audit_category_name(AuditCategory::PolicyDecision),
                actor,
                payload_jcs,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("enqueue contract create audit_outbox: {e}")))?;

        let batch = query_contract_batch_tx(&tx, &batch_id)?
            .ok_or_else(|| KernelError::Storage("inserted contract batch missing".to_owned()))?;
        let repo_rows = query_contract_batch_repos_tx(&tx, &batch_id)?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit create_contract_batch tx: {e}")))?;
        Ok((batch, repo_rows, true))
    }

    /// Reads one contract batch and its repository entries (`RFC-B`).
    pub fn get_contract_batch(
        &self,
        batch_id: &[u8; 16],
    ) -> Result<Option<(ContractBatchRow, Vec<ContractBatchRepoRow>)>, KernelError> {
        let conn = self.lock()?;
        let Some(batch) = query_contract_batch_conn(&conn, batch_id)? else {
            return Ok(None);
        };
        let repos = query_contract_batch_repos_conn(&conn, batch_id)?;
        Ok(Some((batch, repos)))
    }

    /// Lists contract batches filtered by optional `project_id` and `stage` (`RFC-B`).
    pub fn list_contract_batches(
        &self,
        project_id: Option<&[u8; 16]>,
        stage: Option<ContractStage>,
        limit: u32,
    ) -> Result<Vec<ContractBatchRow>, KernelError> {
        let cap = i64::from(limit.clamp(1, 256));
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT batch_id, idempotency_key, project_id, contract_tx_id, target_kind,
                        stage, state, summary, skew_ok, revert_verified, manifest_cas_blake3,
                        traceparent, audit_event_id, created_ns, updated_ns
                 FROM contract_batches
                 WHERE (?1 IS NULL OR project_id = ?1)
                   AND (?2 IS NULL OR stage = ?2)
                 ORDER BY updated_ns DESC, batch_id DESC
                 LIMIT ?3",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_contract_batches: {e}")))?;
        let rows = stmt
            .query_map(
                params![
                    project_id.map(|p| p.as_slice()),
                    stage.map(|s| s.as_str()),
                    cap,
                ],
                map_contract_batch_row,
            )
            .map_err(|e| KernelError::Storage(format!("query list_contract_batches: {e}")))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(decode_contract_batch_row(item.map_err(|e| {
                KernelError::Storage(format!("row list_contract_batches: {e}"))
            })?)?);
        }
        Ok(out)
    }

    /// Records verification outcome for a contract batch under manifest CAS (`RFC-B`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_contract_batch_verify_cas(
        &self,
        batch_id: &[u8; 16],
        expected_manifest_blake3: &[u8; 32],
        new_manifest_blake3: &[u8; 32],
        skew_ok: bool,
        revert_verified: bool,
        repo_updates: &[ContractRepoVerifyUpdate],
        actor: &str,
        now_ns: i64,
    ) -> Result<(ContractBatchRow, Uuid), KernelError> {
        if now_ns <= 0 {
            return Err(KernelError::Storage("now_ns must be > 0".to_owned()));
        }
        validate_id_128("actor", actor)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin contract verify tx: {e}")))?;
        let current = query_contract_batch_tx(&tx, batch_id)?
            .ok_or_else(|| KernelError::Storage("contract batch not found".to_owned()))?;
        if &current.manifest_cas_blake3 != expected_manifest_blake3 {
            return Err(KernelError::Storage(
                "CAS mismatch: manifest_cas_blake3 changed".to_owned(),
            ));
        }
        let next_state = if skew_ok && revert_verified {
            ContractBatchState::Verified
        } else {
            ContractBatchState::Blocked
        };
        let event_id = Uuid::now_v7();
        tx.execute(
            "UPDATE contract_batches
             SET state = ?1, skew_ok = ?2, revert_verified = ?3,
                 manifest_cas_blake3 = ?4, audit_event_id = ?5, updated_ns = ?6
             WHERE batch_id = ?7",
            params![
                next_state.as_str(),
                i64::from(u8::from(skew_ok)),
                i64::from(u8::from(revert_verified)),
                new_manifest_blake3.as_slice(),
                event_id.as_bytes().as_slice(),
                now_ns,
                batch_id.as_slice(),
            ],
        )
        .map_err(|e| KernelError::Storage(format!("update contract_batches verify: {e}")))?;

        for (repo_id, repo_state, tip_oid, revert_oid, verifier_digest) in repo_updates {
            tx.execute(
                "UPDATE contract_batch_repos
                 SET state = ?1,
                     expected_tip_oid = COALESCE(?2, expected_tip_oid),
                     revert_commit_oid = COALESCE(?3, revert_commit_oid),
                     verifier_digest = COALESCE(?4, verifier_digest),
                     updated_ns = ?5
                 WHERE batch_id = ?6 AND repo_id = ?7",
                params![
                    repo_state.as_str(),
                    tip_oid.as_ref().map(|b| b.as_slice()),
                    revert_oid.as_ref().map(|b| b.as_slice()),
                    verifier_digest.as_ref().map(|b| b.as_slice()),
                    now_ns,
                    batch_id.as_slice(),
                    repo_id,
                ],
            )
            .map_err(|e| {
                KernelError::Storage(format!("update contract_batch_repos verify: {e}"))
            })?;
        }

        if new_manifest_blake3 != expected_manifest_blake3 {
            tx.execute(
                "INSERT OR IGNORE INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    new_manifest_blake3.as_slice(),
                    CONTRACT_BATCH_CAS_OWNER_KIND,
                    batch_id.as_slice(),
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("pin new contract manifest cas: {e}")))?;
        }

        let repo_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM contract_batch_repos WHERE batch_id = ?1",
                params![batch_id.as_slice()],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("count contract_batch_repos: {e}")))?;
        let ext = ContractExtV1 {
            schema_ver: CONTRACT_EXT_SCHEMA_VER,
            batch_id: Uuid::from_bytes(*batch_id).to_string(),
            contract_tx_id: Uuid::from_bytes(current.contract_tx_id).to_string(),
            traceparent: current.traceparent,
            target_kind: current.target_kind.as_str().to_owned(),
            stage: current.stage.as_str().to_owned(),
            state: next_state.as_str().to_owned(),
            action: "verify".to_owned(),
            repo_count: repo_count.clamp(0, i64::from(u16::MAX)) as u16,
            skew_ok,
            revert_verified,
            manifest_cas_blake3: hex_lower(new_manifest_blake3),
            precondition_digest: None,
            reason: None,
        };
        let payload_jcs = ext.merge_into_ext_jcs("{}")?;
        tx.execute(
            "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event_id.as_bytes().as_slice(),
                audit_category_name(AuditCategory::PolicyDecision),
                actor,
                payload_jcs,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("enqueue contract verify audit_outbox: {e}")))?;

        let updated = query_contract_batch_tx(&tx, batch_id)?.ok_or_else(|| {
            KernelError::Storage("contract batch missing after verify".to_owned())
        })?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit contract verify tx: {e}")))?;
        Ok((updated, event_id))
    }

    /// Advances a contract batch across `Expand -> Migrate -> Contract` under CAS (`RFC-B`).
    #[allow(clippy::too_many_arguments)]
    pub fn advance_contract_batch_cas(
        &self,
        batch_id: &[u8; 16],
        target_stage: ContractStage,
        expected_state: ContractBatchState,
        expected_manifest_blake3: &[u8; 32],
        actor: &str,
        now_ns: i64,
    ) -> Result<(ContractBatchRow, Uuid), KernelError> {
        if now_ns <= 0 {
            return Err(KernelError::Storage("now_ns must be > 0".to_owned()));
        }
        validate_id_128("actor", actor)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin contract advance tx: {e}")))?;
        let current = query_contract_batch_tx(&tx, batch_id)?
            .ok_or_else(|| KernelError::Storage("contract batch not found".to_owned()))?;
        if current.state != expected_state {
            return Err(KernelError::Storage(format!(
                "CAS mismatch: expected state {}, found {}",
                expected_state.as_str(),
                current.state.as_str()
            )));
        }
        if &current.manifest_cas_blake3 != expected_manifest_blake3 {
            return Err(KernelError::Storage(
                "CAS mismatch: manifest_cas_blake3 changed".to_owned(),
            ));
        }
        if !current.skew_ok || !current.revert_verified {
            return Err(KernelError::Storage(
                "cannot advance contract batch without skew_ok and revert_verified".to_owned(),
            ));
        }
        let next_state = match target_stage {
            ContractStage::Expand => ContractBatchState::Expanding,
            ContractStage::Migrate => ContractBatchState::Migrating,
            ContractStage::Contract => ContractBatchState::Contracting,
        };
        let event_id = Uuid::now_v7();
        tx.execute(
            "UPDATE contract_batches
             SET stage = ?1, state = ?2, audit_event_id = ?3, updated_ns = ?4
             WHERE batch_id = ?5",
            params![
                target_stage.as_str(),
                next_state.as_str(),
                event_id.as_bytes().as_slice(),
                now_ns,
                batch_id.as_slice(),
            ],
        )
        .map_err(|e| KernelError::Storage(format!("update contract_batches advance: {e}")))?;
        let repo_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM contract_batch_repos WHERE batch_id = ?1",
                params![batch_id.as_slice()],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("count contract_batch_repos: {e}")))?;
        let ext = ContractExtV1 {
            schema_ver: CONTRACT_EXT_SCHEMA_VER,
            batch_id: Uuid::from_bytes(*batch_id).to_string(),
            contract_tx_id: Uuid::from_bytes(current.contract_tx_id).to_string(),
            traceparent: current.traceparent,
            target_kind: current.target_kind.as_str().to_owned(),
            stage: target_stage.as_str().to_owned(),
            state: next_state.as_str().to_owned(),
            action: "advance".to_owned(),
            repo_count: repo_count.clamp(0, i64::from(u16::MAX)) as u16,
            skew_ok: current.skew_ok,
            revert_verified: current.revert_verified,
            manifest_cas_blake3: hex_lower(&current.manifest_cas_blake3),
            precondition_digest: None,
            reason: None,
        };
        let payload_jcs = ext.merge_into_ext_jcs("{}")?;
        tx.execute(
            "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event_id.as_bytes().as_slice(),
                audit_category_name(AuditCategory::PolicyDecision),
                actor,
                payload_jcs,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("enqueue contract advance audit_outbox: {e}")))?;
        let updated = query_contract_batch_tx(&tx, batch_id)?.ok_or_else(|| {
            KernelError::Storage("contract batch missing after advance".to_owned())
        })?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit contract advance tx: {e}")))?;
        Ok((updated, event_id))
    }

    /// Previews or commits a compensating revert transition for a contract batch (`RFC-B`).
    #[allow(clippy::too_many_arguments)]
    pub fn revert_contract_batch_cas(
        &self,
        batch_id: &[u8; 16],
        expected_state: ContractBatchState,
        plan_only: bool,
        reason: &str,
        actor: &str,
        now_ns: i64,
    ) -> Result<(ContractBatchRow, Vec<ContractBatchRepoRow>, Uuid), KernelError> {
        if now_ns <= 0 {
            return Err(KernelError::Storage("now_ns must be > 0".to_owned()));
        }
        validate_id_128("actor", actor)?;
        require_clean_text("reason", reason)?;
        let scrubbed_reason = LinearSecretMatcher::default().redact(reason).0;
        if scrubbed_reason.len() > 1024 {
            return Err(KernelError::Storage(
                "revert reason exceeds 1024 bytes".to_owned(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin contract revert tx: {e}")))?;
        let current = query_contract_batch_tx(&tx, batch_id)?
            .ok_or_else(|| KernelError::Storage("contract batch not found".to_owned()))?;
        if current.state != expected_state {
            return Err(KernelError::Storage(format!(
                "CAS mismatch: expected state {}, found {}",
                expected_state.as_str(),
                current.state.as_str()
            )));
        }
        let repos = query_contract_batch_repos_tx(&tx, batch_id)?;
        let has_landed = repos.iter().any(|r| r.state == ContractRepoState::Landed);
        let event_id = Uuid::now_v7();
        let next_state = if plan_only {
            current.state
        } else if has_landed {
            ContractBatchState::Compensated
        } else {
            ContractBatchState::Reverted
        };
        if !plan_only {
            let repo_next = if has_landed {
                ContractRepoState::Compensated
            } else {
                ContractRepoState::Reverted
            };
            tx.execute(
                "UPDATE contract_batches
                 SET state = ?1, audit_event_id = ?2, updated_ns = ?3
                 WHERE batch_id = ?4",
                params![
                    next_state.as_str(),
                    event_id.as_bytes().as_slice(),
                    now_ns,
                    batch_id.as_slice(),
                ],
            )
            .map_err(|e| KernelError::Storage(format!("update contract_batches revert: {e}")))?;
            tx.execute(
                "UPDATE contract_batch_repos SET state = ?1, updated_ns = ?2 WHERE batch_id = ?3",
                params![repo_next.as_str(), now_ns, batch_id.as_slice()],
            )
            .map_err(|e| {
                KernelError::Storage(format!("update contract_batch_repos revert: {e}"))
            })?;
        }
        let ext = ContractExtV1 {
            schema_ver: CONTRACT_EXT_SCHEMA_VER,
            batch_id: Uuid::from_bytes(*batch_id).to_string(),
            contract_tx_id: Uuid::from_bytes(current.contract_tx_id).to_string(),
            traceparent: current.traceparent,
            target_kind: current.target_kind.as_str().to_owned(),
            stage: current.stage.as_str().to_owned(),
            state: next_state.as_str().to_owned(),
            action: "revert".to_owned(),
            repo_count: repos.len() as u16,
            skew_ok: current.skew_ok,
            revert_verified: current.revert_verified,
            manifest_cas_blake3: hex_lower(&current.manifest_cas_blake3),
            precondition_digest: None,
            reason: Some(scrubbed_reason),
        };
        let payload_jcs = ext.merge_into_ext_jcs("{}")?;
        tx.execute(
            "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event_id.as_bytes().as_slice(),
                audit_category_name(AuditCategory::OperatorOverride),
                actor,
                payload_jcs,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("enqueue contract revert audit_outbox: {e}")))?;
        let updated = query_contract_batch_tx(&tx, batch_id)?.ok_or_else(|| {
            KernelError::Storage("contract batch missing after revert".to_owned())
        })?;
        let updated_repos = query_contract_batch_repos_tx(&tx, batch_id)?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit contract revert tx: {e}")))?;
        Ok((updated, updated_repos, event_id))
    }

    /// Inserts one dismissal record into `review_dismissed_feedback` (`ADR-0040`).
    ///
    /// Enforces `UNIQUE(repo_id, rule_or_finding_id, symbol_fingerprint)` strictly.
    pub fn record_dismissed_feedback(
        &self,
        rec: &DismissedFeedbackRecord,
    ) -> Result<(), KernelError> {
        require_clean_text("repo_id", &rec.repo_id)?;
        require_clean_text("rule_or_finding_id", &rec.rule_or_finding_id)?;
        require_clean_text("reason", &rec.reason)?;
        require_clean_text("actor_id", &rec.actor_id)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO review_dismissed_feedback (
                dismissal_id, repo_id, rule_or_finding_id, symbol_fingerprint,
                reason, actor_id, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rec.dismissal_id.as_slice(),
                rec.repo_id,
                rec.rule_or_finding_id,
                rec.symbol_fingerprint.as_slice(),
                rec.reason,
                rec.actor_id,
                rec.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("record_dismissed_feedback: {e}")))?;
        Ok(())
    }

    /// Lists dismissal records for `repo_id` ordered newest first (capped at `1024`).
    pub fn list_dismissed_feedback(
        &self,
        repo_id: &str,
        limit: usize,
    ) -> Result<Vec<DismissedFeedbackRecord>, KernelError> {
        require_clean_text("repo_id", repo_id)?;
        let capped = i64::try_from(limit.min(1_024)).unwrap_or(1_024);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT dismissal_id, repo_id, rule_or_finding_id, symbol_fingerprint,
                        reason, actor_id, created_ns
                 FROM review_dismissed_feedback
                 WHERE repo_id = ?1
                 ORDER BY created_ns DESC
                 LIMIT ?2",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_dismissed_feedback: {e}")))?;
        let iter = stmt
            .query_map(params![repo_id, capped], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_dismissed_feedback: {e}")))?;
        let mut out = Vec::new();
        for item in iter {
            let (id_v, repo_id, rule_id, fp_v, reason, actor_id, created_ns) = item
                .map_err(|e| KernelError::Storage(format!("row list_dismissed_feedback: {e}")))?;
            out.push(DismissedFeedbackRecord {
                dismissal_id: id_v
                    .try_into()
                    .map_err(|_| KernelError::Storage("corrupt dismissal_id length".to_owned()))?,
                repo_id,
                rule_or_finding_id: rule_id,
                symbol_fingerprint: bytes_to_32(&fp_v)?,
                reason,
                actor_id,
                created_ns,
            });
        }
        Ok(out)
    }

    /// Upserts one `semantic_conflict_snapshots` row (`ADR-0040`).
    pub fn upsert_semantic_conflict(&self, row: &SemanticConflict) -> Result<(), KernelError> {
        require_clean_text("worktree_a", &row.worktree_a)?;
        require_clean_text("worktree_b", &row.worktree_b)?;
        require_clean_text("symbol_key", &row.symbol_key)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO semantic_conflict_snapshots (
                conflict_id, worktree_a, worktree_b, tier, symbol_key,
                severity, completeness, resolved_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(conflict_id) DO UPDATE SET
                worktree_a = excluded.worktree_a,
                worktree_b = excluded.worktree_b,
                tier = excluded.tier,
                symbol_key = excluded.symbol_key,
                severity = excluded.severity,
                completeness = excluded.completeness,
                resolved_ns = excluded.resolved_ns",
            params![
                row.conflict_id.as_slice(),
                row.worktree_a,
                row.worktree_b,
                row.tier.as_str(),
                row.symbol_key,
                row.severity.as_str(),
                row.completeness.as_str(),
                row.resolved_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_semantic_conflict: {e}")))?;
        Ok(())
    }

    /// Lists unresolved (`resolved_ns IS NULL`) semantic conflicts (capped at `1024`).
    pub fn list_unresolved_conflicts(
        &self,
        limit: usize,
    ) -> Result<Vec<SemanticConflict>, KernelError> {
        let capped = i64::try_from(limit.min(1_024)).unwrap_or(1_024);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT conflict_id, worktree_a, worktree_b, tier, symbol_key,
                        severity, completeness, resolved_ns
                 FROM semantic_conflict_snapshots
                 WHERE resolved_ns IS NULL
                 LIMIT ?1",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_unresolved_conflicts: {e}")))?;
        let iter = stmt
            .query_map(params![capped], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_unresolved_conflicts: {e}")))?;
        let mut out = Vec::new();
        for item in iter {
            let (id_v, wt_a, wt_b, tier_s, sym, sev_s, comp_s, resolved_ns) = item
                .map_err(|e| KernelError::Storage(format!("row list_unresolved_conflicts: {e}")))?;
            let tier = ConflictTier::parse_str(&tier_s)
                .ok_or_else(|| KernelError::Storage(format!("invalid conflict tier: {tier_s}")))?;
            let severity = ConflictSeverity::parse_str(&sev_s).ok_or_else(|| {
                KernelError::Storage(format!("invalid conflict severity: {sev_s}"))
            })?;
            let completeness = GraphCompleteness::parse_str(&comp_s).ok_or_else(|| {
                KernelError::Storage(format!("invalid graph completeness: {comp_s}"))
            })?;
            out.push(SemanticConflict {
                conflict_id: id_v
                    .try_into()
                    .map_err(|_| KernelError::Storage("corrupt conflict_id length".to_owned()))?,
                worktree_a: wt_a,
                worktree_b: wt_b,
                tier,
                symbol_key: sym,
                severity,
                completeness,
                resolved_ns,
            });
        }
        Ok(out)
    }

    /// Marks one semantic conflict resolved with `resolved_ns`.
    pub fn resolve_semantic_conflict(
        &self,
        conflict_id: &[u8; 16],
        resolved_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let updated = conn
            .execute(
                "UPDATE semantic_conflict_snapshots
                 SET resolved_ns = ?1
                 WHERE conflict_id = ?2 AND resolved_ns IS NULL",
                params![resolved_ns, conflict_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("resolve_semantic_conflict: {e}")))?;
        Ok(updated > 0)
    }

    /// Inserts one `eval_runs` row and pins `report_cas_blake3` if present (`ADR-0040`).
    pub fn insert_eval_run(&self, row: &EvalRunRow) -> Result<(), KernelError> {
        require_clean_text("suite_name", &row.suite_name)?;
        require_clean_text("candidate_model", &row.candidate_model)?;
        let cap_i64 = i64::try_from(row.cap_usd_micros)
            .map_err(|_| KernelError::Storage("cap_usd_micros exceeds i64".to_owned()))?;
        let spent_i64 = i64::try_from(row.spent_usd_micros)
            .map_err(|_| KernelError::Storage("spent_usd_micros exceeds i64".to_owned()))?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin insert_eval_run tx: {e}")))?;
        tx.execute(
            "INSERT INTO eval_runs (
                eval_run_id, suite_name, candidate_model, rules_sha256, cap_usd_micros,
                spent_usd_micros, tasks_total, tasks_passed, conflicts_count, resume_cursor,
                report_cas_blake3, status, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                row.eval_run_id.as_slice(),
                row.suite_name,
                row.candidate_model,
                row.rules_sha256.as_slice(),
                cap_i64,
                spent_i64,
                i64::from(row.tasks_total),
                i64::from(row.tasks_passed),
                i64::from(row.conflicts_count),
                i64::from(row.resume_cursor),
                row.report_cas_blake3.as_ref().map(|d| d.as_slice()),
                row.status.as_str(),
                row.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert_eval_run: {e}")))?;
        if let Some(ref digest) = row.report_cas_blake3 {
            tx.execute(
                "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(digest, owner_kind, owner_id) DO UPDATE SET pinned_ns = excluded.pinned_ns",
                params![
                    digest.as_slice(),
                    EVAL_RUN_CAS_OWNER_KIND,
                    row.eval_run_id.as_slice(),
                    row.created_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("pin eval_run report cas: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit insert_eval_run tx: {e}")))?;
        Ok(())
    }

    /// Loads one `eval_runs` row by `eval_run_id`.
    pub fn get_eval_run(&self, eval_run_id: &[u8; 16]) -> Result<Option<EvalRunRow>, KernelError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT eval_run_id, suite_name, candidate_model, rules_sha256, cap_usd_micros,
                        spent_usd_micros, tasks_total, tasks_passed, conflicts_count, resume_cursor,
                        report_cas_blake3, status, created_ns
                 FROM eval_runs
                 WHERE eval_run_id = ?1",
                params![eval_run_id.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, Option<Vec<u8>>>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, i64>(12)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_eval_run: {e}")))?;
        row.map(decode_eval_run_row).transpose()
    }

    /// Updates progress fields on an `eval_runs` row and pins `report_cas_blake3` if present.
    #[allow(clippy::too_many_arguments)]
    pub fn update_eval_run_progress(
        &self,
        eval_run_id: &[u8; 16],
        spent_usd_micros: u64,
        tasks_passed: u32,
        conflicts_count: u32,
        resume_cursor: u32,
        report_cas_blake3: Option<[u8; 32]>,
        status: EvalStatus,
        pin_ns: i64,
    ) -> Result<bool, KernelError> {
        let spent_i64 = i64::try_from(spent_usd_micros)
            .map_err(|_| KernelError::Storage("spent_usd_micros exceeds i64".to_owned()))?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin update_eval_run_progress tx: {e}")))?;
        let updated = tx
            .execute(
                "UPDATE eval_runs
                 SET spent_usd_micros = ?1,
                     tasks_passed = ?2,
                     conflicts_count = ?3,
                     resume_cursor = ?4,
                     report_cas_blake3 = ?5,
                     status = ?6
                 WHERE eval_run_id = ?7",
                params![
                    spent_i64,
                    i64::from(tasks_passed),
                    i64::from(conflicts_count),
                    i64::from(resume_cursor),
                    report_cas_blake3.as_ref().map(|d| d.as_slice()),
                    status.as_str(),
                    eval_run_id.as_slice(),
                ],
            )
            .map_err(|e| KernelError::Storage(format!("update_eval_run_progress: {e}")))?;
        if updated > 0
            && let Some(ref digest) = report_cas_blake3
        {
            tx.execute(
                "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(digest, owner_kind, owner_id) DO UPDATE SET pinned_ns = excluded.pinned_ns",
                params![
                    digest.as_slice(),
                    EVAL_RUN_CAS_OWNER_KIND,
                    eval_run_id.as_slice(),
                    pin_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("pin eval_run report cas: {e}")))?;
        }
        tx.commit().map_err(|e| {
            KernelError::Storage(format!("commit update_eval_run_progress tx: {e}"))
        })?;
        Ok(updated > 0)
    }
}

type ReviewUnitTuple = (
    Vec<u8>,
    Vec<u8>,
    String,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    String,
    String,
    i64,
);

fn decode_review_unit_row(t: ReviewUnitTuple) -> Result<ReviewUnitSummary, KernelError> {
    let (rev_v, task_v, change_id, base_v, intent_v, rec_v, cs_s, gc_s, updated_ns) = t;
    let latest_receipt_blake3 = match rec_v {
        Some(b) => Some(bytes_to_32(&b)?),
        None => None,
    };
    let conflict_state = ConflictState::parse_str(&cs_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid conflict_state: {cs_s}")))?;
    let graph_completeness = GraphCompleteness::parse_str(&gc_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid graph_completeness: {gc_s}")))?;
    Ok(ReviewUnitSummary {
        review_id: rev_v
            .try_into()
            .map_err(|_| KernelError::Storage("corrupt review_id length".to_owned()))?,
        task_id: task_v
            .try_into()
            .map_err(|_| KernelError::Storage("corrupt task_id length".to_owned()))?,
        change_id,
        base_commit: bytes_to_32(&base_v)?,
        intent_groups_cas_blake3: bytes_to_32(&intent_v)?,
        latest_receipt_blake3,
        conflict_state,
        graph_completeness,
        updated_ns,
    })
}

type ReviewUnitProofTuple = (
    Vec<u8>,
    String,
    String,
    String,
    String,
    i64,
    String,
    i64,
    Vec<u8>,
    Option<Vec<u8>>,
    i64,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<Vec<u8>>,
    i64,
);

fn map_review_unit_proof_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReviewUnitProofTuple> {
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
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        r.get(14)?,
        r.get(15)?,
        r.get(16)?,
    ))
}

fn decode_review_unit_proof_row(
    t: ReviewUnitProofTuple,
) -> Result<ReviewUnitProofRow, KernelError> {
    let (
        rev_v,
        repo_id,
        kind_s,
        tier_s,
        trigger_sentence,
        prot_i,
        gc_s,
        dropped_i,
        bundle_v,
        walk_v,
        policy_epoch_i,
        disposition,
        disposition_reason,
        expires_ns,
        actor_id,
        audit_v,
        updated_ns,
    ) = t;
    let obligation_kind = ObligationKind::parse_str(&kind_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid obligation_kind: {kind_s}")))?;
    let tier = ReviewTier::parse_str(&tier_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid tier: {tier_s}")))?;
    let graph_completeness = GraphCompleteness::parse_str(&gc_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid graph_completeness: {gc_s}")))?;
    let walkthrough_cas_blake3 = match walk_v {
        Some(b) => Some(bytes_to_32(&b)?),
        None => None,
    };
    let audit_event_id = match audit_v {
        Some(b) => Some(
            b.try_into()
                .map_err(|_| KernelError::Storage("corrupt audit_event_id length".to_owned()))?,
        ),
        None => None,
    };
    Ok(ReviewUnitProofRow {
        review_id: rev_v
            .try_into()
            .map_err(|_| KernelError::Storage("corrupt review_id length".to_owned()))?,
        repo_id,
        obligation_kind,
        tier,
        trigger_sentence,
        touches_protected_root: prot_i != 0,
        graph_completeness,
        assertions_dropped: dropped_i != 0,
        proof_bundle_cas_blake3: bytes_to_32(&bundle_v)?,
        walkthrough_cas_blake3,
        policy_epoch: policy_epoch_i.max(1) as u64,
        disposition,
        disposition_reason,
        expires_ns,
        actor_id,
        audit_event_id,
        updated_ns,
    })
}

fn validate_autoclear_scope(scope_id: &str) -> Result<(), KernelError> {
    validate_id_128("scope_id", scope_id)?;
    let valid = scope_id == AUTOCLEAR_GLOBAL_SCOPE_ID
        || scope_id
            .strip_prefix("autoclear:")
            .is_some_and(|rest| !rest.is_empty() && !rest.chars().any(char::is_whitespace));
    if !valid {
        return Err(KernelError::Storage(
            "scope_id must be 'autoclear:global' or 'autoclear:<repo_id>'".to_owned(),
        ));
    }
    Ok(())
}

fn read_effective_autoclear_state(
    conn: &Connection,
    repo_scope: &str,
) -> Result<AutoclearStateSnapshot, KernelError> {
    let global: Option<(i64, i64, i64)> = conn
        .query_row(
            "SELECT policy_epoch, freeze_active, freeze_epoch FROM org_policy_state WHERE org_scope = ?1",
            params![AUTOCLEAR_GLOBAL_SCOPE_ID],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("read global autoclear state: {e}")))?;
    let repo: Option<(i64, i64, i64)> = if repo_scope == AUTOCLEAR_GLOBAL_SCOPE_ID {
        global
    } else {
        conn.query_row(
            "SELECT policy_epoch, freeze_active, freeze_epoch FROM org_policy_state WHERE org_scope = ?1",
            params![repo_scope],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("read repo autoclear state: {e}")))?
    };
    let (global_epoch, global_frozen, global_freeze_epoch) = match global {
        Some((pe, fa, fe)) => (pe.max(1) as u64, fa != 0, fe.max(0) as u64),
        None => (1, false, 0),
    };
    let (repo_epoch, repo_frozen, repo_freeze_epoch) = match repo {
        Some((pe, fa, fe)) => (pe.max(1) as u64, fa != 0, fe.max(0) as u64),
        None => (1, false, 0),
    };
    Ok(AutoclearStateSnapshot {
        global_epoch,
        repo_epoch,
        global_frozen,
        repo_frozen,
        effective_frozen: global_frozen || repo_frozen,
        freeze_epoch: global_freeze_epoch.max(repo_freeze_epoch),
    })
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

type EvalRunTuple = (
    Vec<u8>,
    String,
    String,
    Vec<u8>,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    Option<Vec<u8>>,
    String,
    i64,
);

fn decode_eval_run_row(t: EvalRunTuple) -> Result<EvalRunRow, KernelError> {
    let (
        id_v,
        suite_name,
        candidate_model,
        rules_v,
        cap_i,
        spent_i,
        total_i,
        passed_i,
        conflicts_i,
        cursor_i,
        rep_v,
        status_s,
        created_ns,
    ) = t;
    let report_cas_blake3 = match rep_v {
        Some(b) => Some(bytes_to_32(&b)?),
        None => None,
    };
    let status = EvalStatus::parse_str(&status_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid eval status: {status_s}")))?;
    Ok(EvalRunRow {
        eval_run_id: id_v
            .try_into()
            .map_err(|_| KernelError::Storage("corrupt eval_run_id length".to_owned()))?,
        suite_name,
        candidate_model,
        rules_sha256: bytes_to_32(&rules_v)?,
        cap_usd_micros: u64::try_from(cap_i)
            .map_err(|_| KernelError::Storage("negative cap_usd_micros".to_owned()))?,
        spent_usd_micros: u64::try_from(spent_i)
            .map_err(|_| KernelError::Storage("negative spent_usd_micros".to_owned()))?,
        tasks_total: u32::try_from(total_i)
            .map_err(|_| KernelError::Storage("invalid tasks_total".to_owned()))?,
        tasks_passed: u32::try_from(passed_i)
            .map_err(|_| KernelError::Storage("invalid tasks_passed".to_owned()))?,
        conflicts_count: u32::try_from(conflicts_i)
            .map_err(|_| KernelError::Storage("invalid conflicts_count".to_owned()))?,
        resume_cursor: u32::try_from(cursor_i)
            .map_err(|_| KernelError::Storage("invalid resume_cursor".to_owned()))?,
        report_cas_blake3,
        status,
        created_ns,
    })
}

/// Runs the `v16 -> v17` migration with `PRAGMA foreign_keys = OFF` outside the transaction.
///
/// Always restores `PRAGMA foreign_keys = ON` on both success and failure paths, and rejects
/// commit if `PRAGMA foreign_key_check` reports any violation.
fn apply_v17_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(|e| KernelError::Storage(format!("v17 disable foreign_keys failed: {e}")))?;
    let outcome = (|| -> Result<(), KernelError> {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| KernelError::Storage(format!("kernel v16->v17 begin failed: {e}")))?;
        let inner = (|| -> Result<(), KernelError> {
            let live_ver: u32 = conn
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
            if live_ver > KERNEL_SCHEMA_VERSION {
                return Err(KernelError::Storage(format!(
                    "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                )));
            }
            if live_ver == KERNEL_V16_USER_VERSION {
                conn.execute_batch(KERNEL_V17_DDL).map_err(|e| {
                    KernelError::Storage(format!("kernel v16->v17 ddl failed: {e}"))
                })?;
                let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check;").map_err(|e| {
                    KernelError::Storage(format!("v17 foreign_key_check prepare: {e}"))
                })?;
                let mut fk_rows = fk_stmt.query([]).map_err(|e| {
                    KernelError::Storage(format!("v17 foreign_key_check query: {e}"))
                })?;
                if let Some(row) = fk_rows
                    .next()
                    .map_err(|e| KernelError::Storage(format!("v17 foreign_key_check row: {e}")))?
                {
                    let table: String = row.get(0).unwrap_or_default();
                    return Err(KernelError::Storage(format!(
                        "kernel v16->v17 foreign_key_check failed on table '{table}'"
                    )));
                }
                drop(fk_rows);
                drop(fk_stmt);
                conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V17_USER_VERSION};"))
                    .map_err(|e| {
                        KernelError::Storage(format!("kernel v16->v17 set user_version: {e}"))
                    })?;
                if let Some(bpath) = backup_path {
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
        match inner {
            Ok(()) => conn
                .execute_batch("COMMIT;")
                .map_err(|e| KernelError::Storage(format!("kernel v16->v17 commit failed: {e}"))),
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })();
    let restore_res = conn
        .execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(|e| KernelError::Storage(format!("v17 restore foreign_keys failed: {e}")));
    outcome?;
    restore_res
}

/// Persisted one-time `UserGlobal` acknowledgment row for `BestEffort` OS confinement (`KERNEL_V18_DDL`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BestEffortAcknowledgment {
    pub host_id: String,
    pub os: String,
    pub egress_tier: String,
    pub backend_id: String,
    pub acknowledged_ns: i64,
    pub scope: String,
}

fn validate_ack_token(raw: &str, max_bytes: usize, label: &str) -> Result<(), KernelError> {
    if raw.is_empty() || raw.len() > max_bytes {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "{label} length must be 1..={max_bytes} bytes"
        )));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "{label} contains control or invisible characters"
        )));
    }
    Ok(())
}

/// Runs the additive `v17 -> v18` migration (`best_effort_acknowledgments`).
fn apply_v18_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| KernelError::Storage(format!("kernel v17->v18 begin failed: {e}")))?;
    let inner = (|| -> Result<(), KernelError> {
        let live_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if live_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
            )));
        }
        if live_ver == KERNEL_V17_USER_VERSION {
            conn.execute_batch(KERNEL_V18_DDL)
                .map_err(|e| KernelError::Storage(format!("kernel v17->v18 ddl failed: {e}")))?;
            conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V18_USER_VERSION};"))
                .map_err(|e| {
                    KernelError::Storage(format!("kernel v17->v18 set user_version: {e}"))
                })?;
            if let Some(bpath) = backup_path {
                let bstr = bpath.to_string_lossy().into_owned();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                )
                .map_err(|e| KernelError::Storage(format!("store migration backup path: {e}")))?;
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                )
                .map_err(|e| KernelError::Storage(format!("store migration completed_ns: {e}")))?;
            }
        }
        Ok(())
    })();
    match inner {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| KernelError::Storage(format!("kernel v17->v18 commit failed: {e}"))),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

impl KernelStore {
    /// Records an idempotent one-time `UserGlobal` acknowledgment for `BestEffort` OS confinement.
    ///
    /// Rejects any layer other than [`ConfigLayer::UserGlobal`] with `ConfigWeakenDenied`.
    pub fn record_best_effort_acknowledgment(
        &self,
        host_id: &str,
        os: &str,
        backend_id: &str,
        acknowledged_ns: i64,
        layer: ConfigLayer,
    ) -> Result<BestEffortAcknowledgment, KernelError> {
        if layer != ConfigLayer::UserGlobal {
            return Err(KernelError::ConfigWeakenDenied(
                "best_effort_acknowledgment requires ConfigLayer::UserGlobal".to_owned(),
            ));
        }
        validate_ack_token(host_id, 255, "host_id")?;
        validate_ack_token(os, 64, "os")?;
        validate_ack_token(backend_id, 128, "backend_id")?;
        if acknowledged_ns <= 0 {
            return Err(KernelError::ConfigWeakenDenied(
                "acknowledged_ns must be positive".to_owned(),
            ));
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("kernel db mutex poisoned".to_owned()))?;
        conn.execute(
            "INSERT OR IGNORE INTO best_effort_acknowledgments
             (host_id, os, egress_tier, backend_id, acknowledged_ns, scope)
             VALUES (?1, ?2, 'BestEffort', ?3, ?4, 'UserGlobal')",
            params![host_id, os, backend_id, acknowledged_ns],
        )
        .map_err(|e| KernelError::Storage(format!("record best_effort_acknowledgment: {e}")))?;
        conn.query_row(
            "SELECT host_id, os, egress_tier, backend_id, acknowledged_ns, scope
             FROM best_effort_acknowledgments
             WHERE host_id = ?1 AND os = ?2 AND egress_tier = 'BestEffort' AND scope = 'UserGlobal'",
            params![host_id, os],
            |row| {
                Ok(BestEffortAcknowledgment {
                    host_id: row.get(0)?,
                    os: row.get(1)?,
                    egress_tier: row.get(2)?,
                    backend_id: row.get(3)?,
                    acknowledged_ns: row.get(4)?,
                    scope: row.get(5)?,
                })
            },
        )
        .map_err(|e| KernelError::Storage(format!("read back best_effort_acknowledgment: {e}")))
    }

    /// Reads the `UserGlobal` `BestEffort` confinement acknowledgment for `(host_id, os)`.
    ///
    /// Returns `Ok(None)` cleanly on pre-`v18` databases opened read-only.
    pub fn get_best_effort_acknowledgment(
        &self,
        host_id: &str,
        os: &str,
    ) -> Result<Option<BestEffortAcknowledgment>, KernelError> {
        validate_ack_token(host_id, 255, "host_id")?;
        validate_ack_token(os, 64, "os")?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("kernel db mutex poisoned".to_owned()))?;
        let live_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if live_ver < KERNEL_V18_USER_VERSION {
            return Ok(None);
        }
        conn.query_row(
            "SELECT host_id, os, egress_tier, backend_id, acknowledged_ns, scope
             FROM best_effort_acknowledgments
             WHERE host_id = ?1 AND os = ?2 AND egress_tier = 'BestEffort' AND scope = 'UserGlobal'",
            params![host_id, os],
            |row| {
                Ok(BestEffortAcknowledgment {
                    host_id: row.get(0)?,
                    os: row.get(1)?,
                    egress_tier: row.get(2)?,
                    backend_id: row.get(3)?,
                    acknowledged_ns: row.get(4)?,
                    scope: row.get(5)?,
                })
            },
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("query best_effort_acknowledgment: {e}")))
    }
}

/// Filename of the `0600` recovery journal written before swapping `srx-kernel.db` during rollback.
pub const SECURITY_ROLLBACK_JOURNAL_FILENAME: &str = "security-rollback-journal.bin";
/// Maximum serialized byte size (`16 MiB`) permitted for a [`SecurityRowsSnapshot`] journal.
pub const MAX_SECURITY_ROLLBACK_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
/// Current [`SecurityRowsSnapshot`] schema version (`ADR-0043`).
pub const SECURITY_ROLLBACK_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Snapshot of the five non-rewindable SQLite tables preserved across schema rollback (`ADR-0043`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRowsSnapshot {
    pub schema_version: u32,
    pub pending_reapply: bool,
    pub from_schema_version: u32,
    pub to_schema_version: u32,
    pub plugin_revocations: Vec<PluginRevocationRecord>,
    pub plugin_taps: Vec<PluginTapRecord>,
    pub consumed_receipts: Vec<ConsumedReceiptRecord>,
    pub org_policy_state: Vec<OrgPolicyStateRow>,
    pub revoked_paired_devices: Vec<PairedDeviceRow>,
}

/// Returns the canonical rollback journal path beneath `state_dir`.
pub fn security_rollback_journal_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SECURITY_ROLLBACK_JOURNAL_FILENAME)
}

fn ensure_no_pending_security_rollback_journal(db_path: &Path) -> Result<(), KernelError> {
    let Some(parent) = db_path.parent() else {
        return Ok(());
    };
    let journal = security_rollback_journal_path(parent);
    match std::fs::symlink_metadata(&journal) {
        Ok(_) => Err(KernelError::Storage(format!(
            "pending security rollback journal exists at {}; replay required before opening srx-kernel.db",
            journal.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(KernelError::Storage(format!(
            "stat security rollback journal {} failed: {e}",
            journal.display()
        ))),
    }
}

fn sqlite_table_exists(conn: &Connection, table_name: &str) -> Result<bool, KernelError> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
            params![table_name],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("check table '{table_name}': {e}")))?;
    Ok(found.is_some())
}

fn parse_revocation_target_kind(raw: &str) -> Result<PluginRevocationTargetKind, KernelError> {
    match raw {
        "PluginId" => Ok(PluginRevocationTargetKind::PluginId),
        "BundleDigest" => Ok(PluginRevocationTargetKind::BundleDigest),
        "SignerKeyPin" => Ok(PluginRevocationTargetKind::SignerKeyPin),
        other => Err(KernelError::Storage(format!(
            "unknown plugin_revocations target_kind '{other}'"
        ))),
    }
}

fn revocation_target_kind_str(kind: PluginRevocationTargetKind) -> &'static str {
    match kind {
        PluginRevocationTargetKind::PluginId => "PluginId",
        PluginRevocationTargetKind::BundleDigest => "BundleDigest",
        PluginRevocationTargetKind::SignerKeyPin => "SignerKeyPin",
    }
}

fn snapshot_non_rewindable_security_rows_conn(
    conn: &Connection,
) -> Result<SecurityRowsSnapshot, KernelError> {
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let from_schema_version: u32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|e| KernelError::Storage(format!("read user_version for snapshot: {e}")))?;

    let mut plugin_revocations = Vec::new();
    if sqlite_table_exists(conn, "plugin_revocations")? {
        let mut stmt = conn
            .prepare(
                "SELECT target_kind, target_value, epoch, reason, tap_id, revoked_at_ns, expires_ns
                 FROM plugin_revocations",
            )
            .map_err(|e| KernelError::Storage(format!("prepare plugin_revocations: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                let kind_raw: String = r.get(0)?;
                let epoch_i: i64 = r.get(2)?;
                Ok((
                    kind_raw,
                    r.get::<_, String>(1)?,
                    epoch_i,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query plugin_revocations: {e}")))?;
        for row in rows {
            let (kind_raw, target_value, epoch_i, reason, tap_id, revoked_at_ns, expires_ns) =
                row.map_err(|e| KernelError::Storage(format!("row plugin_revocations: {e}")))?;
            let target_kind = parse_revocation_target_kind(&kind_raw)?;
            let expires_ns = if target_kind == PluginRevocationTargetKind::BundleDigest {
                None
            } else {
                expires_ns
            };
            plugin_revocations.push(PluginRevocationRecord {
                target_kind,
                target_value,
                epoch: u64::try_from(epoch_i).unwrap_or(0),
                reason,
                tap_id,
                revoked_at_ns,
                expires_ns,
            });
        }
    }

    let mut plugin_taps = Vec::new();
    if sqlite_table_exists(conn, "plugin_taps")? {
        let mut stmt = conn
            .prepare(
                "SELECT tap_id, root_version, snapshot_version, timestamp_version, crl_epoch,
                        last_verified_ns, crl_expires_ns, trust_root_sha256
                 FROM plugin_taps",
            )
            .map_err(|e| KernelError::Storage(format!("prepare plugin_taps: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PluginTapRecord {
                    tap_id: r.get(0)?,
                    root_version: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(1),
                    snapshot_version: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(1),
                    timestamp_version: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(1),
                    crl_epoch: u64::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                    last_verified_ns: r.get(5)?,
                    crl_expires_ns: r.get(6)?,
                    trust_root_sha256: r.get(7)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query plugin_taps: {e}")))?;
        for row in rows {
            plugin_taps
                .push(row.map_err(|e| KernelError::Storage(format!("row plugin_taps: {e}")))?);
        }
    }

    let mut consumed_receipts = Vec::new();
    if sqlite_table_exists(conn, "consumed_receipts")? {
        let mut stmt = conn
            .prepare(
                "SELECT receipt_id, manifest_commitment_hex, issuer_key_id, consumed_unix_ns
                 FROM consumed_receipts",
            )
            .map_err(|e| KernelError::Storage(format!("prepare consumed_receipts: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ConsumedReceiptRecord {
                    receipt_id: r.get(0)?,
                    manifest_commitment_hex: r.get(1)?,
                    issuer_key_id: r.get(2)?,
                    consumed_unix_ns: r.get(3)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query consumed_receipts: {e}")))?;
        for row in rows {
            consumed_receipts.push(
                row.map_err(|e| KernelError::Storage(format!("row consumed_receipts: {e}")))?,
            );
        }
    }

    let mut org_policy_state = Vec::new();
    if sqlite_table_exists(conn, "org_policy_state")? {
        let mut stmt = conn
            .prepare(
                "SELECT org_scope, signer_set_epoch, policy_epoch, not_after_ns, max_wall_ns,
                        elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns
                 FROM org_policy_state",
            )
            .map_err(|e| KernelError::Storage(format!("prepare org_policy_state: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(OrgPolicyStateRow {
                    org_scope: r.get(0)?,
                    signer_set_epoch: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                    policy_epoch: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                    not_after_ns: r.get(3)?,
                    max_wall_ns: u64::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                    elapsed_wall_ns: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                    freeze_active: r.get::<_, i64>(6)? != 0,
                    freeze_epoch: u64::try_from(r.get::<_, i64>(7)?).unwrap_or(0),
                    updated_ns: r.get(8)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query org_policy_state: {e}")))?;
        for row in rows {
            org_policy_state
                .push(row.map_err(|e| KernelError::Storage(format!("row org_policy_state: {e}")))?);
        }
    }

    let mut revoked_paired_devices = Vec::new();
    if sqlite_table_exists(conn, "paired_devices")? {
        let mut stmt = conn
            .prepare(
                "SELECT device_id, node_id, bio_p256_spki, surface_kind, role, revoked, revoked_ns, paired_ns
                 FROM paired_devices WHERE revoked <> 0",
            )
            .map_err(|e| KernelError::Storage(format!("prepare paired_devices: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                let dev_vec: Vec<u8> = r.get(0)?;
                let node_vec: Vec<u8> = r.get(1)?;
                let dev: [u8; 16] = dev_vec.try_into().map_err(|_| {
                    rusqlite::Error::InvalidColumnType(
                        0,
                        "device_id".to_owned(),
                        rusqlite::types::Type::Blob,
                    )
                })?;
                let node: [u8; 32] = node_vec.try_into().map_err(|_| {
                    rusqlite::Error::InvalidColumnType(
                        1,
                        "node_id".to_owned(),
                        rusqlite::types::Type::Blob,
                    )
                })?;
                Ok(PairedDeviceRow {
                    device_id: dev,
                    node_id: node,
                    bio_p256_spki: r.get(2)?,
                    surface_kind: u8::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                    role: u8::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                    revoked: r.get::<_, i64>(5)? != 0,
                    revoked_ns: r.get(6)?,
                    paired_ns: r.get(7)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("query paired_devices: {e}")))?;
        for row in rows {
            revoked_paired_devices
                .push(row.map_err(|e| KernelError::Storage(format!("row paired_devices: {e}")))?);
        }
    }

    let snapshot = SecurityRowsSnapshot {
        schema_version: SECURITY_ROLLBACK_SNAPSHOT_SCHEMA_VERSION,
        pending_reapply: false,
        from_schema_version,
        to_schema_version: from_schema_version,
        plugin_revocations,
        plugin_taps,
        consumed_receipts,
        org_policy_state,
        revoked_paired_devices,
    };
    let encoded_len = serde_json::to_vec(&snapshot)
        .map_err(|e| KernelError::Storage(format!("serialize security snapshot: {e}")))?
        .len();
    if encoded_len > MAX_SECURITY_ROLLBACK_SNAPSHOT_BYTES {
        return Err(KernelError::Storage(format!(
            "security rollback snapshot {encoded_len} bytes exceeds limit {MAX_SECURITY_ROLLBACK_SNAPSHOT_BYTES}"
        )));
    }
    Ok(snapshot)
}

fn reapply_non_rewindable_security_rows_conn(
    conn: &mut Connection,
    snapshot: &SecurityRowsSnapshot,
) -> Result<(), KernelError> {
    if snapshot.schema_version != SECURITY_ROLLBACK_SNAPSHOT_SCHEMA_VERSION {
        return Err(KernelError::Storage(format!(
            "unsupported security rollback snapshot schema_version {}",
            snapshot.schema_version
        )));
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| KernelError::Storage(format!("begin security replay tx: {e}")))?;

    if !snapshot.plugin_revocations.is_empty() {
        if !sqlite_table_exists(&tx, "plugin_revocations")? {
            return Err(KernelError::Storage(
                "target rollback DB lacks plugin_revocations table".to_owned(),
            ));
        }
        for rec in &snapshot.plugin_revocations {
            let expires_ns = if rec.target_kind == PluginRevocationTargetKind::BundleDigest {
                None
            } else {
                rec.expires_ns
            };
            let epoch_i = i64::try_from(rec.epoch).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT INTO plugin_revocations
                    (target_kind, target_value, epoch, reason, tap_id, revoked_at_ns, expires_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(target_kind, target_value) DO UPDATE SET
                    epoch = MAX(plugin_revocations.epoch, excluded.epoch),
                    reason = CASE WHEN excluded.epoch >= plugin_revocations.epoch THEN excluded.reason ELSE plugin_revocations.reason END,
                    tap_id = CASE WHEN excluded.epoch >= plugin_revocations.epoch THEN excluded.tap_id ELSE plugin_revocations.tap_id END,
                    revoked_at_ns = MIN(plugin_revocations.revoked_at_ns, excluded.revoked_at_ns),
                    expires_ns = CASE
                        WHEN plugin_revocations.target_kind = 'BundleDigest' THEN NULL
                        WHEN plugin_revocations.expires_ns IS NULL OR excluded.expires_ns IS NULL THEN NULL
                        ELSE MAX(plugin_revocations.expires_ns, excluded.expires_ns)
                    END",
                params![
                    revocation_target_kind_str(rec.target_kind),
                    rec.target_value,
                    epoch_i,
                    rec.reason,
                    rec.tap_id,
                    rec.revoked_at_ns,
                    expires_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("replay plugin_revocations: {e}")))?;
        }
    }

    if !snapshot.plugin_taps.is_empty() {
        if !sqlite_table_exists(&tx, "plugin_taps")? {
            return Err(KernelError::Storage(
                "target rollback DB lacks plugin_taps table".to_owned(),
            ));
        }
        for rec in &snapshot.plugin_taps {
            tx.execute(
                "INSERT INTO plugin_taps
                    (tap_id, root_version, snapshot_version, timestamp_version, crl_epoch,
                     last_verified_ns, crl_expires_ns, trust_root_sha256)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(tap_id) DO UPDATE SET
                    root_version = MAX(plugin_taps.root_version, excluded.root_version),
                    snapshot_version = MAX(plugin_taps.snapshot_version, excluded.snapshot_version),
                    timestamp_version = MAX(plugin_taps.timestamp_version, excluded.timestamp_version),
                    crl_epoch = MAX(plugin_taps.crl_epoch, excluded.crl_epoch),
                    last_verified_ns = MAX(plugin_taps.last_verified_ns, excluded.last_verified_ns),
                    crl_expires_ns = MAX(plugin_taps.crl_expires_ns, excluded.crl_expires_ns),
                    trust_root_sha256 = CASE WHEN excluded.root_version >= plugin_taps.root_version THEN excluded.trust_root_sha256 ELSE plugin_taps.trust_root_sha256 END",
                params![
                    rec.tap_id,
                    i64::try_from(rec.root_version).unwrap_or(i64::MAX),
                    i64::try_from(rec.snapshot_version).unwrap_or(i64::MAX),
                    i64::try_from(rec.timestamp_version).unwrap_or(i64::MAX),
                    i64::try_from(rec.crl_epoch).unwrap_or(i64::MAX),
                    rec.last_verified_ns,
                    rec.crl_expires_ns,
                    rec.trust_root_sha256,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("replay plugin_taps: {e}")))?;
        }
    }

    if !snapshot.consumed_receipts.is_empty() {
        if !sqlite_table_exists(&tx, "consumed_receipts")? {
            return Err(KernelError::Storage(
                "target rollback DB lacks consumed_receipts table".to_owned(),
            ));
        }
        for rec in &snapshot.consumed_receipts {
            tx.execute(
                "INSERT OR IGNORE INTO consumed_receipts
                    (receipt_id, manifest_commitment_hex, issuer_key_id, consumed_unix_ns)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    rec.receipt_id,
                    rec.manifest_commitment_hex,
                    rec.issuer_key_id,
                    rec.consumed_unix_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("replay consumed_receipts: {e}")))?;
        }
    }

    if !snapshot.org_policy_state.is_empty() {
        if !sqlite_table_exists(&tx, "org_policy_state")? {
            return Err(KernelError::Storage(
                "target rollback DB lacks org_policy_state table".to_owned(),
            ));
        }
        for rec in &snapshot.org_policy_state {
            tx.execute(
                "INSERT INTO org_policy_state
                    (org_scope, signer_set_epoch, policy_epoch, not_after_ns, max_wall_ns,
                     elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(org_scope) DO UPDATE SET
                    signer_set_epoch = MAX(org_policy_state.signer_set_epoch, excluded.signer_set_epoch),
                    policy_epoch = MAX(org_policy_state.policy_epoch, excluded.policy_epoch),
                    not_after_ns = MAX(org_policy_state.not_after_ns, excluded.not_after_ns),
                    max_wall_ns = MAX(org_policy_state.max_wall_ns, excluded.max_wall_ns),
                    elapsed_wall_ns = MAX(org_policy_state.elapsed_wall_ns, excluded.elapsed_wall_ns),
                    freeze_active = MAX(org_policy_state.freeze_active, excluded.freeze_active),
                    freeze_epoch = MAX(org_policy_state.freeze_epoch, excluded.freeze_epoch),
                    updated_ns = MAX(org_policy_state.updated_ns, excluded.updated_ns)",
                params![
                    rec.org_scope,
                    i64::try_from(rec.signer_set_epoch).unwrap_or(i64::MAX),
                    i64::try_from(rec.policy_epoch).unwrap_or(i64::MAX),
                    rec.not_after_ns,
                    i64::try_from(rec.max_wall_ns).unwrap_or(i64::MAX),
                    i64::try_from(rec.elapsed_wall_ns).unwrap_or(i64::MAX),
                    i64::from(rec.freeze_active),
                    i64::try_from(rec.freeze_epoch).unwrap_or(i64::MAX),
                    rec.updated_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("replay org_policy_state: {e}")))?;
        }
    }

    if !snapshot.revoked_paired_devices.is_empty() {
        if !sqlite_table_exists(&tx, "paired_devices")? {
            return Err(KernelError::Storage(
                "target rollback DB lacks paired_devices table".to_owned(),
            ));
        }
        for rec in &snapshot.revoked_paired_devices {
            tx.execute(
                "INSERT INTO paired_devices
                    (device_id, node_id, bio_p256_spki, surface_kind, role, revoked, revoked_ns, paired_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)
                 ON CONFLICT(device_id) DO UPDATE SET
                    revoked = 1,
                    revoked_ns = COALESCE(paired_devices.revoked_ns, excluded.revoked_ns)",
                params![
                    rec.device_id.as_slice(),
                    rec.node_id.as_slice(),
                    rec.bio_p256_spki.as_deref(),
                    i64::from(rec.surface_kind),
                    i64::from(rec.role),
                    rec.revoked_ns,
                    rec.paired_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("replay paired_devices: {e}")))?;
        }
    }

    tx.commit()
        .map_err(|e| KernelError::Storage(format!("commit security replay tx: {e}")))
}

impl KernelStore {
    /// Snapshots the five non-rewindable security tables after truncating the WAL (`ADR-0043`).
    pub fn snapshot_non_rewindable_security_rows(
        &self,
    ) -> Result<SecurityRowsSnapshot, KernelError> {
        let conn = self.lock()?;
        snapshot_non_rewindable_security_rows_conn(&conn)
    }

    /// Re-applies a [`SecurityRowsSnapshot`] with monotonic lattice joins inside `BEGIN IMMEDIATE`.
    pub fn reapply_non_rewindable_security_rows(
        &self,
        snapshot: &SecurityRowsSnapshot,
    ) -> Result<(), KernelError> {
        let mut conn = self.lock()?;
        reapply_non_rewindable_security_rows_conn(&mut conn, snapshot)
    }
}

/// Atomically writes and `fsync`s the `0600` security rollback journal inside `state_dir`.
pub fn write_security_rollback_journal(
    state_dir: &Path,
    snapshot: &SecurityRowsSnapshot,
) -> Result<PathBuf, KernelError> {
    let encoded = serde_json::to_vec(snapshot)
        .map_err(|e| KernelError::Storage(format!("serialize security rollback journal: {e}")))?;
    if encoded.len() > MAX_SECURITY_ROLLBACK_SNAPSHOT_BYTES {
        return Err(KernelError::Storage(format!(
            "security rollback journal {} bytes exceeds limit {MAX_SECURITY_ROLLBACK_SNAPSHOT_BYTES}",
            encoded.len()
        )));
    }
    let confined = srx_sys::ConfinedDir::open(state_dir).map_err(|e| {
        KernelError::Storage(format!(
            "open confined state_dir {} failed: {e}",
            state_dir.display()
        ))
    })?;
    srx_sys::NativeFs
        .write_atomic_under(&confined, SECURITY_ROLLBACK_JOURNAL_FILENAME, &encoded)
        .map_err(|e| KernelError::Storage(format!("write security rollback journal: {e}")))?;
    let path = security_rollback_journal_path(state_dir);
    srx_sys::harden_regular_file_mode_0600(&path, "security rollback journal")
        .map_err(|e| KernelError::Storage(format!("harden security rollback journal: {e}")))?;
    let file = srx_sys::open_regular_read_nofollow(&path)
        .map_err(|e| KernelError::Storage(format!("open security rollback journal: {e}")))?;
    file.sync_all()
        .map_err(|e| KernelError::Storage(format!("fsync security rollback journal: {e}")))?;
    Ok(path)
}

/// Reads and verifies the `0600` security rollback journal if present beneath `state_dir`.
pub fn read_security_rollback_journal(
    state_dir: &Path,
) -> Result<Option<SecurityRowsSnapshot>, KernelError> {
    let path = security_rollback_journal_path(state_dir);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(KernelError::Storage(format!(
                "stat security rollback journal {}: {e}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(KernelError::Storage(format!(
            "security rollback journal {} must be a regular non-symlink file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(KernelError::Storage(format!(
                "security rollback journal {} must have private 0600 mode",
                path.display()
            )));
        }
    }
    let bytes = srx_sys::read_regular_file_capped(
        &path,
        MAX_SECURITY_ROLLBACK_SNAPSHOT_BYTES as u64,
        "security rollback journal",
    )
    .map_err(|e| KernelError::Storage(format!("read security rollback journal: {e}")))?;
    let snap: SecurityRowsSnapshot = serde_json::from_slice(&bytes)
        .map_err(|e| KernelError::Storage(format!("parse security rollback journal: {e}")))?;
    Ok(Some(snap))
}

/// Deletes the security rollback journal beneath `state_dir` without following symlinks.
pub fn clear_security_rollback_journal(state_dir: &Path) -> Result<(), KernelError> {
    let path = security_rollback_journal_path(state_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => srx_sys::remove_regular_file_nofollow(&path, "security rollback journal")
            .map_err(|e| KernelError::Storage(format!("remove security rollback journal: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(KernelError::Storage(format!(
            "stat security rollback journal {}: {e}",
            path.display()
        ))),
    }
}

/// Finishes replaying an interrupted `security-rollback-journal.bin` without running migrations.
pub fn replay_pending_security_rollback_journal(db_path: &Path) -> Result<bool, KernelError> {
    let state_dir = db_path
        .parent()
        .ok_or_else(|| KernelError::Storage("db_path missing parent directory".to_owned()))?;
    let Some(snapshot) = read_security_rollback_journal(state_dir)? else {
        return Ok(false);
    };
    let _custody = DbCustodyLock::acquire(db_path)?;
    let mut conn = open_db_nofollow(db_path)?;
    reapply_non_rewindable_security_rows_conn(&mut conn, &snapshot)?;
    drop(conn);
    clear_security_rollback_journal(state_dir)?;
    Ok(true)
}

/// Restores `backup_path` over `db_path` while preserving all five non-rewindable security tables
/// via `security-rollback-journal.bin` and without re-migrating `expected_old_schema_version` (`ADR-0043`).
pub fn rollback_kernel_db_with_security_replay(
    db_path: &Path,
    backup_path: &Path,
    expected_old_schema_version: u32,
    rolled_back_ts: u64,
) -> Result<PathBuf, KernelError> {
    let state_dir = db_path
        .parent()
        .ok_or_else(|| KernelError::Storage("db_path missing parent directory".to_owned()))?;
    let _custody = DbCustodyLock::acquire(db_path)?;

    // 1. Open current DB without migrating and snapshot the five non-rewindable tables.
    let current_conn = open_db_nofollow(db_path)?;
    let mut snapshot = snapshot_non_rewindable_security_rows_conn(&current_conn)?;
    let v_new = snapshot.from_schema_version;
    snapshot.pending_reapply = true;
    snapshot.to_schema_version = expected_old_schema_version;

    // 2. Write and fsync the 0600 recovery journal before touching db_path.
    let _journal_path = write_security_rollback_journal(state_dir, &snapshot)?;

    // 3. Validate backup file mode, quick_check, and user_version read-only.
    let bak_meta = std::fs::symlink_metadata(backup_path).map_err(|e| {
        KernelError::Storage(format!("stat backup {} failed: {e}", backup_path.display()))
    })?;
    if bak_meta.file_type().is_symlink() || !bak_meta.file_type().is_file() {
        return Err(KernelError::Storage(format!(
            "backup {} must be a regular non-symlink file",
            backup_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (bak_meta.permissions().mode() & 0o077) != 0 {
            return Err(KernelError::Storage(format!(
                "backup {} must have private 0600 mode",
                backup_path.display()
            )));
        }
    }
    let bak_conn = open_db_read_only_nofollow(backup_path)?;
    let check_res: String = bak_conn
        .pragma_query_value(None, "quick_check", |r| r.get(0))
        .map_err(|e| KernelError::Storage(format!("backup quick_check failed: {e}")))?;
    if check_res != "ok" {
        return Err(KernelError::Storage(format!(
            "backup quick_check failed: {check_res}"
        )));
    }
    let bak_ver: u32 = bak_conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| KernelError::Storage(format!("read backup user_version failed: {e}")))?;
    if bak_ver != expected_old_schema_version {
        return Err(KernelError::Storage(format!(
            "backup user_version {bak_ver} does not match expected {expected_old_schema_version}"
        )));
    }
    drop(bak_conn);
    drop(current_conn);

    // 4. Remove WAL/SHM/journal sidecars of db_path.
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut s = OsString::from(db_path.as_os_str());
        s.push(suffix);
        let sidecar = PathBuf::from(s);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(_) => {
                srx_sys::remove_regular_file_nofollow(&sidecar, "db sidecar")
                    .map_err(|e| KernelError::Storage(format!("remove sidecar failed: {e}")))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(KernelError::Storage(format!(
                    "stat sidecar {} failed: {e}",
                    sidecar.display()
                )));
            }
        }
    }

    // 5. Move current DB aside and rename backup into place.
    let rolled_back_path = state_dir.join(format!(".rolled-back-v{v_new}-{rolled_back_ts}"));
    srx_sys::rename_nofollow(db_path, &rolled_back_path, "rolled-back db").map_err(|e| {
        KernelError::Storage(format!(
            "rename current db to {} failed: {e}",
            rolled_back_path.display()
        ))
    })?;
    let _ = srx_sys::harden_regular_file_mode_0600(&rolled_back_path, "rolled-back db");
    if let Err(e) = srx_sys::rename_nofollow(backup_path, db_path, "backup db") {
        let _ = srx_sys::rename_nofollow(&rolled_back_path, db_path, "restore current db");
        return Err(KernelError::Storage(format!(
            "rename backup to {} failed: {e}",
            db_path.display()
        )));
    }
    let _ = srx_sys::harden_regular_file_mode_0600(db_path, "restored db");

    // 6. Re-apply snapshot using a raw no-migration Connection so user_version stays at V_old.
    let mut restored_conn = open_db_nofollow(db_path)?;
    reapply_non_rewindable_security_rows_conn(&mut restored_conn, &snapshot)?;
    drop(restored_conn);

    // 7. Delete the recovery journal once replay commits.
    clear_security_rollback_journal(state_dir)?;
    Ok(rolled_back_path)
}

fn blob16(raw: &[u8], label: &str) -> Result<[u8; 16], KernelError> {
    <[u8; 16]>::try_from(raw)
        .map_err(|_| KernelError::Storage(format!("corrupt {label} length: expected 16 bytes")))
}

type ContractBatchTuple = (
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    String,
    String,
    String,
    String,
    i64,
    i64,
    Vec<u8>,
    String,
    Option<Vec<u8>>,
    i64,
    i64,
);

fn map_contract_batch_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ContractBatchTuple> {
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
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        r.get(14)?,
    ))
}

fn decode_contract_batch_row(row: ContractBatchTuple) -> Result<ContractBatchRow, KernelError> {
    let (
        batch_id_v,
        idem_v,
        proj_v,
        tx_v,
        target_s,
        stage_s,
        state_s,
        summary,
        skew_i,
        revert_i,
        manifest_v,
        traceparent,
        audit_v,
        created_ns,
        updated_ns,
    ) = row;
    let target_kind = ContractTargetKind::parse_str(&target_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid contract target_kind: {target_s}")))?;
    let stage = ContractStage::parse_str(&stage_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid contract stage: {stage_s}")))?;
    let state = ContractBatchState::parse_str(&state_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid contract state: {state_s}")))?;
    let audit_event_id = match audit_v {
        Some(v) => Some(blob16(&v, "audit_event_id")?),
        None => None,
    };
    Ok(ContractBatchRow {
        batch_id: blob16(&batch_id_v, "batch_id")?,
        idempotency_key: blob16(&idem_v, "idempotency_key")?,
        project_id: blob16(&proj_v, "project_id")?,
        contract_tx_id: blob16(&tx_v, "contract_tx_id")?,
        target_kind,
        stage,
        state,
        summary,
        skew_ok: skew_i != 0,
        revert_verified: revert_i != 0,
        manifest_cas_blake3: bytes_to_32(&manifest_v)?,
        traceparent,
        audit_event_id,
        created_ns,
        updated_ns,
    })
}

type ContractBatchRepoTuple = (
    Vec<u8>,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    String,
    i64,
);

fn map_contract_batch_repo_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ContractBatchRepoTuple> {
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
        r.get(11)?,
        r.get(12)?,
    ))
}

fn decode_contract_batch_repo_row(
    row: ContractBatchRepoTuple,
) -> Result<ContractBatchRepoRow, KernelError> {
    let (
        batch_id_v,
        repo_id,
        repo_rel_path,
        target_branch,
        stage_s,
        state_s,
        staging_ref,
        oid_algo_i,
        tip_v,
        revert_v,
        verifier_v,
        deps_json,
        updated_ns,
    ) = row;
    let stage = ContractStage::parse_str(&stage_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid contract repo stage: {stage_s}")))?;
    let state = ContractRepoState::parse_str(&state_s)
        .ok_or_else(|| KernelError::Storage(format!("invalid contract repo state: {state_s}")))?;
    let oid_algo = u8::try_from(oid_algo_i)
        .map_err(|_| KernelError::Storage(format!("invalid oid_algo: {oid_algo_i}")))?;
    let expected_tip_oid = tip_v.as_deref().map(bytes_to_32).transpose()?;
    let revert_commit_oid = revert_v.as_deref().map(bytes_to_32).transpose()?;
    let verifier_digest = verifier_v.as_deref().map(bytes_to_32).transpose()?;
    let depends_on: Vec<String> = serde_json::from_str(&deps_json)
        .map_err(|e| KernelError::Storage(format!("corrupt depends_on_json: {e}")))?;
    Ok(ContractBatchRepoRow {
        batch_id: blob16(&batch_id_v, "batch_id")?,
        repo_id,
        repo_rel_path,
        target_branch,
        stage,
        state,
        staging_ref,
        oid_algo,
        expected_tip_oid,
        revert_commit_oid,
        verifier_digest,
        depends_on,
        updated_ns,
    })
}

fn query_contract_batch_conn(
    conn: &Connection,
    batch_id: &[u8; 16],
) -> Result<Option<ContractBatchRow>, KernelError> {
    conn.query_row(
        "SELECT batch_id, idempotency_key, project_id, contract_tx_id, target_kind,
                stage, state, summary, skew_ok, revert_verified, manifest_cas_blake3,
                traceparent, audit_event_id, created_ns, updated_ns
         FROM contract_batches WHERE batch_id = ?1",
        params![batch_id.as_slice()],
        map_contract_batch_row,
    )
    .optional()
    .map_err(|e| KernelError::Storage(format!("query contract_batches: {e}")))?
    .map(decode_contract_batch_row)
    .transpose()
}

fn query_contract_batch_tx(
    tx: &rusqlite::Transaction<'_>,
    batch_id: &[u8; 16],
) -> Result<Option<ContractBatchRow>, KernelError> {
    query_contract_batch_conn(tx, batch_id)
}

fn query_contract_batch_repos_conn(
    conn: &Connection,
    batch_id: &[u8; 16],
) -> Result<Vec<ContractBatchRepoRow>, KernelError> {
    let mut stmt = conn
        .prepare(
            "SELECT batch_id, repo_id, repo_rel_path, target_branch, stage, state,
                    staging_ref, oid_algo, expected_tip_oid, revert_commit_oid,
                    verifier_digest, depends_on_json, updated_ns
             FROM contract_batch_repos
             WHERE batch_id = ?1
             ORDER BY repo_id ASC",
        )
        .map_err(|e| KernelError::Storage(format!("prepare query contract_batch_repos: {e}")))?;
    let iter = stmt
        .query_map(params![batch_id.as_slice()], map_contract_batch_repo_row)
        .map_err(|e| KernelError::Storage(format!("query contract_batch_repos: {e}")))?;
    let mut out = Vec::new();
    for item in iter {
        out.push(decode_contract_batch_repo_row(item.map_err(|e| {
            KernelError::Storage(format!("row contract_batch_repos: {e}"))
        })?)?);
    }
    Ok(out)
}

fn query_contract_batch_repos_tx(
    tx: &rusqlite::Transaction<'_>,
    batch_id: &[u8; 16],
) -> Result<Vec<ContractBatchRepoRow>, KernelError> {
    query_contract_batch_repos_conn(tx, batch_id)
}

/// Canonical `cas_pins.owner_kind` for sealed `RFC-C1` incident reproducer bundles and tapes.
pub const REPRO_BUNDLE_CAS_OWNER_KIND: &str = "incident_reproducer";
/// Canonical `cas_pins.owner_kind` for stratified Pillar 4 shadow-corpus replay tapes.
pub const SHADOW_CORPUS_CAS_OWNER_KIND: &str = "shadow_corpus";
/// Canonical `cas_pins.owner_kind` for active `RFC-C2` stateful runtime twin skeletons/diffs.
pub const CAS_OWNER_RUNTIME_TWIN: &str = "runtime_twin";
/// Default TTL (`7 d`) for `cas_pins` entries owned by incident reproducer bundles.
const REPRO_CAS_PIN_TTL_NS: i64 = 7 * 24 * 60 * 60 * 1_000_000_000;

/// Persisted `incident_reproducers` row (`KERNEL_V19_DDL`, `RFC-C1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentReproducerRow {
    pub repro_id: [u8; 16],
    pub repo_id: String,
    pub trace_id: String,
    pub linked_turn_id: [u8; 16],
    pub review_id: Option<[u8; 16]>,
    pub bundle_cas_blake3: [u8; 32],
    pub tape_cas_blake3: [u8; 32],
    pub env_canon_sha256: [u8; 32],
    pub counterfactual_diff_digest: Option<[u8; 32]>,
    pub scrub_mode: ScrubMode,
    pub declassification_receipt_id: Option<[u8; 16]>,
    pub trust_rank: TrustRank,
    pub outcome: ReproOutcome,
    pub divergence_span_key: Option<String>,
    pub proof_decayed: bool,
    pub audit_event_id: Option<[u8; 16]>,
    pub created_ns: i64,
    pub updated_ns: i64,
}

/// Input parameters for inserting a sealed `RFC-C1` reproducer atomically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentReproducerInsert<'a> {
    pub repro_id: [u8; 16],
    pub repo_id: &'a str,
    pub trace_id: &'a str,
    pub linked_turn_id: [u8; 16],
    pub review_id: Option<[u8; 16]>,
    pub bundle_cas_blake3: [u8; 32],
    pub tape_cas_blake3: [u8; 32],
    pub env_canon_sha256: [u8; 32],
    pub scrub_mode: ScrubMode,
    pub declassification_receipt_id: Option<[u8; 16]>,
    /// Optional `(receipt_id_str, manifest_commitment_sha384_hex96, issuer_key_id)` to consume atomically.
    pub consumed_receipt: Option<(&'a str, &'a str, &'a str)>,
    pub actor: &'a str,
    pub now_ns: i64,
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn repro_blob_16(raw: &[u8], col: &str) -> Result<[u8; 16], KernelError> {
    raw.try_into()
        .map_err(|_| KernelError::Storage(format!("incident_reproducers.{col} must be 16 bytes")))
}

fn repro_blob_32(raw: &[u8], col: &str) -> Result<[u8; 32], KernelError> {
    raw.try_into()
        .map_err(|_| KernelError::Storage(format!("incident_reproducers.{col} must be 32 bytes")))
}

/// Runs the additive `v18 -> v19` migration (`incident_reproducers`, `RFC-C1`).
fn apply_v19_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| KernelError::Storage(format!("kernel v18->v19 begin failed: {e}")))?;
    let inner = (|| -> Result<(), KernelError> {
        let live_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if live_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
            )));
        }
        if live_ver == KERNEL_V18_USER_VERSION {
            conn.execute_batch(KERNEL_V19_DDL)
                .map_err(|e| KernelError::Storage(format!("kernel v18->v19 ddl failed: {e}")))?;
            conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V19_USER_VERSION};"))
                .map_err(|e| {
                    KernelError::Storage(format!("kernel v18->v19 set user_version: {e}"))
                })?;
            if let Some(bpath) = backup_path {
                let bstr = bpath.to_string_lossy().into_owned();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                )
                .map_err(|e| KernelError::Storage(format!("store migration backup path: {e}")))?;
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                )
                .map_err(|e| KernelError::Storage(format!("store migration completed_ns: {e}")))?;
            }
        }
        Ok(())
    })();
    match inner {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| KernelError::Storage(format!("kernel v18->v19 commit failed: {e}"))),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

type RawIncidentReproducerRow = (
    Vec<u8>,
    String,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    String,
    Option<Vec<u8>>,
    i64,
    String,
    Option<String>,
    i64,
    Option<Vec<u8>>,
    i64,
    i64,
);

fn map_incident_reproducer_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<RawIncidentReproducerRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
        row.get(16)?,
        row.get(17)?,
    ))
}

fn decode_incident_reproducer_row(
    raw: RawIncidentReproducerRow,
) -> Result<IncidentReproducerRow, KernelError> {
    let scrub_mode = ScrubMode::parse_str(&raw.9)
        .ok_or_else(|| KernelError::Storage(format!("invalid scrub_mode '{}'", raw.9)))?;
    let outcome = ReproOutcome::parse_str(&raw.12)
        .ok_or_else(|| KernelError::Storage(format!("invalid repro outcome '{}'", raw.12)))?;
    Ok(IncidentReproducerRow {
        repro_id: repro_blob_16(&raw.0, "repro_id")?,
        repo_id: raw.1,
        trace_id: raw.2,
        linked_turn_id: repro_blob_16(&raw.3, "linked_turn_id")?,
        review_id: raw
            .4
            .as_deref()
            .map(|b| repro_blob_16(b, "review_id"))
            .transpose()?,
        bundle_cas_blake3: repro_blob_32(&raw.5, "bundle_cas_blake3")?,
        tape_cas_blake3: repro_blob_32(&raw.6, "tape_cas_blake3")?,
        env_canon_sha256: repro_blob_32(&raw.7, "env_canon_sha256")?,
        counterfactual_diff_digest: raw
            .8
            .as_deref()
            .map(|b| repro_blob_32(b, "counterfactual_diff_digest"))
            .transpose()?,
        scrub_mode,
        declassification_receipt_id: raw
            .10
            .as_deref()
            .map(|b| repro_blob_16(b, "declassification_receipt_id"))
            .transpose()?,
        trust_rank: trust_rank_from_i64(raw.11)?,
        outcome,
        divergence_span_key: raw.13,
        proof_decayed: raw.14 != 0,
        audit_event_id: raw
            .15
            .as_deref()
            .map(|b| repro_blob_16(b, "audit_event_id"))
            .transpose()?,
        created_ns: raw.16,
        updated_ns: raw.17,
    })
}

fn enqueue_twin_audit_tx(
    tx: &rusqlite::Transaction<'_>,
    event_id: Uuid,
    category: AuditCategory,
    actor: &str,
    ext: &TwinExtV1,
    now_ns: i64,
) -> Result<(), KernelError> {
    let payload_jcs = ext.merge_into_ext_jcs("{}")?;
    tx.execute(
        "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            event_id.as_bytes().as_slice(),
            audit_category_name(category),
            actor,
            payload_jcs,
            now_ns,
        ],
    )
    .map_err(|e| KernelError::Storage(format!("enqueue srx_twin_v1 audit_outbox: {e}")))?;
    Ok(())
}

impl KernelStore {
    /// Inserts one sealed `incident_reproducers` row, pins `CAS` blobs, optionally consumes a
    /// `DeclassificationReceipt`, and enqueues `"srx_twin_v1"` in one `IMMEDIATE` transaction.
    pub fn insert_incident_reproducer_and_enqueue_audit(
        &self,
        input: IncidentReproducerInsert<'_>,
    ) -> Result<IncidentReproducerRow, KernelError> {
        require_clean_text("repo_id", input.repo_id)?;
        require_clean_text("trace_id", input.trace_id)?;
        require_clean_text("actor", input.actor)?;
        if input.trace_id.is_empty() || input.trace_id.len() > 128 {
            return Err(KernelError::Storage(
                "trace_id must be 1..=128 bytes".to_owned(),
            ));
        }
        if input.scrub_mode == ScrubMode::DeclassifiedPinned
            && (input.declassification_receipt_id.is_none() || input.consumed_receipt.is_none())
        {
            return Err(KernelError::Storage(
                "DeclassifiedPinned requires declassification_receipt_id and consumed_receipt"
                    .to_owned(),
            ));
        }

        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin insert_repro tx: {e}")))?;

        let receipt_id_str = if let Some((rec_id, commitment_hex, issuer_id)) =
            input.consumed_receipt
        {
            let lower_commit = commitment_hex.to_ascii_lowercase();
            if lower_commit.len() != 96 || !lower_commit.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(KernelError::Storage(
                    "consumed_receipt manifest_commitment_hex must be 96 hex chars".to_owned(),
                ));
            }
            tx.execute(
                "INSERT INTO consumed_receipts (receipt_id, manifest_commitment_hex, issuer_key_id, consumed_unix_ns)
                 VALUES (?1, ?2, ?3, ?4)",
                params![rec_id, lower_commit, issuer_id, input.now_ns.max(1)],
            )
            .map_err(|e| KernelError::Storage(format!("consume repro declass receipt: {e}")))?;
            Some(rec_id.to_owned())
        } else {
            None
        };

        let event_id = Uuid::now_v7();
        tx.execute(
            "INSERT INTO incident_reproducers (
                repro_id, repo_id, trace_id, linked_turn_id, review_id,
                bundle_cas_blake3, tape_cas_blake3, env_canon_sha256,
                counterfactual_diff_digest, scrub_mode, declassification_receipt_id,
                trust_rank, outcome, divergence_span_key, proof_decayed,
                audit_event_id, created_ns, updated_ns
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8,
                NULL, ?9, ?10,
                0, 'Pending', NULL, 0,
                ?11, ?12, ?12
            )",
            params![
                input.repro_id.as_slice(),
                input.repo_id,
                input.trace_id,
                input.linked_turn_id.as_slice(),
                input.review_id.as_ref().map(|b| b.as_slice()),
                input.bundle_cas_blake3.as_slice(),
                input.tape_cas_blake3.as_slice(),
                input.env_canon_sha256.as_slice(),
                input.scrub_mode.as_str(),
                input
                    .declassification_receipt_id
                    .as_ref()
                    .map(|b| b.as_slice()),
                event_id.as_bytes().as_slice(),
                input.now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert incident_reproducers: {e}")))?;

        let pin_exp_ns = input.now_ns.saturating_add(REPRO_CAS_PIN_TTL_NS);
        for digest in [input.bundle_cas_blake3, input.tape_cas_blake3] {
            tx.execute(
                "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(digest, owner_kind, owner_id) DO UPDATE SET pinned_ns = excluded.pinned_ns",
                params![
                    digest.as_slice(),
                    REPRO_BUNDLE_CAS_OWNER_KIND,
                    input.repro_id.as_slice(),
                    pin_exp_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("pin repro cas blob: {e}")))?;
        }

        let ext = TwinExtV1 {
            schema_ver: TWIN_EXT_SCHEMA_VER,
            action: "repro_ingest".to_owned(),
            repro_id: Some(Uuid::from_bytes(input.repro_id).to_string()),
            trace_id: Some(input.trace_id.to_owned()),
            outcome: Some(ReproOutcome::Pending.as_str().to_owned()),
            scrub_mode: Some(input.scrub_mode.as_str().to_owned()),
            declassification_receipt_id: receipt_id_str,
            bundle_blake3: Some(lower_hex(&input.bundle_cas_blake3)),
            counterfactual_diff_digest: None,
            assumption_id: None,
        };
        let cat = if input.scrub_mode == ScrubMode::DeclassifiedPinned {
            AuditCategory::OperatorOverride
        } else {
            AuditCategory::PolicyDecision
        };
        enqueue_twin_audit_tx(&tx, event_id, cat, input.actor, &ext, input.now_ns)?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit insert_repro tx: {e}")))?;

        Ok(IncidentReproducerRow {
            repro_id: input.repro_id,
            repo_id: input.repo_id.to_owned(),
            trace_id: input.trace_id.to_owned(),
            linked_turn_id: input.linked_turn_id,
            review_id: input.review_id,
            bundle_cas_blake3: input.bundle_cas_blake3,
            tape_cas_blake3: input.tape_cas_blake3,
            env_canon_sha256: input.env_canon_sha256,
            counterfactual_diff_digest: None,
            scrub_mode: input.scrub_mode,
            declassification_receipt_id: input.declassification_receipt_id,
            trust_rank: TrustRank::UntrustedExternal,
            outcome: ReproOutcome::Pending,
            divergence_span_key: None,
            proof_decayed: false,
            audit_event_id: Some(*event_id.as_bytes()),
            created_ns: input.now_ns,
            updated_ns: input.now_ns,
        })
    }

    /// Reads one `incident_reproducers` row by `repro_id`.
    pub fn get_incident_reproducer(
        &self,
        repro_id: &[u8; 16],
    ) -> Result<Option<IncidentReproducerRow>, KernelError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT repro_id, repo_id, trace_id, linked_turn_id, review_id,
                        bundle_cas_blake3, tape_cas_blake3, env_canon_sha256,
                        counterfactual_diff_digest, scrub_mode, declassification_receipt_id,
                        trust_rank, outcome, divergence_span_key, proof_decayed,
                        audit_event_id, created_ns, updated_ns
                 FROM incident_reproducers WHERE repro_id = ?1",
                params![repro_id.as_slice()],
                map_incident_reproducer_row,
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_incident_reproducer: {e}")))?;
        row.map(decode_incident_reproducer_row).transpose()
    }

    /// Lists `incident_reproducers` rows for an optional `repo_id`, ordered newest first.
    pub fn list_incident_reproducers(
        &self,
        repo_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<IncidentReproducerRow>, KernelError> {
        let capped = limit.clamp(1, 200) as i64;
        let conn = self.lock()?;
        let mut out = Vec::new();
        if let Some(repo) = repo_id {
            let mut stmt = conn
                .prepare(
                    "SELECT repro_id, repo_id, trace_id, linked_turn_id, review_id,
                            bundle_cas_blake3, tape_cas_blake3, env_canon_sha256,
                            counterfactual_diff_digest, scrub_mode, declassification_receipt_id,
                            trust_rank, outcome, divergence_span_key, proof_decayed,
                            audit_event_id, created_ns, updated_ns
                     FROM incident_reproducers
                     WHERE repo_id = ?1
                     ORDER BY updated_ns DESC, repro_id ASC
                     LIMIT ?2",
                )
                .map_err(|e| KernelError::Storage(format!("prepare list reproducers: {e}")))?;
            let iter = stmt
                .query_map(params![repo, capped], map_incident_reproducer_row)
                .map_err(|e| KernelError::Storage(format!("query list reproducers: {e}")))?;
            for item in iter {
                out.push(decode_incident_reproducer_row(item.map_err(|e| {
                    KernelError::Storage(format!("row list reproducers: {e}"))
                })?)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT repro_id, repo_id, trace_id, linked_turn_id, review_id,
                            bundle_cas_blake3, tape_cas_blake3, env_canon_sha256,
                            counterfactual_diff_digest, scrub_mode, declassification_receipt_id,
                            trust_rank, outcome, divergence_span_key, proof_decayed,
                            audit_event_id, created_ns, updated_ns
                     FROM incident_reproducers
                     ORDER BY updated_ns DESC, repro_id ASC
                     LIMIT ?1",
                )
                .map_err(|e| KernelError::Storage(format!("prepare list reproducers: {e}")))?;
            let iter = stmt
                .query_map(params![capped], map_incident_reproducer_row)
                .map_err(|e| KernelError::Storage(format!("query list reproducers: {e}")))?;
            for item in iter {
                out.push(decode_incident_reproducer_row(item.map_err(|e| {
                    KernelError::Storage(format!("row list reproducers: {e}"))
                })?)?);
            }
        }
        Ok(out)
    }

    /// Updates reproducer outcome and divergence span key, enqueueing `"srx_twin_v1"`.
    pub fn update_incident_reproducer_outcome_and_enqueue_audit(
        &self,
        repro_id: &[u8; 16],
        outcome: ReproOutcome,
        divergence_span_key: Option<&str>,
        counterfactual_diff_digest: Option<[u8; 32]>,
        actor: &str,
        now_ns: i64,
    ) -> Result<IncidentReproducerRow, KernelError> {
        require_clean_text("actor", actor)?;
        if let Some(key) = divergence_span_key {
            require_clean_text("divergence_span_key", key)?;
            if key.len() > 256 {
                return Err(KernelError::Storage(
                    "divergence_span_key exceeds 256 bytes".to_owned(),
                ));
            }
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin update_repro tx: {e}")))?;
        let current = tx
            .query_row(
                "SELECT repro_id, repo_id, trace_id, linked_turn_id, review_id,
                        bundle_cas_blake3, tape_cas_blake3, env_canon_sha256,
                        counterfactual_diff_digest, scrub_mode, declassification_receipt_id,
                        trust_rank, outcome, divergence_span_key, proof_decayed,
                        audit_event_id, created_ns, updated_ns
                 FROM incident_reproducers WHERE repro_id = ?1",
                params![repro_id.as_slice()],
                map_incident_reproducer_row,
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("load repro for update: {e}")))?
            .ok_or_else(|| KernelError::Storage("incident reproducer not found".to_owned()))?;
        let mut row = decode_incident_reproducer_row(current)?;
        let event_id = Uuid::now_v7();
        let next_diff = counterfactual_diff_digest.or(row.counterfactual_diff_digest);
        tx.execute(
            "UPDATE incident_reproducers
             SET outcome = ?1,
                 divergence_span_key = ?2,
                 counterfactual_diff_digest = ?3,
                 audit_event_id = ?4,
                 updated_ns = ?5
             WHERE repro_id = ?6",
            params![
                outcome.as_str(),
                divergence_span_key,
                next_diff.as_ref().map(|b| b.as_slice()),
                event_id.as_bytes().as_slice(),
                now_ns,
                repro_id.as_slice(),
            ],
        )
        .map_err(|e| KernelError::Storage(format!("update incident_reproducers: {e}")))?;

        let ext = TwinExtV1 {
            schema_ver: TWIN_EXT_SCHEMA_VER,
            action: "repro_run".to_owned(),
            repro_id: Some(Uuid::from_bytes(*repro_id).to_string()),
            trace_id: Some(row.trace_id.clone()),
            outcome: Some(outcome.as_str().to_owned()),
            scrub_mode: Some(row.scrub_mode.as_str().to_owned()),
            declassification_receipt_id: None,
            bundle_blake3: Some(lower_hex(&row.bundle_cas_blake3)),
            counterfactual_diff_digest: next_diff.as_ref().map(|d| lower_hex(d)),
            assumption_id: None,
        };
        enqueue_twin_audit_tx(
            &tx,
            event_id,
            AuditCategory::PolicyDecision,
            actor,
            &ext,
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit update_repro tx: {e}")))?;

        row.outcome = outcome;
        row.divergence_span_key = divergence_span_key.map(str::to_owned);
        row.counterfactual_diff_digest = next_diff;
        row.audit_event_id = Some(*event_id.as_bytes());
        row.updated_ns = now_ns;
        Ok(row)
    }

    /// Marks one reproducer as `proof_decayed = 1` and enqueues a `"srx_twin_v1"` tombstone.
    pub fn mark_repro_proof_decayed_and_enqueue_audit(
        &self,
        repro_id: &[u8; 16],
        assumption_id: &str,
        actor: &str,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        require_clean_text("assumption_id", assumption_id)?;
        require_clean_text("actor", actor)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin proof_decayed tx: {e}")))?;
        let trace_id: String = tx
            .query_row(
                "SELECT trace_id FROM incident_reproducers WHERE repro_id = ?1",
                params![repro_id.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("load repro trace_id: {e}")))?
            .ok_or_else(|| KernelError::Storage("incident reproducer not found".to_owned()))?;
        let event_id = Uuid::now_v7();
        tx.execute(
            "UPDATE incident_reproducers
             SET proof_decayed = 1, audit_event_id = ?1, updated_ns = ?2
             WHERE repro_id = ?3",
            params![event_id.as_bytes().as_slice(), now_ns, repro_id.as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("mark proof_decayed: {e}")))?;
        let ext = TwinExtV1 {
            schema_ver: TWIN_EXT_SCHEMA_VER,
            action: "proof_decayed".to_owned(),
            repro_id: Some(Uuid::from_bytes(*repro_id).to_string()),
            trace_id: Some(trace_id),
            outcome: None,
            scrub_mode: None,
            declassification_receipt_id: None,
            bundle_blake3: None,
            counterfactual_diff_digest: None,
            assumption_id: Some(assumption_id.to_owned()),
        };
        enqueue_twin_audit_tx(
            &tx,
            event_id,
            AuditCategory::PolicyDecision,
            actor,
            &ext,
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit proof_decayed tx: {e}")))?;
        Ok(())
    }

    /// Checks that every digest in `corpus_tape_digests` is pinned under `incident_reproducer`
    /// or `shadow_corpus`, then enqueues a `"shadow_replay"` audit row with `counterfactual_diff_digest`.
    pub fn record_shadow_replay_and_enqueue_audit(
        &self,
        corpus_tape_digests: &[[u8; 32]],
        counterfactual_diff_digest: [u8; 32],
        actor: &str,
        now_ns: i64,
    ) -> Result<Uuid, KernelError> {
        require_clean_text("actor", actor)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin shadow_replay tx: {e}")))?;
        for digest in corpus_tape_digests {
            let pinned: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM cas_pins
                     WHERE digest = ?1 AND owner_kind IN (?2, ?3)
                     LIMIT 1",
                    params![
                        digest.as_slice(),
                        REPRO_BUNDLE_CAS_OWNER_KIND,
                        SHADOW_CORPUS_CAS_OWNER_KIND,
                    ],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("check shadow corpus cas_pin: {e}")))?;
            if pinned.is_none() {
                return Err(KernelError::Storage(
                    "shadow corpus tape digest is not pinned in cas_pins".to_owned(),
                ));
            }
        }
        let event_id = Uuid::now_v7();
        let ext = TwinExtV1 {
            schema_ver: TWIN_EXT_SCHEMA_VER,
            action: "shadow_replay".to_owned(),
            repro_id: None,
            trace_id: None,
            outcome: None,
            scrub_mode: None,
            declassification_receipt_id: None,
            bundle_blake3: None,
            counterfactual_diff_digest: Some(lower_hex(&counterfactual_diff_digest)),
            assumption_id: None,
        };
        enqueue_twin_audit_tx(
            &tx,
            event_id,
            AuditCategory::PolicyDecision,
            actor,
            &ext,
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit shadow_replay tx: {e}")))?;
        Ok(event_id)
    }

    /// Pins a stratified Pillar 4 shadow-corpus tape digest in `cas_pins`.
    pub fn pin_shadow_corpus_tape(
        &self,
        digest: [u8; 32],
        owner_id: [u8; 16],
        expires_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(digest, owner_kind, owner_id) DO UPDATE SET pinned_ns = excluded.pinned_ns",
            params![
                digest.as_slice(),
                SHADOW_CORPUS_CAS_OWNER_KIND,
                owner_id.as_slice(),
                expires_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("pin shadow corpus tape: {e}")))?;
        Ok(())
    }

    /// Pins a scrubbed `RFC-C2` runtime twin `CAS` digest (`owner_kind = "runtime_twin"`).
    pub fn pin_runtime_twin_cas(
        &self,
        digest: [u8; 32],
        twin_id: [u8; 16],
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(digest, owner_kind, owner_id) DO UPDATE SET pinned_ns = excluded.pinned_ns",
            params![
                digest.as_slice(),
                CAS_OWNER_RUNTIME_TWIN,
                twin_id.as_slice(),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("pin_runtime_twin_cas: {e}")))?;
        Ok(())
    }

    /// Removes all `cas_pins` entries owned by `twin_id` (`owner_kind = "runtime_twin"`).
    pub fn unpin_runtime_twin_cas(&self, twin_id: [u8; 16]) -> Result<u32, KernelError> {
        let conn = self.lock()?;
        let deleted = conn
            .execute(
                "DELETE FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
                params![CAS_OWNER_RUNTIME_TWIN, twin_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("unpin_runtime_twin_cas: {e}")))?;
        Ok(u32::try_from(deleted).unwrap_or(u32::MAX))
    }

    /// Enqueues a `"srx_twin_v1"` lifecycle audit entry into `audit_outbox`.
    pub fn enqueue_twin_lifecycle_audit(
        &self,
        ext: &TwinExtV1,
        actor: &str,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin twin audit tx: {e}")))?;
        enqueue_twin_audit_tx(
            &tx,
            Uuid::now_v7(),
            AuditCategory::PolicyDecision,
            actor,
            ext,
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit twin audit tx: {e}")))?;
        Ok(())
    }

    /// Enqueues a `"srx_bootstrap_v1"` lifecycle audit entry into `audit_outbox`.
    pub fn enqueue_bootstrap_audit(
        &self,
        ext: &BootstrapExtV1,
        actor: &str,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        require_clean_text("actor", actor)?;
        let payload_jcs = ext.merge_into_ext_jcs("{}")?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin bootstrap audit tx: {e}")))?;
        let event_id = Uuid::now_v7();
        tx.execute(
            "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event_id.as_bytes().as_slice(),
                audit_category_name(AuditCategory::PolicyDecision),
                actor,
                payload_jcs,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("enqueue srx_bootstrap_v1 audit_outbox: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit bootstrap audit tx: {e}")))?;
        Ok(())
    }

    /// Returns `true` when `org_policy_state` marks `'bootstrap:selfhost'` frozen.
    pub fn is_bootstrap_selfhost_frozen(&self) -> Result<bool, KernelError> {
        Ok(self
            .get_org_policy_state(BOOTSTRAP_ORG_SCOPE)?
            .is_some_and(|row| row.freeze_active))
    }

    /// Reaps dead `worktree_leases` rows tagged with `runtime-twin://<twin_id_hex>` and unpins
    /// matching `cas_pins` rows (`owner_kind = "runtime_twin"`).
    pub fn reap_stale_runtime_twin_leases<F>(
        &self,
        now_ns: i64,
        mut live_start_time_ns: F,
    ) -> Result<WorktreeReapReport, KernelError>
    where
        F: FnMut(u32) -> Option<u64>,
    {
        let active = self.list_active_worktree_leases()?;
        let twin_prefix = srx_proto::RUNTIME_TWIN_LEASE_PREFIX;
        let mut report = WorktreeReapReport {
            inspected: 0,
            reaped_lease_ids: Vec::new(),
            reaped_paths: Vec::new(),
        };
        let mut to_reap: Vec<([u8; 16], String, Option<[u8; 16]>)> = Vec::new();
        for lease in active {
            let Some(rest) = lease.worktree_path.strip_prefix(twin_prefix) else {
                continue;
            };
            report.inspected += 1;
            if live_start_time_ns(lease.pid) != Some(lease.start_time_ns) {
                let parsed_twin_id = Uuid::parse_str(rest.split('/').next().unwrap_or(rest))
                    .ok()
                    .map(|u| *u.as_bytes());
                to_reap.push((lease.lease_id, lease.worktree_path, parsed_twin_id));
            }
        }
        if to_reap.is_empty() {
            return Ok(report);
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                KernelError::Storage(format!("begin reap_stale_runtime_twin_leases: {e}"))
            })?;
        for (lease_id, worktree_path, twin_id_opt) in to_reap {
            let updated = tx
                .execute(
                    "UPDATE worktree_leases
                     SET released_ns = ?2
                     WHERE lease_id = ?1 AND released_ns IS NULL",
                    params![lease_id.as_slice(), now_ns],
                )
                .map_err(|e| KernelError::Storage(format!("reap runtime twin lease: {e}")))?;
            if let Some(twin_id) = twin_id_opt {
                tx.execute(
                    "DELETE FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
                    params![CAS_OWNER_RUNTIME_TWIN, twin_id.as_slice()],
                )
                .map_err(|e| KernelError::Storage(format!("unpin stale twin cas: {e}")))?;
            }
            if updated > 0 {
                report.reaped_lease_ids.push(lease_id);
                report.reaped_paths.push(worktree_path);
            }
        }
        tx.commit().map_err(|e| {
            KernelError::Storage(format!("commit reap_stale_runtime_twin_leases: {e}"))
        })?;
        Ok(report)
    }
}

/// Runs the additive `v19 -> v20` migration (Multica v0.19.0 solo workflow parity, `ADR-0044`).
fn apply_v20_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| KernelError::Storage(format!("kernel v19->v20 begin failed: {e}")))?;
    let inner = (|| -> Result<(), KernelError> {
        let live_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if live_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
            )));
        }
        if live_ver == KERNEL_V19_USER_VERSION {
            conn.execute_batch(KERNEL_V20_DDL)
                .map_err(|e| KernelError::Storage(format!("kernel v19->v20 ddl failed: {e}")))?;
            conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V20_USER_VERSION};"))
                .map_err(|e| {
                    KernelError::Storage(format!("kernel v19->v20 set user_version: {e}"))
                })?;
            if let Some(bpath) = backup_path {
                let bstr = bpath.to_string_lossy().into_owned();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                )
                .map_err(|e| KernelError::Storage(format!("store migration backup path: {e}")))?;
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                )
                .map_err(|e| KernelError::Storage(format!("store migration completed_ns: {e}")))?;
            }
        }
        Ok(())
    })();
    match inner {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| KernelError::Storage(format!("kernel v19->v20 commit failed: {e}"))),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Hard cap on active wakeup rules per workspace (`ADR-0044`).
pub const MAX_ACTIVE_WAKEUP_RULES_PER_WORKSPACE: usize = 64;
/// Hard cap on wakeup fires per fixed UTC hour per workspace (`ADR-0044`).
pub const MAX_WAKEUP_FIRES_PER_HOUR: u32 = 20;
/// `schema_meta` key persisting daemon reload generation.
pub const RELOAD_GEN_META_KEY: &str = "srxd.reload_gen";

/// Persisted wakeup rule row (`wakeup_rules`, `KERNEL_V20`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeupRuleRecord {
    pub wakeup_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub task_id: [u8; 16],
    pub trigger_kind: String,
    pub predicate_jcs: String,
    pub max_fires: u32,
    pub cooldown_secs: u32,
    pub deadline_ns: Option<i64>,
    pub enabled: bool,
    pub breaker_paused: bool,
    pub last_eval_ns: i64,
    pub last_decision_code: String,
    pub consecutive_skips: u32,
    pub pass_count: u32,
    pub next_fire_ns: Option<i64>,
    pub created_ns: i64,
}

/// Diagnostic snapshot returned by [`KernelStore::explain_wakeup_rule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeupExplainSnapshot {
    pub last_decision_code: String,
    pub pass_count: u32,
    pub workspace_hour_fires: u32,
    pub breaker_paused: bool,
}

/// Diagnostic snapshot returned by [`KernelStore::explain_local_automation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAutomationExplain {
    pub timezone: Option<String>,
    pub last_scheduled_utc_ns: Option<i64>,
    pub max_usd_per_day_micro_usd: Option<u64>,
    pub paused_reason: Option<String>,
}

/// Batched in-memory skip update flushed to `wakeup_rules`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeupSkipUpdate {
    pub wakeup_id: [u8; 16],
    pub last_eval_ns: i64,
    pub last_decision_code: String,
    pub consecutive_skips: u32,
}

fn utc_hour_bucket(now_ns: i64) -> i64 {
    now_ns.max(0) / 3_600_000_000_000_i64
}

fn validate_wakeup_predicate(
    trigger_kind: &str,
    predicate_jcs: &str,
) -> Result<String, KernelError> {
    if !matches!(trigger_kind, "file_digest" | "task_state") {
        return Err(KernelError::Storage(format!(
            "INVALID_PREDICATE: unknown trigger_kind '{trigger_kind}'"
        )));
    }
    let parsed: SilentCheckPredicate = serde_json::from_str(predicate_jcs)
        .map_err(|e| KernelError::Storage(format!("INVALID_PREDICATE: {e}")))?;
    parsed
        .validate()
        .map_err(|e| KernelError::Storage(format!("INVALID_PREDICATE: {e}")))?;
    if parsed.trigger_kind() != trigger_kind {
        return Err(KernelError::Storage(
            "INVALID_PREDICATE: trigger_kind mismatch".to_owned(),
        ));
    }
    let val = serde_json::to_value(&parsed)
        .map_err(|e| KernelError::Storage(format!("INVALID_PREDICATE: {e}")))?;
    to_jcs(&val)
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn wakeup_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<WakeupRuleRecord> {
    let wid: Vec<u8> = r.get(0)?;
    let ws: Vec<u8> = r.get(1)?;
    let tid: Vec<u8> = r.get(2)?;
    let to_16 = |b: Vec<u8>, col: usize| -> rusqlite::Result<[u8; 16]> {
        b.try_into().map_err(|_| {
            rusqlite::Error::FromSqlConversionFailure(
                col,
                rusqlite::types::Type::Blob,
                "expected 16-byte BLOB".into(),
            )
        })
    };
    Ok(WakeupRuleRecord {
        wakeup_id: to_16(wid, 0)?,
        workspace_id: to_16(ws, 1)?,
        task_id: to_16(tid, 2)?,
        trigger_kind: r.get(3)?,
        predicate_jcs: r.get(4)?,
        max_fires: r.get::<_, i64>(5)?.max(0) as u32,
        cooldown_secs: r.get::<_, i64>(6)?.max(0) as u32,
        deadline_ns: r.get(7)?,
        enabled: r.get::<_, i64>(8)? != 0,
        breaker_paused: r.get::<_, i64>(9)? != 0,
        last_eval_ns: r.get(10)?,
        last_decision_code: r.get(11)?,
        consecutive_skips: r.get::<_, i64>(12)?.max(0) as u32,
        pass_count: r.get::<_, i64>(13)?.max(0) as u32,
        next_fire_ns: r.get(14)?,
        created_ns: r.get(15)?,
    })
}

impl KernelStore {
    /// Inserts or updates a `wakeup_rules` row enforcing caps, predicate validation, and breaker reset rules.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_wakeup_rule(
        &self,
        wakeup_id: [u8; 16],
        workspace_id: [u8; 16],
        task_id: [u8; 16],
        trigger_kind: &str,
        predicate_jcs: &str,
        max_fires: u32,
        cooldown_secs: u32,
        deadline_ns: Option<i64>,
        enabled: bool,
        human_confirmed_reset: bool,
        now_ns: i64,
    ) -> Result<WakeupRuleRecord, KernelError> {
        if cooldown_secs < 15 {
            return Err(KernelError::Storage(
                "INVALID_PREDICATE: cooldown_secs must be >= 15".to_owned(),
            ));
        }
        let canonical_pred = validate_wakeup_predicate(trigger_kind, predicate_jcs)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin wakeup upsert: {e}")))?;

        let existing_breaker: Option<(i64, i64)> = tx
            .query_row(
                "SELECT breaker_paused, enabled FROM wakeup_rules WHERE wakeup_id = ?1",
                params![wakeup_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read existing wakeup: {e}")))?;

        let mut breaker_paused = 0i64;
        if let Some((paused, _was_enabled)) = existing_breaker
            && paused != 0
        {
            if enabled && !human_confirmed_reset {
                return Err(KernelError::Storage("BREAKER_RESET_REQUIRED".to_owned()));
            }
            if !human_confirmed_reset {
                breaker_paused = 1;
            }
        }

        if enabled {
            let active_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM wakeup_rules
                     WHERE workspace_id = ?1 AND enabled = 1 AND wakeup_id != ?2",
                    params![workspace_id.as_slice(), wakeup_id.as_slice()],
                    |r| r.get(0),
                )
                .map_err(|e| KernelError::Storage(format!("count active wakeups: {e}")))?;
            if active_count as usize >= MAX_ACTIVE_WAKEUP_RULES_PER_WORKSPACE {
                return Err(KernelError::Storage("RULE_CAP_EXCEEDED".to_owned()));
            }
        }

        let reset_pass = existing_breaker.is_some_and(|(p, _)| p != 0 && human_confirmed_reset);
        tx.execute(
            "INSERT INTO wakeup_rules (
                wakeup_id, workspace_id, task_id, trigger_kind, predicate_jcs, max_fires,
                cooldown_secs, deadline_ns, enabled, breaker_paused, last_eval_ns,
                last_decision_code, consecutive_skips, pass_count, next_fire_ns, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0, 'NeverRun', 0, 0, NULL, ?10)
             ON CONFLICT(wakeup_id) DO UPDATE SET
                workspace_id = excluded.workspace_id,
                task_id = excluded.task_id,
                trigger_kind = excluded.trigger_kind,
                predicate_jcs = excluded.predicate_jcs,
                max_fires = excluded.max_fires,
                cooldown_secs = excluded.cooldown_secs,
                deadline_ns = excluded.deadline_ns,
                enabled = excluded.enabled,
                breaker_paused = ?11,
                pass_count = CASE WHEN ?12 = 1 THEN 0 ELSE wakeup_rules.pass_count END,
                last_decision_code = CASE WHEN ?12 = 1 THEN 'NeverRun' ELSE wakeup_rules.last_decision_code END",
            params![
                wakeup_id.as_slice(),
                workspace_id.as_slice(),
                task_id.as_slice(),
                trigger_kind,
                canonical_pred,
                i64::from(max_fires),
                i64::from(cooldown_secs),
                deadline_ns,
                i64::from(enabled),
                now_ns,
                breaker_paused,
                i64::from(reset_pass),
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_wakeup_rule failed: {e}")))?;

        let rec = tx
            .query_row(
                "SELECT wakeup_id, workspace_id, task_id, trigger_kind, predicate_jcs, max_fires,
                        cooldown_secs, deadline_ns, enabled, breaker_paused, last_eval_ns,
                        last_decision_code, consecutive_skips, pass_count, next_fire_ns, created_ns
                 FROM wakeup_rules WHERE wakeup_id = ?1",
                params![wakeup_id.as_slice()],
                wakeup_from_row,
            )
            .map_err(|e| KernelError::Storage(format!("reload wakeup rule: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit wakeup upsert: {e}")))?;
        Ok(rec)
    }

    /// Lists all wakeup rules belonging to `workspace_id`.
    pub fn list_wakeup_rules(
        &self,
        workspace_id: [u8; 16],
    ) -> Result<Vec<WakeupRuleRecord>, KernelError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT wakeup_id, workspace_id, task_id, trigger_kind, predicate_jcs, max_fires,
                        cooldown_secs, deadline_ns, enabled, breaker_paused, last_eval_ns,
                        last_decision_code, consecutive_skips, pass_count, next_fire_ns, created_ns
                 FROM wakeup_rules WHERE workspace_id = ?1 ORDER BY created_ns ASC, wakeup_id ASC",
            )
            .map_err(|e| KernelError::Storage(format!("prepare list_wakeup_rules: {e}")))?;
        let rows = stmt
            .query_map(params![workspace_id.as_slice()], wakeup_from_row)
            .map_err(|e| KernelError::Storage(format!("query list_wakeup_rules: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| KernelError::Storage(format!("row wakeup_rules: {e}")))?);
        }
        Ok(out)
    }

    /// Reads one wakeup rule by ID.
    pub fn get_wakeup_rule(
        &self,
        wakeup_id: [u8; 16],
    ) -> Result<Option<WakeupRuleRecord>, KernelError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT wakeup_id, workspace_id, task_id, trigger_kind, predicate_jcs, max_fires,
                    cooldown_secs, deadline_ns, enabled, breaker_paused, last_eval_ns,
                    last_decision_code, consecutive_skips, pass_count, next_fire_ns, created_ns
             FROM wakeup_rules WHERE wakeup_id = ?1",
            params![wakeup_id.as_slice()],
            wakeup_from_row,
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get_wakeup_rule: {e}")))
    }

    /// Deletes one wakeup rule without deleting `wakeup_windows` hourly counters.
    pub fn delete_wakeup_rule(&self, wakeup_id: [u8; 16]) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "DELETE FROM wakeup_rules WHERE wakeup_id = ?1",
                params![wakeup_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("delete_wakeup_rule: {e}")))?;
        Ok(changed > 0)
    }

    /// Returns diagnostic fields and current UTC hour fire count for one wakeup rule.
    pub fn explain_wakeup_rule(
        &self,
        wakeup_id: [u8; 16],
        now_ns: i64,
    ) -> Result<Option<WakeupExplainSnapshot>, KernelError> {
        let conn = self.lock()?;
        let row: Option<(Vec<u8>, String, i64, i64)> = conn
            .query_row(
                "SELECT workspace_id, last_decision_code, pass_count, breaker_paused
                 FROM wakeup_rules WHERE wakeup_id = ?1",
                params![wakeup_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("explain_wakeup_rule: {e}")))?;
        let Some((ws, last_decision_code, pass_count, breaker_paused)) = row else {
            return Ok(None);
        };
        let bucket = utc_hour_bucket(now_ns);
        let fires: i64 = conn
            .query_row(
                "SELECT fire_count FROM wakeup_windows WHERE workspace_id = ?1 AND hour_bucket_utc = ?2",
                params![ws.as_slice(), bucket],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read wakeup_windows: {e}")))?
            .unwrap_or(0);
        Ok(Some(WakeupExplainSnapshot {
            last_decision_code,
            pass_count: pass_count.max(0) as u32,
            workspace_hour_fires: fires.max(0) as u32,
            breaker_paused: breaker_paused != 0,
        }))
    }

    /// Atomically evaluates cooldown, deadline, breaker, `max_fires`, and workspace hourly cap (`<= 20/h`),
    /// returning the decision code (`"Fired"` when admitted).
    pub fn try_fire_wakeup_rule(
        &self,
        wakeup_id: [u8; 16],
        now_ns: i64,
    ) -> Result<String, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin try_fire_wakeup_rule: {e}")))?;
        let rule = tx
            .query_row(
                "SELECT wakeup_id, workspace_id, task_id, trigger_kind, predicate_jcs, max_fires,
                        cooldown_secs, deadline_ns, enabled, breaker_paused, last_eval_ns,
                        last_decision_code, consecutive_skips, pass_count, next_fire_ns, created_ns
                 FROM wakeup_rules WHERE wakeup_id = ?1",
                params![wakeup_id.as_slice()],
                wakeup_from_row,
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("load wakeup rule: {e}")))?
            .ok_or_else(|| KernelError::Storage("NOT_FOUND".to_owned()))?;

        let decision = if !rule.enabled || rule.max_fires == 0 {
            "Disabled"
        } else if rule.breaker_paused {
            "BreakerPaused"
        } else if rule.deadline_ns.is_some_and(|d| now_ns > d) {
            "DeadlinePassed"
        } else if rule.next_fire_ns.is_some_and(|n| now_ns < n) {
            "Cooldown"
        } else if rule.pass_count >= rule.max_fires {
            "CapExceeded"
        } else {
            let bucket = utc_hour_bucket(now_ns);
            let hour_fires: i64 = tx
                .query_row(
                    "SELECT fire_count FROM wakeup_windows WHERE workspace_id = ?1 AND hour_bucket_utc = ?2",
                    params![rule.workspace_id.as_slice(), bucket],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read hour bucket: {e}")))?
                .unwrap_or(0);
            if hour_fires as u32 >= MAX_WAKEUP_FIRES_PER_HOUR {
                "CapExceeded"
            } else {
                tx.execute(
                    "INSERT INTO wakeup_windows (workspace_id, hour_bucket_utc, fire_count, updated_ns)
                     VALUES (?1, ?2, 1, ?3)
                     ON CONFLICT(workspace_id, hour_bucket_utc) DO UPDATE SET
                        fire_count = wakeup_windows.fire_count + 1,
                        updated_ns = excluded.updated_ns",
                    params![rule.workspace_id.as_slice(), bucket, now_ns],
                )
                .map_err(|e| KernelError::Storage(format!("inc wakeup_windows: {e}")))?;
                let next_fire = now_ns
                    .saturating_add(i64::from(rule.cooldown_secs).saturating_mul(1_000_000_000));
                tx.execute(
                    "UPDATE wakeup_rules
                     SET last_eval_ns = ?1, last_decision_code = 'Fired', consecutive_skips = 0,
                         pass_count = pass_count + 1, next_fire_ns = ?2
                     WHERE wakeup_id = ?3",
                    params![now_ns, next_fire, wakeup_id.as_slice()],
                )
                .map_err(|e| KernelError::Storage(format!("update fired wakeup: {e}")))?;
                tx.commit()
                    .map_err(|e| KernelError::Storage(format!("commit fired wakeup: {e}")))?;
                return Ok("Fired".to_owned());
            }
        };

        tx.execute(
            "UPDATE wakeup_rules SET last_eval_ns = ?1, last_decision_code = ?2 WHERE wakeup_id = ?3",
            params![now_ns, decision, wakeup_id.as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("update wakeup decision: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit wakeup decision: {e}")))?;
        Ok(decision.to_owned())
    }

    /// Pauses a wakeup rule when its 3-pass breaker trips (`pass_count >= 3`).
    pub fn record_wakeup_breaker_pause(
        &self,
        wakeup_id: [u8; 16],
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE wakeup_rules
                 SET breaker_paused = 1, last_eval_ns = ?1, last_decision_code = 'BreakerPaused'
                 WHERE wakeup_id = ?2 AND pass_count >= 3",
                params![now_ns, wakeup_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("record_wakeup_breaker_pause: {e}")))?;
        Ok(changed > 0)
    }

    /// Flushes a batch of in-memory skip counters to `wakeup_rules`.
    pub fn flush_wakeup_skip_batch(
        &self,
        batch: &[WakeupSkipUpdate],
    ) -> Result<usize, KernelError> {
        if batch.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("begin flush_wakeup_skip_batch: {e}")))?;
        let mut updated = 0usize;
        for item in batch {
            updated += tx
                .execute(
                    "UPDATE wakeup_rules
                     SET last_eval_ns = ?1, last_decision_code = ?2, consecutive_skips = ?3
                     WHERE wakeup_id = ?4",
                    params![
                        item.last_eval_ns,
                        item.last_decision_code,
                        i64::from(item.consecutive_skips),
                        item.wakeup_id.as_slice(),
                    ],
                )
                .map_err(|e| KernelError::Storage(format!("flush wakeup skip row: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit flush_wakeup_skip_batch: {e}")))?;
        Ok(updated)
    }

    /// Reads the active [`StepFenceState`] for `task_id` from `plan_exec_links`.
    pub fn get_step_fence(&self, task_id: [u8; 16]) -> Result<Option<StepFenceState>, KernelError> {
        let conn = self.lock()?;
        let row: Option<(i64, Option<String>, Option<Vec<u8>>)> = conn
            .query_row(
                "SELECT step_seq, expected_step, state_blake3
                 FROM plan_exec_links
                 WHERE task_id = ?1 AND link_state = 'Active'",
                params![task_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_step_fence: {e}")))?;
        let Some((seq, expected_step, digest)) = row else {
            return Ok(None);
        };
        let state_blake3 =
            match digest {
                Some(bytes) => Some(bytes.try_into().map_err(|_| {
                    KernelError::Storage("state_blake3 must be 32 bytes".to_owned())
                })?),
                None => None,
            };
        Ok(Some(StepFenceState {
            step_seq: seq.max(0) as u64,
            expected_step,
            state_blake3,
        }))
    }

    /// Verifies optional client Step Fence expectations against the active `plan_exec_links` row.
    pub fn verify_step_fence(
        &self,
        task_id: [u8; 16],
        expected_step_seq: Option<u64>,
        expected_step: Option<&str>,
        expected_state_blake3: Option<&str>,
    ) -> Result<(), KernelError> {
        if expected_step_seq.is_none() && expected_step.is_none() && expected_state_blake3.is_none()
        {
            return Ok(());
        }
        let Some(current) = self.get_step_fence(task_id)? else {
            return Ok(());
        };
        let current_hex = current.state_blake3.as_ref().map(|d| hex_encode_lower(d));
        let seq_ok = expected_step_seq.is_none_or(|e| e == current.step_seq);
        let step_ok = expected_step.is_none_or(|e| current.expected_step.as_deref() == Some(e));
        let hash_ok = expected_state_blake3.is_none_or(|e| current_hex.as_deref() == Some(e));
        if seq_ok && step_ok && hash_ok {
            return Ok(());
        }
        Err(KernelError::WorkflowStepMoved {
            task_id: Uuid::from_bytes(task_id).to_string(),
            current_step_seq: current.step_seq,
            current_step: current.expected_step,
            current_state_blake3_hex: current_hex,
        })
    }

    /// Advances the active `plan_exec_links` Step Fence for `task_id` and recomputes `state_blake3`.
    pub fn advance_step_fence(
        &self,
        task_id: [u8; 16],
        next_step: Option<&str>,
        task_status: &str,
    ) -> Result<StepFenceState, KernelError> {
        if let Some(s) = next_step {
            validate_clean_field("expected_step", s, 256)?;
        }
        validate_clean_field("task_status", task_status, 64)?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin advance_step_fence: {e}")))?;
        let current_seq: i64 = tx
            .query_row(
                "SELECT step_seq FROM plan_exec_links WHERE task_id = ?1 AND link_state = 'Active'",
                params![task_id.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read step_seq: {e}")))?
            .ok_or_else(|| KernelError::Storage("NOT_FOUND".to_owned()))?;
        let next_seq = current_seq.saturating_add(1).max(0) as u64;
        let digest = compute_step_fence_blake3(&task_id, next_seq, next_step, task_status);
        tx.execute(
            "UPDATE plan_exec_links
             SET step_seq = ?1, expected_step = ?2, state_blake3 = ?3
             WHERE task_id = ?4 AND link_state = 'Active'",
            params![
                next_seq as i64,
                next_step,
                digest.as_slice(),
                task_id.as_slice()
            ],
        )
        .map_err(|e| KernelError::Storage(format!("update step fence: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit advance_step_fence: {e}")))?;
        Ok(StepFenceState {
            step_seq: next_seq,
            expected_step: next_step.map(str::to_owned),
            state_blake3: Some(digest),
        })
    }

    /// Updates `last_scheduled_utc_ns` for one local automation.
    pub fn record_local_automation_scheduled(
        &self,
        automation_id: [u8; 16],
        scheduled_utc_ns: i64,
    ) -> Result<usize, KernelError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE local_automations SET last_scheduled_utc_ns = ?1 WHERE automation_id = ?2",
            params![scheduled_utc_ns, automation_id.as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("record_local_automation_scheduled: {e}")))
    }

    /// Enqueues one `Draft` cron tick into `inbox_events` (`source='LocalTimer'`, `disposition='AwaitingApproval'`)
    /// without dispatching live execution (`inv-3e`).
    pub fn enqueue_draft_cron_tick(
        &self,
        automation_id: [u8; 16],
        idempotency_key: [u8; 16],
        scheduled_utc_ns: i64,
        ttl_ns: i64,
    ) -> Result<bool, KernelError> {
        use sha2::{Digest, Sha256};

        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin enqueue_draft_cron_tick: {e}")))?;
        let prompt: Option<String> = tx
            .query_row(
                "SELECT prompt_text FROM local_automations WHERE automation_id = ?1",
                params![automation_id.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("load automation for draft tick: {e}")))?;
        let Some(prompt_text) = prompt else {
            return Err(KernelError::Storage("NOT_FOUND".to_owned()));
        };
        let digest = Sha256::digest(prompt_text.as_bytes());
        let event_id = Uuid::now_v7();
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO inbox_events (
                    event_id, idempotency_key, source, sender_id, tainted_external,
                    payload_sha256, payload_ref, disposition, expires_ns, received_ns
                 ) VALUES (?1, ?2, 'LocalTimer', ?3, 0, ?4, ?5, 'AwaitingApproval', ?6, ?7)",
                params![
                    event_id.as_bytes().as_slice(),
                    idempotency_key.as_slice(),
                    format!("automation:{}", hex_encode_lower(&automation_id)),
                    digest.as_slice(),
                    format!("draft:automation:{}", hex_encode_lower(&automation_id)),
                    scheduled_utc_ns.saturating_add(ttl_ns.max(1)),
                    scheduled_utc_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("insert draft inbox_event: {e}")))?;
        tx.execute(
            "UPDATE local_automations SET last_scheduled_utc_ns = ?1 WHERE automation_id = ?2",
            params![scheduled_utc_ns, automation_id.as_slice()],
        )
        .map_err(|e| KernelError::Storage(format!("update last_scheduled_utc_ns: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit enqueue_draft_cron_tick: {e}")))?;
        Ok(inserted > 0)
    }

    /// Explains one local automation's timezone, schedule cursor, budget cap, and pause reason.
    pub fn explain_local_automation(
        &self,
        automation_id: [u8; 16],
    ) -> Result<Option<LocalAutomationExplain>, KernelError> {
        let Some(rec) = self.get_local_automation(automation_id)? else {
            return Ok(None);
        };
        let paused_reason = match rec.timezone.as_deref() {
            None | Some("") | Some("UTC") => None,
            Some(tz) if is_fixed_utc_offset_tz(tz) => None,
            Some(named) => Some(format!(
                "unsupported named IANA timezone '{named}' (only UTC and ±HH:MM supported in v0.1.0)"
            )),
        };
        Ok(Some(LocalAutomationExplain {
            timezone: rec.timezone,
            last_scheduled_utc_ns: rec.last_scheduled_utc_ns,
            max_usd_per_day_micro_usd: rec.max_usd_per_day_micro_usd.map(|v| v.max(0) as u64),
            paused_reason,
        }))
    }

    /// Reads the persisted daemon reload generation from `schema_meta`.
    pub fn read_reload_gen(&self) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = ?1",
                params![RELOAD_GEN_META_KEY],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read_reload_gen: {e}")))?;
        Ok(val.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0))
    }

    /// Atomically increments and returns the persisted daemon reload generation in `schema_meta`.
    pub fn increment_reload_gen(&self) -> Result<u64, KernelError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin increment_reload_gen: {e}")))?;
        let current: u64 = tx
            .query_row(
                "SELECT value FROM schema_meta WHERE key = ?1",
                params![RELOAD_GEN_META_KEY],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read reload_gen: {e}")))?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let next = current.saturating_add(1);
        tx.execute(
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
            params![RELOAD_GEN_META_KEY, next.to_string()],
        )
        .map_err(|e| KernelError::Storage(format!("write reload_gen: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit increment_reload_gen: {e}")))?;
        Ok(next)
    }
}

/// Returns `true` when `tz` is a strict `±HH:MM` fixed UTC offset (`-12:00..=+14:00`).
pub fn is_fixed_utc_offset_tz(tz: &str) -> bool {
    let bytes = tz.as_bytes();
    if bytes.len() != 6 || !matches!(bytes[0], b'+' | b'-') || bytes[3] != b':' {
        return false;
    }
    if !bytes[1].is_ascii_digit()
        || !bytes[2].is_ascii_digit()
        || !bytes[4].is_ascii_digit()
        || !bytes[5].is_ascii_digit()
    {
        return false;
    }
    let hh = (bytes[1] - b'0') * 10 + (bytes[2] - b'0');
    let mm = (bytes[4] - b'0') * 10 + (bytes[5] - b'0');
    if mm >= 60 {
        return false;
    }
    if bytes[0] == b'+' {
        hh < 14 || (hh == 14 && mm == 0)
    } else {
        hh < 12 || (hh == 12 && mm == 0)
    }
}

/// Aggregated rows returned by [`KernelStore::query_havo_summary`] (`RFC-H1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HavoSummaryRows {
    /// Per-`(task_id, change_id)` summed `(active_review_ms, prompt_interrupts)` excluding
    /// `WebZeroJs` and `p0_p1_escape = 1` rows.
    pub measured_groups: Vec<(u64, u64)>,
    pub measured_non_web_events: u64,
    pub total_non_web_events: u64,
    pub web_zero_js_count: u64,
    pub policy_approvals_shown: u64,
    pub p0_p1_escapes: u64,
    pub truncated: bool,
}

fn taste_org_scope(repo_root_hash: &[u8; 32]) -> String {
    format!("taste:{}", hex_lower(repo_root_hash))
}

fn validate_taste_decision_key(raw: &str) -> Result<(), KernelError> {
    if raw.is_empty() || raw.len() > MAX_TASTE_KEY_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "decision_key must be 1..={MAX_TASTE_KEY_BYTES} bytes"
        )));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'_' | b'-'))
    {
        return Err(KernelError::InvalidInput(
            "decision_key must use ASCII [a-z0-9:_-]".to_owned(),
        ));
    }
    Ok(())
}

fn canonicalize_taste_default_value(raw: &str) -> Result<String, KernelError> {
    if raw.contains('\n') || raw.contains('\r') || raw.contains("<!--") || raw.contains("-->") {
        return Err(KernelError::InvalidInput(
            "default_value contains forbidden newline or HTML comment delimiters".to_owned(),
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c) || is_bidi_override(c))
    {
        return Err(KernelError::InvalidInput(
            "default_value contains forbidden control, invisible, or BiDi characters".to_owned(),
        ));
    }
    let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    let mut collapsed = String::with_capacity(trimmed.len());
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(ch);
            prev_space = false;
        }
    }
    if collapsed.is_empty() || collapsed.len() > MAX_TASTE_VALUE_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "default_value must be 1..={MAX_TASTE_VALUE_BYTES} bytes"
        )));
    }
    if !LinearSecretMatcher::new()
        .find_matches(collapsed.as_bytes())
        .is_empty()
    {
        return Err(KernelError::InvalidInput(
            "default_value rejected by secret matcher".to_owned(),
        ));
    }
    Ok(collapsed)
}

fn havo_checked_i64(field: &str, value: u64) -> Result<i64, KernelError> {
    i64::try_from(value).map_err(|_| KernelError::InvalidInput(format!("{field} exceeds i64::MAX")))
}

fn enqueue_havo_audit_tx(
    tx: &rusqlite::Transaction<'_>,
    category: AuditCategory,
    actor: &str,
    ext: &HavoExtV1,
    now_ns: i64,
) -> Result<[u8; 16], KernelError> {
    let payload_jcs = ext.merge_into_ext_jcs("{}")?;
    let event_id = Uuid::now_v7();
    tx.execute(
        "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            event_id.as_bytes().as_slice(),
            audit_category_name(category),
            actor,
            payload_jcs,
            now_ns,
        ],
    )
    .map_err(|e| KernelError::Storage(format!("enqueue havo audit_outbox: {e}")))?;
    Ok(*event_id.as_bytes())
}

/// Confirms the tables that a migration step must create are present, by name.
///
/// An unknown extra table no longer stops an update, because this check looks for the
/// required tables by name and does not compare the total table count (#2171).
fn require_migration_tables(
    conn: &Connection,
    step: &str,
    tables: &[&str],
) -> Result<(), KernelError> {
    for name in tables {
        let present: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![name],
                |row| row.get(0),
            )
            .map_err(|e| {
                KernelError::Storage(format!("{step} table check for {name} failed: {e}"))
            })?;
        if present == 0 {
            return Err(KernelError::Storage(format!(
                "{step} did not create the expected table {name}"
            )));
        }
    }
    Ok(())
}

/// Runs the additive `v20 -> v21` migration (`RFC-H1`, `design/attention.md`).
fn apply_v21_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| KernelError::Storage(format!("kernel v20->v21 begin failed: {e}")))?;
    let inner = (|| -> Result<(), KernelError> {
        let live_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if live_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
            )));
        }
        if live_ver == KERNEL_V20_USER_VERSION {
            conn.execute_batch(KERNEL_V21_DDL)
                .map_err(|e| KernelError::Storage(format!("kernel v20->v21 ddl failed: {e}")))?;
            conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V21_USER_VERSION};"))
                .map_err(|e| {
                    KernelError::Storage(format!("kernel v20->v21 set user_version: {e}"))
                })?;
            require_migration_tables(
                conn,
                "kernel v20->v21",
                &[
                    "havo_attention_rollups",
                    "taste_priors",
                    "taste_event_dedup",
                ],
            )?;
            if let Some(bpath) = backup_path {
                let bstr = bpath.to_string_lossy().into_owned();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                )
                .map_err(|e| KernelError::Storage(format!("store migration backup path: {e}")))?;
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                )
                .map_err(|e| KernelError::Storage(format!("store migration completed_ns: {e}")))?;
            }
        }
        Ok(())
    })();
    match inner {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| KernelError::Storage(format!("kernel v20->v21 commit failed: {e}"))),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Runs the additive `v21 -> v22` migration (`scheduled_grants`, `ADR-0046`).
fn apply_v22_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| KernelError::Storage(format!("kernel v21->v22 begin failed: {e}")))?;
    let inner = (|| -> Result<(), KernelError> {
        let live_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if live_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
            )));
        }
        if live_ver == KERNEL_V21_USER_VERSION {
            conn.execute_batch(KERNEL_V22_DDL)
                .map_err(|e| KernelError::Storage(format!("kernel v21->v22 ddl failed: {e}")))?;
            conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V22_USER_VERSION};"))
                .map_err(|e| {
                    KernelError::Storage(format!("kernel v21->v22 set user_version: {e}"))
                })?;
            require_migration_tables(conn, "kernel v21->v22", &["scheduled_grants"])?;
            if let Some(bpath) = backup_path {
                let bstr = bpath.to_string_lossy().into_owned();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                )
                .map_err(|e| KernelError::Storage(format!("store migration backup path: {e}")))?;
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                )
                .map_err(|e| KernelError::Storage(format!("store migration completed_ns: {e}")))?;
            }
        }
        Ok(())
    })();
    match inner {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| KernelError::Storage(format!("kernel v21->v22 commit failed: {e}"))),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// `schema_meta` key tracking the monotonic workspace/global grant revocation epoch floor (`ADR-0046`).
pub const GRANT_REVOCATION_EPOCH_META_KEY: &str = "srx.grant_revocation_epoch";

/// UTC day duration in nanoseconds used for daily scheduled grant caps (`ADR-0046`).
const NS_PER_UTC_DAY: i64 = 86_400_000_000_000;

/// Result of an atomic `reserve_scheduled_grant` call (`KERNEL_V23`, `ADR-0046`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantReserveOutcome {
    pub leg_id: String,
    pub granted: bool,
    pub runs_used: u64,
    pub day_utc: u64,
    pub revocation_epoch: u64,
}

/// Runs the `v22 -> v23` migration (`scheduled_grant_daily_spend`, monotonic trigger,
/// additive `scheduled_grants` columns, and `spend_reservations` table-swap).
fn apply_v23_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(|e| KernelError::Storage(format!("kernel v22->v23 fk off failed: {e}")))?;
    let tx_res = (|| -> Result<(), KernelError> {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| KernelError::Storage(format!("kernel v22->v23 begin failed: {e}")))?;
        let inner = (|| -> Result<(), KernelError> {
            let live_ver: u32 = conn
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
            if live_ver > KERNEL_SCHEMA_VERSION {
                return Err(KernelError::Storage(format!(
                    "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
                )));
            }
            if live_ver == KERNEL_V22_USER_VERSION {
                conn.execute_batch(KERNEL_V23_DDL).map_err(|e| {
                    KernelError::Storage(format!("kernel v22->v23 ddl failed: {e}"))
                })?;
                conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V23_USER_VERSION};"))
                    .map_err(|e| {
                        KernelError::Storage(format!("kernel v22->v23 set user_version: {e}"))
                    })?;
                require_migration_tables(
                    conn,
                    "kernel v22->v23",
                    &["scheduled_grant_daily_spend", "spend_reservations"],
                )?;
                if let Some(bpath) = backup_path {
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
        match inner {
            Ok(()) => conn
                .execute_batch("COMMIT;")
                .map_err(|e| KernelError::Storage(format!("kernel v22->v23 commit failed: {e}"))),
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })();
    let fk_res = conn
        .execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(|e| KernelError::Storage(format!("kernel v22->v23 fk on failed: {e}")));
    tx_res?;
    fk_res
}

/// Runs the `v23 -> v24` additive migration (`speculative_prebuilds`, `RFC-H1B`).
fn apply_v24_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| KernelError::Storage(format!("kernel v23->v24 begin failed: {e}")))?;
    let inner = (|| -> Result<(), KernelError> {
        let live_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if live_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
            )));
        }
        if live_ver == KERNEL_V23_USER_VERSION {
            conn.execute_batch(KERNEL_V24_DDL)
                .map_err(|e| KernelError::Storage(format!("kernel v23->v24 ddl failed: {e}")))?;
            conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V24_USER_VERSION};"))
                .map_err(|e| {
                    KernelError::Storage(format!("kernel v23->v24 set user_version: {e}"))
                })?;
            require_migration_tables(conn, "kernel v23->v24", &["speculative_prebuilds"])?;
            if let Some(bpath) = backup_path {
                let bstr = bpath.to_string_lossy().into_owned();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                )
                .map_err(|e| KernelError::Storage(format!("store migration backup path: {e}")))?;
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                )
                .map_err(|e| KernelError::Storage(format!("store migration completed_ns: {e}")))?;
            }
        }
        Ok(())
    })();
    match inner {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| KernelError::Storage(format!("kernel v23->v24 commit failed: {e}"))),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Runs the `v24 -> v25` additive migration (`checker_library_stats`, `symbol_edit_leases`, `RFC-H1C`).
fn apply_v25_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| KernelError::Storage(format!("kernel v24->v25 begin failed: {e}")))?;
    let inner = (|| -> Result<(), KernelError> {
        let live_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if live_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
            )));
        }
        if live_ver == KERNEL_V24_USER_VERSION {
            conn.execute_batch(KERNEL_V25_DDL)
                .map_err(|e| KernelError::Storage(format!("kernel v24->v25 ddl failed: {e}")))?;
            conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V25_USER_VERSION};"))
                .map_err(|e| {
                    KernelError::Storage(format!("kernel v24->v25 set user_version: {e}"))
                })?;
            require_migration_tables(
                conn,
                "kernel v24->v25",
                &["checker_library_stats", "symbol_edit_leases"],
            )?;
            if let Some(bpath) = backup_path {
                let bstr = bpath.to_string_lossy().into_owned();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                )
                .map_err(|e| KernelError::Storage(format!("store migration backup path: {e}")))?;
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                )
                .map_err(|e| KernelError::Storage(format!("store migration completed_ns: {e}")))?;
            }
        }
        Ok(())
    })();
    match inner {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| KernelError::Storage(format!("kernel v24->v25 commit failed: {e}"))),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Runs the `v25 -> v26` additive migration (`delegated_envelopes`, `ratification_proposals`, `a2a_contract_negotiations`, `RFC-H2`).
fn apply_v26_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| KernelError::Storage(format!("kernel v25->v26 begin failed: {e}")))?;
    let inner = (|| -> Result<(), KernelError> {
        let live_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if live_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
            )));
        }
        if live_ver == KERNEL_V25_USER_VERSION {
            conn.execute_batch(KERNEL_V26_DDL)
                .map_err(|e| KernelError::Storage(format!("kernel v25->v26 ddl failed: {e}")))?;
            conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V26_USER_VERSION};"))
                .map_err(|e| {
                    KernelError::Storage(format!("kernel v25->v26 set user_version: {e}"))
                })?;
            require_migration_tables(
                conn,
                "kernel v25->v26",
                &[
                    "delegated_envelopes",
                    "ratification_proposals",
                    "a2a_contract_negotiations",
                ],
            )?;
            if let Some(bpath) = backup_path {
                let bstr = bpath.to_string_lossy().into_owned();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                )
                .map_err(|e| KernelError::Storage(format!("store migration backup path: {e}")))?;
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                )
                .map_err(|e| KernelError::Storage(format!("store migration completed_ns: {e}")))?;
            }
        }
        Ok(())
    })();
    match inner {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| KernelError::Storage(format!("kernel v25->v26 commit failed: {e}"))),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Runs the `v26 -> v27` additive migration (`lora_adapters`, `evolution_candidates`, `search_value_budgets`, `RFC-H3`).
fn apply_v27_migration(
    conn: &Connection,
    backup_path: Option<&Path>,
    now_ns: i64,
) -> Result<(), KernelError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| KernelError::Storage(format!("kernel v26->v27 begin failed: {e}")))?;
    let inner = (|| -> Result<(), KernelError> {
        let live_ver: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| KernelError::Storage(format!("read user_version failed: {e}")))?;
        if live_ver > KERNEL_SCHEMA_VERSION {
            return Err(KernelError::Storage(format!(
                "unsupported future user_version {live_ver} (max {KERNEL_SCHEMA_VERSION})"
            )));
        }
        if live_ver == KERNEL_V26_USER_VERSION {
            conn.execute_batch(KERNEL_V27_DDL)
                .map_err(|e| KernelError::Storage(format!("kernel v26->v27 ddl failed: {e}")))?;
            conn.execute_batch(&format!("PRAGMA user_version = {KERNEL_V27_USER_VERSION};"))
                .map_err(|e| {
                    KernelError::Storage(format!("kernel v26->v27 set user_version: {e}"))
                })?;
            require_migration_tables(
                conn,
                "kernel v26->v27",
                &[
                    "lora_adapters",
                    "evolution_candidates",
                    "search_value_budgets",
                ],
            )?;
            if let Some(bpath) = backup_path {
                let bstr = bpath.to_string_lossy().into_owned();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_BACKUP_PATH_KEY, bstr],
                )
                .map_err(|e| KernelError::Storage(format!("store migration backup path: {e}")))?;
                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                    params![MIGRATION_COMPLETED_NS_KEY, now_ns.to_string()],
                )
                .map_err(|e| KernelError::Storage(format!("store migration completed_ns: {e}")))?;
            }
        }
        Ok(())
    })();
    match inner {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| KernelError::Storage(format!("kernel v26->v27 commit failed: {e}"))),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Persisted `scheduled_grants` row (`KERNEL_V22_DDL`, `ADR-0046`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledGrantRow {
    pub grant_id: [u8; 16],
    pub automation_id: [u8; 16],
    pub workspace_id: [u8; 16],
    pub dep_class: srx_proto::ScheduledGrantDepClass,
    pub repo_head_oid: Vec<u8>,
    pub allow_head_drift: bool,
    pub prompt_blake3: [u8; 32],
    pub allowed_tools_blake3: [u8; 32],
    pub issuer_pubkey: [u8; 32],
    pub signature: Vec<u8>,
    pub revocation_epoch: u64,
    pub revoked_ns: Option<i64>,
    pub max_runs: u64,
    pub runs_used: u64,
    pub max_usd_per_day_micro_usd: u64,
    pub max_usd_total_micro_usd: u64,
    pub spent_micro_usd: u64,
    pub sandbox_tier: srx_proto::SandboxTier,
    pub egress_tier: srx_proto::EgressTier,
    pub not_before_ns: i64,
    pub expires_ns: i64,
    pub created_ns: i64,
}

fn sandbox_tier_label(tier: srx_proto::SandboxTier) -> &'static str {
    match tier {
        srx_proto::SandboxTier::Tier1MicroVm => "Tier1MicroVm",
        srx_proto::SandboxTier::Tier2OsSandbox => "Tier2OsSandbox",
        srx_proto::SandboxTier::Tier3WorktreeOnly => "Tier3WorktreeOnly",
    }
}

fn parse_sandbox_tier_label(raw: &str) -> rusqlite::Result<srx_proto::SandboxTier> {
    match raw {
        "Tier1MicroVm" => Ok(srx_proto::SandboxTier::Tier1MicroVm),
        "Tier2OsSandbox" => Ok(srx_proto::SandboxTier::Tier2OsSandbox),
        "Tier3WorktreeOnly" => Ok(srx_proto::SandboxTier::Tier3WorktreeOnly),
        _ => Err(rusqlite::Error::InvalidColumnType(
            17,
            "sandbox_tier".to_owned(),
            rusqlite::types::Type::Text,
        )),
    }
}

fn egress_tier_label(tier: srx_proto::EgressTier) -> &'static str {
    match tier {
        srx_proto::EgressTier::AirgapLocal => "AirgapLocal",
        srx_proto::EgressTier::LanVpnMesh => "LanVpnMesh",
        srx_proto::EgressTier::InternetRelay => "InternetRelay",
    }
}

fn parse_egress_tier_label(raw: &str) -> rusqlite::Result<srx_proto::EgressTier> {
    match raw {
        "AirgapLocal" => Ok(srx_proto::EgressTier::AirgapLocal),
        "LanVpnMesh" => Ok(srx_proto::EgressTier::LanVpnMesh),
        "InternetRelay" => Ok(srx_proto::EgressTier::InternetRelay),
        _ => Err(rusqlite::Error::InvalidColumnType(
            18,
            "egress_tier".to_owned(),
            rusqlite::types::Type::Text,
        )),
    }
}

fn read_blob16(row: &rusqlite::Row<'_>, idx: usize, col: &str) -> rusqlite::Result<[u8; 16]> {
    let raw: Vec<u8> = row.get(idx)?;
    raw.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(idx, col.to_owned(), rusqlite::types::Type::Blob)
    })
}

fn read_blob32(row: &rusqlite::Row<'_>, idx: usize, col: &str) -> rusqlite::Result<[u8; 32]> {
    let raw: Vec<u8> = row.get(idx)?;
    raw.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(idx, col.to_owned(), rusqlite::types::Type::Blob)
    })
}

fn read_scheduled_grant_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScheduledGrantRow> {
    let dep_raw: String = row.get(3)?;
    let dep_class = srx_proto::ScheduledGrantDepClass::parse_str(&dep_raw).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(3, "dep_class".to_owned(), rusqlite::types::Type::Text)
    })?;
    let drift_i64: i64 = row.get(5)?;
    let rev_epoch_i64: i64 = row.get(10)?;
    let max_runs_i64: i64 = row.get(12)?;
    let runs_used_i64: i64 = row.get(13)?;
    let max_day_i64: i64 = row.get(14)?;
    let max_tot_i64: i64 = row.get(15)?;
    let spent_i64: i64 = row.get(16)?;
    let sandbox_raw: String = row.get(17)?;
    let egress_raw: String = row.get(18)?;
    let to_u64 = |v: i64, idx: usize, col: &str| {
        u64::try_from(v).map_err(|_| {
            rusqlite::Error::InvalidColumnType(idx, col.to_owned(), rusqlite::types::Type::Integer)
        })
    };
    Ok(ScheduledGrantRow {
        grant_id: read_blob16(row, 0, "grant_id")?,
        automation_id: read_blob16(row, 1, "automation_id")?,
        workspace_id: read_blob16(row, 2, "workspace_id")?,
        dep_class,
        repo_head_oid: row.get(4)?,
        allow_head_drift: drift_i64 != 0,
        prompt_blake3: read_blob32(row, 6, "prompt_blake3")?,
        allowed_tools_blake3: read_blob32(row, 7, "allowed_tools_blake3")?,
        issuer_pubkey: read_blob32(row, 8, "issuer_pubkey")?,
        signature: row.get(9)?,
        revocation_epoch: to_u64(rev_epoch_i64, 10, "revocation_epoch")?,
        revoked_ns: row.get(11)?,
        max_runs: to_u64(max_runs_i64, 12, "max_runs")?,
        runs_used: to_u64(runs_used_i64, 13, "runs_used")?,
        max_usd_per_day_micro_usd: to_u64(max_day_i64, 14, "max_usd_per_day_micro")?,
        max_usd_total_micro_usd: to_u64(max_tot_i64, 15, "max_usd_total_micro")?,
        spent_micro_usd: to_u64(spent_i64, 16, "spent_micro_usd")?,
        sandbox_tier: parse_sandbox_tier_label(&sandbox_raw)?,
        egress_tier: parse_egress_tier_label(&egress_raw)?,
        not_before_ns: row.get(19)?,
        expires_ns: row.get(20)?,
        created_ns: row.get(21)?,
    })
}

impl KernelStore {
    /// Persists a validated, Ed25519-signed `ScheduledGrantV1` (`KERNEL_V22`, `NonRewindable`).
    pub fn insert_scheduled_grant(
        &self,
        signed: &srx_kernel::SignedScheduledGrantV1,
        created_ns: i64,
    ) -> Result<(), KernelError> {
        signed.grant.validate()?;
        let _ = srx_kernel::validate_grant_pubkey(&signed.issuer_pubkey)?;
        if signed.signature.len() != 64 {
            return Err(KernelError::InvalidInput(
                "scheduled grant signature must be 64 bytes".to_owned(),
            ));
        }
        let rev_epoch = i64::try_from(signed.grant.revocation_epoch)
            .map_err(|_| KernelError::InvalidInput("revocation_epoch overflow".to_owned()))?;
        let max_runs = i64::try_from(signed.grant.max_runs)
            .map_err(|_| KernelError::InvalidInput("max_runs overflow".to_owned()))?;
        let max_day = i64::try_from(signed.grant.max_usd_per_day_micro_usd).map_err(|_| {
            KernelError::InvalidInput("max_usd_per_day_micro_usd overflow".to_owned())
        })?;
        let max_total = i64::try_from(signed.grant.max_usd_total_micro_usd).map_err(|_| {
            KernelError::InvalidInput("max_usd_total_micro_usd overflow".to_owned())
        })?;
        let grant_bytes = signed.grant.canonical_signing_bytes()?;
        let endpoints_hex: Vec<String> = signed
            .grant
            .allowed_endpoint_ids
            .iter()
            .map(|id| hex_encode_lower(id))
            .collect();
        let endpoints_json = serde_json::to_string(&endpoints_hex)
            .map_err(|e| KernelError::Storage(format!("serialize allowed_endpoint_ids: {e}")))?;
        let models_json = serde_json::to_string(&signed.grant.model_allowlist)
            .map_err(|e| KernelError::Storage(format!("serialize model_allowlist: {e}")))?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO scheduled_grants (
                grant_id, automation_id, workspace_id, grant_kind, dep_class,
                repo_root_blake3, repo_head_oid, scoped_paths_blake3,
                allow_head_drift, prompt_blake3, allowed_tools_blake3,
                allowed_endpoint_ids_json, model_allowlist_json, max_action_risk,
                grant_bytes, issuer_pubkey, signature, revocation_epoch, revoked_ns,
                max_runs, runs_used, max_usd_per_day_micro, max_usd_total_micro,
                spent_micro_usd, sandbox_tier, egress_tier, not_before_ns, expires_ns, created_ns
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8,
                ?9, ?10, ?11,
                ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, NULL,
                ?19, 0, ?20, ?21,
                0, ?22, ?23, ?24, ?25, ?26
            )",
            params![
                signed.grant.grant_id.as_slice(),
                signed.grant.automation_id.as_slice(),
                signed.grant.workspace_id.as_slice(),
                signed.grant.grant_kind.as_str(),
                signed.grant.dep_class.as_str(),
                signed.grant.repo_root_blake3.as_slice(),
                signed.grant.repo_head_oid.as_slice(),
                signed.grant.scoped_paths_blake3.as_slice(),
                i64::from(signed.grant.allow_head_drift),
                signed.grant.prompt_blake3.as_slice(),
                signed.grant.allowed_tools_blake3.as_slice(),
                endpoints_json,
                models_json,
                i64::from(signed.grant.max_action_risk),
                grant_bytes.as_slice(),
                signed.issuer_pubkey.as_slice(),
                signed.signature.as_slice(),
                rev_epoch,
                max_runs,
                max_day,
                max_total,
                sandbox_tier_label(signed.grant.sandbox_tier),
                egress_tier_label(signed.grant.egress_tier),
                signed.grant.not_before_ns,
                signed.grant.expires_ns,
                created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert scheduled_grant failed: {e}")))?;
        Ok(())
    }

    /// Reads one `scheduled_grants` row by `grant_id`.
    pub fn get_scheduled_grant(
        &self,
        grant_id: [u8; 16],
    ) -> Result<Option<ScheduledGrantRow>, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.query_row(
            "SELECT grant_id, automation_id, workspace_id, dep_class, repo_head_oid,
                    allow_head_drift, prompt_blake3, allowed_tools_blake3, issuer_pubkey,
                    signature, revocation_epoch, revoked_ns, max_runs, runs_used,
                    max_usd_per_day_micro, max_usd_total_micro, spent_micro_usd,
                    sandbox_tier, egress_tier, not_before_ns, expires_ns, created_ns
             FROM scheduled_grants WHERE grant_id = ?1",
            params![grant_id.as_slice()],
            read_scheduled_grant_row,
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("get scheduled_grant failed: {e}")))
    }

    /// Lists `scheduled_grants` rows, optionally filtered by `automation_id` and revocation state.
    pub fn list_scheduled_grants(
        &self,
        automation_id: Option<[u8; 16]>,
        include_revoked: bool,
        limit: usize,
    ) -> Result<Vec<ScheduledGrantRow>, KernelError> {
        let capped = i64::try_from(limit.clamp(1, srx_proto::MAX_EDGE_INGRESS_LIST))
            .map_err(|_| KernelError::InvalidInput("limit overflow".to_owned()))?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let mut out = Vec::new();
        match (automation_id, include_revoked) {
            (Some(aid), true) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT grant_id, automation_id, workspace_id, dep_class, repo_head_oid,
                                allow_head_drift, prompt_blake3, allowed_tools_blake3, issuer_pubkey,
                                signature, revocation_epoch, revoked_ns, max_runs, runs_used,
                                max_usd_per_day_micro, max_usd_total_micro, spent_micro_usd,
                                sandbox_tier, egress_tier, not_before_ns, expires_ns, created_ns
                         FROM scheduled_grants WHERE automation_id = ?1
                         ORDER BY created_ns DESC LIMIT ?2",
                    )
                    .map_err(|e| KernelError::Storage(format!("prepare list grants: {e}")))?;
                let rows = stmt
                    .query_map(params![aid.as_slice(), capped], read_scheduled_grant_row)
                    .map_err(|e| KernelError::Storage(format!("query list grants: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| KernelError::Storage(format!("read grant row: {e}")))?);
                }
            }
            (Some(aid), false) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT grant_id, automation_id, workspace_id, dep_class, repo_head_oid,
                                allow_head_drift, prompt_blake3, allowed_tools_blake3, issuer_pubkey,
                                signature, revocation_epoch, revoked_ns, max_runs, runs_used,
                                max_usd_per_day_micro, max_usd_total_micro, spent_micro_usd,
                                sandbox_tier, egress_tier, not_before_ns, expires_ns, created_ns
                         FROM scheduled_grants WHERE automation_id = ?1 AND revoked_ns IS NULL
                         ORDER BY created_ns DESC LIMIT ?2",
                    )
                    .map_err(|e| KernelError::Storage(format!("prepare list grants: {e}")))?;
                let rows = stmt
                    .query_map(params![aid.as_slice(), capped], read_scheduled_grant_row)
                    .map_err(|e| KernelError::Storage(format!("query list grants: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| KernelError::Storage(format!("read grant row: {e}")))?);
                }
            }
            (None, true) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT grant_id, automation_id, workspace_id, dep_class, repo_head_oid,
                                allow_head_drift, prompt_blake3, allowed_tools_blake3, issuer_pubkey,
                                signature, revocation_epoch, revoked_ns, max_runs, runs_used,
                                max_usd_per_day_micro, max_usd_total_micro, spent_micro_usd,
                                sandbox_tier, egress_tier, not_before_ns, expires_ns, created_ns
                         FROM scheduled_grants ORDER BY created_ns DESC LIMIT ?1",
                    )
                    .map_err(|e| KernelError::Storage(format!("prepare list grants: {e}")))?;
                let rows = stmt
                    .query_map(params![capped], read_scheduled_grant_row)
                    .map_err(|e| KernelError::Storage(format!("query list grants: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| KernelError::Storage(format!("read grant row: {e}")))?);
                }
            }
            (None, false) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT grant_id, automation_id, workspace_id, dep_class, repo_head_oid,
                                allow_head_drift, prompt_blake3, allowed_tools_blake3, issuer_pubkey,
                                signature, revocation_epoch, revoked_ns, max_runs, runs_used,
                                max_usd_per_day_micro, max_usd_total_micro, spent_micro_usd,
                                sandbox_tier, egress_tier, not_before_ns, expires_ns, created_ns
                         FROM scheduled_grants WHERE revoked_ns IS NULL
                         ORDER BY created_ns DESC LIMIT ?1",
                    )
                    .map_err(|e| KernelError::Storage(format!("prepare list grants: {e}")))?;
                let rows = stmt
                    .query_map(params![capped], read_scheduled_grant_row)
                    .map_err(|e| KernelError::Storage(format!("query list grants: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| KernelError::Storage(format!("read grant row: {e}")))?);
                }
            }
        }
        Ok(out)
    }

    /// Revokes a `scheduled_grants` row and increments `revocation_epoch`.
    ///
    /// Returns `Ok(true)` if newly revoked, or `Ok(false)` if missing or already revoked.
    pub fn revoke_scheduled_grant(
        &self,
        grant_id: [u8; 16],
        revoked_ns: i64,
    ) -> Result<bool, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let changed = conn
            .execute(
                "UPDATE scheduled_grants
                 SET revoked_ns = ?1, revocation_epoch = revocation_epoch + 1
                 WHERE grant_id = ?2 AND revoked_ns IS NULL",
                params![revoked_ns, grant_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("revoke scheduled_grant failed: {e}")))?;
        Ok(changed > 0)
    }

    /// Reads the monotonic grant revocation epoch floor from `schema_meta`.
    pub fn grant_revocation_epoch(&self) -> Result<u64, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = ?1",
                params![GRANT_REVOCATION_EPOCH_META_KEY],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read grant revocation epoch: {e}")))?;
        Ok(raw.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0))
    }

    /// Revokes all active grants for `workspace_id` and advances `srx.grant_revocation_epoch`.
    ///
    /// Returns `(revoked_count, new_epoch)`.
    pub fn revoke_all_workspace_grants(
        &self,
        workspace_id: [u8; 16],
        revoked_ns: i64,
    ) -> Result<(u64, u64), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| KernelError::Storage(format!("revoke_all begin failed: {e}")))?;
        let inner = (|| -> Result<(u64, u64), KernelError> {
            let cur_raw: Option<String> = conn
                .query_row(
                    "SELECT value FROM schema_meta WHERE key = ?1",
                    params![GRANT_REVOCATION_EPOCH_META_KEY],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read grant epoch: {e}")))?;
            let cur_epoch = cur_raw.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let new_epoch = cur_epoch.checked_add(1).ok_or_else(|| {
                KernelError::Storage("grant revocation epoch overflow".to_owned())
            })?;
            let new_epoch_i64 = i64::try_from(new_epoch)
                .map_err(|_| KernelError::Storage("grant revocation epoch overflow".to_owned()))?;
            let changed = conn
                .execute(
                    "UPDATE scheduled_grants
                     SET revoked_ns = ?1, revocation_epoch = ?2
                     WHERE workspace_id = ?3 AND revoked_ns IS NULL",
                    params![revoked_ns, new_epoch_i64, workspace_id.as_slice()],
                )
                .map_err(|e| KernelError::Storage(format!("revoke workspace grants: {e}")))?;
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                params![GRANT_REVOCATION_EPOCH_META_KEY, new_epoch.to_string()],
            )
            .map_err(|e| KernelError::Storage(format!("update grant revocation epoch: {e}")))?;
            Ok((changed as u64, new_epoch))
        })();
        match inner {
            Ok(out) => {
                conn.execute_batch("COMMIT;")
                    .map_err(|e| KernelError::Storage(format!("revoke_all commit failed: {e}")))?;
                Ok(out)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Atomically reserves a scheduled grant run and worst-case `MicroUsd` inside `BEGIN IMMEDIATE`.
    ///
    /// Idempotent on `(grant_id, request_id)` via `spend_reservations`. Uses authoritative
    /// host `authoritative_now_ns` and UTC day buckets.
    pub fn reserve_scheduled_grant(
        &self,
        grant_id: [u8; 16],
        request_id: &str,
        reserve_micro_usd: u64,
        authoritative_now_ns: i64,
    ) -> Result<GrantReserveOutcome, KernelError> {
        if request_id.is_empty() || request_id.len() > 128 {
            return Err(KernelError::InvalidInput(
                "reserve request_id must be 1..=128 bytes".to_owned(),
            ));
        }
        if authoritative_now_ns < 0 {
            return Err(KernelError::InvalidInput(
                "authoritative_now_ns must be non-negative".to_owned(),
            ));
        }
        let day_utc_i64 = authoritative_now_ns / NS_PER_UTC_DAY;
        let day_utc = u64::try_from(day_utc_i64)
            .map_err(|_| KernelError::Storage("day_utc overflow".to_owned()))?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| KernelError::Storage(format!("reserve grant begin failed: {e}")))?;
        let inner = (|| -> Result<GrantReserveOutcome, KernelError> {
            let row = conn
                .query_row(
                    "SELECT grant_id, automation_id, workspace_id, dep_class, repo_head_oid,
                            allow_head_drift, prompt_blake3, allowed_tools_blake3, issuer_pubkey,
                            signature, revocation_epoch, revoked_ns, max_runs, runs_used,
                            max_usd_per_day_micro, max_usd_total_micro, spent_micro_usd,
                            sandbox_tier, egress_tier, not_before_ns, expires_ns, created_ns
                     FROM scheduled_grants WHERE grant_id = ?1",
                    params![grant_id.as_slice()],
                    read_scheduled_grant_row,
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read grant for reserve: {e}")))?
                .ok_or_else(|| KernelError::Storage("GRANT_DENIED: grant not found".to_owned()))?;

            // Idempotent replay on (grant_id, request_id).
            if let Some(existing_leg) = conn
                .query_row(
                    "SELECT leg_id FROM spend_reservations
                     WHERE grant_id = ?1 AND request_id = ?2",
                    params![grant_id.as_slice(), request_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("check existing grant leg: {e}")))?
            {
                return Ok(GrantReserveOutcome {
                    leg_id: existing_leg,
                    granted: true,
                    runs_used: row.runs_used,
                    day_utc,
                    revocation_epoch: row.revocation_epoch,
                });
            }

            let epoch_floor: u64 = conn
                .query_row(
                    "SELECT value FROM schema_meta WHERE key = ?1",
                    params![GRANT_REVOCATION_EPOCH_META_KEY],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read grant epoch floor: {e}")))?
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            if row.revoked_ns.is_some() || row.revocation_epoch < epoch_floor {
                return Err(KernelError::Storage("GRANT_REVOKED".to_owned()));
            }
            if authoritative_now_ns < row.not_before_ns || authoritative_now_ns >= row.expires_ns {
                return Err(KernelError::Storage(
                    "GRANT_DENIED: outside validity window".to_owned(),
                ));
            }
            let next_runs = row.runs_used.checked_add(1).ok_or_else(|| {
                KernelError::Storage("BUDGET_EXHAUSTED: runs overflow".to_owned())
            })?;
            if next_runs > row.max_runs {
                return Err(KernelError::Storage(
                    "GRANT_DENIED: max_runs exhausted".to_owned(),
                ));
            }
            let (day_spent, day_reserved): (i64, i64) = conn
                .query_row(
                    "SELECT spent_micro_usd, reserved_micro_usd
                     FROM scheduled_grant_daily_spend
                     WHERE grant_id = ?1 AND day_utc = ?2",
                    params![grant_id.as_slice(), day_utc_i64],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read daily grant spend: {e}")))?
                .unwrap_or((0, 0));
            let next_day_reserved = u64::try_from(day_reserved)
                .unwrap_or(u64::MAX)
                .checked_add(reserve_micro_usd)
                .ok_or_else(|| {
                    KernelError::Storage("BUDGET_EXHAUSTED: daily overflow".to_owned())
                })?;
            let day_total = u64::try_from(day_spent)
                .unwrap_or(u64::MAX)
                .checked_add(next_day_reserved)
                .ok_or_else(|| {
                    KernelError::Storage("BUDGET_EXHAUSTED: daily overflow".to_owned())
                })?;
            if day_total > row.max_usd_per_day_micro_usd {
                return Err(KernelError::Storage(
                    "BUDGET_EXHAUSTED: daily cap exceeded".to_owned(),
                ));
            }
            let active_total_reserved: i64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(reserved_micro_usd), 0)
                     FROM spend_reservations
                     WHERE grant_id = ?1 AND state = 'reserved'",
                    params![grant_id.as_slice()],
                    |r| r.get(0),
                )
                .map_err(|e| KernelError::Storage(format!("sum reserved grant spend: {e}")))?;
            let projected_total = row
                .spent_micro_usd
                .checked_add(u64::try_from(active_total_reserved).unwrap_or(u64::MAX))
                .and_then(|v| v.checked_add(reserve_micro_usd))
                .ok_or_else(|| {
                    KernelError::Storage("BUDGET_EXHAUSTED: total overflow".to_owned())
                })?;
            if projected_total > row.max_usd_total_micro_usd {
                return Err(KernelError::Storage(
                    "BUDGET_EXHAUSTED: total cap exceeded".to_owned(),
                ));
            }
            let leg_id = Uuid::now_v7().to_string();
            let reserve_i64 = i64::try_from(reserve_micro_usd)
                .map_err(|_| KernelError::InvalidInput("reserve_micro_usd overflow".to_owned()))?;
            let next_runs_i64 = i64::try_from(next_runs)
                .map_err(|_| KernelError::Storage("runs_used overflow".to_owned()))?;
            conn.execute(
                "INSERT INTO spend_reservations (
                    leg_id, reservation_kind, grant_id, request_id, target_id,
                    reserved_micro_usd, settled_micro_usd, settled_estimated,
                    state, expires_ns, created_ns, updated_ns
                 ) VALUES (?1, 'grant', ?2, ?3, ?4, ?5, NULL, 0, 'reserved', ?6, ?7, ?7)",
                params![
                    leg_id,
                    grant_id.as_slice(),
                    request_id,
                    hex_encode_lower(&grant_id),
                    reserve_i64,
                    row.expires_ns,
                    authoritative_now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("insert grant reservation: {e}")))?;
            conn.execute(
                "UPDATE scheduled_grants SET runs_used = ?1 WHERE grant_id = ?2",
                params![next_runs_i64, grant_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("increment grant runs_used: {e}")))?;
            conn.execute(
                "INSERT INTO scheduled_grant_daily_spend (grant_id, day_utc, spent_micro_usd, reserved_micro_usd)
                 VALUES (?1, ?2, 0, ?3)
                 ON CONFLICT(grant_id, day_utc) DO UPDATE SET
                     reserved_micro_usd = reserved_micro_usd + excluded.reserved_micro_usd",
                params![grant_id.as_slice(), day_utc_i64, reserve_i64],
            )
            .map_err(|e| KernelError::Storage(format!("upsert daily grant spend: {e}")))?;
            Ok(GrantReserveOutcome {
                leg_id,
                granted: true,
                runs_used: next_runs,
                day_utc,
                revocation_epoch: row.revocation_epoch,
            })
        })();
        match inner {
            Ok(out) => {
                conn.execute_batch("COMMIT;").map_err(|e| {
                    KernelError::Storage(format!("reserve grant commit failed: {e}"))
                })?;
                Ok(out)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Returns the `grant_id` associated with a `'grant'` row in `spend_reservations`.
    pub fn grant_id_for_leg(&self, leg_id: &str) -> Result<Option<[u8; 16]>, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let raw: Option<Option<Vec<u8>>> = conn
            .query_row(
                "SELECT grant_id FROM spend_reservations WHERE leg_id = ?1 AND reservation_kind = 'grant'",
                params![leg_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("lookup grant leg: {e}")))?;
        let Some(Some(bytes)) = raw else {
            return Ok(None);
        };
        let id: [u8; 16] = bytes.try_into().map_err(|_| {
            KernelError::Storage("corrupt grant_id length on reservation".to_owned())
        })?;
        Ok(Some(id))
    }

    /// Settles or releases a previously reserved `'grant'` leg inside `BEGIN IMMEDIATE`.
    pub fn settle_scheduled_grant(
        &self,
        leg_id: &str,
        actual_micro_usd: u64,
        release: bool,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| KernelError::Storage(format!("settle grant begin failed: {e}")))?;
        let inner = (|| -> Result<(), KernelError> {
            let row = conn
                .query_row(
                    "SELECT grant_id, reserved_micro_usd, state, created_ns
                     FROM spend_reservations
                     WHERE leg_id = ?1 AND reservation_kind = 'grant'",
                    params![leg_id],
                    |r| {
                        Ok((
                            r.get::<_, Option<Vec<u8>>>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("query grant leg: {e}")))?
                .ok_or_else(|| KernelError::Storage("NOT_FOUND: grant leg missing".to_owned()))?;
            let (grant_id_opt, reserved_i64, state, created_ns) = row;
            if state != "reserved" {
                return Err(KernelError::Storage(
                    "ALREADY_SETTLED: grant leg already finalized".to_owned(),
                ));
            }
            let grant_id_bytes = grant_id_opt.ok_or_else(|| {
                KernelError::Storage("corrupt grant reservation missing grant_id".to_owned())
            })?;
            let day_utc_i64 = created_ns / NS_PER_UTC_DAY;
            if release {
                conn.execute(
                    "UPDATE spend_reservations SET state = 'released', settled_micro_usd = 0, updated_ns = ?1 WHERE leg_id = ?2",
                    params![now_ns, leg_id],
                )
                .map_err(|e| KernelError::Storage(format!("release grant leg: {e}")))?;
                conn.execute(
                    "UPDATE scheduled_grant_daily_spend
                     SET reserved_micro_usd = MAX(0, reserved_micro_usd - ?1)
                     WHERE grant_id = ?2 AND day_utc = ?3",
                    params![reserved_i64, grant_id_bytes.as_slice(), day_utc_i64],
                )
                .map_err(|e| KernelError::Storage(format!("release daily spend: {e}")))?;
            } else {
                let actual_i64 = i64::try_from(actual_micro_usd).map_err(|_| {
                    KernelError::InvalidInput("actual_micro_usd overflow".to_owned())
                })?;
                conn.execute(
                    "UPDATE spend_reservations SET state = 'settled', settled_micro_usd = ?1, updated_ns = ?2 WHERE leg_id = ?3",
                    params![actual_i64, now_ns, leg_id],
                )
                .map_err(|e| KernelError::Storage(format!("settle grant leg: {e}")))?;
                conn.execute(
                    "UPDATE scheduled_grants SET spent_micro_usd = spent_micro_usd + ?1 WHERE grant_id = ?2",
                    params![actual_i64, grant_id_bytes.as_slice()],
                )
                .map_err(|e| KernelError::Storage(format!("add grant spent_micro_usd: {e}")))?;
                conn.execute(
                    "UPDATE scheduled_grant_daily_spend
                     SET reserved_micro_usd = MAX(0, reserved_micro_usd - ?1),
                         spent_micro_usd = spent_micro_usd + ?2
                     WHERE grant_id = ?3 AND day_utc = ?4",
                    params![
                        reserved_i64,
                        actual_i64,
                        grant_id_bytes.as_slice(),
                        day_utc_i64
                    ],
                )
                .map_err(|e| KernelError::Storage(format!("settle daily spend: {e}")))?;
            }
            Ok(())
        })();
        match inner {
            Ok(()) => {
                conn.execute_batch("COMMIT;").map_err(|e| {
                    KernelError::Storage(format!("settle grant commit failed: {e}"))
                })?;
                Ok(())
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Atomically validates bounds and records one run + spend delta on a `scheduled_grants` row.
    pub fn consume_scheduled_grant_run(
        &self,
        grant_id: [u8; 16],
        delta_micro_usd: u64,
        now_ns: i64,
    ) -> Result<ScheduledGrantRow, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| KernelError::Storage(format!("consume grant begin failed: {e}")))?;
        let inner = (|| -> Result<ScheduledGrantRow, KernelError> {
            let mut row = conn
                .query_row(
                    "SELECT grant_id, automation_id, workspace_id, dep_class, repo_head_oid,
                            allow_head_drift, prompt_blake3, allowed_tools_blake3, issuer_pubkey,
                            signature, revocation_epoch, revoked_ns, max_runs, runs_used,
                            max_usd_per_day_micro, max_usd_total_micro, spent_micro_usd,
                            sandbox_tier, egress_tier, not_before_ns, expires_ns, created_ns
                     FROM scheduled_grants WHERE grant_id = ?1",
                    params![grant_id.as_slice()],
                    read_scheduled_grant_row,
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read grant for consume: {e}")))?
                .ok_or_else(|| KernelError::Storage("scheduled grant not found".to_owned()))?;
            if row.revoked_ns.is_some() {
                return Err(KernelError::Storage(
                    "scheduled grant has been revoked".to_owned(),
                ));
            }
            if now_ns < row.not_before_ns || now_ns >= row.expires_ns {
                return Err(KernelError::Storage(
                    "scheduled grant is outside its validity window".to_owned(),
                ));
            }
            let next_runs = row
                .runs_used
                .checked_add(1)
                .ok_or_else(|| KernelError::Storage("scheduled grant runs overflow".to_owned()))?;
            if next_runs > row.max_runs {
                return Err(KernelError::Storage(
                    "scheduled grant max_runs exhausted".to_owned(),
                ));
            }
            let next_spent = row
                .spent_micro_usd
                .checked_add(delta_micro_usd)
                .ok_or_else(|| KernelError::Storage("scheduled grant spend overflow".to_owned()))?;
            if next_spent > row.max_usd_total_micro_usd {
                return Err(KernelError::Storage(
                    "scheduled grant max_usd_total_micro_usd exhausted".to_owned(),
                ));
            }
            let next_runs_i64 = i64::try_from(next_runs)
                .map_err(|_| KernelError::Storage("runs_used overflow".to_owned()))?;
            let next_spent_i64 = i64::try_from(next_spent)
                .map_err(|_| KernelError::Storage("spent_micro_usd overflow".to_owned()))?;
            conn.execute(
                "UPDATE scheduled_grants
                 SET runs_used = ?1, spent_micro_usd = ?2
                 WHERE grant_id = ?3",
                params![next_runs_i64, next_spent_i64, grant_id.as_slice()],
            )
            .map_err(|e| KernelError::Storage(format!("update grant spend failed: {e}")))?;
            row.runs_used = next_runs;
            row.spent_micro_usd = next_spent;
            Ok(row)
        })();
        match inner {
            Ok(row) => {
                conn.execute_batch("COMMIT;").map_err(|e| {
                    KernelError::Storage(format!("consume grant commit failed: {e}"))
                })?;
                Ok(row)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }
}

impl KernelStore {
    /// Inserts one immutable `havo_attention_rollups` row (`INSERT OR IGNORE`).
    ///
    /// Returns `Ok(true)` when deduplicated (already existed), `Ok(false)` when newly inserted.
    pub fn record_havo_event(
        &self,
        req: &HavoSampleReportReq,
        derived_tier: ReviewTier,
        surface_measured: bool,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        if now_ns <= 0 {
            return Err(KernelError::InvalidInput(
                "now_ns must be positive".to_owned(),
            ));
        }
        if req.repo_id.is_empty() || req.repo_id.len() > 256 {
            return Err(KernelError::InvalidInput(
                "repo_id must be 1..=256 bytes".to_owned(),
            ));
        }
        let measured = if req.surface == HavoSurface::WebZeroJs {
            0i64
        } else {
            i64::from(surface_measured)
        };
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO havo_attention_rollups (
                    source_event_id, task_id, change_id, session_id, review_id,
                    repo_id, surface, surface_measured, obligation_kind, tier,
                    active_review_ms, human_wait_ms, prompt_interrupts,
                    policy_approvals_shown, assumptions_overridden, override_kind,
                    cost_micro_usd, verified_outcome_digest, p0_p1_escape,
                    escape_incident_id, created_ns
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, 0, NULL, ?19)",
                params![
                    req.source_event_id.as_slice(),
                    req.task_id.as_slice(),
                    req.change_id.as_slice(),
                    req.session_id.as_slice(),
                    req.review_id.as_ref().map(<[u8; 16]>::as_slice),
                    req.repo_id,
                    req.surface.as_str(),
                    measured,
                    req.obligation_kind.as_str(),
                    derived_tier.as_str(),
                    havo_checked_i64("active_review_ms", req.active_review_ms)?,
                    havo_checked_i64("human_wait_ms", req.human_wait_ms)?,
                    i64::from(req.prompt_interrupts),
                    i64::from(req.policy_approvals_shown),
                    i64::from(req.assumptions_overridden),
                    req.override_kind.as_str(),
                    havo_checked_i64("cost_micro_usd", req.cost_micro_usd)?,
                    req.verified_outcome_digest
                        .as_ref()
                        .map(<[u8; 32]>::as_slice),
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("record_havo_event: {e}")))?;
        Ok(changed == 0)
    }

    /// Inserts one `P0/P1` escape rollup row (`INSERT OR IGNORE`, zero duration deltas) and
    /// enqueues `HavoExtKind::HavoEscape` under `AuditCategory::OperatorOverride`.
    ///
    /// Returns `Ok(true)` when deduplicated, `Ok(false)` when newly inserted.
    pub fn record_havo_escape_event(
        &self,
        req: &HavoEscapeRecordReq,
        derived_tier: ReviewTier,
        now_ns: i64,
    ) -> Result<bool, KernelError> {
        if now_ns <= 0 {
            return Err(KernelError::InvalidInput(
                "now_ns must be positive".to_owned(),
            ));
        }
        if req.repo_id.is_empty() || req.repo_id.len() > 256 {
            return Err(KernelError::InvalidInput(
                "repo_id must be 1..=256 bytes".to_owned(),
            ));
        }
        let ext = HavoExtV1 {
            schema_ver: HAVO_EXT_SCHEMA_VER,
            kind: HavoExtKind::HavoEscape,
            decision_key: None,
            reset_epoch: None,
            escape_incident_id: Some(req.escape_incident_id.clone()),
        };
        ext.validate()?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin record_havo_escape_event: {e}")))?;
        let zero16 = [0u8; 16];
        let changed = tx
            .execute(
                "INSERT OR IGNORE INTO havo_attention_rollups (
                    source_event_id, task_id, change_id, session_id, review_id,
                    repo_id, surface, surface_measured, obligation_kind, tier,
                    active_review_ms, human_wait_ms, prompt_interrupts,
                    policy_approvals_shown, assumptions_overridden, override_kind,
                    cost_micro_usd, verified_outcome_digest, p0_p1_escape,
                    escape_incident_id, created_ns
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'Cli', 0, 'DeterministicCheck', ?7, 0, 0, 0, 0, 0, 'None', 0, NULL, 1, ?8, ?9)",
                params![
                    req.source_event_id.as_slice(),
                    zero16.as_slice(),
                    zero16.as_slice(),
                    zero16.as_slice(),
                    req.review_id.as_slice(),
                    req.repo_id,
                    derived_tier.as_str(),
                    req.escape_incident_id,
                    now_ns,
                ],
            )
            .map_err(|e| KernelError::Storage(format!("record_havo_escape_event insert: {e}")))?;
        if changed > 0 {
            let actor = match req.severity {
                EscapeSeverity::P0 => "havo-escape:p0",
                EscapeSeverity::P1 => "havo-escape:p1",
            };
            enqueue_havo_audit_tx(&tx, AuditCategory::OperatorOverride, actor, &ext, now_ns)?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit record_havo_escape_event: {e}")))?;
        Ok(changed == 0)
    }

    /// Queries bounded `havo_attention_rollups` summary rows plus unbounded indexed escape count.
    pub fn query_havo_summary(
        &self,
        repo_id: &str,
        since_ns: i64,
        max_rows: usize,
    ) -> Result<HavoSummaryRows, KernelError> {
        let cap = max_rows.clamp(1, MAX_HAVO_SUMMARY_ROWS);
        let probe = havo_checked_i64("max_rows", (cap as u64).saturating_add(1))?;
        let conn = self.lock()?;
        let p0_p1_escapes: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM havo_attention_rollups
                 WHERE repo_id = ?1 AND created_ns >= ?2 AND p0_p1_escape = 1",
                params![repo_id, since_ns],
                |r| r.get(0),
            )
            .map_err(|e| KernelError::Storage(format!("query_havo_summary escapes: {e}")))?;

        let mut stmt = conn
            .prepare(
                "SELECT task_id, change_id, surface, surface_measured,
                        active_review_ms, prompt_interrupts, policy_approvals_shown,
                        p0_p1_escape
                 FROM havo_attention_rollups
                 WHERE repo_id = ?1 AND created_ns >= ?2
                 ORDER BY created_ns DESC, source_event_id ASC
                 LIMIT ?3",
            )
            .map_err(|e| KernelError::Storage(format!("prepare query_havo_summary: {e}")))?;
        let mut rows = stmt
            .query(params![repo_id, since_ns, probe])
            .map_err(|e| KernelError::Storage(format!("exec query_havo_summary: {e}")))?;

        let mut seen = 0usize;
        let mut truncated = false;
        let mut groups: BTreeMap<(Vec<u8>, Vec<u8>), (u64, u64)> = BTreeMap::new();
        let mut measured_non_web_events = 0u64;
        let mut total_non_web_events = 0u64;
        let mut web_zero_js_count = 0u64;
        let mut policy_approvals_shown = 0u64;

        while let Some(row) = rows
            .next()
            .map_err(|e| KernelError::Storage(format!("row query_havo_summary: {e}")))?
        {
            if seen == cap {
                truncated = true;
                break;
            }
            seen += 1;
            let task_id: Vec<u8> = row
                .get(0)
                .map_err(|e| KernelError::Storage(format!("havo task_id: {e}")))?;
            let change_id: Vec<u8> = row
                .get(1)
                .map_err(|e| KernelError::Storage(format!("havo change_id: {e}")))?;
            let surface: String = row
                .get(2)
                .map_err(|e| KernelError::Storage(format!("havo surface: {e}")))?;
            let surface_measured: i64 = row
                .get(3)
                .map_err(|e| KernelError::Storage(format!("havo surface_measured: {e}")))?;
            let active_ms: i64 = row
                .get(4)
                .map_err(|e| KernelError::Storage(format!("havo active_review_ms: {e}")))?;
            let interrupts: i64 = row
                .get(5)
                .map_err(|e| KernelError::Storage(format!("havo prompt_interrupts: {e}")))?;
            let approvals: i64 = row
                .get(6)
                .map_err(|e| KernelError::Storage(format!("havo policy_approvals_shown: {e}")))?;
            let is_escape: i64 = row
                .get(7)
                .map_err(|e| KernelError::Storage(format!("havo p0_p1_escape: {e}")))?;

            policy_approvals_shown =
                policy_approvals_shown.saturating_add(u64::try_from(approvals).unwrap_or(0));
            if is_escape != 0 {
                continue;
            }
            if surface == HavoSurface::WebZeroJs.as_str() {
                web_zero_js_count = web_zero_js_count.saturating_add(1);
                continue;
            }
            total_non_web_events = total_non_web_events.saturating_add(1);
            if surface_measured != 0 {
                measured_non_web_events = measured_non_web_events.saturating_add(1);
                let entry = groups.entry((task_id, change_id)).or_insert((0, 0));
                entry.0 = entry
                    .0
                    .saturating_add(u64::try_from(active_ms).unwrap_or(0));
                entry.1 = entry
                    .1
                    .saturating_add(u64::try_from(interrupts).unwrap_or(0));
            }
        }

        Ok(HavoSummaryRows {
            measured_groups: groups.into_values().collect(),
            measured_non_web_events,
            total_non_web_events,
            web_zero_js_count,
            policy_approvals_shown,
            p0_p1_escapes: u64::try_from(p0_p1_escapes).unwrap_or(0),
            truncated,
        })
    }

    /// Lists `taste_priors` for one repository ordered `updated_ns DESC, decision_key ASC`.
    pub fn list_taste_priors(
        &self,
        repo_root_hash: &[u8; 32],
        include_forgotten: bool,
        limit: usize,
    ) -> Result<Vec<TastePriorV1>, KernelError> {
        let cap = havo_checked_i64("limit", limit.min(MAX_TASTE_LIST) as u64)?;
        let conn = self.lock()?;
        let sql = if include_forgotten {
            "SELECT decision_key, default_value, reversibility, accept_count, reject_count,
                    pinned_rule_id, forgotten_ns, reset_epoch, updated_ns
             FROM taste_priors
             WHERE repo_root_hash = ?1
             ORDER BY updated_ns DESC, decision_key ASC
             LIMIT ?2"
        } else {
            "SELECT decision_key, default_value, reversibility, accept_count, reject_count,
                    pinned_rule_id, forgotten_ns, reset_epoch, updated_ns
             FROM taste_priors
             WHERE repo_root_hash = ?1 AND forgotten_ns IS NULL
             ORDER BY updated_ns DESC, decision_key ASC
             LIMIT ?2"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("prepare list_taste_priors: {e}")))?;
        let iter = stmt
            .query_map(params![repo_root_hash.as_slice(), cap], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            })
            .map_err(|e| KernelError::Storage(format!("query list_taste_priors: {e}")))?;
        let mut out = Vec::new();
        for item in iter {
            let (key, val, rev_s, acc, rej, pin, forgotten, epoch, updated) =
                item.map_err(|e| KernelError::Storage(format!("row list_taste_priors: {e}")))?;
            let reversibility = Reversibility::parse_str(&rev_s).ok_or_else(|| {
                KernelError::Storage(format!("invalid taste_priors reversibility '{rev_s}'"))
            })?;
            out.push(TastePriorV1 {
                decision_key: key,
                default_value: val,
                reversibility,
                accept_count: u64::try_from(acc).unwrap_or(0),
                reject_count: u64::try_from(rej).unwrap_or(0),
                pinned_rule_id: pin,
                forgotten_ns: forgotten,
                reset_epoch: u64::try_from(epoch).unwrap_or(0),
                updated_ns: updated,
            });
        }
        Ok(out)
    }

    /// Reads the repository `taste_priors` `reset_epoch` from `org_policy_state` (`0` if absent).
    pub fn get_taste_reset_epoch(&self, repo_root_hash: &[u8; 32]) -> Result<u64, KernelError> {
        let scope = taste_org_scope(repo_root_hash);
        let conn = self.lock()?;
        let raw: Option<i64> = conn
            .query_row(
                "SELECT policy_epoch FROM org_policy_state WHERE org_scope = ?1",
                params![scope],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_taste_reset_epoch: {e}")))?;
        match raw {
            None => Ok(0),
            Some(v) => u64::try_from(v)
                .map_err(|_| KernelError::Storage("negative taste reset_epoch".to_owned())),
        }
    }

    /// Applies one deduplicated `taste_priors` feedback event transactionally (`0x0DF3`).
    pub fn record_taste_event_tx(
        &self,
        req: &TasteEventRecordReq,
        derived_rev: Reversibility,
        now_ns: i64,
    ) -> Result<TasteEventRecordResp, KernelError> {
        if now_ns <= 0 {
            return Err(KernelError::InvalidInput(
                "now_ns must be positive".to_owned(),
            ));
        }
        validate_taste_decision_key(&req.decision_key)?;
        let canon_val = canonicalize_taste_default_value(&req.default_value)?;
        let scope = taste_org_scope(&req.repo_root_hash);

        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin record_taste_event_tx: {e}")))?;
        let current_epoch: u64 = tx
            .query_row(
                "SELECT policy_epoch FROM org_policy_state WHERE org_scope = ?1",
                params![scope],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read taste reset_epoch: {e}")))?
            .map(|v| u64::try_from(v).unwrap_or(0))
            .unwrap_or(0);
        if req.expected_reset_epoch != current_epoch {
            return Err(KernelError::PolicyDenied(format!(
                "taste reset_epoch mismatch: expected {}, current {current_epoch}",
                req.expected_reset_epoch
            )));
        }

        let dedup_hit: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM taste_event_dedup WHERE repo_root_hash = ?1 AND source_event_id = ?2",
                params![req.repo_root_hash.as_slice(), req.source_event_id.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("check taste_event_dedup: {e}")))?;
        if dedup_hit.is_some() {
            let counts: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT accept_count, reject_count FROM taste_priors
                     WHERE repo_root_hash = ?1 AND decision_key = ?2",
                    params![req.repo_root_hash.as_slice(), req.decision_key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| KernelError::Storage(format!("read deduped taste prior: {e}")))?;
            let (acc, rej) = counts.unwrap_or((0, 0));
            return Ok(TasteEventRecordResp {
                deduped: true,
                accept_count: u64::try_from(acc).unwrap_or(0),
                reject_count: u64::try_from(rej).unwrap_or(0),
                reset_epoch: current_epoch,
            });
        }

        let existing: Option<(String, String, i64, i64, Option<i64>)> = tx
            .query_row(
                "SELECT default_value, reversibility, accept_count, reject_count, forgotten_ns
                 FROM taste_priors
                 WHERE repo_root_hash = ?1 AND decision_key = ?2",
                params![req.repo_root_hash.as_slice(), req.decision_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("load taste_priors row: {e}")))?;

        let (next_val, next_rev, next_acc, next_rej) = match existing {
            Some((_, _, _, _, Some(_))) => {
                return Err(KernelError::PolicyDenied(
                    "taste prior is forgotten".to_owned(),
                ));
            }
            Some((old_val, old_rev_s, old_acc_i, old_rej_i, None)) => {
                let old_rev =
                    Reversibility::parse_str(&old_rev_s).unwrap_or(Reversibility::HardToReverse);
                let old_acc = u64::try_from(old_acc_i).unwrap_or(0);
                let old_rej = u64::try_from(old_rej_i).unwrap_or(0);
                let eff_rev = old_rev.max_restrictive(derived_rev);
                match req.kind {
                    TasteEventKind::Accept if old_val == canon_val => {
                        (old_val, eff_rev, old_acc.saturating_add(1), old_rej)
                    }
                    TasteEventKind::Accept => (canon_val, eff_rev, 1, old_rej),
                    TasteEventKind::Reject if old_val == canon_val => {
                        (old_val, eff_rev, old_acc, old_rej.saturating_add(1))
                    }
                    TasteEventKind::UndoToast if old_val == canon_val => (
                        old_val,
                        eff_rev,
                        old_acc.saturating_sub(1),
                        old_rej.saturating_add(1),
                    ),
                    TasteEventKind::Reject | TasteEventKind::UndoToast => {
                        return Err(KernelError::InvalidInput("StaleDefault".to_owned()));
                    }
                }
            }
            None => {
                let total: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM taste_priors WHERE repo_root_hash = ?1",
                        params![req.repo_root_hash.as_slice()],
                        |r| r.get(0),
                    )
                    .map_err(|e| KernelError::Storage(format!("count taste_priors: {e}")))?;
                if total as usize >= MAX_TASTE_PRIORS_PER_REPO {
                    return Err(KernelError::InvalidInput(format!(
                        "taste_priors quota {MAX_TASTE_PRIORS_PER_REPO} reached"
                    )));
                }
                match req.kind {
                    TasteEventKind::Accept => (canon_val, derived_rev, 1u64, 0u64),
                    TasteEventKind::Reject | TasteEventKind::UndoToast => {
                        return Err(KernelError::InvalidInput("StaleDefault".to_owned()));
                    }
                }
            }
        };

        tx.execute(
            "INSERT INTO taste_event_dedup (repo_root_hash, source_event_id, created_ns)
             VALUES (?1, ?2, ?3)",
            params![
                req.repo_root_hash.as_slice(),
                req.source_event_id.as_slice(),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert taste_event_dedup: {e}")))?;

        tx.execute(
            "INSERT INTO taste_priors (
                repo_root_hash, decision_key, default_value, reversibility,
                accept_count, reject_count, pinned_rule_id, forgotten_ns,
                reset_epoch, updated_ns
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, ?7, ?8)
            ON CONFLICT(repo_root_hash, decision_key) DO UPDATE SET
                default_value = excluded.default_value,
                reversibility = excluded.reversibility,
                accept_count = excluded.accept_count,
                reject_count = excluded.reject_count,
                reset_epoch = excluded.reset_epoch,
                updated_ns = excluded.updated_ns",
            params![
                req.repo_root_hash.as_slice(),
                req.decision_key,
                next_val,
                next_rev.as_str(),
                havo_checked_i64("accept_count", next_acc)?,
                havo_checked_i64("reject_count", next_rej)?,
                havo_checked_i64("reset_epoch", current_epoch)?,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert taste_priors: {e}")))?;

        let ext = HavoExtV1 {
            schema_ver: HAVO_EXT_SCHEMA_VER,
            kind: HavoExtKind::TasteEvent,
            decision_key: Some(req.decision_key.clone()),
            reset_epoch: Some(current_epoch),
            escape_incident_id: None,
        };
        enqueue_havo_audit_tx(
            &tx,
            AuditCategory::PolicyDecision,
            "havo:taste",
            &ext,
            now_ns,
        )?;

        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit record_taste_event_tx: {e}")))?;

        Ok(TasteEventRecordResp {
            deduped: false,
            accept_count: next_acc,
            reject_count: next_rej,
            reset_epoch: current_epoch,
        })
    }

    /// Runs `PinRule`, `Forget`, or `ResetAll` against `taste_priors` transactionally (`0x0DF4`).
    pub fn mutate_taste_prior_tx(
        &self,
        req: &TastePriorMutateReq,
        now_ns: i64,
    ) -> Result<TastePriorMutateResp, KernelError> {
        if now_ns <= 0 {
            return Err(KernelError::InvalidInput(
                "now_ns must be positive".to_owned(),
            ));
        }
        let scope = taste_org_scope(&req.repo_root_hash);
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| KernelError::Storage(format!("begin mutate_taste_prior_tx: {e}")))?;
        let current_epoch: u64 = tx
            .query_row(
                "SELECT policy_epoch FROM org_policy_state WHERE org_scope = ?1",
                params![scope],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("read taste reset_epoch: {e}")))?
            .map(|v| u64::try_from(v).unwrap_or(0))
            .unwrap_or(0);
        if req.expected_reset_epoch != current_epoch {
            return Err(KernelError::PolicyDenied(format!(
                "taste reset_epoch mismatch: expected {}, current {current_epoch}",
                req.expected_reset_epoch
            )));
        }

        let (new_epoch, audit_key) = match req.action {
            TasteMutateAction::Forget => {
                let key = req.decision_key.as_deref().ok_or_else(|| {
                    KernelError::InvalidInput("Forget requires decision_key".to_owned())
                })?;
                validate_taste_decision_key(key)?;
                let changed = tx
                    .execute(
                        "UPDATE taste_priors SET forgotten_ns = ?1, updated_ns = ?1
                         WHERE repo_root_hash = ?2 AND decision_key = ?3",
                        params![now_ns, req.repo_root_hash.as_slice(), key],
                    )
                    .map_err(|e| KernelError::Storage(format!("forget taste prior: {e}")))?;
                if changed == 0 {
                    return Err(KernelError::InvalidInput(
                        "taste prior not found".to_owned(),
                    ));
                }
                (current_epoch, Some(key.to_owned()))
            }
            TasteMutateAction::PinRule => {
                let key = req.decision_key.as_deref().ok_or_else(|| {
                    KernelError::InvalidInput("PinRule requires decision_key".to_owned())
                })?;
                validate_taste_decision_key(key)?;
                let rule_id = req.pinned_rule_id.as_deref().ok_or_else(|| {
                    KernelError::InvalidInput("PinRule requires pinned_rule_id".to_owned())
                })?;
                if rule_id.trim().is_empty() || rule_id.len() > 128 {
                    return Err(KernelError::InvalidInput(
                        "pinned_rule_id must be 1..=128 bytes".to_owned(),
                    ));
                }
                let changed = tx
                    .execute(
                        "UPDATE taste_priors SET pinned_rule_id = ?1, updated_ns = ?2
                         WHERE repo_root_hash = ?3 AND decision_key = ?4 AND forgotten_ns IS NULL",
                        params![rule_id, now_ns, req.repo_root_hash.as_slice(), key],
                    )
                    .map_err(|e| KernelError::Storage(format!("pin taste prior: {e}")))?;
                if changed == 0 {
                    return Err(KernelError::PolicyDenied(
                        "taste prior missing or forgotten".to_owned(),
                    ));
                }
                (current_epoch, Some(key.to_owned()))
            }
            TasteMutateAction::ResetAll => {
                let next_epoch = current_epoch
                    .checked_add(1)
                    .ok_or_else(|| KernelError::Storage("taste reset_epoch overflow".to_owned()))?;
                let next_epoch_i64 = havo_checked_i64("policy_epoch", next_epoch)?;
                if current_epoch == 0 {
                    tx.execute(
                        "INSERT INTO org_policy_state (
                            org_scope, signer_set_epoch, policy_epoch, not_after_ns,
                            max_wall_ns, elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns
                        ) VALUES (?1, 0, ?2, ?3, 0, 0, 0, 0, ?4)",
                        params![scope, next_epoch_i64, i64::MAX, now_ns],
                    )
                    .map_err(|e| KernelError::Storage(format!("bootstrap taste epoch: {e}")))?;
                } else {
                    tx.execute(
                        "UPDATE org_policy_state SET policy_epoch = ?1, updated_ns = ?2
                         WHERE org_scope = ?3",
                        params![next_epoch_i64, now_ns, scope],
                    )
                    .map_err(|e| KernelError::Storage(format!("bump taste epoch: {e}")))?;
                }
                tx.execute(
                    "UPDATE taste_priors
                     SET accept_count = 0, reject_count = 0, forgotten_ns = NULL,
                         reset_epoch = ?1, updated_ns = ?2
                     WHERE repo_root_hash = ?3",
                    params![next_epoch_i64, now_ns, req.repo_root_hash.as_slice()],
                )
                .map_err(|e| KernelError::Storage(format!("reset taste priors: {e}")))?;
                (next_epoch, None)
            }
        };

        let ext = HavoExtV1 {
            schema_ver: HAVO_EXT_SCHEMA_VER,
            kind: HavoExtKind::TasteMutate,
            decision_key: audit_key,
            reset_epoch: Some(new_epoch),
            escape_incident_id: None,
        };
        let audit_event_id = enqueue_havo_audit_tx(
            &tx,
            AuditCategory::PolicyDecision,
            "havo:taste-mutate",
            &ext,
            now_ns,
        )?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("commit mutate_taste_prior_tx: {e}")))?;

        Ok(TastePriorMutateResp {
            reset_epoch: new_epoch,
            audit_event_id,
        })
    }

    /// Removes `taste_event_dedup` rows strictly older than `cutoff_ns` (`90 d` retention).
    pub fn prune_taste_event_dedup(&self, cutoff_ns: i64) -> Result<u64, KernelError> {
        let conn = self.lock()?;
        let removed = conn
            .execute(
                "DELETE FROM taste_event_dedup WHERE created_ns < ?1",
                params![cutoff_ns],
            )
            .map_err(|e| KernelError::Storage(format!("prune_taste_event_dedup: {e}")))?;
        Ok(removed as u64)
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
            timezone: None,
            last_scheduled_utc_ns: None,
            max_usd_per_day_micro_usd: None,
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

    #[test]
    fn open_read_only_succeeds_alongside_writer_and_rejects_writes() -> Result<(), KernelError> {
        let tmp = std::env::temp_dir().join(format!("srx-store-ro-test-{}.db", Uuid::now_v7()));
        let writer = KernelStore::open(&tmp)?;
        let aid = *Uuid::now_v7().as_bytes();
        let rec = LocalAutomationRecord {
            automation_id: aid,
            repo_root: "/tmp/repo".to_owned(),
            cron_expr: "*/5 * * * *".to_owned(),
            prompt_text: "Read-only check".to_owned(),
            autonomy_mode: 0,
            egress_tier: 0,
            enabled: true,
            last_run_ns: None,
            created_ns: 1_000,
            timezone: None,
            last_scheduled_utc_ns: None,
            max_usd_per_day_micro_usd: None,
        };
        writer.upsert_local_automation(&rec)?;

        let reader = KernelStore::open_read_only(&tmp)?;
        assert_eq!(reader.get_local_automation(aid)?, Some(rec));
        assert!(reader.delete_local_automation(aid).is_err());

        drop(reader);
        drop(writer);
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(tmp.with_extension("db-wal"));
        let _ = std::fs::remove_file(tmp.with_extension("db-shm"));
        let _ = std::fs::remove_file(tmp.with_extension("db.lock"));
        Ok(())
    }

    #[test]
    fn srx_assure_04_memory_fact_blocks_rank_amplification_and_roundtrips_clamped()
    -> Result<(), KernelError> {
        let tmp = std::env::temp_dir().join(format!(
            "srx-store-assure04-fact-{}.db",
            Uuid::now_v7().simple()
        ));
        let store = KernelStore::open(&tmp)?;
        let fid = Uuid::now_v7();
        let elevated = MemoryFactRecord {
            fact_id: fid,
            repo_id: "repo-alpha".to_owned(),
            fact_text: "Prefer deterministic checks.".to_owned(),
            trust_rank: TrustRank::OperatorSigned,
            valid_from_ns: 1_000,
            valid_to_ns: None,
            retired: false,
            created_ns: 1_000,
        };
        assert!(
            store
                .insert_memory_fact_checked(
                    &elevated,
                    &[TrustRank::VerifiedArtifact, TrustRank::RepoUnverified],
                )
                .is_err()
        );
        assert!(store.insert_memory_fact_checked(&elevated, &[]).is_err());

        let mut bidi = elevated.clone();
        bidi.trust_rank = TrustRank::RepoUnverified;
        bidi.fact_text = "bad\u{202E}fact".to_owned();
        assert!(
            store
                .insert_memory_fact_checked(&bidi, &[TrustRank::RepoUnverified])
                .is_err()
        );

        let mut bad_window = elevated.clone();
        bad_window.trust_rank = TrustRank::RepoUnverified;
        bad_window.valid_to_ns = Some(500);
        assert!(
            store
                .insert_memory_fact_checked(&bad_window, &[TrustRank::RepoUnverified])
                .is_err()
        );

        let mut secret_fact = elevated.clone();
        secret_fact.trust_rank = TrustRank::RepoUnverified;
        secret_fact.fact_text =
            format!("token={}{}", "ghp_", "0123456789abcdefghijklmnopqrstuvwxyz");
        assert!(
            store
                .insert_memory_fact_checked(&secret_fact, &[TrustRank::RepoUnverified])
                .is_err()
        );

        let clamped = MemoryFactRecord {
            trust_rank: TrustRank::clamp_non_amplifying(
                elevated.trust_rank,
                TrustRank::propagate_min(&[TrustRank::VerifiedArtifact, TrustRank::RepoUnverified]),
            ),
            ..elevated
        };
        store.insert_memory_fact_checked(
            &clamped,
            &[TrustRank::VerifiedArtifact, TrustRank::RepoUnverified],
        )?;
        let rows = store.list_memory_facts("repo-alpha")?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0], clamped);
        assert_eq!(rows[0].trust_rank, TrustRank::RepoUnverified);

        drop(store);
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(tmp.with_extension("db-wal"));
        let _ = std::fs::remove_file(tmp.with_extension("db-shm"));
        let _ = std::fs::remove_file(tmp.with_extension("db.lock"));
        Ok(())
    }

    #[test]
    fn srx_assure_04_bot_memory_and_taste_entry_enforce_min_input_rank() -> Result<(), KernelError>
    {
        let tmp = std::env::temp_dir().join(format!(
            "srx-store-assure04-bot-{}.db",
            Uuid::now_v7().simple()
        ));
        let store = KernelStore::open(&tmp)?;
        let rec = BotMemoryIndexRecord {
            entry_id: Uuid::now_v7(),
            bot_id: "bot-1".to_owned(),
            file_path: "memory/notes.md".to_owned(),
            trust_rank: TrustRank::VerifiedArtifact as u8,
            content_sha256: [7u8; 32],
            updated_ns: 2_000,
        };
        assert!(
            store
                .upsert_bot_memory_index_checked(&rec, &[TrustRank::ToolOutput])
                .is_err()
        );
        assert!(store.upsert_bot_memory_index_checked(&rec, &[]).is_err());
        let mut clamped = rec.clone();
        clamped.trust_rank = TrustRank::ToolOutput as u8;
        store.upsert_bot_memory_index_checked(
            &clamped,
            &[TrustRank::VerifiedArtifact, TrustRank::ToolOutput],
        )?;
        let listed = store.list_bot_memory_index("bot-1")?;
        assert_eq!(listed, vec![clamped]);

        assert!(
            format_taste_markdown_entry(
                "Keep functions concise.",
                TrustRank::OperatorSigned,
                &[TrustRank::RepoUnverified],
            )
            .is_err()
        );
        assert!(
            format_taste_markdown_entry(
                "bad --> comment",
                TrustRank::RepoUnverified,
                &[TrustRank::RepoUnverified],
            )
            .is_err()
        );
        assert!(
            format_taste_markdown_entry(
                "bad <!-- srx-trust: 4 --> spoof",
                TrustRank::RepoUnverified,
                &[TrustRank::RepoUnverified],
            )
            .is_err()
        );
        let secret_body = format!("use {}{}", "ghp_", "0123456789abcdefghijklmnopqrstuvwxyz");
        assert!(
            format_taste_markdown_entry(
                &secret_body,
                TrustRank::RepoUnverified,
                &[TrustRank::RepoUnverified],
            )
            .is_err()
        );
        assert!(
            format_taste_markdown_entry(
                "bad\u{202E}bidi",
                TrustRank::RepoUnverified,
                &[TrustRank::RepoUnverified],
            )
            .is_err()
        );
        let formatted = format_taste_markdown_entry(
            "Keep functions concise.",
            TrustRank::RepoUnverified,
            &[TrustRank::VerifiedArtifact, TrustRank::RepoUnverified],
        )?;
        assert_eq!(
            formatted,
            "<!-- srx-trust: 1 -->\nKeep functions concise.\n"
        );

        drop(store);
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(tmp.with_extension("db-wal"));
        let _ = std::fs::remove_file(tmp.with_extension("db-shm"));
        let _ = std::fs::remove_file(tmp.with_extension("db.lock"));
        Ok(())
    }

    #[test]
    fn assurance_evidence_cas_pin_roundtrip_and_rejects_non_positive_timestamp()
    -> Result<(), KernelError> {
        let store = KernelStore::open_in_memory()?;
        let owner = Uuid::now_v7();
        let d1 = ContentDigest::compute(b"sarif-evidence");
        let d2 = ContentDigest::compute(b"liveness-evidence");

        assert!(store.pin_assurance_evidence_cas(d1, owner, 0).is_err());
        assert!(store.pin_assurance_evidence_cas(d1, owner, -42).is_err());

        store.pin_assurance_evidence_cas(d1, owner, 1_000)?;
        store.pin_assurance_evidence_cas(d2, owner, 2_000)?;
        let mut expected = vec![d1, d2];
        expected.sort_by_key(|d| d.0);
        assert_eq!(
            store.list_cas_pins_by_owner(ASSURANCE_EVIDENCE_CAS_OWNER_KIND, owner)?,
            expected
        );

        assert_eq!(
            store.sweep_expired_cas_pins(ASSURANCE_EVIDENCE_CAS_OWNER_KIND, 1_000)?,
            1
        );
        assert_eq!(
            store.list_cas_pins_by_owner(ASSURANCE_EVIDENCE_CAS_OWNER_KIND, owner)?,
            vec![d2]
        );
        assert_eq!(
            store.unpin_cas_owner(ASSURANCE_EVIDENCE_CAS_OWNER_KIND, owner)?,
            1
        );
        assert!(
            store
                .list_cas_pins_by_owner(ASSURANCE_EVIDENCE_CAS_OWNER_KIND, owner)?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn security_rollback_journal_preserves_five_tables_and_blocks_open_until_replayed()
    -> Result<(), KernelError> {
        let dir = std::env::temp_dir().join(format!(
            "srx-rollback-journal-{}-{}",
            std::process::id(),
            system_now_ns()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| KernelError::Storage(e.to_string()))?;
        let dir = std::fs::canonicalize(&dir).map_err(|e| KernelError::Storage(e.to_string()))?;
        let db_path = dir.join("srx-kernel.db");
        let bak_path = canonical_backup_path_for(&db_path, KERNEL_SCHEMA_VERSION);

        // Create baseline DB and copy it as the pre-upgrade backup.
        let store = KernelStore::open_at(&db_path, 1_000)?;
        {
            let conn = store.lock()?;
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            let bak_str = bak_path.to_string_lossy().into_owned();
            conn.execute("VACUUM INTO ?1", params![bak_str])
                .map_err(|e| KernelError::Storage(format!("test VACUUM INTO failed: {e}")))?;
        }
        srx_sys::harden_regular_file_mode_0600(&bak_path, "test backup")
            .map_err(|e| KernelError::Storage(e.to_string()))?;

        // Record rows in all 5 non-rewindable tables after backup was taken.
        {
            let conn = store.lock()?;
            conn.execute(
                "INSERT INTO plugin_revocations
                    (target_kind, target_value, epoch, reason, tap_id, revoked_at_ns, expires_ns)
                 VALUES ('BundleDigest', ?1, 7, 'compromised', 'hub', 2000, NULL)",
                params!["a".repeat(64)],
            )
            .map_err(|e| KernelError::Storage(e.to_string()))?;
            conn.execute(
                "INSERT INTO plugin_taps
                    (tap_id, root_version, snapshot_version, timestamp_version, crl_epoch,
                     last_verified_ns, crl_expires_ns, trust_root_sha256)
                 VALUES ('hub', 3, 9, 12, 7, 2500, 9999, ?1)",
                params!["b".repeat(64)],
            )
            .map_err(|e| KernelError::Storage(e.to_string()))?;
            conn.execute(
                "INSERT INTO consumed_receipts
                    (receipt_id, manifest_commitment_hex, issuer_key_id, consumed_unix_ns)
                 VALUES ('rcpt-1', ?1, 'org-1', 2600)",
                params!["c".repeat(96)],
            )
            .map_err(|e| KernelError::Storage(e.to_string()))?;
            conn.execute(
                "INSERT INTO org_policy_state
                    (org_scope, signer_set_epoch, policy_epoch, not_after_ns, max_wall_ns,
                     elapsed_wall_ns, freeze_active, freeze_epoch, updated_ns)
                 VALUES ('acme', 4, 8, 9000, 5000, 100, 1, 2, 2700)",
                [],
            )
            .map_err(|e| KernelError::Storage(e.to_string()))?;
            conn.execute(
                "INSERT INTO paired_devices
                    (device_id, node_id, bio_p256_spki, surface_kind, role, revoked, revoked_ns, paired_ns)
                 VALUES (?1, ?2, NULL, 1, 1, 1, 2800, 1500)",
                params![[0x11u8; 16].as_slice(), [0x22u8; 32].as_slice()],
            )
            .map_err(|e| KernelError::Storage(e.to_string()))?;
        }
        // Test journal blocks open_at while present.
        let snap = store.snapshot_non_rewindable_security_rows()?;
        write_security_rollback_journal(&dir, &snap)?;
        assert!(KernelStore::open_at(&db_path, 3_000).is_err());
        clear_security_rollback_journal(&dir)?;
        drop(store);

        // Execute full rollback + replay.
        let rolled = rollback_kernel_db_with_security_replay(
            &db_path,
            &bak_path,
            KERNEL_SCHEMA_VERSION,
            42,
        )?;
        assert!(rolled.is_file());
        assert!(!security_rollback_journal_path(&dir).exists());

        // Reopen restored DB and verify all 5 tables survived.
        let restored = KernelStore::open_at(&db_path, 4_000)?;
        let post = restored.snapshot_non_rewindable_security_rows()?;
        assert_eq!(post.plugin_revocations.len(), 1);
        assert_eq!(post.plugin_revocations[0].epoch, 7);
        assert!(post.plugin_revocations[0].expires_ns.is_none());
        assert_eq!(post.plugin_taps.len(), 1);
        assert_eq!(post.plugin_taps[0].crl_epoch, 7);
        assert_eq!(post.consumed_receipts.len(), 1);
        assert_eq!(post.consumed_receipts[0].receipt_id, "rcpt-1");
        assert_eq!(post.org_policy_state.len(), 1);
        assert!(post.org_policy_state[0].freeze_active);
        assert_eq!(post.revoked_paired_devices.len(), 1);
        assert!(post.revoked_paired_devices[0].revoked);

        // Exempt backup survives finalize past 24h; sidecars are cleaned on finalize.
        let bak2 = migration_backup_path_for(&db_path, KERNEL_SCHEMA_VERSION);
        let mut bak2_wal_os = bak2.as_os_str().to_os_string();
        bak2_wal_os.push("-wal");
        let bak2_wal = PathBuf::from(bak2_wal_os);
        let mut bak2_shm_os = bak2.as_os_str().to_os_string();
        bak2_shm_os.push("-shm");
        let bak2_shm = PathBuf::from(bak2_shm_os);
        std::fs::write(&bak2, b"bak").map_err(|e| KernelError::Storage(e.to_string()))?;
        std::fs::write(&bak2_wal, b"wal").map_err(|e| KernelError::Storage(e.to_string()))?;
        std::fs::write(&bak2_shm, b"shm").map_err(|e| KernelError::Storage(e.to_string()))?;
        {
            let conn = restored.lock()?;
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                params![
                    MIGRATION_BACKUP_PATH_KEY,
                    bak2.to_string_lossy().into_owned()
                ],
            )
            .map_err(|e| KernelError::Storage(e.to_string()))?;
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, ?2)",
                params![MIGRATION_COMPLETED_NS_KEY, "1000"],
            )
            .map_err(|e| KernelError::Storage(e.to_string()))?;
        }
        assert!(!restored.finalize_migration_backup_with_exempt(
            1_000 + MIGRATION_BACKUP_HOLD_NS + 1,
            Some(&bak2)
        )?);
        assert!(bak2.exists());
        assert!(bak2_wal.exists());
        assert!(bak2_shm.exists());
        assert!(restored.finalize_migration_backup(1_000 + MIGRATION_BACKUP_HOLD_NS + 1)?);
        assert!(!bak2.exists());
        assert!(!bak2_wal.exists());
        assert!(!bak2_shm.exists());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn bootstrap_audit_drains_to_audit_v1_and_freeze_helper_reads_scope() -> Result<(), KernelError>
    {
        use srx_kernel::{BreakerConfig, OutboxRelay as _};

        let dir = std::env::temp_dir().join(format!(
            "srx-bootstrap-audit-0cb-{}-{}",
            std::process::id(),
            system_now_ns()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| KernelError::Storage(e.to_string()))?;
        let dir = std::fs::canonicalize(&dir).map_err(|e| KernelError::Storage(e.to_string()))?;
        let kernel_path = dir.join("srx-kernel.db");
        let audit_path = dir.join("srx-audit.db");
        let store = KernelStore::open_at(&kernel_path, 1_000)?;
        let audit = crate::AuditStore::open(&audit_path, BreakerConfig::default())?;

        assert!(!store.is_bootstrap_selfhost_frozen()?);
        store.upsert_org_policy_state(&OrgPolicyStateRow {
            org_scope: BOOTSTRAP_ORG_SCOPE.to_owned(),
            signer_set_epoch: 1,
            policy_epoch: 1,
            not_after_ns: 9_000_000_000,
            max_wall_ns: 8_000_000_000,
            elapsed_wall_ns: 0,
            freeze_active: true,
            freeze_epoch: 1,
            updated_ns: 1_100,
        })?;
        assert!(store.is_bootstrap_selfhost_frozen()?);

        let ext = BootstrapExtV1 {
            schema_ver: srx_kernel::BOOTSTRAP_EXT_SCHEMA_VER,
            action: "freeze_scope".to_owned(),
            generation: 2,
            manifest_sha256: Some("d".repeat(64)),
            candidate_oid: None,
            quorum_verified: 2,
            walkthrough_required: true,
            freeze_scope: Some(BOOTSTRAP_ORG_SCOPE.to_owned()),
            reason: Some("Emergency bootstrap pause".to_owned()),
        };
        store.enqueue_bootstrap_audit(&ext, "srx-verify", 1_200)?;

        let relay = crate::SqliteOutboxRelay::new(&store, &audit);
        let drained = relay.drain_batch(16, 1_300)?;
        assert_eq!(drained, 1);

        let events = audit.recent_events(10, Some(AuditCategory::PolicyDecision))?;
        assert_eq!(events.len(), 1);
        let parsed = BootstrapExtV1::extract_from_payload_jcs(&events[0].payload_jcs)?;
        assert!(parsed.is_some());
        let extracted = BootstrapExtV1::extract_from_ext_jcs(&events[0].payload_jcs)?;
        assert_eq!(extracted, Some(ext));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn open_at_prunes_orphaned_migration_backup_sidecars_only() -> Result<(), KernelError> {
        let dir = std::env::temp_dir().join(format!(
            "srx-orphan-sidecars-{}-{}",
            std::process::id(),
            system_now_ns()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| KernelError::Storage(e.to_string()))?;
        let dir = std::fs::canonicalize(&dir).map_err(|e| KernelError::Storage(e.to_string()))?;
        let db_path = dir.join("srx-kernel.db");

        // Orphaned sidecars (no parent .bak file) must be removed on open_at.
        let orphan_wal = dir.join("srx-kernel.db.pre-v21.bak-wal");
        let orphan_shm = dir.join("srx-kernel.db.pre-v21.bak-shm");
        std::fs::write(&orphan_wal, b"orphan-wal")
            .map_err(|e| KernelError::Storage(e.to_string()))?;
        std::fs::write(&orphan_shm, b"orphan-shm")
            .map_err(|e| KernelError::Storage(e.to_string()))?;

        // Live backup + its sidecars must be preserved.
        let live_bak = dir.join("srx-kernel.db.pre-v27.bak");
        let live_wal = dir.join("srx-kernel.db.pre-v27.bak-wal");
        let live_shm = dir.join("srx-kernel.db.pre-v27.bak-shm");
        std::fs::write(&live_bak, b"live-bak").map_err(|e| KernelError::Storage(e.to_string()))?;
        std::fs::write(&live_wal, b"live-wal").map_err(|e| KernelError::Storage(e.to_string()))?;
        std::fs::write(&live_shm, b"live-shm").map_err(|e| KernelError::Storage(e.to_string()))?;

        // Symlinked sidecar must neither be deleted nor followed.
        #[cfg(unix)]
        let (sentinel, sym_wal) = {
            let sentinel = dir.join("sentinel.txt");
            let sym_wal = dir.join("srx-kernel.db.pre-v22.bak-wal");
            std::fs::write(&sentinel, b"keep-me")
                .map_err(|e| KernelError::Storage(e.to_string()))?;
            std::os::unix::fs::symlink(&sentinel, &sym_wal)
                .map_err(|e| KernelError::Storage(e.to_string()))?;
            (sentinel, sym_wal)
        };

        let store = KernelStore::open_at(&db_path, 1_000)?;
        drop(store);

        assert!(!orphan_wal.exists(), "orphaned -wal should be pruned");
        assert!(!orphan_shm.exists(), "orphaned -shm should be pruned");
        assert!(live_bak.exists(), "live .bak must remain");
        assert!(live_wal.exists(), "live .bak-wal must remain");
        assert!(live_shm.exists(), "live .bak-shm must remain");
        #[cfg(unix)]
        {
            assert!(
                std::fs::symlink_metadata(&sym_wal).is_ok(),
                "symlinked sidecar must not be removed"
            );
            assert_eq!(
                std::fs::read(&sentinel).map_err(|e| KernelError::Storage(e.to_string()))?,
                b"keep-me"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
