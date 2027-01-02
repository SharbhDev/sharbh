//! Daemon-owned disposable `srx-wasm` PTC worker supervisor, taint table, CAS spill, and audit (`FF-039`).

use crate::DaemonError;
use crate::ptc_crypto::{
    CheckpointAadMeta, FileSealKeyCustody, PtcKeyCustody, seal_checkpoint_payload,
    unseal_checkpoint_payload,
};
use crate::sup::locate_sibling_or_path;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_kernel::mcp_wire::scrub_mcp_json_value;
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, IdempotencyKey, MicroUsd, OutboxSeq, PtcConfig, SecretMatcher,
    SecurityAxes, Sha256Digest, SwarmComputeReceiptInput, to_jcs,
};
use srx_policy::{
    AgentPolicyGate, AgentToolPolicyInput, CedarPolicyEngine, LinearSecretMatcher, PolicyVerdict,
    classify_agent_tool, redact_json_leaves_in_place,
};
use srx_proto::ptc::{
    CMD_PTC_WORKER_BATCH_REP, CMD_PTC_WORKER_BATCH_REQ, CMD_PTC_WORKER_CANCEL,
    CMD_PTC_WORKER_CHECKPOINT, CMD_PTC_WORKER_DONE, CMD_PTC_WORKER_RESUME, CMD_PTC_WORKER_START,
    CMD_PTC_WORKER_SUSPEND, PTC_BATCH_INLINE_CAP_BYTES, PtcBatchItemError, PtcCancelReq,
    PtcCasHandle, PtcDiagCode, PtcDiagnostic, PtcExecutionTrace, PtcOrigin, PtcPreimageEntry,
    PtcReadSpanRep, PtcReadSpanReq, PtcResumeReq, PtcRunRep, PtcRunReq, PtcScriptOutcome,
    PtcStatusRep, PtcStatusReq, PtcWorkerBatchRep, PtcWorkerBatchReq, PtcWorkerCallItem,
    PtcWorkerCallReply, PtcWorkerCancel, PtcWorkerCheckpoint, PtcWorkerDone, PtcWorkerResumeStart,
    PtcWorkerStart, PtcWorkerSuspend, TurnRollbackHandle,
};
use srx_proto::{
    ActionRisk, AgentMode, ContentDigest, FrameFlags, INLINE_PAYLOAD_CAP, MAX_FRAME_BYTES,
    McpScopePolicy, ProtoVersion, RpcEnvelope, SessionId, SocketPlane, StreamSeqTracker,
    SurfaceKind, TrustRank, read_wire_frame, write_wire_frame,
};
use srx_sandbox::{
    ChildProcessHandle, JailPlan, scrub_child_env, spawn_confined_process, terminate_process_group,
};
use srx_store::{AuditStore, KernelStore, PTC_PREIMAGE_CAS_OWNER_KIND, PtcCheckpointRow};
use srx_sys::workspace_ro::{
    DEFAULT_RO_MAX_GLOB_RESULTS, DEFAULT_RO_MAX_GREP_MATCHES, DEFAULT_RO_MAX_LIST_ENTRIES,
    DEFAULT_RO_MAX_READ_BYTES, HARD_MAX_RO_GLOB_RESULTS, HARD_MAX_RO_GREP_MATCHES,
    HARD_MAX_RO_LIST_ENTRIES, HARD_MAX_RO_READ_BYTES, glob_files_ro, grep_search_ro,
    is_denied_ro_path, list_dir_ro, read_file_ro,
};
use srx_sys::{ConfinedDir, NativeFs, OsClock, OsFs, SystemClock};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, watch};
use zeroize::Zeroizing;

const PTC_CANCEL_GRACE: Duration = Duration::from_millis(200);
const DEFAULT_READ_CAS_SPAN_MAX_BYTES: usize = 16 * 1024;
const HARD_MAX_READ_CAS_SPAN_BYTES: usize = 32 * 1024;
const MAX_PTC_MUTATION_FILE_BYTES: u64 = 1024 * 1024;
const MAX_PTC_RESUME_SEQ: u32 = 64;
const MAX_RECENT_PTC_SLOTS: usize = 256;

type SpilledSlotKey = (SessionId, u64, u32);

#[derive(Clone, Debug)]
struct SpilledSlotMeta {
    digest: ContentDigest,
    total_bytes: u64,
    trust_rank: TrustRank,
}
const MAX_PTC_SEALED_BLOB_BYTES: u64 =
    (srx_proto::ptc::PTC_MAX_CHECKPOINT_BYTES as u64) + 2 * 1024 * 1024;
const MAX_GIT_REF_FILE_BYTES: u64 = 4_096;
const MAX_GIT_PACKED_REFS_BYTES: u64 = 4 * 1024 * 1024;

fn reject_dir_symlink(dir: &Path) -> Result<(), DaemonError> {
    if let Ok(meta) = std::fs::symlink_metadata(dir)
        && meta.file_type().is_symlink()
    {
        return Err(DaemonError::BadRequest(format!(
            "directory must not be a symlink: {}",
            dir.display()
        )));
    }
    Ok(())
}

fn read_regular_file_capped_nofollow(
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, std::io::Error> {
    srx_sys::read_regular_file_capped(path, max_bytes, "ptc file")
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))
}

fn verify_confined_no_parent_symlink(root: &Path, rel_path: &str) -> Result<(), String> {
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!("symlink component denied in '{rel_path}'"));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => return Err(format!("stat component failed for '{rel_path}': {e}")),
                }
            }
            Component::CurDir => continue,
            _ => return Err(format!("unsafe path component in '{rel_path}'")),
        }
    }
    Ok(())
}

/// Authoritative per-`exec_id` slot entry kept strictly private inside `srxd`.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PtcSlotEntry {
    digest: ContentDigest,
    trust_rank: TrustRank,
    exec_id: u64,
    scrubbed_bytes: Vec<u8>,
}

/// Encrypted envelope stored in `CAS` for a suspended `v0.2.0` PTC checkpoint.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PtcSealedCheckpointPayload {
    run_req: PtcRunReq,
    resume_seq: u32,
    pending_batch_req: PtcWorkerBatchReq,
    script_sha256: ContentDigest,
    pending_call_hash: [u8; 32],
    vm_checkpoint_bytes: Vec<u8>,
    slot_table: BTreeMap<u32, PtcSlotEntry>,
    next_slot_id: u32,
    preimage_entries: Vec<PtcPreimageEntry>,
    min_taint_out: TrustRank,
    total_redacted_hits: u32,
    tool_name: String,
    server_id: Option<String>,
    resource_path: String,
    action_risk: ActionRisk,
    non_reversible: bool,
    reason: String,
}

struct SuspendRequest {
    pending_batch_req: PtcWorkerBatchReq,
    tool_name: String,
    server_id: Option<String>,
    resource_path: String,
    action_risk: ActionRisk,
    non_reversible: bool,
    reason: String,
}

struct ActivePtcRun {
    session_id: SessionId,
    cancel_tx: watch::Sender<bool>,
    cancel_reason: Arc<Mutex<Option<String>>>,
    vm_ops_used: Arc<AtomicU64>,
    host_calls_used: Arc<AtomicU32>,
    peak_heap_bytes: Arc<AtomicU64>,
}

struct ActiveRunGuard<'a> {
    runs: &'a Mutex<BTreeMap<u64, ActivePtcRun>>,
    exec_id: u64,
}

impl Drop for ActiveRunGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.runs.lock() {
            guard.remove(&self.exec_id);
        }
    }
}

/// Optional inputs bundling `srxd` execution context for [`PtcSupervisor::run_ptc`].
pub struct PtcRunCtx<'a, F> {
    pub workspace_root: &'a Path,
    pub state_dir: &'a Path,
    pub policy_engine: &'a RwLock<CedarPolicyEngine>,
    pub axes: SecurityAxes,
    pub agent_mode: AgentMode,
    pub surface_kind: SurfaceKind,
    pub mcp_scope: Option<&'a McpScopePolicy>,
    pub kernel_db: Option<&'a Arc<Mutex<KernelStore>>>,
    pub audit_db: &'a Arc<Mutex<AuditStore>>,
    pub mcp_caller: F,
}

/// Resident daemon supervisor spawning disposable OS-confined `srx-wasm` PTC workers.
pub struct PtcSupervisor {
    config: Mutex<PtcConfig>,
    worker_sem: Arc<Semaphore>,
    max_workers: u32,
    wasm_bin_override: Mutex<Option<PathBuf>>,
    seal_key_custody: Mutex<Option<Arc<dyn PtcKeyCustody>>>,
    active_runs: Mutex<BTreeMap<u64, ActivePtcRun>>,
    recent_slots: Mutex<VecDeque<(SpilledSlotKey, SpilledSlotMeta)>>,
}

impl PtcSupervisor {
    /// Creates a new supervisor enforcing `config.max_workers` concurrent PTC workers.
    pub fn new(config: PtcConfig) -> Self {
        let cap = config
            .max_workers
            .clamp(1, srx_kernel::HARD_MAX_PTC_WORKERS);
        Self {
            config: Mutex::new(config),
            worker_sem: Arc::new(Semaphore::new(cap as usize)),
            max_workers: cap,
            wasm_bin_override: Mutex::new(None),
            seal_key_custody: Mutex::new(None),
            active_runs: Mutex::new(BTreeMap::new()),
            recent_slots: Mutex::new(VecDeque::new()),
        }
    }

    /// Records metadata for a spilled `CAS` slot so `CMD_PTC_READ_SPAN` can serve it safely.
    pub fn record_spilled_slot(
        &self,
        session_id: SessionId,
        exec_id: u64,
        slot_id: u32,
        digest: ContentDigest,
        total_bytes: u64,
        trust_rank: TrustRank,
    ) {
        let Ok(mut guard) = self.recent_slots.lock() else {
            return;
        };
        let key = (session_id, exec_id, slot_id);
        let meta = SpilledSlotMeta {
            digest,
            total_bytes,
            trust_rank,
        };
        if let Some(pos) = guard.iter().position(|(k, _)| *k == key) {
            let _ = guard.remove(pos);
        } else if guard.len() >= MAX_RECENT_PTC_SLOTS {
            let _ = guard.pop_front();
        }
        guard.push_back((key, meta));
    }

    /// Reads a bounded, secret-scrubbed slice of a spilled `CAS` slot scoped to session and run.
    pub fn read_spilled_span(
        &self,
        state_dir: &Path,
        req: &PtcReadSpanReq,
    ) -> Result<PtcReadSpanRep, DaemonError> {
        req.validate().map_err(DaemonError::BadRequest)?;
        let key = (req.session_id, req.exec_id, req.slot_id);
        let meta = {
            let guard = self
                .recent_slots
                .lock()
                .map_err(|_| DaemonError::Io("recent_slots lock poisoned".to_owned()))?;
            guard
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, m)| m.clone())
        }
        .ok_or_else(|| {
            DaemonError::BadRequest(format!(
                "unknown or expired PTC slot_id={} for exec_id={}",
                req.slot_id, req.exec_id
            ))
        })?;
        let cas_dir = state_dir.join("cas");
        reject_dir_symlink(&cas_dir)?;
        let blob_path = cas_dir.join(format!("ptc-{}.blob", hex_lower(&meta.digest.0)));
        let bytes =
            read_regular_file_capped_nofollow(&blob_path, srx_proto::ptc::HARD_MAX_PTC_HEAP_BYTES)
                .map_err(|e| {
                    DaemonError::BadRequest(format!("missing spilled PTC CAS blob: {e}"))
                })?;
        if sha256_digest(&bytes) != meta.digest {
            return Err(DaemonError::Store(
                "spilled PTC CAS blob digest mismatch".to_owned(),
            ));
        }
        let total = bytes.len();
        let _ = (meta.total_bytes, meta.trust_rank);
        let start = usize::try_from(req.offset).unwrap_or(usize::MAX).min(total);
        let end = start.saturating_add(req.max_bytes as usize).min(total);
        let raw_slice = String::from_utf8_lossy(&bytes[start..end]);
        let (scrubbed, _) = LinearSecretMatcher::default().redact(&raw_slice);
        Ok(PtcReadSpanRep {
            exec_id: req.exec_id,
            slot_id: req.slot_id,
            offset: start as u64,
            total_bytes: total as u64,
            data_utf8: scrubbed,
            eof: end >= total,
        })
    }

    /// Overrides the master checkpoint seal-key custody backend (used by deterministic tests).
    pub fn set_seal_key_custody(&self, custody: Option<Arc<dyn PtcKeyCustody>>) {
        if let Ok(mut guard) = self.seal_key_custody.lock() {
            *guard = custody;
        }
    }

    fn load_master_seal_key(
        &self,
        state_dir: &Path,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, DaemonError> {
        let override_opt = self.seal_key_custody.lock().ok().and_then(|g| g.clone());
        match override_opt {
            Some(c) => c.load_or_create_master_key(),
            None => FileSealKeyCustody::new(state_dir.to_path_buf()).load_or_create_master_key(),
        }
    }

    /// Applies an explicit LIFO rollback from a completed-run [`TurnRollbackHandle`].
    pub fn apply_turn_rollback(
        &self,
        workspace_root: &Path,
        state_dir: &Path,
        kernel_db: Option<&Arc<Mutex<KernelStore>>>,
        handle: &TurnRollbackHandle,
    ) -> Result<Vec<String>, DaemonError> {
        handle.validate().map_err(DaemonError::BadRequest)?;
        let cas_dir = state_dir.join("cas");
        Ok(rollback_preimages_lifo(
            workspace_root,
            &cas_dir,
            kernel_db,
            handle.session_id,
            handle.exec_id,
            &handle.entries,
        ))
    }

    /// Reaps expired unconsumed PTC checkpoints from `kernel_db`.
    pub fn reap_expired_checkpoints(
        &self,
        _state_dir: &Path,
        kernel_db: &Arc<Mutex<KernelStore>>,
        now_ns: i64,
    ) -> Result<usize, DaemonError> {
        let count = kernel_db
            .lock()
            .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?
            .reap_expired_ptc_checkpoints(now_ns)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        Ok(count)
    }

    /// Overrides the `srx-wasm` binary path (used by integration tests).
    pub fn set_wasm_bin_override(&self, path: Option<PathBuf>) {
        if let Ok(mut guard) = self.wasm_bin_override.lock() {
            *guard = path;
        }
    }

    /// Returns a snapshot of the active [`PtcConfig`].
    pub fn current_config(&self) -> PtcConfig {
        self.config
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| PtcConfig {
                enabled: false,
                ..PtcConfig::default()
            })
    }

    /// Updates the runtime [`PtcConfig`] (tighten-only callers should resolve via `DefaultConfigResolver`).
    pub fn set_config(&self, cfg: PtcConfig) {
        if let Ok(mut guard) = self.config.lock() {
            *guard = cfg;
        }
    }

    /// Returns live worker utilization and resource meters for `CMD_PTC_STATUS` (`0x0333`).
    pub fn status(&self, req: PtcStatusReq) -> PtcStatusRep {
        let Ok(guard) = self.active_runs.lock() else {
            return PtcStatusRep {
                active_workers: 0,
                max_workers: self.max_workers,
                vm_ops_used: 0,
                host_calls_used: 0,
                peak_heap_bytes: 0,
            };
        };
        let active_workers = u32::try_from(guard.len()).unwrap_or(u32::MAX);
        let mut vm_ops_used = 0u64;
        let mut host_calls_used = 0u32;
        let mut peak_heap_bytes = 0u64;
        if let Some(target_id) = req.exec_id {
            if let Some(run) = guard.get(&target_id) {
                vm_ops_used = run.vm_ops_used.load(Ordering::Relaxed);
                host_calls_used = run.host_calls_used.load(Ordering::Relaxed);
                peak_heap_bytes = run.peak_heap_bytes.load(Ordering::Relaxed);
            }
        } else {
            for run in guard.values() {
                vm_ops_used = vm_ops_used.saturating_add(run.vm_ops_used.load(Ordering::Relaxed));
                host_calls_used =
                    host_calls_used.saturating_add(run.host_calls_used.load(Ordering::Relaxed));
                peak_heap_bytes = peak_heap_bytes.max(run.peak_heap_bytes.load(Ordering::Relaxed));
            }
        }
        PtcStatusRep {
            active_workers,
            max_workers: self.max_workers,
            vm_ops_used,
            host_calls_used,
            peak_heap_bytes,
        }
    }

    /// Signals cooperative cancellation to one active PTC worker matching `exec_id` and `session_id`.
    pub fn cancel_run(&self, req: PtcCancelReq, reason: &str) -> bool {
        let Ok(guard) = self.active_runs.lock() else {
            return false;
        };
        let Some(run) = guard.get(&req.exec_id) else {
            return false;
        };
        if run.session_id != req.session_id {
            return false;
        }
        if let Ok(mut r) = run.cancel_reason.lock() {
            *r = Some(reason.to_owned());
        }
        let _ = run.cancel_tx.send(true);
        true
    }

    /// Signals immediate cancellation to every active PTC worker (used on CRL revoke / shutdown).
    pub fn cancel_all(&self, reason: &str) -> usize {
        let Ok(guard) = self.active_runs.lock() else {
            return 0;
        };
        let mut count = 0usize;
        for run in guard.values() {
            if let Ok(mut r) = run.cancel_reason.lock() {
                *r = Some(reason.to_owned());
            }
            let _ = run.cancel_tx.send(true);
            count += 1;
        }
        count
    }

    fn resolve_wasm_bin(&self) -> Result<PathBuf, DaemonError> {
        if let Ok(guard) = self.wasm_bin_override.lock()
            && let Some(ref p) = *guard
        {
            return Ok(p.clone());
        }
        locate_sibling_or_path("srx-wasm")
            .ok_or_else(|| DaemonError::BadRequest("ptc=off: srx-wasm binary not found".to_owned()))
    }

    /// Runs one disposable OS-confined `srx-wasm --worker-ptc --worker-fd <fd>` execution.
    pub async fn run_ptc<F>(
        &self,
        req: PtcRunReq,
        ctx: PtcRunCtx<'_, F>,
    ) -> Result<PtcRunRep, DaemonError>
    where
        F: Fn(&str, &str, &serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync,
    {
        self.run_ptc_with_posture(req, ctx, TrustRank::VerifiedArtifact, false)
            .await
    }

    /// Runs one PTC execution with explicit caller taint floor and optional read-only lock.
    pub async fn run_ptc_with_posture<F>(
        &self,
        req: PtcRunReq,
        ctx: PtcRunCtx<'_, F>,
        initial_taint: TrustRank,
        force_readonly: bool,
    ) -> Result<PtcRunRep, DaemonError>
    where
        F: Fn(&str, &str, &serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync,
    {
        req.validate().map_err(DaemonError::BadRequest)?;
        let mut cfg = self.current_config();
        if force_readonly {
            cfg.allow_mutations = false;
        }
        if !cfg.enabled {
            return Err(DaemonError::BadRequest(
                "ptc=off: ptc.enabled is false".to_owned(),
            ));
        }
        let wasm_bin = self.resolve_wasm_bin()?;
        let limits = cfg.limits.clamp(&req.limits);
        let wall_limit = Duration::from_millis(limits.total_wall_timeout_ms);
        let started = Instant::now();
        let deadline = started + wall_limit;

        let script_sha256 = sha256_digest(&req.script_utf8);
        let _permit = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            Arc::clone(&self.worker_sem).acquire_owned(),
        )
        .await
        .map_err(|_| DaemonError::BadRequest("ptc worker queue timeout".to_owned()))?
        .map_err(|_| DaemonError::Io("ptc semaphore closed".to_owned()))?;

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancel_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let vm_ops_used = Arc::new(AtomicU64::new(0));
        let host_calls_used = Arc::new(AtomicU32::new(0));
        let peak_heap_bytes = Arc::new(AtomicU64::new(0));

        {
            let mut guard = self
                .active_runs
                .lock()
                .map_err(|_| DaemonError::Io("active_runs lock poisoned".to_owned()))?;
            if guard.contains_key(&req.exec_id) {
                return Err(DaemonError::BadRequest(format!(
                    "duplicate active ptc exec_id {}",
                    req.exec_id
                )));
            }
            guard.insert(
                req.exec_id,
                ActivePtcRun {
                    session_id: req.session_id,
                    cancel_tx,
                    cancel_reason: Arc::clone(&cancel_reason),
                    vm_ops_used: Arc::clone(&vm_ops_used),
                    host_calls_used: Arc::clone(&host_calls_used),
                    peak_heap_bytes: Arc::clone(&peak_heap_bytes),
                },
            );
        }
        let _guard = ActiveRunGuard {
            runs: &self.active_runs,
            exec_id: req.exec_id,
        };

        let (mut child, reader_file, mut writer_file) =
            spawn_ptc_worker(&wasm_bin, ctx.workspace_root, false)?;

        // Direct CMD_PTC_WORKER_START handshake (no ClientHello).
        let start_msg = PtcWorkerStart {
            exec_id: req.exec_id,
            script_utf8: req.script_utf8.clone(),
            is_codemode_plan_json: req.is_codemode_plan_json,
            limits,
            allowed_tool_names: req.declared_capabilities.clone(),
        };
        let mut send_seq = 0u64;
        if let Err(err) =
            write_ptc_frame(&mut writer_file, send_seq, CMD_PTC_WORKER_START, &start_msg)
        {
            let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
            return Err(err);
        }
        send_seq = send_seq.saturating_add(1);

        self.drive_worker_loop(
            req,
            0,
            ctx,
            &cfg,
            script_sha256,
            limits,
            deadline,
            started,
            child,
            reader_file,
            writer_file,
            send_seq,
            cancel_rx,
            cancel_reason,
            vm_ops_used,
            host_calls_used,
            peak_heap_bytes,
            BTreeMap::new(),
            1,
            Vec::new(),
            0,
            initial_taint,
            initial_taint,
            None,
        )
        .await
    }

    /// Resumes a suspended `v0.2.0` PTC checkpoint (`CMD_PTC_RESUME`, `0x0331`).
    pub async fn resume_ptc<F>(
        &self,
        resume_req: PtcResumeReq,
        ctx: PtcRunCtx<'_, F>,
    ) -> Result<PtcRunRep, DaemonError>
    where
        F: Fn(&str, &str, &serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync,
    {
        resume_req.validate().map_err(DaemonError::BadRequest)?;
        let cfg = self.current_config();
        if !cfg.enabled {
            return Err(DaemonError::BadRequest(
                "ptc=off: ptc.enabled is false".to_owned(),
            ));
        }
        let kdb = ctx.kernel_db.ok_or_else(|| {
            DaemonError::BadRequest("CMD_PTC_RESUME requires persistent kernel_db".to_owned())
        })?;
        let now_ns = SystemClock.now_ns();
        let row = {
            let guard = kdb
                .lock()
                .map_err(|_| DaemonError::Io("kernel_db lock poisoned".to_owned()))?;
            guard
                .consume_ptc_checkpoint(
                    resume_req.checkpoint_id,
                    resume_req.session_id.0,
                    resume_req.approval_nonce,
                    now_ns,
                )
                .map_err(|e| DaemonError::Store(e.to_string()))?
        }
        .ok_or_else(|| {
            DaemonError::BadRequest(
                "ptc checkpoint missing, expired, or approval nonce replayed".to_owned(),
            )
        })?;

        let cas_dir = ctx.state_dir.join("cas");
        let ciphertext = read_cas_ckpt_blob(&cas_dir, &row.cas_digest)?;
        let master = self.load_master_seal_key(ctx.state_dir)?;
        let aad_meta = CheckpointAadMeta {
            checkpoint_id: &row.checkpoint_id,
            session_id: &row.session_id,
            exec_id: row.exec_id,
            resume_seq: row.resume_seq,
            approval_nonce: &row.approval_nonce,
            head_oid: &row.head_oid,
            touched_digests_json: &row.touched_digests_json,
            expires_ns: row.expires_ns,
        };
        let plaintext = unseal_checkpoint_payload(&master, &aad_meta, row.aead_nonce, &ciphertext)?;
        let mut payload: PtcSealedCheckpointPayload = decode_exact_postcard(&plaintext)?;
        drop(plaintext);
        let _ = std::fs::remove_file(cas_ckpt_path(&cas_dir, &row.cas_digest));

        if sha256_digest(&payload.run_req.script_utf8) != payload.script_sha256 {
            return Err(DaemonError::BadRequest(
                "ptc checkpoint script digest mismatch".to_owned(),
            ));
        }
        let encoded_pending = postcard::to_allocvec(&payload.pending_batch_req)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        if sha256_digest(&encoded_pending).0 != payload.pending_call_hash {
            return Err(DaemonError::BadRequest(
                "ptc checkpoint pending batch hash mismatch".to_owned(),
            ));
        }

        let started = Instant::now();
        let req = payload.run_req.clone();
        let limits = cfg.limits.clamp(&req.limits);
        let deadline = started + Duration::from_millis(limits.total_wall_timeout_ms);

        // Validate optional receipt expiry when present.
        if let Some(ref receipt) = resume_req.approval_receipt
            && receipt.expires_ns <= now_ns
        {
            let rolled = rollback_preimages_lifo(
                ctx.workspace_root,
                &cas_dir,
                ctx.kernel_db,
                req.session_id,
                req.exec_id,
                &payload.preimage_entries,
            );
            let trace = PtcExecutionTrace {
                exec_id: req.exec_id,
                script_sha256: payload.script_sha256,
                vm_ops_used: 0,
                host_calls_used: 0,
                peak_heap_bytes: 0,
                wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                taint_rank_in: TrustRank::OperatorSigned,
                taint_rank_out: payload.min_taint_out,
                rule_id: Some("approval-receipt-expired".to_owned()),
                redacted_hits: payload.total_redacted_hits,
                completed_calls: Vec::new(),
                rolled_back_paths: rolled,
                rollback_handle: None,
            };
            record_ptc_audit(ctx.audit_db, &trace, "policy_blocked", &req.session_id);
            return Ok(PtcRunRep {
                outcome: PtcScriptOutcome::PolicyBlocked {
                    diagnostic: PtcDiagnostic {
                        code: PtcDiagCode::E009PolicyBlocked,
                        line: 1,
                        col: 1,
                        span_len: 0,
                        message: "approval receipt expired".to_owned(),
                        fix_hint: "Re-run and approve before expiry.".to_owned(),
                        batch_errors: Vec::new(),
                        completed_calls: Vec::new(),
                        retryable: false,
                    },
                },
                log_utf8: Vec::new(),
                trace,
            });
        }
        if let Some(ref dec) = resume_req.declassification
            && dec.expires_ns <= now_ns
        {
            let rolled = rollback_preimages_lifo(
                ctx.workspace_root,
                &cas_dir,
                ctx.kernel_db,
                req.session_id,
                req.exec_id,
                &payload.preimage_entries,
            );
            let trace = PtcExecutionTrace {
                exec_id: req.exec_id,
                script_sha256: payload.script_sha256,
                vm_ops_used: 0,
                host_calls_used: 0,
                peak_heap_bytes: 0,
                wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                taint_rank_in: TrustRank::OperatorSigned,
                taint_rank_out: payload.min_taint_out,
                rule_id: Some("declassification-receipt-expired".to_owned()),
                redacted_hits: payload.total_redacted_hits,
                completed_calls: Vec::new(),
                rolled_back_paths: rolled,
                rollback_handle: None,
            };
            record_ptc_audit(ctx.audit_db, &trace, "policy_blocked", &req.session_id);
            return Ok(PtcRunRep {
                outcome: PtcScriptOutcome::PolicyBlocked {
                    diagnostic: PtcDiagnostic {
                        code: PtcDiagCode::E010TaintViolation,
                        line: 1,
                        col: 1,
                        span_len: 0,
                        message: "declassification receipt expired".to_owned(),
                        fix_hint: "Re-run and issue a fresh receipt.".to_owned(),
                        batch_errors: Vec::new(),
                        completed_calls: Vec::new(),
                        retryable: false,
                    },
                },
                log_utf8: Vec::new(),
                trace,
            });
        }

        // Denied approval rolls back prior local mutations cleanly in LIFO order.
        if !resume_req.approved {
            let rolled = rollback_preimages_lifo(
                ctx.workspace_root,
                &cas_dir,
                ctx.kernel_db,
                req.session_id,
                req.exec_id,
                &payload.preimage_entries,
            );
            let trace = PtcExecutionTrace {
                exec_id: req.exec_id,
                script_sha256: payload.script_sha256,
                vm_ops_used: 0,
                host_calls_used: 0,
                peak_heap_bytes: 0,
                wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                taint_rank_in: TrustRank::OperatorSigned,
                taint_rank_out: payload.min_taint_out,
                rule_id: Some("ptc-approval-denied".to_owned()),
                redacted_hits: payload.total_redacted_hits,
                completed_calls: Vec::new(),
                rolled_back_paths: rolled,
                rollback_handle: None,
            };
            record_ptc_audit(ctx.audit_db, &trace, "policy_blocked", &req.session_id);
            return Ok(PtcRunRep {
                outcome: PtcScriptOutcome::PolicyBlocked {
                    diagnostic: PtcDiagnostic {
                        code: PtcDiagCode::E009PolicyBlocked,
                        line: 1,
                        col: 1,
                        span_len: 0,
                        message: "operator denied suspended PTC action".to_owned(),
                        fix_hint: "Prior local mutations were rolled back.".to_owned(),
                        batch_errors: Vec::new(),
                        completed_calls: Vec::new(),
                        retryable: false,
                    },
                },
                log_utf8: Vec::new(),
                trace,
            });
        }

        if !cfg.allow_mutations {
            let rolled = rollback_preimages_lifo(
                ctx.workspace_root,
                &cas_dir,
                ctx.kernel_db,
                req.session_id,
                req.exec_id,
                &payload.preimage_entries,
            );
            let trace = PtcExecutionTrace {
                exec_id: req.exec_id,
                script_sha256: payload.script_sha256,
                vm_ops_used: 0,
                host_calls_used: 0,
                peak_heap_bytes: 0,
                wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                taint_rank_in: TrustRank::OperatorSigned,
                taint_rank_out: payload.min_taint_out,
                rule_id: Some("ptc-mutation-forbidden".to_owned()),
                redacted_hits: payload.total_redacted_hits,
                completed_calls: Vec::new(),
                rolled_back_paths: rolled,
                rollback_handle: None,
            };
            record_ptc_audit(ctx.audit_db, &trace, "policy_blocked", &req.session_id);
            return Ok(PtcRunRep {
                outcome: PtcScriptOutcome::PolicyBlocked {
                    diagnostic: PtcDiagnostic {
                        code: PtcDiagCode::E004MutationForbidden,
                        line: 1,
                        col: 1,
                        span_len: 0,
                        message: "ptc-mutation-forbidden".to_owned(),
                        fix_hint: "Re-enable ptc.allow_mutations before resuming mutations."
                            .to_owned(),
                        batch_errors: Vec::new(),
                        completed_calls: Vec::new(),
                        retryable: false,
                    },
                },
                log_utf8: Vec::new(),
                trace,
            });
        }

        // Drift guard: refuse resume without clobbering external edits when HEAD or touched files moved.
        if let Err(drift_msg) =
            verify_checkpoint_drift(ctx.workspace_root, &row.head_oid, &row.touched_digests_json)
        {
            unpin_preimages(ctx.kernel_db, req.session_id, req.exec_id);
            let trace = PtcExecutionTrace {
                exec_id: req.exec_id,
                script_sha256: payload.script_sha256,
                vm_ops_used: 0,
                host_calls_used: 0,
                peak_heap_bytes: 0,
                wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                taint_rank_in: TrustRank::OperatorSigned,
                taint_rank_out: payload.min_taint_out,
                rule_id: Some(PtcDiagCode::E011CheckpointDrift.as_str().to_owned()),
                redacted_hits: payload.total_redacted_hits,
                completed_calls: Vec::new(),
                rolled_back_paths: Vec::new(),
                rollback_handle: None,
            };
            record_ptc_audit(ctx.audit_db, &trace, "checkpoint_drift", &req.session_id);
            return Ok(PtcRunRep {
                outcome: PtcScriptOutcome::Failed {
                    diagnostic: PtcDiagnostic {
                        code: PtcDiagCode::E011CheckpointDrift,
                        line: 1,
                        col: 1,
                        span_len: 0,
                        message: drift_msg,
                        fix_hint: "Re-run the script against the updated workspace state."
                            .to_owned(),
                        batch_errors: Vec::new(),
                        completed_calls: Vec::new(),
                        retryable: false,
                    },
                },
                log_utf8: Vec::new(),
                trace,
            });
        }

        // Re-evaluate Cedar policy with human_approved = true and execute the single approved call.
        let mut cancel_rx_dummy = {
            let (_tx, rx) = watch::channel(false);
            rx
        };
        let resolved_rep = self.handle_batch_req(
            &req,
            payload.pending_batch_req,
            &ctx,
            &cfg,
            &mut payload.slot_table,
            &mut payload.next_slot_id,
            &mut payload.preimage_entries,
            &cas_dir,
            Duration::from_millis(limits.per_host_call_timeout_ms),
            &mut cancel_rx_dummy,
            true,
            resume_req.declassification,
            TrustRank::OperatorSigned,
        );
        let batch_rep = match resolved_rep {
            BatchOutcome::Reply(r) => r,
            BatchOutcome::Suspend(s) => {
                let rolled = rollback_preimages_lifo(
                    ctx.workspace_root,
                    &cas_dir,
                    ctx.kernel_db,
                    req.session_id,
                    req.exec_id,
                    &payload.preimage_entries,
                );
                let trace = PtcExecutionTrace {
                    exec_id: req.exec_id,
                    script_sha256: payload.script_sha256,
                    vm_ops_used: 0,
                    host_calls_used: 0,
                    peak_heap_bytes: 0,
                    wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    taint_rank_in: TrustRank::OperatorSigned,
                    taint_rank_out: payload.min_taint_out,
                    rule_id: Some(s.reason.clone()),
                    redacted_hits: payload.total_redacted_hits,
                    completed_calls: Vec::new(),
                    rolled_back_paths: rolled,
                    rollback_handle: None,
                };
                record_ptc_audit(ctx.audit_db, &trace, "policy_blocked", &req.session_id);
                return Ok(PtcRunRep {
                    outcome: PtcScriptOutcome::PolicyBlocked {
                        diagnostic: PtcDiagnostic {
                            code: PtcDiagCode::E009PolicyBlocked,
                            line: 1,
                            col: 1,
                            span_len: 0,
                            message: s.reason,
                            fix_hint: "Approved action still failed policy re-evaluation."
                                .to_owned(),
                            batch_errors: Vec::new(),
                            completed_calls: Vec::new(),
                            retryable: false,
                        },
                    },
                    log_utf8: Vec::new(),
                    trace,
                });
            }
        };
        if let Some(diag) = batch_rep.policy_abort {
            let rolled = rollback_preimages_lifo(
                ctx.workspace_root,
                &cas_dir,
                ctx.kernel_db,
                req.session_id,
                req.exec_id,
                &payload.preimage_entries,
            );
            let trace = PtcExecutionTrace {
                exec_id: req.exec_id,
                script_sha256: payload.script_sha256,
                vm_ops_used: 0,
                host_calls_used: 0,
                peak_heap_bytes: 0,
                wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                taint_rank_in: TrustRank::OperatorSigned,
                taint_rank_out: payload.min_taint_out,
                rule_id: Some(diag.message.clone()),
                redacted_hits: payload.total_redacted_hits,
                completed_calls: Vec::new(),
                rolled_back_paths: rolled,
                rollback_handle: None,
            };
            record_ptc_audit(ctx.audit_db, &trace, "policy_blocked", &req.session_id);
            return Ok(PtcRunRep {
                outcome: PtcScriptOutcome::PolicyBlocked { diagnostic: diag },
                log_utf8: Vec::new(),
                trace,
            });
        }
        payload.total_redacted_hits = payload
            .total_redacted_hits
            .saturating_add(batch_rep.redacted_hits);
        for r in &batch_rep.replies {
            match r {
                PtcWorkerCallReply::Inline { trust_rank, .. }
                | PtcWorkerCallReply::Spilled { trust_rank, .. } => {
                    if *trust_rank < payload.min_taint_out {
                        payload.min_taint_out = *trust_rank;
                    }
                }
                PtcWorkerCallReply::ToolError { .. } => {}
            }
        }

        let wasm_bin = self.resolve_wasm_bin()?;
        let _permit = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            Arc::clone(&self.worker_sem).acquire_owned(),
        )
        .await
        .map_err(|_| DaemonError::BadRequest("ptc worker queue timeout".to_owned()))?
        .map_err(|_| DaemonError::Io("ptc semaphore closed".to_owned()))?;

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancel_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let vm_ops_used = Arc::new(AtomicU64::new(0));
        let host_calls_used = Arc::new(AtomicU32::new(0));
        let peak_heap_bytes = Arc::new(AtomicU64::new(0));
        {
            let mut guard = self
                .active_runs
                .lock()
                .map_err(|_| DaemonError::Io("active_runs lock poisoned".to_owned()))?;
            if guard.contains_key(&req.exec_id) {
                return Err(DaemonError::BadRequest(format!(
                    "duplicate active ptc exec_id {}",
                    req.exec_id
                )));
            }
            guard.insert(
                req.exec_id,
                ActivePtcRun {
                    session_id: req.session_id,
                    cancel_tx,
                    cancel_reason: Arc::clone(&cancel_reason),
                    vm_ops_used: Arc::clone(&vm_ops_used),
                    host_calls_used: Arc::clone(&host_calls_used),
                    peak_heap_bytes: Arc::clone(&peak_heap_bytes),
                },
            );
        }
        let _guard = ActiveRunGuard {
            runs: &self.active_runs,
            exec_id: req.exec_id,
        };

        let (mut child, reader_file, mut writer_file) =
            spawn_ptc_worker(&wasm_bin, ctx.workspace_root, true)?;

        let resume_start = PtcWorkerResumeStart {
            exec_id: req.exec_id,
            script_utf8: req.script_utf8.clone(),
            is_codemode_plan_json: req.is_codemode_plan_json,
            limits,
            allowed_tool_names: req.declared_capabilities.clone(),
            checkpoint_bytes: payload.vm_checkpoint_bytes,
            resolved_batch_rep: batch_rep,
        };
        let mut send_seq = 0u64;
        if let Err(err) = write_ptc_frame_large_ok(
            &mut writer_file,
            send_seq,
            CMD_PTC_WORKER_RESUME,
            &resume_start,
        ) {
            let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
            return Err(err);
        }
        send_seq = send_seq.saturating_add(1);

        self.drive_worker_loop(
            req,
            payload.resume_seq.saturating_add(1),
            ctx,
            &cfg,
            payload.script_sha256,
            limits,
            deadline,
            started,
            child,
            reader_file,
            writer_file,
            send_seq,
            cancel_rx,
            cancel_reason,
            vm_ops_used,
            host_calls_used,
            peak_heap_bytes,
            payload.slot_table,
            payload.next_slot_id,
            payload.preimage_entries,
            payload.total_redacted_hits,
            TrustRank::OperatorSigned,
            payload.min_taint_out,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn drive_worker_loop<F>(
        &self,
        req: PtcRunReq,
        resume_seq: u32,
        ctx: PtcRunCtx<'_, F>,
        cfg: &PtcConfig,
        script_sha256: ContentDigest,
        limits: srx_proto::PtcScriptLimits,
        deadline: Instant,
        started: Instant,
        mut child: ChildProcessHandle,
        reader_file: File,
        mut writer_file: File,
        mut send_seq: u64,
        mut cancel_rx: watch::Receiver<bool>,
        cancel_reason: Arc<Mutex<Option<String>>>,
        vm_ops_used: Arc<AtomicU64>,
        host_calls_used: Arc<AtomicU32>,
        peak_heap_bytes: Arc<AtomicU64>,
        mut slot_table: BTreeMap<u32, PtcSlotEntry>,
        mut next_slot_id: u32,
        mut preimage_entries: Vec<PtcPreimageEntry>,
        mut total_redacted_hits: u32,
        initial_taint: TrustRank,
        mut min_taint_out: TrustRank,
        mut last_rule_id: Option<String>,
    ) -> Result<PtcRunRep, DaemonError>
    where
        F: Fn(&str, &str, &serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync,
    {
        let mut recv_seq = StreamSeqTracker::new();
        let mut reader_slot = Some(reader_file);
        let cas_dir = ctx.state_dir.join("cas");
        let done_result: PtcWorkerDone = loop {
            let mut reader = match reader_slot.take() {
                Some(r) => r,
                None => {
                    let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                    return Err(DaemonError::Io("ptc reader pipe missing".to_owned()));
                }
            };
            let seq_copy = recv_seq;
            let mut read_task = tokio::task::spawn_blocking(move || {
                let mut seq = seq_copy;
                let res = read_wire_frame(&mut reader, false, &mut seq);
                (reader, seq, res)
            });

            let frame_res = tokio::select! {
                joined = &mut read_task => {
                    match joined {
                        Ok((r, next_seq, res)) => {
                            reader_slot = Some(r);
                            recv_seq = next_seq;
                            res
                        }
                        Err(e) => {
                            let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                            return Err(DaemonError::Io(format!("ptc read task panicked: {e}")));
                        }
                    }
                }
                _ = cancel_rx.changed() => {
                    let reason = cancel_reason
                        .lock()
                        .ok()
                        .and_then(|g| g.clone())
                        .unwrap_or_else(|| "cancelled".to_owned());
                    let _ = send_cancel_and_kill(
                        &mut writer_file,
                        &mut send_seq,
                        req.exec_id,
                        &reason,
                        &mut child,
                    );
                    break PtcWorkerDone {
                        exec_id: req.exec_id,
                        outcome: PtcScriptOutcome::Cancelled { reason },
                        log_utf8: Vec::new(),
                        vm_ops_used: vm_ops_used.load(Ordering::Relaxed),
                        peak_heap_bytes: peak_heap_bytes.load(Ordering::Relaxed),
                        completed_calls: Vec::new(),
                    };
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                    let reason = "total_wall_timeout".to_owned();
                    let _ = send_cancel_and_kill(
                        &mut writer_file,
                        &mut send_seq,
                        req.exec_id,
                        &reason,
                        &mut child,
                    );
                    break PtcWorkerDone {
                        exec_id: req.exec_id,
                        outcome: PtcScriptOutcome::BudgetExceeded { kind: reason },
                        log_utf8: Vec::new(),
                        vm_ops_used: vm_ops_used.load(Ordering::Relaxed),
                        peak_heap_bytes: peak_heap_bytes.load(Ordering::Relaxed),
                        completed_calls: Vec::new(),
                    };
                }
            };

            let (hdr, env) = match frame_res {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                    let _ = rollback_preimages_lifo(
                        ctx.workspace_root,
                        &cas_dir,
                        ctx.kernel_db,
                        req.session_id,
                        req.exec_id,
                        &preimage_entries,
                    );
                    return Err(DaemonError::Io(format!(
                        "ptc worker frame read failed: {e}"
                    )));
                }
            };
            if hdr.plane != SocketPlane::Worker
                || hdr.flags.contains(FrameFlags::WORKER_LARGE_INLINE)
                || hdr.payload_len as usize > INLINE_PAYLOAD_CAP
            {
                let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                return Err(DaemonError::BadRequest(
                    "invalid PTC worker frame header".to_owned(),
                ));
            }

            match env.kind {
                CMD_PTC_WORKER_BATCH_REQ => {
                    let batch_req: PtcWorkerBatchReq = decode_exact_postcard(&env.body_bytes)?;
                    if batch_req.exec_id != req.exec_id {
                        let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                        return Err(DaemonError::BadRequest(
                            "ptc batch exec_id mismatch".to_owned(),
                        ));
                    }
                    if let Err(err) = batch_req.validate() {
                        let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                        return Err(DaemonError::BadRequest(err));
                    }
                    let call_timeout = Duration::from_millis(limits.per_host_call_timeout_ms);
                    match self.handle_batch_req(
                        &req,
                        batch_req,
                        &ctx,
                        cfg,
                        &mut slot_table,
                        &mut next_slot_id,
                        &mut preimage_entries,
                        &cas_dir,
                        call_timeout,
                        &mut cancel_rx,
                        false,
                        None,
                        initial_taint,
                    ) {
                        BatchOutcome::Reply(batch_rep) => {
                            total_redacted_hits =
                                total_redacted_hits.saturating_add(batch_rep.redacted_hits);
                            if let Some(ref diag) = batch_rep.policy_abort {
                                last_rule_id = diag
                                    .batch_errors
                                    .first()
                                    .map(|e| e.rule_id.clone())
                                    .or_else(|| Some(diag.message.clone()));
                            }
                            for r in &batch_rep.replies {
                                match r {
                                    PtcWorkerCallReply::Inline { trust_rank, .. }
                                    | PtcWorkerCallReply::Spilled { trust_rank, .. } => {
                                        if *trust_rank < min_taint_out {
                                            min_taint_out = *trust_rank;
                                        }
                                    }
                                    PtcWorkerCallReply::ToolError { .. } => {}
                                }
                            }
                            let calls_delta = u32::try_from(batch_rep.replies.len()).unwrap_or(0);
                            host_calls_used.fetch_add(calls_delta, Ordering::Relaxed);
                            write_ptc_frame(
                                &mut writer_file,
                                send_seq,
                                CMD_PTC_WORKER_BATCH_REP,
                                &batch_rep,
                            )?;
                            send_seq = send_seq.saturating_add(1);
                        }
                        BatchOutcome::Suspend(suspend) => {
                            let Some(kdb) = ctx.kernel_db else {
                                let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                                return Err(DaemonError::Io(
                                    "suspend requested without kernel_db".to_owned(),
                                ));
                            };
                            if resume_seq >= MAX_PTC_RESUME_SEQ {
                                let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                                return Err(DaemonError::BadRequest(
                                    "ptc checkpoint resume chain limit reached".to_owned(),
                                ));
                            }
                            let susp_msg = PtcWorkerSuspend {
                                exec_id: req.exec_id,
                                batch_id: suspend.pending_batch_req.batch_id,
                                reason: suspend.reason.clone(),
                            };
                            write_ptc_frame(
                                &mut writer_file,
                                send_seq,
                                CMD_PTC_WORKER_SUSPEND,
                                &susp_msg,
                            )?;

                            let Some(mut ckpt_reader) = reader_slot.take() else {
                                let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                                return Err(DaemonError::Io(
                                    "ptc reader missing during suspend".to_owned(),
                                ));
                            };
                            let ckpt_seq = recv_seq;
                            let (c_hdr, c_env) = tokio::time::timeout_at(
                                tokio::time::Instant::from_std(deadline),
                                tokio::task::spawn_blocking(move || {
                                    let mut s = ckpt_seq;
                                    read_wire_frame(&mut ckpt_reader, false, &mut s)
                                }),
                            )
                            .await
                            .map_err(|_| {
                                let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                                DaemonError::BadRequest(
                                    "ptc suspend checkpoint timed out".to_owned(),
                                )
                            })?
                            .map_err(|e| {
                                let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                                DaemonError::Io(format!("ptc suspend read panicked: {e}"))
                            })?
                            .map_err(|e| {
                                let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                                DaemonError::Io(format!("ptc suspend read failed: {e}"))
                            })?;
                            if c_hdr.plane != SocketPlane::Worker
                                || c_hdr.payload_len as usize > MAX_FRAME_BYTES
                                || c_env.kind != CMD_PTC_WORKER_CHECKPOINT
                            {
                                let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                                return Err(DaemonError::BadRequest(
                                    "expected CMD_PTC_WORKER_CHECKPOINT after suspend".to_owned(),
                                ));
                            }
                            let ckpt_msg: PtcWorkerCheckpoint =
                                decode_exact_postcard(&c_env.body_bytes)?;
                            if ckpt_msg.exec_id != req.exec_id {
                                let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                                return Err(DaemonError::BadRequest(
                                    "ptc checkpoint exec_id mismatch".to_owned(),
                                ));
                            }
                            if !matches!(child.try_wait(), Ok(Some(_))) {
                                let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                            }

                            let now_ns = SystemClock.now_ns();
                            let ttl_ns = i64::try_from(cfg.checkpoint_ttl_secs)
                                .unwrap_or(86_400)
                                .saturating_mul(1_000_000_000);
                            let expires_ns = now_ns.saturating_add(ttl_ns);
                            let mut checkpoint_id = [0u8; 16];
                            getrandom::fill(&mut checkpoint_id)
                                .map_err(|e| DaemonError::Io(format!("CSPRNG failed: {e}")))?;
                            let mut approval_nonce = [0u8; 32];
                            getrandom::fill(&mut approval_nonce)
                                .map_err(|e| DaemonError::Io(format!("CSPRNG failed: {e}")))?;
                            let head_oid = read_workspace_head_oid(ctx.workspace_root);
                            let touched_digests_json = compute_touched_digests_json(
                                ctx.workspace_root,
                                &preimage_entries,
                                &suspend.resource_path,
                            );
                            let sealed_payload = PtcSealedCheckpointPayload {
                                run_req: req.clone(),
                                resume_seq,
                                pending_batch_req: suspend.pending_batch_req,
                                script_sha256,
                                pending_call_hash: ckpt_msg.pending_call_hash,
                                vm_checkpoint_bytes: ckpt_msg.checkpoint_bytes,
                                slot_table,
                                next_slot_id,
                                preimage_entries,
                                min_taint_out,
                                total_redacted_hits,
                                tool_name: suspend.tool_name.clone(),
                                server_id: suspend.server_id.clone(),
                                resource_path: suspend.resource_path.clone(),
                                action_risk: suspend.action_risk,
                                non_reversible: suspend.non_reversible,
                                reason: suspend.reason.clone(),
                            };
                            let plaintext = Zeroizing::new(
                                postcard::to_allocvec(&sealed_payload)
                                    .map_err(|e| DaemonError::Io(e.to_string()))?,
                            );
                            let master = self.load_master_seal_key(ctx.state_dir)?;
                            let aad_meta = CheckpointAadMeta {
                                checkpoint_id: &checkpoint_id,
                                session_id: &req.session_id.0,
                                exec_id: req.exec_id,
                                resume_seq,
                                approval_nonce: &approval_nonce,
                                head_oid: &head_oid,
                                touched_digests_json: &touched_digests_json,
                                expires_ns,
                            };
                            let (aead_nonce, ciphertext) =
                                seal_checkpoint_payload(&master, &aad_meta, &plaintext)?;
                            drop(plaintext);
                            let cas_digest = sha256_digest(&ciphertext);
                            write_cas_ckpt_blob(&cas_dir, &cas_digest.0, &ciphertext)?;
                            let row = PtcCheckpointRow {
                                checkpoint_id,
                                session_id: req.session_id.0,
                                exec_id: req.exec_id,
                                resume_seq,
                                cas_digest: cas_digest.0,
                                aead_nonce,
                                approval_nonce,
                                head_oid,
                                touched_digests_json,
                                created_ns: now_ns,
                                expires_ns,
                                consumed_ns: None,
                            };
                            {
                                let guard = match kdb.lock() {
                                    Ok(g) => g,
                                    Err(_) => {
                                        let _ = std::fs::remove_file(cas_ckpt_path(
                                            &cas_dir,
                                            &cas_digest.0,
                                        ));
                                        return Err(DaemonError::Io(
                                            "kernel_db lock poisoned".to_owned(),
                                        ));
                                    }
                                };
                                if let Err(e) = guard.insert_ptc_checkpoint(
                                    &row,
                                    cfg.max_checkpoints_per_session,
                                    now_ns,
                                ) {
                                    let _ = std::fs::remove_file(cas_ckpt_path(
                                        &cas_dir,
                                        &cas_digest.0,
                                    ));
                                    return Err(DaemonError::Store(e.to_string()));
                                }
                            }

                            let wall_ms =
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                            let trace = PtcExecutionTrace {
                                exec_id: req.exec_id,
                                script_sha256,
                                vm_ops_used: ckpt_msg.vm_ops_used,
                                host_calls_used: u32::try_from(ckpt_msg.completed_calls.len())
                                    .unwrap_or(u32::MAX),
                                peak_heap_bytes: ckpt_msg.peak_heap_bytes,
                                wall_ms,
                                taint_rank_in: initial_taint,
                                taint_rank_out: min_taint_out,
                                rule_id: Some(suspend.reason.clone()),
                                redacted_hits: total_redacted_hits,
                                completed_calls: ckpt_msg.completed_calls,
                                rolled_back_paths: Vec::new(),
                                rollback_handle: None,
                            };
                            record_ptc_audit(ctx.audit_db, &trace, "suspended", &req.session_id);
                            return Ok(PtcRunRep {
                                outcome: PtcScriptOutcome::Suspended {
                                    checkpoint_id,
                                    approval_nonce,
                                    tool_name: suspend.tool_name,
                                    server_id: suspend.server_id,
                                    resource_path: suspend.resource_path,
                                    action_risk: suspend.action_risk,
                                    non_reversible: suspend.non_reversible,
                                    reason: suspend.reason,
                                    expires_ns,
                                },
                                log_utf8: ckpt_msg.log_utf8,
                                trace,
                            });
                        }
                    }
                }
                CMD_PTC_WORKER_DONE => {
                    let done: PtcWorkerDone = decode_exact_postcard(&env.body_bytes)?;
                    if done.exec_id != req.exec_id {
                        let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                        return Err(DaemonError::BadRequest(
                            "ptc done exec_id mismatch".to_owned(),
                        ));
                    }
                    vm_ops_used.store(done.vm_ops_used, Ordering::Relaxed);
                    peak_heap_bytes.store(done.peak_heap_bytes, Ordering::Relaxed);
                    let _ = child.wait();
                    break done;
                }
                other => {
                    let _ = terminate_process_group(&mut child, PTC_CANCEL_GRACE);
                    return Err(DaemonError::BadRequest(format!(
                        "unexpected opcode 0x{other:04x} from srx-wasm worker"
                    )));
                }
            }
        };

        // Always clear authoritative slot table before returning.
        slot_table.clear();

        let (rolled_back_paths, rollback_handle) = match &done_result.outcome {
            PtcScriptOutcome::Completed { .. } => {
                let handle = (!preimage_entries.is_empty()).then_some(TurnRollbackHandle {
                    exec_id: req.exec_id,
                    session_id: req.session_id,
                    entries: preimage_entries,
                });
                (Vec::new(), handle)
            }
            _ => {
                let rolled = if !preimage_entries.is_empty() {
                    rollback_preimages_lifo(
                        ctx.workspace_root,
                        &cas_dir,
                        ctx.kernel_db,
                        req.session_id,
                        req.exec_id,
                        &preimage_entries,
                    )
                } else {
                    Vec::new()
                };
                (rolled, None)
            }
        };

        let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let outcome_kind = match &done_result.outcome {
            PtcScriptOutcome::Completed { .. } => "completed",
            PtcScriptOutcome::Failed { .. } => "failed",
            PtcScriptOutcome::PolicyBlocked { diagnostic } => {
                if last_rule_id.is_none() {
                    last_rule_id = diagnostic
                        .batch_errors
                        .first()
                        .map(|e| e.rule_id.clone())
                        .or_else(|| Some(diagnostic.message.clone()));
                }
                "policy_blocked"
            }
            PtcScriptOutcome::BudgetExceeded { .. } => "budget_exceeded",
            PtcScriptOutcome::Cancelled { .. } => "cancelled",
            PtcScriptOutcome::Suspended { .. } => "suspended",
        };
        let trace = PtcExecutionTrace {
            exec_id: req.exec_id,
            script_sha256,
            vm_ops_used: done_result.vm_ops_used,
            host_calls_used: u32::try_from(done_result.completed_calls.len()).unwrap_or(u32::MAX),
            peak_heap_bytes: done_result.peak_heap_bytes,
            wall_ms,
            taint_rank_in: initial_taint,
            taint_rank_out: min_taint_out,
            rule_id: last_rule_id,
            redacted_hits: total_redacted_hits,
            completed_calls: done_result.completed_calls,
            rolled_back_paths,
            rollback_handle,
        };

        record_ptc_audit(ctx.audit_db, &trace, outcome_kind, &req.session_id);

        Ok(PtcRunRep {
            outcome: done_result.outcome,
            log_utf8: done_result.log_utf8,
            trace,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_batch_req<F>(
        &self,
        run_req: &PtcRunReq,
        batch_req: PtcWorkerBatchReq,
        ctx: &PtcRunCtx<'_, F>,
        cfg: &PtcConfig,
        slot_table: &mut BTreeMap<u32, PtcSlotEntry>,
        next_slot_id: &mut u32,
        preimage_entries: &mut Vec<PtcPreimageEntry>,
        cas_dir: &Path,
        _call_timeout: Duration,
        cancel_rx: &mut watch::Receiver<bool>,
        human_approved: bool,
        declassification: Option<srx_proto::DeclassificationReceipt>,
        initial_taint: TrustRank,
    ) -> BatchOutcome
    where
        F: Fn(&str, &str, &serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync,
    {
        let mut batch_errors = Vec::new();
        let mut parsed_args = Vec::with_capacity(batch_req.calls.len());
        let is_parallel_wave = batch_req.calls.len() > 1;
        let can_suspend = cfg.allow_mutations && ctx.kernel_db.is_some() && !human_approved;

        // Preflight ALL N <= 16 items via AgentPolicyGate before dispatching any tool call.
        {
            let Ok(engine) = ctx.policy_engine.read() else {
                return BatchOutcome::Reply(abort_rep(
                    batch_req.exec_id,
                    batch_req.batch_id,
                    PtcDiagCode::E009PolicyBlocked,
                    "policy engine lock poisoned",
                ));
            };
            let gate = AgentPolicyGate::new(&*engine);

            for (idx, item) in batch_req.calls.iter().enumerate() {
                let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
                let args_val: serde_json::Value = match serde_json::from_slice(&item.args_json) {
                    Ok(v) => v,
                    Err(e) => {
                        batch_errors.push(PtcBatchItemError {
                            index: idx_u32,
                            tool_name: item.tool_name.clone(),
                            code: PtcDiagCode::E001UnsupportedSyntax,
                            rule_id: format!("invalid-args-json: {e}"),
                        });
                        continue;
                    }
                };
                let (tainted, source_trust, expected_digest, multi_origin) =
                    match resolve_origin(item.origin, run_req.exec_id, slot_table) {
                        Ok(tuple) => tuple,
                        Err(rule_id) => {
                            batch_errors.push(PtcBatchItemError {
                                index: idx_u32,
                                tool_name: item.tool_name.clone(),
                                code: PtcDiagCode::E010TaintViolation,
                                rule_id: rule_id.to_owned(),
                            });
                            continue;
                        }
                    };
                let pinned_match = match (&item.server_id, ctx.mcp_scope) {
                    (Some(srv), Some(scope)) => {
                        scope.allows_plan_readonly_tool(srv, &item.tool_name)
                    }
                    _ => false,
                };
                let (_, _, classified_risk) =
                    classify_agent_tool(&item.tool_name, item.server_id.as_deref(), pinned_match);
                let risk_override =
                    if item.server_id.is_some() && !pinned_match && cfg.allow_mutations {
                        Some(ActionRisk::ExternalMutation)
                    } else {
                        None
                    };
                let effective_risk =
                    risk_override.map_or(classified_risk, |ov| classified_risk.max(ov));

                // NG-1: Promise.all stays strictly read-only even when allow_mutations = true.
                // In read-only 0G mode (allow_mutations = false), let AgentPolicyGate emit E004.
                if cfg.allow_mutations && is_parallel_wave && effective_risk != ActionRisk::ReadOnly
                {
                    batch_errors.push(PtcBatchItemError {
                        index: idx_u32,
                        tool_name: item.tool_name.clone(),
                        code: PtcDiagCode::E005MixedPromiseAll,
                        rule_id: "ptc-mixed-promise-all".to_owned(),
                    });
                    continue;
                }

                let resource_path = args_val
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or(".")
                    .to_owned();
                let eff_source_trust = source_trust.min(initial_taint);
                let eff_tainted = tainted || initial_taint <= TrustRank::RepoUnverified;
                let input = AgentToolPolicyInput {
                    session_id: run_req.session_id,
                    principal_id: "srx-ptc".to_owned(),
                    autonomy_mode: ctx.axes.autonomy,
                    sandbox_tier: ctx.axes.sandbox,
                    egress_tier: ctx.axes.egress,
                    agent_mode: ctx.agent_mode,
                    surface_kind: ctx.surface_kind,
                    tool_name: item.tool_name.clone(),
                    server_id: item.server_id.clone(),
                    resource_path: resource_path.clone(),
                    pinned_allowlist_match: pinned_match,
                    tainted_by_untrusted_read: eff_tainted,
                    source_trust_rank: eff_source_trust,
                    expected_source_digest: expected_digest,
                    declassification: declassification.clone(),
                    ptc_readonly_only: !cfg.allow_mutations,
                    multi_origin_taint: multi_origin,
                    human_approved,
                    action_risk_override: risk_override,
                };
                let now_ns = SystemClock.now_ns();
                let decision = match gate.evaluate_tool(&input, now_ns) {
                    Ok(d) => d,
                    Err(e) => {
                        batch_errors.push(PtcBatchItemError {
                            index: idx_u32,
                            tool_name: item.tool_name.clone(),
                            code: PtcDiagCode::E009PolicyBlocked,
                            rule_id: format!("policy-eval-error: {e}"),
                        });
                        continue;
                    }
                };
                match decision.verdict {
                    PolicyVerdict::Permit => parsed_args.push(args_val),
                    PolicyVerdict::Forbid { rule_id } => {
                        let code = if rule_id == "ptc-mutation-forbidden" {
                            PtcDiagCode::E004MutationForbidden
                        } else if rule_id == "ptc-multi-origin-taint" {
                            PtcDiagCode::E010TaintViolation
                        } else {
                            PtcDiagCode::E009PolicyBlocked
                        };
                        batch_errors.push(PtcBatchItemError {
                            index: idx_u32,
                            tool_name: item.tool_name.clone(),
                            code,
                            rule_id,
                        });
                    }
                    PolicyVerdict::RequireApproval { advice_reason } => {
                        if can_suspend && !is_parallel_wave {
                            let non_reversible = effective_risk >= ActionRisk::ExternalMutation;
                            let tool_name = item.tool_name.clone();
                            let server_id = item.server_id.clone();
                            return BatchOutcome::Suspend(SuspendRequest {
                                pending_batch_req: batch_req,
                                tool_name,
                                server_id,
                                resource_path,
                                action_risk: effective_risk,
                                non_reversible,
                                reason: advice_reason,
                            });
                        }
                        batch_errors.push(PtcBatchItemError {
                            index: idx_u32,
                            tool_name: item.tool_name.clone(),
                            code: PtcDiagCode::E004MutationForbidden,
                            rule_id: "ptc-mutation-forbidden".to_owned(),
                        });
                    }
                    PolicyVerdict::RequireDeclassification { rule_id, .. } => {
                        if can_suspend && !is_parallel_wave {
                            let non_reversible = effective_risk >= ActionRisk::ExternalMutation;
                            let tool_name = item.tool_name.clone();
                            let server_id = item.server_id.clone();
                            return BatchOutcome::Suspend(SuspendRequest {
                                pending_batch_req: batch_req,
                                tool_name,
                                server_id,
                                resource_path,
                                action_risk: effective_risk,
                                non_reversible,
                                reason: rule_id,
                            });
                        }
                        batch_errors.push(PtcBatchItemError {
                            index: idx_u32,
                            tool_name: item.tool_name.clone(),
                            code: PtcDiagCode::E010TaintViolation,
                            rule_id,
                        });
                    }
                }
            }
        }

        if !batch_errors.is_empty() {
            let primary = &batch_errors[0];
            let matcher = LinearSecretMatcher::new();
            let (msg, _) = srx_policy::SecretMatcher::redact(&matcher, &primary.rule_id);
            let diag = PtcDiagnostic {
                code: primary.code,
                line: 1,
                col: 1,
                span_len: 0,
                message: msg,
                fix_hint:
                    "Remove blocked, mutating, or multi-origin tainted calls from execute_code."
                        .to_owned(),
                batch_errors,
                completed_calls: Vec::new(),
                retryable: false,
            };
            return BatchOutcome::Reply(PtcWorkerBatchRep {
                exec_id: batch_req.exec_id,
                batch_id: batch_req.batch_id,
                replies: Vec::new(),
                redacted_hits: 0,
                policy_abort: Some(diag),
            });
        }

        let matcher = LinearSecretMatcher::new();
        let mut pending: Vec<PendingReply> = Vec::with_capacity(batch_req.calls.len());
        let mut total_hits = 0u32;

        for (item, args_val) in batch_req.calls.iter().zip(parsed_args) {
            if *cancel_rx.borrow() {
                pending.push(PendingReply::Error {
                    message: "cancelled".to_owned(),
                    retryable: false,
                });
                continue;
            }
            let exec_res = if cfg.allow_mutations
                && item.server_id.is_none()
                && matches!(item.tool_name.as_str(), "write_file" | "edit_file")
            {
                execute_local_mutation_item(
                    item,
                    &args_val,
                    run_req.session_id,
                    run_req.exec_id,
                    ctx.workspace_root,
                    cas_dir,
                    ctx.kernel_db,
                    preimage_entries,
                )
            } else {
                execute_readonly_item(
                    item,
                    &args_val,
                    run_req.exec_id,
                    ctx.workspace_root,
                    slot_table,
                    &ctx.mcp_caller,
                )
            };
            match exec_res {
                Ok((mut val, trust_rank)) => {
                    let h1 = redact_json_leaves_in_place(&matcher, &mut val);
                    let (scrubbed_val, h2) = scrub_mcp_json_value(&val);
                    total_hits = total_hits.saturating_add(h1).saturating_add(h2);
                    let json_utf8 = match serde_json::to_vec(&scrubbed_val) {
                        Ok(b) => b,
                        Err(e) => {
                            pending.push(PendingReply::Error {
                                message: format!("serialize reply failed: {e}"),
                                retryable: false,
                            });
                            continue;
                        }
                    };
                    let digest = sha256_digest(&json_utf8);
                    let slot_id = *next_slot_id;
                    *next_slot_id = next_slot_id.saturating_add(1);
                    slot_table.insert(
                        slot_id,
                        PtcSlotEntry {
                            digest,
                            trust_rank,
                            exec_id: run_req.exec_id,
                            scrubbed_bytes: json_utf8.clone(),
                        },
                    );
                    pending.push(PendingReply::Ok {
                        slot_id,
                        digest,
                        trust_rank,
                        json_utf8,
                        spilled: false,
                    });
                }
                Err((message, retryable)) => {
                    pending.push(PendingReply::Error { message, retryable });
                }
            }
        }

        // Enforce <= 48 KiB aggregate inline payload cap by spilling largest replies first.
        loop {
            let total_inline: usize = pending
                .iter()
                .map(|p| match p {
                    PendingReply::Ok {
                        spilled: false,
                        json_utf8,
                        ..
                    } => json_utf8.len(),
                    _ => 0,
                })
                .sum();
            if total_inline <= PTC_BATCH_INLINE_CAP_BYTES {
                break;
            }
            let largest_idx = pending
                .iter()
                .enumerate()
                .filter_map(|(i, p)| match p {
                    PendingReply::Ok {
                        spilled: false,
                        json_utf8,
                        ..
                    } => Some((i, json_utf8.len())),
                    _ => None,
                })
                .max_by_key(|&(_, len)| len)
                .map(|(i, _)| i);
            let Some(idx) = largest_idx else {
                break;
            };
            if let PendingReply::Ok {
                slot_id,
                trust_rank,
                digest,
                json_utf8,
                spilled,
                ..
            } = &mut pending[idx]
            {
                if write_cas_blob(cas_dir, digest, json_utf8).is_ok() {
                    self.record_spilled_slot(
                        run_req.session_id,
                        run_req.exec_id,
                        *slot_id,
                        *digest,
                        json_utf8.len() as u64,
                        *trust_rank,
                    );
                }
                *spilled = true;
            }
        }

        let replies = pending
            .into_iter()
            .map(|p| match p {
                PendingReply::Ok {
                    slot_id,
                    trust_rank,
                    json_utf8,
                    spilled: false,
                    ..
                } => PtcWorkerCallReply::Inline {
                    json_utf8,
                    slot_id,
                    trust_rank,
                },
                PendingReply::Ok {
                    slot_id,
                    trust_rank,
                    json_utf8,
                    spilled: true,
                    ..
                } => PtcWorkerCallReply::Spilled {
                    handle: PtcCasHandle {
                        slot_id,
                        byte_len: json_utf8.len() as u64,
                    },
                    trust_rank,
                },
                PendingReply::Error { message, retryable } => {
                    PtcWorkerCallReply::ToolError { message, retryable }
                }
            })
            .collect();

        BatchOutcome::Reply(PtcWorkerBatchRep {
            exec_id: batch_req.exec_id,
            batch_id: batch_req.batch_id,
            replies,
            redacted_hits: total_hits,
            policy_abort: None,
        })
    }
}

enum BatchOutcome {
    Reply(PtcWorkerBatchRep),
    Suspend(SuspendRequest),
}

enum PendingReply {
    Ok {
        slot_id: u32,
        digest: ContentDigest,
        trust_rank: TrustRank,
        json_utf8: Vec<u8>,
        spilled: bool,
    },
    Error {
        message: String,
        retryable: bool,
    },
}

fn resolve_origin(
    origin: PtcOrigin,
    exec_id: u64,
    slot_table: &BTreeMap<u32, PtcSlotEntry>,
) -> Result<(bool, TrustRank, Option<ContentDigest>, bool), &'static str> {
    match origin {
        PtcOrigin::Clean => Ok((false, TrustRank::OperatorSigned, None, false)),
        PtcOrigin::Single(slot_id) => {
            let Some(entry) = slot_table.get(&slot_id) else {
                return Err("ptc-invalid-slot-handle");
            };
            if entry.exec_id != exec_id {
                return Err("ptc-invalid-slot-handle");
            }
            let tainted = entry.trust_rank <= TrustRank::RepoUnverified;
            Ok((tainted, entry.trust_rank, Some(entry.digest), false))
        }
        PtcOrigin::Multi => Ok((true, TrustRank::UntrustedExternal, None, true)),
    }
}

/// Crockford alphabet used by the 3-character `read_file` line tag.
const PTC_CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Returns the 3-character line tag that `read_file` prints for `line`.
fn ptc_line_anchor(line: &str) -> [u8; 3] {
    let digest = Sha256::digest(line.trim().as_bytes());
    [
        PTC_CROCKFORD[usize::from(digest[0] & 0x1f)],
        PTC_CROCKFORD[usize::from(digest[1] & 0x1f)],
        PTC_CROCKFORD[usize::from(digest[2] & 0x1f)],
    ]
}

/// Applies one Code Mode `edit_file` call.
///
/// The agent schema is `{path, line, anchor, replacement}`. Older scripts still
/// send `{path, target, replacement}`. Both forms stay valid so a model that
/// copies the agent schema and a script that copies the old snippet form both
/// edit the same file.
fn apply_ptc_edit_file(
    args: &serde_json::Value,
    pre_bytes: Option<&[u8]>,
    rel_path: &str,
) -> Result<Vec<u8>, (String, bool)> {
    let replacement = args
        .get("replacement")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ("edit_file requires string 'replacement'".to_owned(), false))?;
    let existing =
        pre_bytes.ok_or_else(|| (format!("edit_file target not found: '{rel_path}'"), false))?;
    let existing_str = std::str::from_utf8(existing)
        .map_err(|_| ("edit_file target is not valid UTF-8".to_owned(), false))?;
    let updated = if let (Some(line), Some(anchor)) = (
        args.get("line")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
        args.get("anchor").and_then(|v| v.as_str()),
    ) {
        apply_ptc_hash_anchored_edit(existing_str, line, anchor, replacement, rel_path)?
    } else {
        let target = args.get("target").and_then(|v| v.as_str()).ok_or_else(|| {
            (
                "edit_file requires line and anchor from read_file, or a non-empty target snippet"
                    .to_owned(),
                false,
            )
        })?;
        if target.is_empty() {
            return Err(("edit_file 'target' must be non-empty".to_owned(), false));
        }
        let Some(pos) = existing_str.find(target) else {
            return Err((
                format!("edit_file target snippet not found in '{rel_path}'"),
                false,
            ));
        };
        let mut out = String::with_capacity(existing_str.len() + replacement.len());
        out.push_str(&existing_str[..pos]);
        out.push_str(replacement);
        out.push_str(&existing_str[pos + target.len()..]);
        out
    };
    if updated.len() as u64 > MAX_PTC_MUTATION_FILE_BYTES {
        return Err(("edit_file result exceeds 1 MiB cap".to_owned(), false));
    }
    Ok(updated.into_bytes())
}

/// Replaces one 1-based line when `anchor` matches the `read_file` tag.
fn apply_ptc_hash_anchored_edit(
    content: &str,
    line: u32,
    anchor: &str,
    replacement: &str,
    rel_path: &str,
) -> Result<String, (String, bool)> {
    if anchor.len() != 3 || !anchor.is_ascii() {
        return Err((
            "anchor must be exactly 3 ASCII characters (the 3-char line tag printed by read_file; call read_file on the file first, or use write_file)".to_owned(),
            false,
        ));
    }
    if line == 0 {
        return Err((
            "edit_file 'line' must be a 1-based line number".to_owned(),
            false,
        ));
    }
    let mut rows: Vec<&str> = content.split_inclusive('\n').collect();
    if rows.is_empty() {
        rows.push("");
    }
    let idx = usize::try_from(line.saturating_sub(1)).unwrap_or(usize::MAX);
    let Some(current) = rows.get(idx).copied() else {
        return Err((
            format!("edit_file line {line} is past the end of '{rel_path}'"),
            false,
        ));
    };
    let body = current.strip_suffix('\n').unwrap_or(current);
    let body = body.strip_suffix('\r').unwrap_or(body);
    let tag = ptc_line_anchor(body);
    if tag.as_slice() != anchor.as_bytes() {
        return Err((
            format!(
                "edit_file anchor mismatch on '{rel_path}' line {line}; call read_file and use the printed 3-char tag"
            ),
            false,
        ));
    }
    let newline = if current.ends_with("\r\n") {
        "\r\n"
    } else if current.ends_with('\n') {
        "\n"
    } else {
        ""
    };
    let mut out = String::with_capacity(content.len() + replacement.len());
    for (i, row) in rows.iter().enumerate() {
        if i == idx {
            out.push_str(replacement);
            if !replacement.ends_with('\n') {
                out.push_str(newline);
            }
        } else {
            out.push_str(row);
        }
    }
    Ok(out)
}

fn execute_readonly_item<F>(
    item: &PtcWorkerCallItem,
    args: &serde_json::Value,
    exec_id: u64,
    workspace_root: &Path,
    slot_table: &BTreeMap<u32, PtcSlotEntry>,
    mcp_caller: &F,
) -> Result<(serde_json::Value, TrustRank), (String, bool)>
where
    F: Fn(&str, &str, &serde_json::Value) -> Result<serde_json::Value, String>,
{
    if let Some(ref srv) = item.server_id {
        return mcp_caller(srv, &item.tool_name, args)
            .map(|val| (val, TrustRank::UntrustedExternal))
            .map_err(|e| (e, true));
    }

    match item.tool_name.as_str() {
        "read_file" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("read_file requires string 'path'".to_owned(), false))?;
            let start_line = args
                .get("start_line")
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok());
            let end_line = args
                .get("end_line")
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok());
            let max_bytes = args
                .get("max_bytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_RO_MAX_READ_BYTES)
                .clamp(1, HARD_MAX_RO_READ_BYTES);
            let root = ConfinedDir::open(workspace_root).map_err(|e| (e.to_string(), false))?;
            let out = read_file_ro(&root, path, start_line, end_line, max_bytes)
                .map_err(|e| (e.to_string(), false))?;
            Ok((
                serde_json::json!({
                    "path": path,
                    "content": out.content,
                    "total_lines": out.total_lines,
                    "start_line": out.start_line,
                    "end_line": out.end_line,
                    "truncated": out.truncated,
                }),
                TrustRank::RepoUnverified,
            ))
        }
        "list_dir" => {
            let path = args.get("path").and_then(|v| v.as_str());
            let max_entries = args
                .get("max_entries")
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(DEFAULT_RO_MAX_LIST_ENTRIES)
                .clamp(1, HARD_MAX_RO_LIST_ENTRIES);
            let root = ConfinedDir::open(workspace_root).map_err(|e| (e.to_string(), false))?;
            let entries =
                list_dir_ro(&root, path, max_entries).map_err(|e| (e.to_string(), false))?;
            Ok((
                serde_json::json!({ "entries": entries }),
                TrustRank::RepoUnverified,
            ))
        }
        "glob_files" => {
            let pattern = args
                .get("pattern")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("glob_files requires string 'pattern'".to_owned(), false))?;
            let max_results = args
                .get("max_results")
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(DEFAULT_RO_MAX_GLOB_RESULTS)
                .clamp(1, HARD_MAX_RO_GLOB_RESULTS);
            let root = ConfinedDir::open(workspace_root).map_err(|e| (e.to_string(), false))?;
            let files =
                glob_files_ro(&root, pattern, max_results).map_err(|e| (e.to_string(), false))?;
            Ok((
                serde_json::json!({ "files": files }),
                TrustRank::RepoUnverified,
            ))
        }
        "grep_search" | "grep_files" => {
            let query = args
                .get("query")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("grep_search requires string 'query'".to_owned(), false))?;
            let path = args.get("path").and_then(|v| v.as_str());
            let max_matches = args
                .get("max_matches")
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(DEFAULT_RO_MAX_GREP_MATCHES)
                .clamp(1, HARD_MAX_RO_GREP_MATCHES);
            let root = ConfinedDir::open(workspace_root).map_err(|e| (e.to_string(), false))?;
            let found = grep_search_ro(&root, query, path, max_matches, HARD_MAX_RO_READ_BYTES)
                .map_err(|e| (e.to_string(), false))?;
            let skipped_utf16 = found.skipped_utf16;
            let lossy_non_utf8 = found.lossy_non_utf8;
            let truncated_large = found.truncated_large;
            let truncated_lines = found.truncated_lines;
            let walk_files_capped = found.walk_files_capped;
            let walk_dirs_capped = found.walk_dirs_capped;
            let walk_depth_capped = found.walk_depth_capped;
            let rows: Vec<serde_json::Value> = found
                .matches
                .into_iter()
                .map(|m| {
                    serde_json::json!({
                        "path": m.rel_path,
                        "line_no": m.line_no,
                        "line": m.line,
                    })
                })
                .collect();
            Ok((
                serde_json::json!({
                    "matches": rows,
                    "skipped_utf16": skipped_utf16,
                    "lossy_non_utf8": lossy_non_utf8,
                    "truncated_large": truncated_large,
                    "truncated_lines": truncated_lines,
                    "walk_files_capped": walk_files_capped,
                    "walk_dirs_capped": walk_dirs_capped,
                    "walk_depth_capped": walk_depth_capped,
                }),
                TrustRank::RepoUnverified,
            ))
        }
        "read_cas_span" => {
            let slot_id = args
                .get("slot_id")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| ("read_cas_span requires u32 'slot_id'".to_owned(), false))?;
            let entry = slot_table
                .get(&slot_id)
                .ok_or_else(|| ("unknown or expired slot_id".to_owned(), false))?;
            if entry.exec_id != exec_id {
                return Err(("cross-exec slot_id rejected".to_owned(), false));
            }
            let total = entry.scrubbed_bytes.len();
            let offset = args
                .get("offset")
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0)
                .min(total);
            let max_bytes = args
                .get("max_bytes")
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(DEFAULT_READ_CAS_SPAN_MAX_BYTES)
                .clamp(1, HARD_MAX_READ_CAS_SPAN_BYTES);
            let end = offset.saturating_add(max_bytes).min(total);
            let slice_str =
                String::from_utf8_lossy(&entry.scrubbed_bytes[offset..end]).into_owned();
            Ok((
                serde_json::json!({
                    "slot_id": slot_id,
                    "offset": offset,
                    "total_bytes": total,
                    "data": slice_str,
                    "eof": end >= total,
                }),
                entry.trust_rank,
            ))
        }
        other => Err((
            format!("tool '{other}' is not supported inside read-only 0G PTC"),
            false,
        )),
    }
}

fn spawn_ptc_worker(
    wasm_bin: &Path,
    workspace_root: &Path,
    is_resume: bool,
) -> Result<(ChildProcessHandle, File, File), DaemonError> {
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::net::UnixStream;
        let (parent_stream, child_stream) =
            UnixStream::pair().map_err(|e| DaemonError::Io(format!("socketpair failed: {e}")))?;
        let child_fd = child_stream.as_raw_fd() as u64;
        let wasm_str = wasm_bin
            .to_str()
            .ok_or_else(|| DaemonError::BadRequest("srx-wasm path must be UTF-8".to_owned()))?
            .to_owned();
        let ws_str = workspace_root
            .to_str()
            .ok_or_else(|| DaemonError::BadRequest("workspace_root must be UTF-8".to_owned()))?
            .to_owned();
        let mut command = vec![wasm_str, "--worker-ptc".to_owned()];
        if is_resume {
            command.push("--resume".to_owned());
        }
        command.push("--worker-fd".to_owned());
        command.push(child_fd.to_string());
        let plan = JailPlan {
            worktree_root: ws_str,
            read_only_mounts: Vec::new(),
            writable_dirs: Vec::new(),
            command,
            clean_env: scrub_child_env(&BTreeMap::new()),
            deny_network: true,
            allow_loopback_port: None,
            allow_loopback_bind: false,
            allow_network_bind: false,
            allow_network_inbound: false,
            allow_udp: false,
            allow_unix_socket_dir: None,
            allow_metal: false,
            metal_cache_dir: None,
            restrict_socket_umask: true,
            stdio_piped: false,
            use_seatbelt_if_available: true,
            inherit_handles: vec![child_fd],
            allow_debugger: false,
        };
        let handle = spawn_confined_process(&plan)
            .map_err(|e| DaemonError::Io(format!("spawn srx-wasm PTC worker failed: {e}")))?;
        drop(child_stream);
        let owned: OwnedFd = parent_stream.into();
        let reader = File::from(owned);
        let writer = reader
            .try_clone()
            .map_err(|e| DaemonError::Io(format!("clone ptc parent stream failed: {e}")))?;
        Ok((handle, reader, writer))
    }
    #[cfg(not(unix))]
    {
        let _ = (wasm_bin, workspace_root, is_resume);
        Err(DaemonError::Io(
            "PTC anonymous handle spawning requires Unix in Phase 3A".to_owned(),
        ))
    }
}

fn send_cancel_and_kill(
    writer: &mut File,
    send_seq: &mut u64,
    exec_id: u64,
    reason: &str,
    child: &mut ChildProcessHandle,
) -> Result<(), DaemonError> {
    let cancel_msg = PtcWorkerCancel {
        exec_id,
        reason: reason.to_owned(),
    };
    let _ = write_ptc_frame(writer, *send_seq, CMD_PTC_WORKER_CANCEL, &cancel_msg);
    *send_seq = send_seq.saturating_add(1);
    let _ = terminate_process_group(child, PTC_CANCEL_GRACE);
    Ok(())
}

fn write_ptc_frame<T: serde::Serialize>(
    writer: &mut File,
    seq: u64,
    kind: u16,
    msg: &T,
) -> Result<(), DaemonError> {
    let body_bytes = postcard::to_allocvec(msg).map_err(|e| DaemonError::Io(e.to_string()))?;
    if body_bytes.len() > INLINE_PAYLOAD_CAP {
        return Err(DaemonError::BadRequest(format!(
            "ptc frame 0x{kind:04x} payload {} exceeds INLINE_PAYLOAD_CAP ({INLINE_PAYLOAD_CAP})",
            body_bytes.len()
        )));
    }
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind,
        body_bytes,
        ext_bytes: Vec::new(),
    };
    write_wire_frame(
        writer,
        SocketPlane::Worker,
        FrameFlags::empty(),
        seq,
        &env,
        false,
    )
    .map_err(|e| DaemonError::Io(e.to_string()))
}

fn decode_exact_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, DaemonError> {
    let (msg, rest): (T, &[u8]) = postcard::take_from_bytes(bytes)
        .map_err(|e| DaemonError::BadRequest(format!("ptc postcard decode error: {e}")))?;
    if !rest.is_empty() {
        return Err(DaemonError::BadRequest(
            "trailing bytes in PTC postcard payload".to_owned(),
        ));
    }
    Ok(msg)
}

fn abort_rep(exec_id: u64, batch_id: u32, code: PtcDiagCode, msg: &str) -> PtcWorkerBatchRep {
    PtcWorkerBatchRep {
        exec_id,
        batch_id,
        replies: Vec::new(),
        redacted_hits: 0,
        policy_abort: Some(PtcDiagnostic {
            code,
            line: 1,
            col: 1,
            span_len: 0,
            message: msg.to_owned(),
            fix_hint: "Retry after resolving policy error.".to_owned(),
            batch_errors: Vec::new(),
            completed_calls: Vec::new(),
            retryable: false,
        }),
    }
}

fn write_ptc_frame_large_ok<T: serde::Serialize>(
    writer: &mut File,
    seq: u64,
    kind: u16,
    msg: &T,
) -> Result<(), DaemonError> {
    let body_bytes = postcard::to_allocvec(msg).map_err(|e| DaemonError::Io(e.to_string()))?;
    if body_bytes.len() > MAX_FRAME_BYTES {
        return Err(DaemonError::BadRequest(format!(
            "ptc frame 0x{kind:04x} payload {} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})",
            body_bytes.len()
        )));
    }
    let flags = if body_bytes.len() > INLINE_PAYLOAD_CAP {
        FrameFlags::WORKER_LARGE_INLINE
    } else {
        FrameFlags::empty()
    };
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind,
        body_bytes,
        ext_bytes: Vec::new(),
    };
    write_wire_frame(writer, SocketPlane::Worker, flags, seq, &env, false)
        .map_err(|e| DaemonError::Io(e.to_string()))
}

fn preimage_owner_id(session_id: SessionId, exec_id: u64) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"srx:ptc:preimage:owner:v1");
    hasher.update(session_id.0);
    hasher.update(exec_id.to_le_bytes());
    let out = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&out[..16]);
    id
}

fn cas_blob_path(cas_dir: &Path, digest: &[u8; 32]) -> PathBuf {
    cas_dir.join(format!("ptc-{}.blob", hex_lower(digest)))
}

fn cas_ckpt_path(cas_dir: &Path, digest: &[u8; 32]) -> PathBuf {
    cas_dir.join(format!("ptc-ckpt-{}.blob", hex_lower(digest)))
}

fn write_cas_ckpt_blob(cas_dir: &Path, digest: &[u8; 32], bytes: &[u8]) -> Result<(), DaemonError> {
    reject_dir_symlink(cas_dir)?;
    std::fs::create_dir_all(cas_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    let confined = ConfinedDir::open(cas_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    let name = format!("ptc-ckpt-{}.blob", hex_lower(digest));
    NativeFs
        .write_atomic_under(&confined, &name, bytes)
        .map_err(|e| DaemonError::Io(e.to_string()))
}

fn read_cas_ckpt_blob(cas_dir: &Path, digest: &[u8; 32]) -> Result<Vec<u8>, DaemonError> {
    reject_dir_symlink(cas_dir)?;
    let path = cas_ckpt_path(cas_dir, digest);
    let bytes =
        read_regular_file_capped_nofollow(&path, MAX_PTC_SEALED_BLOB_BYTES).map_err(|e| {
            DaemonError::BadRequest(format!(
                "missing or invalid sealed ptc checkpoint blob: {e}"
            ))
        })?;
    if sha256_digest(&bytes).0 != *digest {
        return Err(DaemonError::BadRequest(
            "sealed ptc checkpoint CAS digest mismatch".to_owned(),
        ));
    }
    Ok(bytes)
}

fn is_unsafe_path_char(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
}

fn validate_mutation_rel_path(rel_path: &str) -> Result<(), String> {
    if rel_path.trim().is_empty()
        || rel_path.len() > 4_096
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.as_bytes().get(1) == Some(&b':')
        || rel_path.chars().any(is_unsafe_path_char)
        || rel_path.split(['/', '\\']).any(|s| s == "..")
        || is_denied_ro_path(rel_path)
    {
        return Err(format!("mutation path denied: '{rel_path}'"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_local_mutation_item(
    item: &PtcWorkerCallItem,
    args: &serde_json::Value,
    session_id: SessionId,
    exec_id: u64,
    workspace_root: &Path,
    cas_dir: &Path,
    kernel_db: Option<&Arc<Mutex<KernelStore>>>,
    preimage_entries: &mut Vec<PtcPreimageEntry>,
) -> Result<(serde_json::Value, TrustRank), (String, bool)> {
    let rel_path = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| (format!("{} requires string 'path'", item.tool_name), false))?;
    validate_mutation_rel_path(rel_path).map_err(|e| (e, false))?;
    let root = ConfinedDir::open(workspace_root).map_err(|e| (e.to_string(), false))?;
    verify_confined_no_parent_symlink(root.as_path(), rel_path).map_err(|e| (e, false))?;
    let fs = NativeFs;
    let target_path = root.as_path().join(rel_path);

    let (pre_bytes, pre_digest): (Option<Vec<u8>>, Option<ContentDigest>) =
        match std::fs::symlink_metadata(&target_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err((
                        "target must be a regular non-symlink file".to_owned(),
                        false,
                    ));
                }
                if meta.len() > MAX_PTC_MUTATION_FILE_BYTES {
                    return Err(("target file exceeds 1 MiB mutation cap".to_owned(), false));
                }
                let raw = fs
                    .read_capped_under(&root, rel_path, MAX_PTC_MUTATION_FILE_BYTES + 1)
                    .map_err(|e| (e.to_string(), false))?;
                let dig = sha256_digest(&raw);
                write_cas_blob(cas_dir, &dig, &raw).map_err(|e| (e.to_string(), false))?;
                if let Some(kdb) = kernel_db
                    && let Ok(guard) = kdb.lock()
                {
                    let _ = guard.pin_cas_owner(
                        dig,
                        PTC_PREIMAGE_CAS_OWNER_KIND,
                        uuid::Uuid::from_bytes(preimage_owner_id(session_id, exec_id)),
                        SystemClock.now_ns(),
                    );
                }
                (Some(raw), Some(dig))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
            Err(e) => return Err((format!("stat target failed: {e}"), false)),
        };

    let new_bytes: Vec<u8> = match item.tool_name.as_str() {
        "write_file" => {
            let content = args
                .get("content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ("write_file requires string 'content'".to_owned(), false))?;
            if content.len() as u64 > MAX_PTC_MUTATION_FILE_BYTES {
                return Err(("write_file content exceeds 1 MiB cap".to_owned(), false));
            }
            content.as_bytes().to_vec()
        }
        "edit_file" => apply_ptc_edit_file(args, pre_bytes.as_deref(), rel_path)?,
        other => return Err((format!("unsupported local mutation tool '{other}'"), false)),
    };

    fs.write_atomic_preserving_under(&root, rel_path, &new_bytes)
        .map_err(|e| (e.to_string(), false))?;
    let post_digest = sha256_digest(&new_bytes);
    preimage_entries.push(PtcPreimageEntry {
        rel_path: rel_path.to_owned(),
        pre_digest,
        post_digest: Some(post_digest),
    });

    Ok((
        serde_json::json!({
            "ok": true,
            "path": rel_path,
            "bytes_written": new_bytes.len(),
        }),
        TrustRank::RepoUnverified,
    ))
}

fn unpin_preimages(
    kernel_db: Option<&Arc<Mutex<KernelStore>>>,
    session_id: SessionId,
    exec_id: u64,
) {
    if let Some(kdb) = kernel_db
        && let Ok(guard) = kdb.lock()
    {
        let _ = guard.unpin_cas_owner(
            PTC_PREIMAGE_CAS_OWNER_KIND,
            uuid::Uuid::from_bytes(preimage_owner_id(session_id, exec_id)),
        );
    }
}

fn rollback_preimages_lifo(
    workspace_root: &Path,
    cas_dir: &Path,
    kernel_db: Option<&Arc<Mutex<KernelStore>>>,
    session_id: SessionId,
    exec_id: u64,
    entries: &[PtcPreimageEntry],
) -> Vec<String> {
    let mut rolled = Vec::new();
    let Ok(root) = ConfinedDir::open(workspace_root) else {
        unpin_preimages(kernel_db, session_id, exec_id);
        return rolled;
    };
    let fs = NativeFs;
    for entry in entries.iter().rev() {
        if validate_mutation_rel_path(&entry.rel_path).is_err() {
            continue;
        }
        match entry.pre_digest {
            Some(pre) => {
                if reject_dir_symlink(cas_dir).is_err() {
                    continue;
                }
                let path = cas_blob_path(cas_dir, &pre.0);
                if let Ok(bytes) =
                    read_regular_file_capped_nofollow(&path, MAX_PTC_MUTATION_FILE_BYTES)
                    && sha256_digest(&bytes) == pre
                    && verify_confined_no_parent_symlink(root.as_path(), &entry.rel_path).is_ok()
                    && fs
                        .write_atomic_preserving_under(&root, &entry.rel_path, &bytes)
                        .is_ok()
                {
                    rolled.push(entry.rel_path.clone());
                }
            }
            None => {
                if verify_confined_no_parent_symlink(root.as_path(), &entry.rel_path).is_err() {
                    continue;
                }
                let target = root.as_path().join(&entry.rel_path);
                if let Ok(meta) = std::fs::symlink_metadata(&target)
                    && !meta.file_type().is_symlink()
                    && meta.file_type().is_file()
                    && std::fs::remove_file(&target).is_ok()
                {
                    rolled.push(entry.rel_path.clone());
                }
            }
        }
    }
    unpin_preimages(kernel_db, session_id, exec_id);
    rolled
}

fn is_safe_git_ref_rel(ref_rel: &str) -> bool {
    !ref_rel.is_empty()
        && ref_rel.starts_with("refs/")
        && ref_rel.len() <= 512
        && !ref_rel.contains('\\')
        && !ref_rel.chars().any(is_unsafe_path_char)
        && !ref_rel.split('/').any(|s| s == ".." || s.is_empty())
}

fn read_workspace_head_oid(workspace_root: &Path) -> String {
    let dot_git = workspace_root.join(".git");
    let git_dir = match std::fs::symlink_metadata(&dot_git) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => dot_git,
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
            let Ok(raw_bytes) = read_regular_file_capped_nofollow(&dot_git, MAX_GIT_REF_FILE_BYTES)
            else {
                return "no-git".to_owned();
            };
            let Ok(raw) = String::from_utf8(raw_bytes) else {
                return "no-git".to_owned();
            };
            let Some(rest) = raw.trim().strip_prefix("gitdir:") else {
                return "no-git".to_owned();
            };
            let candidate = PathBuf::from(rest.trim());
            let resolved = if candidate.is_absolute() {
                candidate
            } else {
                workspace_root.join(candidate)
            };
            if reject_dir_symlink(&resolved).is_err() {
                return "no-git".to_owned();
            }
            resolved
        }
        _ => return "no-git".to_owned(),
    };
    let head_path = git_dir.join("HEAD");
    let Ok(head_bytes) = read_regular_file_capped_nofollow(&head_path, MAX_GIT_REF_FILE_BYTES)
    else {
        return "unborn".to_owned();
    };
    let Ok(head_raw) = String::from_utf8(head_bytes) else {
        return "unborn".to_owned();
    };
    let trimmed = head_raw.trim();
    if let Some(ref_name) = trimmed.strip_prefix("ref:") {
        let ref_rel = ref_name.trim();
        if !is_safe_git_ref_rel(ref_rel) {
            return "invalid-ref".to_owned();
        }
        if verify_confined_no_parent_symlink(&git_dir, ref_rel).is_ok() {
            let ref_path = git_dir.join(ref_rel);
            if let Ok(oid_bytes) =
                read_regular_file_capped_nofollow(&ref_path, MAX_GIT_REF_FILE_BYTES)
                && let Ok(oid) = String::from_utf8(oid_bytes)
            {
                return oid.trim().to_owned();
            }
        }
        let packed_path = git_dir.join("packed-refs");
        if let Ok(packed_bytes) =
            read_regular_file_capped_nofollow(&packed_path, MAX_GIT_PACKED_REFS_BYTES)
            && let Ok(packed) = String::from_utf8(packed_bytes)
        {
            for line in packed.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') || l.starts_with('^') {
                    continue;
                }
                if let Some((oid, name)) = l.split_once(' ')
                    && name.trim() == ref_rel
                {
                    return oid.trim().to_owned();
                }
            }
        }
        "unborn".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn digest_file_state(workspace_root: &Path, rel_path: &str) -> String {
    if rel_path.is_empty()
        || rel_path == "."
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.as_bytes().get(1) == Some(&b':')
        || rel_path.chars().any(is_unsafe_path_char)
        || rel_path.split(['/', '\\']).any(|s| s == "..")
    {
        return "non-file".to_owned();
    }
    let Ok(root) = ConfinedDir::open(workspace_root) else {
        return "non-file".to_owned();
    };
    if verify_confined_no_parent_symlink(root.as_path(), rel_path).is_err() {
        return "non-file".to_owned();
    }
    let full = root.as_path().join(rel_path);
    match read_regular_file_capped_nofollow(&full, MAX_PTC_MUTATION_FILE_BYTES) {
        Ok(bytes) => hex_lower(&sha256_digest(&bytes).0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "absent".to_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => "non-file".to_owned(),
        Err(_) => "unreadable".to_owned(),
    }
}

fn compute_touched_digests_json(
    workspace_root: &Path,
    preimage_entries: &[PtcPreimageEntry],
    pending_path: &str,
) -> String {
    let mut map = BTreeMap::new();
    for entry in preimage_entries {
        map.insert(
            entry.rel_path.clone(),
            digest_file_state(workspace_root, &entry.rel_path),
        );
    }
    if !pending_path.is_empty() && pending_path != "." {
        map.insert(
            pending_path.to_owned(),
            digest_file_state(workspace_root, pending_path),
        );
    }
    serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_owned())
}

fn verify_checkpoint_drift(
    workspace_root: &Path,
    expected_head_oid: &str,
    touched_digests_json: &str,
) -> Result<(), String> {
    let live_head = read_workspace_head_oid(workspace_root);
    if live_head != expected_head_oid {
        return Err(format!(
            "HEAD drifted from '{expected_head_oid}' to '{live_head}'"
        ));
    }
    let expected: BTreeMap<String, String> = serde_json::from_str(touched_digests_json)
        .map_err(|e| format!("corrupt touched_digests_json: {e}"))?;
    for (rel_path, exp_digest) in expected {
        let live_digest = digest_file_state(workspace_root, &rel_path);
        if live_digest != exp_digest {
            return Err(format!(
                "file '{rel_path}' drifted while suspended (expected {exp_digest}, found {live_digest})"
            ));
        }
    }
    Ok(())
}

fn sha256_digest(bytes: &[u8]) -> ContentDigest {
    let out = Sha256::digest(bytes);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    ContentDigest(arr)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn write_cas_blob(cas_dir: &Path, digest: &ContentDigest, bytes: &[u8]) -> Result<(), DaemonError> {
    reject_dir_symlink(cas_dir)?;
    std::fs::create_dir_all(cas_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    let name = format!("ptc-{}.blob", hex_lower(&digest.0));
    if cas_dir.join(&name).exists() {
        return Ok(());
    }
    let confined = ConfinedDir::open(cas_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    NativeFs
        .write_atomic_under(&confined, &name, bytes)
        .map_err(|e| DaemonError::Io(e.to_string()))
}

fn record_ptc_audit(
    audit_db: &Arc<Mutex<AuditStore>>,
    trace: &PtcExecutionTrace,
    outcome_kind: &str,
    session_id: &SessionId,
) {
    let Ok(audit) = audit_db.lock() else {
        return;
    };
    let now_ns = SystemClock.now_ns();
    let payload_jcs = to_jcs(&serde_json::json!({
        "event": "ptc_run",
        "exec_id": trace.exec_id,
        "session_id": hex_lower(&session_id.0),
        "outcome": outcome_kind,
        "host_calls_used": trace.host_calls_used,
        "redacted_hits": trace.redacted_hits,
    }))
    .unwrap_or_else(|_| "{}".to_owned());
    let ext_jcs = to_jcs(&serde_json::json!({
        "script_sha256": hex_lower(&trace.script_sha256.0),
        "vm_ops_used": trace.vm_ops_used,
        "host_calls_used": trace.host_calls_used,
        "peak_heap_bytes": trace.peak_heap_bytes,
        "wall_ms": trace.wall_ms,
        "taint_rank_in": format!("{:?}", trace.taint_rank_in),
        "taint_rank_out": format!("{:?}", trace.taint_rank_out),
        "outcome_kind": outcome_kind,
        "rule_id": trace.rule_id,
        "redacted_hits": trace.redacted_hits,
    }))
    .unwrap_or_else(|_| "{}".to_owned());

    let entry = AuditOutboxEntry {
        outbox_seq: OutboxSeq(0),
        event_id: uuid::Uuid::now_v7(),
        category: AuditCategory::WorkerHealth,
        actor: "srxd:ptc".to_owned(),
        payload_jcs,
        created_ns: now_ns,
    };
    let _ = audit.append_event_with_ext(&entry, &ext_jcs);

    let receipt_id = uuid::Uuid::now_v7();
    let idemp = *receipt_id.as_bytes();
    let _ = audit.record_compute_receipt(&SwarmComputeReceiptInput {
        receipt_id,
        idempotency_key: IdempotencyKey(idemp),
        leg_id: format!("ptc_{}", trace.exec_id),
        request_digest: Sha256Digest(trace.script_sha256.0),
        change_id: srx_kernel::ChangeId(idemp),
        class: "ptc".to_owned(),
        target_id: "srx-wasm".to_owned(),
        target_kind: "local_worker".to_owned(),
        platform_os: std::env::consts::OS.to_owned(),
        platform_arch: std::env::consts::ARCH.to_owned(),
        input_digest: Sha256Digest(trace.script_sha256.0),
        output_digest: Some(Sha256Digest(trace.script_sha256.0)),
        exit_code: Some(if outcome_kind == "completed" { 0 } else { 1 }),
        availability_hold: false,
        duration_ms: trace.wall_ms,
        llm_ms: 0,
        remote_compute_ms: 0,
        queue_ms: 0,
        human_wait_ms: 0,
        local_tool_ms: trace.wall_ms,
        cost_micro_usd: MicroUsd(0),
        ext_jcs,
        created_ns: now_ns,
    });
}

#[cfg(test)]
mod ptc_checkpoint_hardening_tests {
    use super::*;

    #[test]
    fn read_workspace_head_oid_blocks_ref_traversal_and_symlinked_head() {
        let base = std::env::temp_dir().join(format!("srx-ptc-head-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        let git_dir = ws.join(".git");
        let _ = std::fs::create_dir_all(&git_dir);
        let secret = base.join("secret.txt");
        let _ = std::fs::write(&secret, "super-secret-token");
        let _ = std::fs::write(git_dir.join("HEAD"), "ref: ../../../secret.txt\n");
        assert_eq!(read_workspace_head_oid(&ws), "invalid-ref");

        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(git_dir.join("HEAD"));
            let _ = std::os::unix::fs::symlink(&secret, git_dir.join("HEAD"));
            assert_eq!(read_workspace_head_oid(&ws), "unborn");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn digest_and_rollback_refuse_parent_dir_symlinks_and_cas_symlinks() {
        let base = std::env::temp_dir().join(format!("srx-ptc-sym-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        let outside = base.join("outside");
        let cas = base.join("cas");
        let _ = std::fs::create_dir_all(&ws);
        let _ = std::fs::create_dir_all(&outside);
        let _ = std::fs::create_dir_all(&cas);
        let victim = outside.join("victim.txt");
        let _ = std::fs::write(&victim, "keep-me");
        let _ = std::os::unix::fs::symlink(&outside, ws.join("escape"));

        assert_eq!(digest_file_state(&ws, "escape/victim.txt"), "non-file");
        let rolled = rollback_preimages_lifo(
            &ws,
            &cas,
            None,
            SessionId([0x11; 16]),
            1,
            &[PtcPreimageEntry {
                rel_path: "escape/victim.txt".to_owned(),
                pre_digest: None,
                post_digest: None,
            }],
        );
        assert!(rolled.is_empty());
        assert_eq!(
            std::fs::read_to_string(&victim).ok().as_deref(),
            Some("keep-me")
        );

        // CAS symlink and oversize blob must be rejected.
        let dig = [0x55u8; 32];
        let _ = std::os::unix::fs::symlink(&victim, cas_ckpt_path(&cas, &dig));
        assert!(read_cas_ckpt_blob(&cas, &dig).is_err());

        let dig_big = [0x66u8; 32];
        let big_path = cas_ckpt_path(&cas, &dig_big);
        if let Ok(f) = std::fs::File::create(&big_path) {
            let _ = f.set_len(MAX_PTC_SEALED_BLOB_BYTES + 1);
        }
        assert!(read_cas_ckpt_blob(&cas, &dig_big).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn adr0034_ptc_path_guard_rejects_fillers_and_tag_chars() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{180E}',
            '\u{2028}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            assert!(
                is_unsafe_path_char(ch),
                "ptc path guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_unsafe_path_char('a'));
        assert!(validate_mutation_rel_path("src/\u{3164}lib.rs").is_err());
    }

    #[test]
    fn read_file_host_keeps_and_flags_a_lone_cut_line() {
        let base = std::env::temp_dir().join(format!("srx-ptc-read-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir: {e}"));
        // One line longer than the read cap, with no trailing newline.
        std::fs::write(ws.join("min.js"), "x".repeat(4096))
            .unwrap_or_else(|e| panic!("write: {e}"));
        let item = PtcWorkerCallItem {
            tool_name: "read_file".to_owned(),
            server_id: None,
            args_json: Vec::new(),
            origin: PtcOrigin::Clean,
            min_trust_rank: TrustRank::RepoUnverified,
        };
        let args = serde_json::json!({ "path": "min.js", "max_bytes": 64 });
        let slots = std::collections::BTreeMap::new();
        let mcp = |_: &str, _: &str, _: &serde_json::Value| -> Result<serde_json::Value, String> {
            Err("no mcp in test".to_owned())
        };
        let (val, _trust) = execute_readonly_item(&item, &args, 0, &ws, &slots, &mcp)
            .unwrap_or_else(|(e, _)| panic!("read_file host: {e}"));
        assert_eq!(
            val["truncated"],
            serde_json::json!(true),
            "truncated must reach the caller"
        );
        assert_eq!(
            val["total_lines"],
            serde_json::json!(1),
            "the lone line must be kept"
        );
        assert!(
            !val["content"].as_str().unwrap_or("").is_empty(),
            "the lone cut line must not be dropped to empty"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn edit_file_accepts_the_agent_hash_anchor_schema() {
        let tag = super::ptc_line_anchor("old line");
        let anchor = std::str::from_utf8(&tag).unwrap_or("000");
        let updated = super::apply_ptc_edit_file(
            &serde_json::json!({
                "path": "hello.txt",
                "line": 1,
                "anchor": anchor,
                "replacement": "new line"
            }),
            Some(b"old line\n"),
            "hello.txt",
        )
        .unwrap_or_else(|e| panic!("hash edit: {e:?}"));
        assert_eq!(updated, b"new line\n");
    }

    #[test]
    fn edit_file_still_accepts_the_snippet_schema() {
        let updated = super::apply_ptc_edit_file(
            &serde_json::json!({
                "path": "hello.txt",
                "target": "old",
                "replacement": "new"
            }),
            Some(b"old line\n"),
            "hello.txt",
        )
        .unwrap_or_else(|e| panic!("snippet edit: {e:?}"));
        assert_eq!(updated, b"new line\n");
    }
}
