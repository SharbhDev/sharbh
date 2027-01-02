//! Dedicated supervisor actor for local inference workers, pressure polling, and approval guards.

use serde::{Deserialize, Serialize};
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, LlmConfig, MemoryPressureSample, OutboxSeq, PressureLevel,
    ResourceLeaseBroker, SecurityAxes, TaskLeaseStore, WorkerId, WorkerState, classify_pressure,
    to_jcs,
};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::rpc_kind::{
    CMD_PRESSURE_UPDATE, CMD_WORKER_CANCEL, CMD_WORKER_HEADROOM, CMD_WORKER_INFER,
    CMD_WORKER_LEASE_REVOKE, CMD_WORKER_LOAD,
};
use srx_proto::{
    EXT_TAG_REQ_ID, ErrorPayload, FRAME_HEADER_LEN, FrameFlags, LlmEngineMode, LlmKvQuant,
    MAX_FRAME_BYTES, ProtoVersion, RpcEnvelope, SessionId, SpawnLlamaResp, StandardProfile,
    StreamChunk, StreamSeqTracker, decode_ext_tlv, decode_worker_frame, decode_worker_frame_header,
    encode_ext_tlv, encode_worker_frame,
};
use srx_sandbox::{
    ChildProcessHandle, JailPlan, scrub_child_env, spawn_confined_process, terminate_process_group,
};
use srx_store::{AuditStore, KernelStore};
use srx_sys::{OsClock, SystemClock};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc, oneshot};

/// Deterministic worker identifier for the gated Phase 2 `srx-llm-local` binary.
pub const WORKER_ID_LLM_LOCAL: WorkerId =
    WorkerId(uuid::Uuid::from_bytes(srx_proto::WORKER_ID_LLM_LOCAL_BYTES));

/// Deterministic worker identifier for supervised `llama-server`.
pub const WORKER_ID_LLAMA_SERVER: WorkerId = WorkerId(uuid::Uuid::from_bytes(
    srx_proto::WORKER_ID_LLAMA_SERVER_BYTES,
));

/// Deterministic worker identifier for the `srx-llm serve` router child.
pub const WORKER_ID_LLM_SERVE: WorkerId =
    WorkerId(uuid::Uuid::from_bytes(srx_proto::WORKER_ID_LLM_SERVE_BYTES));

/// Returns the fixed log name of a worker. The name never comes from a client.
fn worker_label(wid: &WorkerId) -> &'static str {
    if *wid == WORKER_ID_LLM_LOCAL {
        "srx-llm-local"
    } else if *wid == WORKER_ID_LLAMA_SERVER {
        "srx-llama-server"
    } else if *wid == WORKER_ID_LLM_SERVE {
        "srx-llm-serve"
    } else {
        "worker"
    }
}
/// Deterministic `WorkerId` for `srx-blob --mode iroh-private` (`ADR-0016`).
pub const WORKER_ID_BLOB_IROH: WorkerId =
    WorkerId(uuid::Uuid::from_bytes(srx_proto::WORKER_ID_BLOB_IROH_BYTES));
/// Deterministic `WorkerId` for `srx-blob --mode bt-public` (`ADR-0016`).
pub const WORKER_ID_BLOB_BT: WorkerId =
    WorkerId(uuid::Uuid::from_bytes(srx_proto::WORKER_ID_BLOB_BT_BYTES));
/// Deterministic `WorkerId` for persistent `srx-mesh` network worker (`design/mesh.md`).
pub const WORKER_ID_MESH_NET: WorkerId =
    WorkerId(uuid::Uuid::from_bytes(srx_proto::WORKER_ID_MESH_NET_BYTES));
/// Deterministic `WorkerId` for disposable `srx-wasm` PTC workers (`design/ptc.md`).
pub const WORKER_ID_WASM_PTC: WorkerId =
    WorkerId(uuid::Uuid::from_bytes(srx_proto::WORKER_ID_WASM_PTC_BYTES));
/// Deterministic `WorkerId` for the lazy persistent `srx-index serve` graph worker.
pub const WORKER_ID_INDEX: WorkerId =
    WorkerId(uuid::Uuid::from_bytes(srx_proto::WORKER_ID_INDEX_BYTES));
/// Deterministic `WorkerId` for lazy `srx-agent` chat workers (`design/workbench.md` M2).
pub const WORKER_ID_CHAT_AGENT: WorkerId = WorkerId(uuid::Uuid::from_bytes(
    srx_proto::WORKER_ID_CHAT_AGENT_BYTES,
));
/// Idle reap timeout in seconds for lazy `srx-agent` chat workers.
pub const CHAT_WORKER_IDLE_REAP_SECS: u64 = 60;
/// Idle reap timeout in seconds for lazy `srx-proxy` egress workers.
pub const PROXY_IDLE_REAP_SECS: u64 = 60;

#[derive(Debug, Default)]
struct ChatWorkerState {
    supported_tiers: Vec<srx_proto::BackendTrustTier>,
    active_turns: std::collections::BTreeSet<(String, String)>,
    cancelled_turns: std::collections::BTreeSet<(String, String)>,
    last_activity: Option<Instant>,
}

/// Thread-safe registry tracking lazy `srx-agent` chat workers, active turns, and proxy reload epoch.
#[derive(Debug, Default)]
pub struct ChatWorkerRegistry {
    state: Mutex<ChatWorkerState>,
    proxy_reload_epoch: AtomicU64,
}

impl ChatWorkerRegistry {
    /// Creates an empty chat worker registry with `proxy_reload_epoch = 1`.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(ChatWorkerState::default()),
            proxy_reload_epoch: AtomicU64::new(1),
        }
    }

    /// Bumps the proxy reload epoch after OS keychain credential mutations (`CMD_AUTH_PROVIDER`).
    pub fn bump_proxy_reload_epoch(&self) -> u64 {
        self.proxy_reload_epoch
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Returns the current proxy reload epoch.
    pub fn proxy_reload_epoch(&self) -> u64 {
        self.proxy_reload_epoch.load(Ordering::Acquire)
    }

    /// Records registered backend trust tiers for `WORKER_ID_CHAT_AGENT`.
    pub fn register_worker(&self, tiers: Vec<srx_proto::BackendTrustTier>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.supported_tiers = tiers;
        guard.last_activity = Some(Instant::now());
    }

    /// Marks `(session_id, turn_id)` active.
    pub fn start_turn(&self, session_id: &str, turn_id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .cancelled_turns
            .remove(&(session_id.to_owned(), turn_id.to_owned()));
        guard
            .active_turns
            .insert((session_id.to_owned(), turn_id.to_owned()));
        guard.last_activity = Some(Instant::now());
    }

    /// Marks `(session_id, turn_id)` cancelled and removes it from active turns.
    pub fn cancel_turn(&self, session_id: &str, turn_id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let key = (session_id.to_owned(), turn_id.to_owned());
        guard.active_turns.remove(&key);
        guard.cancelled_turns.insert(key);
        guard.last_activity = Some(Instant::now());
    }

    /// Marks all active turns for `session_id` cancelled and returns their `turn_id`s.
    pub fn cancel_session(&self, session_id: &str) -> Vec<String> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let matching: Vec<(String, String)> = guard
            .active_turns
            .iter()
            .filter(|(sid, _)| sid == session_id)
            .cloned()
            .collect();
        let mut cancelled_ids = Vec::with_capacity(matching.len());
        for key in matching {
            guard.active_turns.remove(&key);
            cancelled_ids.push(key.1.clone());
            guard.cancelled_turns.insert(key);
        }
        guard.last_activity = Some(Instant::now());
        cancelled_ids
    }

    /// Removes `(session_id, turn_id)` from active tracking upon completion or failure.
    pub fn finish_turn(&self, session_id: &str, turn_id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let key = (session_id.to_owned(), turn_id.to_owned());
        guard.active_turns.remove(&key);
        guard.cancelled_turns.remove(&key);
        guard.last_activity = Some(Instant::now());
    }

    /// Returns `true` when the chat worker has no active turns and exceeded idle reap TTL.
    pub fn is_idle_reap_due(&self, now: Instant) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_turns.is_empty()
            && guard.last_activity.is_some_and(|t| {
                now.duration_since(t) >= Duration::from_secs(CHAT_WORKER_IDLE_REAP_SECS)
            })
    }

    /// Returns currently registered backend trust tiers.
    pub fn supported_tiers(&self) -> Vec<srx_proto::BackendTrustTier> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.supported_tiers.clone()
    }
}

/// Maximum OS exit reap timeout in milliseconds after donor preemption `SIGKILL`.
pub const MESH_PREEMPT_REAP_TIMEOUT_MS: u64 = 500;
/// Donor cooldown period in seconds after evicting a guest lease.
pub const MESH_DONOR_COOLDOWN_SECS: u64 = 60;

const MAX_REAP_TIMEOUT_MS: u64 = 60_000;

/// Terminates a guest worker PID safely without `unsafe` and waits up to `timeout_ms` for exit.
///
/// Refuses PID `0`, PID `1`, PIDs exceeding `i32::MAX`, and the current daemon PID.
pub fn kill_and_reap_pid_bounded(pid: u32, timeout_ms: u64) -> bool {
    if pid <= 1 || pid == std::process::id() || i32::try_from(pid).is_err() {
        return false;
    }
    #[cfg(unix)]
    {
        let pid_str = pid.to_string();
        let _ = std::process::Command::new("kill")
            .args(["-KILL", &pid_str])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let clamped_ms = timeout_ms.min(MAX_REAP_TIMEOUT_MS);
        let Some(deadline) = Instant::now().checked_add(Duration::from_millis(clamped_ms)) else {
            return false;
        };
        loop {
            let alive = std::process::Command::new("kill")
                .args(["-0", &pid_str])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !alive {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = timeout_ms;
        false
    }
}

/// Default session approval TTL (`900 s`).
pub const DEFAULT_APPROVAL_TTL_NS: i64 = 900 * 1_000_000_000;
/// Maximum in-memory session-scoped approval grants tracked by [`ApprovalLedger`].
pub const MAX_APPROVAL_SESSIONS: usize = 256;

#[cfg(unix)]
use srx_sys::UNIX_O_NOFOLLOW;

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_safe_approval_path(path: &str) -> bool {
    !path.is_empty()
        && !path
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
        && !path.split(['/', '\\']).any(|seg| seg == "..")
}

fn help_supports_flag(help_text: &str, flag: &str) -> bool {
    if flag.is_empty() {
        return false;
    }
    let bytes = help_text.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = help_text[start..].find(flag) {
        let idx = start + rel;
        let end = idx + flag.len();
        let before_ok = idx == 0 || {
            let b = bytes[idx - 1];
            b.is_ascii_whitespace() || matches!(b, b'[' | b',' | b'(' | b'|' | b'\'')
        };
        let after_ok = end == bytes.len() || {
            let b = bytes[end];
            b.is_ascii_whitespace()
                || matches!(b, b'=' | b'[' | b']' | b',' | b')' | b'|' | b'\'' | b':')
        };
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// Validates a `llama-server` executable path before probing or spawning it.
pub fn validate_llama_binary_path(bin: &Path, reject_symlink: bool) -> Result<PathBuf, String> {
    let text = bin
        .to_str()
        .ok_or_else(|| "llama-server binary path must be valid UTF-8".to_owned())?;
    if text.is_empty()
        || text.starts_with('-')
        || text
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err("invalid llama-server binary path".to_owned());
    }
    if bin
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("llama-server binary path must not contain '..' segments".to_owned());
    }
    let meta = std::fs::symlink_metadata(bin)
        .map_err(|e| format!("llama-server not found at {}: {e}", bin.display()))?;
    if reject_symlink && meta.file_type().is_symlink() {
        return Err("llama-server binary path cannot be a symlink".to_owned());
    }
    let canonical = std::fs::canonicalize(bin)
        .map_err(|e| format!("cannot canonicalize llama-server {}: {e}", bin.display()))?;
    let cmeta = std::fs::symlink_metadata(&canonical)
        .map_err(|e| format!("stat llama-server {}: {e}", canonical.display()))?;
    if !cmeta.file_type().is_file() {
        return Err(format!(
            "llama-server path is not a regular file: {}",
            canonical.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = cmeta.permissions().mode();
        if (mode & 0o022) != 0 {
            return Err(format!(
                "llama-server binary must not be group- or world-writable (mode {mode:#o}): {}",
                canonical.display()
            ));
        }
        if (mode & 0o111) == 0 {
            return Err(format!(
                "llama-server binary must be executable (mode {mode:#o}): {}",
                canonical.display()
            ));
        }
        if let Some(parent) = canonical.parent()
            && !parent.as_os_str().is_empty()
        {
            let pmeta = std::fs::metadata(parent)
                .map_err(|e| format!("stat llama-server parent {}: {e}", parent.display()))?;
            let pmode = pmeta.permissions().mode();
            if (pmode & 0o002) != 0 && (pmode & 0o1000) == 0 {
                return Err(format!(
                    "llama-server parent directory must not be world-writable without sticky bit (mode {pmode:#o}): {}",
                    parent.display()
                ));
            }
        }
    }
    Ok(canonical)
}

const IDLE_POLL_MS: u64 = 500;
const ACTIVE_BUILD_POLL_MS: u64 = 50;
const BUILD_SAFETY_SECS: u64 = 300;
const MAX_BUILD_REFCOUNT: u32 = 1_024;
const ELEVATED_COOLDOWN_SECS: u64 = 5;
const BUDGET_16G_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const BUDGET_16G_IDLE_BYTES: u64 = 6_979_321_856;
const BUDGET_16G_BUILD_BYTES: u64 = 4_831_838_208;
const BUDGET_OVER_16G_RESERVE_BYTES: u64 = 8_589_934_592;
const LLAMA_READY_TIMEOUT: Duration = Duration::from_secs(15);
const HELP_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HELP_PROBE_BYTES: u64 = 64 * 1024;
const DEFAULT_GRACE_MS: u64 = 2000;

/// One framed RPC envelope queued to a connection writer task.
#[derive(Debug, Clone)]
pub struct OutboundFrame {
    pub flags: FrameFlags,
    pub env: RpcEnvelope,
}

/// Commands processed by the dedicated supervisor actor.
pub enum SupCmd {
    SetLlmServeWriter {
        tx: mpsc::Sender<OutboundFrame>,
    },
    ClearLlmServeWriter,
    RelayWorkerFrame {
        flags: FrameFlags,
        env: RpcEnvelope,
    },
    SpawnLlmServe {
        reply: oneshot::Sender<Result<u32, String>>,
    },
    SpawnLlama {
        model_path: String,
        reply: oneshot::Sender<Result<SpawnLlamaResp, String>>,
    },
    SpawnLlmLocal {
        model_path: String,
        reply: oneshot::Sender<Result<(), (String, String)>>,
    },
    StopWorker {
        worker_id: WorkerId,
        grace_ms: u64,
        reply: oneshot::Sender<bool>,
    },
    BuildState {
        active: bool,
        reply: oneshot::Sender<u64>,
    },
    VerifyPortBinary {
        port: u16,
        reply: oneshot::Sender<Option<String>>,
    },
    Shutdown,
}

/// Shared spawn-tracking triple for coalesced `srx-llm serve` registration.
pub type LlmServeSpawnState = Arc<(AtomicU32, AtomicBool, Notify)>;

/// Scans escalation payloads for baseline secret prefixes using `LinearSecretMatcher`.
pub fn check_escalation_payload(payload: &str) -> Result<(), usize> {
    let matcher = LinearSecretMatcher::new();
    match matcher.scan(payload.as_bytes()) {
        ScrubStatus::Clean => Ok(()),
        ScrubStatus::SecretFound { match_count } => Err(match_count as usize),
    }
}

/// In-memory session-scoped file approval grant (cleared on daemon restart).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalSession {
    pub allowed_file_paths: Vec<String>,
    pub max_turns: Option<u32>,
    pub expires_ns: i64,
}

/// In-memory ledger tracking session-scoped approval grants.
#[derive(Debug, Default)]
pub struct ApprovalLedger {
    sessions: Mutex<BTreeMap<[u8; 16], ApprovalSession>>,
}

impl ApprovalLedger {
    /// Creates an empty in-memory approval ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces an approval session grant, enforcing [`MAX_APPROVAL_SESSIONS`].
    pub fn insert_session(&self, session_id: SessionId, session: ApprovalSession) -> bool {
        const MAX_ALLOWED_FILE_PATHS: usize = 256;
        if session.expires_ns <= 0
            || session.max_turns == Some(0)
            || session.allowed_file_paths.is_empty()
            || session.allowed_file_paths.len() > MAX_ALLOWED_FILE_PATHS
            || session
                .allowed_file_paths
                .iter()
                .any(|p| !is_safe_approval_path(p))
        {
            return false;
        }
        let Ok(mut guard) = self.sessions.lock() else {
            return false;
        };
        if !guard.contains_key(&session_id.0) && guard.len() >= MAX_APPROVAL_SESSIONS {
            return false;
        }
        guard.insert(session_id.0, session);
        true
    }

    /// Validates that all `files` are safe and approved for `session_id` before expiry and consumes one turn.
    pub fn check_turn_files(&self, session_id: SessionId, files: &[&str], now_ns: i64) -> bool {
        if files.is_empty() || files.iter().any(|f| !is_safe_approval_path(f)) {
            return false;
        }
        let Ok(mut guard) = self.sessions.lock() else {
            return false;
        };
        let Some(sess) = guard.get_mut(&session_id.0) else {
            return false;
        };
        if now_ns >= sess.expires_ns {
            guard.remove(&session_id.0);
            return false;
        }
        if let Some(remaining) = sess.max_turns
            && remaining == 0
        {
            guard.remove(&session_id.0);
            return false;
        }
        let all_allowed = files
            .iter()
            .all(|f| sess.allowed_file_paths.iter().any(|allowed| allowed == f));
        if !all_allowed {
            return false;
        }
        let exhausted = if let Some(remaining) = sess.max_turns.as_mut() {
            *remaining = remaining.saturating_sub(1);
            *remaining == 0
        } else {
            false
        };
        if exhausted {
            guard.remove(&session_id.0);
        }
        true
    }
}

/// Context passed into [`SupHandle::spawn`].
pub struct SupInit {
    pub kernel_db: Arc<Mutex<KernelStore>>,
    pub audit_db: Arc<Mutex<AuditStore>>,
    pub state_dir: PathBuf,
    pub worker_sock: PathBuf,
    pub axes: SecurityAxes,
    pub llm_config: Arc<Mutex<LlmConfig>>,
    pub host_total_bytes: Option<u64>,
    pub llm_serve_spawn: LlmServeSpawnState,
    pub last_pressure: Arc<Mutex<Option<PressureLevel>>>,
    pub ui_pressure_seq: Arc<AtomicU64>,
    pub ui_pressure_tx: tokio::sync::broadcast::Sender<srx_proto::UiPressurePush>,
    pub ui_pressure_last: Arc<Mutex<Option<srx_proto::UiPressurePush>>>,
    pub blob_runtime: Option<Arc<crate::blob::BlobRuntime>>,
}

/// Handle to the dedicated supervisor actor thread (`mpsc` bounded to `64`).
#[derive(Clone)]
pub struct SupHandle {
    pub tx: mpsc::Sender<SupCmd>,
    inner: Arc<SupInner>,
}

struct SupInner {
    tx: mpsc::Sender<SupCmd>,
    shutdown: Arc<tokio::sync::Notify>,
    shutdown_flag: Arc<AtomicBool>,
    join: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl SupInner {
    fn shutdown_and_join(&self) {
        self.shutdown_flag.store(true, Ordering::Release);
        self.shutdown.notify_waiters();
        let _ = self.tx.try_send(SupCmd::Shutdown);
        let handle = self.join.lock().ok().and_then(|mut g| g.take());
        if let Some(handle) = handle
            && std::thread::current().id() != handle.thread().id()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for SupInner {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

impl SupHandle {
    /// Starts the dedicated supervisor OS thread without eagerly spawning `srx-llm serve`.
    pub fn spawn(init: SupInit) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel::<SupCmd>(64);
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let shutdown_t = Arc::clone(&shutdown);
        let shutdown_flag_t = Arc::clone(&shutdown_flag);
        let handle = std::thread::Builder::new()
            .name("srxd-sup".to_owned())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = err;
                        return;
                    }
                };
                rt.block_on(run_supervisor(init, rx, shutdown_flag_t, shutdown_t));
            })
            .map_err(|e| format!("spawn supervisor thread: {e}"))?;
        let inner = Arc::new(SupInner {
            tx: tx.clone(),
            shutdown,
            shutdown_flag,
            join: Mutex::new(Some(handle)),
        });
        Ok(Self { tx, inner })
    }

    /// Signals the supervisor thread to exit and joins it so shared DB locks drop cleanly.
    pub fn shutdown_and_join(&self) {
        self.inner.shutdown_and_join();
    }
}

struct RunDirs {
    scratch: PathBuf,
    sock: PathBuf,
    keys: PathBuf,
    metal_cache: PathBuf,
}

impl RunDirs {
    fn from_state_dir(state_dir: &Path) -> Self {
        let run = state_dir.join("run");
        Self {
            scratch: run.join("scratch"),
            sock: run.join("sock"),
            keys: run.join("keys"),
            metal_cache: run.join("metal-cache"),
        }
    }

    fn ensure_all(&self) -> Result<(), String> {
        if let Some(run_root) = self.scratch.parent() {
            ensure_private_dir(run_root)?;
        }
        for dir in [&self.scratch, &self.sock, &self.keys, &self.metal_cache] {
            ensure_private_dir(dir)?;
        }
        Ok(())
    }

    fn llama_key_path(&self) -> PathBuf {
        self.keys.join("llama.key")
    }

    fn llama_sock_path(&self) -> PathBuf {
        self.sock.join("llama.sock")
    }
}

struct Supervisor {
    kernel_db: Arc<Mutex<KernelStore>>,
    audit_db: Arc<Mutex<AuditStore>>,
    state_dir: PathBuf,
    run_dirs: RunDirs,
    worker_sock: PathBuf,
    axes: SecurityAxes,
    llm_config: Arc<Mutex<LlmConfig>>,
    host_total_bytes: Option<u64>,
    llm_serve_spawn: LlmServeSpawnState,
    last_pressure_shared: Arc<Mutex<Option<PressureLevel>>>,
    llm_serve_tx: Option<mpsc::Sender<OutboundFrame>>,
    children: HashMap<WorkerId, ChildProcessHandle>,
    pipe_stdin_tx: Option<std::sync::mpsc::SyncSender<(FrameFlags, RpcEnvelope)>>,
    active_pipe_reqs: Arc<Mutex<HashMap<u64, u16>>>,
    local_crash_recorded: Arc<AtomicBool>,
    build_refcount: u32,
    poll_interval_ms: u64,
    build_safety_deadline: Option<Instant>,
    last_pressure: Option<PressureLevel>,
    last_elevated_push: Option<Instant>,
    ui_pressure_seq: Arc<AtomicU64>,
    ui_pressure_tx: tokio::sync::broadcast::Sender<srx_proto::UiPressurePush>,
    ui_pressure_last: Arc<Mutex<Option<srx_proto::UiPressurePush>>>,
    last_ui_pressure: Option<PressureLevel>,
    last_ui_llm_active: Option<bool>,
    last_ui_vram_pressured: Option<bool>,
    blob_runtime: Option<Arc<crate::blob::BlobRuntime>>,
}

/// Computes host usable memory budget in bytes given optional total physical memory.
pub fn compute_host_budget_bytes(total_bytes: u64, build_active: bool) -> u64 {
    if total_bytes <= BUDGET_16G_BYTES {
        if build_active {
            BUDGET_16G_BUILD_BYTES
        } else {
            BUDGET_16G_IDLE_BYTES
        }
    } else {
        total_bytes.saturating_sub(BUDGET_OVER_16G_RESERVE_BYTES)
    }
}

async fn run_supervisor(
    init: SupInit,
    mut rx: mpsc::Receiver<SupCmd>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown: Arc<tokio::sync::Notify>,
) {
    let run_dirs = RunDirs::from_state_dir(&init.state_dir);
    let mut sup = Supervisor {
        kernel_db: init.kernel_db,
        audit_db: init.audit_db,
        state_dir: init.state_dir,
        run_dirs,
        worker_sock: init.worker_sock,
        axes: init.axes,
        llm_config: init.llm_config,
        host_total_bytes: init.host_total_bytes,
        llm_serve_spawn: init.llm_serve_spawn,
        last_pressure_shared: init.last_pressure,
        llm_serve_tx: None,
        children: HashMap::new(),
        pipe_stdin_tx: None,
        active_pipe_reqs: Arc::new(Mutex::new(HashMap::new())),
        local_crash_recorded: Arc::new(AtomicBool::new(false)),
        build_refcount: 0,
        poll_interval_ms: IDLE_POLL_MS,
        build_safety_deadline: None,
        last_pressure: None,
        last_elevated_push: None,
        ui_pressure_seq: init.ui_pressure_seq,
        ui_pressure_tx: init.ui_pressure_tx,
        ui_pressure_last: init.ui_pressure_last,
        last_ui_pressure: None,
        last_ui_llm_active: None,
        last_ui_vram_pressured: None,
        blob_runtime: init.blob_runtime,
    };

    let mut next_tick = Instant::now() + Duration::from_millis(sup.poll_interval_ms);
    loop {
        if shutdown_flag.load(Ordering::Acquire) {
            sup.shutdown_all().await;
            break;
        }
        let now = Instant::now();
        let sleep_dur = next_tick.saturating_duration_since(now);
        tokio::select! {
            _ = shutdown.notified() => {
                sup.shutdown_all().await;
                break;
            }
            maybe_cmd = rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    sup.shutdown_all().await;
                    break;
                };
                if matches!(cmd, SupCmd::Shutdown) {
                    sup.shutdown_all().await;
                    break;
                }
                sup.handle_cmd(cmd).await;
                next_tick = Instant::now() + Duration::from_millis(sup.poll_interval_ms);
            }
            _ = tokio::time::sleep(sleep_dur) => {
                sup.on_poll_tick();
                next_tick = Instant::now() + Duration::from_millis(sup.poll_interval_ms);
            }
        }
    }
}

impl Supervisor {
    async fn handle_cmd(&mut self, cmd: SupCmd) {
        match cmd {
            SupCmd::SetLlmServeWriter { tx } => {
                self.llm_serve_tx = Some(tx);
            }
            SupCmd::ClearLlmServeWriter => {
                self.llm_serve_tx = None;
            }
            SupCmd::RelayWorkerFrame { flags, env } => {
                self.relay_worker_frame(flags, env);
            }
            SupCmd::SpawnLlmServe { reply } => {
                let res = self.spawn_llm_serve();
                let _ = reply.send(res);
            }
            SupCmd::SpawnLlama { model_path, reply } => {
                let res = self.spawn_llama(&model_path);
                let _ = reply.send(res);
            }
            SupCmd::SpawnLlmLocal { model_path, reply } => {
                let res = self.spawn_llm_local(&model_path);
                let _ = reply.send(res);
            }
            SupCmd::StopWorker {
                worker_id,
                grace_ms,
                reply,
            } => {
                let stopped = self.stop_worker(worker_id, grace_ms).await;
                let _ = reply.send(stopped);
            }
            SupCmd::BuildState { active, reply } => {
                let interval = self.update_build_state(active);
                let _ = reply.send(interval);
            }
            SupCmd::VerifyPortBinary { port, reply } => {
                let path = verify_port_binary(port);
                let _ = reply.send(path);
            }
            SupCmd::Shutdown => {
                self.shutdown_all().await;
            }
        }
    }

    fn update_build_state(&mut self, active: bool) -> u64 {
        if active {
            self.build_refcount = self
                .build_refcount
                .saturating_add(1)
                .min(MAX_BUILD_REFCOUNT);
            self.poll_interval_ms = ACTIVE_BUILD_POLL_MS;
            self.build_safety_deadline =
                Some(Instant::now() + Duration::from_secs(BUILD_SAFETY_SECS));
        } else {
            self.build_refcount = self.build_refcount.saturating_sub(1);
            if self.build_refcount == 0 {
                self.poll_interval_ms = IDLE_POLL_MS;
                self.build_safety_deadline = None;
            }
        }
        self.apply_host_budget();
        self.poll_interval_ms
    }

    fn apply_host_budget(&self) {
        let Some(total) = self.host_total_bytes else {
            return;
        };
        let budget = compute_host_budget_bytes(total, self.build_refcount > 0);
        if let Ok(kernel) = self.kernel_db.lock() {
            kernel.set_host_budget_bytes(budget);
        }
    }

    fn on_poll_tick(&mut self) {
        // Check 300 s build safety timer.
        if let Some(deadline) = self.build_safety_deadline
            && Instant::now() >= deadline
        {
            self.build_refcount = 0;
            self.poll_interval_ms = IDLE_POLL_MS;
            self.build_safety_deadline = None;
            self.apply_host_budget();
        }

        // Reap any exited children and record unexpected crashes.
        self.reap_exited_children();

        // Sample OS memory pressure and enforce broker revocations / advisories.
        let Some(sample) = sample_os_memory_pressure() else {
            return;
        };
        let level = classify_pressure(&sample);
        let now_ns = SystemClock.now_ns();
        let revoke = match self.kernel_db.lock() {
            Ok(kernel) => kernel.update_pressure(level, now_ns).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let revoke_bytes: Vec<[u8; 16]> = revoke.iter().map(|w| *w.0.as_bytes()).collect();
        // Reap any tracked BackgroundIo blob children and soft-unload active BlobRuntime seeders
        // revoked by memory pressure (`ADR-0016`).
        let mut blob_revoked: Vec<[u8; 16]> = Vec::new();
        for wid in &revoke {
            if *wid == WORKER_ID_BLOB_IROH || *wid == WORKER_ID_BLOB_BT {
                self.reap_or_kill_existing(*wid);
                blob_revoked.push(*wid.0.as_bytes());
            }
        }
        if !blob_revoked.is_empty()
            && let Some(blob_rt) = self.blob_runtime.clone()
        {
            drop(tokio::task::spawn_blocking(move || {
                let _ = blob_rt.soft_unload_seeders_for_workers(&blob_revoked, None, &[], now_ns);
            }));
        }

        let prev = self.last_pressure;
        self.last_pressure = Some(level);
        if let Ok(mut shared) = self.last_pressure_shared.lock() {
            *shared = Some(level);
        }

        let llm_active = self.children.contains_key(&WORKER_ID_LLM_LOCAL)
            || self.children.contains_key(&WORKER_ID_LLAMA_SERVER);
        let (vram_budget_bytes, vram_usage_bytes) = srx_sys::detect_host_vram_fast();
        let vram_pressured = matches!(
            (vram_budget_bytes, vram_usage_bytes),
            (Some(b), Some(u))
                if b > 0
                    && (b.saturating_sub(u) < 1_024 * 1024 * 1024
                        || u128::from(u.min(b)).saturating_mul(10_000) / u128::from(b) >= 8_000)
        );
        if self.last_ui_pressure != Some(level)
            || self.last_ui_llm_active != Some(llm_active)
            || self.last_ui_vram_pressured != Some(vram_pressured)
        {
            self.last_ui_pressure = Some(level);
            self.last_ui_llm_active = Some(llm_active);
            self.last_ui_vram_pressured = Some(vram_pressured);
            let seq = self
                .ui_pressure_seq
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1);
            let push = srx_proto::UiPressurePush {
                seq,
                pressure: level,
                psi_some_avg10_bps: sample.psi_some_avg10_bps,
                available_bytes: sample.available_bytes,
                llm_active,
                vram_budget_bytes,
                vram_usage_bytes,
            };
            if let Ok(mut last) = self.ui_pressure_last.lock() {
                *last = Some(push.clone());
            }
            let _ = self.ui_pressure_tx.send(push);
        }

        let advisory_reclaim = if level == PressureLevel::Elevated {
            let transitioned = prev != Some(PressureLevel::Elevated);
            let cooled_down = self
                .last_elevated_push
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(ELEVATED_COOLDOWN_SECS));
            if transitioned && cooled_down {
                self.last_elevated_push = Some(Instant::now());
                true
            } else {
                false
            }
        } else {
            false
        };

        let should_push = match level {
            PressureLevel::Critical => !revoke_bytes.is_empty(),
            PressureLevel::Elevated => !revoke_bytes.is_empty() || advisory_reclaim,
            PressureLevel::Nominal => false,
        };
        if should_push && let Some(tx) = &self.llm_serve_tx {
            let body = serde_json::json!({
                "level": level,
                "revoke": revoke_bytes,
                "advisory_reclaim": if level == PressureLevel::Critical { false } else { advisory_reclaim },
            });
            if let Ok(body_bytes) = serde_json::to_vec(&body) {
                let env = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: CMD_PRESSURE_UPDATE,
                    body_bytes,
                    ext_bytes: Vec::new(),
                };
                let _ = tx.try_send(OutboundFrame {
                    flags: FrameFlags::empty(),
                    env,
                });
            }
        }
    }

    fn reap_or_kill_existing(&mut self, wid: WorkerId) {
        if wid == WORKER_ID_LLM_LOCAL {
            self.local_crash_recorded.store(true, Ordering::Release);
            self.pipe_stdin_tx = None;
        }
        if let Some(mut prev) = self.children.remove(&wid)
            && prev.try_wait().ok().flatten().is_none()
        {
            let _ = terminate_process_group(&mut prev, Duration::from_millis(500));
        }
    }

    /// Appends one timestamped event line to the daemon log.
    fn log_event(&self, message: &str) {
        crate::log_daemon_event(&self.state_dir, message);
    }

    /// Records a started worker and logs its start. The name comes from a fixed list.
    fn track_child(&mut self, wid: WorkerId, handle: ChildProcessHandle) {
        self.log_event(&format!("worker {} started", worker_label(&wid)));
        self.children.insert(wid, handle);
    }

    fn reap_exited_children(&mut self) {
        let mut exited: Vec<(WorkerId, i32)> = Vec::new();
        for (&wid, handle) in &mut self.children {
            if let Ok(Some(code)) = handle.try_wait() {
                exited.push((wid, code));
            }
        }
        for (wid, code) in exited {
            self.log_event(&format!("worker {} exited code={code}", worker_label(&wid)));
            self.children.remove(&wid);
            if wid == WORKER_ID_LLM_SERVE {
                self.llm_serve_spawn.0.store(0, Ordering::Release);
            }
            if wid == WORKER_ID_LLM_LOCAL {
                self.pipe_stdin_tx = None;
                self.fail_inflight_pipe_reqs("worker_crashed", "srx-llm-local exited");
            }
            if wid == WORKER_ID_LLAMA_SERVER {
                let _ = remove_regular_file_if_exists(&self.run_dirs.llama_key_path());
            }
            if let Ok(kernel) = self.kernel_db.lock() {
                let _ = kernel.release_holder_grants(wid);
                if code != 0 && matches!(wid, WORKER_ID_LLM_LOCAL | WORKER_ID_LLAMA_SERVER) {
                    let should_record = if wid == WORKER_ID_LLM_LOCAL {
                        !self.local_crash_recorded.swap(true, Ordering::AcqRel)
                    } else {
                        true
                    };
                    if should_record {
                        let now_ns = SystemClock.now_ns();
                        let reason = format!("worker exited with code {code}");
                        let _ = kernel.record_worker_crash(wid, &reason, now_ns);
                        self.record_crash_audit(wid, &reason, now_ns);
                    }
                }
            }
        }
    }

    fn record_crash_audit(&self, wid: WorkerId, reason: &str, now_ns: i64) {
        let Ok(audit) = self.audit_db.lock() else {
            return;
        };
        let payload_jcs = to_jcs(&serde_json::json!({
            "worker_id": wid.0.to_string(),
            "reason": reason,
        }))
        .unwrap_or_else(|_| "{}".to_owned());
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(0),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::WorkerHealth,
            actor: "srxd:sup".to_owned(),
            payload_jcs,
            created_ns: now_ns,
        };
        let _ = audit.append_event_with_ext(&entry, "{}");
    }

    fn fail_inflight_pipe_reqs(&self, code: &str, message: &str) {
        let drained: Vec<(u64, u16)> = match self.active_pipe_reqs.lock() {
            Ok(mut guard) => guard.drain().collect(),
            Err(_) => Vec::new(),
        };
        let Some(tx) = &self.llm_serve_tx else {
            return;
        };
        let err_bytes = serde_json::to_vec(&ErrorPayload {
            code: code.to_owned(),
            message: message.to_owned(),
        })
        .unwrap_or_default();
        for (req_id, kind) in drained {
            let ext_bytes = encode_ext_tlv(&[srx_proto::ExtTlvEntry {
                tag: EXT_TAG_REQ_ID,
                flags: 0,
                value: req_id.to_le_bytes().to_vec(),
            }])
            .unwrap_or_default();
            let env = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind,
                body_bytes: err_bytes.clone(),
                ext_bytes,
            };
            let _ = tx.try_send(OutboundFrame {
                flags: FrameFlags::RESPONSE | FrameFlags::ERROR,
                env,
            });
        }
    }

    fn relay_worker_frame(&mut self, flags: FrameFlags, env: RpcEnvelope) {
        let kind = env.kind;
        let req_id = extract_req_id(&env.ext_bytes);
        if let Some(tx) = &self.pipe_stdin_tx {
            if let Some(id) = req_id
                && matches!(
                    kind,
                    CMD_WORKER_INFER
                        | CMD_WORKER_CANCEL
                        | CMD_WORKER_LEASE_REVOKE
                        | CMD_WORKER_LOAD
                )
                && let Ok(mut guard) = self.active_pipe_reqs.lock()
            {
                guard.insert(id, kind);
            }
            if tx.try_send((flags, env)).is_ok() {
                return;
            }
        }
        // No active `srx-llm-local` writer: reply ERROR (`worker_not_running`) preserving `EXT_TAG_REQ_ID`.
        if let Some(serve_tx) = &self.llm_serve_tx {
            let body_bytes = serde_json::to_vec(&ErrorPayload {
                code: "worker_not_running".to_owned(),
                message: "srx-llm-local worker is not running".to_owned(),
            })
            .unwrap_or_default();
            let ext_bytes = req_id
                .and_then(|id| {
                    encode_ext_tlv(&[srx_proto::ExtTlvEntry {
                        tag: EXT_TAG_REQ_ID,
                        flags: 0,
                        value: id.to_le_bytes().to_vec(),
                    }])
                    .ok()
                })
                .unwrap_or_default();
            let _ = serve_tx.try_send(OutboundFrame {
                flags: FrameFlags::RESPONSE | FrameFlags::ERROR,
                env: RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind,
                    body_bytes,
                    ext_bytes,
                },
            });
        }
    }

    fn spawn_llm_serve(&mut self) -> Result<u32, String> {
        self.llm_serve_spawn.1.store(true, Ordering::Release);
        let res = self.spawn_llm_serve_inner();
        match &res {
            Ok(pid) => {
                self.llm_serve_spawn.0.store(*pid, Ordering::Release);
            }
            Err(_) => {
                self.llm_serve_spawn.0.store(0, Ordering::Release);
            }
        }
        self.llm_serve_spawn.1.store(false, Ordering::Release);
        self.llm_serve_spawn.2.notify_waiters();
        res
    }

    fn spawn_llm_serve_inner(&mut self) -> Result<u32, String> {
        let bin = locate_sibling_or_path("srx-llm")
            .ok_or_else(|| "srx-llm binary not found beside srxd or in PATH".to_owned())?;
        self.run_dirs.ensure_all()?;

        let cfg = self
            .llm_config
            .lock()
            .map_err(|_| "llm_config lock poisoned".to_owned())?
            .clone();
        let engine_flag = match cfg.engine {
            LlmEngineMode::Interop => "interop",
            LlmEngineMode::LocalInfer => "local-infer",
        };
        let profile_flag = match cfg.standard_profile {
            StandardProfile::LocalOnly => "local-only",
            StandardProfile::Hybrid => "hybrid",
        };
        let egress_flag = match self.axes.egress {
            srx_proto::EgressTier::AirgapLocal => "airgap-local",
            srx_proto::EgressTier::LanVpnMesh => "lan-vpn-mesh",
            srx_proto::EgressTier::InternetRelay => "internet-relay",
        };

        let clean_env = collect_env_keys(&[
            "PATH",
            "HOME",
            "TMPDIR",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "LOCALAPPDATA",
            "LANG",
        ]);
        let command = vec![
            bin.to_string_lossy().into_owned(),
            "serve".to_owned(),
            "--worker-sock".to_owned(),
            self.worker_sock.to_string_lossy().into_owned(),
            "--weight-cache-quota-gib".to_owned(),
            cfg.weight_cache_quota_gib.to_string(),
            "--engine".to_owned(),
            engine_flag.to_owned(),
            "--standard-profile".to_owned(),
            profile_flag.to_owned(),
            "--egress-tier".to_owned(),
            egress_flag.to_owned(),
            "--kv-quant".to_owned(),
            cfg.kv_quant.as_str().to_owned(),
        ];

        let plan = JailPlan {
            worktree_root: self.run_dirs.scratch.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            writable_dirs: Vec::new(),
            command,
            clean_env: scrub_child_env(&clean_env),
            deny_network: false,
            allow_loopback_port: None,
            allow_loopback_bind: false,
            allow_network_bind: false,
            allow_network_inbound: false,
            allow_udp: false,
            allow_unix_socket_dir: None,
            allow_metal: false,
            metal_cache_dir: None,
            restrict_socket_umask: false,
            stdio_piped: false,
            use_seatbelt_if_available: false,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let handle = spawn_confined_process(&plan)
            .map_err(|e| format!("spawn srx-llm serve failed: {e}"))?;
        let pid = handle.pid;
        self.reap_or_kill_existing(WORKER_ID_LLM_SERVE);
        self.track_child(WORKER_ID_LLM_SERVE, handle);
        Ok(pid)
    }

    fn spawn_llm_local(&mut self, model_path: &str) -> Result<(), (String, String)> {
        let now_ns = SystemClock.now_ns();
        if let Ok(kernel) = self.kernel_db.lock()
            && let Ok(Some(health)) = kernel.get_worker_health(WORKER_ID_LLM_LOCAL)
        {
            match health.state {
                WorkerState::Quarantined | WorkerState::Evicted => {
                    let msg = health
                        .quarantine_reason
                        .unwrap_or_else(|| "srx-llm-local is quarantined".to_owned());
                    return Err(("worker_quarantined".to_owned(), msg));
                }
                WorkerState::Backoff if now_ns < health.next_eligible_ns => {
                    return Err((
                        "worker_backoff".to_owned(),
                        format!(
                            "srx-llm-local in backoff until {} ns",
                            health.next_eligible_ns
                        ),
                    ));
                }
                _ => {}
            }
        }

        let canonical_model =
            validate_model_file(model_path, false).map_err(|e| ("bad_request".to_owned(), e))?;
        let bin = locate_sibling_or_path("srx-llm-local").ok_or_else(|| {
            (
                "worker_not_found".to_owned(),
                "srx-llm-local binary not found beside srxd or in PATH".to_owned(),
            )
        })?;
        self.run_dirs
            .ensure_all()
            .map_err(|e| ("spawn_failed".to_owned(), e))?;
        let model_dir = canonical_model
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .ok_or_else(|| ("bad_request".to_owned(), "invalid model_path".to_owned()))?;
        let worker_dir = bin
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let mut clean_env = collect_env_keys(&["PATH", "LANG"]);
        let scratch = self.run_dirs.scratch.to_string_lossy().into_owned();
        clean_env.insert("TMPDIR".to_owned(), scratch.clone());
        clean_env.insert("HOME".to_owned(), scratch.clone());
        #[cfg(target_os = "macos")]
        clean_env.insert(
            "CANDLE_METAL_COMPUTE_PER_BUFFER".to_owned(),
            resolve_metal_compute_per_buffer(
                std::env::var("CANDLE_METAL_COMPUTE_PER_BUFFER")
                    .ok()
                    .as_deref(),
            ),
        );

        let mut read_only_mounts = vec![model_dir];
        if !worker_dir.is_empty() {
            read_only_mounts.push(worker_dir);
        }

        let kv_quant = self
            .llm_config
            .lock()
            .map(|c| c.kv_quant)
            .unwrap_or_default();
        let plan = build_worker_jail_plan(
            &self.run_dirs,
            read_only_mounts,
            build_llm_local_args(&bin, &canonical_model, kv_quant),
            clean_env,
            None,
            false,
            false,
        )
        .map_err(|e| ("spawn_failed".to_owned(), e))?;

        self.reap_or_kill_existing(WORKER_ID_LLM_LOCAL);
        let gen_crash_recorded = Arc::new(AtomicBool::new(false));
        self.local_crash_recorded = Arc::clone(&gen_crash_recorded);
        let mut handle = spawn_confined_process(&plan)
            .map_err(|e| ("spawn_failed".to_owned(), e.to_string()))?;

        let stdin = handle.take_stdin();
        let stdout = handle.take_stdout();
        let stderr = handle.take_stderr();
        self.track_child(WORKER_ID_LLM_LOCAL, handle);

        if let Some(mut err_pipe) = stderr {
            std::thread::spawn(move || {
                let mut sink = [0u8; 4096];
                while let Ok(n) = err_pipe.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            });
        }

        if let Some(mut in_pipe) = stdin {
            let (in_tx, in_rx) = std::sync::mpsc::sync_channel::<(FrameFlags, RpcEnvelope)>(64);
            self.pipe_stdin_tx = Some(in_tx);
            std::thread::spawn(move || {
                let mut send_seq = 0u64;
                while let Ok((flags, env)) = in_rx.recv() {
                    let Ok(frame) = encode_worker_frame(flags, send_seq, &env) else {
                        continue;
                    };
                    if in_pipe.write_all(&frame).is_err() || in_pipe.flush().is_err() {
                        break;
                    }
                    send_seq = send_seq.saturating_add(1);
                }
            });
        }

        if let Some(mut out_pipe) = stdout {
            let serve_tx = self.llm_serve_tx.clone();
            let active_reqs = Arc::clone(&self.active_pipe_reqs);
            let kernel_db = Arc::clone(&self.kernel_db);
            let audit_db = Arc::clone(&self.audit_db);
            let crash_recorded = gen_crash_recorded;
            std::thread::spawn(move || {
                let mut seq_tracker = StreamSeqTracker::new();
                let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
                loop {
                    if out_pipe.read_exact(&mut hdr_buf).is_err() {
                        break;
                    }
                    let Ok(hdr) = decode_worker_frame_header(&hdr_buf) else {
                        break;
                    };
                    let total_len = match FRAME_HEADER_LEN.checked_add(hdr.payload_len as usize) {
                        Some(n) if n <= MAX_FRAME_BYTES => n,
                        _ => break,
                    };
                    let mut frame = vec![0u8; total_len];
                    frame[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
                    if out_pipe.read_exact(&mut frame[FRAME_HEADER_LEN..]).is_err() {
                        break;
                    }
                    let Ok((fhdr, env)) = decode_worker_frame(&frame, &mut seq_tracker) else {
                        break;
                    };
                    if env.kind != CMD_WORKER_HEADROOM
                        && let Some(id) = extract_req_id(&env.ext_bytes)
                    {
                        let done = if fhdr.flags.contains(FrameFlags::ERROR) {
                            true
                        } else if env.kind == CMD_WORKER_INFER {
                            serde_json::from_slice::<StreamChunk>(&env.body_bytes)
                                .map(|c| c.done)
                                .unwrap_or(false)
                        } else {
                            true
                        };
                        if done && let Ok(mut guard) = active_reqs.lock() {
                            guard.remove(&id);
                        }
                    }
                    if let Some(tx) = &serve_tx {
                        let _ = tx.blocking_send(OutboundFrame {
                            flags: fhdr.flags,
                            env,
                        });
                    }
                }
                // Pipe EOF / worker exit: fail remaining in-flight requests and release grants.
                let drained: Vec<(u64, u16)> = match active_reqs.lock() {
                    Ok(mut guard) => guard.drain().collect(),
                    Err(_) => Vec::new(),
                };
                if !drained.is_empty()
                    && let Some(tx) = &serve_tx
                {
                    let err_bytes = serde_json::to_vec(&ErrorPayload {
                        code: "worker_crashed".to_owned(),
                        message: "srx-llm-local stdout closed unexpectedly".to_owned(),
                    })
                    .unwrap_or_default();
                    for (req_id, kind) in drained {
                        let ext_bytes = encode_ext_tlv(&[srx_proto::ExtTlvEntry {
                            tag: EXT_TAG_REQ_ID,
                            flags: 0,
                            value: req_id.to_le_bytes().to_vec(),
                        }])
                        .unwrap_or_default();
                        let _ = tx.blocking_send(OutboundFrame {
                            flags: FrameFlags::RESPONSE | FrameFlags::ERROR,
                            env: RpcEnvelope {
                                proto_version: ProtoVersion::CURRENT,
                                kind,
                                body_bytes: err_bytes.clone(),
                                ext_bytes,
                            },
                        });
                    }
                }
                let now_ns = SystemClock.now_ns();
                let record_crash = !crash_recorded.swap(true, Ordering::AcqRel);
                if let Ok(kernel) = kernel_db.lock() {
                    let _ = kernel.release_holder_grants(WORKER_ID_LLM_LOCAL);
                    if record_crash {
                        let _ = kernel.record_worker_crash(
                            WORKER_ID_LLM_LOCAL,
                            "srx-llm-local pipe EOF",
                            now_ns,
                        );
                    }
                }
                if record_crash && let Ok(audit) = audit_db.lock() {
                    let payload_jcs = to_jcs(&serde_json::json!({
                        "worker_id": WORKER_ID_LLM_LOCAL.0.to_string(),
                        "reason": "srx-llm-local pipe EOF",
                    }))
                    .unwrap_or_else(|_| "{}".to_owned());
                    let entry = AuditOutboxEntry {
                        outbox_seq: OutboxSeq(0),
                        event_id: uuid::Uuid::now_v7(),
                        category: AuditCategory::WorkerHealth,
                        actor: "srxd:sup".to_owned(),
                        payload_jcs,
                        created_ns: now_ns,
                    };
                    let _ = audit.append_event_with_ext(&entry, "{}");
                }
            });
        }

        Ok(())
    }

    fn spawn_llama(&mut self, model_path: &str) -> Result<SpawnLlamaResp, String> {
        let canonical_model = validate_model_file(model_path, true)?;
        self.run_dirs.ensure_all()?;

        let (configured_path, kv_quant) = self
            .llm_config
            .lock()
            .ok()
            .map(|c| (c.llama_server_path.clone(), c.kv_quant))
            .unwrap_or((None, LlmKvQuant::F16));
        let (raw_llama_bin, configured_explicit) = match configured_path {
            Some(ref p) if !p.is_empty() => (PathBuf::from(p), true),
            _ => (
                find_in_path("llama-server")
                    .ok_or_else(|| "llama-server binary not found".to_owned())?,
                false,
            ),
        };
        let llama_bin = validate_llama_binary_path(&raw_llama_bin, configured_explicit)?;
        // A kill of `srxd` runs no `Drop`, and `llama-server` takes no parent flag.
        #[cfg(unix)]
        let guard_bin = locate_sibling_or_path("srx-jail")
            .ok_or_else(|| "srx-jail binary not found beside srxd or in PATH".to_owned())?;

        let help_text = probe_llama_help(&llama_bin);
        let uds_mode = if help_supports_flag(&help_text, "--socket") {
            Some(LlamaUdsFlag::Socket)
        } else if help_supports_flag(&help_text, "--host")
            && (help_text.to_ascii_lowercase().contains("unix socket")
                || help_text.contains(".sock"))
        {
            Some(LlamaUdsFlag::Host)
        } else {
            None
        };

        let mut args = vec![
            llama_bin.to_string_lossy().into_owned(),
            "--model".to_owned(),
            canonical_model.to_string_lossy().into_owned(),
        ];

        let mut uds_path_out: Option<String> = None;
        let mut api_key_out: Option<String> = None;
        let mut allow_unix_socket_dir: Option<String> = None;
        let mut allow_loopback_bind = false;
        let mut restrict_socket_umask = false;

        let model_dir = canonical_model
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .ok_or_else(|| "invalid model_path".to_owned())?;
        let mut read_only_mounts = vec![model_dir];
        if let Some(bin_dir) = llama_bin.parent() {
            read_only_mounts.push(bin_dir.to_string_lossy().into_owned());
        }

        if let Some(flag_kind) = uds_mode {
            let sock_path = self.run_dirs.llama_sock_path();
            remove_stale_socket_if_exists(&sock_path)?;
            let sock_str = sock_path.to_string_lossy().into_owned();
            match flag_kind {
                LlamaUdsFlag::Socket => {
                    args.push("--socket".to_owned());
                    args.push(sock_str.clone());
                }
                LlamaUdsFlag::Host => {
                    args.push("--host".to_owned());
                    args.push(sock_str.clone());
                }
            }
            uds_path_out = Some(sock_str);
            allow_unix_socket_dir = Some(self.run_dirs.sock.to_string_lossy().into_owned());
            restrict_socket_umask = true;
        } else {
            let key_path = self.run_dirs.llama_key_path();
            remove_regular_file_if_exists(&key_path)?;
            let api_key = generate_hex_key_16()?;
            write_mode_0600(&key_path, api_key.as_bytes())?;
            args.push("--host".to_owned());
            args.push("127.0.0.1".to_owned());
            args.push("--port".to_owned());
            args.push("0".to_owned());
            args.push("--api-key-file".to_owned());
            args.push(key_path.to_string_lossy().into_owned());
            read_only_mounts.push(self.run_dirs.keys.to_string_lossy().into_owned());
            api_key_out = Some(api_key);
            allow_loopback_bind = true;
        }

        append_llama_slot_args(&mut args, &help_text);
        append_llama_kv_quant_args(&mut args, &help_text, kv_quant);

        let mut clean_env = collect_env_keys(&["PATH", "LANG"]);
        let scratch = self.run_dirs.scratch.to_string_lossy().into_owned();
        clean_env.insert("TMPDIR".to_owned(), scratch.clone());
        clean_env.insert("HOME".to_owned(), scratch);

        let plan = build_worker_jail_plan(
            &self.run_dirs,
            read_only_mounts,
            args,
            clean_env,
            allow_unix_socket_dir,
            allow_loopback_bind,
            restrict_socket_umask,
        )?;

        self.reap_or_kill_existing(WORKER_ID_LLAMA_SERVER);
        let mut handle =
            spawn_confined_process(&plan).map_err(|e| format!("spawn llama-server failed: {e}"))?;
        #[cfg(unix)]
        if let Err(err) = srx_sandbox::guard_process_group(&mut handle, &guard_bin) {
            let exited = handle.try_wait().ok().flatten();
            let _ = terminate_process_group(&mut handle, Duration::from_millis(500));
            let _ = remove_regular_file_if_exists(&self.run_dirs.llama_key_path());
            return Err(match exited {
                Some(code) => format!("llama-server exited early with code {code}"),
                None => format!("guard llama-server failed: {err}"),
            });
        }
        drop(handle.take_stdin());
        if let Some(mut out_pipe) = handle.take_stdout() {
            std::thread::spawn(move || {
                let mut sink = [0u8; 4096];
                while let Ok(n) = out_pipe.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            });
        }

        let (url_tx, url_rx) = std::sync::mpsc::channel::<String>();
        if let Some(err_pipe) = handle.take_stderr() {
            std::thread::spawn(move || {
                let reader = BufReader::new(err_pipe);
                for line in reader.lines().map_while(Result::ok) {
                    if let Some(url) = parse_listening_url(&line) {
                        let _ = url_tx.send(url);
                    }
                }
            });
        }

        let deadline = Instant::now() + LLAMA_READY_TIMEOUT;
        if let Some(ref sock_str) = uds_path_out {
            let sock_path = Path::new(sock_str);
            loop {
                if sock_path.exists() {
                    break;
                }
                if let Ok(Some(code)) = handle.try_wait() {
                    return Err(format!("llama-server exited early with code {code}"));
                }
                if Instant::now() >= deadline {
                    let _ = terminate_process_group(&mut handle, Duration::from_millis(500));
                    return Err("llama-server UDS socket readiness timeout".to_owned());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            self.track_child(WORKER_ID_LLAMA_SERVER, handle);
            Ok(SpawnLlamaResp {
                endpoint_url: None,
                uds_path: uds_path_out,
                api_key: None,
            })
        } else {
            let endpoint_url;
            loop {
                if let Ok(url) = url_rx.try_recv() {
                    endpoint_url = Some(url);
                    break;
                }
                if let Ok(Some(code)) = handle.try_wait() {
                    let _ = remove_regular_file_if_exists(&self.run_dirs.llama_key_path());
                    return Err(format!("llama-server exited early with code {code}"));
                }
                if Instant::now() >= deadline {
                    let _ = terminate_process_group(&mut handle, Duration::from_millis(500));
                    let _ = remove_regular_file_if_exists(&self.run_dirs.llama_key_path());
                    return Err("llama-server HTTP readiness timeout".to_owned());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            self.track_child(WORKER_ID_LLAMA_SERVER, handle);
            Ok(SpawnLlamaResp {
                endpoint_url,
                uds_path: None,
                api_key: api_key_out,
            })
        }
    }

    async fn stop_worker(&mut self, worker_id: WorkerId, grace_ms: u64) -> bool {
        if worker_id == WORKER_ID_LLM_LOCAL {
            self.local_crash_recorded.store(true, Ordering::Release);
            self.pipe_stdin_tx = None;
        }
        let Some(mut handle) = self.children.remove(&worker_id) else {
            if worker_id == WORKER_ID_LLAMA_SERVER {
                let _ = remove_regular_file_if_exists(&self.run_dirs.llama_key_path());
            }
            return false;
        };
        if worker_id == WORKER_ID_LLM_SERVE {
            self.llm_serve_spawn.0.store(0, Ordering::Release);
        }
        let grace = Duration::from_millis(grace_ms.min(4_750));
        let (done_tx, done_rx) = oneshot::channel::<bool>();
        std::thread::spawn(move || {
            let ok = terminate_process_group(&mut handle, grace).is_ok();
            let _ = done_tx.send(ok);
        });
        let stopped = done_rx.await.unwrap_or(false);
        if let Ok(kernel) = self.kernel_db.lock() {
            let _ = kernel.release_holder_grants(worker_id);
        }
        if worker_id == WORKER_ID_LLAMA_SERVER {
            let _ = remove_regular_file_if_exists(&self.run_dirs.llama_key_path());
        }
        stopped
    }

    async fn shutdown_all(&mut self) {
        let ids: Vec<WorkerId> = self.children.keys().copied().collect();
        for wid in ids {
            let _ = self.stop_worker(wid, DEFAULT_GRACE_MS).await;
        }
        let _ = remove_regular_file_if_exists(&self.run_dirs.llama_key_path());
        self.pipe_stdin_tx = None;
        self.llm_serve_tx = None;
    }
}

enum LlamaUdsFlag {
    Socket,
    Host,
}

#[allow(clippy::too_many_arguments)]
fn build_worker_jail_plan(
    run_dirs: &RunDirs,
    read_only_mounts: Vec<String>,
    worker_cmd: Vec<String>,
    clean_env: BTreeMap<String, String>,
    allow_unix_socket_dir: Option<String>,
    allow_loopback_bind: bool,
    restrict_socket_umask: bool,
) -> Result<JailPlan, String> {
    let scrubbed = scrub_child_env(&clean_env);
    #[cfg(target_os = "linux")]
    {
        let jail_bin = locate_sibling_or_path("srx-jail")
            .ok_or_else(|| "srx-jail binary not found beside srxd or in PATH".to_owned())?;
        let mut command = vec![
            jail_bin.to_string_lossy().into_owned(),
            "--worktree".to_owned(),
            run_dirs.scratch.to_string_lossy().into_owned(),
            "--strict-airgap".to_owned(),
        ];
        for ro in &read_only_mounts {
            command.push("--read-only-mount".to_owned());
            command.push(ro.clone());
        }
        if let Some(dir) = &allow_unix_socket_dir {
            command.push("--allow-unix-socket-dir".to_owned());
            command.push(dir.clone());
        }
        if allow_loopback_bind {
            command.push("--allow-loopback-bind".to_owned());
        }
        if restrict_socket_umask {
            command.push("--restrict-socket-umask".to_owned());
        }
        command.push("--".to_owned());
        command.extend(worker_cmd);
        Ok(JailPlan {
            worktree_root: run_dirs.scratch.to_string_lossy().into_owned(),
            read_only_mounts,
            writable_dirs: Vec::new(),
            command,
            clean_env: scrubbed,
            deny_network: true,
            allow_loopback_port: None,
            allow_loopback_bind,
            allow_network_bind: false,
            allow_network_inbound: false,
            allow_udp: false,
            allow_unix_socket_dir,
            allow_metal: false,
            metal_cache_dir: None,
            restrict_socket_umask,
            stdio_piped: true,
            use_seatbelt_if_available: false,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(JailPlan {
            worktree_root: run_dirs.scratch.to_string_lossy().into_owned(),
            read_only_mounts,
            writable_dirs: Vec::new(),
            command: worker_cmd,
            clean_env: scrubbed,
            deny_network: true,
            allow_loopback_port: None,
            allow_loopback_bind,
            allow_network_bind: false,
            allow_network_inbound: false,
            allow_udp: false,
            allow_unix_socket_dir,
            allow_metal: cfg!(target_os = "macos"),
            metal_cache_dir: if cfg!(target_os = "macos") {
                Some(run_dirs.metal_cache.to_string_lossy().into_owned())
            } else {
                None
            },
            restrict_socket_umask,
            stdio_piped: true,
            use_seatbelt_if_available: cfg!(target_os = "macos"),
            inherit_handles: Vec::new(),
            allow_debugger: false,
        })
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    let text = dir
        .to_str()
        .ok_or_else(|| "private directory path must be valid UTF-8".to_owned())?;
    if text.is_empty()
        || text
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("invalid private directory path {}", dir.display()));
    }
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "refusing non-directory or symlink {}",
                    dir.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        }
        Err(err) => {
            return Err(format!("stat {}: {err}", dir.display()));
        }
    }
    let meta =
        std::fs::symlink_metadata(dir).map_err(|e| format!("stat {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "refusing non-directory or symlink {}",
            dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod {}: {e}", dir.display()))?;
    }
    Ok(())
}

fn remove_regular_file_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to remove non-regular file {}",
                    path.display()
                ));
            }
            std::fs::remove_file(path).map_err(|e| format!("remove {}: {e}", path.display()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("stat {}: {err}", path.display())),
    }
}

fn remove_stale_socket_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to remove symlink {}", path.display()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if !meta.file_type().is_socket() {
                    return Err(format!(
                        "refusing to remove non-socket path {}",
                        path.display()
                    ));
                }
            }
            std::fs::remove_file(path).map_err(|e| format!("remove stale llama socket: {e}"))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("stat {}: {err}", path.display())),
    }
}

fn validate_model_file(model_path: &str, require_gguf: bool) -> Result<PathBuf, String> {
    if model_path.is_empty()
        || model_path.starts_with('-')
        || model_path
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err("invalid model_path".to_owned());
    }
    let path = Path::new(model_path);
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("model_path must not contain '..' segments".to_owned());
    }
    if require_gguf && !model_path.to_ascii_lowercase().ends_with(".gguf") {
        return Err("model_path must end with .gguf".to_owned());
    }
    let meta =
        std::fs::symlink_metadata(path).map_err(|e| format!("stat model {model_path}: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("model_path must be a regular non-symlink file".to_owned());
    }
    let canonical =
        std::fs::canonicalize(path).map_err(|e| format!("canonicalize model {model_path}: {e}"))?;
    if canonical.parent().is_none() || !canonical.is_file() {
        return Err("canonical model_path must be a regular file".to_owned());
    }
    if require_gguf {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
        let mut file = opts
            .open(&canonical)
            .map_err(|e| format!("open model {}: {e}", canonical.display()))?;
        let fmeta = file
            .metadata()
            .map_err(|e| format!("stat model {}: {e}", canonical.display()))?;
        if !fmeta.file_type().is_file() {
            return Err("opened model_path is not a regular file".to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
                return Err("model_path changed between stat and open".to_owned());
            }
        }
        let mut magic = [0u8; 4];
        file.read_exact(&mut magic)
            .map_err(|e| format!("read GGUF magic: {e}"))?;
        if &magic != b"GGUF" {
            return Err("model file missing 4-byte GGUF magic".to_owned());
        }
    }
    Ok(canonical)
}

fn probe_llama_help(bin: &Path) -> String {
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(bin);
    cmd.arg("--help")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in collect_env_keys(&["PATH", "HOME", "TMPDIR", "LANG"]) {
        cmd.env(k, v);
    }
    let Ok(mut child) = cmd.spawn() else {
        return String::new();
    };
    let stdout_handle = child.stdout.take().map(|stdout| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.take(MAX_HELP_PROBE_BYTES).read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|stderr| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.take(MAX_HELP_PROBE_BYTES).read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + HELP_PROBE_TIMEOUT;
    let exited_ok = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    let out = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let err = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if !exited_ok {
        return String::new();
    }
    let mut s = String::from_utf8_lossy(&out).into_owned();
    s.push('\n');
    s.push_str(&String::from_utf8_lossy(&err));
    s
}

fn parse_listening_url(line: &str) -> Option<String> {
    let marker = "listening on http://127.0.0.1:";
    let idx = line.find(marker)?;
    let rest = &line[idx + marker.len()..];
    let digit_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return None;
    }
    let after = &rest[digit_len..];
    if let Some(next_ch) = after.chars().next()
        && !next_ch.is_whitespace()
        && !matches!(
            next_ch,
            '/' | '?' | '#' | ',' | ';' | ')' | ']' | '"' | '\''
        )
    {
        return None;
    }
    let port: u16 = rest[..digit_len].parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(format!("http://127.0.0.1:{port}"))
}

fn generate_hex_key_16() -> Result<String, String> {
    #[cfg(unix)]
    {
        let mut f =
            std::fs::File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
        let mut bytes = [0u8; 16];
        f.read_exact(&mut bytes)
            .map_err(|e| format!("read /dev/urandom: {e}"))?;
        let mut hex = String::with_capacity(32);
        for b in bytes {
            hex.push_str(&format!("{b:02x}"));
        }
        Ok(hex)
    }
    #[cfg(not(unix))]
    {
        Err("CSPRNG unavailable on this OS".to_owned())
    }
}

fn write_mode_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create {}: {e}", path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, bytes);
        Err("mode 0600 file creation unsupported on this OS".to_owned())
    }
}

fn collect_env_keys(keys: &[&str]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for &k in keys {
        if let Some(v) = std::env::var_os(k)
            && !v.is_empty()
        {
            map.insert(k.to_owned(), v.to_string_lossy().into_owned());
        }
    }
    map
}

pub(crate) fn is_safe_executable(path: &Path) -> bool {
    srx_sys::is_safe_path_executable(path)
}

pub(crate) fn locate_sibling_or_path(name: &str) -> Option<PathBuf> {
    srx_sys::resolve_helper_bin(name)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_safe_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn extract_req_id(ext_bytes: &[u8]) -> Option<u64> {
    let entries = decode_ext_tlv(ext_bytes, &[EXT_TAG_REQ_ID]).ok()?;
    let entry = entries.into_iter().find(|e| e.tag == EXT_TAG_REQ_ID)?;
    let arr: [u8; 8] = entry.value.as_slice().try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

/// Samples OS memory pressure (`None` on unsupported platforms).
pub fn sample_os_memory_pressure() -> Option<MemoryPressureSample> {
    #[cfg(target_os = "linux")]
    {
        use srx_sys::MemoryPressureProbe;
        let s = srx_sys::SystemMemoryProbe.sample().ok()?;
        Some(MemoryPressureSample {
            available_bytes: s.available_bytes,
            total_bytes: s.total_bytes,
            psi_some_avg10_bps: s.psi_some_avg10_bps,
            cgroup_current_bytes: s.cgroup_current_bytes,
        })
    }
    #[cfg(target_os = "macos")]
    {
        let total = srx_sandbox::total_memory_bytes().ok()?;
        let available = srx_sandbox::available_memory_bytes().ok()?;
        Some(MemoryPressureSample {
            available_bytes: available,
            total_bytes: total,
            psi_some_avg10_bps: 0,
            cgroup_current_bytes: None,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Verifies the executable path listening on loopback TCP `port`.
pub fn verify_port_binary(port: u16) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let pid = srx_sys::listener_pid_for_port(port)?;
        srx_sys::exe_path_for_pid(pid)
    }
    #[cfg(target_os = "macos")]
    {
        let pid = srx_sandbox::listener_pid_for_port(port)?;
        srx_sandbox::proc_pidpath(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = port;
        None
    }
}

fn build_llm_local_args(bin: &Path, canonical_model: &Path, kv_quant: LlmKvQuant) -> Vec<String> {
    vec![
        bin.to_string_lossy().into_owned(),
        "--model".to_owned(),
        canonical_model.to_string_lossy().into_owned(),
        "--kv-quant".to_owned(),
        kv_quant.as_str().to_owned(),
    ]
}

fn append_llama_slot_args(args: &mut Vec<String>, help_text: &str) {
    if help_supports_flag(help_text, "--lookup") {
        args.push("--lookup".to_owned());
    }
    if help_supports_flag(help_text, "--slots") {
        args.push("--slots".to_owned());
    }
    if help_supports_flag(help_text, "--parallel") {
        args.push("--parallel".to_owned());
        args.push("2".to_owned());
    }
}

fn append_llama_kv_quant_args(args: &mut Vec<String>, help_text: &str, kv_quant: LlmKvQuant) {
    match kv_quant {
        LlmKvQuant::F16 => {}
        LlmKvQuant::Q8_0 | LlmKvQuant::Q4_0 => {
            if help_supports_flag(help_text, "--flash-attn") {
                args.push("--flash-attn".to_owned());
                args.push("on".to_owned());
            }
            if help_supports_flag(help_text, "--cache-type-k") {
                args.push("--cache-type-k".to_owned());
                args.push(kv_quant.as_str().to_owned());
            }
            if help_supports_flag(help_text, "--cache-type-v") {
                args.push("--cache-type-v".to_owned());
                args.push(kv_quant.as_str().to_owned());
            }
        }
    }
}

#[cfg(any(target_os = "macos", test))]
const DEFAULT_METAL_COMPUTE_PER_BUFFER: &str = "512";

#[cfg(any(target_os = "macos", test))]
fn resolve_metal_compute_per_buffer(raw: Option<&str>) -> String {
    if let Some(val) = raw.map(str::trim)
        && !val.is_empty()
        && val.bytes().all(|b| b.is_ascii_digit())
        && let Ok(parsed) = val.parse::<u32>()
        && (1..=16_384).contains(&parsed)
    {
        return parsed.to_string();
    }
    DEFAULT_METAL_COMPUTE_PER_BUFFER.to_owned()
}

/// Priority ordering for lazy `L2`–`L4` workers (`Interactive > Verification > Eval > BackgroundBot`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WorkerPriority {
    BackgroundBot = 0,
    Eval = 1,
    Verification = 2,
    Interactive = 3,
}

/// Configuration descriptor for one lazy worker slot inside [`LazyWorkerPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerPoolEntry {
    pub binary_name: String,
    pub cli_args: Vec<String>,
    pub idle_ttl_secs: u64,
    pub max_rss_mib: u64,
    pub spawn_timeout_ms: u64,
    pub max_restarts: u32,
    pub priority: WorkerPriority,
}

/// Lifecycle state tracked for one lazy worker slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerSlotState {
    Stopped,
    Running {
        pid: u32,
        started_at_ns: i64,
        last_active_ns: i64,
        rss_mib: u64,
    },
    Backoff {
        failures: u32,
        next_retry_ns: i64,
    },
    Quarantined {
        failures: u32,
    },
}

/// Global lazy worker supervisor enforcing idle TTL reaping, RSS ceilings, priority preemption,
/// and exponential crash backoff (`ADR-0040`).
#[derive(Debug)]
pub struct LazyWorkerPool {
    global_active_rss_cap_mib: u64,
    entries: BTreeMap<String, (WorkerPoolEntry, WorkerSlotState)>,
}

impl LazyWorkerPool {
    /// Creates an empty pool with `global_active_rss_cap_mib` ceiling.
    pub fn new(global_active_rss_cap_mib: u64) -> Self {
        Self {
            global_active_rss_cap_mib,
            entries: BTreeMap::new(),
        }
    }

    /// Creates the default `v0.1.0` pool with all `L2`–`L4` workers stopped (`0 MiB` boot RSS).
    pub fn default_v010() -> Self {
        let mut pool = Self::new(1_024);
        let defaults = [
            ("srx-index", 180, 256, WorkerPriority::Interactive),
            ("srx-mcp", 180, 128, WorkerPriority::Interactive),
            ("srx-oracle", 120, 192, WorkerPriority::Verification),
            ("srx-collab-worker", 300, 160, WorkerPriority::Interactive),
            ("srx-dream", 60, 192, WorkerPriority::BackgroundBot),
            ("srx-wasm", 60, 256, WorkerPriority::Eval),
            ("srx-bots", 120, 160, WorkerPriority::BackgroundBot),
        ];
        for (name, idle_ttl_secs, max_rss_mib, priority) in defaults {
            pool.register(WorkerPoolEntry {
                binary_name: name.to_owned(),
                cli_args: Vec::new(),
                idle_ttl_secs,
                max_rss_mib,
                spawn_timeout_ms: 5_000,
                max_restarts: 5,
                priority,
            });
        }
        pool
    }

    /// Registers or replaces a worker configuration in `Stopped` state.
    pub fn register(&mut self, entry: WorkerPoolEntry) {
        self.entries
            .insert(entry.binary_name.clone(), (entry, WorkerSlotState::Stopped));
    }

    /// Returns the current lifecycle state for `binary_name`.
    pub fn state(&self, binary_name: &str) -> Option<&WorkerSlotState> {
        self.entries.get(binary_name).map(|(_, st)| st)
    }

    /// Returns the aggregate RSS in MiB across all `Running` workers (`Stopped` uses `0 MiB`).
    pub fn active_rss_mib(&self) -> u64 {
        self.entries
            .values()
            .filter_map(|(_, st)| match st {
                WorkerSlotState::Running { rss_mib, .. } => Some(*rss_mib),
                _ => None,
            })
            .fold(0u64, u64::saturating_add)
    }

    /// Returns the number of currently `Running` workers.
    pub fn active_count(&self) -> usize {
        self.entries
            .values()
            .filter(|(_, st)| matches!(st, WorkerSlotState::Running { .. }))
            .count()
    }

    /// Plans spawning `binary_name` at `now_ns`, returning lower-priority workers to preempt
    /// if the global RSS ceiling would be exceeded.
    pub fn plan_spawn(&self, binary_name: &str, now_ns: i64) -> Result<Vec<String>, String> {
        let Some((target, target_state)) = self.entries.get(binary_name) else {
            return Err(format!("unknown lazy worker '{binary_name}'"));
        };
        match target_state {
            WorkerSlotState::Quarantined { failures } => {
                return Err(format!(
                    "worker '{binary_name}' is quarantined after {failures} failures"
                ));
            }
            WorkerSlotState::Backoff { next_retry_ns, .. } if now_ns < *next_retry_ns => {
                return Err(format!(
                    "worker '{binary_name}' is in crash backoff until {next_retry_ns}"
                ));
            }
            WorkerSlotState::Running { .. } => return Ok(Vec::new()),
            _ => {}
        }

        let current_rss = self.active_rss_mib();
        let projected = current_rss.saturating_add(target.max_rss_mib);
        if projected <= self.global_active_rss_cap_mib {
            return Ok(Vec::new());
        }

        let mut needed = projected.saturating_sub(self.global_active_rss_cap_mib);
        let mut victims: Vec<(WorkerPriority, i64, String, u64)> = self
            .entries
            .values()
            .filter_map(|(entry, st)| {
                if entry.binary_name == binary_name || entry.priority >= target.priority {
                    return None;
                }
                match st {
                    WorkerSlotState::Running {
                        last_active_ns,
                        rss_mib,
                        ..
                    } => {
                        let reclaim = (*rss_mib).max(entry.max_rss_mib);
                        Some((
                            entry.priority,
                            *last_active_ns,
                            entry.binary_name.clone(),
                            reclaim,
                        ))
                    }
                    _ => None,
                }
            })
            .collect();
        victims.sort_by_key(|(prio, last_active, name, _)| (*prio, *last_active, name.clone()));

        let mut to_preempt = Vec::new();
        for (_, _, name, reclaim) in victims {
            to_preempt.push(name);
            needed = needed.saturating_sub(reclaim);
            if needed == 0 {
                break;
            }
        }
        if needed > 0 {
            return Err(format!(
                "insufficient RSS headroom to spawn '{binary_name}' (short by {needed} MiB)"
            ));
        }
        Ok(to_preempt)
    }

    /// Marks `binary_name` as `Running` with `pid` at `now_ns`.
    pub fn mark_running(&mut self, binary_name: &str, pid: u32, now_ns: i64) -> Result<(), String> {
        let Some((entry, st)) = self.entries.get_mut(binary_name) else {
            return Err(format!("unknown lazy worker '{binary_name}'"));
        };
        if pid == 0 {
            return Err("worker pid must be non-zero".to_owned());
        }
        *st = WorkerSlotState::Running {
            pid,
            started_at_ns: now_ns,
            last_active_ns: now_ns,
            rss_mib: entry.max_rss_mib.min(64),
        };
        Ok(())
    }

    /// Marks `binary_name` as `Stopped` (`0 MiB` active RSS).
    pub fn mark_stopped(&mut self, binary_name: &str) {
        if let Some((_, st)) = self.entries.get_mut(binary_name) {
            *st = WorkerSlotState::Stopped;
        }
    }

    /// Refreshes `last_active_ns` for a `Running` worker.
    pub fn record_activity(&mut self, binary_name: &str, now_ns: i64) {
        if let Some((_, WorkerSlotState::Running { last_active_ns, .. })) =
            self.entries.get_mut(binary_name)
        {
            *last_active_ns = now_ns;
        }
    }

    /// Updates observed RSS for a `Running` worker. Returns `true` if `rss_mib > entry.max_rss_mib`.
    pub fn record_rss(&mut self, binary_name: &str, rss_mib: u64) -> bool {
        let Some((entry, st)) = self.entries.get_mut(binary_name) else {
            return false;
        };
        if let WorkerSlotState::Running {
            rss_mib: cur_rss, ..
        } = st
        {
            *cur_rss = rss_mib;
            return rss_mib > entry.max_rss_mib;
        }
        false
    }

    /// Transitions idle `Running` workers past `idle_ttl_secs` to `Stopped` and returns `(name, pid)`.
    pub fn reap_idle(&mut self, now_ns: i64) -> Vec<(String, u32)> {
        let mut reaped = Vec::new();
        for (name, (entry, st)) in &mut self.entries {
            if let WorkerSlotState::Running {
                pid,
                last_active_ns,
                ..
            } = *st
            {
                let ttl_ns = i64::try_from(entry.idle_ttl_secs)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_000_000_000);
                if now_ns.saturating_sub(last_active_ns) >= ttl_ns {
                    *st = WorkerSlotState::Stopped;
                    reaped.push((name.clone(), pid));
                }
            }
        }
        reaped
    }

    /// Records a worker crash using exponential backoff (`1 s` to `60 s`) or quarantines past `max_restarts`.
    pub fn record_crash(&mut self, binary_name: &str, now_ns: i64) -> Result<i64, String> {
        let Some((entry, st)) = self.entries.get_mut(binary_name) else {
            return Err(format!("unknown lazy worker '{binary_name}'"));
        };
        let prev_failures = match *st {
            WorkerSlotState::Backoff { failures, .. }
            | WorkerSlotState::Quarantined { failures } => failures,
            _ => 0,
        };
        let failures = prev_failures.saturating_add(1);
        if failures > entry.max_restarts {
            *st = WorkerSlotState::Quarantined { failures };
            return Err(format!(
                "worker '{binary_name}' quarantined after {failures} restarts"
            ));
        }
        let exp = (failures - 1).min(6);
        let delay_secs = (1u64 << exp).min(60);
        let next_retry_ns = now_ns.saturating_add(
            i64::try_from(delay_secs)
                .unwrap_or(60)
                .saturating_mul(1_000_000_000),
        );
        *st = WorkerSlotState::Backoff {
            failures,
            next_retry_ns,
        };
        Ok(next_retry_ns)
    }

    /// Returns non-zero tracked child PIDs that are still alive so `srxd` can reap orphans on startup.
    pub fn reap_orphan_pids(tracked_pids: &[u32], is_alive: impl Fn(u32) -> bool) -> Vec<u32> {
        tracked_pids
            .iter()
            .copied()
            .filter(|&pid| pid != 0 && is_alive(pid))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_metal_compute_per_buffer_validates_and_defaults() {
        assert_eq!(resolve_metal_compute_per_buffer(None), "512");
        assert_eq!(resolve_metal_compute_per_buffer(Some("256")), "256");
        assert_eq!(resolve_metal_compute_per_buffer(Some(" 1024 ")), "1024");
        assert_eq!(resolve_metal_compute_per_buffer(Some("0")), "512");
        assert_eq!(resolve_metal_compute_per_buffer(Some("99999")), "512");
        assert_eq!(resolve_metal_compute_per_buffer(Some("abc")), "512");
    }

    #[test]
    fn build_llm_local_args_includes_kv_quant_flag() {
        let bin = Path::new("/opt/srx/srx-llm-local");
        let model = Path::new("/models/qwen.gguf");
        for (quant, expected) in [
            (LlmKvQuant::F16, "f16"),
            (LlmKvQuant::Q8_0, "q8_0"),
            (LlmKvQuant::Q4_0, "q4_0"),
        ] {
            assert_eq!(
                build_llm_local_args(bin, model, quant),
                vec![
                    "/opt/srx/srx-llm-local",
                    "--model",
                    "/models/qwen.gguf",
                    "--kv-quant",
                    expected,
                ]
            );
        }
    }

    #[test]
    fn append_llama_kv_quant_args_respects_mode_and_help_flags() {
        let full_help = "--flash-attn --cache-type-k --cache-type-v";
        let mut f16_args = Vec::new();
        append_llama_kv_quant_args(&mut f16_args, full_help, LlmKvQuant::F16);
        assert!(f16_args.is_empty());

        let mut q8_args = Vec::new();
        append_llama_kv_quant_args(&mut q8_args, full_help, LlmKvQuant::Q8_0);
        assert_eq!(
            q8_args,
            vec![
                "--flash-attn",
                "on",
                "--cache-type-k",
                "q8_0",
                "--cache-type-v",
                "q8_0",
            ]
        );

        let mut q4_k_only = Vec::new();
        append_llama_kv_quant_args(&mut q4_k_only, "--cache-type-k", LlmKvQuant::Q4_0);
        assert_eq!(q4_k_only, vec!["--cache-type-k", "q4_0"]);

        let mut spoofed = Vec::new();
        append_llama_kv_quant_args(
            &mut spoofed,
            "--no-flash-attn --cache-type-key --cache-type-value",
            LlmKvQuant::Q8_0,
        );
        assert!(spoofed.is_empty());
    }

    #[test]
    fn kill_and_reap_refuses_pid_zero_one_self_and_i32_overflow() {
        assert!(!kill_and_reap_pid_bounded(0, 100));
        assert!(!kill_and_reap_pid_bounded(1, 100));
        assert!(!kill_and_reap_pid_bounded(std::process::id(), 100));
        assert!(!kill_and_reap_pid_bounded(u32::MAX, u64::MAX));
        assert!(!kill_and_reap_pid_bounded((i32::MAX as u32) + 1, 100));
    }

    #[test]
    fn parse_listening_url_requires_clean_port_delimiter() {
        assert_eq!(
            parse_listening_url("server listening on http://127.0.0.1:8080/v1"),
            Some("http://127.0.0.1:8080".to_owned())
        );
        assert_eq!(
            parse_listening_url("listening on http://127.0.0.1:9001"),
            Some("http://127.0.0.1:9001".to_owned())
        );
        assert_eq!(
            parse_listening_url("listening on http://127.0.0.1:8080.evil.com"),
            None
        );
        assert_eq!(
            parse_listening_url("listening on http://127.0.0.1:8080@evil.com"),
            None
        );
        assert_eq!(parse_listening_url("listening on http://127.0.0.1:0"), None);
    }

    #[test]
    fn help_supports_flag_enforces_token_boundaries() {
        assert!(help_supports_flag("  --socket PATH  --slots", "--socket"));
        assert!(help_supports_flag("--socket=PATH", "--socket"));
        assert!(!help_supports_flag("--socket-timeout 5", "--socket"));
        assert!(!help_supports_flag("--no-slots", "--slots"));
    }

    #[test]
    fn approval_ledger_validates_sessions_and_evicts_exhausted_entries() {
        let ledger = ApprovalLedger::new();
        let sid = SessionId([0x77; 16]);
        assert!(!ledger.insert_session(
            sid,
            ApprovalSession {
                allowed_file_paths: Vec::new(),
                max_turns: Some(1),
                expires_ns: 1_000,
            },
        ));
        assert!(!ledger.insert_session(
            sid,
            ApprovalSession {
                allowed_file_paths: vec!["src/main.rs".to_owned()],
                max_turns: Some(0),
                expires_ns: 1_000,
            },
        ));
        assert!(!ledger.insert_session(
            sid,
            ApprovalSession {
                allowed_file_paths: vec!["src/main.rs".to_owned()],
                max_turns: Some(1),
                expires_ns: 0,
            },
        ));
        assert!(!ledger.insert_session(
            sid,
            ApprovalSession {
                allowed_file_paths: vec!["src/a\u{E0001}b.rs".to_owned()],
                max_turns: Some(1),
                expires_ns: 1_000,
            },
        ));
        assert!(!ledger.insert_session(
            sid,
            ApprovalSession {
                allowed_file_paths: vec!["../secret.rs".to_owned()],
                max_turns: Some(1),
                expires_ns: 1_000,
            },
        ));

        // Exhausting a 1-turn session immediately frees its slot.
        assert!(ledger.insert_session(
            sid,
            ApprovalSession {
                allowed_file_paths: vec!["src/main.rs".to_owned()],
                max_turns: Some(1),
                expires_ns: 1_000,
            },
        ));
        assert!(ledger.check_turn_files(sid, &["src/main.rs"], 100));
        assert!(!ledger.check_turn_files(sid, &["src/main.rs"], 101));
        assert!(!ledger.check_turn_files(sid, &["src/a\u{200B}b.rs"], 100));
    }

    #[test]
    fn validate_llama_and_private_dir_reject_unicode_tags() {
        assert!(validate_llama_binary_path(Path::new("/tmp/a\u{E0001}b"), true).is_err());
        assert!(ensure_private_dir(Path::new("/tmp/a\u{E0001}b")).is_err());
        assert!(ensure_private_dir(Path::new("/tmp/../escape")).is_err());
    }

    #[test]
    fn append_llama_slot_args_adds_two_parallel_slots_when_supported() {
        let mut full_args = Vec::new();
        append_llama_slot_args(&mut full_args, "--lookup --slots --parallel");
        assert_eq!(full_args, vec!["--lookup", "--slots", "--parallel", "2"]);

        let mut slots_only = Vec::new();
        append_llama_slot_args(&mut slots_only, "--slots");
        assert_eq!(slots_only, vec!["--slots"]);

        let mut empty_args = Vec::new();
        append_llama_slot_args(&mut empty_args, "");
        assert!(empty_args.is_empty());
    }
}
