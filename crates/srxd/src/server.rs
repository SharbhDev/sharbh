//! Async 3-plane Unix domain socket IPC server (`client.sock`, `worker.sock`, `admin.sock`, `0o600`).
#![cfg_attr(not(unix), allow(dead_code))]

use crate::rpc_lanes::Lane;
use crate::sup::{
    OutboundFrame, SupCmd, WORKER_ID_LLAMA_SERVER, WORKER_ID_LLM_LOCAL, WORKER_ID_LLM_SERVE,
};
use crate::{DaemonError, DaemonRuntime};
use serde::{Deserialize, Serialize};
use srx_kernel::WorkerId;
use srx_proto::ptc::{
    CMD_MCP_SEARCH, CMD_PTC_CANCEL, CMD_PTC_READ_SPAN, CMD_PTC_RESUME, CMD_PTC_ROLLBACK,
    CMD_PTC_RUN, CMD_PTC_STATUS, McpSearchReq, PtcCancelReq, PtcReadSpanReq, PtcResumeReq,
    PtcRollbackReq, PtcRunReq, PtcStatusReq,
};
use srx_proto::rpc_kind::{
    CMD_AUDIT_ENVELOPE, CMD_BUILD_STATE, CMD_LEASE_RELEASE, CMD_LEASE_REQUEST, CMD_LLM_CANCEL,
    CMD_LLM_DOCTOR_LOCAL, CMD_LLM_INFER, CMD_LLM_MODEL_IMPORT, CMD_LLM_POOL_HYDRATE,
    CMD_LLM_POOL_SYNC, CMD_LLM_REGISTER, CMD_LLM_RESET_QUARANTINE, CMD_LLM_ROLLBACK,
    CMD_LLM_ROUTE_EXPLAIN, CMD_LLM_SPEND, CMD_LLM_STATUS, CMD_PRESSURE_UPDATE, CMD_SUP_SPAWN_LLAMA,
    CMD_SUP_SPAWN_LOCAL, CMD_SUP_STOP_WORKER, CMD_SUP_VERIFY_PORT, CMD_UI_PRESSURE_PUSH,
    CMD_UI_PRESSURE_SUBSCRIBE, CMD_WORKER_CANCEL, CMD_WORKER_HEADROOM, CMD_WORKER_INFER,
    CMD_WORKER_LEASE_REVOKE, CMD_WORKER_LOAD, SWARM_EVENT_PUSH, SWARM_EVENT_SUBSCRIBE,
};
use srx_proto::{
    CMD_EDITOR_WAIT_EVENT, CMD_EVENTS_SUBSCRIBE, DoctorLocalResponse, EDITOR_EXIT_CRASHED,
    EXT_TAG_CAP_EXT_V2, EXT_TAG_IDENTITY_CTX, EXT_TAG_REQ_ID, EditorWaitEventRequest,
    EditorWaitEventResponse, ErrorPayload, EventsSubscribeReq, ExtTlvEntry, FrameFlags,
    LlmEngineMode, LlmInferChunk, LlmInferRequest, LlmStatusResponse, ProtoVersion,
    ResetQuarantineRequest, RollbackRequest, RpcEnvelope, SocketPlane, SwarmEventSubscribeRequest,
    decode_cap_ext_v2, decode_ext_tlv, encode_cap_ext_v2, encode_ext_tlv,
};
#[cfg(any(unix, windows))]
use srx_proto::{
    ClientHello, FRAME_HEADER_LEN, KIND_CLIENT_HELLO, KIND_READY, KIND_SERVER_HELLO,
    MAX_FRAME_BYTES, MAX_HANDSHAKE_FRAME_BYTES, Ready, StreamSeqTracker, decode_frame,
    decode_handshake_msg, encode_frame, encode_handshake_msg,
};
#[cfg(unix)]
use srx_proto::{
    Reject, ServerHandshakeReply, UnixUdsTransport, decode_worker_frame,
    decode_worker_frame_header, encode_worker_frame,
};
use std::collections::HashMap;
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
#[cfg(any(unix, windows))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

/// Maximum concurrent IPC connections accepted by `srxd` across all planes.
pub const MAX_CONCURRENT_CONNS: usize = 64;

/// Owner-only Windows Named Pipe SDDL protecting local `srxd` endpoints.
pub const WINDOWS_PIPE_OWNER_SDDL: &str = "D:P(A;;GA;;;OW)";

/// Security contract for `srxd` Windows Named Pipe listeners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPipeSecuritySpec {
    pub first_pipe_instance: bool,
    pub reject_remote_clients: bool,
    pub owner_only_sddl: &'static str,
}

impl Default for NamedPipeSecuritySpec {
    fn default() -> Self {
        Self {
            first_pipe_instance: true,
            reject_remote_clients: true,
            owner_only_sddl: WINDOWS_PIPE_OWNER_SDDL,
        }
    }
}

impl NamedPipeSecuritySpec {
    /// Builds the deterministic local Windows Named Pipe path for `plane`.
    pub fn pipe_name_for_plane(state_dir: &std::path::Path, plane: SocketPlane) -> String {
        srx_proto::ipc_endpoint(state_dir, plane)
            .to_string_lossy()
            .into_owned()
    }
}

fn is_unsafe_ipc_path_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

#[cfg(any(windows, test))]
fn validate_named_pipe_path(pipe_name: &str) -> Result<(), DaemonError> {
    const PREFIX: &str = r"\\.\pipe\";
    let Some(leaf) = pipe_name.strip_prefix(PREFIX) else {
        return Err(DaemonError::BadRequest(
            "named pipe path must start with \\\\.\\pipe\\".to_owned(),
        ));
    };
    if leaf.is_empty()
        || leaf.len() > 240
        || leaf.contains('/')
        || leaf.contains('\\')
        || leaf.contains("..")
        || leaf.chars().any(is_unsafe_ipc_path_char)
    {
        return Err(DaemonError::BadRequest(
            "named pipe name contains disallowed path or control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Binds a local-only Windows Named Pipe server instance with first-instance enforcement.
#[cfg(windows)]
pub fn bind_private_named_pipe(
    pipe_name: &str,
    spec: &NamedPipeSecuritySpec,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, DaemonError> {
    validate_named_pipe_path(pipe_name)?;
    if !spec.reject_remote_clients {
        return Err(DaemonError::BadRequest(
            "named pipe must reject remote clients".to_owned(),
        ));
    }
    let handle = srx_proto_sys::create_owner_only_named_pipe(
        pipe_name,
        spec.owner_only_sddl,
        spec.first_pipe_instance,
        spec.reject_remote_clients,
    )
    .map_err(|e| DaemonError::Io(format!("create named pipe {pipe_name}: {e}")))?;
    srx_proto_sys::wrap_tokio_named_pipe_server(handle)
        .map_err(|e| DaemonError::Io(format!("register named pipe {pipe_name}: {e}")))
}

/// Verifies Windows Named Pipe peer credentials via [`srx_proto::WindowsPipeTransport`].
#[cfg(windows)]
pub fn verify_windows_pipe_peer(
    handle: &srx_proto::OwnedIpcHandle,
) -> Result<srx_proto::PeerEvidence, DaemonError> {
    use srx_proto::LocalIpcTransport;
    let transport = srx_proto::WindowsPipeTransport;
    transport
        .query_peer_evidence(handle)
        .map_err(|e| DaemonError::BadRequest(format!("windows pipe peer verification failed: {e}")))
}
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Window after which one more refusal of the same reason may write a new log line.
const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(60);

/// Rate limiter for refused-connection log lines.
///
/// A client that retries in a loop must not push the other events out of the log. The limiter
/// writes the first refusal of each reason at once, then at most one more line for that reason
/// in each window. That line reports how many refusals it held back.
struct RefusalLog {
    seen: std::sync::Mutex<HashMap<&'static str, (std::time::Instant, u32)>>,
    window: Duration,
}

impl RefusalLog {
    fn new(window: Duration) -> Self {
        Self {
            seen: std::sync::Mutex::new(HashMap::new()),
            window,
        }
    }

    /// Returns `Some(held)` when a line must be written now, where `held` is the number of
    /// refusals held back since the last line (`0` for the first line). Returns `None` while
    /// inside the window, counting the refusal.
    fn note(&self, reason: &'static str, now: std::time::Instant) -> Option<u32> {
        let mut seen = match self.seen.lock() {
            Ok(guard) => guard,
            Err(poison) => poison.into_inner(),
        };
        match seen.get_mut(reason) {
            None => {
                seen.insert(reason, (now, 0));
                Some(0)
            }
            Some(entry) => {
                if now.duration_since(entry.0) >= self.window {
                    let held = entry.1;
                    *entry = (now, 0);
                    Some(held)
                } else {
                    entry.1 = entry.1.saturating_add(1);
                    None
                }
            }
        }
    }
}

static REFUSAL_LOG: std::sync::OnceLock<RefusalLog> = std::sync::OnceLock::new();

/// Maps a handshake error to a fixed reason label. The label never comes from the client.
fn refusal_reason(err: &DaemonError) -> &'static str {
    match err {
        DaemonError::UnauthorizedPlane(_) => "plane",
        DaemonError::BadRequest(_) => "handshake",
        _ => "other",
    }
}

/// Writes one rate-limited "client refused" line with a fixed reason label.
fn log_refused_client(state_dir: &Path, reason: &'static str) {
    let limiter = REFUSAL_LOG.get_or_init(|| RefusalLog::new(REFUSAL_LOG_WINDOW));
    if let Some(held) = limiter.note(reason, std::time::Instant::now()) {
        let line = if held == 0 {
            format!("client refused reason={reason}")
        } else {
            format!("client refused reason={reason} ({held} more since last line)")
        };
        crate::log_daemon_event(state_dir, &line);
    }
}
const LLM_SERVE_REGISTER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_RELAYS: usize = 1_024;
const MAX_SPAWN_WAITERS: usize = 64;
const MAX_INFLIGHT_PER_CONN: usize = 32;
const MAX_SWARM_SUBS_PER_CONN: usize = 4;
/// Longest wait for room in a caller's out channel when relaying an `srx-llm serve` reply.
/// Matches `STREAM_SEND_TIMEOUT` in `srx-agent` for the same relay step.
const RELAY_REPLY_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Most relayed replies that can wait for room in one caller's out channel at the same time.
const MAX_PARKED_REPLIES_PER_CALLER: usize = 256;
/// Upper bound on waiting for running sync handlers during shutdown.
pub const SHUTDOWN_DRAIN_BUDGET: Duration = Duration::from_secs(5);

/// Interval between two `/schedule` ticks.
const SCHEDULE_TICK_PERIOD: Duration = Duration::from_secs(15);

/// Runs one `/schedule` tick ([`DaemonRuntime::tick_due_schedules`]) on a blocking thread.
///
/// The tick holds the serial-lane permit, so it runs one at a time with the schedule RPCs and
/// the other stateful handlers. The runtime thread only waits for the result, so it continues
/// to accept connections and relay frames while the tick waits on store locks.
///
/// # Errors
///
/// Returns the tick error, or [`DaemonError::Io`] when the lanes are closed for shutdown or
/// the tick panics.
pub async fn run_schedule_tick(
    runtime: &Arc<DaemonRuntime>,
    now_ns: i64,
) -> Result<usize, DaemonError> {
    let permit = Arc::clone(runtime.rpc_lanes.semaphore(Lane::Serial))
        .acquire_owned()
        .await
        .map_err(|_| DaemonError::Io("daemon is shutting down".to_owned()))?;
    let tick_rt = Arc::clone(runtime);
    // The permit lives in the closure so an aborted ticker cannot release the lane early.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        tick_rt.tick_due_schedules(now_ns)
    })
    .await
    .unwrap_or_else(|_| Err(DaemonError::Io("schedule tick panicked".to_owned())))
}

struct ConnSlotGuard(Arc<AtomicUsize>);

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn_slot(counter: &Arc<AtomicUsize>) -> Option<ConnSlotGuard> {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_CONCURRENT_CONNS {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return Some(ConnSlotGuard(Arc::clone(counter))),
            Err(next) => cur = next,
        }
    }
}

enum PendingReply {
    Direct,
    Status,
    DoctorLocal,
    ResetQuarantine { db_reset: bool },
}

struct ForwardEntry {
    caller_tx: mpsc::Sender<OutboundFrame>,
    conn_id: u64,
    orig_req_id: Option<u64>,
    kind: u16,
    pending: PendingReply,
}

#[derive(Default)]
struct RelayMaps {
    llm_serve_conn_id: Option<u64>,
    llm_serve_tx: Option<mpsc::Sender<OutboundFrame>>,
    spawn_waiters: Vec<oneshot::Sender<Result<(), String>>>,
    forward_map: HashMap<u64, ForwardEntry>,
    reverse_map: HashMap<(u64, u64), u64>,
    /// Caller `conn_id` to the count of relayed replies that wait for room in its out channel.
    parked_replies: HashMap<u64, usize>,
}

struct RelayState {
    next_conn_id: AtomicU64,
    next_relay_id: AtomicU64,
    maps: std::sync::Mutex<RelayMaps>,
}

impl RelayState {
    fn new() -> Self {
        Self {
            next_conn_id: AtomicU64::new(1),
            next_relay_id: AtomicU64::new(1),
            maps: std::sync::Mutex::new(RelayMaps::default()),
        }
    }

    fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    fn alloc_relay_id(&self) -> u64 {
        self.next_relay_id.fetch_add(1, Ordering::Relaxed)
    }

    fn is_llm_serve(&self, conn_id: u64) -> bool {
        self.maps
            .lock()
            .ok()
            .is_some_and(|g| g.llm_serve_conn_id == Some(conn_id))
    }

    fn llm_serve_tx(&self) -> Option<mpsc::Sender<OutboundFrame>> {
        self.maps.lock().ok().and_then(|g| g.llm_serve_tx.clone())
    }
}

/// Returns `true` when an active peer session should drop due to `IdLog` revocation.
pub fn should_drop_revoked_identity_peer(runtime: &DaemonRuntime, node_id: &[u8; 32]) -> bool {
    crate::identity::is_identity_peer_revoked(&runtime.config.state_dir, node_id)
}

/// Serves `client.sock`, `worker.sock`, and `admin.sock` until `CMD_SHUTDOWN` or `shutdown_notify`.
#[cfg(unix)]
pub async fn serve_daemon(
    runtime: Arc<DaemonRuntime>,
    shutdown_notify: Arc<Notify>,
) -> Result<(), DaemonError> {
    let client_listener = bind_private_socket(&runtime.client_sock)?;
    let worker_listener = bind_private_socket(&runtime.worker_sock)?;
    let admin_listener = bind_private_socket(&runtime.admin_sock)?;
    crate::log_daemon_event(&runtime.config.state_dir, "srxd ready");
    let active_conns = Arc::new(AtomicUsize::new(0));
    let shutting_down = Arc::new(AtomicBool::new(false));
    let mut conn_tasks = tokio::task::JoinSet::new();
    let relay = Arc::new(RelayState::new());

    let boot_now_ns = srx_sys::OsClock::now_ns(&srx_sys::SystemClock);
    let _ = runtime.prune_stale_taste_dedup(boot_now_ns);
    tokio::spawn(crate::discovery::run_phase1a_for_runtime(Arc::clone(
        &runtime,
    )));
    tokio::spawn(crate::discovery::run_phase1b_for_runtime(Arc::clone(
        &runtime,
    )));

    let tick_runtime = Arc::clone(&runtime);
    let tick_shutdown = Arc::clone(&shutdown_notify);
    let schedule_ticker = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(SCHEDULE_TICK_PERIOD);
        // A tick that runs longer than the period skips the missed ticks; ticks do not overlap.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate initial tick at boot.
        ticker.tick().await;
        let mut last_taste_prune_ns = boot_now_ns;
        loop {
            tokio::select! {
                _ = tick_shutdown.notified() => break,
                _ = ticker.tick() => {
                    let now_ns = srx_sys::OsClock::now_ns(&srx_sys::SystemClock);
                    let _ = run_schedule_tick(&tick_runtime, now_ns).await;
                    if now_ns.saturating_sub(last_taste_prune_ns)
                        >= crate::havo::TASTE_DEDUP_PRUNE_INTERVAL_NS
                    {
                        let _ = tick_runtime.prune_stale_taste_dedup(now_ns);
                        last_taste_prune_ns = now_ns;
                    }
                    if let Ok(mut st) = tick_runtime.collab_state.lock() {
                        let _ = st.reap_if_idle(std::time::Instant::now());
                    }
                    if let Ok(mut bp) = tick_runtime.bot_proxies.lock() {
                        let _ = bp.reap_idle(now_ns, crate::bots::BOT_PROXY_IDLE_TTL_NS);
                    }
                }
            }
        }
    });

    let trial_runtime = Arc::clone(&runtime);
    let trial_shutdown = Arc::clone(&shutdown_notify);
    let trial_commit_task = runtime.config.install_prefix.clone().map(|prefix| {
        tokio::spawn(async move {
            let Ok(Some(initial)) = srx_sys::load_update_state(&prefix) else {
                return;
            };
            if initial.phase != srx_sys::UpdatePhase::Trial {
                return;
            }
            let wait_ms = std::env::var("SRX_TEST_TRIAL_COMMIT_MS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .map(|ms| ms.clamp(10, srx_sys::BOOT_HEALTHY_UPTIME_SECS * 1_000))
                .unwrap_or(srx_sys::BOOT_HEALTHY_UPTIME_SECS * 1_000);
            tokio::select! {
                _ = trial_shutdown.notified() => return,
                _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
            }
            if trial_runtime.status().is_err() {
                return;
            }
            let db_ok = {
                let k_arc = trial_runtime.kernel_store_arc();
                k_arc
                    .lock()
                    .ok()
                    .and_then(|store| store.pending_migration_backup().ok())
                    .is_some()
            };
            if !db_ok {
                return;
            }
            if let Ok(_lock) = srx_sys::acquire_update_lock(&prefix)
                && let Ok(Some(mut state)) = srx_sys::load_update_state(&prefix)
                && state.phase == srx_sys::UpdatePhase::Trial
            {
                state.phase = srx_sys::UpdatePhase::Committed;
                state.boot_healthy = true;
                state.boot_attempts = 0;
                if let Some(pending) = state.pending_audit_receipt.clone() {
                    let cat = match pending.category.as_str() {
                        "OperatorOverride" => srx_kernel::AuditCategory::OperatorOverride,
                        _ => srx_kernel::AuditCategory::CheckpointEvent,
                    };
                    let audit_arc = trial_runtime.audit_store_arc();
                    let ok = audit_arc
                        .lock()
                        .ok()
                        .and_then(|audit| {
                            audit
                                .append_event_with_ext(
                                    &srx_kernel::AuditOutboxEntry {
                                        outbox_seq: srx_kernel::OutboxSeq(1),
                                        event_id: uuid::Uuid::now_v7(),
                                        category: cat,
                                        actor: pending.actor,
                                        payload_jcs: pending.payload_jcs,
                                        created_ns: pending
                                            .created_utc_secs
                                            .saturating_mul(1_000_000_000),
                                    },
                                    "{}",
                                )
                                .ok()
                        })
                        .is_some();
                    if ok {
                        state.pending_audit_receipt = None;
                    }
                }
                let _ = srx_sys::save_update_state(&prefix, &state);
                let now_prune = srx_sys::system_utc_secs();
                let _ = srx_sys::prune_stale_update_artifacts(&prefix, now_prune);
                let _ = srx_sys::prune_stale_update_artifacts(
                    &trial_runtime.config.state_dir,
                    now_prune,
                );
            }
        })
    });

    loop {
        tokio::select! {
            _ = shutdown_notify.notified() => break,
            res = client_listener.accept() => {
                if let Ok((stream, _)) = res {
                    while conn_tasks.try_join_next().is_some() {}
                    spawn_conn(
                        stream,
                        SocketPlane::Client,
                        Arc::clone(&runtime),
                        Arc::clone(&relay),
                        Arc::clone(&shutdown_notify),
                        Arc::clone(&shutting_down),
                        Arc::clone(&active_conns),
                        &mut conn_tasks,
                    );
                }
            }
            res = worker_listener.accept() => {
                if let Ok((stream, _)) = res {
                    while conn_tasks.try_join_next().is_some() {}
                    spawn_conn(
                        stream,
                        SocketPlane::Worker,
                        Arc::clone(&runtime),
                        Arc::clone(&relay),
                        Arc::clone(&shutdown_notify),
                        Arc::clone(&shutting_down),
                        Arc::clone(&active_conns),
                        &mut conn_tasks,
                    );
                }
            }
            res = admin_listener.accept() => {
                if let Ok((stream, _)) = res {
                    while conn_tasks.try_join_next().is_some() {}
                    spawn_conn(
                        stream,
                        SocketPlane::Admin,
                        Arc::clone(&runtime),
                        Arc::clone(&relay),
                        Arc::clone(&shutdown_notify),
                        Arc::clone(&shutting_down),
                        Arc::clone(&active_conns),
                        &mut conn_tasks,
                    );
                }
            }
        }
    }

    shutting_down.store(true, Ordering::Release);
    shutdown_notify.notify_waiters();
    let _ = runtime.sup_handle().tx.send(SupCmd::Shutdown).await;
    schedule_ticker.abort();
    let _ = schedule_ticker.await;
    if let Some(task) = trial_commit_task {
        task.abort();
        let _ = task.await;
    }
    // Wait up to the budget for running handlers; kill_all then runs even if one still runs.
    runtime
        .rpc_lanes
        .drain_then_close(SHUTDOWN_DRAIN_BUDGET)
        .await;
    let _ = tokio::time::timeout(Duration::from_millis(250), async {
        while conn_tasks.join_next().await.is_some() {}
    })
    .await;
    conn_tasks.shutdown().await;
    runtime.pty_mgr.kill_all();
    if let Ok(mut st) = runtime.collab_state.lock() {
        st.stop_worker();
    }
    if let Ok(mut bp) = runtime.bot_proxies.lock() {
        bp.stop_all();
    }
    if let Ok(mut rw) = runtime.routine_workers.lock() {
        rw.stop_all();
    }
    let _ = runtime.drain_outbox();
    let sup = runtime.sup_handle();
    let _ = tokio::task::spawn_blocking(move || sup.shutdown_and_join()).await;
    remove_socket_if_socket(&runtime.client_sock);
    remove_socket_if_socket(&runtime.worker_sock);
    remove_socket_if_socket(&runtime.admin_sock);
    Ok(())
}

/// Serves Windows Named Pipes until `CMD_SHUTDOWN` or `shutdown_notify`.
#[cfg(windows)]
pub async fn serve_daemon(
    runtime: Arc<DaemonRuntime>,
    shutdown_notify: Arc<Notify>,
) -> Result<(), DaemonError> {
    let mut spec = NamedPipeSecuritySpec::default();
    let client_name =
        NamedPipeSecuritySpec::pipe_name_for_plane(&runtime.config.state_dir, SocketPlane::Client);
    let worker_name =
        NamedPipeSecuritySpec::pipe_name_for_plane(&runtime.config.state_dir, SocketPlane::Worker);
    let admin_name =
        NamedPipeSecuritySpec::pipe_name_for_plane(&runtime.config.state_dir, SocketPlane::Admin);
    let mut client_pipe = bind_private_named_pipe(&client_name, &spec)?;
    let mut worker_pipe = bind_private_named_pipe(&worker_name, &spec)?;
    let mut admin_pipe = bind_private_named_pipe(&admin_name, &spec)?;
    spec.first_pipe_instance = false;
    let active_conns = Arc::new(AtomicUsize::new(0));
    let shutting_down = Arc::new(AtomicBool::new(false));
    let mut conn_tasks = tokio::task::JoinSet::new();
    let relay = Arc::new(RelayState::new());

    loop {
        tokio::select! {
            _ = shutdown_notify.notified() => break,
            res = client_pipe.connect() => {
                if res.is_ok() {
                    let connected = client_pipe;
                    client_pipe = bind_private_named_pipe(&client_name, &spec)?;
                    spawn_windows_conn(
                        connected,
                        SocketPlane::Client,
                        Arc::clone(&runtime),
                        Arc::clone(&relay),
                        Arc::clone(&shutdown_notify),
                        Arc::clone(&shutting_down),
                        Arc::clone(&active_conns),
                        &mut conn_tasks,
                    );
                }
            }
            res = worker_pipe.connect() => {
                if res.is_ok() {
                    let connected = worker_pipe;
                    worker_pipe = bind_private_named_pipe(&worker_name, &spec)?;
                    spawn_windows_conn(
                        connected,
                        SocketPlane::Worker,
                        Arc::clone(&runtime),
                        Arc::clone(&relay),
                        Arc::clone(&shutdown_notify),
                        Arc::clone(&shutting_down),
                        Arc::clone(&active_conns),
                        &mut conn_tasks,
                    );
                }
            }
            res = admin_pipe.connect() => {
                if res.is_ok() {
                    let connected = admin_pipe;
                    admin_pipe = bind_private_named_pipe(&admin_name, &spec)?;
                    spawn_windows_conn(
                        connected,
                        SocketPlane::Admin,
                        Arc::clone(&runtime),
                        Arc::clone(&relay),
                        Arc::clone(&shutdown_notify),
                        Arc::clone(&shutting_down),
                        Arc::clone(&active_conns),
                        &mut conn_tasks,
                    );
                }
            }
        }
    }

    shutting_down.store(true, Ordering::Release);
    shutdown_notify.notify_waiters();
    let _ = runtime
        .sup_handle()
        .tx
        .send(crate::sup::SupCmd::Shutdown)
        .await;
    runtime
        .rpc_lanes
        .drain_then_close(SHUTDOWN_DRAIN_BUDGET)
        .await;
    let _ = tokio::time::timeout(Duration::from_millis(250), async {
        while conn_tasks.join_next().await.is_some() {}
    })
    .await;
    conn_tasks.shutdown().await;
    runtime.pty_mgr.kill_all();
    let _ = runtime.drain_outbox();
    Ok(())
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn spawn_windows_conn(
    pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    plane: SocketPlane,
    runtime: Arc<DaemonRuntime>,
    relay: Arc<RelayState>,
    shutdown_notify: Arc<Notify>,
    shutting_down: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    conn_tasks: &mut tokio::task::JoinSet<()>,
) {
    let Some(slot) = try_acquire_conn_slot(&active_conns) else {
        return;
    };
    let conn_id = relay.alloc_conn_id();
    conn_tasks.spawn(async move {
        let _slot = slot;
        let _ = handle_windows_client_admin_connection(
            pipe,
            plane,
            conn_id,
            runtime,
            relay,
            shutdown_notify,
            shutting_down,
        )
        .await;
    });
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
async fn handle_windows_client_admin_connection(
    pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    plane: SocketPlane,
    conn_id: u64,
    runtime: Arc<DaemonRuntime>,
    relay: Arc<RelayState>,
    shutdown_notify: Arc<Notify>,
    shutting_down: Arc<AtomicBool>,
) -> Result<(), DaemonError> {
    use std::os::windows::io::AsHandle;
    verify_windows_pipe_peer(
        &pipe
            .as_handle()
            .try_clone_to_owned()
            .map_err(|e| DaemonError::Io(format!("clone named pipe handle: {e}")))?,
    )?;
    let (mut reader, mut writer) = tokio::io::split(pipe);

    let negotiated = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut recv_seq = StreamSeqTracker::new();
        let hello_raw = read_len_prefixed_frame(&mut reader, MAX_HANDSHAKE_FRAME_BYTES).await?;
        let (hello_hdr, hello_env) = decode_frame(&hello_raw, true, &mut recv_seq)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        if hello_hdr.plane != plane || hello_env.kind != KIND_CLIENT_HELLO {
            return Err(DaemonError::BadRequest("expected ClientHello".to_owned()));
        }
        let hello: ClientHello = postcard::from_bytes(&hello_env.body_bytes)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        if hello.plane != plane {
            return Err(DaemonError::BadRequest(
                "ClientHello body plane mismatch".to_owned(),
            ));
        }
        let (server_hello, _hint) = DaemonRuntime::handshake(&hello)?;
        let sh_bytes =
            postcard::to_allocvec(&server_hello).map_err(|e| DaemonError::Io(e.to_string()))?;
        let sh_env = RpcEnvelope {
            proto_version: server_hello.negotiated,
            kind: KIND_SERVER_HELLO,
            body_bytes: sh_bytes,
            ext_bytes: Vec::new(),
        };
        let sh_frame = encode_frame(plane, FrameFlags::empty(), 0, &sh_env, true)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        write_len_prefixed_frame(&mut writer, &sh_frame).await?;

        let ready_raw = read_len_prefixed_frame(&mut reader, MAX_HANDSHAKE_FRAME_BYTES).await?;
        let (ready_hdr, ready_env) = decode_frame(&ready_raw, true, &mut recv_seq)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        if ready_hdr.plane != plane || ready_env.kind != KIND_READY {
            return Err(DaemonError::BadRequest("expected Ready frame".to_owned()));
        }
        let ready: Ready = postcard::from_bytes(&ready_env.body_bytes)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        if ready.negotiated != server_hello.negotiated {
            return Err(DaemonError::BadRequest(
                "Ready negotiated version mismatch".to_owned(),
            ));
        }
        Ok::<(ProtoVersion, StreamSeqTracker), DaemonError>((server_hello.negotiated, recv_seq))
    })
    .await
    .map_err(|_| DaemonError::BadRequest("handshake timeout".to_owned()))??;

    let (proto_ver, mut recv_seq) = negotiated;
    let (out_tx, mut out_rx) = mpsc::channel::<OutboundFrame>(64);
    let writer_task = tokio::spawn(async move {
        let mut send_seq = 1u64;
        while let Some(item) = out_rx.recv().await {
            let Ok(frame) = encode_frame(plane, item.flags, send_seq, &item.env, false) else {
                break;
            };
            if write_len_prefixed_frame(&mut writer, &frame).await.is_err() {
                break;
            }
            send_seq = send_seq.saturating_add(1);
        }
    });

    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_PER_CONN));
    let conn_closed = Arc::new(Notify::new());
    let swarm_subs = Arc::new(Semaphore::new(MAX_SWARM_SUBS_PER_CONN));
    loop {
        if shutting_down.load(Ordering::Acquire) {
            break;
        }
        let notified = shutdown_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if shutting_down.load(Ordering::Acquire) {
            break;
        }
        let raw = tokio::select! {
            biased;
            _ = &mut notified => break,
            res = read_len_prefixed_frame(&mut reader, MAX_FRAME_BYTES) => match res {
                Ok(raw) => raw,
                Err(_) => break,
            },
        };
        let Ok((hdr, env)) = decode_frame(&raw, false, &mut recv_seq) else {
            break;
        };
        if hdr.plane != plane {
            break;
        }
        dispatch_inbound(
            plane,
            conn_id,
            None,
            proto_ver,
            hdr.flags,
            env,
            out_tx.clone(),
            Arc::clone(&runtime),
            Arc::clone(&relay),
            Arc::clone(&shutdown_notify),
            Arc::clone(&inflight),
            Arc::clone(&conn_closed),
            Arc::clone(&swarm_subs),
        );
    }

    on_peer_disconnect(conn_id, &runtime, &relay).await;
    conn_closed.notify_waiters();
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        inflight.acquire_many(MAX_INFLIGHT_PER_CONN as u32),
    )
    .await;
    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

#[cfg(unix)]
fn remove_socket_if_socket(path: &Path) {
    use std::os::unix::fs::FileTypeExt;
    if std::fs::symlink_metadata(path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_socket())
    {
        let _ = std::fs::remove_file(path);
    }
}

fn try_insert_forward(guard: &mut RelayMaps, relay_id: u64, entry: ForwardEntry) -> bool {
    if guard.forward_map.len() >= MAX_PENDING_RELAYS {
        return false;
    }
    guard.forward_map.insert(relay_id, entry);
    true
}

#[cfg(unix)]
fn validate_socket_path(path: &Path) -> Result<(), DaemonError> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || path.to_string_lossy().chars().any(is_unsafe_ipc_path_char)
    {
        return Err(DaemonError::BadRequest(format!(
            "invalid unix socket path {}",
            path.display()
        )));
    }
    Ok(())
}

/// Capacity of the Unix-socket `sun_path` field, in bytes, including the final NUL.
///
/// Linux and Android use 108. macOS and the BSD systems use 104. A bind writes the path
/// plus one NUL byte into `sun_path`, so the usable path length is one byte less.
#[cfg(any(target_os = "linux", target_os = "android"))]
const SUN_PATH_CAPACITY: usize = 108;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
const SUN_PATH_CAPACITY: usize = 104;

/// Checks that the daemon socket paths fit inside the platform `sun_path` limit.
///
/// The daemon binds `client.sock`, `worker.sock`, and `admin.sock` in the state directory.
/// A too-long state directory makes these socket paths exceed `sun_path`, so the bind fails
/// after the databases are open. The serving binary calls this first, before it opens any
/// database, so a too-long `--state-dir` fails early with a clear message. Non-serving callers
/// of `DaemonRuntime::open` never bind a socket, so they do not need this check. The check
/// runs on unix only, because only unix binds a Unix-domain socket.
#[cfg(unix)]
pub fn check_state_dir_socket_length(state_dir: &std::path::Path) -> Result<(), DaemonError> {
    // The bind writes the path and one NUL byte into sun_path, so the usable path
    // length is SUN_PATH_CAPACITY - 1 bytes. On unix, OsStr length is the byte count.
    let max_path_bytes = SUN_PATH_CAPACITY - 1;
    for name in ["client.sock", "worker.sock", "admin.sock"] {
        let sock = state_dir.join(name);
        let len = sock.as_os_str().len();
        if len > max_path_bytes {
            return Err(DaemonError::Config(format!(
                "state directory path is too long: the daemon socket \"{}\" is {len} bytes, but a Unix socket path must be at most {max_path_bytes} bytes on this platform. Use a shorter --state-dir.",
                sock.display(),
            )));
        }
    }
    Ok(())
}

/// Non-unix platforms bind no Unix-domain socket, so the state directory needs no length check.
#[cfg(not(unix))]
pub fn check_state_dir_socket_length(_state_dir: &std::path::Path) -> Result<(), DaemonError> {
    Ok(())
}

#[cfg(unix)]
fn bind_private_socket(path: &Path) -> Result<UnixListener, DaemonError> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    validate_socket_path(path)?;
    if let Some(parent) = path.parent() {
        UnixUdsTransport::verify_private_dir(parent)
            .map_err(|e| DaemonError::Io(format!("verify socket dir {}: {e}", parent.display())))?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(DaemonError::Io(format!(
                "refusing to remove non-socket path {}",
                path.display()
            )));
        }
        std::fs::remove_file(path)
            .map_err(|e| DaemonError::Io(format!("remove stale socket {}: {e}", path.display())))?;
    }
    let listener = UnixListener::bind(path)
        .map_err(|e| DaemonError::Io(format!("bind {}: {e}", path.display())))?;
    let post = std::fs::symlink_metadata(path)
        .map_err(|e| DaemonError::Io(format!("stat bound socket {}: {e}", path.display())))?;
    if post.file_type().is_symlink() || !post.file_type().is_socket() {
        return Err(DaemonError::Io(format!(
            "bound socket path replaced by non-socket {}",
            path.display()
        )));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| DaemonError::Io(format!("chmod {}: {e}", path.display())))?;
    Ok(listener)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn spawn_conn(
    stream: UnixStream,
    plane: SocketPlane,
    runtime: Arc<DaemonRuntime>,
    relay: Arc<RelayState>,
    shutdown_notify: Arc<Notify>,
    shutting_down: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    conn_tasks: &mut tokio::task::JoinSet<()>,
) {
    let Some(slot) = try_acquire_conn_slot(&active_conns) else {
        return;
    };
    runtime
        .uds_connects_total
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let conn_id = relay.alloc_conn_id();
    conn_tasks.spawn(async move {
        let _slot = slot;
        let res = match plane {
            SocketPlane::Worker => {
                handle_worker_connection(
                    stream,
                    conn_id,
                    runtime,
                    relay,
                    shutdown_notify,
                    shutting_down,
                )
                .await
            }
            SocketPlane::Client | SocketPlane::Admin => {
                handle_client_admin_connection(
                    stream,
                    plane,
                    conn_id,
                    runtime,
                    relay,
                    shutdown_notify,
                    shutting_down,
                )
                .await
            }
        };
        let _ = res;
    });
}

#[cfg(unix)]
async fn verify_stream_peer_uid(stream: &UnixStream) -> Result<Option<u32>, DaemonError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| DaemonError::BadRequest(format!("peer_cred failed: {e}")))?;
    let euid = srx_sandbox::current_euid()
        .map_err(|e| DaemonError::BadRequest(format!("current_euid failed: {e}")))?;
    if cred.uid() != euid {
        return Err(DaemonError::BadRequest("peer uid mismatch".to_owned()));
    }
    Ok(cred.pid().and_then(|p| u32::try_from(p).ok()))
}

#[cfg(any(unix, windows))]
async fn read_len_prefixed_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    cap: usize,
) -> Result<Vec<u8>, DaemonError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > cap {
        return Err(DaemonError::BadRequest("invalid frame length".to_owned()));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    Ok(buf)
}

#[cfg(any(unix, windows))]
async fn write_len_prefixed_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> Result<(), DaemonError> {
    let len = u32::try_from(frame.len())
        .map_err(|_| DaemonError::BadRequest("frame exceeds u32 length".to_owned()))?;
    writer
        .write_all(&len.to_le_bytes())
        .await
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    writer
        .write_all(frame)
        .await
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    Ok(())
}

/// Frames one Client or Admin reply for the writer task.
///
/// A reply above `INLINE_PAYLOAD_CAP` cannot ship on the Client plane. This returns a
/// small bounded `reply_too_large` error frame for the same kind and request id instead.
/// The connection stays usable, and the client sees a clear error, not a dropped socket.
/// The error body holds only fixed text and two integers, so it always fits the cap.
#[cfg(unix)]
fn encode_client_reply_frame(
    plane: SocketPlane,
    item: &OutboundFrame,
    seq_id: u64,
) -> Result<Vec<u8>, srx_proto::ProtoError> {
    match encode_frame(plane, item.flags, seq_id, &item.env, false) {
        Err(srx_proto::ProtoError::InlineCapExceeded { len, cap }) => {
            let err_env = RpcEnvelope {
                proto_version: item.env.proto_version,
                kind: item.env.kind,
                body_bytes: serde_json::to_vec(&ErrorPayload {
                    code: "reply_too_large".to_owned(),
                    message: format!("reply {len} bytes exceeds client inline cap {cap} bytes"),
                })
                .unwrap_or_default(),
                ext_bytes: item.env.ext_bytes.clone(),
            };
            encode_frame(
                plane,
                FrameFlags::RESPONSE | FrameFlags::ERROR,
                seq_id,
                &err_env,
                false,
            )
        }
        other => other,
    }
}

#[cfg(any(unix, windows))]
async fn read_handshake_msg_async<T: serde::de::DeserializeOwned, R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<T, DaemonError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let body_len = u32::from_le_bytes(len_buf) as usize;
    if body_len > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(DaemonError::BadRequest(
            "handshake frame exceeds 4 KiB".to_owned(),
        ));
    }
    let total = 4usize
        .checked_add(body_len)
        .ok_or_else(|| DaemonError::BadRequest("handshake length overflow".to_owned()))?;
    let mut buf = vec![0u8; total];
    buf[..4].copy_from_slice(&len_buf);
    reader
        .read_exact(&mut buf[4..])
        .await
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    decode_handshake_msg::<T>(&buf).map_err(|e| DaemonError::BadRequest(e.to_string()))
}

#[cfg(any(unix, windows))]
async fn write_handshake_msg_async<T: Serialize, W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    msg: &T,
) -> Result<(), DaemonError> {
    let bytes = encode_handshake_msg(msg).map_err(|e| DaemonError::Io(e.to_string()))?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn handle_client_admin_connection(
    stream: UnixStream,
    plane: SocketPlane,
    conn_id: u64,
    runtime: Arc<DaemonRuntime>,
    relay: Arc<RelayState>,
    shutdown_notify: Arc<Notify>,
    shutting_down: Arc<AtomicBool>,
) -> Result<(), DaemonError> {
    verify_stream_peer_uid(&stream).await?;
    let (mut reader, mut writer) = stream.into_split();

    let negotiated = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut recv_seq = StreamSeqTracker::new();
        let hello_raw = read_len_prefixed_frame(&mut reader, MAX_HANDSHAKE_FRAME_BYTES).await?;
        let (hello_hdr, hello_env) = decode_frame(&hello_raw, true, &mut recv_seq)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        if hello_hdr.plane != plane || hello_env.kind != KIND_CLIENT_HELLO {
            return Err(DaemonError::BadRequest("expected ClientHello".to_owned()));
        }
        let hello: ClientHello = postcard::from_bytes(&hello_env.body_bytes)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        if hello.plane != plane {
            return Err(DaemonError::BadRequest(
                "ClientHello body plane mismatch".to_owned(),
            ));
        }
        let (server_hello, _hint) = runtime.authenticate_handshake(&hello)?;
        let (negotiated_ext_caps, sh_ext_bytes) = if hello_env.ext_bytes.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            let entries = decode_ext_tlv(&hello_env.ext_bytes, &[EXT_TAG_CAP_EXT_V2])
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
            if let Some(cap_entry) = entries.iter().find(|e| e.tag == EXT_TAG_CAP_EXT_V2) {
                let requested = decode_cap_ext_v2(&cap_entry.value)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                let mut negotiated = Vec::new();
                for token in requested {
                    if DaemonRuntime::DAEMON_EXT_CAPS_V2.contains(&token.as_str())
                        && !negotiated.contains(&token)
                    {
                        negotiated.push(token);
                    }
                }
                let refs: Vec<&str> = negotiated.iter().map(String::as_str).collect();
                let val = encode_cap_ext_v2(&refs).map_err(|e| DaemonError::Io(e.to_string()))?;
                let ext = encode_ext_tlv(&[ExtTlvEntry {
                    tag: EXT_TAG_CAP_EXT_V2,
                    flags: 0,
                    value: val,
                }])
                .map_err(|e| DaemonError::Io(e.to_string()))?;
                (negotiated, ext)
            } else {
                (Vec::new(), Vec::new())
            }
        };
        let sh_bytes =
            postcard::to_allocvec(&server_hello).map_err(|e| DaemonError::Io(e.to_string()))?;
        let sh_env = RpcEnvelope {
            proto_version: server_hello.negotiated,
            kind: KIND_SERVER_HELLO,
            body_bytes: sh_bytes,
            ext_bytes: sh_ext_bytes,
        };
        let sh_frame = encode_frame(plane, FrameFlags::empty(), 0, &sh_env, true)
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        write_len_prefixed_frame(&mut writer, &sh_frame).await?;

        let ready_raw = read_len_prefixed_frame(&mut reader, MAX_HANDSHAKE_FRAME_BYTES).await?;
        let (ready_hdr, ready_env) = decode_frame(&ready_raw, true, &mut recv_seq)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        if ready_hdr.plane != plane || ready_env.kind != KIND_READY {
            return Err(DaemonError::BadRequest("expected Ready frame".to_owned()));
        }
        let ready: Ready = postcard::from_bytes(&ready_env.body_bytes)
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        runtime
            .handshake_authority()
            .verify_ready(&hello, &server_hello, &ready)?;
        Ok::<(ProtoVersion, StreamSeqTracker, Vec<String>), DaemonError>((
            server_hello.negotiated,
            recv_seq,
            negotiated_ext_caps,
        ))
    })
    .await;
    let negotiated = match negotiated {
        Ok(Ok(value)) => value,
        Ok(Err(err)) => {
            log_refused_client(&runtime.config.state_dir, refusal_reason(&err));
            return Err(err);
        }
        Err(_) => {
            log_refused_client(&runtime.config.state_dir, "timeout");
            return Err(DaemonError::BadRequest("handshake timeout".to_owned()));
        }
    };

    let (proto_ver, mut recv_seq, negotiated_ext_caps) = negotiated;
    let negotiated_ext_caps = Arc::new(negotiated_ext_caps);
    let (out_tx, mut out_rx) = mpsc::channel::<OutboundFrame>(64);
    let writer_task = tokio::spawn(async move {
        let mut send_seq = 1u64;
        while let Some(item) = out_rx.recv().await {
            let Ok(frame) = encode_client_reply_frame(plane, &item, send_seq) else {
                break;
            };
            if write_len_prefixed_frame(&mut writer, &frame).await.is_err() {
                break;
            }
            send_seq = send_seq.saturating_add(1);
        }
    });

    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_PER_CONN));
    let conn_closed = Arc::new(Notify::new());
    let swarm_subs = Arc::new(Semaphore::new(MAX_SWARM_SUBS_PER_CONN));
    loop {
        if shutting_down.load(Ordering::Acquire) {
            break;
        }
        let notified = shutdown_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if shutting_down.load(Ordering::Acquire) {
            break;
        }
        let raw = tokio::select! {
            biased;
            _ = &mut notified => break,
            res = read_len_prefixed_frame(&mut reader, MAX_FRAME_BYTES) => match res {
                Ok(raw) => raw,
                Err(_) => break,
            },
        };
        let Ok((hdr, env)) = decode_frame(&raw, false, &mut recv_seq) else {
            break;
        };
        if hdr.plane != plane {
            break;
        }
        dispatch_inbound(
            plane,
            conn_id,
            None,
            proto_ver,
            hdr.flags,
            env,
            out_tx.clone(),
            Arc::clone(&runtime),
            Arc::clone(&relay),
            Arc::clone(&shutdown_notify),
            Arc::clone(&inflight),
            Arc::clone(&conn_closed),
            Arc::clone(&swarm_subs),
            Arc::clone(&negotiated_ext_caps),
        );
    }

    on_peer_disconnect(conn_id, &runtime, &relay).await;
    conn_closed.notify_waiters();
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        inflight.acquire_many(MAX_INFLIGHT_PER_CONN as u32),
    )
    .await;
    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn handle_worker_connection(
    stream: UnixStream,
    conn_id: u64,
    runtime: Arc<DaemonRuntime>,
    relay: Arc<RelayState>,
    shutdown_notify: Arc<Notify>,
    shutting_down: Arc<AtomicBool>,
) -> Result<(), DaemonError> {
    let peer_pid = verify_stream_peer_uid(&stream).await?;
    let (mut reader, mut writer) = stream.into_split();

    let proto_ver = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let hello: ClientHello = read_handshake_msg_async(&mut reader).await?;
        if hello.plane != SocketPlane::Worker {
            let _ = write_handshake_msg_async(
                &mut writer,
                &ServerHandshakeReply::Reject(Reject {
                    code: 403,
                    detail: "plane mismatch".to_owned(),
                }),
            )
            .await;
            return Err(DaemonError::BadRequest("worker plane mismatch".to_owned()));
        }
        let (server_hello, _hint) = match runtime.authenticate_handshake(&hello) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = write_handshake_msg_async(
                    &mut writer,
                    &ServerHandshakeReply::Reject(Reject {
                        code: 400,
                        detail: err.to_string(),
                    }),
                )
                .await;
                return Err(err);
            }
        };
        write_handshake_msg_async(&mut writer, &ServerHandshakeReply::Ok(server_hello.clone()))
            .await?;
        let ready: Ready = read_handshake_msg_async(&mut reader).await?;
        runtime
            .handshake_authority()
            .verify_ready(&hello, &server_hello, &ready)?;
        Ok::<ProtoVersion, DaemonError>(server_hello.negotiated)
    })
    .await
    .map_err(|_| DaemonError::BadRequest("worker handshake timeout".to_owned()))??;

    let (out_tx, mut out_rx) = mpsc::channel::<OutboundFrame>(64);
    let writer_task = tokio::spawn(async move {
        let mut send_seq = 0u64;
        while let Some(item) = out_rx.recv().await {
            let Ok(frame) = encode_worker_frame(item.flags, send_seq, &item.env) else {
                break;
            };
            if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                break;
            }
            send_seq = send_seq.saturating_add(1);
        }
    });

    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_PER_CONN));
    let conn_closed = Arc::new(Notify::new());
    let swarm_subs = Arc::new(Semaphore::new(0));
    let mut recv_seq = StreamSeqTracker::new();
    let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
    loop {
        if shutting_down.load(Ordering::Acquire) {
            break;
        }
        let notified = shutdown_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if shutting_down.load(Ordering::Acquire) {
            break;
        }
        let read_res = tokio::select! {
            biased;
            _ = &mut notified => break,
            res = reader.read_exact(&mut hdr_buf) => res,
        };
        if read_res.is_err() {
            break;
        }
        let Ok(hdr) = decode_worker_frame_header(&hdr_buf) else {
            break;
        };
        let Some(total_len) = FRAME_HEADER_LEN.checked_add(hdr.payload_len as usize) else {
            break;
        };
        if total_len > MAX_FRAME_BYTES {
            break;
        }
        let mut frame = vec![0u8; total_len];
        frame[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
        if reader
            .read_exact(&mut frame[FRAME_HEADER_LEN..])
            .await
            .is_err()
        {
            break;
        }
        let Ok((fhdr, env)) = decode_worker_frame(&frame, &mut recv_seq) else {
            break;
        };
        dispatch_inbound(
            SocketPlane::Worker,
            conn_id,
            peer_pid,
            proto_ver,
            fhdr.flags,
            env,
            out_tx.clone(),
            Arc::clone(&runtime),
            Arc::clone(&relay),
            Arc::clone(&shutdown_notify),
            Arc::clone(&inflight),
            Arc::clone(&conn_closed),
            Arc::clone(&swarm_subs),
            Arc::new(Vec::new()),
        );
    }

    on_peer_disconnect(conn_id, &runtime, &relay).await;
    conn_closed.notify_waiters();
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        inflight.acquire_many(MAX_INFLIGHT_PER_CONN as u32),
    )
    .await;
    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn dispatch_inbound(
    plane: SocketPlane,
    conn_id: u64,
    peer_pid: Option<u32>,
    proto_ver: ProtoVersion,
    flags: FrameFlags,
    env: RpcEnvelope,
    out_tx: mpsc::Sender<OutboundFrame>,
    runtime: Arc<DaemonRuntime>,
    relay: Arc<RelayState>,
    shutdown_notify: Arc<Notify>,
    inflight: Arc<Semaphore>,
    conn_closed: Arc<Notify>,
    swarm_subs: Arc<Semaphore>,
    negotiated_ext_caps: Arc<Vec<String>>,
) {
    let Ok(permit) = inflight.try_acquire_owned() else {
        let req_id = extract_req_id(&env.ext_bytes);
        let body_bytes = serde_json::to_vec(&ErrorPayload {
            code: "overloaded".to_owned(),
            message: "too many concurrent in-flight requests".to_owned(),
        })
        .unwrap_or_default();
        let _ = out_tx.try_send(OutboundFrame {
            flags: FrameFlags::RESPONSE | FrameFlags::ERROR,
            env: RpcEnvelope {
                proto_version: proto_ver,
                kind: env.kind,
                body_bytes,
                ext_bytes: encode_opt_req_id(req_id),
            },
        });
        return;
    };
    tokio::spawn(async move {
        // Replies coming from registered `srx-llm serve` route through forward_map.
        if plane == SocketPlane::Worker
            && flags.contains(FrameFlags::RESPONSE)
            && relay.is_llm_serve(conn_id)
        {
            handle_llm_serve_reply(proto_ver, flags, env, &runtime, &relay, permit).await;
            return;
        }
        let _permit = permit;

        let orig_req_id = extract_req_id(&env.ext_bytes);
        match env.kind {
            CMD_LLM_REGISTER => {
                if plane != SocketPlane::Worker {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_LLM_REGISTER requires Worker plane",
                    )
                    .await;
                    return;
                }
                handle_llm_register(
                    conn_id,
                    peer_pid,
                    proto_ver,
                    env.kind,
                    orig_req_id,
                    &out_tx,
                    &runtime,
                    &relay,
                )
                .await;
            }
            CMD_WORKER_HEADROOM => {
                if plane != SocketPlane::Worker {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_WORKER_HEADROOM requires Worker plane",
                    )
                    .await;
                } else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "CMD_WORKER_HEADROOM is push-only",
                    )
                    .await;
                }
            }
            CMD_WORKER_INFER | CMD_WORKER_CANCEL | CMD_WORKER_LEASE_REVOKE | CMD_WORKER_LOAD => {
                if plane != SocketPlane::Worker || !relay.is_llm_serve(conn_id) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "only registered srx-llm serve may relay worker frames",
                    )
                    .await;
                    return;
                }
                let _ = runtime
                    .sup_handle()
                    .tx
                    .send(SupCmd::RelayWorkerFrame { flags, env })
                    .await;
            }
            CMD_SUP_SPAWN_LLAMA | CMD_SUP_STOP_WORKER | CMD_SUP_VERIFY_PORT
            | CMD_SUP_SPAWN_LOCAL => {
                if plane != SocketPlane::Worker || !relay.is_llm_serve(conn_id) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "only registered srx-llm serve may call supervisor RPCs",
                    )
                    .await;
                    return;
                }
                handle_sup_rpc(proto_ver, env, orig_req_id, &out_tx, &runtime).await;
            }
            CMD_BUILD_STATE => {
                if plane == SocketPlane::Worker && !relay.is_llm_serve(conn_id) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "unregistered worker may not update CMD_BUILD_STATE",
                    )
                    .await;
                    return;
                }
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct BuildStateReq {
                    state: String,
                }
                let Ok(req) = serde_json::from_slice::<BuildStateReq>(&env.body_bytes) else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "invalid CMD_BUILD_STATE payload",
                    )
                    .await;
                    return;
                };
                let active = match req.state.as_str() {
                    "Active" => true,
                    "Idle" => false,
                    _ => {
                        send_err(
                            &out_tx,
                            proto_ver,
                            env.kind,
                            orig_req_id,
                            "bad_request",
                            "state must be Active or Idle",
                        )
                        .await;
                        return;
                    }
                };
                let (rtx, rrx) = oneshot::channel();
                let _ = runtime
                    .sup_handle()
                    .tx
                    .send(SupCmd::BuildState { active, reply: rtx })
                    .await;
                let poll_interval_ms = rrx.await.unwrap_or(500);
                send_json(
                    &out_tx,
                    proto_ver,
                    env.kind,
                    orig_req_id,
                    &serde_json::json!({ "poll_interval_ms": poll_interval_ms }),
                )
                .await;
            }
            CMD_PTC_RUN => {
                if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_PTC_RUN requires Worker or Admin plane",
                    )
                    .await;
                    return;
                }
                let Ok((req, rest)): Result<(PtcRunReq, &[u8]), _> =
                    postcard::take_from_bytes(&env.body_bytes)
                else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "invalid PtcRunReq postcard payload",
                    )
                    .await;
                    return;
                };
                if !rest.is_empty() {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "trailing bytes in PtcRunReq",
                    )
                    .await;
                    return;
                }
                match runtime.run_ptc_request(req, plane).await {
                    Ok(rep) => send_postcard(&out_tx, proto_ver, env.kind, orig_req_id, &rep).await,
                    Err(e) => {
                        send_err(
                            &out_tx,
                            proto_ver,
                            env.kind,
                            orig_req_id,
                            "ptc_error",
                            &e.to_string(),
                        )
                        .await;
                    }
                }
            }
            CMD_PTC_RESUME => {
                if !matches!(
                    plane,
                    SocketPlane::Client | SocketPlane::Worker | SocketPlane::Admin
                ) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_PTC_RESUME requires Client, Worker, or Admin plane",
                    )
                    .await;
                    return;
                }
                let Ok((req, rest)): Result<(PtcResumeReq, &[u8]), _> =
                    postcard::take_from_bytes(&env.body_bytes)
                else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "invalid PtcResumeReq postcard payload",
                    )
                    .await;
                    return;
                };
                if !rest.is_empty() {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "trailing bytes in PtcResumeReq",
                    )
                    .await;
                    return;
                }
                match runtime.resume_ptc_request(req, plane).await {
                    Ok(rep) => send_postcard(&out_tx, proto_ver, env.kind, orig_req_id, &rep).await,
                    Err(e) => {
                        send_err(
                            &out_tx,
                            proto_ver,
                            env.kind,
                            orig_req_id,
                            "ptc_error",
                            &e.to_string(),
                        )
                        .await;
                    }
                }
            }
            CMD_PTC_CANCEL => {
                if !matches!(
                    plane,
                    SocketPlane::Client | SocketPlane::Worker | SocketPlane::Admin
                ) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_PTC_CANCEL requires Client, Worker, or Admin plane",
                    )
                    .await;
                    return;
                }
                let Ok((req, rest)): Result<(PtcCancelReq, &[u8]), _> =
                    postcard::take_from_bytes(&env.body_bytes)
                else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "invalid PtcCancelReq postcard payload",
                    )
                    .await;
                    return;
                };
                if !rest.is_empty() {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "trailing bytes in PtcCancelReq",
                    )
                    .await;
                    return;
                }
                let cancelled = runtime.ptc_supervisor().cancel_run(req, "client_cancel");
                send_postcard(&out_tx, proto_ver, env.kind, orig_req_id, &cancelled).await;
            }
            CMD_PTC_STATUS => {
                if !matches!(
                    plane,
                    SocketPlane::Client | SocketPlane::Worker | SocketPlane::Admin
                ) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_PTC_STATUS requires Client, Worker, or Admin plane",
                    )
                    .await;
                    return;
                }
                let Ok((req, rest)): Result<(PtcStatusReq, &[u8]), _> =
                    postcard::take_from_bytes(&env.body_bytes)
                else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "invalid PtcStatusReq postcard payload",
                    )
                    .await;
                    return;
                };
                if !rest.is_empty() {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "trailing bytes in PtcStatusReq",
                    )
                    .await;
                    return;
                }
                let rep = runtime.ptc_supervisor().status(req);
                send_postcard(&out_tx, proto_ver, env.kind, orig_req_id, &rep).await;
            }
            CMD_PTC_ROLLBACK => {
                if !matches!(
                    plane,
                    SocketPlane::Client | SocketPlane::Worker | SocketPlane::Admin
                ) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_PTC_ROLLBACK requires Client, Worker, or Admin plane",
                    )
                    .await;
                    return;
                }
                let Ok((req, rest)): Result<(PtcRollbackReq, &[u8]), _> =
                    postcard::take_from_bytes(&env.body_bytes)
                else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "invalid PtcRollbackReq postcard payload",
                    )
                    .await;
                    return;
                };
                if !rest.is_empty() {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "trailing bytes in PtcRollbackReq",
                    )
                    .await;
                    return;
                }
                match runtime.rollback_ptc_request(req) {
                    Ok(rep) => send_postcard(&out_tx, proto_ver, env.kind, orig_req_id, &rep).await,
                    Err(e) => {
                        send_err(
                            &out_tx,
                            proto_ver,
                            env.kind,
                            orig_req_id,
                            "ptc_error",
                            &e.to_string(),
                        )
                        .await;
                    }
                }
            }
            CMD_PTC_READ_SPAN => {
                if !matches!(
                    plane,
                    SocketPlane::Client | SocketPlane::Worker | SocketPlane::Admin
                ) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_PTC_READ_SPAN requires Client, Worker, or Admin plane",
                    )
                    .await;
                    return;
                }
                let Ok((req, rest)): Result<(PtcReadSpanReq, &[u8]), _> =
                    postcard::take_from_bytes(&env.body_bytes)
                else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "invalid PtcReadSpanReq postcard payload",
                    )
                    .await;
                    return;
                };
                if !rest.is_empty() {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "trailing bytes in PtcReadSpanReq",
                    )
                    .await;
                    return;
                }
                match runtime.read_ptc_span_request(req) {
                    Ok(rep) => send_postcard(&out_tx, proto_ver, env.kind, orig_req_id, &rep).await,
                    Err(e) => {
                        send_err(
                            &out_tx,
                            proto_ver,
                            env.kind,
                            orig_req_id,
                            "ptc_error",
                            &e.to_string(),
                        )
                        .await;
                    }
                }
            }
            CMD_MCP_SEARCH => {
                if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_MCP_SEARCH requires Worker or Admin plane",
                    )
                    .await;
                    return;
                }
                let Ok((req, rest)): Result<(McpSearchReq, &[u8]), _> =
                    postcard::take_from_bytes(&env.body_bytes)
                else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "invalid McpSearchReq postcard payload",
                    )
                    .await;
                    return;
                };
                if !rest.is_empty() {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "bad_request",
                        "trailing bytes in McpSearchReq",
                    )
                    .await;
                    return;
                }
                match runtime.handle_mcp_search(req, None) {
                    Ok(rep) => send_postcard(&out_tx, proto_ver, env.kind, orig_req_id, &rep).await,
                    Err(e) => {
                        send_err(
                            &out_tx,
                            proto_ver,
                            env.kind,
                            orig_req_id,
                            "mcp_search_error",
                            &e.to_string(),
                        )
                        .await;
                    }
                }
            }
            CMD_LLM_INFER => {
                if plane != SocketPlane::Worker {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_LLM_INFER requires Worker plane",
                    )
                    .await;
                    return;
                }
                handle_llm_infer(
                    conn_id,
                    proto_ver,
                    env,
                    orig_req_id,
                    &out_tx,
                    &runtime,
                    &relay,
                )
                .await;
            }
            CMD_LLM_CANCEL => {
                if plane != SocketPlane::Worker {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_LLM_CANCEL requires Worker plane",
                    )
                    .await;
                    return;
                }
                handle_llm_cancel(conn_id, proto_ver, env, orig_req_id, &out_tx, &relay).await;
            }
            CMD_LLM_STATUS => {
                handle_llm_status(conn_id, proto_ver, orig_req_id, &out_tx, &runtime, &relay).await;
            }
            CMD_LLM_DOCTOR_LOCAL => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_LLM_DOCTOR_LOCAL requires Client or Admin",
                    )
                    .await;
                    return;
                }
                handle_llm_doctor_local(conn_id, proto_ver, orig_req_id, &out_tx, &runtime, &relay)
                    .await;
            }
            CMD_LLM_ROUTE_EXPLAIN | CMD_LLM_MODEL_IMPORT => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "command requires Client or Admin plane",
                    )
                    .await;
                    return;
                }
                handle_forward_simple(
                    conn_id,
                    proto_ver,
                    env,
                    orig_req_id,
                    &out_tx,
                    &runtime,
                    &relay,
                )
                .await;
            }
            CMD_LLM_RESET_QUARANTINE => {
                if plane != SocketPlane::Admin {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_LLM_RESET_QUARANTINE requires Admin plane",
                    )
                    .await;
                    return;
                }
                handle_reset_quarantine(
                    conn_id,
                    proto_ver,
                    env,
                    orig_req_id,
                    &out_tx,
                    &runtime,
                    &relay,
                )
                .await;
            }
            CMD_LLM_ROLLBACK => {
                if plane != SocketPlane::Admin {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_LLM_ROLLBACK requires Admin plane",
                    )
                    .await;
                    return;
                }
                handle_rollback(proto_ver, env, orig_req_id, &out_tx, &runtime).await;
            }
            CMD_LEASE_REQUEST | CMD_LEASE_RELEASE | CMD_PRESSURE_UPDATE | CMD_LLM_POOL_SYNC
            | CMD_LLM_POOL_HYDRATE | CMD_AUDIT_ENVELOPE | CMD_LLM_SPEND => {
                if plane == SocketPlane::Worker && !relay.is_llm_serve(conn_id) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "Worker plane requires registered srx-llm serve",
                    )
                    .await;
                    return;
                }
                if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "command requires Worker or Admin plane",
                    )
                    .await;
                    return;
                }
                run_sync_rpc(
                    plane,
                    proto_ver,
                    env,
                    orig_req_id,
                    &out_tx,
                    &runtime,
                    &shutdown_notify,
                    &negotiated_ext_caps,
                )
                .await;
            }
            CMD_EVENTS_SUBSCRIBE => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_EVENTS_SUBSCRIBE requires Client or Admin plane",
                    )
                    .await;
                    return;
                }
                let req = if env.body_bytes.is_empty() {
                    EventsSubscribeReq {
                        last_seq: 0,
                        topics: Vec::new(),
                    }
                } else {
                    match serde_json::from_slice::<EventsSubscribeReq>(&env.body_bytes) {
                        Ok(r) => r,
                        Err(err) => {
                            send_err(
                                &out_tx,
                                proto_ver,
                                env.kind,
                                orig_req_id,
                                "bad_request",
                                &format!("invalid EventsSubscribeReq: {err}"),
                            )
                            .await;
                            return;
                        }
                    }
                };
                let Ok(sub_permit) = swarm_subs.try_acquire_owned() else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "too_many_subscriptions",
                        "per-connection event subscription cap reached",
                    )
                    .await;
                    return;
                };
                let (backlog, mut rx, resync_required) =
                    runtime.subscribe_daemon_events(req.last_seq, &req.topics);
                let wants_ui = req
                    .topics
                    .iter()
                    .any(|t| t == crate::deep_link::UI_EVENT_TOPIC);
                let cold_start_ui = wants_ui
                    .then(|| runtime.register_ui_subscriber_at(std::time::Instant::now()))
                    .flatten();
                send_json(
                    &out_tx,
                    proto_ver,
                    env.kind,
                    orig_req_id,
                    &serde_json::json!({
                        "subscribed": true,
                        "resync_required": resync_required,
                    }),
                )
                .await;

                struct UiSubscriberGuard(Arc<DaemonRuntime>);
                impl Drop for UiSubscriberGuard {
                    fn drop(&mut self) {
                        self.0.unregister_ui_subscriber();
                    }
                }
                let _ui_runtime_ref = Arc::clone(&runtime);
                let push_tx = out_tx.clone();
                let push_shutdown = Arc::clone(&shutdown_notify);
                let push_conn_closed = Arc::clone(&conn_closed);
                let topic_filter = req.topics;
                tokio::spawn(async move {
                    let _sub_permit = sub_permit;
                    let _ui_guard = wants_ui.then(|| UiSubscriberGuard(_ui_runtime_ref));
                    if let Some(payload_json) = cold_start_ui {
                        let frame = srx_proto::DaemonEventFrame {
                            seq: req.last_seq.saturating_add(1),
                            topic: crate::deep_link::UI_EVENT_TOPIC.to_owned(),
                            payload_json,
                        };
                        if let Ok(body_bytes) = serde_json::to_vec(&frame) {
                            let _ = push_tx.try_send(OutboundFrame {
                                flags: FrameFlags::empty(),
                                env: RpcEnvelope {
                                    proto_version: proto_ver,
                                    kind: CMD_EVENTS_SUBSCRIBE,
                                    body_bytes,
                                    ext_bytes: Vec::new(),
                                },
                            });
                        }
                    }
                    let closed_fut = push_conn_closed.notified();
                    tokio::pin!(closed_fut);
                    if push_tx.is_closed() {
                        return;
                    }
                    let mut last_seq = req.last_seq;
                    let wants_chat =
                        topic_filter.is_empty() || topic_filter.iter().any(|t| t == "chat");
                    if resync_required && wants_chat {
                        let latest_seq = backlog.last().map_or(req.last_seq, |ev| ev.seq);
                        let reset_ev = srx_proto::ChatStreamEvent {
                            seq: latest_seq,
                            session_id: String::new(),
                            turn_id: String::new(),
                            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                            kind: srx_proto::ChatStreamEventKind::SnapshotReset { latest_seq },
                        };
                        if let Ok(payload_json) = serde_json::to_string(&reset_ev) {
                            let frame = srx_proto::DaemonEventFrame {
                                seq: latest_seq,
                                topic: "chat".to_owned(),
                                payload_json,
                            };
                            if let Ok(body_bytes) = serde_json::to_vec(&frame) {
                                let _ = push_tx.try_send(OutboundFrame {
                                    flags: FrameFlags::empty(),
                                    env: RpcEnvelope {
                                        proto_version: proto_ver,
                                        kind: CMD_EVENTS_SUBSCRIBE,
                                        body_bytes,
                                        ext_bytes: Vec::new(),
                                    },
                                });
                            }
                        }
                    }
                    for ev in backlog {
                        if ev.seq <= last_seq {
                            continue;
                        }
                        let Ok(body_bytes) = serde_json::to_vec(&ev) else {
                            continue;
                        };
                        match push_tx.try_send(OutboundFrame {
                            flags: FrameFlags::empty(),
                            env: RpcEnvelope {
                                proto_version: proto_ver,
                                kind: CMD_EVENTS_SUBSCRIBE,
                                body_bytes,
                                ext_bytes: Vec::new(),
                            },
                        }) {
                            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => last_seq = ev.seq,
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    }
                    loop {
                        if push_tx.is_closed() {
                            break;
                        }
                        tokio::select! {
                            _ = push_shutdown.notified() => break,
                            _ = &mut closed_fut => break,
                            res = rx.recv() => {
                                match res {
                                    Ok(ev) => {
                                        if ev.seq <= last_seq {
                                            continue;
                                        }
                                        if !topic_filter.is_empty()
                                            && !topic_filter.iter().any(|t| t == &ev.topic)
                                        {
                                            continue;
                                        }
                                        let Ok(body_bytes) = serde_json::to_vec(&ev) else {
                                            continue;
                                        };
                                        match push_tx.try_send(OutboundFrame {
                                            flags: FrameFlags::empty(),
                                            env: RpcEnvelope {
                                                proto_version: proto_ver,
                                                kind: CMD_EVENTS_SUBSCRIBE,
                                                body_bytes,
                                                ext_bytes: Vec::new(),
                                            },
                                        }) {
                                            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {
                                                last_seq = ev.seq;
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                                        }
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                }
                            }
                        }
                    }
                });
            }
            CMD_EDITOR_WAIT_EVENT => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_EDITOR_WAIT_EVENT requires Client or Admin plane",
                    )
                    .await;
                    return;
                }
                let req: EditorWaitEventRequest = match serde_json::from_slice(&env.body_bytes) {
                    Ok(r) => r,
                    Err(err) => {
                        send_err(
                            &out_tx,
                            proto_ver,
                            env.kind,
                            orig_req_id,
                            "bad_request",
                            &format!("invalid EditorWaitEventRequest: {err}"),
                        )
                        .await;
                        return;
                    }
                };
                if req.state != "wait" {
                    match runtime.handle_rpc(plane, &env) {
                        Ok((body, is_err)) => {
                            let flags = if is_err {
                                FrameFlags::ERROR
                            } else {
                                FrameFlags::empty()
                            };
                            let resp_env = RpcEnvelope {
                                proto_version: proto_ver,
                                kind: env.kind,
                                body_bytes: body,
                                ext_bytes: encode_opt_req_id(orig_req_id),
                            };
                            let _ = out_tx
                                .send(OutboundFrame {
                                    flags,
                                    env: resp_env,
                                })
                                .await;
                        }
                        Err(err) => {
                            send_err(
                                &out_tx,
                                proto_ver,
                                env.kind,
                                orig_req_id,
                                "daemon_error",
                                &err.to_string(),
                            )
                            .await;
                        }
                    }
                    return;
                }
                let sub = match runtime.subscribe_editor_wait(req.wait_handle_id) {
                    Ok(s) => s,
                    Err(err) => {
                        send_err(
                            &out_tx,
                            proto_ver,
                            env.kind,
                            orig_req_id,
                            "bad_request",
                            &err.to_string(),
                        )
                        .await;
                        return;
                    }
                };
                let wait_id = req.wait_handle_id;
                match sub {
                    crate::EditorWaitSubscription::Settled(code) => {
                        send_json(
                            &out_tx,
                            proto_ver,
                            env.kind,
                            orig_req_id,
                            &EditorWaitEventResponse {
                                wait_handle_id: wait_id,
                                active: false,
                                exit_code: Some(code),
                            },
                        )
                        .await;
                    }
                    crate::EditorWaitSubscription::Pending { mut rx, deadline } => {
                        let wait_tx = out_tx.clone();
                        let wait_rt = Arc::clone(&runtime);
                        let wait_shutdown = Arc::clone(&shutdown_notify);
                        let wait_closed = Arc::clone(&conn_closed);
                        tokio::spawn(async move {
                            let mut current_deadline = deadline.map(tokio::time::Instant::from_std);
                            let exit_code = loop {
                                let closed_fut = wait_closed.notified();
                                let shutdown_fut = wait_shutdown.notified();
                                tokio::pin!(closed_fut, shutdown_fut);
                                if let Some(val) = *rx.borrow() {
                                    break Some(val);
                                }
                                if let Some(dl) = current_deadline {
                                    let sleep_fut = tokio::time::sleep_until(dl);
                                    tokio::pin!(sleep_fut);
                                    tokio::select! {
                                        res = rx.changed() => match res {
                                            Ok(()) => {
                                                if let Some(val) = *rx.borrow() {
                                                    break Some(val);
                                                }
                                            }
                                            Err(_) => break Some(EDITOR_EXIT_CRASHED),
                                        },
                                        _ = &mut sleep_fut => {
                                            if wait_rt.is_editor_wait_attached(wait_id) {
                                                current_deadline = None;
                                            } else {
                                                break wait_rt
                                                    .expire_editor_wait_if_unattached(wait_id)
                                                    .or(Some(EDITOR_EXIT_CRASHED));
                                            }
                                        }
                                        _ = &mut shutdown_fut => break Some(EDITOR_EXIT_CRASHED),
                                        _ = &mut closed_fut => break None,
                                    }
                                } else {
                                    tokio::select! {
                                        res = rx.changed() => match res {
                                            Ok(()) => {
                                                if let Some(val) = *rx.borrow() {
                                                    break Some(val);
                                                }
                                            }
                                            Err(_) => break Some(EDITOR_EXIT_CRASHED),
                                        },
                                        _ = &mut shutdown_fut => break Some(EDITOR_EXIT_CRASHED),
                                        _ = &mut closed_fut => break None,
                                    }
                                }
                            };
                            if let Some(code) = exit_code {
                                send_json(
                                    &wait_tx,
                                    proto_ver,
                                    CMD_EDITOR_WAIT_EVENT,
                                    orig_req_id,
                                    &EditorWaitEventResponse {
                                        wait_handle_id: wait_id,
                                        active: false,
                                        exit_code: Some(code),
                                    },
                                )
                                .await;
                            }
                        });
                    }
                }
            }
            CMD_UI_PRESSURE_SUBSCRIBE => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "CMD_UI_PRESSURE_SUBSCRIBE requires Client or Admin plane",
                    )
                    .await;
                    return;
                }
                let Ok(sub_permit) = swarm_subs.try_acquire_owned() else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "too_many_subscriptions",
                        "per-connection subscription cap reached",
                    )
                    .await;
                    return;
                };
                let (last_ev, mut rx) = runtime.subscribe_ui_pressure();
                send_json(
                    &out_tx,
                    proto_ver,
                    env.kind,
                    orig_req_id,
                    &serde_json::json!({ "subscribed": true }),
                )
                .await;

                let push_tx = out_tx.clone();
                let push_shutdown = Arc::clone(&shutdown_notify);
                let push_conn_closed = Arc::clone(&conn_closed);
                let push_dropped = Arc::clone(&runtime.ui_pressure_dropped_total);
                tokio::spawn(async move {
                    let _sub_permit = sub_permit;
                    let closed_fut = push_conn_closed.notified();
                    tokio::pin!(closed_fut);
                    if push_tx.is_closed() {
                        return;
                    }
                    let mut last_seq = 0u64;
                    if let Some(ev) = last_ev
                        && let Ok(body_bytes) = serde_json::to_vec(&ev)
                    {
                        match push_tx.try_send(OutboundFrame {
                            flags: FrameFlags::empty(),
                            env: RpcEnvelope {
                                proto_version: proto_ver,
                                kind: CMD_UI_PRESSURE_PUSH,
                                body_bytes,
                                ext_bytes: Vec::new(),
                            },
                        }) {
                            Ok(()) => last_seq = ev.seq,
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                push_dropped.fetch_add(1, Ordering::Relaxed);
                                last_seq = ev.seq;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    }
                    loop {
                        if push_tx.is_closed() {
                            break;
                        }
                        tokio::select! {
                            _ = push_shutdown.notified() => break,
                            _ = &mut closed_fut => break,
                            res = rx.recv() => {
                                match res {
                                    Ok(ev) => {
                                        if ev.seq <= last_seq {
                                            continue;
                                        }
                                        let Ok(body_bytes) = serde_json::to_vec(&ev) else {
                                            continue;
                                        };
                                        match push_tx.try_send(OutboundFrame {
                                            flags: FrameFlags::empty(),
                                            env: RpcEnvelope {
                                                proto_version: proto_ver,
                                                kind: CMD_UI_PRESSURE_PUSH,
                                                body_bytes,
                                                ext_bytes: Vec::new(),
                                            },
                                        }) {
                                            Ok(()) => last_seq = ev.seq,
                                            Err(mpsc::error::TrySendError::Full(_)) => {
                                                push_dropped.fetch_add(1, Ordering::Relaxed);
                                                last_seq = ev.seq;
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                                        }
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                        push_dropped.fetch_add(skipped, Ordering::Relaxed);
                                        continue;
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                }
                            }
                        }
                    }
                });
            }
            SWARM_EVENT_SUBSCRIBE => {
                if !matches!(plane, SocketPlane::Client | SocketPlane::Admin) {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "unauthorized_plane",
                        "SWARM_EVENT_SUBSCRIBE requires Client or Admin plane",
                    )
                    .await;
                    return;
                }
                let req = if env.body_bytes.is_empty() {
                    SwarmEventSubscribeRequest::default()
                } else {
                    match serde_json::from_slice::<SwarmEventSubscribeRequest>(&env.body_bytes) {
                        Ok(r) => r,
                        Err(err) => {
                            send_err(
                                &out_tx,
                                proto_ver,
                                env.kind,
                                orig_req_id,
                                "bad_request",
                                &format!("invalid SwarmEventSubscribeRequest: {err}"),
                            )
                            .await;
                            return;
                        }
                    }
                };
                let Ok(sub_permit) = swarm_subs.try_acquire_owned() else {
                    send_err(
                        &out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "too_many_subscriptions",
                        "per-connection swarm subscription cap reached",
                    )
                    .await;
                    return;
                };
                let (recent, mut rx) = runtime.subscribe_swarm_events();
                send_json(
                    &out_tx,
                    proto_ver,
                    env.kind,
                    orig_req_id,
                    &serde_json::json!({ "subscribed": true }),
                )
                .await;

                let push_tx = out_tx.clone();
                let push_shutdown = Arc::clone(&shutdown_notify);
                let push_conn_closed = Arc::clone(&conn_closed);
                tokio::spawn(async move {
                    let _sub_permit = sub_permit;
                    let closed_fut = push_conn_closed.notified();
                    tokio::pin!(closed_fut);
                    if push_tx.is_closed() {
                        return;
                    }
                    let mut last_seq = 0u64;
                    let mut sent = 0u32;
                    for ev in recent {
                        if let Some(filter) = req.run_id
                            && ev.run_id != filter
                        {
                            continue;
                        }
                        if ev.seq <= last_seq {
                            continue;
                        }
                        let Ok(body_bytes) = serde_json::to_vec(&ev) else {
                            continue;
                        };
                        match push_tx.try_send(OutboundFrame {
                            flags: FrameFlags::empty(),
                            env: RpcEnvelope {
                                proto_version: proto_ver,
                                kind: SWARM_EVENT_PUSH,
                                body_bytes,
                                ext_bytes: Vec::new(),
                            },
                        }) {
                            Ok(()) => {
                                last_seq = ev.seq;
                                sent = sent.saturating_add(1);
                                if req.max_events > 0 && sent >= req.max_events {
                                    return;
                                }
                            }
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                // K-INV-16 lossy backpressure on slow UI subscribers.
                                last_seq = ev.seq;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    }
                    loop {
                        if push_tx.is_closed() {
                            break;
                        }
                        tokio::select! {
                            _ = push_shutdown.notified() => break,
                            _ = &mut closed_fut => break,
                            res = rx.recv() => {
                                match res {
                                    Ok(ev) => {
                                        if let Some(filter) = req.run_id
                                            && ev.run_id != filter
                                        {
                                            continue;
                                        }
                                        if ev.seq <= last_seq {
                                            continue;
                                        }
                                        let Ok(body_bytes) = serde_json::to_vec(&ev) else {
                                            continue;
                                        };
                                        match push_tx.try_send(OutboundFrame {
                                            flags: FrameFlags::empty(),
                                            env: RpcEnvelope {
                                                proto_version: proto_ver,
                                                kind: SWARM_EVENT_PUSH,
                                                body_bytes,
                                                ext_bytes: Vec::new(),
                                            },
                                        }) {
                                            Ok(()) => {
                                                last_seq = ev.seq;
                                                sent = sent.saturating_add(1);
                                                if req.max_events > 0 && sent >= req.max_events {
                                                    break;
                                                }
                                            }
                                            Err(mpsc::error::TrySendError::Full(_)) => {
                                                last_seq = ev.seq;
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                                        }
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                }
                            }
                        }
                    }
                });
            }
            _ => {
                run_sync_rpc(
                    plane,
                    proto_ver,
                    env,
                    orig_req_id,
                    &out_tx,
                    &runtime,
                    &shutdown_notify,
                    &negotiated_ext_caps,
                )
                .await;
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_sync_rpc(
    plane: SocketPlane,
    proto_ver: ProtoVersion,
    env: RpcEnvelope,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    runtime: &Arc<DaemonRuntime>,
    shutdown_notify: &Arc<Notify>,
    negotiated_ext_caps: &Arc<Vec<String>>,
) {
    let kind = env.kind;
    if matches!(plane, SocketPlane::Client | SocketPlane::Admin)
        && let Err(err) =
            crate::identity::validate_identity_ctx_tlv(&runtime.config.state_dir, &env.ext_bytes)
    {
        send_err(
            out_tx,
            proto_ver,
            kind,
            orig_req_id,
            "bad_request",
            &err.to_string(),
        )
        .await;
        return;
    }
    let lane = Lane::for_kind(kind);
    let Ok(permit) = Arc::clone(runtime.rpc_lanes.semaphore(lane))
        .acquire_owned()
        .await
    else {
        runtime.rpc_lanes.record_drop(lane);
        send_err(
            out_tx,
            proto_ver,
            kind,
            orig_req_id,
            "rpc_error",
            "daemon is shutting down",
        )
        .await;
        return;
    };
    let handler_rt = Arc::clone(runtime);
    let handler_caps = Arc::clone(negotiated_ext_caps);
    // The permit lives in the closure so a cancelled caller cannot release the lane early.
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if kind == srx_proto::CMD_VIEWPORT_FRAME_PULL {
            if plane == SocketPlane::Worker {
                return Err(DaemonError::UnauthorizedPlane(kind));
            }
            let req: srx_proto::ViewportFramePullReq = serde_json::from_slice(&env.body_bytes)
                .map_err(|e| DaemonError::BadRequest(format!("invalid viewport pull JSON: {e}")))?;
            let mut resp = handler_rt.handle_viewport_frame_pull_raw(&req)?;
            let png_opt = resp.png_bytes.take();
            let body_bytes = serde_json::to_vec(&resp)
                .map_err(|e| DaemonError::Io(format!("encode viewport pull JSON: {e}")))?;
            let mut ext_entries = Vec::new();
            if let Some(id) = orig_req_id {
                ext_entries.push(srx_proto::ExtTlvEntry {
                    tag: srx_proto::EXT_TAG_REQ_ID,
                    flags: 0,
                    value: id.to_le_bytes().to_vec(),
                });
            }
            if let Some(png) = png_opt
                && png.len() <= 2 * 1024 * 1024
            {
                ext_entries.push(srx_proto::ExtTlvEntry {
                    tag: srx_proto::EXT_TAG_VIEWPORT_PNG,
                    flags: 0,
                    value: png,
                });
            }
            let ext_bytes = if ext_entries.is_empty() {
                Vec::new()
            } else {
                srx_proto::encode_ext_tlv(&ext_entries)
                    .unwrap_or_else(|_| encode_opt_req_id(orig_req_id))
            };
            let flags = if body_bytes
                .len()
                .saturating_add(ext_bytes.len())
                .saturating_add(64)
                > srx_proto::INLINE_PAYLOAD_CAP
            {
                FrameFlags::RESPONSE | FrameFlags::SHM_REF
            } else {
                FrameFlags::RESPONSE
            };
            return Ok((body_bytes, ext_bytes, flags, false));
        }
        handler_rt
            .handle_rpc_with_caps(plane, &env, &handler_caps)
            .map(|(body_bytes, should_stop)| {
                (
                    body_bytes,
                    encode_opt_req_id(orig_req_id),
                    FrameFlags::RESPONSE,
                    should_stop,
                )
            })
    })
    .await
    .unwrap_or_else(|_| Err(DaemonError::Io("rpc handler panicked".to_owned())));
    match res {
        Ok((body_bytes, ext_bytes, flags, should_stop)) => {
            let _ = out_tx
                .send(OutboundFrame {
                    flags,
                    env: RpcEnvelope {
                        proto_version: proto_ver,
                        kind,
                        body_bytes,
                        ext_bytes,
                    },
                })
                .await;
            if should_stop {
                crate::log_daemon_event(
                    &runtime.config.state_dir,
                    "srxd stop reason=client-request",
                );
                shutdown_notify.notify_waiters();
            }
        }
        Err(err) => {
            let code = match err {
                DaemonError::UnauthorizedPlane(_) => "unauthorized_plane",
                DaemonError::BadRequest(_) => "bad_request",
                DaemonError::ReviewQueuePaused { .. } => "review_queue_paused",
                _ => "rpc_error",
            };
            send_err(out_tx, proto_ver, kind, orig_req_id, code, &err.to_string()).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_llm_register(
    conn_id: u64,
    peer_pid: Option<u32>,
    proto_ver: ProtoVersion,
    kind: u16,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    runtime: &Arc<DaemonRuntime>,
    relay: &Arc<RelayState>,
) {
    let spawn_state = runtime.llm_serve_spawn();
    let waited = tokio::time::timeout(LLM_SERVE_REGISTER_TIMEOUT, async {
        loop {
            let notified = spawn_state.2.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !spawn_state.1.load(Ordering::Acquire) {
                break;
            }
            notified.await;
        }
    })
    .await;
    if waited.is_err() {
        send_err(
            out_tx,
            proto_ver,
            kind,
            orig_req_id,
            "rpc_error",
            "timed out waiting for srx-llm serve spawn",
        )
        .await;
        return;
    }
    let expected = spawn_state.0.load(Ordering::Acquire);
    if expected == 0 || peer_pid != Some(expected) {
        send_err(
            out_tx,
            proto_ver,
            kind,
            orig_req_id,
            "unauthorized_plane",
            "peer PID does not match spawned srx-llm serve",
        )
        .await;
        return;
    }

    let waiters = {
        let Ok(mut guard) = relay.maps.lock() else {
            return;
        };
        if guard.llm_serve_conn_id.is_some() {
            None
        } else {
            guard.llm_serve_conn_id = Some(conn_id);
            guard.llm_serve_tx = Some(out_tx.clone());
            Some(std::mem::take(&mut guard.spawn_waiters))
        }
    };
    let Some(waiters) = waiters else {
        send_err(
            out_tx,
            proto_ver,
            kind,
            orig_req_id,
            "bad_request",
            "srx-llm serve already registered",
        )
        .await;
        return;
    };
    let _ = runtime
        .sup_handle()
        .tx
        .send(SupCmd::SetLlmServeWriter { tx: out_tx.clone() })
        .await;
    for w in waiters {
        let _ = w.send(Ok(()));
    }
    send_json(
        out_tx,
        proto_ver,
        kind,
        orig_req_id,
        &serde_json::json!({ "ok": true }),
    )
    .await;
}

async fn ensure_llm_serve_registered(
    runtime: &Arc<DaemonRuntime>,
    relay: &Arc<RelayState>,
) -> Result<mpsc::Sender<OutboundFrame>, String> {
    let (existing_tx, should_spawn, wait_rx) = {
        let mut guard = relay
            .maps
            .lock()
            .map_err(|_| "relay lock poisoned".to_owned())?;
        if let Some(tx) = &guard.llm_serve_tx {
            return Ok(tx.clone());
        }
        if guard.spawn_waiters.len() >= MAX_SPAWN_WAITERS {
            return Err("too many concurrent srx-llm serve spawn waiters".to_owned());
        }
        let first = guard.spawn_waiters.is_empty();
        let (wtx, wrx) = oneshot::channel();
        guard.spawn_waiters.push(wtx);
        (None::<mpsc::Sender<OutboundFrame>>, first, wrx)
    };
    let _ = existing_tx;

    if should_spawn {
        let (stx, srx) = oneshot::channel();
        if runtime
            .sup_handle()
            .tx
            .send(SupCmd::SpawnLlmServe { reply: stx })
            .await
            .is_err()
        {
            fail_spawn_waiters(relay, "supervisor unavailable");
            return Err("supervisor unavailable".to_owned());
        }
        if let Ok(Err(err)) = srx.await {
            fail_spawn_waiters(relay, &err);
            return Err(err);
        }
    }

    match tokio::time::timeout(LLM_SERVE_REGISTER_TIMEOUT, wait_rx).await {
        Ok(Ok(Ok(()))) => relay
            .llm_serve_tx()
            .ok_or_else(|| "srx-llm serve disconnected".to_owned()),
        Ok(Ok(Err(err))) => Err(err),
        _ => {
            let (stx, srx) = oneshot::channel();
            let _ = runtime
                .sup_handle()
                .tx
                .send(SupCmd::StopWorker {
                    worker_id: WORKER_ID_LLM_SERVE,
                    grace_ms: 500,
                    reply: stx,
                })
                .await;
            let _ = srx.await;
            runtime.llm_serve_spawn().0.store(0, Ordering::Release);
            fail_spawn_waiters(relay, "srx-llm serve registration timeout");
            Err("srx-llm serve registration timeout".to_owned())
        }
    }
}

fn fail_spawn_waiters(relay: &RelayState, msg: &str) {
    let waiters = match relay.maps.lock() {
        Ok(mut guard) => std::mem::take(&mut guard.spawn_waiters),
        Err(_) => Vec::new(),
    };
    for w in waiters {
        let _ = w.send(Err(msg.to_owned()));
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_llm_infer(
    conn_id: u64,
    proto_ver: ProtoVersion,
    env: RpcEnvelope,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    runtime: &Arc<DaemonRuntime>,
    relay: &Arc<RelayState>,
) {
    let Ok(mut req) = serde_json::from_slice::<LlmInferRequest>(&env.body_bytes) else {
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "bad_request",
            "invalid LlmInferRequest",
        )
        .await;
        return;
    };
    if orig_req_id != Some(req.req_id) {
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "bad_request",
            "EXT_TAG_REQ_ID must match LlmInferRequest.req_id",
        )
        .await;
        return;
    }
    if (req.egress_tier as u8) > (runtime.axes.egress as u8) {
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "airgap_blocked",
            "request egress_tier exceeds daemon policy",
        )
        .await;
        return;
    }
    let serve_tx = match ensure_llm_serve_registered(runtime, relay).await {
        Ok(tx) => tx,
        Err(msg) => {
            send_err(
                out_tx,
                proto_ver,
                env.kind,
                orig_req_id,
                "llm_unavailable",
                &msg,
            )
            .await;
            return;
        }
    };

    let relay_id = relay.alloc_relay_id();
    let orig_id = req.req_id;
    let inserted = {
        let Ok(mut guard) = relay.maps.lock() else {
            return;
        };
        if guard.forward_map.len() >= MAX_PENDING_RELAYS {
            None
        } else if let std::collections::hash_map::Entry::Vacant(e) =
            guard.reverse_map.entry((conn_id, orig_id))
        {
            e.insert(relay_id);
            guard.forward_map.insert(
                relay_id,
                ForwardEntry {
                    caller_tx: out_tx.clone(),
                    conn_id,
                    orig_req_id: Some(orig_id),
                    kind: env.kind,
                    pending: PendingReply::Direct,
                },
            );
            Some(true)
        } else {
            Some(false)
        }
    };
    match inserted {
        None => {
            send_err(
                out_tx,
                proto_ver,
                env.kind,
                orig_req_id,
                "overloaded",
                "too many in-flight relayed RPCs",
            )
            .await;
            return;
        }
        Some(false) => {
            send_err(
                out_tx,
                proto_ver,
                env.kind,
                orig_req_id,
                "bad_request",
                "duplicate in-flight req_id",
            )
            .await;
            return;
        }
        Some(true) => {}
    }

    req.req_id = relay_id;
    let Ok(body_bytes) = serde_json::to_vec(&req) else {
        evict_relay(relay, relay_id);
        return;
    };
    let fwd = RpcEnvelope {
        proto_version: proto_ver,
        kind: env.kind,
        body_bytes,
        ext_bytes: encode_opt_req_id(Some(relay_id)),
    };
    if serve_tx
        .send(OutboundFrame {
            flags: FrameFlags::empty(),
            env: fwd,
        })
        .await
        .is_err()
    {
        evict_relay(relay, relay_id);
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "llm_unavailable",
            "failed to forward to srx-llm serve",
        )
        .await;
    }
}

async fn handle_llm_cancel(
    conn_id: u64,
    proto_ver: ProtoVersion,
    env: RpcEnvelope,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    relay: &Arc<RelayState>,
) {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CancelReq {
        req_id: u64,
    }
    let Ok(req) = serde_json::from_slice::<CancelReq>(&env.body_bytes) else {
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "bad_request",
            "invalid cancel payload",
        )
        .await;
        return;
    };
    let (stream_relay_id, serve_tx) = {
        let Ok(guard) = relay.maps.lock() else {
            return;
        };
        (
            guard.reverse_map.get(&(conn_id, req.req_id)).copied(),
            guard.llm_serve_tx.clone(),
        )
    };
    let (Some(stream_relay_id), Some(serve_tx)) = (stream_relay_id, serve_tx) else {
        send_json(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            &serde_json::json!({ "cancelled": false }),
        )
        .await;
        return;
    };
    let cancel_relay_id = relay.alloc_relay_id();
    let inserted = match relay.maps.lock() {
        Ok(mut guard) => try_insert_forward(
            &mut guard,
            cancel_relay_id,
            ForwardEntry {
                caller_tx: out_tx.clone(),
                conn_id,
                orig_req_id,
                kind: env.kind,
                pending: PendingReply::Direct,
            },
        ),
        Err(_) => return,
    };
    if !inserted {
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "overloaded",
            "too many in-flight relayed RPCs",
        )
        .await;
        return;
    }
    let body_bytes =
        serde_json::to_vec(&serde_json::json!({ "req_id": stream_relay_id })).unwrap_or_default();
    if serve_tx
        .send(OutboundFrame {
            flags: FrameFlags::empty(),
            env: RpcEnvelope {
                proto_version: proto_ver,
                kind: CMD_LLM_CANCEL,
                body_bytes,
                ext_bytes: encode_opt_req_id(Some(cancel_relay_id)),
            },
        })
        .await
        .is_err()
    {
        evict_relay(relay, cancel_relay_id);
        send_json(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            &serde_json::json!({ "cancelled": false }),
        )
        .await;
    }
}

async fn handle_llm_status(
    conn_id: u64,
    proto_ver: ProtoVersion,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    runtime: &Arc<DaemonRuntime>,
    relay: &Arc<RelayState>,
) {
    if let Some(serve_tx) = relay.llm_serve_tx() {
        let relay_id = relay.alloc_relay_id();
        let inserted = relay.maps.lock().ok().is_some_and(|mut guard| {
            try_insert_forward(
                &mut guard,
                relay_id,
                ForwardEntry {
                    caller_tx: out_tx.clone(),
                    conn_id,
                    orig_req_id,
                    kind: CMD_LLM_STATUS,
                    pending: PendingReply::Status,
                },
            )
        });
        if inserted {
            if serve_tx
                .send(OutboundFrame {
                    flags: FrameFlags::empty(),
                    env: RpcEnvelope {
                        proto_version: proto_ver,
                        kind: CMD_LLM_STATUS,
                        body_bytes: b"{}".to_vec(),
                        ext_bytes: encode_opt_req_id(Some(relay_id)),
                    },
                })
                .await
                .is_ok()
            {
                return;
            }
            evict_relay(relay, relay_id);
        }
    }
    let cfg = runtime.llm_config_snapshot();
    let offline = LlmStatusResponse {
        mode: match cfg.engine {
            LlmEngineMode::Interop => "interop".to_owned(),
            LlmEngineMode::LocalInfer => "local_infer".to_owned(),
        },
        local_infer: false,
        active_engine: None,
        resident_model_sha256: None,
        pressure_level: runtime.current_pressure(),
        active_grants: runtime.active_grants_count(),
        active_device: None,
        kv_backend: None,
        kv_quant: None,
        kv_cache_bytes: None,
    };
    send_json(out_tx, proto_ver, CMD_LLM_STATUS, orig_req_id, &offline).await;
}

async fn handle_llm_doctor_local(
    conn_id: u64,
    proto_ver: ProtoVersion,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    runtime: &Arc<DaemonRuntime>,
    relay: &Arc<RelayState>,
) {
    let serve_tx = match ensure_llm_serve_registered(runtime, relay).await {
        Ok(tx) => tx,
        Err(_) => {
            let (total_mib, available_mib) = runtime.host_memory_mib();
            let offline = DoctorLocalResponse {
                total_mib,
                available_mib,
                discovered_engines: Vec::new(),
                cas_model_count: 0,
            };
            send_json(
                out_tx,
                proto_ver,
                CMD_LLM_DOCTOR_LOCAL,
                orig_req_id,
                &offline,
            )
            .await;
            return;
        }
    };
    let relay_id = relay.alloc_relay_id();
    let inserted = relay.maps.lock().ok().is_some_and(|mut guard| {
        try_insert_forward(
            &mut guard,
            relay_id,
            ForwardEntry {
                caller_tx: out_tx.clone(),
                conn_id,
                orig_req_id,
                kind: CMD_LLM_DOCTOR_LOCAL,
                pending: PendingReply::DoctorLocal,
            },
        )
    });
    if inserted
        && serve_tx
            .send(OutboundFrame {
                flags: FrameFlags::empty(),
                env: RpcEnvelope {
                    proto_version: proto_ver,
                    kind: CMD_LLM_DOCTOR_LOCAL,
                    body_bytes: b"{}".to_vec(),
                    ext_bytes: encode_opt_req_id(Some(relay_id)),
                },
            })
            .await
            .is_ok()
    {
        return;
    }
    if inserted {
        evict_relay(relay, relay_id);
    }
    {
        let (total_mib, available_mib) = runtime.host_memory_mib();
        let offline = DoctorLocalResponse {
            total_mib,
            available_mib,
            discovered_engines: Vec::new(),
            cas_model_count: 0,
        };
        send_json(
            out_tx,
            proto_ver,
            CMD_LLM_DOCTOR_LOCAL,
            orig_req_id,
            &offline,
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_forward_simple(
    conn_id: u64,
    proto_ver: ProtoVersion,
    env: RpcEnvelope,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    runtime: &Arc<DaemonRuntime>,
    relay: &Arc<RelayState>,
) {
    let serve_tx = match ensure_llm_serve_registered(runtime, relay).await {
        Ok(tx) => tx,
        Err(msg) => {
            send_err(
                out_tx,
                proto_ver,
                env.kind,
                orig_req_id,
                "llm_unavailable",
                &msg,
            )
            .await;
            return;
        }
    };
    let relay_id = relay.alloc_relay_id();
    let inserted = match relay.maps.lock() {
        Ok(mut guard) => try_insert_forward(
            &mut guard,
            relay_id,
            ForwardEntry {
                caller_tx: out_tx.clone(),
                conn_id,
                orig_req_id,
                kind: env.kind,
                pending: PendingReply::Direct,
            },
        ),
        Err(_) => return,
    };
    if !inserted {
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "overloaded",
            "too many in-flight relayed RPCs",
        )
        .await;
        return;
    }
    let fwd = RpcEnvelope {
        proto_version: proto_ver,
        kind: env.kind,
        body_bytes: env.body_bytes,
        ext_bytes: encode_opt_req_id(Some(relay_id)),
    };
    if serve_tx
        .send(OutboundFrame {
            flags: FrameFlags::empty(),
            env: fwd,
        })
        .await
        .is_err()
    {
        evict_relay(relay, relay_id);
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "llm_unavailable",
            "failed to forward to srx-llm serve",
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_reset_quarantine(
    conn_id: u64,
    proto_ver: ProtoVersion,
    env: RpcEnvelope,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    runtime: &Arc<DaemonRuntime>,
    relay: &Arc<RelayState>,
) {
    let Ok(req) = serde_json::from_slice::<ResetQuarantineRequest>(&env.body_bytes) else {
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "bad_request",
            "invalid ResetQuarantineRequest",
        )
        .await;
        return;
    };
    if req.worker_id.is_none() && req.account_id.is_none() {
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "bad_request",
            "worker_id or account_id required",
        )
        .await;
        return;
    }
    let (worker_reset, account_reset) = match runtime.reset_quarantine_db(&req) {
        Ok(pair) => pair,
        Err(err) => {
            send_err(
                out_tx,
                proto_ver,
                env.kind,
                orig_req_id,
                "rpc_error",
                &err.to_string(),
            )
            .await;
            return;
        }
    };
    let db_reset = worker_reset || account_reset;
    let should_forward =
        req.account_id.is_some() || req.worker_id == Some(srx_proto::WORKER_ID_LLM_LOCAL_BYTES);
    if should_forward && let Some(serve_tx) = relay.llm_serve_tx() {
        let relay_id = relay.alloc_relay_id();
        let inserted = relay.maps.lock().ok().is_some_and(|mut guard| {
            try_insert_forward(
                &mut guard,
                relay_id,
                ForwardEntry {
                    caller_tx: out_tx.clone(),
                    conn_id,
                    orig_req_id,
                    kind: env.kind,
                    pending: PendingReply::ResetQuarantine { db_reset },
                },
            )
        });
        if !inserted {
            send_err(
                out_tx,
                proto_ver,
                env.kind,
                orig_req_id,
                "overloaded",
                "too many in-flight relayed RPCs",
            )
            .await;
            return;
        }
        if serve_tx
            .send(OutboundFrame {
                flags: FrameFlags::empty(),
                env: RpcEnvelope {
                    proto_version: proto_ver,
                    kind: env.kind,
                    body_bytes: env.body_bytes,
                    ext_bytes: encode_opt_req_id(Some(relay_id)),
                },
            })
            .await
            .is_ok()
        {
            return;
        }
        evict_relay(relay, relay_id);
    }
    send_json(
        out_tx,
        proto_ver,
        env.kind,
        orig_req_id,
        &serde_json::json!({ "reset": db_reset }),
    )
    .await;
}

async fn handle_rollback(
    proto_ver: ProtoVersion,
    env: RpcEnvelope,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    runtime: &Arc<DaemonRuntime>,
) {
    let Ok(req) = serde_json::from_slice::<RollbackRequest>(&env.body_bytes) else {
        send_err(
            out_tx,
            proto_ver,
            env.kind,
            orig_req_id,
            "bad_request",
            "invalid RollbackRequest",
        )
        .await;
        return;
    };
    for wid in [
        WORKER_ID_LLM_SERVE,
        WORKER_ID_LLAMA_SERVER,
        WORKER_ID_LLM_LOCAL,
    ] {
        let (rtx, rrx) = oneshot::channel();
        let _ = runtime
            .sup_handle()
            .tx
            .send(SupCmd::StopWorker {
                worker_id: wid,
                grace_ms: 2000,
                reply: rtx,
            })
            .await;
        let _ = rrx.await;
    }
    runtime.release_active_llm_grants();
    match runtime.apply_rollback_config(req.target) {
        Ok(active_engine) => {
            send_json(
                out_tx,
                proto_ver,
                env.kind,
                orig_req_id,
                &serde_json::json!({ "active_engine": active_engine }),
            )
            .await;
        }
        Err(err) => {
            send_err(
                out_tx,
                proto_ver,
                env.kind,
                orig_req_id,
                "rpc_error",
                &err.to_string(),
            )
            .await;
        }
    }
}

async fn handle_sup_rpc(
    proto_ver: ProtoVersion,
    env: RpcEnvelope,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    runtime: &Arc<DaemonRuntime>,
) {
    match env.kind {
        CMD_SUP_SPAWN_LLAMA => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Req {
                model_path: String,
            }
            let Ok(req) = serde_json::from_slice::<Req>(&env.body_bytes) else {
                send_err(
                    out_tx,
                    proto_ver,
                    env.kind,
                    orig_req_id,
                    "bad_request",
                    "invalid spawn llama req",
                )
                .await;
                return;
            };
            let (rtx, rrx) = oneshot::channel();
            let _ = runtime
                .sup_handle()
                .tx
                .send(SupCmd::SpawnLlama {
                    model_path: req.model_path,
                    reply: rtx,
                })
                .await;
            match rrx.await {
                Ok(Ok(resp)) => send_json(out_tx, proto_ver, env.kind, orig_req_id, &resp).await,
                Ok(Err(msg)) => {
                    send_err(
                        out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "spawn_failed",
                        &msg,
                    )
                    .await
                }
                Err(_) => {
                    send_err(
                        out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "spawn_failed",
                        "supervisor dropped",
                    )
                    .await
                }
            }
        }
        CMD_SUP_STOP_WORKER => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Req {
                worker_id: [u8; 16],
                grace_ms: u64,
            }
            let Ok(req) = serde_json::from_slice::<Req>(&env.body_bytes) else {
                send_err(
                    out_tx,
                    proto_ver,
                    env.kind,
                    orig_req_id,
                    "bad_request",
                    "invalid stop worker req",
                )
                .await;
                return;
            };
            let (rtx, rrx) = oneshot::channel();
            let _ = runtime
                .sup_handle()
                .tx
                .send(SupCmd::StopWorker {
                    worker_id: WorkerId(uuid::Uuid::from_bytes(req.worker_id)),
                    grace_ms: req.grace_ms,
                    reply: rtx,
                })
                .await;
            let stopped = rrx.await.unwrap_or(false);
            send_json(
                out_tx,
                proto_ver,
                env.kind,
                orig_req_id,
                &serde_json::json!({ "stopped": stopped }),
            )
            .await;
        }
        CMD_SUP_VERIFY_PORT => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Req {
                port: u16,
            }
            let Ok(req) = serde_json::from_slice::<Req>(&env.body_bytes) else {
                send_err(
                    out_tx,
                    proto_ver,
                    env.kind,
                    orig_req_id,
                    "bad_request",
                    "invalid verify port req",
                )
                .await;
                return;
            };
            let (rtx, rrx) = oneshot::channel();
            let _ = runtime
                .sup_handle()
                .tx
                .send(SupCmd::VerifyPortBinary {
                    port: req.port,
                    reply: rtx,
                })
                .await;
            let exe_path = rrx.await.ok().flatten();
            send_json(
                out_tx,
                proto_ver,
                env.kind,
                orig_req_id,
                &serde_json::json!({ "exe_path": exe_path }),
            )
            .await;
        }
        CMD_SUP_SPAWN_LOCAL => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Req {
                model_path: String,
            }
            let Ok(req) = serde_json::from_slice::<Req>(&env.body_bytes) else {
                send_err(
                    out_tx,
                    proto_ver,
                    env.kind,
                    orig_req_id,
                    "bad_request",
                    "invalid spawn local req",
                )
                .await;
                return;
            };
            let (rtx, rrx) = oneshot::channel();
            let _ = runtime
                .sup_handle()
                .tx
                .send(SupCmd::SpawnLlmLocal {
                    model_path: req.model_path,
                    reply: rtx,
                })
                .await;
            match rrx.await {
                Ok(Ok(())) => {
                    send_json(
                        out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        &serde_json::json!({ "ok": true }),
                    )
                    .await
                }
                Ok(Err((code, msg))) => {
                    send_err(out_tx, proto_ver, env.kind, orig_req_id, &code, &msg).await
                }
                Err(_) => {
                    send_err(
                        out_tx,
                        proto_ver,
                        env.kind,
                        orig_req_id,
                        "spawn_failed",
                        "supervisor dropped",
                    )
                    .await
                }
            }
        }
        _ => {}
    }
}

async fn handle_llm_serve_reply(
    proto_ver: ProtoVersion,
    flags: FrameFlags,
    mut env: RpcEnvelope,
    runtime: &Arc<DaemonRuntime>,
    relay: &Arc<RelayState>,
    permit: OwnedSemaphorePermit,
) {
    let Some(relay_id) = extract_req_id(&env.ext_bytes) else {
        return;
    };
    let is_error = flags.contains(FrameFlags::ERROR);
    let mut done_streaming = true;
    let entry_opt = {
        let Ok(mut guard) = relay.maps.lock() else {
            return;
        };
        if env.kind == CMD_LLM_INFER && !is_error {
            done_streaming = serde_json::from_slice::<LlmInferChunk>(&env.body_bytes)
                .map(|c| c.chunk.done)
                .unwrap_or(true);
        }
        if done_streaming || is_error {
            let entry = guard.forward_map.remove(&relay_id);
            if let Some(ref e) = entry
                && e.kind == CMD_LLM_INFER
                && let Some(orig) = e.orig_req_id
            {
                guard.reverse_map.remove(&(e.conn_id, orig));
            }
            entry
        } else {
            guard.forward_map.get(&relay_id).map(|e| ForwardEntry {
                caller_tx: e.caller_tx.clone(),
                conn_id: e.conn_id,
                orig_req_id: e.orig_req_id,
                kind: e.kind,
                pending: PendingReply::Direct,
            })
        }
    };
    let Some(entry) = entry_opt else {
        return;
    };

    if !is_error {
        match entry.pending {
            PendingReply::Direct => {
                if env.kind == CMD_LLM_INFER
                    && let Some(orig) = entry.orig_req_id
                    && let Ok(mut chunk) = serde_json::from_slice::<LlmInferChunk>(&env.body_bytes)
                {
                    chunk.req_id = orig;
                    if let Ok(bytes) = serde_json::to_vec(&chunk) {
                        env.body_bytes = bytes;
                    }
                }
            }
            PendingReply::Status => {
                if let Ok(mut status) = serde_json::from_slice::<LlmStatusResponse>(&env.body_bytes)
                {
                    status.pressure_level = runtime.current_pressure();
                    status.active_grants = runtime.active_grants_count();
                    if let Ok(bytes) = serde_json::to_vec(&status) {
                        env.body_bytes = bytes;
                    }
                }
            }
            PendingReply::DoctorLocal => {
                if let Ok(mut doc) = serde_json::from_slice::<DoctorLocalResponse>(&env.body_bytes)
                {
                    let (total_mib, available_mib) = runtime.host_memory_mib();
                    doc.total_mib = total_mib;
                    doc.available_mib = available_mib;
                    if let Ok(bytes) = serde_json::to_vec(&doc) {
                        env.body_bytes = bytes;
                    }
                }
            }
            PendingReply::ResetQuarantine { db_reset } => {
                #[derive(Deserialize)]
                struct ResetResp {
                    reset: bool,
                }
                let live_reset = serde_json::from_slice::<ResetResp>(&env.body_bytes)
                    .map(|r| r.reset)
                    .unwrap_or(false);
                if let Ok(bytes) =
                    serde_json::to_vec(&serde_json::json!({ "reset": db_reset || live_reset }))
                {
                    env.body_bytes = bytes;
                }
            }
        }
    }

    env.proto_version = proto_ver;
    env.ext_bytes = encode_opt_req_id(entry.orig_req_id);
    let frame = match entry.caller_tx.try_send(OutboundFrame { flags, env }) {
        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return,
        Err(mpsc::error::TrySendError::Full(frame)) => frame,
    };
    // The caller does not drain its channel. Give back the shared srx-llm connection permit
    // before any wait, so one slow caller cannot block replies for other callers.
    drop(permit);
    let delivered = match ParkedReply::enter(relay, entry.conn_id) {
        Some(_parked) => {
            tokio::time::timeout(RELAY_REPLY_SEND_TIMEOUT, entry.caller_tx.send(frame))
                .await
                .is_ok_and(|sent| sent.is_ok())
        }
        None => false,
    };
    if !delivered && !done_streaming && !is_error {
        cancel_stalled_stream(relay, relay_id).await;
    }
}

/// Counts one relayed reply that waits for room in a caller's out channel.
struct ParkedReply<'a> {
    relay: &'a RelayState,
    conn_id: u64,
}

impl<'a> ParkedReply<'a> {
    fn enter(relay: &'a RelayState, conn_id: u64) -> Option<Self> {
        let mut guard = relay.maps.lock().ok()?;
        let count = guard.parked_replies.entry(conn_id).or_insert(0);
        if *count >= MAX_PARKED_REPLIES_PER_CALLER {
            return None;
        }
        *count += 1;
        Some(Self { relay, conn_id })
    }
}

impl Drop for ParkedReply<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.relay.maps.lock()
            && let std::collections::hash_map::Entry::Occupied(mut e) =
                guard.parked_replies.entry(self.conn_id)
        {
            *e.get_mut() = e.get().saturating_sub(1);
            if *e.get() == 0 {
                e.remove();
            }
        }
    }
}

/// Drops the relay entry of a stream whose caller does not read, and cancels it in srx-llm.
async fn cancel_stalled_stream(relay: &RelayState, stream_relay_id: u64) {
    // Only the task that removes the entry sends the cancel.
    if !evict_relay(relay, stream_relay_id) {
        return;
    }
    let Some(serve_tx) = relay.llm_serve_tx() else {
        return;
    };
    let body_bytes =
        serde_json::to_vec(&serde_json::json!({ "req_id": stream_relay_id })).unwrap_or_default();
    let cancel = OutboundFrame {
        flags: FrameFlags::empty(),
        env: RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_LLM_CANCEL,
            body_bytes,
            ext_bytes: encode_opt_req_id(Some(relay.alloc_relay_id())),
        },
    };
    let _ = tokio::time::timeout(RELAY_REPLY_SEND_TIMEOUT, serve_tx.send(cancel)).await;
}

async fn on_peer_disconnect(conn_id: u64, runtime: &Arc<DaemonRuntime>, relay: &Arc<RelayState>) {
    let (was_llm_serve, waiters_to_fail, cancel_stream_ids, serve_tx) = {
        let Ok(mut guard) = relay.maps.lock() else {
            return;
        };
        if guard.llm_serve_conn_id == Some(conn_id) {
            guard.llm_serve_conn_id = None;
            guard.llm_serve_tx = None;
            let waiters: Vec<ForwardEntry> = guard.forward_map.drain().map(|(_, v)| v).collect();
            guard.reverse_map.clear();
            (true, waiters, Vec::new(), None)
        } else {
            let mut cancel_ids = Vec::new();
            let mut remove_keys = Vec::new();
            for (&(cid, orig), &rid) in &guard.reverse_map {
                if cid == conn_id {
                    remove_keys.push((cid, orig));
                    cancel_ids.push(rid);
                }
            }
            for k in remove_keys {
                if let Some(rid) = guard.reverse_map.remove(&k) {
                    guard.forward_map.remove(&rid);
                }
            }
            guard.forward_map.retain(|_, v| v.conn_id != conn_id);
            (false, Vec::new(), cancel_ids, guard.llm_serve_tx.clone())
        }
    };

    if was_llm_serve {
        runtime.llm_serve_spawn().0.store(0, Ordering::Release);
        runtime.release_active_llm_grants();
        let _ = runtime
            .sup_handle()
            .tx
            .send(SupCmd::ClearLlmServeWriter)
            .await;
        // Fail each caller in its own task: a caller that does not read must not delay the others.
        for w in waiters_to_fail {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(
                    RELAY_REPLY_SEND_TIMEOUT,
                    send_err(
                        &w.caller_tx,
                        ProtoVersion::CURRENT,
                        w.kind,
                        w.orig_req_id,
                        "llm_unavailable",
                        "srx-llm serve disconnected",
                    ),
                )
                .await;
            });
        }
    } else if let Some(tx) = serve_tx {
        for stream_relay_id in cancel_stream_ids {
            let cancel_relay_id = relay.alloc_relay_id();
            let body_bytes = serde_json::to_vec(&serde_json::json!({ "req_id": stream_relay_id }))
                .unwrap_or_default();
            let _ = tx
                .send(OutboundFrame {
                    flags: FrameFlags::empty(),
                    env: RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: CMD_LLM_CANCEL,
                        body_bytes,
                        ext_bytes: encode_opt_req_id(Some(cancel_relay_id)),
                    },
                })
                .await;
        }
    }
}

/// Removes one relay entry. Returns `true` if this call removed it.
fn evict_relay(relay: &RelayState, relay_id: u64) -> bool {
    let Ok(mut guard) = relay.maps.lock() else {
        return false;
    };
    let Some(entry) = guard.forward_map.remove(&relay_id) else {
        return false;
    };
    if entry.kind == CMD_LLM_INFER
        && let Some(orig) = entry.orig_req_id
    {
        guard.reverse_map.remove(&(entry.conn_id, orig));
    }
    true
}

fn extract_req_id(ext_bytes: &[u8]) -> Option<u64> {
    if ext_bytes.is_empty() {
        return None;
    }
    let entries = decode_ext_tlv(
        ext_bytes,
        &[
            EXT_TAG_REQ_ID,
            EXT_TAG_IDENTITY_CTX,
            srx_proto::version::EXT_TAG_TRACE_CTX,
        ],
    )
    .ok()?;
    let entry = entries.into_iter().find(|e| e.tag == EXT_TAG_REQ_ID)?;
    let arr: [u8; 8] = entry.value.as_slice().try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

fn encode_opt_req_id(req_id: Option<u64>) -> Vec<u8> {
    match req_id {
        Some(id) => encode_ext_tlv(&[ExtTlvEntry {
            tag: EXT_TAG_REQ_ID,
            flags: 0,
            value: id.to_le_bytes().to_vec(),
        }])
        .unwrap_or_default(),
        None => Vec::new(),
    }
}

async fn send_postcard<T: Serialize>(
    tx: &mpsc::Sender<OutboundFrame>,
    proto_ver: ProtoVersion,
    kind: u16,
    req_id: Option<u64>,
    val: &T,
) {
    let body_bytes = postcard::to_allocvec(val).unwrap_or_default();
    let _ = tx
        .send(OutboundFrame {
            flags: FrameFlags::RESPONSE,
            env: RpcEnvelope {
                proto_version: proto_ver,
                kind,
                body_bytes,
                ext_bytes: encode_opt_req_id(req_id),
            },
        })
        .await;
}

async fn send_json<T: Serialize>(
    tx: &mpsc::Sender<OutboundFrame>,
    proto_ver: ProtoVersion,
    kind: u16,
    req_id: Option<u64>,
    val: &T,
) {
    let body_bytes = serde_json::to_vec(val).unwrap_or_default();
    let _ = tx
        .send(OutboundFrame {
            flags: FrameFlags::RESPONSE,
            env: RpcEnvelope {
                proto_version: proto_ver,
                kind,
                body_bytes,
                ext_bytes: encode_opt_req_id(req_id),
            },
        })
        .await;
}

async fn send_err(
    tx: &mpsc::Sender<OutboundFrame>,
    proto_ver: ProtoVersion,
    kind: u16,
    req_id: Option<u64>,
    code: &str,
    message: &str,
) {
    let body_bytes = serde_json::to_vec(&ErrorPayload {
        code: code.to_owned(),
        message: message.to_owned(),
    })
    .unwrap_or_default();
    let _ = tx
        .send(OutboundFrame {
            flags: FrameFlags::RESPONSE | FrameFlags::ERROR,
            env: RpcEnvelope {
                proto_version: proto_ver,
                kind,
                body_bytes,
                ext_bytes: encode_opt_req_id(req_id),
            },
        })
        .await;
}

#[cfg(test)]
mod named_pipe_spec_tests {
    use super::*;

    #[test]
    fn refusal_log_throttles_per_reason_and_counts_held() {
        let log = RefusalLog::new(Duration::from_secs(60));
        let base = std::time::Instant::now();
        // First refusal of a reason logs at once, with zero held back.
        assert_eq!(log.note("version", base), Some(0));
        // Repeats inside the window are held back and counted.
        assert_eq!(log.note("version", base), None);
        assert_eq!(log.note("version", base), None);
        // A different reason is independent.
        assert_eq!(log.note("plane", base), Some(0));
        // After the window, the next refusal logs and reports the two held back.
        assert_eq!(log.note("version", base + Duration::from_secs(61)), Some(2));
        // The counter resets after a line.
        assert_eq!(log.note("version", base + Duration::from_secs(61)), None);
    }

    #[test]
    fn windows_named_pipe_spec_enforces_local_owner_defaults() {
        let spec = NamedPipeSecuritySpec::default();
        assert!(spec.first_pipe_instance);
        assert!(spec.reject_remote_clients);
        assert_eq!(spec.owner_only_sddl, WINDOWS_PIPE_OWNER_SDDL);

        let name = NamedPipeSecuritySpec::pipe_name_for_plane(
            std::path::Path::new("/tmp/srx-test"),
            SocketPlane::Client,
        );
        #[cfg(windows)]
        {
            assert_eq!(name, r"\\.\pipe\srx-client");
            assert!(validate_named_pipe_path(&name).is_ok());
        }
        #[cfg(unix)]
        assert!(name.ends_with("client.sock"));
    }

    #[test]
    fn named_pipe_path_validation_blocks_remote_traversal_and_tags() {
        for bad in [
            r"\\evil-host\pipe\srxd-1-client",
            r"\\.\pipe\",
            r"\\.\pipe\..\escape",
            r"\\.\pipe\sub\pipe",
            "\\\\.\\pipe\\bad\u{E0061}",
            "\\\\.\\pipe\\bad\nname",
        ] {
            assert!(validate_named_pipe_path(bad).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn socket_path_validation_blocks_parent_traversal_and_tags() {
        assert!(validate_socket_path(Path::new("/tmp/a/../srxd.sock")).is_err());
        assert!(validate_socket_path(Path::new("/tmp/srxd\u{E0061}.sock")).is_err());
        assert!(validate_socket_path(Path::new("/tmp/srxd.sock")).is_ok());
    }
}

#[cfg(all(test, unix))]
mod reply_cap_guard_tests {
    use super::*;
    use srx_proto::{CMD_CHAT_SESSION_GET, INLINE_PAYLOAD_CAP};

    #[test]
    fn oversize_client_reply_frames_a_bounded_error_not_a_dropped_socket() {
        // A reply larger than the inline cap must not break the writer loop or close the
        // socket. The guard returns a bounded error frame for the same kind and request id.
        let big = serde_json::to_vec(
            &serde_json::json!({ "blob": "x".repeat(INLINE_PAYLOAD_CAP + 8192) }),
        )
        .unwrap_or_else(|e| panic!("serialize big json: {e}"));
        assert!(big.len() > INLINE_PAYLOAD_CAP);
        let req_id = encode_opt_req_id(Some(7));
        let item = OutboundFrame {
            flags: FrameFlags::RESPONSE,
            env: RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: CMD_CHAT_SESSION_GET,
                body_bytes: big,
                ext_bytes: req_id.clone(),
            },
        };
        let frame = encode_client_reply_frame(SocketPlane::Client, &item, 0)
            .unwrap_or_else(|e| panic!("guard always returns a frame: {e}"));
        assert!(
            frame.len() <= INLINE_PAYLOAD_CAP,
            "error frame itself must fit the cap, got {} bytes",
            frame.len()
        );
        let mut seq = StreamSeqTracker::new();
        let (hdr, env) = decode_frame(&frame, false, &mut seq)
            .unwrap_or_else(|e| panic!("error frame decodes: {e}"));
        assert!(hdr.flags.contains(FrameFlags::ERROR));
        assert_eq!(env.kind, CMD_CHAT_SESSION_GET);
        assert_eq!(env.ext_bytes, req_id, "request id correlation preserved");
        let payload: ErrorPayload = serde_json::from_slice(&env.body_bytes)
            .unwrap_or_else(|e| panic!("deserialize error payload: {e}"));
        assert_eq!(payload.code, "reply_too_large");
    }

    #[test]
    fn normal_client_reply_is_byte_identical_to_the_unguarded_encode() {
        let env = RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_CHAT_SESSION_GET,
            body_bytes: br#"{"ok":true}"#.to_vec(),
            ext_bytes: Vec::new(),
        };
        let item = OutboundFrame {
            flags: FrameFlags::RESPONSE,
            env: env.clone(),
        };
        let guarded = encode_client_reply_frame(SocketPlane::Client, &item, 0)
            .unwrap_or_else(|e| panic!("guard returns frame for normal reply: {e}"));
        let direct = encode_frame(SocketPlane::Client, FrameFlags::RESPONSE, 0, &env, false)
            .unwrap_or_else(|e| panic!("encode_frame failed: {e}"));
        assert_eq!(guarded, direct);
    }

    #[test]
    fn shm_ref_viewport_png_reply_bypasses_inline_cap_cleanly() {
        let mut png = vec![0x42u8; 100 * 1024];
        png[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
        let ext_bytes = srx_proto::encode_ext_tlv(&[srx_proto::ExtTlvEntry {
            tag: srx_proto::EXT_TAG_VIEWPORT_PNG,
            flags: 0,
            value: png.clone(),
        }])
        .unwrap_or_else(|e| panic!("encode ext tlv: {e}"));
        let item = OutboundFrame {
            flags: FrameFlags::RESPONSE | FrameFlags::SHM_REF,
            env: RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: srx_proto::CMD_VIEWPORT_FRAME_PULL,
                body_bytes: br#"{"byte_len":102400}"#.to_vec(),
                ext_bytes,
            },
        };
        let frame = encode_client_reply_frame(SocketPlane::Client, &item, 0)
            .unwrap_or_else(|e| panic!("shm_ref viewport frame encodes: {e}"));
        let mut seq = StreamSeqTracker::new();
        let (hdr, env) = decode_frame(&frame, false, &mut seq)
            .unwrap_or_else(|e| panic!("shm_ref viewport frame decodes: {e}"));
        assert!(!hdr.flags.contains(FrameFlags::ERROR));
        assert!(hdr.flags.contains(FrameFlags::SHM_REF));
        let tlvs = srx_proto::decode_ext_tlv(&env.ext_bytes, &[srx_proto::EXT_TAG_VIEWPORT_PNG])
            .unwrap_or_else(|e| panic!("decode ext tlv: {e}"));
        assert_eq!(tlvs.len(), 1);
        assert_eq!(tlvs[0].value, png);
    }
}
