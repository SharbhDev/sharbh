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
    CMD_LLM_ROUTE_EXPLAIN, CMD_LLM_STATUS, CMD_PRESSURE_UPDATE, CMD_SUP_SPAWN_LLAMA,
    CMD_SUP_SPAWN_LOCAL, CMD_SUP_STOP_WORKER, CMD_SUP_VERIFY_PORT, CMD_UI_PRESSURE_PUSH,
    CMD_UI_PRESSURE_SUBSCRIBE, CMD_WORKER_CANCEL, CMD_WORKER_HEADROOM, CMD_WORKER_INFER,
    CMD_WORKER_LEASE_REVOKE, CMD_WORKER_LOAD, SWARM_EVENT_PUSH, SWARM_EVENT_SUBSCRIBE,
};
use srx_proto::{
    CMD_EVENTS_SUBSCRIBE, DoctorLocalResponse, EXT_TAG_IDENTITY_CTX, EXT_TAG_REQ_ID, ErrorPayload,
    EventsSubscribeReq, ExtTlvEntry, FrameFlags, LlmEngineMode, LlmInferChunk, LlmInferRequest,
    LlmStatusResponse, ProtoVersion, ResetQuarantineRequest, RollbackRequest, RpcEnvelope,
    SocketPlane, SwarmEventSubscribeRequest, decode_ext_tlv, encode_ext_tlv,
};
#[cfg(unix)]
use srx_proto::{
    ClientHello, FRAME_HEADER_LEN, KIND_CLIENT_HELLO, KIND_READY, KIND_SERVER_HELLO,
    MAX_FRAME_BYTES, MAX_HANDSHAKE_FRAME_BYTES, Ready, Reject, ServerHandshakeReply,
    StreamSeqTracker, UnixUdsTransport, decode_frame, decode_handshake_msg, decode_worker_frame,
    decode_worker_frame_header, encode_frame, encode_handshake_msg, encode_worker_frame,
};
use std::collections::HashMap;
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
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
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(state_dir.to_string_lossy().as_bytes());
        let suffix = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            digest[0], digest[1], digest[2], digest[3]
        );
        let lane = match plane {
            SocketPlane::Client => "client",
            SocketPlane::Worker => "worker",
            SocketPlane::Admin => "admin",
        };
        format!(r"\\.\pipe\srxd-{suffix}-{lane}")
    }
}

/// Binds a local-only Windows Named Pipe server instance with first-instance enforcement.
#[cfg(windows)]
pub fn bind_private_named_pipe(
    pipe_name: &str,
    spec: &NamedPipeSecuritySpec,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, DaemonError> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(spec.first_pipe_instance)
        .reject_remote_clients(spec.reject_remote_clients);
    let _ = spec.owner_only_sddl;
    opts.create(pipe_name)
        .map_err(|e| DaemonError::Io(format!("create named pipe {pipe_name}: {e}")))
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
    let active_conns = Arc::new(AtomicUsize::new(0));
    let relay = Arc::new(RelayState::new());

    let tick_runtime = Arc::clone(&runtime);
    let tick_shutdown = Arc::clone(&shutdown_notify);
    let schedule_ticker = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(SCHEDULE_TICK_PERIOD);
        // A tick that runs longer than the period skips the missed ticks; ticks do not overlap.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate initial tick at boot.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = tick_shutdown.notified() => break,
                _ = ticker.tick() => {
                    let now_ns = srx_sys::OsClock::now_ns(&srx_sys::SystemClock);
                    let _ = run_schedule_tick(&tick_runtime, now_ns).await;
                    if let Ok(mut st) = tick_runtime.collab_state.lock() {
                        let _ = st.reap_if_idle(std::time::Instant::now());
                    }
                }
            }
        }
    });

    loop {
        tokio::select! {
            _ = shutdown_notify.notified() => break,
            res = client_listener.accept() => {
                if let Ok((stream, _)) = res {
                    spawn_conn(
                        stream,
                        SocketPlane::Client,
                        Arc::clone(&runtime),
                        Arc::clone(&relay),
                        Arc::clone(&shutdown_notify),
                        Arc::clone(&active_conns),
                    );
                }
            }
            res = worker_listener.accept() => {
                if let Ok((stream, _)) = res {
                    spawn_conn(
                        stream,
                        SocketPlane::Worker,
                        Arc::clone(&runtime),
                        Arc::clone(&relay),
                        Arc::clone(&shutdown_notify),
                        Arc::clone(&active_conns),
                    );
                }
            }
            res = admin_listener.accept() => {
                if let Ok((stream, _)) = res {
                    spawn_conn(
                        stream,
                        SocketPlane::Admin,
                        Arc::clone(&runtime),
                        Arc::clone(&relay),
                        Arc::clone(&shutdown_notify),
                        Arc::clone(&active_conns),
                    );
                }
            }
        }
    }

    let _ = runtime.sup_handle().tx.send(SupCmd::Shutdown).await;
    schedule_ticker.abort();
    // Wait up to the budget for running handlers; kill_all then runs even if one still runs.
    runtime
        .rpc_lanes
        .drain_then_close(SHUTDOWN_DRAIN_BUDGET)
        .await;
    runtime.pty_mgr.kill_all();
    if let Ok(mut st) = runtime.collab_state.lock() {
        st.stop_worker();
    }
    let _ = runtime.drain_outbox();
    remove_socket_if_socket(&runtime.client_sock);
    remove_socket_if_socket(&runtime.worker_sock);
    remove_socket_if_socket(&runtime.admin_sock);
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
fn bind_private_socket(path: &Path) -> Result<UnixListener, DaemonError> {
    if let Some(parent) = path.parent() {
        UnixUdsTransport::verify_private_dir(parent)
            .map_err(|e| DaemonError::Io(format!("verify socket dir {}: {e}", parent.display())))?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt;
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
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| DaemonError::Io(format!("chmod {}: {e}", path.display())))?;
    Ok(listener)
}

#[cfg(unix)]
fn spawn_conn(
    stream: UnixStream,
    plane: SocketPlane,
    runtime: Arc<DaemonRuntime>,
    relay: Arc<RelayState>,
    shutdown_notify: Arc<Notify>,
    active_conns: Arc<AtomicUsize>,
) {
    let Some(slot) = try_acquire_conn_slot(&active_conns) else {
        return;
    };
    runtime
        .uds_connects_total
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let conn_id = relay.alloc_conn_id();
    tokio::spawn(async move {
        let _slot = slot;
        let res = match plane {
            SocketPlane::Worker => {
                handle_worker_connection(stream, conn_id, runtime, relay, shutdown_notify).await
            }
            SocketPlane::Client | SocketPlane::Admin => {
                handle_client_admin_connection(
                    stream,
                    plane,
                    conn_id,
                    runtime,
                    relay,
                    shutdown_notify,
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

#[cfg(unix)]
async fn read_len_prefixed_frame(
    reader: &mut OwnedReadHalf,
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

#[cfg(unix)]
async fn write_len_prefixed_frame(
    writer: &mut OwnedWriteHalf,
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

#[cfg(unix)]
async fn read_handshake_msg_async<T: serde::de::DeserializeOwned>(
    reader: &mut OwnedReadHalf,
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

#[cfg(unix)]
async fn write_handshake_msg_async<T: Serialize>(
    writer: &mut OwnedWriteHalf,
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
async fn handle_client_admin_connection(
    stream: UnixStream,
    plane: SocketPlane,
    conn_id: u64,
    runtime: Arc<DaemonRuntime>,
    relay: Arc<RelayState>,
    shutdown_notify: Arc<Notify>,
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
    while let Ok(raw) = read_len_prefixed_frame(&mut reader, MAX_FRAME_BYTES).await {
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
    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

#[cfg(unix)]
async fn handle_worker_connection(
    stream: UnixStream,
    conn_id: u64,
    runtime: Arc<DaemonRuntime>,
    relay: Arc<RelayState>,
    shutdown_notify: Arc<Notify>,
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
        let (server_hello, _hint) = match DaemonRuntime::handshake(&hello) {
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
        if ready.negotiated != server_hello.negotiated {
            return Err(DaemonError::BadRequest(
                "Ready negotiated version mismatch".to_owned(),
            ));
        }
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
        if reader.read_exact(&mut hdr_buf).await.is_err() {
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
        );
    }

    on_peer_disconnect(conn_id, &runtime, &relay).await;
    conn_closed.notify_waiters();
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
            | CMD_LLM_POOL_HYDRATE | CMD_AUDIT_ENVELOPE => {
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

                let push_tx = out_tx.clone();
                let push_shutdown = Arc::clone(&shutdown_notify);
                let push_conn_closed = Arc::clone(&conn_closed);
                let topic_filter = req.topics;
                tokio::spawn(async move {
                    let _sub_permit = sub_permit;
                    let closed_fut = push_conn_closed.notified();
                    tokio::pin!(closed_fut);
                    if push_tx.is_closed() {
                        return;
                    }
                    let mut last_seq = req.last_seq;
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
                )
                .await;
            }
        }
    });
}

async fn run_sync_rpc(
    plane: SocketPlane,
    proto_ver: ProtoVersion,
    env: RpcEnvelope,
    orig_req_id: Option<u64>,
    out_tx: &mpsc::Sender<OutboundFrame>,
    runtime: &Arc<DaemonRuntime>,
    shutdown_notify: &Arc<Notify>,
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
    let Ok(permit) = Arc::clone(runtime.rpc_lanes.semaphore(Lane::for_kind(kind)))
        .acquire_owned()
        .await
    else {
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
    // The permit lives in the closure so a cancelled caller cannot release the lane early.
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        handler_rt.handle_rpc(plane, &env)
    })
    .await
    .unwrap_or_else(|_| Err(DaemonError::Io("rpc handler panicked".to_owned())));
    match res {
        Ok((body_bytes, should_stop)) => {
            let _ = out_tx
                .send(OutboundFrame {
                    flags: FrameFlags::RESPONSE,
                    env: RpcEnvelope {
                        proto_version: proto_ver,
                        kind,
                        body_bytes,
                        ext_bytes: encode_opt_req_id(orig_req_id),
                    },
                })
                .await;
            if should_stop {
                shutdown_notify.notify_waiters();
            }
        }
        Err(err) => {
            let code = match err {
                DaemonError::UnauthorizedPlane(_) => "unauthorized_plane",
                DaemonError::BadRequest(_) => "bad_request",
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
    let entries = decode_ext_tlv(ext_bytes, &[EXT_TAG_REQ_ID, EXT_TAG_IDENTITY_CTX]).ok()?;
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
    fn windows_named_pipe_spec_enforces_local_owner_defaults() {
        let spec = NamedPipeSecuritySpec::default();
        assert!(spec.first_pipe_instance);
        assert!(spec.reject_remote_clients);
        assert_eq!(spec.owner_only_sddl, WINDOWS_PIPE_OWNER_SDDL);

        let name = NamedPipeSecuritySpec::pipe_name_for_plane(
            std::path::Path::new("/tmp/srx-test"),
            SocketPlane::Client,
        );
        assert!(name.starts_with(r"\\.\pipe\srxd-"));
        assert!(name.ends_with("-client"));
    }
}
