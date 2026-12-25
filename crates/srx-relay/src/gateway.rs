//! Authenticated HTTP/1.1, SSE, and RFC 6455 WebSocket gateway that connects mobile and web clients to `srxd`.

use crate::RelayError;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, digest};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use srx_proto::{
    ApprovalDecideReq, ApprovalDecideSignedReq, BgTasksSummaryReq, CMD_APPROVAL_DECIDE,
    CMD_APPROVAL_DECIDE_SIGNED, CMD_APPROVAL_LIST, CMD_AUTH_PROVIDER, CMD_BG_TASKS_SUMMARY,
    CMD_BROWSER_ACT, CMD_BROWSER_ADD_TO_CHAT, CMD_BROWSER_LOGS, CMD_BROWSER_NAVIGATE,
    CMD_BROWSER_OPEN, CMD_BROWSER_SNAPSHOT, CMD_CHAT_COMPACT, CMD_CHAT_INBOX_CANCEL,
    CMD_CHAT_INTERRUPT, CMD_CHAT_PROMPT, CMD_CHAT_REVERT, CMD_CHAT_SESSION_CREATE,
    CMD_CHAT_SESSION_DELETE, CMD_CHAT_SESSION_EXPORT, CMD_CHAT_SESSION_GET,
    CMD_CHAT_SESSION_IMPORT, CMD_CHAT_SESSION_LIST, CMD_CHAT_SESSION_MOVE, CMD_CHAT_SESSION_UPDATE,
    CMD_CUSTOMIZATION_LIST, CMD_DEVICE_APPROVAL_CHECK, CMD_DIFF_COMMENT_ADD, CMD_DIFF_COMMENT_LIST,
    CMD_DIFF_COMMENT_RESOLVE, CMD_EVENTS_SUBSCRIBE, CMD_GATE_CREATE, CMD_GATE_LIST,
    CMD_GATE_RESOLVE, CMD_ID_DEVICE_ADD, CMD_ID_DEVICE_LIST, CMD_ID_DEVICE_REVOKE,
    CMD_ID_FEDERATION_BIND, CMD_ID_FEDERATION_LIST, CMD_ID_FEDERATION_REVOKE, CMD_ID_INIT,
    CMD_ID_LINK_TV, CMD_ID_POLICY_APPLY, CMD_ID_PROFILE_LIST, CMD_ID_RECOVERY_EXPORT,
    CMD_ID_RECOVERY_ROTATE, CMD_ID_STATUS, CMD_ID_UNLINK, CMD_ID_VAULT_PURGE_CHUNK,
    CMD_ID_VAULT_SYNC, CMD_IDE_IMPORT_VSCODE, CMD_IDE_STATE, CMD_INDEX_STATUS, CMD_LEARN_APPLY,
    CMD_LEARN_DRAFT, CMD_MACHINE_LIST, CMD_MACHINE_MANAGE, CMD_MAILBOX_CHECK, CMD_MAILBOX_SEND,
    CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST, CMD_MCP_PROBE, CMD_MCP_REVOKE,
    CMD_MCP_STATUS, CMD_MEDIA_STAT_RANGE, CMD_PAIR_APPROVE, CMD_PAIR_CREATE, CMD_PAIR_EXCHANGE,
    CMD_PAIR_LIST, CMD_PAIR_REVOKE, CMD_PIN_SYNC, CMD_PING, CMD_PLAN_GRAPH, CMD_PUSH_CLEAR,
    CMD_PUSH_REGISTER, CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_RUN_CREATE, CMD_RUN_LIST,
    CMD_RUN_UPDATE, CMD_SCHEDULE_CREATE, CMD_SCHEDULE_DELETE, CMD_SCHEDULE_LIST,
    CMD_SCHEDULE_RUN_NOW, CMD_SCHEDULE_TOGGLE, CMD_SESSION_FORK, CMD_SESSION_KILL,
    CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_RESIZE, CMD_SESSION_SPAWN, CMD_SESSION_WRITE,
    CMD_SETTINGS_GET, CMD_SETTINGS_UPDATE, CMD_SUBAGENT_KILL, CMD_SUBAGENT_LIST,
    CMD_SUBAGENT_MESSAGE, CMD_SUBAGENT_SPAWN, CMD_TASK_CREATE, CMD_TASK_LIST, CMD_TASK_UPDATE,
    CMD_THREAD_ARCHIVE, CMD_THREAD_CHECKPOINT_CREATE, CMD_THREAD_CHECKPOINT_LIST,
    CMD_THREAD_CHECKPOINT_REVERT, CMD_THREAD_CREATE, CMD_THREAD_HANDOFF, CMD_THREAD_LIST,
    CMD_THREAD_QUEUE_LIST, CMD_THREAD_QUEUE_PUSH, CMD_THREAD_SWITCH_MODEL, CMD_USAGE_SUMMARY,
    CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS, CMD_VOICE_SESSION, CMD_WEBVIEW_HEALTH,
    CMD_WEBVIEW_RESTART, CMD_WORKER_DONE, CMD_WORKER_START, CMD_WORKSPACE_FILE_LIST,
    CMD_WORKSPACE_FILE_READ, CMD_WORKTREE_COMMIT, CMD_WORKTREE_CREATE, CMD_WORKTREE_DIFF,
    CMD_WORKTREE_DIFF_FILE, CMD_WORKTREE_DIFF_SUMMARY, CMD_WORKTREE_LIST, CMD_WORKTREE_PR_DRAFT,
    CMD_WORKTREE_PUSH, CMD_WORKTREE_REMOVE, CMD_WORKTREE_STATUS, CMD_WORKTREE_UPDATE_CARD,
    ChatSessionListReq, DaemonEventFrame, DiffCommentListReq, EventsSubscribeReq, GateListReq,
    McpGrantsListReq, MediaStatRangeReq, PairedDeviceRecord, PinSyncReq, PlanGetRequest,
    PluginActionReq, PluginApproveReq, QuotaSummaryResp, SessionReadReq, SessionReadResp,
    SessionResizeReq, SessionWriteReq, SurfaceKind, SwarmPushEvent, TaskListReq,
    ThreadCheckpointListReq, ThreadQueueListReq, WorkspaceFileListReq, WorkspaceFileReadReq,
    WorktreeDiffFileReq, WorktreeDiffSummaryReq, WorktreeRecord, rpc_kind,
};
#[cfg(unix)]
use srx_proto::{LocalRpcClient, SocketPlane, SwarmEventSubscribeRequest};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use zeroize::Zeroizing;

const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_HTTP_QUERY_PARAMS: usize = 64;
const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
const MAX_PLAN_MUTATE_BODY_BYTES: usize = 64 * 1024;
const MAX_POOL_ACTION_BODY_BYTES: usize = 16 * 1024;
const MAX_FILE_READ_BYTES: usize = 256 * 1024;
const MAX_FILE_DIR_ENTRIES: usize = 256;
const MAX_MEDIA_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MEDIA_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PATCH_BODY_BYTES: usize = 256 * 1024;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
const MAX_IDENTITY_BODY_BYTES: usize = 64 * 1024;
const MAX_MAILBOX_HTTP_BODY_BYTES: usize = 160 * 1024;
const MAX_MAILBOX_TTL_SECS: u64 = 86_400;
const MAX_WS_FRAME_BYTES: usize = 256 * 1024;
const MAX_WS_SESSION_ID_BYTES: usize = 128;

const MAX_GATEWAY_BEARER_TOKEN_BYTES: usize = 512;

fn sanitize_gateway_error(raw: &str) -> String {
    const MAX_ERR_BYTES: usize = 256;
    let mut out = String::with_capacity(raw.len().min(MAX_ERR_BYTES));
    for ch in raw.chars() {
        if ch.is_control() || crate::is_invisible_format(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_ERR_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

const MAX_MESH_PAUSE_SECS: u64 = 86_400;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshPauseReq {
    duration_secs: u64,
}

fn validate_mesh_pause_body(body: &[u8]) -> Result<u64, &'static str> {
    let req: MeshPauseReq =
        serde_json::from_slice(body).map_err(|_| "invalid mesh pause payload")?;
    if req.duration_secs == 0 || req.duration_secs > MAX_MESH_PAUSE_SECS {
        return Err("duration_secs must be between 1 and 86400");
    }
    Ok(req.duration_secs)
}

fn is_valid_plugin_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('.')
        && !seg.starts_with('-')
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_plugin_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 128 {
        return false;
    }
    let Some((ns, name)) = id.split_once('/') else {
        return false;
    };
    !name.contains('/') && is_valid_plugin_segment(ns) && is_valid_plugin_segment(name)
}

fn validate_gateway_state_dir(dir: &Path) -> Result<(), RelayError> {
    if dir.as_os_str().is_empty()
        || dir
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        || dir.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(RelayError::ConfigInvalid {
            detail: "state_dir is empty, traverses parent, or contains control/bidi chars"
                .to_owned(),
        });
    }
    if let Ok(meta) = std::fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(RelayError::ConfigInvalid {
            detail: "state_dir must be a real non-symlink directory".to_owned(),
        });
    }
    Ok(())
}
const MAX_WS_CONTROL_PAYLOAD: usize = 125;
const MAX_WS_READ_BUF_BYTES: usize = MAX_WS_FRAME_BYTES + 14;
const MAX_CONCURRENT_GATEWAY_CONNS: usize = 128;
const MAX_SSE_SWARM_EVENTS: usize = 32;
const MAX_PLAN_ITEMS_SNAPSHOT: usize = 250;
const MAX_PLAN_MERMAID_BYTES: usize = 32 * 1024;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const DAEMON_RPC_TIMEOUT: Duration = Duration::from_secs(10);
const WS_REAUTH_TICKS: u64 = 375;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Configuration for the mobile and web client HTTP/SSE/WebSocket gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayConfig {
    pub listen_addr: String,
    pub state_dir: PathBuf,
    pub bearer_token: Option<String>,
    pub allow_lan: bool,
    pub allowed_origin: Option<String>,
}

impl GatewayConfig {
    /// Creates a loopback-only gateway config bound to `127.0.0.1:7840`.
    pub fn loopback(state_dir: PathBuf) -> Self {
        Self {
            listen_addr: "127.0.0.1:7840".to_owned(),
            state_dir,
            bearer_token: None,
            allow_lan: false,
            allowed_origin: None,
        }
    }

    /// Validates the bind address, bearer token, and CORS origin.
    pub fn validate(&self) -> Result<(), RelayError> {
        let addr: SocketAddr = self
            .listen_addr
            .parse()
            .map_err(|_| RelayError::ConfigInvalid {
                detail: format!("invalid listen_addr '{}'", self.listen_addr),
            })?;
        if !addr.ip().is_loopback() && !self.allow_lan {
            return Err(RelayError::ConfigInvalid {
                detail: "non-loopback gateway bind requires --allow-lan".to_owned(),
            });
        }
        validate_gateway_state_dir(&self.state_dir)?;
        if let Some(ref tok) = self.bearer_token
            && (tok.trim().is_empty()
                || tok.len() > MAX_GATEWAY_BEARER_TOKEN_BYTES
                || tok != tok.trim()
                || tok
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c)))
        {
            return Err(RelayError::ConfigInvalid {
                detail: "bearer_token is invalid, oversized, or contains control/bidi chars"
                    .to_owned(),
            });
        }
        if let Some(ref origin) = self.allowed_origin
            && !is_valid_configured_origin(origin)
        {
            return Err(RelayError::ConfigInvalid {
                detail: format!("invalid allowed_origin '{origin}'"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MailboxDepositReq {
    envelope_id_hex: String,
    recipient_node_id_hex: String,
    sender_node_id_hex: String,
    ttl_secs: u64,
    ciphertext_hex: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MailboxDrainReq {
    recipient_node_id_hex: String,
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character"),
    }
}

fn decode_hex_vec(raw: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return Err("hex string must be non-empty with even length");
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for [hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = decode_hex_nibble(*hi_b)?;
        let lo = decode_hex_nibble(*lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hex_fixed<const N: usize>(raw: &str) -> Result<[u8; N], &'static str> {
    if raw.len() != N * 2 {
        return Err("hex field has unexpected byte length");
    }
    let decoded = decode_hex_vec(raw)?;
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn gateway_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1)
}

const MAX_SSE_V2_RING_EVENTS: usize = 256;
const MAX_SSE_V2_TOPIC_BYTES: usize = 64;
const MAX_SSE_V2_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_MOBILE_MEDIA_BLOB_BYTES: u64 = 10 * 1024 * 1024;
const MAX_SVG_VALIDATE_BYTES: u64 = 1024 * 1024;

fn is_valid_sse_v2_topic(topic: &str) -> bool {
    !topic.is_empty()
        && topic.len() <= MAX_SSE_V2_TOPIC_BYTES
        && topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn format_sse_v2_frame(ev: &DaemonEventFrame) -> String {
    let clean_topic: String = ev.topic.chars().filter(|c| !c.is_control()).collect();
    let topic = clean_topic.trim();
    let topic = if topic.is_empty() { "message" } else { topic };
    let mut out = format!("id: {}\nevent: {topic}\n", ev.seq);
    let normalized = ev.payload_json.replace("\r\n", "\n").replace('\r', "\n");
    if normalized.is_empty() {
        out.push_str("data: \n");
    } else {
        for line in normalized.split('\n') {
            out.push_str("data: ");
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push('\n');
    out
}

fn is_control_event_topic(topic: &str) -> bool {
    matches!(
        topic,
        "approval" | "lifecycle" | "network" | "security" | "control"
    )
}

/// Shared push broker subscribing once to `srxd` `CMD_EVENTS_SUBSCRIBE` (`0x00CE`).
struct DaemonEventBroker {
    ring: Mutex<VecDeque<DaemonEventFrame>>,
    tx: tokio::sync::broadcast::Sender<DaemonEventFrame>,
    cached_snapshot: Mutex<Option<(Instant, String)>>,
    stop_flag: Arc<AtomicBool>,
}

impl Drop for DaemonEventBroker {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
    }
}

impl DaemonEventBroker {
    fn new() -> Self {
        let (tx, _) = tokio::sync::broadcast::channel(MAX_SSE_V2_RING_EVENTS);
        Self {
            ring: Mutex::new(VecDeque::with_capacity(MAX_SSE_V2_RING_EVENTS)),
            tx,
            cached_snapshot: Mutex::new(None),
            stop_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
    }

    fn spawn(state_dir: PathBuf, shutdown: Arc<Notify>) -> Arc<Self> {
        let broker = Arc::new(Self::new());
        #[cfg(unix)]
        {
            let weak_broker = Arc::downgrade(&broker);
            let stop_flag = Arc::clone(&broker.stop_flag);
            let stop = Arc::clone(&shutdown);
            tokio::spawn(async move {
                use std::os::unix::fs::FileTypeExt;
                if validate_gateway_state_dir(&state_dir).is_err() {
                    return;
                }
                let sock = state_dir.join("client.sock");
                let mut sleeper = tokio::time::interval(Duration::from_millis(250));
                loop {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let meta = std::fs::symlink_metadata(&sock);
                    let is_sock = meta
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_socket());
                    if !is_sock {
                        tokio::select! {
                            _ = stop.notified() => {
                                stop_flag.store(true, Ordering::Release);
                                break;
                            }
                            _ = sleeper.tick() => continue,
                        }
                    }
                    let Some(bg) = weak_broker.upgrade() else {
                        break;
                    };
                    let sock_clone = sock.clone();
                    let flag_clone = Arc::clone(&stop_flag);
                    let join = tokio::task::spawn_blocking(move || {
                        let Ok(mut client) =
                            LocalRpcClient::connect(&sock_clone, SocketPlane::Client)
                        else {
                            return;
                        };
                        let Ok(body) = serde_json::to_vec(&EventsSubscribeReq {
                            last_seq: bg.latest_seq(),
                            topics: Vec::new(),
                        }) else {
                            return;
                        };
                        if client.call_raw(CMD_EVENTS_SUBSCRIBE, body).is_err() {
                            return;
                        }
                        if client
                            .set_read_timeout(Some(Duration::from_millis(200)))
                            .is_err()
                        {
                            return;
                        }
                        while !flag_clone.load(Ordering::Acquire) {
                            match client.try_recv_push() {
                                Ok(Some((_hdr, env))) if env.kind == CMD_EVENTS_SUBSCRIBE => {
                                    if let Ok(frame) =
                                        serde_json::from_slice::<DaemonEventFrame>(&env.body_bytes)
                                    {
                                        bg.publish(frame);
                                    }
                                }
                                Ok(Some(_)) | Ok(None) => continue,
                                Err(_) => break,
                            }
                        }
                    });
                    tokio::select! {
                        _ = stop.notified() => {
                            stop_flag.store(true, Ordering::Release);
                            break;
                        }
                        _ = join => {}
                    }
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    tokio::select! {
                        _ = stop.notified() => {
                            stop_flag.store(true, Ordering::Release);
                            break;
                        }
                        _ = sleeper.tick() => {}
                    }
                }
            });
        }
        #[cfg(not(unix))]
        let _ = (state_dir, shutdown);
        broker
    }

    fn latest_seq(&self) -> u64 {
        self.ring
            .lock()
            .ok()
            .and_then(|r| r.back().map(|e| e.seq))
            .unwrap_or(0)
    }

    fn publish(&self, frame: DaemonEventFrame) {
        if !is_valid_sse_v2_topic(&frame.topic)
            || frame.payload_json.len() > MAX_SSE_V2_PAYLOAD_BYTES
        {
            return;
        }
        if let Ok(mut ring) = self.ring.lock() {
            if let Some(last) = ring.back()
                && frame.seq > 0
                && frame.seq <= last.seq
            {
                return;
            }
            while ring.len() >= MAX_SSE_V2_RING_EVENTS {
                ring.pop_front();
            }
            ring.push_back(frame.clone());
        }
        let _ = self.tx.send(frame);
    }

    /// Returns buffered events after `last_event_id` (Control/Approval topics prioritized first).
    fn subscribe(
        &self,
        last_event_id: u64,
    ) -> (
        Vec<DaemonEventFrame>,
        tokio::sync::broadcast::Receiver<DaemonEventFrame>,
        bool,
    ) {
        let mut resync_required = false;
        let mut control = Vec::new();
        let mut deltas = Vec::new();
        if let Ok(ring) = self.ring.lock() {
            if last_event_id > 0
                && let Some(oldest) = ring.front()
                && oldest.seq > last_event_id.saturating_add(1)
            {
                resync_required = true;
            }
            for ev in ring.iter().filter(|e| e.seq > last_event_id) {
                if is_control_event_topic(&ev.topic) {
                    control.push(ev.clone());
                } else {
                    deltas.push(ev.clone());
                }
            }
        }
        control.extend(deltas);
        (control, self.tx.subscribe(), resync_required)
    }

    fn cached_snapshot(&self, max_age: Duration) -> Option<String> {
        let guard = self.cached_snapshot.lock().ok()?;
        let (ts, ref json) = *guard.as_ref()?;
        if ts.elapsed() <= max_age {
            Some(json.clone())
        } else {
            None
        }
    }

    fn store_snapshot(&self, json: String) {
        if let Ok(mut guard) = self.cached_snapshot.lock() {
            *guard = Some((Instant::now(), json));
        }
    }
}

/// Serves authenticated REST, SSE, and RFC 6455 WebSocket routes until `shutdown`.
pub async fn serve_gateway(
    config: GatewayConfig,
    listener: TcpListener,
    shutdown: Arc<Notify>,
) -> Result<(), RelayError> {
    config.validate()?;
    let shared = Arc::new(config);
    let mailbox = Arc::new(Mutex::new(crate::push::BlindMailbox::new()));
    let broker = DaemonEventBroker::spawn(shared.state_dir.clone(), Arc::clone(&shutdown));
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_GATEWAY_CONNS));
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            res = listener.accept() => {
                match res {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let cfg = Arc::clone(&shared);
                        let mb = Arc::clone(&mailbox);
                        let br = Arc::clone(&broker);
                        let stop = Arc::clone(&shutdown);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = handle_client(stream, cfg, mb, br, stop).await;
                        });
                    }
                    Err(e) => {
                        broker.stop();
                        return Err(RelayError::Io(format!("gateway accept failed: {e}")));
                    }
                }
            }
        }
    }
    broker.stop();
    Ok(())
}

enum HttpReadError {
    TooLarge(String),
    BadRequest(String),
    Io(String),
}

struct HttpRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpReadError> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos > MAX_HTTP_HEADER_BYTES {
                return Err(HttpReadError::TooLarge(
                    "HTTP headers exceed 32 KiB limit".to_owned(),
                ));
            }
            break pos;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(HttpReadError::TooLarge(
                "HTTP headers exceed 32 KiB limit".to_owned(),
            ));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| HttpReadError::Io(e.to_string()))?;
        if n == 0 {
            return Err(HttpReadError::Io("client closed before headers".to_owned()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpReadError::BadRequest("HTTP headers are not valid UTF-8".to_owned()))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| HttpReadError::BadRequest("missing HTTP request line".to_owned()))?;
    if req_line
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(HttpReadError::BadRequest(
            "control or bidi char in HTTP request line".to_owned(),
        ));
    }
    let mut parts = req_line.split(' ');
    let (Some(method_raw), Some(raw_target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HttpReadError::BadRequest(
            "malformed HTTP request line".to_owned(),
        ));
    };
    if method_raw.is_empty()
        || !raw_target.starts_with('/')
        || !raw_target.is_ascii()
        || raw_target
            .chars()
            .any(|c| c == '\\' || c.is_control() || crate::is_invisible_format(c))
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return Err(HttpReadError::BadRequest(
            "invalid HTTP method, target, or version".to_owned(),
        ));
    }
    let method = method_raw.to_ascii_uppercase();
    let (path, query_str) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q)),
        None => (raw_target.to_owned(), None),
    };
    let lower_path = path.to_ascii_lowercase();
    if path.contains("//")
        || path.split('/').any(|seg| seg == ".." || seg == ".")
        || lower_path.contains("%2e")
        || lower_path.contains("%2f")
        || lower_path.contains("%5c")
        || lower_path.contains("%00")
    {
        return Err(HttpReadError::BadRequest(
            "invalid HTTP request path".to_owned(),
        ));
    }
    let mut query = BTreeMap::new();
    if let Some(qs) = query_str {
        for (idx, pair) in qs.split('&').enumerate() {
            if idx >= MAX_HTTP_QUERY_PARAMS {
                return Err(HttpReadError::BadRequest(
                    "too many HTTP query parameters".to_owned(),
                ));
            }
            if let Some((k, v)) = pair.split_once('=') {
                query.insert(k.to_owned(), percent_decode(v));
            }
        }
    }

    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    let mut seen_content_length = false;
    for (idx, line) in lines.enumerate() {
        if idx >= MAX_HTTP_HEADERS {
            return Err(HttpReadError::BadRequest(
                "too many HTTP headers".to_owned(),
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpReadError::BadRequest(
                "malformed HTTP header line".to_owned(),
            ));
        };
        if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(HttpReadError::BadRequest(
                "invalid HTTP header name".to_owned(),
            ));
        }
        let key = k.to_ascii_lowercase();
        if !v.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b)) {
            return Err(HttpReadError::BadRequest(
                "invalid HTTP header value".to_owned(),
            ));
        }
        let val = v.trim_matches([' ', '\t']);
        if key == "transfer-encoding" {
            return Err(HttpReadError::BadRequest(
                "gateway does not support Transfer-Encoding".to_owned(),
            ));
        }
        if matches!(
            key.as_str(),
            "authorization"
                | "origin"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "host"
                | "connection"
                | "sec-fetch-site"
                | "referer"
        ) && headers.contains_key(&key)
        {
            return Err(HttpReadError::BadRequest(format!("duplicate {key} header")));
        }
        if key == "content-length" {
            if seen_content_length {
                return Err(HttpReadError::BadRequest(
                    "duplicate Content-Length header".to_owned(),
                ));
            }
            seen_content_length = true;
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpReadError::BadRequest(
                    "invalid Content-Length".to_owned(),
                ));
            }
            content_len = val
                .parse::<usize>()
                .map_err(|_| HttpReadError::BadRequest("invalid Content-Length".to_owned()))?;
            if content_len > MAX_HTTP_BODY_BYTES {
                return Err(HttpReadError::TooLarge(
                    "HTTP body exceeds 1 MiB limit".to_owned(),
                ));
            }
        }
        headers.insert(key, val.to_owned());
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| HttpReadError::Io(e.to_string()))?;
        if n == 0 {
            return Err(HttpReadError::BadRequest(
                "truncated HTTP request body".to_owned(),
            ));
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > MAX_HTTP_BODY_BYTES {
            return Err(HttpReadError::TooLarge(
                "HTTP body exceeds 1 MiB limit".to_owned(),
            ));
        }
    }
    body.truncate(content_len);

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

async fn handle_client(
    mut stream: TcpStream,
    config: Arc<GatewayConfig>,
    mailbox: Arc<Mutex<crate::push::BlindMailbox>>,
    broker: Arc<DaemonEventBroker>,
    shutdown: Arc<Notify>,
) -> Result<(), RelayError> {
    let req = match tokio::time::timeout(HTTP_READ_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(req)) => req,
        Ok(Err(HttpReadError::TooLarge(detail))) => {
            let err = serde_json::json!({ "error": detail });
            let _ = write_json(&mut stream, 413, "Payload Too Large", &err, None).await;
            return Err(RelayError::ConfigInvalid { detail });
        }
        Ok(Err(HttpReadError::BadRequest(detail))) => {
            let err = serde_json::json!({ "error": detail });
            let _ = write_json(&mut stream, 400, "Bad Request", &err, None).await;
            return Err(RelayError::ConfigInvalid { detail });
        }
        Ok(Err(HttpReadError::Io(detail))) => {
            return Err(RelayError::Io(detail));
        }
        Err(_) => {
            let err = serde_json::json!({ "error": "request timeout" });
            let _ = write_json(&mut stream, 408, "Request Timeout", &err, None).await;
            return Err(RelayError::Io("HTTP read timed out".to_owned()));
        }
    };
    let origin = cors_origin(&config, req.headers.get("origin").map(String::as_str));

    if req.method == "OPTIONS" {
        return write_cors_preflight(&mut stream, origin.as_deref()).await;
    }

    // Unauthenticated health probe reports live daemon reachability.
    if req.method == "GET" && req.path == "/api/v1/health" {
        let ok = daemon_rpc(config.state_dir.clone(), CMD_PING, Vec::new())
            .await
            .is_ok();
        let body = serde_json::json!({ "ok": true, "daemon_connected": ok });
        return write_json(&mut stream, 200, "OK", &body, origin.as_deref()).await;
    }

    // Fail-closed Bearer or `?token=` authentication for all other routes.
    let presented = extract_token(&req);
    let Some(token) = presented else {
        let err = serde_json::json!({ "error": "unauthorized" });
        return write_json(&mut stream, 401, "Unauthorized", &err, origin.as_deref()).await;
    };
    let Some(mut principal) = authorize_token(&config, &token).await else {
        let err = serde_json::json!({ "error": "unauthorized" });
        return write_json(&mut stream, 401, "Unauthorized", &err, origin.as_deref()).await;
    };
    if let Some(surf) = req.headers.get("x-srx-surface") {
        let s = surf.trim().to_ascii_lowercase();
        if s == "tv" || s == "tv_kiosk" {
            principal = AuthPrincipal::ReadOnlyKiosk;
        }
    }

    if req.method == "GET" && req.path == "/api/v1/models" {
        let providers: Vec<serde_json::Value> = [
            ("anthropic", "Cloud Frontier"),
            ("openai", "Cloud Frontier"),
            ("google", "Cloud Frontier"),
            ("google-vertex", "Enterprise Cloud"),
            ("xai", "Cloud Frontier"),
            ("deepseek", "Cloud Frontier"),
            ("mistral", "Cloud Frontier"),
            ("qwen", "Cloud Frontier"),
            ("meta-llama", "Cloud Frontier"),
            ("amazon-bedrock", "Enterprise Cloud"),
            ("azure-openai", "Enterprise Cloud"),
            ("azure-ai-foundry", "Enterprise Cloud"),
            ("cohere", "Cloud Frontier"),
            ("groq", "Fast Inference"),
            ("cerebras", "Fast Inference"),
            ("verda", "Fast Inference"),
            ("fireworks", "Fast Inference"),
            ("together", "Fast Inference"),
            ("openrouter", "Router"),
            ("perplexity", "Search"),
            ("nvidia-nim", "Enterprise Cloud"),
            ("huggingface", "Router"),
            ("replicate", "Fast Inference"),
            ("deepinfra", "Fast Inference"),
            ("sambanova", "Fast Inference"),
            ("hyperbolic", "Fast Inference"),
            ("nebius", "Fast Inference"),
            ("chutes", "Fast Inference"),
            ("baseten", "Enterprise Cloud"),
            ("novita", "Fast Inference"),
            ("moonshot", "Cloud Frontier"),
            ("zhipu", "Cloud Frontier"),
            ("minimax", "Cloud Frontier"),
            ("yi", "Cloud Frontier"),
            ("ollama", "Local Airgap"),
            ("llama-cpp", "Local Airgap"),
            ("mlx-lm", "Local Airgap"),
            ("lm-studio", "Local Airgap"),
            ("vllm", "Local Airgap"),
            ("opencode-zen", "Router"),
            ("opencode-go", "Router"),
            ("gateway", "Router"),
        ]
        .into_iter()
        .map(|(id, category)| serde_json::json!({ "id": id, "category": category }))
        .collect();
        let body = serde_json::json!({ "count": providers.len(), "providers": providers });
        return write_json(&mut stream, 200, "OK", &body, origin.as_deref()).await;
    }

    if req.method == "GET" && req.path == "/api/v1/settings" {
        let categories = [
            "General",
            "Appearance",
            "Providers",
            "Models",
            "Agents",
            "Permissions",
            "Timeline",
            "Shortcuts",
            "Servers",
            "Worktrees",
            "MCP",
            "Notifications",
            "Secrets",
            "About",
        ];
        let slash_commands = [
            "/new",
            "/compact",
            "/undo",
            "/redo",
            "/btw",
            "/models",
            "/agent",
            "/themes",
            "/sessions",
            "/pins",
            "/review",
            "/machines",
            "/pair",
            "/voice",
            "/settings",
            "/export",
        ];
        let live: srx_proto::AntigravitySettingsDto =
            match daemon_rpc(config.state_dir.clone(), CMD_SETTINGS_GET, Vec::new()).await {
                Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
                Err(_) => srx_proto::AntigravitySettingsDto::default(),
            };
        let body = serde_json::json!({
            "categories": categories,
            "category_count": categories.len(),
            "slash_commands": slash_commands,
            "slash_command_count": slash_commands.len(),
            "default_agent_mode": live.default_agent_mode,
            "compaction_buffer_pct": live.compaction_buffer_pct,
            "theme_slug": live.theme_slug,
            "diff_mode": live.diff_mode,
            "show_thinking": live.show_thinking,
            "keymap_mode": live.keymap_mode,
            "two_phase_revert": live.two_phase_revert,
            "voice_safety_gate": live.voice_safety_gate,
            "secret_storage": "os_keyring_only",
            "ct_log_leaks": false,
        });
        return write_json(&mut stream, 200, "OK", &body, origin.as_deref()).await;
    }

    if req.method == "GET" && req.path == "/api/v1/events/sse" {
        let last_event_id = req
            .headers
            .get("last-event-id")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let deprecated_token =
            !req.headers.contains_key("authorization") && req.query.contains_key("token");
        let is_v2 = req.query.get("protocol").is_some_and(|v| v == "v2");
        if is_v2 {
            return handle_sse_v2(
                stream,
                config,
                broker,
                shutdown,
                origin.as_deref(),
                token,
                last_event_id,
                deprecated_token,
            )
            .await;
        }
        return handle_sse(
            stream,
            config,
            broker,
            shutdown,
            origin.as_deref(),
            token,
            last_event_id,
            deprecated_token,
        )
        .await;
    }

    if req.method == "GET" && req.path == "/api/v1/sessions/ws" {
        if req.headers.contains_key("origin") && origin.is_none() {
            let err = serde_json::json!({ "error": "untrusted WebSocket origin" });
            return write_json(&mut stream, 403, "Forbidden", &err, None).await;
        }
        let upgrade_ok = req
            .headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        let conn_ok = req.headers.get("connection").is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
        let version_ok = req
            .headers
            .get("sec-websocket-version")
            .is_some_and(|v| v.trim() == "13");
        let Some(ws_key) = req.headers.get("sec-websocket-key").cloned() else {
            let err = serde_json::json!({ "error": "missing Sec-WebSocket-Key" });
            return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
        };
        if !upgrade_ok || !conn_ok || !version_ok || !is_valid_ws_key(&ws_key) {
            let err = serde_json::json!({ "error": "invalid WebSocket upgrade headers" });
            return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
        }
        let Some(session_id) = req.query.get("id").cloned().filter(|s| {
            !s.is_empty()
                && s.len() <= MAX_WS_SESSION_ID_BYTES
                && !s
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || crate::is_invisible_format(c))
        }) else {
            let err = serde_json::json!({ "error": "query parameter 'id' is missing or invalid" });
            return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
        };
        return handle_ws(
            stream, config, shutdown, &ws_key, session_id, token, principal,
        )
        .await;
    }

    if req.method != "GET"
        && req.method != "HEAD"
        && req.headers.contains_key("origin")
        && origin.is_none()
    {
        let err = serde_json::json!({ "error": "untrusted origin" });
        return write_json(&mut stream, 403, "Forbidden", &err, None).await;
    }

    if req.method == "GET"
        && (req.path == "/api/v1/files"
            || (req.path.starts_with("/api/v1/files/")
                && req.path != "/api/v1/files/list"
                && req.path != "/api/v1/files/read"))
    {
        let rel = req
            .path
            .strip_prefix("/api/v1/files/")
            .unwrap_or("")
            .to_owned();
        let wt_hint = req.query.get("worktree_id").map(String::as_str);
        return handle_files_request(&mut stream, &config, &rel, wt_hint, origin.as_deref()).await;
    }

    if req.method == "GET" && req.path == "/api/v1/media/blob" {
        let rel_path = req.query.get("rel_path").cloned().unwrap_or_default();
        let wt_hint = req.query.get("worktree_id").map(String::as_str);
        return handle_media_blob_request(
            &mut stream,
            &config,
            &rel_path,
            wt_hint,
            origin.as_deref(),
        )
        .await;
    }

    if req.method == "GET"
        && (req.path == "/api/v1/media"
            || (req.path.starts_with("/api/v1/media/")
                && req.path != "/api/v1/media/stat"
                && req.path != "/api/v1/media/blob"))
    {
        let rel = req
            .path
            .strip_prefix("/api/v1/media/")
            .unwrap_or("")
            .to_owned();
        let wt_hint = req.query.get("worktree_id").map(String::as_str);
        let range_hdr = req.headers.get("range").map(String::as_str);
        return handle_media_request(
            &mut stream,
            &config,
            &rel,
            wt_hint,
            range_hdr,
            origin.as_deref(),
        )
        .await;
    }

    if req.method != "GET" && req.method != "HEAD" && principal == AuthPrincipal::ReadOnlyKiosk {
        let err = serde_json::json!({ "error": "kiosk token is read-only" });
        return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref()).await;
    }
    if principal == AuthPrincipal::ReadOnlyKiosk && is_kiosk_forbidden_get(&req.path) {
        let err =
            serde_json::json!({ "error": "kiosk token cannot export identity recovery material" });
        return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/auth/pool/action"
        && req.body.len() > MAX_POOL_ACTION_BODY_BYTES
    {
        let err = serde_json::json!({ "error": "pool action payload exceeds 16 KiB cap" });
        return write_json(
            &mut stream,
            413,
            "Payload Too Large",
            &err,
            origin.as_deref(),
        )
        .await;
    }

    if req.method == "POST" && req.path == "/api/v1/worktrees/apply-patch" {
        return handle_apply_patch_request(&mut stream, &config, &req.body, origin.as_deref())
            .await;
    }

    if req.method == "GET" && req.path == "/api/v1/plan/graph" {
        return match daemon_rpc(config.state_dir.clone(), CMD_PLAN_GRAPH, Vec::new()).await {
            Ok(resp_bytes) => {
                let markdown = String::from_utf8_lossy(&resp_bytes).into_owned();
                let mermaid = extract_mermaid_fence(&markdown);
                let payload = serde_json::json!({
                    "mermaid": mermaid,
                    "markdown": markdown,
                });
                write_json(&mut stream, 200, "OK", &payload, origin.as_deref()).await
            }
            Err(err) => {
                let payload =
                    serde_json::json!({ "error": sanitize_gateway_error(&err.to_string()) });
                write_json(&mut stream, 502, "Bad Gateway", &payload, origin.as_deref()).await
            }
        };
    }

    if req.method == "POST"
        && req.path == "/api/v1/plan/mutate"
        && req.body.len() > MAX_PLAN_MUTATE_BODY_BYTES
    {
        let err = serde_json::json!({ "error": "plan mutation payload exceeds 64 KiB cap" });
        return write_json(
            &mut stream,
            413,
            "Payload Too Large",
            &err,
            origin.as_deref(),
        )
        .await;
    }

    if req.method == "POST" && req.path == "/api/v1/identity/mailbox/deposit" {
        if req.body.len() > MAX_MAILBOX_HTTP_BODY_BYTES {
            let err = serde_json::json!({ "error": "mailbox deposit payload exceeds 160 KiB cap" });
            return write_json(
                &mut stream,
                413,
                "Payload Too Large",
                &err,
                origin.as_deref(),
            )
            .await;
        }
        let deposit: MailboxDepositReq = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                let err = serde_json::json!({ "error": "invalid mailbox deposit payload" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        if deposit.ttl_secs == 0 || deposit.ttl_secs > MAX_MAILBOX_TTL_SECS {
            let err = serde_json::json!({ "error": "ttl_secs must be between 1 and 86400" });
            return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
        }
        let envelope_id = match decode_hex_fixed::<16>(&deposit.envelope_id_hex) {
            Ok(v) if v != [0u8; 16] => v,
            _ => {
                let err = serde_json::json!({ "error": "invalid envelope_id_hex" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        let recipient_node_id = match decode_hex_fixed::<32>(&deposit.recipient_node_id_hex) {
            Ok(v) if v != [0u8; 32] => v,
            _ => {
                let err = serde_json::json!({ "error": "invalid recipient_node_id_hex" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        let sender_node_id = match decode_hex_fixed::<32>(&deposit.sender_node_id_hex) {
            Ok(v) if v != [0u8; 32] => v,
            _ => {
                let err = serde_json::json!({ "error": "invalid sender_node_id_hex" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        let ct_hex_len = deposit.ciphertext_hex.len();
        if ct_hex_len != crate::push::MAILBOX_PAD_SMALL_BYTES * 2
            && ct_hex_len != crate::push::MAILBOX_PAD_LARGE_BYTES * 2
        {
            let err = serde_json::json!({
                "error": "ciphertext_hex must decode to exactly 4096 or 65536 bytes"
            });
            return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
        }
        let ciphertext = match decode_hex_vec(&deposit.ciphertext_hex) {
            Ok(v)
                if v.len() == crate::push::MAILBOX_PAD_SMALL_BYTES
                    || v.len() == crate::push::MAILBOX_PAD_LARGE_BYTES =>
            {
                v
            }
            _ => {
                let err = serde_json::json!({
                    "error": "ciphertext_hex must decode to exactly 4096 or 65536 bytes"
                });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        if ciphertext.iter().all(|&b| b == 0) {
            let err = serde_json::json!({ "error": "ciphertext must not be all zeros" });
            return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
        }
        let padded_bytes = ciphertext.len();
        let now_ns = gateway_now_ns();
        let ttl_ns = i64::try_from(deposit.ttl_secs)
            .unwrap_or(MAX_MAILBOX_TTL_SECS as i64)
            .saturating_mul(1_000_000_000);
        let expires_ns = now_ns.saturating_add(ttl_ns);
        let env = crate::push::BlindMailboxEnvelope {
            envelope_id,
            recipient_node_id,
            sender_node_id,
            expires_ns,
            mls_ciphertext: ciphertext,
        };
        let outcome = {
            let mut guard = mailbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.deposit(env, now_ns).map(|()| guard.pending_count())
        };
        return match outcome {
            Ok(pending_total) => {
                let body = serde_json::json!({
                    "accepted": true,
                    "envelope_id_hex": encode_hex_lower(&envelope_id),
                    "padded_bytes": padded_bytes,
                    "expires_ns": expires_ns,
                    "pending_total": pending_total,
                });
                write_json(&mut stream, 200, "OK", &body, origin.as_deref()).await
            }
            Err(RelayError::NonceReplayed) => {
                let err = serde_json::json!({ "error": "envelope_id already deposited" });
                write_json(&mut stream, 409, "Conflict", &err, origin.as_deref()).await
            }
            Err(RelayError::BackpressureExceeded) => {
                let err = serde_json::json!({ "error": "mailbox capacity exceeded" });
                write_json(
                    &mut stream,
                    429,
                    "Too Many Requests",
                    &err,
                    origin.as_deref(),
                )
                .await
            }
            Err(e) => {
                let err = serde_json::json!({ "error": sanitize_gateway_error(&e.to_string()) });
                write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await
            }
        };
    }

    if req.method == "POST" && req.path == "/api/v1/identity/mailbox/drain" {
        if req.body.len() > MAX_IDENTITY_BODY_BYTES {
            let err = serde_json::json!({ "error": "identity request payload exceeds 64 KiB cap" });
            return write_json(
                &mut stream,
                413,
                "Payload Too Large",
                &err,
                origin.as_deref(),
            )
            .await;
        }
        let drain: MailboxDrainReq = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                let err = serde_json::json!({ "error": "invalid mailbox drain payload" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        let recipient_node_id = match decode_hex_fixed::<32>(&drain.recipient_node_id_hex) {
            Ok(v) if v != [0u8; 32] => v,
            _ => {
                let err = serde_json::json!({ "error": "invalid recipient_node_id_hex" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        let now_ns = gateway_now_ns();
        let envelopes = {
            let mut guard = mailbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.fetch_and_drain(recipient_node_id, now_ns)
        };
        let encoded: Vec<serde_json::Value> = envelopes
            .into_iter()
            .map(|env| {
                serde_json::json!({
                    "envelope_id_hex": encode_hex_lower(&env.envelope_id),
                    "recipient_node_id_hex": encode_hex_lower(&env.recipient_node_id),
                    "sender_node_id_hex": encode_hex_lower(&env.sender_node_id),
                    "expires_ns": env.expires_ns,
                    "ciphertext_hex": encode_hex_lower(&env.mls_ciphertext),
                })
            })
            .collect();
        let body = serde_json::json!({
            "recipient_node_id_hex": encode_hex_lower(&recipient_node_id),
            "envelopes": encoded,
        });
        return write_json(&mut stream, 200, "OK", &body, origin.as_deref()).await;
    }

    if req.method == "GET" && req.path == "/api/v1/identity/mailbox/status" {
        if !req.body.is_empty() {
            let err = serde_json::json!({ "error": "status request must not include a body" });
            return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
        }
        let now_ns = gateway_now_ns();
        let pending_envelopes = {
            let mut guard = mailbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = guard.purge_expired(now_ns);
            guard.pending_count()
        };
        let body = serde_json::json!({
            "pending_envelopes": pending_envelopes,
            "pad_buckets_bytes": [
                crate::push::MAILBOX_PAD_SMALL_BYTES,
                crate::push::MAILBOX_PAD_LARGE_BYTES,
            ],
        });
        return write_json(&mut stream, 200, "OK", &body, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path.starts_with("/api/v1/identity/")
        && req.body.len() > MAX_IDENTITY_BODY_BYTES
    {
        let err = serde_json::json!({ "error": "identity request payload exceeds 64 KiB cap" });
        return write_json(
            &mut stream,
            413,
            "Payload Too Large",
            &err,
            origin.as_deref(),
        )
        .await;
    }

    if req.method == "POST" && req.path == "/api/v1/approvals/decide-signed" {
        let signed_req: ApprovalDecideSignedReq = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                let err =
                    serde_json::json!({ "error": format!("invalid signed approval payload: {e}") });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        if signed_req.key_alg.trim().is_empty()
            || signed_req
                .key_alg
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            let err = serde_json::json!({ "error": "invalid key_alg" });
            return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
        }
        if signed_req.key_alg.eq_ignore_ascii_case("p256") {
            let pair_bytes = match daemon_rpc(config.state_dir.clone(), CMD_PAIR_LIST, Vec::new())
                .await
            {
                Ok(b) => b,
                Err(err) => {
                    let payload =
                        serde_json::json!({ "error": sanitize_gateway_error(&err.to_string()) });
                    return write_json(
                        &mut stream,
                        502,
                        "Bad Gateway",
                        &payload,
                        origin.as_deref(),
                    )
                    .await;
                }
            };
            let pairs: Vec<PairedDeviceRecord> =
                serde_json::from_slice(&pair_bytes).unwrap_or_default();
            let now_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            let paired_ok = pairs.iter().any(|p| {
                p.id == signed_req.device_id
                    && !p.revoked
                    && p.approved
                    && p.expires_ns >= now_ns
                    && !is_kiosk_surface(&p.surface)
            });
            if !paired_ok {
                let err = serde_json::json!({ "error": "device is not an active non-kiosk paired device" });
                return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref()).await;
            }
            if let Err(msg) = verify_p256_approval(&signed_req) {
                let err = serde_json::json!({ "error": msg });
                return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref()).await;
            }
            let forward = ApprovalDecideReq {
                approval_id: signed_req.approval_id,
                allow: signed_req.allow,
                actor: format!("p256-verified:{}", signed_req.device_id),
                note: Some(format!("signed:p256:bio={}", signed_req.biometric_verified)),
                payload_blake3: None,
            };
            let forward_bytes = match serde_json::to_vec(&forward) {
                Ok(b) => b,
                Err(e) => {
                    let err = serde_json::json!({ "error": e.to_string() });
                    return write_json(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &err,
                        origin.as_deref(),
                    )
                    .await;
                }
            };
            return match daemon_rpc(config.state_dir.clone(), CMD_APPROVAL_DECIDE, forward_bytes)
                .await
            {
                Ok(resp_bytes) => {
                    write_raw_json(&mut stream, 200, "OK", &resp_bytes, origin.as_deref()).await
                }
                Err(err) => {
                    let payload =
                        serde_json::json!({ "error": sanitize_gateway_error(&err.to_string()) });
                    write_json(&mut stream, 502, "Bad Gateway", &payload, origin.as_deref()).await
                }
            };
        }
    }

    if req.method == "POST" && req.path == "/api/v1/plugins/approve" {
        let approve_req: PluginApproveReq = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                let err = serde_json::json!({ "error": "invalid plugin approval payload" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        if !is_valid_plugin_id(&approve_req.plugin_id) {
            let err = serde_json::json!({ "error": "invalid plugin_id" });
            return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
        }
        if approve_req.approval_surface == SurfaceKind::TvKiosk {
            let err = serde_json::json!({ "error": "TV kiosk cannot approve plugins" });
            return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref()).await;
        }
        if approve_req.principal_kind != "User" {
            let err = serde_json::json!({ "error": "only User principals can approve plugins" });
            return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref()).await;
        }
        let forward_bytes = match serde_json::to_vec(&approve_req) {
            Ok(b) => b,
            Err(e) => {
                let err = serde_json::json!({ "error": sanitize_gateway_error(&e.to_string()) });
                return write_json(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    &err,
                    origin.as_deref(),
                )
                .await;
            }
        };
        return match daemon_rpc(
            config.state_dir.clone(),
            rpc_kind::PLUGIN_APPROVE,
            forward_bytes,
        )
        .await
        {
            Ok(resp_bytes) => {
                write_raw_json(&mut stream, 200, "OK", &resp_bytes, origin.as_deref()).await
            }
            Err(err) => {
                let payload =
                    serde_json::json!({ "error": sanitize_gateway_error(&err.to_string()) });
                write_json(&mut stream, 502, "Bad Gateway", &payload, origin.as_deref()).await
            }
        };
    }

    if req.method == "POST"
        && req.path == "/api/v1/mesh/pause"
        && let Err(msg) = validate_mesh_pause_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    let (cmd, payload) = match route_rest(&req) {
        Some(pair) => pair,
        None => {
            let err = serde_json::json!({ "error": "not found" });
            return write_json(&mut stream, 404, "Not Found", &err, origin.as_deref()).await;
        }
    };

    match daemon_rpc(config.state_dir.clone(), cmd, payload).await {
        Ok(resp_bytes) => {
            let final_bytes = if cmd == CMD_PAIR_LIST {
                redact_pair_list(&resp_bytes)
            } else {
                resp_bytes
            };
            write_raw_json(&mut stream, 200, "OK", &final_bytes, origin.as_deref()).await
        }
        Err(err) => {
            let payload = serde_json::json!({ "error": sanitize_gateway_error(&err.to_string()) });
            write_json(&mut stream, 502, "Bad Gateway", &payload, origin.as_deref()).await
        }
    }
}

fn extract_mermaid_fence(markdown: &str) -> String {
    let mut in_fence = false;
    let mut lines = Vec::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if !in_fence {
            if trimmed.eq_ignore_ascii_case("```mermaid") {
                in_fence = true;
            }
            continue;
        }
        if trimmed == "```" {
            break;
        }
        lines.push(line);
    }
    lines.join("\n")
}

fn is_kiosk_surface(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.contains("kiosk") || lower == "tv" || lower.starts_with("tv_") || lower.starts_with("tv-")
}

fn is_kiosk_forbidden_get(path: &str) -> bool {
    path == "/api/v1/identity/recovery/export" || path.starts_with("/api/v1/identity/recovery/")
}

fn has_unsafe_gateway_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn is_clean_gateway_param(raw: &str, max_len: usize, allow_empty: bool) -> bool {
    (allow_empty || !raw.is_empty())
        && raw.len() <= max_len
        && !raw.chars().any(has_unsafe_gateway_char)
}

fn is_clean_gateway_rel_path(raw: &str, allow_empty: bool) -> bool {
    if !is_clean_gateway_param(raw, 1024, allow_empty)
        || raw.starts_with('/')
        || raw.contains('\\')
        || raw.contains('%')
    {
        return false;
    }
    if raw.is_empty() {
        return allow_empty;
    }
    raw.split('/').all(|seg| seg != ".." && seg != ".")
}

fn is_clean_git_ref_param(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && !raw.starts_with('-')
        && !raw
            .chars()
            .any(|c| c.is_whitespace() || has_unsafe_gateway_char(c))
        && !raw.contains("..")
}

fn route_rest(req: &HttpRequest) -> Option<(u16, Vec<u8>)> {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/status") => Some((CMD_PING, Vec::new())),
        ("GET", "/api/v1/identity/status") => Some((CMD_ID_STATUS, Vec::new())),
        ("POST", "/api/v1/identity/init") => Some((CMD_ID_INIT, req.body.clone())),
        ("POST", "/api/v1/identity/unlink") => Some((CMD_ID_UNLINK, Vec::new())),
        ("GET", "/api/v1/identity/devices") => Some((CMD_ID_DEVICE_LIST, Vec::new())),
        ("POST", "/api/v1/identity/devices/add") => Some((CMD_ID_DEVICE_ADD, req.body.clone())),
        ("POST", "/api/v1/identity/devices/revoke") => {
            Some((CMD_ID_DEVICE_REVOKE, req.body.clone()))
        }
        ("POST", "/api/v1/identity/link-tv") => Some((CMD_ID_LINK_TV, req.body.clone())),
        ("GET", "/api/v1/identity/recovery/export") => Some((CMD_ID_RECOVERY_EXPORT, Vec::new())),
        ("POST", "/api/v1/identity/recovery/rotate") => {
            Some((CMD_ID_RECOVERY_ROTATE, req.body.clone()))
        }
        ("POST", "/api/v1/identity/vault/purge") => {
            Some((CMD_ID_VAULT_PURGE_CHUNK, req.body.clone()))
        }
        ("POST", "/api/v1/identity/policy/apply") => Some((CMD_ID_POLICY_APPLY, req.body.clone())),
        ("POST", "/api/v1/identity/federation/bind") => {
            Some((CMD_ID_FEDERATION_BIND, req.body.clone()))
        }
        ("GET", "/api/v1/identity/federation/list") => Some((CMD_ID_FEDERATION_LIST, Vec::new())),
        ("POST", "/api/v1/identity/federation/revoke") => {
            Some((CMD_ID_FEDERATION_REVOKE, req.body.clone()))
        }
        ("GET", "/api/v1/identity/profiles") => Some((CMD_ID_PROFILE_LIST, Vec::new())),
        ("POST", "/api/v1/identity/sync") => Some((CMD_ID_VAULT_SYNC, req.body.clone())),
        ("GET", "/api/v1/plan/items") => Some((rpc_kind::PLAN_LIST, Vec::new())),
        ("GET", "/api/v1/plan/item") => {
            let key = req.query.get("key")?.clone();
            let bytes = serde_json::to_vec(&PlanGetRequest { key }).ok()?;
            Some((rpc_kind::PLAN_GET, bytes))
        }
        ("POST", "/api/v1/plan/mutate") => Some((rpc_kind::PLAN_MUTATE, req.body.clone())),
        ("GET", "/api/v1/worktrees") => Some((CMD_WORKTREE_LIST, Vec::new())),
        ("POST", "/api/v1/worktrees") => Some((CMD_WORKTREE_CREATE, req.body.clone())),
        ("POST", "/api/v1/worktrees/status") => Some((CMD_WORKTREE_STATUS, req.body.clone())),
        ("POST", "/api/v1/worktrees/card") => Some((CMD_WORKTREE_UPDATE_CARD, req.body.clone())),
        ("POST", "/api/v1/worktrees/remove") => Some((CMD_WORKTREE_REMOVE, req.body.clone())),
        ("POST", "/api/v1/worktrees/diff") => Some((CMD_WORKTREE_DIFF, req.body.clone())),
        ("GET", "/api/v1/runs") => Some((CMD_RUN_LIST, Vec::new())),
        ("POST", "/api/v1/runs") => Some((CMD_RUN_CREATE, req.body.clone())),
        ("POST", "/api/v1/runs/update") => Some((CMD_RUN_UPDATE, req.body.clone())),
        ("GET", "/api/v1/tasks") => {
            let run_id = req.query.get("run_id")?.clone();
            let bytes = serde_json::to_vec(&TaskListReq { run_id }).ok()?;
            Some((CMD_TASK_LIST, bytes))
        }
        ("POST", "/api/v1/tasks") => Some((CMD_TASK_CREATE, req.body.clone())),
        ("POST", "/api/v1/tasks/update") => Some((CMD_TASK_UPDATE, req.body.clone())),
        ("POST", "/api/v1/workers/start") => Some((CMD_WORKER_START, req.body.clone())),
        ("POST", "/api/v1/workers/done") => Some((CMD_WORKER_DONE, req.body.clone())),
        ("POST", "/api/v1/inbox/send") => Some((CMD_MAILBOX_SEND, req.body.clone())),
        ("POST", "/api/v1/inbox/check") => Some((CMD_MAILBOX_CHECK, req.body.clone())),
        ("GET", "/api/v1/gates") => {
            let run_id = req.query.get("run_id")?.clone();
            let bytes = serde_json::to_vec(&GateListReq { run_id }).ok()?;
            Some((CMD_GATE_LIST, bytes))
        }
        ("POST", "/api/v1/gates") => Some((CMD_GATE_CREATE, req.body.clone())),
        ("POST", "/api/v1/gates/resolve") => Some((CMD_GATE_RESOLVE, req.body.clone())),
        ("GET", "/api/v1/sessions") => Some((CMD_SESSION_LIST, Vec::new())),
        ("POST", "/api/v1/sessions") => Some((CMD_SESSION_SPAWN, req.body.clone())),
        ("POST", "/api/v1/sessions/write") => Some((CMD_SESSION_WRITE, req.body.clone())),
        ("POST", "/api/v1/sessions/read") => Some((CMD_SESSION_READ, req.body.clone())),
        ("POST", "/api/v1/sessions/resize") => Some((CMD_SESSION_RESIZE, req.body.clone())),
        ("POST", "/api/v1/sessions/kill") => Some((CMD_SESSION_KILL, req.body.clone())),
        ("GET", "/api/v1/approvals") => Some((CMD_APPROVAL_LIST, Vec::new())),
        ("POST", "/api/v1/approvals/decide") => Some((CMD_APPROVAL_DECIDE, req.body.clone())),
        ("POST", "/api/v1/approvals/decide-signed") => {
            Some((CMD_APPROVAL_DECIDE_SIGNED, req.body.clone()))
        }
        ("POST", "/api/v1/approvals/device-check") => {
            Some((CMD_DEVICE_APPROVAL_CHECK, req.body.clone()))
        }
        ("GET", "/api/v1/chat/sessions") => {
            let include_archived = matches!(
                req.query.get("include_archived").map(String::as_str),
                Some("1" | "true")
            );
            let bytes = if include_archived {
                serde_json::to_vec(&ChatSessionListReq {
                    include_archived: true,
                })
                .ok()?
            } else {
                Vec::new()
            };
            Some((CMD_CHAT_SESSION_LIST, bytes))
        }
        ("POST", "/api/v1/chat/sessions") => Some((CMD_CHAT_SESSION_CREATE, req.body.clone())),
        ("POST", "/api/v1/chat/sessions/get") => Some((CMD_CHAT_SESSION_GET, req.body.clone())),
        ("POST", "/api/v1/chat/sessions/update") => {
            Some((CMD_CHAT_SESSION_UPDATE, req.body.clone()))
        }
        ("POST", "/api/v1/chat/sessions/delete") => {
            Some((CMD_CHAT_SESSION_DELETE, req.body.clone()))
        }
        ("POST", "/api/v1/chat/sessions/move") => Some((CMD_CHAT_SESSION_MOVE, req.body.clone())),
        ("POST", "/api/v1/chat/sessions/export") => {
            Some((CMD_CHAT_SESSION_EXPORT, req.body.clone()))
        }
        ("POST", "/api/v1/chat/sessions/import") => {
            Some((CMD_CHAT_SESSION_IMPORT, req.body.clone()))
        }
        ("POST", "/api/v1/chat/prompt") => Some((CMD_CHAT_PROMPT, req.body.clone())),
        ("POST", "/api/v1/chat/inbox/cancel") => Some((CMD_CHAT_INBOX_CANCEL, req.body.clone())),
        ("POST", "/api/v1/chat/interrupt") => Some((CMD_CHAT_INTERRUPT, req.body.clone())),
        ("POST", "/api/v1/chat/revert") => Some((CMD_CHAT_REVERT, req.body.clone())),
        ("POST", "/api/v1/chat/compact") => Some((CMD_CHAT_COMPACT, req.body.clone())),
        ("GET", "/api/v1/pins") => {
            let bytes = serde_json::to_vec(&PinSyncReq::default()).ok()?;
            Some((CMD_PIN_SYNC, bytes))
        }
        ("POST", "/api/v1/pins") => Some((CMD_PIN_SYNC, req.body.clone())),
        ("GET", "/api/v1/diffs/comments") => {
            let bytes = serde_json::to_vec(&DiffCommentListReq {
                file_path: req.query.get("file_path").cloned(),
                session_id: req.query.get("session_id").cloned(),
                worktree_id: req.query.get("worktree_id").cloned(),
            })
            .ok()?;
            Some((CMD_DIFF_COMMENT_LIST, bytes))
        }
        ("POST", "/api/v1/diffs/comments") => Some((CMD_DIFF_COMMENT_ADD, req.body.clone())),
        ("POST", "/api/v1/diffs/comments/resolve") => {
            Some((CMD_DIFF_COMMENT_RESOLVE, req.body.clone()))
        }
        ("GET", "/api/v1/pairs") => Some((CMD_PAIR_LIST, Vec::new())),
        ("POST", "/api/v1/pairs") => Some((CMD_PAIR_CREATE, req.body.clone())),
        ("POST", "/api/v1/pairs/exchange") => Some((CMD_PAIR_EXCHANGE, req.body.clone())),
        ("POST", "/api/v1/pairs/revoke") => Some((CMD_PAIR_REVOKE, req.body.clone())),
        ("POST", "/api/v1/push/register") => Some((CMD_PUSH_REGISTER, req.body.clone())),
        ("POST", "/api/v1/push/clear") => Some((CMD_PUSH_CLEAR, req.body.clone())),
        ("POST", "/api/v1/voice/session") => Some((CMD_VOICE_SESSION, req.body.clone())),
        ("POST", "/api/v1/auth/provider") => Some((CMD_AUTH_PROVIDER, req.body.clone())),
        ("GET", "/api/v1/quota/summary") => Some((rpc_kind::CMD_QUOTA_SUMMARY, Vec::new())),
        ("GET", "/api/v1/auth/pool") => Some((rpc_kind::CMD_POOL_STATUS, Vec::new())),
        ("POST", "/api/v1/auth/pool/action") => Some((rpc_kind::CMD_POOL_ACTION, req.body.clone())),
        ("GET", "/api/v1/machines") => Some((CMD_MACHINE_LIST, Vec::new())),
        ("POST", "/api/v1/machines") => Some((CMD_MACHINE_MANAGE, req.body.clone())),
        ("GET", "/api/v1/usage") => Some((CMD_USAGE_SUMMARY, Vec::new())),
        ("GET", "/api/v1/schedules") => Some((CMD_SCHEDULE_LIST, Vec::new())),
        ("POST", "/api/v1/schedules") => Some((CMD_SCHEDULE_CREATE, req.body.clone())),
        ("POST", "/api/v1/schedules/delete") => Some((CMD_SCHEDULE_DELETE, req.body.clone())),
        ("POST", "/api/v1/schedules/toggle") => Some((CMD_SCHEDULE_TOGGLE, req.body.clone())),
        ("POST", "/api/v1/schedules/run-now") => Some((CMD_SCHEDULE_RUN_NOW, req.body.clone())),
        ("GET", "/api/v1/customizations") => Some((CMD_CUSTOMIZATION_LIST, Vec::new())),
        ("GET", "/api/v1/subagents") => Some((CMD_SUBAGENT_LIST, Vec::new())),
        ("POST", "/api/v1/subagents/spawn") => Some((CMD_SUBAGENT_SPAWN, req.body.clone())),
        ("POST", "/api/v1/subagents/message") => Some((CMD_SUBAGENT_MESSAGE, req.body.clone())),
        ("POST", "/api/v1/subagents/kill") => Some((CMD_SUBAGENT_KILL, req.body.clone())),
        ("POST", "/api/v1/learn/draft") => Some((CMD_LEARN_DRAFT, req.body.clone())),
        ("POST", "/api/v1/learn/apply") => Some((CMD_LEARN_APPLY, req.body.clone())),
        ("GET", "/api/v1/settings/antigravity") => Some((CMD_SETTINGS_GET, Vec::new())),
        ("POST", "/api/v1/settings/antigravity") => Some((CMD_SETTINGS_UPDATE, req.body.clone())),
        ("POST", "/api/v1/browser/open") => Some((CMD_BROWSER_OPEN, req.body.clone())),
        ("POST", "/api/v1/browser/navigate") => Some((CMD_BROWSER_NAVIGATE, req.body.clone())),
        ("POST", "/api/v1/browser/snapshot") => Some((CMD_BROWSER_SNAPSHOT, req.body.clone())),
        ("POST", "/api/v1/browser/act") => Some((CMD_BROWSER_ACT, req.body.clone())),
        ("POST", "/api/v1/browser/add-to-chat") => {
            Some((CMD_BROWSER_ADD_TO_CHAT, req.body.clone()))
        }
        ("POST", "/api/v1/browser/logs") => Some((CMD_BROWSER_LOGS, req.body.clone())),
        ("POST", "/api/v1/sessions/fork") => Some((CMD_SESSION_FORK, req.body.clone())),
        ("POST", "/api/v1/pairs/approve") => Some((CMD_PAIR_APPROVE, req.body.clone())),
        ("POST", "/api/v1/worktrees/commit") => Some((CMD_WORKTREE_COMMIT, req.body.clone())),
        ("POST", "/api/v1/worktrees/push") => Some((CMD_WORKTREE_PUSH, req.body.clone())),
        ("POST", "/api/v1/worktrees/pr-draft") => Some((CMD_WORKTREE_PR_DRAFT, req.body.clone())),
        ("GET", "/api/v1/threads") => Some((CMD_THREAD_LIST, Vec::new())),
        ("POST", "/api/v1/threads") => Some((CMD_THREAD_CREATE, req.body.clone())),
        ("POST", "/api/v1/threads/model") => Some((CMD_THREAD_SWITCH_MODEL, req.body.clone())),
        ("POST", "/api/v1/threads/queue") => Some((CMD_THREAD_QUEUE_PUSH, req.body.clone())),
        ("GET", "/api/v1/threads/queue") => {
            let thread_id = req.query.get("thread_id")?.clone();
            let bytes = serde_json::to_vec(&ThreadQueueListReq { thread_id }).ok()?;
            Some((CMD_THREAD_QUEUE_LIST, bytes))
        }
        ("POST", "/api/v1/threads/handoff") => Some((CMD_THREAD_HANDOFF, req.body.clone())),
        ("POST", "/api/v1/threads/checkpoints") => {
            Some((CMD_THREAD_CHECKPOINT_CREATE, req.body.clone()))
        }
        ("GET", "/api/v1/threads/checkpoints") => {
            let thread_id = req.query.get("thread_id")?.clone();
            let bytes = serde_json::to_vec(&ThreadCheckpointListReq { thread_id }).ok()?;
            Some((CMD_THREAD_CHECKPOINT_LIST, bytes))
        }
        ("POST", "/api/v1/threads/checkpoints/revert") => {
            Some((CMD_THREAD_CHECKPOINT_REVERT, req.body.clone()))
        }
        ("POST", "/api/v1/threads/archive") => Some((CMD_THREAD_ARCHIVE, req.body.clone())),
        ("GET", "/api/v1/mcp/status") => Some((CMD_MCP_STATUS, Vec::new())),
        ("POST", "/api/v1/mcp/probe") => Some((CMD_MCP_PROBE, req.body.clone())),
        ("GET", "/api/v1/mcp/grants") => {
            let filter = McpGrantsListReq {
                session_id: req.query.get("session_id").cloned(),
                server_id: req.query.get("server_id").cloned(),
            };
            let bytes = serde_json::to_vec(&filter).ok()?;
            Some((CMD_MCP_GRANTS_LIST, bytes))
        }
        ("POST", "/api/v1/mcp/grant") => Some((CMD_MCP_GRANT, req.body.clone())),
        ("POST", "/api/v1/mcp/revoke") => Some((CMD_MCP_REVOKE, req.body.clone())),
        ("POST", "/api/v1/mcp/call") => Some((CMD_MCP_CALL, req.body.clone())),
        ("GET", "/api/v1/plugins") => Some((rpc_kind::PLUGIN_LIST, Vec::new())),
        ("GET", "/api/v1/plugins/explain") => {
            let plugin_id = req.query.get("id")?.clone();
            if !is_valid_plugin_id(&plugin_id) {
                return None;
            }
            let bytes = serde_json::to_vec(&PluginActionReq { plugin_id }).ok()?;
            Some((rpc_kind::PLUGIN_EXPLAIN, bytes))
        }
        ("GET", "/api/v1/plugins/slots") => Some((rpc_kind::PLUGIN_UI_SLOT_LIST, Vec::new())),
        ("POST", "/api/v1/plugins/install") => Some((rpc_kind::PLUGIN_INSTALL, req.body.clone())),
        ("POST", "/api/v1/plugins/enable") => Some((rpc_kind::PLUGIN_ENABLE, req.body.clone())),
        ("POST", "/api/v1/plugins/disable") => Some((rpc_kind::PLUGIN_DISABLE, req.body.clone())),
        ("POST", "/api/v1/plugins/remove") => Some((rpc_kind::PLUGIN_REMOVE, req.body.clone())),
        ("POST", "/api/v1/plugins/approve") => Some((rpc_kind::PLUGIN_APPROVE, req.body.clone())),
        ("POST", "/api/v1/plugins/revoke") => Some((rpc_kind::PLUGIN_REVOKE, req.body.clone())),
        ("POST", "/api/v1/plugins/crl-gossip") => {
            Some((rpc_kind::PLUGIN_CRL_GOSSIP_INGEST, req.body.clone()))
        }
        ("GET", "/api/v1/mesh/status") => Some((rpc_kind::CMD_MESH_STATUS, Vec::new())),
        ("GET", "/api/v1/mesh/peers") => Some((rpc_kind::CMD_MESH_LIST_PEERS, Vec::new())),
        ("POST", "/api/v1/mesh/enable") => Some((rpc_kind::CMD_MESH_ENABLE, req.body.clone())),
        ("POST", "/api/v1/mesh/disable") => Some((rpc_kind::CMD_MESH_DISABLE, Vec::new())),
        ("POST", "/api/v1/mesh/pause") => Some((rpc_kind::CMD_MESH_PAUSE, req.body.clone())),
        ("GET", "/api/v1/daemon/delta") => Some((srx_proto::CMD_DELTA_SNAPSHOT, Vec::new())),
        ("POST", "/api/v1/daemon/delta/fork") => {
            Some((srx_proto::CMD_DELTA_WORKTREE_FORK, req.body.clone()))
        }
        ("POST", "/api/v1/daemon/delta/switch") => {
            Some((srx_proto::CMD_DELTA_WORKTREE_SWITCH, req.body.clone()))
        }
        ("POST", "/api/v1/daemon/delta/rewind") => {
            Some((srx_proto::CMD_DELTA_REWIND, req.body.clone()))
        }
        ("POST", "/api/v1/daemon/delta/blame") => {
            Some((srx_proto::CMD_DELTA_BLAME, req.body.clone()))
        }
        ("POST", "/api/v1/daemon/delta/comment") => {
            Some((srx_proto::CMD_DELTA_COMMENT, req.body.clone()))
        }
        ("POST", "/api/v1/daemon/delta/share") => {
            Some((srx_proto::CMD_DELTA_SHARE, req.body.clone()))
        }
        ("GET", "/api/v1/index/status") => Some((CMD_INDEX_STATUS, Vec::new())),
        ("GET", "/api/v1/verify/status") => Some((CMD_VERIFY_STATUS, Vec::new())),
        ("POST", "/api/v1/verify/self-test") => Some((CMD_VERIFY_SELF_TEST, Vec::new())),
        ("GET", "/api/v1/relay/status") => Some((CMD_RELAY_STATUS, Vec::new())),
        ("POST", "/api/v1/relay/probe") => Some((CMD_RELAY_PROBE, Vec::new())),
        ("GET", "/api/v1/ide/state") => Some((CMD_IDE_STATE, Vec::new())),
        ("POST", "/api/v1/ide/import-vscode") => Some((CMD_IDE_IMPORT_VSCODE, Vec::new())),
        ("GET", "/api/v1/workers/health") => Some((CMD_WEBVIEW_HEALTH, Vec::new())),
        ("POST", "/api/v1/workers/restart") => Some((CMD_WEBVIEW_RESTART, req.body.clone())),
        ("POST", "/api/v1/media/open") => Some((CMD_MEDIA_STAT_RANGE, req.body.clone())),
        ("POST", "/api/v1/files/list") => Some((CMD_WORKSPACE_FILE_LIST, req.body.clone())),
        ("POST", "/api/v1/files/read") => Some((CMD_WORKSPACE_FILE_READ, req.body.clone())),
        ("POST", "/api/v1/plugins/slot-action") => {
            Some((rpc_kind::PLUGIN_UI_SLOT_ACTION, req.body.clone()))
        }
        ("GET", "/api/v1/files/list") => {
            let worktree_id = req.query.get("worktree_id").cloned().unwrap_or_default();
            let rel_dir = req.query.get("rel_dir").cloned().unwrap_or_default();
            if !is_clean_gateway_param(&worktree_id, 128, true)
                || !is_clean_gateway_rel_path(&rel_dir, true)
            {
                return None;
            }
            let limit = req
                .query
                .get("limit")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(100)
                .clamp(1, 500);
            let cursor = req.query.get("cursor").cloned();
            if cursor
                .as_deref()
                .is_some_and(|c| !is_clean_gateway_param(c, 256, false))
            {
                return None;
            }
            let bytes = serde_json::to_vec(&WorkspaceFileListReq {
                worktree_id,
                rel_dir,
                limit,
                cursor,
            })
            .ok()?;
            Some((CMD_WORKSPACE_FILE_LIST, bytes))
        }
        ("GET", "/api/v1/files/read") => {
            let rel_path = req.query.get("rel_path")?.clone();
            let worktree_id = req.query.get("worktree_id").cloned().unwrap_or_default();
            if !is_clean_gateway_rel_path(&rel_path, false)
                || !is_clean_gateway_param(&worktree_id, 128, true)
            {
                return None;
            }
            let offset = req
                .query
                .get("offset")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let max_bytes = req
                .query
                .get("max_bytes")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(65_536)
                .clamp(1, 1_048_576);
            let bytes = serde_json::to_vec(&WorkspaceFileReadReq {
                worktree_id,
                rel_path,
                offset,
                max_bytes,
            })
            .ok()?;
            Some((CMD_WORKSPACE_FILE_READ, bytes))
        }
        ("GET", "/api/v1/diff/summary") => {
            let worktree_id = req.query.get("worktree_id").cloned().unwrap_or_default();
            let base_ref = req.query.get("base_ref").cloned();
            if !is_clean_gateway_param(&worktree_id, 128, true)
                || base_ref
                    .as_deref()
                    .is_some_and(|r| !is_clean_git_ref_param(r))
            {
                return None;
            }
            let bytes = serde_json::to_vec(&WorktreeDiffSummaryReq {
                worktree_id,
                base_ref,
            })
            .ok()?;
            Some((CMD_WORKTREE_DIFF_SUMMARY, bytes))
        }
        ("GET", "/api/v1/diff/file") => {
            let rel_path = req.query.get("rel_path")?.clone();
            let worktree_id = req.query.get("worktree_id").cloned().unwrap_or_default();
            let base_ref = req.query.get("base_ref").cloned();
            if !is_clean_gateway_rel_path(&rel_path, false)
                || !is_clean_gateway_param(&worktree_id, 128, true)
                || base_ref
                    .as_deref()
                    .is_some_and(|r| !is_clean_git_ref_param(r))
            {
                return None;
            }
            let bytes = serde_json::to_vec(&WorktreeDiffFileReq {
                worktree_id,
                rel_path,
                base_ref,
            })
            .ok()?;
            Some((CMD_WORKTREE_DIFF_FILE, bytes))
        }
        ("GET", "/api/v1/media/stat") => {
            let rel_path = req.query.get("rel_path")?.clone();
            let worktree_id = req.query.get("worktree_id").cloned().unwrap_or_default();
            if !is_clean_gateway_rel_path(&rel_path, false)
                || !is_clean_gateway_param(&worktree_id, 128, true)
            {
                return None;
            }
            let bytes = serde_json::to_vec(&MediaStatRangeReq {
                worktree_id,
                rel_path,
            })
            .ok()?;
            Some((CMD_MEDIA_STAT_RANGE, bytes))
        }
        ("GET", "/api/v1/tasks/summary") => {
            let include_completed = req
                .query
                .get("include_completed")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
            let limit = req
                .query
                .get("limit")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(64)
                .clamp(1, 512);
            let bytes = serde_json::to_vec(&BgTasksSummaryReq {
                include_completed,
                limit,
            })
            .ok()?;
            Some((CMD_BG_TASKS_SUMMARY, bytes))
        }
        ("GET", "/api/v1/webview/health") => Some((CMD_WEBVIEW_HEALTH, Vec::new())),
        ("POST", "/api/v1/webview/restart") => Some((CMD_WEBVIEW_RESTART, req.body.clone())),
        _ => None,
    }
}

fn extract_token(req: &HttpRequest) -> Option<Zeroizing<String>> {
    let raw = if let Some(auth) = req.headers.get("authorization")
        && let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        && !tok.trim().is_empty()
    {
        Some(tok.trim())
    } else if req.path == "/api/v1/events/sse" || req.path == "/api/v1/sessions/ws" {
        req.query.get("token").map(String::as_str)
    } else {
        None
    }?;
    if raw.is_empty()
        || raw.len() > MAX_GATEWAY_BEARER_TOKEN_BYTES
        || raw
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return None;
    }
    Some(Zeroizing::new(raw.to_owned()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthPrincipal {
    Admin,
    ReadOnlyKiosk,
}

fn redact_pair_list(raw: &[u8]) -> Vec<u8> {
    let Ok(mut pairs) = serde_json::from_slice::<Vec<PairedDeviceRecord>>(raw) else {
        return b"[]".to_vec();
    };
    for p in &mut pairs {
        p.ticket_code = "[redacted]".to_owned();
    }
    serde_json::to_vec(&pairs).unwrap_or_else(|_| b"[]".to_vec())
}

async fn authorize_token(config: &GatewayConfig, presented: &str) -> Option<AuthPrincipal> {
    if let Some(expected) = config.bearer_token.as_deref()
        && !expected.is_empty()
        && constant_time_str_eq(presented, expected)
    {
        return Some(AuthPrincipal::Admin);
    }
    // Fall back to active, non-revoked, non-expired pairing tickets from `srxd`.
    let Ok(pair_bytes) = daemon_rpc(config.state_dir.clone(), CMD_PAIR_LIST, Vec::new()).await
    else {
        return None;
    };
    let Ok(pairs) = serde_json::from_slice::<Vec<PairedDeviceRecord>>(&pair_bytes) else {
        return None;
    };
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let mut matched = false;
    let mut is_kiosk = false;
    for p in &pairs {
        let eq = constant_time_str_eq(presented, &p.ticket_code);
        let active = !p.revoked && p.approved && p.expires_ns >= now_ns;
        if active && eq {
            matched = true;
            is_kiosk |= is_kiosk_surface(&p.surface);
        }
    }
    if !matched {
        None
    } else if is_kiosk {
        Some(AuthPrincipal::ReadOnlyKiosk)
    } else {
        Some(AuthPrincipal::Admin)
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = digest(&SHA256, a.as_bytes());
    let db = digest(&SHA256, b.as_bytes());
    bool::from(da.as_ref().ct_eq(db.as_ref()))
}

struct StopFlagGuard(Arc<AtomicBool>);

impl Drop for StopFlagGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[cfg(unix)]
fn spawn_swarm_event_bridge(
    state_dir: PathBuf,
    stop: Arc<AtomicBool>,
) -> tokio::sync::mpsc::Receiver<SwarmPushEvent> {
    use std::os::unix::fs::FileTypeExt;
    use tokio::sync::mpsc::error::TrySendError;

    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::task::spawn_blocking(move || {
        if validate_gateway_state_dir(&state_dir).is_err() {
            return;
        }
        let sock = state_dir.join("client.sock");
        let Ok(meta) = std::fs::symlink_metadata(&sock) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return;
        }
        let Ok(mut client) = LocalRpcClient::connect(&sock, SocketPlane::Client) else {
            return;
        };
        let Ok(body) = serde_json::to_vec(&SwarmEventSubscribeRequest {
            run_id: None,
            max_events: 0,
        }) else {
            return;
        };
        if client
            .call_raw(rpc_kind::SWARM_EVENT_SUBSCRIBE, body)
            .is_err()
        {
            return;
        }
        if client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .is_err()
        {
            return;
        }
        while !stop.load(Ordering::Acquire) && !tx.is_closed() {
            match client.try_recv_push() {
                Ok(Some((_hdr, env))) if env.kind == rpc_kind::SWARM_EVENT_PUSH => {
                    if let Ok(ev) = serde_json::from_slice::<SwarmPushEvent>(&env.body_bytes) {
                        match tx.try_send(ev) {
                            Ok(()) | Err(TrySendError::Full(_)) => {}
                            Err(TrySendError::Closed(_)) => break,
                        }
                    }
                }
                Ok(Some(_)) | Ok(None) => continue,
                Err(_) => break,
            }
        }
    });
    rx
}

#[cfg(not(unix))]
fn spawn_swarm_event_bridge(
    _state_dir: PathBuf,
    _stop: Arc<AtomicBool>,
) -> tokio::sync::mpsc::Receiver<SwarmPushEvent> {
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    rx
}

fn push_bounded_swarm_event(
    ring: &mut VecDeque<SwarmPushEvent>,
    max_seq: &mut u64,
    ev: SwarmPushEvent,
) -> bool {
    if ev.seq > 0 && ev.seq <= *max_seq {
        return false;
    }
    *max_seq = (*max_seq).max(ev.seq);
    while ring.len() >= MAX_SSE_SWARM_EVENTS {
        ring.pop_front();
    }
    ring.push_back(ev);
    true
}

async fn recv_swarm_opt(
    rx: &mut Option<tokio::sync::mpsc::Receiver<SwarmPushEvent>>,
) -> Option<SwarmPushEvent> {
    match rx.as_mut() {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

fn cap_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

const MAX_P256_FIELD_BYTES: usize = 128;
const MAX_P256_SIG_HEX_BYTES: usize = 256;
const MAX_P256_DEVICES: usize = 4_096;
const MAX_P256_NONCES_PER_DEVICE: usize = 1_024;

type P256NonceWindow = (BTreeSet<[u8; 32]>, VecDeque<[u8; 32]>);

fn p256_seen_nonces() -> &'static Mutex<BTreeMap<String, P256NonceWindow>> {
    static NONCES: OnceLock<Mutex<BTreeMap<String, P256NonceWindow>>> = OnceLock::new();
    NONCES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn p256_pinned_keys() -> &'static Mutex<BTreeMap<String, Vec<u8>>> {
    static KEYS: OnceLock<Mutex<BTreeMap<String, Vec<u8>>>> = OnceLock::new();
    KEYS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn validate_p256_field(name: &'static str, val: &str) -> Result<(), &'static str> {
    if val.is_empty()
        || val != val.trim()
        || val.len() > MAX_P256_FIELD_BYTES
        || val.contains('|')
        || val
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || crate::is_invisible_format(c))
    {
        return Err(name);
    }
    Ok(())
}

fn hex_decode_exact(raw: &str) -> Result<Vec<u8>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err("invalid hex length");
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = hex_val(bytes[i]).ok_or("invalid hex character")?;
        let lo = hex_val(bytes[i + 1]).ok_or("invalid hex character")?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn verify_p256_approval(req: &ApprovalDecideSignedReq) -> Result<(), &'static str> {
    validate_p256_field("invalid approval_id", &req.approval_id)?;
    validate_p256_field("invalid device_id", &req.device_id)?;
    validate_p256_field("invalid nonce", &req.nonce)?;
    if req.allow && !req.biometric_verified {
        return Err("biometric verification is required for P-256 approvals");
    }
    if req.pubkey_hex.trim().len() != 130 {
        return Err("P-256 public key hex must be exactly 130 characters");
    }
    if req.signature_hex.trim().len() > MAX_P256_SIG_HEX_BYTES {
        return Err("P-256 signature hex exceeds maximum length");
    }
    let pubkey = hex_decode_exact(&req.pubkey_hex)?;
    if pubkey.len() != 65 || pubkey[0] != 0x04 {
        return Err("P-256 public key must be 65-byte uncompressed SEC1");
    }
    let sig = hex_decode_exact(&req.signature_hex)?;
    let msg = format!(
        "srx-approve-v1|{}|{}|{}|{}",
        req.approval_id, req.allow, req.device_id, req.nonce
    );
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &pubkey)
        .verify(msg.as_bytes(), &sig)
        .map_err(|_| "invalid P-256 ECDSA signature")?;
    {
        let mut pins = p256_pinned_keys()
            .lock()
            .map_err(|_| "device key pin store unavailable")?;
        if let Some(existing) = pins.get(&req.device_id) {
            if !bool::from(existing.as_slice().ct_eq(pubkey.as_slice())) {
                return Err("P-256 public key does not match pinned device key");
            }
        } else {
            if pins.len() >= MAX_P256_DEVICES {
                return Err("device key pin store full");
            }
            pins.insert(req.device_id.clone(), pubkey);
        }
    }
    let nonce_digest = digest(
        &SHA256,
        format!("{}|{}", req.device_id, req.nonce).as_bytes(),
    );
    let mut key = [0u8; 32];
    key.copy_from_slice(nonce_digest.as_ref());
    let mut seen = p256_seen_nonces()
        .lock()
        .map_err(|_| "nonce store unavailable")?;
    if !seen.contains_key(&req.device_id) && seen.len() >= MAX_P256_DEVICES {
        return Err("nonce store device capacity reached");
    }
    let (set, order) = seen
        .entry(req.device_id.clone())
        .or_insert_with(|| (BTreeSet::new(), VecDeque::new()));
    if set.contains(&key) {
        return Err("replayed P-256 approval nonce");
    }
    if order.len() >= MAX_P256_NONCES_PER_DEVICE
        && let Some(oldest) = order.pop_front()
    {
        set.remove(&oldest);
    }
    set.insert(key);
    order.push_back(key);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_sse_v2(
    stream: TcpStream,
    config: Arc<GatewayConfig>,
    broker: Arc<DaemonEventBroker>,
    shutdown: Arc<Notify>,
    origin: Option<&str>,
    token: Zeroizing<String>,
    last_event_id: u64,
    deprecated_token: bool,
) -> Result<(), RelayError> {
    handle_sse_v2_with_keepalive(
        stream,
        config,
        broker,
        shutdown,
        origin,
        token,
        last_event_id,
        deprecated_token,
        Duration::from_secs(15),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_sse_v2_with_keepalive(
    mut stream: TcpStream,
    config: Arc<GatewayConfig>,
    broker: Arc<DaemonEventBroker>,
    shutdown: Arc<Notify>,
    origin: Option<&str>,
    token: Zeroizing<String>,
    last_event_id: u64,
    deprecated_token: bool,
    keepalive_interval: Duration,
) -> Result<(), RelayError> {
    let cors_hdr = origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let dep_hdr = if deprecated_token {
        "Deprecation: true\r\n"
    } else {
        ""
    };
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nConnection: keep-alive\r\n{dep_hdr}{cors_hdr}\r\n"
    );
    write_all_timeout(&mut stream, headers.as_bytes()).await?;

    let (backlog, mut rx, resync_required) = broker.subscribe(last_event_id);
    if resync_required {
        let frame = "event: resync_required\ndata: {\"reason\":\"ring_overflow\"}\n\n";
        write_all_timeout(&mut stream, frame.as_bytes()).await?;
    }
    let mut max_seen = last_event_id;
    for ev in backlog {
        if !is_valid_sse_v2_topic(&ev.topic) || ev.payload_json.len() > MAX_SSE_V2_PAYLOAD_BYTES {
            continue;
        }
        let frame = format_sse_v2_frame(&ev);
        if write_all_timeout(&mut stream, frame.as_bytes())
            .await
            .is_err()
        {
            return Ok(());
        }
        max_seen = max_seen.max(ev.seq);
    }

    let mut keepalive = tokio::time::interval(keepalive_interval);
    keepalive.tick().await;
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = keepalive.tick() => {
                if authorize_token(&config, &token).await.is_none() {
                    break;
                }
                if write_all_timeout(&mut stream, b": keepalive\n\n").await.is_err() {
                    break;
                }
            }
            recv_res = rx.recv() => {
                match recv_res {
                    Ok(ev) => {
                        if ev.seq > 0 && ev.seq <= max_seen {
                            continue;
                        }
                        if !is_valid_sse_v2_topic(&ev.topic)
                            || ev.payload_json.len() > MAX_SSE_V2_PAYLOAD_BYTES
                        {
                            continue;
                        }
                        let frame = format_sse_v2_frame(&ev);
                        if write_all_timeout(&mut stream, frame.as_bytes()).await.is_err() {
                            break;
                        }
                        max_seen = max_seen.max(ev.seq);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // FF-065 slow-client drop with explicit resync signal.
                        let _ = write_all_timeout(
                            &mut stream,
                            b"event: resync_required\ndata: {\"reason\":\"slow_client\"}\n\n",
                        )
                        .await;
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_sse(
    mut stream: TcpStream,
    config: Arc<GatewayConfig>,
    broker: Arc<DaemonEventBroker>,
    shutdown: Arc<Notify>,
    origin: Option<&str>,
    token: Zeroizing<String>,
    last_event_id: u64,
    deprecated_token: bool,
) -> Result<(), RelayError> {
    let cors_hdr = origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let dep_hdr = if deprecated_token {
        "Deprecation: true\r\n"
    } else {
        ""
    };
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nConnection: keep-alive\r\n{dep_hdr}{cors_hdr}\r\n"
    );
    write_all_timeout(&mut stream, headers.as_bytes()).await?;

    let stop = Arc::new(AtomicBool::new(false));
    let _stop_guard = StopFlagGuard(Arc::clone(&stop));
    let mut swarm_rx = Some(spawn_swarm_event_bridge(config.state_dir.clone(), stop));
    let mut swarm_ring: VecDeque<SwarmPushEvent> = VecDeque::new();
    let mut max_seq = last_event_id;

    if let Some(rx) = swarm_rx.as_mut()
        && let Ok(opt_ev) = tokio::time::timeout(Duration::from_millis(80), rx.recv()).await
    {
        match opt_ev {
            Some(first_ev) => {
                let _ = push_bounded_swarm_event(&mut swarm_ring, &mut max_seq, first_ev);
                for _ in 0..MAX_SSE_SWARM_EVENTS {
                    let Ok(ev) = rx.try_recv() else {
                        break;
                    };
                    let _ = push_bounded_swarm_event(&mut swarm_ring, &mut max_seq, ev);
                }
            }
            None => {
                swarm_rx = None;
            }
        }
    }

    let (mut last_quota_revision, initial_quota_json) =
        fetch_quota_summary(&config.state_dir).await;
    let mut last_snapshot = if let Some(cached) = broker.cached_snapshot(Duration::from_secs(1)) {
        cached
    } else {
        let fresh =
            build_snapshot(&config.state_dir, &swarm_ring, initial_quota_json.as_ref()).await;
        broker.store_snapshot(fresh.clone());
        fresh
    };
    let first = format!("event: snapshot\ndata: {last_snapshot}\n\n");
    write_all_timeout(&mut stream, first.as_bytes()).await?;

    let mut tick_count = 0u64;
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.tick().await;
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            ev_opt = recv_swarm_opt(&mut swarm_rx) => {
                match ev_opt {
                    None => {
                        swarm_rx = None;
                    }
                    Some(first_ev) => {
                        let mut batch = Vec::with_capacity(8);
                        batch.push(first_ev);
                        if let Some(rx) = swarm_rx.as_mut() {
                            for _ in 0..MAX_SSE_SWARM_EVENTS {
                                let Ok(next_ev) = rx.try_recv() else {
                                    break;
                                };
                                batch.push(next_ev);
                            }
                        }
                        let mut saw_new = false;
                        for ev in batch {
                            if push_bounded_swarm_event(&mut swarm_ring, &mut max_seq, ev.clone()) {
                                saw_new = true;
                                if let Ok(json_ev) = serde_json::to_string(&ev) {
                                    let frame = format!(
                                        "id: {}\nevent: swarm\ndata: {json_ev}\n\n",
                                        ev.seq
                                    );
                                    if write_all_timeout(&mut stream, frame.as_bytes()).await.is_err() {
                                        return Ok(());
                                    }
                                }
                            }
                        }
                        if saw_new {
                            let (rev, qjson) = fetch_quota_summary(&config.state_dir).await;
                            if rev != last_quota_revision
                                && let Some(ref qv) = qjson
                            {
                                last_quota_revision = rev;
                                let qframe = format!("event: quota\ndata: {qv}\n\n");
                                if write_all_timeout(&mut stream, qframe.as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            let snap = build_snapshot(&config.state_dir, &swarm_ring, qjson.as_ref()).await;
                            if snap != last_snapshot {
                                let frame = format!("event: snapshot\ndata: {snap}\n\n");
                                if write_all_timeout(&mut stream, frame.as_bytes()).await.is_err() {
                                    break;
                                }
                                last_snapshot = snap;
                            }
                        }
                    }
                }
            }
            _ = interval.tick() => {
                tick_count = tick_count.saturating_add(1);
                if tick_count.is_multiple_of(15) && authorize_token(&config, &token).await.is_none() {
                    break;
                }
                let (rev, qjson) = fetch_quota_summary(&config.state_dir).await;
                let quota_changed = rev != last_quota_revision;
                if quota_changed {
                    last_quota_revision = rev;
                    if let Some(ref qv) = qjson {
                        let qframe = format!("event: quota\ndata: {qv}\n\n");
                        if write_all_timeout(&mut stream, qframe.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
                if quota_changed || tick_count.is_multiple_of(5) {
                    let snap = build_snapshot(&config.state_dir, &swarm_ring, qjson.as_ref()).await;
                    if snap != last_snapshot {
                        let frame = format!("event: snapshot\ndata: {snap}\n\n");
                        if write_all_timeout(&mut stream, frame.as_bytes()).await.is_err() {
                            break;
                        }
                        last_snapshot = snap;
                    }
                } else if tick_count.is_multiple_of(15)
                    && write_all_timeout(&mut stream, b"event: heartbeat\ndata: {}\n\n").await.is_err()
                {
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn fetch_quota_summary(state_dir: &Path) -> (u64, Option<serde_json::Value>) {
    let Ok(bytes) = daemon_rpc(
        state_dir.to_path_buf(),
        rpc_kind::CMD_QUOTA_SUMMARY,
        Vec::new(),
    )
    .await
    else {
        return (0, None);
    };
    let Ok(parsed) = serde_json::from_slice::<QuotaSummaryResp>(&bytes) else {
        return (0, None);
    };
    let rev = parsed.quota_revision;
    let val = serde_json::to_value(&parsed).ok();
    (rev, val)
}

async fn build_snapshot(
    state_dir: &Path,
    swarm_events: &VecDeque<SwarmPushEvent>,
    quota_json: Option<&serde_json::Value>,
) -> String {
    let worktrees = daemon_rpc(state_dir.to_path_buf(), CMD_WORKTREE_LIST, Vec::new())
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .unwrap_or_else(|| serde_json::json!([]));
    let runs = daemon_rpc(state_dir.to_path_buf(), CMD_RUN_LIST, Vec::new())
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .unwrap_or_else(|| serde_json::json!([]));
    let sessions = daemon_rpc(state_dir.to_path_buf(), CMD_SESSION_LIST, Vec::new())
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .unwrap_or_else(|| serde_json::json!([]));
    let approvals = daemon_rpc(state_dir.to_path_buf(), CMD_APPROVAL_LIST, Vec::new())
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .unwrap_or_else(|| serde_json::json!([]));
    let plan_items = daemon_rpc(state_dir.to_path_buf(), rpc_kind::PLAN_LIST, Vec::new())
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.get("items").and_then(|i| i.as_array()).cloned())
        .map(|mut arr| {
            arr.truncate(MAX_PLAN_ITEMS_SNAPSHOT);
            serde_json::Value::Array(arr)
        })
        .unwrap_or_else(|| serde_json::json!([]));
    let plan_mermaid = daemon_rpc(state_dir.to_path_buf(), CMD_PLAN_GRAPH, Vec::new())
        .await
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|md| {
            let fence = extract_mermaid_fence(&md);
            cap_utf8_bytes(&fence, MAX_PLAN_MERMAID_BYTES).to_owned()
        })
        .unwrap_or_default();
    let swarm_json = serde_json::to_value(swarm_events).unwrap_or_else(|_| serde_json::json!([]));
    serde_json::json!({
        "worktrees": worktrees,
        "runs": runs,
        "sessions": sessions,
        "approvals": approvals,
        "plan_items": plan_items,
        "plan_mermaid": plan_mermaid,
        "swarm_events": swarm_json,
        "quota": quota_json.cloned().unwrap_or(serde_json::Value::Null),
    })
    .to_string()
}

/// Computes RFC 6455 `Sec-WebSocket-Accept` with `ring` SHA-1 and inline base64.
pub fn compute_websocket_accept(client_key: &str) -> String {
    let mut input = String::with_capacity(client_key.len() + WS_GUID.len());
    input.push_str(client_key.trim());
    input.push_str(WS_GUID);
    let sum = digest(&SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes());
    base64_encode(sum.as_ref())
}

fn is_valid_ws_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    bytes.len() == 24
        && bytes.ends_with(b"==")
        && bytes[..22]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
}

async fn handle_ws(
    mut stream: TcpStream,
    config: Arc<GatewayConfig>,
    shutdown: Arc<Notify>,
    ws_key: &str,
    session_id: String,
    token: Zeroizing<String>,
    principal: AuthPrincipal,
) -> Result<(), RelayError> {
    let accept = compute_websocket_accept(ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    write_all_timeout(&mut stream, handshake.as_bytes()).await?;

    let mut after_seq = 0u64;
    let mut ws_ticks = 0u64;
    let mut poll = tokio::time::interval(Duration::from_millis(40));
    let mut read_buf = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        tokio::select! {
            _ = shutdown.notified() => {
                let _ = write_ws_frame(&mut stream, 0x8, &[]).await;
                break;
            }
            _ = poll.tick() => {
                ws_ticks = ws_ticks.saturating_add(1);
                if ws_ticks.is_multiple_of(WS_REAUTH_TICKS)
                    && authorize_token(&config, &token).await.is_none()
                {
                    let _ = write_ws_frame(&mut stream, 0x8, &1008u16.to_be_bytes()).await;
                    break;
                }
                let req_bytes = match serde_json::to_vec(&SessionReadReq {
                    session_id: session_id.clone(),
                    after_seq,
                    max_bytes: None,
                }) {
                    Ok(b) => b,
                    Err(_) => continue,
                };
                if let Ok(resp_bytes) = daemon_rpc(config.state_dir.clone(), CMD_SESSION_READ, req_bytes).await
                    && let Ok(resp) = serde_json::from_slice::<SessionReadResp>(&resp_bytes)
                {
                    after_seq = resp.next_seq;
                    if !resp.data_utf8.is_empty()
                        && write_ws_frame(&mut stream, 0x1, resp.data_utf8.as_bytes()).await.is_err()
                    {
                        break;
                    }
                }
            }
            read_res = stream.read(&mut tmp) => {
                let Ok(n) = read_res else { break };
                if n == 0 {
                    break;
                }
                if read_buf.len().saturating_add(n) > MAX_WS_READ_BUF_BYTES {
                    let _ = write_ws_frame(&mut stream, 0x8, &1009u16.to_be_bytes()).await;
                    break;
                }
                read_buf.extend_from_slice(&tmp[..n]);
                loop {
                    let parsed = match parse_ws_frame(&read_buf) {
                        Ok(opt) => opt,
                        Err(_) => {
                            let _ = write_ws_frame(&mut stream, 0x8, &1002u16.to_be_bytes()).await;
                            return Ok(());
                        }
                    };
                    let Some((opcode, payload, consumed)) = parsed else {
                        break;
                    };
                    read_buf.drain(..consumed);
                    match opcode {
                        0x1 => {
                            if principal == AuthPrincipal::ReadOnlyKiosk {
                                let _ = write_ws_frame(&mut stream, 0x8, &1008u16.to_be_bytes()).await;
                                return Ok(());
                            }
                            let Ok(text_ref) = std::str::from_utf8(&payload) else {
                                let _ = write_ws_frame(&mut stream, 0x8, &1007u16.to_be_bytes()).await;
                                return Ok(());
                            };
                            let text = text_ref.to_owned();
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
                                && val.get("type").and_then(serde_json::Value::as_str) == Some("resize")
                                && let (Some(cols), Some(rows)) = (
                                    val.get("cols").and_then(serde_json::Value::as_u64),
                                    val.get("rows").and_then(serde_json::Value::as_u64),
                                )
                            {
                                let resize = SessionResizeReq {
                                    session_id: session_id.clone(),
                                    cols: cols.clamp(20, 400) as u16,
                                    rows: rows.clamp(5, 200) as u16,
                                };
                                if let Ok(bytes) = serde_json::to_vec(&resize) {
                                    let _ = daemon_rpc(config.state_dir.clone(), CMD_SESSION_RESIZE, bytes).await;
                                }
                            } else {
                                let write_req = SessionWriteReq {
                                    session_id: session_id.clone(),
                                    data_utf8: text,
                                };
                                if let Ok(bytes) = serde_json::to_vec(&write_req) {
                                    let _ = daemon_rpc(config.state_dir.clone(), CMD_SESSION_WRITE, bytes).await;
                                }
                            }
                        }
                        0x9 => {
                            let _ = write_ws_frame(&mut stream, 0xA, &payload).await;
                        }
                        0x8 => {
                            let _ = write_ws_frame(&mut stream, 0x8, &[]).await;
                            return Ok(());
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(())
}

async fn write_ws_frame(
    stream: &mut TcpStream,
    opcode: u8,
    payload: &[u8],
) -> Result<(), RelayError> {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len <= 125 {
        frame.push(len as u8);
    } else if len <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    write_all_timeout(stream, &frame).await
}

fn parse_ws_frame(buf: &[u8]) -> Result<Option<(u8, Vec<u8>, usize)>, RelayError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = (buf[0] & 0x80) != 0;
    if (buf[0] & 0x70) != 0 {
        return Err(RelayError::ConfigInvalid {
            detail: "WebSocket reserved bits must be zero".to_owned(),
        });
    }
    let opcode = buf[0] & 0x0f;
    if !fin || opcode == 0x0 || !matches!(opcode, 0x1 | 0x2 | 0x8 | 0x9 | 0xA) {
        return Err(RelayError::ConfigInvalid {
            detail: format!("unsupported or fragmented WebSocket opcode {opcode:#x}"),
        });
    }
    let masked = (buf[1] & 0x80) != 0;
    if !masked {
        return Err(RelayError::ConfigInvalid {
            detail: "client must mask WebSocket frames".to_owned(),
        });
    }
    let len_code = (buf[1] & 0x7f) as usize;
    let mut offset = 2usize;
    let payload_len = if len_code <= 125 {
        len_code
    } else if len_code == 126 {
        if buf.len() < 4 {
            return Ok(None);
        }
        offset = 4;
        u16::from_be_bytes([buf[2], buf[3]]) as usize
    } else {
        if buf.len() < 10 {
            return Ok(None);
        }
        if (buf[2] & 0x80) != 0 {
            return Err(RelayError::ConfigInvalid {
                detail: "WebSocket 64-bit length MSB must be zero".to_owned(),
            });
        }
        offset = 10;
        let len_u64 = u64::from_be_bytes([
            buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
        ]);
        usize::try_from(len_u64).map_err(|_| RelayError::ConfigInvalid {
            detail: "WebSocket frame length overflow".to_owned(),
        })?
    };
    if opcode >= 0x8 && (!fin || payload_len > MAX_WS_CONTROL_PAYLOAD) {
        return Err(RelayError::ConfigInvalid {
            detail: "invalid WebSocket control frame".to_owned(),
        });
    }
    if payload_len > MAX_WS_FRAME_BYTES {
        return Err(RelayError::ConfigInvalid {
            detail: "WebSocket frame exceeds 256 KiB limit".to_owned(),
        });
    }
    let total = offset.saturating_add(4).saturating_add(payload_len);
    if buf.len() < total {
        return Ok(None);
    }
    let mut payload = buf[offset + 4..total].to_vec();
    let mask = &buf[offset..offset + 4];
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Ok(Some((opcode, payload, total)))
}

#[cfg(unix)]
async fn daemon_rpc(state_dir: PathBuf, kind: u16, body: Vec<u8>) -> Result<Vec<u8>, RelayError> {
    use std::os::unix::fs::FileTypeExt;
    let task = tokio::task::spawn_blocking(move || {
        validate_gateway_state_dir(&state_dir)?;
        let sock = state_dir.join("client.sock");
        let meta = std::fs::symlink_metadata(&sock)
            .map_err(|e| RelayError::Io(format!("srxd socket stat failed: {e}")))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(RelayError::ConfigInvalid {
                detail: "srxd client.sock must be a non-symlink Unix socket".to_owned(),
            });
        }
        let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
            .map_err(|e| RelayError::Io(format!("srxd connect failed: {e}")))?;
        client
            .call_raw(kind, body)
            .map_err(|e| RelayError::Io(format!("srxd rpc failed: {e}")))
    });
    tokio::time::timeout(DAEMON_RPC_TIMEOUT, task)
        .await
        .map_err(|_| RelayError::Io("srxd rpc timed out".to_owned()))?
        .map_err(|e| RelayError::Io(format!("rpc task join failed: {e}")))?
}

async fn write_all_timeout(stream: &mut TcpStream, bytes: &[u8]) -> Result<(), RelayError> {
    tokio::time::timeout(HTTP_WRITE_TIMEOUT, stream.write_all(bytes))
        .await
        .map_err(|_| RelayError::Io("gateway write timed out".to_owned()))?
        .map_err(|e| RelayError::Io(e.to_string()))
}

#[cfg(not(unix))]
async fn daemon_rpc(
    _state_dir: PathBuf,
    _kind: u16,
    _body: Vec<u8>,
) -> Result<Vec<u8>, RelayError> {
    Err(RelayError::Io(
        "live UDS gateway bridge requires Unix".to_owned(),
    ))
}

fn is_valid_configured_origin(origin: &str) -> bool {
    if origin.is_empty()
        || origin == "*"
        || !origin.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || origin.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || crate::is_invisible_format(c)
                || matches!(c, '\\' | ';' | '"' | '\'' | '<' | '>')
        })
    {
        return false;
    }
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    if rest.is_empty() || rest.bytes().any(|b| matches!(b, b'/' | b'?' | b'#' | b'@')) {
        return false;
    }
    let (host, port_opt) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((v6, tail)) = after_open.split_once(']') else {
            return false;
        };
        if v6.contains('%') || v6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            (v6, None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (v6, Some(p))
        } else {
            return false;
        }
    } else if let Some((h, p)) = rest.split_once(':') {
        if p.contains(':') {
            return false;
        }
        (h, Some(p))
    } else {
        (rest, None)
    };
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if !rest.starts_with('[')
        && !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return false;
    }
    if let Some(port_str) = port_opt
        && (port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || !matches!(port_str.parse::<u16>(), Ok(1..=u16::MAX)))
    {
        return false;
    }
    true
}

fn is_strict_loopback_origin(origin: &str) -> bool {
    if origin.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return false;
    }
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    let tail = if let Some(t) = rest.strip_prefix("localhost") {
        t
    } else if let Some(t) = rest.strip_prefix("127.0.0.1") {
        t
    } else if let Some(t) = rest.strip_prefix("[::1]") {
        t
    } else {
        return false;
    };
    if tail.is_empty() {
        return true;
    }
    let Some(port_str) = tail.strip_prefix(':') else {
        return false;
    };
    (1..=5).contains(&port_str.len())
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn cors_origin(config: &GatewayConfig, req_origin: Option<&str>) -> Option<String> {
    if let Some(configured) = &config.allowed_origin {
        if is_valid_configured_origin(configured) && req_origin == Some(configured.as_str()) {
            return Some(configured.clone());
        }
        return None;
    }
    let origin = req_origin?;
    if is_strict_loopback_origin(origin) {
        return Some(origin.to_owned());
    }
    None
}

async fn write_cors_preflight(
    stream: &mut TcpStream,
    origin: Option<&str>,
) -> Result<(), RelayError> {
    let origin_hdr = origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 204 No Content\r\n{origin_hdr}Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    write_all_timeout(stream, resp.as_bytes()).await
}

async fn write_json(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    value: &serde_json::Value,
    origin: Option<&str>,
) -> Result<(), RelayError> {
    let body = serde_json::to_vec(value).map_err(|e| RelayError::Io(e.to_string()))?;
    write_raw_json(stream, code, reason, &body, origin).await
}

async fn write_raw_json(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &[u8],
    origin: Option<&str>,
) -> Result<(), RelayError> {
    let origin_hdr = origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n{origin_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write_all_timeout(stream, header.as_bytes()).await?;
    write_all_timeout(stream, body).await
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyPatchHttpReq {
    worktree_id: String,
    patch: String,
    #[serde(default)]
    check_only: bool,
}

fn is_sensitive_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower == "id_rsa"
        || lower == "id_ed25519"
        || lower == "credentials.json"
}

fn validate_confined_rel_path(raw: &str) -> Result<Vec<String>, &'static str> {
    let decoded = percent_decode(raw);
    if decoded.starts_with('/')
        || decoded.contains('\\')
        || decoded.contains('\0')
        || decoded
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err("invalid relative path");
    }
    let mut parts = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg == ".git" || is_sensitive_filename(seg) {
            return Err("path escapes worktree or references restricted file");
        }
        parts.push(seg.to_owned());
    }
    Ok(parts)
}

fn resolve_confined_existing_path(
    root: &Path,
    segments: &[String],
) -> Result<(PathBuf, std::fs::Metadata), (u16, &'static str, &'static str)> {
    let canonical_root =
        std::fs::canonicalize(root).map_err(|_| (404, "Not Found", "worktree root unavailable"))?;
    let mut cur = canonical_root.clone();
    for seg in segments {
        cur.push(seg);
        let meta =
            std::fs::symlink_metadata(&cur).map_err(|_| (404, "Not Found", "path not found"))?;
        if meta.file_type().is_symlink() {
            return Err((403, "Forbidden", "symlink traversal refused"));
        }
    }
    let meta = std::fs::symlink_metadata(&cur).map_err(|_| (404, "Not Found", "path not found"))?;
    if meta.file_type().is_symlink() {
        return Err((403, "Forbidden", "symlink traversal refused"));
    }
    let canonical_target =
        std::fs::canonicalize(&cur).map_err(|_| (404, "Not Found", "path unavailable"))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err((403, "Forbidden", "path escaped worktree root"));
    }
    Ok((canonical_target, meta))
}

fn open_regular_nofollow(
    path: &Path,
) -> Result<(std::fs::File, std::fs::Metadata), (u16, &'static str, &'static str)> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            (404, "Not Found", "file not found")
        } else {
            (403, "Forbidden", "refusing to open file")
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|_| (500, "Internal Server Error", "failed stating opened file"))?;
    if !meta.file_type().is_file() {
        return Err((403, "Forbidden", "target is not a regular file"));
    }
    Ok((file, meta))
}

fn media_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("pdf") => "application/pdf",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("txt" | "md" | "rs" | "toml" | "yaml" | "yml" | "json") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn has_svg_event_handler_attr(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if bytes[i] == b'o' && bytes[i + 1] == b'n' {
            let at_boundary = i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || matches!(bytes[i - 1], b'/' | b'<' | b'"' | b'\'');
            if at_boundary {
                let mut j = i + 2;
                let name_start = j;
                while j < bytes.len() && bytes[j].is_ascii_lowercase() {
                    j += 1;
                }
                if j > name_start {
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'=' {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn is_safe_svg(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let lower = text
        .to_ascii_lowercase()
        .replace("xmlns=\"http://www.w3.org/2000/svg\"", "")
        .replace("xmlns='http://www.w3.org/2000/svg'", "")
        .replace("xmlns:xlink=\"http://www.w3.org/1999/xlink\"", "")
        .replace("xmlns:xlink='http://www.w3.org/1999/xlink'", "");
    const FORBIDDEN: &[&str] = &[
        "<script",
        "<foreignobject",
        "javascript:",
        "vbscript:",
        "data:text/html",
        "data:image/svg",
        "<!entity",
        "http://",
        "https://",
        "<iframe",
        "<object",
        "<embed",
        "<animate",
        "<set",
        "<handler",
    ];
    if FORBIDDEN.iter().any(|needle| lower.contains(needle)) {
        return false;
    }
    !has_svg_event_handler_attr(&lower)
}

fn parse_http_byte_range(
    raw: Option<&str>,
    total_len: u64,
    max_chunk: u64,
) -> Result<(u64, u64, bool), (u16, &'static str, &'static str)> {
    if total_len == 0 {
        return match raw {
            Some(_) => Err((416, "Range Not Satisfiable", "empty file")),
            None => Ok((0, 0, false)),
        };
    }
    let Some(hdr) = raw else {
        let end = total_len.saturating_sub(1).min(max_chunk.saturating_sub(1));
        return Ok((0, end, false));
    };
    let Some(spec) = hdr.trim().strip_prefix("bytes=") else {
        return Err((416, "Range Not Satisfiable", "unsupported range unit"));
    };
    if spec.contains(',') {
        return Err((416, "Range Not Satisfiable", "multiple ranges unsupported"));
    }
    let Some((s_str, e_str)) = spec.split_once('-') else {
        return Err((416, "Range Not Satisfiable", "malformed range header"));
    };
    let start: u64 = s_str
        .trim()
        .parse()
        .map_err(|_| (416, "Range Not Satisfiable", "invalid range start"))?;
    if start >= total_len {
        return Err((416, "Range Not Satisfiable", "range start past EOF"));
    }
    let end = if e_str.trim().is_empty() {
        total_len
            .saturating_sub(1)
            .min(start.saturating_add(max_chunk.saturating_sub(1)))
    } else {
        let requested_end: u64 = e_str
            .trim()
            .parse()
            .map_err(|_| (416, "Range Not Satisfiable", "invalid range end"))?;
        if requested_end < start {
            return Err((416, "Range Not Satisfiable", "range end before start"));
        }
        requested_end.min(total_len.saturating_sub(1))
    };
    if end.saturating_sub(start).saturating_add(1) > max_chunk {
        return Err((413, "Payload Too Large", "range chunk exceeds 4 MiB limit"));
    }
    Ok((start, end, true))
}

fn read_file_slice_pread(
    file: &std::fs::File,
    start: u64,
    len: usize,
) -> Result<Vec<u8>, (u16, &'static str, &'static str)> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; len];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(&mut buf, start)
            .map_err(|_| (500, "Internal Server Error", "failed reading file slice"))?;
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut reader = file
            .try_clone()
            .map_err(|_| (500, "Internal Server Error", "failed cloning file handle"))?;
        reader
            .seek(SeekFrom::Start(start))
            .map_err(|_| (500, "Internal Server Error", "failed seeking file"))?;
        reader
            .read_exact(&mut buf)
            .map_err(|_| (500, "Internal Server Error", "failed reading file slice"))?;
    }
    Ok(buf)
}

async fn resolve_worktree_root(
    state_dir: &Path,
    hint: Option<&str>,
) -> Result<(WorktreeRecord, PathBuf), (u16, &'static str, String)> {
    let bytes = daemon_rpc(state_dir.to_path_buf(), CMD_WORKTREE_LIST, Vec::new())
        .await
        .map_err(|e| (502, "Bad Gateway", sanitize_gateway_error(&e.to_string())))?;
    let worktrees: Vec<WorktreeRecord> = serde_json::from_slice(&bytes).map_err(|_| {
        (
            502,
            "Bad Gateway",
            "invalid worktree list payload".to_owned(),
        )
    })?;
    let chosen = match hint {
        Some(h) if !h.is_empty() => worktrees
            .into_iter()
            .find(|w| w.id == h || w.slug == h)
            .ok_or_else(|| (404, "Not Found", "worktree not found".to_owned()))?,
        _ => worktrees
            .into_iter()
            .next()
            .ok_or_else(|| (404, "Not Found", "no active worktrees".to_owned()))?,
    };
    let root = PathBuf::from(&chosen.path);
    Ok((chosen, root))
}

async fn handle_files_request(
    stream: &mut TcpStream,
    config: &GatewayConfig,
    rel_raw: &str,
    worktree_hint: Option<&str>,
    origin: Option<&str>,
) -> Result<(), RelayError> {
    let segments = match validate_confined_rel_path(rel_raw) {
        Ok(s) => s,
        Err(msg) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, 403, "Forbidden", &err, origin).await;
        }
    };
    let (wt, root) = match resolve_worktree_root(&config.state_dir, worktree_hint).await {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    let joined_rel = segments.join("/");
    let (target, meta) = match resolve_confined_existing_path(&root, &segments) {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    if meta.is_dir() {
        let mut entries = Vec::new();
        let rd = match std::fs::read_dir(&target) {
            Ok(r) => r,
            Err(_) => {
                let err = serde_json::json!({ "error": "failed reading directory" });
                return write_json(stream, 500, "Internal Server Error", &err, origin).await;
            }
        };
        for item in rd.flatten() {
            if entries.len() >= MAX_FILE_DIR_ENTRIES {
                break;
            }
            let name = item.file_name().to_string_lossy().into_owned();
            if name == ".git" || is_sensitive_filename(&name) {
                continue;
            }
            let Ok(ft) = item.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let size_bytes = item.metadata().map(|m| m.len()).unwrap_or(0);
            entries.push(serde_json::json!({
                "name": name,
                "is_dir": ft.is_dir(),
                "size_bytes": size_bytes,
            }));
        }
        let body = serde_json::json!({
            "worktree_id": wt.id,
            "path": joined_rel,
            "is_dir": true,
            "entries": entries,
        });
        return write_json(stream, 200, "OK", &body, origin).await;
    }
    let (file, fmeta) = match open_regular_nofollow(&target) {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    let size_bytes = fmeta.len();
    let to_read = usize::try_from(size_bytes.min(MAX_FILE_READ_BYTES as u64)).unwrap_or(0);
    let truncated = size_bytes > MAX_FILE_READ_BYTES as u64;
    let slice = match read_file_slice_pread(&file, 0, to_read) {
        Ok(b) => b,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    let (is_binary, content) = match std::str::from_utf8(&slice) {
        Ok(s) => (false, s.to_owned()),
        Err(_) => (true, base64_encode(&slice)),
    };
    let body = serde_json::json!({
        "worktree_id": wt.id,
        "path": joined_rel,
        "is_dir": false,
        "size_bytes": size_bytes,
        "truncated": truncated,
        "encoding": if is_binary { "base64" } else { "utf8" },
        "content": content,
    });
    write_json(stream, 200, "OK", &body, origin).await
}

fn load_confined_media_blob(
    root: &Path,
    rel_raw: &str,
) -> Result<(&'static str, Vec<u8>), (u16, &'static str, &'static str)> {
    let segments = validate_confined_rel_path(rel_raw)
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or((403, "Forbidden", "invalid media path"))?;
    let (target, _meta) = resolve_confined_existing_path(root, &segments)?;
    let (file, fmeta) = open_regular_nofollow(&target)?;
    let total_len = fmeta.len();
    if total_len > MAX_MOBILE_MEDIA_BLOB_BYTES {
        return Err((413, "Payload Too Large", "media blob exceeds 10 MiB cap"));
    }
    let content_type = media_content_type(&target);
    if content_type == "image/svg+xml" && total_len > MAX_SVG_VALIDATE_BYTES {
        return Err((413, "Payload Too Large", "SVG exceeds 1 MiB validation cap"));
    }
    let full_len = usize::try_from(total_len).unwrap_or(0);
    let bytes = read_file_slice_pread(&file, 0, full_len)?;
    if content_type == "image/svg+xml" && !is_safe_svg(&bytes) {
        return Err((415, "Unsupported Media Type", "unsafe SVG content rejected"));
    }
    Ok((content_type, bytes))
}

async fn handle_media_blob_request(
    stream: &mut TcpStream,
    config: &GatewayConfig,
    rel_raw: &str,
    worktree_hint: Option<&str>,
    origin: Option<&str>,
) -> Result<(), RelayError> {
    if validate_confined_rel_path(rel_raw)
        .ok()
        .filter(|s| !s.is_empty())
        .is_none()
    {
        let err = serde_json::json!({ "error": "invalid media path" });
        return write_json(stream, 403, "Forbidden", &err, origin).await;
    }
    let (_wt, root) = match resolve_worktree_root(&config.state_dir, worktree_hint).await {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    let (content_type, bytes) = match load_confined_media_blob(&root, rel_raw) {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    let origin_hdr = origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Security-Policy: default-src 'none'; sandbox\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n{origin_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    write_all_timeout(stream, header.as_bytes()).await?;
    if !bytes.is_empty() {
        write_all_timeout(stream, &bytes).await?;
    }
    Ok(())
}

async fn handle_media_request(
    stream: &mut TcpStream,
    config: &GatewayConfig,
    rel_raw: &str,
    worktree_hint: Option<&str>,
    range_hdr: Option<&str>,
    origin: Option<&str>,
) -> Result<(), RelayError> {
    let segments = match validate_confined_rel_path(rel_raw) {
        Ok(s) if !s.is_empty() => s,
        _ => {
            let err = serde_json::json!({ "error": "invalid media path" });
            return write_json(stream, 403, "Forbidden", &err, origin).await;
        }
    };
    let (_wt, root) = match resolve_worktree_root(&config.state_dir, worktree_hint).await {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    let (target, _meta) = match resolve_confined_existing_path(&root, &segments) {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    let (file, fmeta) = match open_regular_nofollow(&target) {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    let total_len = fmeta.len();
    if total_len > MAX_MEDIA_FILE_BYTES {
        let err = serde_json::json!({ "error": "media file exceeds 512 MiB cap" });
        return write_json(stream, 413, "Payload Too Large", &err, origin).await;
    }
    let content_type = media_content_type(&target);
    if content_type == "image/svg+xml" {
        if total_len > MAX_SVG_VALIDATE_BYTES {
            let err = serde_json::json!({ "error": "SVG exceeds 1 MiB validation cap" });
            return write_json(stream, 413, "Payload Too Large", &err, origin).await;
        }
        let full_len = usize::try_from(total_len).unwrap_or(0);
        let full_svg = match read_file_slice_pread(&file, 0, full_len) {
            Ok(b) => b,
            Err((code, reason, msg)) => {
                let err = serde_json::json!({ "error": msg });
                return write_json(stream, code, reason, &err, origin).await;
            }
        };
        if !is_safe_svg(&full_svg) {
            let err = serde_json::json!({ "error": "unsafe SVG content rejected" });
            return write_json(stream, 415, "Unsupported Media Type", &err, origin).await;
        }
    }
    let (start, end, is_partial) =
        match parse_http_byte_range(range_hdr, total_len, MAX_MEDIA_CHUNK_BYTES) {
            Ok(v) => v,
            Err((code, reason, msg)) => {
                let err = serde_json::json!({ "error": msg });
                return write_json(stream, code, reason, &err, origin).await;
            }
        };
    let slice_len = if total_len == 0 {
        0usize
    } else {
        usize::try_from(end.saturating_sub(start).saturating_add(1)).unwrap_or(0)
    };
    let bytes = match read_file_slice_pread(&file, start, slice_len) {
        Ok(b) => b,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    let (code, reason) = if is_partial {
        (206u16, "Partial Content")
    } else {
        (200u16, "OK")
    };
    let origin_hdr = origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let range_resp_hdr = if total_len > 0 && is_partial {
        format!("Content-Range: bytes {start}-{end}/{total_len}\r\n")
    } else {
        String::new()
    };
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nAccept-Ranges: bytes\r\n{range_resp_hdr}Content-Security-Policy: default-src 'none'; sandbox\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n{origin_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    write_all_timeout(stream, header.as_bytes()).await?;
    write_all_timeout(stream, &bytes).await
}

fn validate_unified_patch_paths(patch: &str) -> Result<(), &'static str> {
    if patch.trim().is_empty() || patch.contains('\0') {
        return Err("patch is empty or contains NUL bytes");
    }
    for line in patch.lines() {
        let path_part = if let Some(p) = line.strip_prefix("--- ") {
            Some(p)
        } else {
            line.strip_prefix("+++ ")
        };
        if let Some(raw) = path_part {
            let trimmed = raw.split('\t').next().unwrap_or(raw).trim();
            if trimmed == "/dev/null" {
                continue;
            }
            let stripped = trimmed
                .strip_prefix("a/")
                .or_else(|| trimmed.strip_prefix("b/"))
                .unwrap_or(trimmed);
            if stripped.starts_with('/')
                || stripped.contains('\\')
                || stripped.split('/').any(|seg| seg == ".." || seg == ".git")
            {
                return Err("patch references forbidden path");
            }
        }
    }
    Ok(())
}

async fn handle_apply_patch_request(
    stream: &mut TcpStream,
    config: &GatewayConfig,
    body: &[u8],
    origin: Option<&str>,
) -> Result<(), RelayError> {
    if body.len() > MAX_PATCH_BODY_BYTES {
        let err = serde_json::json!({ "error": "patch payload exceeds 256 KiB cap" });
        return write_json(stream, 413, "Payload Too Large", &err, origin).await;
    }
    let req: ApplyPatchHttpReq = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            let err = serde_json::json!({ "error": "invalid apply-patch payload" });
            return write_json(stream, 400, "Bad Request", &err, origin).await;
        }
    };
    if let Err(msg) = validate_unified_patch_paths(&req.patch) {
        let err = serde_json::json!({ "error": msg });
        return write_json(stream, 400, "Bad Request", &err, origin).await;
    }
    let (wt, root) = match resolve_worktree_root(&config.state_dir, Some(&req.worktree_id)).await {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(stream, code, reason, &err, origin).await;
        }
    };
    let canonical_root = match std::fs::canonicalize(&root) {
        Ok(p) => p,
        Err(_) => {
            let err = serde_json::json!({ "error": "worktree root unavailable" });
            return write_json(stream, 404, "Not Found", &err, origin).await;
        }
    };
    let run_result =
        tokio::task::spawn_blocking(move || -> Result<Result<bool, String>, String> {
            use std::io::Write;
            let run_git = |check_only: bool| -> Result<std::process::Output, String> {
                let mut cmd = std::process::Command::new("git");
                cmd.arg("-C").arg(&canonical_root).arg("apply");
                if check_only {
                    cmd.arg("--check");
                }
                cmd.arg("-")
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                let mut child = cmd.spawn().map_err(|e| e.to_string())?;
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(req.patch.as_bytes());
                }
                child.wait_with_output().map_err(|e| e.to_string())
            };
            let check_out = run_git(true)?;
            if !check_out.status.success() {
                return Ok(Err(String::from_utf8_lossy(&check_out.stderr)
                    .trim()
                    .to_owned()));
            }
            if !req.check_only {
                let apply_out = run_git(false)?;
                if !apply_out.status.success() {
                    return Ok(Err(String::from_utf8_lossy(&apply_out.stderr)
                        .trim()
                        .to_owned()));
                }
            }
            Ok(Ok(!req.check_only))
        })
        .await;
    match run_result {
        Ok(Ok(Ok(applied))) => {
            let resp = serde_json::json!({
                "ok": true,
                "applied": applied,
                "worktree_id": wt.id,
            });
            write_json(stream, 200, "OK", &resp, origin).await
        }
        Ok(Ok(Err(stderr))) => {
            let err = serde_json::json!({
                "ok": false,
                "applied": false,
                "error": sanitize_gateway_error(&stderr),
            });
            write_json(stream, 422, "Unprocessable Entity", &err, origin).await
        }
        Ok(Err(e)) => {
            let err = serde_json::json!({ "error": sanitize_gateway_error(&e) });
            write_json(stream, 500, "Internal Server Error", &err, origin).await
        }
        Err(e) => {
            let err = serde_json::json!({ "error": sanitize_gateway_error(&e.to_string()) });
            write_json(stream, 500, "Internal Server Error", &err, origin).await
        }
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod opencode_tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    fn to_hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn make_req(method: &str, path: &str, body: Vec<u8>) -> HttpRequest {
        HttpRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body,
        }
    }

    #[test]
    fn route_rest_maps_opencode_routes() {
        let cases = [
            ("GET", "/api/v1/chat/sessions", CMD_CHAT_SESSION_LIST),
            ("POST", "/api/v1/chat/sessions", CMD_CHAT_SESSION_CREATE),
            ("POST", "/api/v1/chat/sessions/get", CMD_CHAT_SESSION_GET),
            (
                "POST",
                "/api/v1/chat/sessions/update",
                CMD_CHAT_SESSION_UPDATE,
            ),
            ("POST", "/api/v1/chat/prompt", CMD_CHAT_PROMPT),
            ("POST", "/api/v1/chat/inbox/cancel", CMD_CHAT_INBOX_CANCEL),
            ("POST", "/api/v1/chat/interrupt", CMD_CHAT_INTERRUPT),
            ("POST", "/api/v1/chat/revert", CMD_CHAT_REVERT),
            ("POST", "/api/v1/chat/compact", CMD_CHAT_COMPACT),
            ("GET", "/api/v1/pins", CMD_PIN_SYNC),
            ("POST", "/api/v1/pins", CMD_PIN_SYNC),
            ("GET", "/api/v1/diffs/comments", CMD_DIFF_COMMENT_LIST),
            ("POST", "/api/v1/diffs/comments", CMD_DIFF_COMMENT_ADD),
            (
                "POST",
                "/api/v1/diffs/comments/resolve",
                CMD_DIFF_COMMENT_RESOLVE,
            ),
            ("POST", "/api/v1/pairs/exchange", CMD_PAIR_EXCHANGE),
            (
                "POST",
                "/api/v1/approvals/decide-signed",
                CMD_APPROVAL_DECIDE_SIGNED,
            ),
            ("POST", "/api/v1/push/register", CMD_PUSH_REGISTER),
            ("POST", "/api/v1/push/clear", CMD_PUSH_CLEAR),
            ("POST", "/api/v1/voice/session", CMD_VOICE_SESSION),
            ("POST", "/api/v1/auth/provider", CMD_AUTH_PROVIDER),
            ("GET", "/api/v1/machines", CMD_MACHINE_LIST),
            ("POST", "/api/v1/machines", CMD_MACHINE_MANAGE),
            ("GET", "/api/v1/usage", CMD_USAGE_SUMMARY),
            ("GET", "/api/v1/schedules", CMD_SCHEDULE_LIST),
            ("POST", "/api/v1/schedules", CMD_SCHEDULE_CREATE),
            ("POST", "/api/v1/schedules/delete", CMD_SCHEDULE_DELETE),
            ("POST", "/api/v1/schedules/toggle", CMD_SCHEDULE_TOGGLE),
            ("POST", "/api/v1/schedules/run-now", CMD_SCHEDULE_RUN_NOW),
            ("GET", "/api/v1/customizations", CMD_CUSTOMIZATION_LIST),
            ("GET", "/api/v1/subagents", CMD_SUBAGENT_LIST),
            ("POST", "/api/v1/subagents/spawn", CMD_SUBAGENT_SPAWN),
            ("POST", "/api/v1/subagents/message", CMD_SUBAGENT_MESSAGE),
            ("POST", "/api/v1/subagents/kill", CMD_SUBAGENT_KILL),
            ("POST", "/api/v1/learn/draft", CMD_LEARN_DRAFT),
            ("POST", "/api/v1/learn/apply", CMD_LEARN_APPLY),
            ("GET", "/api/v1/settings/antigravity", CMD_SETTINGS_GET),
            ("POST", "/api/v1/settings/antigravity", CMD_SETTINGS_UPDATE),
            ("POST", "/api/v1/browser/open", CMD_BROWSER_OPEN),
            ("POST", "/api/v1/browser/navigate", CMD_BROWSER_NAVIGATE),
            ("POST", "/api/v1/browser/snapshot", CMD_BROWSER_SNAPSHOT),
            ("POST", "/api/v1/browser/act", CMD_BROWSER_ACT),
            (
                "POST",
                "/api/v1/browser/add-to-chat",
                CMD_BROWSER_ADD_TO_CHAT,
            ),
            ("POST", "/api/v1/browser/logs", CMD_BROWSER_LOGS),
            ("POST", "/api/v1/sessions/fork", CMD_SESSION_FORK),
        ];
        for (method, path, expected_cmd) in cases {
            let mapped = route_rest(&make_req(method, path, Vec::new()));
            assert_eq!(
                mapped.map(|(c, _)| c),
                Some(expected_cmd),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn route_rest_maps_plugin_routes() {
        let cases = [
            ("GET", "/api/v1/plugins", rpc_kind::PLUGIN_LIST),
            (
                "GET",
                "/api/v1/plugins/slots",
                rpc_kind::PLUGIN_UI_SLOT_LIST,
            ),
            ("POST", "/api/v1/plugins/install", rpc_kind::PLUGIN_INSTALL),
            ("POST", "/api/v1/plugins/enable", rpc_kind::PLUGIN_ENABLE),
            ("POST", "/api/v1/plugins/disable", rpc_kind::PLUGIN_DISABLE),
            ("POST", "/api/v1/plugins/remove", rpc_kind::PLUGIN_REMOVE),
            ("POST", "/api/v1/plugins/approve", rpc_kind::PLUGIN_APPROVE),
            ("POST", "/api/v1/plugins/revoke", rpc_kind::PLUGIN_REVOKE),
            (
                "POST",
                "/api/v1/plugins/crl-gossip",
                rpc_kind::PLUGIN_CRL_GOSSIP_INGEST,
            ),
            ("GET", "/api/v1/ide/state", CMD_IDE_STATE),
            ("POST", "/api/v1/ide/import-vscode", CMD_IDE_IMPORT_VSCODE),
            ("GET", "/api/v1/workers/health", CMD_WEBVIEW_HEALTH),
            ("POST", "/api/v1/workers/restart", CMD_WEBVIEW_RESTART),
            ("POST", "/api/v1/media/open", CMD_MEDIA_STAT_RANGE),
            ("POST", "/api/v1/files/read", CMD_WORKSPACE_FILE_READ),
            (
                "POST",
                "/api/v1/plugins/slot-action",
                rpc_kind::PLUGIN_UI_SLOT_ACTION,
            ),
            ("GET", "/api/v1/files/list", CMD_WORKSPACE_FILE_LIST),
            ("GET", "/api/v1/diff/summary", CMD_WORKTREE_DIFF_SUMMARY),
            ("GET", "/api/v1/tasks/summary", CMD_BG_TASKS_SUMMARY),
            ("GET", "/api/v1/webview/health", CMD_WEBVIEW_HEALTH),
            ("POST", "/api/v1/webview/restart", CMD_WEBVIEW_RESTART),
        ];
        for (method, path, expected_cmd) in cases {
            let mapped = route_rest(&make_req(method, path, Vec::new()));
            assert_eq!(
                mapped.map(|(c, _)| c),
                Some(expected_cmd),
                "{method} {path}"
            );
        }

        // Required `rel_path` query checks for Wave 3 routes.
        for path in [
            "/api/v1/files/read",
            "/api/v1/diff/file",
            "/api/v1/media/stat",
        ] {
            assert!(route_rest(&make_req("GET", path, Vec::new())).is_none());
            let mut ok_req = make_req("GET", path, Vec::new());
            ok_req
                .query
                .insert("rel_path".to_owned(), "src/lib.rs".to_owned());
            assert!(route_rest(&ok_req).is_some(), "expected route for {path}");
        }

        let mut explain_req = make_req("GET", "/api/v1/plugins/explain", Vec::new());
        assert!(route_rest(&explain_req).is_none());

        explain_req
            .query
            .insert("id".to_owned(), "acme/lint".to_owned());
        let explain_mapped = route_rest(&explain_req);
        assert_eq!(
            explain_mapped.as_ref().map(|(c, _)| *c),
            Some(rpc_kind::PLUGIN_EXPLAIN)
        );
        if let Some((_, body)) = explain_mapped {
            let parsed: Result<PluginActionReq, _> = serde_json::from_slice(&body);
            assert!(parsed.is_ok_and(|p| p.plugin_id == "acme/lint"));
        }

        for bad_id in ["no-slash", "acme/../evil", "acme/\u{202E}lint", ""] {
            let mut bad_req = make_req("GET", "/api/v1/plugins/explain", Vec::new());
            bad_req.query.insert("id".to_owned(), bad_id.to_owned());
            assert!(
                route_rest(&bad_req).is_none(),
                "expected rejection for plugin id {bad_id:?}"
            );
        }
    }

    #[test]
    fn route_rest_maps_compute_mesh_routes() {
        let cases = [
            ("GET", "/api/v1/mesh/status", rpc_kind::CMD_MESH_STATUS),
            ("GET", "/api/v1/mesh/peers", rpc_kind::CMD_MESH_LIST_PEERS),
            ("POST", "/api/v1/mesh/enable", rpc_kind::CMD_MESH_ENABLE),
            ("POST", "/api/v1/mesh/disable", rpc_kind::CMD_MESH_DISABLE),
            ("POST", "/api/v1/mesh/pause", rpc_kind::CMD_MESH_PAUSE),
        ];
        for (method, path, expected_cmd) in cases {
            let mapped = route_rest(&make_req(method, path, Vec::new()));
            assert_eq!(
                mapped.map(|(c, _)| c),
                Some(expected_cmd),
                "{method} {path}"
            );
        }

        assert_eq!(
            validate_mesh_pause_body(br#"{"duration_secs":900}"#),
            Ok(900)
        );
        assert_eq!(
            validate_mesh_pause_body(br#"{"duration_secs":86400}"#),
            Ok(86_400)
        );
        assert!(validate_mesh_pause_body(br#"{"duration_secs":0}"#).is_err());
        assert!(validate_mesh_pause_body(br#"{"duration_secs":86401}"#).is_err());
        assert!(validate_mesh_pause_body(br#"{"duration_secs":900,"extra":1}"#).is_err());
        assert!(validate_mesh_pause_body(b"not-json").is_err());
    }

    #[test]
    fn route_rest_maps_delta_routes() {
        let cases = [
            ("GET", "/api/v1/daemon/delta", srx_proto::CMD_DELTA_SNAPSHOT),
            (
                "POST",
                "/api/v1/daemon/delta/fork",
                srx_proto::CMD_DELTA_WORKTREE_FORK,
            ),
            (
                "POST",
                "/api/v1/daemon/delta/switch",
                srx_proto::CMD_DELTA_WORKTREE_SWITCH,
            ),
            (
                "POST",
                "/api/v1/daemon/delta/rewind",
                srx_proto::CMD_DELTA_REWIND,
            ),
            (
                "POST",
                "/api/v1/daemon/delta/blame",
                srx_proto::CMD_DELTA_BLAME,
            ),
            (
                "POST",
                "/api/v1/daemon/delta/comment",
                srx_proto::CMD_DELTA_COMMENT,
            ),
            (
                "POST",
                "/api/v1/daemon/delta/share",
                srx_proto::CMD_DELTA_SHARE,
            ),
        ];
        for (method, path, expected_cmd) in cases {
            let mapped = route_rest(&make_req(method, path, Vec::new()));
            assert_eq!(
                mapped.map(|(c, _)| c),
                Some(expected_cmd),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn verify_p256_approval_enforces_sig_bio_pin_and_replay()
    -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| "generate pkcs8 failed")?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| "from_pkcs8 failed")?;
        let pk_hex = to_hex(kp.public_key().as_ref());

        let pkcs8_other = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| "generate other pkcs8 failed")?;
        let kp_other =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_other.as_ref(), &rng)
                .map_err(|_| "from_pkcs8 other failed")?;
        let other_pk_hex = to_hex(kp_other.public_key().as_ref());

        let device_id = format!("test-dev-{}", std::process::id());
        let sign = |pair: &EcdsaKeyPair, approval_id: &str, allow: bool, nonce: &str| {
            let msg = format!("srx-approve-v1|{approval_id}|{allow}|{device_id}|{nonce}");
            pair.sign(&rng, msg.as_bytes()).map(|s| to_hex(s.as_ref()))
        };

        // Missing biometric verification must fail on allow.
        let sig_bio = sign(&kp, "a-1", true, "n-bio").map_err(|_| "sign failed")?;
        assert!(
            verify_p256_approval(&ApprovalDecideSignedReq {
                approval_id: "a-1".to_owned(),
                allow: true,
                actor: "ios".to_owned(),
                device_id: device_id.clone(),
                nonce: "n-bio".to_owned(),
                key_alg: "p256".to_owned(),
                pubkey_hex: pk_hex.clone(),
                signature_hex: sig_bio,
                biometric_verified: false,
            })
            .is_err()
        );

        // First valid signed biometric approval succeeds and pins pubkey.
        let sig_ok = sign(&kp, "a-1", true, "n-ok").map_err(|_| "sign failed")?;
        let ok_req = ApprovalDecideSignedReq {
            approval_id: "a-1".to_owned(),
            allow: true,
            actor: "ios".to_owned(),
            device_id: device_id.clone(),
            nonce: "n-ok".to_owned(),
            key_alg: "p256".to_owned(),
            pubkey_hex: pk_hex,
            signature_hex: sig_ok,
            biometric_verified: true,
        };
        assert!(verify_p256_approval(&ok_req).is_ok());

        // Replay of the same nonce must fail.
        assert!(verify_p256_approval(&ok_req).is_err());

        // Different P-256 key claiming the same device_id must fail.
        let sig_spoof = sign(&kp_other, "a-2", true, "n-spoof").map_err(|_| "sign failed")?;
        assert!(
            verify_p256_approval(&ApprovalDecideSignedReq {
                approval_id: "a-2".to_owned(),
                allow: true,
                actor: "ios".to_owned(),
                device_id,
                nonce: "n-spoof".to_owned(),
                key_alg: "p256".to_owned(),
                pubkey_hex: other_pk_hex,
                signature_hex: sig_spoof,
                biometric_verified: true,
            })
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn verify_p256_approval_rejects_delimiter_injection_oversize_and_isolates_replay()
    -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8_a = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| "generate pkcs8_a failed")?;
        let kp_a =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_a.as_ref(), &rng)
                .map_err(|_| "from_pkcs8 a failed")?;
        let pk_a_hex = to_hex(kp_a.public_key().as_ref());

        let pkcs8_b = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| "generate pkcs8_b failed")?;
        let kp_b =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_b.as_ref(), &rng)
                .map_err(|_| "from_pkcs8 b failed")?;
        let pk_b_hex = to_hex(kp_b.public_key().as_ref());

        let dev_a = format!("iso-dev-a-{}", std::process::id());
        let dev_b = format!("iso-dev-b-{}", std::process::id());
        let sign_for = |pair: &EcdsaKeyPair, approval_id: &str, allow: bool, dev: &str, n: &str| {
            let msg = format!("srx-approve-v1|{approval_id}|{allow}|{dev}|{n}");
            pair.sign(&rng, msg.as_bytes()).map(|s| to_hex(s.as_ref()))
        };

        // Delimiter injection in approval_id, device_id, and nonce must fail.
        for (aid, dev, nonce) in [
            ("a|1", dev_a.as_str(), "n1"),
            ("a1", "dev|a", "n1"),
            ("a1", dev_a.as_str(), "n|1"),
            ("", dev_a.as_str(), "n1"),
            ("a\x071", dev_a.as_str(), "n1"),
            ("a\u{202E}1", dev_a.as_str(), "n1"),
            ("a1", dev_a.as_str(), "n1 "),
        ] {
            let sig = sign_for(&kp_a, aid, true, dev, nonce).map_err(|_| "sign bad failed")?;
            assert!(
                verify_p256_approval(&ApprovalDecideSignedReq {
                    approval_id: aid.to_owned(),
                    allow: true,
                    actor: "ios".to_owned(),
                    device_id: dev.to_owned(),
                    nonce: nonce.to_owned(),
                    key_alg: "p256".to_owned(),
                    pubkey_hex: pk_a_hex.clone(),
                    signature_hex: sig,
                    biometric_verified: true,
                })
                .is_err(),
                "expected rejection for ({aid:?}, {dev:?}, {nonce:?})"
            );
        }

        // Oversize pubkey_hex and signature_hex must fail before decoding.
        assert!(
            verify_p256_approval(&ApprovalDecideSignedReq {
                approval_id: "a1".to_owned(),
                allow: true,
                actor: "ios".to_owned(),
                device_id: dev_a.clone(),
                nonce: "n-ov-pk".to_owned(),
                key_alg: "p256".to_owned(),
                pubkey_hex: "04".repeat(100),
                signature_hex: "00".repeat(32),
                biometric_verified: true,
            })
            .is_err()
        );
        assert!(
            verify_p256_approval(&ApprovalDecideSignedReq {
                approval_id: "a1".to_owned(),
                allow: true,
                actor: "ios".to_owned(),
                device_id: dev_a.clone(),
                nonce: "n-ov-sig".to_owned(),
                key_alg: "p256".to_owned(),
                pubkey_hex: pk_a_hex.clone(),
                signature_hex: "aa".repeat(MAX_P256_SIG_HEX_BYTES + 2),
                biometric_verified: true,
            })
            .is_err()
        );

        // Same nonce value is tracked independently per device.
        let sig_a =
            sign_for(&kp_a, "a1", true, &dev_a, "shared-nonce").map_err(|_| "sign a failed")?;
        let req_a = ApprovalDecideSignedReq {
            approval_id: "a1".to_owned(),
            allow: true,
            actor: "ios".to_owned(),
            device_id: dev_a.clone(),
            nonce: "shared-nonce".to_owned(),
            key_alg: "p256".to_owned(),
            pubkey_hex: pk_a_hex,
            signature_hex: sig_a,
            biometric_verified: true,
        };
        let sig_b =
            sign_for(&kp_b, "a1", true, &dev_b, "shared-nonce").map_err(|_| "sign b failed")?;
        let req_b = ApprovalDecideSignedReq {
            approval_id: "a1".to_owned(),
            allow: true,
            actor: "ios".to_owned(),
            device_id: dev_b,
            nonce: "shared-nonce".to_owned(),
            key_alg: "p256".to_owned(),
            pubkey_hex: pk_b_hex,
            signature_hex: sig_b,
            biometric_verified: true,
        };
        assert!(verify_p256_approval(&req_a).is_ok());
        assert!(verify_p256_approval(&req_b).is_ok());
        assert!(verify_p256_approval(&req_a).is_err());
        assert!(verify_p256_approval(&req_b).is_err());
        Ok(())
    }

    #[test]
    fn route_rest_maps_quota_and_pool_routes() {
        let cases = [
            ("GET", "/api/v1/quota/summary", rpc_kind::CMD_QUOTA_SUMMARY),
            ("GET", "/api/v1/auth/pool", rpc_kind::CMD_POOL_STATUS),
            (
                "POST",
                "/api/v1/auth/pool/action",
                rpc_kind::CMD_POOL_ACTION,
            ),
        ];
        for (method, path, expected_cmd) in cases {
            let mapped = route_rest(&make_req(method, path, Vec::new()));
            assert_eq!(
                mapped.map(|(c, _)| c),
                Some(expected_cmd),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn confined_paths_range_svg_and_patch_validation_enforce_security() {
        assert!(validate_confined_rel_path("src/lib.rs").is_ok());
        assert!(validate_confined_rel_path("../etc/passwd").is_err());
        assert!(validate_confined_rel_path("/etc/passwd").is_err());
        assert!(validate_confined_rel_path(".env").is_err());
        assert!(validate_confined_rel_path("nested/.env.local").is_err());
        assert!(validate_confined_rel_path(".git/config").is_err());
        assert!(validate_confined_rel_path("keys/server.pem").is_err());

        assert_eq!(
            parse_http_byte_range(Some("bytes=2-5"), 10, 4096),
            Ok((2, 5, true))
        );
        assert_eq!(
            parse_http_byte_range(Some("bytes=5-"), 10, 3),
            Ok((5, 7, true))
        );
        assert!(parse_http_byte_range(Some("bytes=10-12"), 10, 4096).is_err());
        assert!(parse_http_byte_range(Some("bytes=0-100"), 200, 10).is_err());

        assert!(is_safe_svg(
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>"#
        ));
        assert!(!is_safe_svg(br#"<svg><script>alert(1)</script></svg>"#));
        assert!(!is_safe_svg(br#"<svg><foreignObject/></svg>"#));
        assert!(!is_safe_svg(br#"<svg onload="alert(1)"/>"#));

        assert!(
            validate_unified_patch_paths(
                "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n"
            )
            .is_ok()
        );
        assert!(validate_unified_patch_paths("--- a/../evil\n+++ b/../evil\n").is_err());
        assert!(validate_unified_patch_paths("--- a/.git/HEAD\n+++ b/.git/HEAD\n").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_nofollow_and_confined_path_reject_symlinks_and_read_pread_slice() {
        let dir = std::env::temp_dir().join(format!("srx-relay-media-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let data = dir.join("sample.bin");
        std::fs::write(&data, b"0123456789abcdef").unwrap_or_else(|e| panic!("write: {e}"));
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&data, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        let (resolved, _) = resolve_confined_existing_path(&dir, &["sample.bin".to_owned()])
            .unwrap_or_else(|e| panic!("resolve: {e:?}"));
        let (file, _) = open_regular_nofollow(&resolved).unwrap_or_else(|e| panic!("open: {e:?}"));
        let slice = read_file_slice_pread(&file, 4, 4).unwrap_or_else(|e| panic!("pread: {e:?}"));
        assert_eq!(slice, b"4567");

        assert!(resolve_confined_existing_path(&dir, &["link.bin".to_owned()]).is_err());
        assert!(open_regular_nofollow(&link).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn readonly_kiosk_receives_403_on_pool_action_and_apply_patch() -> Result<(), RelayError>
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let dir = std::env::temp_dir().join(format!("srx-relay-kiosk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let cfg = GatewayConfig {
            listen_addr: addr.to_string(),
            state_dir: dir.clone(),
            bearer_token: Some("kiosk-token-placeholder".to_owned()),
            allow_lan: false,
            allowed_origin: None,
        };
        let shutdown = Arc::new(Notify::new());
        let shutdown_srv = Arc::clone(&shutdown);
        let _srv = tokio::spawn(async move {
            let _ = serve_gateway(cfg, listener, shutdown_srv).await;
        });

        for (path, body) in [
            (
                "/api/v1/auth/pool/action",
                r#"{"action":"drain","provider":"openai","account_fp":"a1b2c3d4e5f6"}"#,
            ),
            (
                "/api/v1/worktrees/apply-patch",
                r#"{"worktree_id":"wt1","patch":"--- a/x\n+++ b/x\n"}"#,
            ),
        ] {
            let mut client = TcpStream::connect(addr)
                .await
                .map_err(|e| RelayError::Io(e.to_string()))?;
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer kiosk-token-placeholder\r\nX-Srx-Surface: tv_kiosk\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            client
                .write_all(req.as_bytes())
                .await
                .map_err(|e| RelayError::Io(e.to_string()))?;
            let mut resp = Vec::new();
            client
                .read_to_end(&mut resp)
                .await
                .map_err(|e| RelayError::Io(e.to_string()))?;
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 403"),
                "expected 403 on {path}, got: {text}"
            );
        }

        shutdown.notify_waiters();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn kiosk_policy_and_shell_drawer_query_guards() {
        for surf in [
            "tv",
            "tv_kiosk",
            "TvKiosk",
            "read_only_kiosk",
            "kiosk",
            "tv-wall",
        ] {
            assert!(is_kiosk_surface(surf), "expected kiosk match for {surf}");
        }
        for surf in ["ios", "desktop", "cli"] {
            assert!(!is_kiosk_surface(surf), "unexpected kiosk match for {surf}");
        }
        assert!(is_kiosk_forbidden_get("/api/v1/identity/recovery/export"));
        assert!(!is_kiosk_forbidden_get("/api/v1/status"));

        for bad in [
            "../etc/passwd",
            "%2e%2e/x",
            "src/\u{202E}lib.rs",
            "src/a\nb.rs",
        ] {
            let mut r = make_req("GET", "/api/v1/files/read", Vec::new());
            r.query.insert("rel_path".to_owned(), bad.to_owned());
            assert!(route_rest(&r).is_none(), "expected rejection for {bad:?}");
        }

        let mut bad_ref = make_req("GET", "/api/v1/diff/summary", Vec::new());
        bad_ref
            .query
            .insert("base_ref".to_owned(), "--upload-pack=sh".to_owned());
        assert!(route_rest(&bad_ref).is_none());

        let mut list_req = make_req("GET", "/api/v1/files/list", Vec::new());
        list_req
            .query
            .insert("limit".to_owned(), "65535".to_owned());
        let (_, list_body) = route_rest(&list_req).unwrap_or_else(|| panic!("expected route"));
        let list_val: serde_json::Value =
            serde_json::from_slice(&list_body).unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(list_val["limit"], 500);

        let mut read_req = make_req("GET", "/api/v1/files/read", Vec::new());
        read_req
            .query
            .insert("rel_path".to_owned(), "src/lib.rs".to_owned());
        read_req
            .query
            .insert("max_bytes".to_owned(), "99999999".to_owned());
        let (_, read_body) = route_rest(&read_req).unwrap_or_else(|| panic!("expected route"));
        let read_val: serde_json::Value =
            serde_json::from_slice(&read_body).unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(read_val["max_bytes"], 1_048_576);

        let mut tasks_req = make_req("GET", "/api/v1/tasks/summary", Vec::new());
        tasks_req
            .query
            .insert("limit".to_owned(), "65535".to_owned());
        let (_, tasks_body) = route_rest(&tasks_req).unwrap_or_else(|| panic!("expected route"));
        let tasks_val: serde_json::Value =
            serde_json::from_slice(&tasks_body).unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(tasks_val["limit"], 512);

        let list_post = make_req("POST", "/api/v1/files/list", b"{}".to_vec());
        assert_eq!(
            route_rest(&list_post).map(|(cmd, _)| cmd),
            Some(CMD_WORKSPACE_FILE_LIST)
        );
        let dev_chk = make_req("POST", "/api/v1/approvals/device-check", b"{}".to_vec());
        assert_eq!(
            route_rest(&dev_chk).map(|(cmd, _)| cmd),
            Some(CMD_DEVICE_APPROVAL_CHECK)
        );
    }

    #[test]
    fn daemon_event_broker_prioritizes_control_and_flags_overflow_resync() {
        let broker = DaemonEventBroker::new();
        broker.publish(DaemonEventFrame {
            seq: 1,
            topic: "chat.node".to_owned(),
            payload_json: "{\"n\":1}".to_owned(),
        });
        broker.publish(DaemonEventFrame {
            seq: 2,
            topic: "approval".to_owned(),
            payload_json: "{\"n\":2}".to_owned(),
        });
        let (backlog, _rx, resync) = broker.subscribe(0);
        assert!(!resync);
        assert_eq!(backlog.len(), 2);
        assert_eq!(backlog[0].topic, "approval");
        assert_eq!(backlog[1].topic, "chat.node");

        for seq in 3..=270u64 {
            broker.publish(DaemonEventFrame {
                seq,
                topic: "chat.node".to_owned(),
                payload_json: "{}".to_owned(),
            });
        }
        let (_overflow, _rx2, overflow_resync) = broker.subscribe(1);
        assert!(overflow_resync);
    }

    #[tokio::test]
    async fn sse_v2_and_media_blob_enforce_caps_and_nosniff() {
        let tmp = std::env::temp_dir().join(format!("srx-gw-p4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let ok_file = ws.join("ok.txt");
        let big_file = ws.join("big.bin");
        std::fs::write(&ok_file, b"hello").unwrap_or_else(|e| panic!("write ok: {e}"));
        std::fs::write(
            &big_file,
            vec![0u8; (MAX_MOBILE_MEDIA_BLOB_BYTES as usize) + 1],
        )
        .unwrap_or_else(|e| panic!("write big: {e}"));

        // Exercise SSE v2 replay with resync_required over loopback TCP.
        let broker = Arc::new(DaemonEventBroker::new());
        for seq in 1..=260u64 {
            broker.publish(DaemonEventFrame {
                seq,
                topic: if seq == 260 { "approval" } else { "chat.node" }.to_owned(),
                payload_json: format!("{{\"s\":{seq}}}"),
            });
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind: {e}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"));
        let shutdown = Arc::new(Notify::new());
        let mut cfg = GatewayConfig::loopback(tmp.clone());
        cfg.bearer_token = Some("sse-v2-test-token".to_owned());
        let cfg = Arc::new(cfg);
        let br_srv = Arc::clone(&broker);
        let sd_srv = Arc::clone(&shutdown);
        let srv = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .unwrap_or_else(|e| panic!("acc: {e}"));
            let _ = handle_sse_v2(
                stream,
                cfg,
                br_srv,
                sd_srv,
                None,
                Zeroizing::new("sse-v2-test-token".to_owned()),
                1,
                true,
            )
            .await;
        });
        let mut client = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("conn: {e}"));
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .unwrap_or_else(|e| panic!("timeout: {e}"))
            .unwrap_or_else(|e| panic!("read: {e}"));
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.contains("Deprecation: true"));
        assert!(text.contains("event: resync_required"));
        assert!(text.contains("event: approval"));
        drop(client);
        shutdown.notify_waiters();
        srv.abort();
        let _ = srv.await;

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sse_v2_frame_formatter_neutralizes_crlf_injection() {
        let ev = DaemonEventFrame {
            seq: 42,
            topic: "chat\r\nevent: approval\nid: 99".to_owned(),
            payload_json: "{\"a\":1}\r\nevent: evil\r{\"b\":2}".to_owned(),
        };
        let frame = format_sse_v2_frame(&ev);
        assert!(frame.starts_with("id: 42\nevent: chatevent: approvalid: 99\n"));
        assert!(frame.ends_with("\n\n"));
        let lines: Vec<&str> = frame.split('\n').collect();
        assert_eq!(lines[0], "id: 42");
        assert_eq!(lines[1], "event: chatevent: approvalid: 99");
        for line in &lines[2..] {
            if !line.is_empty() {
                assert!(
                    line.starts_with("data: "),
                    "expected data: prefix on SSE payload line, got: {line:?}"
                );
            }
        }
    }

    #[test]
    fn media_blob_enforces_svg_1mib_cap_and_rejects_unsafe_svg() {
        let tmp = std::env::temp_dir().join(format!(
            "srx-gw-svg-cap-{}-{}",
            std::process::id(),
            gateway_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(
            tmp.join("ok.svg"),
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="4" height="4"/></svg>"#,
        )
        .unwrap_or_else(|e| panic!("write ok.svg: {e}"));
        std::fs::write(
            tmp.join("xss.svg"),
            br#"<svg><script>alert(1)</script></svg>"#,
        )
        .unwrap_or_else(|e| panic!("write xss.svg: {e}"));
        std::fs::write(
            tmp.join("big.svg"),
            vec![b' '; (MAX_SVG_VALIDATE_BYTES as usize) + 1],
        )
        .unwrap_or_else(|e| panic!("write big.svg: {e}"));
        std::fs::write(
            tmp.join("big.bin"),
            vec![0u8; (MAX_MOBILE_MEDIA_BLOB_BYTES as usize) + 1],
        )
        .unwrap_or_else(|e| panic!("write big.bin: {e}"));

        assert!(matches!(
            load_confined_media_blob(&tmp, "ok.svg"),
            Ok(("image/svg+xml", _))
        ));
        assert!(matches!(
            load_confined_media_blob(&tmp, "xss.svg"),
            Err((415, _, _))
        ));
        assert!(matches!(
            load_confined_media_blob(&tmp, "big.svg"),
            Err((413, _, _))
        ));
        assert!(matches!(
            load_confined_media_blob(&tmp, "big.bin"),
            Err((413, _, _))
        ));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn sse_v2_blocks_crlf_injection_oversized_frames_and_revoked_tokens() {
        let broker = Arc::new(DaemonEventBroker::new());
        for bad_topic in [
            "".to_owned(),
            "approval\nevent: fake".to_owned(),
            "bad topic".to_owned(),
            "a".repeat(MAX_SSE_V2_TOPIC_BYTES + 1),
        ] {
            assert!(!is_valid_sse_v2_topic(&bad_topic));
            broker.publish(DaemonEventFrame {
                seq: 1,
                topic: bad_topic,
                payload_json: "{}".to_owned(),
            });
        }
        assert!(is_valid_sse_v2_topic("chat.node"));
        broker.publish(DaemonEventFrame {
            seq: 2,
            topic: "chat.node".to_owned(),
            payload_json: "x".repeat(MAX_SSE_V2_PAYLOAD_BYTES + 1),
        });
        let (empty_backlog, _rx, _resync) = broker.subscribe(0);
        assert!(empty_backlog.is_empty());

        let injected = DaemonEventFrame {
            seq: 5,
            topic: "chat.node".to_owned(),
            payload_json: "line1\nevent: approval\r\nid: 99\rline4".to_owned(),
        };
        let frame = format_sse_v2_frame(&injected);
        assert_eq!(
            frame,
            "id: 5\nevent: chat.node\ndata: line1\ndata: event: approval\ndata: id: 99\ndata: line4\n\n"
        );

        let tmp = std::env::temp_dir().join(format!("srx-gw-sse-revoked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let mut cfg = GatewayConfig::loopback(tmp.clone());
        cfg.bearer_token = Some("active-token".to_owned());
        let cfg = Arc::new(cfg);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind: {e}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"));
        let shutdown = Arc::new(Notify::new());
        let br_srv = Arc::clone(&broker);
        let sd_srv = Arc::clone(&shutdown);
        let srv = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .unwrap_or_else(|e| panic!("acc: {e}"));
            let _ = handle_sse_v2_with_keepalive(
                stream,
                cfg,
                br_srv,
                sd_srv,
                None,
                Zeroizing::new("revoked-token".to_owned()),
                0,
                false,
                Duration::from_millis(20),
            )
            .await;
        });
        let mut client = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("conn: {e}"));
        let mut all = Vec::new();
        let read_res = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut all))
            .await
            .unwrap_or_else(|e| panic!("timeout: {e}"));
        assert!(read_res.is_ok());
        let text = String::from_utf8_lossy(&all);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!text.contains(": keepalive"));
        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn media_blob_enforces_hardened_svg_sanitizer() {
        let clean = br#"<svg xmlns="http://www.w3.org/2000/svg" version="1.1"><polygon points="0,0 10,10 0,10"/></svg>"#;
        assert!(is_safe_svg(clean));

        for bad in [
            br#"<svg xmlns="http://www.w3.org/2000/svg" onload = "alert(1)"></svg>"#.as_slice(),
            br#"<svg xmlns="http://www.w3.org/2000/svg" onbegin="alert(1)"></svg>"#.as_slice(),
            br#"<svg/onpointerover=alert(1)></svg>"#.as_slice(),
            br#"<!DOCTYPE svg [<!ENTITY xxe "evil">]><svg/>"#.as_slice(),
            br#"<svg><animate attributeName="x" from="0" to="1"/></svg>"#.as_slice(),
            br#"<svg><image href="data:image/svg+xml;base64,PHN2Zy8+"/></svg>"#.as_slice(),
            br#"<svg><set attributeName="fill" to="red"/></svg>"#.as_slice(),
            br#"<svg><handler ev:event="click"/></svg>"#.as_slice(),
        ] {
            assert!(
                !is_safe_svg(bad),
                "expected SVG to be rejected: {}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn plugin_id_and_configured_origin_reject_malformed_inputs() {
        assert!(is_valid_plugin_id("sharbh/demo-plugin_1.0"));
        for bad_id in [
            "/",
            "/etc/passwd",
            "org/",
            "a/b/c",
            "org/bad name",
            "org\\bad/name",
            ".hidden/pkg",
            "org/-flag",
        ] {
            assert!(
                !is_valid_plugin_id(bad_id),
                "expected rejection for plugin_id {bad_id:?}"
            );
        }

        assert!(is_valid_configured_origin("https://app.sharbh.dev:8443"));
        assert!(is_valid_configured_origin("http://[::1]:7840"));
        for bad_origin in [
            "https://evil.com,https://good.com",
            "https://evil.com]",
            "https://bad!host.example",
        ] {
            assert!(
                !is_valid_configured_origin(bad_origin),
                "expected rejection for origin {bad_origin:?}"
            );
        }
    }
}
