//! Authenticated HTTP/1.1, SSE, and RFC 6455 WebSocket gateway that connects mobile and web clients to `srxd`.

use crate::RelayError;
use crate::pins::{PinRejection, PinStore, is_valid_p256_field};
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, digest};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use srx_proto::{
    ApprovalDecideReq, ApprovalDecideSignedReq, BgTasksSummaryReq, CMD_APPROVAL_DECIDE,
    CMD_APPROVAL_DECIDE_SIGNED, CMD_APPROVAL_LIST, CMD_AUTH_PROVIDER, CMD_BG_TASKS_SUMMARY,
    CMD_BROWSER_ACT, CMD_BROWSER_ADD_TO_CHAT, CMD_BROWSER_CLOSE, CMD_BROWSER_HISTORY,
    CMD_BROWSER_INPUT, CMD_BROWSER_LOGS, CMD_BROWSER_NAVIGATE, CMD_BROWSER_OPEN,
    CMD_BROWSER_RESIZE, CMD_BROWSER_SNAPSHOT, CMD_CHAT_COMPACT, CMD_CHAT_INBOX_CANCEL,
    CMD_CHAT_INTERRUPT, CMD_CHAT_PROMPT, CMD_CHAT_REVERT, CMD_CHAT_SESSION_CREATE,
    CMD_CHAT_SESSION_DELETE, CMD_CHAT_SESSION_EXPORT, CMD_CHAT_SESSION_GET,
    CMD_CHAT_SESSION_IMPORT, CMD_CHAT_SESSION_LIST, CMD_CHAT_SESSION_MOVE, CMD_CHAT_SESSION_UPDATE,
    CMD_CUSTOMIZATION_LIST, CMD_DESIGN_OVERLAY_STATE, CMD_DESIGN_SOURCEMAP_RESOLVE,
    CMD_DEVICE_APPROVAL_CHECK, CMD_DIFF_COMMENT_ADD, CMD_DIFF_COMMENT_LIST,
    CMD_DIFF_COMMENT_RESOLVE, CMD_GATE_CREATE, CMD_GATE_LIST, CMD_GATE_RESOLVE, CMD_ID_DEVICE_ADD,
    CMD_ID_DEVICE_LIST, CMD_ID_DEVICE_REVOKE, CMD_ID_FEDERATION_BIND, CMD_ID_FEDERATION_LIST,
    CMD_ID_FEDERATION_REVOKE, CMD_ID_INIT, CMD_ID_LINK_TV, CMD_ID_POLICY_APPLY,
    CMD_ID_PROFILE_LIST, CMD_ID_RECOVERY_EXPORT, CMD_ID_RECOVERY_ROTATE, CMD_ID_STATUS,
    CMD_ID_UNLINK, CMD_ID_VAULT_PURGE_CHUNK, CMD_ID_VAULT_SYNC, CMD_IDE_IMPORT_VSCODE,
    CMD_IDE_STATE, CMD_INDEX_STATUS, CMD_LEARN_APPLY, CMD_LEARN_DRAFT, CMD_MACHINE_LIST,
    CMD_MACHINE_MANAGE, CMD_MAILBOX_CHECK, CMD_MAILBOX_SEND, CMD_MCP_CALL, CMD_MCP_GRANT,
    CMD_MCP_GRANTS_LIST, CMD_MCP_PROBE, CMD_MCP_REVOKE, CMD_MCP_STATUS, CMD_MEDIA_RENDER_PREVIEW,
    CMD_MEDIA_STAT_RANGE, CMD_PAIR_APPROVE, CMD_PAIR_CREATE, CMD_PAIR_EXCHANGE, CMD_PAIR_LIST,
    CMD_PAIR_REVOKE, CMD_PIN_SYNC, CMD_PING, CMD_PLAN_GRAPH, CMD_PUSH_CLEAR, CMD_PUSH_REGISTER,
    CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_RUN_CREATE, CMD_RUN_LIST, CMD_RUN_UPDATE,
    CMD_SCHEDULE_CREATE, CMD_SCHEDULE_DELETE, CMD_SCHEDULE_LIST, CMD_SCHEDULE_RUN_NOW,
    CMD_SCHEDULE_TOGGLE, CMD_SESSION_FORK, CMD_SESSION_KILL, CMD_SESSION_LIST, CMD_SESSION_READ,
    CMD_SESSION_READ_V2, CMD_SESSION_RESIZE, CMD_SESSION_SPAWN, CMD_SESSION_WRITE,
    CMD_SETTINGS_GET, CMD_SETTINGS_UPDATE, CMD_SUBAGENT_KILL, CMD_SUBAGENT_LIST,
    CMD_SUBAGENT_MESSAGE, CMD_SUBAGENT_SPAWN, CMD_TASK_CREATE, CMD_TASK_LIST, CMD_TASK_UPDATE,
    CMD_THREAD_ARCHIVE, CMD_THREAD_CHECKPOINT_CREATE, CMD_THREAD_CHECKPOINT_LIST,
    CMD_THREAD_CHECKPOINT_REVERT, CMD_THREAD_CREATE, CMD_THREAD_HANDOFF, CMD_THREAD_LIST,
    CMD_THREAD_QUEUE_LIST, CMD_THREAD_QUEUE_PUSH, CMD_THREAD_SETTLE, CMD_THREAD_SWITCH_MODEL,
    CMD_THREAD_UNSETTLE, CMD_USAGE_SUMMARY, CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS,
    CMD_VOICE_SESSION, CMD_WEBVIEW_HEALTH, CMD_WEBVIEW_RESTART, CMD_WORKER_DONE, CMD_WORKER_LIST,
    CMD_WORKER_START, CMD_WORKSPACE_FILE_LIST, CMD_WORKSPACE_FILE_READ, CMD_WORKTREE_COMMIT,
    CMD_WORKTREE_CREATE, CMD_WORKTREE_DIFF, CMD_WORKTREE_DIFF_FILE, CMD_WORKTREE_DIFF_SUMMARY,
    CMD_WORKTREE_LIST, CMD_WORKTREE_PR_DRAFT, CMD_WORKTREE_PUSH, CMD_WORKTREE_REMOVE,
    CMD_WORKTREE_STATUS, CMD_WORKTREE_UPDATE_CARD, ChatSessionListReq,
    DEFAULT_PAIR_LIST_PAGE_LIMIT, DaemonEventFrame, DiffCommentListReq, EXT_TAG_TRACE_CTX,
    ExtTlvEntry, GateListReq, McpGrantsListReq, MediaStatRangeReq, PairApproveReq, PairListPageReq,
    PairListPageResp, PairRevokeReq, PairedDeviceRecord, PendingApprovalRecord, PinSyncReq,
    PlanGetRequest, PluginActionReq, PluginApproveReq, QuotaSummaryResp, SessionReadReq,
    SessionReadResp, SessionReadV2Req, SessionReadV2Resp, SessionResizeReq, SessionWriteReq,
    SpanId, SurfaceKind, SwarmPushEvent, TaskListReq, ThreadCheckpointListReq, ThreadQueueListReq,
    TraceContext, TraceId, WorkerListReq, WorkspaceFileListReq, WorkspaceFileReadReq,
    WorktreeDiffFileReq, WorktreeDiffSummaryReq, WorktreeRecord, encode_ext_tlv, rpc_kind,
};
#[cfg(unix)]
use srx_proto::{
    CMD_EVENTS_SUBSCRIBE, EventsSubscribeReq, LocalRpcClient, SocketPlane,
    SwarmEventSubscribeRequest,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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
#[cfg(unix)]
const MAX_IDENTITY_BODY_BYTES: usize = 64 * 1024;
const MAX_MAILBOX_HTTP_BODY_BYTES: usize = 160 * 1024;
const MAX_MAILBOX_TTL_SECS: u64 = 1_209_600;
const MAX_WS_FRAME_BYTES: usize = 256 * 1024;
const MAX_WS_SESSION_ID_BYTES: usize = 128;

const MAX_GATEWAY_BEARER_TOKEN_BYTES: usize = 512;

fn strip_escaped_and_raw_invisible(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'u') {
            let mut look = chars.clone();
            let _ = look.next();
            if look.next() == Some('{') {
                let mut hex = String::new();
                let mut closed = false;
                for c in look.by_ref() {
                    if c == '}' {
                        closed = true;
                        break;
                    }
                    if !c.is_ascii_hexdigit() || hex.len() >= 6 {
                        break;
                    }
                    hex.push(c);
                }
                if closed
                    && !hex.is_empty()
                    && let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(decoded) = char::from_u32(code)
                    && (decoded.is_control() || crate::is_invisible_format(decoded))
                {
                    chars = look;
                    continue;
                }
            }
        }
        if !ch.is_control() && !crate::is_invisible_format(ch) {
            out.push(ch);
        }
    }
    out
}

fn sanitize_gateway_error(raw: &str) -> String {
    const MAX_ERR_BYTES: usize = 256;
    const REDACTED_PREFIXES: [&str; 3] = ["srx-rk1-", "srx-pqc-sk1:", "srx-pqc-wrap1:"];
    let lower_raw = raw.to_ascii_lowercase();
    if REDACTED_PREFIXES.iter().any(|p| lower_raw.contains(p)) {
        return "redacted internal error".to_owned();
    }
    let unescaped_cleaned = strip_escaped_and_raw_invisible(raw);
    let lower_unescaped = unescaped_cleaned.to_ascii_lowercase();
    if REDACTED_PREFIXES
        .iter()
        .any(|p| lower_unescaped.contains(p))
    {
        return "redacted internal error".to_owned();
    }
    let cleaned: String = raw
        .chars()
        .filter(|ch| !ch.is_control() && !crate::is_invisible_format(*ch))
        .collect();
    let lower_cleaned = cleaned.to_ascii_lowercase();
    if REDACTED_PREFIXES.iter().any(|p| lower_cleaned.contains(p)) {
        return "redacted internal error".to_owned();
    }
    let mut out = String::with_capacity(cleaned.len().min(MAX_ERR_BYTES));
    for ch in cleaned.chars() {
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
const HTTP_PRE_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_SVG_MAX_DURATION: Duration = Duration::from_secs(30);
const HTTP_MEDIA_MAX_DURATION: Duration = Duration::from_secs(120);
/// Fixed slice size (`64 KiB`) used when streaming media responses over HTTP.
pub const MEDIA_STREAM_SLICE_BYTES: usize = 65_536;
/// Maximum concurrent SVG validation and streaming permits per gateway instance.
pub const MAX_CONCURRENT_SVG_VALIDATIONS: usize = 8;
/// Per-subscriber backpressure byte ceiling (`256 KiB`) for the shared [`crate::push::SseFanoutHub`].
pub const MAX_SSE_HUB_SUBSCRIBER_BYTES: usize = 256 * 1024;

static DEDUP_CAPACITY_REFUSALS_TOTAL: AtomicU64 = AtomicU64::new(0);
static RELAY_MIDBODY_TEARDOWNS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Returns total P-256 nonce dedup capacity refusals (`429`) emitted by the gateway.
pub fn dedup_capacity_refusals_total() -> u64 {
    DEDUP_CAPACITY_REFUSALS_TOTAL.load(Ordering::Relaxed)
}

/// Returns total mid-body media stream teardowns caused by truncation, write error, or timeout.
pub fn relay_midbody_teardowns_total() -> u64 {
    RELAY_MIDBODY_TEARDOWNS_TOTAL.load(Ordering::Relaxed)
}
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

fn is_kiosk_blocked_sse_topic(topic: &str) -> bool {
    topic == srx_proto::HOST_DISCOVERY_EVENT_TOPIC
        || topic == srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC
}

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

    #[cfg(unix)]
    fn latest_seq(&self) -> u64 {
        self.ring
            .lock()
            .ok()
            .and_then(|r| r.back().map(|e| e.seq))
            .unwrap_or(0)
    }

    #[cfg(any(unix, test))]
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

enum GatewayMailboxBackend {
    Segmented(crate::push::SegmentedMailboxStore),
    InMemory(crate::push::BlindMailbox),
}

impl GatewayMailboxBackend {
    fn open_for_state_dir(state_dir: &Path, now_ns: i64) -> Self {
        if let Ok(meta) = std::fs::symlink_metadata(state_dir)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_dir()
            && let Ok(store) = crate::push::SegmentedMailboxStore::open(
                state_dir.join("mailbox"),
                crate::push::MAX_MAILBOX_GLOBAL_BYTES,
                now_ns,
            )
        {
            return Self::Segmented(store);
        }
        Self::InMemory(crate::push::BlindMailbox::new())
    }

    fn deposit(
        &mut self,
        env: crate::push::BlindMailboxEnvelope,
        now_ns: i64,
    ) -> Result<usize, RelayError> {
        match self {
            Self::Segmented(store) => {
                let _ = store.deposit(env, now_ns)?;
                Ok(store.pending_count())
            }
            Self::InMemory(mem) => {
                mem.deposit(env, now_ns)?;
                Ok(mem.pending_count())
            }
        }
    }

    fn peek(
        &mut self,
        recipient_node_id: [u8; 32],
        after_seq: u64,
        limit: usize,
        now_ns: i64,
    ) -> Vec<crate::push::PeekedEnvelope> {
        match self {
            Self::Segmented(store) => store.peek(recipient_node_id, after_seq, limit, now_ns),
            Self::InMemory(mem) => mem.peek(recipient_node_id, after_seq, limit, now_ns),
        }
    }

    fn ack(
        &mut self,
        recipient_node_id: [u8; 32],
        envelope_ids: &[[u8; 16]],
        now_ns: i64,
    ) -> Result<usize, RelayError> {
        match self {
            Self::Segmented(store) => store.ack(recipient_node_id, envelope_ids, now_ns),
            Self::InMemory(mem) => Ok(mem.ack(recipient_node_id, envelope_ids)),
        }
    }

    fn fetch_and_drain(
        &mut self,
        recipient_node_id: [u8; 32],
        now_ns: i64,
    ) -> Result<Vec<crate::push::BlindMailboxEnvelope>, RelayError> {
        match self {
            Self::Segmented(store) => {
                let peeked = store.peek(
                    recipient_node_id,
                    0,
                    crate::push::MAX_MAILBOX_PER_RECIPIENT_V3,
                    now_ns,
                );
                let ids: Vec<[u8; 16]> = peeked.iter().map(|p| p.envelope.envelope_id).collect();
                if !ids.is_empty() {
                    let _ = store.ack(recipient_node_id, &ids, now_ns)?;
                }
                Ok(peeked.into_iter().map(|p| p.envelope).collect())
            }
            Self::InMemory(mem) => Ok(mem.fetch_and_drain(recipient_node_id, now_ns)),
        }
    }

    fn purge_expired(&mut self, now_ns: i64) -> usize {
        match self {
            Self::Segmented(store) => store.prune_expired(now_ns).unwrap_or(0),
            Self::InMemory(mem) => mem.purge_expired(now_ns),
        }
    }

    fn pending_count(&self) -> usize {
        match self {
            Self::Segmented(store) => store.pending_count(),
            Self::InMemory(mem) => mem.pending_count(),
        }
    }

    fn pending_for(&self, recipient_node_id: &[u8; 32], now_ns: i64) -> usize {
        match self {
            Self::Segmented(store) => store.pending_for(recipient_node_id, now_ns),
            Self::InMemory(mem) => mem.pending_for(recipient_node_id, now_ns),
        }
    }

    const fn is_persistent(&self) -> bool {
        matches!(self, Self::Segmented(_))
    }
}

struct GatewayRuntimeState {
    config: GatewayConfig,
    mailbox: Arc<Mutex<GatewayMailboxBackend>>,
    broker: Arc<DaemonEventBroker>,
    sse_hub: Arc<Mutex<crate::push::SseFanoutHub>>,
    sse_wake: Arc<Notify>,
    sse_frame_wake: Arc<Notify>,
    svg_semaphore: Arc<Semaphore>,
    p256_state: Mutex<P256ReplayState>,
    pins: PinStore,
    edge_ingress: Option<Arc<crate::EdgeIngressTable>>,
    arrival_signing_key: Arc<ed25519_dalek::SigningKey>,
}

struct SseSubscriptionGuard {
    hub: Arc<Mutex<crate::push::SseFanoutHub>>,
    sub_id: u64,
}

impl Drop for SseSubscriptionGuard {
    fn drop(&mut self) {
        if let Ok(mut hub) = self.hub.lock() {
            hub.unsubscribe(self.sub_id);
        }
    }
}

/// Stops the blocking event reader on every exit, including a dropped gateway future.
///
/// The reader holds the broker, and Tokio waits for blocking tasks at runtime shutdown.
struct StopReaderOnDrop(Arc<DaemonEventBroker>);

impl Drop for StopReaderOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Serves authenticated REST, SSE, and RFC 6455 WebSocket routes until `shutdown`.
pub async fn serve_gateway(
    config: GatewayConfig,
    listener: TcpListener,
    shutdown: Arc<Notify>,
) -> Result<(), RelayError> {
    config.validate()?;
    // Refuse to serve when the pin state cannot be trusted.
    let pins = PinStore::new(&config.state_dir, MAX_P256_DEVICES);
    pins.verify_readable()?;
    let edge_cfg_path = config.state_dir.join(crate::EDGE_INGRESS_CONFIG_FILENAME);
    let edge_ingress = match std::fs::symlink_metadata(&edge_cfg_path) {
        Ok(_) => Some(Arc::new(crate::EdgeIngressTable::load_from_state_dir(
            &config.state_dir,
        )?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(RelayError::Io(format!(
                "stat {}: {e}",
                edge_cfg_path.display()
            )));
        }
    };
    let mut arrival_seed = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut arrival_seed)
        .map_err(|_| RelayError::Io("generate relay arrival signing key failed".to_owned()))?;
    let arrival_signing_key = Arc::new(ed25519_dalek::SigningKey::from_bytes(&arrival_seed));
    arrival_seed.fill(0);
    let broker = DaemonEventBroker::spawn(config.state_dir.clone(), Arc::clone(&shutdown));
    let _stop_reader = StopReaderOnDrop(Arc::clone(&broker));
    let mailbox_backend =
        GatewayMailboxBackend::open_for_state_dir(&config.state_dir, gateway_now_ns());
    let runtime = Arc::new(GatewayRuntimeState {
        config,
        mailbox: Arc::new(Mutex::new(mailbox_backend)),
        broker: Arc::clone(&broker),
        sse_hub: Arc::new(Mutex::new(crate::push::SseFanoutHub::new(
            MAX_SSE_HUB_SUBSCRIBER_BYTES,
        ))),
        sse_wake: Arc::new(Notify::new()),
        sse_frame_wake: Arc::new(Notify::new()),
        svg_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_SVG_VALIDATIONS)),
        p256_state: Mutex::new(P256ReplayState::default()),
        pins,
        edge_ingress,
        arrival_signing_key,
    });
    let _producer = spawn_shared_sse_producer(Arc::clone(&runtime), Arc::clone(&shutdown));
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
                        let rt = Arc::clone(&runtime);
                        let stop = Arc::clone(&shutdown);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = handle_client(stream, rt, stop).await;
                        });
                    }
                    Err(e) => {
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
    runtime: Arc<GatewayRuntimeState>,
    shutdown: Arc<Notify>,
) -> Result<(), RelayError> {
    let config = Arc::new(runtime.config.clone());
    let mailbox = Arc::clone(&runtime.mailbox);
    let broker = Arc::clone(&runtime.broker);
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

    if let Some(host_hdr) = req.headers.get("host")
        && !is_allowed_roam_host(host_hdr, &config)
    {
        let err = serde_json::json!({ "error": "DNS-rebinding Host header rejected" });
        return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref()).await;
    }

    if req.method == "OPTIONS" {
        return write_cors_preflight(&mut stream, origin.as_deref()).await;
    }

    // Unauthenticated health probe reports live daemon reachability.
    if req.method == "GET" && req.path == "/api/v1/health" {
        let ok = daemon_rpc(config.state_dir.clone(), CMD_PING, Vec::new())
            .await
            .is_ok();
        let body = serde_json::json!({
            "ok": true,
            "daemon_connected": ok,
            "protocols": {
                "h3_alpn": crate::H3_ALPN,
                "webtransport_framing": true,
                "quic_quinn": cfg!(feature = "quic-quinn"),
                "sse": true,
                "ws": true,
            }
        });
        return write_json(&mut stream, 200, "OK", &body, origin.as_deref()).await;
    }

    // Zero-SQLite edge webhook capability-URL ingress (`ADR-0046`): authorize before slot allocation.
    if req.method == "POST" && req.path.starts_with("/webhooks/") {
        let Some(table) = runtime.edge_ingress.as_deref() else {
            let err = serde_json::json!({ "error": "unauthorized" });
            return write_json(&mut stream, 401, "Unauthorized", &err, origin.as_deref()).await;
        };
        let Some(entry) = crate::parse_and_authorize_webhook_path(&req.path, table) else {
            let err = serde_json::json!({ "error": "unauthorized" });
            return write_json(&mut stream, 401, "Unauthorized", &err, origin.as_deref()).await;
        };
        if req.body.len() > entry.max_body_bytes as usize {
            let err =
                serde_json::json!({ "error": "webhook body exceeds endpoint max_body_bytes" });
            return write_json(
                &mut stream,
                413,
                "Payload Too Large",
                &err,
                origin.as_deref(),
            )
            .await;
        }
        let arrival_secs = gateway_now_ns().div_euclid(1_000_000_000);
        let arrival_ns = arrival_secs.saturating_mul(1_000_000_000);
        let attestation = crate::sign_relay_arrival_attestation(
            &runtime.arrival_signing_key,
            entry.endpoint_id,
            &entry.provider,
            &entry.route_slug,
            arrival_secs,
            &req.body,
        )?;
        let relay_pubkey_bytes = runtime.arrival_signing_key.verifying_key().to_bytes();
        let relay_pubkey_hex = encode_hex_lower(&relay_pubkey_bytes);
        let (mailbox_enqueued, envelopes_enqueued) = if let Some(recipient_node_id) =
            table.recipient_node_id_for_endpoint(&entry.endpoint_id)
        {
            let payload_json = crate::build_relayed_webhook_payload_json(
                &entry.provider,
                &req.headers,
                arrival_ns,
                &req.body,
                &relay_pubkey_hex,
                &attestation,
            );
            let payload_bytes =
                serde_json::to_vec(&payload_json).map_err(|_| RelayError::ConfigInvalid {
                    detail: "encode relayed webhook payload failed".to_owned(),
                })?;
            let expires_ns = arrival_ns.saturating_add(
                i64::try_from(MAX_MAILBOX_TTL_SECS)
                    .unwrap_or(1_209_600)
                    .saturating_mul(1_000_000_000),
            );
            let rng = ring::rand::SystemRandom::new();
            let next_env_id = || -> Result<[u8; 16], RelayError> {
                let mut id = [0u8; 16];
                ring::rand::SecureRandom::fill(&rng, &mut id)
                    .map_err(|_| RelayError::Io("generate envelope_id failed".to_owned()))?;
                if id == [0u8; 16] {
                    id[0] = 1;
                }
                Ok(id)
            };
            let envelopes = if payload_bytes.len() <= crate::MAX_WEBHOOK_CHUNK_NET_BYTES {
                vec![crate::push::BlindMailboxEnvelope::new_padded(
                    next_env_id()?,
                    recipient_node_id,
                    relay_pubkey_bytes,
                    expires_ns,
                    &payload_bytes,
                )?]
            } else {
                // Reply `413` when the relayed payload does not fit the mailbox chunk limit.
                let split = crate::split_webhook_chunks(&payload_bytes).ok().and_then(
                    |(chunks, manifest)| {
                        u8::try_from(chunks.len())
                            .ok()
                            .map(|count| (chunks, manifest, count))
                    },
                );
                let Some((chunks, manifest, chunk_count)) = split else {
                    let err = serde_json::json!({
                        "error": "relayed webhook payload exceeds mailbox chunk limit"
                    });
                    return write_json(
                        &mut stream,
                        413,
                        "Payload Too Large",
                        &err,
                        origin.as_deref(),
                    )
                    .await;
                };
                let mut out = Vec::with_capacity(chunks.len());
                for (idx, chunk) in chunks.iter().enumerate() {
                    let idx_u8 = u8::try_from(idx).map_err(|_| RelayError::PushBoxTooLarge {
                        bytes: payload_bytes.len(),
                    })?;
                    let frame =
                        crate::encode_webhook_chunk_frame(&manifest, idx_u8, chunk_count, chunk);
                    out.push(crate::push::BlindMailboxEnvelope::new_padded(
                        next_env_id()?,
                        recipient_node_id,
                        relay_pubkey_bytes,
                        expires_ns,
                        &frame,
                    )?);
                }
                out
            };
            let count = envelopes.len();
            let deposit_res = {
                let mut guard = mailbox
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // Refuse the whole set before the first write when the recipient cannot hold it.
                if guard
                    .pending_for(&recipient_node_id, arrival_ns)
                    .saturating_add(count)
                    > crate::push::MAX_MAILBOX_PER_RECIPIENT_V3
                {
                    Err(RelayError::BackpressureExceeded)
                } else {
                    let mut deposited: Vec<[u8; 16]> = Vec::with_capacity(count);
                    let res = envelopes.into_iter().try_for_each(|env| {
                        let envelope_id = env.envelope_id;
                        guard.deposit(env, arrival_ns)?;
                        deposited.push(envelope_id);
                        Ok::<(), RelayError>(())
                    });
                    if res.is_err() && !deposited.is_empty() {
                        // Remove earlier chunks when a later deposit fails for another cap or I/O.
                        let _ = guard.ack(recipient_node_id, &deposited, arrival_ns);
                    }
                    res
                }
            };
            if deposit_res.is_err() {
                let err = serde_json::json!({ "error": "mailbox backpressure" });
                return write_json(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    &err,
                    origin.as_deref(),
                )
                .await;
            }
            (true, count)
        } else {
            (false, 0)
        };
        let body = serde_json::json!({
            "accepted": true,
            "mailbox_enqueued": mailbox_enqueued,
            "envelopes_enqueued": envelopes_enqueued,
            "endpoint_id_hex": encode_hex_lower(&entry.endpoint_id),
            "provider": entry.provider,
            "route_slug": entry.route_slug,
            "relay_pubkey_hex": relay_pubkey_hex,
            "attestation": attestation,
        });
        return write_json(&mut stream, 202, "Accepted", &body, origin.as_deref()).await;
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
    if let Some(surf) = req.headers.get("x-srx-surface")
        && is_kiosk_surface(surf)
    {
        principal = AuthPrincipal::ReadOnlyKiosk;
    }

    if req.method == "GET" && req.path == "/api/v1/models" {
        let provider_filter = match validate_gateway_models_query(&req.query) {
            Ok(f) => f,
            Err(msg) => {
                let err = serde_json::json!({ "error": msg });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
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
        .filter(|(id, _)| provider_filter.as_deref().is_none_or(|f| *id == f))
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
            .and_then(|v| v.trim().parse::<u64>().ok());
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
                last_event_id.unwrap_or(0),
                deprecated_token,
            )
            .await;
        }
        return handle_sse(
            stream,
            runtime,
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
        let ws_v2 = match req.query.get("protocol").map(String::as_str) {
            None | Some("v1") => false,
            Some("v2") => true,
            Some(_) => {
                let err = serde_json::json!({ "error": "unsupported WebSocket protocol version" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        return handle_ws(
            stream, config, shutdown, &ws_key, session_id, token, principal, ws_v2,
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
        return handle_media_request(stream, runtime, &rel, wt_hint, range_hdr, origin.as_deref())
            .await;
    }

    if req.method != "GET"
        && req.method != "HEAD"
        && principal == AuthPrincipal::ReadOnlyKiosk
        && !is_kiosk_readonly_post(&req)
    {
        let err = serde_json::json!({ "error": "kiosk token is read-only" });
        return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref()).await;
    }
    if principal == AuthPrincipal::ReadOnlyKiosk && is_kiosk_forbidden_get(&req.path) {
        let err = serde_json::json!({
            "error": "kiosk token cannot read restricted identity or invite endpoints"
        });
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

    if req.method == "POST"
        && req.path == "/api/v1/config/explain"
        && req.body.len() > MAX_POOL_ACTION_BODY_BYTES
    {
        let err = serde_json::json!({ "error": "config explain payload exceeds 16 KiB cap" });
        return write_json(
            &mut stream,
            413,
            "Payload Too Large",
            &err,
            origin.as_deref(),
        )
        .await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/config/explain"
        && let Err(msg) = serde_json::from_slice::<srx_proto::ConfigExplainReq>(&req.body)
            .map_err(|e| format!("invalid config explain payload: {e}"))
            .and_then(|parsed| parsed.validate_bounds().map_err(str::to_owned))
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/auth/pool/action"
        && let Err(msg) = validate_gateway_pool_action_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/machines"
        && let Err(msg) = validate_gateway_machine_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/auth/provider"
        && let Err(msg) = validate_gateway_auth_provider_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/diffs/comments"
        && let Err(msg) = validate_gateway_diff_comment_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/chat/sessions/move"
        && let Err(msg) = validate_gateway_session_move_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/chat/sessions/update"
        && let Err(msg) = validate_gateway_session_update_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/voice/session"
        && let Err(msg) = validate_gateway_voice_session_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/chat/sessions/import"
        && let Err(msg) = validate_gateway_session_import_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/diffs/comments/resolve"
        && let Err(msg) = validate_gateway_diff_comment_resolve_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/chat/sessions"
        && let Err(msg) = validate_gateway_chat_session_create_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && matches!(
            req.path.as_str(),
            "/api/v1/chat/sessions/get"
                | "/api/v1/chat/sessions/delete"
                | "/api/v1/chat/sessions/export"
                | "/api/v1/chat/interrupt"
        )
        && let Err(msg) = validate_gateway_session_id_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/chat/inbox/cancel"
        && let Err(msg) = validate_gateway_chat_inbox_cancel_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/push/register"
        && let Err(msg) = validate_gateway_push_register_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/push/clear"
        && let Err(msg) = validate_gateway_push_clear_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/chat/prompt"
        && let Err(msg) = validate_gateway_chat_prompt_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/chat/revert"
        && let Err(msg) = validate_gateway_chat_revert_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/chat/compact"
        && let Err(msg) = validate_gateway_chat_compact_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/pins"
        && let Err(msg) = validate_gateway_pin_sync_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/pairs/exchange"
        && let Err(msg) = validate_gateway_pair_exchange_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/pairs/revoke"
        && let Err(msg) = validate_gateway_pair_revoke_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/pairs"
        && let Err(msg) = validate_gateway_pair_create_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/pairs/approve"
        && let Err(msg) = validate_gateway_pair_approve_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/approvals/device-check"
        && let Err(msg) = validate_gateway_device_approval_check_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "GET"
        && req.path == "/api/v1/diffs/comments"
        && let Err(msg) = validate_gateway_diff_comment_list_query(&req.query)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "GET"
        && req.path == "/api/v1/chat/sessions"
        && let Err(msg) = validate_gateway_chat_list_query(&req.query)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/sessions/fork"
        && let Err(msg) = validate_gateway_session_fork_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/settings/antigravity"
        && let Err(msg) = validate_gateway_opencode_settings_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path.starts_with("/api/v1/browser/")
        && let Err(msg) = validate_gateway_browser_body(&req.path, &req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && (req.path == "/api/v1/schedules" || req.path.starts_with("/api/v1/schedules/"))
        && let Err(msg) = validate_gateway_schedule_body(&req.path, &req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path.starts_with("/api/v1/subagents/")
        && let Err(msg) = validate_gateway_subagent_body(&req.path, &req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path.starts_with("/api/v1/learn/")
        && let Err(msg) = validate_gateway_learn_body(&req.path, &req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path.starts_with("/api/v1/design/")
        && let Err(msg) = validate_gateway_design_body(&req.path, &req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && (req.path == "/api/v1/media/preview" || req.path == "/api/v1/media/open")
        && let Err(msg) = validate_gateway_media_body(&req.path, &req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && req.path == "/api/v1/approvals/decide"
        && let Err(msg) = validate_gateway_approval_decide_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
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
            let err = serde_json::json!({ "error": "ttl_secs must be between 1 and 1209600" });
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
            guard.deposit(env, now_ns)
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
                write_json_with_extra_headers(
                    &mut stream,
                    429,
                    "Too Many Requests",
                    &err,
                    origin.as_deref(),
                    "Retry-After: 60\r\n",
                )
                .await
            }
            Err(e) => {
                let err = serde_json::json!({ "error": sanitize_gateway_error(&e.to_string()) });
                write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await
            }
        };
    }

    if req.method == "POST" && req.path == "/api/v1/identity/mailbox/peek" {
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
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct MailboxPeekReq {
            recipient_node_id_hex: String,
            #[serde(default)]
            after_seq: u64,
            #[serde(default)]
            limit: Option<usize>,
        }
        let peek_req: MailboxPeekReq = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                let err = serde_json::json!({ "error": "invalid mailbox peek payload" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        let recipient_node_id = match decode_hex_fixed::<32>(&peek_req.recipient_node_id_hex) {
            Ok(v) if v != [0u8; 32] => v,
            _ => {
                let err = serde_json::json!({ "error": "invalid recipient_node_id_hex" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        let now_ns = gateway_now_ns();
        let peeked = {
            let mut guard = mailbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.peek(
                recipient_node_id,
                peek_req.after_seq,
                peek_req.limit.unwrap_or(64),
                now_ns,
            )
        };
        let encoded: Vec<serde_json::Value> = peeked
            .into_iter()
            .map(|item| {
                serde_json::json!({
                    "seq": item.seq,
                    "envelope_id_hex": encode_hex_lower(&item.envelope.envelope_id),
                    "recipient_node_id_hex": encode_hex_lower(&item.envelope.recipient_node_id),
                    "sender_node_id_hex": encode_hex_lower(&item.envelope.sender_node_id),
                    "expires_ns": item.envelope.expires_ns,
                    "ciphertext_hex": encode_hex_lower(&item.envelope.mls_ciphertext),
                })
            })
            .collect();
        let body = serde_json::json!({
            "recipient_node_id_hex": encode_hex_lower(&recipient_node_id),
            "envelopes": encoded,
        });
        return write_json(&mut stream, 200, "OK", &body, origin.as_deref()).await;
    }

    if req.method == "POST" && req.path == "/api/v1/identity/mailbox/ack" {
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
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct MailboxAckReq {
            recipient_node_id_hex: String,
            envelope_ids_hex: Vec<String>,
        }
        let ack_req: MailboxAckReq = match serde_json::from_slice::<MailboxAckReq>(&req.body) {
            Ok(v) if v.envelope_ids_hex.len() <= crate::push::MAX_MAILBOX_PER_RECIPIENT_V3 => v,
            _ => {
                let err = serde_json::json!({ "error": "invalid mailbox ack payload" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        let recipient_node_id = match decode_hex_fixed::<32>(&ack_req.recipient_node_id_hex) {
            Ok(v) if v != [0u8; 32] => v,
            _ => {
                let err = serde_json::json!({ "error": "invalid recipient_node_id_hex" });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        let mut ids = Vec::with_capacity(ack_req.envelope_ids_hex.len());
        for hex in &ack_req.envelope_ids_hex {
            match decode_hex_fixed::<16>(hex) {
                Ok(id) if id != [0u8; 16] => ids.push(id),
                _ => {
                    let err = serde_json::json!({ "error": "invalid envelope_id_hex" });
                    return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref())
                        .await;
                }
            }
        }
        let now_ns = gateway_now_ns();
        let ack_res = {
            let mut guard = mailbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.ack(recipient_node_id, &ids, now_ns)
        };
        return match ack_res {
            Ok(acked) => {
                let body = serde_json::json!({
                    "recipient_node_id_hex": encode_hex_lower(&recipient_node_id),
                    "acked": acked,
                });
                write_json(&mut stream, 200, "OK", &body, origin.as_deref()).await
            }
            Err(e) => {
                let err = serde_json::json!({ "error": sanitize_gateway_error(&e.to_string()) });
                write_json(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    &err,
                    origin.as_deref(),
                )
                .await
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
        let envelopes_res = {
            let mut guard = mailbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.fetch_and_drain(recipient_node_id, now_ns)
        };
        let envelopes = match envelopes_res {
            Ok(v) => v,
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
        let (pending_envelopes, persistent) = {
            let mut guard = mailbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = guard.purge_expired(now_ns);
            (guard.pending_count(), guard.is_persistent())
        };
        let body = serde_json::json!({
            "pending_envelopes": pending_envelopes,
            "persistent": persistent,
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
                let err = serde_json::json!({
                    "error": sanitize_gateway_error(&format!("invalid signed approval payload: {e}"))
                });
                return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
            }
        };
        if let Err(msg) = validate_gateway_approval_decide_signed_req(&signed_req) {
            let err = serde_json::json!({ "error": msg });
            return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
        }
        if signed_req.key_alg.eq_ignore_ascii_case("p256") {
            let pairs = match fetch_all_pairs(config.state_dir.clone(), Vec::new()).await {
                Ok(v) => v,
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
            let now_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            let active_devices: BTreeSet<String> = pairs
                .iter()
                .filter(|p| {
                    !p.revoked
                        && p.approved
                        && p.expires_ns >= now_ns
                        && !is_kiosk_surface(&p.surface)
                })
                .map(|p| p.id.clone())
                .collect();
            // An expired pairing cannot approve again, so its revocation needs no slot.
            let (expired, live): (Vec<_>, Vec<_>) =
                pairs.into_iter().partition(|p| p.expires_ns < now_ns);
            let expired_devices: Vec<String> = expired.into_iter().map(|p| p.id).collect();
            let revoked_devices: Vec<String> = live
                .into_iter()
                .filter(|p| p.revoked)
                .map(|p| p.id)
                .collect();
            let still_active = active_devices.clone();
            let recorded = off_worker(&runtime, move |rt| {
                let expired: Vec<&str> = expired_devices.iter().map(String::as_str).collect();
                rt.pins.reclaim(&expired)?;
                let ids: Vec<&str> = revoked_devices.iter().map(String::as_str).collect();
                rt.pins.revoke(&ids)?;
                prune_inactive_p256_devices(&rt.p256_state, &still_active);
                Ok(())
            })
            .await
            .and_then(|r| r);
            if let Err(err) = recorded {
                return write_pin_store_unavailable(&mut stream, &err, origin.as_deref()).await;
            }
            if !active_devices.contains(&signed_req.device_id) {
                let err = serde_json::json!({ "error": "device is not an active non-kiosk paired device" });
                return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref()).await;
            }
            let approval_bytes = match daemon_rpc(
                config.state_dir.clone(),
                CMD_APPROVAL_LIST,
                Vec::new(),
            )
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
            let approvals: Vec<PendingApprovalRecord> =
                match serde_json::from_slice(&approval_bytes) {
                    Ok(v) => v,
                    Err(_) => {
                        let payload =
                            serde_json::json!({ "error": "invalid approval list payload" });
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
            let Some(target) = approvals.iter().find(|a| a.id == signed_req.approval_id) else {
                let err = serde_json::json!({ "error": "approval not found" });
                return write_json(&mut stream, 404, "Not Found", &err, origin.as_deref()).await;
            };
            if target.status != "pending" {
                let err = serde_json::json!({ "error": "approval is no longer pending" });
                return write_json(&mut stream, 409, "Conflict", &err, origin.as_deref()).await;
            }
            let active_pending: BTreeSet<String> = approvals
                .iter()
                .filter(|a| a.status == "pending")
                .map(|a| a.id.clone())
                .collect();
            let checked_req = signed_req.clone();
            let verified = off_worker(&runtime, move |rt| {
                verify_p256_approval_with_state(
                    &rt.p256_state,
                    &rt.pins,
                    &checked_req,
                    &active_pending,
                )
            })
            .await
            .unwrap_or_else(|err| Err(P256VerifyError::StoreUnavailable(err)));
            let nonce_key = match verified {
                Ok(key) => key,
                Err(P256VerifyError::StoreUnavailable(err)) => {
                    return write_pin_store_unavailable(&mut stream, &err, origin.as_deref()).await;
                }
                Err(P256VerifyError::Invalid(msg)) | Err(P256VerifyError::Replayed(msg)) => {
                    let err = serde_json::json!({ "error": msg });
                    return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref())
                        .await;
                }
                Err(P256VerifyError::CapacityExceeded(msg)) => {
                    let err = serde_json::json!({ "error": msg });
                    return write_json_with_extra_headers(
                        &mut stream,
                        429,
                        "Too Many Requests",
                        &err,
                        origin.as_deref(),
                        "Retry-After: 5\r\n",
                    )
                    .await;
                }
            };
            let device_id_for_rollback = signed_req.device_id.clone();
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
                    rollback_p256_nonce(&runtime.p256_state, &device_id_for_rollback, nonce_key);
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
                    rollback_p256_nonce(&runtime.p256_state, &device_id_for_rollback, nonce_key);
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

    if req.method == "POST"
        && req.path == "/api/v1/roam/invites/redeem"
        && let Err(msg) = validate_roam_invite_redeem_body(&req.body)
    {
        let err = serde_json::json!({ "error": msg });
        return write_json(&mut stream, 400, "Bad Request", &err, origin.as_deref()).await;
    }

    if req.method == "POST"
        && let Err(msg) = validate_orca_post_body(&req.path, &req.body)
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

    let trace_ext = parse_inbound_trace_ext(&req.headers);
    if cmd == CMD_PAIR_LIST {
        return match fetch_all_pairs(config.state_dir.clone(), trace_ext).await {
            Ok(pairs) => {
                let final_bytes = redact_pair_records(pairs);
                write_raw_json(&mut stream, 200, "OK", &final_bytes, origin.as_deref()).await
            }
            Err(err) => {
                let payload =
                    serde_json::json!({ "error": sanitize_gateway_error(&err.to_string()) });
                write_json(&mut stream, 502, "Bad Gateway", &payload, origin.as_deref()).await
            }
        };
    }
    match daemon_rpc_with_ext(config.state_dir.clone(), cmd, payload, trace_ext).await {
        Ok(resp_bytes) => {
            if let Some(device_id) = revoked_by(cmd, &req.body) {
                let recorded = off_worker(&runtime, move |rt| rt.pins.revoke(&[&device_id]))
                    .await
                    .and_then(|r| r);
                if let Err(err) = recorded {
                    return write_pin_store_unavailable(&mut stream, &err, origin.as_deref()).await;
                }
            }
            let final_bytes = if principal == AuthPrincipal::ReadOnlyKiosk && cmd == CMD_ID_STATUS {
                match filter_kiosk_identity_status(&resp_bytes) {
                    Some(filtered) => filtered,
                    None => {
                        let err = serde_json::json!({ "error": "invalid identity status payload" });
                        return write_json(
                            &mut stream,
                            502,
                            "Bad Gateway",
                            &err,
                            origin.as_deref(),
                        )
                        .await;
                    }
                }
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

fn is_kiosk_readonly_post(req: &HttpRequest) -> bool {
    if req.method != "POST" {
        return false;
    }
    match req.path.as_str() {
        "/api/v1/inbox/check" => serde_json::from_slice::<srx_proto::MailboxCheckReq>(&req.body)
            .is_ok_and(|p| !p.mark_read),
        "/api/v1/roam/places/list" => {
            req.body.is_empty()
                || serde_json::from_slice::<srx_proto::RoamPlaceListReq>(&req.body).is_ok()
        }
        "/api/v1/roam/steps" | "/api/v1/roam/session-info" => {
            serde_json::from_slice::<srx_proto::RoamStepsInfoReq>(&req.body).is_ok()
        }
        "/api/v1/roam/docs" => serde_json::from_slice::<srx_proto::RoamDocsReq>(&req.body).is_ok(),
        "/api/v1/roam/search" => {
            serde_json::from_slice::<srx_proto::RoamSearchMessagesReq>(&req.body).is_ok()
        }
        "/api/v1/roam/presence" => {
            serde_json::from_slice::<srx_proto::RoamPresenceSyncReq>(&req.body)
                .is_ok_and(|p| p.member.is_none())
        }
        "/api/v1/roam/canvas" => serde_json::from_slice::<srx_proto::RoamCanvasOpReq>(&req.body)
            .is_ok_and(|p| p.action.trim().eq_ignore_ascii_case("list")),
        _ => false,
    }
}

fn validate_roam_invite_redeem_body(body: &[u8]) -> Result<(), &'static str> {
    let parsed: srx_proto::RoamRoleSetReq =
        serde_json::from_slice(body).map_err(|_| "invalid invite redeem payload")?;
    if parsed
        .invite_slug
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        return Err("invite_slug must be non-empty");
    }
    if parsed.principal_id.trim().is_empty() {
        return Err("principal_id must be non-empty");
    }
    Ok(())
}

fn is_valid_worktree_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && !raw.contains("..")
        && !raw.chars().any(|c| {
            c.is_whitespace() || has_unsafe_gateway_char(c) || matches!(c, '/' | '\\')
        })
}

fn validate_opt_worktree_id(val: Option<&str>) -> Result<(), &'static str> {
    if let Some(raw) = val.map(str::trim).filter(|s| !s.is_empty())
        && !is_valid_worktree_id(raw)
    {
        return Err("worktree_id is invalid");
    }
    Ok(())
}

fn validate_orca_post_body(path: &str, body: &[u8]) -> Result<(), &'static str> {
    match path {
        "/api/v1/chat/sessions" => {
            let parsed: srx_proto::ChatSessionCreateReq =
                serde_json::from_slice(body).map_err(|_| "invalid chat session payload")?;
            validate_opt_worktree_id(parsed.worktree_id.as_deref())
        }
        "/api/v1/sessions" => {
            let parsed: srx_proto::SessionSpawnReq =
                serde_json::from_slice(body).map_err(|_| "invalid session spawn payload")?;
            validate_opt_worktree_id(parsed.worktree_id.as_deref())
        }
        "/api/v1/diffs/comments" => {
            let parsed: srx_proto::DiffCommentAddReq =
                serde_json::from_slice(body).map_err(|_| "invalid diff comment payload")?;
            validate_opt_worktree_id(parsed.worktree_id.as_deref())
        }
        "/api/v1/runs" => {
            let parsed: srx_proto::RunCreateReq =
                serde_json::from_slice(body).map_err(|_| "invalid run create payload")?;
            if parsed.name.trim().is_empty() {
                return Err("run name must be non-empty");
            }
            validate_opt_worktree_id(parsed.worktree_id.as_deref())?;
            Ok(())
        }
        "/api/v1/runs/update" => {
            let parsed: srx_proto::RunUpdateReq =
                serde_json::from_slice(body).map_err(|_| "invalid run update payload")?;
            if parsed.run_id.trim().is_empty() {
                return Err("run_id must be non-empty");
            }
            if !matches!(parsed.status.trim(), "active" | "stopped" | "completed") {
                return Err("run status must be active, stopped, or completed");
            }
            Ok(())
        }
        "/api/v1/tasks" => {
            let parsed: srx_proto::TaskCreateReq =
                serde_json::from_slice(body).map_err(|_| "invalid task create payload")?;
            if parsed.run_id.trim().is_empty() {
                return Err("run_id must be non-empty");
            }
            if parsed.title.trim().is_empty() {
                return Err("task title must be non-empty");
            }
            Ok(())
        }
        "/api/v1/tasks/update" => {
            let parsed: srx_proto::TaskUpdateReq =
                serde_json::from_slice(body).map_err(|_| "invalid task update payload")?;
            if parsed.task_id.trim().is_empty() {
                return Err("task_id must be non-empty");
            }
            if parsed.status == srx_proto::OrchTaskStatus::Dispatched {
                return Err("task status cannot be set to dispatched directly");
            }
            Ok(())
        }
        "/api/v1/workers/start" => {
            let parsed: srx_proto::WorkerStartReq =
                serde_json::from_slice(body).map_err(|_| "invalid worker start payload")?;
            if parsed.run_id.trim().is_empty() {
                return Err("run_id must be non-empty");
            }
            if parsed.task_id.trim().is_empty() {
                return Err("task_id must be non-empty");
            }
            if parsed.agent.trim().is_empty() {
                return Err("agent must be non-empty");
            }
            validate_opt_worktree_id(parsed.worktree_id.as_deref())?;
            Ok(())
        }
        "/api/v1/workers/done" => {
            let parsed: srx_proto::WorkerDoneReq =
                serde_json::from_slice(body).map_err(|_| "invalid worker done payload")?;
            if parsed.task_id.trim().is_empty() {
                return Err("task_id must be non-empty");
            }
            if parsed.dispatch_id.trim().is_empty() {
                return Err("dispatch_id must be non-empty");
            }
            if !matches!(
                parsed.outcome,
                srx_proto::OrchTaskStatus::Completed
                    | srx_proto::OrchTaskStatus::Failed
                    | srx_proto::OrchTaskStatus::Blocked
            ) {
                return Err("worker outcome must be completed, failed, or blocked");
            }
            Ok(())
        }
        "/api/v1/inbox/send" => {
            let parsed: srx_proto::MailboxSendReq =
                serde_json::from_slice(body).map_err(|_| "invalid mailbox send payload")?;
            if parsed.run_id.trim().is_empty() {
                return Err("run_id must be non-empty");
            }
            if parsed.sender.trim().is_empty() {
                return Err("sender must be non-empty");
            }
            if parsed.recipient.trim().is_empty() {
                return Err("recipient must be non-empty");
            }
            if parsed.body.trim().is_empty() {
                return Err("mailbox body must be non-empty");
            }
            Ok(())
        }
        "/api/v1/inbox/check" => {
            let parsed: srx_proto::MailboxCheckReq =
                serde_json::from_slice(body).map_err(|_| "invalid mailbox check payload")?;
            if parsed.run_id.trim().is_empty() {
                return Err("run_id must be non-empty");
            }
            if parsed.recipient.trim().is_empty() {
                return Err("recipient must be non-empty");
            }
            Ok(())
        }
        "/api/v1/gates" => {
            let parsed: srx_proto::GateCreateReq =
                serde_json::from_slice(body).map_err(|_| "invalid gate create payload")?;
            if parsed.run_id.trim().is_empty() {
                return Err("run_id must be non-empty");
            }
            if parsed.question.trim().is_empty() {
                return Err("gate question must be non-empty");
            }
            Ok(())
        }
        "/api/v1/gates/resolve" => {
            let parsed: srx_proto::GateResolveReq =
                serde_json::from_slice(body).map_err(|_| "invalid gate resolve payload")?;
            if parsed.gate_id.trim().is_empty() {
                return Err("gate_id must be non-empty");
            }
            if parsed.actor.trim().is_empty() {
                return Err("gate actor must be non-empty");
            }
            if parsed.decision.trim().is_empty() {
                return Err("gate decision must be non-empty");
            }
            Ok(())
        }
        "/api/v1/worktrees" => {
            let parsed: srx_proto::WorktreeCreateReq =
                serde_json::from_slice(body).map_err(|_| "invalid worktree create payload")?;
            if parsed.slug.trim().is_empty() {
                return Err("worktree slug must be non-empty");
            }
            Ok(())
        }
        "/api/v1/worktrees/status" => {
            let parsed: srx_proto::WorktreeStatusReq =
                serde_json::from_slice(body).map_err(|_| "invalid worktree status payload")?;
            if !is_valid_worktree_id(parsed.id.trim()) {
                return Err("worktree id is invalid");
            }
            Ok(())
        }
        "/api/v1/worktrees/card" => {
            let parsed: srx_proto::WorktreeCardUpdateReq =
                serde_json::from_slice(body).map_err(|_| "invalid worktree card payload")?;
            if !is_valid_worktree_id(parsed.id.trim()) {
                return Err("worktree id is invalid");
            }
            Ok(())
        }
        "/api/v1/worktrees/remove" => {
            let parsed: srx_proto::WorktreeRemoveReq =
                serde_json::from_slice(body).map_err(|_| "invalid worktree remove payload")?;
            if !is_valid_worktree_id(parsed.id.trim()) {
                return Err("worktree id is invalid");
            }
            Ok(())
        }
        "/api/v1/worktrees/diff" => {
            let parsed: srx_proto::WorktreeDiffReq =
                serde_json::from_slice(body).map_err(|_| "invalid worktree diff payload")?;
            if !is_valid_worktree_id(parsed.id.trim()) {
                return Err("worktree id is invalid");
            }
            Ok(())
        }
        "/api/v1/worktrees/commit" => {
            let parsed: srx_proto::WorktreeCommitReq =
                serde_json::from_slice(body).map_err(|_| "invalid worktree commit payload")?;
            if !is_valid_worktree_id(parsed.worktree_id.trim()) {
                return Err("worktree_id is invalid");
            }
            if parsed.message.trim().is_empty() {
                return Err("commit message must be non-empty");
            }
            Ok(())
        }
        "/api/v1/worktrees/push" => {
            let parsed: srx_proto::WorktreePushReq =
                serde_json::from_slice(body).map_err(|_| "invalid worktree push payload")?;
            if !is_valid_worktree_id(parsed.worktree_id.trim()) {
                return Err("worktree_id is invalid");
            }
            Ok(())
        }
        "/api/v1/worktrees/pr-draft" => {
            let parsed: srx_proto::WorktreePrDraftReq =
                serde_json::from_slice(body).map_err(|_| "invalid worktree pr-draft payload")?;
            if !is_valid_worktree_id(parsed.worktree_id.trim()) {
                return Err("worktree_id is invalid");
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_kiosk_forbidden_get(path: &str) -> bool {
    let mut norm = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars().map(|c| c.to_ascii_lowercase()) {
        if ch == '/' {
            if !prev_slash {
                norm.push('/');
            }
            prev_slash = true;
        } else {
            norm.push(ch);
            prev_slash = false;
        }
    }
    norm == "/api/v1/identity"
        || (norm.starts_with("/api/v1/identity/") && norm != "/api/v1/identity/status")
        || norm == "/api/v1/roam/invites"
        || norm.starts_with("/api/v1/roam/invites/")
        || norm == "/api/v1/host-discovery"
        || norm.starts_with("/api/v1/host-discovery/")
        || norm == "/api/v1/config/explain"
        || norm.starts_with("/api/v1/config/")
}

fn filter_kiosk_identity_status(resp_bytes: &[u8]) -> Option<Vec<u8>> {
    const REDACTED_PREFIXES: [&str; 3] = ["srx-rk1-", "srx-pqc-sk1:", "srx-pqc-wrap1:"];
    if resp_bytes.len() > MAX_IDENTITY_BODY_BYTES {
        return None;
    }
    let mut status: srx_proto::IdStatusResp = serde_json::from_slice(resp_bytes).ok()?;
    if let Some(ref srx_id) = status.srx_id {
        let lower_raw = srx_id.to_ascii_lowercase();
        let lower_clean = strip_escaped_and_raw_invisible(srx_id).to_ascii_lowercase();
        if srx_id.len() > 128
            || srx_id.chars().any(has_unsafe_gateway_char)
            || REDACTED_PREFIXES
                .iter()
                .any(|p| lower_raw.contains(p) || lower_clean.contains(p))
        {
            return None;
        }
    }
    status
        .vault_epochs
        .retain(|v| v.vault_id == srx_proto::VaultId::AppearanceWallboard);
    serde_json::to_vec(&status).ok()
}

fn has_unsafe_gateway_char(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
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

fn parse_host_authority(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || has_unsafe_gateway_char(c)
                || matches!(c, '/' | '\\' | '@' | '?' | '#')
        })
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        if inner.is_empty()
            || !inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return None;
        }
        let port = if after.is_empty() {
            None
        } else {
            let p = after.strip_prefix(':')?;
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(p.parse::<u16>().ok().filter(|&v| v > 0)?)
        };
        return Some((format!("[{inner}]"), port));
    }
    if lower.contains('[') || lower.contains(']') {
        return None;
    }
    let (host, port) = match lower.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port = p.parse::<u16>().ok().filter(|&v| v > 0)?;
            (h, Some(port))
        }
        None => (lower.as_str(), None),
    };
    if host.is_empty()
        || host.bytes().all(|b| b == b'.')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return None;
    }
    Some((host.to_owned(), port))
}

fn is_allowed_roam_host(host_header: &str, config: &GatewayConfig) -> bool {
    let Some((bare, port)) = parse_host_authority(host_header) else {
        return false;
    };
    if bare == "localhost" || bare == "127.0.0.1" || bare == "[::1]" {
        return true;
    }
    if let Some((listen_bare, listen_port)) = parse_host_authority(&config.listen_addr)
        && !matches!(listen_bare.as_str(), "0.0.0.0" | "[::]")
        && bare == listen_bare
        && (listen_port.is_none() || port.is_none() || port == listen_port)
    {
        return true;
    }
    if let Some(origin) = &config.allowed_origin {
        let origin_lower = origin.trim().to_ascii_lowercase();
        let after_scheme = origin_lower
            .strip_prefix("https://")
            .or_else(|| origin_lower.strip_prefix("http://"))
            .unwrap_or("");
        let authority = after_scheme.split('/').next().unwrap_or("");
        if !authority.is_empty()
            && !authority.contains('@')
            && !authority.contains('?')
            && !authority.contains('#')
            && let Some((origin_bare, origin_port)) = parse_host_authority(authority)
            && bare == origin_bare
            && (origin_port.is_none() || port == origin_port)
        {
            return true;
        }
    }
    false
}

fn route_rest(req: &HttpRequest) -> Option<(u16, Vec<u8>)> {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/status") => Some((CMD_PING, Vec::new())),
        ("POST", "/api/v2/sessions/read") => Some((CMD_SESSION_READ_V2, req.body.clone())),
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
            let run_id = req.query.get("run_id")?.trim().to_owned();
            if run_id.is_empty() {
                return None;
            }
            let bytes = serde_json::to_vec(&TaskListReq { run_id }).ok()?;
            Some((CMD_TASK_LIST, bytes))
        }
        ("POST", "/api/v1/tasks") => Some((CMD_TASK_CREATE, req.body.clone())),
        ("POST", "/api/v1/tasks/update") => Some((CMD_TASK_UPDATE, req.body.clone())),
        ("GET", "/api/v1/workers") => {
            let run_id = req.query.get("run_id")?.trim().to_owned();
            if run_id.is_empty() {
                return None;
            }
            let bytes = serde_json::to_vec(&WorkerListReq { run_id }).ok()?;
            Some((CMD_WORKER_LIST, bytes))
        }
        ("POST", "/api/v1/workers/start") => Some((CMD_WORKER_START, req.body.clone())),
        ("POST", "/api/v1/workers/done") => Some((CMD_WORKER_DONE, req.body.clone())),
        ("POST", "/api/v1/inbox/send") => Some((CMD_MAILBOX_SEND, req.body.clone())),
        ("POST", "/api/v1/inbox/check") => Some((CMD_MAILBOX_CHECK, req.body.clone())),
        ("GET", "/api/v1/gates") => {
            let run_id = req.query.get("run_id")?.trim().to_owned();
            if run_id.is_empty() {
                return None;
            }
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
            let include_archived = req
                .query
                .get("include_archived")
                .map(String::as_str)
                .is_some_and(|s| {
                    let t = s.trim();
                    t == "1" || t.eq_ignore_ascii_case("true")
                });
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
            let worktree_id = req.query.get("worktree_id").cloned();
            if validate_opt_worktree_id(worktree_id.as_deref()).is_err() {
                return None;
            }
            let bytes = serde_json::to_vec(&DiffCommentListReq {
                file_path: req.query.get("file_path").cloned(),
                session_id: req.query.get("session_id").cloned(),
                worktree_id,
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
        ("GET", "/api/v1/host-discovery/status") => Some((
            srx_proto::CMD_HOST_DISCOVERY_STATUS,
            serde_json::to_vec(&srx_proto::HostDiscoveryStatusReq {
                force_refresh: false,
                wait_budget_ms: None,
                surface_kind: Some("relay".to_owned()),
            })
            .unwrap_or_default(),
        )),
        ("POST", "/api/v1/host-discovery/rescan") => Some((
            srx_proto::CMD_HOST_DISCOVERY_STATUS,
            serde_json::to_vec(&srx_proto::HostDiscoveryStatusReq {
                force_refresh: true,
                wait_budget_ms: None,
                surface_kind: Some("relay".to_owned()),
            })
            .unwrap_or_default(),
        )),
        ("GET", "/api/v1/host-discovery/usage") => Some((
            srx_proto::CMD_HOST_USAGE_ROLLUP,
            serde_json::to_vec(&srx_proto::HostUsageRollupReq {
                force_rescan: false,
                surface_kind: Some("relay".to_owned()),
            })
            .unwrap_or_default(),
        )),
        ("POST", "/api/v1/host-discovery/usage/rescan") => Some((
            srx_proto::CMD_HOST_USAGE_ROLLUP,
            serde_json::to_vec(&srx_proto::HostUsageRollupReq {
                force_rescan: true,
                surface_kind: Some("relay".to_owned()),
            })
            .unwrap_or_default(),
        )),
        ("POST", "/api/v1/config/explain") => {
            if req.body.is_empty() {
                Some((srx_proto::CMD_CONFIG_EXPLAIN, b"{}".to_vec()))
            } else {
                Some((srx_proto::CMD_CONFIG_EXPLAIN, req.body.clone()))
            }
        }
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
        ("POST", "/api/v1/browser/resize") => Some((CMD_BROWSER_RESIZE, req.body.clone())),
        ("POST", "/api/v1/browser/input") => Some((CMD_BROWSER_INPUT, req.body.clone())),
        ("POST", "/api/v1/browser/history") => Some((CMD_BROWSER_HISTORY, req.body.clone())),
        ("POST", "/api/v1/browser/close") => Some((CMD_BROWSER_CLOSE, req.body.clone())),
        ("POST", "/api/v1/media/preview") => Some((CMD_MEDIA_RENDER_PREVIEW, req.body.clone())),
        ("POST", "/api/v1/design/overlay") => Some((CMD_DESIGN_OVERLAY_STATE, req.body.clone())),
        ("POST", "/api/v1/design/sourcemap") => {
            Some((CMD_DESIGN_SOURCEMAP_RESOLVE, req.body.clone()))
        }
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
        ("POST", "/api/v1/threads/settle") => Some((CMD_THREAD_SETTLE, req.body.clone())),
        ("POST", "/api/v1/threads/unsettle") => Some((CMD_THREAD_UNSETTLE, req.body.clone())),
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
        ("GET", "/api/v1/protocols/surface") => {
            Some((srx_proto::CMD_PROTOCOL_SURFACE_GET, Vec::new()))
        }
        ("POST", "/api/v1/protocols/ingest") => {
            Some((srx_proto::CMD_PROTOCOL_SURFACE_INGEST, req.body.clone()))
        }
        ("POST", "/api/v1/protocols/clear-lsp") => {
            Some((srx_proto::CMD_PROTOCOL_SURFACE_CLEAR_LSP, req.body.clone()))
        }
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
        ("POST", "/api/v1/daemon/delta/record") => {
            Some((srx_proto::CMD_DELTA_RECORD_OP, req.body.clone()))
        }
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
        ("GET", "/api/v1/daemon/collab/cursors") => {
            let room_id = match req.query.get("room_id") {
                None => String::new(),
                Some(raw) => {
                    let t = raw.trim();
                    if t.is_empty() {
                        String::new()
                    } else if t.len() <= 128
                        && t != "."
                        && t != ".."
                        && !t.contains("..")
                        && t.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    {
                        t.to_owned()
                    } else {
                        return None;
                    }
                }
            };
            let payload = serde_json::to_vec(&srx_proto::CollabPeerCursorsReq {
                room_id,
                doc_id: None,
            })
            .ok()?;
            Some((srx_proto::CMD_COLLAB_PEER_CURSORS, payload))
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
        ("GET", "/api/v1/roam/places") => {
            let include_archived = matches!(
                req.query.get("include_archived").map(String::as_str),
                Some("1" | "true")
            );
            let include_config_things = matches!(
                req.query
                    .get("all")
                    .or_else(|| req.query.get("include_config_things"))
                    .map(String::as_str),
                Some("1" | "true")
            );
            let limit = req
                .query
                .get("limit")
                .and_then(|s| s.parse::<u16>().ok())
                .map(|n| n.clamp(1, 200));
            if include_archived || include_config_things || limit.is_some() {
                let bytes = serde_json::to_vec(&srx_proto::RoamPlaceListReq {
                    include_archived,
                    include_config_things,
                    limit: limit.unwrap_or(100),
                })
                .ok()?;
                Some((rpc_kind::CMD_ROAM_PLACE_LIST, bytes))
            } else {
                Some((rpc_kind::CMD_ROAM_PLACE_LIST, Vec::new()))
            }
        }
        ("POST", "/api/v1/roam/places/list") => {
            Some((rpc_kind::CMD_ROAM_PLACE_LIST, req.body.clone()))
        }
        ("POST", "/api/v1/roam/places") => {
            Some((rpc_kind::CMD_ROAM_PLACE_UPSERT, req.body.clone()))
        }
        ("POST", "/api/v1/roam/things") => {
            Some((rpc_kind::CMD_ROAM_THING_UPSERT, req.body.clone()))
        }
        ("POST", "/api/v1/roam/roles") => Some((rpc_kind::CMD_ROAM_ROLE_SET, req.body.clone())),
        ("GET", "/api/v1/roam/invites") => Some((rpc_kind::CMD_ROAM_INVITE_LIST, Vec::new())),
        ("POST", "/api/v1/roam/invites") => {
            Some((rpc_kind::CMD_ROAM_INVITE_CREATE, req.body.clone()))
        }
        ("POST", "/api/v1/roam/invites/revoke") => {
            Some((rpc_kind::CMD_ROAM_INVITE_REVOKE, req.body.clone()))
        }
        ("POST", "/api/v1/roam/invites/redeem") => {
            Some((rpc_kind::CMD_ROAM_ROLE_SET, req.body.clone()))
        }
        ("POST", "/api/v1/roam/presence") => {
            Some((rpc_kind::CMD_ROAM_PRESENCE_SYNC, req.body.clone()))
        }
        ("POST", "/api/v1/roam/read-mark") => {
            Some((rpc_kind::CMD_ROAM_READ_MARK, req.body.clone()))
        }
        ("GET", "/api/v1/roam/inbox") => Some((rpc_kind::CMD_ROAM_INBOX_LIST, Vec::new())),
        ("POST", "/api/v1/roam/inbox/respond") => {
            Some((rpc_kind::CMD_ROAM_INBOX_RESPOND, req.body.clone()))
        }
        ("POST", "/api/v1/roam/steps") | ("POST", "/api/v1/roam/session-info") => {
            Some((rpc_kind::CMD_ROAM_STEPS_INFO, req.body.clone()))
        }
        ("POST", "/api/v1/roam/canvas") => Some((rpc_kind::CMD_ROAM_CANVAS_OP, req.body.clone())),
        ("POST", "/api/v1/roam/handoff") => {
            Some((rpc_kind::CMD_ROAM_HANDOFF_RESET, req.body.clone()))
        }
        ("POST", "/api/v1/roam/search") => {
            Some((rpc_kind::CMD_ROAM_SEARCH_MESSAGES, req.body.clone()))
        }
        ("POST", "/api/v1/roam/onboarding") => {
            Some((rpc_kind::CMD_ROAM_ONBOARDING_SYNC, req.body.clone()))
        }
        ("GET", "/api/v1/roam/plugins") => Some((rpc_kind::CMD_ROAM_PLUGIN_LIST, Vec::new())),
        ("POST", "/api/v1/roam/plugins/toggle") => {
            Some((rpc_kind::CMD_ROAM_PLUGIN_TOGGLE, req.body.clone()))
        }
        ("POST", "/api/v1/roam/plugins/apply") => {
            Some((rpc_kind::CMD_ROAM_PLUGIN_APPLY, Vec::new()))
        }
        ("POST", "/api/v1/roam/docs") => Some((rpc_kind::CMD_ROAM_DOCS_READ, req.body.clone())),
        ("POST", "/api/v1/roam/places/move") => {
            Some((rpc_kind::CMD_ROAM_PLACE_MOVE, req.body.clone()))
        }
        ("POST", "/api/v1/roam/places/archive") => {
            Some((rpc_kind::CMD_ROAM_PLACE_ARCHIVE, req.body.clone()))
        }
        ("POST", "/api/v1/plugins/slot-action") => {
            Some((rpc_kind::PLUGIN_UI_SLOT_ACTION, req.body.clone()))
        }
        ("GET", "/api/v1/files/list") => {
            let worktree_id = req.query.get("worktree_id").cloned().unwrap_or_default();
            let rel_dir = req.query.get("rel_dir").cloned().unwrap_or_default();
            if (!worktree_id.is_empty() && !is_valid_worktree_id(&worktree_id))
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
                || (!worktree_id.is_empty() && !is_valid_worktree_id(&worktree_id))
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
            if (!worktree_id.is_empty() && !is_valid_worktree_id(&worktree_id))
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
                || (!worktree_id.is_empty() && !is_valid_worktree_id(&worktree_id))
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
                || (!worktree_id.is_empty() && !is_valid_worktree_id(&worktree_id))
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
        && let Some((scheme, tok)) = auth.split_once(' ')
        && scheme.eq_ignore_ascii_case("bearer")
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

const MAX_PAIR_LIST_PAGES: usize = 1_024;

async fn fetch_all_pairs(
    state_dir: PathBuf,
    trace_ext: Vec<u8>,
) -> Result<Vec<PairedDeviceRecord>, RelayError> {
    let mut after_created_ns: Option<i64> = None;
    let mut after_id: Option<String> = None;
    let mut all = Vec::new();
    for page_idx in 0..MAX_PAIR_LIST_PAGES {
        let req = PairListPageReq {
            after_created_ns,
            after_id: after_id.clone(),
            limit: Some(DEFAULT_PAIR_LIST_PAGE_LIMIT),
        };
        let req_bytes = serde_json::to_vec(&req)
            .map_err(|e| RelayError::Io(format!("pair list request encode failed: {e}")))?;
        let resp_bytes = daemon_rpc_with_ext(
            state_dir.clone(),
            CMD_PAIR_LIST,
            req_bytes,
            trace_ext.clone(),
        )
        .await?;
        match serde_json::from_slice::<PairListPageResp>(&resp_bytes) {
            Ok(page) => {
                all.extend(page.items);
                if !page.has_more {
                    return Ok(all);
                }
                let (Some(next_ns), Some(next_id)) = (page.next_created_ns, page.next_id) else {
                    return Err(RelayError::Io(
                        "invalid pair list pagination cursor".to_owned(),
                    ));
                };
                if let (Some(prev_ns), Some(prev_id)) = (after_created_ns, after_id.as_deref())
                    && (next_ns > prev_ns || (next_ns == prev_ns && next_id.as_str() >= prev_id))
                {
                    return Err(RelayError::Io("non-advancing pair list cursor".to_owned()));
                }
                after_created_ns = Some(next_ns);
                after_id = Some(next_id);
            }
            Err(_) if page_idx == 0 => {
                return serde_json::from_slice::<Vec<PairedDeviceRecord>>(&resp_bytes)
                    .map_err(|_| RelayError::Io("invalid pair list payload".to_owned()));
            }
            Err(_) => {
                return Err(RelayError::Io("invalid pair list page payload".to_owned()));
            }
        }
    }
    Err(RelayError::Io(
        "pair list exceeded maximum page limit".to_owned(),
    ))
}

fn redact_pair_records(mut pairs: Vec<PairedDeviceRecord>) -> Vec<u8> {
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
    let Ok(pairs) = fetch_all_pairs(config.state_dir.clone(), Vec::new()).await else {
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

const MAX_P256_SIG_HEX_BYTES: usize = 256;
const MAX_P256_DEVICES: usize = 4_096;
/// Maximum tracked pending P-256 approval nonces per paired device.
pub const MAX_P256_NONCES_PER_DEVICE: usize = 256;

/// In-memory nonce window. Device key pins live in [`PinStore`].
#[derive(Default)]
struct P256ReplayState {
    seen_nonces: BTreeMap<String, BTreeMap<[u8; 32], String>>,
}

#[derive(Debug)]
enum P256VerifyError {
    Invalid(&'static str),
    Replayed(&'static str),
    CapacityExceeded(&'static str),
    StoreUnavailable(RelayError),
}

fn prune_inactive_p256_devices(state: &Mutex<P256ReplayState>, active_devices: &BTreeSet<String>) {
    if let Ok(mut guard) = state.lock() {
        guard
            .seen_nonces
            .retain(|dev, _| active_devices.contains(dev));
    }
}

/// Runs pin store work off the async workers, because it waits on a file lock and `fsync`.
async fn off_worker<T: Send + 'static>(
    runtime: &Arc<GatewayRuntimeState>,
    work: impl FnOnce(&GatewayRuntimeState) -> T + Send + 'static,
) -> Result<T, RelayError> {
    let runtime = Arc::clone(runtime);
    tokio::task::spawn_blocking(move || work(&runtime))
        .await
        .map_err(|e| RelayError::Io(format!("pin store task failed: {e}")))
}

/// Returns the device that a successful pairing command revoked in `srxd`.
fn revoked_by(cmd: u16, body: &[u8]) -> Option<String> {
    match cmd {
        CMD_PAIR_REVOKE => serde_json::from_slice::<PairRevokeReq>(body)
            .ok()
            .map(|r| r.device_id),
        CMD_PAIR_APPROVE => serde_json::from_slice::<PairApproveReq>(body)
            .ok()
            .filter(|r| !r.approve)
            .map(|r| r.device_id),
        _ => None,
    }
}

async fn write_pin_store_unavailable(
    stream: &mut TcpStream,
    err: &RelayError,
    origin: Option<&str>,
) -> Result<(), RelayError> {
    eprintln!("srx-relay: {err}");
    let payload = serde_json::json!({ "error": "P-256 pin store unavailable" });
    write_json(stream, 503, "Service Unavailable", &payload, origin).await
}

fn rollback_p256_nonce(state: &Mutex<P256ReplayState>, device_id: &str, key: [u8; 32]) {
    if let Ok(mut guard) = state.lock()
        && let Some(entries) = guard.seen_nonces.get_mut(device_id)
    {
        entries.remove(&key);
        if entries.is_empty() {
            guard.seen_nonces.remove(device_id);
        }
    }
}

fn validate_p256_field(name: &'static str, val: &str) -> Result<(), &'static str> {
    if is_valid_p256_field(val) {
        Ok(())
    } else {
        Err(name)
    }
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

fn verify_p256_approval_with_state(
    state: &Mutex<P256ReplayState>,
    pins: &PinStore,
    req: &ApprovalDecideSignedReq,
    active_pending: &BTreeSet<String>,
) -> Result<[u8; 32], P256VerifyError> {
    validate_p256_field("invalid approval_id", &req.approval_id)
        .map_err(P256VerifyError::Invalid)?;
    validate_p256_field("invalid device_id", &req.device_id).map_err(P256VerifyError::Invalid)?;
    validate_p256_field("invalid nonce", &req.nonce).map_err(P256VerifyError::Invalid)?;
    if req.allow && !req.biometric_verified {
        return Err(P256VerifyError::Invalid(
            "biometric verification is required for P-256 approvals",
        ));
    }
    if req.pubkey_hex.trim().len() != 130 {
        return Err(P256VerifyError::Invalid(
            "P-256 public key hex must be exactly 130 characters",
        ));
    }
    if req.signature_hex.trim().len() > MAX_P256_SIG_HEX_BYTES {
        return Err(P256VerifyError::Invalid(
            "P-256 signature hex exceeds maximum length",
        ));
    }
    let pubkey = hex_decode_exact(&req.pubkey_hex).map_err(P256VerifyError::Invalid)?;
    if pubkey.len() != 65 || pubkey[0] != 0x04 {
        return Err(P256VerifyError::Invalid(
            "P-256 public key must be 65-byte uncompressed SEC1",
        ));
    }
    let sig = hex_decode_exact(&req.signature_hex).map_err(P256VerifyError::Invalid)?;
    let msg = format!(
        "srx-approve-v1|{}|{}|{}|{}",
        req.approval_id, req.allow, req.device_id, req.nonce
    );
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &pubkey)
        .verify(msg.as_bytes(), &sig)
        .map_err(|_| P256VerifyError::Invalid("invalid P-256 ECDSA signature"))?;

    let nonce_digest = digest(
        &SHA256,
        format!("{}|{}", req.device_id, req.nonce).as_bytes(),
    );
    let mut key = [0u8; 32];
    key.copy_from_slice(nonce_digest.as_ref());

    let mut guard = state
        .lock()
        .map_err(|_| P256VerifyError::Invalid("nonce store unavailable"))?;

    if let Some(dev_entries) = guard.seen_nonces.get_mut(&req.device_id) {
        dev_entries.retain(|_, aid| active_pending.contains(aid.as_str()));
        if dev_entries.is_empty() {
            guard.seen_nonces.remove(&req.device_id);
        }
    }
    if !guard.seen_nonces.contains_key(&req.device_id)
        && guard.seen_nonces.len() >= MAX_P256_DEVICES
    {
        guard.seen_nonces.retain(|_, entries| {
            entries.retain(|_, aid| active_pending.contains(aid.as_str()));
            !entries.is_empty()
        });
    }
    if let Some(dev_entries) = guard.seen_nonces.get(&req.device_id) {
        if dev_entries.contains_key(&key) {
            return Err(P256VerifyError::Replayed("replayed P-256 approval nonce"));
        }
        if dev_entries.len() >= MAX_P256_NONCES_PER_DEVICE {
            DEDUP_CAPACITY_REFUSALS_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(P256VerifyError::CapacityExceeded(
                "nonce window full for pending approvals",
            ));
        }
    } else if guard.seen_nonces.len() >= MAX_P256_DEVICES {
        DEDUP_CAPACITY_REFUSALS_TOTAL.fetch_add(1, Ordering::Relaxed);
        return Err(P256VerifyError::CapacityExceeded(
            "nonce store device capacity reached",
        ));
    }

    // Last check: a first key is pinned durably only for an otherwise valid approval.
    pins.pin_or_verify(&req.device_id, &pubkey)
        .map_err(|rejection| match rejection {
            PinRejection::Mismatch => {
                P256VerifyError::Invalid("P-256 public key does not match pinned device key")
            }
            PinRejection::Revoked => P256VerifyError::Invalid("P-256 device is revoked"),
            PinRejection::Full => {
                DEDUP_CAPACITY_REFUSALS_TOTAL.fetch_add(1, Ordering::Relaxed);
                P256VerifyError::CapacityExceeded("device key pin store full")
            }
            PinRejection::Unavailable(err) => P256VerifyError::StoreUnavailable(err),
        })?;
    guard
        .seen_nonces
        .entry(req.device_id.clone())
        .or_default()
        .insert(key, req.approval_id.clone());
    Ok(key)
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

    let is_kiosk_stream =
        authorize_token(&config, &token).await == Some(AuthPrincipal::ReadOnlyKiosk);
    let (backlog, mut rx, resync_required) = broker.subscribe(last_event_id);
    if resync_required {
        let frame = "event: resync_required\ndata: {\"reason\":\"ring_overflow\"}\n\n";
        write_all_timeout(&mut stream, frame.as_bytes()).await?;
    }
    let mut max_seen = last_event_id;
    for ev in backlog {
        if !is_valid_sse_v2_topic(&ev.topic)
            || ev.payload_json.len() > MAX_SSE_V2_PAYLOAD_BYTES
            || (is_kiosk_stream && is_kiosk_blocked_sse_topic(&ev.topic))
        {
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
                            || (is_kiosk_stream && is_kiosk_blocked_sse_topic(&ev.topic))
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

fn spawn_shared_sse_producer(
    runtime: Arc<GatewayRuntimeState>,
    shutdown: Arc<Notify>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let state_dir = runtime.config.state_dir.clone();
        loop {
            let live = runtime
                .sse_hub
                .lock()
                .map(|h| h.live_subscriber_count())
                .unwrap_or(0);
            if live == 0 {
                tokio::select! {
                    _ = shutdown.notified() => return,
                    _ = runtime.sse_wake.notified() => continue,
                }
            }

            let stop = Arc::new(AtomicBool::new(false));
            let _stop_guard = StopFlagGuard(Arc::clone(&stop));
            let mut swarm_rx = Some(spawn_swarm_event_bridge(state_dir.clone(), stop));
            let mut swarm_ring: VecDeque<SwarmPushEvent> = VecDeque::new();
            let mut max_seq = 0u64;
            let (mut last_quota_revision, mut last_quota_json) =
                fetch_quota_summary(&state_dir).await;
            let mut last_snapshot = {
                let fresh = build_snapshot(&state_dir, &swarm_ring, last_quota_json.as_ref()).await;
                runtime.broker.store_snapshot(fresh.clone());
                if let Ok(mut hub) = runtime.sse_hub.lock() {
                    let _ = hub.broadcast_event("snapshot", fresh.as_bytes());
                }
                runtime.sse_frame_wake.notify_waiters();
                fresh
            };

            let mut tick_count = 0u64;
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown.notified() => return,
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
                                let mut new_json_events = Vec::new();
                                for ev in batch {
                                    if push_bounded_swarm_event(&mut swarm_ring, &mut max_seq, ev.clone())
                                        && let Ok(json_ev) = serde_json::to_vec(&ev)
                                    {
                                        new_json_events.push(json_ev);
                                    }
                                }
                                if !new_json_events.is_empty() {
                                    if let Ok(mut hub) = runtime.sse_hub.lock() {
                                        for payload in new_json_events {
                                            let _ = hub.broadcast_event("swarm", &payload);
                                        }
                                    }
                                    runtime.sse_frame_wake.notify_waiters();

                                    let (rev, qjson) = fetch_quota_summary(&state_dir).await;
                                    if rev != last_quota_revision {
                                        last_quota_revision = rev;
                                        if let Some(ref qv) = qjson
                                            && let Ok(qbytes) = serde_json::to_vec(qv)
                                        {
                                            if let Ok(mut hub) = runtime.sse_hub.lock() {
                                                let _ = hub.broadcast_event("quota", &qbytes);
                                            }
                                            runtime.sse_frame_wake.notify_waiters();
                                        }
                                    }
                                    last_quota_json = qjson;
                                    let snap = build_snapshot(
                                        &state_dir,
                                        &swarm_ring,
                                        last_quota_json.as_ref(),
                                    )
                                    .await;
                                    if snap != last_snapshot {
                                        runtime.broker.store_snapshot(snap.clone());
                                        if let Ok(mut hub) = runtime.sse_hub.lock() {
                                            let _ = hub.broadcast_event("snapshot", snap.as_bytes());
                                        }
                                        runtime.sse_frame_wake.notify_waiters();
                                        last_snapshot = snap;
                                    }
                                }
                            }
                        }
                    }
                    _ = interval.tick() => {
                        let live_now = runtime
                            .sse_hub
                            .lock()
                            .map(|h| h.live_subscriber_count())
                            .unwrap_or(0);
                        if live_now == 0 {
                            break;
                        }
                        tick_count = tick_count.saturating_add(1);
                        let (rev, qjson) = fetch_quota_summary(&state_dir).await;
                        let quota_changed = rev != last_quota_revision;
                        if quota_changed {
                            last_quota_revision = rev;
                            if let Some(ref qv) = qjson
                                && let Ok(qbytes) = serde_json::to_vec(qv)
                            {
                                if let Ok(mut hub) = runtime.sse_hub.lock() {
                                    let _ = hub.broadcast_event("quota", &qbytes);
                                }
                                runtime.sse_frame_wake.notify_waiters();
                            }
                        }
                        last_quota_json = qjson;
                        if quota_changed || tick_count.is_multiple_of(5) {
                            let snap = build_snapshot(
                                &state_dir,
                                &swarm_ring,
                                last_quota_json.as_ref(),
                            )
                            .await;
                            if snap != last_snapshot {
                                runtime.broker.store_snapshot(snap.clone());
                                if let Ok(mut hub) = runtime.sse_hub.lock() {
                                    let _ = hub.broadcast_event("snapshot", snap.as_bytes());
                                }
                                runtime.sse_frame_wake.notify_waiters();
                                last_snapshot = snap;
                            }
                        } else if tick_count.is_multiple_of(15) {
                            if let Ok(mut hub) = runtime.sse_hub.lock() {
                                let _ = hub.broadcast_event("heartbeat", b"{}");
                            }
                            runtime.sse_frame_wake.notify_waiters();
                        }
                    }
                }
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_sse(
    mut stream: TcpStream,
    runtime: Arc<GatewayRuntimeState>,
    shutdown: Arc<Notify>,
    origin: Option<&str>,
    token: Zeroizing<String>,
    last_event_id: Option<u64>,
    deprecated_token: bool,
) -> Result<(), RelayError> {
    let sub_res = match runtime.sse_hub.lock() {
        Ok(mut hub) => hub.try_subscribe().map_err(|_| "too many SSE subscribers"),
        Err(_) => Err("sse hub unavailable"),
    };
    let sub_id = match sub_res {
        Ok(id) => id,
        Err(msg) => {
            let err = serde_json::json!({ "error": msg });
            let extra = if msg == "too many SSE subscribers" {
                "Retry-After: 5\r\n"
            } else {
                ""
            };
            return write_json_with_extra_headers(
                &mut stream,
                503,
                "Service Unavailable",
                &err,
                origin,
                extra,
            )
            .await;
        }
    };
    let _sub_guard = SseSubscriptionGuard {
        hub: Arc::clone(&runtime.sse_hub),
        sub_id,
    };
    runtime.sse_wake.notify_one();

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

    let initial_frames: Vec<Arc<Vec<u8>>> = match last_event_id {
        None => {
            let existing = runtime
                .sse_hub
                .lock()
                .ok()
                .and_then(|hub| hub.latest_snapshot());
            if let Some(snap) = existing {
                vec![snap]
            } else {
                let fresh =
                    if let Some(cached) = runtime.broker.cached_snapshot(Duration::from_secs(1)) {
                        cached
                    } else {
                        let (_, qjson) = fetch_quota_summary(&runtime.config.state_dir).await;
                        let empty_ring = VecDeque::new();
                        let snap =
                            build_snapshot(&runtime.config.state_dir, &empty_ring, qjson.as_ref())
                                .await;
                        runtime.broker.store_snapshot(snap.clone());
                        snap
                    };
                let (frame, broadcasted) = {
                    let Ok(mut hub) = runtime.sse_hub.lock() else {
                        return Ok(());
                    };
                    if let Some(snap) = hub.latest_snapshot() {
                        (snap, false)
                    } else {
                        let _ = hub.broadcast_event("snapshot", fresh.as_bytes());
                        let snap = hub.latest_snapshot().unwrap_or_else(|| {
                            Arc::new(format!("event: snapshot\ndata: {fresh}\n\n").into_bytes())
                        });
                        (snap, true)
                    }
                };
                if broadcasted {
                    runtime.sse_frame_wake.notify_waiters();
                }
                vec![frame]
            }
        }
        Some(id) => {
            let Ok(hub) = runtime.sse_hub.lock() else {
                return Ok(());
            };
            match hub.replay_since(id) {
                crate::push::SseReplayOutcome::Frames(frames) => frames,
                crate::push::SseReplayOutcome::ResyncRequired {
                    oldest_seq,
                    latest_seq,
                } => {
                    let mut out = vec![crate::push::format_resync_required_frame(
                        "evicted_or_restarted",
                        oldest_seq,
                        latest_seq,
                    )];
                    if let Some(snap) = hub.latest_snapshot() {
                        out.push(snap);
                    }
                    out
                }
            }
        }
    };
    for frame in initial_frames {
        if write_all_timeout(&mut stream, &frame).await.is_err() {
            return Ok(());
        }
    }

    let mut reauth = tokio::time::interval(Duration::from_secs(15));
    reauth.tick().await;
    loop {
        let wake = runtime.sse_frame_wake.notified();
        tokio::pin!(wake);
        // Enable waiter registration before polling so broadcasts cannot race past sleep.
        wake.as_mut().enable();
        let next_item = {
            let Ok(mut hub) = runtime.sse_hub.lock() else {
                break;
            };
            match hub.poll(sub_id) {
                Ok(item) => Ok(item),
                Err(_) => Err(hub.latest_seq()),
            }
        };
        match next_item {
            Ok(Some(frame)) => {
                if write_all_timeout(&mut stream, &frame).await.is_err() {
                    break;
                }
            }
            Err(latest_seq) => {
                let resync = crate::push::format_resync_required_frame(
                    "slow_client",
                    latest_seq,
                    latest_seq,
                );
                let _ = write_all_timeout(&mut stream, &resync).await;
                break;
            }
            Ok(None) => {
                tokio::select! {
                    _ = shutdown.notified() => break,
                    _ = reauth.tick() => {
                        if authorize_token(&runtime.config, &token).await.is_none() {
                            break;
                        }
                    }
                    _ = &mut wake => {}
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

#[allow(clippy::too_many_arguments)]
async fn handle_ws(
    mut stream: TcpStream,
    config: Arc<GatewayConfig>,
    shutdown: Arc<Notify>,
    ws_key: &str,
    session_id: String,
    token: Zeroizing<String>,
    principal: AuthPrincipal,
    ws_v2: bool,
) -> Result<(), RelayError> {
    let accept = compute_websocket_accept(ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    write_all_timeout(&mut stream, handshake.as_bytes()).await?;

    let mut after_seq = 0u64;
    let mut expected_generation: Option<u64> = None;
    let mut exit_emitted = false;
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
                if ws_v2 {
                    let req_bytes = match serde_json::to_vec(&SessionReadV2Req {
                        session_id: session_id.clone(),
                        after_seq,
                        expected_generation,
                        max_bytes: None,
                    }) {
                        Ok(b) => b,
                        Err(_) => continue,
                    };
                    if let Ok(resp_bytes) =
                        daemon_rpc(config.state_dir.clone(), CMD_SESSION_READ_V2, req_bytes).await
                        && let Ok(resp) = serde_json::from_slice::<SessionReadV2Resp>(&resp_bytes)
                    {
                        expected_generation = Some(resp.generation);
                        after_seq = resp.next_seq;
                        let should_emit =
                            !resp.data_utf8.is_empty() || resp.truncated || (!resp.alive && !exit_emitted);
                        if !resp.alive {
                            exit_emitted = true;
                        }
                        if should_emit
                            && let Ok(json_frame) = serde_json::to_vec(&resp)
                            && write_ws_frame(&mut stream, 0x1, &json_frame).await.is_err()
                        {
                            break;
                        }
                    }
                } else {
                    let req_bytes = match serde_json::to_vec(&SessionReadReq {
                        session_id: session_id.clone(),
                        after_seq,
                        max_bytes: None,
                    }) {
                        Ok(b) => b,
                        Err(_) => continue,
                    };
                    if let Ok(resp_bytes) =
                        daemon_rpc(config.state_dir.clone(), CMD_SESSION_READ, req_bytes).await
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

/// Parses W3C `traceparent` or lowercase 32-hex `X-Srx-Trace-Id` into `EXT_TAG_TRACE_CTX` TLV bytes.
fn parse_inbound_trace_ext(headers: &BTreeMap<String, String>) -> Vec<u8> {
    let tc = headers
        .get("traceparent")
        .filter(|raw| raw.len() <= 128)
        .and_then(|raw| TraceContext::parse_traceparent(raw.trim()).ok())
        .or_else(|| {
            let raw = headers.get("x-srx-trace-id")?.trim();
            if raw.len() != 32
                || !raw
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return None;
            }
            let tid_vec = decode_hex_vec(raw).ok()?;
            let tid: [u8; 16] = tid_vec.try_into().ok()?;
            if tid == [0u8; 16] {
                return None;
            }
            let mut span_id = [0u8; 8];
            span_id.copy_from_slice(&tid[..8]);
            span_id[7] |= 1;
            Some(TraceContext {
                trace_id: TraceId(tid),
                span_id: SpanId(span_id),
                trace_flags: 0x01,
            })
        });
    let Some(ctx) = tc else {
        return Vec::new();
    };
    encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_TRACE_CTX,
        flags: 0,
        value: ctx.to_ext_bytes().to_vec(),
    }])
    .unwrap_or_default()
}

#[cfg(unix)]
async fn daemon_rpc(state_dir: PathBuf, kind: u16, body: Vec<u8>) -> Result<Vec<u8>, RelayError> {
    daemon_rpc_with_ext(state_dir, kind, body, Vec::new()).await
}

#[cfg(unix)]
async fn daemon_rpc_with_ext(
    state_dir: PathBuf,
    kind: u16,
    body: Vec<u8>,
    ext_bytes: Vec<u8>,
) -> Result<Vec<u8>, RelayError> {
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
        let mut client = LocalRpcClient::connect_with_ext_caps(
            &sock,
            SocketPlane::Client,
            srx_proto::CapFlags::PTY_CURSOR_V1.bits(),
            &[
                srx_proto::EXT_CAP_HOST_DISCOVERY_V1,
                srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1,
            ],
        )
        .map_err(|e| RelayError::Io(format!("srxd connect failed: {e}")))?;
        if matches!(
            kind,
            srx_proto::CMD_HOST_DISCOVERY_STATUS | srx_proto::CMD_CONFIG_EXPLAIN
        ) && !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1)
        {
            return Err(RelayError::ConfigInvalid {
                detail: "connected srxd does not advertise host_discovery_v1".to_owned(),
            });
        }
        if kind == srx_proto::CMD_HOST_USAGE_ROLLUP
            && !client.has_ext_cap(srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1)
        {
            return Err(RelayError::ConfigInvalid {
                detail: "connected srxd does not advertise host_usage_rollup_v1".to_owned(),
            });
        }
        if kind == CMD_SESSION_READ_V2
            && (client.negotiated_caps() & srx_proto::CapFlags::PTY_CURSOR_V1.bits()) == 0
        {
            let req: SessionReadV2Req = serde_json::from_slice(&body)
                .map_err(|e| RelayError::Io(format!("invalid v2 session read payload: {e}")))?;
            let v1_req = SessionReadReq {
                session_id: req.session_id,
                after_seq: req.after_seq,
                max_bytes: req.max_bytes.map(|n| n as usize),
            };
            let v1_body = serde_json::to_vec(&v1_req)
                .map_err(|e| RelayError::Io(format!("encode v1 session read payload: {e}")))?;
            let raw = client
                .call_raw_with_ext(CMD_SESSION_READ, v1_body, ext_bytes)
                .map_err(|e| RelayError::Io(format!("srxd rpc failed: {e}")))?;
            let v1: SessionReadResp = serde_json::from_slice(&raw)
                .map_err(|e| RelayError::Io(format!("invalid v1 session read response: {e}")))?;
            let projected = SessionReadV2Resp {
                session_id: v1.session_id,
                generation: 0,
                next_seq: v1.next_seq,
                oldest_available_seq: 0,
                truncated: false,
                data_utf8: v1.data_utf8,
                alive: v1.alive,
                exit_code: v1.exit_code,
            };
            return serde_json::to_vec(&projected)
                .map_err(|e| RelayError::Io(format!("encode projected v2 response: {e}")));
        }
        client
            .call_raw_with_ext(kind, body, ext_bytes)
            .map_err(|e| RelayError::Io(format!("srxd rpc failed: {e}")))
    });
    tokio::time::timeout(DAEMON_RPC_TIMEOUT, task)
        .await
        .map_err(|_| RelayError::Io("srxd rpc timed out".to_owned()))?
        .map_err(|e| RelayError::Io(format!("rpc task join failed: {e}")))?
}

async fn write_all_with_timeout(
    stream: &mut TcpStream,
    bytes: &[u8],
    timeout: Duration,
) -> Result<(), RelayError> {
    tokio::time::timeout(timeout, stream.write_all(bytes))
        .await
        .map_err(|_| RelayError::Io("gateway write timed out".to_owned()))?
        .map_err(|e| RelayError::Io(e.to_string()))
}

async fn write_all_timeout(stream: &mut TcpStream, bytes: &[u8]) -> Result<(), RelayError> {
    write_all_with_timeout(stream, bytes, HTTP_WRITE_TIMEOUT).await
}

#[cfg(not(unix))]
async fn daemon_rpc(state_dir: PathBuf, kind: u16, body: Vec<u8>) -> Result<Vec<u8>, RelayError> {
    daemon_rpc_with_ext(state_dir, kind, body, Vec::new()).await
}

#[cfg(not(unix))]
async fn daemon_rpc_with_ext(
    _state_dir: PathBuf,
    _kind: u16,
    _body: Vec<u8>,
    _ext_bytes: Vec<u8>,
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

async fn write_json_with_extra_headers(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    value: &serde_json::Value,
    origin: Option<&str>,
    extra_headers: &str,
) -> Result<(), RelayError> {
    let body = serde_json::to_vec(value).map_err(|e| RelayError::Io(e.to_string()))?;
    let origin_hdr = origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n{extra_headers}{origin_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write_all_timeout(stream, header.as_bytes()).await?;
    write_all_timeout(stream, &body).await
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
    let file = srx_sys::open_regular_read_nofollow_if_exists(path)
        .map_err(|_| (403, "Forbidden", "refusing to open file"))?
        .ok_or((404, "Not Found", "file not found"))?;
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
        // A `200` without `Range` carries the whole file; the slice streamer bounds it.
        return Ok((0, total_len.saturating_sub(1), false));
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

fn pread_slice_into(
    file: &std::fs::File,
    offset: u64,
    dst: &mut [u8],
) -> Result<usize, (u16, &'static str, &'static str)> {
    if dst.is_empty() {
        return Ok(0);
    }
    let mut filled = 0usize;
    while filled < dst.len() {
        let pos = offset.saturating_add(filled as u64);
        #[cfg(unix)]
        let step = {
            use std::os::unix::fs::FileExt;
            file.read_at(&mut dst[filled..], pos)
        };
        #[cfg(windows)]
        let step = {
            use std::os::windows::fs::FileExt;
            file.seek_read(&mut dst[filled..], pos)
        };
        #[cfg(not(any(unix, windows)))]
        let step = {
            use std::io::{Read, Seek, SeekFrom};
            file.try_clone().and_then(|mut r| {
                r.seek(SeekFrom::Start(pos))?;
                r.read(&mut dst[filled..])
            })
        };
        match step {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err((500, "Internal Server Error", "failed reading file slice"));
            }
        }
    }
    Ok(filled)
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
    let n = pread_slice_into(file, start, &mut buf)?;
    if n < len {
        return Err((500, "Internal Server Error", "failed reading file slice"));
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
    mut stream: TcpStream,
    runtime: Arc<GatewayRuntimeState>,
    rel_raw: &str,
    worktree_hint: Option<&str>,
    range_hdr: Option<&str>,
    origin: Option<&str>,
) -> Result<(), RelayError> {
    let config = &runtime.config;
    let segments = match validate_confined_rel_path(rel_raw) {
        Ok(s) if !s.is_empty() => s,
        _ => {
            let err = serde_json::json!({ "error": "invalid media path" });
            return write_json(&mut stream, 403, "Forbidden", &err, origin).await;
        }
    };
    let (_wt, root) = match resolve_worktree_root(&config.state_dir, worktree_hint).await {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(&mut stream, code, reason, &err, origin).await;
        }
    };
    let (target, _meta) = match resolve_confined_existing_path(&root, &segments) {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(&mut stream, code, reason, &err, origin).await;
        }
    };
    let (file, fmeta) = match open_regular_nofollow(&target) {
        Ok(v) => v,
        Err((code, reason, msg)) => {
            let err = serde_json::json!({ "error": msg });
            return write_json(&mut stream, code, reason, &err, origin).await;
        }
    };
    let total_len = fmeta.len();
    if total_len > MAX_MEDIA_FILE_BYTES {
        let err = serde_json::json!({ "error": "media file exceeds 512 MiB cap" });
        return write_json(&mut stream, 413, "Payload Too Large", &err, origin).await;
    }
    let content_type = media_content_type(&target);
    if content_type == "image/svg+xml" {
        let permit = match tokio::time::timeout(
            HTTP_PRE_HEADER_TIMEOUT,
            Arc::clone(&runtime.svg_semaphore).acquire_owned(),
        )
        .await
        {
            Ok(Ok(p)) => p,
            _ => {
                let err = serde_json::json!({ "error": "SVG validation capacity busy" });
                return write_json_with_extra_headers(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    &err,
                    origin,
                    "Retry-After: 5\r\n",
                )
                .await;
            }
        };
        let _svg_permit = permit;
        if total_len > MAX_SVG_VALIDATE_BYTES {
            let err = serde_json::json!({ "error": "SVG exceeds 1 MiB validation cap" });
            return write_json(&mut stream, 413, "Payload Too Large", &err, origin).await;
        }
        let full_len = usize::try_from(total_len).unwrap_or(0);
        let full_svg = match read_file_slice_pread(&file, 0, full_len) {
            Ok(b) => b,
            Err((code, reason, msg)) => {
                let err = serde_json::json!({ "error": msg });
                return write_json(&mut stream, code, reason, &err, origin).await;
            }
        };
        if !is_safe_svg(&full_svg) {
            let err = serde_json::json!({ "error": "unsafe SVG content rejected" });
            return write_json(&mut stream, 415, "Unsupported Media Type", &err, origin).await;
        }
        let (start, end, is_partial) =
            match parse_http_byte_range(range_hdr, total_len, MAX_MEDIA_CHUNK_BYTES) {
                Ok(v) => v,
                Err((code, reason, msg)) => {
                    let err = serde_json::json!({ "error": msg });
                    return write_json(&mut stream, code, reason, &err, origin).await;
                }
            };
        let slice_len = if total_len == 0 {
            0usize
        } else {
            usize::try_from(end.saturating_sub(start).saturating_add(1)).unwrap_or(0)
        };
        let slice_start = usize::try_from(start).unwrap_or(0).min(full_svg.len());
        let slice_end = slice_start.saturating_add(slice_len).min(full_svg.len());
        let body_slice = &full_svg[slice_start..slice_end];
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
            body_slice.len()
        );
        write_all_with_timeout(&mut stream, header.as_bytes(), HTTP_PRE_HEADER_TIMEOUT).await?;
        let deadline = Instant::now() + HTTP_SVG_MAX_DURATION;
        for chunk in body_slice.chunks(MEDIA_STREAM_SLICE_BYTES) {
            let now = Instant::now();
            if now >= deadline {
                RELAY_MIDBODY_TEARDOWNS_TOTAL.fetch_add(1, Ordering::Relaxed);
                return Err(RelayError::Io("SVG stream deadline exceeded".to_owned()));
            }
            let write_budget = HTTP_CHUNK_IDLE_TIMEOUT.min(deadline.saturating_duration_since(now));
            if write_all_with_timeout(&mut stream, chunk, write_budget)
                .await
                .is_err()
            {
                RELAY_MIDBODY_TEARDOWNS_TOTAL.fetch_add(1, Ordering::Relaxed);
                return Err(RelayError::Io("SVG stream write interrupted".to_owned()));
            }
        }
        return Ok(());
    }

    let (start, end, is_partial) =
        match parse_http_byte_range(range_hdr, total_len, MAX_MEDIA_CHUNK_BYTES) {
            Ok(v) => v,
            Err((code, reason, msg)) => {
                let err = serde_json::json!({ "error": msg });
                return write_json(&mut stream, code, reason, &err, origin).await;
            }
        };
    let slice_len = if total_len == 0 {
        0usize
    } else {
        usize::try_from(end.saturating_sub(start).saturating_add(1)).unwrap_or(0)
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
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nAccept-Ranges: bytes\r\n{range_resp_hdr}Content-Security-Policy: default-src 'none'; sandbox\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n{origin_hdr}Content-Length: {slice_len}\r\nConnection: close\r\n\r\n"
    );
    write_all_with_timeout(&mut stream, header.as_bytes(), HTTP_PRE_HEADER_TIMEOUT).await?;
    stream_file_slices_to_tcp(stream, file, start, slice_len, HTTP_MEDIA_MAX_DURATION).await
}

async fn stream_file_slices_to_tcp(
    mut stream: TcpStream,
    file: std::fs::File,
    start: u64,
    total_len: usize,
    max_duration: Duration,
) -> Result<(), RelayError> {
    if total_len == 0 {
        return Ok(());
    }
    let mut buf = vec![0u8; MEDIA_STREAM_SLICE_BYTES.min(total_len)];
    let mut offset = start;
    let mut remaining = total_len;
    let deadline = Instant::now() + max_duration;
    while remaining > 0 {
        let now = Instant::now();
        if now >= deadline {
            RELAY_MIDBODY_TEARDOWNS_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(RelayError::Io("media stream deadline exceeded".to_owned()));
        }
        let chunk_len = remaining.min(MEDIA_STREAM_SLICE_BYTES);
        let file_clone = match file.try_clone() {
            Ok(f) => f,
            Err(e) => {
                RELAY_MIDBODY_TEARDOWNS_TOTAL.fetch_add(1, Ordering::Relaxed);
                return Err(RelayError::Io(format!("media file clone failed: {e}")));
            }
        };
        let (returned_buf, read_res) = tokio::task::spawn_blocking(move || {
            let res = pread_slice_into(&file_clone, offset, &mut buf[..chunk_len]);
            (buf, res)
        })
        .await
        .map_err(|e| {
            RELAY_MIDBODY_TEARDOWNS_TOTAL.fetch_add(1, Ordering::Relaxed);
            RelayError::Io(format!("media pread task failed: {e}"))
        })?;
        buf = returned_buf;
        let read_n = match read_res {
            Ok(n) => n,
            Err(_) => {
                RELAY_MIDBODY_TEARDOWNS_TOTAL.fetch_add(1, Ordering::Relaxed);
                return Err(RelayError::Io("media pread failed mid-body".to_owned()));
            }
        };
        if read_n == 0 {
            // File truncated mid-body: drop TCP without graceful shutdown.
            RELAY_MIDBODY_TEARDOWNS_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(RelayError::Io("media file truncated mid-body".to_owned()));
        }
        let write_now = Instant::now();
        if write_now >= deadline {
            RELAY_MIDBODY_TEARDOWNS_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(RelayError::Io("media stream deadline exceeded".to_owned()));
        }
        let write_budget =
            HTTP_CHUNK_IDLE_TIMEOUT.min(deadline.saturating_duration_since(write_now));
        if write_all_with_timeout(&mut stream, &buf[..read_n], write_budget)
            .await
            .is_err()
        {
            RELAY_MIDBODY_TEARDOWNS_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(RelayError::Io("media stream write interrupted".to_owned()));
        }
        offset = offset.saturating_add(read_n as u64);
        remaining = remaining.saturating_sub(read_n);
    }
    Ok(())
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

fn has_unsafe_gateway_field_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
}

fn contains_gateway_secret_prefix(s: &str) -> bool {
    if s.contains("AKIA") || s.contains("ASIA") {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    [
        "sk-",
        "sk_live_",
        "rk_live_",
        "ghp_",
        "github_pat_",
        "gho_",
        "ghs_",
        "ghu_",
        "ghr_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "whsec_",
        "aizasy",
        "eyj",
        "srx-pqc-",
        "srx-rk1-",
    ]
    .iter()
    .any(|pfx| lower.contains(pfx))
}

fn is_valid_gateway_machine_host(host: &str) -> bool {
    if host.is_empty() || host.chars().count() > 253 || host.starts_with('-') {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn validate_gateway_machine_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::MachineManageReq =
        serde_json::from_slice(body).map_err(|_| "invalid machine request payload")?;
    if has_unsafe_gateway_field_char(&req.action)
        || has_unsafe_gateway_field_char(&req.label)
        || has_unsafe_gateway_field_char(&req.transport)
        || has_unsafe_gateway_field_char(&req.host)
        || req
            .machine_id
            .as_deref()
            .is_some_and(has_unsafe_gateway_field_char)
        || req
            .user
            .as_deref()
            .is_some_and(has_unsafe_gateway_field_char)
    {
        return Err("machine fields contain invalid characters");
    }
    let act = req.action.trim().to_ascii_lowercase();
    let label = req.label.trim();
    let transport = req.transport.trim().to_ascii_lowercase();
    let host = req.host.trim();
    match act.as_str() {
        "add" => {
            if label.is_empty() || label.chars().count() > 64 {
                return Err("machine label must be 1 to 64 characters");
            }
            if !matches!(transport.as_str(), "ssh" | "wsl" | "relay" | "iroh") {
                return Err("machine transport must be ssh, wsl, relay, or iroh");
            }
            if contains_gateway_secret_prefix(label)
                || contains_gateway_secret_prefix(host)
                || req
                    .user
                    .as_deref()
                    .is_some_and(contains_gateway_secret_prefix)
            {
                return Err("machine fields must not contain raw secrets");
            }
            if !is_valid_gateway_machine_host(host) {
                return Err("machine host is invalid");
            }
            if let Some(raw_user) = req.user.as_deref() {
                let user = raw_user.trim();
                if !user.is_empty()
                    && (user.chars().count() > 64
                        || user.starts_with('-')
                        || !user
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
                {
                    return Err("machine user is invalid");
                }
            }
            Ok(())
        }
        "remove" => {
            let target = req.machine_id.as_deref().unwrap_or(label).trim();
            if target.is_empty() || target.chars().count() > 64 {
                return Err("machine remove target is invalid");
            }
            Ok(())
        }
        _ => Err("machine action must be add or remove"),
    }
}

fn validate_gateway_auth_provider_body(body: &[u8]) -> Result<(), &'static str> {
    const PREFIXES: &[&str] = &[
        "keychain://",
        "keychain:",
        "secret-service:",
        "dpapi:",
        "op:",
        "aws:",
        "vault:",
        "env:",
    ];
    let req: srx_proto::AuthProviderReq =
        serde_json::from_slice(body).map_err(|_| "invalid auth provider payload")?;
    if has_unsafe_gateway_field_char(&req.action)
        || req
            .provider_id
            .as_deref()
            .is_some_and(has_unsafe_gateway_field_char)
        || req
            .account_label
            .as_deref()
            .is_some_and(has_unsafe_gateway_field_char)
        || req
            .keyring_ref
            .as_deref()
            .is_some_and(has_unsafe_gateway_field_char)
    {
        return Err("auth fields contain invalid characters");
    }
    let act = req.action.trim().to_ascii_lowercase();
    if !matches!(
        act.as_str(),
        "list" | "login" | "add" | "switch" | "logout" | "remove"
    ) {
        return Err("auth action is invalid");
    }
    let provider = req
        .provider_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let label = req
        .account_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let kref = req
        .keyring_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(p) = provider {
        if p.chars().count() > 64 || p.chars().any(char::is_whitespace) {
            return Err("provider_id is invalid");
        }
        if contains_gateway_secret_prefix(p) {
            return Err("provider_id must not contain raw secrets");
        }
    }
    if let Some(l) = label {
        if l.chars().count() > 64 {
            return Err("account_label is invalid");
        }
        if contains_gateway_secret_prefix(l) {
            return Err("account_label must not contain raw secrets");
        }
    }
    if let Some(r) = kref {
        if r.chars().count() > 256 {
            return Err("keyring_ref is invalid");
        }
        if contains_gateway_secret_prefix(r) {
            return Err("keyring_ref must not contain raw secrets");
        }
    }
    if matches!(act.as_str(), "switch" | "logout" | "remove") && provider.is_none() {
        return Err("provider_id is required");
    }
    if matches!(act.as_str(), "login" | "add") {
        if provider.is_none() {
            return Err("provider_id is required");
        }
        let Some(r) = kref else {
            return Err("keyring_ref is required (raw secrets rejected)");
        };
        let valid_ref = PREFIXES
            .iter()
            .find_map(|pfx| r.strip_prefix(pfx))
            .is_some_and(|suffix| !suffix.is_empty() && !suffix.chars().any(char::is_whitespace));
        if !valid_ref {
            return Err("keyring_ref must use an OS backend prefix (raw secrets rejected)");
        }
    }
    Ok(())
}

fn is_safe_gateway_rel_path(path: &str) -> bool {
    if path.is_empty()
        || path.chars().count() > 512
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
    {
        return false;
    }
    !path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.ends_with(['.', ' ']))
}

fn validate_gateway_diff_comment_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::DiffCommentAddReq =
        serde_json::from_slice(body).map_err(|_| "invalid diff comment payload")?;
    if has_unsafe_gateway_field_char(&req.file_path)
        || has_unsafe_gateway_field_char(&req.author)
        || has_unsafe_gateway_field_char(&req.content_hash)
        || req
            .worktree_id
            .as_deref()
            .is_some_and(has_unsafe_gateway_field_char)
        || req
            .session_id
            .as_deref()
            .is_some_and(has_unsafe_gateway_field_char)
    {
        return Err("diff comment metadata contains invalid characters");
    }
    if req
        .body
        .chars()
        .any(|c| (c.is_control() && c != '\n' && c != '\t') || crate::is_invisible_format(c))
    {
        return Err("diff comment body contains invalid characters");
    }
    let path = req.file_path.trim();
    if !is_safe_gateway_rel_path(path) {
        return Err("diff comment file_path is invalid");
    }
    if req.line_start == 0 || req.line_end < req.line_start {
        return Err("diff comment line range is invalid");
    }
    let text = req.body.trim();
    if text.is_empty() || text.chars().count() > 4096 {
        return Err("diff comment body must be 1 to 4096 characters");
    }
    let author = req.author.trim();
    if author.chars().count() > 64 {
        return Err("diff comment author is invalid");
    }
    let hash = req.content_hash.trim();
    if hash.chars().count() > 128 || hash.chars().any(char::is_whitespace) {
        return Err("diff comment content_hash is invalid");
    }
    if req
        .worktree_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|w| w.chars().count() > 128 || w.chars().any(char::is_whitespace))
    {
        return Err("diff comment worktree_id is invalid");
    }
    if req
        .session_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| s.chars().count() > 128 || s.chars().any(char::is_whitespace))
    {
        return Err("diff comment session_id is invalid");
    }
    if contains_gateway_secret_prefix(path)
        || contains_gateway_secret_prefix(author)
        || contains_gateway_secret_prefix(hash)
    {
        return Err("diff comment metadata must not contain raw secrets");
    }
    Ok(())
}

fn validate_gateway_session_move_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::ChatSessionMoveReq =
        serde_json::from_slice(body).map_err(|_| "invalid session move payload")?;
    if has_unsafe_gateway_field_char(&req.session_id)
        || has_unsafe_gateway_field_char(&req.target_repo_id)
    {
        return Err("session move fields contain invalid characters");
    }
    let sid = req.session_id.trim();
    let repo = req.target_repo_id.trim();
    if sid.is_empty()
        || sid.chars().count() > 128
        || sid.chars().any(char::is_whitespace)
        || contains_gateway_secret_prefix(sid)
    {
        return Err("session_id is invalid");
    }
    if repo.is_empty()
        || repo == "."
        || repo.chars().count() > 96
        || repo.starts_with('-')
        || repo.contains("..")
        || repo.contains('/')
        || repo.contains('\\')
        || repo.contains(':')
        || repo.chars().any(char::is_whitespace)
        || contains_gateway_secret_prefix(repo)
    {
        return Err("target_repo_id is invalid");
    }
    Ok(())
}

fn validate_gateway_session_update_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::ChatSessionUpdateReq =
        serde_json::from_slice(body).map_err(|_| "invalid session update payload")?;
    if has_unsafe_gateway_field_char(&req.session_id)
        || req
            .title
            .as_deref()
            .is_some_and(has_unsafe_gateway_field_char)
        || req
            .agent_mode
            .as_deref()
            .is_some_and(has_unsafe_gateway_field_char)
    {
        return Err("session update fields contain invalid characters");
    }
    let sid = req.session_id.trim();
    if sid.is_empty()
        || sid.chars().count() > 128
        || sid.chars().any(char::is_whitespace)
        || contains_gateway_secret_prefix(sid)
    {
        return Err("session_id is invalid");
    }
    if let Some(title) = req.title.as_deref() {
        let t = title.trim();
        if t.is_empty() || t.chars().count() > 200 || contains_gateway_secret_prefix(t) {
            return Err("session title is invalid");
        }
    }
    if let Some(mode) = req.agent_mode.as_deref() {
        let m = mode.trim();
        if m.chars().count() > 64
            || m.chars().any(char::is_whitespace)
            || contains_gateway_secret_prefix(m)
        {
            return Err("agent_mode is invalid");
        }
    }
    Ok(())
}

fn validate_gateway_voice_session_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::VoiceSessionReq =
        serde_json::from_slice(body).map_err(|_| "invalid voice session payload")?;
    let action = req.action.trim().to_ascii_lowercase();
    if has_unsafe_gateway_field_char(&req.action)
        || !matches!(
            action.as_str(),
            "dictate" | "start" | "stop" | "preview" | "confirm"
        )
    {
        return Err("voice action is invalid");
    }
    if req.confidence_bps > 10_000 {
        return Err("voice confidence_bps must be 0..=10000");
    }
    if req
        .transcript_utf8
        .as_deref()
        .is_some_and(|t| t.len() > 4_096)
    {
        return Err("voice transcript exceeds 4096 byte limit");
    }
    if let Some(hex) = req.audio_digest_hex.as_deref()
        && (hex.is_empty() || hex.len() > 128 || !hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("voice audio_digest_hex is invalid");
    }
    if let Some(sid) = req.session_id.as_deref()
        && (sid.trim().chars().count() > 64 || has_unsafe_gateway_field_char(sid))
    {
        return Err("voice session_id is invalid");
    }
    Ok(())
}

fn validate_gateway_session_import_body(body: &[u8]) -> Result<(), &'static str> {
    if body.len() > 256 * 1024 {
        return Err("snapshot exceeds 256 KiB import limit");
    }
    let req: srx_proto::ChatSessionExportResp =
        serde_json::from_slice(body).map_err(|_| "invalid session import payload")?;
    if req.schema_version != 1 {
        return Err("unsupported snapshot schema_version");
    }
    if req.nodes.len() > 1_024 {
        return Err("snapshot exceeds 1024 node cap");
    }
    let repo = req.session.repo_id.trim();
    if repo.is_empty()
        || repo.chars().count() > 96
        || repo.starts_with('-')
        || repo.contains("..")
        || repo.contains('/')
        || repo.contains('\\')
        || repo.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.session.repo_id)
    {
        return Err("snapshot repo_id is invalid");
    }
    if !matches!(
        req.session.agent_mode.trim().to_ascii_lowercase().as_str(),
        "build" | "plan" | "general" | "explore"
    ) {
        return Err("snapshot agent_mode is invalid");
    }
    let digest = req.sha256_hex.trim();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("snapshot sha256_hex is invalid");
    }
    for node in &req.nodes {
        if !matches!(
            node.role.trim().to_ascii_lowercase().as_str(),
            "user" | "assistant" | "system" | "tool"
        ) {
            return Err("snapshot node role is invalid");
        }
    }
    Ok(())
}

fn validate_gateway_diff_comment_resolve_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::DiffCommentResolveReq =
        serde_json::from_slice(body).map_err(|_| "invalid diff comment resolve payload")?;
    let id = req.annotation_id.trim();
    if id.is_empty()
        || id.chars().count() > 64
        || id.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.annotation_id)
    {
        return Err("annotation_id is invalid");
    }
    Ok(())
}

fn validate_gateway_chat_session_create_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::ChatSessionCreateReq = if body.is_empty() {
        srx_proto::ChatSessionCreateReq::default()
    } else {
        serde_json::from_slice(body).map_err(|_| "invalid session create payload")?
    };
    if let Some(raw) = req.repo_id.as_deref().filter(|s| !s.trim().is_empty())
        && (raw.trim().chars().count() > 256
            || raw.contains("..")
            || has_unsafe_gateway_field_char(raw))
    {
        return Err("repo_id is invalid");
    }
    if let Some(title) = req.title.as_deref()
        && (title.trim().chars().count() > 200 || has_unsafe_gateway_field_char(title))
    {
        return Err("title is invalid");
    }
    if let Some(mode) = req.agent_mode.as_deref().filter(|s| !s.trim().is_empty())
        && (has_unsafe_gateway_field_char(mode)
            || !matches!(
                mode.trim().to_ascii_lowercase().as_str(),
                "build" | "plan" | "general" | "explore"
            ))
    {
        return Err("agent_mode is invalid");
    }
    if let Some(pid) = req
        .parent_session_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        && (pid.trim().chars().count() > 128
            || pid.trim().chars().any(char::is_whitespace)
            || has_unsafe_gateway_field_char(pid))
    {
        return Err("parent_session_id is invalid");
    }
    Ok(())
}

fn validate_gateway_session_id_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::ChatSessionIdReq =
        serde_json::from_slice(body).map_err(|_| "invalid session id payload")?;
    let sid = req.session_id.trim();
    if sid.is_empty()
        || sid.chars().count() > 128
        || sid.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.session_id)
    {
        return Err("session_id is invalid");
    }
    Ok(())
}

fn validate_gateway_chat_inbox_cancel_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::ChatInboxCancelReq =
        serde_json::from_slice(body).map_err(|_| "invalid inbox cancel payload")?;
    let sid = req.session_id.trim();
    if sid.is_empty()
        || sid.chars().count() > 128
        || sid.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.session_id)
    {
        return Err("session_id is invalid");
    }
    if req.inbox_id <= 0 {
        return Err("inbox_id must be positive");
    }
    Ok(())
}

fn validate_gateway_push_register_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::PushRegisterReq =
        serde_json::from_slice(body).map_err(|_| "invalid push register payload")?;
    let device_id = req.device_id.trim();
    if device_id.is_empty()
        || device_id.chars().count() > 128
        || device_id.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.device_id)
    {
        return Err("device_id is invalid");
    }
    let platform = req.platform.trim().to_ascii_lowercase();
    if has_unsafe_gateway_field_char(&req.platform)
        || !matches!(
            platform.as_str(),
            "ios" | "android" | "macos" | "linux" | "windows" | "web"
        )
    {
        return Err("push platform is invalid");
    }
    let token = req.push_token.trim();
    if token.is_empty() || token.len() > 4_096 || has_unsafe_gateway_field_char(&req.push_token) {
        return Err("push_token is invalid");
    }
    let pk = req.x25519_pubkey_hex.trim();
    if pk.len() != 64 || !pk.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("x25519_pubkey_hex is invalid");
    }
    Ok(())
}

fn validate_gateway_push_clear_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::PushClearReq =
        serde_json::from_slice(body).map_err(|_| "invalid push clear payload")?;
    let actor = req.actor_device_id.trim();
    if actor.is_empty()
        || actor.chars().count() > 128
        || actor.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.actor_device_id)
    {
        return Err("actor_device_id is invalid");
    }
    if req.event_ids.len() > 256
        || req.event_ids.iter().any(|id| {
            let t = id.trim();
            t.is_empty() || t.chars().count() > 128 || has_unsafe_gateway_field_char(id)
        })
    {
        return Err("event_ids is invalid");
    }
    Ok(())
}

fn validate_gateway_chat_prompt_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::ChatPromptReq =
        serde_json::from_slice(body).map_err(|_| "invalid chat prompt payload")?;
    let sid = req.session_id.trim();
    if sid.is_empty()
        || sid.chars().count() > 128
        || sid.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.session_id)
    {
        return Err("session_id is invalid");
    }
    if req.prompt.trim().is_empty() || req.prompt.len() > 256 * 1024 {
        return Err("prompt must be 1..=262144 bytes");
    }
    if has_unsafe_gateway_field_char(&req.agent_mode)
        || !matches!(
            req.agent_mode.trim().to_ascii_lowercase().as_str(),
            "" | "build" | "plan" | "general" | "explore"
        )
    {
        return Err("agent_mode is invalid");
    }
    if let Some(model) = req.model_id.as_deref().filter(|s| !s.trim().is_empty()) {
        let m = model.trim();
        if m.chars().count() > 128
            || m.chars().any(char::is_whitespace)
            || has_unsafe_gateway_field_char(model)
        {
            return Err("model_id is invalid");
        }
    }
    if req.attachments.len() > 32 {
        return Err("too many chat attachments");
    }
    for att in &req.attachments {
        let name = att.name.trim();
        if name.is_empty() || name.chars().count() > 256 || has_unsafe_gateway_field_char(&att.name)
        {
            return Err("attachment name is invalid");
        }
        if att.media_type.trim().chars().count() > 128
            || has_unsafe_gateway_field_char(&att.media_type)
        {
            return Err("attachment media_type is invalid");
        }
        if let Some(digest) = att.digest_hex.as_deref().filter(|s| !s.trim().is_empty()) {
            let d = digest.trim();
            if d.len() > 128
                || has_unsafe_gateway_field_char(digest)
                || !d.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("attachment digest_hex is invalid");
            }
        }
    }
    Ok(())
}

fn validate_gateway_chat_revert_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::ChatRevertReq =
        serde_json::from_slice(body).map_err(|_| "invalid chat revert payload")?;
    let sid = req.session_id.trim();
    if sid.is_empty()
        || sid.chars().count() > 128
        || sid.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.session_id)
    {
        return Err("session_id is invalid");
    }
    if let Some(nid) = req
        .target_node_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let t = nid.trim();
        if t.chars().count() > 128
            || t.chars().any(char::is_whitespace)
            || has_unsafe_gateway_field_char(nid)
        {
            return Err("target_node_id is invalid");
        }
    }
    if let Some(digest) = req
        .expected_worktree_digest
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let d = digest.trim();
        if d.len() > 128
            || has_unsafe_gateway_field_char(digest)
            || !d.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("expected_worktree_digest is invalid");
        }
    }
    Ok(())
}

fn validate_gateway_chat_compact_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::ChatCompactReq =
        serde_json::from_slice(body).map_err(|_| "invalid chat compact payload")?;
    let sid = req.session_id.trim();
    if sid.is_empty()
        || sid.chars().count() > 128
        || sid.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.session_id)
    {
        return Err("session_id is invalid");
    }
    if matches!(req.target_ratio_pct, Some(0) | Some(101..)) {
        return Err("target_ratio_pct must be within 1..=100");
    }
    Ok(())
}

fn validate_gateway_pin_sync_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::PinSyncReq =
        serde_json::from_slice(body).map_err(|_| "invalid pin sync payload")?;
    match req.action {
        srx_proto::PinSyncAction::Get => {}
        srx_proto::PinSyncAction::Replace => {
            if req.session_ids.len() > 128 {
                return Err("too many pinned sessions");
            }
        }
        srx_proto::PinSyncAction::Toggle => {
            if req.session_ids.len() != 1 {
                return Err("toggle requires exactly one session_id");
            }
        }
    }
    for raw in &req.session_ids {
        let id = raw.trim();
        if id.is_empty()
            || id.chars().count() > 128
            || id.chars().any(char::is_whitespace)
            || has_unsafe_gateway_field_char(raw)
        {
            return Err("session_id is invalid");
        }
    }
    Ok(())
}

fn validate_gateway_pair_exchange_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::PairExchangeReq =
        serde_json::from_slice(body).map_err(|_| "invalid pair exchange payload")?;
    let ticket = req.ticket_code.trim();
    if ticket.is_empty()
        || ticket.chars().count() > 128
        || ticket.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.ticket_code)
    {
        return Err("ticket_code is invalid");
    }
    let name = req.device_name.trim();
    if name.is_empty()
        || name.chars().count() > 128
        || has_unsafe_gateway_field_char(&req.device_name)
    {
        return Err("device_name is invalid");
    }
    let platform = req.platform.trim().to_ascii_lowercase();
    if has_unsafe_gateway_field_char(&req.platform)
        || !matches!(
            platform.as_str(),
            "ios" | "ipados" | "android" | "macos" | "linux" | "windows" | "web" | "tv" | "desktop"
        )
    {
        return Err("pair platform is invalid");
    }
    let pk = req.device_pubkey_hex.trim();
    if (pk.len() != 64 && pk.len() != 130)
        || has_unsafe_gateway_field_char(&req.device_pubkey_hex)
        || !pk.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("device_pubkey_hex is invalid");
    }
    if let Some(tok) = req.push_token.as_deref().filter(|s| !s.trim().is_empty())
        && (tok.trim().len() > 4_096 || has_unsafe_gateway_field_char(tok))
    {
        return Err("push_token is invalid");
    }
    Ok(())
}

fn validate_gateway_pair_revoke_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::PairRevokeReq =
        serde_json::from_slice(body).map_err(|_| "invalid pair revoke payload")?;
    let did = req.device_id.trim();
    if did.is_empty()
        || did.chars().count() > 128
        || did.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.device_id)
    {
        return Err("device_id is invalid");
    }
    Ok(())
}

fn validate_gateway_approval_decide_signed_req(
    req: &ApprovalDecideSignedReq,
) -> Result<(), &'static str> {
    for raw in [&req.approval_id, &req.device_id, &req.nonce] {
        let t = raw.trim();
        if t.is_empty()
            || t.chars().count() > 128
            || t.chars().any(char::is_whitespace)
            || has_unsafe_gateway_field_char(raw)
        {
            return Err("signed approval identifier or nonce is invalid");
        }
    }
    let actor = req.actor.trim();
    if actor.is_empty() || actor.chars().count() > 128 || has_unsafe_gateway_field_char(&req.actor)
    {
        return Err("approval actor is invalid");
    }
    let alg = req.key_alg.trim().to_ascii_lowercase();
    if has_unsafe_gateway_field_char(&req.key_alg) || !matches!(alg.as_str(), "ed25519" | "p256") {
        return Err("invalid key_alg");
    }
    let pk = req.pubkey_hex.trim();
    if pk.is_empty()
        || pk.len() > 256
        || has_unsafe_gateway_field_char(&req.pubkey_hex)
        || !pk.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("pubkey_hex is invalid");
    }
    let sig = req.signature_hex.trim();
    if sig.is_empty()
        || sig.len() > 512
        || has_unsafe_gateway_field_char(&req.signature_hex)
        || !sig.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("signature_hex is invalid");
    }
    Ok(())
}

fn validate_gateway_pair_create_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::PairCreateReq =
        serde_json::from_slice(body).map_err(|_| "invalid pair create payload")?;
    let surface = req.surface.trim();
    if has_unsafe_gateway_field_char(&req.surface)
        || surface.is_empty()
        || surface.len() > 32
        || !surface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("pair surface is invalid");
    }
    Ok(())
}

fn validate_gateway_pair_approve_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::PairApproveReq =
        serde_json::from_slice(body).map_err(|_| "invalid pair approve payload")?;
    let did = req.device_id.trim();
    if did.is_empty()
        || did.chars().count() > 128
        || did.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.device_id)
    {
        return Err("device_id is invalid");
    }
    let actor = req.actor.trim();
    if actor.is_empty() || actor.chars().count() > 128 || has_unsafe_gateway_field_char(&req.actor)
    {
        return Err("actor is invalid");
    }
    Ok(())
}

fn validate_gateway_device_approval_check_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::DeviceApprovalCheckReq =
        serde_json::from_slice(body).map_err(|_| "invalid device approval check payload")?;
    if req.sig_der.is_empty() || req.sig_der.len() > 128 {
        return Err("sig_der length is invalid");
    }
    if req.device_id.iter().all(|&b| b == 0)
        || req.request_id.iter().all(|&b| b == 0)
        || req.nonce.iter().all(|&b| b == 0)
    {
        return Err("device approval identifiers and nonce must not be all-zero");
    }
    Ok(())
}

fn validate_gateway_pool_action_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::PoolActionReq =
        serde_json::from_slice(body).map_err(|_| "invalid pool action payload")?;
    if has_unsafe_gateway_field_char(&req.action) {
        return Err("pool action is invalid");
    }
    let action = req.action.trim().to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "reset" | "drain" | "undrain" | "set_ring" | "switch" | "advance_epoch" | "unpin"
    ) {
        return Err("unknown pool action");
    }
    let provider = req.provider.trim();
    if has_unsafe_gateway_field_char(&req.provider)
        || provider.is_empty()
        || provider.len() > 64
        || !provider
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err("provider is invalid");
    }
    let fp = req.account_fp.trim();
    if has_unsafe_gateway_field_char(&req.account_fp)
        || fp.is_empty()
        || fp.len() > 32
        || !fp
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err("account_fp is invalid");
    }
    if action == "set_ring" {
        let Some(raw_ring) = req.trust_ring.as_deref() else {
            return Err("trust_ring is required");
        };
        if has_unsafe_gateway_field_char(raw_ring)
            || !matches!(
                raw_ring.trim().to_ascii_lowercase().as_str(),
                "local" | "org_zdr" | "personal" | "mesh"
            )
        {
            return Err("trust_ring is invalid");
        }
    }
    if let Some(surface) = req.surface_kind.as_deref() {
        let s = surface.trim();
        if s.is_empty() || s.len() > 32 || has_unsafe_gateway_field_char(surface) {
            return Err("surface_kind is invalid");
        }
    }
    if let Some(raw_sid) = req.session_id.as_deref() {
        let sid = raw_sid.trim();
        if has_unsafe_gateway_field_char(raw_sid)
            || sid.is_empty()
            || sid.len() > 128
            || !sid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err("session_id is invalid");
        }
    }
    if action == "unpin" {
        if req.scope.is_some() {
            return Err("scope is not allowed for unpin");
        }
        if req
            .session_id
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err("session_id is required for unpin");
        }
        return Ok(());
    }
    if let Some(raw_scope) = req.scope.as_deref() {
        if has_unsafe_gateway_field_char(raw_scope) || raw_scope.trim().len() > 32 {
            return Err("scope is invalid");
        }
        let scope = raw_scope.trim().to_ascii_lowercase();
        if !matches!(scope.as_str(), "default" | "pin_thread" | "next_turn") {
            return Err("scope is invalid");
        }
        if matches!(scope.as_str(), "pin_thread" | "next_turn") {
            if action != "switch" {
                return Err("scope requires switch action");
            }
            if req
                .session_id
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            {
                return Err("session_id is required for scoped switch");
            }
        }
    }
    Ok(())
}

fn validate_gateway_diff_comment_list_query(
    query: &BTreeMap<String, String>,
) -> Result<(), &'static str> {
    if let Some(raw) = query.get("file_path").filter(|s| !s.trim().is_empty()) {
        let trimmed = raw.trim();
        if trimmed.chars().count() > 512
            || trimmed.starts_with('/')
            || raw.contains('\\')
            || raw.contains("..")
            || has_unsafe_gateway_field_char(raw)
        {
            return Err("file_path is invalid");
        }
    }
    if let Some(raw) = query.get("session_id").filter(|s| !s.trim().is_empty()) {
        let trimmed = raw.trim();
        if trimmed.chars().count() > 128
            || trimmed.chars().any(char::is_whitespace)
            || has_unsafe_gateway_field_char(raw)
        {
            return Err("session_id is invalid");
        }
    }
    if let Some(raw) = query.get("worktree_id").filter(|s| !s.trim().is_empty())
        && (raw.trim().chars().count() > 128 || has_unsafe_gateway_field_char(raw))
    {
        return Err("worktree_id is invalid");
    }
    Ok(())
}

fn validate_gateway_approval_decide_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::ApprovalDecideReq =
        serde_json::from_slice(body).map_err(|_| "invalid approval decide payload")?;
    let aid = req.approval_id.trim();
    if aid.is_empty()
        || aid.chars().count() > 128
        || aid.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.approval_id)
    {
        return Err("approval_id is invalid");
    }
    let actor = req.actor.trim();
    if actor.is_empty() || actor.chars().count() > 128 || has_unsafe_gateway_field_char(&req.actor)
    {
        return Err("actor is invalid");
    }
    if let Some(note) = req.note.as_deref()
        && (note.len() > 4_096
            || note.chars().any(|c| {
                (c.is_control() && c != '\n' && c != '\t') || crate::is_invisible_format(c)
            }))
    {
        return Err("approval note is invalid");
    }
    Ok(())
}

fn validate_gateway_chat_list_query(query: &BTreeMap<String, String>) -> Result<(), &'static str> {
    if let Some(raw) = query.get("include_archived") {
        if has_unsafe_gateway_field_char(raw) {
            return Err("include_archived is invalid");
        }
        if !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "1" | "true"
        ) {
            return Err("include_archived is invalid");
        }
    }
    Ok(())
}

fn validate_gateway_models_query(
    query: &BTreeMap<String, String>,
) -> Result<Option<String>, &'static str> {
    let Some(raw) = query.get("provider") else {
        return Ok(None);
    };
    if has_unsafe_gateway_field_char(raw) {
        return Err("provider filter is invalid");
    }
    let p = raw.trim();
    if p.is_empty()
        || p.len() > 64
        || !p
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err("provider filter is invalid");
    }
    Ok(Some(p.to_ascii_lowercase()))
}

fn validate_gateway_session_fork_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::SessionForkReq =
        serde_json::from_slice(body).map_err(|_| "invalid session fork payload")?;
    let sid = req.session_id.trim();
    if sid.is_empty()
        || sid.chars().count() > 128
        || sid.chars().any(char::is_whitespace)
        || has_unsafe_gateway_field_char(&req.session_id)
    {
        return Err("session_id is invalid");
    }
    if let Some(raw) = req.worktree_slug.as_deref() {
        let slug = raw.trim();
        if has_unsafe_gateway_field_char(raw)
            || slug.is_empty()
            || slug.len() > 64
            || slug.starts_with('-')
            || slug.contains("..")
            || !slug
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err("worktree_slug is invalid");
        }
    }
    Ok(())
}

fn validate_gateway_opencode_settings_body(body: &[u8]) -> Result<(), &'static str> {
    let req: srx_proto::AntigravitySettingsUpdateReq =
        serde_json::from_slice(body).map_err(|_| "invalid settings payload")?;
    if let Some(raw) = req.default_agent_mode.as_deref()
        && (has_unsafe_gateway_field_char(raw)
            || !matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "build" | "plan" | "general" | "explore"
            ))
    {
        return Err("default_agent_mode is invalid");
    }
    if let Some(pct) = req.compaction_buffer_pct
        && !(5..=50).contains(&pct)
    {
        return Err("compaction_buffer_pct must be within 5..=50");
    }
    if let Some(raw) = req.theme_slug.as_deref() {
        let slug = raw.trim().to_ascii_lowercase();
        if has_unsafe_gateway_field_char(raw)
            || slug.is_empty()
            || slug.len() > 64
            || !slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err("theme_slug is invalid");
        }
    }
    if let Some(raw) = req.diff_mode.as_deref()
        && (has_unsafe_gateway_field_char(raw)
            || !matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "unified" | "split"
            ))
    {
        return Err("diff_mode is invalid");
    }
    if let Some(raw) = req.keymap_mode.as_deref()
        && (has_unsafe_gateway_field_char(raw)
            || !matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "cua" | "vim" | "helix" | "sublime" | "vscode"
            ))
    {
        return Err("keymap_mode is invalid");
    }
    if let Some(raw) = req.work_mode.as_deref()
        && (has_unsafe_gateway_field_char(raw)
            || !matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "software_engineering" | "knowledge_work"
            ))
    {
        return Err("work_mode is invalid");
    }
    Ok(())
}

fn is_valid_gateway_browser_profile(raw: &str) -> bool {
    if has_unsafe_gateway_field_char(raw) {
        return false;
    }
    let p = raw.trim();
    !p.is_empty()
        && p.len() <= 64
        && !p.starts_with('-')
        && !p.contains('/')
        && !p.contains('\\')
        && !p.contains("..")
        && !p.chars().any(char::is_whitespace)
}

fn validate_gateway_browser_body(path: &str, body: &[u8]) -> Result<(), &'static str> {
    match path {
        "/api/v1/browser/open" => {
            let req: srx_proto::BrowserOpenReq =
                serde_json::from_slice(body).map_err(|_| "invalid browser open payload")?;
            if !is_valid_gateway_browser_profile(&req.profile) {
                return Err("browser profile is invalid");
            }
            if let Some(ua) = req.user_agent_override.as_deref()
                && (ua.len() > 256 || has_unsafe_gateway_field_char(ua))
            {
                return Err("user_agent_override is invalid");
            }
        }
        "/api/v1/browser/navigate" => {
            let req: srx_proto::BrowserNavigateReq =
                serde_json::from_slice(body).map_err(|_| "invalid browser navigate payload")?;
            if !is_valid_gateway_browser_profile(&req.profile) {
                return Err("browser profile is invalid");
            }
            let url = req.url.trim();
            let lower = url.to_ascii_lowercase();
            if url.is_empty()
                || url.len() > 2_048
                || url.chars().any(char::is_whitespace)
                || has_unsafe_gateway_field_char(&req.url)
                || !(lower.starts_with("http://") || lower.starts_with("https://"))
            {
                return Err("browser url is invalid");
            }
            if req.elements.len() > 256 {
                return Err("too many browser elements");
            }
        }
        "/api/v1/browser/snapshot" => {
            let req: srx_proto::BrowserSnapshotReq =
                serde_json::from_slice(body).map_err(|_| "invalid browser snapshot payload")?;
            if !is_valid_gateway_browser_profile(&req.profile) {
                return Err("browser profile is invalid");
            }
            if !(1..=32_768).contains(&req.max_tokens) {
                return Err("max_tokens must be within 1..=32768");
            }
        }
        "/api/v1/browser/act" => {
            let req: srx_proto::BrowserActReq =
                serde_json::from_slice(body).map_err(|_| "invalid browser act payload")?;
            if !is_valid_gateway_browser_profile(&req.profile) {
                return Err("browser profile is invalid");
            }
            let handle = req.target.handle.trim();
            if handle.is_empty()
                || handle.len() > 64
                || has_unsafe_gateway_field_char(&req.target.handle)
            {
                return Err("browser handle is invalid");
            }
            if req.action_json.trim().is_empty()
                || req.action_json.len() > 4_096
                || has_unsafe_gateway_field_char(&req.action_json)
            {
                return Err("browser action_json is invalid");
            }
        }
        "/api/v1/browser/add-to-chat" => {
            let req: srx_proto::BrowserAddToChatReq =
                serde_json::from_slice(body).map_err(|_| "invalid browser add-to-chat payload")?;
            if !is_valid_gateway_browser_profile(&req.profile) {
                return Err("browser profile is invalid");
            }
            let handle = req.handle.trim();
            if handle.is_empty() || handle.len() > 64 || has_unsafe_gateway_field_char(&req.handle)
            {
                return Err("browser handle is invalid");
            }
        }
        "/api/v1/browser/logs" => {
            let req: srx_proto::BrowserLogsReq =
                serde_json::from_slice(body).map_err(|_| "invalid browser logs payload")?;
            if !is_valid_gateway_browser_profile(&req.profile) {
                return Err("browser profile is invalid");
            }
        }
        "/api/v1/browser/resize" => {
            let req: srx_proto::BrowserResizeReq =
                serde_json::from_slice(body).map_err(|_| "invalid browser resize payload")?;
            if !is_valid_gateway_browser_profile(&req.profile) {
                return Err("browser profile is invalid");
            }
            if !(1..=4_096).contains(&req.width) || !(1..=4_096).contains(&req.height) {
                return Err("browser viewport dimensions must be within 1..=4096");
            }
        }
        "/api/v1/browser/input" => {
            let req: srx_proto::BrowserInputReq =
                serde_json::from_slice(body).map_err(|_| "invalid browser input payload")?;
            if !is_valid_gateway_browser_profile(&req.profile) {
                return Err("browser profile is invalid");
            }
            if has_unsafe_gateway_field_char(&req.kind)
                || !matches!(
                    req.kind.trim().to_ascii_lowercase().as_str(),
                    "click" | "type" | "key" | "scroll" | "pinch"
                )
            {
                return Err("browser input kind is invalid");
            }
            if req.payload_json.len() > 4_096 || has_unsafe_gateway_field_char(&req.payload_json) {
                return Err("browser payload_json is invalid");
            }
        }
        "/api/v1/browser/history" => {
            let req: srx_proto::BrowserHistoryReq =
                serde_json::from_slice(body).map_err(|_| "invalid browser history payload")?;
            if !is_valid_gateway_browser_profile(&req.profile) {
                return Err("browser profile is invalid");
            }
            if has_unsafe_gateway_field_char(&req.action)
                || !matches!(
                    req.action.trim().to_ascii_lowercase().as_str(),
                    "list" | "back" | "forward" | "reload"
                )
            {
                return Err("browser history action is invalid");
            }
        }
        "/api/v1/browser/close" => {
            let req: srx_proto::BrowserCloseReq =
                serde_json::from_slice(body).map_err(|_| "invalid browser close payload")?;
            if !is_valid_gateway_browser_profile(&req.profile) {
                return Err("browser profile is invalid");
            }
        }
        _ => {}
    }
    Ok(())
}

fn has_unsafe_gateway_multiline_char(s: &str) -> bool {
    s.chars().any(|c| {
        (c.is_control() && c != '\n' && c != '\t' && c != '\r') || crate::is_invisible_format(c)
    })
}

fn is_valid_gateway_uuid(raw: &str) -> bool {
    if has_unsafe_gateway_field_char(raw) {
        return false;
    }
    let t = raw.trim();
    let bytes = t.as_bytes();
    if bytes.len() == 36 {
        return bytes[8] == b'-'
            && bytes[13] == b'-'
            && bytes[18] == b'-'
            && bytes[23] == b'-'
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit());
    }
    bytes.len() == 32 && bytes.iter().all(u8::is_ascii_hexdigit)
}

fn is_valid_gateway_subagent_id(raw: &str) -> bool {
    if has_unsafe_gateway_field_char(raw) {
        return false;
    }
    let t = raw.trim();
    !t.is_empty()
        && t.len() <= 64
        && !t.starts_with('-')
        && !t.contains('/')
        && !t.contains('\\')
        && !t.contains("..")
        && !t.chars().any(char::is_whitespace)
}

fn is_valid_gateway_learn_target(kind: &str, slug: &str) -> bool {
    if has_unsafe_gateway_field_char(kind) || has_unsafe_gateway_field_char(slug) {
        return false;
    }
    if !matches!(kind.trim().to_ascii_lowercase().as_str(), "rule" | "skill") {
        return false;
    }
    let s = slug.trim();
    !s.is_empty()
        && s.len() <= 48
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn validate_gateway_schedule_body(path: &str, body: &[u8]) -> Result<(), &'static str> {
    match path {
        "/api/v1/schedules" => {
            let req: srx_proto::ScheduleCreateReq =
                serde_json::from_slice(body).map_err(|_| "invalid schedule create payload")?;
            match (&req.cron_expr, req.one_shot_delay_secs) {
                (Some(c), None) => {
                    let trimmed = c.trim();
                    if has_unsafe_gateway_field_char(c) || trimmed.is_empty() || trimmed.len() > 128
                    {
                        return Err("schedule cron_expr is invalid");
                    }
                }
                (None, Some(secs)) => {
                    if !(1..=31_536_000).contains(&secs) {
                        return Err("one_shot_delay_secs must be within 1..=31536000");
                    }
                }
                (Some(_), Some(_)) => {
                    return Err("set either cron_expr or one_shot_delay_secs, not both");
                }
                (None, None) => {
                    return Err("schedule requires cron_expr or one_shot_delay_secs");
                }
            }
            if req.prompt_text.trim().is_empty()
                || req.prompt_text.len() > 8_192
                || req.prompt_text.chars().any(|c| {
                    (c.is_control() && c != '\n' && c != '\t') || crate::is_invisible_format(c)
                })
            {
                return Err("schedule prompt_text is invalid");
            }
            if req.repo_root.len() > 1_024
                || has_unsafe_gateway_field_char(&req.repo_root)
                || std::path::Path::new(req.repo_root.trim())
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err("schedule repo_root is invalid");
            }
        }
        "/api/v1/schedules/delete" | "/api/v1/schedules/run-now" => {
            let req: srx_proto::ScheduleIdReq =
                serde_json::from_slice(body).map_err(|_| "invalid schedule id payload")?;
            if !is_valid_gateway_uuid(&req.automation_id) {
                return Err("schedule automation_id is invalid");
            }
        }
        "/api/v1/schedules/toggle" => {
            let req: srx_proto::ScheduleToggleReq =
                serde_json::from_slice(body).map_err(|_| "invalid schedule toggle payload")?;
            if !is_valid_gateway_uuid(&req.automation_id) {
                return Err("schedule automation_id is invalid");
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_gateway_subagent_body(path: &str, body: &[u8]) -> Result<(), &'static str> {
    match path {
        "/api/v1/subagents/spawn" => {
            let req: srx_proto::SubagentSpawnReq =
                serde_json::from_slice(body).map_err(|_| "invalid subagent spawn payload")?;
            if has_unsafe_gateway_field_char(&req.type_name)
                || has_unsafe_gateway_field_char(&req.role)
                || has_unsafe_gateway_multiline_char(&req.prompt)
            {
                return Err("subagent spawn contains invalid characters");
            }
            let type_name = req.type_name.trim();
            let role = req.role.trim();
            let prompt = req.prompt.trim();
            if type_name.is_empty()
                || type_name.len() > 64
                || type_name.starts_with('-')
                || type_name.contains('/')
                || type_name.contains('\\')
                || type_name.contains("..")
                || type_name.chars().any(char::is_whitespace)
            {
                return Err("subagent type_name is invalid");
            }
            if role.is_empty() || role.len() > 96 {
                return Err("subagent role is invalid");
            }
            if prompt.is_empty() || prompt.len() > 8_192 {
                return Err("subagent prompt is invalid");
            }
            if let Some(mode) = req.workspace_mode.as_deref()
                && !matches!(mode, "inherit" | "share" | "branch")
            {
                return Err("subagent workspace_mode is invalid");
            }
        }
        "/api/v1/subagents/message" => {
            let req: srx_proto::SubagentMessageReq =
                serde_json::from_slice(body).map_err(|_| "invalid subagent message payload")?;
            if !is_valid_gateway_subagent_id(&req.conversation_id) {
                return Err("subagent conversation_id is invalid");
            }
            let msg = req.message.trim();
            if msg.is_empty()
                || msg.len() > 8_192
                || has_unsafe_gateway_multiline_char(&req.message)
            {
                return Err("subagent message is invalid");
            }
        }
        "/api/v1/subagents/kill" => {
            let req: srx_proto::SubagentKillReq =
                serde_json::from_slice(body).map_err(|_| "invalid subagent kill payload")?;
            if req.kill_all && req.conversation_id.is_some() {
                return Err("set either conversation_id or kill_all, not both");
            }
            if let Some(cid) = req.conversation_id.as_deref() {
                if !is_valid_gateway_subagent_id(cid) {
                    return Err("subagent conversation_id is invalid");
                }
            } else if !req.kill_all {
                return Err("set conversation_id or kill_all");
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_gateway_learn_body(path: &str, body: &[u8]) -> Result<(), &'static str> {
    match path {
        "/api/v1/learn/draft" => {
            let req: srx_proto::LearnDraftReq =
                serde_json::from_slice(body).map_err(|_| "invalid learn draft payload")?;
            if !is_valid_gateway_learn_target(&req.kind, &req.slug) {
                return Err("learn kind or slug is invalid");
            }
            if has_unsafe_gateway_field_char(&req.title)
                || has_unsafe_gateway_multiline_char(&req.body)
            {
                return Err("learn draft contains invalid characters");
            }
            let title = req.title.trim();
            let content = req.body.trim();
            if title.is_empty() || title.len() > 160 {
                return Err("learn title is invalid");
            }
            if content.is_empty() || content.len() > 64 * 1024 {
                return Err("learn body is invalid");
            }
        }
        "/api/v1/learn/apply" => {
            let req: srx_proto::LearnApplyReq =
                serde_json::from_slice(body).map_err(|_| "invalid learn apply payload")?;
            if !is_valid_gateway_learn_target(&req.kind, &req.slug) {
                return Err("learn kind or slug is invalid");
            }
            if req.markdown.is_empty()
                || req.markdown.len() > 64 * 1024
                || has_unsafe_gateway_multiline_char(&req.markdown)
            {
                return Err("learn markdown is invalid");
            }
            if has_unsafe_gateway_field_char(&req.confirmed_sha256_hex) {
                return Err("confirmed_sha256_hex contains invalid characters");
            }
            let digest = req.confirmed_sha256_hex.trim();
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("confirmed_sha256_hex must be a 64-character hex digest");
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_valid_gateway_worktree_id(raw: &str) -> bool {
    !has_unsafe_gateway_field_char(raw)
        && raw.len() <= 128
        && raw.trim() == raw
        && raw != ".."
        && !raw.contains(['/', '\\'])
        && !raw.chars().any(char::is_whitespace)
}

fn is_valid_gateway_confined_rel_path(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 4_096
        && raw.trim() == raw
        && !raw.starts_with(['/', '\\'])
        && !raw.contains(':')
        && !has_unsafe_gateway_field_char(raw)
        && raw.split(['/', '\\']).all(|seg| seg != "..")
}

fn validate_gateway_design_body(path: &str, body: &[u8]) -> Result<(), &'static str> {
    match path {
        "/api/v1/design/overlay" => {
            let req: srx_proto::DesignOverlayToggleReq =
                serde_json::from_slice(body).map_err(|_| "invalid design overlay payload")?;
            if req.toggle_modes.len() > 8 {
                return Err("toggle_modes exceeds maximum length of 8");
            }
            for raw in &req.toggle_modes {
                if has_unsafe_gateway_field_char(raw)
                    || !matches!(
                        raw.trim().to_ascii_lowercase().as_str(),
                        "a" | "alignment" | "g" | "grid" | "d" | "dimensions"
                    )
                {
                    return Err("design overlay mode is invalid");
                }
            }
            if let Some(cols) = req.grid_columns
                && !(1..=64).contains(&cols)
            {
                return Err("grid_columns must be within 1..=64");
            }
            if let Some(baseline) = req.grid_baseline_px
                && baseline < 1
            {
                return Err("grid_baseline_px must be >= 1");
            }
        }
        "/api/v1/design/sourcemap" => {
            let req: srx_proto::DesignSourcemapResolveReq =
                serde_json::from_slice(body).map_err(|_| "invalid design sourcemap payload")?;
            if !is_valid_gateway_worktree_id(&req.worktree_id) {
                return Err("worktree_id is invalid");
            }
            if !is_valid_gateway_confined_rel_path(&req.map_rel_path) {
                return Err("map_rel_path is invalid");
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_gateway_media_body(path: &str, body: &[u8]) -> Result<(), &'static str> {
    match path {
        "/api/v1/media/preview" => {
            let req: srx_proto::MediaRenderPreviewReq =
                serde_json::from_slice(body).map_err(|_| "invalid media preview payload")?;
            if !is_valid_gateway_worktree_id(&req.worktree_id) {
                return Err("worktree_id is invalid");
            }
            if !is_valid_gateway_confined_rel_path(&req.rel_path)
                || req.rel_path.to_ascii_lowercase().ends_with(".svgz")
            {
                return Err("media rel_path is invalid");
            }
            if !(1..=2_048).contains(&req.max_width) || !(1..=2_048).contains(&req.max_height) {
                return Err("preview dimensions must be within 1..=2048");
            }
            if req.page_index > 4_096 {
                return Err("preview page_index must be <= 4096");
            }
        }
        "/api/v1/media/open" => {
            let req: srx_proto::MediaStatRangeReq =
                serde_json::from_slice(body).map_err(|_| "invalid media open payload")?;
            if !is_valid_gateway_worktree_id(&req.worktree_id) {
                return Err("worktree_id is invalid");
            }
            if !is_valid_gateway_confined_rel_path(&req.rel_path) {
                return Err("media rel_path is invalid");
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod opencode_tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    /// Returns an empty pin store in a directory unique to this process and call site.
    fn scratch_pins(tag: u32) -> PinStore {
        let dir = std::env::temp_dir().join(format!("srx-gw-pins-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        PinStore::new(&dir, MAX_P256_DEVICES)
    }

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
    fn route_rest_roam_places_get_honors_limit_and_drops_smuggled_body() {
        let mut req_q = make_req("GET", "/api/v1/roam/places", br#"{"limit":999}"#.to_vec());
        req_q
            .query
            .insert("include_archived".to_owned(), "1".to_owned());
        req_q.query.insert("all".to_owned(), "1".to_owned());
        req_q.query.insert("limit".to_owned(), "25".to_owned());
        let Some((cmd, payload)) = route_rest(&req_q) else {
            panic!("places GET with query");
        };
        assert_eq!(cmd, rpc_kind::CMD_ROAM_PLACE_LIST);
        let parsed: srx_proto::RoamPlaceListReq = serde_json::from_slice(&payload)
            .unwrap_or_else(|e| panic!("decode RoamPlaceListReq: {e}"));
        assert!(parsed.include_archived);
        assert!(parsed.include_config_things);
        assert_eq!(parsed.limit, 25);

        let req_smuggle = make_req("GET", "/api/v1/roam/places", br#"{"limit":200}"#.to_vec());
        let Some((cmd2, payload2)) = route_rest(&req_smuggle) else {
            panic!("places GET without query");
        };
        assert_eq!(cmd2, rpc_kind::CMD_ROAM_PLACE_LIST);
        assert!(payload2.is_empty());
    }

    #[test]
    fn route_rest_maps_roam_routes_and_rejects_dns_rebinding_hosts() {
        let cases = [
            ("GET", "/api/v1/roam/places", rpc_kind::CMD_ROAM_PLACE_LIST),
            (
                "POST",
                "/api/v1/roam/places",
                rpc_kind::CMD_ROAM_PLACE_UPSERT,
            ),
            (
                "POST",
                "/api/v1/roam/things",
                rpc_kind::CMD_ROAM_THING_UPSERT,
            ),
            ("POST", "/api/v1/roam/roles", rpc_kind::CMD_ROAM_ROLE_SET),
            (
                "GET",
                "/api/v1/roam/invites",
                rpc_kind::CMD_ROAM_INVITE_LIST,
            ),
            (
                "POST",
                "/api/v1/roam/invites",
                rpc_kind::CMD_ROAM_INVITE_CREATE,
            ),
            (
                "POST",
                "/api/v1/roam/invites/revoke",
                rpc_kind::CMD_ROAM_INVITE_REVOKE,
            ),
            (
                "POST",
                "/api/v1/roam/invites/redeem",
                rpc_kind::CMD_ROAM_ROLE_SET,
            ),
            (
                "POST",
                "/api/v1/roam/presence",
                rpc_kind::CMD_ROAM_PRESENCE_SYNC,
            ),
            (
                "POST",
                "/api/v1/roam/read-mark",
                rpc_kind::CMD_ROAM_READ_MARK,
            ),
            ("GET", "/api/v1/roam/inbox", rpc_kind::CMD_ROAM_INBOX_LIST),
            (
                "POST",
                "/api/v1/roam/inbox/respond",
                rpc_kind::CMD_ROAM_INBOX_RESPOND,
            ),
            ("POST", "/api/v1/roam/steps", rpc_kind::CMD_ROAM_STEPS_INFO),
            ("POST", "/api/v1/roam/canvas", rpc_kind::CMD_ROAM_CANVAS_OP),
            (
                "POST",
                "/api/v1/roam/handoff",
                rpc_kind::CMD_ROAM_HANDOFF_RESET,
            ),
            (
                "POST",
                "/api/v1/roam/search",
                rpc_kind::CMD_ROAM_SEARCH_MESSAGES,
            ),
            (
                "POST",
                "/api/v1/roam/onboarding",
                rpc_kind::CMD_ROAM_ONBOARDING_SYNC,
            ),
            (
                "GET",
                "/api/v1/roam/plugins",
                rpc_kind::CMD_ROAM_PLUGIN_LIST,
            ),
            (
                "POST",
                "/api/v1/roam/plugins/toggle",
                rpc_kind::CMD_ROAM_PLUGIN_TOGGLE,
            ),
            (
                "POST",
                "/api/v1/roam/plugins/apply",
                rpc_kind::CMD_ROAM_PLUGIN_APPLY,
            ),
            ("POST", "/api/v1/roam/docs", rpc_kind::CMD_ROAM_DOCS_READ),
            (
                "POST",
                "/api/v1/roam/places/move",
                rpc_kind::CMD_ROAM_PLACE_MOVE,
            ),
            (
                "POST",
                "/api/v1/roam/places/archive",
                rpc_kind::CMD_ROAM_PLACE_ARCHIVE,
            ),
        ];
        for (method, path, expected_cmd) in cases {
            let mapped = route_rest(&make_req(method, path, Vec::new()));
            assert_eq!(
                mapped.map(|(cmd, _)| cmd),
                Some(expected_cmd),
                "{method} {path}"
            );
        }
        let mut cfg = GatewayConfig::loopback(PathBuf::from("/tmp/unused"));
        assert!(is_allowed_roam_host("localhost:7840", &cfg));
        assert!(is_allowed_roam_host("127.0.0.1:7840", &cfg));
        assert!(!is_allowed_roam_host("evil.example:7840", &cfg));
        cfg.allowed_origin = Some("https://roam.sharbh.example".to_owned());
        assert!(is_allowed_roam_host("roam.sharbh.example", &cfg));
    }

    #[test]
    fn is_allowed_roam_host_rejects_malformed_ports_wildcard_and_spoofed_origin() {
        let mut cfg = GatewayConfig::loopback(PathBuf::from("/tmp/unused"));
        for ok in [
            "localhost",
            "localhost:7840",
            "127.0.0.1:7840",
            "[::1]",
            "[::1]:7840",
        ] {
            assert!(is_allowed_roam_host(ok, &cfg), "expected allow for {ok:?}");
        }
        for bad in [
            "localhost:",
            "localhost:0",
            "localhost:99999",
            "::1",
            "::1:7840",
            "localhost\u{202E}:7840",
            "evil.com@localhost",
            "localhost/path",
            "attacker.example.com",
        ] {
            assert!(
                !is_allowed_roam_host(bad, &cfg),
                "expected reject for {bad:?}"
            );
        }
        cfg.listen_addr = "0.0.0.0:7840".to_owned();
        assert!(!is_allowed_roam_host("0.0.0.0:7840", &cfg));
        cfg.listen_addr = "[::]:7840".to_owned();
        assert!(!is_allowed_roam_host("[::]:7840", &cfg));
        cfg.allowed_origin = Some("https://app.example.com:8443".to_owned());
        assert!(is_allowed_roam_host("app.example.com:8443", &cfg));
        assert!(!is_allowed_roam_host("app.example.com:9999", &cfg));
        assert!(!is_allowed_roam_host("app.example.com", &cfg));
        cfg.allowed_origin = Some("https://evil.com@app.example.com:8443".to_owned());
        assert!(!is_allowed_roam_host("app.example.com:8443", &cfg));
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
            ("POST", "/api/v1/browser/resize", CMD_BROWSER_RESIZE),
            ("POST", "/api/v1/browser/input", CMD_BROWSER_INPUT),
            ("POST", "/api/v1/browser/history", CMD_BROWSER_HISTORY),
            ("POST", "/api/v1/browser/close", CMD_BROWSER_CLOSE),
            ("POST", "/api/v1/media/preview", CMD_MEDIA_RENDER_PREVIEW),
            ("POST", "/api/v1/design/overlay", CMD_DESIGN_OVERLAY_STATE),
            (
                "POST",
                "/api/v1/design/sourcemap",
                CMD_DESIGN_SOURCEMAP_RESOLVE,
            ),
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
                "/api/v1/daemon/delta/record",
                srx_proto::CMD_DELTA_RECORD_OP,
            ),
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
            (
                "GET",
                "/api/v1/daemon/collab/cursors",
                srx_proto::CMD_COLLAB_PEER_CURSORS,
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

        let state = Mutex::new(P256ReplayState::default());
        let pins = scratch_pins(line!());
        let pending = BTreeSet::from(["a-1".to_owned(), "a-2".to_owned()]);

        // Missing biometric verification must fail on allow.
        let sig_bio = sign(&kp, "a-1", true, "n-bio").map_err(|_| "sign failed")?;
        assert!(
            verify_p256_approval_with_state(
                &state,
                &pins,
                &ApprovalDecideSignedReq {
                    approval_id: "a-1".to_owned(),
                    allow: true,
                    actor: "ios".to_owned(),
                    device_id: device_id.clone(),
                    nonce: "n-bio".to_owned(),
                    key_alg: "p256".to_owned(),
                    pubkey_hex: pk_hex.clone(),
                    signature_hex: sig_bio,
                    biometric_verified: false,
                },
                &pending,
            )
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
        assert!(verify_p256_approval_with_state(&state, &pins, &ok_req, &pending).is_ok());

        // Replay of the same nonce must fail.
        assert!(matches!(
            verify_p256_approval_with_state(&state, &pins, &ok_req, &pending),
            Err(P256VerifyError::Replayed(_))
        ));

        // Different P-256 key claiming the same device_id must fail.
        let sig_spoof = sign(&kp_other, "a-2", true, "n-spoof").map_err(|_| "sign failed")?;
        assert!(
            verify_p256_approval_with_state(
                &state,
                &pins,
                &ApprovalDecideSignedReq {
                    approval_id: "a-2".to_owned(),
                    allow: true,
                    actor: "ios".to_owned(),
                    device_id,
                    nonce: "n-spoof".to_owned(),
                    key_alg: "p256".to_owned(),
                    pubkey_hex: other_pk_hex,
                    signature_hex: sig_spoof,
                    biometric_verified: true,
                },
                &pending,
            )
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

        let state = Mutex::new(P256ReplayState::default());
        let pins = scratch_pins(line!());
        let pending = BTreeSet::from(["a1".to_owned()]);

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
                verify_p256_approval_with_state(
                    &state,
                    &pins,
                    &ApprovalDecideSignedReq {
                        approval_id: aid.to_owned(),
                        allow: true,
                        actor: "ios".to_owned(),
                        device_id: dev.to_owned(),
                        nonce: nonce.to_owned(),
                        key_alg: "p256".to_owned(),
                        pubkey_hex: pk_a_hex.clone(),
                        signature_hex: sig,
                        biometric_verified: true,
                    },
                    &pending,
                )
                .is_err(),
                "expected rejection for ({aid:?}, {dev:?}, {nonce:?})"
            );
        }

        // Oversize pubkey_hex and signature_hex must fail before decoding.
        assert!(
            verify_p256_approval_with_state(
                &state,
                &pins,
                &ApprovalDecideSignedReq {
                    approval_id: "a1".to_owned(),
                    allow: true,
                    actor: "ios".to_owned(),
                    device_id: dev_a.clone(),
                    nonce: "n-ov-pk".to_owned(),
                    key_alg: "p256".to_owned(),
                    pubkey_hex: "04".repeat(100),
                    signature_hex: "00".repeat(32),
                    biometric_verified: true,
                },
                &pending,
            )
            .is_err()
        );
        assert!(
            verify_p256_approval_with_state(
                &state,
                &pins,
                &ApprovalDecideSignedReq {
                    approval_id: "a1".to_owned(),
                    allow: true,
                    actor: "ios".to_owned(),
                    device_id: dev_a.clone(),
                    nonce: "n-ov-sig".to_owned(),
                    key_alg: "p256".to_owned(),
                    pubkey_hex: pk_a_hex.clone(),
                    signature_hex: "aa".repeat(MAX_P256_SIG_HEX_BYTES + 2),
                    biometric_verified: true,
                },
                &pending,
            )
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
        assert!(verify_p256_approval_with_state(&state, &pins, &req_a, &pending).is_ok());
        assert!(verify_p256_approval_with_state(&state, &pins, &req_b, &pending).is_ok());
        assert!(matches!(
            verify_p256_approval_with_state(&state, &pins, &req_a, &pending),
            Err(P256VerifyError::Replayed(_))
        ));
        assert!(matches!(
            verify_p256_approval_with_state(&state, &pins, &req_b, &pending),
            Err(P256VerifyError::Replayed(_))
        ));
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
    fn route_rest_and_kiosk_guards_cover_host_discovery() {
        let status_req = route_rest(&make_req(
            "GET",
            "/api/v1/host-discovery/status",
            Vec::new(),
        ));
        assert_eq!(
            status_req.as_ref().map(|(c, _)| *c),
            Some(srx_proto::CMD_HOST_DISCOVERY_STATUS)
        );
        let status_body: Option<srx_proto::HostDiscoveryStatusReq> =
            status_req.and_then(|(_, b)| serde_json::from_slice(&b).ok());
        assert_eq!(status_body.as_ref().map(|r| r.force_refresh), Some(false));
        assert_eq!(
            status_body.as_ref().and_then(|r| r.surface_kind.as_deref()),
            Some("relay")
        );

        let rescan_req = route_rest(&make_req(
            "POST",
            "/api/v1/host-discovery/rescan",
            Vec::new(),
        ));
        assert_eq!(
            rescan_req.as_ref().map(|(c, _)| *c),
            Some(srx_proto::CMD_HOST_DISCOVERY_STATUS)
        );
        let rescan_body: Option<srx_proto::HostDiscoveryStatusReq> =
            rescan_req.and_then(|(_, b)| serde_json::from_slice(&b).ok());
        assert_eq!(rescan_body.as_ref().map(|r| r.force_refresh), Some(true));

        let explain_req = route_rest(&make_req(
            "POST",
            "/api/v1/config/explain",
            br#"{"keys":["path"]}"#.to_vec(),
        ));
        assert_eq!(
            explain_req.map(|(c, _)| c),
            Some(srx_proto::CMD_CONFIG_EXPLAIN)
        );

        let usage_req = route_rest(&make_req("GET", "/api/v1/host-discovery/usage", Vec::new()));
        assert_eq!(
            usage_req.as_ref().map(|(c, _)| *c),
            Some(srx_proto::CMD_HOST_USAGE_ROLLUP)
        );
        let usage_body: Option<srx_proto::HostUsageRollupReq> =
            usage_req.and_then(|(_, b)| serde_json::from_slice(&b).ok());
        assert_eq!(usage_body.as_ref().map(|r| r.force_rescan), Some(false));
        assert_eq!(
            usage_body.as_ref().and_then(|r| r.surface_kind.as_deref()),
            Some("relay")
        );

        let usage_rescan = route_rest(&make_req(
            "POST",
            "/api/v1/host-discovery/usage/rescan",
            Vec::new(),
        ));
        assert_eq!(
            usage_rescan.as_ref().map(|(c, _)| *c),
            Some(srx_proto::CMD_HOST_USAGE_ROLLUP)
        );
        let usage_rescan_body: Option<srx_proto::HostUsageRollupReq> =
            usage_rescan.and_then(|(_, b)| serde_json::from_slice(&b).ok());
        assert_eq!(
            usage_rescan_body.as_ref().map(|r| r.force_rescan),
            Some(true)
        );

        for blocked in [
            "/api/v1/host-discovery",
            "/api/v1/host-discovery/status",
            "/api/v1/host-discovery//status",
            "/api/v1/host-discovery/usage",
            "/api/v1/host-discovery/usage/rescan",
            "/API/V1/HOST-DISCOVERY/STATUS",
            "/api/v1/config/explain",
            "/api/v1/config//explain",
        ] {
            assert!(
                is_kiosk_forbidden_get(blocked),
                "expected kiosk GET forbidden for {blocked}"
            );
        }
        assert!(!is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/host-discovery/rescan",
            b"{}".to_vec()
        )));
        assert!(!is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/host-discovery/usage/rescan",
            b"{}".to_vec()
        )));
        assert!(!is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/config/explain",
            b"{}".to_vec()
        )));

        let oversized = srx_proto::ConfigExplainReq {
            keys: (0..65).map(|i| format!("k{i}")).collect(),
        };
        assert!(oversized.validate_bounds().is_err());
    }

    #[test]
    fn route_rest_and_kiosk_guard_cover_orca_runs_tasks_workers_and_gates() {
        let with_run = |method: &str, path: &str, run_id: &str| {
            let mut r = make_req(method, path, Vec::new());
            r.query.insert("run_id".to_owned(), run_id.to_owned());
            r
        };
        for (method, path, expected_cmd) in [
            ("GET", "/api/v1/runs", CMD_RUN_LIST),
            ("POST", "/api/v1/runs", CMD_RUN_CREATE),
            ("POST", "/api/v1/runs/update", CMD_RUN_UPDATE),
            ("POST", "/api/v1/workers/start", CMD_WORKER_START),
            ("POST", "/api/v1/workers/done", CMD_WORKER_DONE),
            ("POST", "/api/v1/inbox/send", CMD_MAILBOX_SEND),
            ("POST", "/api/v1/inbox/check", CMD_MAILBOX_CHECK),
        ] {
            let mapped = route_rest(&make_req(method, path, Vec::new()));
            assert_eq!(
                mapped.map(|(c, _)| c),
                Some(expected_cmd),
                "{method} {path}"
            );
        }
        for (path, expected_cmd) in [
            ("/api/v1/tasks", CMD_TASK_LIST),
            ("/api/v1/workers", CMD_WORKER_LIST),
            ("/api/v1/gates", CMD_GATE_LIST),
        ] {
            let mapped = route_rest(&with_run("GET", path, "r1"));
            assert_eq!(mapped.map(|(c, _)| c), Some(expected_cmd), "GET {path}");
            assert!(route_rest(&make_req("GET", path, Vec::new())).is_none());
            assert!(route_rest(&with_run("GET", path, "")).is_none());
            assert!(route_rest(&with_run("GET", path, "   ")).is_none());
        }
        for denied in [
            "/api/v1/runs",
            "/api/v1/runs/update",
            "/api/v1/tasks/update",
            "/api/v1/workers/start",
            "/api/v1/workers/done",
            "/api/v1/gates/resolve",
        ] {
            assert!(
                !is_kiosk_readonly_post(&make_req("POST", denied, b"{}".to_vec())),
                "kiosk must deny {denied}"
            );
        }
        assert!(!is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/inbox/check",
            br#"{"run_id":"r1","recipient":"@all","mark_read":true}"#.to_vec(),
        )));
        assert!(is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/inbox/check",
            br#"{"run_id":"r1","recipient":"@all","mark_read":false}"#.to_vec(),
        )));
    }

    #[test]
    fn orca_post_body_validation_rejects_invalid_run_task_worker_and_inbox_payloads() {
        for status in ["active", "stopped", "completed"] {
            let body = format!(r#"{{"run_id":"r1","status":"{status}"}}"#);
            assert!(validate_orca_post_body("/api/v1/runs/update", body.as_bytes()).is_ok());
        }
        for bad in [
            r#"{"run_id":"   ","status":"active"}"#,
            r#"{"run_id":"r1","status":"bogus"}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/runs/update", bad.as_bytes()).is_err());
        }

        for status in ["pending", "ready", "completed", "failed", "blocked"] {
            let body = format!(r#"{{"task_id":"t1","status":"{status}","note":null}}"#);
            assert!(validate_orca_post_body("/api/v1/tasks/update", body.as_bytes()).is_ok());
        }
        for bad in [
            r#"{"task_id":"","status":"completed","note":null}"#,
            r#"{"task_id":"t1","status":"dispatched","note":null}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/tasks/update", bad.as_bytes()).is_err());
        }

        for outcome in ["completed", "failed", "blocked"] {
            let body = format!(
                r#"{{"task_id":"t1","dispatch_id":"d1","outcome":"{outcome}","summary":"ok"}}"#
            );
            assert!(validate_orca_post_body("/api/v1/workers/done", body.as_bytes()).is_ok());
        }
        for bad in [
            r#"{"task_id":"   ","dispatch_id":"d1","outcome":"completed","summary":""}"#,
            r#"{"task_id":"t1","dispatch_id":"","outcome":"completed","summary":""}"#,
            r#"{"task_id":"t1","dispatch_id":"d1","outcome":"pending","summary":""}"#,
            r#"{"task_id":"t1","dispatch_id":"d1","outcome":"ready","summary":""}"#,
            r#"{"task_id":"t1","dispatch_id":"d1","outcome":"dispatched","summary":""}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/workers/done", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body(
                "/api/v1/inbox/check",
                br#"{"run_id":"r1","recipient":"@all","mark_read":false}"#,
            )
            .is_ok()
        );
        for bad in [
            r#"{"run_id":"  ","recipient":"@all","mark_read":false}"#,
            r#"{"run_id":"r1","recipient":"   ","mark_read":false}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/inbox/check", bad.as_bytes()).is_err());
        }

        // Remaining 6 Orca POST routes: valid + invalid (blank/malformed).
        assert!(
            validate_orca_post_body(
                "/api/v1/runs",
                br#"{"name":"r1","worktree_id":null,"max_depth":2}"#,
            )
            .is_ok()
        );
        for bad in [
            r#"{"name":"   ","worktree_id":null,"max_depth":2}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/runs", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body(
                "/api/v1/tasks",
                br#"{"run_id":"r1","title":"t1","spec":"","depends_on":[]}"#,
            )
            .is_ok()
        );
        for bad in [
            r#"{"run_id":" ","title":"t1","spec":"","depends_on":[]}"#,
            r#"{"run_id":"r1","title":"  ","spec":"","depends_on":[]}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/tasks", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body(
                "/api/v1/workers/start",
                br#"{"run_id":"r1","task_id":"t1","worktree_id":null,"agent":"claude","command":[],"parent_depth":0}"#,
            )
            .is_ok()
        );
        for bad in [
            r#"{"run_id":"","task_id":"t1","worktree_id":null,"agent":"claude","command":[],"parent_depth":0}"#,
            r#"{"run_id":"r1","task_id":" ","worktree_id":null,"agent":"claude","command":[],"parent_depth":0}"#,
            r#"{"run_id":"r1","task_id":"t1","worktree_id":null,"agent":" ","command":[],"parent_depth":0}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/workers/start", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body(
                "/api/v1/inbox/send",
                br#"{"run_id":"r1","sender":"op","recipient":"@all","body":"hi"}"#,
            )
            .is_ok()
        );
        for bad in [
            r#"{"run_id":" ","sender":"op","recipient":"@all","body":"hi"}"#,
            r#"{"run_id":"r1","sender":" ","recipient":"@all","body":"hi"}"#,
            r#"{"run_id":"r1","sender":"op","recipient":" ","body":"hi"}"#,
            r#"{"run_id":"r1","sender":"op","recipient":"@all","body":" "}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/inbox/send", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body(
                "/api/v1/gates",
                br#"{"run_id":"r1","task_id":null,"question":"ship?","options":["approve"]}"#,
            )
            .is_ok()
        );
        for bad in [
            r#"{"run_id":" ","task_id":null,"question":"ship?","options":[]}"#,
            r#"{"run_id":"r1","task_id":null,"question":"  ","options":[]}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/gates", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body(
                "/api/v1/gates/resolve",
                br#"{"gate_id":"g1","actor":"op","decision":"approve","note":null}"#,
            )
            .is_ok()
        );
        for bad in [
            r#"{"gate_id":" ","actor":"op","decision":"approve","note":null}"#,
            r#"{"gate_id":"g1","actor":" ","decision":"approve","note":null}"#,
            r#"{"gate_id":"g1","actor":"op","decision":" ","note":null}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/gates/resolve", bad.as_bytes()).is_err());
        }

        // Worktree JSON POST routes: valid + invalid (blank/malformed).
        assert!(
            validate_orca_post_body(
                "/api/v1/worktrees",
                br#"{"slug":"wt-1","branch":null,"base_ref":null,"cow_seed":false}"#,
            )
            .is_ok()
        );
        for bad in [
            r#"{"slug":"   ","branch":null,"base_ref":null,"cow_seed":false}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/worktrees", bad.as_bytes()).is_err());
        }

        assert!(validate_orca_post_body("/api/v1/worktrees/status", br#"{"id":"wt-1"}"#).is_ok());
        for bad in [r#"{"id":"  "}"#, "not-json"] {
            assert!(validate_orca_post_body("/api/v1/worktrees/status", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body(
                "/api/v1/worktrees/card",
                br#"{"id":"wt-1","card_state":"in-progress"}"#,
            )
            .is_ok()
        );
        for bad in [
            r#"{"id":"  ","card_state":"in-progress"}"#,
            r#"{"id":"wt-1","card_state":"bogus"}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/worktrees/card", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body(
                "/api/v1/worktrees/remove",
                br#"{"id":"wt-1","force":false}"#
            )
            .is_ok()
        );
        for bad in [r#"{"id":"  ","force":false}"#, "not-json"] {
            assert!(validate_orca_post_body("/api/v1/worktrees/remove", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body("/api/v1/worktrees/diff", br#"{"id":"wt-1","cached":false}"#)
                .is_ok()
        );
        for bad in [r#"{"id":"  ","cached":false}"#, "not-json"] {
            assert!(validate_orca_post_body("/api/v1/worktrees/diff", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body(
                "/api/v1/worktrees/commit",
                br#"{"worktree_id":"wt-1","message":"feat: test","stage_all":false}"#,
            )
            .is_ok()
        );
        for bad in [
            r#"{"worktree_id":"  ","message":"feat: test","stage_all":false}"#,
            r#"{"worktree_id":"wt-1","message":"   ","stage_all":false}"#,
            "not-json",
        ] {
            assert!(validate_orca_post_body("/api/v1/worktrees/commit", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body("/api/v1/worktrees/push", br#"{"worktree_id":"wt-1"}"#).is_ok()
        );
        for bad in [r#"{"worktree_id":"  "}"#, "not-json"] {
            assert!(validate_orca_post_body("/api/v1/worktrees/push", bad.as_bytes()).is_err());
        }

        assert!(
            validate_orca_post_body("/api/v1/worktrees/pr-draft", br#"{"worktree_id":"wt-1"}"#)
                .is_ok()
        );
        for bad in [r#"{"worktree_id":"  "}"#, "not-json"] {
            assert!(validate_orca_post_body("/api/v1/worktrees/pr-draft", bad.as_bytes()).is_err());
        }

        assert!(validate_orca_post_body("/api/v1/status", b"").is_ok());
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

    #[test]
    fn kiosk_readonly_post_allows_only_unread_inbox_check() {
        assert!(is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/inbox/check",
            br#"{"run_id":"r1","recipient":"@all","mark_read":false}"#.to_vec(),
        )));
        assert!(!is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/inbox/check",
            br#"{"run_id":"r1","recipient":"@all","mark_read":true}"#.to_vec(),
        )));
        assert!(!is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/inbox/check",
            br#"{"run_id":"r1","recipient":"@all"}"#.to_vec(),
        )));
        assert!(!is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/inbox/check",
            br#"{"run_id":"r1","recipient":"@all","mark_read":false,"extra":1}"#.to_vec(),
        )));
        assert!(!is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/inbox/check",
            b"not-json".to_vec(),
        )));
        assert!(!is_kiosk_readonly_post(&make_req(
            "GET",
            "/api/v1/inbox/check",
            br#"{"run_id":"r1","recipient":"@all","mark_read":false}"#.to_vec(),
        )));
        for forbidden_path in [
            "/api/v1/inbox/send",
            "/api/v1/workers/start",
            "/api/v1/workers/done",
            "/api/v1/worktrees",
            "/api/v1/gates",
        ] {
            assert!(
                !is_kiosk_readonly_post(&make_req(
                    "POST",
                    forbidden_path,
                    br#"{"run_id":"r1","recipient":"@all","mark_read":false}"#.to_vec(),
                )),
                "must reject {forbidden_path}"
            );
        }
    }

    #[test]
    fn kiosk_readonly_post_allows_roam_reads_and_blocks_roam_mutations() {
        for (path, body) in [
            ("/api/v1/roam/steps", br#"{"session_id":"default"}"#.as_slice()),
            (
                "/api/v1/roam/session-info",
                br#"{"session_id":"default"}"#.as_slice(),
            ),
            ("/api/v1/roam/docs", br#"{}"#.as_slice()),
            ("/api/v1/roam/search", br#"{"query":"hi"}"#.as_slice()),
            ("/api/v1/roam/places/list", br#"{}"#.as_slice()),
            (
                "/api/v1/roam/presence",
                br#"{"session_id":"default","member":null}"#.as_slice(),
            ),
            (
                "/api/v1/roam/canvas",
                br#"{"place_id":"global","author_id":"tv","action":"list","tool":0,"payload_json":"","is_tv_kiosk":true}"#.as_slice(),
            ),
        ] {
            assert!(
                is_kiosk_readonly_post(&make_req("POST", path, body.to_vec())),
                "must allow read-only {path}"
            );
        }
        for (path, body) in [
            (
                "/api/v1/roam/presence",
                br#"{"session_id":"default","member":{"principal_id":"u1","display_name":"U","is_agent":false,"role":2,"last_seen_ns":0}}"#.as_slice(),
            ),
            (
                "/api/v1/roam/canvas",
                br#"{"place_id":"global","author_id":"tv","action":"append","tool":0,"payload_json":"{}","is_tv_kiosk":true}"#.as_slice(),
            ),
            (
                "/api/v1/roam/canvas",
                br#"{"place_id":"global","author_id":"tv","action":"undo","tool":0,"payload_json":"","is_tv_kiosk":true}"#.as_slice(),
            ),
            ("/api/v1/roam/docs", b"not-json".as_slice()),
            ("/api/v1/roam/search", b"not-json".as_slice()),
            ("/api/v1/roam/places", br#"{}"#.as_slice()),
            ("/api/v1/roam/places/move", br#"{}"#.as_slice()),
            ("/api/v1/roam/places/archive", br#"{}"#.as_slice()),
            ("/api/v1/roam/things", br#"{}"#.as_slice()),
            ("/api/v1/roam/roles", br#"{}"#.as_slice()),
            ("/api/v1/roam/invites", br#"{}"#.as_slice()),
            ("/api/v1/roam/invites/revoke", br#"{}"#.as_slice()),
            ("/api/v1/roam/invites/redeem", br#"{}"#.as_slice()),
            ("/api/v1/roam/read-mark", br#"{}"#.as_slice()),
            ("/api/v1/roam/inbox/respond", br#"{}"#.as_slice()),
            ("/api/v1/roam/handoff", br#"{}"#.as_slice()),
            ("/api/v1/roam/onboarding", br#"{}"#.as_slice()),
            ("/api/v1/roam/plugins/toggle", br#"{}"#.as_slice()),
            ("/api/v1/roam/plugins/apply", br#"{}"#.as_slice()),
        ] {
            assert!(
                !is_kiosk_readonly_post(&make_req("POST", path, body.to_vec())),
                "must reject {path}"
            );
        }
        assert!(is_kiosk_readonly_post(&make_req(
            "POST",
            "/api/v1/roam/canvas",
            br#"{"place_id":"global","author_id":"tv","action":" list ","tool":0,"payload_json":"","is_tv_kiosk":true}"#.to_vec(),
        )));
        assert!(is_kiosk_forbidden_get("/api/v1/roam/invites"));
        assert!(is_kiosk_forbidden_get("//API/V1/ROAM/INVITES/"));
        assert!(validate_roam_invite_redeem_body(
            br#"{"place_id":"global","principal_id":"alice","principal_kind":"person","role":2,"invite_slug":"r-abc","is_tv_kiosk":false}"#
        ).is_ok());
        assert!(validate_roam_invite_redeem_body(
            br#"{"place_id":"global","principal_id":"alice","principal_kind":"person","role":2,"is_tv_kiosk":false}"#
        ).is_err());
        assert!(validate_roam_invite_redeem_body(
            br#"{"place_id":"global","principal_id":"  ","principal_kind":"person","role":2,"invite_slug":"r-abc","is_tv_kiosk":false}"#
        ).is_err());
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
        assert!(is_kiosk_forbidden_get("/api/v1/identity/devices"));
        assert!(is_kiosk_forbidden_get("/api/v1/identity/federation/list"));
        assert!(is_kiosk_forbidden_get("/api/v1/identity/profiles"));
        assert!(is_kiosk_forbidden_get("/api/v1/identity/mailbox/status"));
        assert!(is_kiosk_forbidden_get("/api/v1/identity"));
        assert!(is_kiosk_forbidden_get("/api/v1/identity/status/"));
        assert!(is_kiosk_forbidden_get("//api/v1/identity/devices"));
        assert!(is_kiosk_forbidden_get("/API/V1/IDENTITY/devices"));
        assert!(is_kiosk_forbidden_get("/api/v1/identity/./devices"));
        assert!(is_kiosk_forbidden_get("/api/v1/identity/%64evices"));
        assert!(!is_kiosk_forbidden_get("/api/v1/identity/status"));
        assert!(!is_kiosk_forbidden_get("/api/v1/status"));

        let status = srx_proto::IdStatusResp {
            active: true,
            srx_id: Some("srx:id:1122334455667788".to_owned()),
            egress_tier: srx_proto::EgressTier::LanVpnMesh,
            device_count: 2,
            revoked_count: 0,
            vault_epochs: vec![
                srx_proto::VaultEpochSummary {
                    vault_id: srx_proto::VaultId::AppearanceWallboard,
                    current_epoch: 1,
                    envelope_ver: 1,
                },
                srx_proto::VaultEpochSummary {
                    vault_id: srx_proto::VaultId::Workspace,
                    current_epoch: 2,
                    envelope_ver: 1,
                },
                srx_proto::VaultEpochSummary {
                    vault_id: srx_proto::VaultId::Secrets,
                    current_epoch: 3,
                    envelope_ver: 2,
                },
            ],
        };
        let raw_status = serde_json::to_vec(&status).unwrap_or_else(|e| panic!("ser: {e}"));
        let filtered_raw = filter_kiosk_identity_status(&raw_status)
            .unwrap_or_else(|| panic!("expected filtered status"));
        let filtered: srx_proto::IdStatusResp =
            serde_json::from_slice(&filtered_raw).unwrap_or_else(|e| panic!("de: {e}"));
        assert_eq!(filtered.vault_epochs.len(), 1);
        assert_eq!(
            filtered.vault_epochs[0].vault_id,
            srx_proto::VaultId::AppearanceWallboard
        );
        assert!(filter_kiosk_identity_status(b"not-json").is_none());
        let oversized_status = vec![b' '; MAX_IDENTITY_BODY_BYTES + 1];
        assert!(filter_kiosk_identity_status(&oversized_status).is_none());
        for bad_id in ["srx-rk1-leak", "srx-pqc-sk1:leak", "srx1\u{202E}bad"] {
            let bad_status = srx_proto::IdStatusResp {
                srx_id: Some(bad_id.to_owned()),
                ..status.clone()
            };
            let bad_bytes = serde_json::to_vec(&bad_status).unwrap_or_else(|e| panic!("ser: {e}"));
            assert!(
                filter_kiosk_identity_status(&bad_bytes).is_none(),
                "expected rejection for kiosk srx_id {bad_id:?}"
            );
        }

        assert_eq!(
            sanitize_gateway_error(&format!(
                "invalid signed approval payload: {}",
                r"expected value at S\u{200b}RX-RK1-secret"
            )),
            "redacted internal error"
        );

        assert_eq!(
            sanitize_gateway_error("normal daemon error"),
            "normal daemon error"
        );
        assert_eq!(
            sanitize_gateway_error("leaked sRx-Rk1-SECRET"),
            "redacted internal error"
        );
        assert_eq!(
            sanitize_gateway_error(&format!("{}srx-rk1-tail", "x".repeat(260))),
            "redacted internal error"
        );
        assert_eq!(
            sanitize_gateway_error("split srx-\u{200B}rk1-secret"),
            "redacted internal error"
        );
        assert_eq!(
            sanitize_gateway_error("leaked srx-pqc-sk1:xyz"),
            "redacted internal error"
        );
        assert_eq!(
            sanitize_gateway_error(r"invalid S\u{200b}RX-RK1-secret"),
            "redacted internal error"
        );
        assert_eq!(
            sanitize_gateway_error(r"invalid s\u{3164}rx-pqc-wrap1:abc"),
            "redacted internal error"
        );
        assert!(has_unsafe_gateway_char('\u{3164}'));
        assert!(has_unsafe_gateway_char('\u{E0001}'));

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
        assert!(is_valid_sse_v2_topic(
            srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC
        ));
        assert!(is_kiosk_blocked_sse_topic(
            srx_proto::HOST_DISCOVERY_EVENT_TOPIC
        ));
        assert!(is_kiosk_blocked_sse_topic(
            srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC
        ));
        assert!(!is_kiosk_blocked_sse_topic("approval"));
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

    #[cfg(unix)]
    #[tokio::test]
    async fn sse_v2_delivers_usage_rollup_to_operator_and_drops_for_kiosk() {
        use srx_proto::ipc::{KIND_SERVER_HELLO, read_wire_frame, write_wire_frame};
        use srx_proto::{ProtoVersion, RpcEnvelope, StreamSeqTracker};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = std::env::temp_dir().join(format!("srx-gw-sse-rollup-{nanos}"));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700));
        let sock = tmp.join("client.sock");
        let mock_listener = StdUnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));
        let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let pair_srv = std::thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = mock_listener.accept() else {
                    break;
                };
                if stop_srv.load(Ordering::Acquire) {
                    break;
                }
                let mut recv_seq = StreamSeqTracker::new();
                if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                    continue;
                }
                let sh = srx_proto::ServerHello {
                    negotiated: ProtoVersion::CURRENT,
                    daemon_nonce: [0x42; 32],
                    requires_reconnect_mac: false,
                    session_caps: 0,
                };
                let sh_env = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: KIND_SERVER_HELLO,
                    body_bytes: postcard::to_allocvec(&sh).unwrap_or_default(),
                    ext_bytes: Vec::new(),
                };
                let _ = write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    srx_proto::FrameFlags::empty(),
                    0,
                    &sh_env,
                    true,
                );
                let _ = read_wire_frame(&mut stream, true, &mut recv_seq);
                if let Ok((_, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                    let far_future = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
                        .unwrap_or(0)
                        .saturating_add(60_000_000_000);
                    let pairs = serde_json::json!([{
                        "id": "p-kiosk",
                        "surface": "tv_kiosk",
                        "ticket_code": "kiosk-ticket",
                        "revoked": false,
                        "approved": true,
                        "created_ns": 1,
                        "expires_ns": far_future
                    }]);
                    let resp = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: env.kind,
                        body_bytes: serde_json::to_vec(&pairs).unwrap_or_default(),
                        ext_bytes: Vec::new(),
                    };
                    let _ = write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        srx_proto::FrameFlags::empty(),
                        1,
                        &resp,
                        false,
                    );
                }
            }
        });

        let broker = Arc::new(DaemonEventBroker::new());
        broker.publish(DaemonEventFrame {
            seq: 1,
            topic: srx_proto::HOST_DISCOVERY_EVENT_TOPIC.to_owned(),
            payload_json: r#"{"discovery_epoch":2,"probe_stage":"FullReady"}"#.to_owned(),
        });
        broker.publish(DaemonEventFrame {
            seq: 2,
            topic: srx_proto::HOST_USAGE_ROLLUP_EVENT_TOPIC.to_owned(),
            payload_json:
                r#"{"enabled":true,"rollup_epoch":4,"files_tracked":2,"provider_count":2}"#
                    .to_owned(),
        });
        broker.publish(DaemonEventFrame {
            seq: 3,
            topic: "approval".to_owned(),
            payload_json: r#"{"id":"ap-1"}"#.to_owned(),
        });

        let mut cfg = GatewayConfig::loopback(tmp.clone());
        cfg.bearer_token = Some("admin-token".to_owned());
        let cfg = Arc::new(cfg);

        let read_stream = |token: &'static str,
                           br: Arc<DaemonEventBroker>,
                           c: Arc<GatewayConfig>| async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap_or_else(|e| panic!("bind: {e}"));
            let addr = listener
                .local_addr()
                .unwrap_or_else(|e| panic!("addr: {e}"));
            let sd = Arc::new(Notify::new());
            let sd_srv = Arc::clone(&sd);
            let srv = tokio::spawn(async move {
                let (stream, _) = listener
                    .accept()
                    .await
                    .unwrap_or_else(|e| panic!("acc: {e}"));
                let _ = handle_sse_v2_with_keepalive(
                    stream,
                    c,
                    br,
                    sd_srv,
                    None,
                    Zeroizing::new(token.to_owned()),
                    0,
                    false,
                    Duration::from_millis(50),
                )
                .await;
            });
            let mut client = TcpStream::connect(addr)
                .await
                .unwrap_or_else(|e| panic!("conn: {e}"));
            let mut buf = vec![0u8; 4096];
            let mut out = String::new();
            let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(80), client.read(&mut buf)).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => out.push_str(&String::from_utf8_lossy(&buf[..n])),
                    Ok(Err(_)) => break,
                }
            }
            sd.notify_waiters();
            let _ = srv.await;
            out
        };

        let admin_text = read_stream("admin-token", Arc::clone(&broker), Arc::clone(&cfg)).await;
        assert!(
            admin_text.contains("event: host_usage_rollup.updated"),
            "{admin_text}"
        );
        assert!(
            admin_text.contains("event: host_discovery.updated"),
            "{admin_text}"
        );
        assert!(admin_text.contains("event: approval"), "{admin_text}");

        assert_eq!(
            authorize_token(&cfg, "kiosk-ticket").await,
            Some(AuthPrincipal::ReadOnlyKiosk)
        );
        let kiosk_text = read_stream("kiosk-ticket", Arc::clone(&broker), Arc::clone(&cfg)).await;
        assert!(kiosk_text.contains("event: approval"), "{kiosk_text}");
        assert!(
            !kiosk_text.contains("event: host_usage_rollup.updated"),
            "{kiosk_text}"
        );
        assert!(
            !kiosk_text.contains("event: host_discovery.updated"),
            "{kiosk_text}"
        );

        stop.store(true, Ordering::Release);
        let _ = StdUnixStream::connect(&sock);
        let _ = pair_srv.join();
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

    #[test]
    fn parse_inbound_trace_ext_validates_traceparent_and_x_srx_trace_id() {
        let mut h = BTreeMap::new();
        h.insert(
            "traceparent".to_owned(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned(),
        );
        h.insert(
            "x-srx-trace-id".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        );
        let ext = parse_inbound_trace_ext(&h);
        let entries = srx_proto::decode_ext_tlv(&ext, &[EXT_TAG_TRACE_CTX])
            .unwrap_or_else(|e| panic!("decode tlv: {e}"));
        let tc = TraceContext::from_ext_bytes(&entries[0].value)
            .unwrap_or_else(|| panic!("expected TraceContext"));
        assert_eq!(
            encode_hex_lower(&tc.trace_id.0),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(encode_hex_lower(&tc.span_id.0), "00f067aa0ba902b7");

        let mut h2 = BTreeMap::new();
        h2.insert(
            "x-srx-trace-id".to_owned(),
            "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
        );
        let ext2 = parse_inbound_trace_ext(&h2);
        let entries2 = srx_proto::decode_ext_tlv(&ext2, &[EXT_TAG_TRACE_CTX])
            .unwrap_or_else(|e| panic!("decode tlv2: {e}"));
        let tc2 = TraceContext::from_ext_bytes(&entries2[0].value)
            .unwrap_or_else(|| panic!("expected TraceContext2"));
        assert_eq!(
            encode_hex_lower(&tc2.trace_id.0),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_ne!(tc2.span_id.0, [0u8; 8]);

        for (k, v) in [
            (
                "traceparent",
                "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            ),
            (
                "traceparent",
                "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            ),
            ("x-srx-trace-id", "00000000000000000000000000000000"),
            ("x-srx-trace-id", "4BF92F3577B34DA6A3CE929D0E0E4736"),
            ("x-srx-trace-id", "not-valid-hex"),
        ] {
            let mut bad = BTreeMap::new();
            bad.insert(k.to_owned(), v.to_owned());
            assert!(
                parse_inbound_trace_ext(&bad).is_empty(),
                "expected empty ext for {k}={v}"
            );
        }
        let mut huge = BTreeMap::new();
        huge.insert("traceparent".to_owned(), "0".repeat(200));
        assert!(parse_inbound_trace_ext(&huge).is_empty());
    }

    #[test]
    fn p256_replay_state_enforces_256_cap_lazy_prune_and_rollback()
    -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| "generate pkcs8 failed")?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| "from_pkcs8 failed")?;
        let pk_hex = to_hex(kp.public_key().as_ref());
        let dev = "cap-dev-1".to_owned();
        let state = Mutex::new(P256ReplayState::default());
        let pins = scratch_pins(line!());
        let mut pending = BTreeSet::new();

        let sign_req = |aid: &str, nonce: &str| -> Result<ApprovalDecideSignedReq, &'static str> {
            let msg = format!("srx-approve-v1|{aid}|true|{dev}|{nonce}");
            let sig = kp
                .sign(&rng, msg.as_bytes())
                .map(|s| to_hex(s.as_ref()))
                .map_err(|_| "sign failed")?;
            Ok(ApprovalDecideSignedReq {
                approval_id: aid.to_owned(),
                allow: true,
                actor: "ios".to_owned(),
                device_id: dev.clone(),
                nonce: nonce.to_owned(),
                key_alg: "p256".to_owned(),
                pubkey_hex: pk_hex.clone(),
                signature_hex: sig,
                biometric_verified: true,
            })
        };

        for i in 0..MAX_P256_NONCES_PER_DEVICE {
            let aid = format!("appr-{i}");
            pending.insert(aid.clone());
            let req = sign_req(&aid, &format!("n-{i}"))?;
            verify_p256_approval_with_state(&state, &pins, &req, &pending)
                .map_err(|e| format!("unexpected error at {i}: {e:?}"))?;
        }

        // 257th pending nonce returns CapacityExceeded and increments counter.
        let before = dedup_capacity_refusals_total();
        let overflow_aid = "appr-overflow";
        pending.insert(overflow_aid.to_owned());
        let overflow_req = sign_req(overflow_aid, "n-overflow")?;
        assert!(matches!(
            verify_p256_approval_with_state(&state, &pins, &overflow_req, &pending),
            Err(P256VerifyError::CapacityExceeded(_))
        ));
        assert!(dedup_capacity_refusals_total() > before);

        // Removing one resolved approval lets the 257th succeed via lazy prune.
        pending.remove("appr-0");
        let inserted_key = verify_p256_approval_with_state(&state, &pins, &overflow_req, &pending)
            .map_err(|e| format!("expected lazy prune to free slot: {e:?}"))?;

        // Rollback frees the slot and allows immediate retry after transient 502.
        rollback_p256_nonce(&state, &dev, inserted_key);
        verify_p256_approval_with_state(&state, &pins, &overflow_req, &pending)
            .map_err(|e| format!("expected rollback to allow retry: {e:?}"))?;

        // Pruning inactive devices removes seen_nonces only. The pin stays durable.
        let empty = BTreeSet::new();
        prune_inactive_p256_devices(&state, &empty);
        assert!(
            state
                .lock()
                .map_err(|_| "lock poisoned")?
                .seen_nonces
                .is_empty()
        );
        assert!(matches!(
            pins.pin_or_verify(&dev, &[0x04; 65]),
            Err(PinRejection::Mismatch)
        ));
        Ok(())
    }

    #[test]
    fn route_rest_maps_session_read_v2() {
        let req = make_req(
            "POST",
            "/api/v2/sessions/read",
            br#"{"session_id":"s1","after_seq":0}"#.to_vec(),
        );
        assert_eq!(route_rest(&req).map(|(c, _)| c), Some(CMD_SESSION_READ_V2));
    }

    #[test]
    fn protocol_surface_gateway_routes_map_to_opcodes() {
        let get_req = make_req("GET", "/api/v1/protocols/surface", Vec::new());
        assert_eq!(
            route_rest(&get_req).map(|(c, _)| c),
            Some(srx_proto::CMD_PROTOCOL_SURFACE_GET)
        );
        let ingest_req = make_req("POST", "/api/v1/protocols/ingest", br#"{}"#.to_vec());
        assert_eq!(
            route_rest(&ingest_req).map(|(c, _)| c),
            Some(srx_proto::CMD_PROTOCOL_SURFACE_INGEST)
        );
        let clear_req = make_req(
            "POST",
            "/api/v1/protocols/clear-lsp",
            br#"{"uri":"file:///a.rs"}"#.to_vec(),
        );
        assert_eq!(
            route_rest(&clear_req).map(|(c, _)| c),
            Some(srx_proto::CMD_PROTOCOL_SURFACE_CLEAR_LSP)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protocol_surface_gateway_e2e_and_kiosk_readonly() -> Result<(), RelayError> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::sync::atomic::{AtomicBool, Ordering};

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("sgp{}-{}", std::process::id(), stamp % 100_000));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| RelayError::Io(e.to_string()))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let sock_path = dir.join("client.sock");
        let uds_listener =
            UnixListener::bind(&sock_path).map_err(|e| RelayError::Io(e.to_string()))?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| RelayError::Io(e.to_string()))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let uds_thread = std::thread::spawn(move || -> Result<(), String> {
            let mut state = srx_proto::ProtocolSurfaceState::default();
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = uds_listener.accept() else {
                    break;
                };
                if stop_srv.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut recv_seq = srx_proto::StreamSeqTracker::new();
                if srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                    continue;
                }
                let sh = srx_proto::ServerHello {
                    negotiated: srx_proto::ProtoVersion::CURRENT,
                    daemon_nonce: [0x42; 32],
                    requires_reconnect_mac: false,
                    session_caps: 0,
                };
                let sh_body =
                    postcard::to_allocvec(&sh).map_err(|e| format!("encode ServerHello: {e}"))?;
                let sh_env = srx_proto::RpcEnvelope {
                    proto_version: srx_proto::ProtoVersion::CURRENT,
                    kind: srx_proto::ipc::KIND_SERVER_HELLO,
                    body_bytes: sh_body,
                    ext_bytes: Vec::new(),
                };
                if srx_proto::ipc::write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    srx_proto::FrameFlags::empty(),
                    0,
                    &sh_env,
                    true,
                )
                .is_err()
                {
                    continue;
                }
                if srx_proto::ipc::read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                    continue;
                }
                let Ok((_hdr, req_env)) =
                    srx_proto::ipc::read_wire_frame(&mut stream, false, &mut recv_seq)
                else {
                    continue;
                };
                match req_env.kind {
                    srx_proto::CMD_PROTOCOL_SURFACE_INGEST => {
                        let req: srx_proto::ProtocolSurfaceIngestReq =
                            serde_json::from_slice(&req_env.body_bytes)
                                .map_err(|e| format!("decode ingest: {e}"))?;
                        if let Some(task) = req.a2a_task {
                            state.apply_a2a_task(task);
                        }
                        if let Some(ev) = req.ag_ui_event {
                            state.apply_ag_ui_event(ev);
                        }
                        if let Some(diag) = req.lsp_diag {
                            state.apply_lsp_diag(diag);
                        }
                    }
                    srx_proto::CMD_PROTOCOL_SURFACE_GET => {}
                    srx_proto::CMD_PROTOCOL_SURFACE_CLEAR_LSP => {
                        let req: srx_proto::ProtocolSurfaceClearLspReq =
                            serde_json::from_slice(&req_env.body_bytes)
                                .map_err(|e| format!("decode clear-lsp: {e}"))?;
                        state.clear_lsp_uri(&req.uri);
                    }
                    _ => {
                        let err_env = srx_proto::RpcEnvelope {
                            proto_version: srx_proto::ProtoVersion::CURRENT,
                            kind: req_env.kind,
                            body_bytes: b"unsupported in mock".to_vec(),
                            ext_bytes: Vec::new(),
                        };
                        let _ = srx_proto::ipc::write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            srx_proto::FrameFlags::ERROR,
                            1,
                            &err_env,
                            false,
                        );
                        continue;
                    }
                }
                let resp = srx_proto::ProtocolSurfaceSnapshotResp {
                    state: state.clone(),
                };
                let body = serde_json::to_vec(&resp).map_err(|e| format!("encode resp: {e}"))?;
                let resp_env = srx_proto::RpcEnvelope {
                    proto_version: srx_proto::ProtoVersion::CURRENT,
                    kind: req_env.kind,
                    body_bytes: body,
                    ext_bytes: Vec::new(),
                };
                let _ = srx_proto::ipc::write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    srx_proto::FrameFlags::empty(),
                    1,
                    &resp_env,
                    false,
                );
            }
            Ok(())
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let cfg = GatewayConfig {
            listen_addr: addr.to_string(),
            state_dir: dir.clone(),
            bearer_token: Some("proto-gw-tok".to_owned()),
            allow_lan: false,
            allowed_origin: None,
        };
        let shutdown = Arc::new(Notify::new());
        let shutdown_srv = Arc::clone(&shutdown);
        let gw_task = tokio::spawn(async move {
            let _ = serve_gateway(cfg, listener, shutdown_srv).await;
        });

        let send_http = |method: &str, path: &str, surface: &str, body: &str| {
            let method = method.to_owned();
            let path = path.to_owned();
            let surface = surface.to_owned();
            let body = body.to_owned();
            async move {
                let mut client = TcpStream::connect(addr)
                    .await
                    .map_err(|e| RelayError::Io(e.to_string()))?;
                let req = format!(
                    "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer proto-gw-tok\r\nX-Srx-Surface: {surface}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
                let text = String::from_utf8_lossy(&resp).into_owned();
                let (head, resp_body) = text
                    .split_once("\r\n\r\n")
                    .ok_or_else(|| RelayError::Io("malformed HTTP response".to_owned()))?;
                let status_line = head.lines().next().unwrap_or("").to_owned();
                Ok::<(String, String), RelayError>((status_line, resp_body.to_owned()))
            }
        };

        let ingest_body = serde_json::json!({
            "a2a_task": {
                "id": "gw-\u{202e}1",
                "context_id": "ctx-gw",
                "status": 1,
                "trust_rank": 4,
                "summary": "hello\x1b[31m"
            },
            "lsp_diag": {
                "uri": "file:///gw.rs",
                "line": 0,
                "character": 0,
                "severity": 1,
                "code": "BIDI",
                "message": "bidi"
            }
        })
        .to_string();
        let (st1, b1) = send_http("POST", "/api/v1/protocols/ingest", "ios", &ingest_body).await?;
        assert!(
            st1.starts_with("HTTP/1.1 200"),
            "ingest status={st1} body={b1}"
        );
        let j1: serde_json::Value =
            serde_json::from_str(&b1).map_err(|e| RelayError::Io(e.to_string()))?;
        assert_eq!(j1["state"]["a2a_tasks"][0]["id"].as_str(), Some("gw-1"));
        assert_eq!(j1["state"]["a2a_tasks"][0]["trust_rank"].as_u64(), Some(0));

        let (st2, b2) = send_http("GET", "/api/v1/protocols/surface", "ios", "").await?;
        assert!(
            st2.starts_with("HTTP/1.1 200"),
            "get status={st2} body={b2}"
        );
        let j2: serde_json::Value =
            serde_json::from_str(&b2).map_err(|e| RelayError::Io(e.to_string()))?;
        assert_eq!(j2["state"]["a2a_tasks"].as_array().map(Vec::len), Some(1));
        assert_eq!(j2["state"]["lsp_diags"].as_array().map(Vec::len), Some(1));

        let (st3, b3) = send_http("GET", "/api/v1/protocols/surface", "tv_kiosk", "").await?;
        assert!(
            st3.starts_with("HTTP/1.1 200"),
            "kiosk get status={st3} body={b3}"
        );

        let (st4, _) =
            send_http("POST", "/api/v1/protocols/ingest", "tv_kiosk", &ingest_body).await?;
        assert!(st4.starts_with("HTTP/1.1 403"), "kiosk ingest status={st4}");

        let (st5, _) = send_http(
            "POST",
            "/api/v1/protocols/clear-lsp",
            "tv_kiosk",
            r#"{"uri":"file:///gw.rs"}"#,
        )
        .await?;
        assert!(st5.starts_with("HTTP/1.1 403"), "kiosk clear status={st5}");

        let (st6, b6) = send_http(
            "POST",
            "/api/v1/protocols/clear-lsp",
            "ios",
            r#"{"uri":"file:///gw.rs"}"#,
        )
        .await?;
        assert!(
            st6.starts_with("HTTP/1.1 200"),
            "clear status={st6} body={b6}"
        );
        let j6: serde_json::Value =
            serde_json::from_str(&b6).map_err(|e| RelayError::Io(e.to_string()))?;
        assert_eq!(j6["state"]["lsp_diags"].as_array().map(Vec::len), Some(0));

        shutdown.notify_waiters();
        let _ = gw_task.await;
        stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&sock_path);
        uds_thread
            .join()
            .map_err(|_| RelayError::Io("mock UDS server panicked".to_owned()))?
            .map_err(RelayError::Io)?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sse_fanout_hub_single_encode_ring_cap_isolation_and_slow_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::push::{
            MAX_SSE_RING_BYTES, SseFanoutHub, SseReplayOutcome, relay_slow_consumer_drops_total,
        };

        let mut hub = SseFanoutHub::new(MAX_SSE_HUB_SUBSCRIBER_BYTES);
        let subs: Vec<u64> = (0..32).map(|_| hub.subscribe()).collect();
        let (s1, evicted) = hub.broadcast_event("swarm", br#"{"seq":1}"#);
        assert_eq!(s1, 1);
        assert!(evicted.is_empty());
        assert_eq!(hub.encode_count(), 1);
        for id in &subs {
            assert!(hub.poll(*id)?.is_some());
        }

        // Heartbeat does not advance seq or enter replay ring.
        let (hb_seq, _) = hub.broadcast_event("heartbeat", b"{}");
        assert_eq!(hb_seq, 1);
        assert_eq!(hub.ring_len(), 1);

        // Snapshot advances seq and stores separately from replay ring.
        let (snap_seq, _) = hub.broadcast_event("snapshot", br#"{"ok":true}"#);
        assert_eq!(snap_seq, 2);
        assert_eq!(hub.ring_len(), 1);
        assert!(hub.latest_snapshot().is_some());

        // Drain all subscribers before replay/eviction checks.
        for id in &subs {
            while hub.poll(*id)?.is_some() {}
        }

        // Eviction past 1 MiB ring triggers ResyncRequired and caps ring_bytes <= 1 MiB.
        let big = vec![b'x'; 64 * 1024];
        for _ in 0..20 {
            let _ = hub.broadcast_event("swarm", &big);
            for id in &subs {
                while hub.poll(*id)?.is_some() {}
            }
        }
        assert!(hub.ring_bytes() <= MAX_SSE_RING_BYTES);
        assert!(matches!(
            hub.replay_since(1),
            SseReplayOutcome::ResyncRequired { .. }
        ));
        // Restarted client (ahead of latest_seq) also requires resync.
        assert!(matches!(
            hub.replay_since(hub.latest_seq().saturating_add(10)),
            SseReplayOutcome::ResyncRequired { .. }
        ));

        // Slow consumer exceeding 256 KiB is evicted and increments counter.
        let drops_before = relay_slow_consumer_drops_total();
        let slow = subs[0];
        let mut evicted_slow = false;
        for _ in 0..6 {
            let (_, ev) = hub.broadcast_event("swarm", &big);
            if ev.contains(&slow) {
                evicted_slow = true;
                break;
            }
        }
        assert!(evicted_slow);
        assert!(relay_slow_consumer_drops_total() > drops_before);
        assert!(hub.poll(slow).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn ws_rejects_unknown_protocol_and_media_streams_truncation() -> Result<(), RelayError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let dir = std::env::temp_dir().join(format!("srx-relay-p4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let cfg = GatewayConfig {
            listen_addr: addr.to_string(),
            state_dir: dir.clone(),
            bearer_token: Some("phase4-tok".to_owned()),
            allow_lan: false,
            allowed_origin: None,
        };
        let shutdown = Arc::new(Notify::new());
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        // Unknown ?protocol= returns 400.
        let mut client = TcpStream::connect(addr)
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let ws_key = base64_encode(b"0123456789abcdef");
        let req = format!(
            "GET /api/v1/sessions/ws?id=s1&protocol=bad HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer phase4-tok\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {ws_key}\r\n\r\n"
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
        assert!(text.starts_with("HTTP/1.1 400"), "got: {text}");

        shutdown.notify_waiters();
        let _ = srv.await;

        // Mid-body truncation in stream_file_slices_to_tcp drops stream and increments counter.
        let short_path = dir.join("short.bin");
        std::fs::write(&short_path, vec![0x42u8; 4096])
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let file = std::fs::File::open(&short_path).map_err(|e| RelayError::Io(e.to_string()))?;
        let sink_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let sink_addr = sink_listener
            .local_addr()
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let (tx_stream, _rx_accept) =
            tokio::try_join!(TcpStream::connect(sink_addr), sink_listener.accept())
                .map_err(|e| RelayError::Io(e.to_string()))?;
        let before = relay_midbody_teardowns_total();
        // Claim 128 KiB from a 4 KiB file so second read hits EOF mid-body.
        let res =
            stream_file_slices_to_tcp(tx_stream, file, 0, 128 * 1024, Duration::from_secs(5)).await;
        assert!(res.is_err());
        assert!(relay_midbody_teardowns_total() > before);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn media_streams_4mib_in_64kib_slices_successfully() -> Result<(), RelayError> {
        let dir = std::env::temp_dir().join(format!("srx-relay-4m-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("four_mib.bin");
        let total = 4 * 1024 * 1024usize;
        std::fs::write(&path, vec![0xABu8; total]).map_err(|e| RelayError::Io(e.to_string()))?;
        let file = std::fs::File::open(&path).map_err(|e| RelayError::Io(e.to_string()))?;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let reader = tokio::spawn(async move {
            let (mut sock, _) = listener
                .accept()
                .await
                .map_err(|e| RelayError::Io(e.to_string()))?;
            let mut received = 0usize;
            let mut chunk = vec![0u8; 32 * 1024];
            loop {
                let n = sock
                    .read(&mut chunk)
                    .await
                    .map_err(|e| RelayError::Io(e.to_string()))?;
                if n == 0 {
                    break;
                }
                received += n;
            }
            Ok::<usize, RelayError>(received)
        });

        let tx_stream = TcpStream::connect(addr)
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        stream_file_slices_to_tcp(tx_stream, file, 0, total, HTTP_MEDIA_MAX_DURATION).await?;
        let got = reader.await.map_err(|e| RelayError::Io(e.to_string()))??;
        assert_eq!(got, total);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn svg_semaphore_caps_concurrency_at_eight() {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SVG_VALIDATIONS));
        let mut permits = Vec::new();
        for _ in 0..8 {
            permits.push(
                Arc::clone(&sem)
                    .try_acquire_owned()
                    .unwrap_or_else(|e| panic!("expected permit: {e}")),
            );
        }
        assert!(sem.try_acquire().is_err());
        drop(permits);
        assert!(sem.try_acquire().is_ok());
    }

    #[test]
    fn wave22_gateway_validates_machines_and_auth_provider_fail_closed() {
        assert!(
            validate_gateway_machine_body(
                br#"{"action":"add","label":"meshbox","transport":"iroh","host":"mesh.local"}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_machine_body(
                br#"{"action":"add","label":"relaybox","transport":"relay","host":"relay.local"}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_machine_body(
                br#"{"action":"add","label":"bad","transport":"ssh","host":"-oProxyCommand=id"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_machine_body(
                br#"{"action":"remove","label":"meshbox","transport":"","host":""}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_auth_provider_body(
                br#"{"action":"login","provider_id":"openai","account_label":"work","keyring_ref":"keychain://openai/work"}"#
            )
            .is_ok()
        );
        let secret = "sk-1234567890abcdefghijklmnop";
        let raw_body = format!(
            r#"{{"action":"login","provider_id":"openai","account_label":"bad","keyring_ref":"{secret}"}}"#
        );
        match validate_gateway_auth_provider_body(raw_body.as_bytes()) {
            Err(msg) => assert!(!msg.contains(secret)),
            Ok(()) => panic!("expected raw secret rejection"),
        }
        assert!(
            validate_gateway_auth_provider_body(
                br#"{"action":"login","provider_id":"openai","account_label":"empty","keyring_ref":"keychain://"}"#
            )
            .is_err()
        );
        // Pre-trim control/newline bypasses must fail closed.
        assert!(
            validate_gateway_machine_body(
                br#"{"action":"add","label":"ok\r\n","transport":"ssh","host":"box.local"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_machine_body(
                br#"{"action":"add\n","label":"ok","transport":"ssh","host":"box.local"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_auth_provider_body(
                br#"{"action":"login","provider_id":"openai\r","account_label":"work","keyring_ref":"keychain://openai/work"}"#
            )
            .is_err()
        );
        // SSH user option smuggling and host metacharacters must fail closed.
        assert!(
            validate_gateway_machine_body(
                br#"{"action":"add","label":"ok","transport":"ssh","host":"box.local","user":"-oProxyCommand=id"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_machine_body(
                br#"{"action":"add","label":"ok","transport":"ssh","host":"user@box.local;id"}"#
            )
            .is_err()
        );
        // Secret smuggled behind backend prefix must fail closed without echoing the secret.
        let smuggled_body = format!(
            r#"{{"action":"login","provider_id":"openai","account_label":"work","keyring_ref":"keychain://{secret}"}}"#
        );
        match validate_gateway_auth_provider_body(smuggled_body.as_bytes()) {
            Err(msg) => assert!(!msg.contains(secret)),
            Ok(()) => panic!("expected smuggled secret rejection"),
        }
        // Mutating auth actions require provider_id.
        for action in ["switch", "logout", "remove"] {
            let body = format!(r#"{{"action":"{action}"}}"#);
            assert!(
                validate_gateway_auth_provider_body(body.as_bytes()).is_err(),
                "expected missing provider_id error for {action}"
            );
        }
        // Valid IPv4/bracketed IPv6 and safe username remain accepted.
        assert!(
            validate_gateway_machine_body(
                br#"{"action":"add","label":"v6","transport":"ssh","host":"[::1]","user":"dev_01"}"#
            )
            .is_ok()
        );
    }

    #[test]
    fn wave23_gateway_validates_diff_comments_and_session_mutations_fail_closed() {
        assert!(
            validate_gateway_diff_comment_body(
                br#"{"file_path":"src/lib.rs","content_hash":"abc","line_start":1,"line_end":2,"author":"ios","body":"check bounds"}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_diff_comment_body(
                br#"{"file_path":"../etc/passwd","content_hash":"abc","line_start":1,"line_end":1,"author":"ios","body":"bad"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_diff_comment_body(
                br#"{"file_path":"src/lib.rs","content_hash":"abc","line_start":5,"line_end":2,"author":"ios","body":"bad"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_session_move_body(
                br#"{"session_id":"s1","target_repo_id":"repo-mobile"}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_session_move_body(
                br#"{"session_id":"s1","target_repo_id":"../escape"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_session_update_body(br#"{"session_id":"s1","title":"Clean Title"}"#)
                .is_ok()
        );
        assert!(
            validate_gateway_session_update_body(br#"{"session_id":"s1","title":"   "}"#).is_err()
        );
        // Pre-trim control/newline bypasses, unsafe rel paths, BiDi/ESC body, secrets, and ID bounds.
        assert!(
            validate_gateway_diff_comment_body(
                br#"{"file_path":"src/lib.rs\r\n","content_hash":"abc","line_start":1,"line_end":1,"author":"ios","body":"ok"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_diff_comment_body(
                br#"{"file_path":"src//lib.rs","content_hash":"abc","line_start":1,"line_end":1,"author":"ios","body":"ok"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_diff_comment_body(
                br#"{"file_path":"C:foo.rs","content_hash":"abc","line_start":1,"line_end":1,"author":"ios","body":"ok"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_diff_comment_body(
                "{\"file_path\":\"src/lib.rs\",\"content_hash\":\"abc\",\"line_start\":1,\"line_end\":1,\"author\":\"ios\",\"body\":\"hi\u{202e}there\"}"
                    .as_bytes()
            )
            .is_err()
        );
        assert!(
            validate_gateway_diff_comment_body(
                br#"{"file_path":"src/lib.rs","content_hash":"abc","line_start":1,"line_end":1,"author":"sk-1234567890abcdef","body":"ok"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_diff_comment_body(
                br#"{"file_path":"src/lib.rs","content_hash":"abc","line_start":1,"line_end":1,"author":"ios","body":"esc\u001b[31m"}"#
            )
            .is_err()
        );
        let long_sid = "s".repeat(129);
        assert!(
            validate_gateway_session_update_body(
                format!(r#"{{"session_id":"{long_sid}","title":"ok"}}"#).as_bytes()
            )
            .is_err()
        );
        assert!(
            validate_gateway_session_update_body(
                br#"{"session_id":"s1","title":"ghp_1234567890abcdef"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_session_move_body(
                br#"{"session_id":"s1","target_repo_id":"repo:bad"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_session_move_body(br#"{"session_id":"s1","target_repo_id":"."}"#)
                .is_err()
        );
    }

    #[test]
    fn wave25_gateway_validates_voice_import_and_diff_resolve_fail_closed() {
        assert!(
            validate_gateway_voice_session_body(
                br#"{"action":"dictate","transcript_utf8":"status check","confidence_bps":9500}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_voice_session_body(
                br#"{"action":"exec","transcript_utf8":"status check","confidence_bps":9500}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_voice_session_body(
                br#"{"action":"dictate","transcript_utf8":"ok","confidence_bps":10001}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_voice_session_body(
                br#"{"action":"dictate","transcript_utf8":"ok","audio_digest_hex":"zz","confidence_bps":9000}"#
            )
            .is_err()
        );
        let ok_hex = "a".repeat(64);
        let ok_import = format!(
            r#"{{"schema_version":1,"sanitized":true,"session":{{"session_id":"s1","repo_id":"repo-core","title":"T","agent_mode":"Build","autonomy_mode":"Manual","sandbox_tier":"Standard","egress_tier":"AirgapLocal","tainted":false,"archived":false,"created_ns":0,"updated_ns":0}},"nodes":[],"sha256_hex":"{ok_hex}"}}"#
        );
        assert!(validate_gateway_session_import_body(ok_import.as_bytes()).is_ok());
        let bad_import = ok_import.replace("repo-core", "../escape");
        assert!(validate_gateway_session_import_body(bad_import.as_bytes()).is_err());
        let bad_hash = ok_import.replace(&ok_hex, "short");
        assert!(validate_gateway_session_import_body(bad_hash.as_bytes()).is_err());
        assert!(
            validate_gateway_diff_comment_resolve_body(
                br#"{"annotation_id":"ann-1","resolved":true}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_diff_comment_resolve_body(
                br#"{"annotation_id":"   ","resolved":true}"#
            )
            .is_err()
        );
    }

    #[test]
    fn wave26_gateway_validates_session_create_id_inbox_cancel_and_push_fail_closed() {
        assert!(validate_gateway_chat_session_create_body(b"").is_ok());
        assert!(
            validate_gateway_chat_session_create_body(
                br#"{"repo_id":"repo/sub","title":"Ok","agent_mode":"plan"}"#
            )
            .is_ok()
        );
        assert!(validate_gateway_chat_session_create_body(br#"{"repo_id":"../escape"}"#).is_err());
        assert!(validate_gateway_chat_session_create_body(br#"{"agent_mode":"Root"}"#).is_err());
        assert!(validate_gateway_session_id_body(br#"{"session_id":"s1"}"#).is_ok());
        assert!(validate_gateway_session_id_body(br#"{"session_id":"   "}"#).is_err());
        assert!(
            validate_gateway_chat_inbox_cancel_body(br#"{"session_id":"s1","inbox_id":1}"#).is_ok()
        );
        assert!(
            validate_gateway_chat_inbox_cancel_body(br#"{"session_id":"s1","inbox_id":0}"#)
                .is_err()
        );
        let pk = "ab".repeat(32);
        let ok_push = format!(
            r#"{{"device_id":"ios-1","platform":"ios","push_token":"tok","x25519_pubkey_hex":"{pk}","muted":false}}"#
        );
        assert!(validate_gateway_push_register_body(ok_push.as_bytes()).is_ok());
        let bad_push = ok_push.replace("\"ios\"", "\"fridge\"");
        assert!(validate_gateway_push_register_body(bad_push.as_bytes()).is_err());
        assert!(
            validate_gateway_push_clear_body(br#"{"actor_device_id":"ios-1","event_ids":["e1"]}"#)
                .is_ok()
        );
        assert!(
            validate_gateway_push_clear_body(br#"{"actor_device_id":" ","event_ids":["e1"]}"#)
                .is_err()
        );
    }

    #[test]
    fn wave27_gateway_validates_prompt_revert_compact_pins_pair_and_signed_approval_fail_closed() {
        assert!(
            validate_gateway_chat_prompt_body(
                br#"{"session_id":"s1","prompt":"hello","agent_mode":"plan","model_id":"local-1","btw":true}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_chat_prompt_body(
                br#"{"session_id":"s1","prompt":"hello","agent_mode":"Root"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_chat_prompt_body(
                br#"{"session_id":"s1","prompt":"hello","model_id":"bad model"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_chat_revert_body(
                br#"{"session_id":"s1","target_node_id":"n1","expected_worktree_digest":"abcd"}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_chat_revert_body(
                br#"{"session_id":"s1","expected_worktree_digest":"not-hex"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_chat_compact_body(br#"{"session_id":"s1","target_ratio_pct":50}"#)
                .is_ok()
        );
        assert!(
            validate_gateway_chat_compact_body(br#"{"session_id":"s1","target_ratio_pct":0}"#)
                .is_err()
        );
        assert!(
            validate_gateway_chat_compact_body(br#"{"session_id":"s1","target_ratio_pct":101}"#)
                .is_err()
        );
        assert!(validate_gateway_pin_sync_body(br#"{"action":2,"session_ids":["s1"]}"#).is_ok());
        assert!(
            validate_gateway_pin_sync_body(br#"{"action":2,"session_ids":["s1","s2"]}"#).is_err()
        );
        let pk = "ab".repeat(32);
        let ok_pair = format!(
            r#"{{"ticket_code":"t1","device_name":"Phone","device_pubkey_hex":"{pk}","platform":"iOS"}}"#
        );
        assert!(validate_gateway_pair_exchange_body(ok_pair.as_bytes()).is_ok());
        let bad_pair = ok_pair.replace("iOS", "ios&admin=1");
        assert!(validate_gateway_pair_exchange_body(bad_pair.as_bytes()).is_err());
        assert!(validate_gateway_pair_revoke_body(br#"{"device_id":"d1"}"#).is_ok());
        assert!(validate_gateway_pair_revoke_body(br#"{"device_id":"   "}"#).is_err());
        let ok_sig = ApprovalDecideSignedReq {
            approval_id: "a1".to_owned(),
            allow: true,
            actor: "ios".to_owned(),
            device_id: "d1".to_owned(),
            nonce: "n1".to_owned(),
            key_alg: "ed25519".to_owned(),
            pubkey_hex: pk.clone(),
            signature_hex: "00".repeat(64),
            biometric_verified: true,
        };
        assert!(validate_gateway_approval_decide_signed_req(&ok_sig).is_ok());
        let mut bad_alg = ok_sig.clone();
        bad_alg.key_alg = "rsa".to_owned();
        assert!(validate_gateway_approval_decide_signed_req(&bad_alg).is_err());
        let mut bad_nonce = ok_sig;
        bad_nonce.nonce = "bad nonce".to_owned();
        assert!(validate_gateway_approval_decide_signed_req(&bad_nonce).is_err());
    }

    #[test]
    fn wave28_gateway_validates_pair_create_approve_device_check_and_pool_action_fail_closed() {
        assert!(validate_gateway_pair_create_body(br#"{"surface":"ios"}"#).is_ok());
        assert!(validate_gateway_pair_create_body(br#"{"surface":"tv-kiosk"}"#).is_ok());
        assert!(validate_gateway_pair_create_body(br#"{"surface":"ios&admin=1"}"#).is_err());
        assert!(validate_gateway_pair_create_body(br#"{"surface":"   "}"#).is_err());

        assert!(
            validate_gateway_pair_approve_body(
                br#"{"device_id":"d1","approve":true,"actor":"operator"}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_pair_approve_body(
                br#"{"device_id":"bad id","approve":true,"actor":"operator"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_pair_approve_body(
                br#"{"device_id":"d1","approve":true,"actor":"   "}"#
            )
            .is_err()
        );

        let ok_check = serde_json::to_vec(&srx_proto::DeviceApprovalCheckReq {
            device_id: [1u8; 16],
            request_id: [2u8; 16],
            nonce: [3u8; 32],
            sig_der: vec![0x30, 0x06],
        })
        .unwrap_or_default();
        assert!(validate_gateway_device_approval_check_body(&ok_check).is_ok());
        let bad_check = serde_json::to_vec(&srx_proto::DeviceApprovalCheckReq {
            device_id: [0u8; 16],
            request_id: [2u8; 16],
            nonce: [3u8; 32],
            sig_der: vec![0x30, 0x06],
        })
        .unwrap_or_default();
        assert!(validate_gateway_device_approval_check_body(&bad_check).is_err());
        let empty_sig = serde_json::to_vec(&srx_proto::DeviceApprovalCheckReq {
            device_id: [1u8; 16],
            request_id: [2u8; 16],
            nonce: [3u8; 32],
            sig_der: Vec::new(),
        })
        .unwrap_or_default();
        assert!(validate_gateway_device_approval_check_body(&empty_sig).is_err());

        assert!(
            validate_gateway_pool_action_body(
                br#"{"action":"set_ring","provider":"openai","account_fp":"fp1","trust_ring":"org_zdr"}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_pool_action_body(
                br#"{"action":"set_ring","provider":"openai","account_fp":"fp1"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_pool_action_body(
                br#"{"action":"drop","provider":"openai","account_fp":"fp1"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_pool_action_body(
                br#"{"action":"reset","provider":"bad/provider","account_fp":"fp1"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_pool_action_body(
                br#"{"action":"switch","provider":"openai","account_fp":"fp1","scope":"pin_thread","session_id":"sess-1"}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_pool_action_body(
                br#"{"action":"switch","provider":"openai","account_fp":"fp1","scope":"next_turn","session_id":"sess-2"}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_pool_action_body(
                br#"{"action":"switch","provider":"openai","account_fp":"fp1","scope":"bogus","session_id":"sess-1"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_pool_action_body(
                br#"{"action":"drain","provider":"openai","account_fp":"fp1","scope":"pin_thread","session_id":"sess-1"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_pool_action_body(
                br#"{"action":"switch","provider":"openai","account_fp":"fp1","scope":"next_turn"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn wave29_gateway_validates_diff_comment_list_query_and_approval_decide_fail_closed() {
        let mut q = BTreeMap::new();
        q.insert("file_path".to_owned(), "src/lib.rs".to_owned());
        q.insert("session_id".to_owned(), "s1".to_owned());
        q.insert("worktree_id".to_owned(), "wt-1".to_owned());
        assert!(validate_gateway_diff_comment_list_query(&q).is_ok());

        for (k, v) in [
            ("file_path", "../escape"),
            ("file_path", "/abs/path"),
            ("file_path", "src\\lib.rs"),
            ("session_id", "bad id"),
            ("worktree_id", "wt\u{202E}1"),
        ] {
            let mut bad = BTreeMap::new();
            bad.insert(k.to_owned(), v.to_owned());
            assert!(validate_gateway_diff_comment_list_query(&bad).is_err());
        }

        assert!(
            validate_gateway_approval_decide_body(
                br#"{"approval_id":"a1","allow":true,"actor":"operator","note":"ok\nline2"}"#
            )
            .is_ok()
        );
        assert!(
            validate_gateway_approval_decide_body(
                br#"{"approval_id":"bad id","allow":true,"actor":"operator"}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_approval_decide_body(
                br#"{"approval_id":"a1","allow":true,"actor":"   "}"#
            )
            .is_err()
        );
        assert!(
            validate_gateway_approval_decide_body(
                br#"{"approval_id":"a1","allow":true,"actor":"operator","note":"bad\u202enote"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn wave30_gateway_validates_chat_list_and_models_query_fail_closed() {
        assert!(validate_gateway_chat_list_query(&BTreeMap::new()).is_ok());
        for ok_val in ["", "0", "false", "FALSE", "1", "true", "TRUE"] {
            let mut q = BTreeMap::new();
            q.insert("include_archived".to_owned(), ok_val.to_owned());
            assert!(validate_gateway_chat_list_query(&q).is_ok());
        }
        for bad_val in ["yes", "2", "true\u{202E}", "1\n"] {
            let mut q = BTreeMap::new();
            q.insert("include_archived".to_owned(), bad_val.to_owned());
            assert!(validate_gateway_chat_list_query(&q).is_err());
        }

        assert_eq!(validate_gateway_models_query(&BTreeMap::new()), Ok(None));
        let mut prov_ok = BTreeMap::new();
        prov_ok.insert("provider".to_owned(), " OpenAI ".to_owned());
        assert_eq!(
            validate_gateway_models_query(&prov_ok),
            Ok(Some("openai".to_owned()))
        );
        for bad_val in ["", "   ", "bad provider", "a/b", "x\u{202E}y"] {
            let mut q = BTreeMap::new();
            q.insert("provider".to_owned(), bad_val.to_owned());
            assert!(validate_gateway_models_query(&q).is_err());
        }
    }

    #[test]
    fn wave31_gateway_validates_scoped_pool_action_overrides_fail_closed() {
        for ok in [
            br#"{"action":"switch","provider":"anthropic","account_fp":"fp-01","scope":"pin_thread","session_id":"sess-1"}"#.as_slice(),
            br#"{"action":"switch","provider":"anthropic","account_fp":"fp-01","scope":"next_turn","session_id":"sess-1"}"#.as_slice(),
            br#"{"action":"switch","provider":"anthropic","account_fp":"fp-01","scope":"default"}"#.as_slice(),
            br#"{"action":"unpin","provider":"anthropic","account_fp":"fp-01","session_id":"sess-1"}"#.as_slice(),
        ] {
            assert!(validate_gateway_pool_action_body(ok).is_ok());
        }
        for bad in [
            br#"{"action":"unpin","provider":"anthropic","account_fp":"fp-01"}"#.as_slice(),
            br#"{"action":"unpin","provider":"anthropic","account_fp":"fp-01","scope":"pin_thread","session_id":"sess-1"}"#.as_slice(),
            br#"{"action":"switch","provider":"anthropic","account_fp":"fp-01","scope":"pin_thread"}"#.as_slice(),
            br#"{"action":"drain","provider":"anthropic","account_fp":"fp-01","scope":"pin_thread","session_id":"sess-1"}"#.as_slice(),
            br#"{"action":"switch","provider":"anthropic","account_fp":"fp-01","scope":"forever","session_id":"sess-1"}"#.as_slice(),
            br#"{"action":"switch","provider":"anthropic","account_fp":"fp-01","scope":"pin_thread","session_id":"bad id"}"#.as_slice(),
            br#"{"action":"switch","provider":"anthropic","account_fp":"fp-01","scope":"pin_thread","session_id":"s\u202e1"}"#.as_slice(),
        ] {
            assert!(validate_gateway_pool_action_body(bad).is_err());
        }
    }

    #[test]
    fn wave32_gateway_validates_session_fork_and_opencode_settings_fail_closed() {
        assert!(
            validate_gateway_session_fork_body(
                br#"{"session_id":"sess-1","turn_index":1,"isolated_worktree":true,"worktree_slug":"fork-1"}"#
            )
            .is_ok()
        );
        for bad in [
            br#"{"session_id":"   "}"#.as_slice(),
            br#"{"session_id":"s\u202e1"}"#.as_slice(),
            br#"{"session_id":"sess-1","worktree_slug":"../escape"}"#.as_slice(),
            br#"{"session_id":"sess-1","worktree_slug":"-flag"}"#.as_slice(),
        ] {
            assert!(validate_gateway_session_fork_body(bad).is_err());
        }

        assert!(
            validate_gateway_opencode_settings_body(
                br#"{"default_agent_mode":"plan","compaction_buffer_pct":20,"theme_slug":"sharbh-dark","diff_mode":"split","keymap_mode":"sublime","work_mode":"knowledge_work"}"#
            )
            .is_ok()
        );
        for bad in [
            br#"{"default_agent_mode":"root"}"#.as_slice(),
            br#"{"compaction_buffer_pct":4}"#.as_slice(),
            br#"{"compaction_buffer_pct":51}"#.as_slice(),
            br#"{"theme_slug":"../dark"}"#.as_slice(),
            br#"{"diff_mode":"side"}"#.as_slice(),
            br#"{"keymap_mode":"emacs"}"#.as_slice(),
            br#"{"work_mode":"invalid"}"#.as_slice(),
        ] {
            assert!(validate_gateway_opencode_settings_body(bad).is_err());
        }
    }

    #[test]
    fn wave33_gateway_validates_browser_routes_fail_closed() {
        for (path, ok_body) in [
            ("/api/v1/browser/open", br#"{"profile":"default"}"#.as_slice()),
            (
                "/api/v1/browser/navigate",
                br#"{"profile":"default","url":"http://127.0.0.1:8080/"}"#.as_slice(),
            ),
            (
                "/api/v1/browser/snapshot",
                br#"{"profile":"default","max_tokens":512}"#.as_slice(),
            ),
            (
                "/api/v1/browser/act",
                br#"{"profile":"default","target":{"handle":"@e1","frame_epoch":1,"role":"button","accessible_name":""},"action_json":"{\"kind\":\"click\"}"}"#.as_slice(),
            ),
            (
                "/api/v1/browser/add-to-chat",
                br#"{"profile":"default","handle":"@e1","frame_epoch":1}"#.as_slice(),
            ),
            ("/api/v1/browser/logs", br#"{"profile":"default"}"#.as_slice()),
            (
                "/api/v1/browser/resize",
                br#"{"profile":"default","width":1280,"height":720}"#.as_slice(),
            ),
            (
                "/api/v1/browser/input",
                br#"{"profile":"default","frame_epoch":1,"kind":"click","payload_json":"{}"}"#.as_slice(),
            ),
            (
                "/api/v1/browser/history",
                br#"{"profile":"default","action":"reload"}"#.as_slice(),
            ),
            ("/api/v1/browser/close", br#"{"profile":"default"}"#.as_slice()),
        ] {
            assert!(validate_gateway_browser_body(path, ok_body).is_ok());
        }

        for (path, bad_body) in [
            ("/api/v1/browser/open", br#"{"profile":"../escape"}"#.as_slice()),
            (
                "/api/v1/browser/navigate",
                br#"{"profile":"default","url":"javascript:alert(1)"}"#.as_slice(),
            ),
            (
                "/api/v1/browser/snapshot",
                br#"{"profile":"default","max_tokens":0}"#.as_slice(),
            ),
            (
                "/api/v1/browser/act",
                br#"{"profile":"default","target":{"handle":"@e1","frame_epoch":1,"role":"button","accessible_name":""},"action_json":"   "}"#.as_slice(),
            ),
            (
                "/api/v1/browser/add-to-chat",
                br#"{"profile":"default","handle":"bad\u202eh","frame_epoch":1}"#.as_slice(),
            ),
            ("/api/v1/browser/logs", br#"{"profile":"-flag"}"#.as_slice()),
            (
                "/api/v1/browser/resize",
                br#"{"profile":"default","width":0,"height":720}"#.as_slice(),
            ),
            (
                "/api/v1/browser/input",
                br#"{"profile":"default","frame_epoch":1,"kind":"eval","payload_json":"{}"}"#.as_slice(),
            ),
            (
                "/api/v1/browser/history",
                br#"{"profile":"default","action":"wipe"}"#.as_slice(),
            ),
            ("/api/v1/browser/close", br#"{"profile":"a/b"}"#.as_slice()),
        ] {
            assert!(validate_gateway_browser_body(path, bad_body).is_err());
        }
    }

    #[test]
    fn wave34_gateway_validates_schedules_subagents_and_learn_fail_closed() {
        let valid_uuid = "01940000-0000-7000-8000-000000000001";
        let valid_hex = "0".repeat(64);
        let ok_sched_create =
            br#"{"repo_root":".","cron_expr":"0 * * * *","prompt_text":"Ping","enabled":true}"#
                .to_vec();
        let ok_sched_id = format!(r#"{{"automation_id":"{valid_uuid}"}}"#).into_bytes();
        let ok_sched_toggle =
            format!(r#"{{"automation_id":"{valid_uuid}","enabled":false}}"#).into_bytes();

        assert!(validate_gateway_schedule_body("/api/v1/schedules", &ok_sched_create).is_ok());
        assert!(validate_gateway_schedule_body("/api/v1/schedules/delete", &ok_sched_id).is_ok());
        assert!(validate_gateway_schedule_body("/api/v1/schedules/run-now", &ok_sched_id).is_ok());
        assert!(
            validate_gateway_schedule_body("/api/v1/schedules/toggle", &ok_sched_toggle).is_ok()
        );

        for (path, bad) in [
            (
                "/api/v1/schedules",
                br#"{"repo_root":".","cron_expr":"0 * * * *","one_shot_delay_secs":60,"prompt_text":"Ping"}"#.as_slice(),
            ),
            (
                "/api/v1/schedules",
                br#"{"repo_root":"../escape","cron_expr":"0 * * * *","prompt_text":"Ping"}"#.as_slice(),
            ),
            (
                "/api/v1/schedules",
                br#"{"repo_root":".","cron_expr":"0 * * * *\u202e","prompt_text":"Ping"}"#.as_slice(),
            ),
            (
                "/api/v1/schedules/delete",
                br#"{"automation_id":"bad-uuid"}"#.as_slice(),
            ),
            (
                "/api/v1/schedules/toggle",
                br#"{"automation_id":"01940000-0000-7000-8000-000000000001\u202e","enabled":true}"#.as_slice(),
            ),
            (
                "/api/v1/schedules/run-now",
                br#"{"automation_id":"01940000-0000-7000-8000-000000000001\n"}"#.as_slice(),
            ),
        ] {
            assert!(validate_gateway_schedule_body(path, bad).is_err());
        }

        for (path, ok) in [
            (
                "/api/v1/subagents/spawn",
                br#"{"type_name":"research","role":"Auditor","prompt":"Check code","workspace_mode":"inherit"}"#.as_slice(),
            ),
            (
                "/api/v1/subagents/message",
                br#"{"conversation_id":"sa-019400000001","message":"Continue"}"#.as_slice(),
            ),
            (
                "/api/v1/subagents/kill",
                br#"{"conversation_id":"sa-019400000001","kill_all":false}"#.as_slice(),
            ),
            (
                "/api/v1/subagents/kill",
                br#"{"kill_all":true}"#.as_slice(),
            ),
        ] {
            assert!(validate_gateway_subagent_body(path, ok).is_ok());
        }

        for (path, bad) in [
            (
                "/api/v1/subagents/spawn",
                br#"{"type_name":"../bad","role":"Auditor","prompt":"Check"}"#.as_slice(),
            ),
            (
                "/api/v1/subagents/spawn",
                br#"{"type_name":"research","role":"Auditor","prompt":"Check","workspace_mode":"root"}"#.as_slice(),
            ),
            (
                "/api/v1/subagents/message",
                br#"{"conversation_id":"sa-1\u202e","message":"Hi"}"#.as_slice(),
            ),
            (
                "/api/v1/subagents/kill",
                br#"{"conversation_id":"sa-1","kill_all":true}"#.as_slice(),
            ),
            (
                "/api/v1/subagents/kill",
                br#"{"kill_all":false}"#.as_slice(),
            ),
        ] {
            assert!(validate_gateway_subagent_body(path, bad).is_err());
        }

        let ok_learn_draft =
            br#"{"kind":"rule","slug":"retry-policy","title":"Retry","body":"Use backoff"}"#;
        let ok_learn_apply = format!(
            r#"{{"kind":"skill","slug":"my-skill","markdown":"\# Skill\n\nBody\n","confirmed_sha256_hex":"{valid_hex}"}}"#
        )
        .replace("\\#", "#")
        .into_bytes();
        assert!(validate_gateway_learn_body("/api/v1/learn/draft", ok_learn_draft).is_ok());
        assert!(validate_gateway_learn_body("/api/v1/learn/apply", &ok_learn_apply).is_ok());

        for (path, bad) in [
            (
                "/api/v1/learn/draft",
                br#"{"kind":"other","slug":"retry-policy","title":"Retry","body":"Body"}"#.as_slice(),
            ),
            (
                "/api/v1/learn/draft",
                br#"{"kind":"rule","slug":"Bad_Slug","title":"Retry","body":"Body"}"#.as_slice(),
            ),
            (
                "/api/v1/learn/apply",
                br##"{"kind":"rule","slug":"retry-policy","markdown":"# Bad\u202e","confirmed_sha256_hex":"0000000000000000000000000000000000000000000000000000000000000000"}"##.as_slice(),
            ),
            (
                "/api/v1/learn/apply",
                br##"{"kind":"rule","slug":"retry-policy","markdown":"# Ok\n","confirmed_sha256_hex":"not-hex"}"##.as_slice(),
            ),
        ] {
            assert!(validate_gateway_learn_body(path, bad).is_err());
        }
    }

    #[test]
    fn wave35_gateway_validates_design_and_media_routes_fail_closed() {
        for (path, ok) in [
            (
                "/api/v1/design/overlay",
                br#"{"toggle_modes":["A","grid"],"reset":false,"grid_columns":12,"grid_baseline_px":4}"#
                    .as_slice(),
            ),
            (
                "/api/v1/design/sourcemap",
                br#"{"worktree_id":"","map_rel_path":"dist/app.js.map","generated_line":1,"generated_column":2}"#
                    .as_slice(),
            ),
        ] {
            assert!(validate_gateway_design_body(path, ok).is_ok());
        }
        for (path, bad) in [
            (
                "/api/v1/design/overlay",
                br#"{"toggle_modes":["A\u202e"]}"#.as_slice(),
            ),
            (
                "/api/v1/design/overlay",
                br#"{"toggle_modes":["Z"]}"#.as_slice(),
            ),
            (
                "/api/v1/design/overlay",
                br#"{"grid_columns":0}"#.as_slice(),
            ),
            (
                "/api/v1/design/overlay",
                br#"{"grid_columns":65}"#.as_slice(),
            ),
            (
                "/api/v1/design/overlay",
                br#"{"grid_baseline_px":0}"#.as_slice(),
            ),
            (
                "/api/v1/design/sourcemap",
                br#"{"worktree_id":"../wt","map_rel_path":"dist/app.js.map","generated_line":0,"generated_column":0}"#
                    .as_slice(),
            ),
            (
                "/api/v1/design/sourcemap",
                br#"{"worktree_id":"","map_rel_path":"../secret.map","generated_line":0,"generated_column":0}"#
                    .as_slice(),
            ),
        ] {
            assert!(validate_gateway_design_body(path, bad).is_err());
        }

        for (path, ok) in [
            (
                "/api/v1/media/preview",
                br#"{"worktree_id":"","rel_path":"assets/logo.png","max_width":512,"max_height":512,"page_index":0}"#
                    .as_slice(),
            ),
            (
                "/api/v1/media/open",
                br#"{"worktree_id":"default","rel_path":"docs/spec.pdf"}"#.as_slice(),
            ),
        ] {
            assert!(validate_gateway_media_body(path, ok).is_ok());
        }
        for (path, bad) in [
            (
                "/api/v1/media/preview",
                br#"{"worktree_id":"","rel_path":"assets/logo.svgz","max_width":512,"max_height":512,"page_index":0}"#
                    .as_slice(),
            ),
            (
                "/api/v1/media/preview",
                br#"{"worktree_id":"","rel_path":"assets/logo.png","max_width":0,"max_height":512,"page_index":0}"#
                    .as_slice(),
            ),
            (
                "/api/v1/media/preview",
                br#"{"worktree_id":"","rel_path":"assets/logo.png","max_width":2049,"max_height":512,"page_index":0}"#
                    .as_slice(),
            ),
            (
                "/api/v1/media/preview",
                br#"{"worktree_id":"","rel_path":"docs/spec.pdf","max_width":512,"max_height":512,"page_index":4097}"#
                    .as_slice(),
            ),
            (
                "/api/v1/media/open",
                br#"{"worktree_id":"wt\u202e","rel_path":"docs/spec.pdf"}"#.as_slice(),
            ),
            (
                "/api/v1/media/open",
                br#"{"worktree_id":"","rel_path":"../etc/passwd"}"#.as_slice(),
            ),
        ] {
            assert!(validate_gateway_media_body(path, bad).is_err());
        }
    }

    #[test]
    fn worktree_id_validation_rejects_traversal_and_accepts_valid_ids() {
        for bad in [
            "",
            "../escape",
            "a/b",
            "a\\b",
            "wt with space",
            "wt\u{202E}bidi",
            "wt\nnewline",
        ] {
            assert!(
                !is_valid_worktree_id(bad),
                "expected invalid worktree_id: {bad:?}"
            );
            let body = serde_json::json!({ "worktree_id": bad }).to_string();
            if !bad.is_empty() {
                assert!(validate_orca_post_body("/api/v1/chat/sessions", body.as_bytes()).is_err());
            }
        }
        for good in ["wt-alpha", "wt_123", "01950f40-1234-7000-8000-000000000001"] {
            assert!(is_valid_worktree_id(good), "expected valid: {good:?}");
            let body = serde_json::json!({ "worktree_id": good }).to_string();
            assert!(validate_orca_post_body("/api/v1/chat/sessions", body.as_bytes()).is_ok());
        }
    }
}
