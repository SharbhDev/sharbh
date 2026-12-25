//! Authenticated HTTP/1.1, SSE, and RFC 6455 WebSocket gateway that connects mobile and web clients to `srxd`.

use crate::RelayError;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, digest};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use srx_proto::{
    ApprovalDecideReq, ApprovalDecideSignedReq, CMD_APPROVAL_DECIDE, CMD_APPROVAL_DECIDE_SIGNED,
    CMD_APPROVAL_LIST, CMD_AUTH_PROVIDER, CMD_BROWSER_ACT, CMD_BROWSER_ADD_TO_CHAT,
    CMD_BROWSER_LOGS, CMD_BROWSER_NAVIGATE, CMD_BROWSER_OPEN, CMD_BROWSER_SNAPSHOT,
    CMD_CHAT_COMPACT, CMD_CHAT_INBOX_CANCEL, CMD_CHAT_INTERRUPT, CMD_CHAT_PROMPT, CMD_CHAT_REVERT,
    CMD_CHAT_SESSION_CREATE, CMD_CHAT_SESSION_DELETE, CMD_CHAT_SESSION_EXPORT,
    CMD_CHAT_SESSION_GET, CMD_CHAT_SESSION_IMPORT, CMD_CHAT_SESSION_LIST, CMD_CHAT_SESSION_MOVE,
    CMD_CHAT_SESSION_UPDATE, CMD_CUSTOMIZATION_LIST, CMD_DIFF_COMMENT_ADD, CMD_DIFF_COMMENT_LIST,
    CMD_DIFF_COMMENT_RESOLVE, CMD_GATE_CREATE, CMD_GATE_LIST, CMD_GATE_RESOLVE, CMD_ID_DEVICE_ADD,
    CMD_ID_DEVICE_LIST, CMD_ID_DEVICE_REVOKE, CMD_ID_INIT, CMD_ID_LINK_TV, CMD_ID_RECOVERY_EXPORT,
    CMD_ID_STATUS, CMD_ID_UNLINK, CMD_ID_VAULT_SYNC, CMD_IDE_IMPORT_VSCODE, CMD_IDE_STATE,
    CMD_INDEX_STATUS, CMD_LEARN_APPLY, CMD_LEARN_DRAFT, CMD_MACHINE_LIST, CMD_MACHINE_MANAGE,
    CMD_MAILBOX_CHECK, CMD_MAILBOX_SEND, CMD_MCP_CALL, CMD_MCP_GRANT, CMD_MCP_GRANTS_LIST,
    CMD_MCP_PROBE, CMD_MCP_REVOKE, CMD_MCP_STATUS, CMD_PAIR_APPROVE, CMD_PAIR_CREATE,
    CMD_PAIR_EXCHANGE, CMD_PAIR_LIST, CMD_PAIR_REVOKE, CMD_PIN_SYNC, CMD_PING, CMD_PLAN_GRAPH,
    CMD_PUSH_CLEAR, CMD_PUSH_REGISTER, CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_RUN_CREATE,
    CMD_RUN_LIST, CMD_RUN_UPDATE, CMD_SCHEDULE_CREATE, CMD_SCHEDULE_DELETE, CMD_SCHEDULE_LIST,
    CMD_SCHEDULE_RUN_NOW, CMD_SCHEDULE_TOGGLE, CMD_SESSION_FORK, CMD_SESSION_KILL,
    CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_RESIZE, CMD_SESSION_SPAWN, CMD_SESSION_WRITE,
    CMD_SETTINGS_GET, CMD_SETTINGS_UPDATE, CMD_SUBAGENT_KILL, CMD_SUBAGENT_LIST,
    CMD_SUBAGENT_MESSAGE, CMD_SUBAGENT_SPAWN, CMD_TASK_CREATE, CMD_TASK_LIST, CMD_TASK_UPDATE,
    CMD_THREAD_ARCHIVE, CMD_THREAD_CHECKPOINT_CREATE, CMD_THREAD_CHECKPOINT_LIST,
    CMD_THREAD_CHECKPOINT_REVERT, CMD_THREAD_CREATE, CMD_THREAD_HANDOFF, CMD_THREAD_LIST,
    CMD_THREAD_QUEUE_LIST, CMD_THREAD_QUEUE_PUSH, CMD_THREAD_SWITCH_MODEL, CMD_USAGE_SUMMARY,
    CMD_VERIFY_SELF_TEST, CMD_VERIFY_STATUS, CMD_VOICE_SESSION, CMD_WORKER_DONE, CMD_WORKER_START,
    CMD_WORKTREE_COMMIT, CMD_WORKTREE_CREATE, CMD_WORKTREE_DIFF, CMD_WORKTREE_LIST,
    CMD_WORKTREE_PR_DRAFT, CMD_WORKTREE_PUSH, CMD_WORKTREE_REMOVE, CMD_WORKTREE_STATUS,
    CMD_WORKTREE_UPDATE_CARD, ChatSessionListReq, DiffCommentListReq, GateListReq,
    McpGrantsListReq, PairedDeviceRecord, PinSyncReq, PlanGetRequest, PluginActionReq,
    PluginApproveReq, SessionReadReq, SessionReadResp, SessionResizeReq, SessionWriteReq,
    SurfaceKind, SwarmPushEvent, TaskListReq, ThreadCheckpointListReq, ThreadQueueListReq,
    rpc_kind,
};
#[cfg(unix)]
use srx_proto::{LocalRpcClient, SocketPlane, SwarmEventSubscribeRequest};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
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
const MAX_IDENTITY_BODY_BYTES: usize = 64 * 1024;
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

/// Serves authenticated REST, SSE, and RFC 6455 WebSocket routes until `shutdown`.
pub async fn serve_gateway(
    config: GatewayConfig,
    listener: TcpListener,
    shutdown: Arc<Notify>,
) -> Result<(), RelayError> {
    config.validate()?;
    let shared = Arc::new(config);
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
                        let stop = Arc::clone(&shutdown);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = handle_client(stream, cfg, stop).await;
                        });
                    }
                    Err(e) => return Err(RelayError::Io(format!("gateway accept failed: {e}"))),
                }
            }
        }
    }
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
    let Some(principal) = authorize_token(&config, &token).await else {
        let err = serde_json::json!({ "error": "unauthorized" });
        return write_json(&mut stream, 401, "Unauthorized", &err, origin.as_deref()).await;
    };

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
        return handle_sse(
            stream,
            config,
            shutdown,
            origin.as_deref(),
            token,
            last_event_id,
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

    if req.method != "GET" && req.method != "HEAD" && principal == AuthPrincipal::ReadOnlyKiosk {
        let err = serde_json::json!({ "error": "kiosk token is read-only" });
        return write_json(&mut stream, 403, "Forbidden", &err, origin.as_deref()).await;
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
                let surf = p.surface.to_ascii_lowercase();
                p.id == signed_req.device_id
                    && !p.revoked
                    && p.approved
                    && p.expires_ns >= now_ns
                    && surf != "tv"
                    && surf != "tv_kiosk"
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
            let surf = p.surface.to_ascii_lowercase();
            is_kiosk |= surf == "tv" || surf == "tv_kiosk";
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

async fn handle_sse(
    mut stream: TcpStream,
    config: Arc<GatewayConfig>,
    shutdown: Arc<Notify>,
    origin: Option<&str>,
    token: Zeroizing<String>,
    last_event_id: u64,
) -> Result<(), RelayError> {
    let cors_hdr = origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nConnection: keep-alive\r\n{cors_hdr}\r\n"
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

    let mut last_snapshot = build_snapshot(&config.state_dir, &swarm_ring).await;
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
                            let snap = build_snapshot(&config.state_dir, &swarm_ring).await;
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
                let snap = build_snapshot(&config.state_dir, &swarm_ring).await;
                if snap != last_snapshot {
                    let frame = format!("event: snapshot\ndata: {snap}\n\n");
                    if write_all_timeout(&mut stream, frame.as_bytes()).await.is_err() {
                        break;
                    }
                    last_snapshot = snap;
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

async fn build_snapshot(state_dir: &Path, swarm_events: &VecDeque<SwarmPushEvent>) -> String {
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
        ];
        for (method, path, expected_cmd) in cases {
            let mapped = route_rest(&make_req(method, path, Vec::new()));
            assert_eq!(
                mapped.map(|(c, _)| c),
                Some(expected_cmd),
                "{method} {path}"
            );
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
