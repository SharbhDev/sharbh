//! Live host-side `srx-relay bridge` loop for lazy pairing and upstream relay probing.

use crate::RelayError;
use crate::proxy::{connect_via_http_proxy, connect_via_socks5_domain};
use crate::push::BridgeSession;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use srx_proto::{CMD_PING, LocalRpcClient, SocketPlane};
use srx_proto::{EgressTier, PairingTicket};
use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, Semaphore};

/// Maximum line-delimited JSON request frame accepted by the bridge (`16 KiB`).
pub const MAX_BRIDGE_FRAME_BYTES: usize = 16 * 1024;
/// Maximum concurrent client connections handled by [`serve_bridge`].
pub const MAX_BRIDGE_CONNS: usize = 64;
/// Maximum queued bot bridge events held in memory before backpressure rejects delivery.
pub const MAX_BOT_BRIDGE_QUEUE: usize = 256;
/// Maximum seen bot event IDs retained in the bridge replay cache.
pub const MAX_BOT_BRIDGE_SEEN_IDS: usize = 1024;
/// Maximum serialized `payload_json` size for one bot bridge event (`8 KiB`).
pub const MAX_BOT_PAYLOAD_BYTES: usize = 8 * 1024;
/// Maximum bot events returned per `BotPoll` call.
pub const MAX_BOT_POLL_ITEMS: usize = 64;
/// Per-connection read timeout for bridge requests.
pub const BRIDGE_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-connection write timeout for bridge responses.
pub const BRIDGE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DAEMON_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_BRIDGE_ERROR_BYTES: usize = 256;
const MAX_BRIDGE_JSON_DEPTH: usize = 32;

fn precheck_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), RelayError> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for &b in bytes {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(RelayError::ConfigInvalid {
                        detail: format!("bridge JSON depth exceeds {max_depth}"),
                    });
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Upstream proxy mode used by the bridge when probing `--relay-upstream`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamProxy {
    Direct,
    HttpConnect(SocketAddr),
    Socks5(SocketAddr),
}

/// Configuration for the live `srx-relay bridge` server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeConfig {
    pub egress: EgressTier,
    pub listen_addr: String,
    pub allow_lan: bool,
    pub state_dir: Option<PathBuf>,
    pub relay_upstream: Option<(String, u16)>,
    pub upstream_proxy: UpstreamProxy,
    pub host_node_id: Option<[u8; 32]>,
}

impl BridgeConfig {
    /// Creates a loopback-only bridge configuration bound to `127.0.0.1:7841`.
    pub fn loopback(egress: EgressTier) -> Self {
        Self {
            egress,
            listen_addr: "127.0.0.1:7841".to_owned(),
            allow_lan: false,
            state_dir: None,
            relay_upstream: None,
            upstream_proxy: UpstreamProxy::Direct,
            host_node_id: None,
        }
    }

    /// Validates egress tier, listen address safety, and optional upstream target syntax.
    pub fn validate(&self) -> Result<(), RelayError> {
        let addr: SocketAddr = self
            .listen_addr
            .parse()
            .map_err(|_| RelayError::ConfigInvalid {
                detail: format!("invalid bridge listen_addr '{}'", self.listen_addr),
            })?;
        if !addr.ip().is_loopback() && !self.allow_lan {
            return Err(RelayError::ConfigInvalid {
                detail: "non-loopback bridge bind requires --allow-lan".to_owned(),
            });
        }
        if let Some(ref dir) = self.state_dir {
            validate_state_dir(dir)?;
        }
        match self.upstream_proxy {
            UpstreamProxy::Direct => {}
            UpstreamProxy::HttpConnect(proxy_addr) | UpstreamProxy::Socks5(proxy_addr) => {
                if proxy_addr.port() == 0 {
                    return Err(RelayError::ConfigInvalid {
                        detail: format!("invalid upstream_proxy port 0 in '{proxy_addr}'"),
                    });
                }
            }
        }
        if let Some((ref host, port)) = self.relay_upstream
            && (port == 0
                || host.trim().is_empty()
                || host != host.trim()
                || !host.is_ascii()
                || host.len() > 253
                || host.ends_with('.')
                || host.contains("..")
                || host.chars().any(|c| {
                    c.is_whitespace()
                        || c.is_control()
                        || crate::is_invisible_format(c)
                        || matches!(c, '/' | '\\' | '@' | '?' | '#')
                }))
        {
            return Err(RelayError::ConfigInvalid {
                detail: format!("invalid relay_upstream '{host}:{port}'"),
            });
        }
        Ok(())
    }
}

/// Parses `host:port` for `--relay-upstream` without performing local DNS lookups.
pub fn parse_host_port(raw: &str) -> Result<(String, u16), RelayError> {
    if raw
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(RelayError::ConfigInvalid {
            detail: "invalid control or invisible characters in host:port".to_owned(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() || trimmed.chars().any(char::is_whitespace) {
        return Err(RelayError::ConfigInvalid {
            detail: format!("invalid characters in '{trimmed}'"),
        });
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(RelayError::ConfigInvalid {
            detail: format!("expected host:port, got '{trimmed}'"),
        });
    };
    let clean_host = if host.starts_with('[') || host.ends_with(']') {
        let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(RelayError::ConfigInvalid {
                detail: format!("unbalanced IPv6 brackets in '{trimmed}'"),
            });
        };
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(RelayError::ConfigInvalid {
                detail: format!("invalid IPv6 literal in '{trimmed}'"),
            });
        }
        inner
    } else {
        if host.is_empty()
            || host.len() > 253
            || host.starts_with('.')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(RelayError::ConfigInvalid {
                detail: format!("empty or malformed host in '{trimmed}'"),
            });
        }
        host
    };
    let port = port_str
        .parse::<u16>()
        .map_err(|_| RelayError::ConfigInvalid {
            detail: format!("invalid port in '{trimmed}'"),
        })?;
    if port == 0 {
        return Err(RelayError::ConfigInvalid {
            detail: format!("port must be >= 1 in '{trimmed}'"),
        });
    }
    Ok((clean_host.to_owned(), port))
}

/// Supported self-hosted chat/forge platforms for `srx-relay bridge` (`FF-103`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotBridgePlatform {
    Slack,
    Discord,
    GitHub,
    Linear,
}

/// Signed envelope delivered through the self-hosted `srx-relay bridge` (`FF-103`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotBridgeEvent {
    pub event_id: String,
    pub platform: BotBridgePlatform,
    pub bot_id: String,
    pub channel_id: String,
    pub sender_id: String,
    pub timestamp_secs: i64,
    pub payload_json: String,
    pub hmac_hex: String,
}

impl BotBridgeEvent {
    /// Validates identifier hygiene, payload size cap, and HMAC hex encoding.
    pub fn validate(&self) -> Result<(), RelayError> {
        for (name, val) in [
            ("event_id", self.event_id.as_str()),
            ("bot_id", self.bot_id.as_str()),
            ("channel_id", self.channel_id.as_str()),
            ("sender_id", self.sender_id.as_str()),
        ] {
            if val.trim().is_empty()
                || val.len() > 128
                || val
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c))
            {
                return Err(RelayError::ConfigInvalid {
                    detail: format!("invalid bot bridge {name}"),
                });
            }
        }
        if self.payload_json.len() > MAX_BOT_PAYLOAD_BYTES {
            return Err(RelayError::ConfigInvalid {
                detail: format!("bot payload exceeds {MAX_BOT_PAYLOAD_BYTES} bytes"),
            });
        }
        if self.hmac_hex.is_empty()
            || self.hmac_hex.len() > 128
            || !self.hmac_hex.len().is_multiple_of(2)
            || !self.hmac_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(RelayError::ConfigInvalid {
                detail: "invalid bot bridge hmac_hex".to_owned(),
            });
        }
        Ok(())
    }
}

/// Request sent to the live `srx-relay bridge` listener (newline-delimited JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum BridgeRequest {
    Ping,
    Pair { ticket: Box<PairingTicket> },
    ProbeUpstream,
    BotDeliver { event: Box<BotBridgeEvent> },
    BotPoll { bot_id: String, max_items: usize },
}

/// Response returned by the live `srx-relay bridge` listener (newline-delimited JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeResponse {
    pub ok: bool,
    pub egress: String,
    pub daemon_connected: bool,
    pub accepted_tickets: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bot_events: Vec<BotBridgeEvent>,
}

struct BridgeState {
    session: BridgeSession,
    accepted_tickets: u64,
    bot_queue: VecDeque<BotBridgeEvent>,
    bot_seen_order: VecDeque<String>,
    bot_seen_set: HashSet<String>,
}

fn egress_label(egress: EgressTier) -> &'static str {
    match egress {
        EgressTier::AirgapLocal => "airgap",
        EgressTier::LanVpnMesh => "lan",
        EgressTier::InternetRelay => "relay",
    }
}

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn validate_state_dir(dir: &Path) -> Result<(), RelayError> {
    if dir.as_os_str().is_empty() {
        return Err(RelayError::ConfigInvalid {
            detail: "state_dir must not be empty".to_owned(),
        });
    }
    if dir
        .to_string_lossy()
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(RelayError::ConfigInvalid {
            detail: "state_dir contains control or bidi characters".to_owned(),
        });
    }
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(RelayError::ConfigInvalid {
            detail: "state_dir must not contain parent traversal segments".to_owned(),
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

fn sanitize_bridge_error(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_BRIDGE_ERROR_BYTES));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        let mapped = match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() || crate::is_invisible_format(c) => continue,
            c => c,
        };
        if out.len().saturating_add(mapped.len_utf8()) > MAX_BRIDGE_ERROR_BYTES {
            break;
        }
        out.push(mapped);
    }
    out
}

#[cfg(unix)]
fn probe_daemon_connected(state_dir: Option<&PathBuf>) -> bool {
    use std::os::unix::fs::FileTypeExt;
    let Some(dir) = state_dir else {
        return false;
    };
    if validate_state_dir(dir).is_err() {
        return false;
    }
    let sock = dir.join("client.sock");
    let Ok(meta) = std::fs::symlink_metadata(&sock) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return false;
    }
    let Ok(mut client) = LocalRpcClient::connect(&sock, SocketPlane::Client) else {
        return false;
    };
    client.call_raw(CMD_PING, Vec::new()).is_ok()
}

#[cfg(not(unix))]
fn probe_daemon_connected(_state_dir: Option<&PathBuf>) -> bool {
    false
}

async fn probe_daemon_connected_async(state_dir: Option<PathBuf>) -> bool {
    if state_dir.is_none() {
        return false;
    }
    matches!(
        tokio::time::timeout(
            DAEMON_PROBE_TIMEOUT,
            tokio::task::spawn_blocking(move || probe_daemon_connected(state_dir.as_ref())),
        )
        .await,
        Ok(Ok(true))
    )
}

/// Serves the live `srx-relay bridge` control loop until `shutdown` fires.
///
/// Fails closed immediately with [`RelayError::AirgapBlocked`] in `AirgapLocal` mode.
pub async fn serve_bridge(
    config: BridgeConfig,
    listener: TcpListener,
    shutdown: Arc<Notify>,
) -> Result<(), RelayError> {
    if config.egress == EgressTier::AirgapLocal {
        return Err(RelayError::AirgapBlocked);
    }
    config.validate()?;

    let session = match config.host_node_id {
        Some(node_id) => BridgeSession::with_host_node_id(config.egress, node_id),
        None => BridgeSession::new(config.egress),
    };
    let state = Arc::new(Mutex::new(BridgeState {
        session,
        accepted_tickets: 0,
        bot_queue: VecDeque::new(),
        bot_seen_order: VecDeque::new(),
        bot_seen_set: HashSet::new(),
    }));
    let cfg = Arc::new(config);
    let permits = Arc::new(Semaphore::new(MAX_BRIDGE_CONNS));

    loop {
        tokio::select! {
            () = shutdown.notified() => break,
            accept_res = listener.accept() => {
                let (stream, _peer) = match accept_res {
                    Ok(pair) => pair,
                    Err(e) => return Err(RelayError::Io(format!("bridge accept failed: {e}"))),
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let cfg_c = Arc::clone(&cfg);
                let state_c = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_bridge_conn(stream, cfg_c, state_c).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_bridge_conn(
    stream: TcpStream,
    cfg: Arc<BridgeConfig>,
    state: Arc<Mutex<BridgeState>>,
) -> Result<(), RelayError> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half.take((MAX_BRIDGE_FRAME_BYTES as u64) + 1));
    let mut line = Vec::with_capacity(256);
    let read_res = tokio::time::timeout(BRIDGE_READ_TIMEOUT, reader.read_until(b'\n', &mut line))
        .await
        .map_err(|_| RelayError::Io("bridge read timeout".to_owned()))?;
    let n = read_res.map_err(|e| RelayError::Io(format!("bridge read failed: {e}")))?;
    if n == 0 {
        return Ok(());
    }

    let egress_str = egress_label(cfg.egress).to_owned();
    let daemon_connected = probe_daemon_connected_async(cfg.state_dir.clone()).await;

    let resp = if line.len() > MAX_BRIDGE_FRAME_BYTES {
        let accepted = state.lock().await.accepted_tickets;
        BridgeResponse {
            ok: false,
            egress: egress_str,
            daemon_connected,
            accepted_tickets: accepted,
            upstream: None,
            error: Some("bridge request exceeds 16 KiB limit".to_owned()),
            bot_events: Vec::new(),
        }
    } else if line.contains(&0) {
        let accepted = state.lock().await.accepted_tickets;
        BridgeResponse {
            ok: false,
            egress: egress_str,
            daemon_connected,
            accepted_tickets: accepted,
            upstream: None,
            error: Some("bridge request contains embedded NUL byte".to_owned()),
            bot_events: Vec::new(),
        }
    } else if let Err(e) = precheck_json_depth(&line, MAX_BRIDGE_JSON_DEPTH) {
        let accepted = state.lock().await.accepted_tickets;
        BridgeResponse {
            ok: false,
            egress: egress_str,
            daemon_connected,
            accepted_tickets: accepted,
            upstream: None,
            error: Some(sanitize_bridge_error(&e.to_string())),
            bot_events: Vec::new(),
        }
    } else {
        match serde_json::from_slice::<BridgeRequest>(&line) {
            Err(e) => {
                let accepted = state.lock().await.accepted_tickets;
                BridgeResponse {
                    ok: false,
                    egress: egress_str,
                    daemon_connected,
                    accepted_tickets: accepted,
                    upstream: None,
                    error: Some(sanitize_bridge_error(&format!(
                        "invalid bridge request: {e}"
                    ))),
                    bot_events: Vec::new(),
                }
            }
            Ok(BridgeRequest::Ping) => {
                let accepted = state.lock().await.accepted_tickets;
                BridgeResponse {
                    ok: true,
                    egress: egress_str,
                    daemon_connected,
                    accepted_tickets: accepted,
                    upstream: cfg.relay_upstream.as_ref().map(|(h, p)| format!("{h}:{p}")),
                    error: None,
                    bot_events: Vec::new(),
                }
            }
            Ok(BridgeRequest::Pair { ticket }) => {
                let now_ns = now_unix_ns();
                let mut guard = state.lock().await;
                match guard.session.accept_pairing_ticket(&ticket, now_ns) {
                    Ok(()) => {
                        guard.accepted_tickets = guard.accepted_tickets.saturating_add(1);
                        BridgeResponse {
                            ok: true,
                            egress: egress_str,
                            daemon_connected,
                            accepted_tickets: guard.accepted_tickets,
                            upstream: None,
                            error: None,
                            bot_events: Vec::new(),
                        }
                    }
                    Err(e) => BridgeResponse {
                        ok: false,
                        egress: egress_str,
                        daemon_connected,
                        accepted_tickets: guard.accepted_tickets,
                        upstream: None,
                        error: Some(sanitize_bridge_error(&e.to_string())),
                        bot_events: Vec::new(),
                    },
                }
            }
            Ok(BridgeRequest::ProbeUpstream) => {
                let accepted = state.lock().await.accepted_tickets;
                match &cfg.relay_upstream {
                    None => BridgeResponse {
                        ok: false,
                        egress: egress_str,
                        daemon_connected,
                        accepted_tickets: accepted,
                        upstream: None,
                        error: Some("no --relay-upstream configured".to_owned()),
                        bot_events: Vec::new(),
                    },
                    Some((host, port)) => {
                        let target = format!("{host}:{port}");
                        let dial_res = match cfg.upstream_proxy {
                            UpstreamProxy::Direct => {
                                if cfg.egress == EgressTier::AirgapLocal {
                                    Err(RelayError::AirgapBlocked)
                                } else {
                                    tokio::time::timeout(
                                        BRIDGE_READ_TIMEOUT,
                                        TcpStream::connect((host.as_str(), *port)),
                                    )
                                    .await
                                    .map_err(|_| {
                                        RelayError::Io("upstream connect timed out".to_owned())
                                    })
                                    .and_then(|r| r.map_err(|e| RelayError::Io(e.to_string())))
                                }
                            }
                            UpstreamProxy::HttpConnect(proxy_addr) => {
                                connect_via_http_proxy(cfg.egress, proxy_addr, host, *port).await
                            }
                            UpstreamProxy::Socks5(proxy_addr) => {
                                connect_via_socks5_domain(cfg.egress, proxy_addr, host, *port).await
                            }
                        };
                        match dial_res {
                            Ok(_stream) => BridgeResponse {
                                ok: true,
                                egress: egress_str,
                                daemon_connected,
                                accepted_tickets: accepted,
                                upstream: Some(target),
                                error: None,
                                bot_events: Vec::new(),
                            },
                            Err(e) => BridgeResponse {
                                ok: false,
                                egress: egress_str,
                                daemon_connected,
                                accepted_tickets: accepted,
                                upstream: Some(target),
                                error: Some(sanitize_bridge_error(&e.to_string())),
                                bot_events: Vec::new(),
                            },
                        }
                    }
                }
            }
            Ok(BridgeRequest::BotDeliver { event }) => {
                let mut guard = state.lock().await;
                let accepted = guard.accepted_tickets;
                if let Err(e) = event.validate() {
                    BridgeResponse {
                        ok: false,
                        egress: egress_str,
                        daemon_connected,
                        accepted_tickets: accepted,
                        upstream: None,
                        error: Some(sanitize_bridge_error(&e.to_string())),
                        bot_events: Vec::new(),
                    }
                } else if guard.bot_seen_set.contains(&event.event_id) {
                    BridgeResponse {
                        ok: false,
                        egress: egress_str,
                        daemon_connected,
                        accepted_tickets: accepted,
                        upstream: None,
                        error: Some("replayed bot bridge event_id".to_owned()),
                        bot_events: Vec::new(),
                    }
                } else if guard.bot_queue.len() >= MAX_BOT_BRIDGE_QUEUE {
                    BridgeResponse {
                        ok: false,
                        egress: egress_str,
                        daemon_connected,
                        accepted_tickets: accepted,
                        upstream: None,
                        error: Some("bot bridge queue full".to_owned()),
                        bot_events: Vec::new(),
                    }
                } else {
                    if guard.bot_seen_order.len() >= MAX_BOT_BRIDGE_SEEN_IDS
                        && let Some(evicted) = guard.bot_seen_order.pop_front()
                    {
                        guard.bot_seen_set.remove(&evicted);
                    }
                    guard.bot_seen_set.insert(event.event_id.clone());
                    guard.bot_seen_order.push_back(event.event_id.clone());
                    guard.bot_queue.push_back(*event);
                    BridgeResponse {
                        ok: true,
                        egress: egress_str,
                        daemon_connected,
                        accepted_tickets: accepted,
                        upstream: None,
                        error: None,
                        bot_events: Vec::new(),
                    }
                }
            }
            Ok(BridgeRequest::BotPoll { bot_id, max_items }) => {
                let mut guard = state.lock().await;
                let accepted = guard.accepted_tickets;
                if bot_id.trim().is_empty()
                    || bot_id.len() > 128
                    || bot_id
                        .chars()
                        .any(|c| c.is_control() || crate::is_invisible_format(c))
                {
                    BridgeResponse {
                        ok: false,
                        egress: egress_str,
                        daemon_connected,
                        accepted_tickets: accepted,
                        upstream: None,
                        error: Some("invalid bot_id".to_owned()),
                        bot_events: Vec::new(),
                    }
                } else {
                    let cap = max_items.clamp(1, MAX_BOT_POLL_ITEMS);
                    let mut drained = Vec::new();
                    let mut remaining = VecDeque::with_capacity(guard.bot_queue.len());
                    while let Some(ev) = guard.bot_queue.pop_front() {
                        if drained.len() < cap && ev.bot_id == bot_id {
                            drained.push(ev);
                        } else {
                            remaining.push_back(ev);
                        }
                    }
                    guard.bot_queue = remaining;
                    BridgeResponse {
                        ok: true,
                        egress: egress_str,
                        daemon_connected,
                        accepted_tickets: accepted,
                        upstream: None,
                        error: None,
                        bot_events: drained,
                    }
                }
            }
        }
    };

    let mut encoded = serde_json::to_vec(&resp).map_err(|e| RelayError::Io(e.to_string()))?;
    encoded.push(b'\n');
    let write_res = tokio::time::timeout(BRIDGE_WRITE_TIMEOUT, async {
        write_half.write_all(&encoded).await?;
        write_half.flush().await
    })
    .await
    .map_err(|_| RelayError::Io("bridge write timeout".to_owned()))?;
    write_res.map_err(|e| RelayError::Io(format!("bridge write failed: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod bridge_hardening_tests {
    use super::*;

    #[test]
    fn parse_host_port_rejects_unbalanced_brackets_crlf_and_url_chars() {
        assert_eq!(
            parse_host_port("[::1]:8443").ok(),
            Some(("::1".to_owned(), 8443))
        );
        assert_eq!(
            parse_host_port("relay.example.com:443").ok(),
            Some(("relay.example.com".to_owned(), 443))
        );
        for bad in [
            "[::1:8443",
            "[not-ipv6]:8443",
            "evil.com/path:443",
            "user@evil.com:443",
            "relay.example.com:443\r\n",
            "relay.example.com:0",
        ] {
            assert!(parse_host_port(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn sanitize_bridge_error_strips_ansi_csi_and_osc_sequences() {
        let clean = sanitize_bridge_error("\x1b[31merr\x1b[0m \x1b]0;title\x07ok");
        assert_eq!(clean, "err ok");
    }
}
