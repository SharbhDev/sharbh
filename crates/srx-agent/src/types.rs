//! Core `srx-agent` traits, zero-dependency seams, and canonical identity types.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use srx_policy::PolicyVerdict;
use srx_proto::{
    ActionRisk, ApprovalReceipt, ChangeId, ContentDigest, IdempotencyKey, ReportDraft, SessionId,
    Sha256Digest, TrustRank,
};
use std::fmt;
use thiserror::Error;

pub use srx_proto::{
    AccountHandle, BlobDigest, CacheMissReason, CacheRetention, FinishReason, LlmUsage,
    ModelIntent, StreamChunk, StreamEvent, UsageSource,
};

/// Output grammar constraint passed in agent-local [`LlmRequest`] payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrammarConstraint {
    None,
    JsonObject,
    JsonSchema(String),
    Ebnf(String),
}

/// Wire protocol dialect spoken by [`LoopbackProxyTransport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireProtocol {
    OpenAiChat,
    OpenAiResponses,
    AnthropicMessages,
    SrxRaw,
}

impl WireProtocol {
    /// Parses a CLI protocol slug into a [`WireProtocol`].
    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "openai" | "openai-chat" | "openai_chat" => Some(Self::OpenAiChat),
            "openai-responses" | "openai_responses" | "responses" => Some(Self::OpenAiResponses),
            "anthropic" | "anthropic-messages" | "anthropic_messages" => {
                Some(Self::AnthropicMessages)
            }
            "srx" | "raw" | "srx-raw" => Some(Self::SrxRaw),
            _ => None,
        }
    }
}

impl From<WireProtocol> for srx_proto::WireProtocol {
    fn from(value: WireProtocol) -> Self {
        match value {
            WireProtocol::OpenAiChat => Self::OpenAiChat,
            WireProtocol::OpenAiResponses => Self::OpenAiResponses,
            WireProtocol::AnthropicMessages => Self::AnthropicMessages,
            WireProtocol::SrxRaw => Self::SrxLoopback,
        }
    }
}

/// Cooperative cancellation token for agent LLM calls.
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    notify: std::sync::Arc<tokio::sync::Notify>,
}

impl fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancelToken {
    /// Creates an active cancellation token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals cancellation and wakes all waiters.
    pub fn cancel(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// Returns `true` after cancellation.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Resolves when cancelled, with no lost wakeups.
    pub async fn cancelled(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

/// Agent-local LLM request payload (decoupled from `srx-llm`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmRequest {
    pub session: SessionId,
    pub idempotency_key: IdempotencyKey,
    pub prefix_hash: BlobDigest,
    pub model_id: String,
    pub intent: ModelIntent,
    pub cache_retention: CacheRetention,
    pub grammar: GrammarConstraint,
    pub max_output_tokens: u32,
    pub messages_json: String,
    #[serde(default)]
    pub tools_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_ctx: Option<[u8; 24]>,
}

/// Agent-local LLM transport errors (decoupled from `srx-llm`).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LlmError {
    #[error("transport failed: {detail}")]
    TransportFailed { detail: String },
    #[error("stream cancelled before completion")]
    StreamCancelled,
    #[error("non-loopback endpoint rejected: {endpoint}")]
    NonLoopbackRejected { endpoint: String },
    #[error("rate limited with retry delay {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },
    #[error("billing cap reached")]
    BillingExhausted,
    #[error("permission denied with HTTP {status}")]
    PermissionDenied { status: u16 },
    #[error("grammar constraint rejected")]
    GrammarRejected,
}

/// Default bounded capacity for [`AgentStreamHandle`] channels.
pub const DEFAULT_AGENT_STREAM_CAPACITY: usize = 64;

/// Bounded, cancellable handle over canonical [`StreamEvent`] items.
pub struct AgentStreamHandle {
    rx: tokio::sync::mpsc::Receiver<Result<StreamEvent, LlmError>>,
    cancel: CancelToken,
}

impl AgentStreamHandle {
    /// Creates a new stream handle backed by `rx` and `cancel`.
    pub fn new(
        rx: tokio::sync::mpsc::Receiver<Result<StreamEvent, LlmError>>,
        cancel: CancelToken,
    ) -> Self {
        Self { rx, cancel }
    }

    /// Alias for [`Self::new`].
    pub fn from_parts(
        rx: tokio::sync::mpsc::Receiver<Result<StreamEvent, LlmError>>,
        cancel: CancelToken,
    ) -> Self {
        Self::new(rx, cancel)
    }

    /// Requests cancellation of this stream.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Returns `true` when cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Receives the next event, aborting immediately with [`LlmError::StreamCancelled`] if cancelled.
    pub async fn recv(&mut self) -> Option<Result<StreamEvent, LlmError>> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Some(Err(LlmError::StreamCancelled)),
            item = self.rx.recv() => item,
        }
    }
}

/// Agent-local transport trait preserving `Vec<StreamChunk>` semantics for `AgentLoopRunner`.
#[async_trait]
pub trait LlmTransport: Send + Sync + 'static {
    async fn complete(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError>;

    async fn stream(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
        cancel: CancelToken,
    ) -> Result<(Vec<StreamChunk>, LlmUsage), LlmError>;

    /// Strangler bridge exposing incremental [`StreamEvent`] items over a bounded channel.
    async fn stream_events(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
        cancel: CancelToken,
    ) -> Result<AgentStreamHandle, LlmError> {
        let (chunks, usage) = self.stream(account, req, cancel.clone()).await?;
        let capacity = DEFAULT_AGENT_STREAM_CAPACITY.max(chunks.len().saturating_add(2));
        let (tx, rx) = tokio::sync::mpsc::channel(capacity);
        for chunk in chunks {
            if tx.send(Ok(StreamEvent::Delta(chunk))).await.is_err() {
                break;
            }
        }
        let _ = tx
            .send(Ok(StreamEvent::Usage(usage, UsageSource::ProviderExact)))
            .await;
        let _ = tx.send(Ok(StreamEvent::Done(FinishReason::Stop))).await;
        Ok(AgentStreamHandle::new(rx, cancel))
    }

    async fn soft_unload(&self, timeout_ms: u64) -> Result<(), LlmError>;
}

/// Lightweight loopback-only HTTP/1.1 TCP client for `srx-agent` CLI and live tests (zero `hyper`).
#[derive(Clone)]
pub struct LoopbackProxyTransport {
    host: String,
    port: u16,
    protocol: WireProtocol,
    upstream_host: Option<String>,
    upstream_port: Option<u16>,
    receipt_seed: Option<zeroize::Zeroizing<[u8; 32]>>,
    request_path: Option<String>,
    idle_timeout: std::time::Duration,
    first_byte_timeout: std::time::Duration,
}

impl fmt::Debug for LoopbackProxyTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackProxyTransport")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .field("upstream_host", &self.upstream_host)
            .field("upstream_port", &self.upstream_port)
            .field(
                "receipt_seed",
                &self.receipt_seed.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

fn b64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < data.len() {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < data.len() {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

fn sign_loopback_receipt(seed: &[u8; 32], body: &[u8], scope: &str) -> Result<String, LlmError> {
    use ed25519_dalek::{Signer, SigningKey};
    use srx_policy::{
        ActionRisk, ContentDigest, DeclassificationReceipt, canonical_declassification_bytes,
    };

    let mut receipt_id = [0u8; 16];
    getrandom::fill(&mut receipt_id).map_err(|e| LlmError::TransportFailed {
        detail: format!("receipt nonce failed: {e}"),
    })?;
    if receipt_id == [0u8; 16] {
        receipt_id[0] = 1;
    }
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let mut receipt = DeclassificationReceipt {
        receipt_id,
        source_digest: ContentDigest(*blake3::hash(body).as_bytes()),
        destination_scope: scope.to_owned(),
        action_risk: ActionRisk::ExternalMutation,
        approved_by: "srx-agent".to_owned(),
        expires_ns: now_ns.saturating_add(60_000_000_000),
        signature: [0u8; 64],
    };
    let msg = canonical_declassification_bytes(&receipt);
    receipt.signature = SigningKey::from_bytes(seed).sign(&msg).to_bytes();
    let json = serde_json::to_vec(&receipt).map_err(|e| LlmError::TransportFailed {
        detail: format!("receipt json failed: {e}"),
    })?;
    Ok(b64url_encode(&json))
}

fn loopback_host_header(
    connect_host: &str,
    port: u16,
    upstream_host: Option<&str>,
    upstream_port: Option<u16>,
) -> String {
    if let Some(host) = upstream_host {
        return match upstream_port {
            Some(p) if p != 443 => {
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]:{p}")
                } else {
                    format!("{host}:{p}")
                }
            }
            _ => host.to_owned(),
        };
    }
    if connect_host.contains(':') {
        format!("[{connect_host}]:{port}")
    } else {
        format!("{connect_host}:{port}")
    }
}

fn loopback_request_path(protocol: WireProtocol) -> &'static str {
    match protocol {
        WireProtocol::AnthropicMessages => "/v1/messages",
        WireProtocol::OpenAiResponses => "/v1/responses",
        WireProtocol::OpenAiChat | WireProtocol::SrxRaw => "/v1/chat/completions",
    }
}

fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn content_to_ephemeral_blocks(content: serde_json::Value) -> serde_json::Value {
    match content {
        serde_json::Value::String(s) => serde_json::json!([{
            "type": "text",
            "text": s,
            "cache_control": { "type": "ephemeral" },
        }]),
        serde_json::Value::Array(mut blocks) => {
            if let Some(last) = blocks.last_mut().and_then(serde_json::Value::as_object_mut) {
                last.insert(
                    "cache_control".to_owned(),
                    serde_json::json!({ "type": "ephemeral" }),
                );
            }
            serde_json::Value::Array(blocks)
        }
        other => other,
    }
}

const ANTHROPIC_API_VERSION: &str = "2023-06-01";
const LOOPBACK_HTTP_TIMEOUT_MS: u64 = 30_000;
/// Matches the `srx-proxy` upstream SSE idle and duration limits.
const LOOPBACK_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const LOOPBACK_MAX_DURATION: std::time::Duration = std::time::Duration::from_secs(300);
/// Longest silence [`LlmTransport::stream_events`] accepts before the first
/// streamed byte. It covers a local model that loads from disk or runs a long
/// prompt prefill, which can stay silent for minutes before any output. The
/// value is a safe upper bound, not a latency target; a maintainer can raise it
/// for very slow hardware. Any byte, even an SSE keep-alive comment, resets it.
const LOOPBACK_FIRST_BYTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
const MAX_LOOPBACK_CHUNKS: usize = 65_536;
const MAX_LOOPBACK_TRAILER_BYTES: usize = 16 * 1024;
const MAX_LOOPBACK_TRAILER_LINES: usize = 64;
const MAX_LOOPBACK_ACCOUNT_BYTES: usize = 256;
const MAX_LOOPBACK_ERR_SNIPPET_BYTES: usize = 512;
const MAX_SSE_HEADER_BYTES: usize = 64 * 1024;
const MAX_SSE_LINE_BYTES: usize = 256 * 1024;

fn validate_loopback_request(
    host: &str,
    port: u16,
    protocol: WireProtocol,
    account: &AccountHandle,
    req: &LlmRequest,
    stream: bool,
) -> Result<(std::net::SocketAddr, String), LlmError> {
    if account.0.trim().is_empty()
        || account.0.len() > MAX_LOOPBACK_ACCOUNT_BYTES
        || account
            .0
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_bidi_or_tag(c))
    {
        return Err(LlmError::TransportFailed {
            detail: "invalid, control, or bidi/tag character in account handle".to_owned(),
        });
    }
    let ip: std::net::IpAddr = host.parse().map_err(|_| LlmError::NonLoopbackRejected {
        endpoint: format!("{host}:{port}"),
    })?;
    if !ip.is_loopback() || port == 0 {
        return Err(LlmError::NonLoopbackRejected {
            endpoint: format!("{host}:{port}"),
        });
    }
    let addr = std::net::SocketAddr::new(ip, port);
    let path = loopback_request_path(protocol);
    let body = build_loopback_request_body(protocol, req, stream)?;
    let host_hdr = loopback_host_header(host, port, None, None);
    let anth_hdr = if protocol == WireProtocol::AnthropicMessages {
        format!("anthropic-version: {ANTHROPIC_API_VERSION}\r\n")
    } else {
        String::new()
    };
    let http_req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{anth_hdr}X-Srx-Account: {}\r\n\r\n{body}",
        body.len(),
        account.0
    );
    Ok((addr, http_req))
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    silence: std::time::Duration,
) -> Result<Option<String>, LlmError> {
    use tokio::io::AsyncBufReadExt;
    let mut buf = Vec::new();
    loop {
        // Bound the wait for the next bytes, not the whole line, so a healthy
        // slow drip resets the timer on every read that yields bytes.
        let available = match tokio::time::timeout(silence, reader.fill_buf()).await {
            Ok(res) => res.map_err(|e| LlmError::TransportFailed {
                detail: format!("read stream line: {e}"),
            })?,
            Err(_) => {
                return Err(LlmError::TransportFailed {
                    detail: "loopback SSE stream timed out".to_owned(),
                });
            }
        };
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(LlmError::TransportFailed {
                    detail: "SSE line exceeded 256 KiB cap".to_owned(),
                });
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(LlmError::TransportFailed {
                detail: "SSE line exceeded 256 KiB cap".to_owned(),
            });
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    let line = String::from_utf8(buf).map_err(|_| LlmError::TransportFailed {
        detail: "non-UTF-8 SSE line".to_owned(),
    })?;
    Ok(Some(line))
}

fn parse_http_response_head(head: &str) -> Result<(u16, bool, Option<usize>), LlmError> {
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| LlmError::TransportFailed {
        detail: "missing HTTP status line".to_owned(),
    })?;
    if status_line.contains('\r') || status_line.contains('\n') {
        return Err(LlmError::TransportFailed {
            detail: "bare CR/LF in HTTP status line".to_owned(),
        });
    }
    let after_ver = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| LlmError::TransportFailed {
            detail: "unsupported HTTP response version".to_owned(),
        })?;
    let code_str = after_ver
        .split_once(' ')
        .map_or(after_ver, |(code, _)| code);
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LlmError::TransportFailed {
            detail: "malformed HTTP status code".to_owned(),
        });
    }
    let status: u16 = code_str.parse().map_err(|_| LlmError::TransportFailed {
        detail: "missing HTTP status".to_owned(),
    })?;
    if !(100..=599).contains(&status) {
        return Err(LlmError::TransportFailed {
            detail: "out-of-range HTTP status code".to_owned(),
        });
    }
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.contains('\r') || line.contains('\n') {
            return Err(LlmError::TransportFailed {
                detail: "bare CR/LF in HTTP response header".to_owned(),
            });
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(LlmError::TransportFailed {
                detail: "malformed HTTP response header line".to_owned(),
            });
        };
        if k.is_empty() || !k.bytes().all(is_http_token_byte) {
            return Err(LlmError::TransportFailed {
                detail: "invalid HTTP response header name".to_owned(),
            });
        }
        let val = v.trim_matches(|c| c == ' ' || c == '\t');
        if k.eq_ignore_ascii_case("transfer-encoding") {
            if is_chunked || !val.eq_ignore_ascii_case("chunked") {
                return Err(LlmError::TransportFailed {
                    detail: "unsupported or duplicate transfer-encoding header".to_owned(),
                });
            }
            is_chunked = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(LlmError::TransportFailed {
                    detail: "duplicate content-length header".to_owned(),
                });
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(LlmError::TransportFailed {
                    detail: "invalid content-length header".to_owned(),
                });
            }
            let cl: usize = val.parse().map_err(|_| LlmError::TransportFailed {
                detail: "content-length overflow".to_owned(),
            })?;
            content_length = Some(cl);
        }
    }
    if is_chunked && content_length.is_some() {
        return Err(LlmError::TransportFailed {
            detail: "conflicting transfer-encoding and content-length headers".to_owned(),
        });
    }
    Ok((status, is_chunked, content_length))
}

async fn read_sse_body_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    is_chunked: bool,
    chunk_rem: &mut usize,
    chunk_eof: &mut bool,
    pending: &mut Vec<u8>,
    silence: std::time::Duration,
) -> Result<Option<String>, LlmError> {
    if !is_chunked {
        return read_bounded_line(reader, MAX_SSE_LINE_BYTES, silence).await;
    }
    use tokio::io::AsyncReadExt;
    let mut empty_size_lines = 0usize;
    loop {
        if let Some(pos) = pending.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = pending.drain(..=pos).collect();
            let line = String::from_utf8(line_bytes).map_err(|_| LlmError::TransportFailed {
                detail: "non-UTF-8 chunked SSE line".to_owned(),
            })?;
            return Ok(Some(line));
        }
        if *chunk_eof {
            if pending.is_empty() {
                return Ok(None);
            }
            let line_bytes = std::mem::take(pending);
            let line = String::from_utf8(line_bytes).map_err(|_| LlmError::TransportFailed {
                detail: "non-UTF-8 chunked SSE line".to_owned(),
            })?;
            return Ok(Some(line));
        }
        if *chunk_rem == 0 {
            // Only the zero-size chunk ends a chunked body. A close before it cut the reply.
            let Some(size_line) = read_bounded_line(reader, 1024, silence).await? else {
                return Err(LlmError::TransportFailed {
                    detail: "truncated chunked response: missing zero chunk".to_owned(),
                });
            };
            let trimmed = size_line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                empty_size_lines += 1;
                if empty_size_lines > 1 {
                    return Err(LlmError::TransportFailed {
                        detail: "malformed chunked response: excessive empty chunk size lines"
                            .to_owned(),
                    });
                }
                continue;
            }
            empty_size_lines = 0;
            let hex = trimmed.split(';').next().unwrap_or("").trim();
            if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(LlmError::TransportFailed {
                    detail: "invalid HTTP chunk size".to_owned(),
                });
            }
            let sz = usize::from_str_radix(hex, 16).map_err(|_| LlmError::TransportFailed {
                detail: "invalid HTTP chunk size".to_owned(),
            })?;
            if sz == 0 {
                *chunk_eof = true;
                if pending.is_empty() {
                    return Ok(None);
                }
                let line_bytes = std::mem::take(pending);
                let line =
                    String::from_utf8(line_bytes).map_err(|_| LlmError::TransportFailed {
                        detail: "non-UTF-8 chunked SSE line".to_owned(),
                    })?;
                return Ok(Some(line));
            }
            *chunk_rem = sz;
        }
        let room = MAX_SSE_LINE_BYTES.saturating_sub(pending.len());
        if room == 0 {
            return Err(LlmError::TransportFailed {
                detail: "SSE line exceeded 256 KiB cap".to_owned(),
            });
        }
        let to_read = (*chunk_rem).min(room).min(4096);
        let mut tmp = vec![0u8; to_read];
        let n = match tokio::time::timeout(silence, reader.read(&mut tmp)).await {
            Ok(res) => res.map_err(|e| LlmError::TransportFailed {
                detail: format!("read chunked SSE body: {e}"),
            })?,
            Err(_) => {
                return Err(LlmError::TransportFailed {
                    detail: "loopback SSE stream timed out".to_owned(),
                });
            }
        };
        if n == 0 {
            return Err(LlmError::TransportFailed {
                detail: "unexpected EOF in chunked SSE body".to_owned(),
            });
        }
        pending.extend_from_slice(&tmp[..n]);
        *chunk_rem -= n;
        if *chunk_rem == 0 {
            let mut crlf = [0u8; 2];
            match tokio::time::timeout(silence, reader.read_exact(&mut crlf)).await {
                Ok(Ok(_)) if crlf == *b"\r\n" => {}
                Ok(Ok(_)) => {
                    return Err(LlmError::TransportFailed {
                        detail: "malformed chunked response: missing CRLF terminator".to_owned(),
                    });
                }
                Ok(Err(_)) => {
                    return Err(LlmError::TransportFailed {
                        detail: "truncated chunked response: EOF before chunk CRLF".to_owned(),
                    });
                }
                Err(_) => {
                    return Err(LlmError::TransportFailed {
                        detail: "loopback SSE stream timed out".to_owned(),
                    });
                }
            }
        }
    }
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

use srx_proto::is_invisible_format as is_bidi_or_tag;

fn sanitize_http_error_snippet(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let mapped = if ch == '\r' || ch == '\n' || ch == '\t' {
            ' '
        } else if ch.is_control() || is_bidi_or_tag(ch) {
            continue;
        } else {
            ch
        };
        if out.len().saturating_add(mapped.len_utf8()) > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out
}

fn decode_http_chunked(data: &[u8], max_bytes: usize) -> Result<Vec<u8>, LlmError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut chunks = 0usize;
    while pos < data.len() {
        let Some(rel_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(LlmError::TransportFailed {
                detail: "malformed chunked response: missing CRLF".to_owned(),
            });
        };
        let line_end = pos + rel_end;
        let size_line =
            std::str::from_utf8(&data[pos..line_end]).map_err(|_| LlmError::TransportFailed {
                detail: "malformed chunked response: non-UTF-8 chunk size".to_owned(),
            })?;
        if size_line
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || (b.is_ascii_control() && b != b'\t'))
        {
            return Err(LlmError::TransportFailed {
                detail: "malformed chunked response: control character in chunk size line"
                    .to_owned(),
            });
        }
        let (size_part, has_ext) = match size_line.split_once(';') {
            Some((s, _)) => (s, true),
            None => (size_line, false),
        };
        let size_hex = if has_ext {
            size_part.trim_end_matches([' ', '\t'])
        } else {
            size_part
        };
        if size_hex.is_empty()
            || size_hex.len() > 16
            || !size_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(LlmError::TransportFailed {
                detail: "malformed chunked response: invalid chunk size".to_owned(),
            });
        }
        let len = usize::from_str_radix(size_hex, 16).map_err(|_| LlmError::TransportFailed {
            detail: "malformed chunked response: chunk size overflow".to_owned(),
        })?;
        pos = line_end + 2;
        if len == 0 {
            let tail = &data[pos..];
            if tail == b"\r\n" {
                return Ok(out);
            }
            let Some(term) = tail.windows(4).position(|w| w == b"\r\n\r\n") else {
                return Err(LlmError::TransportFailed {
                    detail: "malformed chunked response: missing terminator".to_owned(),
                });
            };
            if term + 4 != tail.len() {
                return Err(LlmError::TransportFailed {
                    detail: "malformed chunked response: unexpected trailing bytes".to_owned(),
                });
            }
            if term > MAX_LOOPBACK_TRAILER_BYTES {
                return Err(LlmError::TransportFailed {
                    detail: "malformed chunked response: trailer exceeded size cap".to_owned(),
                });
            }
            let trailers =
                std::str::from_utf8(&tail[..term]).map_err(|_| LlmError::TransportFailed {
                    detail: "malformed chunked response: non-UTF-8 trailer".to_owned(),
                })?;
            let mut trailer_count = 0usize;
            for tline in trailers.split("\r\n") {
                trailer_count = trailer_count.saturating_add(1);
                if trailer_count > MAX_LOOPBACK_TRAILER_LINES {
                    return Err(LlmError::TransportFailed {
                        detail: "malformed chunked response: too many trailer lines".to_owned(),
                    });
                }
                if tline
                    .bytes()
                    .any(|b| b == b'\r' || b == b'\n' || (b.is_ascii_control() && b != b'\t'))
                {
                    return Err(LlmError::TransportFailed {
                        detail: "malformed chunked response: control character in trailer"
                            .to_owned(),
                    });
                }
                let Some((name, _val)) = tline.split_once(':') else {
                    return Err(LlmError::TransportFailed {
                        detail: "malformed chunked response: invalid trailer line".to_owned(),
                    });
                };
                if name.is_empty() || !name.bytes().all(is_http_token_byte) {
                    return Err(LlmError::TransportFailed {
                        detail: "malformed chunked response: invalid trailer name".to_owned(),
                    });
                }
            }
            return Ok(out);
        }
        chunks = chunks.saturating_add(1);
        if chunks > MAX_LOOPBACK_CHUNKS {
            return Err(LlmError::TransportFailed {
                detail: "chunked response exceeded maximum chunk count".to_owned(),
            });
        }
        let new_total = out
            .len()
            .checked_add(len)
            .ok_or_else(|| LlmError::TransportFailed {
                detail: "chunked response length overflow".to_owned(),
            })?;
        if new_total > max_bytes {
            return Err(LlmError::TransportFailed {
                detail: "chunked response exceeded maximum size".to_owned(),
            });
        }
        let end = pos
            .checked_add(len)
            .ok_or_else(|| LlmError::TransportFailed {
                detail: "chunked response offset overflow".to_owned(),
            })?;
        if end > data.len() {
            return Err(LlmError::TransportFailed {
                detail: "truncated chunked response payload".to_owned(),
            });
        }
        out.extend_from_slice(&data[pos..end]);
        pos = end;
        if data.get(pos..pos.saturating_add(2)) != Some(b"\r\n") {
            return Err(LlmError::TransportFailed {
                detail: "malformed chunked response: missing trailing CRLF".to_owned(),
            });
        }
        pos += 2;
    }
    Err(LlmError::TransportFailed {
        detail: "truncated chunked response: missing zero chunk".to_owned(),
    })
}

fn parse_validated_json_schema(raw: &str) -> Result<serde_json::Value, LlmError> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| LlmError::GrammarRejected)?;
    if !val.is_object() {
        return Err(LlmError::GrammarRejected);
    }
    Ok(val)
}

/// Returns the provider error code when `event` reports a failed reply. The outer `Option` is
/// `None` for a normal event, and the inner one is `None` when the event has no code.
fn stream_error_code(event: &serde_json::Value) -> Option<Option<&str>> {
    fn text<'a>(obj: &'a serde_json::Value, key: &str) -> Option<&'a str> {
        obj.get(key).and_then(serde_json::Value::as_str)
    }
    // OpenAI Chat and Anthropic send an `error` object.
    if let Some(err) = event.get("error").filter(|v| !v.is_null()) {
        return Some(text(err, "type").or_else(|| text(err, "code")));
    }
    // The OpenAI Responses API sends one of these events with no `error` object at the top.
    match event.get("type").and_then(serde_json::Value::as_str) {
        Some("error") => Some(text(event, "code")),
        Some("response.failed") => Some(
            event
                .pointer("/response/error")
                .and_then(|err| text(err, "code").or_else(|| text(err, "type"))),
        ),
        _ => None,
    }
}

fn sanitize_stream_error_code(raw: Option<&str>) -> &str {
    raw.filter(|s| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
    .unwrap_or("unknown")
}

fn with_completion_token_limit(body: &str) -> Result<String, LlmError> {
    let mut value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| LlmError::TransportFailed {
            detail: format!("request body encoding: {e}"),
        })?;
    if let Some(object) = value.as_object_mut()
        && let Some(limit) = object.remove("max_tokens")
    {
        object.insert("max_completion_tokens".to_owned(), limit);
    }
    Ok(value.to_string())
}

fn build_loopback_request_body(
    protocol: WireProtocol,
    req: &LlmRequest,
    stream: bool,
) -> Result<String, LlmError> {
    let raw_messages: serde_json::Value = serde_json::from_str(&req.messages_json)
        .unwrap_or_else(|_| serde_json::json!([{ "role": "user", "content": req.messages_json }]));
    let use_cache = req.cache_retention != CacheRetention::None;
    match protocol {
        WireProtocol::AnthropicMessages => {
            let mut system_blocks = Vec::new();
            let mut messages = Vec::new();
            if let serde_json::Value::Array(items) = raw_messages {
                for item in items {
                    let is_system = item
                        .get("role")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|r| r == "system");
                    if is_system {
                        if let Some(content) = item.get("content") {
                            match content {
                                serde_json::Value::String(s) => {
                                    system_blocks.push(serde_json::json!({
                                        "type": "text",
                                        "text": s,
                                    }));
                                }
                                serde_json::Value::Array(arr) => {
                                    system_blocks.extend(arr.iter().cloned());
                                }
                                _ => {}
                            }
                        }
                    } else {
                        messages.push(item);
                    }
                }
            }
            match &req.grammar {
                GrammarConstraint::None | GrammarConstraint::JsonObject => {}
                GrammarConstraint::JsonSchema(s) => {
                    let _ = parse_validated_json_schema(s)?;
                }
                GrammarConstraint::Ebnf(_) => return Err(LlmError::GrammarRejected),
            }
            let mut parsed_tools = parse_anthropic_tools_json(req.tools_json.as_deref());
            let mut breakpoints_used = 0usize;
            if use_cache
                && let Some(ref mut tools) = parsed_tools
                && let Some(last_tool) = tools.last_mut().and_then(serde_json::Value::as_object_mut)
            {
                last_tool.insert(
                    "cache_control".to_owned(),
                    serde_json::json!({ "type": "ephemeral" }),
                );
                breakpoints_used += 1;
            }
            if use_cache
                && breakpoints_used < 4
                && let Some(last) = system_blocks
                    .last_mut()
                    .and_then(serde_json::Value::as_object_mut)
            {
                last.insert(
                    "cache_control".to_owned(),
                    serde_json::json!({ "type": "ephemeral" }),
                );
                breakpoints_used += 1;
            }
            if use_cache && breakpoints_used < 4 && messages.len() >= 2 {
                let target_idx = messages.len() - 2;
                if let Some(obj) = messages[target_idx].as_object_mut()
                    && let Some(content) = obj.remove("content")
                {
                    obj.insert("content".to_owned(), content_to_ephemeral_blocks(content));
                }
            }
            let mut body = serde_json::Map::new();
            body.insert("model".to_owned(), serde_json::json!(req.model_id));
            if !system_blocks.is_empty() {
                body.insert("system".to_owned(), serde_json::Value::Array(system_blocks));
            }
            body.insert("messages".to_owned(), serde_json::Value::Array(messages));
            body.insert(
                "max_tokens".to_owned(),
                serde_json::json!(req.max_output_tokens),
            );
            body.insert("stream".to_owned(), serde_json::json!(stream));
            if let Some(tools) = parsed_tools {
                body.insert("tools".to_owned(), serde_json::Value::Array(tools));
            }
            Ok(serde_json::Value::Object(body).to_string())
        }
        WireProtocol::OpenAiResponses => {
            let mut body = serde_json::Map::new();
            body.insert("model".to_owned(), serde_json::json!(req.model_id));
            body.insert("input".to_owned(), raw_messages);
            body.insert(
                "max_output_tokens".to_owned(),
                serde_json::json!(req.max_output_tokens),
            );
            body.insert("store".to_owned(), serde_json::json!(false));
            body.insert("stream".to_owned(), serde_json::json!(stream));
            if let Some(tools) = parse_responses_tools_json(req.tools_json.as_deref()) {
                body.insert("tools".to_owned(), serde_json::Value::Array(tools));
            }
            Ok(serde_json::Value::Object(body).to_string())
        }
        WireProtocol::OpenAiChat | WireProtocol::SrxRaw => {
            let mut body = serde_json::Map::new();
            body.insert("model".to_owned(), serde_json::json!(req.model_id));
            body.insert("messages".to_owned(), raw_messages);
            body.insert(
                "max_tokens".to_owned(),
                serde_json::json!(req.max_output_tokens),
            );
            body.insert("stream".to_owned(), serde_json::json!(stream));
            if let Some(tools) = parse_openai_tools_json(req.tools_json.as_deref()) {
                body.insert("tools".to_owned(), serde_json::Value::Array(tools));
            }
            if stream {
                body.insert(
                    "stream_options".to_owned(),
                    serde_json::json!({ "include_usage": true }),
                );
            }
            if use_cache && req.prefix_hash.0.0 != [0u8; 32] {
                body.insert(
                    "prompt_cache_key".to_owned(),
                    serde_json::Value::String(hex_32(&req.prefix_hash.0.0)),
                );
            }
            if !use_cache {
                body.insert("cache_prompt".to_owned(), serde_json::json!(false));
            }
            match &req.grammar {
                GrammarConstraint::None => {}
                GrammarConstraint::JsonObject => {
                    body.insert(
                        "response_format".to_owned(),
                        serde_json::json!({ "type": "json_object" }),
                    );
                }
                GrammarConstraint::JsonSchema(s) => {
                    let schema = parse_validated_json_schema(s)?;
                    body.insert(
                        "response_format".to_owned(),
                        serde_json::json!({
                            "type": "json_schema",
                            "json_schema": {
                                "name": "srx_structured_output",
                                "strict": true,
                                "schema": schema,
                            },
                        }),
                    );
                }
                GrammarConstraint::Ebnf(_) => return Err(LlmError::GrammarRejected),
            }
            Ok(serde_json::Value::Object(body).to_string())
        }
    }
}

fn parse_openai_tools_json(raw: Option<&str>) -> Option<Vec<serde_json::Value>> {
    let text = raw?.trim();
    if text.is_empty() {
        return None;
    }
    match serde_json::from_str::<serde_json::Value>(text).ok()? {
        serde_json::Value::Array(items) if !items.is_empty() => Some(items),
        _ => None,
    }
}

/// Converts Chat Completions function tools to the flat Responses shape.
///
/// The Responses API reads `name` and `parameters` at the top level. Without `strict`, it tries
/// strict mode first. Chat Completions does not, thus this function sets `strict` to `false`.
fn parse_responses_tools_json(raw: Option<&str>) -> Option<Vec<serde_json::Value>> {
    let items = parse_openai_tools_json(raw)?;
    let converted = items
        .into_iter()
        .map(|item| {
            if item.get("type").and_then(serde_json::Value::as_str) == Some("function")
                && let Some(func) = item.get("function").and_then(serde_json::Value::as_object)
            {
                let mut map = func.clone();
                map.insert("type".to_owned(), serde_json::json!("function"));
                map.entry("strict")
                    .or_insert(serde_json::Value::Bool(false));
                serde_json::Value::Object(map)
            } else {
                item
            }
        })
        .collect();
    Some(converted)
}

fn parse_anthropic_tools_json(raw: Option<&str>) -> Option<Vec<serde_json::Value>> {
    let items = parse_openai_tools_json(raw)?;
    let converted = items
        .into_iter()
        .map(|item| {
            if item.get("type").and_then(serde_json::Value::as_str) == Some("function")
                && let Some(func) = item.get("function")
            {
                let mut map = serde_json::Map::new();
                if let Some(name) = func.get("name") {
                    map.insert("name".to_owned(), name.clone());
                }
                if let Some(desc) = func.get("description") {
                    map.insert("description".to_owned(), desc.clone());
                }
                if let Some(params) = func.get("parameters") {
                    map.insert("input_schema".to_owned(), params.clone());
                }
                serde_json::Value::Object(map)
            } else {
                item
            }
        })
        .collect();
    Some(converted)
}

fn json_u32(val: &serde_json::Value, key: &str) -> u32 {
    val.get(key)
        .and_then(serde_json::Value::as_u64)
        .map(|n| n.min(u32::MAX as u64) as u32)
        .unwrap_or(0)
}

fn merge_loopback_usage(acc: &mut LlmUsage, val: &serde_json::Value) {
    let timings = val.get("timings").filter(|v| !v.is_null());
    let usage_objs = [
        val.pointer("/message/usage").filter(|v| !v.is_null()),
        val.get("usage").filter(|v| !v.is_null()),
    ];
    for u in usage_objs.into_iter().flatten() {
        let cached = u
            .get("prompt_tokens_details")
            .map(|d| json_u32(d, "cached_tokens"))
            .filter(|&v| v > 0)
            .or_else(|| Some(json_u32(u, "prompt_cache_hit_tokens")).filter(|&v| v > 0))
            .or_else(|| Some(json_u32(u, "cache_read_input_tokens")).filter(|&v| v > 0))
            .or_else(|| timings.map(|t| json_u32(t, "cache_n")).filter(|&v| v > 0))
            .unwrap_or(0);
        let write = json_u32(u, "cache_creation_input_tokens");
        let input = {
            let p = json_u32(u, "prompt_tokens");
            let i = json_u32(u, "input_tokens");
            if p > 0 {
                p
            } else if i > 0 {
                i
            } else if let Some(t) = timings {
                let pn = json_u32(t, "prompt_n");
                if pn > 0 { cached.saturating_add(pn) } else { 0 }
            } else {
                0
            }
        };
        let output = {
            let c = json_u32(u, "completion_tokens");
            let o = json_u32(u, "output_tokens");
            if c > 0 {
                c
            } else if o > 0 {
                o
            } else {
                timings.map(|t| json_u32(t, "predicted_n")).unwrap_or(0)
            }
        };
        if input > 0 {
            acc.input_tokens = input;
        }
        if cached > 0 {
            acc.cached_input_tokens = cached;
        }
        if write > 0 {
            acc.cache_creation_input_tokens = write;
        }
        acc.output_tokens = acc.output_tokens.max(output);
    }
    if usage_objs.iter().all(Option::is_none)
        && let Some(t) = timings
    {
        let cached = json_u32(t, "cache_n");
        let prompt_n = json_u32(t, "prompt_n");
        let predicted_n = json_u32(t, "predicted_n");
        let input = cached.saturating_add(prompt_n);
        if input > 0 {
            acc.input_tokens = input;
        }
        if cached > 0 {
            acc.cached_input_tokens = cached;
        }
        acc.output_tokens = acc.output_tokens.max(predicted_n);
    }
}

/// Extracts one SSE text delta from an OpenAI chat, OpenAI Responses, or Anthropic frame.
fn sse_text_delta(val: &serde_json::Value) -> Option<&str> {
    val.pointer("/choices/0/delta/content")
        .or_else(|| val.pointer("/delta/text"))
        .or_else(|| {
            (val.get("type").and_then(serde_json::Value::as_str)
                == Some("response.output_text.delta"))
            .then(|| val.get("delta"))
            .flatten()
        })
        .and_then(serde_json::Value::as_str)
}

const MAX_SSE_TOOL_CALLS: usize = 16;
const MAX_SSE_TOOL_ARGS_BYTES: usize = 256 * 1024;

#[derive(Default)]
struct PendingSseToolCall {
    id: String,
    name: String,
    arguments: String,
}

/// Accumulates streamed native tool-call deltas across OpenAI Chat, OpenAI Responses, and Anthropic SSE frames.
#[derive(Default)]
pub(crate) struct SseToolCallAccumulator {
    calls: std::collections::BTreeMap<usize, PendingSseToolCall>,
}

impl SseToolCallAccumulator {
    fn entry_for(&mut self, index: usize) -> Option<&mut PendingSseToolCall> {
        if !self.calls.contains_key(&index) && self.calls.len() >= MAX_SSE_TOOL_CALLS {
            return None;
        }
        Some(self.calls.entry(index).or_default())
    }

    fn append_capped(dst: &mut String, chunk: &str, cap: usize) {
        if chunk.is_empty() || dst.len() >= cap {
            return;
        }
        let remain = cap - dst.len();
        let mut end = chunk.len().min(remain);
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        dst.push_str(&chunk[..end]);
    }

    pub(crate) fn ingest_sse_value(&mut self, val: &serde_json::Value) -> bool {
        let mut saw_tool_delta = false;

        // OpenAI Chat Completions SSE: choices[0].delta.tool_calls[]
        if let Some(arr) = val
            .pointer("/choices/0/delta/tool_calls")
            .and_then(serde_json::Value::as_array)
        {
            for item in arr {
                let idx = item
                    .get("index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                let Some(entry) = self.entry_for(idx) else {
                    continue;
                };
                if let Some(id) = item
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    entry.id = id.to_owned();
                }
                if let Some(name) = item
                    .pointer("/function/name")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    Self::append_capped(&mut entry.name, name, 256);
                }
                if let Some(args) = item
                    .pointer("/function/arguments")
                    .and_then(serde_json::Value::as_str)
                {
                    Self::append_capped(&mut entry.arguments, args, MAX_SSE_TOOL_ARGS_BYTES);
                }
                saw_tool_delta = true;
            }
        }

        // Anthropic Messages SSE: content_block_start (tool_use) + content_block_delta (input_json_delta)
        match val.get("type").and_then(serde_json::Value::as_str) {
            Some("content_block_start")
                if val
                    .pointer("/content_block/type")
                    .and_then(serde_json::Value::as_str)
                    == Some("tool_use") =>
            {
                let idx = val
                    .get("index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                if let Some(entry) = self.entry_for(idx) {
                    if let Some(id) = val
                        .pointer("/content_block/id")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        entry.id = id.to_owned();
                    }
                    if let Some(name) = val
                        .pointer("/content_block/name")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        entry.name = name.to_owned();
                    }
                    saw_tool_delta = true;
                }
            }
            Some("content_block_delta")
                if val
                    .pointer("/delta/type")
                    .and_then(serde_json::Value::as_str)
                    == Some("input_json_delta") =>
            {
                let idx = val
                    .get("index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                if let Some(partial) = val
                    .pointer("/delta/partial_json")
                    .and_then(serde_json::Value::as_str)
                    && let Some(entry) = self.entry_for(idx)
                {
                    Self::append_capped(&mut entry.arguments, partial, MAX_SSE_TOOL_ARGS_BYTES);
                    saw_tool_delta = true;
                }
            }
            // OpenAI Responses SSE: response.output_item.added (function_call) + response.function_call_arguments.delta
            Some("response.output_item.added")
                if val
                    .pointer("/item/type")
                    .and_then(serde_json::Value::as_str)
                    == Some("function_call") =>
            {
                let idx = val
                    .get("output_index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                if let Some(entry) = self.entry_for(idx) {
                    if let Some(id) = val
                        .pointer("/item/call_id")
                        .or_else(|| val.pointer("/item/id"))
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        entry.id = id.to_owned();
                    }
                    if let Some(name) = val
                        .pointer("/item/name")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        entry.name = name.to_owned();
                    }
                    saw_tool_delta = true;
                }
            }
            Some("response.function_call_arguments.delta") => {
                let idx = val
                    .get("output_index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                if let Some(delta) = val.get("delta").and_then(serde_json::Value::as_str)
                    && let Some(entry) = self.entry_for(idx)
                {
                    Self::append_capped(&mut entry.arguments, delta, MAX_SSE_TOOL_ARGS_BYTES);
                    saw_tool_delta = true;
                }
            }
            _ => {}
        }

        saw_tool_delta
    }

    pub(crate) fn into_fenced_block(self) -> Option<String> {
        let mut items = Vec::new();
        for (idx, call) in self.calls {
            if call.name.trim().is_empty() {
                continue;
            }
            let id = if call.id.is_empty() {
                format!("call-{idx}")
            } else {
                call.id
            };
            let args = if call.arguments.trim().is_empty() {
                "{}"
            } else {
                call.arguments.as_str()
            };
            items.push(serde_json::json!({
                "id": id,
                "function": {
                    "name": call.name,
                    "arguments": args,
                }
            }));
        }
        if items.is_empty() {
            return None;
        }
        let payload = serde_json::json!({ "tool_calls": items }).to_string();
        Some(format!("\n```srx-tool\n{payload}\n```\n"))
    }
}

impl LoopbackProxyTransport {
    /// Creates a strictly loopback HTTP/1.1 transport.
    pub fn new(host: &str, port: u16) -> Result<Self, LlmError> {
        let ip: std::net::IpAddr = host.parse().map_err(|_| LlmError::NonLoopbackRejected {
            endpoint: format!("{host}:{port}"),
        })?;
        if !ip.is_loopback() || port == 0 {
            return Err(LlmError::NonLoopbackRejected {
                endpoint: format!("{host}:{port}"),
            });
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            protocol: WireProtocol::OpenAiChat,
            upstream_host: None,
            upstream_port: None,
            receipt_seed: None,
            request_path: None,
            idle_timeout: LOOPBACK_IDLE_TIMEOUT,
            first_byte_timeout: LOOPBACK_FIRST_BYTE_TIMEOUT,
        })
    }

    /// Overrides the protocol default path for OpenAI-compatible bases such as `/api/v1`.
    pub fn with_request_path(mut self, path: &str) -> Result<Self, LlmError> {
        if !path.starts_with('/')
            || path.len() > 512
            || !path.bytes().all(|b| b.is_ascii_graphic())
            || path.contains("//")
            || path.contains(['?', '#', '\\', '%', ';'])
            || path.chars().any(is_bidi_or_tag)
            || path.split('/').any(|seg| seg == "." || seg == "..")
        {
            return Err(LlmError::TransportFailed {
                detail: "invalid request path".to_owned(),
            });
        }
        self.request_path = Some(path.to_owned());
        Ok(self)
    }

    /// Sets the longest silence that [`LlmTransport::stream`] and `complete`
    /// accept, and that [`LlmTransport::stream_events`] accepts mid-stream once
    /// the first byte has arrived.
    #[must_use]
    pub fn with_idle_timeout(mut self, idle: std::time::Duration) -> Self {
        self.idle_timeout = idle;
        self
    }

    /// Sets the longest silence [`LlmTransport::stream_events`] accepts before
    /// the first streamed byte arrives.
    #[must_use]
    pub fn with_first_byte_timeout(mut self, first_byte: std::time::Duration) -> Self {
        self.first_byte_timeout = first_byte;
        self
    }

    fn request_path(&self) -> &str {
        self.request_path
            .as_deref()
            .unwrap_or_else(|| loopback_request_path(self.protocol))
    }

    /// Selects the wire dialect for requests and responses.
    pub fn with_protocol(mut self, protocol: WireProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Sets the pinned upstream `Host` header used when talking to `srx-proxy`.
    pub fn with_upstream_host(mut self, host: &str) -> Result<Self, LlmError> {
        if host.is_empty()
            || host.len() > 253
            || !host.is_ascii()
            || host.trim() != host
            || host.starts_with('.')
            || host.ends_with('.')
            || host.contains("..")
            || host.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || is_bidi_or_tag(c)
                    || matches!(c, '/' | ':' | '@' | '\\' | ';' | '?' | '#')
            })
        {
            return Err(LlmError::TransportFailed {
                detail: "invalid upstream host".to_owned(),
            });
        }
        self.upstream_host = Some(host.to_ascii_lowercase());
        Ok(self)
    }

    /// Sets the upstream HTTPS port included in `Host` when non-default (`!= 443`).
    pub fn with_upstream_port(mut self, port: u16) -> Result<Self, LlmError> {
        if port == 0 {
            return Err(LlmError::TransportFailed {
                detail: "invalid upstream port".to_owned(),
            });
        }
        self.upstream_port = Some(port);
        Ok(self)
    }

    /// Attaches a receipt signing seed for `srx-proxy` declassification checks.
    pub fn with_receipt_seed(mut self, seed: [u8; 32]) -> Self {
        self.receipt_seed = Some(zeroize::Zeroizing::new(seed));
        self
    }

    fn build_http_request(
        &self,
        account: &AccountHandle,
        req: &LlmRequest,
        stream: bool,
    ) -> Result<(std::net::SocketAddr, String), LlmError> {
        let (addr, _) =
            validate_loopback_request(&self.host, self.port, self.protocol, account, req, stream)?;
        let path = self.request_path();
        let mut body = build_loopback_request_body(self.protocol, req, stream)?;
        // OpenAI deprecates `max_tokens`; other compatible servers still expect it.
        if self.protocol == WireProtocol::OpenAiChat
            && self.upstream_host.as_deref() == Some("api.openai.com")
        {
            body = with_completion_token_limit(&body)?;
        }
        let host_hdr = loopback_host_header(
            &self.host,
            self.port,
            self.upstream_host.as_deref(),
            self.upstream_port,
        );
        let anth_hdr = if self.protocol == WireProtocol::AnthropicMessages {
            format!("anthropic-version: {ANTHROPIC_API_VERSION}\r\n")
        } else {
            String::new()
        };
        let receipt_hdr = if let Some(seed) = self.receipt_seed.as_ref() {
            let scope_host = self.upstream_host.as_deref().unwrap_or(self.host.as_str());
            let scope = format!("https://{scope_host}{path}");
            let receipt = sign_loopback_receipt(seed, body.as_bytes(), &scope)?;
            format!("X-Srx-Declassification-Receipt: {receipt}\r\n")
        } else {
            String::new()
        };
        let http_req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{anth_hdr}{receipt_hdr}X-Srx-Account: {}\r\n\r\n{body}",
            body.len(),
            account.0
        );
        Ok((addr, http_req))
    }

    async fn send_http(
        &self,
        account: &AccountHandle,
        req: &LlmRequest,
        stream: bool,
    ) -> Result<(u16, String), LlmError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if account.0.trim().is_empty()
            || account.0.len() > MAX_LOOPBACK_ACCOUNT_BYTES
            || account
                .0
                .chars()
                .any(|c| c == '\0' || c.is_control() || is_bidi_or_tag(c))
        {
            return Err(LlmError::TransportFailed {
                detail: "invalid, control, or bidi/tag character in account handle".to_owned(),
            });
        }
        let (addr, http_req) = self.build_http_request(account, req, stream)?;
        const MAX_BODY: usize = 4 * 1024 * 1024;
        let timed_out = |_| LlmError::TransportFailed {
            detail: "loopback HTTP request timed out".to_owned(),
        };
        // A long generation is healthy while bytes arrive: bound silence, then total time.
        let raw = tokio::time::timeout(LOOPBACK_MAX_DURATION, async {
            let mut sock =
                tokio::time::timeout(self.idle_timeout, tokio::net::TcpStream::connect(addr))
                    .await
                    .map_err(timed_out)?
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("connect {addr}: {e}"),
                    })?;
            sock.write_all(http_req.as_bytes())
                .await
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("write request: {e}"),
                })?;
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = tokio::time::timeout(self.idle_timeout, sock.read(&mut buf))
                    .await
                    .map_err(timed_out)?
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("read response: {e}"),
                    })?;
                if n == 0 {
                    break;
                }
                if raw.len().saturating_add(n) > MAX_BODY {
                    return Err(LlmError::TransportFailed {
                        detail: "response exceeded 4 MiB cap".to_owned(),
                    });
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Ok::<Vec<u8>, LlmError>(raw)
        })
        .await
        .map_err(timed_out)??;

        let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(LlmError::TransportFailed {
                detail: "malformed HTTP response".to_owned(),
            });
        };
        let head = std::str::from_utf8(&raw[..split]).map_err(|_| LlmError::TransportFailed {
            detail: "non-UTF-8 HTTP response headers".to_owned(),
        })?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().ok_or_else(|| LlmError::TransportFailed {
            detail: "missing HTTP status line".to_owned(),
        })?;
        if status_line.contains('\r') || status_line.contains('\n') {
            return Err(LlmError::TransportFailed {
                detail: "bare CR/LF in HTTP status line".to_owned(),
            });
        }
        let after_ver = status_line
            .strip_prefix("HTTP/1.1 ")
            .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
            .ok_or_else(|| LlmError::TransportFailed {
                detail: "unsupported HTTP response version".to_owned(),
            })?;
        let code_str = after_ver
            .split_once(' ')
            .map_or(after_ver, |(code, _)| code);
        if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(LlmError::TransportFailed {
                detail: "malformed HTTP status code".to_owned(),
            });
        }
        let status: u16 = code_str.parse().map_err(|_| LlmError::TransportFailed {
            detail: "missing HTTP status".to_owned(),
        })?;
        if !(100..=599).contains(&status) {
            return Err(LlmError::TransportFailed {
                detail: "out-of-range HTTP status code".to_owned(),
            });
        }
        let mut is_chunked = false;
        let mut content_length: Option<usize> = None;
        for line in lines {
            if line.contains('\r') || line.contains('\n') {
                return Err(LlmError::TransportFailed {
                    detail: "bare CR/LF in HTTP response header".to_owned(),
                });
            }
            let Some((k, v)) = line.split_once(':') else {
                return Err(LlmError::TransportFailed {
                    detail: "malformed HTTP response header line".to_owned(),
                });
            };
            if k.is_empty() || !k.bytes().all(is_http_token_byte) {
                return Err(LlmError::TransportFailed {
                    detail: "invalid HTTP response header name".to_owned(),
                });
            }
            let val = v.trim_matches(|c| c == ' ' || c == '\t');
            if k.eq_ignore_ascii_case("transfer-encoding") {
                if is_chunked || !val.eq_ignore_ascii_case("chunked") {
                    return Err(LlmError::TransportFailed {
                        detail: "unsupported or duplicate transfer-encoding header".to_owned(),
                    });
                }
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err(LlmError::TransportFailed {
                        detail: "duplicate content-length header".to_owned(),
                    });
                }
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(LlmError::TransportFailed {
                        detail: "invalid content-length header".to_owned(),
                    });
                }
                let cl: usize = val.parse().map_err(|_| LlmError::TransportFailed {
                    detail: "content-length overflow".to_owned(),
                })?;
                if cl > MAX_BODY {
                    return Err(LlmError::TransportFailed {
                        detail: "content-length exceeded 4 MiB cap".to_owned(),
                    });
                }
                content_length = Some(cl);
            }
        }
        if is_chunked && content_length.is_some() {
            return Err(LlmError::TransportFailed {
                detail: "conflicting transfer-encoding and content-length headers".to_owned(),
            });
        }
        let body_bytes = &raw[split + 4..];
        let decoded_body = if is_chunked {
            decode_http_chunked(body_bytes, MAX_BODY)?
        } else {
            if let Some(cl) = content_length
                && body_bytes.len() != cl
            {
                return Err(LlmError::TransportFailed {
                    detail: "HTTP body length mismatch with Content-Length".to_owned(),
                });
            }
            body_bytes.to_vec()
        };
        let resp_body = String::from_utf8_lossy(&decoded_body).into_owned();
        if status == 402 {
            return Err(LlmError::BillingExhausted);
        }
        if status == 401 || status == 403 {
            return Err(LlmError::PermissionDenied { status });
        }
        if status == 429 || status == 529 {
            return Err(LlmError::RateLimited {
                retry_after_ms: 1_000,
            });
        }
        if !(200..300).contains(&status) {
            let snippet = sanitize_http_error_snippet(&resp_body, MAX_LOOPBACK_ERR_SNIPPET_BYTES);
            return Err(LlmError::TransportFailed {
                detail: format!("unexpected HTTP status {status}: {snippet}"),
            });
        }
        Ok((status, resp_body))
    }
}

#[async_trait]
impl LlmTransport for LoopbackProxyTransport {
    async fn complete(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError> {
        let (_status, body) = self.send_http(account, &req, false).await?;
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) {
            let text = if self.protocol == WireProtocol::AnthropicMessages
                && let Some(blocks) = val.get("content").and_then(serde_json::Value::as_array)
            {
                let mut out = String::new();
                for block in blocks {
                    let kind = block.get("type").and_then(serde_json::Value::as_str);
                    if kind != Some("thinking")
                        && let Some(t) = block.get("text").and_then(serde_json::Value::as_str)
                    {
                        out.push_str(t);
                    }
                }
                if out.is_empty() { body.clone() } else { out }
            } else if self.protocol == WireProtocol::OpenAiResponses {
                val.get("output_text")
                    .or_else(|| val.pointer("/output/0/content/0/text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&body)
                    .to_owned()
            } else {
                val.pointer("/choices/0/message/content")
                    .or_else(|| val.pointer("/content/0/text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&body)
                    .to_owned()
            };
            let mut usage = LlmUsage {
                input_tokens: 0,
                cached_input_tokens: 0,
                cache_creation_input_tokens: 0,
                output_tokens: 0,
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            };
            merge_loopback_usage(&mut usage, &val);
            return Ok((text, usage));
        }
        Ok((
            body,
            LlmUsage {
                input_tokens: 0,
                cached_input_tokens: 0,
                cache_creation_input_tokens: 0,
                output_tokens: 0,
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            },
        ))
    }

    async fn stream(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
        cancel: CancelToken,
    ) -> Result<(Vec<StreamChunk>, LlmUsage), LlmError> {
        if cancel.is_cancelled() {
            return Err(LlmError::StreamCancelled);
        }
        let (_status, body) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(LlmError::StreamCancelled),
            res = self.send_http(account, &req, true) => res?,
        };
        let mut chunks = Vec::new();
        let mut seq = 1u64;
        let mut tool_acc = SseToolCallAccumulator::default();
        let mut usage = LlmUsage {
            input_tokens: 0,
            cached_input_tokens: 0,
            cache_creation_input_tokens: 0,
            output_tokens: 0,
            cache_miss_reason: None,
            estimated_usd_micros: 0,
        };
        for line in body.lines() {
            let trimmed = line.trim();
            if let Some(payload) = trimmed.strip_prefix("data:") {
                let data = payload.trim();
                if data == "[DONE]" {
                    break;
                }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(data) {
                    if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
                        let code = sanitize_stream_error_code(
                            err_obj
                                .get("type")
                                .or_else(|| err_obj.get("code"))
                                .and_then(serde_json::Value::as_str),
                        );
                        return Err(LlmError::TransportFailed {
                            detail: format!("loopback stream error: {code}"),
                        });
                    }
                    let _ = tool_acc.ingest_sse_value(&val);
                    merge_loopback_usage(&mut usage, &val);
                    let delta = sse_text_delta(&val).unwrap_or("");
                    if !delta.is_empty() {
                        chunks.push(StreamChunk {
                            seq,
                            text_delta: delta.to_owned(),
                            done: false,
                            usage: None,
                        });
                        seq = seq.saturating_add(1);
                    }
                }
            }
        }
        if let Some(block) = tool_acc.into_fenced_block() {
            chunks.push(StreamChunk {
                seq,
                text_delta: block,
                done: false,
                usage: None,
            });
            seq = seq.saturating_add(1);
        }
        chunks.push(StreamChunk {
            seq,
            text_delta: String::new(),
            done: true,
            usage: Some(usage.clone()),
        });
        Ok((chunks, usage))
    }

    async fn stream_events(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
        cancel: CancelToken,
    ) -> Result<AgentStreamHandle, LlmError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
        let (addr, http_req) = self.build_http_request(account, &req, true)?;
        let (tx, rx) = tokio::sync::mpsc::channel(DEFAULT_AGENT_STREAM_CAPACITY);
        let task_cancel = cancel.clone();
        let first_byte_timeout = self.first_byte_timeout;
        let idle_timeout = self.idle_timeout;

        tokio::spawn(async move {
            if task_cancel.is_cancelled() {
                let _ = tx
                    .send(Ok(StreamEvent::Done(FinishReason::Cancelled)))
                    .await;
                return;
            }
            let connect_res = tokio::select! {
                biased;
                () = task_cancel.cancelled() => {
                    let _ = tx.send(Ok(StreamEvent::Done(FinishReason::Cancelled))).await;
                    return;
                }
                res = tokio::time::timeout(
                    std::time::Duration::from_millis(LOOPBACK_HTTP_TIMEOUT_MS),
                    tokio::net::TcpStream::connect(addr),
                ) => res,
            };
            let mut sock = match connect_res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    let _ = tx
                        .send(Err(LlmError::TransportFailed {
                            detail: format!("connect {addr}: {e}"),
                        }))
                        .await;
                    return;
                }
                Err(_) => {
                    let _ = tx
                        .send(Err(LlmError::TransportFailed {
                            detail: "loopback SSE connect timed out".to_owned(),
                        }))
                        .await;
                    return;
                }
            };
            if let Err(e) = sock.write_all(http_req.as_bytes()).await {
                let _ = tx
                    .send(Err(LlmError::TransportFailed {
                        detail: format!("write request: {e}"),
                    }))
                    .await;
                return;
            }

            let mut reader = BufReader::new(sock);
            let mut head = String::new();
            loop {
                let line_res = tokio::select! {
                    biased;
                    () = task_cancel.cancelled() => {
                        let _ = tx.send(Ok(StreamEvent::Done(FinishReason::Cancelled))).await;
                        return;
                    }
                    res = read_bounded_line(&mut reader, MAX_SSE_HEADER_BYTES, first_byte_timeout) => res,
                };
                let line = match line_res {
                    Ok(Some(l)) => l,
                    Ok(None) => {
                        let _ = tx
                            .send(Err(LlmError::TransportFailed {
                                detail: "malformed HTTP response".to_owned(),
                            }))
                            .await;
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                };
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if head.len().saturating_add(line.len()) > MAX_SSE_HEADER_BYTES {
                    let _ = tx
                        .send(Err(LlmError::TransportFailed {
                            detail: "HTTP response headers exceeded 64 KiB cap".to_owned(),
                        }))
                        .await;
                    return;
                }
                head.push_str(&line);
            }

            let (status, is_chunked, content_length) = match parse_http_response_head(&head) {
                Ok(parsed) => parsed,
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            };
            if !(200..300).contains(&status) {
                let mut err_buf = vec![0u8; MAX_LOOPBACK_ERR_SNIPPET_BYTES];
                let n = match tokio::time::timeout(idle_timeout, reader.read(&mut err_buf)).await {
                    Ok(Ok(read)) => read,
                    _ => 0,
                };
                let body = String::from_utf8_lossy(&err_buf[..n]);
                let err = if status == 402 {
                    LlmError::BillingExhausted
                } else if status == 401 || status == 403 {
                    LlmError::PermissionDenied { status }
                } else if status == 429 || status == 529 {
                    LlmError::RateLimited {
                        retry_after_ms: 1_000,
                    }
                } else {
                    let snippet =
                        sanitize_http_error_snippet(&body, MAX_LOOPBACK_ERR_SNIPPET_BYTES);
                    LlmError::TransportFailed {
                        detail: format!("unexpected HTTP status {status}: {snippet}"),
                    }
                };
                let _ = tx.send(Err(err)).await;
                return;
            }

            let mut seq = 1u64;
            let mut usage = LlmUsage {
                input_tokens: 0,
                cached_input_tokens: 0,
                cache_creation_input_tokens: 0,
                output_tokens: 0,
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            };
            let mut finish_reason = FinishReason::Stop;
            // A clean end arrives as `[DONE]`, `message_stop`, or a non-null
            // `finish_reason`/`stop_reason` value; `saw_finish_value` records that.
            // `saw_finish_key` records that the server uses the `finish_reason`
            // field at all (it sent it, even as null), which tells a cut
            // connection-close stream apart from a markerless clean close (#2136).
            let mut saw_finish_value = false;
            let mut saw_finish_key = false;
            let mut chunk_rem = 0usize;
            let mut chunk_eof = false;
            let mut pending = Vec::new();
            let mut saw_usage = false;
            let mut saw_data = false;
            let mut tool_acc = SseToolCallAccumulator::default();

            loop {
                if task_cancel.is_cancelled() {
                    let _ = tx
                        .send(Ok(StreamEvent::Done(FinishReason::Cancelled)))
                        .await;
                    return;
                }
                let silence = if saw_data {
                    idle_timeout
                } else {
                    first_byte_timeout
                };
                let line_res = tokio::select! {
                    biased;
                    () = task_cancel.cancelled() => {
                        let _ = tx.send(Ok(StreamEvent::Done(FinishReason::Cancelled))).await;
                        return;
                    }
                    res = read_sse_body_line(&mut reader, is_chunked, &mut chunk_rem, &mut chunk_eof, &mut pending, silence) => res,
                };
                let line = match line_res {
                    Ok(Some(l)) => l,
                    Ok(None) => {
                        // The body ended. Chunked framing (a missing zero chunk
                        // fails earlier in the reader) and Content-Length both prove
                        // a complete body, so deliver what arrived. With
                        // connection-close framing the end is ambiguous: if the
                        // server showed it uses `finish_reason` (it sent the field,
                        // even as null) but closed before any value and without
                        // `[DONE]` or `message_stop`, the stream was cut mid-answer
                        // (issue #2136), so report a transport error. A server that
                        // never sends the field ends a complete answer by closing,
                        // so deliver. A close before any data means no reply.
                        if !saw_data {
                            let _ = tx
                                .send(Err(LlmError::TransportFailed {
                                    detail: "stream closed before any reply".to_owned(),
                                }))
                                .await;
                            return;
                        }
                        if !is_chunked
                            && content_length.is_none()
                            && saw_finish_key
                            && !saw_finish_value
                        {
                            let _ = tx
                                .send(Err(LlmError::TransportFailed {
                                    detail: "stream closed before [DONE] or a finish_reason"
                                        .to_owned(),
                                }))
                                .await;
                            return;
                        }
                        break;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                };
                let trimmed = line.trim();
                let Some(payload) = trimmed.strip_prefix("data:") else {
                    continue;
                };
                let data = payload.trim();
                if data == "[DONE]" {
                    break;
                }
                let Ok(val) = serde_json::from_str::<serde_json::Value>(data) else {
                    // A partial or malformed frame (for example a tool call cut in
                    // half) is skipped, so a half-received tool call never runs.
                    continue;
                };
                saw_data = true;
                if let Some(raw_code) = stream_error_code(&val) {
                    let code = sanitize_stream_error_code(raw_code);
                    let _ = tx
                        .send(Err(LlmError::TransportFailed {
                            detail: format!("loopback stream error: {code}"),
                        }))
                        .await;
                    return;
                }
                if tool_acc.ingest_sse_value(&val) {
                    finish_reason = FinishReason::ToolUse;
                }
                if let Some(fr_node) = val
                    .pointer("/choices/0/finish_reason")
                    .or_else(|| val.pointer("/delta/stop_reason"))
                {
                    saw_finish_key = true;
                    if let Some(fr) = fr_node.as_str() {
                        saw_finish_value = true;
                        finish_reason = match fr {
                            "tool_calls" | "tool_use" => FinishReason::ToolUse,
                            "length" | "max_tokens" => FinishReason::Length,
                            _ => finish_reason,
                        };
                    }
                }
                let before = usage.clone();
                merge_loopback_usage(&mut usage, &val);
                if usage != before {
                    saw_usage = true;
                }
                let delta = sse_text_delta(&val).unwrap_or("");
                if !delta.is_empty() {
                    let chunk = StreamChunk {
                        seq,
                        text_delta: delta.to_owned(),
                        done: false,
                        usage: None,
                    };
                    seq = seq.saturating_add(1);
                    if tx.send(Ok(StreamEvent::Delta(chunk))).await.is_err() {
                        return;
                    }
                }
                if val.get("type").and_then(serde_json::Value::as_str) == Some("message_stop") {
                    break;
                }
            }

            if let Some(block) = tool_acc.into_fenced_block() {
                let chunk = StreamChunk {
                    seq,
                    text_delta: block,
                    done: true,
                    usage: None,
                };
                if tx.send(Ok(StreamEvent::Delta(chunk))).await.is_err() {
                    return;
                }
            }

            if saw_usage || usage.input_tokens > 0 || usage.output_tokens > 0 {
                let _ = tx
                    .send(Ok(StreamEvent::Usage(usage, UsageSource::ProviderExact)))
                    .await;
            }
            let _ = tx.send(Ok(StreamEvent::Done(finish_reason))).await;
        });

        Ok(AgentStreamHandle::new(rx, cancel))
    }

    async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
        Ok(())
    }
}

/// Redacted log wrapper around `srx_proto::SessionId`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RedactedSessionId(pub SessionId);

impl fmt::Debug for RedactedSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId([redacted-16b])")
    }
}

/// Turn admission mode for operator messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InboxMode {
    Steer,
    Queue,
}

/// Token budget for system prompt assembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PromptBudget {
    Minimal,
    Full,
}

/// Execution tier for native and optional BYO CLI agents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ByoExecutionTier {
    NativeCedar,
    ByoProxyInjected,
    ByoOAuthEscrow,
}

/// Signal source that authorizes a [`FencedSessionPivot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PivotSource {
    Hook,
    Osc7501Fallback,
}

/// Fallback window (`120 s`) before `OSC 7501` idle detection authorizes a pivot.
pub const OSC7501_FALLBACK_WINDOW_MS: u64 = 120_000;

/// Direction of a fenced session pivot transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FencedPivotDirection {
    ToPtyResume,
    ToChatUi,
}

/// Fail-closed rejection returned by [`FencedSessionPivot::authorize_transition`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FencedPivotError {
    #[error("session idle fence is not confirmed")]
    IdleFenceNotConfirmed,
    #[error("provider_session_id cannot be empty")]
    EmptyProviderSessionId,
    #[error("OSC 7501 fallback window not elapsed ({elapsed_ms} ms < {required_ms} ms)")]
    Osc7501WindowNotElapsed { elapsed_ms: u64, required_ms: u64 },
    #[error("fence token mismatch: expected {expected}, actual {actual}")]
    FenceTokenMismatch { expected: u64, actual: u64 },
    #[error("session is already in the requested mode")]
    AlreadyInTargetMode,
}

/// Fenced pivot record that moves between Chat-UI and interactive `srx-pty --resume`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FencedSessionPivot {
    pub provider_session_id: String,
    pub tier: ByoExecutionTier,
    pub source: PivotSource,
    pub idle_fence_confirmed: bool,
    pub elapsed_since_output_ms: u64,
}

impl FencedSessionPivot {
    /// Checks whether the session may pivot safely at a turn boundary.
    pub fn can_pivot(&self) -> bool {
        if !self.idle_fence_confirmed || self.provider_session_id.trim().is_empty() {
            return false;
        }
        match self.source {
            PivotSource::Hook => true,
            PivotSource::Osc7501Fallback => {
                self.elapsed_since_output_ms >= OSC7501_FALLBACK_WINDOW_MS
            }
        }
    }

    /// Validates fencing token, mode direction, and idle authorization, returning the next token.
    pub fn authorize_transition(
        &self,
        expected_token: u64,
        current_token: u64,
        in_pty: bool,
        direction: FencedPivotDirection,
    ) -> Result<u64, FencedPivotError> {
        if !self.idle_fence_confirmed {
            return Err(FencedPivotError::IdleFenceNotConfirmed);
        }
        if self.provider_session_id.trim().is_empty() {
            return Err(FencedPivotError::EmptyProviderSessionId);
        }
        if self.source == PivotSource::Osc7501Fallback
            && self.elapsed_since_output_ms < OSC7501_FALLBACK_WINDOW_MS
        {
            return Err(FencedPivotError::Osc7501WindowNotElapsed {
                elapsed_ms: self.elapsed_since_output_ms,
                required_ms: OSC7501_FALLBACK_WINDOW_MS,
            });
        }
        if expected_token != current_token {
            return Err(FencedPivotError::FenceTokenMismatch {
                expected: expected_token,
                actual: current_token,
            });
        }
        let already_in_target = match direction {
            FencedPivotDirection::ToPtyResume => in_pty,
            FencedPivotDirection::ToChatUi => !in_pty,
        };
        if already_in_target {
            return Err(FencedPivotError::AlreadyInTargetMode);
        }
        Ok(current_token.saturating_add(1))
    }
}

/// Three-value tool response aligned with lossless CAS compaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolResult {
    pub output_summary: String,
    pub cas_hash: Option<BlobDigest>,
    pub raw_byte_len: u64,
    pub trust_rank: TrustRank,
    pub metadata_json: String,
}

/// Delta-only disk-backed browser snapshot handle (`W-07`, `V-AGT-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSnapshotRef {
    pub snapshot_id: ContentDigest,
    pub delta_from: Option<ContentDigest>,
    pub element_refs_digest: ContentDigest,
    pub inline_token_cap: u32,
}

impl BrowserSnapshotRef {
    pub const DEFAULT_INLINE_TOKEN_CAP: u32 = 1500;
}

/// Four-mode scope rule for `AGENTS.md` and `.srx/rules/*.md` (`U-02`, `V-AGT-10`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RuleApplyMode {
    AlwaysApply,
    GlobMatch { globs: Vec<String> },
    Relevance,
    Manual,
}

/// Canonical per-mode and per-session MCP server allowlist re-exported from `srx-proto` (`U-05`).
pub use srx_proto::McpScopePolicy;

/// Compact tool stub for lazy discovery (`50-100` tokens).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStub {
    pub name: String,
    pub summary_stub: String,
    pub schema_digest: BlobDigest,
}

/// Deterministic invariant snapshot captured before compaction (`U-06`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreCompressSnapshot {
    pub session_id: SessionId,
    pub snapshot_digest: ContentDigest,
    pub invariants: Vec<String>,
    pub open_task_ids: Vec<String>,
    pub captured_ns: i64,
}

/// Outbound `ACP` event that separates stable `v1` calls from draft `v2` extensions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AcpEvent {
    V1TextDelta {
        seq: u64,
        text: String,
    },
    V1DiffPreview {
        seq: u64,
        change_id: ChangeId,
        unified_diff: String,
    },
    V2PlanUpdate {
        seq: u64,
        dag_json: String,
    },
    V2SubagentState {
        seq: u64,
        child_session: SessionId,
        state: String,
    },
}

/// Supported account providers that switch opaque handles (`FF-030`, `FF-031`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AccountProvider {
    Claude,
    Codex,
    OpenCode,
    Agy,
    Devin,
    CursorApiKey,
    GrokApiKey,
    OpenAiApiKey,
    AnthropicApiKey,
    GeminiApiKey,
    DeepSeekApiKey,
    MistralApiKey,
    OpenRouterApiKey,
}

/// Complete list of all `13` supported account and quota providers (`FF-031`).
pub const ALL_ACCOUNT_PROVIDERS: [AccountProvider; 13] = [
    AccountProvider::Claude,
    AccountProvider::Codex,
    AccountProvider::OpenCode,
    AccountProvider::Agy,
    AccountProvider::Devin,
    AccountProvider::CursorApiKey,
    AccountProvider::GrokApiKey,
    AccountProvider::OpenAiApiKey,
    AccountProvider::AnthropicApiKey,
    AccountProvider::GeminiApiKey,
    AccountProvider::DeepSeekApiKey,
    AccountProvider::MistralApiKey,
    AccountProvider::OpenRouterApiKey,
];

impl AccountProvider {
    /// Returns the stable lowercase provider identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Agy => "agy",
            Self::Devin => "devin",
            Self::CursorApiKey => "cursor-api-key",
            Self::GrokApiKey => "grok-api-key",
            Self::OpenAiApiKey => "openai-api-key",
            Self::AnthropicApiKey => "anthropic-api-key",
            Self::GeminiApiKey => "gemini-api-key",
            Self::DeepSeekApiKey => "deepseek-api-key",
            Self::MistralApiKey => "mistral-api-key",
            Self::OpenRouterApiKey => "openrouter-api-key",
        }
    }
}

/// Snapshot that tracks rate limits and quotas from response headers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaWindow {
    pub provider_id: String,
    pub remaining_requests: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub reset_credits: Option<u64>,
    pub reset_at_ns: i64,
}

/// Supported git forge ecosystems (`V-AGT-23`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForgeKind {
    GitHub,
    GitLab,
    BitbucketCloud,
    AzureDevOps,
    Gitea,
}

/// Summary of one pull request returned by a [`ForgeProvider`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestSummary {
    pub number: u64,
    pub title: String,
    pub head_ref: String,
    pub base_ref: String,
    pub state: String,
}

/// Summary of one open issue returned by a [`ForgeProvider`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueSummary {
    pub number: u64,
    pub title: String,
    pub state: String,
    pub url: String,
}

/// Result when a [`ForgeProvider`] creates one issue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedIssue {
    pub number: u64,
    pub url: String,
}

/// Typed errors emitted by `srx-agent`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AgentError {
    #[error("stale hash anchor at line {line}")]
    StaleAnchor { line: u32 },
    #[error("policy denied action: {reason}")]
    PolicyDenied { reason: String },
    #[error("cas blob not found")]
    CasNotFound,
    #[error("prompt budget exceeded: {tokens} tokens")]
    PromptBudgetExceeded { tokens: u32 },
    #[error("compaction spiral limit reached: {count}")]
    CompactionSpiral { count: u8 },
    #[error("goal loop halted: {reason}")]
    GoalHalted { reason: String },
    #[error("loop thrash detected: {reason}")]
    LoopThrash { reason: String },
    #[error("foreign origin redirect blocked: {target}")]
    OriginMismatch { target: String },
    #[error("digest mismatch for report confirmation")]
    DigestMismatch,
    #[error("secret detected in outbound payload")]
    SecretBlocked,
    #[error("checkpoint not found for turn {turn_id}")]
    CheckpointNotFound { turn_id: u64 },
    #[error("transport failed: {detail}")]
    TransportFailed { detail: String },
}

/// Zero-dependency seam for tool execution backends (`design/roadmap.md` Section 3.3).
#[async_trait]
pub trait ToolProvider: Send + Sync + 'static {
    async fn execute(&self, tool_name: &str, args_json: &str) -> Result<ToolResult, AgentError>;
}

/// Zero-dependency seam for repository inspection backends.
#[async_trait]
pub trait RepoInspector: Send + Sync + 'static {
    async fn read_head_file(&self, rel_path: &str) -> Result<Option<String>, AgentError>;
}

/// Zero-dependency seam for read-only issue trackers.
#[async_trait]
pub trait IssueTrackerProvider: Send + Sync + 'static {
    async fn search_issues(&self, query: &str, limit: u16)
    -> Result<Vec<IssueSummary>, AgentError>;
}

/// Zero-dependency seam that keeps `srx-onnx` and `ort` out of `srx-agent`.
#[async_trait]
pub trait OnnxProvider: Send + Sync + 'static {
    async fn embed(&self, text: &str) -> Result<Vec<f32>, AgentError>;
}

/// Lossless byte-span reader exposed to the agent loop.
#[async_trait]
pub trait CasStore: Send + Sync + 'static {
    async fn put(&self, bytes: &[u8]) -> Result<BlobDigest, AgentError>;
    async fn read_cas_span(
        &self,
        hash: BlobDigest,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, AgentError>;
}

/// Deterministic pre-compaction lifecycle hook (`U-06`).
#[async_trait]
pub trait PreCompressHook: Send + Sync + 'static {
    async fn snapshot_before_compress(
        &self,
        session_id: SessionId,
        invariants: Vec<String>,
        open_task_ids: Vec<String>,
    ) -> Result<PreCompressSnapshot, AgentError>;
}

#[async_trait]
impl PreCompressHook for std::sync::Arc<dyn PreCompressHook> {
    async fn snapshot_before_compress(
        &self,
        session_id: SessionId,
        invariants: Vec<String>,
        open_task_ids: Vec<String>,
    ) -> Result<PreCompressSnapshot, AgentError> {
        (**self)
            .snapshot_before_compress(session_id, invariants, open_task_ids)
            .await
    }
}

/// Default deterministic [`PreCompressHook`] that hashes JCS-encoded invariants and open tasks.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultPreCompressHook;

#[async_trait]
impl PreCompressHook for DefaultPreCompressHook {
    async fn snapshot_before_compress(
        &self,
        session_id: SessionId,
        invariants: Vec<String>,
        open_task_ids: Vec<String>,
    ) -> Result<PreCompressSnapshot, AgentError> {
        let jcs = srx_kernel::to_jcs(&serde_json::json!({
            "session_id": session_id,
            "invariants": invariants,
            "open_task_ids": open_task_ids,
        }))
        .map_err(|e| AgentError::PolicyDenied {
            reason: format!("pre-compress jcs failed: {e}"),
        })?;
        let snapshot_digest = crate::sha256_blob(jcs.as_bytes()).0;
        let captured_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        Ok(PreCompressSnapshot {
            session_id,
            snapshot_digest,
            invariants,
            open_task_ids,
            captured_ns,
        })
    }
}

/// Sandboxed command execution boundary for built-in workspace tools.
pub trait CommandRunner: Send + Sync + 'static {
    /// Executes `program` with `args` inside `cwd` under the requested sandbox and egress tier.
    #[allow(clippy::too_many_arguments)]
    fn run(
        &self,
        program: &str,
        args: &[String],
        cwd: &std::path::Path,
        sandbox: srx_proto::SandboxTier,
        egress: srx_proto::EgressTier,
        max_output_bytes: usize,
        timeout: std::time::Duration,
    ) -> Result<String, String>;

    /// Like [`CommandRunner::run`], but stops the process group soon after
    /// `cancel` fires. The default ignores `cancel` and runs to completion.
    #[allow(clippy::too_many_arguments)]
    fn run_cancellable(
        &self,
        program: &str,
        args: &[String],
        cwd: &std::path::Path,
        sandbox: srx_proto::SandboxTier,
        egress: srx_proto::EgressTier,
        max_output_bytes: usize,
        timeout: std::time::Duration,
        cancel: &CancelToken,
    ) -> Result<String, String> {
        let _ = cancel;
        self.run(
            program,
            args,
            cwd,
            sandbox,
            egress,
            max_output_bytes,
            timeout,
        )
    }
}

/// Isolation trait that wraps `srx-mcp` behind `AgentPolicyGate` (`U-05`).
#[async_trait]
pub trait McpBridge: Send + Sync + 'static {
    async fn list_tool_stubs(&self, server_id: &str) -> Result<Vec<ToolStub>, AgentError>;
    async fn mcp_search(
        &self,
        scope: &McpScopePolicy,
        query: &str,
        limit: usize,
        policy_applied: bool,
    ) -> Result<Vec<ToolStub>, AgentError>;
    async fn list_prompts(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        policy_applied: bool,
    ) -> Result<Vec<ToolStub>, AgentError>;
    async fn read_resource(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        uri: &str,
        policy_applied: bool,
    ) -> Result<ToolResult, AgentError>;
    async fn call_tool(
        &self,
        server_id: &str,
        tool_name: &str,
        args_json: &str,
        policy_applied: bool,
    ) -> Result<ToolResult, AgentError>;
}

/// Outbound contract that speaks `ACP v1` core and isolated `v2` extensions.
#[async_trait]
pub trait AcpClient: Send + Sync + 'static {
    async fn emit_update(&self, session: SessionId, event: AcpEvent) -> Result<(), AgentError>;
    async fn request_approval(
        &self,
        session: SessionId,
        risk: ActionRisk,
        summary: String,
    ) -> Result<PolicyVerdict, AgentError>;
}

/// Opaque account handle store (zero plaintext secret reads).
#[async_trait]
pub trait AccountProfileStore: Send + Sync + 'static {
    async fn list_handles(
        &self,
        provider: AccountProvider,
    ) -> Result<Vec<AccountHandle>, AgentError>;
    async fn activate_handle(
        &self,
        provider: AccountProvider,
        handle: &AccountHandle,
    ) -> Result<(), AgentError>;
}

/// Rate-limit header tracker.
pub trait QuotaTracker: Send + Sync {
    fn record_headers(&self, provider_id: &str, headers: &[(String, String)], now_ns: i64);
    fn snapshot(&self, provider_id: &str) -> Option<QuotaWindow>;
}

/// Unified five-forge interface invoked strictly through host `srx-proxy`.
#[async_trait]
pub trait ForgeProvider: Send + Sync + 'static {
    async fn negotiate_version(
        &self,
        policy: &crate::ForgeOriginPolicy,
    ) -> Result<String, AgentError>;
    async fn fetch_pull_request(
        &self,
        repo: &str,
        number: u64,
    ) -> Result<PullRequestSummary, AgentError>;
    async fn merge_stack_through(
        &self,
        stack_id: &str,
        receipt: &ApprovalReceipt,
    ) -> Result<(), AgentError>;
    async fn search_open_issues(
        &self,
        repo: &str,
        query: &str,
        limit: u16,
    ) -> Result<Vec<IssueSummary>, AgentError>;
    async fn create_issue(
        &self,
        repo: &str,
        draft: &ReportDraft,
        confirmed_sha256: &Sha256Digest,
    ) -> Result<CreatedIssue, AgentError>;
}

/// Journal entry state for crash-safe tool reconciliation (`V-AGT-20`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolExecState {
    Dispatched,
    Completed { digest: ContentDigest },
    Reconciled { note: String },
}

/// One row inside [`crate::ToolExecJournal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolExecRecord {
    pub idempotency_key: IdempotencyKey,
    pub tool_name: String,
    pub state: ToolExecState,
}

/// Closed `6 + 2` role identifiers for functional swarms (`Observer` and `Council` default off).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SwarmRoleId {
    Coordinator,
    Planner,
    Explorer,
    Builder,
    Verifier,
    Reviewer,
    Observer,
    Council,
}

/// Descriptor for one built-in or opt-in functional swarm role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwarmRoleDescriptor {
    pub id: SwarmRoleId,
    pub name: &'static str,
    pub summary: &'static str,
    pub opt_in: bool,
    pub read_only: bool,
    pub enabled: bool,
}

/// Registry that holds the 6 built-in functional roles and 2 disabled-by-default opt-ins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwarmRoleRegistry {
    roles: Vec<SwarmRoleDescriptor>,
}

impl Default for SwarmRoleRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SwarmRoleRegistry {
    /// Creates the default registry with 6 built-in roles enabled and opt-ins disabled.
    pub fn new() -> Self {
        Self::with_toggles(false, false)
    }

    /// Creates a registry that applies `UserGlobalSwarmConfig` opt-in toggles.
    pub fn with_toggles(observer: bool, council: bool) -> Self {
        let roles = vec![
            SwarmRoleDescriptor {
                id: SwarmRoleId::Coordinator,
                name: "Coordinator",
                summary: "Sequences tasks, budgets, and human approval gates.",
                opt_in: false,
                read_only: false,
                enabled: true,
            },
            SwarmRoleDescriptor {
                id: SwarmRoleId::Planner,
                name: "Planner",
                summary: "Produces read-only PlanProposalBatch DAGs.",
                opt_in: false,
                read_only: true,
                enabled: true,
            },
            SwarmRoleDescriptor {
                id: SwarmRoleId::Explorer,
                name: "Explorer",
                summary: "Gathers bounded local or public scout briefs.",
                opt_in: false,
                read_only: true,
                enabled: true,
            },
            SwarmRoleDescriptor {
                id: SwarmRoleId::Builder,
                name: "Builder",
                summary: "Applies isolated worktree edits within assigned globs.",
                opt_in: false,
                read_only: false,
                enabled: true,
            },
            SwarmRoleDescriptor {
                id: SwarmRoleId::Verifier,
                name: "Verifier",
                summary: "Runs deterministic build, test, and negative-detector checks.",
                opt_in: false,
                read_only: true,
                enabled: true,
            },
            SwarmRoleDescriptor {
                id: SwarmRoleId::Reviewer,
                name: "Reviewer",
                summary: "Performs blind cold audit against sanitized briefs and diffs.",
                opt_in: false,
                read_only: true,
                enabled: true,
            },
            SwarmRoleDescriptor {
                id: SwarmRoleId::Observer,
                name: "Observer",
                summary: "Optional read-only telemetry watcher (disabled by default).",
                opt_in: true,
                read_only: true,
                enabled: observer,
            },
            SwarmRoleDescriptor {
                id: SwarmRoleId::Council,
                name: "Council",
                summary: "Optional bounded multi-round critique (v0.2.0, disabled by default).",
                opt_in: true,
                read_only: true,
                enabled: council,
            },
        ];
        Self { roles }
    }

    /// Returns all currently enabled roles.
    pub fn active_roles(&self) -> Vec<&SwarmRoleDescriptor> {
        self.roles.iter().filter(|r| r.enabled).collect()
    }

    /// Returns extra Zone 0 token cost contributed by enabled opt-in roles (`0` when disabled).
    pub fn zone0_role_tokens(&self) -> u32 {
        self.roles
            .iter()
            .filter(|r| r.opt_in && r.enabled)
            .map(|r| crate::approx_tokens(r.name) + crate::approx_tokens(r.summary))
            .sum()
    }

    /// Looks up one role descriptor by identifier.
    pub fn get(&self, id: SwarmRoleId) -> Option<&SwarmRoleDescriptor> {
        self.roles.iter().find(|r| r.id == id)
    }
}

/// Mirror completeness state returned over IPC from `0F` `srx-index` (`0x0800..=0x08FF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MapCompleteness {
    Complete,
    Partial,
    Stale,
}

/// IPC request envelope sent to `srx-index` with no link to `srx-index` or `tree-sitter`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapQueryRequest {
    pub rpc_kind: u16,
    pub query: String,
    pub symbol: Option<String>,
    pub max_depth: u8,
}

impl MapQueryRequest {
    /// Constructs a canonical read-only `/map` query for `INDEX_RANGE_START` (`0x0800`).
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            rpc_kind: srx_proto::rpc_kind::INDEX_RANGE_START,
            query: query.into(),
            symbol: None,
            max_depth: 2,
        }
    }
}

/// Compact symbol node returned over the `MapProvider` IPC seam.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapNodeSummary {
    pub symbol_id: String,
    pub kind: String,
    pub file_id: String,
    pub line: u32,
}

/// IPC response returned by [`MapProvider`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapQueryResponse {
    pub completeness: MapCompleteness,
    pub nodes: Vec<MapNodeSummary>,
    pub edges: Vec<(String, String, String)>,
    pub cas_overflow: bool,
    pub offline_capable: bool,
}

/// Zero-dependency IPC seam to `0F` `srx-index` (`0x0800..=0x08FF`).
#[async_trait]
pub trait MapProvider: Send + Sync + 'static {
    async fn query_map(&self, req: &MapQueryRequest) -> Result<MapQueryResponse, AgentError>;
}

#[cfg(test)]
mod tools_json_tests {
    use super::*;

    #[test]
    fn loopback_request_body_emits_tools_for_openai_and_anthropic() {
        let req = LlmRequest {
            session: SessionId([1u8; 16]),
            idempotency_key: IdempotencyKey([2u8; 16]),
            prefix_hash: BlobDigest(ContentDigest([0u8; 32])),
            model_id: "m".to_owned(),
            intent: ModelIntent::Standard,
            cache_retention: CacheRetention::Default,
            grammar: GrammarConstraint::None,
            max_output_tokens: 64,
            messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
            tools_json: Some(crate::prompt::zone0_tools_json()),
            trace_ctx: None,
        };
        let oai: serde_json::Value = serde_json::from_str(
            &build_loopback_request_body(WireProtocol::OpenAiChat, &req, false)
                .unwrap_or_else(|e| panic!("oai body: {e}")),
        )
        .unwrap_or_else(|e| panic!("oai json: {e}"));
        assert_eq!(oai["tools"].as_array().map(Vec::len), Some(9));
        let anth: serde_json::Value = serde_json::from_str(
            &build_loopback_request_body(WireProtocol::AnthropicMessages, &req, false)
                .unwrap_or_else(|e| panic!("anth body: {e}")),
        )
        .unwrap_or_else(|e| panic!("anth json: {e}"));
        assert_eq!(anth["tools"].as_array().map(Vec::len), Some(9));
        assert!(anth["tools"][0].get("input_schema").is_some());
        assert!(anth["tools"][0].get("name").is_some());
        assert_eq!(anth["tools"][8]["cache_control"]["type"], "ephemeral");

        let mut eph_req = req.clone();
        eph_req.cache_retention = CacheRetention::None;
        let anth_none: serde_json::Value = serde_json::from_str(
            &build_loopback_request_body(WireProtocol::AnthropicMessages, &eph_req, false)
                .unwrap_or_else(|e| panic!("anth none body: {e}")),
        )
        .unwrap_or_else(|e| panic!("anth none json: {e}"));
        assert!(anth_none["tools"][8].get("cache_control").is_none());

        let mut g_req = req.clone();
        g_req.grammar = GrammarConstraint::JsonObject;
        let oai_obj: serde_json::Value = serde_json::from_str(
            &build_loopback_request_body(WireProtocol::OpenAiChat, &g_req, false)
                .unwrap_or_else(|e| panic!("oai json_object: {e}")),
        )
        .unwrap_or_else(|e| panic!("parse oai json_object: {e}"));
        assert_eq!(oai_obj["response_format"]["type"], "json_object");

        g_req.grammar = GrammarConstraint::JsonSchema(r#"{"type":"object"}"#.to_owned());
        let oai_sch: serde_json::Value = serde_json::from_str(
            &build_loopback_request_body(WireProtocol::OpenAiChat, &g_req, false)
                .unwrap_or_else(|e| panic!("oai json_schema: {e}")),
        )
        .unwrap_or_else(|e| panic!("parse oai json_schema: {e}"));
        assert_eq!(oai_sch["response_format"]["type"], "json_schema");
        assert_eq!(oai_sch["response_format"]["json_schema"]["strict"], true);

        for bad in [
            GrammarConstraint::Ebnf("root ::= \"a\"".to_owned()),
            GrammarConstraint::JsonSchema("{bad".to_owned()),
            GrammarConstraint::JsonSchema("123".to_owned()),
        ] {
            let mut bad_req = req.clone();
            bad_req.grammar = bad;
            assert!(matches!(
                build_loopback_request_body(WireProtocol::OpenAiChat, &bad_req, false),
                Err(LlmError::GrammarRejected)
            ));
            assert!(matches!(
                build_loopback_request_body(WireProtocol::AnthropicMessages, &bad_req, false),
                Err(LlmError::GrammarRejected)
            ));
        }
    }

    #[test]
    fn decode_http_chunked_handles_extensions_and_rejects_bad_frames() {
        let ok = decode_http_chunked(b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", 64)
            .unwrap_or_else(|e| panic!("chunked ok: {e}"));
        assert_eq!(ok, b"hello world");

        let with_trailer = decode_http_chunked(b"2\r\nok\r\n0\r\nX-End: 1\r\n\r\n", 64)
            .unwrap_or_else(|e| panic!("chunked trailer: {e}"));
        assert_eq!(with_trailer, b"ok");

        assert!(decode_http_chunked(b"5\r\nhi\r\n0\r\n\r\n", 64).is_err());
        assert!(decode_http_chunked(b"5\r\nhello\r\n", 64).is_err());
        assert!(decode_http_chunked(b"5\r\nhello\r\n0\r\n\r\n", 4).is_err());
        assert!(decode_http_chunked(b"zz\r\nhello\r\n0\r\n\r\n", 64).is_err());
        assert!(decode_http_chunked(b"2\r\nok\r\n0\r\n\r\nEXTRA\r\n\r\n", 64).is_err());
        assert!(decode_http_chunked(b"2\r\nok\r\n0\r\nX-A: 1\r\n\r\nSMUGGLE\r\n\r\n", 64).is_err());
        assert!(decode_http_chunked(b" 2\r\nok\r\n0\r\n\r\n", 64).is_err());
        assert!(decode_http_chunked(b"2;ext=\rbad\r\nok\r\n0\r\n\r\n", 64).is_err());
        assert!(decode_http_chunked(b"2\r\nok\r\n0\r\nBad Trailer\r\n\r\n", 64).is_err());
    }

    #[test]
    fn openai_responses_slug_conversion_and_store_false_body() {
        assert_eq!(
            WireProtocol::parse_slug("openai-responses"),
            Some(WireProtocol::OpenAiResponses)
        );
        assert_eq!(
            WireProtocol::parse_slug("responses"),
            Some(WireProtocol::OpenAiResponses)
        );
        assert_eq!(
            srx_proto::WireProtocol::from(WireProtocol::OpenAiResponses),
            srx_proto::WireProtocol::OpenAiResponses
        );
        let req = LlmRequest {
            session: SessionId([1u8; 16]),
            idempotency_key: IdempotencyKey([2u8; 16]),
            prefix_hash: BlobDigest(ContentDigest([3u8; 32])),
            model_id: "gpt-5".to_owned(),
            intent: ModelIntent::Standard,
            cache_retention: CacheRetention::None,
            grammar: GrammarConstraint::None,
            max_output_tokens: 64,
            messages_json: r#"[{"role":"user","content":"ping"}]"#.to_owned(),
            tools_json: None,
            trace_ctx: None,
        };
        let encoded = build_loopback_request_body(WireProtocol::OpenAiResponses, &req, false)
            .unwrap_or_else(|e| panic!("responses body: {e}"));
        let val: serde_json::Value =
            serde_json::from_str(&encoded).unwrap_or_else(|e| panic!("parse json: {e}"));
        assert_eq!(val["store"], false);
        assert!(val.get("input").is_some());
    }

    #[test]
    fn loopback_proxy_transport_signs_receipts_for_pinned_upstream_host() {
        let transport = LoopbackProxyTransport::new("127.0.0.1", 9)
            .unwrap_or_else(|e| panic!("transport: {e}"))
            .with_upstream_host("api.openai.com")
            .unwrap_or_else(|e| panic!("host: {e}"))
            .with_receipt_seed([0x11; 32]);
        let req = LlmRequest {
            session: SessionId([1u8; 16]),
            idempotency_key: IdempotencyKey([2u8; 16]),
            prefix_hash: BlobDigest(ContentDigest([3u8; 32])),
            model_id: "gpt-5".to_owned(),
            intent: ModelIntent::Standard,
            cache_retention: CacheRetention::None,
            grammar: GrammarConstraint::None,
            max_output_tokens: 64,
            messages_json: r#"[{"role":"user","content":"ping"}]"#.to_owned(),
            tools_json: None,
            trace_ctx: None,
        };
        let account = AccountHandle("acct".to_owned());
        let (_addr, http_req) = transport
            .build_http_request(&account, &req, false)
            .unwrap_or_else(|e| panic!("request: {e}"));
        assert!(http_req.contains("Host: api.openai.com\r\n"));
        assert!(http_req.contains("X-Srx-Declassification-Receipt: "));
        assert!(!http_req.to_ascii_lowercase().contains("authorization:"));

        assert!(transport.clone().with_upstream_port(0).is_err());
        let (_, default_port_req) = transport
            .clone()
            .with_upstream_port(443)
            .unwrap_or_else(|e| panic!("port 443: {e}"))
            .build_http_request(&account, &req, false)
            .unwrap_or_else(|e| panic!("default port request: {e}"));
        assert!(default_port_req.contains("Host: api.openai.com\r\n"));

        let (_, custom_port_req) = transport
            .with_upstream_port(8443)
            .unwrap_or_else(|e| panic!("port 8443: {e}"))
            .build_http_request(&account, &req, false)
            .unwrap_or_else(|e| panic!("custom port request: {e}"));
        assert!(custom_port_req.contains("Host: api.openai.com:8443\r\n"));
    }

    #[test]
    fn sse_tool_call_accumulator_parses_openai_anthropic_and_responses() {
        // OpenAI Chat Completions fragmented delta.tool_calls
        let mut oai = SseToolCallAccumulator::default();
        assert!(oai.ingest_sse_value(&serde_json::json!({
            "choices": [{ "delta": { "tool_calls": [{
                "index": 0, "id": "call_oai_1",
                "function": { "name": "read_file", "arguments": "{\"path\":" }
            }]}}]
        })));
        assert!(oai.ingest_sse_value(&serde_json::json!({
            "choices": [{ "delta": { "tool_calls": [{
                "index": 0, "function": { "arguments": "\"src/lib.rs\"}" }
            }]}}]
        })));
        let oai_block = oai.into_fenced_block().unwrap_or_default();
        let oai_calls = crate::extract_tool_calls(&format!("Reading file.\n{oai_block}"));
        assert_eq!(oai_calls.len(), 1);
        assert_eq!(oai_calls[0].id, "call_oai_1");
        assert_eq!(oai_calls[0].name, "read_file");
        assert_eq!(oai_calls[0].arguments["path"], "src/lib.rs");

        // Anthropic Messages content_block_start + input_json_delta
        let mut anth = SseToolCallAccumulator::default();
        assert!(anth.ingest_sse_value(&serde_json::json!({
            "type": "content_block_start",
            "index": 1,
            "content_block": { "type": "tool_use", "id": "toolu_1", "name": "grep_search" }
        })));
        assert!(anth.ingest_sse_value(&serde_json::json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": { "type": "input_json_delta", "partial_json": "{\"pattern\":\"foo\"}" }
        })));
        let anth_block = anth.into_fenced_block().unwrap_or_default();
        let anth_calls = crate::extract_tool_calls(&anth_block);
        assert_eq!(anth_calls.len(), 1);
        assert_eq!(anth_calls[0].id, "toolu_1");
        assert_eq!(anth_calls[0].name, "grep_search");
        assert_eq!(anth_calls[0].arguments["pattern"], "foo");

        // OpenAI Responses output_item.added + function_call_arguments.delta
        let mut resp = SseToolCallAccumulator::default();
        assert!(resp.ingest_sse_value(&serde_json::json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": { "type": "function_call", "call_id": "fc_1", "name": "list_dir" }
        })));
        assert!(resp.ingest_sse_value(&serde_json::json!({
            "type": "response.function_call_arguments.delta",
            "output_index": 0,
            "delta": "{\"path\":\"crates\"}"
        })));
        let resp_block = resp.into_fenced_block().unwrap_or_default();
        let resp_calls = crate::extract_tool_calls(&resp_block);
        assert_eq!(resp_calls.len(), 1);
        assert_eq!(resp_calls[0].id, "fc_1");
        assert_eq!(resp_calls[0].name, "list_dir");
        assert_eq!(resp_calls[0].arguments["path"], "crates");
    }
}
