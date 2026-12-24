//! Hyper 1.x HTTP/1.1 loopback & Unix-socket client for local engines and `srx-proxy`.

use crate::{
    AccountHandle, CancelToken, GrammarConstraint, LlmError, LlmRequest, LlmTransport, LlmUsage,
    MAX_HTTP_RESPONSE_BYTES, MAX_RETRY_WALL_MS, QuotaWindowKind, RateLimitHeaders, StreamChunk,
};
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, USER_AGENT};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use zeroize::Zeroizing;

pub(crate) const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn validate_uds_path(path: &Path) -> Result<(), LlmError> {
    if path.as_os_str().is_empty()
        || !path.is_absolute()
        || path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_bidi_override(c))
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(LlmError::TransportFailed {
            detail:
                "uds_path must be a non-empty absolute path without control, bidi, or parent traversal"
                    .to_owned(),
        });
    }
    Ok(())
}
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// Default HTTP request timeout in milliseconds.
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 30_000;
/// Default per-frame idle timeout for streaming HTTP responses in milliseconds.
pub const DEFAULT_STREAM_IDLE_TIMEOUT_MS: u64 = 60_000;
/// Maximum `Retry-After` delay accepted from HTTP responses (`5 min`).
pub const MAX_RETRY_AFTER_MS: u64 = 300_000;
const MAX_STREAM_LINE_BYTES: usize = crate::MAX_SSE_EVENT_BYTES;

/// Target engine dialect spoken by [`HyperLocalClient`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EngineKind {
    LlamaServer,
    Ollama,
    MlxLm,
    LmStudio,
    MistralRs,
    Vllm,
    Sglang,
    Omlx,
    VllmMlx,
    DockerModelRunner,
    Ktransformers,
    Proxy,
}

impl EngineKind {
    /// Returns a stable wire/log slug for this engine kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LlamaServer => "llama-server",
            Self::Ollama => "ollama",
            Self::MlxLm => "mlx-lm",
            Self::LmStudio => "lm-studio",
            Self::MistralRs => "mistral-rs",
            Self::Vllm => "vllm",
            Self::Sglang => "sglang",
            Self::Omlx => "omlx",
            Self::VllmMlx => "vllm-mlx",
            Self::DockerModelRunner => "docker-model-runner",
            Self::Ktransformers => "ktransformers",
            Self::Proxy => "proxy",
        }
    }

    /// Parses an engine slug returned by [`LocalEndpointProbe`](crate::LocalEndpointProbe).
    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "llama-server" | "llama_server" | "llama.cpp" | "ramalama" | "ik-llama-cpp"
            | "ik_llama.cpp" => Some(Self::LlamaServer),
            "ollama" => Some(Self::Ollama),
            "mlx-lm" | "mlx_lm" => Some(Self::MlxLm),
            "lm-studio" | "lm_studio" => Some(Self::LmStudio),
            "mistral-rs" | "mistral_rs" | "mistral.rs" | "mistralrs" => Some(Self::MistralRs),
            "vllm" => Some(Self::Vllm),
            "sglang" => Some(Self::Sglang),
            "omlx" => Some(Self::Omlx),
            "vllm-mlx" | "vllm_mlx" => Some(Self::VllmMlx),
            "docker-model-runner" | "docker_model_runner" | "dmr" => Some(Self::DockerModelRunner),
            "ktransformers" => Some(Self::Ktransformers),
            "proxy" => Some(Self::Proxy),
            _ => None,
        }
    }
}

/// Loopback TCP or Unix-domain-socket HTTP/1.1 client with zero env reads and zero TLS.
#[derive(Clone)]
pub struct HyperLocalClient {
    base_url: String,
    host_header: String,
    tcp_addr: Option<SocketAddr>,
    #[cfg(unix)]
    uds_path: Option<PathBuf>,
    kind: EngineKind,
    active_model: Option<String>,
    api_key: Option<Zeroizing<String>>,
    slot_id: u8,
}

impl std::fmt::Debug for HyperLocalClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyperLocalClient")
            .field("base_url", &self.base_url)
            .field("kind", &self.kind)
            .field("active_model", &self.active_model)
            .field("has_api_key", &self.api_key.is_some())
            .field("slot_id", &self.slot_id)
            .finish()
    }
}

const MAX_UPSTREAM_PATH_BYTES: usize = 512;

fn validate_upstream_path(path: &str) -> Result<&str, LlmError> {
    if path.is_empty()
        || path.len() > MAX_UPSTREAM_PATH_BYTES
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains("..")
        || path.contains(['?', '#', '\\'])
        || path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi_override(c))
    {
        return Err(LlmError::TransportFailed {
            detail: "invalid upstream_path".to_owned(),
        });
    }
    Ok(path)
}

/// Derives a W3C `traceparent` header preserving `TraceId` and generating a fresh child `SpanId`.
pub fn derive_child_traceparent(trace_ctx: [u8; 24], hop_nonce: u64) -> String {
    let mut trace_hex = String::with_capacity(32);
    for &b in &trace_ctx[..16] {
        use std::fmt::Write;
        let _ = write!(&mut trace_hex, "{b:02x}");
    }
    let parent_span = u64::from_be_bytes([
        trace_ctx[16],
        trace_ctx[17],
        trace_ctx[18],
        trace_ctx[19],
        trace_ctx[20],
        trace_ctx[21],
        trace_ctx[22],
        trace_ctx[23],
    ]);
    let mut child_span = parent_span ^ hop_nonce.rotate_left(13) ^ 0x9E37_79B9_7F4A_7C15;
    if child_span == 0 || child_span == parent_span {
        child_span = child_span.wrapping_add(1).max(1);
    }
    format!("00-{trace_hex}-{child_span:016x}-01")
}

/// Removes untrusted `srx.policy_applied` headers at ingress (`CMP-18`).
pub fn strip_untrusted_policy_headers(headers: &mut hyper::HeaderMap) {
    headers.remove("srx.policy_applied");
    headers.remove("x-srx-policy-applied");
}

/// Removes untrusted `srx.policy_applied` attributes at ingress (`CMP-18`).
pub fn strip_untrusted_policy_attributes(attrs: &mut serde_json::Map<String, serde_json::Value>) {
    attrs.remove("srx.policy_applied");
}

fn format_hex_16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

impl HyperLocalClient {
    /// Creates a strictly loopback or UDS HTTP/1.1 client.
    pub fn new(
        base_url: String,
        kind: EngineKind,
        uds_path: Option<PathBuf>,
        active_model: Option<String>,
        api_key: Option<String>,
        slot_id: u8,
    ) -> Result<Self, LlmError> {
        if let Some(ref key) = api_key {
            reject_control_chars(key, "api_key")?;
        }
        if let Some(ref model) = active_model {
            reject_control_chars(model, "active_model")?;
            if model.chars().any(is_bidi_override) {
                return Err(LlmError::TransportFailed {
                    detail: "active_model contains bidi override character".to_owned(),
                });
            }
        }
        if let Some(ref sock) = uds_path {
            validate_uds_path(sock)?;
        }
        #[cfg(not(unix))]
        if uds_path.is_some() {
            return Err(LlmError::TransportFailed {
                detail: "Unix domain socket transport unsupported on this OS".to_owned(),
            });
        }
        let trimmed = base_url.strip_suffix('/').unwrap_or(&base_url);
        let Some(authority) = trimmed.strip_prefix("http://") else {
            return Err(LlmError::NonLoopbackRejected { endpoint: base_url });
        };
        if authority.is_empty() || authority.contains(['@', '/', '?', '#']) {
            return Err(LlmError::NonLoopbackRejected { endpoint: base_url });
        }
        reject_control_chars(authority, "base_url")?;

        let (tcp_addr, host_header) = if uds_path.is_some() {
            if !authority.eq_ignore_ascii_case("localhost") {
                let parsed: SocketAddr =
                    authority
                        .parse()
                        .map_err(|_| LlmError::NonLoopbackRejected {
                            endpoint: base_url.clone(),
                        })?;
                if !parsed.ip().is_loopback() {
                    return Err(LlmError::NonLoopbackRejected { endpoint: base_url });
                }
            }
            (None, authority.to_owned())
        } else {
            let parsed: SocketAddr =
                authority
                    .parse()
                    .map_err(|_| LlmError::NonLoopbackRejected {
                        endpoint: base_url.clone(),
                    })?;
            if !parsed.ip().is_loopback() || parsed.port() == 0 {
                return Err(LlmError::NonLoopbackRejected { endpoint: base_url });
            }
            (Some(parsed), authority.to_owned())
        };

        Ok(Self {
            base_url: trimmed.to_owned(),
            host_header,
            tcp_addr,
            #[cfg(unix)]
            uds_path,
            kind,
            active_model,
            api_key: api_key.map(Zeroizing::new),
            slot_id,
        })
    }

    /// Returns the configured [`EngineKind`].
    pub const fn kind(&self) -> EngineKind {
        self.kind
    }

    fn endpoint_path(&self) -> &'static str {
        match self.kind {
            EngineKind::Ollama => "/api/chat",
            EngineKind::DockerModelRunner => "/engines/llama.cpp/v1/chat/completions",
            _ => "/v1/chat/completions",
        }
    }

    fn is_anthropic_proxy(&self, req: &LlmRequest) -> bool {
        if self.kind != EngineKind::Proxy {
            return false;
        }
        let Some(raw) = req.upstream_host.as_deref() else {
            return false;
        };
        let lower = raw.trim().to_ascii_lowercase();
        let host_only = if lower.starts_with('[') {
            lower.as_str()
        } else {
            lower.split_once(':').map_or(lower.as_str(), |(h, _)| h)
        };
        let normalized = host_only.strip_suffix('.').unwrap_or(host_only);
        normalized == "api.anthropic.com"
            || normalized == "anthropic.com"
            || normalized.ends_with(".anthropic.com")
    }

    fn effective_wire_protocol(&self, req: &LlmRequest) -> crate::sse::WireProtocol {
        if let Some(proto) = req.wire_protocol {
            return proto;
        }
        if self.kind == EngineKind::Proxy {
            if let Some(path) = req.upstream_path.as_deref() {
                if path.ends_with("/messages") {
                    return crate::sse::WireProtocol::AnthropicMessages;
                }
                if path.ends_with("/responses") {
                    return crate::sse::WireProtocol::OpenAiResponses;
                }
            }
            if self.is_anthropic_proxy(req) {
                return crate::sse::WireProtocol::AnthropicMessages;
            }
        }
        crate::sse::WireProtocol::OpenAiChat
    }

    fn request_path_for<'a>(&'a self, req: &'a LlmRequest) -> Result<&'a str, LlmError> {
        if self.kind == EngineKind::Proxy {
            if let Some(ref custom) = req.upstream_path {
                return validate_upstream_path(custom);
            }
            return Ok(self.effective_wire_protocol(req).default_path());
        }
        Ok(self.endpoint_path())
    }

    async fn send_request(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
        host_override: Option<&str>,
        receipt_hdr: Option<&str>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, LlmError> {
        self.send_request_with_id(method, path, body, host_override, receipt_hdr, None, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_request_with_id(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
        host_override: Option<&str>,
        receipt_hdr: Option<&str>,
        request_id: Option<&str>,
        traceparent: Option<&str>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, LlmError> {
        reject_control_chars(path, "request path")?;
        if !path.starts_with('/') || path.starts_with("//") || path.chars().any(char::is_whitespace)
        {
            return Err(LlmError::TransportFailed {
                detail: "request path must start with a single '/' and contain no whitespace"
                    .to_owned(),
            });
        }
        if let Some(h) = host_override {
            reject_control_chars(h, "upstream_host")?;
            if h.is_empty()
                || h.chars().any(|c| {
                    c.is_whitespace()
                        || is_bidi_override(c)
                        || matches!(c, '@' | '/' | '\\' | '?' | '#')
                })
            {
                return Err(LlmError::TransportFailed {
                    detail: "upstream_host contains invalid authority characters".to_owned(),
                });
            }
        }
        if let Some(r) = receipt_hdr {
            reject_control_chars(r, "declassification_receipt_b64")?;
        }
        let host_val = host_override.unwrap_or(&self.host_header);

        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, host_val)
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, body.len());
        if self.kind == EngineKind::Proxy {
            builder = builder.header(
                USER_AGENT,
                format!("sharbh-srx/{}", env!("CARGO_PKG_VERSION")),
            );
            if let Some(req_id) = request_id {
                reject_control_chars(req_id, "x-request-id")?;
                if req_id.is_empty()
                    || req_id
                        .chars()
                        .any(|c| c.is_whitespace() || is_bidi_override(c))
                {
                    return Err(LlmError::TransportFailed {
                        detail: "x-request-id contains whitespace or BiDi characters".to_owned(),
                    });
                }
                builder = builder.header("x-request-id", req_id);
            }
        }
        if let Some(ref key) = self.api_key {
            builder = builder.header(AUTHORIZATION, format!("Bearer {}", key.as_str()));
        }
        if let Some(receipt) = receipt_hdr {
            builder = builder.header("x-srx-declassification-receipt", receipt);
        }
        if let Some(tp) = traceparent {
            reject_control_chars(tp, "traceparent")?;
            builder = builder.header("traceparent", tp);
        }
        let req =
            builder
                .body(Full::new(Bytes::from(body)))
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("build http request: {e}"),
                })?;

        let send_fut = async {
            #[cfg(unix)]
            if let Some(ref sock_path) = self.uds_path {
                use std::os::unix::fs::FileTypeExt;
                let meta = std::fs::symlink_metadata(sock_path).map_err(|e| {
                    LlmError::TransportFailed {
                        detail: format!("stat uds {}: {e}", sock_path.display()),
                    }
                })?;
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(LlmError::TransportFailed {
                        detail: format!(
                            "uds path {} must be a non-symlink unix socket",
                            sock_path.display()
                        ),
                    });
                }
                let stream = tokio::net::UnixStream::connect(sock_path)
                    .await
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("connect uds {}: {e}", sock_path.display()),
                    })?;
                let io = TokioIo::new(stream);
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(io)
                        .await
                        .map_err(|e| LlmError::TransportFailed {
                            detail: format!("http1 handshake: {e}"),
                        })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                return sender
                    .send_request(req)
                    .await
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("http send: {e}"),
                    });
            }
            let addr = self.tcp_addr.ok_or_else(|| LlmError::TransportFailed {
                detail: "missing loopback socket address".to_owned(),
            })?;
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("connect {addr}: {e}"),
                })?;
            let io = TokioIo::new(stream);
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("http1 handshake: {e}"),
                    })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("http send: {e}"),
                })
        };

        tokio::time::timeout(Duration::from_millis(DEFAULT_HTTP_TIMEOUT_MS), send_fut)
            .await
            .map_err(|_| LlmError::TransportFailed {
                detail: "http request timed out".to_owned(),
            })?
    }

    /// Encodes the provider-specific JSON chat request body (`LlamaServer`, OpenAI-compatible, Ollama).
    pub fn build_chat_body_bytes(
        &self,
        req: &LlmRequest,
        stream: bool,
    ) -> Result<Vec<u8>, LlmError> {
        self.build_chat_body(req, stream)
    }

    fn build_chat_body(&self, req: &LlmRequest, stream: bool) -> Result<Vec<u8>, LlmError> {
        let proto = self.effective_wire_protocol(req);
        if matches!(
            proto,
            crate::sse::WireProtocol::AnthropicMessages | crate::sse::WireProtocol::OpenAiResponses
        ) {
            return crate::sse::build_provider_request_body(proto, req, stream)
                .map(String::into_bytes);
        }
        let messages: serde_json::Value =
            serde_json::from_str(&req.messages_json).map_err(|e| LlmError::TransportFailed {
                detail: format!("invalid messages_json: {e}"),
            })?;
        let model = self.active_model.as_deref().unwrap_or(&req.model_id);
        reject_control_chars(model, "model")?;
        if model.trim().is_empty() {
            return Err(LlmError::TransportFailed {
                detail: "model must not be empty".to_owned(),
            });
        }
        let mut obj = serde_json::Map::new();
        obj.insert("model".to_owned(), serde_json::json!(model));
        obj.insert("messages".to_owned(), messages);
        obj.insert("stream".to_owned(), serde_json::json!(stream));

        match self.kind {
            EngineKind::Ollama => {
                obj.insert(
                    "options".to_owned(),
                    serde_json::json!({ "num_predict": req.max_output_tokens }),
                );
                match &req.grammar {
                    GrammarConstraint::None => {}
                    GrammarConstraint::JsonObject => {
                        obj.insert("format".to_owned(), serde_json::json!("json"));
                    }
                    GrammarConstraint::JsonSchema(s) => {
                        let schema: serde_json::Value =
                            serde_json::from_str(s).map_err(|_| LlmError::GrammarRejected)?;
                        obj.insert("format".to_owned(), schema);
                    }
                    GrammarConstraint::Ebnf(_) => return Err(LlmError::GrammarRejected),
                }
            }
            EngineKind::LlamaServer => {
                obj.insert(
                    "max_tokens".to_owned(),
                    serde_json::json!(req.max_output_tokens),
                );
                if req.cache_retention == crate::CacheRetention::None {
                    obj.insert("cache_prompt".to_owned(), serde_json::json!(false));
                }
                if stream {
                    obj.insert(
                        "stream_options".to_owned(),
                        serde_json::json!({ "include_usage": true }),
                    );
                }
                match &req.grammar {
                    GrammarConstraint::None => {}
                    GrammarConstraint::Ebnf(g) => {
                        obj.insert("grammar".to_owned(), serde_json::json!(g));
                    }
                    GrammarConstraint::JsonObject => {
                        obj.insert(
                            "response_format".to_owned(),
                            serde_json::json!({ "type": "json_object" }),
                        );
                    }
                    GrammarConstraint::JsonSchema(s) => {
                        let schema: serde_json::Value =
                            serde_json::from_str(s).map_err(|_| LlmError::GrammarRejected)?;
                        obj.insert(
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
                }
            }
            EngineKind::MlxLm
            | EngineKind::LmStudio
            | EngineKind::MistralRs
            | EngineKind::Vllm
            | EngineKind::Sglang
            | EngineKind::Omlx
            | EngineKind::VllmMlx
            | EngineKind::DockerModelRunner
            | EngineKind::Ktransformers
            | EngineKind::Proxy => {
                obj.insert(
                    "max_tokens".to_owned(),
                    serde_json::json!(req.max_output_tokens),
                );
                if stream {
                    obj.insert(
                        "stream_options".to_owned(),
                        serde_json::json!({ "include_usage": true }),
                    );
                }
                if self.kind == EngineKind::Proxy
                    && req.cache_retention != crate::CacheRetention::None
                    && req.prefix_hash.0.0 != [0u8; 32]
                {
                    let mut hex = String::with_capacity(64);
                    for &b in &req.prefix_hash.0.0 {
                        hex.push_str(&format!("{b:02x}"));
                    }
                    obj.insert("prompt_cache_key".to_owned(), serde_json::json!(hex));
                }
                match &req.grammar {
                    GrammarConstraint::None => {}
                    GrammarConstraint::JsonObject => {
                        obj.insert(
                            "response_format".to_owned(),
                            serde_json::json!({ "type": "json_object" }),
                        );
                    }
                    GrammarConstraint::JsonSchema(s) => {
                        let schema: serde_json::Value =
                            serde_json::from_str(s).map_err(|_| LlmError::GrammarRejected)?;
                        obj.insert(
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
            }
        }
        serde_json::to_vec(&obj).map_err(|e| LlmError::TransportFailed {
            detail: format!("encode request body: {e}"),
        })
    }

    fn proxy_headers<'a>(
        &self,
        req: &'a LlmRequest,
    ) -> Result<(Option<&'a str>, Option<&'a str>), LlmError> {
        if self.kind != EngineKind::Proxy {
            return Ok((None, None));
        }
        let Some(host) = req.upstream_host.as_deref() else {
            return Err(LlmError::TransportFailed {
                detail: "missing upstream_host for proxy".to_owned(),
            });
        };
        if host.trim().is_empty()
            || host.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || is_bidi_override(c)
                    || matches!(c, '/' | '\\' | '@' | '?' | '#')
            })
        {
            return Err(LlmError::TransportFailed {
                detail: "invalid upstream_host for proxy".to_owned(),
            });
        }
        let Some(receipt) = req.declassification_receipt_b64.as_deref() else {
            return Err(LlmError::AirgapBlocked);
        };
        if receipt.trim().is_empty()
            || receipt
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || is_bidi_override(c))
        {
            return Err(LlmError::AirgapBlocked);
        }
        Ok((Some(host), Some(receipt)))
    }
}

#[async_trait]
impl LlmTransport for HyperLocalClient {
    async fn complete(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError> {
        reject_control_chars(&account.0, "account")?;
        let (host_ov, receipt_hdr) = self.proxy_headers(&req)?;
        let req_path = self.request_path_for(&req)?.to_owned();
        let req_proto = self.effective_wire_protocol(&req);
        let payload = self.build_chat_body(&req, false)?;
        let req_id_hex =
            (self.kind == EngineKind::Proxy).then(|| format_hex_16(&req.idempotency_key.0));
        let traceparent = req.trace_ctx.map(|ctx| derive_child_traceparent(ctx, 1));
        let resp = self
            .send_request_with_id(
                Method::POST,
                &req_path,
                payload,
                host_ov,
                receipt_hdr,
                req_id_hex.as_deref(),
                traceparent.as_deref(),
            )
            .await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(map_http_response_error(status, resp.headers()));
        }
        let body_bytes = tokio::time::timeout(
            Duration::from_millis(DEFAULT_HTTP_TIMEOUT_MS),
            read_bounded_body(resp.into_body()),
        )
        .await
        .map_err(|_| LlmError::TransportFailed {
            detail: "http response body timed out".to_owned(),
        })??;
        if matches!(
            req_proto,
            crate::sse::WireProtocol::AnthropicMessages | crate::sse::WireProtocol::OpenAiResponses
        ) {
            let raw_str =
                std::str::from_utf8(&body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("invalid UTF-8 response: {e}"),
                })?;
            let (text, usage_opt) = crate::sse::parse_non_stream_response(req_proto, raw_str)?;
            return Ok((text, usage_opt.unwrap_or_else(zero_usage)));
        }
        let val: serde_json::Value =
            serde_json::from_slice(&body_bytes).map_err(|e| LlmError::TransportFailed {
                detail: format!("invalid JSON response: {e}"),
            })?;
        match self.kind {
            EngineKind::Ollama => {
                let text = val
                    .pointer("/message/content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let usage = parse_ollama_usage(&val);
                Ok((text, usage))
            }
            _ => {
                let text = val
                    .pointer("/choices/0/message/content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let usage = parse_openai_usage(&val);
                Ok((text, usage))
            }
        }
    }

    async fn stream(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
        cancel: CancelToken,
    ) -> Result<mpsc::Receiver<Result<StreamChunk, LlmError>>, LlmError> {
        reject_control_chars(&account.0, "account")?;
        if cancel.is_cancelled() {
            return Err(LlmError::StreamCancelled);
        }
        let (host_ov, receipt_hdr) = self.proxy_headers(&req)?;
        let req_path = self.request_path_for(&req)?.to_owned();
        let req_proto = self.effective_wire_protocol(&req);
        let payload = self.build_chat_body(&req, true)?;
        let req_id_hex =
            (self.kind == EngineKind::Proxy).then(|| format_hex_16(&req.idempotency_key.0));
        let traceparent = req.trace_ctx.map(|ctx| derive_child_traceparent(ctx, 1));
        let resp = self
            .send_request_with_id(
                Method::POST,
                &req_path,
                payload,
                host_ov,
                receipt_hdr,
                req_id_hex.as_deref(),
                traceparent.as_deref(),
            )
            .await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(map_http_response_error(status, resp.headers()));
        }

        let (tx, rx) = mpsc::channel::<Result<StreamChunk, LlmError>>(64);
        let dialect = if self.kind == EngineKind::Ollama {
            StreamDialect::Ollama
        } else if req_proto == crate::sse::WireProtocol::AnthropicMessages {
            StreamDialect::Anthropic
        } else if req_proto == crate::sse::WireProtocol::OpenAiResponses {
            StreamDialect::OpenAiResponses
        } else {
            StreamDialect::OpenAi
        };
        let mut body = resp.into_body();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut seq = 0u64;
            let mut last_usage: Option<LlmUsage> = None;
            let mut sent_done = false;
            let mut total_read = 0u64;
            let mut pending_event: Option<String> = None;

            loop {
                let frame_res_opt = {
                    let notified = cancel.notify_handle().notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if cancel.is_cancelled() {
                        let _ = tx.send(Err(LlmError::StreamCancelled)).await;
                        return;
                    }
                    tokio::select! {
                        biased;
                        _ = notified => {
                            let _ = tx.send(Err(LlmError::StreamCancelled)).await;
                            return;
                        }
                        timed = tokio::time::timeout(
                            Duration::from_millis(DEFAULT_STREAM_IDLE_TIMEOUT_MS),
                            body.frame(),
                        ) => timed,
                    }
                };

                let frame_opt = match frame_res_opt {
                    Ok(opt) => opt,
                    Err(_) => {
                        let _ = tx
                            .send(Err(LlmError::TransportFailed {
                                detail: "stream frame read timed out".to_owned(),
                            }))
                            .await;
                        return;
                    }
                };

                let Some(frame_res) = frame_opt else {
                    break;
                };
                let frame = match frame_res {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = tx
                            .send(Err(LlmError::TransportFailed {
                                detail: format!("stream read failed: {e}"),
                            }))
                            .await;
                        return;
                    }
                };
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                total_read = total_read.saturating_add(data.len() as u64);
                if total_read > MAX_HTTP_RESPONSE_BYTES {
                    let _ = tx
                        .send(Err(LlmError::TransportFailed {
                            detail: "stream exceeded 16 MiB cap".to_owned(),
                        }))
                        .await;
                    return;
                }
                buf.extend_from_slice(&data);

                while let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
                    let line_bytes: Vec<u8> = buf.drain(..=nl_pos).collect();
                    if line_bytes.len() > MAX_STREAM_LINE_BYTES {
                        let _ = tx
                            .send(Err(LlmError::TransportFailed {
                                detail: "stream line exceeded 1 MiB cap".to_owned(),
                            }))
                            .await;
                        return;
                    }
                    let line = String::from_utf8_lossy(&line_bytes);
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        pending_event = None;
                        continue;
                    }
                    if !process_stream_line(
                        trimmed,
                        dialect,
                        &mut pending_event,
                        &mut seq,
                        &mut last_usage,
                        &mut sent_done,
                        &tx,
                    )
                    .await
                    {
                        return;
                    }
                }
                if buf.len() > MAX_STREAM_LINE_BYTES {
                    let _ = tx
                        .send(Err(LlmError::TransportFailed {
                            detail: "stream line exceeded 1 MiB cap".to_owned(),
                        }))
                        .await;
                    return;
                }
            }

            if !buf.is_empty() {
                if buf.len() > MAX_STREAM_LINE_BYTES {
                    let _ = tx
                        .send(Err(LlmError::TransportFailed {
                            detail: "stream line exceeded 1 MiB cap".to_owned(),
                        }))
                        .await;
                    return;
                }
                let line = String::from_utf8_lossy(&buf);
                let trimmed = line.trim();
                if !trimmed.is_empty()
                    && !process_stream_line(
                        trimmed,
                        dialect,
                        &mut pending_event,
                        &mut seq,
                        &mut last_usage,
                        &mut sent_done,
                        &tx,
                    )
                    .await
                {
                    return;
                }
            }

            if !sent_done {
                let _ = tx
                    .send(Ok(StreamChunk {
                        seq,
                        text_delta: String::new(),
                        done: true,
                        usage: last_usage,
                    }))
                    .await;
            }
        });

        Ok(rx)
    }

    async fn soft_unload(&self, timeout_ms: u64) -> Result<(), LlmError> {
        let budget = Duration::from_millis(timeout_ms.max(1));
        match self.kind {
            EngineKind::Ollama => {
                let Some(ref model) = self.active_model else {
                    return Ok(());
                };
                let body = serde_json::to_vec(&serde_json::json!({
                    "model": model,
                    "keep_alive": 0,
                }))
                .unwrap_or_default();
                let resp = tokio::time::timeout(
                    budget,
                    self.send_request(Method::POST, "/api/chat", body, None, None),
                )
                .await
                .map_err(|_| LlmError::UnloadTimeout { timeout_ms })??;
                let status = resp.status().as_u16();
                if !(200..300).contains(&status) {
                    return Err(map_http_status(status, None));
                }
                Ok(())
            }
            EngineKind::LlamaServer => {
                let path = format!("/slots/{}?action=erase", self.slot_id);
                let resp = tokio::time::timeout(
                    budget,
                    self.send_request(Method::POST, &path, Vec::new(), None, None),
                )
                .await
                .map_err(|_| LlmError::UnloadTimeout { timeout_ms })??;
                let status = resp.status().as_u16();
                if !(200..300).contains(&status) {
                    return Err(map_http_status(status, None));
                }
                Ok(())
            }
            EngineKind::MlxLm
            | EngineKind::LmStudio
            | EngineKind::MistralRs
            | EngineKind::Vllm
            | EngineKind::Sglang
            | EngineKind::Omlx
            | EngineKind::VllmMlx
            | EngineKind::DockerModelRunner
            | EngineKind::Ktransformers
            | EngineKind::Proxy => Ok(()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamDialect {
    Ollama,
    OpenAi,
    Anthropic,
    OpenAiResponses,
}

const fn zero_usage() -> LlmUsage {
    LlmUsage {
        input_tokens: 0,
        cached_input_tokens: 0,
        cache_creation_input_tokens: 0,
        output_tokens: 0,
        cache_miss_reason: None,
        estimated_usd_micros: 0,
    }
}

async fn process_stream_line(
    trimmed: &str,
    dialect: StreamDialect,
    pending_event: &mut Option<String>,
    seq: &mut u64,
    last_usage: &mut Option<LlmUsage>,
    sent_done: &mut bool,
    tx: &mpsc::Sender<Result<StreamChunk, LlmError>>,
) -> bool {
    if dialect == StreamDialect::Ollama {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            return true;
        };
        let delta = val
            .pointer("/message/content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let done = val.get("done").and_then(|v| v.as_bool()).unwrap_or(false);
        let usage = done.then(|| parse_ollama_usage(&val));
        if done {
            *sent_done = true;
        }
        if !delta.is_empty() || done {
            if tx
                .send(Ok(StreamChunk {
                    seq: *seq,
                    text_delta: delta,
                    done,
                    usage,
                }))
                .await
                .is_err()
            {
                return false;
            }
            *seq = seq.saturating_add(1);
        }
        return true;
    }

    if dialect == StreamDialect::Anthropic || dialect == StreamDialect::OpenAiResponses {
        let proto = if dialect == StreamDialect::Anthropic {
            crate::sse::WireProtocol::AnthropicMessages
        } else {
            crate::sse::WireProtocol::OpenAiResponses
        };
        if let Some(ev) = trimmed.strip_prefix("event:") {
            *pending_event = Some(ev.trim().to_owned());
            return true;
        }
        if let Some(payload_str) = trimmed.strip_prefix("data:") {
            let ev_name = pending_event.take();
            let delta =
                match crate::sse::parse_sse_event(proto, ev_name.as_deref(), payload_str.trim()) {
                    Ok(d) => d,
                    Err(err) => {
                        if proto == crate::sse::WireProtocol::OpenAiResponses
                            && ev_name.as_deref() == Some("response.failed")
                        {
                            let _ = tx.send(Err(err)).await;
                            return false;
                        }
                        return true;
                    }
                };
            if let Some(u) = delta.usage {
                let acc = last_usage.get_or_insert_with(zero_usage);
                crate::sse::merge_stream_usage(acc, &u);
            }
            if delta.done {
                if !*sent_done {
                    let _ = tx
                        .send(Ok(StreamChunk {
                            seq: *seq,
                            text_delta: delta.text_delta,
                            done: true,
                            usage: last_usage.take(),
                        }))
                        .await;
                    *sent_done = true;
                }
                return false;
            }
            if !delta.text_delta.is_empty() {
                if tx
                    .send(Ok(StreamChunk {
                        seq: *seq,
                        text_delta: delta.text_delta,
                        done: false,
                        usage: None,
                    }))
                    .await
                    .is_err()
                {
                    return false;
                }
                *seq = seq.saturating_add(1);
            }
        }
        return true;
    }

    if let Some(payload_str) = trimmed.strip_prefix("data:") {
        let payload = payload_str.trim();
        if payload == "[DONE]" {
            if !*sent_done {
                let _ = tx
                    .send(Ok(StreamChunk {
                        seq: *seq,
                        text_delta: String::new(),
                        done: true,
                        usage: last_usage.take(),
                    }))
                    .await;
                *sent_done = true;
            }
            return false;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) else {
            return true;
        };
        if val.get("usage").is_some_and(|u| !u.is_null())
            || val.get("timings").is_some_and(|t| !t.is_null())
        {
            let parsed = parse_openai_usage(&val);
            let acc = last_usage.get_or_insert_with(zero_usage);
            crate::sse::merge_stream_usage(acc, &parsed);
        }
        let delta = val
            .pointer("/choices/0/delta/content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let finish = val
            .pointer("/choices/0/finish_reason")
            .is_some_and(|v| !v.is_null());
        if !delta.is_empty() || (finish && last_usage.is_some()) {
            if tx
                .send(Ok(StreamChunk {
                    seq: *seq,
                    text_delta: delta,
                    done: false,
                    usage: None,
                }))
                .await
                .is_err()
            {
                return false;
            }
            *seq = seq.saturating_add(1);
        }
    }
    true
}

fn reject_control_chars(raw: &str, field: &str) -> Result<(), LlmError> {
    if raw
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_bidi_override(c))
    {
        return Err(LlmError::TransportFailed {
            detail: format!("control or BiDi override character in {field}"),
        });
    }
    Ok(())
}

/// Parses canonical `X-Srx-*` Gateway metadata from a `hyper::HeaderMap`.
pub fn parse_gateway_headers_from_map(
    headers: &hyper::HeaderMap,
) -> srx_proto::GatewayResponseMeta {
    let pairs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_owned(), s.to_owned()))
        })
        .collect();
    crate::gateway::parse_gateway_response_headers(&pairs)
}

fn map_http_response_error(status: u16, headers: &hyper::HeaderMap) -> LlmError {
    if status == 429 {
        let now_ns = crate::quota::system_now_ns();
        let pairs: Vec<(&str, &str)> = headers
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s)))
            .collect();
        let rl = RateLimitHeaders::from_headers(
            &pairs
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect::<Vec<_>>(),
            now_ns,
        );
        let reset_ms_opt = rl.quota_reset_ms.or(rl.retry_after_ms);
        let is_rolling = matches!(
            rl.limit_kind,
            Some(
                QuotaWindowKind::Rolling5h
                    | QuotaWindowKind::Rolling7d
                    | QuotaWindowKind::Rolling30d
            )
        );
        if is_rolling || reset_ms_opt.is_some_and(|ms| ms > MAX_RETRY_WALL_MS) {
            let reset_ms = reset_ms_opt.unwrap_or(MAX_RETRY_WALL_MS);
            let window = rl.limit_kind.unwrap_or(QuotaWindowKind::Rolling5h);
            let delta_ns = i64::try_from(reset_ms)
                .unwrap_or(i64::MAX)
                .saturating_mul(1_000_000);
            return LlmError::QuotaWindowExhausted {
                window,
                reset_at_ns: now_ns.saturating_add(delta_ns),
            };
        }
    }
    map_http_status(status, parse_retry_after_header(headers))
}

fn map_http_status(status: u16, retry_after_ms: Option<u64>) -> LlmError {
    match status {
        402 => LlmError::BillingExhausted,
        401 | 403 => LlmError::PermissionDenied { status },
        429 | 529 => LlmError::RateLimited {
            retry_after_ms: retry_after_ms.unwrap_or(1_000),
        },
        _ => LlmError::TransportFailed {
            detail: format!("unexpected HTTP status {status}"),
        },
    }
}

fn parse_retry_after_header(headers: &hyper::HeaderMap) -> Option<u64> {
    let raw = headers.get("retry-after")?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs.saturating_mul(1_000).min(MAX_RETRY_AFTER_MS));
    }
    None
}

async fn read_bounded_body(mut body: hyper::body::Incoming) -> Result<Vec<u8>, LlmError> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| LlmError::TransportFailed {
            detail: format!("read body frame: {e}"),
        })?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if (out.len() as u64).saturating_add(data.len() as u64) > MAX_HTTP_RESPONSE_BYTES {
            return Err(LlmError::TransportFailed {
                detail: "HTTP response exceeded 16 MiB cap".to_owned(),
            });
        }
        out.extend_from_slice(&data);
    }
    Ok(out)
}

fn parse_openai_usage(val: &serde_json::Value) -> LlmUsage {
    let cached_input_tokens = val
        .pointer("/usage/prompt_tokens_details/cached_tokens")
        .and_then(|v| v.as_u64())
        .filter(|&v| v > 0)
        .or_else(|| {
            val.pointer("/usage/prompt_cache_hit_tokens")
                .and_then(|v| v.as_u64())
                .filter(|&v| v > 0)
        })
        .or_else(|| {
            val.pointer("/timings/cache_n")
                .and_then(|v| v.as_u64())
                .filter(|&v| v > 0)
        })
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let input_tokens = val
        .pointer("/usage/prompt_tokens")
        .and_then(|v| v.as_u64())
        .map(|v| v.min(u32::MAX as u64) as u32)
        .or_else(|| {
            val.pointer("/timings/prompt_n")
                .and_then(|v| v.as_u64())
                .map(|v| cached_input_tokens.saturating_add(v.min(u32::MAX as u64) as u32))
        })
        .unwrap_or(0);
    let output_tokens = val
        .pointer("/usage/completion_tokens")
        .and_then(|v| v.as_u64())
        .or_else(|| val.pointer("/timings/predicted_n").and_then(|v| v.as_u64()))
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    LlmUsage {
        input_tokens,
        cached_input_tokens,
        cache_creation_input_tokens: 0,
        output_tokens,
        cache_miss_reason: None,
        estimated_usd_micros: 0,
    }
}

fn parse_ollama_usage(val: &serde_json::Value) -> LlmUsage {
    let input_tokens = val
        .get("prompt_eval_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let output_tokens = val
        .get("eval_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    LlmUsage {
        input_tokens,
        cached_input_tokens: 0,
        cache_creation_input_tokens: 0,
        output_tokens,
        cache_miss_reason: None,
        estimated_usd_micros: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_upstream_path_rejects_protocol_relative_and_traversal() {
        assert_eq!(
            validate_upstream_path("/v1/chat/completions").ok(),
            Some("/v1/chat/completions")
        );
        for bad in [
            "",
            "//evil.example/v1/chat",
            "/v1/../secret",
            "/v1/chat?x=1",
            "/v1/chat#frag",
            "/v1\\chat",
            "/v1/chat\u{202E}",
        ] {
            assert!(
                validate_upstream_path(bad).is_err(),
                "upstream_path must reject: {bad:?}"
            );
        }
    }
}
