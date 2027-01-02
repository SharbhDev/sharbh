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
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub(crate) use srx_proto::is_invisible_format as is_bidi_override;

const MAX_UPSTREAM_HOST_BYTES: usize = 260;
const MAX_DECLASSIFICATION_RECEIPT_BYTES: usize = 16 * 1024;
const MAX_API_KEY_BYTES: usize = 8 * 1024;
const MAX_ACTIVE_MODEL_BYTES: usize = 256;

/// Retained capacity floor when shrinking a drained streaming line buffer (`64 KiB`).
pub const STREAM_BUF_KEEP_BYTES: usize = 64 * 1024;

fn shrink_stream_buf_if_drained(buf: &mut Vec<u8>) {
    if buf.is_empty() && buf.capacity() > STREAM_BUF_KEEP_BYTES {
        buf.shrink_to(STREAM_BUF_KEEP_BYTES);
    }
}

/// Tracks the pre-first-byte failover boundary and emitted output byte count for one stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamCommitTracker {
    committed: bool,
    emitted_output_bytes: u64,
}

impl StreamCommitTracker {
    /// Creates an uncommitted tracker with zero emitted output bytes.
    pub const fn new() -> Self {
        Self {
            committed: false,
            emitted_output_bytes: 0,
        }
    }

    /// Observes one streamed chunk and commits once non-empty output text arrives.
    pub fn observe_chunk(&mut self, chunk: &StreamChunk) {
        if !chunk.text_delta.is_empty() {
            self.observe_bytes(chunk.text_delta.len() as u64);
        }
    }

    /// Observes emitted output bytes and marks the stream committed on the first positive count.
    pub fn observe_bytes(&mut self, bytes: u64) {
        if bytes > 0 {
            self.committed = true;
            self.emitted_output_bytes = self.emitted_output_bytes.saturating_add(bytes);
        }
    }

    /// Returns `true` after at least one output byte has been emitted.
    pub const fn is_committed(&self) -> bool {
        self.committed
    }

    /// Returns `true` while failover remains safe before any output byte is emitted.
    pub const fn can_failover(&self) -> bool {
        !self.committed
    }

    /// Returns total emitted output bytes observed on this stream.
    pub const fn emitted_output_bytes(&self) -> u64 {
        self.emitted_output_bytes
    }

    /// Estimates output tokens as `ceil(emitted_output_bytes / 4)`, clamped to `u32::MAX`.
    pub const fn estimated_output_tokens(&self) -> u32 {
        if self.emitted_output_bytes == 0 {
            return 0;
        }
        let est = self.emitted_output_bytes.div_ceil(4);
        if est > u32::MAX as u64 {
            u32::MAX
        } else {
            est as u32
        }
    }
}

fn validate_uds_path(path: &Path) -> Result<(), LlmError> {
    let lossy = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || !path.is_absolute()
        || lossy.trim() != lossy
        || lossy.contains('\\')
        || lossy
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_bidi_override(c))
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(LlmError::TransportFailed {
            detail:
                "uds_path must be a non-empty absolute path without control, bidi, backslash, or parent traversal"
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
            "llama-server" | "llama_server" | "llama.cpp" | "llamacpp" | "ramalama"
            | "ik-llama-cpp" | "ik_llama.cpp" => Some(Self::LlamaServer),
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

const ANTHROPIC_API_VERSION: &str = "2023-06-01";

/// Loopback TCP or Unix-domain-socket HTTP/1.1 client with zero env reads and zero TLS.
type HeaderPairs = Vec<(String, String)>;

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
    backpressure: Option<Arc<crate::AmberBackpressureController>>,
    backpressure_provider: Option<String>,
    last_gateway_meta: Arc<Mutex<Option<srx_proto::GatewayResponseMeta>>>,
    last_rate_limit_headers: Arc<Mutex<Option<HeaderPairs>>>,
    attestation_verifier: Option<Arc<crate::GatewayAttestationVerifier>>,
    last_verified_attestation: Arc<Mutex<Option<srx_proto::SignedRouteAttestation>>>,
    default_extras: Option<crate::LlmRequestExtras>,
    proxy_protocol: Option<crate::sse::WireProtocol>,
    proxy_upstream_host: Option<String>,
    proxy_upstream_port: Option<u16>,
    proxy_request_path: Option<String>,
    receipt_seed: Option<Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for HyperLocalClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyperLocalClient")
            .field("base_url", &self.base_url)
            .field("kind", &self.kind)
            .field("active_model", &self.active_model)
            .field("has_api_key", &self.api_key.is_some())
            .field("slot_id", &self.slot_id)
            .field(
                "receipt_seed",
                &self.receipt_seed.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

const MAX_UPSTREAM_PATH_BYTES: usize = 512;
const MAX_REQUEST_ID_BYTES: usize = 256;

fn validate_request_id(req_id: &str) -> Result<&str, LlmError> {
    if req_id.is_empty()
        || req_id.len() > MAX_REQUEST_ID_BYTES
        || req_id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi_override(c))
    {
        return Err(LlmError::TransportFailed {
            detail: "invalid x-request-id header value".to_owned(),
        });
    }
    Ok(req_id)
}

fn validate_upstream_path(path: &str) -> Result<&str, LlmError> {
    if path.is_empty()
        || path.len() > MAX_UPSTREAM_PATH_BYTES
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains("//")
        || path.contains("..")
        || path.contains(['?', '#', '\\', ';', '%'])
        || path.split('/').any(|seg| seg == "." || seg == "..")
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

fn validate_upstream_host(host: &str) -> Result<(), LlmError> {
    if host.is_empty()
        || host.len() > MAX_UPSTREAM_HOST_BYTES
        || !host.is_ascii()
        || host.trim() != host
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || host.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || is_bidi_override(c)
                || matches!(c, '/' | '\\' | '@' | '?' | '#' | ';')
        })
    {
        return Err(LlmError::TransportFailed {
            detail: "invalid upstream_host".to_owned(),
        });
    }
    Ok(())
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
            if key.is_empty()
                || key.len() > MAX_API_KEY_BYTES
                || key.chars().any(char::is_whitespace)
            {
                return Err(LlmError::TransportFailed {
                    detail: "invalid api_key".to_owned(),
                });
            }
        }
        if let Some(ref model) = active_model {
            reject_control_chars(model, "active_model")?;
            if model.is_empty() || model.len() > MAX_ACTIVE_MODEL_BYTES || model.trim() != model {
                return Err(LlmError::TransportFailed {
                    detail: "invalid active_model".to_owned(),
                });
            }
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
            backpressure: None,
            backpressure_provider: None,
            last_gateway_meta: Arc::new(Mutex::new(None)),
            last_rate_limit_headers: Arc::new(Mutex::new(None)),
            attestation_verifier: None,
            last_verified_attestation: Arc::new(Mutex::new(None)),
            default_extras: None,
            proxy_protocol: None,
            proxy_upstream_host: None,
            proxy_upstream_port: None,
            proxy_request_path: None,
            receipt_seed: None,
        })
    }

    /// Sets the default wire protocol used when a proxy request omits `wire_protocol`.
    #[must_use]
    pub fn with_protocol(mut self, protocol: crate::sse::WireProtocol) -> Self {
        self.proxy_protocol = Some(protocol);
        self
    }

    /// Sets the pinned upstream `Host` used when talking to `srx-proxy`.
    pub fn with_upstream_host(mut self, host: &str) -> Result<Self, LlmError> {
        validate_upstream_host(host)?;
        if host.len() > 253 || host.contains(':') {
            return Err(LlmError::TransportFailed {
                detail: "invalid upstream host".to_owned(),
            });
        }
        self.proxy_upstream_host = Some(host.to_ascii_lowercase());
        Ok(self)
    }

    /// Sets the upstream HTTPS port included in `Host` when non-default (`!= 443`).
    pub fn with_upstream_port(mut self, port: u16) -> Result<Self, LlmError> {
        if port == 0 {
            return Err(LlmError::TransportFailed {
                detail: "invalid upstream port".to_owned(),
            });
        }
        self.proxy_upstream_port = Some(port);
        Ok(self)
    }

    /// Sets the default request path used when a proxy request omits `upstream_path`.
    pub fn with_request_path(mut self, path: &str) -> Result<Self, LlmError> {
        validate_upstream_path(path)?;
        self.proxy_request_path = Some(path.to_owned());
        Ok(self)
    }

    /// Attaches a receipt signing seed for `srx-proxy` declassification checks.
    #[must_use]
    pub fn with_receipt_seed(mut self, seed: [u8; 32]) -> Self {
        self.receipt_seed = Some(Zeroizing::new(seed));
        self
    }

    fn apply_proxy_defaults(&self, req: &mut LlmRequest) {
        if self.kind != EngineKind::Proxy {
            return;
        }
        if req.upstream_host.is_none() {
            req.upstream_host.clone_from(&self.proxy_upstream_host);
        }
        if req.upstream_path.is_none() {
            req.upstream_path.clone_from(&self.proxy_request_path);
        }
        if req.wire_protocol.is_none() {
            req.wire_protocol = self.proxy_protocol;
        }
    }

    /// Attaches default [`LlmRequestExtras`](crate::LlmRequestExtras) propagated into provider bodies.
    #[must_use]
    pub fn with_default_extras(mut self, extras: crate::LlmRequestExtras) -> Self {
        self.default_extras = Some(extras);
        self
    }

    /// Attaches a [`GatewayAttestationVerifier`](crate::GatewayAttestationVerifier)
    /// to verify Ed25519 `X-Srx-Route-Attestation` headers on successful responses.
    pub fn with_attestation_verifier(
        mut self,
        verifier: crate::GatewayAttestationVerifier,
    ) -> Self {
        self.attestation_verifier = Some(Arc::new(verifier));
        self
    }

    /// Returns the most recently verified Ed25519 `X-Srx-Route-Attestation`, if any.
    pub fn last_verified_attestation(&self) -> Option<srx_proto::SignedRouteAttestation> {
        self.last_verified_attestation
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    fn clear_verified_attestation(&self) {
        if let Ok(mut guard) = self.last_verified_attestation.lock() {
            *guard = None;
        }
    }

    fn clear_gateway_meta(&self) {
        if let Ok(mut guard) = self.last_gateway_meta.lock() {
            *guard = None;
        }
    }

    fn validate_attestation_header_hygiene(headers: &hyper::HeaderMap) -> Result<(), LlmError> {
        let mut count = 0usize;
        for val in headers.get_all(srx_proto::HDR_SRX_ROUTE_ATTESTATION) {
            count = count.saturating_add(1);
            if count > 1 {
                return Err(LlmError::RouteAttestationInvalid {
                    detail: "duplicate x-srx-route-attestation header".to_owned(),
                });
            }
            if val.to_str().is_err() {
                return Err(LlmError::RouteAttestationInvalid {
                    detail: "non-UTF-8 x-srx-route-attestation header".to_owned(),
                });
            }
        }
        Ok(())
    }

    fn verify_and_record_attestation(
        &self,
        headers: &hyper::HeaderMap,
        gw_meta: &mut srx_proto::GatewayResponseMeta,
        expected_request_id: Option<&str>,
    ) -> Result<Option<srx_proto::SignedRouteAttestation>, LlmError> {
        self.clear_verified_attestation();
        let Some(ref verifier) = self.attestation_verifier else {
            return Ok(None);
        };
        Self::validate_attestation_header_hygiene(headers)?;
        let verified = verifier.verify_header(
            gw_meta.route_attestation_raw.as_deref(),
            expected_request_id,
        )?;
        if let Some(ref att) = verified {
            if gw_meta.cost_micros.is_none_or(|c| c == 0) && att.payload.cost_micros > 0 {
                gw_meta.cost_micros = Some(att.payload.cost_micros);
                if let Ok(mut guard) = self.last_gateway_meta.lock() {
                    *guard = Some(gw_meta.clone());
                }
            }
            if let Ok(mut guard) = self.last_verified_attestation.lock() {
                *guard = Some(att.clone());
            }
        }
        Ok(verified)
    }

    /// Attaches a shared [`AmberBackpressureController`](crate::AmberBackpressureController)
    /// updated from observed `X-Srx-Quota-State` response headers.
    pub fn with_backpressure(
        mut self,
        controller: Arc<crate::AmberBackpressureController>,
        provider: impl Into<String>,
    ) -> Self {
        self.backpressure = Some(controller);
        self.backpressure_provider = Some(provider.into());
        self
    }

    /// Returns the most recently observed `X-Srx-*` Gateway response metadata.
    pub fn last_gateway_meta(&self) -> Option<srx_proto::GatewayResponseMeta> {
        self.last_gateway_meta.lock().ok().and_then(|g| g.clone())
    }

    /// Takes and clears the most recently captured rate-limit response header pairs.
    pub fn take_last_rate_limit_headers(&self) -> Option<HeaderPairs> {
        self.last_rate_limit_headers
            .lock()
            .ok()
            .and_then(|mut g| g.take())
    }

    fn capture_rate_limit_headers(&self, headers: &hyper::HeaderMap) {
        let mut pairs = Vec::new();
        for (name, val) in headers {
            let lower = name.as_str().to_ascii_lowercase();
            let is_rl = lower == "retry-after"
                || lower == "retry-after-ms"
                || lower == "x-retry-after-ms"
                || lower == "x-srx-quota-reset-ms"
                || lower == "x-srx-quota-reset-at"
                || lower == "x-srx-limit-kind"
                || lower == "ratelimit-reset"
                || lower.starts_with("x-ratelimit-")
                || lower.starts_with("anthropic-ratelimit-");
            if is_rl && let Ok(v) = val.to_str() {
                pairs.push((lower, v.to_owned()));
            }
        }
        if let Ok(mut guard) = self.last_rate_limit_headers.lock() {
            *guard = (!pairs.is_empty()).then_some(pairs);
        }
    }

    fn observe_gateway_headers(
        &self,
        headers: &hyper::HeaderMap,
    ) -> srx_proto::GatewayResponseMeta {
        let meta = parse_gateway_headers_from_map(headers);
        let has_any = meta.upstream_provider.is_some()
            || meta.sticky_hit.is_some()
            || meta.zdr_assurance.is_some()
            || meta.cost_micros.is_some()
            || meta.quota_remaining_micros.is_some()
            || meta.quota_reset_at_secs.is_some()
            || meta.quota_state.is_some()
            || meta.limit_kind.is_some()
            || meta.route_attestation_raw.is_some();
        if let Ok(mut guard) = self.last_gateway_meta.lock() {
            *guard = has_any.then_some(meta.clone());
        }
        if has_any && let Some(ref bp) = self.backpressure {
            let provider = self.backpressure_provider.as_deref().unwrap_or("gateway");
            bp.record_from_meta(provider, &meta);
        }
        meta
    }

    fn apply_gateway_usage_meta(usage: &mut LlmUsage, meta: &srx_proto::GatewayResponseMeta) {
        if let Some(cost) = meta.cost_micros
            && cost > 0
        {
            usage.estimated_usd_micros = cost;
        }
        if meta.sticky_hit == Some(false) && usage.cache_miss_reason.is_none() {
            usage.cache_miss_reason = Some(crate::CacheMissReason::UpstreamHostChanged);
        }
    }

    /// Erases the requested `llama-server` KV slots under one shared timeout budget.
    ///
    /// Missing secondary slots (`slot > 0` returning `400` or `404`) are tolerated for
    /// single-slot external servers. Non-`llama-server` engines delegate to `soft_unload`.
    pub async fn soft_unload_slots(&self, slots: &[u8], timeout_ms: u64) -> Result<(), LlmError> {
        if self.kind != EngineKind::LlamaServer {
            return self.soft_unload(timeout_ms).await;
        }
        if slots.is_empty() {
            return Ok(());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.max(1));
        for &slot in slots {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(LlmError::UnloadTimeout { timeout_ms });
            }
            let path = format!("/slots/{slot}?action=erase");
            let resp = tokio::time::timeout(
                remaining,
                self.send_request(Method::POST, &path, Vec::new(), None, None),
            )
            .await
            .map_err(|_| LlmError::UnloadTimeout { timeout_ms })??;
            let status = resp.status().as_u16();
            if (200..300).contains(&status) || (slot > 0 && matches!(status, 400 | 404)) {
                continue;
            }
            return Err(map_http_status(status, None));
        }
        Ok(())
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

    fn normalized_upstream_host(&self, req: &LlmRequest) -> Option<String> {
        if self.kind != EngineKind::Proxy {
            return None;
        }
        let raw = req.upstream_host.as_deref()?;
        let lower = raw.trim().to_ascii_lowercase();
        let host_only = if lower.starts_with('[') {
            lower.as_str()
        } else {
            lower.split_once(':').map_or(lower.as_str(), |(h, _)| h)
        };
        let normalized = host_only.strip_suffix('.').unwrap_or(host_only);
        Some(normalized.to_owned())
    }

    /// Resolves the active wire protocol for `req`, honoring explicit overrides first.
    pub fn effective_wire_protocol(&self, req: &LlmRequest) -> crate::sse::WireProtocol {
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
                if path.ends_with(":generateContent") || path.ends_with(":streamGenerateContent") {
                    return crate::sse::WireProtocol::GoogleGemini;
                }
                if path.ends_with("/converse") || path.ends_with("/converse-stream") {
                    return crate::sse::WireProtocol::AwsBedrockConverse;
                }
            }
            if let Some(host) = self.normalized_upstream_host(req) {
                if host == "api.anthropic.com"
                    || host == "anthropic.com"
                    || host.ends_with(".anthropic.com")
                {
                    return crate::sse::WireProtocol::AnthropicMessages;
                }
                if host == "generativelanguage.googleapis.com"
                    || host.ends_with(".generativelanguage.googleapis.com")
                {
                    return crate::sse::WireProtocol::GoogleGemini;
                }
                if host.starts_with("bedrock-runtime.") && host.ends_with(".amazonaws.com") {
                    return crate::sse::WireProtocol::AwsBedrockConverse;
                }
            }
        }
        crate::sse::WireProtocol::OpenAiChat
    }

    fn validate_path_model_segment(raw: &str, strip_models_prefix: bool) -> Result<&str, LlmError> {
        let candidate = if strip_models_prefix {
            raw.strip_prefix("models/").unwrap_or(raw)
        } else {
            raw
        };
        if candidate.is_empty()
            || candidate.len() > 128
            || candidate == "."
            || candidate == ".."
            || candidate.contains("..")
            || !candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        {
            return Err(LlmError::TransportFailed {
                detail: "invalid model_id for upstream path".to_owned(),
            });
        }
        Ok(candidate)
    }

    /// Resolves the HTTP request path for `req`, interpolating validated model IDs for Gemini and Bedrock proxy calls.
    pub fn resolved_request_path(
        &self,
        req: &LlmRequest,
        stream: bool,
    ) -> Result<String, LlmError> {
        if self.kind != EngineKind::Proxy {
            return Ok(self.endpoint_path().to_owned());
        }
        if let Some(ref custom) = req.upstream_path {
            return validate_upstream_path(custom).map(ToOwned::to_owned);
        }
        match self.effective_wire_protocol(req) {
            crate::sse::WireProtocol::GoogleGemini => {
                let model = Self::validate_path_model_segment(&req.model_id, true)?;
                if stream {
                    Ok(format!(
                        "/v1beta/models/{model}:streamGenerateContent?alt=sse"
                    ))
                } else {
                    Ok(format!("/v1beta/models/{model}:generateContent"))
                }
            }
            crate::sse::WireProtocol::AwsBedrockConverse => {
                let model = Self::validate_path_model_segment(&req.model_id, false)?;
                if stream {
                    Ok(format!("/model/{model}/converse-stream"))
                } else {
                    Ok(format!("/model/{model}/converse"))
                }
            }
            other => Ok(other.default_path().to_owned()),
        }
    }

    async fn send_request(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
        host_override: Option<&str>,
        receipt_hdr: Option<&str>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, LlmError> {
        self.send_request_with_id(
            method,
            path,
            body,
            host_override,
            receipt_hdr,
            None,
            None,
            false,
        )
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
        anthropic_version: bool,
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
            validate_upstream_host(h)?;
        }
        if let Some(r) = receipt_hdr {
            reject_control_chars(r, "declassification_receipt_b64")?;
        }
        if let Some(req_id) = request_id {
            validate_request_id(req_id)?;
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
                builder = builder.header("x-request-id", req_id);
                builder = builder.header("idempotency-key", req_id);
            }
        }
        if let Some(ref key) = self.api_key {
            if anthropic_version {
                builder = builder.header("x-api-key", key.as_str());
            } else {
                builder = builder.header(AUTHORIZATION, format!("Bearer {}", key.as_str()));
            }
        }
        if anthropic_version {
            builder = builder.header("anthropic-version", ANTHROPIC_API_VERSION);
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

    /// Encodes the provider-specific JSON chat request body using explicit [`LlmRequestExtras`](crate::LlmRequestExtras).
    pub fn build_chat_body_with_extras(
        &self,
        req: &LlmRequest,
        extras: &crate::LlmRequestExtras,
        stream: bool,
    ) -> Result<Vec<u8>, LlmError> {
        let proto = self.effective_wire_protocol(req);
        if matches!(
            proto,
            crate::sse::WireProtocol::AnthropicMessages
                | crate::sse::WireProtocol::OpenAiResponses
                | crate::sse::WireProtocol::GoogleGemini
                | crate::sse::WireProtocol::AwsBedrockConverse
        ) {
            return crate::sse::build_provider_request_body_ext(proto, req, extras, stream)
                .map(String::into_bytes);
        }
        serde_json::from_str::<serde::de::IgnoredAny>(&req.messages_json).map_err(|e| {
            LlmError::TransportFailed {
                detail: format!("invalid messages_json: {e}"),
            }
        })?;
        let model = self.active_model.as_deref().unwrap_or(&req.model_id);
        reject_control_chars(model, "model")?;
        if model.trim().is_empty() {
            return Err(LlmError::TransportFailed {
                detail: "model must not be empty".to_owned(),
            });
        }
        let valid_tools_raw = extras
            .tools_json
            .as_deref()
            .filter(|raw| serde_json::from_str::<serde::de::IgnoredAny>(raw).is_ok());
        let mut obj = std::collections::BTreeMap::new();
        obj.insert("model".to_owned(), serde_json::json!(model));
        obj.insert("messages".to_owned(), serde_json::Value::Null);
        obj.insert("stream".to_owned(), serde_json::json!(stream));
        if valid_tools_raw.is_some() {
            obj.insert("tools".to_owned(), serde_json::Value::Null);
        }
        if let Some(ref choice) = extras.tool_choice {
            obj.insert("tool_choice".to_owned(), serde_json::json!(choice));
        }
        if let Some(ref effort) = extras.reasoning_effort {
            obj.insert("reasoning_effort".to_owned(), serde_json::json!(effort));
        }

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
                } else {
                    obj.insert("id_slot".to_owned(), serde_json::json!(self.slot_id));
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
                // OpenAI deprecates `max_tokens`; other compatible servers still expect it.
                let token_limit_key = if self.kind == EngineKind::Proxy
                    && self.effective_wire_protocol(req) == crate::sse::WireProtocol::OpenAiChat
                    && self.normalized_upstream_host(req).as_deref() == Some("api.openai.com")
                {
                    "max_completion_tokens"
                } else {
                    "max_tokens"
                };
                obj.insert(
                    token_limit_key.to_owned(),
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
        let obj: serde_json::Map<String, serde_json::Value> = obj.into_iter().collect();
        let control_json = serde_json::to_string(&obj).map_err(|e| LlmError::TransportFailed {
            detail: format!("encode request body: {e}"),
        })?;
        let mut splices: Vec<(&str, &str)> = Vec::with_capacity(2);
        splices.push(("messages", req.messages_json.as_str()));
        if let Some(tools_raw) = valid_tools_raw {
            splices.push(("tools", tools_raw));
        }
        crate::sse::splice_json_object_fields(&control_json, &splices).map(String::into_bytes)
    }

    fn build_chat_body(&self, req: &LlmRequest, stream: bool) -> Result<Vec<u8>, LlmError> {
        let default = crate::LlmRequestExtras::default();
        let extras = self.default_extras.as_ref().unwrap_or(&default);
        self.build_chat_body_with_extras(req, extras, stream)
    }

    fn proxy_headers(
        &self,
        req: &LlmRequest,
        path: &str,
        body: &[u8],
    ) -> Result<(Option<String>, Option<String>), LlmError> {
        if self.kind != EngineKind::Proxy {
            return Ok((None, None));
        }
        let Some(host) = req.upstream_host.as_deref() else {
            return Err(LlmError::TransportFailed {
                detail: "missing upstream_host for proxy".to_owned(),
            });
        };
        validate_upstream_host(host)?;
        let host_hdr = match self.proxy_upstream_port {
            Some(port) if port != 443 && !host.contains(':') => format!("{host}:{port}"),
            _ => host.to_owned(),
        };
        if let Some(receipt) = req.declassification_receipt_b64.as_deref() {
            validate_receipt_header(receipt)?;
            return Ok((Some(host_hdr), Some(receipt.to_owned())));
        }
        let Some(seed) = self.receipt_seed.as_ref() else {
            return Err(LlmError::AirgapBlocked);
        };
        let scope_host = host.split_once(':').map_or(host, |(h, _)| h);
        let scope = format!("https://{scope_host}{path}");
        let receipt = sign_loopback_receipt(seed, body, &scope)?;
        Ok((Some(host_hdr), Some(receipt)))
    }
}

fn validate_receipt_header(receipt: &str) -> Result<(), LlmError> {
    if receipt.trim().is_empty()
        || receipt.len() > MAX_DECLASSIFICATION_RECEIPT_BYTES
        || !receipt.is_ascii()
        || receipt.trim() != receipt
        || receipt
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi_override(c))
    {
        return Err(LlmError::AirgapBlocked);
    }
    Ok(())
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
    use srx_proto::{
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
        approved_by: "srx-llm".to_owned(),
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

#[async_trait]
impl LlmTransport for HyperLocalClient {
    async fn complete(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError> {
        reject_control_chars(&account.0, "account")?;
        if let Some(ref verifier) = self.attestation_verifier
            && let Err(err) = verifier.ensure_preflight_ready()
        {
            self.clear_verified_attestation();
            self.clear_gateway_meta();
            return Err(err);
        }
        let mut req = req;
        self.apply_proxy_defaults(&mut req);
        let req_path = self.resolved_request_path(&req, false)?;
        let req_proto = self.effective_wire_protocol(&req);
        let payload = self.build_chat_body(&req, false)?;
        let (host_ov, receipt_hdr) = self.proxy_headers(&req, &req_path, &payload)?;
        let req_id_hex =
            (self.kind == EngineKind::Proxy).then(|| format_hex_16(&req.idempotency_key.0));
        let traceparent = req.trace_ctx.map(|ctx| derive_child_traceparent(ctx, 1));
        let anthropic_version = self.kind == EngineKind::Proxy
            && req_proto == crate::sse::WireProtocol::AnthropicMessages;
        let resp = self
            .send_request_with_id(
                Method::POST,
                &req_path,
                payload,
                host_ov.as_deref(),
                receipt_hdr.as_deref(),
                req_id_hex.as_deref(),
                traceparent.as_deref(),
                anthropic_version,
            )
            .await?;
        self.capture_rate_limit_headers(resp.headers());
        let mut gw_meta = self.observe_gateway_headers(resp.headers());
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            self.clear_verified_attestation();
            return Err(map_http_response_error(status, resp.headers()));
        }
        let _verified_att = self.verify_and_record_attestation(
            resp.headers(),
            &mut gw_meta,
            req_id_hex.as_deref(),
        )?;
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
            crate::sse::WireProtocol::AnthropicMessages
                | crate::sse::WireProtocol::OpenAiResponses
                | crate::sse::WireProtocol::GoogleGemini
                | crate::sse::WireProtocol::AwsBedrockConverse
        ) {
            let raw_str =
                std::str::from_utf8(&body_bytes).map_err(|e| LlmError::TransportFailed {
                    detail: format!("invalid UTF-8 response: {e}"),
                })?;
            let (text, usage_opt) = crate::sse::parse_non_stream_response(req_proto, raw_str)?;
            let mut usage = usage_opt.unwrap_or_else(zero_usage);
            Self::apply_gateway_usage_meta(&mut usage, &gw_meta);
            return Ok((text, usage));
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
                let mut usage = parse_ollama_usage(&val);
                Self::apply_gateway_usage_meta(&mut usage, &gw_meta);
                Ok((text, usage))
            }
            _ => {
                let text = val
                    .pointer("/choices/0/message/content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let mut usage = parse_openai_usage(&val);
                Self::apply_gateway_usage_meta(&mut usage, &gw_meta);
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
        if let Some(ref verifier) = self.attestation_verifier
            && let Err(err) = verifier.ensure_preflight_ready()
        {
            self.clear_verified_attestation();
            self.clear_gateway_meta();
            return Err(err);
        }
        let mut req = req;
        self.apply_proxy_defaults(&mut req);
        let req_path = self.resolved_request_path(&req, true)?;
        let req_proto = self.effective_wire_protocol(&req);
        let payload = self.build_chat_body(&req, true)?;
        let (host_ov, receipt_hdr) = self.proxy_headers(&req, &req_path, &payload)?;
        let req_id_hex =
            (self.kind == EngineKind::Proxy).then(|| format_hex_16(&req.idempotency_key.0));
        let traceparent = req.trace_ctx.map(|ctx| derive_child_traceparent(ctx, 1));
        let anthropic_version = self.kind == EngineKind::Proxy
            && req_proto == crate::sse::WireProtocol::AnthropicMessages;
        let resp = self
            .send_request_with_id(
                Method::POST,
                &req_path,
                payload,
                host_ov.as_deref(),
                receipt_hdr.as_deref(),
                req_id_hex.as_deref(),
                traceparent.as_deref(),
                anthropic_version,
            )
            .await?;
        self.capture_rate_limit_headers(resp.headers());
        let mut gw_meta = self.observe_gateway_headers(resp.headers());
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            self.clear_verified_attestation();
            return Err(map_http_response_error(status, resp.headers()));
        }
        let _verified_att = self.verify_and_record_attestation(
            resp.headers(),
            &mut gw_meta,
            req_id_hex.as_deref(),
        )?;

        let (tx, rx) = mpsc::channel::<Result<StreamChunk, LlmError>>(64);
        let dialect = if self.kind == EngineKind::Ollama {
            StreamDialect::Ollama
        } else {
            match req_proto {
                crate::sse::WireProtocol::AnthropicMessages => StreamDialect::Anthropic,
                crate::sse::WireProtocol::OpenAiResponses => StreamDialect::OpenAiResponses,
                crate::sse::WireProtocol::GoogleGemini => StreamDialect::GoogleGemini,
                crate::sse::WireProtocol::AwsBedrockConverse => StreamDialect::AwsBedrockConverse,
                _ => StreamDialect::OpenAi,
            }
        };
        let mut body = resp.into_body();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut seq = 0u64;
            let mut last_usage: Option<LlmUsage> = None;
            let mut sent_done = false;
            let mut bedrock_saw_stop = false;
            let mut total_read = 0u64;
            let mut pending_event: Option<String> = None;
            let mut openai_tool_calls = OpenAiToolCallAccumulator::default();
            let stream_gw_meta = gw_meta;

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
                        &mut bedrock_saw_stop,
                        &mut openai_tool_calls,
                        &stream_gw_meta,
                        &tx,
                    )
                    .await
                    {
                        return;
                    }
                }
                shrink_stream_buf_if_drained(&mut buf);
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
                        &mut bedrock_saw_stop,
                        &mut openai_tool_calls,
                        &stream_gw_meta,
                        &tx,
                    )
                    .await
                {
                    return;
                }
            }

            if !sent_done {
                let final_usage = finalize_gateway_usage(last_usage, &stream_gw_meta);
                let final_text = openai_tool_calls.finalize_payload().unwrap_or_default();
                let _ = tx
                    .send(Ok(StreamChunk {
                        seq,
                        text_delta: final_text,
                        done: true,
                        usage: final_usage,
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

/// Maximum bytes of an Ollama error text that a stream error keeps.
const MAX_STREAM_ERROR_BYTES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamDialect {
    Ollama,
    OpenAi,
    Anthropic,
    OpenAiResponses,
    GoogleGemini,
    AwsBedrockConverse,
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

fn finalize_gateway_usage(
    usage: Option<LlmUsage>,
    meta: &srx_proto::GatewayResponseMeta,
) -> Option<LlmUsage> {
    let has_usage_meta = meta.cost_micros.is_some_and(|c| c > 0) || meta.sticky_hit == Some(false);
    match usage {
        Some(mut u) => {
            HyperLocalClient::apply_gateway_usage_meta(&mut u, meta);
            Some(u)
        }
        None if has_usage_meta => {
            let mut u = zero_usage();
            HyperLocalClient::apply_gateway_usage_meta(&mut u, meta);
            Some(u)
        }
        None => None,
    }
}

/// Maximum bytes buffered across all streaming OpenAI tool calls.
const MAX_OPENAI_TOOL_CALL_BYTES: usize = 1024 * 1024;
const MAX_OPENAI_TOOL_CALL_SLOTS: usize = 32;

#[derive(Default)]
struct PendingOpenAiToolCall {
    id: String,
    name: String,
    arguments: String,
}

#[derive(Default)]
struct OpenAiToolCallAccumulator {
    calls: std::collections::BTreeMap<usize, PendingOpenAiToolCall>,
    total_bytes: usize,
    saw_text: bool,
}

impl OpenAiToolCallAccumulator {
    fn append_capped(&mut self, dst: &mut String, chunk: &str) {
        if chunk.is_empty() || self.total_bytes >= MAX_OPENAI_TOOL_CALL_BYTES {
            return;
        }
        let remain = MAX_OPENAI_TOOL_CALL_BYTES - self.total_bytes;
        let mut end = chunk.len().min(remain);
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        dst.push_str(&chunk[..end]);
        self.total_bytes = self.total_bytes.saturating_add(end);
    }

    fn ingest_delta_json(&mut self, raw: &str) {
        let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw)
        else {
            return;
        };
        for item in items {
            let idx = item
                .get("index")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as usize;
            if !self.calls.contains_key(&idx) && self.calls.len() >= MAX_OPENAI_TOOL_CALL_SLOTS {
                continue;
            }
            let mut id_chunk = None;
            let mut name_chunk = None;
            let mut args_chunk = None;
            if let Some(id) = item
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                id_chunk = Some(id);
            }
            if let Some(name) = item
                .pointer("/function/name")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                name_chunk = Some(name);
            }
            if let Some(args) = item
                .pointer("/function/arguments")
                .and_then(serde_json::Value::as_str)
            {
                args_chunk = Some(args);
            }
            if id_chunk.is_none() && name_chunk.is_none() && args_chunk.is_none() {
                continue;
            }
            let mut entry = self.calls.remove(&idx).unwrap_or_default();
            if let Some(id) = id_chunk
                && entry.id.is_empty()
            {
                self.append_capped(&mut entry.id, id);
            }
            if let Some(name) = name_chunk {
                self.append_capped(&mut entry.name, name);
            }
            if let Some(args) = args_chunk {
                self.append_capped(&mut entry.arguments, args);
            }
            self.calls.insert(idx, entry);
        }
    }

    fn finalize_payload(&mut self) -> Option<String> {
        let calls = std::mem::take(&mut self.calls);
        self.total_bytes = 0;
        let mut items = Vec::new();
        for (idx, call) in calls {
            if call.name.trim().is_empty() {
                continue;
            }
            let id = if call.id.is_empty() {
                format!("call-{idx}")
            } else {
                call.id
            };
            let arguments = if call.arguments.trim().is_empty() {
                "{}".to_owned()
            } else {
                call.arguments
            };
            items.push(serde_json::json!({
                "id": id,
                "type": "function",
                "function": {
                    "name": call.name,
                    "arguments": arguments,
                }
            }));
        }
        if items.is_empty() {
            return None;
        }
        let payload = serde_json::json!({ "tool_calls": items }).to_string();
        if self.saw_text {
            Some(format!("\n```srx-tool\n{payload}\n```\n"))
        } else {
            Some(payload)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_stream_line(
    trimmed: &str,
    dialect: StreamDialect,
    pending_event: &mut Option<String>,
    seq: &mut u64,
    last_usage: &mut Option<LlmUsage>,
    sent_done: &mut bool,
    bedrock_saw_stop: &mut bool,
    openai_tool_calls: &mut OpenAiToolCallAccumulator,
    gw_meta: &srx_proto::GatewayResponseMeta,
    tx: &mpsc::Sender<Result<StreamChunk, LlmError>>,
) -> bool {
    if dialect == StreamDialect::Ollama {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            return true;
        };
        // Ollama reports a failure after the 200 status as one line, for example when the
        // model runner stops. No `done` line follows it.
        if let Some(error) = val.get("error").filter(|v| !v.is_null()) {
            let reason = crate::ipc::sanitize_error_field(
                error.as_str().unwrap_or("unknown"),
                MAX_STREAM_ERROR_BYTES,
            );
            let _ = tx
                .send(Err(LlmError::TransportFailed {
                    detail: format!("Ollama stream error: {reason}"),
                }))
                .await;
            return false;
        }
        let delta = val
            .pointer("/message/content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let done = val.get("done").and_then(|v| v.as_bool()).unwrap_or(false);
        let usage = done
            .then(|| finalize_gateway_usage(Some(parse_ollama_usage(&val)), gw_meta))
            .flatten();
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

    let structured_proto = match dialect {
        StreamDialect::Anthropic => Some(crate::sse::WireProtocol::AnthropicMessages),
        StreamDialect::OpenAiResponses => Some(crate::sse::WireProtocol::OpenAiResponses),
        StreamDialect::GoogleGemini => Some(crate::sse::WireProtocol::GoogleGemini),
        StreamDialect::AwsBedrockConverse => Some(crate::sse::WireProtocol::AwsBedrockConverse),
        StreamDialect::Ollama | StreamDialect::OpenAi => None,
    };
    if let Some(proto) = structured_proto {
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
                        let is_malformed_json = matches!(
                            &err,
                            LlmError::TransportFailed { detail }
                                if detail.starts_with("invalid SSE JSON payload:")
                        );
                        if !is_malformed_json {
                            let _ = tx.send(Err(err)).await;
                            return false;
                        }
                        return true;
                    }
                };
            if let Some(u) = delta.usage {
                let acc = last_usage.get_or_insert_with(zero_usage);
                crate::sse::merge_stream_usage(acc, &u);
                if proto == crate::sse::WireProtocol::AwsBedrockConverse && *bedrock_saw_stop {
                    if !*sent_done {
                        let final_usage = finalize_gateway_usage(last_usage.take(), gw_meta);
                        let _ = tx
                            .send(Ok(StreamChunk {
                                seq: *seq,
                                text_delta: delta.text_delta,
                                done: true,
                                usage: final_usage,
                            }))
                            .await;
                        *sent_done = true;
                    }
                    return false;
                }
            }
            if delta.done {
                if proto == crate::sse::WireProtocol::AwsBedrockConverse && last_usage.is_none() {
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
                    *bedrock_saw_stop = true;
                    return true;
                }
                if !*sent_done {
                    let final_usage = finalize_gateway_usage(last_usage.take(), gw_meta);
                    let _ = tx
                        .send(Ok(StreamChunk {
                            seq: *seq,
                            text_delta: delta.text_delta,
                            done: true,
                            usage: final_usage,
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
                let final_usage = finalize_gateway_usage(last_usage.take(), gw_meta);
                let final_text = openai_tool_calls.finalize_payload().unwrap_or_default();
                let _ = tx
                    .send(Ok(StreamChunk {
                        seq: *seq,
                        text_delta: final_text,
                        done: true,
                        usage: final_usage,
                    }))
                    .await;
                *sent_done = true;
            }
            return false;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) else {
            return true;
        };
        if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
            let code = err_obj
                .get("type")
                .or_else(|| err_obj.get("code"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                })
                .unwrap_or("unknown");
            let _ = tx
                .send(Err(LlmError::TransportFailed {
                    detail: format!("OpenAI stream error: {code}"),
                }))
                .await;
            return false;
        }
        if val.get("usage").is_some_and(|u| !u.is_null())
            || val.get("timings").is_some_and(|t| !t.is_null())
        {
            let parsed = parse_openai_usage(&val);
            let acc = last_usage.get_or_insert_with(zero_usage);
            crate::sse::merge_stream_usage(acc, &parsed);
        }
        let parsed_oai = match crate::sse::parse_sse_event(
            crate::sse::WireProtocol::OpenAiChat,
            None,
            payload,
        ) {
            Ok(d) => d,
            Err(_) => return true,
        };
        if let Some(tc_raw) = parsed_oai.tool_call_delta.as_deref() {
            openai_tool_calls.ingest_delta_json(tc_raw);
        }
        let delta = parsed_oai.text_delta;
        let finish = parsed_oai.done;
        if !delta.is_empty() {
            openai_tool_calls.saw_text = true;
        }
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
        let rl = rate_limit_headers(headers, now_ns);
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
        return map_http_status(
            status,
            reset_ms_opt
                .map(|ms| ms.min(MAX_RETRY_AFTER_MS))
                .or_else(|| parse_retry_after_header(headers)),
        );
    }
    if status == 529 {
        // RFC 9110 §10.2.3 allows `Retry-After` as an HTTP-date. `RateLimitHeaders` parses
        // that form. The integer fallback below does not.
        let now_ns = crate::quota::system_now_ns();
        let rl = rate_limit_headers(headers, now_ns);
        return map_http_status(
            status,
            rl.retry_after_ms
                .map(|ms| ms.min(MAX_RETRY_AFTER_MS))
                .or_else(|| parse_retry_after_header(headers)),
        );
    }
    map_http_status(status, parse_retry_after_header(headers))
}

/// Parses the rate-limit headers of a response with the shared `srx-llm` parser.
fn rate_limit_headers(headers: &hyper::HeaderMap, now_ns: i64) -> RateLimitHeaders {
    let pairs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_owned(), s.to_owned()))
        })
        .collect();
    RateLimitHeaders::from_headers(&pairs, now_ns)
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
    for name in ["retry-after-ms", "x-retry-after-ms", "x-srx-quota-reset-ms"] {
        if let Some(raw) = headers.get(name).and_then(|v| v.to_str().ok())
            && let Ok(ms) = raw.trim().parse::<u64>()
        {
            return Some(ms.min(MAX_RETRY_AFTER_MS));
        }
    }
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
mod batch4_extras_tests {
    use super::*;

    #[test]
    fn with_default_extras_propagates_tools_and_reasoning_into_provider_bodies()
    -> Result<(), Box<dyn std::error::Error>> {
        let extras = crate::LlmRequestExtras {
            tools_json: Some(
                r#"[{"type":"function","function":{"name":"ping","description":"Ping","parameters":{"type":"object"}}}]"#
                    .to_owned(),
            ),
            tool_choice: Some("auto".to_owned()),
            reasoning_effort: Some("high".to_owned()),
            attachments: Vec::new(),
        };
        let client = HyperLocalClient::new(
            "http://127.0.0.1:8080".to_owned(),
            EngineKind::Proxy,
            None,
            None,
            None,
            0,
        )?
        .with_default_extras(extras);
        let req = LlmRequest {
            session: srx_proto::SessionId([1u8; 16]),
            idempotency_key: srx_proto::IdempotencyKey([2u8; 16]),
            prefix_hash: srx_proto::BlobDigest(srx_proto::ContentDigest([3u8; 32])),
            model_id: "gpt-5".to_owned(),
            intent: crate::ModelIntent::Standard,
            cache_retention: crate::CacheRetention::None,
            grammar: GrammarConstraint::None,
            max_output_tokens: 128,
            messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
            declassification_receipt_b64: None,
            upstream_host: Some("api.openai.com".to_owned()),
            upstream_scheme: Some("https".to_owned()),
            upstream_path: Some("/v1/responses".to_owned()),
            wire_protocol: Some(crate::sse::WireProtocol::OpenAiResponses),
            trace_ctx: None,
        };
        let oai_bytes = client.build_chat_body_bytes(&req, false)?;
        let oai: serde_json::Value = serde_json::from_slice(&oai_bytes)?;
        assert_eq!(oai["store"], false);
        assert!(oai.get("tools").is_some());
        assert_eq!(oai["reasoning"]["effort"], "high");

        let mut anth_req = req;
        anth_req.model_id = "claude-sonnet-4".to_owned();
        anth_req.upstream_host = Some("api.anthropic.com".to_owned());
        anth_req.upstream_path = Some("/v1/messages".to_owned());
        anth_req.wire_protocol = Some(crate::sse::WireProtocol::AnthropicMessages);
        let anth_bytes = client.build_chat_body_bytes(&anth_req, false)?;
        let anth: serde_json::Value = serde_json::from_slice(&anth_bytes)?;
        assert!(anth.get("tools").is_some());
        Ok(())
    }

    #[test]
    fn shrink_stream_buf_if_drained_releases_oversized_capacity_only_when_empty() {
        let mut buf = Vec::with_capacity(256 * 1024);
        buf.push(b'x');
        shrink_stream_buf_if_drained(&mut buf);
        assert!(buf.capacity() >= 256 * 1024);

        buf.clear();
        shrink_stream_buf_if_drained(&mut buf);
        assert!(buf.capacity() <= STREAM_BUF_KEEP_BYTES);

        let mut small = Vec::with_capacity(1024);
        let small_cap = small.capacity();
        shrink_stream_buf_if_drained(&mut small);
        assert_eq!(small.capacity(), small_cap);
    }

    #[test]
    fn stream_commit_tracker_tracks_failover_boundary_and_estimates_tokens() {
        let mut tracker = StreamCommitTracker::new();
        assert!(tracker.can_failover());
        assert!(!tracker.is_committed());
        assert_eq!(tracker.estimated_output_tokens(), 0);

        tracker.observe_chunk(&StreamChunk {
            seq: 0,
            text_delta: String::new(),
            done: false,
            usage: None,
        });
        assert!(tracker.can_failover());
        assert_eq!(tracker.emitted_output_bytes(), 0);

        tracker.observe_chunk(&StreamChunk {
            seq: 1,
            text_delta: "hello".to_owned(),
            done: false,
            usage: None,
        });
        assert!(!tracker.can_failover());
        assert!(tracker.is_committed());
        assert_eq!(tracker.emitted_output_bytes(), 5);
        assert_eq!(tracker.estimated_output_tokens(), 2);

        tracker.observe_chunk(&StreamChunk {
            seq: 2,
            text_delta: String::new(),
            done: true,
            usage: None,
        });
        assert!(tracker.is_committed());
        assert_eq!(tracker.emitted_output_bytes(), 5);
    }

    #[test]
    fn hyper_client_build_chat_body_preserves_messages_and_tools_bytes_for_llama_and_proxy()
    -> Result<(), Box<dyn std::error::Error>> {
        let messages_raw = r#"[ { "content": "caf\u00e9   raw", "role": "user" } ]"#;
        let tools_raw = r#"[ { "name": "grep", "temp": 0.00 } ]"#;
        let extras = crate::LlmRequestExtras {
            tools_json: Some(tools_raw.to_owned()),
            ..crate::LlmRequestExtras::default()
        };
        let req = LlmRequest {
            session: srx_proto::SessionId([1u8; 16]),
            idempotency_key: srx_proto::IdempotencyKey([2u8; 16]),
            prefix_hash: srx_proto::BlobDigest(srx_proto::ContentDigest([0xabu8; 32])),
            model_id: "qwen3-coder".to_owned(),
            intent: crate::ModelIntent::Standard,
            cache_retention: crate::CacheRetention::Default,
            grammar: GrammarConstraint::None,
            max_output_tokens: 64,
            messages_json: messages_raw.to_owned(),
            declassification_receipt_b64: None,
            upstream_host: None,
            upstream_scheme: None,
            upstream_path: None,
            wire_protocol: None,
            trace_ctx: None,
        };

        let llama = HyperLocalClient::new(
            "http://127.0.0.1:18080".to_owned(),
            EngineKind::LlamaServer,
            None,
            None,
            None,
            1,
        )?;
        let llama_body =
            String::from_utf8(llama.build_chat_body_with_extras(&req, &extras, false)?)?;
        assert!(llama_body.contains(messages_raw));
        assert!(llama_body.contains(tools_raw));
        let llama_json: serde_json::Value = serde_json::from_str(&llama_body)?;
        assert_eq!(llama_json["id_slot"], 1);
        let llama_keys: Vec<&str> = llama_json
            .as_object()
            .ok_or("expected object")?
            .keys()
            .map(String::as_str)
            .collect();
        let mut sorted_llama = llama_keys.clone();
        sorted_llama.sort_unstable();
        assert_eq!(llama_keys, sorted_llama);

        let proxy = HyperLocalClient::new(
            "http://127.0.0.1:18081".to_owned(),
            EngineKind::Proxy,
            None,
            None,
            None,
            0,
        )?;
        let proxy_body =
            String::from_utf8(proxy.build_chat_body_with_extras(&req, &extras, false)?)?;
        assert!(proxy_body.contains(messages_raw));
        assert!(proxy_body.contains(tools_raw));
        let proxy_json: serde_json::Value = serde_json::from_str(&proxy_body)?;
        assert_eq!(proxy_json["prompt_cache_key"], "ab".repeat(32));
        Ok(())
    }

    #[test]
    fn validate_upstream_path_rejects_protocol_relative_and_control_chars() {
        assert_eq!(
            validate_upstream_path("/v1/messages").ok(),
            Some("/v1/messages")
        );
        for bad in [
            "//evil.example/v1/messages",
            "/v1/messages\r\n",
            "/v1/a b",
            "/v1/\u{202E}messages",
            "/v1/\u{E0001}messages",
            "/v1/messages;foo=1",
            "/v1/%2fmessages",
            "/v1/./messages",
            "/v1//messages",
        ] {
            assert!(
                validate_upstream_path(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn validate_request_id_rejects_control_whitespace_and_bidi() {
        assert_eq!(
            validate_request_id("req-1234_abc").ok(),
            Some("req-1234_abc")
        );
        let too_long = "a".repeat(MAX_REQUEST_ID_BYTES + 1);
        for bad in [
            "",
            "req 1",
            "req\r\n1",
            "req\0id",
            "req\u{202E}id",
            "req\u{E0001}id",
            too_long.as_str(),
        ] {
            assert!(
                validate_request_id(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn openai_stream_accumulates_chunked_tool_calls_without_leaking_text()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel(16);
        let mut pending = None;
        let mut seq = 0u64;
        let mut last_usage = None;
        let mut sent_done = false;
        let mut bedrock_stop = false;
        let mut acc = OpenAiToolCallAccumulator::default();
        let gw_meta = srx_proto::GatewayResponseMeta::default();

        let lines = [
            r#"data: {"choices":[{"delta":{"content":"Checking file."}}]}"#,
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"read_","arguments":"{\"pa"}}]}}]}"#,
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"file","arguments":"th\":\"lib.rs\"}"}}]}}]}"#,
            r#"data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
            "data: [DONE]",
        ];
        for line in lines {
            let keep_going = process_stream_line(
                line,
                StreamDialect::OpenAi,
                &mut pending,
                &mut seq,
                &mut last_usage,
                &mut sent_done,
                &mut bedrock_stop,
                &mut acc,
                &gw_meta,
                &tx,
            )
            .await;
            if !keep_going {
                break;
            }
        }
        drop(tx);

        let mut chunks = Vec::new();
        while let Some(item) = rx.recv().await {
            chunks.push(item?);
        }
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].text_delta, "Checking file.");
        assert!(!chunks[0].done);
        assert!(chunks[1].done);
        assert!(chunks[1].text_delta.contains("```srx-tool"));
        assert!(chunks[1].text_delta.contains("read_file"));
        assert!(chunks[1].text_delta.contains("lib.rs"));
        Ok(())
    }

    #[test]
    fn openai_tool_call_accumulator_emits_bare_envelope_without_prose() {
        let mut acc = OpenAiToolCallAccumulator::default();
        acc.ingest_delta_json(r#"[{"index":0,"id":"c1","function":{"name":"read_file","arguments":"{\"path\":\"a.rs\"}"}}]"#);
        let out = acc.finalize_payload().unwrap_or_default();
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
        assert_eq!(parsed["tool_calls"][0]["function"]["name"], "read_file");
        assert_eq!(
            parsed["tool_calls"][0]["function"]["arguments"],
            r#"{"path":"a.rs"}"#
        );
    }
}
