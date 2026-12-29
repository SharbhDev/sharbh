//! `current_thread` Tokio `ScopedReverseProxy` and opt-in ECDSA P-256 local-CA helper.

use crate::broker::is_bidi_or_invisible_control;
use crate::ssrf::{match_pinned_allowlist_by_host_path, split_authority_host_port};
use crate::{
    BrokerSecretResolver, DEFAULT_MAX_BODY_BYTES, EgressProxy, ProxyConfig, ProxyMode,
    ProxySession, SandboxError, StreamingSecretScrubber, check_ip_allowed, match_pinned_allowlist,
    parse_and_check_host_ip, parse_broker_secret_ref, strip_anti_spoof_headers,
};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, USER_AGENT};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use srx_policy::{
    ContentDigest, DeclassificationReceipt, ScrubStatus, verify_declassification_receipt,
};
use srx_proto::{EgressTier, SessionId};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const RECEIPT_HEADER: &str = "x-srx-declassification-receipt";

/// Maximum accepted length of a base64url-encoded `X-Srx-Declassification-Receipt` header.
pub const MAX_RECEIPT_B64_BYTES: usize = 16 * 1024;

/// Maximum active entries retained in the proxy receipt replay cache.
pub const MAX_CONSUMED_RECEIPTS: usize = 65_536;

/// Maximum concurrent sessions retained by [`ScopedProxySupervisor`].
pub const MAX_PROXY_SESSIONS: usize = 256;

const MAX_CONCURRENT_PROXY_CONNS: usize = 256;
const MAX_PROXY_REQUEST_HEADERS: usize = 128;
const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UPSTREAM_SSE_MAX_DURATION: Duration = Duration::from_secs(300);
const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
const SSE_CHANNEL_CAPACITY: usize = 32;
const MAX_CORRELATION_HEADER_BYTES: usize = 128;
const ANTHROPIC_VERSION_DEFAULT: &str = "2023-06-01";
const CREDENTIAL_SLOT_HEADER: &str = "x-srx-credential-slot";

/// Returns the body cap that applies to proxy requests and upstream responses alike.
///
/// A configured `max_body_bytes` of `0` selects [`DEFAULT_MAX_BODY_BYTES`] (`16 MiB`).
fn effective_max_body_bytes(cfg: &ProxyConfig) -> u64 {
    if cfg.max_body_bytes == 0 {
        DEFAULT_MAX_BODY_BYTES
    } else {
        cfg.max_body_bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SseExitReason {
    Eof,
    IdleTimeout,
    MaxDuration,
    Truncated,
}

fn format_sse_error_frame(reason: SseExitReason) -> Option<&'static [u8]> {
    match reason {
        SseExitReason::Eof => None,
        SseExitReason::IdleTimeout => Some(
            b"event: error\ndata: {\"code\":\"sse_idle_timeout\",\"message\":\"upstream SSE stream idle timeout (60s)\"}\n\n",
        ),
        SseExitReason::MaxDuration => Some(
            b"event: error\ndata: {\"code\":\"sse_max_duration\",\"message\":\"upstream SSE stream max duration (300s)\"}\n\n",
        ),
        SseExitReason::Truncated => Some(
            b"event: error\ndata: {\"code\":\"sse_truncated\",\"message\":\"upstream SSE stream exceeded size limit\"}\n\n",
        ),
    }
}

fn is_valid_correlation_header(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_CORRELATION_HEADER_BYTES
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn strip_bearer_token(secret: &str) -> &str {
    let stripped = if secret.len() >= 7 && secret[..7].eq_ignore_ascii_case("bearer ") {
        &secret[7..]
    } else {
        secret
    };
    stripped.trim_ascii()
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn is_allowed_gateway_srx_response_header(lower: &str) -> bool {
    matches!(
        lower,
        srx_proto::HDR_SRX_UPSTREAM_PROVIDER
            | srx_proto::HDR_SRX_STICKY_HIT
            | srx_proto::HDR_SRX_ZDR_ASSURANCE
            | srx_proto::HDR_SRX_COST_MICROS
            | srx_proto::HDR_SRX_QUOTA_REMAINING_MICROS
            | srx_proto::HDR_SRX_QUOTA_RESET_AT
            | srx_proto::HDR_SRX_QUOTA_STATE
            | srx_proto::HDR_SRX_LIMIT_KIND
            | srx_proto::HDR_SRX_ROUTE_ATTESTATION
    )
}

fn is_blocked_upstream_response_header(lower: &str) -> bool {
    (lower.starts_with("x-srx-") && !is_allowed_gateway_srx_response_header(lower))
        || lower.starts_with("x-forwarded-")
        || matches!(
            lower,
            "content-length"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailers"
                | "upgrade"
                | "forwarded"
                | "service-worker-allowed"
                | "srx.policy_applied"
                | "srx.telemetry_role"
        )
}

fn is_blocked_upstream_set_cookie(val: &hyper::header::HeaderValue) -> bool {
    let Ok(s) = val.to_str() else {
        // Fail closed on non-UTF-8 / non-ASCII Set-Cookie header values.
        return true;
    };
    if !s.is_ascii() {
        return true;
    }
    let Some((name, _)) = s.split_once('=') else {
        return false;
    };
    name.trim().eq_ignore_ascii_case(crate::PREVIEW_COOKIE_NAME)
}

struct ChannelBody {
    rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, hyper::Error>>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

fn scrub_sse_line(raw_line: &[u8], injected_needle: Option<&str>) -> Bytes {
    if raw_line == b"\n" || raw_line == b"\r\n" {
        return Bytes::copy_from_slice(raw_line);
    }
    let has_injected_raw =
        injected_needle.is_some_and(|needle| contains_subslice(raw_line, needle.as_bytes()));
    let mut line_scrubber = StreamingSecretScrubber::new();
    let status = line_scrubber.push_chunk(raw_line);
    if let Ok(text) = std::str::from_utf8(raw_line) {
        let (mut clean, mut hits) = line_scrubber.redact(text);
        if let Some(needle) = injected_needle
            && !needle.is_empty()
            && clean.contains(needle)
        {
            hits = hits
                .saturating_add(u32::try_from(clean.matches(needle).count()).unwrap_or(u32::MAX));
            clean = clean.replace(needle, "[REDACTED_SECRET]");
        }
        if matches!(status, ScrubStatus::SecretFound { .. }) && hits == 0 {
            return Bytes::from_static(b": [REDACTED_SECRET]\n");
        }
        Bytes::from(clean)
    } else if matches!(status, ScrubStatus::SecretFound { .. }) || has_injected_raw {
        Bytes::from_static(b": [REDACTED_SECRET]\n")
    } else {
        Bytes::copy_from_slice(raw_line)
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const fn unix_o_nofollow() -> i32 {
    0x0100
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    any(target_arch = "aarch64", target_arch = "arm")
))]
pub(crate) const fn unix_o_nofollow() -> i32 {
    0o100000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
pub(crate) const fn unix_o_nofollow() -> i32 {
    0o400000
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const fn unix_o_nonblock() -> i32 {
    0x0004
}

#[cfg(target_os = "linux")]
pub(crate) const fn unix_o_nonblock() -> i32 {
    0x0800
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
pub(crate) const fn unix_o_nonblock() -> i32 {
    0
}

/// Policy governing JSON-body inspection on external aggregator endpoints (`ADR-0014`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AggregatorGuardPolicy {
    pub zdr_required: bool,
    pub allow_dynamic_routing: bool,
    pub allowed_hf_zdr_providers: Vec<String>,
}

impl Default for AggregatorGuardPolicy {
    fn default() -> Self {
        Self {
            zdr_required: true,
            allow_dynamic_routing: false,
            allowed_hf_zdr_providers: vec![
                "together".to_owned(),
                "fireworks".to_owned(),
                "cerebras".to_owned(),
                "novita".to_owned(),
                "sambanova".to_owned(),
                "hyperbolic".to_owned(),
            ],
        }
    }
}

/// Returns `true` when `host` targets a known external LLM aggregator endpoint.
pub fn is_aggregator_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    let norm = lower.trim_end_matches('.');
    [
        "router.huggingface.co",
        "openrouter.ai",
        "opencode.ai",
        "api.sharbh.dev",
    ]
    .iter()
    .any(|target| norm == *target || norm.ends_with(&format!(".{target}")))
}

fn is_dynamic_suffix(suffix: &str) -> bool {
    suffix.eq_ignore_ascii_case("fastest")
        || suffix.eq_ignore_ascii_case("cheapest")
        || suffix.eq_ignore_ascii_case("auto")
}

fn is_aggregator_readonly_path(clean_path: &str) -> bool {
    if matches!(
        clean_path,
        "/health"
            | "/healthz"
            | "/readyz"
            | "/livez"
            | "/v1/models"
            | "/models"
            | "/v1/key"
            | "/api/v1/models"
            | "/api/v1/key"
    ) {
        return true;
    }
    for prefix in ["/v1/models/", "/models/", "/api/v1/models/"] {
        if let Some(suffix) = clean_path.strip_prefix(prefix) {
            return !suffix.is_empty()
                && suffix.len() <= 256
                && !suffix.contains("..")
                && !suffix.contains('\\')
                && !suffix.chars().any(|c| {
                    c.is_whitespace() || c.is_control() || is_bidi_or_invisible_control(c)
                });
        }
    }
    false
}

/// Validates an aggregator request, allowing bodyless `GET`/`HEAD` discovery endpoints.
pub fn validate_aggregator_request(
    method: &hyper::Method,
    clean_path: &str,
    host: &str,
    body_bytes: &[u8],
    policy: &AggregatorGuardPolicy,
) -> Result<Option<String>, SandboxError> {
    if matches!(*method, hyper::Method::GET | hyper::Method::HEAD) {
        if !body_bytes.is_empty() {
            return Err(SandboxError::PolicyDenied(
                "aggregator GET/HEAD request must not include a body".into(),
            ));
        }
        if !is_aggregator_readonly_path(clean_path) {
            return Err(SandboxError::PolicyDenied(
                "aggregator GET/HEAD path is not an allowed read-only discovery endpoint".into(),
            ));
        }
        return Ok(None);
    }
    validate_aggregator_request_body(host, body_bytes, policy).map(Some)
}

/// Inspects an aggregator JSON request body before forwarding (`ADR-0014`).
///
/// Enforces non-empty `model`, rejects dynamic routing suffixes unless opted in,
/// requires an allowlisted `:provider` suffix on `router.huggingface.co` when `zdr_required`,
/// and blocks OpenRouter `data_collection: "allow"` or unpinned fallbacks under `zdr_required`.
pub fn validate_aggregator_request_body(
    host: &str,
    body_bytes: &[u8],
    policy: &AggregatorGuardPolicy,
) -> Result<String, SandboxError> {
    let val: serde_json::Value = serde_json::from_slice(body_bytes).map_err(|e| {
        SandboxError::PolicyDenied(format!("aggregator request body must be valid JSON: {e}"))
    })?;
    let obj = val.as_object().ok_or_else(|| {
        SandboxError::PolicyDenied("aggregator request body must be a JSON object".into())
    })?;
    let model = obj
        .get("model")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            SandboxError::PolicyDenied("aggregator request missing string model field".into())
        })?;
    if model.trim().is_empty()
        || model.len() > 256
        || model
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::PolicyDenied(
            "aggregator model field is empty or contains invalid characters".into(),
        ));
    }

    let suffix_opt = model.rsplit_once(':').map(|(_, s)| s);
    if let Some(suffix) = suffix_opt
        && is_dynamic_suffix(suffix)
        && !policy.allow_dynamic_routing
    {
        return Err(SandboxError::PolicyDenied(format!(
            "dynamic aggregator routing suffix ':{suffix}' blocked by policy"
        )));
    }

    let lower_host = host.trim().to_ascii_lowercase();
    let norm_host = lower_host.trim_end_matches('.');

    if (norm_host == "router.huggingface.co" || norm_host.ends_with(".router.huggingface.co"))
        && policy.zdr_required
        && !policy.allow_dynamic_routing
    {
        let Some(suffix) = suffix_opt else {
            return Err(SandboxError::PolicyDenied(
                "Hugging Face router requires explicit ZDR :provider suffix".into(),
            ));
        };
        let suffix_lower = suffix.to_ascii_lowercase();
        let allowed = policy
            .allowed_hf_zdr_providers
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&suffix_lower));
        if !allowed {
            return Err(SandboxError::PolicyDenied(format!(
                "Hugging Face provider ':{suffix}' is not in ZDR allowlist"
            )));
        }
    }

    if (norm_host == "openrouter.ai" || norm_host.ends_with(".openrouter.ai"))
        && policy.zdr_required
        && let Some(provider_val) = obj.get("provider")
        && !provider_val.is_null()
    {
        let provider_obj = provider_val.as_object().ok_or_else(|| {
            SandboxError::PolicyDenied(
                "OpenRouter provider field must be a JSON object under zdr_required".into(),
            )
        })?;
        if let Some(dc_val) = provider_obj.get("data_collection")
            && !dc_val.is_null()
        {
            let dc_str = dc_val.as_str().ok_or_else(|| {
                SandboxError::PolicyDenied(
                    "OpenRouter data_collection must be a string under zdr_required".into(),
                )
            })?;
            if !dc_str.trim().eq_ignore_ascii_case("deny") {
                return Err(SandboxError::PolicyDenied(
                    "OpenRouter data_collection must be 'deny' under zdr_required".into(),
                ));
            }
        }
        let zdr_true = provider_obj
            .get("zdr")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let allow_fallbacks = match provider_obj.get("allow_fallbacks") {
            Some(v) if !v.is_null() => v.as_bool().ok_or_else(|| {
                SandboxError::PolicyDenied(
                    "OpenRouter allow_fallbacks must be a boolean under zdr_required".into(),
                )
            })?,
            _ => false,
        };
        if allow_fallbacks && !zdr_true {
            return Err(SandboxError::PolicyDenied(
                "OpenRouter allow_fallbacks=true requires explicit zdr=true".into(),
            ));
        }
    }

    Ok(model.to_owned())
}

/// Startup JSON configuration for `srx-proxy` loopback or pinned outbound TLS forwarding.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRunConfig {
    pub proxy: ProxyConfig,
    pub upstream_base_url: String,
    #[serde(default)]
    pub aggregator_policy: AggregatorGuardPolicy,
    #[serde(default)]
    pub allow_lan_rfc1918: bool,
    #[serde(default)]
    pub pqc_strict_tls: bool,
    #[serde(default)]
    pub byok_inference_only: bool,
}

/// Parsed upstream target for `srx-proxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamTarget {
    LoopbackHttp(SocketAddr),
    RemoteHttps { host: String, port: u16 },
    AllowlistHttps,
}

/// Parses `upstream_base_url` supporting loopback HTTP, pinned HTTPS, or `https://allowlist`.
pub fn parse_upstream_target(
    raw: &str,
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
) -> Result<UpstreamTarget, SandboxError> {
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if trimmed == "https://allowlist" {
        if egress_tier == EgressTier::AirgapLocal {
            return Err(SandboxError::SsrfBlocked {
                target_ip: "allowlist".to_owned(),
                rule: "airgap_local_denied".to_owned(),
            });
        }
        return Ok(UpstreamTarget::AllowlistHttps);
    }
    if trimmed.starts_with("http://") {
        let addr = parse_upstream_loopback_addr(trimmed)?;
        return Ok(UpstreamTarget::LoopbackHttp(addr));
    }
    let Some(authority) = trimmed.strip_prefix("https://") else {
        return Err(SandboxError::PolicyDenied(
            "upstream_base_url must use http:// loopback, https://<host>, or https://allowlist"
                .into(),
        ));
    };
    if egress_tier == EgressTier::AirgapLocal {
        return Err(SandboxError::SsrfBlocked {
            target_ip: authority.to_owned(),
            rule: "airgap_local_denied".to_owned(),
        });
    }
    if authority.is_empty()
        || authority.contains(['@', '/', '?', '#', '\\'])
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::PolicyDenied(
            "https upstream_base_url authority is invalid".into(),
        ));
    }
    let (host, port_opt) = split_authority_host_port(authority)?;
    let port = port_opt.unwrap_or(443);
    parse_and_check_host_ip(host, egress_tier, allow_lan_rfc1918)?;
    Ok(UpstreamTarget::RemoteHttps {
        host: host.to_ascii_lowercase(),
        port,
    })
}

/// Resolves `host:port` and validates every returned IP against SSRF rules before dialing.
pub async fn resolve_and_pin_host_ips(
    host: &str,
    port: u16,
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
) -> Result<Vec<SocketAddr>, SandboxError> {
    if egress_tier == EgressTier::AirgapLocal {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "airgap_local_denied".to_owned(),
        });
    }
    parse_and_check_host_ip(host, egress_tier, allow_lan_rfc1918)?;
    let resolved = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| SandboxError::HelperSpawnFailed(format!("DNS lookup timed out for {host}")))?
        .map_err(|e| {
            SandboxError::HelperSpawnFailed(format!("DNS lookup failed for {host}: {e}"))
        })?;
    let mut addrs = Vec::new();
    for addr in resolved {
        check_ip_allowed(addr.ip(), egress_tier, allow_lan_rfc1918)?;
        addrs.push(addr);
    }
    if addrs.is_empty() {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "dns_returned_empty".to_owned(),
        });
    }
    Ok(addrs)
}

/// Connects directly to a pre-validated `SocketAddr` and performs a `rustls` TLS handshake for `sni_host`.
pub async fn connect_pinned_tls_to_addr(
    addr: SocketAddr,
    sni_host: &str,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, SandboxError> {
    let server_name = ServerName::try_from(sni_host.to_owned())
        .map_err(|e| SandboxError::PolicyDenied(format!("invalid TLS server name: {e}")))?;
    let tcp = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| SandboxError::HelperSpawnFailed("TLS TCP connect timed out".into()))?
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("TLS TCP connect failed: {e}")))?;
    let connector = tokio_rustls::TlsConnector::from(tls_config);
    tokio::time::timeout(UPSTREAM_IO_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| SandboxError::HelperSpawnFailed("TLS handshake timed out".into()))?
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("TLS handshake failed: {e}")))
}

/// Resolves `host:port`, pins validated IPs against SSRF rules, and opens an outbound `rustls` stream.
pub async fn dial_pinned_outbound_tls(
    host: &str,
    port: u16,
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, SandboxError> {
    let addrs = resolve_and_pin_host_ips(host, port, egress_tier, allow_lan_rfc1918).await?;
    let mut last_err = None;
    for addr in addrs {
        match connect_pinned_tls_to_addr(addr, host, Arc::clone(&tls_config)).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| SandboxError::SsrfBlocked {
        target_ip: host.to_owned(),
        rule: "no_reachable_pinned_ip".to_owned(),
    }))
}

/// Strictly decodes an exact 64-character lowercase or uppercase hex string into `[u8; 32]`.
pub fn decode_hex_32(hex: &str) -> Result<[u8; 32], SandboxError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(SandboxError::PolicyDenied(
            "expected 64-character hex public key".into(),
        ));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, SandboxError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(SandboxError::PolicyDenied("invalid hex character".into())),
    }
}

/// Strict inline RFC 4648 base64url decoder (accepts optional `=` padding).
pub fn decode_base64url_strict(input: &str) -> Result<Vec<u8>, SandboxError> {
    if input.is_empty() {
        return Err(SandboxError::PolicyDenied("empty receipt header".into()));
    }
    let raw = input.as_bytes();
    let trimmed = raw
        .strip_suffix(b"==")
        .or_else(|| raw.strip_suffix(b"="))
        .unwrap_or(raw);
    if trimmed.contains(&b'=') || trimmed.len() % 4 == 1 {
        return Err(SandboxError::PolicyDenied(
            "invalid base64url padding".into(),
        ));
    }
    if raw.len() != trimmed.len() && !raw.len().is_multiple_of(4) {
        return Err(SandboxError::PolicyDenied(
            "invalid base64url padded length".into(),
        ));
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut idx = 0usize;
    while idx < trimmed.len() {
        let rem = trimmed.len() - idx;
        let a = b64url_val(trimmed[idx])?;
        let b = b64url_val(trimmed[idx + 1])?;
        out.push((a << 2) | (b >> 4));
        if rem >= 3 {
            let c = b64url_val(trimmed[idx + 2])?;
            out.push(((b & 0x0F) << 4) | (c >> 2));
            if rem >= 4 {
                let d = b64url_val(trimmed[idx + 3])?;
                out.push(((c & 0x03) << 6) | d);
            } else if (c & 0x03) != 0 {
                return Err(SandboxError::PolicyDenied(
                    "non-zero trailing base64url bits".into(),
                ));
            }
        } else if (b & 0x0F) != 0 {
            return Err(SandboxError::PolicyDenied(
                "non-zero trailing base64url bits".into(),
            ));
        }
        idx += 4;
    }
    Ok(out)
}

fn b64url_val(b: u8) -> Result<u8, SandboxError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(SandboxError::PolicyDenied(
            "invalid base64url character".into(),
        )),
    }
}

/// Strictly parses `http://(127.0.0.1|[::1]):<nonzero-u16>` (optional trailing `/`).
pub fn parse_upstream_loopback_addr(raw: &str) -> Result<SocketAddr, SandboxError> {
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    let Some(authority) = trimmed.strip_prefix("http://") else {
        return Err(SandboxError::PolicyDenied(
            "upstream_base_url must use http:// loopback".into(),
        ));
    };
    if authority.contains(['@', '/', '?', '#']) {
        return Err(SandboxError::PolicyDenied(
            "upstream_base_url must not contain userinfo, path, query, or fragment".into(),
        ));
    }
    let addr: SocketAddr = authority.parse().map_err(|_| {
        SandboxError::PolicyDenied(
            "upstream_base_url must be 127.0.0.1:<port> or [::1]:<port>".into(),
        )
    })?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(SandboxError::PolicyDenied(
            "upstream_base_url must be loopback with non-zero port".into(),
        ));
    }
    Ok(addr)
}

fn validate_receipt_verifying_key(pubkey: &[u8; 32]) -> Result<(), SandboxError> {
    if *pubkey == [0u8; 32] {
        return Err(SandboxError::PolicyDenied(
            "all-zero receipt verification public key rejected".into(),
        ));
    }
    let vk = ed25519_dalek::VerifyingKey::from_bytes(pubkey).map_err(|_| {
        SandboxError::PolicyDenied("invalid Ed25519 receipt verification public key".into())
    })?;
    if vk.is_weak() {
        return Err(SandboxError::PolicyDenied(
            "weak small-order Ed25519 receipt verification public key rejected".into(),
        ));
    }
    Ok(())
}

/// Verifies the signed `DeclassificationReceipt`, wire body digest, scope, TTL, and replay cache.
pub fn verify_proxy_receipt(
    receipt_b64: Option<&str>,
    body_bytes: &[u8],
    pubkey: &[u8; 32],
    expected_scope: &str,
    consumed: &Mutex<BTreeMap<[u8; 16], i64>>,
    now_ns: i64,
) -> Result<(), SandboxError> {
    let Some(b64) = receipt_b64 else {
        return Err(SandboxError::PolicyDenied(
            "missing X-Srx-Declassification-Receipt header".into(),
        ));
    };
    validate_receipt_verifying_key(pubkey)?;
    if b64.len() > MAX_RECEIPT_B64_BYTES {
        return Err(SandboxError::PolicyDenied(
            "declassification receipt header exceeds size limit".into(),
        ));
    }
    let json_bytes = decode_base64url_strict(b64)?;
    let receipt: DeclassificationReceipt = serde_json::from_slice(&json_bytes).map_err(|e| {
        SandboxError::PolicyDenied(format!("invalid declassification receipt JSON: {e}"))
    })?;
    let digest = ContentDigest(*blake3::hash(body_bytes).as_bytes());
    verify_declassification_receipt(&receipt, pubkey, &digest, expected_scope, now_ns)
        .map_err(|e| SandboxError::PolicyDenied(format!("receipt rejected: {e}")))?;

    let mut guard = consumed
        .lock()
        .map_err(|_| SandboxError::HelperSpawnFailed("receipt replay map poisoned".into()))?;
    guard.retain(|_, exp| *exp > now_ns);
    if guard.contains_key(&receipt.receipt_id) {
        return Err(SandboxError::PolicyDenied(
            "replayed declassification receipt_id".into(),
        ));
    }
    if guard.len() >= MAX_CONSUMED_RECEIPTS {
        return Err(SandboxError::PolicyDenied(
            "receipt replay cache capacity exceeded".into(),
        ));
    }
    guard.insert(receipt.receipt_id, receipt.expires_ns);
    Ok(())
}

type ProxyBody = BoxBody<Bytes, hyper::Error>;

fn full_status_response(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::copy_from_slice(msg.as_bytes()))
        .map_err(|never| match never {})
        .boxed();
    Response::builder()
        .status(status)
        .header(CONTENT_LENGTH, msg.len())
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed()))
}

static REQ_ID_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_opaque_request_id(session_id: SessionId, now_ns: i64) -> String {
    let seq = REQ_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&session_id.0);
    hasher.update(&seq.to_le_bytes());
    hasher.update(&now_ns.to_le_bytes());
    let digest = hasher.finalize();
    let hex = digest.to_hex();
    hex.as_str()[..32].to_owned()
}

/// Expected target scope and optional credential-slot binding for [`verify_proxy_receipt_with_slot`].
#[derive(Debug, Clone, Copy)]
pub struct ReceiptSlotCheck<'a> {
    pub expected_scope: &'a str,
    pub credential_slot: &'a str,
    pub claimed_slot_header: Option<&'a str>,
}

/// Verifies receipt against either canonical `expected_scope` or slot-bound `expected_scope#slot=<slot>`.
pub fn verify_proxy_receipt_with_slot(
    receipt_b64: Option<&str>,
    body_bytes: &[u8],
    pubkey: &[u8; 32],
    slot_check: ReceiptSlotCheck<'_>,
    consumed: &Mutex<BTreeMap<[u8; 16], i64>>,
    now_ns: i64,
) -> Result<(), SandboxError> {
    if let Some(claimed) = slot_check.claimed_slot_header
        && claimed.trim() != slot_check.credential_slot
    {
        return Err(SandboxError::PolicyDenied(
            "x-srx-credential-slot mismatch".into(),
        ));
    }
    if slot_check.credential_slot.is_empty() {
        return verify_proxy_receipt(
            receipt_b64,
            body_bytes,
            pubkey,
            slot_check.expected_scope,
            consumed,
            now_ns,
        );
    }
    let slot_scope = format!(
        "{}#slot={}",
        slot_check.expected_scope, slot_check.credential_slot
    );
    if verify_proxy_receipt(
        receipt_b64,
        body_bytes,
        pubkey,
        &slot_scope,
        consumed,
        now_ns,
    )
    .is_ok()
    {
        return Ok(());
    }
    verify_proxy_receipt(
        receipt_b64,
        body_bytes,
        pubkey,
        slot_check.expected_scope,
        consumed,
        now_ns,
    )
}

fn is_google_target(host: &str, clean_path: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    let norm = lower.strip_suffix('.').unwrap_or(&lower);
    norm == "generativelanguage.googleapis.com"
        || (norm.ends_with(".googleapis.com") && clean_path.contains(":streamGenerateContent"))
}

fn is_anthropic_target(host: &str, clean_path: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    let norm = lower.strip_suffix('.').unwrap_or(&lower);
    norm == "api.anthropic.com"
        || norm == "anthropic.com"
        || norm.ends_with(".anthropic.com")
        || clean_path.ends_with("/messages")
}

struct ProxyState {
    cfg: ProxyConfig,
    upstream: UpstreamTarget,
    aggregator_policy: AggregatorGuardPolicy,
    allow_lan_rfc1918: bool,
    pqc_strict_tls: bool,
    byok_inference_only: bool,
    pubkey: [u8; 32],
    resolver: Option<Arc<dyn BrokerSecretResolver>>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    tls_override_addr: Option<SocketAddr>,
    consumed: Mutex<BTreeMap<[u8; 16], i64>>,
}

fn system_now_ns() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_nanos()).unwrap_or(i64::MAX)
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
) -> Result<Response<ProxyBody>, hyper::Error> {
    let host_headers: Vec<&str> = req
        .headers()
        .get_all(HOST)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if host_headers.len() != 1 || req.headers().get_all(HOST).iter().count() != 1 {
        return Ok(full_status_response(
            StatusCode::FORBIDDEN,
            "expected exactly one valid Host header",
        ));
    }
    let raw_host = host_headers[0];
    let (host_part, _port) = match split_authority_host_port(raw_host) {
        Ok(hp) => hp,
        Err(err) => {
            return Ok(full_status_response(
                StatusCode::FORBIDDEN,
                &err.to_string(),
            ));
        }
    };
    let host = host_part.to_ascii_lowercase();

    for (name, val) in req.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        let is_sensitive = matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "proxy-authorization"
                | "proxy-connection"
                | "upgrade"
                | "x-request-id"
                | "idempotency-key"
                | "srx.policy_applied"
                | "srx.telemetry_role"
        ) || lower.starts_with("x-srx-");
        if is_sensitive && val.to_str().is_err() {
            return Ok(full_status_response(
                StatusCode::FORBIDDEN,
                "non-UTF-8 sensitive header rejected",
            ));
        }
    }

    let receipt_count = req.headers().get_all(RECEIPT_HEADER).iter().count();
    if receipt_count > 1 {
        return Ok(full_status_response(
            StatusCode::FORBIDDEN,
            "duplicate X-Srx-Declassification-Receipt header",
        ));
    }
    for hdr in ["x-request-id", "idempotency-key"] {
        if req.headers().get_all(hdr).iter().count() > 1 {
            return Ok(full_status_response(
                StatusCode::FORBIDDEN,
                &format!("duplicate {hdr} header"),
            ));
        }
        if let Some(v) = req.headers().get(hdr)
            && !v.to_str().ok().is_some_and(is_valid_correlation_header)
        {
            return Ok(full_status_response(
                StatusCode::FORBIDDEN,
                &format!("invalid {hdr} header"),
            ));
        }
    }
    let saved_receipt: Option<String> = match req.headers().get(RECEIPT_HEADER) {
        Some(v) => match v.to_str() {
            Ok(s) => Some(s.to_owned()),
            Err(_) => {
                return Ok(full_status_response(
                    StatusCode::FORBIDDEN,
                    "non-UTF-8 receipt header",
                ));
            }
        },
        None => None,
    };

    let raw_path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    let Some(matched_rule) =
        match_pinned_allowlist_by_host_path(&host, &raw_path, &state.cfg.allowlist)
    else {
        return Ok(full_status_response(
            StatusCode::FORBIDDEN,
            "target not in pinned allowlist",
        ));
    };
    if state.byok_inference_only {
        let method = req.method().as_str();
        let clean = raw_path.split(['?', '#']).next().unwrap_or(&raw_path);
        if !matches!(
            crate::validate_byok_inference_route(method, clean),
            crate::ByokRouteDecision::Allow
        ) {
            return Ok(full_status_response(
                StatusCode::FORBIDDEN,
                "BYOK inference allowlist rejected this route",
            ));
        }
    }
    let scheme = matched_rule.scheme.to_ascii_lowercase();
    let clean_path = raw_path.split(['?', '#']).next().unwrap_or(&raw_path);
    let expected_scope = if host.contains(':') {
        format!("{scheme}://[{host}]{clean_path}")
    } else {
        format!("{scheme}://{host}{clean_path}")
    };

    let max_body = effective_max_body_bytes(&state.cfg);
    let max_usize = usize::try_from(max_body).unwrap_or(usize::MAX);

    let (parts, body) = req.into_parts();
    let mut header_vec: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_owned(), s.to_owned()))
        })
        .collect();

    if let Err(err) =
        validate_proxy_request(&state.cfg, &scheme, &host, &raw_path, 0, &mut header_vec)
    {
        let status = match err {
            SandboxError::BodyTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::FORBIDDEN,
        };
        return Ok(full_status_response(status, &err.to_string()));
    }

    let body_bytes = match Limited::new(body, max_usize).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return Ok(full_status_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds max_body_bytes",
            ));
        }
    };

    let now_ns = system_now_ns();
    if is_aggregator_host(&host)
        && let Err(err) = validate_aggregator_request(
            &parts.method,
            clean_path,
            &host,
            &body_bytes,
            &state.aggregator_policy,
        )
    {
        return Ok(full_status_response(
            StatusCode::FORBIDDEN,
            &err.to_string(),
        ));
    }

    let claimed_slot = parts
        .headers
        .get(CREDENTIAL_SLOT_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if let Err(err) = verify_proxy_receipt_with_slot(
        saved_receipt.as_deref(),
        &body_bytes,
        &state.pubkey,
        ReceiptSlotCheck {
            expected_scope: &expected_scope,
            credential_slot: &matched_rule.credential_slot,
            claimed_slot_header: claimed_slot.as_deref(),
        },
        &state.consumed,
        now_ns,
    ) {
        return Ok(full_status_response(
            StatusCode::FORBIDDEN,
            &err.to_string(),
        ));
    }

    let mut injected_auth: Option<(&'static str, Zeroizing<String>)> = None;
    let mut injected_secret: Option<Zeroizing<String>> = None;
    if let Some(ref resolver) = state.resolver
        && !matched_rule.credential_slot.is_empty()
    {
        let secret_ref = match parse_broker_secret_ref(&matched_rule.credential_slot) {
            Ok(r) => r,
            Err(err) => {
                return Ok(full_status_response(
                    StatusCode::FORBIDDEN,
                    &err.to_string(),
                ));
            }
        };
        let secret = match resolver.resolve(&secret_ref) {
            Ok(val) => Zeroizing::new(val),
            Err(_) => {
                return Ok(full_status_response(
                    StatusCode::FORBIDDEN,
                    "broker credential lookup failed",
                ));
            }
        };
        if secret.is_empty() || secret.chars().any(is_bidi_or_invisible_control) {
            return Ok(full_status_response(
                StatusCode::FORBIDDEN,
                "broker credential contains invalid characters",
            ));
        }
        injected_secret = Some(Zeroizing::new(secret.as_str().to_owned()));
        if is_anthropic_target(&host, clean_path) {
            injected_auth = Some(("x-api-key", secret));
        } else if is_google_target(&host, clean_path) {
            injected_auth = Some(("x-goog-api-key", secret));
        } else {
            injected_auth = Some((
                "authorization",
                Zeroizing::new(format!("Bearer {}", secret.as_str())),
            ));
        }
    }

    let mut sender = match &state.upstream {
        UpstreamTarget::LoopbackHttp(addr) => {
            let stream = match tokio::time::timeout(
                UPSTREAM_IO_TIMEOUT,
                tokio::net::TcpStream::connect(*addr),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    return Ok(full_status_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream connect failed: {e}"),
                    ));
                }
                Err(_) => {
                    return Ok(full_status_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream connect timed out",
                    ));
                }
            };
            let io = TokioIo::new(stream);
            let (snd, conn) = match tokio::time::timeout(
                UPSTREAM_IO_TIMEOUT,
                hyper::client::conn::http1::handshake(io),
            )
            .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    return Ok(full_status_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream handshake failed: {e}"),
                    ));
                }
                Err(_) => {
                    return Ok(full_status_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream handshake timed out",
                    ));
                }
            };
            tokio::spawn(async move {
                let _ = conn.await;
            });
            snd
        }
        UpstreamTarget::RemoteHttps {
            host: up_host,
            port: up_port,
        } => {
            let tls_cfg = match state.tls_config.clone() {
                Some(c) => c,
                None => {
                    let built = if state.pqc_strict_tls {
                        build_pqc_required_rustls_client_config()
                    } else {
                        build_rustls_client_config()
                    };
                    match built {
                        Ok(c) => Arc::new(c),
                        Err(e) => {
                            return Ok(full_status_response(
                                StatusCode::BAD_GATEWAY,
                                &format!("TLS config init failed: {e}"),
                            ));
                        }
                    }
                }
            };
            let tls_stream = if let Some(override_addr) = state.tls_override_addr {
                connect_pinned_tls_to_addr(override_addr, up_host, tls_cfg).await
            } else {
                dial_pinned_outbound_tls(
                    up_host,
                    *up_port,
                    state.cfg.egress_tier,
                    state.allow_lan_rfc1918,
                    tls_cfg,
                )
                .await
            };
            let tls_stream = match tls_stream {
                Ok(s) => s,
                Err(SandboxError::SsrfBlocked { .. }) => {
                    return Ok(full_status_response(
                        StatusCode::FORBIDDEN,
                        "upstream blocked by SSRF guard",
                    ));
                }
                Err(e) => {
                    return Ok(full_status_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream TLS connect failed: {e}"),
                    ));
                }
            };
            let io = TokioIo::new(tls_stream);
            let (snd, conn) = match tokio::time::timeout(
                UPSTREAM_IO_TIMEOUT,
                hyper::client::conn::http1::handshake(io),
            )
            .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    return Ok(full_status_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream TLS handshake failed: {e}"),
                    ));
                }
                Err(_) => {
                    return Ok(full_status_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream TLS handshake timed out",
                    ));
                }
            };
            tokio::spawn(async move {
                let _ = conn.await;
            });
            snd
        }
        UpstreamTarget::AllowlistHttps => {
            let tls_cfg = match state.tls_config.clone() {
                Some(c) => c,
                None => {
                    let built = if state.pqc_strict_tls {
                        build_pqc_required_rustls_client_config()
                    } else {
                        build_rustls_client_config()
                    };
                    match built {
                        Ok(c) => Arc::new(c),
                        Err(e) => {
                            return Ok(full_status_response(
                                StatusCode::BAD_GATEWAY,
                                &format!("TLS config init failed: {e}"),
                            ));
                        }
                    }
                }
            };
            let target_port = _port.unwrap_or(443);
            let tls_stream = if let Some(override_addr) = state.tls_override_addr {
                connect_pinned_tls_to_addr(override_addr, &host, tls_cfg).await
            } else {
                dial_pinned_outbound_tls(
                    &host,
                    target_port,
                    state.cfg.egress_tier,
                    state.allow_lan_rfc1918,
                    tls_cfg,
                )
                .await
            };
            let tls_stream = match tls_stream {
                Ok(s) => s,
                Err(SandboxError::SsrfBlocked { .. }) => {
                    return Ok(full_status_response(
                        StatusCode::FORBIDDEN,
                        "upstream blocked by SSRF guard",
                    ));
                }
                Err(e) => {
                    return Ok(full_status_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream TLS connect failed: {e}"),
                    ));
                }
            };
            let io = TokioIo::new(tls_stream);
            let (snd, conn) = match tokio::time::timeout(
                UPSTREAM_IO_TIMEOUT,
                hyper::client::conn::http1::handshake(io),
            )
            .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    return Ok(full_status_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream TLS handshake failed: {e}"),
                    ));
                }
                Err(_) => {
                    return Ok(full_status_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream TLS handshake timed out",
                    ));
                }
            };
            tokio::spawn(async move {
                let _ = conn.await;
            });
            snd
        }
    };

    let mut connection_nominated: Vec<String> = Vec::new();
    let mut has_user_agent = false;
    let mut has_request_id = false;
    let mut has_anthropic_version = false;
    for (name, val) in &header_vec {
        if name.eq_ignore_ascii_case(CONNECTION.as_str()) {
            for tok in val.split(',') {
                let norm = tok.trim().to_ascii_lowercase();
                if !norm.is_empty() && !connection_nominated.contains(&norm) {
                    connection_nominated.push(norm);
                }
            }
        }
        if name.eq_ignore_ascii_case(USER_AGENT.as_str()) && !val.trim().is_empty() {
            has_user_agent = true;
        }
        if name.eq_ignore_ascii_case("x-request-id") && !val.trim().is_empty() {
            has_request_id = true;
        }
        if name.eq_ignore_ascii_case("anthropic-version") && !val.trim().is_empty() {
            has_anthropic_version = true;
        }
    }

    let strip_client_auth = injected_auth.is_some();
    let needs_anthropic_version = is_anthropic_target(&host, clean_path) && !has_anthropic_version;
    let is_bodyless_read =
        matches!(parts.method, hyper::Method::GET | hyper::Method::HEAD) && body_bytes.is_empty();
    let mut out_builder = Request::builder().method(parts.method).uri(raw_path);
    for (name, val) in header_vec {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "trailers"
                | "transfer-encoding"
                | "upgrade"
                | "proxy-connection"
                | "content-length"
        ) || (strip_client_auth
            && matches!(
                lower.as_str(),
                "authorization" | "x-api-key" | "x-goog-api-key"
            ))
            || lower == CREDENTIAL_SLOT_HEADER
            || connection_nominated.iter().any(|h| h == &lower)
        {
            continue;
        }
        out_builder = out_builder.header(name, val);
    }
    if let Some((hdr_name, hdr_val)) = injected_auth {
        out_builder = out_builder.header(hdr_name, hdr_val.as_str());
    }
    if needs_anthropic_version {
        out_builder = out_builder.header("anthropic-version", ANTHROPIC_VERSION_DEFAULT);
    }
    if !has_user_agent {
        out_builder = out_builder.header(
            USER_AGENT,
            format!("sharbh-srx/{}", env!("CARGO_PKG_VERSION")),
        );
    }
    if !has_request_id {
        let req_id = make_opaque_request_id(state.cfg.session_id, now_ns);
        out_builder = out_builder.header("x-request-id", req_id);
    }
    if !is_bodyless_read {
        out_builder = out_builder.header(CONTENT_LENGTH, body_bytes.len());
    }
    let out_req = match out_builder.body(
        Full::new(body_bytes)
            .map_err(|never| match never {})
            .boxed(),
    ) {
        Ok(r) => r,
        Err(e) => {
            return Ok(full_status_response(
                StatusCode::BAD_REQUEST,
                &format!("build upstream request failed: {e}"),
            ));
        }
    };

    match tokio::time::timeout(UPSTREAM_IO_TIMEOUT, sender.send_request(out_req)).await {
        Ok(Ok(resp)) => {
            let (resp_parts, mut resp_body) = resp.into_parts();
            let max_bytes =
                usize::try_from(effective_max_body_bytes(&state.cfg)).unwrap_or(usize::MAX);
            let is_sse = resp_parts.status.is_success()
                && resp_parts
                    .headers
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));
            if is_sse {
                let mut resp_builder = Response::builder().status(resp_parts.status);
                let mut has_cache_control = false;
                for (name, val) in resp_parts.headers {
                    let Some(name) = name else {
                        continue;
                    };
                    let lower = name.as_str().to_ascii_lowercase();
                    if is_blocked_upstream_response_header(lower.as_str())
                        || (lower == "set-cookie" && is_blocked_upstream_set_cookie(&val))
                    {
                        continue;
                    }
                    if lower == "cache-control" {
                        has_cache_control = true;
                    }
                    resp_builder = resp_builder.header(name, val);
                }
                if !has_cache_control {
                    resp_builder = resp_builder.header(CACHE_CONTROL, "no-cache");
                }
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, hyper::Error>>(
                    SSE_CHANNEL_CAPACITY,
                );
                tokio::spawn(async move {
                    let mut line_buf: Vec<u8> = Vec::new();
                    let mut total_bytes: usize = 0;
                    let injected_needle = injected_secret
                        .as_deref()
                        .map(|s| strip_bearer_token(s.as_str()));
                    let stream_deadline = tokio::time::Instant::now() + UPSTREAM_SSE_MAX_DURATION;
                    let mut exit_reason = SseExitReason::MaxDuration;
                    'sse_loop: while let Some(remaining) =
                        stream_deadline.checked_duration_since(tokio::time::Instant::now())
                    {
                        if remaining.is_zero() {
                            exit_reason = SseExitReason::MaxDuration;
                            break;
                        }
                        match tokio::time::timeout(
                            UPSTREAM_SSE_IDLE_TIMEOUT.min(remaining),
                            resp_body.frame(),
                        )
                        .await
                        {
                            Ok(Some(Ok(frame))) => {
                                if let Ok(data) = frame.into_data() {
                                    total_bytes = total_bytes.saturating_add(data.len());
                                    if total_bytes > max_bytes {
                                        exit_reason = SseExitReason::Truncated;
                                        break;
                                    }
                                    let mut rest = data.as_ref();
                                    while !rest.is_empty() {
                                        if let Some(pos) = rest.iter().position(|&b| b == b'\n') {
                                            let piece = &rest[..=pos];
                                            if line_buf.len().saturating_add(piece.len())
                                                > MAX_SSE_LINE_BYTES
                                            {
                                                line_buf.clear();
                                                exit_reason = SseExitReason::Truncated;
                                                break 'sse_loop;
                                            }
                                            line_buf.extend_from_slice(piece);
                                            let clean = scrub_sse_line(&line_buf, injected_needle);
                                            line_buf.clear();
                                            if tx.send(Ok(Frame::data(clean))).await.is_err() {
                                                return;
                                            }
                                            rest = &rest[pos + 1..];
                                        } else {
                                            if line_buf.len().saturating_add(rest.len())
                                                > MAX_SSE_LINE_BYTES
                                            {
                                                line_buf.clear();
                                                exit_reason = SseExitReason::Truncated;
                                                break 'sse_loop;
                                            }
                                            line_buf.extend_from_slice(rest);
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(Some(Err(err))) => {
                                line_buf.clear();
                                let _ = tx.send(Err(err)).await;
                                return;
                            }
                            Ok(None) => {
                                exit_reason = SseExitReason::Eof;
                                break;
                            }
                            Err(_) => {
                                exit_reason = if UPSTREAM_SSE_IDLE_TIMEOUT <= remaining {
                                    SseExitReason::IdleTimeout
                                } else {
                                    SseExitReason::MaxDuration
                                };
                                break;
                            }
                        }
                    }
                    if exit_reason == SseExitReason::Eof && !line_buf.is_empty() {
                        let clean = scrub_sse_line(&line_buf, injected_needle);
                        let _ = tx.send(Ok(Frame::data(clean))).await;
                    }
                    if let Some(err_frame) = format_sse_error_frame(exit_reason) {
                        let _ = tx
                            .send(Ok(Frame::data(Bytes::from_static(err_frame))))
                            .await;
                    }
                    line_buf.clear();
                });
                return Ok(resp_builder
                    .body(ChannelBody { rx }.boxed())
                    .unwrap_or_else(|_| {
                        Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
                    }));
            }
            let collected = match tokio::time::timeout(
                UPSTREAM_IO_TIMEOUT,
                Limited::new(resp_body, max_bytes).collect(),
            )
            .await
            {
                Ok(Ok(col)) => col.to_bytes(),
                Ok(Err(e)) => {
                    return Ok(full_status_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("upstream response read failed: {e}"),
                    ));
                }
                Err(_) => {
                    return Ok(full_status_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream response body timed out",
                    ));
                }
            };

            let mut scrubber = StreamingSecretScrubber::new();
            let status = scrubber.push_chunk(&collected);
            let injected_needle = injected_secret
                .as_deref()
                .map(|s| strip_bearer_token(s.as_str()));
            let mut scrubbed_count = 0u32;
            let out_bytes = if let Ok(text) = std::str::from_utf8(&collected) {
                let (mut clean, pattern_hits) = scrubber.redact(text);
                scrubbed_count = scrubbed_count.saturating_add(pattern_hits);
                if let Some(needle) = injected_needle
                    && !needle.is_empty()
                    && clean.contains(needle)
                {
                    let hits = u32::try_from(clean.matches(needle).count()).unwrap_or(u32::MAX);
                    clean = clean.replace(needle, "[REDACTED_SECRET]");
                    scrubbed_count = scrubbed_count.saturating_add(hits);
                }
                if matches!(status, ScrubStatus::SecretFound { .. }) && scrubbed_count == 0 {
                    return Ok(full_status_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream response contained unredactable secret material",
                    ));
                }
                Bytes::from(clean)
            } else if matches!(status, ScrubStatus::SecretFound { .. })
                || injected_needle
                    .is_some_and(|needle| contains_subslice(&collected, needle.as_bytes()))
            {
                return Ok(full_status_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream non-UTF-8 response contained secret material",
                ));
            } else {
                collected
            };

            let mut resp_builder = Response::builder().status(resp_parts.status);
            for (name, val) in resp_parts.headers {
                let Some(name) = name else {
                    continue;
                };
                let lower = name.as_str().to_ascii_lowercase();
                if is_blocked_upstream_response_header(lower.as_str())
                    || (lower == "set-cookie" && is_blocked_upstream_set_cookie(&val))
                {
                    continue;
                }
                resp_builder = resp_builder.header(name, val);
            }
            resp_builder = resp_builder.header(CONTENT_LENGTH, out_bytes.len());
            if scrubbed_count > 0 {
                resp_builder = resp_builder.header("x-srx-scrubbed-count", scrubbed_count);
            }
            Ok(resp_builder
                .body(Full::new(out_bytes).map_err(|never| match never {}).boxed())
                .unwrap_or_else(|_| {
                    Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
                }))
        }
        Ok(Err(e)) => Ok(full_status_response(
            StatusCode::BAD_GATEWAY,
            &format!("upstream request failed: {e}"),
        )),
        Err(_) => Ok(full_status_response(
            StatusCode::GATEWAY_TIMEOUT,
            "upstream request timed out",
        )),
    }
}

struct ProxySleep(Pin<Box<tokio::time::Sleep>>);

impl std::future::Future for ProxySleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.as_mut().poll(cx)
    }
}

impl hyper::rt::Sleep for ProxySleep {}

#[derive(Clone, Copy)]
struct ProxyTimer;

impl hyper::rt::Timer for ProxyTimer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(ProxySleep(Box::pin(tokio::time::sleep(duration))))
    }

    fn sleep_until(&self, deadline: std::time::Instant) -> Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(ProxySleep(Box::pin(tokio::time::sleep_until(
            tokio::time::Instant::from_std(deadline),
        ))))
    }
}

/// Runs `srx-proxy` with optional broker credential injection, custom TLS config, and test override address.
pub async fn run_proxy_with_options(
    run_cfg: ProxyRunConfig,
    pubkey: [u8; 32],
    resolver: Option<Arc<dyn BrokerSecretResolver>>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    tls_override_addr: Option<SocketAddr>,
    on_bound: impl FnOnce(SocketAddr),
) -> Result<(), SandboxError> {
    validate_receipt_verifying_key(&pubkey)?;
    if run_cfg.allow_lan_rfc1918 && run_cfg.proxy.egress_tier != EgressTier::LanVpnMesh {
        return Err(SandboxError::PolicyDenied(
            "allow_lan_rfc1918 is only permitted with LanVpnMesh egress tier".into(),
        ));
    }
    let upstream = parse_upstream_target(
        &run_cfg.upstream_base_url,
        run_cfg.proxy.egress_tier,
        run_cfg.allow_lan_rfc1918,
    )?;
    let tls_config = match tls_config {
        Some(cfg) => Some(cfg),
        None if run_cfg.pqc_strict_tls => {
            Some(Arc::new(build_pqc_required_rustls_client_config()?))
        }
        None => None,
    };
    let listener =
        ScopedProxySupervisor::bind_loopback(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("proxy local_addr failed: {e}")))?;
    on_bound(local_addr);

    let state = Arc::new(ProxyState {
        cfg: run_cfg.proxy,
        upstream,
        aggregator_policy: run_cfg.aggregator_policy,
        allow_lan_rfc1918: run_cfg.allow_lan_rfc1918,
        pqc_strict_tls: run_cfg.pqc_strict_tls,
        byok_inference_only: run_cfg.byok_inference_only
            || std::env::var("SRX_BYOK_INFERENCE").ok().as_deref() == Some("1"),
        pubkey,
        resolver,
        tls_config,
        tls_override_addr,
        consumed: Mutex::new(BTreeMap::new()),
    });
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PROXY_CONNS));

    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("proxy accept failed: {e}")))?;
        let Ok(permit) = Arc::clone(&conn_limit).acquire_owned().await else {
            return Ok(());
        };
        let io = TokioIo::new(stream);
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req| {
                let st_inner = Arc::clone(&st);
                handle_proxy_request(req, st_inner)
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(ProxyTimer)
                .header_read_timeout(UPSTREAM_IO_TIMEOUT)
                .max_headers(MAX_PROXY_REQUEST_HEADERS)
                .serve_connection(io, svc)
                .await;
        });
    }
}

/// Runs the Phase 1 loopback `hyper 1.x` HTTP/1.1 reverse proxy on `127.0.0.1:0`.
pub async fn run_loopback_proxy(
    run_cfg: ProxyRunConfig,
    pubkey: [u8; 32],
    on_bound: impl FnOnce(SocketAddr),
) -> Result<(), SandboxError> {
    run_proxy_with_options(run_cfg, pubkey, None, None, None, on_bound).await
}

static CA_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Ephemeral ECDSA P-256 local CA generated solely for explicit `OptInLocalCaMitm` sessions.
pub struct EphemeralSessionCa {
    pub cert_pem: String,
    key_pem: zeroize::Zeroizing<String>,
}

impl EphemeralSessionCa {
    /// Generates a fresh ECDSA P-256 CA certificate in memory using `ring`.
    pub fn generate(common_name: &str) -> Result<Self, SandboxError> {
        if common_name.is_empty()
            || common_name.len() > 128
            || common_name.chars().any(is_bidi_or_invisible_control)
        {
            return Err(SandboxError::PolicyDenied(
                "invalid ephemeral CA common name".to_owned(),
            ));
        }
        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("CA params failed: {e}")))?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("CA keygen failed: {e}")))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("CA self-sign failed: {e}")))?;
        Ok(Self {
            cert_pem: cert.pem(),
            key_pem: zeroize::Zeroizing::new(key_pair.serialize_pem()),
        })
    }

    /// Returns whether a private key exists without exposing key bytes.
    pub fn has_key(&self) -> bool {
        !self.key_pem.is_empty()
    }
}

/// Validates a proxy request envelope before upstream forwarding.
pub fn validate_proxy_request(
    cfg: &ProxyConfig,
    scheme: &str,
    host: &str,
    path: &str,
    body_len: u64,
    headers: &mut Vec<(String, String)>,
) -> Result<(), SandboxError> {
    if cfg.egress_tier == EgressTier::AirgapLocal {
        return Err(SandboxError::PolicyDenied(
            "egress blocked in AirgapLocal".to_owned(),
        ));
    }
    let max_body = effective_max_body_bytes(cfg);
    if body_len > max_body {
        return Err(SandboxError::BodyTooLarge {
            actual: body_len,
            limit: max_body,
        });
    }
    strip_anti_spoof_headers(headers);
    let _ = parse_and_check_host_ip(host, cfg.egress_tier, false)?;
    if match_pinned_allowlist(scheme, host, path, &cfg.allowlist).is_none() {
        return Err(SandboxError::PolicyDenied(format!(
            "unlisted proxy target {scheme}://{host}{path}"
        )));
    }
    Ok(())
}

/// Validates a TLS handshake alert under `OptInLocalCaMitm` mode (never opens blind `CONNECT`).
pub fn handle_mitm_handshake_outcome(
    mode: ProxyMode,
    client_rejected_ca: bool,
) -> Result<(), SandboxError> {
    if mode == ProxyMode::OptInLocalCaMitm && client_rejected_ca {
        return Err(SandboxError::CaRejectedByClient);
    }
    Ok(())
}

/// Scrubs a response body chunk and reports whether a secret pattern matched.
pub fn scrub_response_chunk(chunk: &[u8]) -> ScrubStatus {
    let mut scrubber = StreamingSecretScrubber::new();
    scrubber.push_chunk(chunk)
}

/// Builds a `rustls::ClientConfig` pinned to `webpki-roots` using the `ring` provider.
pub fn build_rustls_client_config() -> Result<rustls::ClientConfig, SandboxError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // `deny.toml` pins `ring` over `aws-lc-rs` in default builds.
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("rustls versions failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth()
        .pipe_ok()
}

/// Builds a TLS 1.3-only `rustls::ClientConfig` for PQC-enforcing outbound connections (`ADR-0010`).
pub fn build_pqc_strict_rustls_client_config() -> Result<rustls::ClientConfig, SandboxError> {
    #[cfg(feature = "pqc-tls")]
    if srx_sandbox_sys::pqc::is_pqc_archive_linked() {
        return crate::pqc_tls::build_pqc_strict_webpki_client_config();
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // `deny.toml` pins `ring` over `aws-lc-rs` in default builds.
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("rustls TLS 1.3 failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth()
        .pipe_ok()
}

/// Builds a fail-closed TLS 1.3 `X25519MLKEM768` `rustls::ClientConfig` (`ADR-0010`).
///
/// Fails closed with [`SandboxError::PolicyDenied`] unless built with `--features pqc-tls`
/// and linked against `libsrx_pqc_sys.a`.
pub fn build_pqc_required_rustls_client_config() -> Result<rustls::ClientConfig, SandboxError> {
    #[cfg(feature = "pqc-tls")]
    {
        crate::pqc_tls::build_pqc_strict_webpki_client_config().map_err(|err| {
            if matches!(err, SandboxError::PolicyDenied(_)) {
                err
            } else {
                SandboxError::PolicyDenied(err.to_string())
            }
        })
    }
    #[cfg(not(feature = "pqc-tls"))]
    {
        Err(SandboxError::PolicyDenied(
            "pqc_strict_tls requires srx-sandbox built with --features pqc-tls and linked against libsrx_pqc_sys.a"
                .into(),
        ))
    }
}

trait PipeOk: Sized {
    fn pipe_ok(self) -> Result<Self, SandboxError> {
        Ok(self)
    }
}
impl PipeOk for rustls::ClientConfig {}

/// In-process session registry implementing `EgressProxy`.
pub struct ScopedProxySupervisor {
    sessions: Mutex<BTreeMap<[u8; 16], ProxySession>>,
}

impl Default for ScopedProxySupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopedProxySupervisor {
    /// Creates an empty supervisor map.
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Binds an ephemeral loopback listener address for one session.
    pub async fn bind_loopback(addr: SocketAddr) -> Result<tokio::net::TcpListener, SandboxError> {
        if !addr.ip().is_loopback() {
            return Err(SandboxError::SsrfBlocked {
                target_ip: addr.ip().to_string(),
                rule: "proxy_listen_must_be_loopback".to_owned(),
            });
        }
        tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("proxy bind failed: {e}")))
    }
}

impl EgressProxy for ScopedProxySupervisor {
    fn start_session(&self, cfg: &ProxyConfig) -> Result<ProxySession, SandboxError> {
        if cfg.session_id.0 == [0u8; 16] {
            return Err(SandboxError::PolicyDenied(
                "all-zero proxy session_id rejected".into(),
            ));
        }
        {
            let guard = self
                .sessions
                .lock()
                .map_err(|_| SandboxError::HelperSpawnFailed("proxy map lock poisoned".into()))?;
            if !guard.contains_key(&cfg.session_id.0) && guard.len() >= MAX_PROXY_SESSIONS {
                return Err(SandboxError::PolicyDenied(format!(
                    "proxy session table cap ({MAX_PROXY_SESSIONS}) reached"
                )));
            }
        }
        let ca_cert_path = match cfg.mode {
            ProxyMode::ScopedReverseProxy => None,
            ProxyMode::OptInLocalCaMitm => {
                let ca = EphemeralSessionCa::generate("srx-session-ca")?;
                let seq = CA_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "srx-ca-{}-{seq}-{}.pem",
                    std::process::id(),
                    blake3::hash(&cfg.session_id.0).to_hex()
                ));
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(unix_o_nofollow()).mode(0o600);
                }
                let mut file = opts.open(&path).map_err(|e| {
                    SandboxError::HelperSpawnFailed(format!("CA create failed: {e}"))
                })?;
                if let Err(e) = file.write_all(ca.cert_pem.as_bytes()) {
                    drop(file);
                    let _ = std::fs::remove_file(&path);
                    return Err(SandboxError::HelperSpawnFailed(format!(
                        "CA write failed: {e}"
                    )));
                }
                Some(path.to_string_lossy().into_owned())
            }
        };
        let session = ProxySession {
            session_id: cfg.session_id,
            listen_addr: "127.0.0.1:0".to_owned(),
            ca_cert_path,
        };
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| SandboxError::HelperSpawnFailed("proxy map lock poisoned".into()))?;
        guard.insert(cfg.session_id.0, session.clone());
        Ok(session)
    }

    fn stop_session(&self, session_id: SessionId) -> Result<(), SandboxError> {
        let removed = {
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| SandboxError::HelperSpawnFailed("proxy map lock poisoned".into()))?;
            guard.remove(&session_id.0)
        };
        if let Some(session) = removed
            && let Some(path) = session.ca_cert_path
        {
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }
}

/// Resolves an RFC 8707-bound OAuth 2.1 `"Bearer <token>"` header value inside `srx-proxy`.
#[cfg(feature = "proxy")]
pub fn resolve_proxy_oauth_bearer(
    vault: &crate::oauth::OAuthTokenVault,
    resource_origin: &str,
    issuer: &str,
    scope: &str,
    now_secs: u64,
) -> Result<Zeroizing<String>, SandboxError> {
    let token = vault.resolve_for_request(resource_origin, issuer, scope, now_secs)?;
    Ok(Zeroizing::new(format!("Bearer {}", token.as_str())))
}

#[cfg(test)]
mod scrub_tests {
    use super::{ProxyRunConfig, run_proxy_with_options};
    use crate::{InMemoryBrokerResolver, PinnedAllowRule, ProxyConfig, ProxyMode};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use srx_policy::{ActionRisk, ContentDigest, DeclassificationReceipt};
    use srx_proto::{EgressTier, SessionId};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn b64url(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0;
        while i < data.len() {
            let b0 = data[i];
            let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
            let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
            out.push(T[(b0 >> 2) as usize] as char);
            out.push(T[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < data.len() {
                out.push(T[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
            }
            if i + 2 < data.len() {
                out.push(T[(b2 & 0x3F) as usize] as char);
            }
            i += 3;
        }
        out
    }

    #[tokio::test]
    async fn proxy_injects_broker_secret_and_scrubs_echoed_response()
    -> Result<(), Box<dyn std::error::Error>> {
        let secret_val = "drill-canary-token-9f8e7d6c5b4a";
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let up_addr = upstream.local_addr()?;
        let up_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await?;
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await?;
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let got_auth = req_text
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {secret_val}"));
            let body = if got_auth {
                format!("{{\"echo\":\"{secret_val}\"}}")
            } else {
                "{\"missing_auth\":true}".to_owned()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await?;
            Ok::<_, std::io::Error>(got_auth)
        });

        let mut resolver = InMemoryBrokerResolver::new();
        resolver.insert("keychain://drill/canary", secret_val)?;
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();

        let run_cfg = ProxyRunConfig {
            proxy: ProxyConfig {
                session_id: SessionId([1u8; 16]),
                mode: ProxyMode::ScopedReverseProxy,
                egress_tier: EgressTier::InternetRelay,
                allowlist: vec![PinnedAllowRule {
                    scheme: "https".to_owned(),
                    host: "api.canary.invalid".to_owned(),
                    path_prefix: "/v1/".to_owned(),
                    credential_slot: "keychain://drill/canary".to_owned(),
                    account_handle_header: None,
                    require_cedar_permit: false,
                    max_redirects: 0,
                }],
                deny_private_ranges: true,
                max_body_bytes: 65_536,
            },
            upstream_base_url: format!("http://{up_addr}"),
            aggregator_policy: Default::default(),
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            byok_inference_only: false,
        };

        let (tx, rx) = tokio::sync::oneshot::channel();
        let proxy_task = tokio::spawn(async move {
            run_proxy_with_options(
                run_cfg,
                pk,
                Some(Arc::new(resolver)),
                None,
                None,
                move |addr| {
                    let _ = tx.send(addr);
                },
            )
            .await
        });
        let proxy_addr = rx.await?;

        let body = br#"{"hello":"world"}"#;
        let now_ns = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos())?;
        let digest = ContentDigest(*blake3::hash(body).as_bytes());
        let scope = "https://api.canary.invalid/v1/chat";
        let mut receipt = DeclassificationReceipt {
            receipt_id: [9u8; 16],
            source_digest: digest,
            destination_scope: scope.to_owned(),
            action_risk: ActionRisk::ExternalMutation,
            approved_by: "drill".to_owned(),
            expires_ns: now_ns.saturating_add(60_000_000_000),
            signature: [0u8; 64],
        };
        let mut h = Sha256::new();
        h.update(b"srx.declass.v1");
        h.update(receipt.receipt_id);
        h.update(receipt.source_digest.0);
        h.update((receipt.destination_scope.len() as u64).to_le_bytes());
        h.update(receipt.destination_scope.as_bytes());
        h.update([receipt.action_risk as u8]);
        h.update((receipt.approved_by.len() as u64).to_le_bytes());
        h.update(receipt.approved_by.as_bytes());
        h.update(receipt.expires_ns.to_le_bytes());
        let d = h.finalize();
        let mut msg = [0u8; 32];
        msg.copy_from_slice(&d);
        receipt.signature = sk.sign(&msg).to_bytes();
        let receipt_hdr = b64url(&serde_json::to_vec(&receipt)?);

        let mut client = TcpStream::connect(proxy_addr).await?;
        let req = format!(
            "POST /v1/chat HTTP/1.1\r\n\
             Host: api.canary.invalid\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             X-Srx-Declassification-Receipt: {receipt_hdr}\r\n\
             Connection: close\r\n\r\n",
            body.len()
        );
        client.write_all(req.as_bytes()).await?;
        client.write_all(body).await?;
        let mut resp = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_string(&mut resp),
        )
        .await??;

        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp: {resp}");
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(5), up_task).await???,
            "upstream did not receive injected secret"
        );
        assert!(!resp.contains(secret_val), "response leaked secret: {resp}");
        assert!(resp.contains("[REDACTED_SECRET]"), "resp: {resp}");
        assert!(
            resp.to_ascii_lowercase()
                .contains("x-srx-scrubbed-count: 1"),
            "missing scrub header: {resp}"
        );

        proxy_task.abort();
        Ok(())
    }

    #[test]
    fn strip_bearer_token_is_case_insensitive_and_trims() {
        assert_eq!(super::strip_bearer_token("Bearer tok_123"), "tok_123");
        assert_eq!(super::strip_bearer_token("bearer tok_123"), "tok_123");
        assert_eq!(super::strip_bearer_token("BEARER  tok_123 "), "tok_123");
        assert_eq!(super::strip_bearer_token("tok_123"), "tok_123");
    }

    #[test]
    fn scrub_sse_line_redacts_non_utf8_injected_secret() {
        let raw = b"\xff\xfe data: leak srx_broker_tok_99\n";
        let scrubbed = super::scrub_sse_line(raw, Some("srx_broker_tok_99"));
        assert_eq!(scrubbed.as_ref(), b": [REDACTED_SECRET]\n");
    }

    #[test]
    fn blocked_upstream_response_headers_strip_hop_by_hop_and_preserve_attestation() {
        for blocked in [
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailers",
            "upgrade",
            "x-srx-policy-applied",
            "x-srx-scrubbed-count",
        ] {
            assert!(
                super::is_blocked_upstream_response_header(blocked),
                "expected blocked header: {blocked}"
            );
        }
        for allowed in ["x-srx-route-attestation", "x-srx-upstream-provider"] {
            assert!(
                !super::is_blocked_upstream_response_header(allowed),
                "expected allowed header: {allowed}"
            );
        }
    }

    fn encode_b64_std(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        let mut i = 0;
        while i < data.len() {
            let b0 = data[i];
            let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
            let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
            out.push(T[(b0 >> 2) as usize] as char);
            out.push(T[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < data.len() {
                out.push(T[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if i + 2 < data.len() {
                out.push(T[(b2 & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
            i += 3;
        }
        out
    }

    #[test]
    fn scrub_sse_line_preserves_blank_separators_and_fails_closed_on_encoded_or_binary_secrets() {
        use super::scrub_sse_line;

        assert_eq!(scrub_sse_line(b"\n", Some("custom-canary-99")), &b"\n"[..]);
        assert_eq!(
            scrub_sse_line(b"\r\n", Some("custom-canary-99")),
            &b"\r\n"[..]
        );

        let plain = scrub_sse_line(
            b"data: {\"delta\":\"custom-canary-99\"}\n",
            Some("custom-canary-99"),
        );
        assert_eq!(&plain[..], b"data: {\"delta\":\"[REDACTED_SECRET]\"}\n");

        let b64_secret = encode_b64_std(b"srx_gw_1234567890abcdef1234567890");
        let encoded_line = format!("data: {{\"b64\":\"{b64_secret}\"}}\n");
        let scrubbed_b64 = scrub_sse_line(encoded_line.as_bytes(), None);
        assert_eq!(&scrubbed_b64[..], b": [REDACTED_SECRET]\n");

        let mut binary_secret = vec![0xff, 0xfe, b' '];
        binary_secret.extend_from_slice(b"srx_gw_1234567890abcdef1234567890\n");
        assert_eq!(
            &scrub_sse_line(&binary_secret, None)[..],
            b": [REDACTED_SECRET]\n"
        );

        let benign_binary = [0xff, 0xfe, b'\n'];
        assert_eq!(
            &scrub_sse_line(&benign_binary, None)[..],
            &benign_binary[..]
        );
    }

    #[test]
    fn correlation_header_validator_enforces_charset_and_length_bounds() {
        use super::{MAX_CORRELATION_HEADER_BYTES, is_valid_correlation_header};

        assert!(is_valid_correlation_header("req_sse_1"));
        assert!(is_valid_correlation_header(
            "0123456789abcdef0123456789abcdef"
        ));
        assert!(is_valid_correlation_header("trace.id-123_ok"));
        assert!(is_valid_correlation_header(
            &"a".repeat(MAX_CORRELATION_HEADER_BYTES)
        ));

        assert!(!is_valid_correlation_header(""));
        assert!(!is_valid_correlation_header("   "));
        assert!(!is_valid_correlation_header(
            &"a".repeat(MAX_CORRELATION_HEADER_BYTES + 1)
        ));
        assert!(!is_valid_correlation_header("bad space"));
        assert!(!is_valid_correlation_header("bad/slash"));
        assert!(!is_valid_correlation_header("bad\u{202e}bidi"));
        assert!(!is_valid_correlation_header("bad\r\nheader"));
    }

    #[test]
    fn aggregator_request_guard_permits_bodyless_discovery_and_blocks_smuggled_get_bodies() {
        use super::{AggregatorGuardPolicy, validate_aggregator_request};
        use crate::SandboxError;
        use hyper::Method;

        let policy = AggregatorGuardPolicy::default();
        for (method, path) in [
            (Method::GET, "/v1/models"),
            (Method::GET, "/v1/models/claude-sonnet-4"),
            (Method::HEAD, "/healthz"),
            (Method::GET, "/api/v1/key"),
        ] {
            assert_eq!(
                validate_aggregator_request(&method, path, "api.sharbh.dev", b"", &policy).ok(),
                Some(None),
                "expected allowed read-only discovery: {method} {path}"
            );
        }

        for (method, path, body) in [
            (Method::GET, "/v1/models", &br#"{"model":"x"}"#[..]),
            (Method::GET, "/v1/chat/completions", &b""[..]),
            (Method::GET, "/metrics", &b""[..]),
            (Method::GET, "/v1/models/../admin", &b""[..]),
            (Method::POST, "/v1/chat/completions", &b""[..]),
            (
                Method::POST,
                "/v1/chat/completions",
                &br#"{"model":"deepseek-ai/DeepSeek-V3:fastest"}"#[..],
            ),
        ] {
            assert!(
                matches!(
                    validate_aggregator_request(&method, path, "api.sharbh.dev", body, &policy),
                    Err(SandboxError::PolicyDenied(_))
                ),
                "expected PolicyDenied: {method} {path}"
            );
        }
    }

    #[cfg(not(feature = "pqc-tls"))]
    #[test]
    fn pqc_required_client_config_fails_closed_without_pqc_tls_feature() {
        use super::build_pqc_required_rustls_client_config;
        use crate::SandboxError;

        assert!(matches!(
            build_pqc_required_rustls_client_config(),
            Err(SandboxError::PolicyDenied(_))
        ));
    }

    #[test]
    fn upstream_response_header_and_set_cookie_filters_fail_closed() {
        use super::{is_blocked_upstream_response_header, is_blocked_upstream_set_cookie};
        use hyper::header::HeaderValue;

        for blocked in [
            "service-worker-allowed",
            "x-srx-internal",
            "x-srx-scrubbed-count",
            "x-forwarded-for",
            "x-forwarded-host",
            "forwarded",
        ] {
            assert!(
                is_blocked_upstream_response_header(blocked),
                "expected blocked header: {blocked}"
            );
        }
        for allowed in [
            "content-type",
            srx_proto::HDR_SRX_UPSTREAM_PROVIDER,
            srx_proto::HDR_SRX_STICKY_HIT,
            srx_proto::HDR_SRX_ZDR_ASSURANCE,
            srx_proto::HDR_SRX_COST_MICROS,
            srx_proto::HDR_SRX_QUOTA_REMAINING_MICROS,
            srx_proto::HDR_SRX_QUOTA_RESET_AT,
            srx_proto::HDR_SRX_QUOTA_STATE,
            srx_proto::HDR_SRX_LIMIT_KIND,
            srx_proto::HDR_SRX_ROUTE_ATTESTATION,
        ] {
            assert!(
                !is_blocked_upstream_response_header(allowed),
                "expected allowed header: {allowed}"
            );
        }

        let spoof_exact = HeaderValue::from_static("__Host-srx_preview=evil; Path=/; Secure");
        let spoof_case = HeaderValue::from_static(" __host-SRX_preview =evil; Path=/");
        let non_ascii = HeaderValue::from_bytes(b"session=ok;\xff")
            .unwrap_or_else(|e| panic!("non-ascii HeaderValue: {e}"));
        let benign = HeaderValue::from_static("session_id=abc123; HttpOnly; SameSite=Lax");
        assert!(is_blocked_upstream_set_cookie(&spoof_exact));
        assert!(is_blocked_upstream_set_cookie(&spoof_case));
        assert!(is_blocked_upstream_set_cookie(&non_ascii));
        assert!(!is_blocked_upstream_set_cookie(&benign));
    }

    #[test]
    fn resolve_proxy_oauth_bearer_formats_bound_token() -> Result<(), Box<dyn std::error::Error>> {
        use super::resolve_proxy_oauth_bearer;
        use crate::oauth::{BoundAccessToken, OAuthTokenVault};

        let mut vault = OAuthTokenVault::new();
        vault.store_token(BoundAccessToken::new(
            "tok-proxy-123",
            "https://mcp.example.com",
            "https://auth.example.com",
            "mcp:tools",
            500,
        )?)?;
        let hdr = resolve_proxy_oauth_bearer(
            &vault,
            "https://mcp.example.com",
            "https://auth.example.com",
            "mcp:tools",
            499,
        )?;
        assert_eq!(hdr.as_str(), "Bearer tok-proxy-123");
        assert!(
            resolve_proxy_oauth_bearer(
                &vault,
                "https://wrong.example.com",
                "https://auth.example.com",
                "mcp:tools",
                499,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn google_target_and_sse_error_frames_and_slot_binding() {
        use super::{
            ReceiptSlotCheck, SseExitReason, format_sse_error_frame, is_anthropic_target,
            is_google_target, verify_proxy_receipt_with_slot,
        };
        use crate::SandboxError;
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::{Digest, Sha256};
        use srx_policy::{ContentDigest, DeclassificationReceipt};
        use std::collections::BTreeMap;
        use std::sync::Mutex;

        assert!(is_google_target(
            "generativelanguage.googleapis.com",
            "/v1beta/models/gemini-2.5-flash:streamGenerateContent"
        ));
        assert!(!is_google_target("api.openai.com", "/v1/chat/completions"));
        assert!(is_anthropic_target("api.anthropic.com", "/v1/messages"));

        assert!(format_sse_error_frame(SseExitReason::Eof).is_none());
        let idle = std::str::from_utf8(
            format_sse_error_frame(SseExitReason::IdleTimeout).unwrap_or_default(),
        )
        .unwrap_or_default();
        assert!(idle.contains("sse_idle_timeout"));
        let max_dur = std::str::from_utf8(
            format_sse_error_frame(SseExitReason::MaxDuration).unwrap_or_default(),
        )
        .unwrap_or_default();
        assert!(max_dur.contains("sse_max_duration"));
        let trunc = std::str::from_utf8(
            format_sse_error_frame(SseExitReason::Truncated).unwrap_or_default(),
        )
        .unwrap_or_default();
        assert!(trunc.contains("sse_truncated"));

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let body = br#"{"model":"gemini-2.5-flash"}"#;
        let digest = ContentDigest(*blake3::hash(body).as_bytes());
        let slot = "keychain://sharbh.google/default";
        let scope = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:streamGenerateContent";
        let slot_scope = format!("{scope}#slot={slot}");
        let mut receipt = DeclassificationReceipt {
            receipt_id: [3u8; 16],
            source_digest: digest,
            destination_scope: slot_scope,
            action_risk: srx_policy::ActionRisk::ExternalMutation,
            approved_by: "test".to_owned(),
            expires_ns: 2_000,
            signature: [0u8; 64],
        };
        let mut h = Sha256::new();
        h.update(b"srx.declass.v1");
        h.update(receipt.receipt_id);
        h.update(receipt.source_digest.0);
        h.update((receipt.destination_scope.len() as u64).to_le_bytes());
        h.update(receipt.destination_scope.as_bytes());
        h.update([receipt.action_risk as u8]);
        h.update((receipt.approved_by.len() as u64).to_le_bytes());
        h.update(receipt.approved_by.as_bytes());
        h.update(receipt.expires_ns.to_le_bytes());
        let d = h.finalize();
        let mut msg = [0u8; 32];
        msg.copy_from_slice(&d);
        receipt.signature = sk.sign(&msg).to_bytes();
        let b64 = encode_b64url_for_test(&serde_json::to_vec(&receipt).unwrap_or_default());

        let consumed = Mutex::new(BTreeMap::new());
        assert!(matches!(
            verify_proxy_receipt_with_slot(
                Some(&b64),
                body,
                &pk,
                ReceiptSlotCheck {
                    expected_scope: scope,
                    credential_slot: slot,
                    claimed_slot_header: Some("keychain://other/acct"),
                },
                &consumed,
                1_000,
            ),
            Err(SandboxError::PolicyDenied(_))
        ));
        assert!(
            verify_proxy_receipt_with_slot(
                Some(&b64),
                body,
                &pk,
                ReceiptSlotCheck {
                    expected_scope: scope,
                    credential_slot: slot,
                    claimed_slot_header: Some(slot),
                },
                &consumed,
                1_000,
            )
            .is_ok()
        );
    }

    fn encode_b64url_for_test(input: &[u8]) -> String {
        const LUT: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0;
        while i < input.len() {
            let b0 = input[i];
            let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
            let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
            out.push(LUT[(b0 >> 2) as usize] as char);
            out.push(LUT[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < input.len() {
                out.push(LUT[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
            }
            if i + 2 < input.len() {
                out.push(LUT[(b2 & 0x3F) as usize] as char);
            }
            i += 3;
        }
        out
    }

    #[test]
    fn openrouter_aggregator_guard_enforces_zdr_data_collection_deny() {
        use super::{AggregatorGuardPolicy, validate_aggregator_request};
        use crate::SandboxError;
        use hyper::Method;

        let policy = AggregatorGuardPolicy::default();
        let ok_body = br#"{"model":"openai/gpt-4o","provider":{"data_collection":"deny","zdr":true,"allow_fallbacks":false}}"#;
        assert!(
            validate_aggregator_request(
                &Method::POST,
                "/api/v1/chat/completions",
                "openrouter.ai",
                ok_body,
                &policy,
            )
            .is_ok()
        );
        let bad_body = br#"{"model":"openai/gpt-4o","provider":{"data_collection":"allow"}}"#;
        assert!(matches!(
            validate_aggregator_request(
                &Method::POST,
                "/api/v1/chat/completions",
                "openrouter.ai",
                bad_body,
                &policy,
            ),
            Err(SandboxError::PolicyDenied(_))
        ));
    }
}
