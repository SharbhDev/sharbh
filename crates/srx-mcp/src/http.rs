//! Loopback-only, authenticated `StreamableHTTP` listener for inbound MCP.
//!
//! The listener answers each `POST` with one `application/json` body and offers an opt-in
//! bounded SSE stream on `GET /mcp` for policy-gated reverse-RPCs. `Host` and `Origin`
//! checks run first and stop DNS rebinding from a browser.

use crate::policy::McpError;
use crate::wire::{
    MAX_JSON_NESTING_DEPTH, MAX_JSONRPC_FRAME_BYTES, negotiate_mcp_protocol_version,
    precheck_json_depth,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Request path of the MCP endpoint.
pub const MCP_HTTP_PATH: &str = "/mcp";
/// Request path of RFC 9728 Protected Resource Metadata discovery (`ADR-0046`).
pub const OAUTH_PROTECTED_RESOURCE_PATH: &str = "/.well-known/oauth-protected-resource";
/// Domain-separation prefix for opt-in offline Ed25519 MCP capability tokens (`ADR-0046`).
pub const MCP_CAP_TOKEN_DOMAIN: &[u8] = b"srx.mcp.cap.v1\0";
/// Maximum concurrent unauthenticated metadata discovery connections (`ADR-0046`).
pub const MAX_METADATA_CONNECTIONS: usize = 4;
/// Maximum concurrent bounded SSE reverse-RPC streams on `GET /mcp` (`ADR-0046`).
pub const MAX_SSE_CONNECTIONS: usize = 4;
/// Maximum queued SSE reverse-RPC events retained per session.
pub const MAX_SSE_QUEUE_PER_SESSION: usize = 32;
/// Maximum byte length of one compact JSON-RPC payload emitted over SSE.
pub const MAX_SSE_EVENT_BYTES: usize = 64 * 1024;
/// Default idle timeout for a bounded SSE reverse-RPC stream.
pub const DEFAULT_SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

const MIN_TOKEN_BYTES: usize = 32;
const MAX_TOKEN_BYTES: usize = 4_096;
const MAX_OAUTH_ISSUERS: usize = 16;
const MAX_OAUTH_SCOPES: usize = 64;
const MAX_OAUTH_TOOLS_PER_SCOPE: usize = 256;
const MAX_OAUTH_TOKENS: usize = 256;
const MAX_OAUTH_IDENTIFIER_BYTES: usize = 128;
const MAX_OAUTH_URL_BYTES: usize = 512;
const MAX_HEAD_BYTES: usize = 8 * 1024;
const MAX_HEADER_LINES: usize = 64;
const MAX_CONNECTIONS: usize = 16;
const MAX_SESSIONS: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Time for the request head, and for the drain after the response.
const HEAD_DEADLINE: Duration = Duration::from_secs(2);
const REQUEST_DEADLINE: Duration = Duration::from_secs(15);
const READ_CHUNK_BYTES: usize = 4 * 1024;
const SINGLETON_HEADERS: &[&str] = &[
    "host",
    "origin",
    "authorization",
    "content-length",
    "content-type",
    "mcp-session-id",
    "mcp-protocol-version",
];

/// Returns a new 256-bit bearer token from the OS random source.
pub fn generate_bearer_token() -> Result<String, McpError> {
    random_hex::<32>()
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn random_hex<const N: usize>() -> Result<String, McpError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| McpError::TransportFailed {
        detail: format!("OS random source failed: {e}"),
    })?;
    let hex = bytes.iter().map(|b| format!("{b:02x}")).collect();
    bytes.fill(0);
    std::hint::black_box(&bytes);
    Ok(hex)
}

fn io_failed(context: &str, err: &std::io::Error) -> McpError {
    McpError::TransportFailed {
        detail: format!("{context}: {err}"),
    }
}

struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    fn json(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type", "application/json".to_owned())],
            body,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            202 => "Accepted",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            406 => "Not Acceptable",
            408 => "Request Timeout",
            411 => "Length Required",
            413 => "Content Too Large",
            415 => "Unsupported Media Type",
            431 => "Request Header Fields Too Large",
            503 => "Service Unavailable",
            _ => "Internal Server Error",
        };
        let mut head = format!("HTTP/1.1 {} {reason}\r\n", self.status);
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            self.body.len()
        ));
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

struct RequestHead {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
}

fn parse_head(raw: &[u8]) -> Option<RequestHead> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut lines = text.split("\r\n");
    let mut request_line = lines.next()?.split(' ');
    let method = request_line.next()?.to_owned();
    let target = request_line.next()?.to_owned();
    if request_line.next() != Some("HTTP/1.1") || request_line.next().is_some() {
        return None;
    }
    let mut headers = BTreeMap::new();
    for (index, line) in lines.enumerate() {
        if index >= MAX_HEADER_LINES {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        if value
            .bytes()
            .any(|b| !(b == b'\t' || (0x20..=0x7e).contains(&b)))
        {
            return None;
        }
        let name = name.to_ascii_lowercase();
        if name == "transfer-encoding" {
            return None;
        }
        let repeated = headers
            .insert(name.clone(), value.trim().to_owned())
            .is_some();
        if repeated && SINGLETON_HEADERS.contains(&name.as_str()) {
            return None;
        }
    }
    Some(RequestHead {
        method,
        target,
        headers,
    })
}

/// Reads one chunk and appends it to `buf`. Returns the status to send on failure.
fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>, deadline: Instant) -> Result<(), u16> {
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            return Err(408);
        }
        let timeout = remaining.min(IO_TIMEOUT).max(Duration::from_millis(1));
        stream.set_read_timeout(Some(timeout)).map_err(|_| 500u16)?;
        match stream.read(&mut chunk) {
            Ok(0) => return Err(400),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(408),
        }
    }
    Err(408)
}

/// Operator-configured RFC 8707-bound inbound OAuth 2.1 access token (`ADR-0046`).
///
/// Stores only the SHA-256 digest of the bearer token; plaintext is never retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundOAuthTokenSpec {
    pub token_sha256: [u8; 32],
    pub audience: String,
    pub scopes: BTreeSet<String>,
    pub expires_at_secs: Option<u64>,
}

impl InboundOAuthTokenSpec {
    /// Builds a token spec by validating and hashing `plaintext_token` with SHA-256.
    pub fn from_plaintext_token(
        plaintext_token: &str,
        audience: impl Into<String>,
        scopes: BTreeSet<String>,
        expires_at_secs: Option<u64>,
    ) -> Result<Self, McpError> {
        if plaintext_token.len() < MIN_TOKEN_BYTES
            || plaintext_token.len() > MAX_TOKEN_BYTES
            || !plaintext_token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "OAuth bearer token needs {MIN_TOKEN_BYTES}..={MAX_TOKEN_BYTES} printable bytes"
                ),
            });
        }
        let audience = audience.into();
        validate_oauth_audience(&audience)?;
        if scopes.len() > MAX_OAUTH_SCOPES {
            return Err(McpError::PolicyDenied {
                reason: format!("OAuth token exceeds {MAX_OAUTH_SCOPES} scopes"),
            });
        }
        for scope in &scopes {
            validate_oauth_identifier("OAuth scope", scope)?;
        }
        Ok(Self {
            token_sha256: Sha256::digest(plaintext_token.as_bytes()).into(),
            audience,
            scopes,
            expires_at_secs,
        })
    }
}

/// Optional RFC 9728 / RFC 8707 OAuth 2.1 configuration for [`LoopbackHttpServer`] (`ADR-0046`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundOAuthConfig {
    pub authorization_servers: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub scope_tool_allowlist: BTreeMap<String, BTreeSet<String>>,
    pub tokens: Vec<InboundOAuthTokenSpec>,
    /// Optional operator Ed25519 public key enabling offline `srx.mcp.cap.v1\0` capability tokens.
    pub cap_pubkey: Option<[u8; 32]>,
}

/// Verified claims extracted from an offline Ed25519 MCP capability token (`srx.mcp.cap.v1\0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMcpCapToken {
    pub audience: String,
    pub scopes: BTreeSet<String>,
    pub expires_ns: i64,
    pub jti: [u8; 16],
}

fn decode_b64url_val(b: u8) -> Result<u8, McpError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(McpError::PolicyDenied {
            reason: "invalid base64url byte in MCP capability token".to_owned(),
        }),
    }
}

fn decode_base64url_strict(input: &str) -> Result<Vec<u8>, McpError> {
    if input.is_empty() {
        return Err(McpError::PolicyDenied {
            reason: "empty MCP capability token".to_owned(),
        });
    }
    let raw = input.as_bytes();
    let trimmed = raw
        .strip_suffix(b"==")
        .or_else(|| raw.strip_suffix(b"="))
        .unwrap_or(raw);
    if trimmed.contains(&b'=') || trimmed.len() % 4 == 1 {
        return Err(McpError::PolicyDenied {
            reason: "invalid base64url padding in MCP capability token".to_owned(),
        });
    }
    if raw.len() != trimmed.len() && !raw.len().is_multiple_of(4) {
        return Err(McpError::PolicyDenied {
            reason: "invalid base64url padded length in MCP capability token".to_owned(),
        });
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut idx = 0usize;
    while idx < trimmed.len() {
        let rem = trimmed.len() - idx;
        let a = decode_b64url_val(trimmed[idx])?;
        let b = decode_b64url_val(trimmed[idx + 1])?;
        out.push((a << 2) | (b >> 4));
        if rem >= 3 {
            let c = decode_b64url_val(trimmed[idx + 2])?;
            out.push(((b & 0x0F) << 4) | (c >> 2));
            if rem >= 4 {
                let d = decode_b64url_val(trimmed[idx + 3])?;
                out.push(((c & 0x03) << 6) | d);
            } else if (c & 0x03) != 0 {
                return Err(McpError::PolicyDenied {
                    reason: "non-zero trailing base64url bits in MCP capability token".to_owned(),
                });
            }
        } else if (b & 0x0F) != 0 {
            return Err(McpError::PolicyDenied {
                reason: "non-zero trailing base64url bits in MCP capability token".to_owned(),
            });
        }
        idx += 4;
    }
    Ok(out)
}

/// Verifies an offline Ed25519 MCP capability token `base64url_nopad(payload || sig_64)`.
pub fn verify_offline_mcp_cap_token(
    token: &str,
    expected_pubkey: &[u8; 32],
    now_ns: i64,
) -> Result<VerifiedMcpCapToken, McpError> {
    use ed25519_dalek::{Signature, VerifyingKey};
    if ct_eq_bytes(expected_pubkey, &[0u8; 32]) {
        return Err(McpError::PolicyDenied {
            reason: "MCP cap token pubkey must not be all-zero".to_owned(),
        });
    }
    let vk = VerifyingKey::from_bytes(expected_pubkey).map_err(|_| McpError::PolicyDenied {
        reason: "invalid MCP cap token Ed25519 pubkey".to_owned(),
    })?;
    if vk.is_weak() {
        return Err(McpError::PolicyDenied {
            reason: "weak small-order MCP cap token pubkey rejected".to_owned(),
        });
    }
    let raw = decode_base64url_strict(token)?;
    if raw.len() < MCP_CAP_TOKEN_DOMAIN.len() + 2 + 2 + 8 + 16 + 64 {
        return Err(McpError::PolicyDenied {
            reason: "MCP capability token truncated".to_owned(),
        });
    }
    let (payload, sig_slice) = raw.split_at(raw.len() - 64);
    let sig_arr: [u8; 64] = sig_slice.try_into().map_err(|_| McpError::PolicyDenied {
        reason: "MCP capability token signature length invalid".to_owned(),
    })?;
    vk.verify_strict(payload, &Signature::from_bytes(&sig_arr))
        .map_err(|_| McpError::PolicyDenied {
            reason: "MCP capability token signature invalid".to_owned(),
        })?;
    if !payload.starts_with(MCP_CAP_TOKEN_DOMAIN) {
        return Err(McpError::PolicyDenied {
            reason: "MCP capability token domain mismatch".to_owned(),
        });
    }
    let mut pos = MCP_CAP_TOKEN_DOMAIN.len();
    let aud_len = usize::from(u16::from_le_bytes(
        payload[pos..pos + 2]
            .try_into()
            .map_err(|_| McpError::PolicyDenied {
                reason: "cap token aud_len truncated".to_owned(),
            })?,
    ));
    pos += 2;
    if pos + aud_len + 2 > payload.len() {
        return Err(McpError::PolicyDenied {
            reason: "cap token audience truncated".to_owned(),
        });
    }
    let audience = std::str::from_utf8(&payload[pos..pos + aud_len])
        .map_err(|_| McpError::PolicyDenied {
            reason: "cap token audience is not UTF-8".to_owned(),
        })?
        .to_owned();
    pos += aud_len;
    let scope_count = usize::from(u16::from_le_bytes(
        payload[pos..pos + 2]
            .try_into()
            .map_err(|_| McpError::PolicyDenied {
                reason: "cap token scope_count truncated".to_owned(),
            })?,
    ));
    pos += 2;
    if scope_count > 64 {
        return Err(McpError::PolicyDenied {
            reason: "cap token scope_count exceeds 64".to_owned(),
        });
    }
    let mut scopes = BTreeSet::new();
    for _ in 0..scope_count {
        if pos + 2 > payload.len() {
            return Err(McpError::PolicyDenied {
                reason: "cap token scope length truncated".to_owned(),
            });
        }
        let s_len = usize::from(u16::from_le_bytes(
            payload[pos..pos + 2]
                .try_into()
                .map_err(|_| McpError::PolicyDenied {
                    reason: "cap token scope_len invalid".to_owned(),
                })?,
        ));
        pos += 2;
        if pos + s_len > payload.len() {
            return Err(McpError::PolicyDenied {
                reason: "cap token scope bytes truncated".to_owned(),
            });
        }
        let scope = std::str::from_utf8(&payload[pos..pos + s_len])
            .map_err(|_| McpError::PolicyDenied {
                reason: "cap token scope is not UTF-8".to_owned(),
            })?
            .to_owned();
        scopes.insert(scope);
        pos += s_len;
    }
    if pos + 24 != payload.len() {
        return Err(McpError::PolicyDenied {
            reason: "cap token trailing bytes or missing exp/jti".to_owned(),
        });
    }
    let expires_ns = i64::from_le_bytes(payload[pos..pos + 8].try_into().map_err(|_| {
        McpError::PolicyDenied {
            reason: "cap token expires_ns truncated".to_owned(),
        }
    })?);
    pos += 8;
    let jti: [u8; 16] = payload[pos..pos + 16]
        .try_into()
        .map_err(|_| McpError::PolicyDenied {
            reason: "cap token jti truncated".to_owned(),
        })?;
    if now_ns >= expires_ns {
        return Err(McpError::PolicyDenied {
            reason: "MCP capability token expired".to_owned(),
        });
    }
    Ok(VerifiedMcpCapToken {
        audience,
        scopes,
        expires_ns,
        jti,
    })
}

struct InboundOAuthState {
    metadata_json: Vec<u8>,
    metadata_url: String,
    scope_tool_allowlist: BTreeMap<String, BTreeSet<String>>,
    tokens: Vec<InboundOAuthTokenSpec>,
    cap_pubkey: Option<[u8; 32]>,
    active_metadata_conns: AtomicUsize,
}

fn sanitize_for_error(raw: &str) -> String {
    const MAX_CHARS: usize = 128;
    let mut out = String::new();
    for (count, ch) in raw.chars().enumerate() {
        if count >= MAX_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() || srx_proto::is_invisible_or_control(ch) {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_strict_port(port_s: &str) -> Option<u16> {
    if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_s.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

fn is_valid_https_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn validate_oauth_url_common<'a>(
    raw: &'a str,
    label: &str,
) -> Result<(&'a str, &'a str), McpError> {
    if raw.is_empty()
        || raw.len() > MAX_OAUTH_URL_BYTES
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains("..")
        || raw.contains('@')
        || raw.contains('\\')
        || raw
            .chars()
            .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
    {
        return Err(McpError::PolicyDenied {
            reason: format!("invalid {label} URL '{}'", sanitize_for_error(raw)),
        });
    }
    let (scheme, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(McpError::PolicyDenied {
            reason: format!(
                "{label} URL '{}' must use https:// or loopback http://",
                sanitize_for_error(raw)
            ),
        });
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(McpError::PolicyDenied {
            reason: format!("{label} URL '{}' is missing host", sanitize_for_error(raw)),
        });
    }
    let (host, port_opt) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "invalid IPv6 host in {label} URL '{}'",
                    sanitize_for_error(raw)
                ),
            });
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "invalid IPv6 literal in {label} URL '{}'",
                    sanitize_for_error(raw)
                ),
            });
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(parse_strict_port(p).ok_or_else(|| McpError::PolicyDenied {
                reason: format!("invalid port in {label} URL '{}'", sanitize_for_error(raw)),
            })?)
        } else {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "invalid authority in {label} URL '{}'",
                    sanitize_for_error(raw)
                ),
            });
        };
        let _ = port;
        (authority.split_at(ipv6.len() + 2).0, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = parse_strict_port(p).ok_or_else(|| McpError::PolicyDenied {
            reason: format!("invalid port in {label} URL '{}'", sanitize_for_error(raw)),
        })?;
        (h, Some(port))
    } else {
        (authority, None)
    };
    let _ = port_opt;
    let host_ok = host.starts_with('[') || is_valid_https_host(host);
    if !host_ok {
        return Err(McpError::PolicyDenied {
            reason: format!("invalid host in {label} URL '{}'", sanitize_for_error(raw)),
        });
    }
    Ok((scheme, host))
}

fn validate_oauth_issuer_url(raw: &str) -> Result<(), McpError> {
    let (scheme, host) = validate_oauth_url_common(raw, "OAuth authorization_server")?;
    if scheme == "http" {
        let is_loopback = host.eq_ignore_ascii_case("127.0.0.1")
            || host.eq_ignore_ascii_case("localhost")
            || host == "[::1]";
        if !is_loopback {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "OAuth authorization_server '{}' must use https:// or loopback http://",
                    sanitize_for_error(raw)
                ),
            });
        }
    }
    Ok(())
}

fn validate_oauth_audience(raw: &str) -> Result<(), McpError> {
    let _ = validate_oauth_url_common(raw, "OAuth audience")?;
    Ok(())
}

fn validate_oauth_identifier(label: &str, raw: &str) -> Result<(), McpError> {
    if raw.is_empty()
        || raw.len() > MAX_OAUTH_IDENTIFIER_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err(McpError::PolicyDenied {
            reason: format!("invalid {label} '{}'", sanitize_for_error(raw)),
        });
    }
    Ok(())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Opt-in bounded SSE reverse-RPC configuration for [`LoopbackHttpServer`] (`ADR-0046`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboundSseConfig {
    pub reverse_rpc_policy: crate::wire::McpReverseRpcPolicy,
    pub max_connections: usize,
    pub max_events_per_stream: usize,
    pub idle_timeout: Duration,
}

impl Default for InboundSseConfig {
    fn default() -> Self {
        Self {
            reverse_rpc_policy: crate::wire::McpReverseRpcPolicy::default(),
            max_connections: MAX_SSE_CONNECTIONS,
            max_events_per_stream: 64,
            idle_timeout: DEFAULT_SSE_IDLE_TIMEOUT,
        }
    }
}

#[derive(Default)]
struct SseSessionQueue {
    events: VecDeque<(u64, Vec<u8>)>,
    closed: bool,
}

struct SseHub {
    next_event_id: u64,
    sessions: BTreeMap<String, SseSessionQueue>,
}

struct InboundSseState {
    policy: crate::wire::McpReverseRpcPolicy,
    max_connections: usize,
    max_events_per_stream: usize,
    idle_timeout: Duration,
    active_conns: AtomicUsize,
    hub: Mutex<SseHub>,
    notify: Condvar,
}

struct SseConnGuard<'a>(&'a AtomicUsize);

impl Drop for SseConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn accept_header_allows_sse(raw: &str) -> bool {
    raw.split(',').any(|entry| {
        entry
            .split(';')
            .next()
            .map(str::trim)
            .is_some_and(|media| media.eq_ignore_ascii_case("text/event-stream"))
    })
}

/// Bound loopback listener that serves one JSON-RPC message per `POST` and optional SSE on `GET`.
pub struct LoopbackHttpServer {
    listener: TcpListener,
    addr: SocketAddr,
    token_sha256: [u8; 32],
    sessions: Mutex<VecDeque<String>>,
    oauth: Option<InboundOAuthState>,
    sse: Option<InboundSseState>,
}

impl LoopbackHttpServer {
    /// Binds `addr`. Rejects a non-loopback address and a token shorter than 32 bytes.
    pub fn bind(addr: SocketAddr, bearer_token: &str) -> Result<Self, McpError> {
        if !addr.ip().is_loopback() {
            return Err(McpError::RemoteEndpointBlocked {
                server_id: crate::app_control::APP_CONTROL_SERVER_ID.to_owned(),
                reason: format!("inbound MCP listens on loopback only, not {addr}"),
            });
        }
        if bearer_token.len() < MIN_TOKEN_BYTES
            || bearer_token.len() > MAX_TOKEN_BYTES
            || !bearer_token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "bearer token needs {MIN_TOKEN_BYTES}..={MAX_TOKEN_BYTES} printable bytes"
                ),
            });
        }
        let listener = TcpListener::bind(addr).map_err(|e| io_failed("bind", &e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| io_failed("local address", &e))?;
        Ok(Self {
            listener,
            addr,
            token_sha256: Sha256::digest(bearer_token.as_bytes()).into(),
            sessions: Mutex::new(VecDeque::new()),
            oauth: None,
            sse: None,
        })
    }

    /// Enables opt-in bounded server-initiated SSE reverse-RPC streams on `GET /mcp`.
    pub fn with_sse_config(mut self, cfg: InboundSseConfig) -> Result<Self, McpError> {
        if cfg.max_connections == 0 || cfg.max_connections > MAX_SSE_CONNECTIONS {
            return Err(McpError::PolicyDenied {
                reason: format!("SSE max_connections must be in 1..={MAX_SSE_CONNECTIONS}"),
            });
        }
        if cfg.max_events_per_stream == 0 || cfg.max_events_per_stream > 1024 {
            return Err(McpError::PolicyDenied {
                reason: "SSE max_events_per_stream must be in 1..=1024".to_owned(),
            });
        }
        if cfg.idle_timeout < Duration::from_millis(1)
            || cfg.idle_timeout > Duration::from_secs(300)
        {
            return Err(McpError::PolicyDenied {
                reason: "SSE idle_timeout must be in 1ms..=300s".to_owned(),
            });
        }
        self.sse = Some(InboundSseState {
            policy: cfg.reverse_rpc_policy,
            max_connections: cfg.max_connections,
            max_events_per_stream: cfg.max_events_per_stream,
            idle_timeout: cfg.idle_timeout,
            active_conns: AtomicUsize::new(0),
            hub: Mutex::new(SseHub {
                next_event_id: 0,
                sessions: BTreeMap::new(),
            }),
            notify: Condvar::new(),
        });
        Ok(self)
    }

    /// Validates, policy-gates, and queues one JSON-RPC reverse-RPC frame for `session_id`.
    pub fn enqueue_sse_reverse_rpc(
        &self,
        session_id: &str,
        jsonrpc_frame: &[u8],
    ) -> Result<u64, McpError> {
        let Some(ref sse) = self.sse else {
            return Err(McpError::PolicyDenied {
                reason: "SSE reverse-RPC transport is not enabled".to_owned(),
            });
        };
        if !self.has_session(session_id) {
            return Err(McpError::PolicyDenied {
                reason: "unknown MCP session for SSE reverse-RPC".to_owned(),
            });
        }
        if jsonrpc_frame.len() > MAX_SSE_EVENT_BYTES {
            return Err(McpError::FrameInvalid {
                reason: format!("SSE event exceeds {MAX_SSE_EVENT_BYTES} bytes"),
            });
        }
        precheck_json_depth(jsonrpc_frame, MAX_JSON_NESTING_DEPTH).map_err(|e| {
            McpError::FrameInvalid {
                reason: format!("SSE event nesting depth rejected: {e}"),
            }
        })?;
        let parsed: Value =
            serde_json::from_slice(jsonrpc_frame).map_err(|e| McpError::FrameInvalid {
                reason: format!("SSE event is not valid JSON: {e}"),
            })?;
        let Some(obj) = parsed.as_object() else {
            return Err(McpError::FrameInvalid {
                reason: "SSE event must be a JSON object".to_owned(),
            });
        };
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(McpError::FrameInvalid {
                reason: "SSE event must declare jsonrpc version '2.0'".to_owned(),
            });
        }
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Err(McpError::FrameInvalid {
                reason: "SSE event missing string method".to_owned(),
            });
        };
        if method.is_empty()
            || method.len() > 128
            || method.chars().any(srx_proto::is_invisible_or_control)
        {
            return Err(McpError::FrameInvalid {
                reason: "SSE event has invalid method".to_owned(),
            });
        }
        match method {
            "resources/subscribe" | "notifications/resources/updated" => {
                srx_kernel::mcp_wire::evaluate_resource_subscription(sse.policy).map_err(
                    |reason| McpError::PolicyDenied {
                        reason: reason.to_owned(),
                    },
                )?;
            }
            other => {
                let Some(rev) = crate::wire::McpServerReverseMethod::from_method_name(other) else {
                    return Err(McpError::PolicyDenied {
                        reason: "SSE reverse-RPC method is not permitted".to_owned(),
                    });
                };
                crate::wire::evaluate_server_reverse_rpc(rev, sse.policy).map_err(|reason| {
                    McpError::PolicyDenied {
                        reason: reason.to_owned(),
                    }
                })?;
            }
        }
        let compact = serde_json::to_vec(&parsed).map_err(|e| McpError::FrameInvalid {
            reason: format!("SSE event encoding failed: {e}"),
        })?;
        if compact.len() > MAX_SSE_EVENT_BYTES || compact.iter().any(|b| matches!(b, b'\r' | b'\n'))
        {
            return Err(McpError::FrameInvalid {
                reason: "SSE event exceeds byte limit or contains line breaks".to_owned(),
            });
        }
        let mut hub = sse.hub.lock().map_err(|_| McpError::TransportFailed {
            detail: "SSE hub lock poisoned".to_owned(),
        })?;
        let queue = hub.sessions.entry(session_id.to_owned()).or_default();
        if queue.closed {
            return Err(McpError::PolicyDenied {
                reason: "SSE session is closed".to_owned(),
            });
        }
        if queue.events.len() >= MAX_SSE_QUEUE_PER_SESSION {
            return Err(McpError::PolicyDenied {
                reason: format!("SSE queue exceeds {MAX_SSE_QUEUE_PER_SESSION} events"),
            });
        }
        hub.next_event_id = hub.next_event_id.saturating_add(1);
        let id = hub.next_event_id;
        if let Some(queue) = hub.sessions.get_mut(session_id) {
            queue.events.push_back((id, compact));
        }
        sse.notify.notify_all();
        Ok(id)
    }

    /// Marks an SSE session closed and wakes any active stream reading from it.
    pub fn close_sse_session(&self, session_id: &str) {
        let Some(ref sse) = self.sse else {
            return;
        };
        if let Ok(mut hub) = sse.hub.lock() {
            if let Some(queue) = hub.sessions.get_mut(session_id) {
                queue.closed = true;
                queue.events.clear();
            }
            sse.notify.notify_all();
        }
    }

    /// Enables RFC 9728 Protected Resource Metadata discovery, RFC 8707 audience checks, and
    /// closed scope-to-tool allowlisting on `tools/call` (`ADR-0046`).
    pub fn with_oauth_config(mut self, cfg: InboundOAuthConfig) -> Result<Self, McpError> {
        if cfg.authorization_servers.is_empty()
            || cfg.authorization_servers.len() > MAX_OAUTH_ISSUERS
        {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "OAuth config requires 1..={MAX_OAUTH_ISSUERS} authorization_servers"
                ),
            });
        }
        if cfg.scopes_supported.len() > MAX_OAUTH_SCOPES {
            return Err(McpError::PolicyDenied {
                reason: format!("OAuth config exceeds {MAX_OAUTH_SCOPES} supported scopes"),
            });
        }
        if cfg.scope_tool_allowlist.len() > MAX_OAUTH_SCOPES {
            return Err(McpError::PolicyDenied {
                reason: format!("OAuth scope_tool_allowlist exceeds {MAX_OAUTH_SCOPES} entries"),
            });
        }
        if cfg.tokens.len() > MAX_OAUTH_TOKENS {
            return Err(McpError::PolicyDenied {
                reason: format!("OAuth config exceeds {MAX_OAUTH_TOKENS} configured tokens"),
            });
        }
        for issuer in &cfg.authorization_servers {
            validate_oauth_issuer_url(issuer)?;
        }
        for scope in &cfg.scopes_supported {
            validate_oauth_identifier("OAuth scope", scope)?;
        }
        for (scope, tools) in &cfg.scope_tool_allowlist {
            validate_oauth_identifier("OAuth scope", scope)?;
            if tools.len() > MAX_OAUTH_TOOLS_PER_SCOPE {
                return Err(McpError::PolicyDenied {
                    reason: format!(
                        "OAuth scope '{}' exceeds {MAX_OAUTH_TOOLS_PER_SCOPE} allowed tools",
                        sanitize_for_error(scope)
                    ),
                });
            }
            for tool in tools {
                validate_oauth_identifier("OAuth tool name", tool)?;
            }
        }
        let mut seen_digests = BTreeSet::new();
        for tok in &cfg.tokens {
            if tok.token_sha256 == [0u8; 32] {
                return Err(McpError::PolicyDenied {
                    reason: "OAuth token digest must not be all-zero".to_owned(),
                });
            }
            if !seen_digests.insert(tok.token_sha256) {
                return Err(McpError::PolicyDenied {
                    reason: "duplicate OAuth token digest in config".to_owned(),
                });
            }
            validate_oauth_audience(&tok.audience)?;
            if tok.scopes.len() > MAX_OAUTH_SCOPES {
                return Err(McpError::PolicyDenied {
                    reason: format!("OAuth token exceeds {MAX_OAUTH_SCOPES} scopes"),
                });
            }
            for scope in &tok.scopes {
                validate_oauth_identifier("OAuth scope", scope)?;
            }
        }
        let port = self.addr.port();
        let resource = format!("http://127.0.0.1:{port}{MCP_HTTP_PATH}");
        let metadata_url = format!("http://127.0.0.1:{port}{OAUTH_PROTECTED_RESOURCE_PATH}");
        let meta = srx_sandbox::ProtectedResourceMetadata {
            resource,
            authorization_servers: cfg.authorization_servers,
            scopes_supported: cfg.scopes_supported,
            bearer_methods_supported: vec!["header".to_owned()],
        };
        let metadata_json = serde_json::to_vec(&meta).map_err(|e| McpError::FrameInvalid {
            reason: format!("failed to encode RFC 9728 metadata: {e}"),
        })?;
        if metadata_json.len() > srx_sandbox::MAX_RFC9728_METADATA_BYTES {
            return Err(McpError::PolicyDenied {
                reason: format!(
                    "RFC 9728 metadata exceeds {} bytes",
                    srx_sandbox::MAX_RFC9728_METADATA_BYTES
                ),
            });
        }
        precheck_json_depth(&metadata_json, 16).map_err(|e| McpError::PolicyDenied {
            reason: format!("RFC 9728 metadata depth rejected: {e}"),
        })?;
        self.oauth = Some(InboundOAuthState {
            metadata_json,
            metadata_url,
            scope_tool_allowlist: cfg.scope_tool_allowlist,
            tokens: cfg.tokens,
            cap_pubkey: cfg.cap_pubkey,
            active_metadata_conns: AtomicUsize::new(0),
        });
        Ok(self)
    }

    /// Returns the bound address, with the assigned port when the request was port `0`.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Accepts connections until the listener fails.
    ///
    /// `handler` receives one compact JSON message and returns the response message,
    /// or `None` for a notification.
    pub fn serve<H>(&self, handler: H) -> Result<(), McpError>
    where
        H: Fn(&[u8]) -> Option<Vec<u8>> + Sync,
    {
        self.serve_bounded(None, handler)
    }

    /// Accepts up to `max_requests` connections and returns cleanly once they finish.
    pub fn serve_requests<H>(&self, max_requests: usize, handler: H) -> Result<(), McpError>
    where
        H: Fn(&[u8]) -> Option<Vec<u8>> + Sync,
    {
        self.serve_bounded(Some(max_requests), handler)
    }

    fn serve_bounded<H>(&self, max_requests: Option<usize>, handler: H) -> Result<(), McpError>
    where
        H: Fn(&[u8]) -> Option<Vec<u8>> + Sync,
    {
        let active = AtomicUsize::new(0);
        let mut accepted = 0usize;
        std::thread::scope(|scope| {
            loop {
                if let Some(limit) = max_requests
                    && accepted >= limit
                {
                    return Ok(());
                }
                let mut stream = match self.listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(io_failed("accept", &e)),
                };
                accepted = accepted.saturating_add(1);
                if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                    let _ = stream.write_all(&Reply::status(503).encode());
                    continue;
                }
                let (handler, active) = (&handler, &active);
                scope.spawn(move || {
                    self.serve_connection(stream, handler);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        })
    }

    fn serve_connection<H>(&self, mut stream: TcpStream, handler: &H)
    where
        H: Fn(&[u8]) -> Option<Vec<u8>>,
    {
        if stream.set_read_timeout(Some(HEAD_DEADLINE)).is_err()
            || stream.set_write_timeout(Some(IO_TIMEOUT)).is_err()
        {
            return;
        }
        let deadline = Instant::now() + REQUEST_DEADLINE;
        let Some(reply) = self.handle_connection(&mut stream, deadline, handler) else {
            return;
        };
        // A write failure means the client left. There is nothing to report to it.
        if stream.write_all(&reply.encode()).is_err() {
            return;
        }
        let _ = stream.shutdown(Shutdown::Write);
        // Drain unread bytes so that the close does not reset the connection.
        let mut sink = [0u8; READ_CHUNK_BYTES];
        let mut drained = 0usize;
        let drain_deadline = deadline.min(Instant::now() + HEAD_DEADLINE);
        while drained < MAX_JSONRPC_FRAME_BYTES && Instant::now() < drain_deadline {
            match stream.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
    }

    fn handle_connection<H>(
        &self,
        stream: &mut TcpStream,
        deadline: Instant,
        handler: &H,
    ) -> Option<Reply>
    where
        H: Fn(&[u8]) -> Option<Vec<u8>>,
    {
        let mut buf = Vec::new();
        // An unauthenticated client gets a short time to send the head.
        let head_deadline = deadline.min(Instant::now() + HEAD_DEADLINE);
        let head_end = loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break end;
            }
            if buf.len() > MAX_HEAD_BYTES {
                return Some(Reply::status(431));
            }
            if let Err(status) = read_more(stream, &mut buf, head_deadline) {
                return Some(Reply::status(status));
            }
        };
        if head_end > MAX_HEAD_BYTES {
            return Some(Reply::status(431));
        }
        let Some(head) = parse_head(&buf[..head_end]) else {
            return Some(Reply::status(400));
        };
        if let Err(reply) = self.check_origin(&head) {
            return Some(reply);
        }
        if head.method == "GET"
            && head.target == OAUTH_PROTECTED_RESOURCE_PATH
            && let Some(ref oauth) = self.oauth
        {
            if oauth.active_metadata_conns.fetch_add(1, Ordering::SeqCst)
                >= MAX_METADATA_CONNECTIONS
            {
                oauth.active_metadata_conns.fetch_sub(1, Ordering::SeqCst);
                return Some(Reply::status(503));
            }
            let reply = Reply::json(200, oauth.metadata_json.clone());
            oauth.active_metadata_conns.fetch_sub(1, Ordering::SeqCst);
            return Some(reply);
        }
        let allowed_tools = match self.check_auth(&head) {
            Ok(tools) => tools,
            Err(reply) => return Some(reply),
        };
        if stream.set_read_timeout(Some(IO_TIMEOUT)).is_err() {
            return Some(Reply::status(500));
        }
        if head.target != MCP_HTTP_PATH {
            return Some(Reply::status(404));
        }
        let session = head.headers.get("mcp-session-id").map(String::as_str);
        match head.method.as_str() {
            "POST" => {}
            "DELETE" => return Some(self.end_session(session)),
            "GET" => return self.serve_sse_stream(stream, &head, session),
            _ => {
                let allow = if self.sse.is_some() {
                    "GET, POST, DELETE"
                } else {
                    "POST, DELETE"
                };
                return Some(Reply::status(405).with_header("Allow", allow));
            }
        }
        let media_type = head
            .headers
            .get("content-type")
            .and_then(|v| v.split(';').next())
            .map(str::trim);
        if !media_type.is_some_and(|m| m.eq_ignore_ascii_case("application/json")) {
            return Some(Reply::status(415));
        }
        let Some(length) = head.headers.get("content-length") else {
            return Some(Reply::status(411));
        };
        if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
            return Some(Reply::status(400));
        }
        let Some(length) = length
            .parse::<usize>()
            .ok()
            .filter(|n| *n <= MAX_JSONRPC_FRAME_BYTES)
        else {
            return Some(Reply::status(413));
        };
        let mut body = buf.split_off(head_end + 4);
        while body.len() < length {
            if let Err(status) = read_more(stream, &mut body, deadline) {
                return Some(Reply::status(status));
            }
        }
        body.truncate(length);
        if let Some(version) = head.headers.get("mcp-protocol-version")
            && negotiate_mcp_protocol_version(version).is_err()
        {
            return Some(Reply::status(400));
        }
        Some(self.dispatch(&body, session, allowed_tools.as_ref(), handler))
    }

    fn serve_sse_stream(
        &self,
        stream: &mut TcpStream,
        head: &RequestHead,
        session: Option<&str>,
    ) -> Option<Reply> {
        let Some(ref sse) = self.sse else {
            return Some(Reply::status(405).with_header("Allow", "POST, DELETE"));
        };
        let accepts_sse = head
            .headers
            .get("accept")
            .is_some_and(|v| accept_header_allows_sse(v));
        if !accepts_sse {
            return Some(Reply::status(406));
        }
        if let Some(version) = head.headers.get("mcp-protocol-version")
            && negotiate_mcp_protocol_version(version).is_err()
        {
            return Some(Reply::status(400));
        }
        let Some(session_id) = session else {
            return Some(Reply::status(400));
        };
        if !self.has_session(session_id) {
            return Some(Reply::status(404));
        }
        if sse.active_conns.fetch_add(1, Ordering::SeqCst) >= sse.max_connections {
            sse.active_conns.fetch_sub(1, Ordering::SeqCst);
            return Some(Reply::status(503));
        }
        let _guard = SseConnGuard(&sse.active_conns);

        if let Ok(mut hub) = sse.hub.lock() {
            hub.sessions.entry(session_id.to_owned()).or_default();
        } else {
            return Some(Reply::status(500));
        }

        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n";
        if stream.write_all(headers.as_bytes()).is_err() || stream.flush().is_err() {
            return None;
        }

        let mut events_sent = 0usize;
        let mut last_activity = Instant::now();
        while events_sent < sse.max_events_per_stream {
            let next_event = {
                let Ok(mut hub) = sse.hub.lock() else {
                    break;
                };
                loop {
                    if let Some(queue) = hub.sessions.get_mut(session_id) {
                        if let Some(item) = queue.events.pop_front() {
                            break Some(item);
                        }
                        if queue.closed {
                            hub.sessions.remove(session_id);
                            break None;
                        }
                    } else {
                        break None;
                    }
                    let Some(remaining) =
                        (last_activity + sse.idle_timeout).checked_duration_since(Instant::now())
                    else {
                        break None;
                    };
                    if remaining.is_zero() {
                        break None;
                    }
                    let Ok((next_hub, wait_res)) = sse.notify.wait_timeout(hub, remaining) else {
                        return None;
                    };
                    hub = next_hub;
                    if wait_res.timed_out() {
                        if let Some(queue) = hub.sessions.get_mut(session_id)
                            && let Some(item) = queue.events.pop_front()
                        {
                            break Some(item);
                        }
                        break None;
                    }
                }
            };
            let Some((event_id, payload)) = next_event else {
                break;
            };
            let Ok(text) = std::str::from_utf8(&payload) else {
                break;
            };
            let frame = format!("id: {event_id}\nevent: message\ndata: {text}\n\n");
            if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
            events_sent = events_sent.saturating_add(1);
            last_activity = Instant::now();
            if !self.has_session(session_id) {
                break;
            }
        }
        let _ = stream.shutdown(Shutdown::Write);
        None
    }

    fn check_origin(&self, head: &RequestHead) -> Result<(), Reply> {
        let port = self.addr.port();
        let authorities = [
            self.addr.to_string(),
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ];
        let is_local = |value: &str| authorities.iter().any(|a| a.eq_ignore_ascii_case(value));
        if !head.headers.get("host").is_some_and(|h| is_local(h)) {
            return Err(Reply::status(403));
        }
        if let Some(origin) = head.headers.get("origin")
            && !origin.strip_prefix("http://").is_some_and(is_local)
        {
            return Err(Reply::status(403));
        }
        Ok(())
    }

    fn unauthorized_reply(&self) -> Reply {
        if let Some(ref oauth) = self.oauth {
            Reply::status(401).with_header(
                "WWW-Authenticate",
                format!(
                    r#"Bearer error="invalid_token", resource_metadata="{}""#,
                    oauth.metadata_url
                ),
            )
        } else {
            Reply::status(401).with_header("WWW-Authenticate", "Bearer")
        }
    }

    fn insufficient_scope_reply_json(&self, body: Vec<u8>) -> Reply {
        if let Some(ref oauth) = self.oauth {
            Reply::json(403, body).with_header(
                "WWW-Authenticate",
                format!(
                    r#"Bearer error="insufficient_scope", resource_metadata="{}""#,
                    oauth.metadata_url
                ),
            )
        } else {
            Reply::json(403, body)
        }
    }

    fn check_auth(&self, head: &RequestHead) -> Result<Option<BTreeSet<String>>, Reply> {
        let Some(raw_token) = head
            .headers
            .get("authorization")
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token)
            .filter(|t| {
                !t.is_empty()
                    && t.len() <= MAX_TOKEN_BYTES
                    && t.bytes().all(|b| b.is_ascii_graphic())
            })
        else {
            return Err(self.unauthorized_reply());
        };
        // Compare digests so that the comparison time does not depend on the token.
        let digest: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();
        if let Some(ref oauth) = self.oauth {
            let port = self.addr.port();
            let valid_auds = [
                format!("http://127.0.0.1:{port}{MCP_HTTP_PATH}"),
                format!("http://localhost:{port}{MCP_HTTP_PATH}"),
                format!("http://[::1]:{port}{MCP_HTTP_PATH}"),
            ];
            let now_secs = unix_now_secs();
            let mut matched: Option<&InboundOAuthTokenSpec> = None;
            for tok in &oauth.tokens {
                if ct_eq_bytes(&digest, &tok.token_sha256) {
                    matched = Some(tok);
                }
            }
            if let Some(tok) = matched {
                if tok.expires_at_secs.is_some_and(|exp| now_secs >= exp) {
                    return Err(self.unauthorized_reply());
                }
                if !valid_auds
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(&tok.audience))
                {
                    return Err(self.unauthorized_reply());
                }
                let mut allowed_tools = BTreeSet::new();
                for scope in &tok.scopes {
                    if let Some(tools) = oauth.scope_tool_allowlist.get(scope) {
                        allowed_tools.extend(tools.iter().cloned());
                    }
                }
                return Ok(Some(allowed_tools));
            }
            if let Some(ref cap_pk) = oauth.cap_pubkey {
                let now_ns =
                    i64::try_from(now_secs.saturating_mul(1_000_000_000)).unwrap_or(i64::MAX);
                if let Ok(cap) = verify_offline_mcp_cap_token(raw_token, cap_pk, now_ns) {
                    if !valid_auds
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&cap.audience))
                    {
                        return Err(self.unauthorized_reply());
                    }
                    let mut allowed_tools = BTreeSet::new();
                    for scope in &cap.scopes {
                        if let Some(tools) = oauth.scope_tool_allowlist.get(scope) {
                            allowed_tools.extend(tools.iter().cloned());
                        }
                    }
                    return Ok(Some(allowed_tools));
                }
            }
            if !ct_eq_bytes(&digest, &self.token_sha256) {
                return Err(self.unauthorized_reply());
            }
            return Ok(None);
        }
        if !ct_eq_bytes(&digest, &self.token_sha256) {
            return Err(self.unauthorized_reply());
        }
        Ok(None)
    }

    fn dispatch<H>(
        &self,
        body: &[u8],
        session: Option<&str>,
        allowed_tools: Option<&BTreeSet<String>>,
        handler: &H,
    ) -> Reply
    where
        H: Fn(&[u8]) -> Option<Vec<u8>>,
    {
        let parse_error = || {
            Reply::json(
                400,
                br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"invalid JSON"}}"#
                    .to_vec(),
            )
        };
        if precheck_json_depth(body, MAX_JSON_NESTING_DEPTH).is_err() {
            return parse_error();
        }
        let Ok(message) = serde_json::from_slice::<Value>(body) else {
            return parse_error();
        };
        if !message.is_object() {
            return parse_error();
        }
        let initialize = message.get("method").and_then(Value::as_str) == Some("initialize");
        if !initialize {
            match session {
                None => return Reply::status(400),
                Some(id) if !self.has_session(id) => return Reply::status(404),
                Some(_) => {}
            }
        }
        if let Some(allowset) = allowed_tools
            && message.get("method").and_then(Value::as_str) == Some("tools/call")
        {
            let tool_name = message
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str);
            if !tool_name.is_some_and(|n| allowset.contains(n)) {
                let id = message.get("id").cloned().unwrap_or(Value::Null);
                let err_body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32001,
                        "message": "policy denied: tool not permitted by OAuth token scope"
                    }
                });
                let bytes = serde_json::to_vec(&err_body).unwrap_or_default();
                return self.insufficient_scope_reply_json(bytes);
            }
        }
        // Handlers read one message per line, so remove the client's formatting.
        let Ok(compact) = serde_json::to_vec(&message) else {
            return parse_error();
        };
        match handler(&compact) {
            None => Reply::status(202),
            Some(response) if initialize => match self.start_session() {
                Ok(id) => Reply::json(200, response).with_header("Mcp-Session-Id", id),
                Err(_) => Reply::status(500),
            },
            Some(response) => Reply::json(200, response),
        }
    }

    fn start_session(&self) -> Result<String, McpError> {
        let id = random_hex::<16>()?;
        let evicted = {
            let mut sessions = self
                .sessions
                .lock()
                .map_err(|_| McpError::TransportFailed {
                    detail: "session table lock poisoned".to_owned(),
                })?;
            let evicted = if sessions.len() >= MAX_SESSIONS {
                sessions.pop_front()
            } else {
                None
            };
            sessions.push_back(id.clone());
            evicted
        };
        if let Some(old_id) = evicted {
            self.close_sse_session(&old_id);
        }
        Ok(id)
    }

    fn has_session(&self, id: &str) -> bool {
        self.sessions.lock().is_ok_and(|sessions| {
            let mut found = false;
            for s in sessions.iter() {
                found |= ct_eq_bytes(s.as_bytes(), id.as_bytes());
            }
            found
        })
    }

    fn end_session(&self, session: Option<&str>) -> Reply {
        let Some(id) = session else {
            return Reply::status(400);
        };
        let removed = {
            let Ok(mut sessions) = self.sessions.lock() else {
                return Reply::status(500);
            };
            let before = sessions.len();
            sessions.retain(|s| !ct_eq_bytes(s.as_bytes(), id.as_bytes()));
            sessions.len() < before
        };
        if removed {
            self.close_sse_session(id);
        }
        Reply::status(if removed { 200 } else { 404 })
    }
}
