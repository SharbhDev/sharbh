//! Bounded pure-Rust NDJSON stdio transport and pinned subprocess client for MCP `2025-03-26`.

use crate::manager::{MAX_STDERR_RING_BYTES, StderrRingBuffer};
use crate::policy::{
    McpError, McpServerSpec, is_blocked_mcp_env_key, scrub_mcp_text, validate_launcher,
};
use crate::wire::{
    JSONRPC_ERR_REVERSE_RPC_DENIED, JsonRpcControlRequest, JsonRpcRequest, JsonRpcResponse,
    MAX_JSON_NESTING_DEPTH, MAX_JSONRPC_FRAME_BYTES, McpControlMethod, McpMethod,
    McpReverseRpcPolicy, McpServerReverseMethod, decode_response_frame,
    encode_control_request_frame, encode_request_frame, evaluate_server_reverse_rpc,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Supported MCP wire protocol revision.
pub use srx_kernel::mcp_wire::{
    MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_LATEST, negotiate_mcp_protocol_version,
};

/// Maximum interleaved server notifications drained while awaiting one MCP response.
const MAX_MCP_DRAINED_NOTIFICATIONS: usize = 256;

fn is_mcp_notification_frame(line: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(line) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && obj.get("method").and_then(Value::as_str).is_some()
        && !obj.contains_key("id")
}

fn parse_server_reverse_request(line: &[u8]) -> Option<(Value, String)> {
    let val = serde_json::from_slice::<Value>(line).ok()?;
    let obj = val.as_object()?;
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return None;
    }
    let method = obj.get("method").and_then(Value::as_str)?;
    let id = obj.get("id")?.clone();
    Some((id, method.to_owned()))
}

fn build_reverse_rpc_reply_frame(id: Value, method: &str, policy: McpReverseRpcPolicy) -> Vec<u8> {
    let body = match McpServerReverseMethod::from_method_name(method) {
        Some(rev) => match evaluate_server_reverse_rpc(rev, policy) {
            Ok(()) if rev == McpServerReverseMethod::RootsList => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "roots": [] }
            }),
            Ok(()) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": JSONRPC_ERR_REVERSE_RPC_DENIED,
                    "message": "interactive reverse-RPC handler not attached"
                }
            }),
            Err(reason) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": JSONRPC_ERR_REVERSE_RPC_DENIED,
                    "message": reason
                }
            }),
        },
        None => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("unsupported server request method '{method}'")
            }
        }),
    };
    let mut bytes = serde_json::to_vec(&body).unwrap_or_else(|_| {
        br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32003,"message":"denied"}}"#.to_vec()
    });
    bytes.push(b'\n');
    bytes
}

fn resolve_negotiated_protocol_version(result: Option<&Value>) -> Result<&'static str, McpError> {
    let Some(raw) = result
        .and_then(|v| v.get("protocolVersion"))
        .and_then(Value::as_str)
    else {
        return Ok(MCP_PROTOCOL_VERSION);
    };
    negotiate_mcp_protocol_version(raw).map_err(|detail| McpError::TransportFailed { detail })
}

/// Default per-request read timeout enforced by [`StdioMcpClient`].
pub const DEFAULT_MCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Minimum configurable per-request timeout for [`StdioMcpClient`].
pub const MIN_MCP_REQUEST_TIMEOUT: Duration = Duration::from_millis(50);
/// Maximum configurable per-request timeout for [`StdioMcpClient`].
pub const MAX_MCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

const MIN_FRAME_LIMIT_BYTES: usize = 64;
const HASH_CHUNK_BYTES: usize = 8 * 1024;
const STDERR_CHUNK_BYTES: usize = 4 * 1024;
const MAX_STDIO_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MCP_SPAWN_ARGS: usize = 128;
const MAX_MCP_SPAWN_ARG_BYTES: usize = 16 * 1024;
const MAX_MCP_ENV_ALLOWLIST: usize = 128;
const MAX_MCP_ENV_VALUE_BYTES: usize = 32 * 1024;
const MAX_MCP_IDENTIFIER_BYTES: usize = 256;

use srx_proto::is_invisible_or_control;

fn validate_mcp_identifier(value: &str, label: &str) -> Result<(), McpError> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > MAX_MCP_IDENTIFIER_BYTES
        || value.chars().any(is_invisible_or_control)
    {
        return Err(McpError::FrameInvalid {
            reason: format!(
                "MCP {label} must be 1..={MAX_MCP_IDENTIFIER_BYTES} unpadded printable bytes"
            ),
        });
    }
    Ok(())
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0;

pub(crate) fn ct_eq_32(a: &[u8], b: &[u8; 32]) -> bool {
    if a.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn drain_line_remainder<R: BufRead>(reader: &mut R, max_drain: usize) {
    let mut drained = 0usize;
    while drained < max_drain {
        let buf = loop {
            match reader.fill_buf() {
                Ok(b) => break b,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        };
        if buf.is_empty() {
            break;
        }
        let newline_pos = buf.iter().position(|&b| b == b'\n');
        let available = match newline_pos {
            Some(idx) => idx + 1,
            None => buf.len(),
        };
        let remaining = max_drain.saturating_sub(drained);
        let take = available.min(remaining);
        let saw_newline = newline_pos.is_some_and(|idx| idx < remaining);
        reader.consume(take);
        drained = drained.saturating_add(take);
        if saw_newline {
            break;
        }
    }
}

/// Reads one newline-delimited JSON frame without allocating past `max_bytes + 1`.
pub fn read_bounded_ndjson_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, McpError> {
    if max_bytes == 0 {
        return Err(McpError::FrameInvalid {
            reason: "NDJSON frame byte cap must be >= 1".to_owned(),
        });
    }
    let limit = max_bytes.min(MAX_JSONRPC_FRAME_BYTES);
    let mut out = Vec::new();
    loop {
        let buf = loop {
            match reader.fill_buf() {
                Ok(b) => break b,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(McpError::TransportFailed {
                        detail: format!("failed reading NDJSON frame: {e}"),
                    });
                }
            }
        };
        if buf.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        let newline_pos = buf.iter().position(|&b| b == b'\n');
        let take = match newline_pos {
            Some(idx) => idx + 1,
            None => buf.len(),
        };
        let chunk = &buf[..take];
        if chunk.contains(&0) {
            reader.consume(take);
            if newline_pos.is_none() {
                drain_line_remainder(reader, MAX_JSONRPC_FRAME_BYTES);
            }
            return Err(McpError::FrameInvalid {
                reason: "NDJSON frame contains embedded NUL byte".to_owned(),
            });
        }
        if out.len().saturating_add(take) > limit {
            reader.consume(take);
            if newline_pos.is_none() {
                drain_line_remainder(reader, MAX_JSONRPC_FRAME_BYTES);
            }
            return Err(McpError::FrameInvalid {
                reason: format!("NDJSON frame exceeds {limit} byte cap"),
            });
        }
        out.extend_from_slice(chunk);
        reader.consume(take);
        if newline_pos.is_some() {
            return Ok(Some(out));
        }
    }
}

/// Blocks outbound JSON payloads that carry secret tokens in keys or values.
pub fn check_outbound_json_secrets(value: &Value) -> Result<(), McpError> {
    srx_kernel::mcp_wire::check_outbound_json_secrets(value).map_err(|reason| {
        if reason.contains("depth") {
            McpError::FrameInvalid { reason }
        } else {
            McpError::SecretEgressBlocked { reason }
        }
    })
}

/// Redacts secret patterns inside every object key and string value of `value` in place.
pub fn scrub_inbound_json_value(value: &mut Value) -> u32 {
    let mut total = 0u32;
    let mut stack: Vec<(&mut Value, usize)> = vec![(value, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_NESTING_DEPTH {
            *node = Value::String(crate::policy::REDACTED_ENCODED_SECRET.to_owned());
            total = total.saturating_add(1);
            continue;
        }
        match node {
            Value::String(s) => {
                let (clean, count) = scrub_mcp_text(s);
                if count > 0 {
                    *s = clean;
                    total = total.saturating_add(count);
                }
            }
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                let needs_key_rebuild = map.keys().any(|k| scrub_mcp_text(k).1 > 0);
                if needs_key_rebuild {
                    let old = std::mem::take(map);
                    for (k, v) in old {
                        let (clean_key, count) = scrub_mcp_text(&k);
                        total = total.saturating_add(count);
                        map.insert(clean_key, v);
                    }
                }
                for val in map.values_mut() {
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
    }
    total
}

/// Validates launcher hygiene, rejects symlinks/non-regular files, and verifies pinned SHA-256.
pub fn verify_pinned_stdio_binary(spec: &McpServerSpec) -> Result<PathBuf, McpError> {
    validate_launcher(spec)?;
    let Some(expected) = spec.expected_sha256 else {
        return Err(McpError::BinaryNotPinned {
            server_id: spec.server_id.clone(),
            reason: "expected_sha256 digest is required for live stdio spawn".to_owned(),
        });
    };
    if expected.0 == [0u8; 32] {
        return Err(McpError::BinaryNotPinned {
            server_id: spec.server_id.clone(),
            reason: "expected_sha256 digest must not be all-zero".to_owned(),
        });
    }
    let path = PathBuf::from(&spec.binary_path);
    let meta = fs::symlink_metadata(&path).map_err(|e| McpError::UnpinnedLauncher {
        reason: format!("cannot stat binary '{}': {e}", spec.binary_path),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(McpError::UnpinnedLauncher {
            reason: format!(
                "binary '{}' must be a regular non-symlink file",
                spec.binary_path
            ),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o002 != 0 {
            return Err(McpError::UnpinnedLauncher {
                reason: format!("binary '{}' must not be world-writable", spec.binary_path),
            });
        }
        if mode & 0o111 == 0 {
            return Err(McpError::UnpinnedLauncher {
                reason: format!("binary '{}' must be executable", spec.binary_path),
            });
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts.open(&path).map_err(|e| McpError::UnpinnedLauncher {
        reason: format!("cannot open binary '{}': {e}", spec.binary_path),
    })?;
    let file_meta = file.metadata().map_err(|e| McpError::UnpinnedLauncher {
        reason: format!("cannot inspect opened binary '{}': {e}", spec.binary_path),
    })?;
    if !file_meta.file_type().is_file() {
        return Err(McpError::UnpinnedLauncher {
            reason: format!("opened binary '{}' is not a regular file", spec.binary_path),
        });
    }
    if file_meta.len() > MAX_STDIO_BINARY_BYTES {
        return Err(McpError::UnpinnedLauncher {
            reason: format!(
                "binary '{}' exceeds {MAX_STDIO_BINARY_BYTES} byte limit",
                spec.binary_path
            ),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (file_meta.dev(), file_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(McpError::UnpinnedLauncher {
                reason: format!(
                    "binary '{}' changed between stat and open",
                    spec.binary_path
                ),
            });
        }
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| McpError::UnpinnedLauncher {
                reason: format!("cannot read binary '{}': {e}", spec.binary_path),
            })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_STDIO_BINARY_BYTES {
            return Err(McpError::UnpinnedLauncher {
                reason: format!(
                    "binary '{}' exceeds {MAX_STDIO_BINARY_BYTES} byte limit",
                    spec.binary_path
                ),
            });
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    if !ct_eq_32(digest.as_slice(), &expected.0) {
        return Err(McpError::BinaryDigestMismatch {
            server_id: spec.server_id.clone(),
        });
    }
    Ok(path)
}

fn scrub_response(resp: &mut JsonRpcResponse) {
    if let Some(ref mut result) = resp.result {
        let _ = scrub_inbound_json_value(result);
    }
    if let Some(ref mut err) = resp.error {
        let (clean, _) = scrub_mcp_text(&err.message);
        err.message = clean;
        if let Some(ref mut data) = err.data {
            let _ = scrub_inbound_json_value(data);
        }
    }
}

fn decode_and_scrub_response(id: u64, line: &[u8]) -> Result<JsonRpcResponse, McpError> {
    let mut resp = decode_response_frame(line)?;
    if resp.id != id {
        return Err(McpError::FrameInvalid {
            reason: format!("response id {} does not match request id {id}", resp.id),
        });
    }
    scrub_response(&mut resp);
    Ok(resp)
}

fn initialize_params(client_name: &str, client_version: &str) -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION_LATEST,
        "capabilities": {},
        "clientInfo": {
            "name": client_name,
            "version": client_version,
        }
    })
}

/// Bounded synchronous NDJSON JSON-RPC 2.0 transport over any `BufRead` + `Write` pair.
pub struct StdioMcpTransport<R: BufRead, W: Write> {
    reader: R,
    writer: W,
    next_id: u64,
    max_frame_bytes: usize,
    negotiated_protocol_version: Option<&'static str>,
    reverse_rpc_policy: McpReverseRpcPolicy,
}

impl<R: BufRead, W: Write> StdioMcpTransport<R, W> {
    /// Creates a new transport with `next_id = 1` and the `4 MiB` default frame cap.
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            next_id: 1,
            max_frame_bytes: MAX_JSONRPC_FRAME_BYTES,
            negotiated_protocol_version: None,
            reverse_rpc_policy: McpReverseRpcPolicy::default(),
        }
    }

    /// Overrides the reverse-RPC policy (defaults to fail-closed).
    #[must_use]
    pub fn with_reverse_rpc_policy(mut self, policy: McpReverseRpcPolicy) -> Self {
        self.reverse_rpc_policy = policy;
        self
    }

    /// Returns the MCP protocol version negotiated during `initialize`, if completed.
    #[must_use]
    pub fn negotiated_protocol_version(&self) -> Option<&'static str> {
        self.negotiated_protocol_version
    }

    /// Overrides the per-frame NDJSON byte cap (clamped to `64..=MAX_JSONRPC_FRAME_BYTES`).
    pub fn with_max_frame_bytes(mut self, max_bytes: usize) -> Self {
        self.max_frame_bytes = max_bytes.clamp(MIN_FRAME_LIMIT_BYTES, MAX_JSONRPC_FRAME_BYTES);
        self
    }

    fn alloc_id(&mut self) -> Result<u64, McpError> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| McpError::FrameInvalid {
                reason: "JSON-RPC request id counter exhausted".to_owned(),
            })?;
        Ok(id)
    }

    fn write_and_read_response(
        &mut self,
        id: u64,
        frame: &[u8],
    ) -> Result<JsonRpcResponse, McpError> {
        self.writer
            .write_all(frame)
            .and_then(|()| self.writer.flush())
            .map_err(|e| McpError::TransportFailed {
                detail: format!("failed writing MCP request frame: {e}"),
            })?;
        let mut drained = 0usize;
        loop {
            let line = read_bounded_ndjson_line(&mut self.reader, self.max_frame_bytes)?
                .ok_or_else(|| McpError::TransportFailed {
                    detail: "MCP server closed stdout before sending response".to_owned(),
                })?;
            if is_mcp_notification_frame(&line) {
                drained += 1;
                if drained > MAX_MCP_DRAINED_NOTIFICATIONS {
                    return Err(McpError::FrameInvalid {
                        reason: format!(
                            "MCP notification drain limit ({MAX_MCP_DRAINED_NOTIFICATIONS}) exceeded"
                        ),
                    });
                }
                continue;
            }
            if let Some((rev_id, rev_method)) = parse_server_reverse_request(&line) {
                drained += 1;
                if drained > MAX_MCP_DRAINED_NOTIFICATIONS {
                    return Err(McpError::FrameInvalid {
                        reason: format!(
                            "MCP notification drain limit ({MAX_MCP_DRAINED_NOTIFICATIONS}) exceeded"
                        ),
                    });
                }
                let reply =
                    build_reverse_rpc_reply_frame(rev_id, &rev_method, self.reverse_rpc_policy);
                self.writer
                    .write_all(&reply)
                    .and_then(|()| self.writer.flush())
                    .map_err(|e| McpError::TransportFailed {
                        detail: format!("failed writing MCP reverse-RPC reply: {e}"),
                    })?;
                continue;
            }
            return decode_and_scrub_response(id, &line);
        }
    }

    /// Sends a standard [`McpMethod`] request and returns the scrubbed, id-verified response.
    pub fn send_request(
        &mut self,
        method: McpMethod,
        params: Value,
    ) -> Result<JsonRpcResponse, McpError> {
        check_outbound_json_secrets(&params)?;
        let id = self.alloc_id()?;
        let req = JsonRpcRequest::new(id, method, params);
        let frame = encode_request_frame(&req)?;
        self.write_and_read_response(id, &frame)
    }

    /// Sends a lifecycle or discovery [`McpControlMethod`] request and returns its scrubbed response.
    pub fn send_control(
        &mut self,
        method: McpControlMethod,
        params: Value,
    ) -> Result<JsonRpcResponse, McpError> {
        check_outbound_json_secrets(&params)?;
        let id = self.alloc_id()?;
        let req = JsonRpcControlRequest::request(id, method, params);
        let frame = encode_control_request_frame(&req)?;
        self.write_and_read_response(id, &frame)
    }

    /// Sends a fire-and-forget JSON-RPC 2.0 notification (`id` omitted).
    pub fn send_notification(
        &mut self,
        method: McpControlMethod,
        params: Value,
    ) -> Result<(), McpError> {
        check_outbound_json_secrets(&params)?;
        let req = JsonRpcControlRequest::notification(method, params);
        let frame = encode_control_request_frame(&req)?;
        self.writer
            .write_all(&frame)
            .and_then(|()| self.writer.flush())
            .map_err(|e| McpError::TransportFailed {
                detail: format!("failed writing MCP notification frame: {e}"),
            })
    }

    /// Runs the MCP `2025-11-25` (with fallback) `initialize` + `notifications/initialized` handshake.
    pub fn initialize(
        &mut self,
        client_name: &str,
        client_version: &str,
    ) -> Result<Value, McpError> {
        validate_mcp_identifier(client_name, "client_name")?;
        validate_mcp_identifier(client_version, "client_version")?;
        let params = initialize_params(client_name, client_version);
        let resp = self.send_control(McpControlMethod::Initialize, params)?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP initialize failed ({}): {}", err.code, err.message),
            });
        }
        let negotiated = resolve_negotiated_protocol_version(resp.result.as_ref())?;
        self.negotiated_protocol_version = Some(negotiated);
        self.send_notification(McpControlMethod::NotificationsInitialized, json!({}))?;
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Sends `ping` and verifies no JSON-RPC error was returned.
    pub fn ping(&mut self) -> Result<(), McpError> {
        let resp = self.send_control(McpControlMethod::Ping, json!({}))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP ping failed ({}): {}", err.code, err.message),
            });
        }
        Ok(())
    }

    /// Invokes `tools/list` and returns the scrubbed result payload.
    pub fn list_tools(&mut self) -> Result<Value, McpError> {
        let resp = self.send_request(McpMethod::ToolsList, json!({}))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP tools/list failed ({}): {}", err.code, err.message),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Invokes `tools/call` for `name` with outbound secret blocking and inbound scrubbing.
    pub fn call_tool(&mut self, name: &str, arguments: Value) -> Result<JsonRpcResponse, McpError> {
        validate_mcp_identifier(name, "tool name")?;
        self.send_request(
            McpMethod::ToolsCall,
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )
    }

    /// Queries an MCP `2025-11-25` task via `tasks/get`.
    pub fn tasks_get(&mut self, task_id: &str) -> Result<Value, McpError> {
        validate_mcp_identifier(task_id, "task_id")?;
        let resp = self.send_control(McpControlMethod::TasksGet, json!({ "taskId": task_id }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP tasks/get failed ({}): {}", err.code, err.message),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Fetches the result of an MCP `2025-11-25` task via `tasks/result`.
    pub fn tasks_result(&mut self, task_id: &str) -> Result<Value, McpError> {
        validate_mcp_identifier(task_id, "task_id")?;
        let resp =
            self.send_control(McpControlMethod::TasksResult, json!({ "taskId": task_id }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP tasks/result failed ({}): {}", err.code, err.message),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Cancels an MCP `2025-11-25` task via `tasks/cancel`.
    pub fn tasks_cancel(&mut self, task_id: &str) -> Result<Value, McpError> {
        validate_mcp_identifier(task_id, "task_id")?;
        let resp =
            self.send_control(McpControlMethod::TasksCancel, json!({ "taskId": task_id }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP tasks/cancel failed ({}): {}", err.code, err.message),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Subscribes to resource updates via `resources/subscribe`.
    pub fn resources_subscribe(&mut self, uri: &str) -> Result<Value, McpError> {
        validate_mcp_identifier(uri, "resource uri")?;
        let resp =
            self.send_control(McpControlMethod::ResourcesSubscribe, json!({ "uri": uri }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!(
                    "MCP resources/subscribe failed ({}): {}",
                    err.code, err.message
                ),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Unsubscribes from resource updates via `resources/unsubscribe`.
    pub fn resources_unsubscribe(&mut self, uri: &str) -> Result<Value, McpError> {
        validate_mcp_identifier(uri, "resource uri")?;
        let resp = self.send_control(
            McpControlMethod::ResourcesUnsubscribe,
            json!({ "uri": uri }),
        )?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!(
                    "MCP resources/unsubscribe failed ({}): {}",
                    err.code, err.message
                ),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }
}

enum McpChildProcess {
    Direct(Child),
    Sandboxed {
        provider: Arc<srx_sandbox::LocalSandboxProvider>,
        handle: srx_sandbox::SandboxHandle,
        pid: u32,
        terminated: bool,
    },
}

fn now_epoch_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn prepare_mcp_spawn_env(
    spec: &McpServerSpec,
    host_env: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, McpError> {
    if spec.args.len() > MAX_MCP_SPAWN_ARGS {
        return Err(McpError::UnpinnedLauncher {
            reason: format!("MCP spawn argument count exceeds {MAX_MCP_SPAWN_ARGS}"),
        });
    }
    for arg in &spec.args {
        if arg.contains('\0') || arg.len() > MAX_MCP_SPAWN_ARG_BYTES {
            return Err(McpError::UnpinnedLauncher {
                reason: format!(
                    "MCP spawn argument contains NUL byte or exceeds {MAX_MCP_SPAWN_ARG_BYTES} bytes"
                ),
            });
        }
    }
    if spec.env_allowlist.len() > MAX_MCP_ENV_ALLOWLIST {
        return Err(McpError::UnpinnedLauncher {
            reason: format!("MCP env_allowlist exceeds {MAX_MCP_ENV_ALLOWLIST} entries"),
        });
    }
    let mut clean_env = BTreeMap::new();
    for key in &spec.env_allowlist {
        if key.is_empty()
            || key.trim() != key
            || key.len() > MAX_MCP_IDENTIFIER_BYTES
            || key.contains('=')
            || key
                .chars()
                .any(|c| c == '\0' || c.is_whitespace() || is_invisible_or_control(c))
        {
            return Err(McpError::UnpinnedLauncher {
                reason: "environment key is empty, padded, or contains invalid characters"
                    .to_owned(),
            });
        }
        if is_blocked_mcp_env_key(key) {
            return Err(McpError::UnpinnedLauncher {
                reason: format!("environment key {key} is blocked for MCP spawns"),
            });
        }
        if let Some(val) = host_env.get(key) {
            if val.contains('\0') || val.len() > MAX_MCP_ENV_VALUE_BYTES {
                return Err(McpError::UnpinnedLauncher {
                    reason: format!(
                        "environment value for {key} contains NUL byte or exceeds {MAX_MCP_ENV_VALUE_BYTES} bytes"
                    ),
                });
            }
            let (_, found) = scrub_mcp_text(val);
            if found > 0 {
                return Err(McpError::SecretEgressBlocked {
                    reason: format!("environment value for {key} contains secret material"),
                });
            }
            clean_env.insert(key.clone(), val.clone());
        }
    }
    Ok(srx_sandbox::scrub_child_env(&clean_env))
}

fn sha256_bytes_to_lower_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Live pinned stdio MCP subprocess client with bounded read timeouts, scrubbed env, and bounded stderr draining.
pub struct StdioMcpClient {
    server_id: String,
    child: McpChildProcess,
    started_ns: i64,
    exit_status: Option<ExitStatus>,
    stdin: Option<ChildStdin>,
    stdout_rx: Option<Receiver<Result<Option<Vec<u8>>, McpError>>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_ring: Arc<Mutex<StderrRingBuffer>>,
    stderr_thread: Option<JoinHandle<()>>,
    next_id: u64,
    request_timeout: Duration,
    negotiated_protocol_version: Option<&'static str>,
    reverse_rpc_policy: McpReverseRpcPolicy,
}

/// Longest wait for the pipe readers after the server process ends.
const PIPE_READER_GRACE: Duration = Duration::from_millis(500);

/// Joins the pipe readers, but leaves a reader whose pipe stays open.
///
/// A helper process that the server started can inherit the pipes. The reader
/// then ends with that helper, which can be much later than the server.
fn join_pipe_readers(
    stdout_thread: &mut Option<JoinHandle<()>>,
    stderr_thread: &mut Option<JoinHandle<()>>,
) {
    let started = Instant::now();
    for thread in [stdout_thread, stderr_thread] {
        let Some(handle) = thread.take() else {
            continue;
        };
        while !handle.is_finished() && started.elapsed() < PIPE_READER_GRACE {
            thread::sleep(Duration::from_millis(5));
        }
        if handle.is_finished() {
            let _ = handle.join();
        }
    }
}

impl StdioMcpClient {
    fn from_pipes(
        server_id: String,
        child: McpChildProcess,
        stdin: ChildStdin,
        stdout: ChildStdout,
        stderr: Option<ChildStderr>,
    ) -> Self {
        let (stdout_tx, stdout_rx) = mpsc::sync_channel(1);
        let stdout_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let res = read_bounded_ndjson_line(&mut reader, MAX_JSONRPC_FRAME_BYTES);
                let stop = matches!(res, Ok(None) | Err(McpError::TransportFailed { .. }));
                if stdout_tx.send(res).is_err() || stop {
                    break;
                }
            }
        });
        let stderr_ring = Arc::new(Mutex::new(StderrRingBuffer::new(MAX_STDERR_RING_BYTES)));
        let stderr_thread = stderr.map(|mut err_pipe| {
            let ring = Arc::clone(&stderr_ring);
            thread::spawn(move || {
                let mut buf = [0u8; STDERR_CHUNK_BYTES];
                loop {
                    match err_pipe.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let text = String::from_utf8_lossy(&buf[..n]);
                            if let Ok(mut guard) = ring.lock() {
                                guard.push_scrubbed(&text);
                            }
                        }
                    }
                }
            })
        });
        Self {
            server_id,
            child,
            started_ns: now_epoch_ns(),
            exit_status: None,
            stdin: Some(stdin),
            stdout_rx: Some(stdout_rx),
            stdout_thread: Some(stdout_thread),
            stderr_ring,
            stderr_thread,
            next_id: 1,
            request_timeout: DEFAULT_MCP_REQUEST_TIMEOUT,
            negotiated_protocol_version: None,
            reverse_rpc_policy: McpReverseRpcPolicy::default(),
        }
    }

    /// Verifies binary pinning and spawns a clean-environment stdio MCP child process.
    pub fn spawn(
        spec: &McpServerSpec,
        host_env: &BTreeMap<String, String>,
    ) -> Result<Self, McpError> {
        let bin_path = verify_pinned_stdio_binary(spec)?;
        let clean_env = prepare_mcp_spawn_env(spec, host_env)?;
        let mut child = Command::new(&bin_path)
            .args(&spec.args)
            .env_clear()
            .envs(&clean_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| McpError::TransportFailed {
                detail: format!("failed spawning MCP server '{}': {e}", spec.server_id),
            })?;
        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(McpError::TransportFailed {
                detail: "MCP child stdin pipe unavailable".to_owned(),
            });
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(McpError::TransportFailed {
                detail: "MCP child stdout pipe unavailable".to_owned(),
            });
        };
        let stderr = child.stderr.take();
        Ok(Self::from_pipes(
            spec.server_id.clone(),
            McpChildProcess::Direct(child),
            stdin,
            stdout,
            stderr,
        ))
    }

    /// Verifies `bin-locks.toml` pinning (or TOFU auto-pins eligible operator-local read-only
    /// air-gapped servers) and spawns the MCP server via [`srx_sandbox::LocalSandboxProvider::spawn_piped_pinned`].
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_sandboxed_pinned(
        spec: &McpServerSpec,
        host_env: &BTreeMap<String, String>,
        provider: Arc<srx_sandbox::LocalSandboxProvider>,
        tier: srx_proto::SandboxTier,
        worktree_root: &Path,
        lock_path: &Path,
        policy: &srx_sandbox::BinLockPolicy,
        now_secs: u64,
    ) -> Result<(Self, srx_sandbox::PinVerifyOutcome), McpError> {
        validate_launcher(spec)?;
        if spec.binary_path.is_empty() {
            return Err(McpError::UnpinnedLauncher {
                reason: "MCP binary_path must be non-empty".to_owned(),
            });
        }
        let clean_env = prepare_mcp_spawn_env(spec, host_env)?;
        let mut command = Vec::with_capacity(1 + spec.args.len());
        command.push(spec.binary_path.clone());
        command.extend(spec.args.iter().cloned());
        let sandbox_spec = srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([0u8; 16]),
            requested_tier: tier,
            egress_tier: policy.egress_tier,
            worktree_root: worktree_root.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command,
            clean_env,
            wall_timeout: Duration::from_secs(3600),
            memory_limit_bytes: 2 * 1024 * 1024 * 1024,
            cpu_quota_percent: 200,
            max_pids: 128,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let (child, outcome) = provider
            .spawn_piped_pinned(&sandbox_spec, lock_path, policy, now_secs)
            .map_err(|e| match e {
                srx_sandbox::SandboxError::PolicyDenied(reason) => {
                    McpError::UnpinnedLauncher { reason }
                }
                other => McpError::TransportFailed {
                    detail: format!(
                        "sandboxed pinned MCP spawn failed for '{}': {other}",
                        spec.server_id
                    ),
                },
            })?;
        if let Some(expected) = spec.expected_sha256
            && expected.0 != [0u8; 32]
        {
            let expected_hex = sha256_bytes_to_lower_hex(&expected.0);
            let actual = outcome.entry().sha256.as_bytes();
            let mut diff = u8::from(actual.len() != expected_hex.len());
            for (&a, &b) in actual.iter().zip(expected_hex.as_bytes()) {
                diff |= a ^ b;
            }
            if std::hint::black_box(diff) != 0 {
                use srx_sandbox::SandboxProvider;
                let _ = provider.terminate_tree(&child.handle);
                return Err(McpError::UnpinnedLauncher {
                    reason: format!(
                        "pinned MCP binary SHA-256 mismatch for server '{}'",
                        spec.server_id
                    ),
                });
            }
        }
        let client = Self::from_pipes(
            spec.server_id.clone(),
            McpChildProcess::Sandboxed {
                provider,
                handle: child.handle,
                pid: child.pid,
                terminated: false,
            },
            child.stdin,
            child.stdout,
            Some(child.stderr),
        );
        Ok((client, outcome))
    }

    /// Overrides the reverse-RPC policy on this live stdio client (defaults to fail-closed).
    #[must_use]
    pub fn with_reverse_rpc_policy(mut self, policy: McpReverseRpcPolicy) -> Self {
        self.reverse_rpc_policy = policy;
        self
    }

    /// Returns the MCP protocol version negotiated during `initialize`, if completed.
    #[must_use]
    pub fn negotiated_protocol_version(&self) -> Option<&'static str> {
        self.negotiated_protocol_version
    }

    /// Sets the per-request response deadline (clamped to `MIN_MCP_REQUEST_TIMEOUT..=MAX_MCP_REQUEST_TIMEOUT`).
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.clamp(MIN_MCP_REQUEST_TIMEOUT, MAX_MCP_REQUEST_TIMEOUT);
        self
    }

    /// Returns the active per-request response deadline.
    #[must_use]
    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Returns the registered MCP server identifier.
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    fn alloc_id(&mut self) -> Result<u64, McpError> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| McpError::FrameInvalid {
                reason: "JSON-RPC request id counter exhausted".to_owned(),
            })?;
        Ok(id)
    }

    fn write_frame(&mut self, frame: &[u8], kind: &str) -> Result<(), McpError> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(McpError::TransportFailed {
                detail: format!("MCP transport closed for '{}'", self.server_id),
            });
        };
        stdin
            .write_all(frame)
            .and_then(|()| stdin.flush())
            .map_err(|e| McpError::TransportFailed {
                detail: format!("failed writing MCP {kind} frame: {e}"),
            })
    }

    fn terminate_and_join(&mut self) {
        let _ = self.stdin.take();
        let _ = self.stdout_rx.take();
        match &mut self.child {
            McpChildProcess::Direct(child) => {
                if self.exit_status.is_none() {
                    match child.try_wait() {
                        Ok(Some(st)) => self.exit_status = Some(st),
                        Ok(None) | Err(_) => {
                            let _ = child.kill();
                            if let Ok(st) = child.wait() {
                                self.exit_status = Some(st);
                            }
                        }
                    }
                }
            }
            McpChildProcess::Sandboxed {
                provider,
                handle,
                pid: _,
                terminated,
            } => {
                if !*terminated {
                    use srx_sandbox::SandboxProvider;
                    let _ = provider.terminate_tree(handle);
                    *terminated = true;
                }
            }
        }
        join_pipe_readers(&mut self.stdout_thread, &mut self.stderr_thread);
    }

    /// Terminates the MCP child process, joins pipe readers, and returns a uniform reap record.
    pub fn reap_recorded(
        &mut self,
        reason: srx_sandbox::SandboxReapReason,
    ) -> srx_sandbox::SandboxProcessReapRecord {
        let (instance_id, pid) = match &self.child {
            McpChildProcess::Direct(c) => ("direct".to_owned(), c.id()),
            McpChildProcess::Sandboxed { handle, pid, .. } => (handle.instance_id.clone(), *pid),
        };
        self.terminate_and_join();
        let reaped_ns = now_epoch_ns().max(self.started_ns);
        let (stderr_tail, stderr_truncated_bytes, stderr_redacted_count) = self
            .stderr_ring
            .lock()
            .map(|r| (r.contents(), r.truncated_bytes(), r.redacted_count()))
            .unwrap_or_default();
        srx_sandbox::SandboxProcessReapRecord {
            peer_id: format!("mcp:{}", self.server_id),
            instance_id,
            pid,
            started_ns: self.started_ns,
            reaped_ns,
            reason,
            stderr_tail,
            stderr_truncated_bytes,
            stderr_redacted_count,
        }
    }

    fn write_and_read_response(
        &mut self,
        id: u64,
        frame: &[u8],
    ) -> Result<JsonRpcResponse, McpError> {
        self.write_frame(frame, "request")?;
        let mut drained = 0usize;
        loop {
            let recv_res = match self.stdout_rx.as_ref() {
                Some(rx) => rx.recv_timeout(self.request_timeout),
                None => {
                    return Err(McpError::TransportFailed {
                        detail: format!("MCP transport closed for '{}'", self.server_id),
                    });
                }
            };
            let line = match recv_res {
                Ok(Ok(Some(line))) => line,
                Ok(Ok(None)) | Err(RecvTimeoutError::Disconnected) => {
                    return Err(McpError::TransportFailed {
                        detail: "MCP server closed stdout before sending response".to_owned(),
                    });
                }
                Ok(Err(err)) => return Err(err),
                Err(RecvTimeoutError::Timeout) => {
                    self.terminate_and_join();
                    return Err(McpError::TransportFailed {
                        detail: format!(
                            "MCP server '{}' timed out after {}ms waiting for response",
                            self.server_id,
                            self.request_timeout.as_millis()
                        ),
                    });
                }
            };
            if is_mcp_notification_frame(&line) {
                drained += 1;
                if drained > MAX_MCP_DRAINED_NOTIFICATIONS {
                    return Err(McpError::FrameInvalid {
                        reason: format!(
                            "MCP notification drain limit ({MAX_MCP_DRAINED_NOTIFICATIONS}) exceeded"
                        ),
                    });
                }
                continue;
            }
            if let Some((rev_id, rev_method)) = parse_server_reverse_request(&line) {
                drained += 1;
                if drained > MAX_MCP_DRAINED_NOTIFICATIONS {
                    return Err(McpError::FrameInvalid {
                        reason: format!(
                            "MCP notification drain limit ({MAX_MCP_DRAINED_NOTIFICATIONS}) exceeded"
                        ),
                    });
                }
                let reply =
                    build_reverse_rpc_reply_frame(rev_id, &rev_method, self.reverse_rpc_policy);
                self.write_frame(&reply, "reverse-rpc-reply")?;
                continue;
            }
            return decode_and_scrub_response(id, &line);
        }
    }

    fn send_notification(
        &mut self,
        method: McpControlMethod,
        params: Value,
    ) -> Result<(), McpError> {
        check_outbound_json_secrets(&params)?;
        let req = JsonRpcControlRequest::notification(method, params);
        let frame = encode_control_request_frame(&req)?;
        self.write_frame(&frame, "notification")
    }

    /// Runs the MCP `2025-11-25` (with fallback) initialization handshake against the child process.
    pub fn initialize(
        &mut self,
        client_name: &str,
        client_version: &str,
    ) -> Result<Value, McpError> {
        validate_mcp_identifier(client_name, "client_name")?;
        validate_mcp_identifier(client_version, "client_version")?;
        let params = initialize_params(client_name, client_version);
        let resp = self.send_control(McpControlMethod::Initialize, params)?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP initialize failed ({}): {}", err.code, err.message),
            });
        }
        let negotiated = resolve_negotiated_protocol_version(resp.result.as_ref())?;
        self.negotiated_protocol_version = Some(negotiated);
        self.send_notification(McpControlMethod::NotificationsInitialized, json!({}))?;
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Sends `ping` to the child process.
    pub fn ping(&mut self) -> Result<(), McpError> {
        let resp = self.send_control(McpControlMethod::Ping, json!({}))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP ping failed ({}): {}", err.code, err.message),
            });
        }
        Ok(())
    }

    /// Lists tools exposed by the child process.
    pub fn list_tools(&mut self) -> Result<Value, McpError> {
        let resp = self.send_request(McpMethod::ToolsList, json!({}))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP tools/list failed ({}): {}", err.code, err.message),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Calls a tool on the child process.
    pub fn call_tool(&mut self, name: &str, arguments: Value) -> Result<JsonRpcResponse, McpError> {
        validate_mcp_identifier(name, "tool name")?;
        self.send_request(
            McpMethod::ToolsCall,
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )
    }

    /// Queries an MCP `2025-11-25` task via `tasks/get`.
    pub fn tasks_get(&mut self, task_id: &str) -> Result<Value, McpError> {
        validate_mcp_identifier(task_id, "task_id")?;
        let resp = self.send_control(McpControlMethod::TasksGet, json!({ "taskId": task_id }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP tasks/get failed ({}): {}", err.code, err.message),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Fetches the result of an MCP `2025-11-25` task via `tasks/result`.
    pub fn tasks_result(&mut self, task_id: &str) -> Result<Value, McpError> {
        validate_mcp_identifier(task_id, "task_id")?;
        let resp =
            self.send_control(McpControlMethod::TasksResult, json!({ "taskId": task_id }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP tasks/result failed ({}): {}", err.code, err.message),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Cancels an MCP `2025-11-25` task via `tasks/cancel`.
    pub fn tasks_cancel(&mut self, task_id: &str) -> Result<Value, McpError> {
        validate_mcp_identifier(task_id, "task_id")?;
        let resp =
            self.send_control(McpControlMethod::TasksCancel, json!({ "taskId": task_id }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP tasks/cancel failed ({}): {}", err.code, err.message),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Subscribes to resource updates via `resources/subscribe`.
    pub fn resources_subscribe(&mut self, uri: &str) -> Result<Value, McpError> {
        validate_mcp_identifier(uri, "resource uri")?;
        let resp =
            self.send_control(McpControlMethod::ResourcesSubscribe, json!({ "uri": uri }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!(
                    "MCP resources/subscribe failed ({}): {}",
                    err.code, err.message
                ),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Unsubscribes from resource updates via `resources/unsubscribe`.
    pub fn resources_unsubscribe(&mut self, uri: &str) -> Result<Value, McpError> {
        validate_mcp_identifier(uri, "resource uri")?;
        let resp = self.send_control(
            McpControlMethod::ResourcesUnsubscribe,
            json!({ "uri": uri }),
        )?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!(
                    "MCP resources/unsubscribe failed ({}): {}",
                    err.code, err.message
                ),
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Sends an arbitrary [`McpMethod`] request to the child process.
    pub fn send_request(
        &mut self,
        method: McpMethod,
        params: Value,
    ) -> Result<JsonRpcResponse, McpError> {
        check_outbound_json_secrets(&params)?;
        let id = self.alloc_id()?;
        let req = JsonRpcRequest::new(id, method, params);
        let frame = encode_request_frame(&req)?;
        self.write_and_read_response(id, &frame)
    }

    /// Sends an arbitrary [`McpControlMethod`] request to the child process.
    pub fn send_control(
        &mut self,
        method: McpControlMethod,
        params: Value,
    ) -> Result<JsonRpcResponse, McpError> {
        check_outbound_json_secrets(&params)?;
        let id = self.alloc_id()?;
        let req = JsonRpcControlRequest::request(id, method, params);
        let frame = encode_control_request_frame(&req)?;
        self.write_and_read_response(id, &frame)
    }

    /// Returns the secret-scrubbed bounded stderr buffer contents.
    pub fn stderr_contents(&self) -> String {
        self.stderr_ring
            .lock()
            .map(|g| g.contents())
            .unwrap_or_default()
    }

    /// Closes stdin, terminates the child if still running, reaps it, and joins I/O draining.
    pub fn shutdown(mut self) -> Result<Option<i32>, McpError> {
        let _ = self.stdin.take();
        let _ = self.stdout_rx.take();
        let exit_code = match &mut self.child {
            McpChildProcess::Direct(child) => {
                let status = if let Some(st) = self.exit_status {
                    st
                } else {
                    let st = match child.try_wait() {
                        Ok(Some(st)) => st,
                        Ok(None) => {
                            let _ = child.kill();
                            child.wait().map_err(|e| McpError::TransportFailed {
                                detail: format!(
                                    "failed reaping MCP server '{}': {e}",
                                    self.server_id
                                ),
                            })?
                        }
                        Err(e) => {
                            let _ = child.kill();
                            let _ = child.wait();
                            join_pipe_readers(&mut self.stdout_thread, &mut self.stderr_thread);
                            return Err(McpError::TransportFailed {
                                detail: format!(
                                    "failed polling MCP server '{}': {e}",
                                    self.server_id
                                ),
                            });
                        }
                    };
                    self.exit_status = Some(st);
                    st
                };
                status.code()
            }
            McpChildProcess::Sandboxed {
                provider,
                handle,
                pid: _,
                terminated,
            } => {
                if !*terminated {
                    use srx_sandbox::SandboxProvider;
                    let _ = provider.terminate_tree(handle);
                    *terminated = true;
                }
                None
            }
        };
        join_pipe_readers(&mut self.stdout_thread, &mut self.stderr_thread);
        Ok(exit_code)
    }
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        self.terminate_and_join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn transport_rejects_blank_padded_control_and_invisible_identifiers() {
        let mut transport = StdioMcpTransport::new(Cursor::new(Vec::<u8>::new()), Vec::new());
        for bad in ["", "  tool", "tool\n", "tool\u{202E}", "tool\u{E0001}"] {
            assert!(
                matches!(
                    transport.call_tool(bad, json!({})),
                    Err(McpError::FrameInvalid { .. })
                ),
                "expected FrameInvalid for tool {bad:?}"
            );
            assert!(
                matches!(
                    transport.initialize(bad, "1.0.0"),
                    Err(McpError::FrameInvalid { .. })
                ),
                "expected FrameInvalid for client_name {bad:?}"
            );
            assert!(
                matches!(
                    transport.initialize("sharbh", bad),
                    Err(McpError::FrameInvalid { .. })
                ),
                "expected FrameInvalid for client_version {bad:?}"
            );
        }
    }

    #[test]
    fn identifier_helper_enforces_length_and_line_separators() {
        let oversized = "a".repeat(MAX_MCP_IDENTIFIER_BYTES + 1);
        assert!(validate_mcp_identifier(&oversized, "tool name").is_err());
        assert!(validate_mcp_identifier("ok\u{2028}name", "tool name").is_err());
        assert!(validate_mcp_identifier("valid_tool.v1", "tool name").is_ok());
    }

    #[test]
    fn negotiate_protocol_versions_and_drain_notifications_with_cap() {
        for ver in ["2025-11-25", "2025-06-18", "2025-03-26"] {
            let reply = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"protocolVersion\":\"{ver}\"}}}}\n"
            );
            let mut tx = StdioMcpTransport::new(Cursor::new(reply.into_bytes()), Vec::new());
            assert!(tx.initialize("sharbh", "0.0.1").is_ok());
            assert_eq!(tx.negotiated_protocol_version(), Some(ver));
        }
        let bad_reply =
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2020-01-01\"}}\n";
        let mut bad_tx = StdioMcpTransport::new(Cursor::new(bad_reply.to_vec()), Vec::new());
        assert!(matches!(
            bad_tx.initialize("sharbh", "0.0.1"),
            Err(McpError::TransportFailed { .. })
        ));

        let mut ok_stream = Vec::new();
        for _ in 0..3 {
            ok_stream.extend_from_slice(
                br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{}}"#,
            );
            ok_stream.push(b'\n');
        }
        ok_stream.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#);
        ok_stream.push(b'\n');
        let mut drain_tx = StdioMcpTransport::new(Cursor::new(ok_stream), Vec::new());
        assert!(drain_tx.ping().is_ok());

        let mut flood = Vec::new();
        for _ in 0..=MAX_MCP_DRAINED_NOTIFICATIONS {
            flood.extend_from_slice(
                br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{}}"#,
            );
            flood.push(b'\n');
        }
        flood.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"result":{}}"#);
        flood.push(b'\n');
        let mut flood_tx = StdioMcpTransport::new(Cursor::new(flood), Vec::new());
        assert!(matches!(
            flood_tx.ping(),
            Err(McpError::FrameInvalid { .. })
        ));
    }

    #[test]
    fn transport_denies_reverse_rpc_fail_closed_and_supports_tasks_and_subscriptions()
    -> Result<(), Box<dyn std::error::Error>> {
        let server_stream = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"sampling/createMessage\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"status\":\"running\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"subscribed\":true}}\n",
        );
        let mut out = Vec::new();
        let mut tx = StdioMcpTransport::new(Cursor::new(server_stream.as_bytes()), &mut out);
        let task = tx.tasks_get("task-1")?;
        assert_eq!(task["status"], "running");
        let sub = tx.resources_subscribe("sharbh://workspace/status")?;
        assert_eq!(sub["subscribed"], true);

        let sent: Vec<Value> = String::from_utf8(out)?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0]["method"], "tasks/get");
        assert_eq!(sent[1]["id"], 77);
        assert_eq!(sent[1]["error"]["code"], JSONRPC_ERR_REVERSE_RPC_DENIED);
        assert_eq!(sent[2]["method"], "resources/subscribe");
        Ok(())
    }

    #[test]
    fn validate_mcp_identifier_rejects_interlinear_annotations() {
        for ch in ['\u{FFF9}', '\u{FFFA}', '\u{FFFB}'] {
            let id = format!("tool{ch}name");
            assert!(
                validate_mcp_identifier(&id, "tool").is_err(),
                "expected identifier rejection for U+{:04X}",
                ch as u32
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn stdio_mcp_client_spawn_sandboxed_pinned_tofu_and_blocks_drift()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-mcp-pinned-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let real_bin = dir.join("mock-mcp-bin");
        let link_bin = dir.join("mock-mcp-link");
        let lock_path = dir.join("state").join(srx_sandbox::BIN_LOCKS_FILENAME);
        fs::write(
            &real_bin,
            b"#!/bin/sh\nwhile IFS= read -r _line; do\n  printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\\n'\n  break\ndone\n",
        )?;
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o755))?;
        symlink(&real_bin, &link_bin)?;

        let spec = McpServerSpec {
            server_id: "local-mcp".to_owned(),
            binary_path: link_bin.to_string_lossy().into_owned(),
            expected_sha256: None,
            args: Vec::new(),
            env_allowlist: Vec::new(),
        };
        let provider = Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let repo_policy = srx_sandbox::BinLockPolicy {
            tool_id: "mcp:repo".to_owned(),
            provenance: srx_sandbox::ToolProvenance::RepoDeclared,
            read_only: true,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
        };
        assert!(matches!(
            StdioMcpClient::spawn_sandboxed_pinned(
                &spec,
                &BTreeMap::new(),
                Arc::clone(&provider),
                srx_proto::SandboxTier::Tier3WorktreeOnly,
                &dir,
                &lock_path,
                &repo_policy,
                1,
            ),
            Err(McpError::UnpinnedLauncher { .. })
        ));

        let local_policy = srx_sandbox::BinLockPolicy {
            tool_id: "mcp:local".to_owned(),
            provenance: srx_sandbox::ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
        };
        let (mut c1, out1) = StdioMcpClient::spawn_sandboxed_pinned(
            &spec,
            &BTreeMap::new(),
            Arc::clone(&provider),
            srx_proto::SandboxTier::Tier3WorktreeOnly,
            &dir,
            &lock_path,
            &local_policy,
            2,
        )?;
        assert!(matches!(out1, srx_sandbox::PinVerifyOutcome::AutoPinned(_)));
        c1.ping()?;
        let _ = c1.shutdown()?;

        let (c2, out2) = StdioMcpClient::spawn_sandboxed_pinned(
            &spec,
            &BTreeMap::new(),
            Arc::clone(&provider),
            srx_proto::SandboxTier::Tier3WorktreeOnly,
            &dir,
            &lock_path,
            &local_policy,
            3,
        )?;
        assert!(matches!(out2, srx_sandbox::PinVerifyOutcome::Verified(_)));
        let _ = c2.shutdown()?;

        fs::write(&real_bin, b"#!/bin/sh\necho drifted\n")?;
        assert!(matches!(
            StdioMcpClient::spawn_sandboxed_pinned(
                &spec,
                &BTreeMap::new(),
                provider,
                srx_proto::SandboxTier::Tier3WorktreeOnly,
                &dir,
                &lock_path,
                &local_policy,
                4,
            ),
            Err(McpError::UnpinnedLauncher { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn stdio_mcp_client_reap_recorded_captures_scrubbed_stderr_and_timestamps()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let fake_gh = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("srx-mcp-reap-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let real_bin = dir.join("mock-mcp-reap-bin");
        let link_bin = dir.join("mock-mcp-reap-link");
        let lock_path = dir.join("state").join(srx_sandbox::BIN_LOCKS_FILENAME);
        fs::write(
            &real_bin,
            format!(
                "#!/bin/sh\nprintf 'leak={fake_gh}\\n' >&2\nwhile IFS= read -r _line; do\n  printf '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{}}}}\\n'\n  break\ndone\n"
            ),
        )?;
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o755))?;
        symlink(&real_bin, &link_bin)?;

        let spec = McpServerSpec {
            server_id: "local-mcp-reap".to_owned(),
            binary_path: link_bin.to_string_lossy().into_owned(),
            expected_sha256: None,
            args: Vec::new(),
            env_allowlist: Vec::new(),
        };
        let provider = Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let local_policy = srx_sandbox::BinLockPolicy {
            tool_id: "mcp:local-reap".to_owned(),
            provenance: srx_sandbox::ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
        };
        let (mut client, out) = StdioMcpClient::spawn_sandboxed_pinned(
            &spec,
            &BTreeMap::new(),
            provider,
            srx_proto::SandboxTier::Tier3WorktreeOnly,
            &dir,
            &lock_path,
            &local_policy,
            50,
        )?;
        assert!(matches!(out, srx_sandbox::PinVerifyOutcome::AutoPinned(_)));
        client.ping()?;
        let rec = client.reap_recorded(srx_sandbox::SandboxReapReason::Shutdown);
        assert_eq!(rec.peer_id, "mcp:local-mcp-reap");
        assert!(rec.pid > 0);
        assert!(rec.reaped_ns >= rec.started_ns);
        assert!(!rec.stderr_tail.contains(&fake_gh));
        assert!(rec.stderr_redacted_count >= 1);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
