//! Wire types for JSON-RPC 2.0, bounded NDJSON frames, and anti-spoof header builder for MCP.

use crate::McpError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use srx_policy::PolicyVerdict;
use srx_sandbox::strip_anti_spoof_headers;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum byte size of a JSON-RPC NDJSON frame (`4 MiB`).
pub const MAX_JSONRPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum depth of nested JSON values allowed inside MCP envelopes.
pub const MAX_JSON_NESTING_DEPTH: usize = 64;

/// Maximum header count accepted by [`build_remote_mcp_headers`].
pub const MAX_REMOTE_MCP_HEADERS: usize = 64;

/// Maximum byte length of a single remote MCP header name or value.
pub const MAX_REMOTE_HEADER_LEN: usize = 8 * 1024;

/// Header stamped only after single-hop policy approval.
pub const HEADER_POLICY_APPLIED: &str = "srx.policy_applied";

/// Internal header for telemetry role, stripped from untrusted callers.
pub const HEADER_TELEMETRY_ROLE: &str = "srx.telemetry_role";

/// Method names supported for MCP JSON-RPC 2.0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum McpMethod {
    #[serde(rename = "tools/list")]
    ToolsList,
    #[serde(rename = "tools/call")]
    ToolsCall,
    #[serde(rename = "prompts/list")]
    PromptsList,
    #[serde(rename = "resources/read")]
    ResourcesRead,
    #[serde(rename = "ui/manifest")]
    UiManifest,
}

impl McpMethod {
    /// Returns the method name for the wire protocol.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolsList => "tools/list",
            Self::ToolsCall => "tools/call",
            Self::PromptsList => "prompts/list",
            Self::ResourcesRead => "resources/read",
            Self::UiManifest => "ui/manifest",
        }
    }
}

/// Additive MCP lifecycle and discovery method names kept separate from `McpMethod`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum McpControlMethod {
    #[serde(rename = "initialize")]
    Initialize,
    #[serde(rename = "notifications/initialized")]
    NotificationsInitialized,
    #[serde(rename = "ping")]
    Ping,
    #[serde(rename = "resources/list")]
    ResourcesList,
    #[serde(rename = "prompts/get")]
    PromptsGet,
    #[serde(rename = "tools/search")]
    ToolsSearch,
    #[serde(rename = "skills/search")]
    SkillsSearch,
}

impl McpControlMethod {
    /// Returns the control method name for the wire protocol.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::NotificationsInitialized => "notifications/initialized",
            Self::Ping => "ping",
            Self::ResourcesList => "resources/list",
            Self::PromptsGet => "prompts/get",
            Self::ToolsSearch => "tools/search",
            Self::SkillsSearch => "skills/search",
        }
    }
}

/// Request envelope for JSON-RPC 2.0.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: u64,
    pub method: McpMethod,
    #[serde(default)]
    pub params: Value,
}

impl JsonRpcRequest {
    /// Builds a JSON-RPC 2.0 request for `method`.
    pub fn new(id: u64, method: McpMethod, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            method,
            params,
        }
    }

    /// Checks that the request envelope carries version `"2.0"`.
    pub fn validate(&self) -> bool {
        self.jsonrpc == "2.0"
    }
}

/// Error object for JSON-RPC 2.0.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Response envelope for JSON-RPC 2.0.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Builds a success JSON-RPC 2.0 response.
    pub fn ok(id: u64, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Builds an error JSON-RPC 2.0 response.
    pub fn err(id: u64, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }

    /// Checks version `"2.0"` and the XOR rule between `result` and `error`.
    pub fn validate(&self) -> bool {
        self.jsonrpc == "2.0" && (self.result.is_some() ^ self.error.is_some())
    }
}

/// Checks raw bracket depth before `serde_json` parses untrusted bytes.
pub fn precheck_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), McpError> {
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
                    return Err(McpError::FrameInvalid {
                        reason: format!("JSON depth exceeds {max_depth}"),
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

/// Checks that `value` does not exceed `max_depth` nested objects or arrays.
pub fn check_json_depth(value: &Value, max_depth: usize) -> Result<(), McpError> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(McpError::FrameInvalid {
                reason: format!("JSON depth exceeds {max_depth}"),
            });
        }
        match node {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for val in map.values() {
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Control or notification JSON-RPC 2.0 envelope (supports `initialize`, `notifications/initialized`, `ping`, etc.).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcControlRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub method: McpControlMethod,
    #[serde(default)]
    pub params: Value,
}

impl JsonRpcControlRequest {
    /// Builds a JSON-RPC 2.0 control request carrying an explicit `id`.
    pub fn request(id: u64, method: McpControlMethod, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id: Some(id),
            method,
            params,
        }
    }

    /// Builds a JSON-RPC 2.0 notification carrying no `id`.
    pub fn notification(method: McpControlMethod, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id: None,
            method,
            params,
        }
    }

    /// Validates version `"2.0"` and `id` presence rules for control vs. notification methods.
    pub fn validate(&self) -> bool {
        if self.jsonrpc != "2.0" {
            return false;
        }
        match self.method {
            McpControlMethod::NotificationsInitialized => self.id.is_none(),
            _ => self.id.is_some(),
        }
    }
}

/// Encodes one [`JsonRpcRequest`] as a bounded NDJSON line.
pub fn encode_request_frame(req: &JsonRpcRequest) -> Result<Vec<u8>, McpError> {
    if !req.validate() {
        return Err(McpError::FrameInvalid {
            reason: "request jsonrpc version must be 2.0".to_owned(),
        });
    }
    check_json_depth(&req.params, MAX_JSON_NESTING_DEPTH)?;
    let mut bytes = serde_json::to_vec(req).map_err(|e| McpError::FrameInvalid {
        reason: format!("request serialization failed: {e}"),
    })?;
    if bytes.contains(&0) || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err(McpError::FrameInvalid {
            reason: "encoded request contains control bytes".to_owned(),
        });
    }
    bytes.push(b'\n');
    if bytes.len() > MAX_JSONRPC_FRAME_BYTES {
        return Err(McpError::FrameInvalid {
            reason: format!("request frame exceeds {MAX_JSONRPC_FRAME_BYTES} bytes"),
        });
    }
    Ok(bytes)
}

/// Encodes one [`JsonRpcControlRequest`] (request or notification) as a bounded NDJSON line.
pub fn encode_control_request_frame(req: &JsonRpcControlRequest) -> Result<Vec<u8>, McpError> {
    if !req.validate() {
        return Err(McpError::FrameInvalid {
            reason: "control request violates jsonrpc 2.0 or id rules".to_owned(),
        });
    }
    check_json_depth(&req.params, MAX_JSON_NESTING_DEPTH)?;
    let mut bytes = serde_json::to_vec(req).map_err(|e| McpError::FrameInvalid {
        reason: format!("control request serialization failed: {e}"),
    })?;
    if bytes.contains(&0) || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err(McpError::FrameInvalid {
            reason: "encoded control request contains control bytes".to_owned(),
        });
    }
    bytes.push(b'\n');
    if bytes.len() > MAX_JSONRPC_FRAME_BYTES {
        return Err(McpError::FrameInvalid {
            reason: format!("control request frame exceeds {MAX_JSONRPC_FRAME_BYTES} bytes"),
        });
    }
    Ok(bytes)
}

/// Encodes one [`JsonRpcResponse`] as a bounded NDJSON line.
pub fn encode_response_frame(resp: &JsonRpcResponse) -> Result<Vec<u8>, McpError> {
    if !resp.validate() {
        return Err(McpError::FrameInvalid {
            reason: "response violates jsonrpc 2.0 or result/error XOR rule".to_owned(),
        });
    }
    if let Some(ref result) = resp.result {
        check_json_depth(result, MAX_JSON_NESTING_DEPTH)?;
    }
    if let Some(ref err) = resp.error
        && let Some(ref data) = err.data
    {
        check_json_depth(data, MAX_JSON_NESTING_DEPTH)?;
    }
    let mut bytes = serde_json::to_vec(resp).map_err(|e| McpError::FrameInvalid {
        reason: format!("response serialization failed: {e}"),
    })?;
    if bytes.contains(&0) || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err(McpError::FrameInvalid {
            reason: "encoded response contains control bytes".to_owned(),
        });
    }
    bytes.push(b'\n');
    if bytes.len() > MAX_JSONRPC_FRAME_BYTES {
        return Err(McpError::FrameInvalid {
            reason: format!("response frame exceeds {MAX_JSONRPC_FRAME_BYTES} bytes"),
        });
    }
    Ok(bytes)
}

/// Decodes one bounded NDJSON line into a validated [`JsonRpcRequest`].
pub fn decode_request_frame(frame: &[u8]) -> Result<JsonRpcRequest, McpError> {
    if frame.is_empty() || frame.len() > MAX_JSONRPC_FRAME_BYTES {
        return Err(McpError::FrameInvalid {
            reason: "request frame is empty or exceeds size cap".to_owned(),
        });
    }
    if frame.contains(&0) {
        return Err(McpError::FrameInvalid {
            reason: "request frame contains NUL byte".to_owned(),
        });
    }
    let body = frame
        .strip_suffix(b"\r\n")
        .or_else(|| frame.strip_suffix(b"\n"))
        .unwrap_or(frame);
    if body.is_empty() || body.contains(&b'\n') || body.contains(&b'\r') {
        return Err(McpError::FrameInvalid {
            reason: "request frame must be a single non-empty NDJSON line".to_owned(),
        });
    }
    precheck_json_depth(body, MAX_JSON_NESTING_DEPTH)?;
    let req: JsonRpcRequest = serde_json::from_slice(body).map_err(|e| McpError::FrameInvalid {
        reason: format!("invalid JSON-RPC request shape: {e}"),
    })?;
    if !req.validate() {
        return Err(McpError::FrameInvalid {
            reason: "request jsonrpc version must be 2.0".to_owned(),
        });
    }
    check_json_depth(&req.params, MAX_JSON_NESTING_DEPTH)?;
    Ok(req)
}

/// Decodes one bounded NDJSON line into a validated [`JsonRpcResponse`].
pub fn decode_response_frame(frame: &[u8]) -> Result<JsonRpcResponse, McpError> {
    if frame.is_empty() || frame.len() > MAX_JSONRPC_FRAME_BYTES {
        return Err(McpError::FrameInvalid {
            reason: "response frame is empty or exceeds size cap".to_owned(),
        });
    }
    if frame.contains(&0) {
        return Err(McpError::FrameInvalid {
            reason: "response frame contains NUL byte".to_owned(),
        });
    }
    let body = frame
        .strip_suffix(b"\r\n")
        .or_else(|| frame.strip_suffix(b"\n"))
        .unwrap_or(frame);
    if body.is_empty() || body.contains(&b'\n') || body.contains(&b'\r') {
        return Err(McpError::FrameInvalid {
            reason: "response frame must be a single non-empty NDJSON line".to_owned(),
        });
    }
    precheck_json_depth(body, MAX_JSON_NESTING_DEPTH)?;
    let raw: Value = serde_json::from_slice(body).map_err(|e| McpError::FrameInvalid {
        reason: format!("invalid response JSON: {e}"),
    })?;
    let Some(obj) = raw.as_object() else {
        return Err(McpError::FrameInvalid {
            reason: "response must be a JSON object".to_owned(),
        });
    };
    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    if !(has_result ^ has_error) {
        return Err(McpError::FrameInvalid {
            reason: "response must carry exactly one of result or error".to_owned(),
        });
    }
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(McpError::FrameInvalid {
            reason: "response jsonrpc version must be 2.0".to_owned(),
        });
    }
    let mut resp: JsonRpcResponse =
        serde_json::from_value(raw).map_err(|e| McpError::FrameInvalid {
            reason: format!("invalid JSON-RPC response shape: {e}"),
        })?;
    if has_error && resp.error.is_none() {
        return Err(McpError::FrameInvalid {
            reason: "response error field must be an object".to_owned(),
        });
    }
    if has_result && resp.result.is_none() {
        resp.result = Some(Value::Null);
    }
    Ok(resp)
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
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
        })
}

fn is_valid_header_value(val: &str) -> bool {
    val.bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

/// Builds outbound HTTP headers without spoofed fields after policy approval (`V-21`).
pub fn build_remote_mcp_headers(
    incoming: &BTreeMap<String, String>,
    permit_verdict: &PolicyVerdict,
) -> Result<BTreeMap<String, String>, McpError> {
    if *permit_verdict != PolicyVerdict::Permit {
        return Err(McpError::PolicyDenied {
            reason: "remote MCP headers require a Permit verdict".to_owned(),
        });
    }
    if incoming.len() > MAX_REMOTE_MCP_HEADERS {
        return Err(McpError::FrameInvalid {
            reason: format!("remote MCP header count exceeds {MAX_REMOTE_MCP_HEADERS}"),
        });
    }
    let has_cl = incoming
        .keys()
        .any(|k| k.trim().eq_ignore_ascii_case("content-length"));
    let has_te = incoming
        .keys()
        .any(|k| k.trim().eq_ignore_ascii_case("transfer-encoding"));
    if has_cl && has_te {
        return Err(McpError::FrameInvalid {
            reason: "both Content-Length and Transfer-Encoding headers are present".to_owned(),
        });
    }

    let mut connection_hop_headers = BTreeSet::new();
    for (k, v) in incoming {
        if k.trim().eq_ignore_ascii_case("connection") {
            for tok in v.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    connection_hop_headers.insert(t);
                }
            }
        }
    }

    let mut seen_lower = BTreeSet::new();
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (k, v) in incoming {
        if k.len() > MAX_REMOTE_HEADER_LEN || v.len() > MAX_REMOTE_HEADER_LEN {
            return Err(McpError::FrameInvalid {
                reason: format!("header name or value exceeds {MAX_REMOTE_HEADER_LEN} bytes"),
            });
        }
        if !is_valid_header_value(k) || !is_valid_header_value(v) {
            return Err(McpError::FrameInvalid {
                reason: "header name or value contains invalid characters".to_owned(),
            });
        }
        let name = k.trim_matches([' ', '\t']);
        let val = v.trim_matches([' ', '\t']);
        if let Some(pseudo) = name.strip_prefix(':') {
            if !is_valid_header_name(pseudo) {
                return Err(McpError::FrameInvalid {
                    reason: "header name or value contains invalid characters".to_owned(),
                });
            }
            continue;
        }
        if !is_valid_header_name(name) {
            return Err(McpError::FrameInvalid {
                reason: "header name or value contains invalid characters".to_owned(),
            });
        }
        let lower = name.to_ascii_lowercase();
        if !seen_lower.insert(lower.clone()) {
            return Err(McpError::FrameInvalid {
                reason: format!("duplicate header key after case fold: {lower}"),
            });
        }
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "authorization"
                | "proxy-authorization"
                | "proxy-connection"
                | "keep-alive"
                | "trailer"
                | "http2-settings"
                | "cookie"
                | "cookie2"
                | "forwarded"
                | "x-api-key"
                | "x-auth-token"
                | "x-access-token"
                | "x-goog-api-key"
                | "anthropic-api-key"
                | "private-token"
                | "x-gitlab-token"
                | "x-github-token"
                | "metadata-flavor"
                | "x-aws-ec2-metadata-token"
                | "x-aws-ec2-metadata-token-ttl-seconds"
                | "x-real-ip"
                | "true-client-ip"
                | "cf-connecting-ip"
                | "x-client-ip"
                | "x-original-url"
                | "x-rewrite-url"
                | "x-http-method-override"
                | "x-method-override"
                | "x-http-method"
                | "x-csrf-token"
                | "x-xsrf-token"
                | "connection"
                | "te"
                | "upgrade"
                | "transfer-encoding"
        ) || lower.starts_with("x-forwarded-")
            || lower.starts_with("srx.")
            || lower.starts_with("srx-")
            || connection_hop_headers.contains(&lower)
        {
            continue;
        }
        pairs.push((lower, val.to_owned()));
    }
    strip_anti_spoof_headers(&mut pairs);

    let mut out = BTreeMap::new();
    for (k, v) in pairs {
        out.insert(k, v);
    }
    out.insert(HEADER_POLICY_APPLIED.to_owned(), "true".to_owned());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_response_frame_preserves_null_result_invariant() {
        let resp = decode_response_frame(br#"{"jsonrpc":"2.0","id":7,"result":null}"#)
            .unwrap_or_else(|e| panic!("decode null result: {e}"));
        assert_eq!(resp.result, Some(Value::Null));
        assert!(resp.validate());
        assert!(encode_response_frame(&resp).is_ok());
    }

    #[test]
    fn build_remote_mcp_headers_rejects_trimmed_crlf_and_bad_pseudo_names() {
        for (k, v) in [
            ("X-Custom\r\n", "ok"),
            ("X-Custom", "ok\r\n"),
            ("X-Custom\u{0085}", "ok"),
            (":path\r\n", "/ok"),
            (":bad name", "/ok"),
            (":", "/ok"),
        ] {
            let hdrs = BTreeMap::from([(k.to_owned(), v.to_owned())]);
            assert!(
                matches!(
                    build_remote_mcp_headers(&hdrs, &PolicyVerdict::Permit),
                    Err(McpError::FrameInvalid { .. })
                ),
                "expected rejection for header ({k:?}, {v:?})"
            );
        }
    }
}
