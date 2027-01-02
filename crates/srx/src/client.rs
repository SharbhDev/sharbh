//! Live Unix-socket RPC client helpers and automatic `srxd` startup for `srx`.

use serde::Serialize;
use serde::de::DeserializeOwned;
#[cfg(unix)]
use srx_proto::{CMD_PING, ErrorPayload, LocalRpcClient, ProtoError, SocketPlane};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Structured RPC error preserving `ErrorPayload.code` for CLI exit-code mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcClientError {
    pub code: Option<String>,
    pub message: String,
}

impl fmt::Display for RpcClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.code {
            Some(c) => write!(f, "{c}: {}", self.message),
            None => write!(f, "{}", self.message),
        }
    }
}

#[cfg(unix)]
fn parse_proto_error(err: ProtoError) -> RpcClientError {
    if let ProtoError::Io(ref raw) = err
        && let Ok(payload) = serde_json::from_str::<ErrorPayload>(raw)
    {
        return RpcClientError {
            code: Some(payload.code),
            message: payload.message,
        };
    }
    RpcClientError {
        code: None,
        message: err.to_string(),
    }
}

/// Converts a transport error into display text, unwrapping an
/// [`ErrorPayload`] envelope to its message so the CLI never prints the raw
/// `io failure: {...}` wrapper. A non-envelope error keeps its own text.
#[cfg(unix)]
fn proto_error_message(err: ProtoError) -> String {
    parse_proto_error(err).message
}

/// Reports whether a raw transport error shows that `srxd` dropped the socket.
///
/// A daemon that stops during a turn closes the connection. The client read
/// then ends in one of these low-level states, not in a server error envelope.
#[cfg(unix)]
fn connection_lost_during_turn(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    low.contains("failed to fill whole buffer")
        || low.contains("unexpected end of file")
        || low.contains("connection reset")
        || low.contains("broken pipe")
        || low.contains("connection closed")
}

/// Converts a transport error to display text for a chat prompt send.
///
/// For `CMD_CHAT_PROMPT`, it replaces the raw inline frame-cap error with a
/// clear, actionable message. The local daemon never receives an oversized
/// prompt, so this is a pre-turn failure. It reports like the headless prompt
/// size validator. The byte counts come from the codec, not from a guess.
#[cfg(unix)]
fn frame_error_message(kind: u16, err: ProtoError) -> String {
    if kind == srx_proto::CMD_CHAT_PROMPT
        && let ProtoError::InlineCapExceeded { len, cap } = err
    {
        return format!(
            "prompt too large for the local daemon. The encoded request is {len} bytes. \
             The local IPC frame limit is {cap} bytes (64 KiB). JSON escaping of quotes, \
             newlines, and Unicode makes the encoded request larger than the text. \
             Shorten the prompt, or split the work into smaller prompts."
        );
    }
    if kind == srx_proto::CMD_CHAT_PROMPT
        && let ProtoError::Io(ref raw) = err
        && serde_json::from_str::<ErrorPayload>(raw).is_err()
        && connection_lost_during_turn(raw)
    {
        return "The srxd daemon stopped during the turn, so the turn may be incomplete. \
                It may have changed files. \
                Check your files before you send the prompt again."
            .to_owned();
    }
    proto_error_message(err)
}

use srx_proto::is_invisible_format;

fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn validate_cli_dir(path: &Path, label: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw.trim().is_empty()
        || raw.starts_with('-')
        || raw
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "{label} '{}' is empty, starts with '-', contains control/invisible characters, or traverses '..'",
            path.display()
        ));
    }
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
            continue;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "{label} ancestor '{}' must not be a symlink",
                    ancestor.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot stat {label} ancestor '{}': {e}",
                    ancestor.display()
                ));
            }
        }
    }
    Ok(())
}

fn validate_dir_if_exists(path: &Path, label: &str) -> Result<(), String> {
    validate_cli_dir(path, label)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => Err(format!(
            "{label} '{}' must be a regular non-symlink directory",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat {label} '{}': {e}", path.display())),
    }
}

fn validate_existing_dir(path: &Path, label: &str) -> Result<(), String> {
    validate_cli_dir(path, label)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => Err(format!(
            "{label} '{}' must be a regular non-symlink directory",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("{label} '{}' does not exist", path.display()))
        }
        Err(e) => Err(format!("cannot stat {label} '{}': {e}", path.display())),
    }
}

#[cfg(unix)]
fn validate_state_dir_for_rpc(state_dir: &Path) -> Result<(), String> {
    validate_dir_if_exists(state_dir, "state_dir")
}

#[cfg(unix)]
fn validate_socket_path(sock: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(sock) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "socket path '{}' must not be a symlink",
            sock.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat socket '{}': {e}", sock.display())),
    }
}

/// Builds a connection-failure message whose remediation hint matches the daemon state.
///
/// When the client socket exists, a `srxd` is present but did not answer, so the user must
/// stop it. `srx daemon stop` now reaches a daemon one protocol version older, so it handles
/// the common upgrade case; a stuck daemon is named by the lock it holds so the user can end
/// it. When the socket is absent, no daemon runs, so `srx daemon start` is the next step.
#[cfg(unix)]
fn connect_failure_message(sock: &Path, detail: impl fmt::Display) -> String {
    if sock.exists() {
        let lock = sock
            .parent()
            .map(|p| p.join("srxd.lock"))
            .unwrap_or_else(|| PathBuf::from("srxd.lock"));
        format!(
            "cannot connect to srxd at {} ({detail}); a srxd is present but did not answer. \
If you upgraded, an older srxd may still be running: stop it with `srx daemon stop`, then retry. \
If it does not stop, end the srxd process that holds {}, then run `srx daemon start`.",
            sock.display(),
            lock.display()
        )
    } else {
        format!(
            "cannot connect to srxd at {} ({detail}); run `srx daemon start`",
            sock.display()
        )
    }
}
/// Sends a typed JSON RPC request and preserves structured [`ErrorPayload`] codes.
#[cfg(unix)]
pub fn rpc_call_structured<Req: Serialize, Resp: DeserializeOwned>(
    state_dir: &Path,
    plane: SocketPlane,
    kind: u16,
    req: &Req,
) -> Result<Resp, RpcClientError> {
    validate_state_dir_for_rpc(state_dir).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let sock = match plane {
        SocketPlane::Admin => state_dir.join("admin.sock"),
        _ => state_dir.join("client.sock"),
    };
    validate_socket_path(&sock).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let mut client = LocalRpcClient::connect(&sock, plane).map_err(|e| RpcClientError {
        code: None,
        message: connect_failure_message(&sock, &e),
    })?;
    let body = serde_json::to_vec(req).map_err(|e| RpcClientError {
        code: Some("bad_request".to_owned()),
        message: e.to_string(),
    })?;
    let resp_bytes = client.call_raw(kind, body).map_err(parse_proto_error)?;
    serde_json::from_slice(&resp_bytes).map_err(|e| RpcClientError {
        code: None,
        message: format!("invalid srxd response JSON: {e}"),
    })
}

/// Sends a typed JSON RPC request after negotiating `EXT_TAG_CAP_EXT_V2` tokens.
#[cfg(unix)]
pub fn rpc_call_structured_with_ext_caps<Req: Serialize, Resp: DeserializeOwned>(
    state_dir: &Path,
    plane: SocketPlane,
    kind: u16,
    req: &Req,
    ext_caps: &[&str],
) -> Result<Resp, RpcClientError> {
    let (resp_bytes, _) = rpc_call_raw_with_ext_caps(state_dir, plane, kind, req, ext_caps)?;
    serde_json::from_slice(&resp_bytes).map_err(|e| RpcClientError {
        code: None,
        message: format!("invalid srxd response JSON: {e}"),
    })
}

/// Sends a JSON RPC request with `EXT_TAG_CAP_EXT_V2` negotiation and returns raw bytes plus negotiated tokens.
#[cfg(unix)]
pub fn rpc_call_raw_with_ext_caps<Req: Serialize>(
    state_dir: &Path,
    plane: SocketPlane,
    kind: u16,
    req: &Req,
    ext_caps: &[&str],
) -> Result<(Vec<u8>, Vec<String>), RpcClientError> {
    validate_state_dir_for_rpc(state_dir).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let sock = match plane {
        SocketPlane::Admin => state_dir.join("admin.sock"),
        _ => state_dir.join("client.sock"),
    };
    validate_socket_path(&sock).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let mut client =
        LocalRpcClient::connect_with_ext_caps(&sock, plane, 0, ext_caps).map_err(|e| {
            RpcClientError {
                code: None,
                message: connect_failure_message(&sock, &e),
            }
        })?;
    let negotiated = client.negotiated_ext_caps().to_vec();
    let body = serde_json::to_vec(req).map_err(|e| RpcClientError {
        code: Some("bad_request".to_owned()),
        message: e.to_string(),
    })?;
    let resp_bytes = client.call_raw(kind, body).map_err(parse_proto_error)?;
    Ok((resp_bytes, negotiated))
}

/// Queries `CMD_HOST_DISCOVERY_STATUS` (`0x0381`) when `srxd` advertises `EXT_CAP_HOST_DISCOVERY_V1`.
/// Returns `Ok(None)` when connected to an older daemon that omits the extension token.
#[cfg(unix)]
pub fn fetch_host_discovery_status(
    state_dir: &Path,
    force_refresh: bool,
    surface_kind: Option<&str>,
) -> Result<Option<srx_proto::HostDiscoveryStatusResp>, RpcClientError> {
    validate_state_dir_for_rpc(state_dir).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let sock = state_dir.join("client.sock");
    validate_socket_path(&sock).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let mut client = LocalRpcClient::connect_with_ext_caps(
        &sock,
        SocketPlane::Client,
        0,
        &[srx_proto::EXT_CAP_HOST_DISCOVERY_V1],
    )
    .map_err(|e| RpcClientError {
        code: None,
        message: format!(
            "cannot connect to srxd at {} ({e}); run `srx daemon start`",
            sock.display()
        ),
    })?;
    if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
        return Ok(None);
    }
    let req = srx_proto::HostDiscoveryStatusReq {
        force_refresh,
        wait_budget_ms: None,
        surface_kind: surface_kind.map(str::to_owned),
    };
    let body = serde_json::to_vec(&req).map_err(|e| RpcClientError {
        code: Some("bad_request".to_owned()),
        message: e.to_string(),
    })?;
    let bytes = client
        .call_raw(srx_proto::rpc_kind::CMD_HOST_DISCOVERY_STATUS, body)
        .map_err(parse_proto_error)?;
    let resp = serde_json::from_slice(&bytes).map_err(|e| RpcClientError {
        code: Some("bad_response".to_owned()),
        message: e.to_string(),
    })?;
    Ok(Some(resp))
}

/// Queries `CMD_CONFIG_EXPLAIN` (`0x0382`) when `srxd` advertises `EXT_CAP_HOST_DISCOVERY_V1`.
/// Returns `Ok(None)` when connected to an older daemon that omits the extension token.
#[cfg(unix)]
pub fn fetch_config_explain(
    state_dir: &Path,
    keys: Vec<String>,
) -> Result<Option<srx_proto::ConfigExplainResp>, RpcClientError> {
    validate_state_dir_for_rpc(state_dir).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let sock = state_dir.join("client.sock");
    validate_socket_path(&sock).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let mut client = LocalRpcClient::connect_with_ext_caps(
        &sock,
        SocketPlane::Client,
        0,
        &[srx_proto::EXT_CAP_HOST_DISCOVERY_V1],
    )
    .map_err(|e| RpcClientError {
        code: None,
        message: format!(
            "cannot connect to srxd at {} ({e}); run `srx daemon start`",
            sock.display()
        ),
    })?;
    if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_DISCOVERY_V1) {
        return Ok(None);
    }
    let req = srx_proto::ConfigExplainReq { keys };
    let body = serde_json::to_vec(&req).map_err(|e| RpcClientError {
        code: Some("bad_request".to_owned()),
        message: e.to_string(),
    })?;
    let bytes = client
        .call_raw(srx_proto::rpc_kind::CMD_CONFIG_EXPLAIN, body)
        .map_err(parse_proto_error)?;
    let resp = serde_json::from_slice(&bytes).map_err(|e| RpcClientError {
        code: Some("bad_response".to_owned()),
        message: e.to_string(),
    })?;
    Ok(Some(resp))
}

/// Queries `CMD_HOST_USAGE_ROLLUP` (`0x0383`) when `srxd` advertises `EXT_CAP_HOST_USAGE_ROLLUP_V1`.
/// Returns `Ok(None)` when connected to an older daemon that omits the extension token.
#[cfg(unix)]
pub fn fetch_host_usage_rollup(
    state_dir: &Path,
    force_rescan: bool,
    surface_kind: Option<&str>,
) -> Result<Option<srx_proto::HostUsageRollupResp>, RpcClientError> {
    validate_state_dir_for_rpc(state_dir).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let sock = state_dir.join("client.sock");
    validate_socket_path(&sock).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let mut client = LocalRpcClient::connect_with_ext_caps(
        &sock,
        SocketPlane::Client,
        0,
        &[srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1],
    )
    .map_err(|e| RpcClientError {
        code: None,
        message: format!(
            "cannot connect to srxd at {} ({e}); run `srx daemon start`",
            sock.display()
        ),
    })?;
    if !client.has_ext_cap(srx_proto::EXT_CAP_HOST_USAGE_ROLLUP_V1) {
        return Ok(None);
    }
    let req = srx_proto::HostUsageRollupReq {
        force_rescan,
        surface_kind: surface_kind.map(str::to_owned),
    };
    let body = serde_json::to_vec(&req).map_err(|e| RpcClientError {
        code: Some("bad_request".to_owned()),
        message: e.to_string(),
    })?;
    let bytes = client
        .call_raw(srx_proto::rpc_kind::CMD_HOST_USAGE_ROLLUP, body)
        .map_err(parse_proto_error)?;
    let resp = serde_json::from_slice(&bytes).map_err(|e| RpcClientError {
        code: Some("bad_response".to_owned()),
        message: e.to_string(),
    })?;
    Ok(Some(resp))
}

#[cfg(not(unix))]
pub fn fetch_host_discovery_status(
    _state_dir: &Path,
    _force_refresh: bool,
    _surface_kind: Option<&str>,
) -> Result<Option<srx_proto::HostDiscoveryStatusResp>, RpcClientError> {
    Ok(None)
}

#[cfg(not(unix))]
pub fn fetch_config_explain(
    _state_dir: &Path,
    _keys: Vec<String>,
) -> Result<Option<srx_proto::ConfigExplainResp>, RpcClientError> {
    Ok(None)
}

#[cfg(not(unix))]
pub fn fetch_host_usage_rollup(
    _state_dir: &Path,
    _force_rescan: bool,
    _surface_kind: Option<&str>,
) -> Result<Option<srx_proto::HostUsageRollupResp>, RpcClientError> {
    Ok(None)
}

/// Sends a binary `postcard` RPC request and returns raw response bytes.
#[cfg(unix)]
pub fn rpc_call_postcard_raw(
    state_dir: &Path,
    plane: SocketPlane,
    kind: u16,
    body: Vec<u8>,
) -> Result<Vec<u8>, RpcClientError> {
    validate_state_dir_for_rpc(state_dir).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let sock = match plane {
        SocketPlane::Admin => state_dir.join("admin.sock"),
        _ => state_dir.join("client.sock"),
    };
    validate_socket_path(&sock).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let mut client = LocalRpcClient::connect(&sock, plane).map_err(|e| RpcClientError {
        code: None,
        message: connect_failure_message(&sock, &e),
    })?;
    client.call_raw(kind, body).map_err(parse_proto_error)
}

/// Sends an empty-body RPC request and preserves structured [`ErrorPayload`] codes.
#[cfg(unix)]
pub fn rpc_call_empty_structured<Resp: DeserializeOwned>(
    state_dir: &Path,
    plane: SocketPlane,
    kind: u16,
) -> Result<Resp, RpcClientError> {
    validate_state_dir_for_rpc(state_dir).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let sock = match plane {
        SocketPlane::Admin => state_dir.join("admin.sock"),
        _ => state_dir.join("client.sock"),
    };
    validate_socket_path(&sock).map_err(|message| RpcClientError {
        code: Some("invalid_path".to_owned()),
        message,
    })?;
    let mut client = LocalRpcClient::connect(&sock, plane).map_err(|e| RpcClientError {
        code: None,
        message: connect_failure_message(&sock, &e),
    })?;
    let resp_bytes = client
        .call_raw(kind, Vec::new())
        .map_err(parse_proto_error)?;
    serde_json::from_slice(&resp_bytes).map_err(|e| RpcClientError {
        code: None,
        message: format!("invalid srxd response JSON: {e}"),
    })
}

#[cfg(not(unix))]
pub fn rpc_call_structured<Req: Serialize, Resp: DeserializeOwned>(
    _state_dir: &Path,
    _plane: srx_proto::SocketPlane,
    _kind: u16,
    _req: &Req,
) -> Result<Resp, RpcClientError> {
    Err(RpcClientError {
        code: None,
        message: "live Windows Named Pipe client lands in Phase 1B".to_owned(),
    })
}

#[cfg(not(unix))]
pub fn rpc_call_structured_with_ext_caps<Req: Serialize, Resp: DeserializeOwned>(
    _state_dir: &Path,
    _plane: srx_proto::SocketPlane,
    _kind: u16,
    _req: &Req,
    _ext_caps: &[&str],
) -> Result<Resp, RpcClientError> {
    Err(RpcClientError {
        code: None,
        message: "live Windows Named Pipe client lands in Phase 1B".to_owned(),
    })
}

#[cfg(not(unix))]
pub fn rpc_call_raw_with_ext_caps<Req: Serialize>(
    _state_dir: &Path,
    _plane: srx_proto::SocketPlane,
    _kind: u16,
    _req: &Req,
    _ext_caps: &[&str],
) -> Result<(Vec<u8>, Vec<String>), RpcClientError> {
    Err(RpcClientError {
        code: None,
        message: "live Windows Named Pipe client lands in Phase 1B".to_owned(),
    })
}

#[cfg(not(unix))]
pub fn rpc_call_empty_structured<Resp: DeserializeOwned>(
    _state_dir: &Path,
    _plane: srx_proto::SocketPlane,
    _kind: u16,
) -> Result<Resp, RpcClientError> {
    Err(RpcClientError {
        code: None,
        message: "live Windows Named Pipe client lands in Phase 1B".to_owned(),
    })
}

/// Sends a typed JSON RPC request to `srxd`'s `client.sock` or `admin.sock`.
#[cfg(unix)]
pub fn rpc_call<Req: Serialize, Resp: DeserializeOwned>(
    state_dir: &Path,
    plane: SocketPlane,
    kind: u16,
    req: &Req,
) -> Result<Resp, String> {
    rpc_call_with_ext(state_dir, plane, kind, req, Vec::new())
}

/// Sends a typed JSON RPC request with optional TLV extension bytes to `srxd`.
#[cfg(unix)]
pub fn rpc_call_with_ext<Req: Serialize, Resp: DeserializeOwned>(
    state_dir: &Path,
    plane: SocketPlane,
    kind: u16,
    req: &Req,
    ext_bytes: Vec<u8>,
) -> Result<Resp, String> {
    validate_state_dir_for_rpc(state_dir)?;
    let sock = match plane {
        SocketPlane::Admin => state_dir.join("admin.sock"),
        _ => state_dir.join("client.sock"),
    };
    validate_socket_path(&sock)?;
    let mut client =
        LocalRpcClient::connect(&sock, plane).map_err(|e| connect_failure_message(&sock, &e))?;
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let resp_bytes = client
        .call_raw_with_ext(kind, body, ext_bytes)
        .map_err(|e| frame_error_message(kind, e))?;
    serde_json::from_slice(&resp_bytes).map_err(|e| format!("invalid srxd response JSON: {e}"))
}

/// Sends an empty-body RPC request and returns the raw JSON bytes.
#[cfg(unix)]
pub fn rpc_call_empty<Resp: DeserializeOwned>(
    state_dir: &Path,
    plane: SocketPlane,
    kind: u16,
) -> Result<Resp, String> {
    validate_state_dir_for_rpc(state_dir)?;
    let sock = match plane {
        SocketPlane::Admin => state_dir.join("admin.sock"),
        _ => state_dir.join("client.sock"),
    };
    validate_socket_path(&sock)?;
    let mut client =
        LocalRpcClient::connect(&sock, plane).map_err(|e| connect_failure_message(&sock, &e))?;
    let resp_bytes = client
        .call_raw(kind, Vec::new())
        .map_err(proto_error_message)?;
    serde_json::from_slice(&resp_bytes).map_err(|e| format!("invalid srxd response JSON: {e}"))
}

/// Sends an empty-body admin RPC (`shutdown` or `ping`), tolerating a daemon one protocol
/// version older.
///
/// First tries the current protocol. If that fails, retries while accepting a daemon one minor
/// version older (the `N-1` rule), so `srx daemon stop` and `srx daemon status` reach an older
/// `srxd` that an upgrade left resident. A read timeout bounds each attempt so a suspended
/// daemon cannot block the command.
#[cfg(unix)]
pub fn rpc_call_empty_compat<Resp: DeserializeOwned>(
    state_dir: &Path,
    plane: SocketPlane,
    kind: u16,
) -> Result<Resp, String> {
    validate_state_dir_for_rpc(state_dir)?;
    let sock = match plane {
        SocketPlane::Admin => state_dir.join("admin.sock"),
        _ => state_dir.join("client.sock"),
    };
    validate_socket_path(&sock)?;
    let timeout = std::time::Duration::from_secs(3);
    let mut client = match LocalRpcClient::connect_admin(&sock, plane, Some(timeout), false) {
        Ok(c) => c,
        Err(_) => LocalRpcClient::connect_admin(&sock, plane, Some(timeout), true)
            .map_err(|e| connect_failure_message(&sock, &e))?,
    };
    let resp_bytes = client
        .call_raw(kind, Vec::new())
        .map_err(proto_error_message)?;
    serde_json::from_slice(&resp_bytes).map_err(|e| format!("invalid srxd response JSON: {e}"))
}

#[cfg(not(unix))]
pub fn rpc_call<Req: Serialize, Resp: DeserializeOwned>(
    _state_dir: &Path,
    _plane: srx_proto::SocketPlane,
    _kind: u16,
    _req: &Req,
) -> Result<Resp, String> {
    Err("live Windows Named Pipe client lands in Phase 1B".to_owned())
}

#[cfg(not(unix))]
pub fn rpc_call_with_ext<Req: Serialize, Resp: DeserializeOwned>(
    _state_dir: &Path,
    _plane: srx_proto::SocketPlane,
    _kind: u16,
    _req: &Req,
    _ext_bytes: Vec<u8>,
) -> Result<Resp, String> {
    Err("live Windows Named Pipe client lands in Phase 1B".to_owned())
}

#[cfg(not(unix))]
pub fn rpc_call_empty<Resp: DeserializeOwned>(
    _state_dir: &Path,
    _plane: srx_proto::SocketPlane,
    _kind: u16,
) -> Result<Resp, String> {
    Err("live Windows Named Pipe client lands in Phase 1B".to_owned())
}

/// Builds `srxd` spawn arguments, propagating `--safe-mode` when requested.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn build_srxd_spawn_args(
    state_dir: &Path,
    workspace_root: &Path,
    safe_mode: bool,
) -> Vec<std::ffi::OsString> {
    build_srxd_spawn_args_with_egress(state_dir, workspace_root, safe_mode, None)
}

/// Builds `srxd` spawn arguments, propagating `--safe-mode` and optional `--egress <tier>`.
pub(crate) fn build_srxd_spawn_args_with_egress(
    state_dir: &Path,
    workspace_root: &Path,
    safe_mode: bool,
    egress: Option<&str>,
) -> Vec<std::ffi::OsString> {
    let mut args = vec![
        std::ffi::OsString::from("--state-dir"),
        state_dir.as_os_str().to_os_string(),
        std::ffi::OsString::from("--workspace"),
        workspace_root.as_os_str().to_os_string(),
    ];
    if let Some(tier) = egress {
        args.push(std::ffi::OsString::from("--egress"));
        args.push(std::ffi::OsString::from(tier));
    }
    if safe_mode {
        args.push(std::ffi::OsString::from("--safe-mode"));
    }
    args
}

/// Starts `srxd` in the background if `client.sock` is not already reachable.
///
/// Coordinates concurrent launches through `srx_sys::ensure_daemon_ready` (`srxd-boot.lock`),
/// reaps stale sockets when `srxd.lock` is released, and logs scrubbed bootstrap lines to `srxd.log`.
pub fn ensure_daemon_running(state_dir: &Path, workspace_root: &Path) -> Result<PathBuf, String> {
    ensure_daemon_running_with_egress(state_dir, workspace_root, false, None)
}

/// Starts `srxd` in the background with explicit `--safe-mode` propagation.
pub fn ensure_daemon_running_with_options(
    state_dir: &Path,
    workspace_root: &Path,
    safe_mode: bool,
) -> Result<PathBuf, String> {
    ensure_daemon_running_with_egress(state_dir, workspace_root, safe_mode, None)
}

/// Starts `srxd` in the background with explicit `--safe-mode` and optional `--egress` propagation.
pub fn ensure_daemon_running_with_egress(
    state_dir: &Path,
    workspace_root: &Path,
    safe_mode: bool,
    egress: Option<&str>,
) -> Result<PathBuf, String> {
    validate_dir_if_exists(state_dir, "state_dir")?;
    validate_existing_dir(workspace_root, "workspace_root")?;
    let sock = state_dir.join("client.sock");
    let opts = srx_sys::DaemonBootOptions::for_state_dir(state_dir.to_path_buf());
    let log = srx_sys::RotatingPrivateLog::for_state_dir(state_dir);
    let ws = workspace_root.to_path_buf();
    let scrub = |line: &str| {
        use srx_policy::SecretMatcher;
        let matcher = srx_policy::LinearSecretMatcher::new();
        matcher.redact(line).0
    };
    let outcome = srx_sys::ensure_daemon_ready(&opts, probe_daemon_ready, |dir| {
        let log_len_before = srxd_log_len(dir);
        let srxd_bin = find_srxd_binary();
        let mut cmd = Command::new(&srxd_bin);
        cmd.args(build_srxd_spawn_args_with_egress(
            dir, &ws, safe_mode, egress,
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        for key in srx_sandbox_sys::PROVIDER_API_KEY_ENV {
            cmd.env_remove(key);
        }
        match cmd.spawn() {
            Ok(child) => {
                let _ = log.append_line(
                    &format!(
                        "srxd spawned workspace={} bin={}",
                        ws.display(),
                        srxd_bin.display()
                    ),
                    Some(&scrub),
                );
                #[cfg(unix)]
                {
                    watch_srxd_boot(child, dir, opts.startup_timeout, log_len_before)
                }
                #[cfg(not(unix))]
                {
                    let _ = (child, log_len_before);
                    Ok(())
                }
            }
            Err(e) => {
                let msg = format_missing_srxd_error(&srxd_bin, &e);
                let _ = log.append_line(&msg, Some(&scrub));
                Err(srx_sys::SysError::Io(msg))
            }
        }
    })
    .map_err(|e| e.to_string())?;
    if outcome == srx_sys::DaemonBootOutcome::ReapedStaleAndStarted {
        let _ = log.append_line("reaped stale srxd sockets before start", Some(&scrub));
    }
    Ok(sock)
}

fn format_missing_srxd_error(srxd_bin: &Path, err: &std::io::Error) -> String {
    if err.kind() == std::io::ErrorKind::NotFound {
        format!(
            "missing helper binary '{}': {err}. Searched next to the `srx` executable and on `PATH`. Build all required binaries with: cargo build -p srxd --bin srxd -p srx-agent --bin srx-agent -p srx --bin srx",
            srxd_bin.display()
        )
    } else {
        format!("failed to spawn {}: {err}", srxd_bin.display())
    }
}

fn probe_daemon_ready(state_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        let sock = state_dir.join("client.sock");
        validate_socket_path(&sock).is_ok()
            && sock.exists()
            && LocalRpcClient::connect(&sock, SocketPlane::Client)
                .and_then(|mut c| c.call_raw(CMD_PING, Vec::new()))
                .is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        false
    }
}

fn find_srxd_binary() -> PathBuf {
    srx_sys::resolve_helper_bin("srxd")
        .unwrap_or_else(|| PathBuf::from(srx_sys::platform_bin_name("srxd")))
}

/// Returns the current byte length of `state_dir/srxd.log`, or 0 when it is absent.
///
/// The caller records this before a spawn. It then reads only the lines that the new
/// `srxd` run writes, never a stale fault from an earlier run in the same state directory.
fn srxd_log_len(state_dir: &Path) -> u64 {
    std::fs::metadata(state_dir.join("srxd.log"))
        .map(|m| m.len())
        .unwrap_or(0)
}

/// Waits until `srxd` is ready or exits during start.
///
/// A ready daemon returns `Ok`. An early exit returns the real reason from `srxd.log`,
/// so the user does not wait the full timeout. A daemon that hangs returns `Ok` at the
/// deadline, so the caller reports the normal timeout.
#[cfg(unix)]
fn watch_srxd_boot(
    mut child: std::process::Child,
    state_dir: &Path,
    timeout: std::time::Duration,
    log_len_before: u64,
) -> Result<(), srx_sys::SysError> {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + timeout;
    let mut backoff = Duration::from_millis(10);
    loop {
        if probe_daemon_ready(state_dir) {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let log_path = state_dir.join("srxd.log");
            let msg = match read_srxd_log_tail(state_dir, log_len_before) {
                Some(reason) => {
                    format!("srxd exited during start ({status}): {reason}")
                }
                None => format!(
                    "srxd exited during start ({status}); see {}",
                    log_path.display()
                ),
            };
            return Err(srx_sys::SysError::Io(msg));
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        std::thread::sleep(backoff.min(deadline.saturating_duration_since(now)));
        backoff = backoff.saturating_mul(2).min(Duration::from_millis(100));
    }
}

/// Removes a leading `srxd.log` timestamp of exactly the format `YYYY-MM-DDTHH:MM:SSZ` and the
/// one space after it. A line with no such prefix (an older `srxd` wrote it, or the file predates
/// this change) returns unchanged. This keeps the fault match a strict `starts_with`, so a line
/// that only holds the words in the middle never counts as a reason.
#[cfg(unix)]
fn strip_log_timestamp(line: &str) -> &str {
    let bytes = line.as_bytes();
    if bytes.len() < 21 {
        return line;
    }
    let digit = |i: usize| bytes[i].is_ascii_digit();
    let shape = digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && bytes[4] == b'-'
        && digit(5)
        && digit(6)
        && bytes[7] == b'-'
        && digit(8)
        && digit(9)
        && bytes[10] == b'T'
        && digit(11)
        && digit(12)
        && bytes[13] == b':'
        && digit(14)
        && digit(15)
        && bytes[16] == b':'
        && digit(17)
        && digit(18)
        && bytes[19] == b'Z'
        && bytes[20] == b' ';
    if shape { &line[21..] } else { line }
}

/// Reads the newest fault line that the current `srxd` run wrote to `state_dir/srxd.log`.
///
/// Reads only the bytes after `from_offset`, the log length recorded before the spawn, so a
/// stale fault from an earlier run never leaks in. Within that region it returns the newest
/// fault line, even when a non-fault line (such as the parent's `srxd spawned` marker) trails
/// it, because both processes append to the log concurrently and the order is not fixed under
/// load. Returns `None` when the current run wrote no fault line. The read is symlink-safe and
/// bounded.
#[cfg(unix)]
fn read_srxd_log_tail(state_dir: &Path, from_offset: u64) -> Option<String> {
    let path = state_dir.join("srxd.log");
    let bytes = srx_sys::read_regular_file_capped(&path, 5 * 1024 * 1024, "srxd.log").ok()?;
    // A shorter file means that the log was rotated during this start, so all lines are new.
    let start = usize::try_from(from_offset)
        .ok()
        .filter(|offset| *offset <= bytes.len())
        .unwrap_or(0);
    let text = String::from_utf8_lossy(&bytes[start..]);
    text.lines()
        .rev()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(strip_log_timestamp)
        .find(|line| {
            line.starts_with("srxd boot failed: ") || line.starts_with("srxd serve failed: ")
        })
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_srxd_error_names_helper_search_paths_and_build_command() {
        let not_found = std::io::Error::new(std::io::ErrorKind::NotFound, "No such file");
        let msg = format_missing_srxd_error(Path::new("/bin/srxd"), &not_found);
        assert!(msg.contains("srxd"), "{msg}");
        assert!(msg.contains("PATH"), "{msg}");
        assert!(
            msg.contains(
                "cargo build -p srxd --bin srxd -p srx-agent --bin srx-agent -p srx --bin srx"
            ),
            "{msg}"
        );
        let perm = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let perm_msg = format_missing_srxd_error(Path::new("/bin/srxd"), &perm);
        assert!(
            perm_msg.starts_with("failed to spawn /bin/srxd:"),
            "{perm_msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_srxd_log_tail_finds_current_fault_past_stale_and_trailing_lines() {
        let dir = std::env::temp_dir().join(format!("srx-cli-logtail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let log = dir.join("srxd.log");
        let reason = "srxd boot failed: storage fault: file is not a database";

        // Normal order: the parent marker, then the current run's fault line.
        std::fs::write(
            &log,
            format!("srxd spawned workspace=/x bin=/y\n{reason}\n"),
        )
        .unwrap_or_else(|e| panic!("write log: {e}"));
        assert_eq!(read_srxd_log_tail(&dir, 0).as_deref(), Some(reason));

        // Under load the current run writes its fault first and the parent's
        // "srxd spawned" marker trails it. The real reason must still surface.
        std::fs::write(
            &log,
            format!("{reason}\nsrxd spawned workspace=/x bin=/y\n"),
        )
        .unwrap_or_else(|e| panic!("write log: {e}"));
        assert_eq!(read_srxd_log_tail(&dir, 0).as_deref(), Some(reason));

        // A fault from an earlier run (before the recorded offset) stays ignored;
        // the current run wrote only a spawn marker, so there is no current reason.
        let stale = "srxd boot failed: old fault\n";
        std::fs::write(&log, format!("{stale}srxd spawned workspace=/x bin=/y\n"))
            .unwrap_or_else(|e| panic!("write log: {e}"));
        assert_eq!(read_srxd_log_tail(&dir, stale.len() as u64), None);

        // The log was rotated during this start, so the file is shorter than before.
        std::fs::write(&log, format!("{reason}\n")).unwrap_or_else(|e| panic!("write log: {e}"));
        assert_eq!(
            read_srxd_log_tail(&dir, 4 * 1024 * 1024).as_deref(),
            Some(reason)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_srxd_log_tail_handles_timestamped_and_plain_lines() {
        let dir = std::env::temp_dir().join(format!("srx-cli-logts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let log = dir.join("srxd.log");
        let reason = "srxd boot failed: storage fault: file is not a database";

        // A timestamped fault line: the reason comes back without the timestamp, as today.
        std::fs::write(
            &log,
            format!(
                "2027-01-02T03:04:05Z srxd start version=0.0.1 state=<HOME>/.srx\n2027-01-02T03:04:06Z {reason}\n"
            ),
        )
        .unwrap_or_else(|e| panic!("write log: {e}"));
        assert_eq!(read_srxd_log_tail(&dir, 0).as_deref(), Some(reason));

        // A line from an older srxd, with no timestamp, still works.
        std::fs::write(&log, format!("{reason}\n")).unwrap_or_else(|e| panic!("write log: {e}"));
        assert_eq!(read_srxd_log_tail(&dir, 0).as_deref(), Some(reason));

        // A line that only holds the words in the middle is not a reason.
        std::fs::write(
            &log,
            "2027-01-02T03:04:07Z client refused reason=version srxd boot failed: not real\n",
        )
        .unwrap_or_else(|e| panic!("write log: {e}"));
        assert_eq!(read_srxd_log_tail(&dir, 0), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn strip_log_timestamp_only_removes_an_exact_prefix() {
        assert_eq!(
            strip_log_timestamp("2027-01-02T03:04:05Z srxd ready"),
            "srxd ready"
        );
        // No timestamp: unchanged.
        assert_eq!(strip_log_timestamp("srxd ready"), "srxd ready");
        // Wrong shape (missing Z, wrong separators): unchanged.
        assert_eq!(
            strip_log_timestamp("2027-01-02 03:04:05 srxd ready"),
            "2027-01-02 03:04:05 srxd ready"
        );
        assert_eq!(strip_log_timestamp("short"), "short");
    }

    #[test]
    fn validate_cli_dir_rejects_leading_dash_invisibles_and_traversal() {
        assert!(validate_cli_dir(Path::new(""), "state_dir").is_err());
        assert!(validate_cli_dir(Path::new("   "), "state_dir").is_err());
        assert!(validate_cli_dir(Path::new("--evil"), "state_dir").is_err());
        assert!(validate_cli_dir(Path::new("a\u{200B}b"), "state_dir").is_err());
        assert!(validate_cli_dir(Path::new("a\u{E0001}b"), "state_dir").is_err());
        assert!(validate_cli_dir(Path::new("a/../b"), "state_dir").is_err());
        assert!(validate_cli_dir(Path::new("nonexistent-srx-dir"), "state_dir").is_ok());
    }

    #[test]
    fn validate_cli_dir_rejects_canonical_invisible_format_scalars() {
        for ch in ['\u{00AD}', '\u{200B}', '\u{3164}', '\u{FFF9}', '\u{E0001}'] {
            let p = PathBuf::from(format!("/tmp/srx{ch}dir"));
            assert!(
                validate_cli_dir(&p, "--state-dir").is_err(),
                "expected cli dir rejection for U+{:04X}",
                ch as u32
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn daemon_boot_reaps_stale_client_socket_before_spawn() {
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        let dir = std::env::temp_dir().join(format!("srx-cli-boot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let stale = dir.join("client.sock");
        let listener = UnixListener::bind(&stale);
        assert!(listener.is_ok());
        drop(listener);
        assert!(stale.exists());
        let ready = Arc::new(AtomicBool::new(false));
        let rp = Arc::clone(&ready);
        let rs = Arc::clone(&ready);
        let opts = srx_sys::DaemonBootOptions {
            state_dir: dir.clone(),
            startup_timeout: Duration::from_secs(2),
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
        };
        let out = srx_sys::ensure_daemon_ready(
            &opts,
            move |_| rp.load(Ordering::Acquire),
            move |_| {
                assert!(!dir.join("client.sock").exists());
                rs.store(true, Ordering::Release);
                Ok(())
            },
        );
        assert_eq!(
            out.ok(),
            Some(srx_sys::DaemonBootOutcome::ReapedStaleAndStarted)
        );
        let _ = std::fs::remove_dir_all(&opts.state_dir);
    }

    #[test]
    fn build_srxd_spawn_args_propagates_safe_mode() {
        let state = Path::new("/tmp/srx-state");
        let ws = Path::new("/tmp/srx-ws");
        let normal = build_srxd_spawn_args(state, ws, false);
        assert_eq!(
            normal,
            vec![
                std::ffi::OsString::from("--state-dir"),
                std::ffi::OsString::from("/tmp/srx-state"),
                std::ffi::OsString::from("--workspace"),
                std::ffi::OsString::from("/tmp/srx-ws"),
            ]
        );
        let safe = build_srxd_spawn_args(state, ws, true);
        assert_eq!(safe.last().and_then(|s| s.to_str()), Some("--safe-mode"));
    }

    #[test]
    fn build_srxd_spawn_args_with_egress_appends_flag() {
        let state = Path::new("/tmp/srx-state");
        let ws = Path::new("/tmp/srx-ws");
        let args = build_srxd_spawn_args_with_egress(state, ws, true, Some("airgap"));
        assert_eq!(
            args,
            vec![
                std::ffi::OsString::from("--state-dir"),
                std::ffi::OsString::from("/tmp/srx-state"),
                std::ffi::OsString::from("--workspace"),
                std::ffi::OsString::from("/tmp/srx-ws"),
                std::ffi::OsString::from("--egress"),
                std::ffi::OsString::from("airgap"),
                std::ffi::OsString::from("--safe-mode"),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn chat_turn_daemon_drop_frame_error_is_clear() {
        // srxd dying mid-turn closes the socket; read_exact reports UnexpectedEof.
        let err = ProtoError::Io("failed to fill whole buffer".to_owned());
        let msg = frame_error_message(srx_proto::CMD_CHAT_PROMPT, err);
        let low = msg.to_lowercase();
        assert!(
            low.contains("daemon") && low.contains("stopped"),
            "cause missing: {msg}"
        );
        assert!(msg.contains("Check your files"), "next step missing: {msg}");
        assert!(
            !msg.contains("failed to fill whole buffer"),
            "raw io leaked: {msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn chat_turn_server_error_envelope_is_not_remapped() {
        // A real daemon error arrives as a JSON ErrorPayload, not a transport drop.
        let err = ProtoError::Io(r#"{"code":"denied","message":"policy denied"}"#.to_owned());
        let msg = frame_error_message(srx_proto::CMD_CHAT_PROMPT, err);
        assert_eq!(msg, "policy denied");
    }

    #[cfg(unix)]
    #[test]
    fn non_chat_daemon_drop_keeps_raw_io_text() {
        // The clear-message remap is scoped to the chat turn only.
        let err = ProtoError::Io("failed to fill whole buffer".to_owned());
        let msg = frame_error_message(srx_proto::CMD_PING, err);
        assert!(
            msg.contains("failed to fill whole buffer"),
            "non-chat should stay raw: {msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn oversized_chat_prompt_frame_error_is_clear() {
        let err = ProtoError::InlineCapExceeded {
            len: 70_151,
            cap: 65_536,
        };
        let msg = frame_error_message(srx_proto::CMD_CHAT_PROMPT, err);
        assert!(msg.contains("70151"), "size missing: {msg}");
        assert!(msg.contains("65536"), "limit missing: {msg}");
        assert!(
            msg.to_lowercase().contains("too large"),
            "cause missing: {msg}"
        );
        assert!(
            msg.to_lowercase().contains("shorten") || msg.to_lowercase().contains("split"),
            "advice missing: {msg}"
        );
        assert!(!msg.contains("SHM_REF"), "raw wire term leaked: {msg}");
    }

    #[cfg(unix)]
    #[test]
    fn oversized_non_chat_frame_error_is_unchanged() {
        let err = ProtoError::InlineCapExceeded {
            len: 70_151,
            cap: 65_536,
        };
        let msg = frame_error_message(srx_proto::CMD_PING, err);
        assert!(
            msg.contains("SHM_REF"),
            "non-chat error must keep raw text: {msg}"
        );
    }

    #[test]
    fn validate_existing_dir_rejects_missing_and_file() {
        let base = std::env::temp_dir().join(format!("srx-ws-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let missing = base.join("missing");
        assert!(validate_existing_dir(&missing, "workspace_root").is_err());
        let _ = std::fs::create_dir_all(&base);
        assert!(validate_existing_dir(&base, "workspace_root").is_ok());
        let file = base.join("not-a-dir");
        let _ = std::fs::write(&file, b"x");
        assert!(validate_existing_dir(&file, "workspace_root").is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn connect_failure_message_present_socket_hints_stop() {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("srx-connhint-p-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let sock = dir.join("client.sock");
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));
        let msg = connect_failure_message(&sock, "failed to fill whole buffer");
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            msg.contains("srx daemon stop"),
            "present socket must hint stop: {msg}"
        );
        assert!(
            msg.contains("did not answer"),
            "present socket must explain: {msg}"
        );
        assert!(
            msg.contains("srxd.lock"),
            "present socket must name the lock: {msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn connect_failure_message_absent_socket_hints_start() {
        let dir = std::env::temp_dir().join(format!("srx-connhint-a-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sock = dir.join("client.sock");
        let msg = connect_failure_message(&sock, "stat: No such file or directory");
        assert!(
            msg.contains("run `srx daemon start`"),
            "absent socket must hint start: {msg}"
        );
        assert!(
            !msg.contains("srx daemon stop"),
            "absent socket must not hint stop: {msg}"
        );
    }
}
