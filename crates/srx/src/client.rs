//! Live Unix-socket RPC client helpers and automatic `srxd` startup for `srx`.

use serde::Serialize;
use serde::de::DeserializeOwned;
#[cfg(unix)]
use srx_proto::{CMD_PING, ErrorPayload, LocalRpcClient, ProtoError, SocketPlane};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

const fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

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
        message: format!(
            "cannot connect to srxd at {} ({e}); run `srx daemon start`",
            sock.display()
        ),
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
    let mut client = LocalRpcClient::connect(&sock, plane).map_err(|e| RpcClientError {
        code: None,
        message: format!(
            "cannot connect to srxd at {} ({e}); run `srx daemon start`",
            sock.display()
        ),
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
        message: format!(
            "cannot connect to srxd at {} ({e}); run `srx daemon start`",
            sock.display()
        ),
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
    validate_state_dir_for_rpc(state_dir)?;
    let sock = match plane {
        SocketPlane::Admin => state_dir.join("admin.sock"),
        _ => state_dir.join("client.sock"),
    };
    validate_socket_path(&sock)?;
    let mut client = LocalRpcClient::connect(&sock, plane).map_err(|e| {
        format!(
            "cannot connect to srxd at {} ({e}); run `srx daemon start`",
            sock.display()
        )
    })?;
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let resp_bytes = client.call_raw(kind, body).map_err(|e| e.to_string())?;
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
    let mut client = LocalRpcClient::connect(&sock, plane).map_err(|e| {
        format!(
            "cannot connect to srxd at {} ({e}); run `srx daemon start`",
            sock.display()
        )
    })?;
    let resp_bytes = client
        .call_raw(kind, Vec::new())
        .map_err(|e| e.to_string())?;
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
pub fn rpc_call_empty<Resp: DeserializeOwned>(
    _state_dir: &Path,
    _plane: srx_proto::SocketPlane,
    _kind: u16,
) -> Result<Resp, String> {
    Err("live Windows Named Pipe client lands in Phase 1B".to_owned())
}

/// Starts `srxd` in the background if `client.sock` is not already reachable.
pub fn ensure_daemon_running(state_dir: &Path, workspace_root: &Path) -> Result<PathBuf, String> {
    validate_dir_if_exists(state_dir, "state_dir")?;
    validate_dir_if_exists(workspace_root, "workspace_root")?;
    let sock = state_dir.join("client.sock");
    #[cfg(unix)]
    if sock.exists()
        && LocalRpcClient::connect(&sock, SocketPlane::Client)
            .and_then(|mut c| c.call_raw(CMD_PING, Vec::new()))
            .is_ok()
    {
        return Ok(sock);
    }

    let srxd_bin = find_srxd_binary();
    #[cfg(unix)]
    let created = !state_dir.exists();
    std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    if created {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot chmod state_dir '{}': {e}", state_dir.display()))?;
    }
    let _child = Command::new(&srxd_bin)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--workspace")
        .arg(workspace_root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", srxd_bin.display()))?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        #[cfg(unix)]
        if sock.exists()
            && LocalRpcClient::connect(&sock, SocketPlane::Client)
                .and_then(|mut c| c.call_raw(CMD_PING, Vec::new()))
                .is_ok()
        {
            return Ok(sock);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(format!(
        "srxd did not become ready at {} within 3 s",
        sock.display()
    ))
}

fn find_srxd_binary() -> PathBuf {
    srx_sys::resolve_helper_bin("srxd")
        .unwrap_or_else(|| PathBuf::from(srx_sys::platform_bin_name("srxd")))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
