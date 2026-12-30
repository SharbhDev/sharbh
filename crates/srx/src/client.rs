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
    let mut client = LocalRpcClient::connect(&sock, plane).map_err(|e| {
        format!(
            "cannot connect to srxd at {} ({e}); run `srx daemon start`",
            sock.display()
        )
    })?;
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let resp_bytes = client
        .call_raw_with_ext(kind, body, ext_bytes)
        .map_err(proto_error_message)?;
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
pub(crate) fn build_srxd_spawn_args(
    state_dir: &Path,
    workspace_root: &Path,
    safe_mode: bool,
) -> Vec<std::ffi::OsString> {
    let mut args = vec![
        std::ffi::OsString::from("--state-dir"),
        state_dir.as_os_str().to_os_string(),
        std::ffi::OsString::from("--workspace"),
        workspace_root.as_os_str().to_os_string(),
    ];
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
    ensure_daemon_running_with_options(state_dir, workspace_root, false)
}

/// Starts `srxd` in the background with explicit `--safe-mode` propagation.
pub fn ensure_daemon_running_with_options(
    state_dir: &Path,
    workspace_root: &Path,
    safe_mode: bool,
) -> Result<PathBuf, String> {
    validate_dir_if_exists(state_dir, "state_dir")?;
    validate_dir_if_exists(workspace_root, "workspace_root")?;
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
        let srxd_bin = find_srxd_binary();
        let mut cmd = Command::new(&srxd_bin);
        cmd.args(build_srxd_spawn_args(dir, &ws, safe_mode))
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
                    watch_srxd_boot(child, dir, opts.startup_timeout)
                }
                #[cfg(not(unix))]
                {
                    let _ = child;
                    Ok(())
                }
            }
            Err(e) => {
                let msg = format!("failed to spawn {}: {e}", srxd_bin.display());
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
            let msg = match read_srxd_log_tail(state_dir) {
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

/// Reads the newest fault line that `srxd` wrote to `state_dir/srxd.log`.
///
/// Returns `None` when the newest line is not a `srxd` fault, for example when
/// `srxd` stopped before it wrote one. The read is symlink-safe and bounded.
#[cfg(unix)]
fn read_srxd_log_tail(state_dir: &Path) -> Option<String> {
    let path = state_dir.join("srxd.log");
    let bytes = srx_sys::read_regular_file_capped(&path, 5 * 1024 * 1024, "srxd.log").ok()?;
    let text = String::from_utf8_lossy(&bytes);
    text.lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .filter(|line| {
            line.starts_with("srxd boot failed: ") || line.starts_with("srxd serve failed: ")
        })
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn read_srxd_log_tail_returns_newest_nonempty_line() {
        let dir = std::env::temp_dir().join(format!("srx-cli-logtail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(
            dir.join("srxd.log"),
            "srxd spawned workspace=/x bin=/y\nsrxd boot failed: storage fault: file is not a database\n\n",
        )
        .unwrap_or_else(|e| panic!("write log: {e}"));
        let tail = read_srxd_log_tail(&dir);
        assert_eq!(
            tail.as_deref(),
            Some("srxd boot failed: storage fault: file is not a database")
        );
        // A line that is not a fault gives no reason, even after an old fault.
        std::fs::write(
            dir.join("srxd.log"),
            "srxd boot failed: old fault\nsrxd spawned workspace=/x bin=/y\n",
        )
        .unwrap_or_else(|e| panic!("write log: {e}"));
        assert_eq!(read_srxd_log_tail(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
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
}
