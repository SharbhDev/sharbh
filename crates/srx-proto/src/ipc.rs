//! Local IPC transport traits and platform adapters (`std` feature).

#[cfg(any(unix, windows))]
use crate::unicode::is_invisible_format;
use crate::{PeerEvidence, ProtoError};

/// Owned OS IPC handle passed via ancillary messages.
#[cfg(unix)]
pub type OwnedIpcHandle = std::os::fd::OwnedFd;
/// Owned OS IPC handle passed via handle duplication.
#[cfg(windows)]
pub type OwnedIpcHandle = std::os::windows::io::OwnedHandle;
/// Placeholder IPC handle for targets without Unix/Windows OS handles (e.g. `wasm32`).
#[cfg(not(any(unix, windows)))]
#[derive(Debug)]
pub struct OwnedIpcHandle(());

/// Safely validates and adopts an inherited anonymous worker socket or pipe handle.
///
/// Allows `#![forbid(unsafe_code)]` worker binaries (such as `srx-wasm`) to adopt
/// `--worker-fd` without linking `unsafe` code directly.
pub fn adopt_inherited_worker_fd(raw_fd: u64) -> Result<OwnedIpcHandle, ProtoError> {
    #[cfg(unix)]
    {
        srx_proto_sys::adopt_inherited_worker_fd(raw_fd).map_err(map_sys_err)
    }
    #[cfg(windows)]
    {
        srx_proto_sys::adopt_inherited_worker_handle(raw_fd)
            .map_err(|e| ProtoError::Io(e.to_string()))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = raw_fd;
        Err(ProtoError::Io(
            "inherited worker handles are unsupported on this target".to_owned(),
        ))
    }
}

/// Local IPC transport trait implemented by Unix UDS and Windows Named Pipes.
pub trait LocalIpcTransport: Send + Sync {
    type Stream;

    /// Queries OS peer credentials and returns structured evidence.
    fn query_peer_evidence(&self, stream: &Self::Stream) -> Result<PeerEvidence, ProtoError>;

    /// Sends one framed payload and optional ancillary handles.
    fn send_frame(
        &self,
        stream: &Self::Stream,
        frame: &[u8],
        handles: &[OwnedIpcHandle],
    ) -> Result<(), ProtoError>;

    /// Receives one framed payload and any ancillary handles within `cap`.
    fn recv_frame(
        &self,
        stream: &Self::Stream,
        cap: usize,
    ) -> Result<(Vec<u8>, Vec<OwnedIpcHandle>), ProtoError>;
}

#[cfg(unix)]
fn map_sys_err(err: srx_proto_sys::SysIpcError) -> ProtoError {
    match err {
        srx_proto_sys::SysIpcError::TooManyFds { count, limit } => {
            ProtoError::TooManyFds { count, limit }
        }
        other => ProtoError::Io(other.to_string()),
    }
}

/// Unix domain socket transport backed by `srx-proto-sys`.
#[cfg(unix)]
#[derive(Debug, Default, Clone, Copy)]
pub struct UnixUdsTransport;

#[cfg(unix)]
impl UnixUdsTransport {
    /// Verifies that a socket parent directory is not a symlink and uses owner-only permissions.
    pub fn verify_private_dir(
        dir: &std::path::Path,
    ) -> Result<crate::SocketOwnershipProbe, ProtoError> {
        match srx_proto_sys::verify_private_socket_dir(dir).map_err(map_sys_err)? {
            srx_proto_sys::OsSocketProbe::UnixDir { dev, ino } => {
                Ok(crate::SocketOwnershipProbe::UnixDir { dev, ino })
            }
            srx_proto_sys::OsSocketProbe::WindowsPipe {
                instance_id,
                owner_sid_sha256,
            } => Ok(crate::SocketOwnershipProbe::WindowsPipe {
                instance_id,
                owner_sid_sha256,
            }),
        }
    }
}

#[cfg(unix)]
impl LocalIpcTransport for UnixUdsTransport {
    type Stream = std::os::unix::net::UnixStream;

    fn query_peer_evidence(&self, stream: &Self::Stream) -> Result<PeerEvidence, ProtoError> {
        match srx_proto_sys::query_unix_peer_cred(stream).map_err(map_sys_err)? {
            srx_proto_sys::OsPeerCred::Linux { pid, uid, gid } => {
                Ok(PeerEvidence::Linux { pid, uid, gid })
            }
            srx_proto_sys::OsPeerCred::MacOs {
                pid,
                uid,
                gid,
                audit_token,
            } => Ok(PeerEvidence::MacOs {
                pid,
                uid,
                gid,
                audit_token,
            }),
            srx_proto_sys::OsPeerCred::Windows { pid, user_sid } => {
                Ok(PeerEvidence::Windows { pid, user_sid })
            }
        }
    }

    fn send_frame(
        &self,
        stream: &Self::Stream,
        frame: &[u8],
        handles: &[OwnedIpcHandle],
    ) -> Result<(), ProtoError> {
        use std::os::fd::AsFd;
        let max_cap = crate::MAX_FRAME_BYTES + crate::FRAME_HEADER_LEN;
        if frame.is_empty() || frame.len() > max_cap {
            return Err(ProtoError::FrameTooLarge {
                len: frame.len(),
                cap: max_cap,
            });
        }
        if handles.len() > srx_proto_sys::MAX_ANCILLARY_FDS {
            return Err(ProtoError::TooManyFds {
                count: handles.len(),
                limit: srx_proto_sys::MAX_ANCILLARY_FDS,
            });
        }
        let borrowed: Vec<_> = handles.iter().map(AsFd::as_fd).collect();
        srx_proto_sys::send_with_fds(stream, frame, &borrowed).map_err(map_sys_err)
    }

    fn recv_frame(
        &self,
        stream: &Self::Stream,
        cap: usize,
    ) -> Result<(Vec<u8>, Vec<OwnedIpcHandle>), ProtoError> {
        let max_cap = crate::MAX_FRAME_BYTES + crate::FRAME_HEADER_LEN;
        if cap == 0 || cap > max_cap {
            return Err(ProtoError::FrameTooLarge {
                len: cap,
                cap: max_cap,
            });
        }
        let mut buf = vec![0u8; cap];
        let (len, fds) = srx_proto_sys::recv_with_fds(stream, &mut buf).map_err(map_sys_err)?;
        buf.truncate(len);
        Ok((buf, fds))
    }
}

/// Windows Named Pipe transport backed by `srx-proto-sys`.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsPipeTransport;

#[cfg(windows)]
impl LocalIpcTransport for WindowsPipeTransport {
    type Stream = std::os::windows::io::OwnedHandle;

    fn query_peer_evidence(&self, stream: &Self::Stream) -> Result<PeerEvidence, ProtoError> {
        use std::os::windows::io::AsHandle;
        match srx_proto_sys::query_windows_pipe_peer(stream.as_handle())
            .map_err(|e| ProtoError::Io(e.to_string()))?
        {
            srx_proto_sys::OsPeerCred::Windows { pid, user_sid } => {
                Ok(PeerEvidence::Windows { pid, user_sid })
            }
            _ => Err(ProtoError::PeerAuthFailed {
                reason: "unexpected peer evidence variant",
            }),
        }
    }

    fn send_frame(
        &self,
        stream: &Self::Stream,
        frame: &[u8],
        handles: &[OwnedIpcHandle],
    ) -> Result<(), ProtoError> {
        use std::os::windows::io::AsHandle;
        let max_cap = crate::MAX_FRAME_BYTES + crate::FRAME_HEADER_LEN;
        if frame.is_empty() || frame.len() > max_cap {
            return Err(ProtoError::FrameTooLarge {
                len: frame.len(),
                cap: max_cap,
            });
        }
        if !handles.is_empty() {
            return Err(ProtoError::Io(
                "windows named pipes do not pass ancillary handles".to_owned(),
            ));
        }
        srx_proto_sys::send_windows_pipe_frame(stream.as_handle(), frame)
            .map_err(|e| ProtoError::Io(e.to_string()))
    }

    fn recv_frame(
        &self,
        stream: &Self::Stream,
        cap: usize,
    ) -> Result<(Vec<u8>, Vec<OwnedIpcHandle>), ProtoError> {
        use std::os::windows::io::AsHandle;
        let max_cap = crate::MAX_FRAME_BYTES + crate::FRAME_HEADER_LEN;
        if cap == 0 || cap > max_cap {
            return Err(ProtoError::FrameTooLarge {
                len: cap,
                cap: max_cap,
            });
        }
        let buf = srx_proto_sys::recv_windows_pipe_frame(stream.as_handle(), cap)
            .map_err(|e| ProtoError::Io(e.to_string()))?;
        Ok((buf, Vec::new()))
    }
}

/// Fail-closed sentence when a client finds only the old hashed Windows pipe name.
pub const WINDOWS_PIPE_NAMES_CHANGED: &str = "Windows pipe names changed. Restart srxd.";

/// Fail-closed sentence when no durable home directory exists.
pub const NO_DURABLE_STATE_DIR: &str =
    "No durable state directory. Set HOME or LOCALAPPDATA, then run srx.";

/// Returns the default `srxd` state directory.
pub fn default_daemon_state_dir() -> Result<std::path::PathBuf, String> {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(std::path::PathBuf::from(local).join(r"srx\daemon"));
        }
        return Err(NO_DURABLE_STATE_DIR.to_owned());
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return Ok(std::path::PathBuf::from(xdg).join("srx/daemon"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(std::path::PathBuf::from(home).join(".local/state/srx/daemon"));
        }
        Err(NO_DURABLE_STATE_DIR.to_owned())
    }
}

/// Returns the local IPC endpoint for `plane`.
pub fn ipc_endpoint(state_dir: &std::path::Path, plane: crate::SocketPlane) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        let name = match plane {
            crate::SocketPlane::Client => "client.sock",
            crate::SocketPlane::Worker => "worker.sock",
            crate::SocketPlane::Admin => "admin.sock",
        };
        state_dir.join(name)
    }
    #[cfg(windows)]
    {
        let _ = state_dir;
        let name = match plane {
            crate::SocketPlane::Client => r"\\.\pipe\srx-client",
            crate::SocketPlane::Worker => r"\\.\pipe\srx-worker",
            crate::SocketPlane::Admin => r"\\.\pipe\srx-admin",
        };
        std::path::PathBuf::from(name)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = plane;
        state_dir.join("client.sock")
    }
}

/// Returns the pre-workday hashed Windows pipe name for `plane`.
#[cfg(windows)]
pub fn legacy_windows_pipe_name(state_dir: &std::path::Path, plane: crate::SocketPlane) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(state_dir.to_string_lossy().as_bytes());
    let suffix = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    );
    let lane = match plane {
        crate::SocketPlane::Client => "client",
        crate::SocketPlane::Worker => "worker",
        crate::SocketPlane::Admin => "admin",
    };
    format!(r"\\.\pipe\srxd-{suffix}-{lane}")
}

/// Verifies that an open Windows handle is owned by `SYSTEM` or `BUILTIN\Administrators`
/// and grants no write, delete, or ACL-modification rights to non-admin principals.
#[cfg(windows)]
pub fn verify_windows_admin_owned_handle(
    handle: std::os::windows::io::BorrowedHandle<'_>,
) -> Result<(), ProtoError> {
    srx_proto_sys::verify_windows_admin_owned_handle(handle)
        .map_err(|e| ProtoError::Io(e.to_string()))
}

/// Wire kind tag for [`crate::ClientHello`] handshake frames.
pub const KIND_CLIENT_HELLO: u16 = 0x0001;
/// Wire kind tag for [`crate::ServerHello`] handshake frames.
pub const KIND_SERVER_HELLO: u16 = 0x0002;
/// Wire kind tag for [`crate::Ready`] handshake frames.
pub const KIND_READY: u16 = 0x0003;

/// Writes one length-prefixed framed [`crate::RpcEnvelope`] to a synchronous stream.
pub fn write_wire_frame<W: std::io::Write>(
    writer: &mut W,
    plane: crate::SocketPlane,
    flags: crate::FrameFlags,
    seq_id: u64,
    envelope: &crate::RpcEnvelope,
    handshake: bool,
) -> Result<(), ProtoError> {
    let encoded = crate::encode_frame(plane, flags, seq_id, envelope, handshake)?;
    let len = u32::try_from(encoded.len()).map_err(|_| ProtoError::FrameTooLarge {
        len: encoded.len(),
        cap: crate::MAX_FRAME_BYTES,
    })?;
    writer
        .write_all(&len.to_le_bytes())
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    writer
        .write_all(&encoded)
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    writer.flush().map_err(|e| ProtoError::Io(e.to_string()))?;
    Ok(())
}

/// Reads one length-prefixed framed [`crate::RpcEnvelope`] from a synchronous stream.
pub fn read_wire_frame<R: std::io::Read>(
    reader: &mut R,
    handshake: bool,
    seq: &mut crate::StreamSeqTracker,
) -> Result<(crate::FrameHeader, crate::RpcEnvelope), ProtoError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    let total_len = u32::from_le_bytes(len_buf) as usize;
    let cap = if handshake {
        crate::MAX_HANDSHAKE_FRAME_BYTES + crate::FRAME_HEADER_LEN
    } else {
        crate::MAX_FRAME_BYTES + crate::FRAME_HEADER_LEN
    };
    if total_len < crate::FRAME_HEADER_LEN {
        return Err(ProtoError::TruncatedFrame {
            needed: crate::FRAME_HEADER_LEN,
            available: total_len,
        });
    }
    if total_len > cap {
        return Err(ProtoError::FrameTooLarge {
            len: total_len,
            cap,
        });
    }
    let mut hdr_buf = [0u8; crate::FRAME_HEADER_LEN];
    reader
        .read_exact(&mut hdr_buf)
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    let hdr = crate::decode_frame_header(&hdr_buf, handshake)?;
    let expected_total = crate::FRAME_HEADER_LEN
        .checked_add(hdr.payload_len as usize)
        .ok_or(ProtoError::FrameTooLarge {
            len: total_len,
            cap,
        })?;
    if total_len != expected_total {
        return Err(ProtoError::Codec("wire frame length mismatch".into()));
    }
    let mut payload = vec![0u8; hdr.payload_len as usize];
    reader
        .read_exact(&mut payload)
        .map_err(|e| ProtoError::Io(e.to_string()))?;
    crate::codec::decode_frame_body(hdr, &payload, seq)
}

/// Synchronous zero-`tokio` local RPC client for `srx`, `srx-tui`, and tests.
#[cfg(unix)]
type LocalRpcStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type LocalRpcStream = std::fs::File;

#[cfg(any(unix, windows))]
pub struct LocalRpcClient {
    stream: LocalRpcStream,
    plane: crate::SocketPlane,
    send_seq: u64,
    recv_seq: crate::StreamSeqTracker,
    pub negotiated: crate::ProtoVersion,
    session_caps: u64,
    negotiated_ext_caps: Vec<String>,
}

#[cfg(any(unix, windows))]
fn fresh_client_nonce() -> [u8; 32] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static CONN_COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = CONN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = blake3::Hasher::new();
    let mut os_rand = [0u8; 32];
    #[cfg(unix)]
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut os_rand).is_ok() {
            hasher.update(&os_rand);
        }
    }
    for i in 0..4u64 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(i);
        h.write_u64(seq);
        h.write_u32(std::process::id());
        h.write_u128(nanos);
        hasher.update(&h.finish().to_le_bytes());
    }
    let mut nonce = *hasher.finalize().as_bytes();
    if nonce == [0u8; 32] {
        nonce[0] = 1;
    }
    nonce
}

#[cfg(any(unix, windows))]
const MAX_IPC_ERROR_DETAIL_BYTES: usize = 512;

#[cfg(any(unix, windows))]
fn validate_ipc_socket_path(socket_path: &std::path::Path) -> Result<(), ProtoError> {
    use std::path::Component;

    if socket_path.as_os_str().is_empty() {
        return Err(ProtoError::PeerAuthFailed {
            reason: "socket path cannot be empty",
        });
    }
    let lossy = socket_path.to_string_lossy();
    if lossy != lossy.trim()
        || lossy
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(ProtoError::PeerAuthFailed {
            reason: "socket path contains control, invisible, or padded whitespace",
        });
    }
    if socket_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ProtoError::PeerAuthFailed {
            reason: "socket path must not contain parent traversal",
        });
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn sanitize_ipc_error(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut clean = String::with_capacity(text.len().min(MAX_IPC_ERROR_DETAIL_BYTES));
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch.is_control() || is_invisible_format(ch) {
            continue;
        }
        if clean.len().saturating_add(ch.len_utf8()) > MAX_IPC_ERROR_DETAIL_BYTES {
            clean.push_str("...");
            break;
        }
        clean.push(ch);
    }
    clean
}

#[cfg(any(unix, windows))]
/// Returns whether a daemon-negotiated protocol version is acceptable to the client.
///
/// The current version always passes. With `allow_older_n1`, a version exactly one minor older
/// on the same major also passes (the `N-1` rule in `specs/proto.md`), so the admin `shutdown`
/// and `ping` commands can reach a daemon that an upgrade left one version behind.
fn negotiated_is_acceptable(negotiated: crate::ProtoVersion, allow_older_n1: bool) -> bool {
    if negotiated == crate::ProtoVersion::CURRENT {
        return true;
    }
    allow_older_n1
        && negotiated.major == crate::ProtoVersion::CURRENT.major
        && negotiated.minor.checked_add(1) == Some(crate::ProtoVersion::CURRENT.minor)
}

#[cfg(any(unix, windows))]
impl LocalRpcClient {
    /// Connects to `socket_path` with default client capabilities (`0`).
    pub fn connect(
        socket_path: &std::path::Path,
        plane: crate::SocketPlane,
    ) -> Result<Self, ProtoError> {
        Self::connect_with_caps(socket_path, plane, 0)
    }

    /// Connects to `socket_path` with explicit `client_caps` and completes the framed handshake.
    pub fn connect_with_caps(
        socket_path: &std::path::Path,
        plane: crate::SocketPlane,
        client_caps: u64,
    ) -> Result<Self, ProtoError> {
        Self::connect_with_ext_caps(socket_path, plane, client_caps, &[])
    }

    /// Connects to `socket_path` with explicit `client_caps` and `EXT_TAG_CAP_EXT_V2` tokens.
    pub fn connect_with_ext_caps(
        socket_path: &std::path::Path,
        plane: crate::SocketPlane,
        client_caps: u64,
        ext_caps: &[&str],
    ) -> Result<Self, ProtoError> {
        Self::connect_inner(socket_path, plane, client_caps, ext_caps, None, false)
    }

    /// Connects for the admin `shutdown` and `ping` commands, accepting a daemon up to one
    /// minor protocol version older (the `N-1` rule in `specs/proto.md`). Only the accepted
    /// protocol version widens; the peer-credential and nonce checks stay unchanged. A
    /// `read_timeout` bounds the handshake so a suspended daemon cannot block the caller.
    pub fn connect_admin(
        socket_path: &std::path::Path,
        plane: crate::SocketPlane,
        read_timeout: Option<std::time::Duration>,
        allow_older_n1: bool,
    ) -> Result<Self, ProtoError> {
        Self::connect_inner(socket_path, plane, 0, &[], read_timeout, allow_older_n1)
    }

    fn connect_inner(
        socket_path: &std::path::Path,
        plane: crate::SocketPlane,
        client_caps: u64,
        ext_caps: &[&str],
        read_timeout: Option<std::time::Duration>,
        allow_older_n1: bool,
    ) -> Result<Self, ProtoError> {
        validate_ipc_socket_path(socket_path)?;
        #[cfg(unix)]
        let mut stream = {
            use std::os::unix::fs::FileTypeExt;
            if let Some(parent) = socket_path.parent()
                && !parent.as_os_str().is_empty()
            {
                let parent_meta = std::fs::symlink_metadata(parent)
                    .map_err(|e| ProtoError::Io(format!("stat {}: {e}", parent.display())))?;
                if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
                    return Err(ProtoError::PeerAuthFailed {
                        reason: "socket parent directory must be a non-symlink directory",
                    });
                }
            }
            let meta = std::fs::symlink_metadata(socket_path)
                .map_err(|e| ProtoError::Io(format!("stat {}: {e}", socket_path.display())))?;
            if meta.file_type().is_symlink() {
                return Err(ProtoError::PeerAuthFailed {
                    reason: "socket path must not be a symlink",
                });
            }
            if !meta.file_type().is_socket() {
                return Err(ProtoError::PeerAuthFailed {
                    reason: "socket path is not a unix socket",
                });
            }
            std::os::unix::net::UnixStream::connect(socket_path)
                .map_err(|e| ProtoError::Io(format!("connect {}: {e}", socket_path.display())))?
        };
        #[cfg(windows)]
        let mut stream = {
            use std::fs::OpenOptions;
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(socket_path)
                .map_err(|e| ProtoError::Io(format!("connect {}: {e}", socket_path.display())))?
        };
        #[cfg(unix)]
        if let Some(timeout) = read_timeout {
            stream
                .set_read_timeout(Some(timeout))
                .map_err(|e| ProtoError::Io(format!("set read timeout: {e}")))?;
        }
        #[cfg(not(unix))]
        let _ = read_timeout;
        let hello_min = if allow_older_n1 {
            crate::ProtoVersion {
                major: crate::ProtoVersion::CURRENT.major,
                minor: crate::ProtoVersion::CURRENT.minor.saturating_sub(1),
            }
        } else {
            crate::ProtoVersion::CURRENT
        };
        let hello = crate::ClientHello {
            min_ver: hello_min,
            max_ver: crate::ProtoVersion::CURRENT,
            plane,
            client_nonce: fresh_client_nonce(),
            client_caps,
            auth: crate::HandshakeAuth::OsPeerCredOnly,
        };
        let hello_bytes =
            postcard::to_allocvec(&hello).map_err(|e| ProtoError::Codec(e.to_string()))?;
        let hello_ext_bytes = if ext_caps.is_empty() {
            Vec::new()
        } else {
            let value = crate::encode_cap_ext_v2(ext_caps)?;
            crate::encode_ext_tlv(&[crate::ExtTlvEntry {
                tag: crate::EXT_TAG_CAP_EXT_V2,
                flags: 0,
                value,
            }])?
        };
        let env = crate::RpcEnvelope {
            proto_version: crate::ProtoVersion::CURRENT,
            kind: KIND_CLIENT_HELLO,
            body_bytes: hello_bytes,
            ext_bytes: hello_ext_bytes,
        };
        write_wire_frame(
            &mut stream,
            plane,
            crate::FrameFlags::empty(),
            0,
            &env,
            true,
        )?;

        let mut recv_seq = crate::StreamSeqTracker::new();
        let (hdr, resp_env) = read_wire_frame(&mut stream, true, &mut recv_seq)?;
        if hdr.plane != plane {
            return Err(ProtoError::PeerAuthFailed {
                reason: "server hello plane mismatch",
            });
        }
        if hdr.flags.contains(crate::FrameFlags::ERROR) {
            return Err(ProtoError::PeerAuthFailed {
                reason: "server rejected handshake",
            });
        }
        if resp_env.kind != KIND_SERVER_HELLO {
            return Err(ProtoError::PeerAuthFailed {
                reason: "expected ServerHello frame",
            });
        }
        let (server_hello, remainder): (crate::ServerHello, &[u8]) =
            postcard::take_from_bytes(&resp_env.body_bytes)
                .map_err(|e| ProtoError::Codec(e.to_string()))?;
        if !remainder.is_empty() {
            return Err(ProtoError::Codec("trailing bytes in ServerHello".into()));
        }
        if !negotiated_is_acceptable(server_hello.negotiated, allow_older_n1) {
            return Err(ProtoError::VersionMismatch {
                peer: server_hello.negotiated,
                local: crate::ProtoVersion::CURRENT,
            });
        }
        if server_hello.requires_reconnect_mac {
            return Err(ProtoError::PeerAuthFailed {
                reason: "server requires reconnect mac",
            });
        }
        if server_hello.daemon_nonce == [0u8; 32] || server_hello.daemon_nonce == hello.client_nonce
        {
            return Err(ProtoError::PeerAuthFailed {
                reason: "daemon returned zero or reflected nonce",
            });
        }
        let negotiated_ext_caps = if resp_env.ext_bytes.is_empty() {
            Vec::new()
        } else {
            let entries = crate::decode_ext_tlv(&resp_env.ext_bytes, &[crate::EXT_TAG_CAP_EXT_V2])?;
            if let Some(entry) = entries.iter().find(|e| e.tag == crate::EXT_TAG_CAP_EXT_V2) {
                crate::decode_cap_ext_v2(&entry.value)?
            } else {
                Vec::new()
            }
        };

        let ready = crate::Ready {
            negotiated: server_hello.negotiated,
            reconnect_mac: None,
        };
        let ready_bytes =
            postcard::to_allocvec(&ready).map_err(|e| ProtoError::Codec(e.to_string()))?;
        let ready_env = crate::RpcEnvelope {
            proto_version: server_hello.negotiated,
            kind: KIND_READY,
            body_bytes: ready_bytes,
            ext_bytes: Vec::new(),
        };
        write_wire_frame(
            &mut stream,
            plane,
            crate::FrameFlags::empty(),
            1,
            &ready_env,
            true,
        )?;

        Ok(Self {
            stream,
            plane,
            send_seq: 2,
            recv_seq,
            negotiated: server_hello.negotiated,
            session_caps: server_hello.session_caps,
            negotiated_ext_caps,
        })
    }

    /// Returns the `EXT_TAG_CAP_EXT_V2` tokens negotiated during handshake.
    pub fn negotiated_ext_caps(&self) -> &[String] {
        &self.negotiated_ext_caps
    }

    /// Returns `true` when `token` was negotiated inside `EXT_TAG_CAP_EXT_V2`.
    pub fn has_ext_cap(&self, token: &str) -> bool {
        self.negotiated_ext_caps.iter().any(|tok| tok == token)
    }

    /// Returns the capability bitmask negotiated with the daemon in `ServerHello`.
    pub const fn negotiated_caps(&self) -> u64 {
        self.session_caps
    }

    /// Sends one raw RPC command and returns the response payload bytes.
    pub fn call_raw(&mut self, kind: u16, body_bytes: Vec<u8>) -> Result<Vec<u8>, ProtoError> {
        self.call_raw_with_ext(kind, body_bytes, Vec::new())
    }

    /// Sends one raw RPC command with optional extension TLV bytes and returns the response payload.
    pub fn call_raw_with_ext(
        &mut self,
        kind: u16,
        body_bytes: Vec<u8>,
        ext_bytes: Vec<u8>,
    ) -> Result<Vec<u8>, ProtoError> {
        Ok(self
            .call_raw_envelope(kind, body_bytes, ext_bytes)?
            .body_bytes)
    }

    /// Sends one raw RPC command with optional extension TLV bytes and returns the full response envelope.
    pub fn call_raw_envelope(
        &mut self,
        kind: u16,
        body_bytes: Vec<u8>,
        ext_bytes: Vec<u8>,
    ) -> Result<crate::RpcEnvelope, ProtoError> {
        let env = crate::RpcEnvelope {
            proto_version: self.negotiated,
            kind,
            body_bytes,
            ext_bytes,
        };
        let seq = self.send_seq;
        let next_seq = self
            .send_seq
            .checked_add(1)
            .ok_or(ProtoError::SequenceViolation {
                expected: self.send_seq,
                actual: self.send_seq,
            })?;
        write_wire_frame(
            &mut self.stream,
            self.plane,
            crate::FrameFlags::empty(),
            seq,
            &env,
            false,
        )?;
        self.send_seq = next_seq;
        let (hdr, resp) = read_wire_frame(&mut self.stream, false, &mut self.recv_seq)?;
        if hdr.plane != self.plane {
            return Err(ProtoError::PeerAuthFailed {
                reason: "response plane mismatch",
            });
        }
        if resp.proto_version != self.negotiated {
            return Err(ProtoError::VersionMismatch {
                peer: resp.proto_version,
                local: self.negotiated,
            });
        }
        if resp.kind != kind {
            return Err(ProtoError::Io(format!(
                "response kind mismatch: expected {kind:#06x}, got {:#06x}",
                resp.kind
            )));
        }
        if hdr.flags.contains(crate::FrameFlags::ERROR) {
            let msg = sanitize_ipc_error(&resp.body_bytes);
            return Err(ProtoError::Io(msg));
        }
        Ok(resp)
    }

    /// Sets the socket read timeout on the underlying local stream.
    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> Result<(), ProtoError> {
        #[cfg(unix)]
        {
            self.stream
                .set_read_timeout(timeout)
                .map_err(|e| ProtoError::Io(e.to_string()))
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle;
            let ms = timeout.map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX));
            srx_proto_sys::set_windows_pipe_read_timeout(self.stream.as_handle(), ms)
                .map_err(|e| ProtoError::Io(e.to_string()))
        }
    }

    /// Reads the next framed message from the daemon without sending a request.
    pub fn recv_raw(&mut self) -> Result<(crate::FrameHeader, crate::RpcEnvelope), ProtoError> {
        let (hdr, env) = read_wire_frame(&mut self.stream, false, &mut self.recv_seq)?;
        if hdr.plane != self.plane {
            return Err(ProtoError::PeerAuthFailed {
                reason: "push frame plane mismatch",
            });
        }
        Ok((hdr, env))
    }

    /// Reads the next push frame, returning `Ok(None)` if the read timeout expires before any byte.
    pub fn try_recv_push(
        &mut self,
    ) -> Result<Option<(crate::FrameHeader, crate::RpcEnvelope)>, ProtoError> {
        use std::io::{ErrorKind, Read};

        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle;
            let avail = srx_proto_sys::peek_windows_pipe(self.stream.as_handle())
                .map_err(|e| ProtoError::Io(e.to_string()))?;
            if avail == 0 {
                return Ok(None);
            }
        }

        let mut len_buf = [0u8; 4];
        let mut pos = 0usize;
        while pos < 4 {
            match self.stream.read(&mut len_buf[pos..]) {
                Ok(0) => {
                    return Err(ProtoError::Io(
                        "unexpected eof waiting for push frame".to_owned(),
                    ));
                }
                Ok(n) => {
                    pos = pos.saturating_add(n);
                }
                Err(e)
                    if pos == 0
                        && matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    return Ok(None);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(ProtoError::Io(e.to_string())),
            }
        }
        let total_len = u32::from_le_bytes(len_buf) as usize;
        let cap = crate::MAX_FRAME_BYTES + crate::FRAME_HEADER_LEN;
        if total_len < crate::FRAME_HEADER_LEN {
            return Err(ProtoError::TruncatedFrame {
                needed: crate::FRAME_HEADER_LEN,
                available: total_len,
            });
        }
        if total_len > cap {
            return Err(ProtoError::FrameTooLarge {
                len: total_len,
                cap,
            });
        }
        let mut hdr_buf = [0u8; crate::FRAME_HEADER_LEN];
        self.stream
            .read_exact(&mut hdr_buf)
            .map_err(|e| ProtoError::Io(e.to_string()))?;
        let hdr = crate::decode_frame_header(&hdr_buf, false)?;
        let expected_total = crate::FRAME_HEADER_LEN
            .checked_add(hdr.payload_len as usize)
            .ok_or(ProtoError::FrameTooLarge {
                len: total_len,
                cap,
            })?;
        if total_len != expected_total {
            return Err(ProtoError::Codec("wire frame length mismatch".into()));
        }
        let mut payload = vec![0u8; hdr.payload_len as usize];
        self.stream
            .read_exact(&mut payload)
            .map_err(|e| ProtoError::Io(e.to_string()))?;
        let (hdr, env) = crate::codec::decode_frame_body(hdr, &payload, &mut self.recv_seq)?;
        if hdr.plane != self.plane {
            return Err(ProtoError::PeerAuthFailed {
                reason: "push frame plane mismatch",
            });
        }
        Ok(Some((hdr, env)))
    }

    /// Sends a JSON request body and decodes the JSON response body.
    #[cfg(feature = "std")]
    pub fn call_bytes_checked(
        &mut self,
        kind: u16,
        body_bytes: &[u8],
    ) -> Result<Vec<u8>, ProtoError> {
        self.call_raw(kind, body_bytes.to_vec())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn negotiated_is_acceptable_follows_the_n1_rule() {
        let current = crate::ProtoVersion::CURRENT;
        // The current version is always acceptable, strict or N-1.
        assert!(negotiated_is_acceptable(current, false));
        assert!(negotiated_is_acceptable(current, true));
        let older = crate::ProtoVersion {
            minor: current.minor.saturating_sub(1),
            ..current
        };
        if older != current {
            // Strict mode rejects one-older; N-1 mode accepts it.
            assert!(!negotiated_is_acceptable(older, false));
            assert!(negotiated_is_acceptable(older, true));
        }
        // A different major is never acceptable.
        let other_major = crate::ProtoVersion {
            major: current.major + 1,
            ..current
        };
        assert!(!negotiated_is_acceptable(other_major, true));
    }

    #[test]
    fn ipc_socket_path_validator_rejects_traversal_padding_and_invisibles() {
        assert!(validate_ipc_socket_path(Path::new("/tmp/srx.sock")).is_ok());
        assert!(validate_ipc_socket_path(Path::new("")).is_err());
        assert!(validate_ipc_socket_path(Path::new("/tmp/../srx.sock")).is_err());
        assert!(validate_ipc_socket_path(Path::new(" /tmp/srx.sock")).is_err());
        assert!(validate_ipc_socket_path(Path::new("/tmp/srx\u{202E}.sock")).is_err());
        assert!(validate_ipc_socket_path(Path::new("/tmp/srx\u{E0001}.sock")).is_err());
        for ch in ['\u{00AD}', '\u{2062}', '\u{206A}', '\u{3164}', '\u{FFF9}'] {
            let path = format!("/tmp/srx{ch}.sock");
            assert!(
                validate_ipc_socket_path(Path::new(&path)).is_err(),
                "U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn ipc_endpoint_unix_uses_state_dir_sockets() {
        let dir = Path::new("/tmp/srx-state");
        assert_eq!(
            ipc_endpoint(dir, crate::SocketPlane::Client),
            dir.join("client.sock")
        );
        assert_eq!(
            ipc_endpoint(dir, crate::SocketPlane::Worker),
            dir.join("worker.sock")
        );
        assert_eq!(
            ipc_endpoint(dir, crate::SocketPlane::Admin),
            dir.join("admin.sock")
        );
    }

    #[test]
    fn sanitize_ipc_error_strips_ansi_controls_and_bounds_length() {
        let dirty = b"\x1b[31mboom\x1b[0m \x1b]0;hdr\x07ok\x00";
        assert_eq!(sanitize_ipc_error(dirty), "boom ok");

        let huge = vec![b'a'; MAX_IPC_ERROR_DETAIL_BYTES + 64];
        let bounded = sanitize_ipc_error(&huge);
        assert!(bounded.ends_with("..."));
        assert!(bounded.len() <= MAX_IPC_ERROR_DETAIL_BYTES + 3);
    }
}
