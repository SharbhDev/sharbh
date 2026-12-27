//! Workspace-group `srx-pty` handshake, `N-1` skew negotiation, reconnect authentication,
//! live `PtyGroupState` VT multiplexer, and non-symlink `0o600` Unix socket server.

use crate::{
    AlacrittyBackendFactory, CMD_ATTACH, CMD_FENCED_WRITE, CMD_KILL_GROUP, CMD_LIST_MANIFESTS,
    CMD_RESIZE, FencedWriteOutcome, FencedWriteRequest, GridSize, IdempotencyKey, MAX_GRID_COLS,
    MAX_GRID_ROWS, MAX_VT_ADVANCE_BYTES, ProtoVersion, PtyError, ReplayBuffer, SeqId, SessionId,
    SessionManifest, VtActorHandle, VtBackendKind, VtSnapshot, WRITE_QUEUE_CAP_BYTES,
    WorkspaceGroupId, evaluate_fenced_write,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_proto::{
    ClientHello, HandshakeAuth, Ready, ReconnectSecret, RpcEnvelope, ServerHello, SocketPlane,
};
#[cfg(unix)]
use srx_proto::{
    FrameFlags, KIND_CLIENT_HELLO, KIND_READY, KIND_SERVER_HELLO, read_wire_frame, write_wire_frame,
};
use std::collections::{BTreeMap, VecDeque};
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
#[cfg(unix)]
use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Maximum concurrent VT sessions permitted inside one workspace group.
pub const MAX_GROUP_SESSIONS: usize = 64;

/// Maximum deduplicated `IdempotencyKey` entries retained per VT session.
pub const MAX_IDEMPOTENCY_KEYS: usize = 128;

/// Default replay buffer byte cap per VT session (`64 KiB`).
pub const DEFAULT_REPLAY_CAP_BYTES: usize = 64 * 1024;

/// Default handshake read deadline and response write deadline for one control connection.
#[cfg(unix)]
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Request payload for `CMD_ATTACH` (`0x0003`).
///
/// `v1.0` positional `postcard` `body_bytes` wire layout is frozen (`session_id`, `cols`, `rows`).
/// Do not reorder fields or add `#[serde(skip_serializing_if = ...)]` on `Option` fields.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachSessionRequest {
    pub session_id: SessionId,
    pub cols: u16,
    pub rows: u16,
}

/// Request payload for `CMD_RESIZE` (`0x0008`).
///
/// `v1.0` positional `postcard` `body_bytes` wire layout is frozen (`session_id`, `size`).
/// Do not reorder fields or add `#[serde(skip_serializing_if = ...)]` on `Option` fields.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResizeSessionRequest {
    pub session_id: SessionId,
    pub size: GridSize,
}

/// Response payload for `CMD_KILL_GROUP` (`0x0009`).
///
/// `v1.0` positional `postcard` `body_bytes` wire layout is frozen (`terminated_sessions`).
/// Do not reorder fields or add `#[serde(skip_serializing_if = ...)]` on `Option` fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillGroupResponse {
    pub terminated_sessions: usize,
}

fn validate_grid(cols: u16, rows: u16) -> Result<(), PtyError> {
    if cols == 0 || cols > MAX_GRID_COLS || rows == 0 || rows > MAX_GRID_ROWS {
        return Err(PtyError::VtFailure {
            reason: format!(
                "grid size {cols}x{rows} out of bounds (1..={MAX_GRID_COLS} x 1..={MAX_GRID_ROWS})"
            ),
        });
    }
    Ok(())
}

fn validate_grid_size_fields(size: GridSize) -> Result<(), PtyError> {
    validate_grid(size.cols, size.rows)?;
    if size.cell_width_px > 256 || size.cell_height_px > 256 {
        return Err(PtyError::VtFailure {
            reason: format!(
                "cell pixel size {}x{} out of bounds (0..=256)",
                size.cell_width_px, size.cell_height_px
            ),
        });
    }
    Ok(())
}

struct ManagedVtSession {
    actor: VtActorHandle,
    manifest: SessionManifest,
    fg_pgid: u32,
    seq_id: SeqId,
    echo_enabled: bool,
    queued_bytes: usize,
    replay: ReplayBuffer,
    seen_keys: VecDeque<(IdempotencyKey, [u8; 32], usize)>,
}

/// Cross-platform workspace-group VT multiplexer state driven by `CMD_*` opcodes.
pub struct PtyGroupState {
    group_id: WorkspaceGroupId,
    ctl_sock: String,
    secret: ReconnectSecret,
    shim_version: ProtoVersion,
    sessions: BTreeMap<[u8; 16], ManagedVtSession>,
    shutdown_requested: bool,
}

impl PtyGroupState {
    /// Creates a new workspace-group multiplexer bound to `group_id` and `secret`.
    pub fn new(
        group_id: WorkspaceGroupId,
        ctl_sock: impl Into<String>,
        secret: ReconnectSecret,
    ) -> Self {
        Self {
            group_id,
            ctl_sock: ctl_sock.into(),
            secret,
            shim_version: ProtoVersion::CURRENT,
            sessions: BTreeMap::new(),
            shutdown_requested: false,
        }
    }

    /// Overrides the shim protocol version advertised during handshakes (for `N-1`/`N-2` tests).
    pub fn with_shim_version(mut self, version: ProtoVersion) -> Self {
        self.shim_version = version;
        self
    }

    /// Returns `true` after `CMD_KILL_GROUP` terminates this workspace group.
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }

    /// Returns the number of active VT sessions in this workspace group.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Attaches to an existing session (resizing it) or spawns a new bounded `VtActorHandle`.
    pub fn attach_session(&mut self, req: AttachSessionRequest) -> Result<VtSnapshot, PtyError> {
        if self.shutdown_requested {
            return Err(PtyError::VtFailure {
                reason: "workspace group is shutting down".to_owned(),
            });
        }
        if req.session_id.0 == [0u8; 16] {
            return Err(PtyError::VtFailure {
                reason: "session_id must be non-zero".to_owned(),
            });
        }
        validate_grid(req.cols, req.rows)?;
        let size = GridSize {
            cols: req.cols,
            rows: req.rows,
            ..GridSize::default()
        };
        if let Some(existing) = self.sessions.get_mut(&req.session_id.0) {
            let snap = existing.actor.resize(size)?;
            existing.seq_id = snap.seq_id;
            existing.manifest.last_seq_id = snap.seq_id;
            return Ok(snap);
        }
        if self.sessions.len() >= MAX_GROUP_SESSIONS {
            return Err(PtyError::VtFailure {
                reason: format!("workspace group session cap reached ({MAX_GROUP_SESSIONS})"),
            });
        }
        let mut s_nonce = [0u8; 32];
        s_nonce[..16].copy_from_slice(&req.session_id.0);
        let mut g_nonce = [0u8; 32];
        g_nonce[..16].copy_from_slice(&self.group_id.0);
        let hmac_key = self
            .secret
            .compute_challenge_mac(&s_nonce, &g_nonce)
            .map_err(|_| PtyError::ReconnectAuthFailed)?;
        let actor = VtActorHandle::spawn(
            AlacrittyBackendFactory {
                session_cookie: req.session_id.0,
                hmac_key,
            },
            size,
        )?;
        let snap = actor.snapshot()?;
        let manifest = SessionManifest {
            session_id: req.session_id,
            workspace_group_id: self.group_id,
            shim_pid: std::process::id(),
            ctl_sock: self.ctl_sock.clone(),
            vt_backend: VtBackendKind::AlacrittyTerminal,
            vt_blob_format_ver: 1,
            last_seq_id: snap.seq_id,
            child_exit_status: (0, 0),
            proto_version: self.shim_version,
        };
        self.sessions.insert(
            req.session_id.0,
            ManagedVtSession {
                actor,
                manifest,
                fg_pgid: 0,
                seq_id: snap.seq_id,
                echo_enabled: true,
                queued_bytes: 0,
                replay: ReplayBuffer::new(DEFAULT_REPLAY_CAP_BYTES),
                seen_keys: VecDeque::new(),
            },
        );
        Ok(snap)
    }

    /// Returns durable reconnect manifests for all active sessions in this workspace group.
    pub fn list_manifests(&self) -> Vec<SessionManifest> {
        self.sessions.values().map(|s| s.manifest.clone()).collect()
    }

    /// Evaluates `CMD_FENCED_WRITE` with idempotency deduplication and advances the VT actor.
    pub fn fenced_write(
        &mut self,
        req: FencedWriteRequest,
    ) -> Result<FencedWriteOutcome, PtyError> {
        if self.shutdown_requested {
            return Err(PtyError::VtFailure {
                reason: "workspace group is shutting down".to_owned(),
            });
        }
        let Some(session) = self.sessions.get_mut(&req.session_id.0) else {
            return Err(PtyError::SessionNotFound);
        };
        if req.payload.len() > MAX_VT_ADVANCE_BYTES
            || session.queued_bytes.saturating_add(req.payload.len()) > WRITE_QUEUE_CAP_BYTES
        {
            return Ok(FencedWriteOutcome::BackpressureLimit);
        }
        let digest_bytes = Sha256::digest(&req.payload);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&digest_bytes);
        if let Some((_, prev_digest, orig_len)) = session
            .seen_keys
            .iter()
            .find(|(k, _, _)| *k == req.idempotency_key)
        {
            if !bool::from(prev_digest.ct_eq(&digest)) {
                return Err(PtyError::VtFailure {
                    reason: "idempotency key reused with different payload".to_owned(),
                });
            }
            return Ok(FencedWriteOutcome::Written { bytes: *orig_len });
        }
        let outcome = evaluate_fenced_write(
            &req,
            session.fg_pgid,
            session.seq_id,
            session.echo_enabled,
            session.queued_bytes,
        );
        if let FencedWriteOutcome::Written { bytes } = outcome {
            let next_seq = session.actor.advance(req.payload.clone())?;
            session.seq_id = next_seq;
            session.manifest.last_seq_id = next_seq;
            session.replay.push(next_seq, req.payload);
            if session.seen_keys.len() >= MAX_IDEMPOTENCY_KEYS {
                let _ = session.seen_keys.pop_front();
            }
            session
                .seen_keys
                .push_back((req.idempotency_key, digest, bytes));
            return Ok(FencedWriteOutcome::Written { bytes });
        }
        Ok(outcome)
    }

    /// Resizes an active VT session and returns the updated screen snapshot.
    pub fn resize_session(&mut self, req: ResizeSessionRequest) -> Result<VtSnapshot, PtyError> {
        if self.shutdown_requested {
            return Err(PtyError::VtFailure {
                reason: "workspace group is shutting down".to_owned(),
            });
        }
        validate_grid_size_fields(req.size)?;
        let Some(session) = self.sessions.get_mut(&req.session_id.0) else {
            return Err(PtyError::SessionNotFound);
        };
        let snap = session.actor.resize(req.size)?;
        session.seq_id = snap.seq_id;
        session.manifest.last_seq_id = snap.seq_id;
        Ok(snap)
    }

    /// Terminates all active VT sessions in this group and marks shutdown requested.
    pub fn kill_group(&mut self) -> KillGroupResponse {
        let terminated_sessions = self.sessions.len();
        self.sessions.clear();
        self.shutdown_requested = true;
        KillGroupResponse {
            terminated_sessions,
        }
    }

    /// Dispatches one decoded `RpcEnvelope` command against this workspace group.
    pub fn dispatch_envelope(&mut self, env: &RpcEnvelope) -> Result<Vec<u8>, PtyError> {
        match env.kind {
            CMD_LIST_MANIFESTS => {
                if !env.body_bytes.is_empty() {
                    return Err(PtyError::VtFailure {
                        reason: "CMD_LIST_MANIFESTS requires an empty body".to_owned(),
                    });
                }
                encode_manifests(&self.list_manifests())
            }
            CMD_ATTACH => {
                let req: AttachSessionRequest =
                    postcard::from_bytes(&env.body_bytes).map_err(|e| PtyError::VtFailure {
                        reason: format!("invalid CMD_ATTACH payload: {e}"),
                    })?;
                let snap = self.attach_session(req)?;
                postcard::to_allocvec(&snap).map_err(|e| PtyError::VtFailure {
                    reason: format!("encode VtSnapshot failed: {e}"),
                })
            }
            CMD_FENCED_WRITE => {
                let req: FencedWriteRequest =
                    postcard::from_bytes(&env.body_bytes).map_err(|e| PtyError::VtFailure {
                        reason: format!("invalid CMD_FENCED_WRITE payload: {e}"),
                    })?;
                let outcome = self.fenced_write(req)?;
                // `FencedWriteOutcome` is internally tagged (`#[serde(tag = "result")]`), which postcard rejects.
                serde_json::to_vec(&outcome).map_err(|e| PtyError::VtFailure {
                    reason: format!("encode FencedWriteOutcome failed: {e}"),
                })
            }
            CMD_RESIZE => {
                let req: ResizeSessionRequest =
                    postcard::from_bytes(&env.body_bytes).map_err(|e| PtyError::VtFailure {
                        reason: format!("invalid CMD_RESIZE payload: {e}"),
                    })?;
                let snap = self.resize_session(req)?;
                postcard::to_allocvec(&snap).map_err(|e| PtyError::VtFailure {
                    reason: format!("encode VtSnapshot failed: {e}"),
                })
            }
            CMD_KILL_GROUP => {
                if !env.body_bytes.is_empty() {
                    return Err(PtyError::VtFailure {
                        reason: "CMD_KILL_GROUP requires an empty body".to_owned(),
                    });
                }
                let resp = self.kill_group();
                postcard::to_allocvec(&resp).map_err(|e| PtyError::VtFailure {
                    reason: format!("encode KillGroupResponse failed: {e}"),
                })
            }
            other => Err(PtyError::VtFailure {
                reason: format!("unsupported srx-pty opcode {other:#06x}"),
            }),
        }
    }
}

/// Non-symlink `0o600` Unix domain socket server authenticating `ReconnectSecret` handshakes.
#[cfg(unix)]
pub struct UnixPtyServer {
    socket_path: PathBuf,
    listener: UnixListener,
    nonce_counter: AtomicU64,
    io_timeout: Duration,
}

#[cfg(unix)]
impl UnixPtyServer {
    /// Binds a `0o600` Unix socket at `socket_path` after rejecting symlinked parents/leaves.
    pub fn bind(socket_path: impl Into<PathBuf>) -> Result<Self, PtyError> {
        let path = socket_path.into();
        let lossy = path.to_string_lossy();
        let bad_file_name = path.file_name().is_none_or(|name| {
            let s = name.to_string_lossy();
            s.is_empty() || s != s.trim() || s.ends_with('.')
        });
        if path.as_os_str().is_empty()
            || bad_file_name
            || lossy != lossy.trim()
            || lossy
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
            || path.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(PtyError::SocketLinkUnsupported {
                reason: "socket path is empty, contains control chars, or traverses '..'"
                    .to_owned(),
            });
        }
        let Some(parent) = path.parent() else {
            return Err(PtyError::SocketLinkUnsupported {
                reason: "socket path has no parent directory".to_owned(),
            });
        };
        let parent_meta =
            fs::symlink_metadata(parent).map_err(|e| PtyError::SocketLinkUnsupported {
                reason: format!("cannot stat socket directory: {e}"),
            })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err(PtyError::SocketLinkUnsupported {
                reason: "socket parent directory must be a non-symlink directory".to_owned(),
            });
        }
        let pmode = parent_meta.permissions().mode();
        if (pmode & 0o002) != 0 && (pmode & 0o1000) == 0 {
            return Err(PtyError::SocketLinkUnsupported {
                reason: "socket parent directory must not be world-writable without sticky bit"
                    .to_owned(),
            });
        }
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(PtyError::SocketLinkUnsupported {
                    reason: "refusing to overwrite existing non-socket path".to_owned(),
                });
            }
            let _ = fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path).map_err(|e| PtyError::SocketLinkUnsupported {
            reason: format!("failed binding unix socket: {e}"),
        })?;
        let sock_meta =
            fs::symlink_metadata(&path).map_err(|e| PtyError::SocketLinkUnsupported {
                reason: format!("failed re-stating unix socket: {e}"),
            })?;
        if sock_meta.file_type().is_symlink() || !sock_meta.file_type().is_socket() {
            return Err(PtyError::SocketLinkUnsupported {
                reason: "bound socket path is not a non-symlink socket".to_owned(),
            });
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            let _ = fs::remove_file(&path);
            PtyError::SocketLinkUnsupported {
                reason: format!("failed setting 0o600 socket permissions: {e}"),
            }
        })?;
        Ok(Self {
            socket_path: path,
            listener,
            nonce_counter: AtomicU64::new(1),
            io_timeout: SOCKET_IO_TIMEOUT,
        })
    }

    /// Overrides the default `5 s` handshake read deadline and response write deadline.
    ///
    /// The deadline covers the `ClientHello`, `Ready`, and response frames of each connection.
    /// Command reads after the handshake have no deadline. A zero value keeps the default,
    /// because `set_read_timeout(Some(Duration::ZERO))` fails and would remove the deadline.
    #[must_use]
    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = if io_timeout.is_zero() {
            SOCKET_IO_TIMEOUT
        } else {
            io_timeout
        };
        self
    }

    /// Returns the bound Unix socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn derive_daemon_nonce(&self, client_nonce: &[u8; 32]) -> [u8; 32] {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};

        let ctr = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut hasher = Sha256::new();
        hasher.update(std::process::id().to_le_bytes());
        hasher.update(ctr.to_le_bytes());
        hasher.update(nanos.to_le_bytes());
        hasher.update(client_nonce);
        for round in 0..4usize {
            let mut h = RandomState::new().build_hasher();
            h.write_usize(round);
            hasher.update(h.finish().to_le_bytes());
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        if out == [0u8; 32] || out == *client_nonce {
            out[0] ^= 0x01;
        }
        out
    }

    /// Accepts one connection, verifies `ReconnectSecret`, and serves `CMD_*` frames until EOF or kill.
    ///
    /// The `io_timeout` deadline applies to the handshake reads and to every response write.
    /// An idle controller keeps its connection: command reads have no deadline.
    pub fn serve_one_connection(&self, state: &mut PtyGroupState) -> Result<(), PtyError> {
        let (mut stream, _) = self.listener.accept().map_err(|e| PtyError::VtFailure {
            reason: format!("accept failed: {e}"),
        })?;
        let _ = stream.set_read_timeout(Some(self.io_timeout));
        let _ = stream.set_write_timeout(Some(self.io_timeout));

        let mut rx_seq = srx_proto::StreamSeqTracker::new();
        let (hello_hdr, hello_env) =
            read_wire_frame(&mut stream, true, &mut rx_seq).map_err(|e| PtyError::VtFailure {
                reason: format!("read ClientHello frame failed: {e}"),
            })?;
        if hello_env.kind != KIND_CLIENT_HELLO || hello_hdr.flags.contains(FrameFlags::RESPONSE) {
            return Err(PtyError::ReconnectAuthFailed);
        }
        let hello: ClientHello = postcard::from_bytes(&hello_env.body_bytes)
            .map_err(|_| PtyError::ReconnectAuthFailed)?;
        if hello_hdr.plane != hello.plane
            || (hello.plane != SocketPlane::Worker && hello.plane != SocketPlane::Client)
            || hello.auth != HandshakeAuth::ReconnectChallenge
            || hello.client_nonce == [0u8; 32]
            || hello.min_ver.major != hello.max_ver.major
            || hello.min_ver.minor > hello.max_ver.minor
        {
            return Err(PtyError::ReconnectAuthFailed);
        }
        let negotiated = negotiate_protocol_version(hello.max_ver, state.shim_version)?;
        if negotiated.minor < hello.min_ver.minor {
            return Err(PtyError::ProtocolSkewRejected {
                daemon: hello.min_ver,
                shim: state.shim_version,
            });
        }
        let daemon_nonce = self.derive_daemon_nonce(&hello.client_nonce);
        let sh = ServerHello {
            negotiated,
            daemon_nonce,
            requires_reconnect_mac: true,
            session_caps: hello.client_caps,
        };
        let sh_bytes = postcard::to_allocvec(&sh).map_err(|e| PtyError::VtFailure {
            reason: format!("encode ServerHello failed: {e}"),
        })?;
        let sh_env = RpcEnvelope {
            proto_version: negotiated,
            kind: KIND_SERVER_HELLO,
            body_bytes: sh_bytes,
            ext_bytes: Vec::new(),
        };
        write_wire_frame(
            &mut stream,
            hello.plane,
            FrameFlags::empty(),
            0,
            &sh_env,
            true,
        )
        .map_err(|e| PtyError::VtFailure {
            reason: format!("write ServerHello failed: {e}"),
        })?;

        let (ready_hdr, ready_env) =
            read_wire_frame(&mut stream, true, &mut rx_seq).map_err(|e| PtyError::VtFailure {
                reason: format!("read Ready frame failed: {e}"),
            })?;
        if ready_env.kind != KIND_READY
            || ready_hdr.plane != hello.plane
            || ready_hdr.flags.contains(FrameFlags::RESPONSE)
        {
            return Err(PtyError::ReconnectAuthFailed);
        }
        let ready: Ready = postcard::from_bytes(&ready_env.body_bytes)
            .map_err(|_| PtyError::ReconnectAuthFailed)?;
        let _verified = verify_reconnect_handshake(
            &state.secret,
            &hello,
            state.shim_version,
            &daemon_nonce,
            &ready,
        )?;
        // `specs/pty.md` scopes disconnects to stalled observers, never to the controller.
        // Clear the handshake read deadline so an idle controller keeps its connection.
        // The write deadline stays armed so a stalled client still fails its response write.
        let _ = stream.set_read_timeout(None);

        let mut tx_seq = 1u64;
        while let Ok((hdr, env)) = read_wire_frame(&mut stream, false, &mut rx_seq) {
            if hdr.plane != hello.plane || hdr.flags.contains(FrameFlags::RESPONSE) {
                return Err(PtyError::VtFailure {
                    reason: "unexpected frame plane or response flag from client".to_owned(),
                });
            }
            if env.proto_version != negotiated {
                return Err(PtyError::ProtocolSkewRejected {
                    daemon: env.proto_version,
                    shim: negotiated,
                });
            }
            let resp_body = state.dispatch_envelope(&env)?;
            let resp_env = RpcEnvelope {
                proto_version: negotiated,
                kind: env.kind,
                body_bytes: resp_body,
                ext_bytes: Vec::new(),
            };
            write_wire_frame(
                &mut stream,
                hello.plane,
                FrameFlags::RESPONSE,
                tx_seq,
                &resp_env,
                false,
            )
            .map_err(|e| PtyError::VtFailure {
                reason: format!("write response frame failed: {e}"),
            })?;
            tx_seq = tx_seq.saturating_add(1);
            if state.is_shutdown_requested() {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for UnixPtyServer {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_socket()
        {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

/// Verifies protocol version compatibility (`N` and `N-1` accepted; `N-2` and major mismatch rejected).
pub fn negotiate_protocol_version(
    daemon: ProtoVersion,
    shim: ProtoVersion,
) -> Result<ProtoVersion, PtyError> {
    if daemon.major != shim.major {
        return Err(PtyError::ProtocolMajorMismatch { daemon, shim });
    }
    let diff = daemon.minor.abs_diff(shim.minor);
    if diff > 1 {
        return Err(PtyError::ProtocolSkewRejected { daemon, shim });
    }
    Ok(ProtoVersion {
        major: daemon.major,
        minor: daemon.minor.min(shim.minor),
    })
}

/// Validates a two-step HMAC-SHA256 `ReconnectSecret` challenge-response handshake.
pub fn verify_reconnect_handshake(
    secret: &ReconnectSecret,
    hello: &ClientHello,
    shim_version: ProtoVersion,
    daemon_nonce: &[u8; 32],
    ready: &Ready,
) -> Result<ServerHello, PtyError> {
    if hello.plane != SocketPlane::Worker && hello.plane != SocketPlane::Client {
        return Err(PtyError::ReconnectAuthFailed);
    }
    if hello.auth != HandshakeAuth::ReconnectChallenge {
        return Err(PtyError::ReconnectAuthFailed);
    }
    if hello.client_nonce == [0u8; 32]
        || *daemon_nonce == [0u8; 32]
        || hello.client_nonce == *daemon_nonce
    {
        return Err(PtyError::ReconnectAuthFailed);
    }
    if hello.min_ver.major != hello.max_ver.major || hello.min_ver.minor > hello.max_ver.minor {
        return Err(PtyError::ReconnectAuthFailed);
    }
    let negotiated = negotiate_protocol_version(hello.max_ver, shim_version)?;
    if negotiated.minor < hello.min_ver.minor {
        return Err(PtyError::ProtocolSkewRejected {
            daemon: hello.min_ver,
            shim: shim_version,
        });
    }
    if ready.negotiated != negotiated {
        return Err(PtyError::ReconnectAuthFailed);
    }
    let expected_mac = secret
        .compute_challenge_mac(&hello.client_nonce, daemon_nonce)
        .map_err(|_| PtyError::ReconnectAuthFailed)?;
    let Some(provided_mac) = ready.reconnect_mac else {
        return Err(PtyError::ReconnectAuthFailed);
    };
    if provided_mac == [0u8; 32] {
        return Err(PtyError::ReconnectAuthFailed);
    }
    if !bool::from(expected_mac.ct_eq(&provided_mac)) {
        return Err(PtyError::ReconnectAuthFailed);
    }
    Ok(ServerHello {
        negotiated,
        daemon_nonce: *daemon_nonce,
        requires_reconnect_mac: true,
        session_caps: hello.client_caps,
    })
}

/// Serializes active session manifests for `CMD_LIST_MANIFESTS`.
pub fn encode_manifests(manifests: &[SessionManifest]) -> Result<Vec<u8>, PtyError> {
    postcard::to_allocvec(manifests).map_err(|e| PtyError::VtFailure {
        reason: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_reconnect_handshake_rejects_reflected_nonce() -> Result<(), String> {
        let secret = ReconnectSecret::from_bytes([0x42; 32]);
        let nonce = [0xAA; 32];
        let v = ProtoVersion::CURRENT;
        let hello = ClientHello {
            min_ver: v,
            max_ver: v,
            plane: SocketPlane::Client,
            client_nonce: nonce,
            client_caps: 0,
            auth: HandshakeAuth::ReconnectChallenge,
        };
        let mac = secret
            .compute_challenge_mac(&nonce, &nonce)
            .map_err(|e| e.to_string())?;
        let ready = Ready {
            negotiated: v,
            reconnect_mac: Some(mac),
        };
        assert_eq!(
            verify_reconnect_handshake(&secret, &hello, v, &nonce, &ready),
            Err(PtyError::ReconnectAuthFailed)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_pty_server_rejects_padded_and_invisible_paths_and_guards_drop() -> Result<(), String> {
        let base = std::env::temp_dir().join(format!("srx-pty-srv-guard-{}", std::process::id()));
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;

        assert!(UnixPtyServer::bind(base.join(" padded.sock")).is_err());
        assert!(UnixPtyServer::bind(base.join("tag\u{E0001}.sock")).is_err());

        let sock = base.join("live.sock");
        let srv = UnixPtyServer::bind(&sock).map_err(|e| e.to_string())?;
        fs::remove_file(&sock).map_err(|e| e.to_string())?;
        fs::write(&sock, b"keep-me").map_err(|e| e.to_string())?;
        drop(srv);

        assert!(sock.exists(), "Drop must not unlink a swapped regular file");
        let _ = fs::remove_file(&sock);
        let _ = fs::remove_dir(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_pty_server_with_io_timeout_zero_keeps_default() -> Result<(), String> {
        let base = std::env::temp_dir().join(format!("srx-pty-srv-tmo-{}", std::process::id()));
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let sock = base.join("tmo.sock");

        let srv = UnixPtyServer::bind(&sock).map_err(|e| e.to_string())?;
        assert_eq!(srv.io_timeout, SOCKET_IO_TIMEOUT);
        let srv = srv.with_io_timeout(Duration::ZERO);
        assert_eq!(
            srv.io_timeout, SOCKET_IO_TIMEOUT,
            "zero must keep the default"
        );
        let srv = srv.with_io_timeout(Duration::from_millis(500));
        assert_eq!(srv.io_timeout, Duration::from_millis(500));
        drop(srv);

        let _ = fs::remove_dir(&base);
        Ok(())
    }
}
