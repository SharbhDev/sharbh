//! Live wire-protocol and CLI integration tests for `PtyGroupState`, `UnixPtyServer`, and `srx-pty`.

use std::process::Command;

#[cfg(unix)]
#[test]
fn pty_unix_server_enforces_hmac_handshake_and_serves_live_vt_mux() {
    use srx_proto::{
        ClientHello, FrameFlags, HandshakeAuth, KIND_CLIENT_HELLO, KIND_READY, KIND_SERVER_HELLO,
        ProtoVersion, Ready, ReconnectSecret, RpcEnvelope, ServerHello, SessionManifest,
        SocketPlane, StreamSeqTracker, read_wire_frame, write_wire_frame,
    };
    use srx_pty::{
        AttachSessionRequest, CMD_ATTACH, CMD_FENCED_WRITE, CMD_KILL_GROUP, CMD_LIST_MANIFESTS,
        CMD_RESIZE, FencedWriteOutcome, FencedWriteRequest, GridSize, IdempotencyKey,
        KillGroupResponse, PtyError, PtyGroupState, ResizeSessionRequest, SeqId, SessionId,
        UnixPtyServer, VtSnapshot, WorkspaceGroupId,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("sx-pty-s-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    let sock_path = dir.join("pty.sock");

    let server =
        Arc::new(UnixPtyServer::bind(&sock_path).unwrap_or_else(|e| panic!("bind failed: {e}")));
    let mode = fs::metadata(&sock_path)
        .unwrap_or_else(|e| panic!("stat sock: {e}"))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "expected 0o600 socket mode, got {mode:#o}");

    let server_secret = ReconnectSecret::from_bytes([0x55u8; 32]);
    let client_secret = ReconnectSecret::from_bytes([0x55u8; 32]);
    let wrong_secret = ReconnectSecret::from_bytes([0xAAu8; 32]);
    let group_id = WorkspaceGroupId([0x10u8; 16]);
    let session_id = SessionId([0x20u8; 16]);
    let mut state = PtyGroupState::new(group_id, sock_path.display().to_string(), server_secret);

    let perform_handshake = |stream: &mut UnixStream,
                             ver: ProtoVersion,
                             sec: &ReconnectSecret|
     -> Result<(StreamSeqTracker, u64), String> {
        let mut rx_seq = StreamSeqTracker::new();
        let client_nonce = [0x33u8; 32];
        let hello = ClientHello {
            min_ver: ver,
            max_ver: ver,
            plane: SocketPlane::Client,
            client_nonce,
            client_caps: 0,
            auth: HandshakeAuth::ReconnectChallenge,
        };
        let hello_env = RpcEnvelope {
            proto_version: ver,
            kind: KIND_CLIENT_HELLO,
            body_bytes: postcard::to_allocvec(&hello).map_err(|e| e.to_string())?,
            ext_bytes: Vec::new(),
        };
        write_wire_frame(
            stream,
            SocketPlane::Client,
            FrameFlags::empty(),
            0,
            &hello_env,
            true,
        )
        .map_err(|e| e.to_string())?;
        let (_h, sh_env) = read_wire_frame(stream, true, &mut rx_seq).map_err(|e| e.to_string())?;
        if sh_env.kind != KIND_SERVER_HELLO {
            return Err("expected ServerHello".to_owned());
        }
        let sh: ServerHello =
            postcard::from_bytes(&sh_env.body_bytes).map_err(|e| e.to_string())?;
        let mac = sec
            .compute_challenge_mac(&client_nonce, &sh.daemon_nonce)
            .map_err(|e| e.to_string())?;
        let ready = Ready {
            negotiated: sh.negotiated,
            reconnect_mac: Some(mac),
        };
        let ready_env = RpcEnvelope {
            proto_version: sh.negotiated,
            kind: KIND_READY,
            body_bytes: postcard::to_allocvec(&ready).map_err(|e| e.to_string())?,
            ext_bytes: Vec::new(),
        };
        write_wire_frame(
            stream,
            SocketPlane::Client,
            FrameFlags::empty(),
            1,
            &ready_env,
            true,
        )
        .map_err(|e| e.to_string())?;
        Ok((rx_seq, 2))
    };

    // Connection 1: wrong ReconnectSecret must fail closed.
    let s1 = Arc::clone(&server);
    let sock1 = sock_path.clone();
    let bad_sec_handle = thread::spawn(move || {
        let mut client = UnixStream::connect(&sock1).unwrap_or_else(|e| panic!("conn1: {e}"));
        let _ = perform_handshake(&mut client, ProtoVersion::CURRENT, &wrong_secret);
    });
    let r1 = s1.serve_one_connection(&mut state);
    let _ = bad_sec_handle.join();
    assert!(
        matches!(r1, Err(PtyError::ReconnectAuthFailed)),
        "expected ReconnectAuthFailed, got {r1:?}"
    );

    // Connection 2: N-2 skew rejected before ServerHello.
    let s2 = Arc::clone(&server);
    let sock2 = sock_path.clone();
    let skew_secret = ReconnectSecret::from_bytes([0x55u8; 32]);
    let skew_handle = thread::spawn(move || {
        let mut client = UnixStream::connect(&sock2).unwrap_or_else(|e| panic!("conn2: {e}"));
        let _ = perform_handshake(
            &mut client,
            ProtoVersion { major: 1, minor: 2 },
            &skew_secret,
        );
    });
    let r2 = s2.serve_one_connection(&mut state);
    let _ = skew_handle.join();
    assert!(
        matches!(r2, Err(PtyError::ProtocolSkewRejected { .. })),
        "expected ProtocolSkewRejected, got {r2:?}"
    );

    // Connection 3: an idle controller outlives the handshake read deadline. A second server
    // shortens that deadline to 500 ms; the client pauses 1 s after CMD_ATTACH and must
    // receive the CMD_LIST_MANIFESTS response (`specs/pty.md` disconnects stalled observers only).
    let idle_timeout = Duration::from_millis(500);
    let idle_sock = dir.join("idle.sock");
    let idle_server = UnixPtyServer::bind(&idle_sock)
        .unwrap_or_else(|e| panic!("bind idle: {e}"))
        .with_io_timeout(idle_timeout);
    let idle_secret = ReconnectSecret::from_bytes([0x55u8; 32]);
    let idle_path = idle_sock.clone();
    let idle_thread = thread::spawn(move || -> Result<Vec<SessionManifest>, String> {
        let mut stream = UnixStream::connect(&idle_path).map_err(|e| format!("conn idle: {e}"))?;
        let (mut rx_seq, mut tx_seq) =
            perform_handshake(&mut stream, ProtoVersion::CURRENT, &idle_secret)?;
        let mut call = |kind: u16, body_bytes: Vec<u8>| -> Result<Vec<u8>, String> {
            let env = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind,
                body_bytes,
                ext_bytes: Vec::new(),
            };
            write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::empty(),
                tx_seq,
                &env,
                false,
            )
            .map_err(|e| format!("write cmd {kind:#06x}: {e}"))?;
            tx_seq = tx_seq.saturating_add(1);
            let (_h, resp) = read_wire_frame(&mut stream, false, &mut rx_seq)
                .map_err(|e| format!("read resp {kind:#06x}: {e}"))?;
            Ok(resp.body_bytes)
        };
        let attach = AttachSessionRequest {
            session_id,
            cols: 80,
            rows: 24,
        };
        let snap_raw = call(
            CMD_ATTACH,
            postcard::to_allocvec(&attach).unwrap_or_default(),
        )?;
        let snap: VtSnapshot =
            postcard::from_bytes(&snap_raw).map_err(|e| format!("decode idle snap: {e}"))?;
        if snap.size.cols != 80 || snap.size.rows != 24 {
            return Err(format!("unexpected idle snapshot size {:?}", snap.size));
        }
        thread::sleep(idle_timeout * 2);
        let manifests_raw = call(CMD_LIST_MANIFESTS, Vec::new())?;
        postcard::from_bytes(&manifests_raw).map_err(|e| format!("decode idle manifests: {e}"))
    });
    let r_idle = idle_server.serve_one_connection(&mut state);
    let idle_manifests = idle_thread
        .join()
        .unwrap_or_else(|_| panic!("idle controller thread panicked"))
        .unwrap_or_else(|e| panic!("idle controller lost its connection: {e}"));
    assert_eq!(idle_manifests.len(), 1);
    assert!(r_idle.is_ok(), "serve idle conn failed: {r_idle:?}");
    assert!(!state.is_shutdown_requested());
    assert_eq!(state.session_count(), 1);
    drop(idle_server);

    // Connection 4: valid handshake + full VT mux lifecycle over wire frames. CMD_ATTACH now
    // re-attaches to the session that connection 3 created.
    let s4 = Arc::clone(&server);
    let sock4 = sock_path.clone();
    let client_thread = thread::spawn(move || {
        let mut stream = UnixStream::connect(&sock4).unwrap_or_else(|e| panic!("conn4: {e}"));
        let (mut rx_seq, mut tx_seq) =
            perform_handshake(&mut stream, ProtoVersion::CURRENT, &client_secret)
                .unwrap_or_else(|e| panic!("valid handshake failed: {e}"));

        let mut call = |kind: u16, body_bytes: Vec<u8>| -> Vec<u8> {
            let env = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind,
                body_bytes,
                ext_bytes: Vec::new(),
            };
            write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::empty(),
                tx_seq,
                &env,
                false,
            )
            .unwrap_or_else(|e| panic!("write cmd {kind:#06x}: {e}"));
            tx_seq = tx_seq.saturating_add(1);
            let (_h, resp) = read_wire_frame(&mut stream, false, &mut rx_seq)
                .unwrap_or_else(|e| panic!("read resp {kind:#06x}: {e}"));
            resp.body_bytes
        };

        let snap_raw = call(
            CMD_ATTACH,
            postcard::to_allocvec(&AttachSessionRequest {
                session_id,
                cols: 80,
                rows: 24,
            })
            .unwrap_or_default(),
        );
        let snap: VtSnapshot =
            postcard::from_bytes(&snap_raw).unwrap_or_else(|e| panic!("decode snap: {e}"));
        assert_eq!(snap.size.cols, 80);
        assert_eq!(snap.size.rows, 24);

        let manifests_raw = call(CMD_LIST_MANIFESTS, Vec::new());
        let manifests: Vec<SessionManifest> = postcard::from_bytes(&manifests_raw)
            .unwrap_or_else(|e| panic!("decode manifests: {e}"));
        assert_eq!(manifests.len(), 1);

        let key1 = IdempotencyKey([0x01u8; 16]);
        let write_req = FencedWriteRequest {
            session_id,
            expected_fg_pgid: 0,
            expected_seq_id: snap.seq_id,
            idempotency_key: key1,
            payload: b"hello_sharbh\r\n".to_vec(),
        };
        let w1_raw = call(
            CMD_FENCED_WRITE,
            postcard::to_allocvec(&write_req).unwrap_or_default(),
        );
        let w1: FencedWriteOutcome =
            serde_json::from_slice(&w1_raw).unwrap_or_else(|e| panic!("decode w1: {e}"));
        assert_eq!(w1, FencedWriteOutcome::Written { bytes: 14 });

        // Duplicate idempotency key returns Written without double-advancing.
        let w_dup_raw = call(
            CMD_FENCED_WRITE,
            postcard::to_allocvec(&write_req).unwrap_or_default(),
        );
        let w_dup: FencedWriteOutcome =
            serde_json::from_slice(&w_dup_raw).unwrap_or_else(|e| panic!("decode w_dup: {e}"));
        assert_eq!(w_dup, FencedWriteOutcome::Written { bytes: 14 });

        // Stale seq_id with fresh idempotency key returns FenceMismatch.
        let stale_req = FencedWriteRequest {
            session_id,
            expected_fg_pgid: 0,
            expected_seq_id: SeqId(0),
            idempotency_key: IdempotencyKey([0x02u8; 16]),
            payload: b"stale".to_vec(),
        };
        let w_stale_raw = call(
            CMD_FENCED_WRITE,
            postcard::to_allocvec(&stale_req).unwrap_or_default(),
        );
        let w_stale: FencedWriteOutcome =
            serde_json::from_slice(&w_stale_raw).unwrap_or_else(|e| panic!("decode w_stale: {e}"));
        assert!(
            matches!(w_stale, FencedWriteOutcome::FenceMismatch { .. }),
            "expected FenceMismatch, got {w_stale:?}"
        );

        let resize_raw = call(
            CMD_RESIZE,
            postcard::to_allocvec(&ResizeSessionRequest {
                session_id,
                size: GridSize {
                    cols: 100,
                    rows: 30,
                    ..GridSize::default()
                },
            })
            .unwrap_or_default(),
        );
        let resized: VtSnapshot =
            postcard::from_bytes(&resize_raw).unwrap_or_else(|e| panic!("decode resize: {e}"));
        assert_eq!(resized.size.cols, 100);
        assert_eq!(resized.size.rows, 30);
        assert!(
            resized
                .visible_lines
                .iter()
                .any(|l| l.contains("hello_sharbh")),
            "expected VT text in {:?}",
            resized.visible_lines
        );

        let kill_raw = call(CMD_KILL_GROUP, Vec::new());
        let killed: KillGroupResponse =
            postcard::from_bytes(&kill_raw).unwrap_or_else(|e| panic!("decode kill: {e}"));
        assert_eq!(killed.terminated_sessions, 1);
    });

    let r4 = s4.serve_one_connection(&mut state);
    assert!(r4.is_ok(), "serve conn4 failed: {r4:?}");
    let _ = client_thread.join();
    assert!(state.is_shutdown_requested());
    assert_eq!(state.session_count(), 0);

    drop(server);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pty_cli_help_and_self_test_succeed() {
    let bin = env!("CARGO_BIN_EXE_srx-pty");

    let help = Command::new(bin)
        .arg("--help")
        .output()
        .unwrap_or_else(|e| panic!("srx-pty --help failed: {e}"));
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("--self-test"), "help={help_out}");

    let st = Command::new(bin)
        .arg("--self-test")
        .output()
        .unwrap_or_else(|e| panic!("srx-pty --self-test failed: {e}"));
    assert!(
        st.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_out = String::from_utf8_lossy(&st.stdout);
    assert!(
        st_out.contains("handshake=pass vt_mux=pass osc=pass"),
        "stdout={st_out}"
    );
}

#[cfg(unix)]
#[test]
fn unix_pty_server_refuses_regular_file_traversal_and_replaces_stale_socket() {
    use srx_pty::UnixPtyServer;
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("sx-pty-h-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    // Must not overwrite or delete an existing regular file.
    let victim = dir.join("victim.txt");
    fs::write(&victim, b"do-not-delete").unwrap_or_else(|e| panic!("write victim: {e}"));
    assert!(UnixPtyServer::bind(&victim).is_err());
    assert_eq!(
        fs::read(&victim).unwrap_or_else(|e| panic!("read victim: {e}")),
        b"do-not-delete"
    );

    // Reject traversal and control chars.
    assert!(UnixPtyServer::bind(dir.join("../escape.sock")).is_err());
    assert!(UnixPtyServer::bind(dir.join("bad\nsock")).is_err());

    // Replacing a stale Unix socket still works.
    let sock = dir.join("stale.sock");
    let stale_listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind stale: {e}"));
    drop(stale_listener);
    let srv = UnixPtyServer::bind(&sock).unwrap_or_else(|e| panic!("rebind stale: {e}"));
    assert!(srv.socket_path().exists());
    drop(srv);

    let _ = fs::remove_dir_all(&dir);
}
