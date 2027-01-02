#[cfg(unix)]
mod unix_gateway_tests {
    use srx_proto::{
        CMD_APPROVAL_LIST, CMD_PAIR_LIST, CMD_PING, CMD_RUN_CREATE, CMD_SESSION_LIST,
        CMD_SESSION_READ, CMD_SESSION_WRITE, CMD_WORKTREE_LIST, FrameFlags, KIND_CLIENT_HELLO,
        KIND_SERVER_HELLO, PairedDeviceRecord, ProtoVersion, RpcEnvelope, ServerHello,
        SessionReadResp, SocketPlane, StreamSeqTracker, read_wire_frame, write_wire_frame,
    };
    use srx_relay::{GatewayConfig, compute_websocket_accept, serve_gateway};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-gw-live-{tag}-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    fn spawn_mock_srxd(
        state_dir: PathBuf,
        writes: Arc<Mutex<Vec<String>>>,
        read_sent: Arc<Mutex<bool>>,
    ) {
        let sock_path = state_dir.join("client.sock");
        let _ = std::fs::remove_file(&sock_path);
        let listener = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let writes = Arc::clone(&writes);
                let read_sent = Arc::clone(&read_sent);
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_hdr, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [7u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let Ok(sh_bytes) = postcard::to_allocvec(&sh) else {
                        return;
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: sh_bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let body = match env.kind {
                            CMD_PING => serde_json::json!({ "proto_major": 1, "ok": true })
                                .to_string()
                                .into_bytes(),
                            CMD_PAIR_LIST => {
                                let rec = PairedDeviceRecord {
                                    id: "dev-1".to_owned(),
                                    surface: "mobile".to_owned(),
                                    ticket_code: "SRX-PAIR-OK".to_owned(),
                                    revoked: false,
                                    approved: true,
                                    created_ns: 0,
                                    expires_ns: i64::MAX / 2,
                                };
                                serde_json::to_vec(&vec![rec]).unwrap_or_default()
                            }
                            CMD_RUN_CREATE => serde_json::json!({ "id": "run-1", "name": "gw" })
                                .to_string()
                                .into_bytes(),
                            CMD_WORKTREE_LIST | CMD_SESSION_LIST | CMD_APPROVAL_LIST => {
                                b"[]".to_vec()
                            }
                            CMD_SESSION_READ => {
                                let mut sent = read_sent.lock().unwrap_or_else(|e| e.into_inner());
                                let resp = if !*sent {
                                    *sent = true;
                                    SessionReadResp {
                                        session_id: "sess-1".to_owned(),
                                        next_seq: 1,
                                        data_utf8: "PTY_READY".to_owned(),
                                        alive: true,
                                        exit_code: None,
                                    }
                                } else {
                                    SessionReadResp {
                                        session_id: "sess-1".to_owned(),
                                        next_seq: 1,
                                        data_utf8: String::new(),
                                        alive: true,
                                        exit_code: None,
                                    }
                                };
                                serde_json::to_vec(&resp).unwrap_or_default()
                            }
                            CMD_SESSION_WRITE => {
                                if let Ok(v) =
                                    serde_json::from_slice::<serde_json::Value>(&env.body_bytes)
                                    && let Some(data) =
                                        v.get("data_utf8").and_then(serde_json::Value::as_str)
                                {
                                    writes
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .push(data.to_owned());
                                }
                                b"{\"written\":true}".to_vec()
                            }
                            _ => b"{}".to_vec(),
                        };
                        let resp_env = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::RESPONSE,
                            send_seq,
                            &resp_env,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });
    }

    async fn http_call(port: u16, raw: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("connect: {e}"));
        s.write_all(raw.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("write: {e}"));
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn gateway_rest_auth_pairing_sse_and_websocket_roundtrip() {
        let state_dir = temp_dir("state");
        let writes = Arc::new(Mutex::new(Vec::new()));
        let read_sent = Arc::new(Mutex::new(false));
        spawn_mock_srxd(state_dir.clone(), Arc::clone(&writes), read_sent);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("secret-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        // 1. Health is unauthenticated.
        let health = http_call(
            port,
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(health.starts_with("HTTP/1.1 200 OK"), "health={health}");
        assert!(
            health.contains("\"daemon_connected\":true"),
            "health={health}"
        );

        // 2. Unauthenticated status is rejected (401).
        let unauth = http_call(
            port,
            "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(
            unauth.starts_with("HTTP/1.1 401 Unauthorized"),
            "unauth={unauth}"
        );

        // 3. Bearer token succeeds.
        let status = http_call(
            port,
            "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\n\r\n",
        )
        .await;
        assert!(status.starts_with("HTTP/1.1 200 OK"), "status={status}");
        assert!(status.contains("\"proto_major\":1"), "status={status}");

        // 3b. Authenticated settings snapshot returns 14 categories and 16 slash commands.
        let settings = http_call(
            port,
            "GET /api/v1/settings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\n\r\n",
        )
        .await;
        assert!(
            settings.starts_with("HTTP/1.1 200 OK"),
            "settings={settings}"
        );
        assert!(
            settings.contains("\"category_count\":14"),
            "settings={settings}"
        );
        assert!(
            settings.contains("\"slash_command_count\":16"),
            "settings={settings}"
        );
        assert!(
            settings.contains("\"compaction_buffer_pct\":20"),
            "settings={settings}"
        );
        assert!(
            settings.contains("\"secret_storage\":\"os_keyring_only\""),
            "settings={settings}"
        );
        assert!(
            settings.contains("\"ct_log_leaks\":false"),
            "settings={settings}"
        );

        // 4. Active pairing ticket authorizes POST /api/v1/runs.
        let body = "{\"name\":\"gw\"}";
        let run_req = format!(
            "POST /api/v1/runs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer SRX-PAIR-OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let run_resp = http_call(port, &run_req).await;
        assert!(run_resp.starts_with("HTTP/1.1 200 OK"), "run={run_resp}");

        // 5. SSE emits initial snapshot event.
        let mut sse = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("sse connect: {e}"));
        sse.write_all(
            b"GET /api/v1/events/sse?token=secret-tok HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap_or_else(|e| panic!("sse write: {e}"));
        let mut sse_buf = [0u8; 1024];
        let mut sse_text = String::new();
        while !sse_text.contains("event: snapshot") {
            let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut sse_buf))
                .await
                .unwrap_or_else(|_| panic!("sse timeout; got={sse_text}"))
                .unwrap_or_else(|e| panic!("sse read: {e}"));
            assert!(n > 0, "sse closed early; got={sse_text}");
            sse_text.push_str(&String::from_utf8_lossy(&sse_buf[..n]));
        }
        assert!(sse_text.contains("event: snapshot"), "sse={sse_text}");
        drop(sse);

        // 6. WebSocket upgrade + PTY output frame + masked client write frame.
        let mut ws = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("ws connect: {e}"));
        let client_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let expected_accept = compute_websocket_accept(client_key);
        assert_eq!(expected_accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let upgrade = format!(
            "GET /api/v1/sessions/ws?id=sess-1&token=secret-tok HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {client_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        ws.write_all(upgrade.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("ws write: {e}"));
        let mut ws_buf = vec![0u8; 1024];
        let mut acc = Vec::new();
        let header_end = loop {
            let n = tokio::time::timeout(Duration::from_secs(2), ws.read(&mut ws_buf))
                .await
                .unwrap_or_else(|_| panic!("ws header timeout"))
                .unwrap_or_else(|e| panic!("ws read: {e}"));
            acc.extend_from_slice(&ws_buf[..n]);
            if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let hdr = String::from_utf8_lossy(&acc[..header_end]);
        assert!(
            hdr.starts_with("HTTP/1.1 101 Switching Protocols"),
            "hdr={hdr}"
        );
        assert!(hdr.contains(&expected_accept), "missing accept in {hdr}");

        // Ensure we receive the server text frame containing PTY_READY.
        let mut frame_bytes = acc[header_end + 4..].to_vec();
        if frame_bytes.len() < 11 {
            let n = tokio::time::timeout(Duration::from_secs(2), ws.read(&mut ws_buf))
                .await
                .unwrap_or_else(|_| panic!("ws frame timeout"))
                .unwrap_or_else(|e| panic!("ws frame read: {e}"));
            frame_bytes.extend_from_slice(&ws_buf[..n]);
        }
        assert_eq!(frame_bytes[0], 0x81);
        let plen = frame_bytes[1] as usize;
        let payload_str = String::from_utf8_lossy(&frame_bytes[2..2 + plen]);
        assert_eq!(payload_str, "PTY_READY");

        // Send masked client text frame "ls\n".
        let msg = b"ls\n";
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut out_frame = vec![0x81u8, 0x80 | (msg.len() as u8)];
        out_frame.extend_from_slice(&mask);
        for (i, b) in msg.iter().enumerate() {
            out_frame.push(b ^ mask[i % 4]);
        }
        ws.write_all(&out_frame)
            .await
            .unwrap_or_else(|e| panic!("ws send: {e}"));

        // Wait briefly for mock daemon write capture.
        let mut saw_write = false;
        for _ in 0..20 {
            if writes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|w| w == "ls\n")
            {
                saw_write = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(saw_write, "expected CMD_SESSION_WRITE with 'ls\\n'");

        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn gateway_security_hardening_cors_smuggling_ws_and_config() {
        let state_dir = temp_dir("harden");

        // Config validation rejects empty bearer tokens, wildcard origin, and CRLF origins.
        let mut bad_tok = GatewayConfig::loopback(state_dir.clone());
        bad_tok.bearer_token = Some("   ".to_owned());
        assert!(bad_tok.validate().is_err());

        let mut bad_star = GatewayConfig::loopback(state_dir.clone());
        bad_star.allowed_origin = Some("*".to_owned());
        assert!(bad_star.validate().is_err());

        let mut bad_crlf = GatewayConfig::loopback(state_dir.clone());
        bad_crlf.allowed_origin = Some("https://app.example\r\nX-Evil: 1".to_owned());
        assert!(bad_crlf.validate().is_err());

        let writes = Arc::new(Mutex::new(Vec::new()));
        let read_sent = Arc::new(Mutex::new(false));
        spawn_mock_srxd(state_dir.clone(), Arc::clone(&writes), read_sent);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("secret-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        // Strict CORS: allow exact loopback origin with Vary: Origin and security headers.
        let good_cors = http_call(
            port,
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:3000\r\n\r\n",
        )
        .await;
        assert!(good_cors.starts_with("HTTP/1.1 200 OK"), "good={good_cors}");
        assert!(
            good_cors.contains("Access-Control-Allow-Origin: http://localhost:3000\r\n"),
            "good={good_cors}"
        );
        assert!(good_cors.contains("Vary: Origin\r\n"), "good={good_cors}");
        assert!(
            good_cors.contains("X-Content-Type-Options: nosniff\r\n"),
            "good={good_cors}"
        );
        assert!(
            good_cors.contains("Cache-Control: no-store\r\n"),
            "good={good_cors}"
        );

        // Reject lookalike loopback origins.
        for evil in [
            "http://localhost.evil.com",
            "http://127.0.0.1.attacker.io",
            "http://localhost@evil.com",
        ] {
            let resp = http_call(
                port,
                &format!(
                    "OPTIONS /api/v1/status HTTP/1.1\r\nHost: localhost\r\nOrigin: {evil}\r\n\r\n"
                ),
            )
            .await;
            assert!(
                !resp.contains("Access-Control-Allow-Origin"),
                "evil origin reflected ({evil}): {resp}"
            );
        }

        // HTTP smuggling guards: Transfer-Encoding and duplicate Content-Length rejected.
        let te_resp = http_call(
            port,
            "POST /api/v1/runs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(
            te_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "te={te_resp}"
        );

        let dup_cl = http_call(
            port,
            "POST /api/v1/runs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(
            dup_cl.starts_with("HTTP/1.1 400 Bad Request"),
            "dup_cl={dup_cl}"
        );

        // Truncated body on EOF fails closed with 400 Bad Request.
        let mut trunc_stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("trunc connect: {e}"));
        trunc_stream
            .write_all(
                b"POST /api/v1/runs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 50\r\n\r\n{}",
            )
            .await
            .unwrap_or_else(|e| panic!("trunc write: {e}"));
        trunc_stream
            .shutdown()
            .await
            .unwrap_or_else(|e| panic!("trunc shutdown: {e}"));
        let mut trunc_bytes = Vec::new();
        let _ = trunc_stream.read_to_end(&mut trunc_bytes).await;
        let trunc = String::from_utf8_lossy(&trunc_bytes);
        assert!(
            trunc.starts_with("HTTP/1.1 400 Bad Request"),
            "trunc={trunc}"
        );

        // CSWSH: untrusted WebSocket origin returns 403 Forbidden.
        let client_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let cswsh = http_call(
            port,
            &format!(
                "GET /api/v1/sessions/ws?id=sess-1&token=secret-tok HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost.evil.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {client_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ),
        )
        .await;
        assert!(cswsh.starts_with("HTTP/1.1 403 Forbidden"), "cswsh={cswsh}");

        // Missing Upgrade: websocket or invalid Sec-WebSocket-Key returns 400.
        let no_upg = http_call(
            port,
            &format!(
                "GET /api/v1/sessions/ws?id=sess-1&token=secret-tok HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {client_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ),
        )
        .await;
        assert!(
            no_upg.starts_with("HTTP/1.1 400 Bad Request"),
            "no_upg={no_upg}"
        );

        let bad_key = http_call(
            port,
            "GET /api/v1/sessions/ws?id=sess-1&token=secret-tok HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: short\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await;
        assert!(
            bad_key.starts_with("HTTP/1.1 400 Bad Request"),
            "bad_key={bad_key}"
        );

        // Unmasked client WebSocket frame triggers protocol close (1002) and never writes to PTY.
        let mut ws = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("ws connect: {e}"));
        let upgrade = format!(
            "GET /api/v1/sessions/ws?id=sess-1&token=secret-tok HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:3000\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {client_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        ws.write_all(upgrade.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("ws write: {e}"));
        let mut ws_buf = vec![0u8; 1024];
        let mut acc = Vec::new();
        loop {
            let n = tokio::time::timeout(Duration::from_secs(2), ws.read(&mut ws_buf))
                .await
                .unwrap_or_else(|_| panic!("ws header timeout"))
                .unwrap_or_else(|e| panic!("ws read: {e}"));
            acc.extend_from_slice(&ws_buf[..n]);
            if acc.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        assert!(String::from_utf8_lossy(&acc).starts_with("HTTP/1.1 101 Switching Protocols"));
        // Send UNMASKED text frame "evil\n" (FIN=1, opcode=1, MASK=0, len=5).
        let unmasked = b"\x81\x05evil\n";
        ws.write_all(unmasked)
            .await
            .unwrap_or_else(|e| panic!("ws unmasked send: {e}"));
        let mut saw_close = false;
        for _ in 0..10 {
            let n = tokio::time::timeout(Duration::from_secs(2), ws.read(&mut ws_buf))
                .await
                .unwrap_or_else(|_| panic!("ws close timeout"))
                .unwrap_or_else(|e| panic!("ws close read: {e}"));
            if n == 0 {
                saw_close = true;
                break;
            }
            if ws_buf[..n].contains(&0x88) {
                saw_close = true;
                break;
            }
        }
        assert!(saw_close, "expected close frame on unmasked client frame");
        assert!(
            writes.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
            "unmasked frame must not forward to CMD_SESSION_WRITE"
        );

        // REST endpoints must reject ?token= query authentication (SSE/WS only).
        let rest_query = http_call(
            port,
            "GET /api/v1/sessions?token=secret-tok HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(
            rest_query.starts_with("HTTP/1.1 401 Unauthorized"),
            "rest_query={rest_query}"
        );

        // Duplicate Authorization header fails closed with 400 Bad Request.
        let dup_auth = http_call(
            port,
            "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nAuthorization: Bearer evil\r\n\r\n",
        )
        .await;
        assert!(
            dup_auth.starts_with("HTTP/1.1 400 Bad Request"),
            "dup_auth={dup_auth}"
        );

        // GET /api/v1/pairs redacts ticket_code values.
        let pairs_resp = http_call(
            port,
            "GET /api/v1/pairs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\n\r\n",
        )
        .await;
        assert!(
            pairs_resp.starts_with("HTTP/1.1 200 OK"),
            "pairs={pairs_resp}"
        );
        assert!(
            pairs_resp.contains("\"[redacted]\""),
            "expected redacted ticket_code: {pairs_resp}"
        );
        assert!(
            !pairs_resp.contains("SRX-PAIR-OK"),
            "must not leak raw ticket_code: {pairs_resp}"
        );

        // Fragmented WS frame (FIN=0, opcode=1) must close connection without PTY write.
        let mut ws_frag = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("ws_frag connect: {e}"));
        ws_frag
            .write_all(upgrade.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("ws_frag write: {e}"));
        let mut f_acc = Vec::new();
        loop {
            let n = tokio::time::timeout(Duration::from_secs(2), ws_frag.read(&mut ws_buf))
                .await
                .unwrap_or_else(|_| panic!("ws_frag header timeout"))
                .unwrap_or_else(|e| panic!("ws_frag read: {e}"));
            f_acc.extend_from_slice(&ws_buf[..n]);
            if f_acc.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let frag_payload = b"hi";
        let mut frag_frame = vec![0x01u8, 0x80 | (frag_payload.len() as u8)];
        frag_frame.extend_from_slice(&mask);
        for (i, b) in frag_payload.iter().enumerate() {
            frag_frame.push(b ^ mask[i % 4]);
        }
        ws_frag
            .write_all(&frag_frame)
            .await
            .unwrap_or_else(|e| panic!("ws_frag send: {e}"));
        let mut saw_frag_close = false;
        for _ in 0..10 {
            let n = tokio::time::timeout(Duration::from_secs(2), ws_frag.read(&mut ws_buf))
                .await
                .unwrap_or_else(|_| panic!("ws_frag close timeout"))
                .unwrap_or_else(|e| panic!("ws_frag close read: {e}"));
            if n == 0 || ws_buf[..n].contains(&0x88) {
                saw_frag_close = true;
                break;
            }
        }
        assert!(saw_frag_close, "expected close on fragmented WS frame");
        assert!(
            writes.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
            "fragmented frame must not forward to CMD_SESSION_WRITE"
        );

        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn gateway_worker_status_and_kiosk_rbac() {
        use srx_proto::{
            CMD_INDEX_STATUS, CMD_RELAY_PROBE, CMD_RELAY_STATUS, CMD_VERIFY_SELF_TEST,
            CMD_VERIFY_STATUS, EgressTier, IndexStatusResp, RelayProbeResp, RelayStatusResp,
            VerifySelfTestResp, VerifyStatusResp,
        };

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let state_dir = std::env::temp_dir().join(format!("sx-gw-w-{nanos}"));
        let _ = std::fs::remove_dir_all(&state_dir);
        std::fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let sock_path = state_dir.join("client.sock");
        let _ = std::fs::remove_file(&sock_path);
        let uds = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        std::thread::spawn(move || {
            for conn in uds.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_hdr, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [9u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let Ok(sh_bytes) = postcard::to_allocvec(&sh) else {
                        return;
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: sh_bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let body = match env.kind {
                            CMD_PAIR_LIST => serde_json::to_vec(&vec![PairedDeviceRecord {
                                id: "dev-tv".to_owned(),
                                surface: "tv".to_owned(),
                                ticket_code: "SRX-TV-KIOSK".to_owned(),
                                revoked: false,
                                approved: true,
                                created_ns: 0,
                                expires_ns: i64::MAX / 2,
                            }])
                            .unwrap_or_default(),
                            CMD_INDEX_STATUS => serde_json::to_vec(&IndexStatusResp {
                                worker_found: true,
                                db_present: true,
                                chunks: 12,
                                vecs: 12,
                                status_line: "ok chunks=12 vecs=12".to_owned(),
                            })
                            .unwrap_or_default(),
                            CMD_VERIFY_STATUS => serde_json::to_vec(&VerifyStatusResp {
                                worker_found: true,
                                worker_version: Some("srx-verify 0.0.1".to_owned()),
                                cache_db_present: true,
                                advisory_db_present: false,
                            })
                            .unwrap_or_default(),
                            CMD_VERIFY_SELF_TEST => serde_json::to_vec(&VerifySelfTestResp {
                                ok: true,
                                worker_found: true,
                                summary: "self-test pass".to_owned(),
                                elapsed_ms: 42,
                            })
                            .unwrap_or_default(),
                            CMD_RELAY_STATUS => serde_json::to_vec(&RelayStatusResp {
                                worker_found: true,
                                worker_version: Some("srx-relay 0.0.1".to_owned()),
                                egress_tier: EgressTier::AirgapLocal,
                                relay_allowed: false,
                                paired_devices: 1,
                            })
                            .unwrap_or_default(),
                            CMD_RELAY_PROBE => serde_json::to_vec(&RelayProbeResp {
                                ok: true,
                                worker_found: true,
                                egress_tier: EgressTier::InternetRelay,
                                summary: "probe ok".to_owned(),
                            })
                            .unwrap_or_default(),
                            _ => b"{}".to_vec(),
                        };
                        let resp_env = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::RESPONSE,
                            send_seq,
                            &resp_env,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("secret-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        // Unauthenticated request rejected.
        let unauth = http_call(
            port,
            "GET /api/v1/index/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(
            unauth.starts_with("HTTP/1.1 401 Unauthorized"),
            "unauth={unauth}"
        );

        // Admin bearer can read all worker statuses and trigger diagnostics.
        let idx = http_call(
            port,
            "GET /api/v1/index/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\n\r\n",
        )
        .await;
        assert!(idx.starts_with("HTTP/1.1 200 OK"), "idx={idx}");
        assert!(idx.contains("\"chunks\":12"), "idx={idx}");

        let vst = http_call(
            port,
            "GET /api/v1/verify/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\n\r\n",
        )
        .await;
        assert!(vst.starts_with("HTTP/1.1 200 OK"), "vst={vst}");
        assert!(vst.contains("\"cache_db_present\":true"), "vst={vst}");

        let vself = http_call(
            port,
            "POST /api/v1/verify/self-test HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(vself.starts_with("HTTP/1.1 200 OK"), "vself={vself}");
        assert!(vself.contains("self-test pass"), "vself={vself}");

        let rst = http_call(
            port,
            "GET /api/v1/relay/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\n\r\n",
        )
        .await;
        assert!(rst.starts_with("HTTP/1.1 200 OK"), "rst={rst}");
        assert!(rst.contains("\"paired_devices\":1"), "rst={rst}");

        let rprobe = http_call(
            port,
            "POST /api/v1/relay/probe HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(rprobe.starts_with("HTTP/1.1 200 OK"), "rprobe={rprobe}");
        assert!(rprobe.contains("probe ok"), "rprobe={rprobe}");

        // ReadOnlyKiosk ticket can GET worker statuses but cannot POST diagnostics.
        for path in [
            "/api/v1/index/status",
            "/api/v1/verify/status",
            "/api/v1/relay/status",
        ] {
            let resp = http_call(
                port,
                &format!(
                    "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer SRX-TV-KIOSK\r\n\r\n"
                ),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{path}: {resp}");
        }

        for path in ["/api/v1/verify/self-test", "/api/v1/relay/probe"] {
            let resp = http_call(
                port,
                &format!(
                    "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer SRX-TV-KIOSK\r\nContent-Length: 0\r\n\r\n"
                ),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "{path}: {resp}");
            assert!(resp.contains("kiosk token is read-only"), "{path}: {resp}");
        }

        // POST /api/v1/plan/mutate over 64 KiB cap returns 413 Payload Too Large.
        let big_body = "x".repeat(65 * 1024);
        let big_req = format!(
            "POST /api/v1/plan/mutate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: {}\r\n\r\n{big_body}",
            big_body.len()
        );
        let big_resp = http_call(port, &big_req).await;
        assert!(
            big_resp.starts_with("HTTP/1.1 413 Payload Too Large"),
            "big_resp={big_resp}"
        );

        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn unapproved_pair_ticket_rejected_by_gateway() {
        let state_dir = temp_dir("unap");
        let _ = std::fs::create_dir_all(&state_dir);
        let sock = state_dir.join("client.sock");
        let listener_sock = std::os::unix::net::UnixListener::bind(&sock)
            .unwrap_or_else(|e| panic!("bind sock: {e}"));
        std::thread::spawn(move || {
            for conn in listener_sock.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [7u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let Ok(bytes) = postcard::to_allocvec(&sh) else {
                        return;
                    };
                    let env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let body = match env.kind {
                            CMD_PAIR_LIST => serde_json::to_vec(&vec![PairedDeviceRecord {
                                id: "dev-pending".to_owned(),
                                surface: "mobile".to_owned(),
                                ticket_code: "SRX-PENDING-1".to_owned(),
                                revoked: false,
                                approved: false,
                                created_ns: 0,
                                expires_ns: i64::MAX / 2,
                            }])
                            .unwrap_or_default(),
                            _ => b"[]".to_vec(),
                        };
                        let resp_env = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::RESPONSE,
                            send_seq,
                            &resp_env,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        let shutdown = Arc::new(Notify::new());
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        let resp = http_call(
            port,
            "GET /api/v1/threads HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer SRX-PENDING-1\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 401 Unauthorized"),
            "expected 401 for unapproved pair ticket, got: {resp}"
        );

        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn gateway_t3code_approved_device_full_lifecycle() {
        let state_dir = temp_dir("t3life");
        let _ = std::fs::create_dir_all(&state_dir);
        let sock = state_dir.join("client.sock");
        let listener_sock = std::os::unix::net::UnixListener::bind(&sock)
            .unwrap_or_else(|e| panic!("bind sock: {e}"));
        std::thread::spawn(move || {
            for conn in listener_sock.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [9u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let Ok(bytes) = postcard::to_allocvec(&sh) else {
                        return;
                    };
                    let env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let body = match env.kind {
                            CMD_PAIR_LIST => serde_json::to_vec(&vec![PairedDeviceRecord {
                                id: "dev-approved".to_owned(),
                                surface: "mobile".to_owned(),
                                ticket_code: "SRX-APPROVED-T3".to_owned(),
                                revoked: false,
                                approved: true,
                                created_ns: 0,
                                expires_ns: i64::MAX / 2,
                            }])
                            .unwrap_or_default(),
                            srx_proto::CMD_THREAD_LIST => {
                                br#"[{"id":"thr-1","title":"Demo","provider":"claude","model":"default","env_mode":"worktree","worktree_id":"wt-1","session_id":null,"status":"Active","turn_count":0,"queued_count":0,"created_ns":1,"updated_ns":1}]"#.to_vec()
                            }
                            srx_proto::CMD_THREAD_CREATE
                            | srx_proto::CMD_THREAD_SWITCH_MODEL
                            | srx_proto::CMD_THREAD_ARCHIVE
                            | srx_proto::CMD_THREAD_SETTLE
                            | srx_proto::CMD_THREAD_UNSETTLE => {
                                br#"{"id":"thr-1","title":"Demo","provider":"codex","model":"default","env_mode":"worktree","worktree_id":"wt-1","session_id":null,"status":"Active","turn_count":0,"queued_count":0,"created_ns":1,"updated_ns":2}"#.to_vec()
                            }
                            srx_proto::CMD_THREAD_QUEUE_PUSH => {
                                br#"{"id":"q-1","thread_id":"thr-1","mode":"steer","prompt":"go","delivered":false,"created_ns":2}"#.to_vec()
                            }
                            srx_proto::CMD_THREAD_HANDOFF => {
                                br#"{"source_thread_id":"thr-1","target_thread":{"id":"thr-2","title":"Demo","provider":"codex","model":"default","env_mode":"worktree","worktree_id":"wt-1","session_id":null,"status":"Active","turn_count":0,"queued_count":0,"created_ns":2,"updated_ns":2},"scrubbed_summary":"clean"}"#.to_vec()
                            }
                            srx_proto::CMD_THREAD_CHECKPOINT_CREATE => {
                                br#"{"id":"cp-1","thread_id":"thr-1","turn_index":1,"label":"t1","tree_oid":"abc","diff_summary":"","created_ns":2,"reverted":false}"#.to_vec()
                            }
                            srx_proto::CMD_THREAD_CHECKPOINT_REVERT => {
                                br#"{"checkpoint_id":"cp-1","thread_id":"thr-1","reverted_files":true,"restored_tree_oid":"abc"}"#.to_vec()
                            }
                            srx_proto::CMD_WORKTREE_COMMIT => {
                                br#"{"worktree_id":"wt-1","commit_oid":"deadbeef","branch":"feat/t3","summary":"1 file"}"#.to_vec()
                            }
                            srx_proto::CMD_WORKTREE_PR_DRAFT => {
                                br#"{"worktree_id":"wt-1","head_branch":"feat/t3","base_branch":"main","title":"Draft","body_markdown":"md","files_changed":1,"insertions":2,"deletions":0}"#.to_vec()
                            }
                            srx_proto::CMD_PAIR_APPROVE => serde_json::to_vec(&PairedDeviceRecord {
                                id: "dev-2".to_owned(),
                                surface: "mobile".to_owned(),
                                ticket_code: "SRX-NEW".to_owned(),
                                revoked: false,
                                approved: true,
                                created_ns: 1,
                                expires_ns: i64::MAX / 2,
                            })
                            .unwrap_or_default(),
                            srx_proto::CMD_SETTINGS_GET | srx_proto::CMD_SETTINGS_UPDATE => {
                                serde_json::to_vec(&srx_proto::AntigravitySettingsDto {
                                    default_thread_provider: "codex".to_owned(),
                                    default_thread_env_mode: "local".to_owned(),
                                    default_prompt_delivery: "queue".to_owned(),
                                    control_plane_port: 3773,
                                    require_approval_for_new_devices: true,
                                    t3_untrusted_hooks_blocked: true,
                                    ..srx_proto::AntigravitySettingsDto::default()
                                })
                                .unwrap_or_default()
                            }
                            _ => b"[]".to_vec(),
                        };
                        let resp_env = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::RESPONSE,
                            send_seq,
                            &resp_env,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        let shutdown = Arc::new(Notify::new());
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        let calls = [
            ("GET", "/api/v1/threads", ""),
            (
                "POST",
                "/api/v1/threads",
                r#"{"title":"Demo","provider":"claude","model":"default","env_mode":"worktree"}"#,
            ),
            (
                "POST",
                "/api/v1/threads/model",
                r#"{"thread_id":"thr-1","provider":"codex","model":"default"}"#,
            ),
            (
                "POST",
                "/api/v1/threads/queue",
                r#"{"thread_id":"thr-1","mode":"steer","prompt":"go"}"#,
            ),
            (
                "POST",
                "/api/v1/threads/handoff",
                r#"{"source_thread_id":"thr-1","target_provider":"codex","target_model":"default"}"#,
            ),
            (
                "POST",
                "/api/v1/threads/checkpoints",
                r#"{"thread_id":"thr-1","turn_index":1,"label":"t1"}"#,
            ),
            (
                "POST",
                "/api/v1/threads/checkpoints/revert",
                r#"{"thread_id":"thr-1","checkpoint_id":"cp-1","revert_files":true}"#,
            ),
            (
                "POST",
                "/api/v1/threads/archive",
                r#"{"thread_id":"thr-1"}"#,
            ),
            ("POST", "/api/v1/threads/settle", r#"{"thread_id":"thr-1"}"#),
            (
                "POST",
                "/api/v1/threads/unsettle",
                r#"{"thread_id":"thr-1"}"#,
            ),
            (
                "POST",
                "/api/v1/worktrees/commit",
                r#"{"worktree_id":"wt-1","message":"feat","stage_all":true}"#,
            ),
            (
                "POST",
                "/api/v1/worktrees/pr-draft",
                r#"{"worktree_id":"wt-1","base_branch":"main"}"#,
            ),
            (
                "POST",
                "/api/v1/pairs/approve",
                r#"{"device_id":"dev-2","approve":true,"actor":"test"}"#,
            ),
            ("GET", "/api/v1/settings/antigravity", ""),
            (
                "POST",
                "/api/v1/settings/antigravity",
                r#"{"default_thread_provider":"codex","default_thread_env_mode":"local","default_prompt_delivery":"queue","require_approval_for_new_devices":true}"#,
            ),
        ];

        for (method, path, body) in calls {
            let req = if method == "GET" {
                format!(
                    "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer SRX-APPROVED-T3\r\n\r\n"
                )
            } else {
                format!(
                    "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer SRX-APPROVED-T3\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            };
            let resp = http_call(port, &req).await;
            assert!(
                resp.starts_with("HTTP/1.1 200 OK"),
                "expected 200 OK for {method} {path}, got: {resp}"
            );
            if path == "/api/v1/settings/antigravity" {
                assert!(
                    resp.contains(r#""default_thread_provider":"codex""#),
                    "{resp}"
                );
                assert!(
                    resp.contains(r#""require_approval_for_new_devices":true"#),
                    "{resp}"
                );
                assert!(resp.contains(r#""control_plane_port":3773"#), "{resp}");
            }
        }

        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn live_gateway_quota_pool_and_apply_patch_routes_and_kiosk_403() {
        use srx_proto::rpc_kind::{CMD_POOL_ACTION, CMD_POOL_STATUS, CMD_QUOTA_SUMMARY};

        let state_dir = temp_dir("qr");
        let sock_path = state_dir.join("client.sock");
        let _ = std::fs::remove_file(&sock_path);
        let uds = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        std::thread::spawn(move || {
            for conn in uds.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_hdr, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [9u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let Ok(sh_bytes) = postcard::to_allocvec(&sh) else {
                        return;
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: sh_bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let body = match env.kind {
                            CMD_QUOTA_SUMMARY => serde_json::json!({
                                "quota_revision": 7,
                                "active_provider": "openai",
                                "active_account_fp": "a1b2c3d4e5f6",
                                "quarantined_accounts": 0,
                                "draining_accounts": 1,
                                "windows": [{
                                    "account_fp": "a1b2c3d4e5f6",
                                    "provider": "openai",
                                    "handle_label": "work",
                                    "window_kind": "rolling_5h",
                                    "billing_class": "quota_pack",
                                    "trust_ring": "org_zdr",
                                    "source": "official_header",
                                    "draining": true,
                                    "limit_requests": 100,
                                    "remaining_requests": 25,
                                    "limit_tokens": 1000,
                                    "remaining_tokens": 250,
                                    "reset_at_ns": null,
                                    "staleness_ms": 10,
                                    "updated_ns": 100
                                }]
                            })
                            .to_string()
                            .into_bytes(),
                            CMD_POOL_STATUS => serde_json::json!({
                                "quota_revision": 7,
                                "accounts": [{
                                    "account_fp": "a1b2c3d4e5f6",
                                    "provider": "openai",
                                    "handle_label": "work",
                                    "auth_kind": "oauth",
                                    "trust_ring": "org_zdr",
                                    "status": "active",
                                    "draining": true,
                                    "reason_code": null,
                                    "consecutive_faults": 0,
                                    "weight": 100,
                                    "token_epoch": 2,
                                    "cooldown_until_ns": null,
                                    "updated_ns": 100
                                }]
                            })
                            .to_string()
                            .into_bytes(),
                            CMD_POOL_ACTION => serde_json::json!({
                                "ok": true,
                                "action": "drain",
                                "account_fp": "a1b2c3d4e5f6",
                                "token_epoch": 2,
                                "quota_revision": 8,
                                "detail": "account marked draining"
                            })
                            .to_string()
                            .into_bytes(),
                            CMD_WORKTREE_LIST => b"[]".to_vec(),
                            _ => b"{}".to_vec(),
                        };
                        let resp = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::empty(),
                            send_seq,
                            &resp,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("quota-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        let qsum = http_call(
            port,
            "GET /api/v1/quota/summary HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer quota-tok\r\n\r\n",
        )
        .await;
        assert!(qsum.starts_with("HTTP/1.1 200 OK"), "qsum={qsum}");
        assert!(qsum.contains("\"quota_revision\":7"), "qsum={qsum}");
        assert!(qsum.contains("\"official_header\""), "qsum={qsum}");

        let pstat = http_call(
            port,
            "GET /api/v1/auth/pool HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer quota-tok\r\n\r\n",
        )
        .await;
        assert!(pstat.starts_with("HTTP/1.1 200 OK"), "pstat={pstat}");
        assert!(pstat.contains("a1b2c3d4e5f6"), "pstat={pstat}");
        assert!(pstat.contains("org_zdr"), "pstat={pstat}");

        let act_body = r#"{"action":"drain","provider":"openai","account_fp":"a1b2c3d4e5f6"}"#;
        let act_req = format!(
            "POST /api/v1/auth/pool/action HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer quota-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{act_body}",
            act_body.len()
        );
        let act_resp = http_call(port, &act_req).await;
        assert!(
            act_resp.starts_with("HTTP/1.1 200 OK"),
            "act_resp={act_resp}"
        );
        assert!(act_resp.contains("\"ok\":true"), "act_resp={act_resp}");

        let kiosk_act = format!(
            "POST /api/v1/auth/pool/action HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer quota-tok\r\nX-Srx-Surface: tv_kiosk\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{act_body}",
            act_body.len()
        );
        let kiosk_act_resp = http_call(port, &kiosk_act).await;
        assert!(
            kiosk_act_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "kiosk_act_resp={kiosk_act_resp}"
        );

        let big = format!(
            "{{\"action\":\"drain\",\"provider\":\"openai\",\"account_fp\":\"{}\"}}",
            "a".repeat(17 * 1024)
        );
        let big_req = format!(
            "POST /api/v1/auth/pool/action HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer quota-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{big}",
            big.len()
        );
        let big_resp = http_call(port, &big_req).await;
        assert!(
            big_resp.starts_with("HTTP/1.1 413 Payload Too Large"),
            "big_resp={big_resp}"
        );

        let patch_body = r#"{"worktree_id":"wt-1","patch":"--- a/x\n+++ b/x\n"}"#;
        let kiosk_patch = format!(
            "POST /api/v1/worktrees/apply-patch HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer quota-tok\r\nX-Srx-Surface: tv_kiosk\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{patch_body}",
            patch_body.len()
        );
        let kiosk_patch_resp = http_call(port, &kiosk_patch).await;
        assert!(
            kiosk_patch_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "kiosk_patch_resp={kiosk_patch_resp}"
        );

        let bad_patch =
            r#"{"worktree_id":"wt-1","patch":"--- a/../escape.txt\n+++ b/../escape.txt\n"}"#;
        let bad_patch_req = format!(
            "POST /api/v1/worktrees/apply-patch HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer quota-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad_patch}",
            bad_patch.len()
        );
        let bad_patch_resp = http_call(port, &bad_patch_req).await;
        assert!(
            bad_patch_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "bad_patch_resp={bad_patch_resp}"
        );

        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn live_gateway_files_and_media_range_svg_security_and_symlink_denial() {
        let state_dir = temp_dir("mf");
        let wt_dir = temp_dir("mw");
        let outside_dir = temp_dir("mo");

        std::fs::write(wt_dir.join("README.md"), "hello sharbh files\n")
            .unwrap_or_else(|e| panic!("write README: {e}"));
        std::fs::write(wt_dir.join(".env"), "SECRET=hidden-env")
            .unwrap_or_else(|e| panic!("write .env: {e}"));
        std::fs::write(wt_dir.join("sample.png"), b"0123456789abcdef")
            .unwrap_or_else(|e| panic!("write sample.png: {e}"));
        std::fs::write(wt_dir.join("large.png"), vec![b'z'; 4 * 1024 * 1024 + 7])
            .unwrap_or_else(|e| panic!("write large.png: {e}"));
        std::fs::write(
            wt_dir.join("logo.svg"),
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>"#,
        )
        .unwrap_or_else(|e| panic!("write logo.svg: {e}"));
        std::fs::write(
            wt_dir.join("xss.svg"),
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/><script>alert(1)</script></svg>"#,
        )
        .unwrap_or_else(|e| panic!("write xss.svg: {e}"));
        std::fs::write(outside_dir.join("secret.txt"), "OUTSIDE_SECRET_DO_NOT_LEAK")
            .unwrap_or_else(|e| panic!("write outside secret: {e}"));
        std::os::unix::fs::symlink(outside_dir.join("secret.txt"), wt_dir.join("escape.txt"))
            .unwrap_or_else(|e| panic!("symlink escape.txt: {e}"));
        std::os::unix::fs::symlink(outside_dir.join("secret.txt"), wt_dir.join("escape.png"))
            .unwrap_or_else(|e| panic!("symlink escape.png: {e}"));

        let wt_list_body = serde_json::to_vec(&vec![srx_proto::WorktreeRecord {
            id: "wt-1".to_owned(),
            slug: "wt-1".to_owned(),
            branch: "main".to_owned(),
            path: wt_dir.to_string_lossy().into_owned(),
            base_ref: "main".to_owned(),
            card_state: srx_proto::WorktreeCardState::InProgress,
            created_ns: 1,
            updated_ns: 1,
        }])
        .unwrap_or_else(|e| panic!("encode wt list: {e}"));

        let sock_path = state_dir.join("client.sock");
        let _ = std::fs::remove_file(&sock_path);
        let uds = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        std::thread::spawn(move || {
            for conn in uds.incoming().flatten() {
                let wt_list_body = wt_list_body.clone();
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_hdr, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [7u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let Ok(sh_bytes) = postcard::to_allocvec(&sh) else {
                        return;
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: sh_bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let body = match env.kind {
                            CMD_WORKTREE_LIST => wt_list_body.clone(),
                            _ => b"{}".to_vec(),
                        };
                        let resp = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::empty(),
                            send_seq,
                            &resp,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("media-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        let list = http_call(
            port,
            "GET /api/v1/files HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer media-tok\r\n\r\n",
        )
        .await;
        assert!(list.starts_with("HTTP/1.1 200 OK"), "list={list}");
        assert!(list.contains("\"is_dir\":true"), "list={list}");
        assert!(list.contains("README.md"), "list={list}");
        assert!(!list.contains("\".env\""), "list leaked .env: {list}");
        assert!(
            !list.contains("escape.txt"),
            "list leaked symlink escape.txt: {list}"
        );

        let readme = http_call(
            port,
            "GET /api/v1/files/README.md HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer media-tok\r\n\r\n",
        )
        .await;
        assert!(readme.starts_with("HTTP/1.1 200 OK"), "readme={readme}");
        assert!(readme.contains("hello sharbh files"), "readme={readme}");

        let sym_file = http_call(
            port,
            "GET /api/v1/files/escape.txt HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer media-tok\r\n\r\n",
        )
        .await;
        assert!(
            sym_file.starts_with("HTTP/1.1 403 Forbidden"),
            "sym_file={sym_file}"
        );
        assert!(!sym_file.contains("OUTSIDE_SECRET_DO_NOT_LEAK"));

        let trav = http_call(
            port,
            "GET /api/v1/files/../secret.txt HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer media-tok\r\n\r\n",
        )
        .await;
        assert!(trav.starts_with("HTTP/1.1 400 Bad Request"), "trav={trav}");
        assert!(!trav.contains("OUTSIDE_SECRET_DO_NOT_LEAK"));

        let png_range = http_call(
            port,
            "GET /api/v1/media/sample.png HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer media-tok\r\nRange: bytes=2-9\r\n\r\n",
        )
        .await;
        assert!(
            png_range.starts_with("HTTP/1.1 206 Partial Content"),
            "png_range={png_range}"
        );
        assert!(
            png_range.contains("Content-Range: bytes 2-9/16"),
            "png_range={png_range}"
        );
        assert!(
            png_range.contains("Content-Type: image/png"),
            "png_range={png_range}"
        );
        assert!(
            png_range.contains("Content-Security-Policy: default-src 'none'; sandbox"),
            "png_range={png_range}"
        );
        assert!(
            png_range.contains("X-Content-Type-Options: nosniff"),
            "png_range={png_range}"
        );
        assert!(
            png_range.ends_with("\r\n\r\n23456789"),
            "png_range={png_range}"
        );

        let large_full = http_call(
            port,
            "GET /api/v1/media/large.png HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer media-tok\r\n\r\n",
        )
        .await;
        let (large_head, large_body) = large_full
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("large_full has no header end"));
        assert!(
            large_head.starts_with("HTTP/1.1 200 OK"),
            "large_head={large_head}"
        );
        assert!(
            large_head.contains("Content-Length: 4194311"),
            "large_head={large_head}"
        );
        assert!(
            !large_head.contains("Content-Range:"),
            "large_head={large_head}"
        );
        assert_eq!(large_body.len(), 4 * 1024 * 1024 + 7);

        let logo_svg = http_call(
            port,
            "GET /api/v1/media/logo.svg HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer media-tok\r\nRange: bytes=0-15\r\n\r\n",
        )
        .await;
        assert!(
            logo_svg.starts_with("HTTP/1.1 206 Partial Content"),
            "logo_svg={logo_svg}"
        );
        assert!(
            logo_svg.contains("Content-Type: image/svg+xml"),
            "logo_svg={logo_svg}"
        );
        assert!(
            logo_svg.ends_with("\r\n\r\n<svg xmlns=\"http"),
            "logo_svg={logo_svg}"
        );

        let xss_svg = http_call(
            port,
            "GET /api/v1/media/xss.svg HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer media-tok\r\nRange: bytes=0-15\r\n\r\n",
        )
        .await;
        assert!(
            xss_svg.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "xss_svg={xss_svg}"
        );
        assert!(!xss_svg.contains("<script>"));

        let sym_media = http_call(
            port,
            "GET /api/v1/media/escape.png HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer media-tok\r\n\r\n",
        )
        .await;
        assert!(
            sym_media.starts_with("HTTP/1.1 403 Forbidden"),
            "sym_media={sym_media}"
        );
        assert!(!sym_media.contains("OUTSIDE_SECRET_DO_NOT_LEAK"));

        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&wt_dir);
        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    struct ShutdownGuard(Arc<Notify>);
    impl Drop for ShutdownGuard {
        fn drop(&mut self) {
            self.0.notify_waiters();
        }
    }

    #[tokio::test]
    async fn live_gateway_propagates_traceparent_and_x_srx_trace_id_as_ext_tag_trace_ctx() {
        use srx_proto::rpc_kind::{CMD_POOL_STATUS, CMD_QUOTA_SUMMARY};
        use srx_proto::{EXT_TAG_TRACE_CTX, TraceContext, decode_ext_tlv};

        type RecordedRpcs = Arc<Mutex<Vec<(u16, Vec<u8>)>>>;
        let state_dir = temp_dir("tr");
        let recorded: RecordedRpcs = Arc::new(Mutex::new(Vec::new()));
        let recorded_srv = Arc::clone(&recorded);
        let sock_path = state_dir.join("client.sock");
        let _ = std::fs::remove_file(&sock_path);
        let uds = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        std::thread::spawn(move || {
            for conn in uds.incoming().flatten() {
                let recorded_conn = Arc::clone(&recorded_srv);
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_hdr, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [3u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let Ok(sh_bytes) = postcard::to_allocvec(&sh) else {
                        return;
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: sh_bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        if let Ok(mut guard) = recorded_conn.lock() {
                            guard.push((env.kind, env.ext_bytes.clone()));
                        }
                        let body = match env.kind {
                            CMD_QUOTA_SUMMARY => serde_json::json!({
                                "quota_revision": 1,
                                "active_provider": null,
                                "active_account_fp": null,
                                "quarantined_accounts": 0,
                                "draining_accounts": 0,
                                "windows": []
                            })
                            .to_string()
                            .into_bytes(),
                            CMD_POOL_STATUS => serde_json::json!({
                                "quota_revision": 1,
                                "accounts": []
                            })
                            .to_string()
                            .into_bytes(),
                            _ => b"{}".to_vec(),
                        };
                        let resp = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::empty(),
                            send_seq,
                            &resp,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("trace-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let _guard = ShutdownGuard(Arc::clone(&shutdown));
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        let r1 = http_call(
            port,
            "GET /api/v1/quota/summary HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer trace-tok\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n",
        )
        .await;
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "r1={r1}");

        let r2 = http_call(
            port,
            "GET /api/v1/auth/pool HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer trace-tok\r\nX-Srx-Trace-Id: 4bf92f3577b34da6a3ce929d0e0e4736\r\n\r\n",
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 200 OK"), "r2={r2}");

        let r3 = http_call(
            port,
            "GET /api/v1/quota/summary HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer trace-tok\r\ntraceparent: 00-00000000000000000000000000000000-00f067aa0ba902b7-01\r\nX-Srx-Trace-Id: NOT-VALID-HEX\r\n\r\n",
        )
        .await;
        assert!(r3.starts_with("HTTP/1.1 200 OK"), "r3={r3}");

        let calls: Vec<(u16, Vec<u8>)> = recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(k, _)| *k == CMD_QUOTA_SUMMARY || *k == CMD_POOL_STATUS)
            .cloned()
            .collect();
        assert_eq!(calls.len(), 3, "calls={calls:?}");
        assert_eq!(calls[0].0, CMD_QUOTA_SUMMARY);
        let e1 = decode_ext_tlv(&calls[0].1, &[EXT_TAG_TRACE_CTX])
            .unwrap_or_else(|e| panic!("decode tlv1: {e}"));
        let tc1 =
            TraceContext::from_ext_bytes(&e1[0].value).unwrap_or_else(|| panic!("missing tc1"));
        assert_eq!(
            tc1.trace_id.0,
            [
                0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e,
                0x47, 0x36
            ]
        );
        assert_eq!(
            tc1.span_id.0,
            [0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]
        );

        assert_eq!(calls[1].0, CMD_POOL_STATUS);
        let e2 = decode_ext_tlv(&calls[1].1, &[EXT_TAG_TRACE_CTX])
            .unwrap_or_else(|e| panic!("decode tlv2: {e}"));
        let tc2 =
            TraceContext::from_ext_bytes(&e2[0].value).unwrap_or_else(|| panic!("missing tc2"));
        assert_eq!(tc2.trace_id.0, tc1.trace_id.0);
        assert_ne!(tc2.span_id.0, [0u8; 8]);

        assert_eq!(calls[2].0, CMD_QUOTA_SUMMARY);
        assert!(
            calls[2].1.is_empty(),
            "expected empty ext_bytes for invalid trace headers"
        );

        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn live_gateway_sse_emits_quota_event_only_when_quota_revision_advances() {
        use srx_proto::CMD_RUN_LIST;
        use srx_proto::rpc_kind::CMD_QUOTA_SUMMARY;
        use std::sync::atomic::{AtomicU64, Ordering};

        let state_dir = temp_dir("sq");
        let rev = Arc::new(AtomicU64::new(5));
        let rev_srv = Arc::clone(&rev);
        let sock_path = state_dir.join("client.sock");
        let _ = std::fs::remove_file(&sock_path);
        let uds = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        std::thread::spawn(move || {
            for conn in uds.incoming().flatten() {
                let rev_conn = Arc::clone(&rev_srv);
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_hdr, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [4u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let Ok(sh_bytes) = postcard::to_allocvec(&sh) else {
                        return;
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: sh_bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let body = match env.kind {
                            CMD_QUOTA_SUMMARY => serde_json::json!({
                                "quota_revision": rev_conn.load(Ordering::SeqCst),
                                "active_provider": "openai",
                                "active_account_fp": "a1b2c3d4e5f6",
                                "quarantined_accounts": 0,
                                "draining_accounts": 0,
                                "windows": []
                            })
                            .to_string()
                            .into_bytes(),
                            CMD_WORKTREE_LIST | CMD_SESSION_LIST | CMD_RUN_LIST
                            | CMD_APPROVAL_LIST => b"[]".to_vec(),
                            _ => b"{}".to_vec(),
                        };
                        let resp = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::empty(),
                            send_seq,
                            &resp,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("sse-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let _guard = ShutdownGuard(Arc::clone(&shutdown));
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        let mut client = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("connect sse: {e}"));
        client
            .write_all(
                b"GET /api/v1/events/sse HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer sse-tok\r\n\r\n",
            )
            .await
            .unwrap_or_else(|e| panic!("write sse req: {e}"));

        let mut buf = String::new();
        let mut tmp = [0u8; 4096];
        let snap_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < snap_deadline {
            match tokio::time::timeout(Duration::from_millis(250), client.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
                    if buf.contains("event: snapshot") && buf.contains("\"quota_revision\":5") {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(
            buf.contains("event: snapshot") && buf.contains("\"quota_revision\":5"),
            "expected initial snapshot rev=5, got: {buf}"
        );
        assert!(
            !buf.contains("event: quota"),
            "unexpected quota event before revision bump: {buf}"
        );

        let idle_deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
        while tokio::time::Instant::now() < idle_deadline {
            match tokio::time::timeout(Duration::from_millis(200), client.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => buf.push_str(&String::from_utf8_lossy(&tmp[..n])),
                _ => {}
            }
        }
        assert!(
            !buf.contains("event: quota"),
            "unexpected quota event while revision stayed 5: {buf}"
        );

        rev.store(6, Ordering::SeqCst);
        let bump_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < bump_deadline {
            match tokio::time::timeout(Duration::from_millis(250), client.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
                    if buf.contains("event: quota") && buf.contains("\"quota_revision\":6") {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(
            buf.contains("event: quota") && buf.contains("\"quota_revision\":6"),
            "expected quota event rev=6 after bump, got: {buf}"
        );

        shutdown.notify_waiters();
        drop(client);
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn live_gateway_sse_v2_streams_quota_updated_push_from_events_subscribe() {
        use srx_proto::{CMD_EVENTS_SUBSCRIBE, DaemonEventFrame};

        let state_dir = temp_dir("q2");
        let sock_path = state_dir.join("client.sock");
        let _ = std::fs::remove_file(&sock_path);
        let uds = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        std::thread::spawn(move || {
            for conn in uds.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_hdr, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [8u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let Ok(sh_bytes) = postcard::to_allocvec(&sh) else {
                        return;
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: sh_bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let ack_body = if env.kind == CMD_EVENTS_SUBSCRIBE {
                            br#"{"subscribed":true,"resync_required":false}"#.to_vec()
                        } else {
                            b"{}".to_vec()
                        };
                        let ack = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: ack_body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::empty(),
                            send_seq,
                            &ack,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                        if env.kind == CMD_EVENTS_SUBSCRIBE {
                            let ev = DaemonEventFrame {
                                seq: 11,
                                topic: "quota.updated".to_owned(),
                                payload_json: r#"{"quota_revision":9}"#.to_owned(),
                            };
                            let Ok(ev_bytes) = serde_json::to_vec(&ev) else {
                                break;
                            };
                            let push = RpcEnvelope {
                                proto_version: ProtoVersion::CURRENT,
                                kind: CMD_EVENTS_SUBSCRIBE,
                                body_bytes: ev_bytes,
                                ext_bytes: Vec::new(),
                            };
                            if write_wire_frame(
                                &mut stream,
                                SocketPlane::Client,
                                FrameFlags::empty(),
                                send_seq,
                                &push,
                                false,
                            )
                            .is_err()
                            {
                                break;
                            }
                            std::thread::sleep(Duration::from_secs(4));
                            break;
                        }
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("v2-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let _guard = ShutdownGuard(Arc::clone(&shutdown));
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        // Brief pause so DaemonEventBroker finishes its initial UDS subscribe + push ingest.
        tokio::time::sleep(Duration::from_millis(120)).await;

        let mut client = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("connect sse v2: {e}"));
        client
            .write_all(
                b"GET /api/v1/events/sse?protocol=v2 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer v2-tok\r\n\r\n",
            )
            .await
            .unwrap_or_else(|e| panic!("write sse v2 req: {e}"));

        let mut buf = String::new();
        let mut tmp = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(250), client.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
                    if buf.contains("id: 11")
                        && buf.contains("event: quota.updated")
                        && buf.contains(r#"data: {"quota_revision":9}"#)
                    {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(
            buf.contains("id: 11")
                && buf.contains("event: quota.updated")
                && buf.contains(r#"data: {"quota_revision":9}"#),
            "expected SSE v2 quota.updated event, got: {buf}"
        );

        shutdown.notify_waiters();
        drop(client);
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    async fn read_ws_text_frame(
        ws: &mut TcpStream,
        buf: &mut Vec<u8>,
        timeout: Duration,
    ) -> Option<String> {
        let mut tmp = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if buf.len() >= 2 {
                let opcode = buf[0] & 0x0f;
                let len0 = (buf[1] & 0x7f) as usize;
                let (hdr_len, plen) = if len0 < 126 {
                    (2, len0)
                } else if len0 == 126 {
                    if buf.len() < 4 {
                        (4, usize::MAX)
                    } else {
                        (4, u16::from_be_bytes([buf[2], buf[3]]) as usize)
                    }
                } else {
                    return None;
                };
                if plen != usize::MAX && buf.len() >= hdr_len + plen {
                    let payload = buf[hdr_len..hdr_len + plen].to_vec();
                    buf.drain(..hdr_len + plen);
                    if opcode == 0x1 {
                        return Some(String::from_utf8_lossy(&payload).into_owned());
                    }
                    continue;
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let n = tokio::time::timeout(remaining, ws.read(&mut tmp))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    #[tokio::test]
    async fn live_gateway_v2_sessions_read_and_ws_v2_streams_json_and_single_exit_frame() {
        use srx_proto::{CMD_SESSION_READ_V2, SessionReadV2Req, SessionReadV2Resp};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let state_dir = temp_dir("v2-pty-ws");
        let sock_path = state_dir.join("client.sock");
        let listener_uds = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        let ws_poll = Arc::new(AtomicUsize::new(0));
        let ws_poll_c = Arc::clone(&ws_poll);
        let seen_gens = Arc::new(Mutex::new(Vec::<Option<u64>>::new()));
        let seen_gens_c = Arc::clone(&seen_gens);

        std::thread::spawn(move || {
            for conn in listener_uds.incoming().flatten() {
                let ws_poll = Arc::clone(&ws_poll_c);
                let seen_gens = Arc::clone(&seen_gens_c);
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let offered =
                        postcard::from_bytes::<srx_proto::ClientHello>(&hello_env.body_bytes)
                            .map(|h| h.client_caps)
                            .unwrap_or(0);
                    assert_ne!(
                        offered & srx_proto::CapFlags::PTY_CURSOR_V1.bits(),
                        0,
                        "expected gateway to advertise CapFlags::PTY_CURSOR_V1"
                    );
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [0x21u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: offered & srx_proto::CapFlags::PTY_CURSOR_V1.bits(),
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: postcard::to_allocvec(&sh).unwrap_or_default(),
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let body = match env.kind {
                            CMD_PAIR_LIST => {
                                let rec = PairedDeviceRecord {
                                    id: "dev-v2".to_owned(),
                                    surface: "mobile".to_owned(),
                                    ticket_code: "SRX-PAIR-V2".to_owned(),
                                    revoked: false,
                                    approved: true,
                                    created_ns: 0,
                                    expires_ns: i64::MAX / 2,
                                };
                                serde_json::to_vec(&vec![rec]).unwrap_or_default()
                            }
                            CMD_SESSION_READ_V2 => {
                                let req: SessionReadV2Req = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or_else(|e| panic!("decode v2 req: {e}"));
                                if req.session_id == "rest-s1" {
                                    serde_json::to_vec(&SessionReadV2Resp {
                                        session_id: "rest-s1".to_owned(),
                                        generation: 9,
                                        next_seq: 14,
                                        oldest_available_seq: 3,
                                        truncated: true,
                                        data_utf8: "REST_V2".to_owned(),
                                        alive: true,
                                        exit_code: None,
                                    })
                                    .unwrap_or_default()
                                } else {
                                    seen_gens
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .push(req.expected_generation);
                                    let idx = ws_poll.fetch_add(1, Ordering::SeqCst);
                                    let resp = match idx {
                                        0 => SessionReadV2Resp {
                                            session_id: "s1".to_owned(),
                                            generation: 4,
                                            next_seq: 2,
                                            oldest_available_seq: 0,
                                            truncated: false,
                                            data_utf8: "CHUNK_1".to_owned(),
                                            alive: true,
                                            exit_code: None,
                                        },
                                        _ => SessionReadV2Resp {
                                            session_id: "s1".to_owned(),
                                            generation: 5,
                                            next_seq: 3,
                                            oldest_available_seq: 0,
                                            truncated: false,
                                            data_utf8: String::new(),
                                            alive: false,
                                            exit_code: Some(0),
                                        },
                                    };
                                    serde_json::to_vec(&resp).unwrap_or_default()
                                }
                            }
                            _ => b"[]".to_vec(),
                        };
                        let resp_env = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::RESPONSE,
                            send_seq,
                            &resp_env,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("v2-pty-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let _guard = ShutdownGuard(Arc::clone(&shutdown));
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        // 1. POST /api/v2/sessions/read forwards CMD_SESSION_READ_V2 and returns JSON.
        let body = r#"{"session_id":"rest-s1","after_seq":5,"expected_generation":9}"#;
        let req = format!(
            "POST /api/v2/sessions/read HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer v2-pty-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let raw_resp = http_call(port, &req).await;
        assert!(raw_resp.starts_with("HTTP/1.1 200 OK"), "{raw_resp}");
        let json_body = raw_resp.split("\r\n\r\n").nth(1).unwrap_or("");
        let parsed: SessionReadV2Resp = serde_json::from_str(json_body)
            .unwrap_or_else(|e| panic!("json: {e} body={json_body}"));
        assert_eq!(parsed.generation, 9);
        assert_eq!(parsed.next_seq, 14);
        assert_eq!(parsed.oldest_available_seq, 3);
        assert!(parsed.truncated);
        assert_eq!(parsed.data_utf8, "REST_V2");

        // 2. GET /api/v1/sessions/ws?id=s1&protocol=v2 streams JSON frames + single exit frame.
        let mut ws = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("ws connect: {e}"));
        let upgrade = "GET /api/v1/sessions/ws?id=s1&protocol=v2&token=v2-pty-tok HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        ws.write_all(upgrade.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("ws write: {e}"));
        let mut acc = Vec::new();
        let mut tmp = [0u8; 2048];
        let hdr_end = loop {
            let n = tokio::time::timeout(Duration::from_secs(2), ws.read(&mut tmp))
                .await
                .unwrap_or_else(|_| panic!("ws hdr timeout"))
                .unwrap_or_else(|e| panic!("ws hdr read: {e}"));
            acc.extend_from_slice(&tmp[..n]);
            if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        assert!(String::from_utf8_lossy(&acc[..hdr_end]).starts_with("HTTP/1.1 101"));
        let mut ws_buf = acc[hdr_end + 4..].to_vec();

        let f1 = read_ws_text_frame(&mut ws, &mut ws_buf, Duration::from_secs(2))
            .await
            .unwrap_or_else(|| panic!("missing ws v2 frame 1"));
        let p1: SessionReadV2Resp =
            serde_json::from_str(&f1).unwrap_or_else(|e| panic!("f1 json: {e} raw={f1}"));
        assert_eq!(p1.generation, 4);
        assert_eq!(p1.data_utf8, "CHUNK_1");
        assert!(p1.alive);

        let f2 = read_ws_text_frame(&mut ws, &mut ws_buf, Duration::from_secs(2))
            .await
            .unwrap_or_else(|| panic!("missing ws v2 exit frame"));
        let p2: SessionReadV2Resp =
            serde_json::from_str(&f2).unwrap_or_else(|e| panic!("f2 json: {e} raw={f2}"));
        assert_eq!(p2.generation, 5);
        assert!(!p2.alive);
        assert_eq!(p2.exit_code, Some(0));

        // Polling continues, yet no duplicate exit frame is emitted.
        let dup = read_ws_text_frame(&mut ws, &mut ws_buf, Duration::from_millis(220)).await;
        assert!(
            dup.is_none(),
            "expected no duplicate exit frame, got {dup:?}"
        );
        assert!(
            ws_poll.load(Ordering::SeqCst) >= 3,
            "expected additional daemon poll after exit"
        );
        let gens = seen_gens.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(gens[0], None);
        assert_eq!(gens[1], Some(4));
        assert_eq!(gens[2], Some(5));

        shutdown.notify_waiters();
        drop(ws);
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn live_gateway_p256_decide_signed_returns_404_409_403_429_and_502_rollback() {
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        use srx_proto::{
            ApprovalDecideReq, ApprovalDecideSignedReq, CMD_APPROVAL_DECIDE, PendingApprovalRecord,
        };
        use std::sync::atomic::{AtomicBool, Ordering};

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .unwrap_or_else(|_| panic!("generate pkcs8"));
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap_or_else(|_| panic!("from_pkcs8"));
        let pk_hex = hex_encode(kp.public_key().as_ref());

        let state_dir = temp_dir("p256-live");
        let sock_path = state_dir.join("client.sock");
        let listener_uds = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));

        let mut list = vec![
            PendingApprovalRecord {
                id: "appr-done".to_owned(),
                session_id: Some("s1".to_owned()),
                title: "already decided".to_owned(),
                scope: "exec".to_owned(),
                status: "approved".to_owned(),
                created_ns: 0,
                decided_ns: Some(1),
                thread_id: None,
                action_digest: None,
                action_risk: None,
                payload_blake3: None,
                assurance_ext: None,
            },
            PendingApprovalRecord {
                id: "appr-flaky".to_owned(),
                session_id: Some("s1".to_owned()),
                title: "flaky".to_owned(),
                scope: "exec".to_owned(),
                status: "pending".to_owned(),
                created_ns: 0,
                decided_ns: None,
                thread_id: None,
                action_digest: None,
                action_risk: None,
                payload_blake3: None,
                assurance_ext: None,
            },
        ];
        for i in 0..256 {
            list.push(PendingApprovalRecord {
                id: format!("appr-{i}"),
                session_id: None,
                title: "cap".to_owned(),
                scope: "exec".to_owned(),
                status: "pending".to_owned(),
                created_ns: 0,
                decided_ns: None,
                thread_id: None,
                action_digest: None,
                action_risk: None,
                payload_blake3: None,
                assurance_ext: None,
            });
        }
        let approvals = Arc::new(Mutex::new(list));
        let approvals_c = Arc::clone(&approvals);
        let fail_flaky_once = Arc::new(AtomicBool::new(true));
        let fail_flaky_c = Arc::clone(&fail_flaky_once);

        std::thread::spawn(move || {
            for conn in listener_uds.incoming().flatten() {
                let approvals = Arc::clone(&approvals_c);
                let fail_flaky = Arc::clone(&fail_flaky_c);
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [0x33u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: postcard::to_allocvec(&sh).unwrap_or_default(),
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let mut flags = FrameFlags::RESPONSE;
                        let body = match env.kind {
                            CMD_PAIR_LIST => {
                                let rec = PairedDeviceRecord {
                                    id: "dev-ios".to_owned(),
                                    surface: "mobile".to_owned(),
                                    ticket_code: "SRX-PAIR-IOS".to_owned(),
                                    revoked: false,
                                    approved: true,
                                    created_ns: 0,
                                    expires_ns: i64::MAX / 2,
                                };
                                serde_json::to_vec(&vec![rec]).unwrap_or_default()
                            }
                            CMD_APPROVAL_LIST => {
                                let guard = approvals.lock().unwrap_or_else(|e| e.into_inner());
                                serde_json::to_vec(&*guard).unwrap_or_default()
                            }
                            CMD_APPROVAL_DECIDE => {
                                let req: ApprovalDecideReq =
                                    serde_json::from_slice(&env.body_bytes)
                                        .unwrap_or_else(|e| panic!("decode decide: {e}"));
                                if req.approval_id == "appr-flaky"
                                    && fail_flaky.swap(false, Ordering::SeqCst)
                                {
                                    flags |= FrameFlags::ERROR;
                                    b"{\"code\":\"backend\",\"message\":\"transient\"}".to_vec()
                                } else {
                                    serde_json::json!({ "id": req.approval_id, "status": "approved" })
                                        .to_string()
                                        .into_bytes()
                                }
                            }
                            _ => b"[]".to_vec(),
                        };
                        let resp_env = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            flags,
                            send_seq,
                            &resp_env,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("p256-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let _guard = ShutdownGuard(Arc::clone(&shutdown));
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        let post_signed = |aid: &str, nonce: &str| {
            let msg = format!("srx-approve-v1|{aid}|true|dev-ios|{nonce}");
            let sig = kp
                .sign(&rng, msg.as_bytes())
                .unwrap_or_else(|_| panic!("sign"));
            let payload = ApprovalDecideSignedReq {
                approval_id: aid.to_owned(),
                allow: true,
                actor: "ios".to_owned(),
                device_id: "dev-ios".to_owned(),
                nonce: nonce.to_owned(),
                key_alg: "p256".to_owned(),
                pubkey_hex: pk_hex.clone(),
                signature_hex: hex_encode(sig.as_ref()),
                biometric_verified: true,
            };
            let body = serde_json::to_string(&payload).unwrap_or_default();
            format!(
                "POST /api/v1/approvals/decide-signed HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer p256-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };

        // 1. Unknown approval_id -> 404.
        let r404 = http_call(port, &post_signed("appr-missing", "n-miss")).await;
        assert!(r404.starts_with("HTTP/1.1 404 Not Found"), "{r404}");

        // 2. Non-pending approval_id -> 409.
        let r409 = http_call(port, &post_signed("appr-done", "n-done")).await;
        assert!(r409.starts_with("HTTP/1.1 409 Conflict"), "{r409}");

        // 3. Backend failure -> 502, nonce rolled back so retry with same nonce returns 200.
        let r502 = http_call(port, &post_signed("appr-flaky", "n-flaky")).await;
        assert!(r502.starts_with("HTTP/1.1 502 Bad Gateway"), "{r502}");
        let r200 = http_call(port, &post_signed("appr-flaky", "n-flaky")).await;
        assert!(r200.starts_with("HTTP/1.1 200 OK"), "{r200}");

        // 4. Replay of succeeded nonce -> 403.
        let r403 = http_call(port, &post_signed("appr-flaky", "n-flaky")).await;
        assert!(r403.starts_with("HTTP/1.1 403 Forbidden"), "{r403}");

        // 5. Fill remaining 255 slots (256 total with n-flaky), then 257th returns 429 + Retry-After: 5.
        for i in 0..255 {
            let aid = format!("appr-{i}");
            let r = http_call(port, &post_signed(&aid, &format!("n-cap-{i}"))).await;
            assert!(r.starts_with("HTTP/1.1 200 OK"), "at {i}: {r}");
        }
        let r429 = http_call(port, &post_signed("appr-255", "n-cap-255")).await;
        assert!(r429.starts_with("HTTP/1.1 429 Too Many Requests"), "{r429}");
        assert!(
            r429.to_ascii_lowercase().contains("retry-after: 5"),
            "missing Retry-After: 5 in {r429}"
        );

        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn live_gateway_sse_v1_resync_required_for_evicted_or_ahead_last_event_id() {
        let state_dir = temp_dir("sse-rs");
        let writes = Arc::new(Mutex::new(Vec::new()));
        let read_sent = Arc::new(Mutex::new(false));
        spawn_mock_srxd(state_dir.clone(), writes, read_sent);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("sse-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let _guard = ShutdownGuard(Arc::clone(&shutdown));
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        // 1. Initial connection without Last-Event-ID gets snapshot from shared SseFanoutHub.
        let mut sse1 = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("connect sse1: {e}"));
        sse1.write_all(
            b"GET /api/v1/events/sse HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer sse-tok\r\n\r\n",
        )
        .await
        .unwrap_or_else(|e| panic!("write sse1: {e}"));
        let mut buf1 = String::new();
        let mut tmp = [0u8; 4096];
        let deadline1 = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline1 {
            match tokio::time::timeout(Duration::from_millis(200), sse1.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    buf1.push_str(&String::from_utf8_lossy(&tmp[..n]));
                    if buf1.contains("event: snapshot") {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(buf1.contains("event: snapshot"), "sse1={buf1}");
        drop(sse1);

        // 2. Reconnect with ahead/evicted Last-Event-ID emits event: resync_required + snapshot.
        let mut sse2 = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("connect sse2: {e}"));
        sse2.write_all(
            b"GET /api/v1/events/sse HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer sse-tok\r\nLast-Event-ID: 9999\r\n\r\n",
        )
        .await
        .unwrap_or_else(|e| panic!("write sse2: {e}"));
        let mut buf2 = String::new();
        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline2 {
            match tokio::time::timeout(Duration::from_millis(200), sse2.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    buf2.push_str(&String::from_utf8_lossy(&tmp[..n]));
                    if buf2.contains("event: resync_required") && buf2.contains("event: snapshot") {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(
            buf2.contains("event: resync_required")
                && buf2.contains("evicted_or_restarted")
                && buf2.contains("event: snapshot"),
            "sse2={buf2}"
        );

        shutdown.notify_waiters();
        drop(sse2);
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn live_gateway_v2_sessions_read_and_ws_v2_fall_back_to_v1_on_legacy_daemon() {
        use srx_proto::{CMD_SESSION_READ_V2, SessionReadReq, SessionReadV2Resp};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let state_dir = temp_dir("v2-leg");
        let sock_path = state_dir.join("client.sock");
        let listener_uds = std::os::unix::net::UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("bind uds: {e}"));
        let ws_poll = Arc::new(AtomicUsize::new(0));
        let ws_poll_c = Arc::clone(&ws_poll);

        std::thread::spawn(move || {
            for conn in listener_uds.incoming().flatten() {
                let ws_poll = Arc::clone(&ws_poll_c);
                std::thread::spawn(move || {
                    let mut stream = conn;
                    let mut recv_seq = StreamSeqTracker::new();
                    let Ok((_h, hello_env)) = read_wire_frame(&mut stream, true, &mut recv_seq)
                    else {
                        return;
                    };
                    if hello_env.kind != KIND_CLIENT_HELLO {
                        return;
                    }
                    let offered =
                        postcard::from_bytes::<srx_proto::ClientHello>(&hello_env.body_bytes)
                            .map(|h| h.client_caps)
                            .unwrap_or(0);
                    assert_ne!(
                        offered & srx_proto::CapFlags::PTY_CURSOR_V1.bits(),
                        0,
                        "expected gateway to advertise CapFlags::PTY_CURSOR_V1"
                    );
                    let sh = ServerHello {
                        negotiated: ProtoVersion::CURRENT,
                        daemon_nonce: [0x22u8; 32],
                        requires_reconnect_mac: false,
                        session_caps: 0,
                    };
                    let sh_env = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: KIND_SERVER_HELLO,
                        body_bytes: postcard::to_allocvec(&sh).unwrap_or_default(),
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        0,
                        &sh_env,
                        true,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                        return;
                    }
                    let mut send_seq = 1u64;
                    while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                        let mut flags = FrameFlags::RESPONSE;
                        let body = match env.kind {
                            CMD_PAIR_LIST => {
                                let rec = PairedDeviceRecord {
                                    id: "dev-leg".to_owned(),
                                    surface: "mobile".to_owned(),
                                    ticket_code: "SRX-PAIR-LEG".to_owned(),
                                    revoked: false,
                                    approved: true,
                                    created_ns: 0,
                                    expires_ns: i64::MAX / 2,
                                };
                                serde_json::to_vec(&vec![rec]).unwrap_or_default()
                            }
                            CMD_SESSION_READ_V2 => {
                                flags |= FrameFlags::ERROR;
                                b"{\"code\":\"unsupported\",\"message\":\"legacy daemon\"}".to_vec()
                            }
                            CMD_SESSION_READ => {
                                let req: SessionReadReq = serde_json::from_slice(&env.body_bytes)
                                    .unwrap_or_else(|e| panic!("decode v1 req: {e}"));
                                if req.session_id == "rest-s1" {
                                    serde_json::to_vec(&SessionReadResp {
                                        session_id: "rest-s1".to_owned(),
                                        next_seq: 7,
                                        data_utf8: "LEGACY_REST".to_owned(),
                                        alive: true,
                                        exit_code: None,
                                    })
                                    .unwrap_or_default()
                                } else {
                                    let idx = ws_poll.fetch_add(1, Ordering::SeqCst);
                                    let resp = match idx {
                                        0 => SessionReadResp {
                                            session_id: "s1".to_owned(),
                                            next_seq: 2,
                                            data_utf8: "LEGACY_WS".to_owned(),
                                            alive: true,
                                            exit_code: None,
                                        },
                                        _ => SessionReadResp {
                                            session_id: "s1".to_owned(),
                                            next_seq: 3,
                                            data_utf8: String::new(),
                                            alive: false,
                                            exit_code: Some(0),
                                        },
                                    };
                                    serde_json::to_vec(&resp).unwrap_or_default()
                                }
                            }
                            _ => b"[]".to_vec(),
                        };
                        let resp_env = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes: body,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            flags,
                            send_seq,
                            &resp_env,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        send_seq = send_seq.saturating_add(1);
                    }
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("leg-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let _guard = ShutdownGuard(Arc::clone(&shutdown));
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        // 1. POST /api/v2/sessions/read falls back to CMD_SESSION_READ and projects v2 JSON.
        let body = r#"{"session_id":"rest-s1","after_seq":0}"#;
        let req = format!(
            "POST /api/v2/sessions/read HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer leg-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let raw_resp = http_call(port, &req).await;
        assert!(raw_resp.starts_with("HTTP/1.1 200 OK"), "{raw_resp}");
        let json_body = raw_resp.split("\r\n\r\n").nth(1).unwrap_or("");
        let parsed: SessionReadV2Resp = serde_json::from_str(json_body)
            .unwrap_or_else(|e| panic!("json: {e} body={json_body}"));
        assert_eq!(parsed.generation, 0);
        assert_eq!(parsed.next_seq, 7);
        assert_eq!(parsed.oldest_available_seq, 0);
        assert!(!parsed.truncated);
        assert_eq!(parsed.data_utf8, "LEGACY_REST");

        // 2. GET /api/v1/sessions/ws?id=s1&protocol=v2 projects v1 reads + emits single exit frame.
        let mut ws = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("ws connect: {e}"));
        let upgrade = "GET /api/v1/sessions/ws?id=s1&protocol=v2&token=leg-tok HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        ws.write_all(upgrade.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("ws write: {e}"));
        let mut acc = Vec::new();
        let mut tmp = [0u8; 2048];
        let hdr_end = loop {
            let n = tokio::time::timeout(Duration::from_secs(2), ws.read(&mut tmp))
                .await
                .unwrap_or_else(|_| panic!("ws hdr timeout"))
                .unwrap_or_else(|e| panic!("ws hdr read: {e}"));
            acc.extend_from_slice(&tmp[..n]);
            if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        assert!(String::from_utf8_lossy(&acc[..hdr_end]).starts_with("HTTP/1.1 101"));
        let mut ws_buf = acc[hdr_end + 4..].to_vec();

        let f1 = read_ws_text_frame(&mut ws, &mut ws_buf, Duration::from_secs(2))
            .await
            .unwrap_or_else(|| panic!("missing ws v2 legacy frame 1"));
        let p1: SessionReadV2Resp =
            serde_json::from_str(&f1).unwrap_or_else(|e| panic!("f1 json: {e} raw={f1}"));
        assert_eq!(p1.generation, 0);
        assert_eq!(p1.data_utf8, "LEGACY_WS");
        assert!(p1.alive);

        let f2 = read_ws_text_frame(&mut ws, &mut ws_buf, Duration::from_secs(2))
            .await
            .unwrap_or_else(|| panic!("missing ws v2 legacy exit frame"));
        let p2: SessionReadV2Resp =
            serde_json::from_str(&f2).unwrap_or_else(|e| panic!("f2 json: {e} raw={f2}"));
        assert_eq!(p2.generation, 0);
        assert!(!p2.alive);
        assert_eq!(p2.exit_code, Some(0));

        let dup = read_ws_text_frame(&mut ws, &mut ws_buf, Duration::from_millis(220)).await;
        assert!(
            dup.is_none(),
            "expected no duplicate exit frame, got {dup:?}"
        );
        assert!(
            ws_poll.load(Ordering::SeqCst) >= 3,
            "expected additional daemon poll after exit"
        );

        shutdown.notify_waiters();
        drop(ws);
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    struct SrxdChildGuard(std::process::Child);

    impl Drop for SrxdChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn find_srxd() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        for ancestor in exe.ancestors() {
            let candidate = ancestor.join("srxd");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    #[tokio::test]
    async fn live_srxd_relay_gateway_quota_pool_actions_kiosk_403_and_sse_v2_push() {
        let Some(srxd_bin) = find_srxd() else {
            eprintln!("skipping gateway_live quota test: sibling srxd binary not yet built");
            return;
        };

        let state_dir = temp_dir("rq-s");
        let work_dir = temp_dir("rq-w");
        let _srxd = SrxdChildGuard(
            std::process::Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    state_dir.to_string_lossy().as_ref(),
                    "--workspace",
                    work_dir.to_string_lossy().as_ref(),
                ])
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let client_sock = state_dir.join("client.sock");
        let admin_sock = state_dir.join("admin.sock");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline
            && (!client_sock.exists() || !admin_sock.exists())
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            client_sock.exists() && admin_sock.exists(),
            "srxd sockets missing"
        );

        let mut admin = srx_proto::LocalRpcClient::connect(&admin_sock, SocketPlane::Admin)
            .unwrap_or_else(|e| panic!("connect admin: {e}"));
        for (label, kref) in [
            ("work-seat", "keychain:srx-relay-e2e-work"),
            ("backup-seat", "keychain:srx-relay-e2e-backup"),
        ] {
            let body = serde_json::to_vec(&srx_proto::AuthProviderReq {
                action: "add".to_owned(),
                provider_id: Some("openai".to_owned()),
                account_label: Some(label.to_owned()),
                keyring_ref: Some(kref.to_owned()),
            })
            .unwrap_or_else(|e| panic!("encode auth add: {e}"));
            let _ = admin
                .call_raw(srx_proto::CMD_AUTH_PROVIDER, body)
                .unwrap_or_else(|e| panic!("CMD_AUTH_PROVIDER {label}: {e}"));
        }

        let hydrate_bytes = admin
            .call_raw(srx_proto::rpc_kind::CMD_LLM_POOL_HYDRATE, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_HYDRATE: {e}"));
        let hydrated: srx_proto::LlmPoolHydrateResp = serde_json::from_slice(&hydrate_bytes)
            .unwrap_or_else(|e| panic!("decode hydrate: {e}"));
        let work_id = srx_proto::canonical_account_id("openai", "work-seat");
        let work_fp = srx_proto::account_fingerprint(work_id);
        let backup_id = srx_proto::canonical_account_id("openai", "backup-seat");
        let backup_fp = srx_proto::account_fingerprint(backup_id);

        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(1_000_000_000);
        let sync_payload = serde_json::json!({
            "account_id": work_id,
            "account_fp": work_fp,
            "provider": "openai",
            "handle_label": "work-seat",
            "auth_kind": "oauth",
            "status": "healthy",
            "reason_code": null,
            "consecutive_faults": 0u8,
            "retry_wall_ms": 0u64,
            "cooldown_until_ns": null,
            "weight": 100u32,
            "trust_ring": "org_zdr",
            "draining": false,
            "quota_window": {
                "window_kind": "rolling_5h",
                "billing_class": "quota_pack",
                "trust_ring": "org_zdr",
                "source": "official_header",
                "draining": false,
                "limit_requests": 100u64,
                "remaining_requests": 80u64,
                "limit_tokens": null,
                "remaining_tokens": null,
                "reset_at_ns": now_ns + 3_600_000_000_000i64,
                "pool_epoch": hydrated.pool_epoch,
                "header_parse_fallbacks": 0u32
            }
        });
        let sync_body =
            serde_json::to_vec(&sync_payload).unwrap_or_else(|e| panic!("encode sync: {e}"));
        let _ = admin
            .call_raw(srx_proto::rpc_kind::CMD_LLM_POOL_SYNC, sync_body)
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_SYNC: {e}"));
        drop(admin);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("live-relay-quota-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let _guard = ShutdownGuard(Arc::clone(&shutdown));
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        let qsum = http_call(
            port,
            "GET /api/v1/quota/summary HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer live-relay-quota-tok\r\n\r\n",
        )
        .await;
        assert!(qsum.starts_with("HTTP/1.1 200 OK"), "qsum={qsum}");
        assert!(
            qsum.contains("\"rolling_5h\"")
                && qsum.contains("\"work-seat\"")
                && qsum.contains("\"remaining_requests\":80"),
            "unexpected qsum={qsum}"
        );

        let pstat = http_call(
            port,
            "GET /api/v1/auth/pool HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer live-relay-quota-tok\r\n\r\n",
        )
        .await;
        assert!(pstat.starts_with("HTTP/1.1 200 OK"), "pstat={pstat}");
        assert!(pstat.contains("\"healthy\""), "pstat={pstat}");
        assert!(
            !pstat.contains("srx-relay-e2e"),
            "raw keyring ref leaked: {pstat}"
        );

        let drain_body = format!(
            "{{\"action\":\"drain\",\"provider\":\"openai\",\"account_fp\":\"{backup_fp}\"}}"
        );
        let kiosk_req = format!(
            "POST /api/v1/auth/pool/action HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer live-relay-quota-tok\r\nX-Srx-Surface: tv_kiosk\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{drain_body}",
            drain_body.len()
        );
        let kiosk_resp = http_call(port, &kiosk_req).await;
        assert!(
            kiosk_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "kiosk_resp={kiosk_resp}"
        );

        let mut sse = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("connect sse v2: {e}"));
        sse.write_all(
            b"GET /api/v1/events/sse?protocol=v2 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer live-relay-quota-tok\r\n\r\n",
        )
        .await
        .unwrap_or_else(|e| panic!("write sse v2 req: {e}"));
        tokio::time::sleep(Duration::from_millis(180)).await;

        let act_req = format!(
            "POST /api/v1/auth/pool/action HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer live-relay-quota-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{drain_body}",
            drain_body.len()
        );
        let act_resp = http_call(port, &act_req).await;
        assert!(
            act_resp.starts_with("HTTP/1.1 200 OK") && act_resp.contains("\"ok\":true"),
            "act_resp={act_resp}"
        );

        let mut buf = String::new();
        let mut tmp = [0u8; 4096];
        let sse_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < sse_deadline {
            match tokio::time::timeout(Duration::from_millis(250), sse.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
                    if buf.contains("event: quota.updated") && buf.contains("quota_revision") {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(
            buf.contains("event: quota.updated") && buf.contains("quota_revision"),
            "expected SSE v2 quota.updated event after live pool action, got: {buf}"
        );

        shutdown.notify_waiters();
        drop(sse);
        let _ = srv.await;
        drop(_srxd);
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[tokio::test]
    async fn live_gateway_accepts_bearer_scheme_in_any_letter_case() {
        let state_dir = temp_dir("bearer-case");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind http: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        let mut cfg = GatewayConfig::loopback(state_dir.clone());
        cfg.listen_addr = format!("127.0.0.1:{port}");
        cfg.bearer_token = Some("case-tok".to_owned());
        let shutdown = Arc::new(Notify::new());
        let srv = tokio::spawn(serve_gateway(cfg, listener, Arc::clone(&shutdown)));

        // RFC 9110 section 11.1: the auth-scheme name is case-insensitive.
        for scheme in ["Bearer", "bearer", "BEARER", "BeArEr"] {
            let resp = http_call(
                port,
                &format!(
                    "GET /api/v1/models HTTP/1.1\r\nHost: localhost\r\nAuthorization: {scheme} case-tok\r\n\r\n"
                ),
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 200 OK"),
                "scheme {scheme:?} with the valid token must be accepted, got: {resp}"
            );
        }
        for header in [
            "BEARER wrong-tok",
            "Basic case-tok",
            "Bearercase-tok",
            "BEARER",
        ] {
            let resp = http_call(
                port,
                &format!(
                    "GET /api/v1/models HTTP/1.1\r\nHost: localhost\r\nAuthorization: {header}\r\n\r\n"
                ),
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 401 Unauthorized"),
                "header {header:?} must be refused, got: {resp}"
            );
        }

        shutdown.notify_waiters();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
