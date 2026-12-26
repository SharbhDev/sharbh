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
                            | srx_proto::CMD_THREAD_ARCHIVE => {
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
}
