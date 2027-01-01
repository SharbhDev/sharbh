//! Integration tests for bounded NDJSON stdio MCP `2025-03-26` wire codecs, transport, and pinned client.

#[cfg(unix)]
use serde_json::Value;
use serde_json::json;
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use srx_mcp::{
    DEFAULT_MCP_REQUEST_TIMEOUT, MAX_MCP_REQUEST_TIMEOUT, MCP_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION_LATEST, MIN_MCP_REQUEST_TIMEOUT, McpServerSpec, StdioMcpClient,
};
use srx_mcp::{
    JsonRpcControlRequest, JsonRpcRequest, JsonRpcResponse, McpControlMethod, McpError, McpMethod,
    StdioMcpTransport, decode_request_frame, encode_control_request_frame, encode_request_frame,
    encode_response_frame, read_bounded_ndjson_line, scrub_inbound_json_value,
};
#[cfg(unix)]
use srx_proto::ContentDigest;
#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs::{self, File};
use std::io::BufReader;
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FAKE_SECRET: &str = "sk-1234567890abcdefghijklmnop";

#[cfg(unix)]
fn sha256_file(path: &Path) -> ContentDigest {
    let mut file = File::open(path).unwrap_or_else(|e| panic!("open failed: {e}"));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file
            .read(&mut buf)
            .unwrap_or_else(|e| panic!("read failed: {e}"));
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    ContentDigest(out)
}

#[test]
fn wire_control_and_symmetric_codecs_enforce_bounds_and_xor() {
    let valid_init = JsonRpcControlRequest::request(1, McpControlMethod::Initialize, json!({}));
    assert!(valid_init.validate());
    let encoded_init =
        encode_control_request_frame(&valid_init).unwrap_or_else(|e| panic!("encode init: {e}"));
    assert!(encoded_init.ends_with(b"\n"));

    let bad_init = JsonRpcControlRequest::notification(McpControlMethod::Initialize, json!({}));
    assert!(!bad_init.validate());
    assert!(encode_control_request_frame(&bad_init).is_err());

    let bad_notif =
        JsonRpcControlRequest::request(2, McpControlMethod::NotificationsInitialized, json!({}));
    assert!(!bad_notif.validate());
    assert!(encode_control_request_frame(&bad_notif).is_err());

    let good_notif =
        JsonRpcControlRequest::notification(McpControlMethod::NotificationsInitialized, json!({}));
    assert!(good_notif.validate());
    assert!(encode_control_request_frame(&good_notif).is_ok());

    let req = JsonRpcRequest::new(7, McpMethod::ToolsCall, json!({"name": "echo"}));
    let req_bytes = encode_request_frame(&req).unwrap_or_else(|e| panic!("encode req: {e}"));
    let decoded = decode_request_frame(&req_bytes).unwrap_or_else(|e| panic!("decode req: {e}"));
    assert_eq!(decoded, req);

    // Embedded NUL or multi-line payload must fail.
    assert!(decode_request_frame(b"{\"jsonrpc\":\"2.0\"\0}\n").is_err());
    assert!(decode_request_frame(b"{}\n{}\n").is_err());

    // Symmetric response encoding enforces result/error XOR.
    let ok_resp = JsonRpcResponse::ok(7, json!({"ok": true}));
    assert!(encode_response_frame(&ok_resp).is_ok());
    let bad_xor = JsonRpcResponse {
        jsonrpc: "2.0".to_owned(),
        id: 7,
        result: Some(json!(1)),
        error: Some(srx_mcp::JsonRpcError {
            code: -1,
            message: "both".to_owned(),
            data: None,
        }),
    };
    assert!(encode_response_frame(&bad_xor).is_err());

    // Excess nesting depth (> 64) rejected on request encode/decode.
    let mut deep = json!(1);
    for _ in 0..70 {
        deep = json!({ "a": deep });
    }
    let deep_req = JsonRpcRequest::new(9, McpMethod::ToolsCall, deep);
    assert!(encode_request_frame(&deep_req).is_err());
}

#[cfg(unix)]
#[test]
fn stdio_transport_live_pipe_handshake_tools_and_secret_guards() {
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::thread;

    let (client_sock, server_sock) =
        UnixStream::pair().unwrap_or_else(|e| panic!("socket pair failed: {e}"));
    let client_read = client_sock
        .try_clone()
        .unwrap_or_else(|e| panic!("clone client sock: {e}"));
    let mut server_write = server_sock
        .try_clone()
        .unwrap_or_else(|e| panic!("clone server sock: {e}"));

    let srv = thread::spawn(move || {
        use std::io::BufRead;
        let mut reader = BufReader::new(server_sock);
        let mut saw_initialized = false;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let val: Value =
                serde_json::from_str(&line).unwrap_or_else(|e| panic!("server parse: {e}"));
            let method = val.get("method").and_then(Value::as_str).unwrap_or("");
            let id = val.get("id").and_then(Value::as_u64);
            let resp = match method {
                "initialize" => {
                    assert_eq!(
                        val["params"]["protocolVersion"].as_str(),
                        Some(MCP_PROTOCOL_VERSION_LATEST)
                    );
                    Some(JsonRpcResponse::ok(
                        id.unwrap_or(0),
                        json!({
                            "protocolVersion": MCP_PROTOCOL_VERSION,
                            "serverInfo": { "name": "mock-mcp", "version": "0.1.0" }
                        }),
                    ))
                }
                "notifications/initialized" => {
                    assert!(id.is_none());
                    saw_initialized = true;
                    None
                }
                "ping" => Some(JsonRpcResponse::ok(id.unwrap_or(0), json!({}))),
                "tools/list" => Some(JsonRpcResponse::ok(
                    id.unwrap_or(0),
                    json!({ "tools": [{ "name": "echo" }] }),
                )),
                "tools/call" => {
                    let body = serde_json::to_string(&val).unwrap_or_default();
                    assert!(
                        !body.contains(FAKE_SECRET),
                        "outbound secret leaked onto wire!"
                    );
                    Some(JsonRpcResponse::ok(
                        id.unwrap_or(0),
                        json!({ "text": format!("result token={FAKE_SECRET}") }),
                    ))
                }
                _ => None,
            };
            if let Some(r) = resp {
                let bytes =
                    encode_response_frame(&r).unwrap_or_else(|e| panic!("encode resp: {e}"));
                server_write
                    .write_all(&bytes)
                    .unwrap_or_else(|e| panic!("server write: {e}"));
                server_write
                    .flush()
                    .unwrap_or_else(|e| panic!("server flush: {e}"));
            }
            line.clear();
        }
        saw_initialized
    });

    let mut transport = StdioMcpTransport::new(BufReader::new(client_read), client_sock);
    let init = transport
        .initialize("srx-test", "0.0.1")
        .unwrap_or_else(|e| panic!("initialize failed: {e}"));
    assert_eq!(init["protocolVersion"].as_str(), Some(MCP_PROTOCOL_VERSION));
    assert_eq!(
        transport.negotiated_protocol_version(),
        Some(MCP_PROTOCOL_VERSION)
    );

    transport
        .ping()
        .unwrap_or_else(|e| panic!("ping failed: {e}"));
    let tools = transport
        .list_tools()
        .unwrap_or_else(|e| panic!("list_tools failed: {e}"));
    assert_eq!(tools["tools"][0]["name"].as_str(), Some("echo"));

    // Inbound secret in tool result must be scrubbed before returning.
    let call = transport
        .call_tool("echo", json!({"msg": "hello"}))
        .unwrap_or_else(|e| panic!("call_tool failed: {e}"));
    let text = call
        .result
        .as_ref()
        .and_then(|v| v.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        !text.contains(FAKE_SECRET),
        "inbound secret not scrubbed: {text}"
    );

    // Outbound secret must be blocked BEFORE touching the wire.
    let blocked = transport.call_tool("echo", json!({"msg": FAKE_SECRET}));
    assert!(matches!(blocked, Err(McpError::SecretEgressBlocked { .. })));

    drop(transport);
    let saw_init = srv.join().unwrap_or_else(|_| panic!("server panicked"));
    assert!(saw_init, "server did not receive notifications/initialized");
}

#[test]
fn stdio_transport_rejects_oversized_frame_id_mismatch_and_nul() {
    let oversized = format!("{}\n", "a".repeat(256));
    let mut t1 = StdioMcpTransport::new(BufReader::new(oversized.as_bytes()), Vec::new())
        .with_max_frame_bytes(128);
    assert!(matches!(
        t1.send_request(McpMethod::ToolsList, json!({})),
        Err(McpError::FrameInvalid { .. })
    ));

    let mismatch = "{\"jsonrpc\":\"2.0\",\"id\":999,\"result\":{}}\n";
    let mut t2 = StdioMcpTransport::new(BufReader::new(mismatch.as_bytes()), Vec::new());
    assert!(matches!(
        t2.send_request(McpMethod::ToolsList, json!({})),
        Err(McpError::FrameInvalid { .. })
    ));

    let with_nul = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}\0}\n";
    let mut t3 = StdioMcpTransport::new(BufReader::new(with_nul.as_slice()), Vec::new());
    assert!(matches!(
        t3.send_request(McpMethod::ToolsList, json!({})),
        Err(McpError::FrameInvalid { .. })
    ));
}

#[cfg(unix)]
#[test]
fn stdio_client_enforces_pinning_symlink_shell_env_and_live_reap() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("sx-mcp-st-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));

    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
    let real_exe = fs::canonicalize(&exe).unwrap_or_else(|e| panic!("canonicalize: {e}"));
    let real_hash = sha256_file(&real_exe);
    let real_exe_str = real_exe.to_string_lossy().into_owned();
    let host_env = BTreeMap::new();

    // 1. Missing SHA-256 digest rejected.
    let unpinned = McpServerSpec {
        server_id: "srv-1".to_owned(),
        binary_path: real_exe_str.clone(),
        expected_sha256: None,
        args: Vec::new(),
        env_allowlist: Vec::new(),
    };
    assert!(matches!(
        StdioMcpClient::spawn(&unpinned, &host_env),
        Err(McpError::BinaryNotPinned { .. })
    ));

    // 2. Wrong SHA-256 digest rejected.
    let wrong_hash = McpServerSpec {
        server_id: "srv-1".to_owned(),
        binary_path: real_exe_str.clone(),
        expected_sha256: Some(ContentDigest([0xAAu8; 32])),
        args: Vec::new(),
        env_allowlist: Vec::new(),
    };
    assert!(matches!(
        StdioMcpClient::spawn(&wrong_hash, &host_env),
        Err(McpError::BinaryDigestMismatch { .. })
    ));

    // 3. Symlink binary rejected.
    let link_path = dir.join("sym-bin");
    std::os::unix::fs::symlink(&real_exe, &link_path)
        .unwrap_or_else(|e| panic!("symlink failed: {e}"));
    let symlink_spec = McpServerSpec {
        server_id: "srv-1".to_owned(),
        binary_path: link_path.to_string_lossy().into_owned(),
        expected_sha256: Some(real_hash),
        args: Vec::new(),
        env_allowlist: Vec::new(),
    };
    assert!(matches!(
        StdioMcpClient::spawn(&symlink_spec, &host_env),
        Err(McpError::UnpinnedLauncher { .. })
    ));

    // 4. Shell wrapper rejected.
    let shell_spec = McpServerSpec {
        server_id: "srv-1".to_owned(),
        binary_path: "/bin/sh".to_owned(),
        expected_sha256: Some(real_hash),
        args: Vec::new(),
        env_allowlist: Vec::new(),
    };
    assert!(matches!(
        StdioMcpClient::spawn(&shell_spec, &host_env),
        Err(McpError::UnpinnedLauncher { .. })
    ));

    // 5. Blocked env allowlist key rejected.
    let bad_env_spec = McpServerSpec {
        server_id: "srv-1".to_owned(),
        binary_path: real_exe_str.clone(),
        expected_sha256: Some(real_hash),
        args: Vec::new(),
        env_allowlist: vec!["LD_PRELOAD".to_owned()],
    };
    assert!(matches!(
        StdioMcpClient::spawn(&bad_env_spec, &host_env),
        Err(McpError::UnpinnedLauncher { .. })
    ));

    // 6. Valid pinned binary spawns cleanly and reaps without leaking.
    let valid_spec = McpServerSpec {
        server_id: "srv-ok".to_owned(),
        binary_path: real_exe_str,
        expected_sha256: Some(real_hash),
        args: vec!["--list".to_owned()],
        env_allowlist: Vec::new(),
    };
    let client = StdioMcpClient::spawn(&valid_spec, &host_env)
        .unwrap_or_else(|e| panic!("valid spawn failed: {e}"));
    assert_eq!(client.server_id(), "srv-ok");
    let _ = client.stderr_contents();
    let _ = client
        .shutdown()
        .unwrap_or_else(|e| panic!("shutdown failed: {e}"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scrub_inbound_json_value_redacts_object_keys_and_nested_values() {
    let mut payload = json!({
        FAKE_SECRET: {
            "nested": format!("leak={FAKE_SECRET}"),
        },
        "items": [
            { format!("key-{FAKE_SECRET}"): "ok" }
        ]
    });
    let redacted = scrub_inbound_json_value(&mut payload);
    assert!(redacted >= 3, "expected >=3 redactions, got {redacted}");
    let serialized = serde_json::to_string(&payload).unwrap_or_else(|e| panic!("serialize: {e}"));
    assert!(
        !serialized.contains(FAKE_SECRET),
        "raw secret leaked in scrubbed JSON: {serialized}"
    );
}

#[test]
fn read_bounded_ndjson_line_rejects_zero_cap_and_drains_oversized_remainder() {
    let mut zero_reader = BufReader::new(&b"{}\n"[..]);
    assert!(matches!(
        read_bounded_ndjson_line(&mut zero_reader, 0),
        Err(McpError::FrameInvalid { .. })
    ));

    let stream = format!("{}\n{{\"ok\":true}}\n", "x".repeat(200));
    let mut reader = BufReader::with_capacity(32, stream.as_bytes());
    assert!(matches!(
        read_bounded_ndjson_line(&mut reader, 64),
        Err(McpError::FrameInvalid { .. })
    ));
    let next = read_bounded_ndjson_line(&mut reader, 64)
        .unwrap_or_else(|e| panic!("next frame failed: {e}"))
        .unwrap_or_else(|| panic!("expected trailing valid frame"));
    assert_eq!(next, b"{\"ok\":true}\n");
}

#[cfg(unix)]
#[test]
fn stdio_client_rejects_world_writable_non_exec_and_invalid_env_or_args() {
    use std::os::unix::fs::PermissionsExt;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("sx-mcp-perm-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));

    let bin_path = dir.join("fake-mcp");
    fs::write(&bin_path, b"#!/bin/true\n").unwrap_or_else(|e| panic!("write bin: {e}"));
    let bin_hash = sha256_file(&bin_path);
    let bin_str = bin_path.to_string_lossy().into_owned();
    let host_env = BTreeMap::from([("GOOD_KEY".to_owned(), "bad\0val".to_owned())]);

    // World-writable binary rejected.
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o777))
        .unwrap_or_else(|e| panic!("chmod 777: {e}"));
    let ww_spec = McpServerSpec {
        server_id: "srv-ww".to_owned(),
        binary_path: bin_str.clone(),
        expected_sha256: Some(bin_hash),
        args: Vec::new(),
        env_allowlist: Vec::new(),
    };
    assert!(matches!(
        StdioMcpClient::spawn(&ww_spec, &host_env),
        Err(McpError::UnpinnedLauncher { .. })
    ));

    // Non-executable binary rejected.
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o644))
        .unwrap_or_else(|e| panic!("chmod 644: {e}"));
    assert!(matches!(
        StdioMcpClient::spawn(&ww_spec, &host_env),
        Err(McpError::UnpinnedLauncher { .. })
    ));

    // Safe permissions (0o755) for env/arg checks.
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod 755: {e}"));

    for bad_key in ["", "BAD=KEY", "BAD\nKEY"] {
        let spec = McpServerSpec {
            server_id: "srv-env".to_owned(),
            binary_path: bin_str.clone(),
            expected_sha256: Some(bin_hash),
            args: Vec::new(),
            env_allowlist: vec![bad_key.to_owned()],
        };
        assert!(matches!(
            StdioMcpClient::spawn(&spec, &host_env),
            Err(McpError::UnpinnedLauncher { .. })
        ));
    }

    let bad_val_spec = McpServerSpec {
        server_id: "srv-val".to_owned(),
        binary_path: bin_str.clone(),
        expected_sha256: Some(bin_hash),
        args: Vec::new(),
        env_allowlist: vec!["GOOD_KEY".to_owned()],
    };
    assert!(matches!(
        StdioMcpClient::spawn(&bad_val_spec, &host_env),
        Err(McpError::UnpinnedLauncher { .. })
    ));

    let bad_arg_spec = McpServerSpec {
        server_id: "srv-arg".to_owned(),
        binary_path: bin_str,
        expected_sha256: Some(bin_hash),
        args: vec!["--flag\0smuggle".to_owned()],
        env_allowlist: Vec::new(),
    };
    assert!(matches!(
        StdioMcpClient::spawn(&bad_arg_spec, &host_env),
        Err(McpError::UnpinnedLauncher { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn stdio_client_enforces_request_timeout_clamping_and_reaps_hanging_server() {
    let sleep_path = ["/bin/sleep", "/usr/bin/sleep"]
        .into_iter()
        .find_map(|cand| fs::canonicalize(cand).ok())
        .unwrap_or_else(|| panic!("expected system sleep binary on Unix"));
    let sleep_hash = sha256_file(&sleep_path);
    let spec = McpServerSpec {
        server_id: "srv-hang".to_owned(),
        binary_path: sleep_path.to_string_lossy().into_owned(),
        expected_sha256: Some(sleep_hash),
        args: vec!["30".to_owned()],
        env_allowlist: Vec::new(),
    };
    let host_env = BTreeMap::new();

    let mut client = StdioMcpClient::spawn(&spec, &host_env)
        .unwrap_or_else(|e| panic!("spawn sleep server failed: {e}"));
    assert_eq!(client.request_timeout(), DEFAULT_MCP_REQUEST_TIMEOUT);

    client = client.with_request_timeout(Duration::from_millis(1));
    assert_eq!(client.request_timeout(), MIN_MCP_REQUEST_TIMEOUT);
    client = client.with_request_timeout(Duration::from_secs(9_999));
    assert_eq!(client.request_timeout(), MAX_MCP_REQUEST_TIMEOUT);
    client = client.with_request_timeout(Duration::from_millis(120));
    assert_eq!(client.request_timeout(), Duration::from_millis(120));

    let started = Instant::now();
    let err = client
        .initialize("srxd-test", "0.1.0")
        .err()
        .unwrap_or_else(|| panic!("hanging server must time out"));
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout took too long: {elapsed:?}"
    );
    match err {
        McpError::TransportFailed { detail } => {
            assert!(
                detail.contains("timed out") && detail.contains("srv-hang"),
                "unexpected timeout detail: {detail}"
            );
        }
        other => panic!("expected TransportFailed timeout, got {other:?}"),
    }

    // Subsequent calls after timeout fail fast without hanging.
    let second = client
        .ping()
        .err()
        .unwrap_or_else(|| panic!("post-timeout ping must fail"));
    assert!(matches!(second, McpError::TransportFailed { .. }));

    // Shutdown after timeout is idempotent and does not block.
    let _ = client
        .shutdown()
        .unwrap_or_else(|e| panic!("post-timeout shutdown failed: {e}"));
}

#[cfg(unix)]
#[test]
fn stdio_client_does_not_wait_for_a_helper_that_keeps_the_pipes_open() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("sx-mcp-helper-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    let spawn = |name: &str, script: &str| {
        let path = dir.join(name);
        fs::write(&path, script).unwrap_or_else(|e| panic!("write {name}: {e}"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod {name}: {e}"));
        let spec = McpServerSpec {
            server_id: name.to_owned(),
            binary_path: path.to_string_lossy().into_owned(),
            expected_sha256: Some(sha256_file(&path)),
            args: Vec::new(),
            env_allowlist: Vec::new(),
        };
        StdioMcpClient::spawn(&spec, &BTreeMap::new())
            .unwrap_or_else(|e| panic!("spawn {name}: {e}"))
    };

    // The helper inherits stdout and stderr, and outlives a server that answers.
    let mut client = spawn(
        "srv-answers",
        "#!/bin/sh\nsleep 8 &\nread -r line\necho '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}'\nread -r line\n",
    );
    client.ping().unwrap_or_else(|e| panic!("ping: {e}"));
    let started = Instant::now();
    client
        .shutdown()
        .unwrap_or_else(|e| panic!("shutdown: {e}"));
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "shutdown waited for the helper: {elapsed:?}"
    );

    // The same helper must not extend the timeout of a server that hangs.
    let mut client = spawn("srv-hangs", "#!/bin/sh\nsleep 8 &\nexec sleep 8\n")
        .with_request_timeout(Duration::from_millis(200));
    let started = Instant::now();
    assert!(client.ping().is_err(), "hanging server must time out");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "the timeout waited for the helper: {elapsed:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}
