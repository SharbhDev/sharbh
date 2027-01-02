//! Inbound MCP exposure: router gate (Cedar plus single-use nonces), stdio, and loopback
//! `StreamableHTTP`.

use serde_json::{Value, json};
use srx_mcp::{
    APP_CONTROL_SERVER_ID, InMemoryAppControlBackend, InboundMcpServer, LoopbackHttpServer,
    MAX_JSONRPC_FRAME_BYTES, McpError, ServedToolDef, ServedToolGate, ServedToolGateConfig,
    generate_bearer_token,
};
use srx_proto::{ActionRisk, EgressTier, SessionId};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NOW_NS: i64 = 1_800_000_000_000_000_000;
const POLICY_DENIED: i64 = -32001;

fn tool(name: &str, risk: ActionRisk) -> ServedToolDef {
    ServedToolDef {
        name: name.to_owned(),
        description: format!("{name} test tool"),
        input_schema: json!({ "type": "object" }),
        action_risk: risk,
    }
}

fn config(egress: EgressTier, allow: &[&str], allow_mutations: bool) -> ServedToolGateConfig {
    ServedToolGateConfig {
        session_id: SessionId([7; 16]),
        egress_tier: egress,
        allowed_tools: allow.iter().map(|s| (*s).to_owned()).collect(),
        allow_mutations,
    }
}

fn gate(egress: EgressTier, allow: &[&str], allow_mutations: bool) -> ServedToolGate {
    let tools = [
        tool("read_one", ActionRisk::ReadOnly),
        tool("read_two", ActionRisk::ReadOnly),
        tool("write_one", ActionRisk::LocalStateWrite),
    ];
    ServedToolGate::new(&tools, config(egress, allow, allow_mutations))
        .unwrap_or_else(|e| panic!("gate: {e}"))
}

#[test]
fn gate_lists_router_tools_and_permits_a_granted_call() {
    let gate = gate(EgressTier::LanVpnMesh, &["read_one"], false);
    let listed = gate.tools().unwrap_or_else(|e| panic!("list: {e}"));
    let names: Vec<&str> = listed.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["read_one", "read_two", "write_one"]);
    assert_eq!(listed[0].input_schema, json!({ "type": "object" }));

    for _ in 0..3 {
        gate.authorize("read_one", "{}", NOW_NS)
            .unwrap_or_else(|e| panic!("permit: {e}"));
    }
}

#[test]
fn gate_denies_by_cedar_in_airgap_without_grant_and_for_mutations() {
    let airgap = gate(EgressTier::AirgapLocal, &["read_one"], false);
    assert!(matches!(
        airgap.authorize("read_one", "{}", NOW_NS),
        Err(McpError::PolicyDenied { .. })
    ));

    let narrowed = gate(EgressTier::LanVpnMesh, &["read_one"], false);
    narrowed
        .authorize("read_one", "{}", NOW_NS)
        .unwrap_or_else(|e| panic!("permit: {e}"));
    assert!(matches!(
        narrowed.authorize("read_two", "{}", NOW_NS),
        Err(McpError::PolicyDenied { .. })
    ));

    // No grant means no call, even for a read-only tool.
    let ungranted = gate(EgressTier::LanVpnMesh, &[], false);
    assert!(matches!(
        ungranted.authorize("read_one", "{}", NOW_NS),
        Err(McpError::PolicyDenied { .. })
    ));
    let read_only = gate(EgressTier::LanVpnMesh, &["write_one"], false);
    assert!(matches!(
        read_only.authorize("write_one", "{}", NOW_NS),
        Err(McpError::PolicyDenied { .. })
    ));
    // A mutation needs both the opt-in flag and an explicit grant.
    let flag_only = gate(EgressTier::LanVpnMesh, &[], true);
    assert!(flag_only.authorize("write_one", "{}", NOW_NS).is_err());
    let explicit = gate(EgressTier::LanVpnMesh, &["write_one"], true);
    explicit
        .authorize("write_one", "{}", NOW_NS)
        .unwrap_or_else(|e| panic!("explicit mutation: {e}"));
}

#[test]
fn gate_rejects_unknown_tools_and_unknown_allowlist_names() {
    let gate_ok = gate(EgressTier::LanVpnMesh, &["read_one"], false);
    assert!(matches!(
        gate_ok.authorize("nope", "{}", NOW_NS),
        Err(McpError::ToolNotFound { .. })
    ));
    let bad = ServedToolGate::new(
        &[tool("read_one", ActionRisk::ReadOnly)],
        ServedToolGateConfig {
            session_id: SessionId([7; 16]),
            egress_tier: EgressTier::LanVpnMesh,
            allowed_tools: vec!["typo".to_owned()],
            allow_mutations: false,
        },
    );
    assert!(
        matches!(bad, Err(McpError::ToolNotFound { ref server_id, .. }) if server_id == APP_CONTROL_SERVER_ID)
    );
}

fn inbound(
    egress: EgressTier,
    allow: &[&str],
    allow_mutations: bool,
) -> InboundMcpServer<InMemoryAppControlBackend> {
    InboundMcpServer::new(
        InMemoryAppControlBackend::new(),
        config(egress, allow, allow_mutations),
    )
    .unwrap_or_else(|e| panic!("server: {e}"))
}

fn ask(server: &InboundMcpServer<InMemoryAppControlBackend>, message: &Value) -> Value {
    let raw = server
        .handle_message(message.to_string().as_bytes())
        .unwrap_or_else(|| panic!("no reply to {message}"));
    serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("reply JSON: {e}"))
}

fn call(id: Value, name: &str, arguments: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
           "params":{"name":name,"arguments":arguments}})
}

#[test]
fn inbound_handshake_and_list_expose_router_tools() {
    let server = inbound(EgressTier::LanVpnMesh, &[], false);
    let init = ask(
        &server,
        &json!({"jsonrpc":"2.0","id":"a","method":"initialize",
                "params":{"protocolVersion":"2025-06-18"}}),
    );
    assert_eq!(init["id"], "a");
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    let note = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    assert!(server.handle_message(note.to_string().as_bytes()).is_none());

    let listed = ask(
        &server,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    );
    let tools = listed["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("{listed}"));
    assert_eq!(tools.len(), 60);
    for excluded in [
        "srx.schedule.create",
        "srx.schedule.toggle",
        "srx.schedule.delete",
        "srx.schedule.run_now",
        "srx.worktree.remove",
        "srx.session.kill",
        "srx.pair.create",
        "srx.pair.revoke",
        "srx.diag.bundle",
        "srx.machine.list",
        "srx.chat.delete",
    ] {
        assert!(
            !tools.iter().any(|t| t["name"] == excluded),
            "external inbound MCP must not expose {excluded}"
        );
    }
    assert!(
        tools
            .iter()
            .any(|t| t["name"] == "srx.settings.get" && t["inputSchema"]["required"][0] == "key")
    );

    assert_eq!(
        ask(&server, &json!({"jsonrpc":"2.0","id":3,"method":"ping"}))["result"],
        json!({})
    );
    assert_eq!(
        ask(&server, &json!({"jsonrpc":"2.0","id":4,"method":"nope"}))["error"]["code"],
        -32601
    );
    let bad = server.handle_message(b"{not json").unwrap_or_default();
    let bad: Value = serde_json::from_slice(&bad).unwrap_or_default();
    assert_eq!(bad["error"]["code"], -32700);
    assert_eq!(bad["id"], Value::Null);
}

#[test]
fn inbound_call_runs_a_granted_tool_and_denies_the_rest() {
    let server = inbound(EgressTier::LanVpnMesh, &["srx.session.list"], false);
    let ok = ask(&server, &call(json!(1), "srx.session.list", json!({})));
    assert_eq!(ok["result"]["isError"], false, "{ok}");
    assert!(ok["result"]["structuredContent"].is_object(), "{ok}");
    assert_eq!(ok["result"]["content"][0]["type"], "text");

    let ungranted = ask(&server, &call(json!(2), "srx.worktree.list", json!({})));
    assert_eq!(ungranted["error"]["code"], POLICY_DENIED, "{ungranted}");

    let unknown = ask(&server, &call(json!(3), "srx.nope", json!({})));
    assert_eq!(unknown["error"]["code"], -32602, "{unknown}");

    let airgap = inbound(EgressTier::AirgapLocal, &["srx.session.list"], false);
    let denied = ask(&airgap, &call(json!(4), "srx.session.list", json!({})));
    assert_eq!(denied["error"]["code"], POLICY_DENIED, "{denied}");
}

#[test]
fn inbound_mutations_need_flag_and_grant_and_privileged_tools_stay_denied() {
    let args = json!({"key":"theme","value":"dark"});
    let no_flag = inbound(EgressTier::LanVpnMesh, &["srx.settings.set"], false);
    let denied = ask(&no_flag, &call(json!(1), "srx.settings.set", args.clone()));
    assert_eq!(denied["error"]["code"], POLICY_DENIED, "{denied}");

    let opted_in = inbound(
        EgressTier::LanVpnMesh,
        &["srx.settings.set", "srx.skill.install"],
        true,
    );
    let ok = ask(&opted_in, &call(json!(2), "srx.settings.set", args));
    assert_eq!(ok["result"]["isError"], false, "{ok}");

    let install = json!({"skill_id":"demo","source_digest_hex":"0".repeat(64)});
    let privileged = ask(&opted_in, &call(json!(3), "srx.skill.install", install));
    assert_eq!(privileged["error"]["code"], POLICY_DENIED, "{privileged}");

    // A notification must never run a tool.
    let note = json!({"jsonrpc":"2.0","method":"tools/call",
                      "params":{"name":"srx.settings.set","arguments":{"key":"a","value":"b"}}});
    assert!(
        opted_in
            .handle_message(note.to_string().as_bytes())
            .is_none()
    );
}

fn start_server() -> (SocketAddr, String) {
    let token = generate_bearer_token().unwrap_or_else(|e| panic!("token: {e}"));
    let server = LoopbackHttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0)), &token)
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = server.local_addr();
    let server = Arc::new(server);
    std::thread::spawn(move || {
        let _ = server.serve(|frame: &[u8]| {
            let v: Value = serde_json::from_slice(frame).unwrap_or_default();
            v.get("id").map(|id| {
                json!({"jsonrpc":"2.0","id":id,"result":{"method":v["method"]}})
                    .to_string()
                    .into_bytes()
            })
        });
    });
    (addr, token)
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

fn raw(addr: SocketAddr, request: &[u8]) -> Reply {
    let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap_or_else(|e| panic!("timeout: {e}"));
    stream
        .write_all(request)
        .unwrap_or_else(|e| panic!("write: {e}"));
    let _ = stream.shutdown(Shutdown::Write);
    let mut text = String::new();
    stream
        .read_to_string(&mut text)
        .unwrap_or_else(|e| panic!("read: {e}"));
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Reply {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

fn post(addr: SocketAddr, headers: &[(&str, String)], body: &str) -> Reply {
    let mut req = String::from("POST /mcp HTTP/1.1\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    raw(addr, req.as_bytes())
}

fn good_headers(addr: SocketAddr, token: &str) -> Vec<(&'static str, String)> {
    vec![
        ("Host", format!("127.0.0.1:{}", addr.port())),
        ("Authorization", format!("Bearer {token}")),
        ("Content-Type", "application/json".to_owned()),
    ]
}

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;

fn session_of(reply: &Reply) -> String {
    reply
        .head
        .lines()
        .find_map(|l| l.strip_prefix("Mcp-Session-Id: "))
        .unwrap_or_else(|| panic!("no session id: {}", reply.head))
        .trim()
        .to_owned()
}

#[test]
fn http_bind_refuses_non_loopback_and_weak_token() {
    let token = generate_bearer_token().unwrap_or_else(|e| panic!("token: {e}"));
    assert_eq!(token.len(), 64);
    assert!(LoopbackHttpServer::bind(SocketAddr::from(([0, 0, 0, 0], 0)), &token).is_err());
    assert!(LoopbackHttpServer::bind(SocketAddr::from(([10, 0, 0, 1], 0)), &token).is_err());
    assert!(LoopbackHttpServer::bind(SocketAddr::from(([127, 0, 0, 1], 0)), "short").is_err());
}

#[test]
fn http_session_lifecycle_initialize_list_notify_delete() {
    let (addr, token) = start_server();
    let mut headers = good_headers(addr, &token);

    let init = post(addr, &headers, INIT);
    assert_eq!(init.status, 200, "{}", init.head);
    assert!(init.body.contains("\"initialize\""));
    let session = session_of(&init);

    assert_eq!(post(addr, &headers, LIST).status, 400, "missing session");
    headers.push(("Mcp-Session-Id", "0".repeat(32)));
    assert_eq!(post(addr, &headers, LIST).status, 404, "unknown session");
    headers.pop();
    headers.push(("Mcp-Session-Id", session));

    // Multi-line JSON bodies are valid StreamableHTTP.
    let pretty = "{\n \"jsonrpc\": \"2.0\",\n \"id\": 2,\n \"method\": \"tools/list\"\n}";
    let listed = post(addr, &headers, pretty);
    assert_eq!(listed.status, 200, "{}", listed.head);
    assert!(listed.body.contains("\"tools/list\""));

    let note = post(
        addr,
        &headers,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    );
    assert_eq!(note.status, 202, "{}", note.head);
    assert!(note.body.is_empty());

    let mut bad_version = headers.clone();
    bad_version.push(("MCP-Protocol-Version", "1999-01-01".to_owned()));
    assert_eq!(post(addr, &bad_version, LIST).status, 400);

    let mut del = String::from("DELETE /mcp HTTP/1.1\r\n");
    for (k, v) in &headers {
        del.push_str(&format!("{k}: {v}\r\n"));
    }
    del.push_str("\r\n");
    assert_eq!(raw(addr, del.as_bytes()).status, 200);
    assert_eq!(post(addr, &headers, LIST).status, 404, "ended session");
}

#[test]
fn http_rejects_rebinding_host_origin_and_bad_auth() {
    let (addr, token) = start_server();
    let port = addr.port();
    let base = good_headers(addr, &token);
    let with = |name: &str, value: Option<String>| {
        let mut h: Vec<(&str, String)> = base.iter().filter(|(k, _)| *k != name).cloned().collect();
        if let Some(v) = value {
            h.push((
                match name {
                    "Host" => "Host",
                    "Origin" => "Origin",
                    _ => "Authorization",
                },
                v,
            ));
        }
        post(addr, &h, INIT).status
    };

    assert_eq!(with("Host", Some(format!("evil.example:{port}"))), 403);
    assert_eq!(with("Host", Some("127.0.0.1:1".to_owned())), 403);
    assert_eq!(with("Host", None), 403);
    assert_eq!(with("Host", Some(format!("localhost:{port}"))), 200);
    assert_eq!(with("Origin", Some("http://evil.example".to_owned())), 403);
    assert_eq!(with("Origin", Some("null".to_owned())), 403);
    assert_eq!(
        with("Origin", Some(format!("http://127.0.0.1:{port}"))),
        200
    );
    assert_eq!(with("Authorization", None), 401);
    assert_eq!(with("Authorization", Some("Bearer wrong".to_owned())), 401);
    assert_eq!(with("Authorization", Some(token.clone())), 401);

    let mut dup = base.clone();
    dup.push(("Host", format!("evil.example:{port}")));
    assert_eq!(post(addr, &dup, INIT).status, 400, "duplicate Host");
}

#[test]
fn http_accepts_bearer_scheme_in_any_letter_case() {
    // RFC 9110 section 11.1: the auth-scheme token is case-insensitive.
    let (addr, token) = start_server();
    let status = |value: String| {
        let mut h: Vec<(&str, String)> = good_headers(addr, &token)
            .into_iter()
            .filter(|(k, _)| *k != "Authorization")
            .collect();
        h.push(("Authorization", value));
        post(addr, &h, INIT).status
    };

    for scheme in ["Bearer", "bearer", "BEARER", "bEaReR"] {
        assert_eq!(
            status(format!("{scheme} {token}")),
            200,
            "{scheme} must pass"
        );
    }
    assert_eq!(status("bearer wrong".to_owned()), 401);
    assert_eq!(status("BEARER wrong".to_owned()), 401);
    assert_eq!(status(format!("Basic {token}")), 401);
    assert_eq!(status(format!("Bearerx {token}")), 401);
    assert_eq!(status(format!("bearer  {token}")), 401);
    assert_eq!(status("bearer".to_owned()), 401);
}

#[test]
fn http_bounds_method_path_type_and_size() {
    let (addr, token) = start_server();
    let headers = good_headers(addr, &token);
    let line = |request_line: &str, extra: &str| {
        let mut req = format!("{request_line}\r\n");
        for (k, v) in &headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str(extra);
        req.push_str("\r\n");
        raw(addr, req.as_bytes()).status
    };
    assert_eq!(line("GET /mcp HTTP/1.1", ""), 405);
    assert_eq!(line("OPTIONS /mcp HTTP/1.1", ""), 405);
    assert_eq!(line("POST /other HTTP/1.1", "Content-Length: 0\r\n"), 404);
    assert_eq!(line("POST /mcp HTTP/1.1", ""), 411);
    assert_eq!(
        line("POST /mcp HTTP/1.1", "Transfer-Encoding: chunked\r\n"),
        400
    );
    let too_big = format!("Content-Length: {}\r\n", MAX_JSONRPC_FRAME_BYTES + 1);
    assert_eq!(line("POST /mcp HTTP/1.1", &too_big), 413);

    let mut text = good_headers(addr, &token);
    text[2] = ("Content-Type", "text/plain".to_owned());
    assert_eq!(post(addr, &text, INIT).status, 415);
    assert_eq!(post(addr, &headers, "{not json").status, 400);
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("srx-mcpl-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::canonicalize(&dir).unwrap_or_else(|e| panic!("canonicalize: {e}"))
}

fn listen_command(dir: &PathBuf) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_srx-mcp"));
    cmd.args([
        "listen",
        "--egress",
        "lan",
        "--allow-tool",
        "srx.settings.get",
    ])
    .arg("--state-dir")
    .arg(dir);
    cmd
}

fn client_requests() -> [Value; 4] {
    [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize",
               "params":{"protocolVersion":"2025-11-25"}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        call(json!(3), "srx.settings.get", json!({"key":"theme"})),
        call(
            json!(4),
            "srx.settings.set",
            json!({"key":"theme","value":"x"}),
        ),
    ]
}

fn assert_client_results(replies: &[Value]) {
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(
        replies[1]["result"]["tools"].as_array().map(Vec::len),
        Some(60)
    );
    assert_eq!(replies[2]["result"]["isError"], false, "{}", replies[2]);
    assert_eq!(replies[2]["result"]["structuredContent"]["key"], "theme");
    assert_eq!(replies[3]["error"]["code"], POLICY_DENIED, "{}", replies[3]);
}

#[test]
fn binary_listen_serves_an_external_stdio_client() {
    let dir = temp_dir("stdio");
    let mut child = listen_command(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn: {e}"));
    if let Some(mut stdin) = child.stdin.take() {
        for request in client_requests() {
            writeln!(stdin, "{request}").unwrap_or_else(|e| panic!("write: {e}"));
        }
    }
    let out = child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("wait: {e}"));
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(log.contains("denied srx.settings.set"), "audit log: {log}");
    let replies: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}")))
        .collect();
    assert_client_results(&replies);
    let _ = std::fs::remove_dir_all(&dir);
}

struct Listener(Child);

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_listener(dir: &PathBuf, token_file: &PathBuf) -> (Listener, SocketAddr, String) {
    let mut listener = Listener(
        listen_command(dir)
            .args(["--http", "127.0.0.1:0", "--token-file"])
            .arg(token_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn: {e}")),
    );
    // The pipe closes after the first line, so later log writes fail. Calls must still work.
    let stderr = listener.0.stderr.take().unwrap_or_else(|| panic!("stderr"));
    let mut line = String::new();
    BufReader::new(stderr)
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read: {e}"));
    let addr = line
        .split_once("http://")
        .and_then(|(_, rest)| rest.split_once("/mcp"))
        .and_then(|(addr, _)| addr.parse().ok())
        .unwrap_or_else(|| panic!("no listen line: {line}"));
    let token = std::fs::read_to_string(token_file).unwrap_or_else(|e| panic!("token: {e}"));
    let token = token.trim().to_owned();
    assert!(!line.contains(&token), "token must not be printed");
    (listener, addr, token)
}

#[test]
fn binary_listen_serves_an_external_http_client_and_keeps_its_token() {
    let dir = temp_dir("http");
    let token_file = dir.join("token");
    let (listener, addr, token) = start_listener(&dir, &token_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&token_file).map(|m| m.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o600));
    }

    let mut headers = good_headers(addr, &token);
    let requests = client_requests();
    let init = post(addr, &headers, &requests[0].to_string());
    assert_eq!(init.status, 200, "{}", init.head);
    headers.push(("Mcp-Session-Id", session_of(&init)));
    let mut replies = vec![init];
    for request in &requests[1..] {
        replies.push(post(addr, &headers, &request.to_string()));
    }
    let replies: Vec<Value> = replies
        .iter()
        .map(|r| serde_json::from_str(&r.body).unwrap_or_else(|e| panic!("{e}: {}", r.head)))
        .collect();
    assert_client_results(&replies);
    drop(listener);

    let (_listener, _, again) = start_listener(&dir, &token_file);
    assert_eq!(again, token, "a restart keeps the client's token");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn binary_listen_fails_closed_on_bad_options() {
    let dir = temp_dir("bad");
    let token_file = dir.join("token");
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_srx-mcp"))
            .arg("listen")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("run: {e}"));
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let state = dir.to_string_lossy().into_owned();
    let token = token_file.to_string_lossy().into_owned();
    let cases: [(&[&str], &str); 4] = [
        (&[], "--state-dir"),
        (
            &["--state-dir", &state, "--allow-tool", "typo"],
            "not registered",
        ),
        (
            &["--state-dir", &state, "--http", "127.0.0.1:0"],
            "--token-file",
        ),
        (
            &[
                "--state-dir",
                &state,
                "--http",
                "0.0.0.0:0",
                "--token-file",
                &token,
            ],
            "loopback",
        ),
    ];
    for (args, expected) in cases {
        let (ok, stderr) = run(args);
        assert!(!ok && stderr.contains(expected), "{args:?}: {stderr}");
    }
    assert!(!token_file.exists(), "no token for a refused listener");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inbound_never_serves_deferred_execution() {
    // A stored schedule runs later, outside this session's egress limit.
    let server = inbound(EgressTier::LanVpnMesh, &[], true);
    let listed = ask(
        &server,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    );
    assert!(!listed.to_string().contains("srx.schedule.create"));
    let args = json!({"name":"n","cron_expr":"* * * * *","prompt":"p"});
    let refused = ask(&server, &call(json!(2), "srx.schedule.create", args));
    assert_eq!(refused["error"]["code"], -32602, "{refused}");
    assert!(
        InboundMcpServer::new(
            InMemoryAppControlBackend::new(),
            config(EgressTier::LanVpnMesh, &["srx.schedule.create"], true),
        )
        .is_err()
    );
}

#[test]
fn http_drops_a_stalled_unauthenticated_client_quickly() {
    let (addr, _) = start_server();
    let started = std::time::Instant::now();
    let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap_or_else(|e| panic!("timeout: {e}"));
    stream
        .write_all(b"POST /mcp HTTP/1.1\r\n")
        .unwrap_or_else(|e| panic!("write: {e}"));
    let mut reply = [0u8; 12];
    stream
        .read_exact(&mut reply)
        .unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(&reply, b"HTTP/1.1 408");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn http_rejects_non_ascii_and_bidi_header_values() {
    let (addr, token) = start_server();
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nX-Note: bad\u{202e}hdr\r\n\r\n{{}}"
    );
    let reply = raw(addr, req.as_bytes());
    assert_eq!(reply.status, 400);
}

#[cfg(unix)]
#[test]
fn binary_listen_rejects_symlink_and_hardlink_token_files() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = temp_dir("links");
    let orig = dir.join("orig-token");
    let sym = dir.join("sym-token");
    let hard = dir.join("hard-token");
    let state = dir.to_string_lossy().into_owned();
    let token = "a".repeat(64);
    std::fs::write(&orig, format!("{token}\n")).unwrap_or_else(|e| panic!("write: {e}"));
    std::fs::set_permissions(&orig, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("chmod: {e}"));
    symlink(&orig, &sym).unwrap_or_else(|e| panic!("symlink: {e}"));
    std::fs::hard_link(&orig, &hard).unwrap_or_else(|e| panic!("hard_link: {e}"));

    for path in [&sym, &hard] {
        let out = Command::new(env!("CARGO_BIN_EXE_srx-mcp"))
            .arg("listen")
            .args([
                "--state-dir",
                &state,
                "--http",
                "127.0.0.1:0",
                "--token-file",
                &path.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("run: {e}"));
        assert!(
            !out.status.success(),
            "expected failure for {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inbound_with_receipt_key_rejects_zero_and_with_policy_shares_cedar() {
    let cfg_zero = config(EgressTier::LanVpnMesh, &["srx.session.list"], false);
    assert!(matches!(
        InboundMcpServer::with_receipt_key(InMemoryAppControlBackend::new(), cfg_zero, [0u8; 32]),
        Err(McpError::PolicyDenied { .. })
    ));

    let pubkey = [0x42u8; 32];
    let ok_srv = InboundMcpServer::with_receipt_key(
        InMemoryAppControlBackend::new(),
        config(EgressTier::LanVpnMesh, &["srx.session.list"], false),
        pubkey,
    )
    .unwrap_or_else(|e| panic!("with_receipt_key: {e}"));
    let call_ok = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "srx.session.list", "arguments": {} }
    })
    .to_string();
    let resp_ok: Value = serde_json::from_slice(
        &ok_srv
            .handle_message(call_ok.as_bytes())
            .unwrap_or_else(|| panic!("expected reply")),
    )
    .unwrap_or_else(|e| panic!("parse json: {e}"));
    assert!(
        resp_ok.get("error").is_none(),
        "unexpected error: {resp_ok}"
    );

    // AirgapLocal via shared CedarPolicyEngine forbids tools/call across both gate and app-control.
    let engine =
        srx_policy::CedarPolicyEngine::new(pubkey).unwrap_or_else(|e| panic!("cedar engine: {e}"));
    let airgap_srv = InboundMcpServer::with_policy(
        InMemoryAppControlBackend::new(),
        config(EgressTier::AirgapLocal, &["srx.session.list"], false),
        engine,
    )
    .unwrap_or_else(|e| panic!("with_policy: {e}"));
    let resp_denied: Value = serde_json::from_slice(
        &airgap_srv
            .handle_message(call_ok.as_bytes())
            .unwrap_or_else(|| panic!("expected reply")),
    )
    .unwrap_or_else(|e| panic!("parse json: {e}"));
    assert_eq!(resp_denied["error"]["code"], POLICY_DENIED);
}
