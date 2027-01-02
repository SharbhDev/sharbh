use serde_json::json;
use srx_mcp::{
    APP_CONTROL_SERVER_ID, AppControlBackend, AppControlCallContext, AppControlServer,
    InMemoryAppControlBackend, JsonRpcRequest, MAX_APP_CONTROL_ARGS_BYTES, McpError, McpMethod,
    SAFETY_CAPSULE_LOCKED_KEYS, extract_tool_call_structured_content, is_locked_app_setting_key,
    tool_call_is_error,
};
use srx_policy::{PolicyDecision, PolicyEngine, PolicyError, PolicyRequest, PolicyVerdict};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use std::collections::BTreeSet;

struct PermitAllPolicy;

impl PolicyEngine for PermitAllPolicy {
    fn evaluate(
        &self,
        _request: &PolicyRequest,
        _now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        Ok(PolicyDecision {
            verdict: PolicyVerdict::Permit,
            cedar_allow: true,
            cedar_forbid: false,
            advice_tags: BTreeSet::new(),
            determining_policy_ids: vec!["test-permit".to_owned()],
            deny_reason: None,
        })
    }

    fn reload_bundle(&self, _bundle_digest: [u8; 32]) -> Result<(), PolicyError> {
        Ok(())
    }
}

fn call_ctx(
    agent_mode: AgentMode,
    source_trust_rank: TrustRank,
    tainted_by_untrusted_read: bool,
    human_approved: bool,
) -> AppControlCallContext {
    AppControlCallContext {
        session_id: SessionId([7u8; 16]),
        autonomy_mode: AutonomyMode::SupervisedWave,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        agent_mode,
        source_trust_rank,
        tainted_by_untrusted_read,
        human_approved,
        surface_kind: SurfaceKind::DesktopGui,
        now_ns: 1_700_000_000_000_000_000,
    }
}

#[test]
fn locked_settings_reject_safety_capsule_and_security_prefixes() {
    assert!(is_locked_app_setting_key("safety.fail_closed"));
    assert!(is_locked_app_setting_key("sandbox.tier"));
    assert!(is_locked_app_setting_key("cedar.policy_bundle"));
    assert!(is_locked_app_setting_key("Security.AllowOverride"));
    assert!(is_locked_app_setting_key("auth.token"));
    assert!(is_locked_app_setting_key("signing.key"));
    assert!(is_locked_app_setting_key("ui.\u{202E}bad"));
    assert!(is_locked_app_setting_key("  ui.density"));
    for key in SAFETY_CAPSULE_LOCKED_KEYS {
        assert!(is_locked_app_setting_key(key), "expected locked: {key}");
    }
    assert!(!is_locked_app_setting_key("ui.density"));
    assert!(!is_locked_app_setting_key("editor.font_size"));

    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let approved = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, true);

    assert!(
        server
            .call_tool(
                "srx.settings.set",
                &json!({"key": "ui.density", "value": "compact"}),
                &approved,
            )
            .is_ok()
    );
    for locked in [
        "safety.fail_closed",
        "sandbox.tier",
        SAFETY_CAPSULE_LOCKED_KEYS[0],
    ] {
        let err = server.call_tool(
            "srx.settings.set",
            &json!({"key": locked, "value": "off"}),
            &approved,
        );
        assert!(matches!(err, Err(McpError::PolicyDenied { .. })));
    }
}

#[test]
fn app_control_enforces_mode_trust_rank_skill_approval_scrubbing_and_receipts() {
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let plan = call_ctx(AgentMode::Plan, TrustRank::VerifiedArtifact, false, false);
    let untrusted = call_ctx(AgentMode::Build, TrustRank::RepoUnverified, false, false);
    let tainted = call_ctx(AgentMode::Build, TrustRank::VerifiedArtifact, true, false);
    let build = call_ctx(AgentMode::Build, TrustRank::VerifiedArtifact, false, false);
    let approved = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, true);

    // Read-only works in Plan mode.
    let list_req = JsonRpcRequest::new(1, McpMethod::ToolsList, json!({}));
    let list_resp = server.handle_jsonrpc(&list_req, &plan);
    assert!(list_resp.validate());
    assert_eq!(
        list_resp
            .result
            .as_ref()
            .and_then(|v| v.get("tools"))
            .and_then(|t| t.as_array())
            .map(Vec::len),
        Some(71)
    );
    let sess_list = server.handle_jsonrpc(
        &JsonRpcRequest::new(
            2,
            McpMethod::ToolsCall,
            json!({"name": "srx.session.list", "arguments": {}}),
        ),
        &plan,
    );
    assert!(!tool_call_is_error(&sess_list));
    // MCP needs a `content` array and an object in `structuredContent`, also for a list.
    assert_eq!(
        sess_list.result,
        Some(json!({
            "content": [{ "type": "text", "text": "{\"items\":[]}" }],
            "structuredContent": { "items": [] },
            "isError": false
        }))
    );

    // Mutations rejected in Plan, untrusted, and tainted contexts.
    let create_args = json!({"name": "main-session"});
    assert!(matches!(
        server.call_tool("srx.session.create", &create_args, &plan),
        Err(McpError::PolicyDenied { .. })
    ));
    assert!(matches!(
        server.call_tool("srx.session.create", &create_args, &untrusted),
        Err(McpError::PolicyDenied { .. })
    ));
    assert!(matches!(
        server.call_tool("srx.session.create", &create_args, &tainted),
        Err(McpError::PolicyDenied { .. })
    ));

    // Trusted build workflow creates session, worktree, commit, and schedule.
    let created = server
        .call_tool(
            "srx.session.create",
            &json!({"name": "ok token=ghp_1234567890abcdef1234"}),
            &build,
        )
        .unwrap_or_else(|e| panic!("session.create: {e}"));
    let scrubbed_name = created.get("name").and_then(|v| v.as_str()).unwrap_or("");
    assert!(!scrubbed_name.contains("ghp_1234567890abcdef1234"));

    let wt = server
        .call_tool(
            "srx.worktree.create",
            &json!({"slug": "feat-ux", "base_ref": "origin/main"}),
            &build,
        )
        .unwrap_or_else(|e| panic!("worktree.create: {e}"));
    let wt_id = wt
        .get("worktree_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    assert!(!wt_id.is_empty());

    let commit = server
        .call_tool(
            "srx.git.commit",
            &json!({"worktree_id": wt_id, "message": "feat: add parity"}),
            &build,
        )
        .unwrap_or_else(|e| panic!("git.commit: {e}"));
    assert!(commit.get("commit_id").is_some());

    let sched = server
        .call_tool(
            "srx.schedule.create",
            &json!({"name": "nightly", "cron_expr": "0 2 * * *", "prompt": "check health"}),
            &build,
        )
        .unwrap_or_else(|e| panic!("schedule.create: {e}"));
    assert!(sched.get("schedule_id").is_some());

    // Privileged skill install requires human approval and valid skill id / digest.
    let skill_args = json!({
        "skill_id": "review-helper",
        "source_digest_hex": "a".repeat(64)
    });
    assert!(matches!(
        server.call_tool("srx.skill.install", &skill_args, &build),
        Err(McpError::PolicyDenied { .. })
    ));
    let installed = server
        .call_tool("srx.skill.install", &skill_args, &approved)
        .unwrap_or_else(|e| panic!("skill.install: {e}"));
    assert_eq!(
        installed.get("installed").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Path traversal slug rejected.
    assert!(matches!(
        server.call_tool(
            "srx.worktree.create",
            &json!({"slug": "../escape", "base_ref": "main"}),
            &build,
        ),
        Err(McpError::FrameInvalid { .. })
    ));

    // Unknown tool fails closed and records receipt.
    let unknown_resp = server.handle_jsonrpc(
        &JsonRpcRequest::new(3, McpMethod::ToolsCall, json!({"name": "srx.unknown"})),
        &build,
    );
    assert!(unknown_resp.error.is_some());
    assert_eq!(APP_CONTROL_SERVER_ID, "srx-app-control");

    let receipts = server
        .receipts()
        .unwrap_or_else(|e| panic!("receipts: {e}"));
    assert!(
        receipts
            .iter()
            .any(|r| r.allowed && r.tool_name == "srx.git.commit")
    );
    assert!(
        receipts
            .iter()
            .any(|r| !r.allowed && r.action_risk == ActionRisk::DestructiveOrPrivilege)
    );
}

#[test]
fn cli_app_control_serves_ndjson_initialize_list_and_policy_gated_calls() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let run = |extra_args: &[&str], lines: &[serde_json::Value]| -> Vec<serde_json::Value> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_srx-mcp"))
            .arg("app-control")
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn srx-mcp: {e}"));
        {
            let mut stdin = child
                .stdin
                .take()
                .unwrap_or_else(|| panic!("missing stdin pipe"));
            for line in lines {
                let encoded =
                    serde_json::to_string(line).unwrap_or_else(|e| panic!("encode line: {e}"));
                writeln!(stdin, "{encoded}").unwrap_or_else(|e| panic!("write stdin: {e}"));
            }
        }
        let out = child
            .wait_with_output()
            .unwrap_or_else(|e| panic!("wait srx-mcp: {e}"));
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad JSON '{l}': {e}")))
            .collect()
    };

    // Approved build mode under lan egress serves full lifecycle and rejects locked safety settings.
    let resps = run(
        &["--mode", "build", "--egress", "lan", "--human-approved"],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}),
            json!({"jsonrpc":"2.0","id":2,"method":"ping","params":{}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"srx.settings.set","arguments":{"key":"ui.density","value":"compact"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"srx.settings.set","arguments":{"key":"safety.fail_closed","value":"off"}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"srx.worktree.create","arguments":{"slug":"cli-wt","base_ref":"main"}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"srx.git.commit","arguments":{"worktree_id":"wt-1","message":"feat: cli wire"}}}),
        ],
    );
    assert_eq!(resps.len(), 7);
    assert_eq!(
        resps[0]["result"]["serverInfo"]["name"].as_str(),
        Some(APP_CONTROL_SERVER_ID)
    );
    assert_eq!(
        resps[0]["result"]["protocolVersion"].as_str(),
        Some(srx_kernel::mcp_wire::MCP_PROTOCOL_VERSION_LATEST)
    );

    // initialize echoes a supported client protocolVersion and offers the latest otherwise.
    let negotiated = run(
        &[],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
            json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}),
        ],
    );
    assert_eq!(
        negotiated[0]["result"]["protocolVersion"].as_str(),
        Some("2025-06-18")
    );
    assert_eq!(
        negotiated[1]["result"]["protocolVersion"].as_str(),
        Some(srx_kernel::mcp_wire::MCP_PROTOCOL_VERSION_LATEST)
    );
    assert!(resps[1]["result"].is_object());
    assert_eq!(
        resps[2]["result"]["tools"].as_array().map(Vec::len),
        Some(71)
    );
    assert_eq!(resps[3]["result"]["isError"].as_bool(), Some(false));
    assert!(resps[4]["error"].is_object());
    assert_eq!(
        resps[5]["result"]["structuredContent"]["worktree_id"].as_str(),
        Some("wt-1")
    );
    assert!(resps[6]["result"]["structuredContent"]["commit_id"].is_string());

    // Unknown methods are -32601 (Method not found); a bad jsonrpc version is -32600.
    let code_resps = run(
        &[],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"resources/list","params":{}}),
            json!({"jsonrpc":"1.0","id":2,"method":"tools/list","params":{}}),
        ],
    );
    assert_eq!(code_resps.len(), 2);
    assert_eq!(code_resps[0]["id"].as_u64(), Some(1));
    assert_eq!(code_resps[0]["error"]["code"].as_i64(), Some(-32601));
    assert_eq!(code_resps[1]["id"].as_u64(), Some(2));
    assert_eq!(code_resps[1]["error"]["code"].as_i64(), Some(-32600));

    // JSON-RPC 2.0 permits a string ID. Each reply must carry it unchanged.
    let string_id_resps = run(
        &["--egress", "lan"],
        &[
            json!({"jsonrpc":"2.0","id":"c3f1-0","method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":"c3f1-1","method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":"c3f1-2","method":"resources/list","params":{}}),
        ],
    );
    let ids: Vec<_> = string_id_resps.iter().map(|r| r["id"].as_str()).collect();
    assert_eq!(ids, [Some("c3f1-0"), Some("c3f1-1"), Some("c3f1-2")]);
    assert!(string_id_resps[1]["result"]["tools"].is_array());
    assert_eq!(string_id_resps[2]["error"]["code"].as_i64(), Some(-32601));

    // Default Plan mode under lan egress allows read-only and blocks mutations fail-closed.
    let plan_resps = run(
        &["--egress", "lan"],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.session.list","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.session.create","arguments":{"name":"blocked"}}}),
        ],
    );
    assert_eq!(plan_resps.len(), 2);
    assert_eq!(plan_resps[0]["result"]["isError"].as_bool(), Some(false));
    assert!(plan_resps[1]["error"].is_object());

    // Default flags (Plan + AirgapLocal) allow tools/list and deny CallMcp under inv-5a-airgap-forbid-egress.
    let airgap_resps = run(
        &[],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.session.list","arguments":{}}}),
        ],
    );
    assert_eq!(airgap_resps.len(), 2);
    assert_eq!(
        airgap_resps[0]["result"]["tools"].as_array().map(Vec::len),
        Some(71)
    );
    assert!(
        airgap_resps[1]["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("inv-5a-airgap-forbid-egress"),
        "expected airgap forbid, got: {}",
        airgap_resps[1]
    );
}

#[test]
fn app_control_hardens_locked_reads_arg_caps_git_cron_digest_and_scrubbing() {
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let approved = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, true);

    // Locked settings cannot be read through srx.settings.get.
    for locked in ["auth.token", "safety.fail_closed", "ui.api_key", "safety"] {
        assert!(
            is_locked_app_setting_key(locked),
            "expected locked: {locked}"
        );
        assert!(matches!(
            server.call_tool("srx.settings.get", &json!({"key": locked}), &approved),
            Err(McpError::PolicyDenied { .. })
        ));
    }

    // Negative now_ns and oversized arguments fail closed.
    let mut neg_ctx = approved.clone();
    neg_ctx.now_ns = -1;
    assert!(matches!(
        server.call_tool("srx.session.list", &json!({}), &neg_ctx),
        Err(McpError::FrameInvalid { .. })
    ));
    let huge_msg = "x".repeat(MAX_APP_CONTROL_ARGS_BYTES + 64);
    assert!(matches!(
        server.call_tool(
            "srx.git.commit",
            &json!({"worktree_id": "wt-1", "message": huge_msg}),
            &approved
        ),
        Err(McpError::FrameInvalid { .. })
    ));

    // Malicious base_ref, invalid cron_expr, and all-zero skill digest fail closed.
    for bad_ref in ["main;id", "origin//main", "main.lock", "refs/@{0}", "/main"] {
        assert!(matches!(
            server.call_tool(
                "srx.worktree.create",
                &json!({"slug": "ok-slug", "base_ref": bad_ref}),
                &approved
            ),
            Err(McpError::FrameInvalid { .. })
        ));
    }
    assert!(matches!(
        server.call_tool(
            "srx.schedule.create",
            &json!({"name": "bad", "cron_expr": "not a cron", "prompt": "hi"}),
            &approved
        ),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.skill.install",
            &json!({"skill_id": "review-helper", "source_digest_hex": "0".repeat(64)}),
            &approved
        ),
        Err(McpError::FrameInvalid { .. })
    ));

    // Persisted backend entries and receipts never retain raw secrets.
    let secret = "ghp_1234567890abcdef1234";
    server
        .call_tool(
            "srx.session.create",
            &json!({"name": format!("ok token={secret}")}),
            &approved,
        )
        .unwrap_or_else(|e| panic!("session.create: {e}"));
    let stored = server
        .backend()
        .list_sessions()
        .unwrap_or_else(|e| panic!("list_sessions: {e}"));
    assert!(stored.iter().all(|s| !s.name.contains(secret)));

    let _ = server.call_tool(&format!("srx.unknown.{secret}"), &json!({}), &approved);
    let receipts = server
        .receipts()
        .unwrap_or_else(|e| panic!("receipts: {e}"));
    assert!(
        receipts
            .iter()
            .all(|r| !r.tool_name.contains(secret) && !r.reason.contains(secret))
    );
}

#[cfg(unix)]
#[test]
fn cli_app_control_with_state_dir_calls_live_unix_rpc_server_and_persists_0600_settings() {
    use srx_proto::ipc::{KIND_SERVER_HELLO, read_wire_frame, write_wire_frame};
    use srx_proto::{
        CMD_SCHEDULE_CREATE, CMD_SESSION_LIST, CMD_WORKTREE_COMMIT, CMD_WORKTREE_CREATE,
        FrameFlags, LiveSessionInfo, ProtoVersion, RpcEnvelope, ScheduleRecord, ServerHello,
        SocketPlane, StreamSeqTracker, WorktreeCardState, WorktreeCommitResp, WorktreeRecord,
        encode_handshake_msg,
    };
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};

    let state_dir = std::env::temp_dir().join(format!("srx-ac-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state_dir: {e}"));
    let sock_path = state_dir.join("client.sock");
    let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind sock: {e}"));

    let server_thread = std::thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut recv_seq = StreamSeqTracker::new();
            let (_hdr, _hello) = read_wire_frame(&mut stream, true, &mut recv_seq)
                .unwrap_or_else(|e| panic!("read ClientHello: {e}"));
            let server_hello = ServerHello {
                negotiated: ProtoVersion::CURRENT,
                daemon_nonce: [0x5Au8; 32],
                requires_reconnect_mac: false,
                session_caps: 0,
            };
            let encoded = encode_handshake_msg(&server_hello)
                .unwrap_or_else(|e| panic!("encode ServerHello: {e}"));
            let hello_env = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: KIND_SERVER_HELLO,
                body_bytes: encoded[4..].to_vec(),
                ext_bytes: Vec::new(),
            };
            write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::empty(),
                0,
                &hello_env,
                true,
            )
            .unwrap_or_else(|e| panic!("write ServerHello: {e}"));
            let (_rhdr, _ready) = read_wire_frame(&mut stream, true, &mut recv_seq)
                .unwrap_or_else(|e| panic!("read Ready: {e}"));

            let (_chdr, cmd_env) = read_wire_frame(&mut stream, false, &mut recv_seq)
                .unwrap_or_else(|e| panic!("read command: {e}"));
            let resp_bytes = match cmd_env.kind {
                CMD_SESSION_LIST => serde_json::to_vec(&vec![LiveSessionInfo {
                    session_id: "sess-live-1".to_owned(),
                    worktree_id: Some("wt-live-1".to_owned()),
                    cwd: "/workspace".to_owned(),
                    program: "sh".to_owned(),
                    pid: 42,
                    cols: 80,
                    rows: 24,
                    last_seq: 1,
                    alive: true,
                    exit_code: None,
                    created_ns: 1,
                }])
                .unwrap_or_else(|e| panic!("encode sessions: {e}")),
                CMD_WORKTREE_CREATE => serde_json::to_vec(&WorktreeRecord {
                    id: "wt-live-1".to_owned(),
                    slug: "live-wt".to_owned(),
                    branch: "task/live-wt".to_owned(),
                    path: "/workspace/.wt".to_owned(),
                    base_ref: "main".to_owned(),
                    card_state: WorktreeCardState::Todo,
                    created_ns: 1,
                    updated_ns: 1,
                })
                .unwrap_or_else(|e| panic!("encode worktree: {e}")),
                CMD_WORKTREE_COMMIT => serde_json::to_vec(&WorktreeCommitResp {
                    worktree_id: "wt-live-1".to_owned(),
                    commit_oid: "deadbeef".to_owned(),
                    branch: "task/live-wt".to_owned(),
                    summary: "committed cleanly".to_owned(),
                })
                .unwrap_or_else(|e| panic!("encode commit: {e}")),
                CMD_SCHEDULE_CREATE => serde_json::to_vec(&ScheduleRecord {
                    automation_id: "sched-live-1".to_owned(),
                    repo_root: "/workspace".to_owned(),
                    cron_expr: "0 2 * * *".to_owned(),
                    prompt_text: "check".to_owned(),
                    autonomy_mode: 2,
                    egress_tier: 1,
                    enabled: true,
                    last_run_ns: None,
                    created_ns: 1,
                })
                .unwrap_or_else(|e| panic!("encode schedule: {e}")),
                other => panic!("unexpected rpc kind: {other:#06x}"),
            };
            let resp_env = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: cmd_env.kind,
                body_bytes: resp_bytes,
                ext_bytes: Vec::new(),
            };
            write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::empty(),
                1,
                &resp_env,
                false,
            )
            .unwrap_or_else(|e| panic!("write response: {e}"));
        }
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_srx-mcp"))
        .args([
            "app-control",
            "--mode",
            "build",
            "--egress",
            "lan",
            "--human-approved",
            "--state-dir",
        ])
        .arg(&state_dir)
        .args(["--repo-root", "/workspace"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn srx-mcp: {e}"));

    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"srx.session.list","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.worktree.create","arguments":{"slug":"live-wt","base_ref":"main"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"srx.git.commit","arguments":{"worktree_id":"wt-live-1","message":"feat: live"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"srx.schedule.create","arguments":{"name":"nightly","cron_expr":"0 2 * * *","prompt":"check"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"srx.settings.set","arguments":{"key":"ui.density","value":"compact"}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"srx.settings.get","arguments":{"key":"ui.density"}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"srx.settings.set","arguments":{"key":"safety.fail_closed","value":"off"}}}),
    ];
    {
        let mut stdin = child
            .stdin
            .take()
            .unwrap_or_else(|| panic!("missing stdin pipe"));
        for req in &requests {
            let line = serde_json::to_string(req).unwrap_or_else(|e| panic!("encode req: {e}"));
            writeln!(stdin, "{line}").unwrap_or_else(|e| panic!("write req: {e}"));
        }
    }
    let out = child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("wait srx-mcp: {e}"));
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    server_thread
        .join()
        .unwrap_or_else(|_| panic!("mock rpc server thread panicked"));

    let resps: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("parse '{l}': {e}")))
        .collect();
    assert_eq!(resps.len(), 7);
    assert_eq!(
        resps[0]["result"]["structuredContent"]["items"][0]["session_id"].as_str(),
        Some("sess-live-1")
    );
    assert_eq!(
        resps[1]["result"]["structuredContent"]["worktree_id"].as_str(),
        Some("wt-live-1")
    );
    assert_eq!(
        resps[2]["result"]["structuredContent"]["commit_id"].as_str(),
        Some("deadbeef")
    );
    assert_eq!(
        resps[3]["result"]["structuredContent"]["schedule_id"].as_str(),
        Some("sched-live-1")
    );
    assert_eq!(
        resps[4]["result"]["structuredContent"]["value"].as_str(),
        Some("compact")
    );
    assert_eq!(
        resps[5]["result"]["structuredContent"]["value"].as_str(),
        Some("compact")
    );
    assert!(resps[6]["error"].is_object());

    let settings_mode = std::fs::metadata(state_dir.join("app-control-settings.json"))
        .unwrap_or_else(|e| panic!("stat settings: {e}"))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(settings_mode, 0o600);

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn app_control_protocol_surface_reads_sanitized_state_in_plan_mode() -> Result<(), McpError> {
    let backend = InMemoryAppControlBackend::new();
    let mut poisoned = srx_proto::ProtocolSurfaceState::default();
    poisoned.a2a_tasks.push(srx_proto::A2aTaskSummary {
        id: "t-\u{202e}1".to_owned(),
        context_id: "c1".to_owned(),
        status: srx_proto::A2aTaskStatus::Working,
        trust_rank: srx_proto::TrustRank::OperatorSigned,
        summary: "ok\x1b[31mmsg".to_owned(),
    });
    poisoned.lsp_diags.push(srx_proto::LspDiagSummary {
        uri: "file:///m.rs".to_owned(),
        line: 0,
        character: 0,
        severity: 1,
        code: Some("BIDI".to_owned()),
        message: "bidi".to_owned(),
    });
    backend.set_protocol_surface(poisoned)?;

    let server = AppControlServer::new(PermitAllPolicy, backend);
    let plan = call_ctx(AgentMode::Plan, TrustRank::VerifiedArtifact, false, false);
    let resp = server.handle_jsonrpc(
        &JsonRpcRequest::new(
            1,
            McpMethod::ToolsCall,
            json!({"name": "srx.protocols.surface", "arguments": {}}),
        ),
        &plan,
    );
    assert!(resp.error.is_none());
    let Some(content) = extract_tool_call_structured_content(&resp) else {
        return Err(McpError::FrameInvalid {
            reason: "missing structuredContent".to_owned(),
        });
    };
    assert_eq!(content["a2a_tasks"][0]["id"].as_str(), Some("t-1"));
    assert_eq!(content["a2a_tasks"][0]["trust_rank"].as_u64(), Some(0));
    assert_eq!(content["lsp_diags"].as_array().map(Vec::len), Some(1));

    let extra_err = server.handle_jsonrpc(
        &JsonRpcRequest::new(
            2,
            McpMethod::ToolsCall,
            json!({"name": "srx.protocols.surface", "arguments": {"extra": 1}}),
        ),
        &plan,
    );
    assert!(extra_err.error.is_some());

    let receipts = server.receipts()?;
    assert!(
        receipts
            .iter()
            .any(|r| r.tool_name == "srx.protocols.surface" && r.allowed)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn daemon_app_control_backend_rejects_symlinks_and_enforces_private_modes() {
    use srx_mcp::DaemonAppControlBackend;
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!(
        "srx-ac-sym-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let state_dir = base.join("state");
    let backend = DaemonAppControlBackend::new(state_dir.clone(), "/workspace")
        .unwrap_or_else(|e| panic!("backend new: {e}"));

    // Creates state_dir with 0700 and settings file with 0600 atomically.
    let set_res = backend
        .set_setting("ui.density", "compact")
        .unwrap_or_else(|e| panic!("set_setting: {e}"));
    assert_eq!(set_res.value.as_deref(), Some("compact"));
    let dir_mode = std::fs::metadata(&state_dir)
        .unwrap_or_else(|e| panic!("stat state_dir: {e}"))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    let file_mode = std::fs::metadata(state_dir.join("app-control-settings.json"))
        .unwrap_or_else(|e| panic!("stat settings: {e}"))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o600);

    // Rejects symlinked settings and skills files on read and write.
    let decoy = base.join("decoy.json");
    std::fs::write(&decoy, b"{}").unwrap_or_else(|e| panic!("write decoy: {e}"));
    let settings_path = state_dir.join("app-control-settings.json");
    std::fs::remove_file(&settings_path).unwrap_or_else(|e| panic!("rm settings: {e}"));
    std::os::unix::fs::symlink(&decoy, &settings_path)
        .unwrap_or_else(|e| panic!("symlink settings: {e}"));
    assert!(matches!(
        backend.get_setting("ui.density"),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        backend.set_setting("ui.density", "cozy"),
        Err(McpError::FrameInvalid { .. })
    ));

    let skills_path = state_dir.join("app-control-skills.json");
    std::os::unix::fs::symlink(&decoy, &skills_path)
        .unwrap_or_else(|e| panic!("symlink skills: {e}"));
    assert!(matches!(
        backend.install_skill("review-helper", &"ab".repeat(32)),
        Err(McpError::FrameInvalid { .. })
    ));

    // Rejects symlinked client.sock before attempting connect.
    let sock_target = base.join("fake.sock");
    std::fs::write(&sock_target, b"").unwrap_or_else(|e| panic!("write fake sock: {e}"));
    let sock_path = state_dir.join("client.sock");
    std::os::unix::fs::symlink(&sock_target, &sock_path)
        .unwrap_or_else(|e| panic!("symlink sock: {e}"));
    assert!(matches!(
        backend.list_sessions(),
        Err(McpError::FrameInvalid { .. })
    ));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cli_app_control_rejects_flag_injection_traversal_and_bidi_paths() {
    use std::process::Command;

    for bad_args in [
        vec!["app-control", "--state-dir", "--human-approved"],
        vec!["app-control", "--state-dir", "../escape"],
        vec!["app-control", "--repo-root", "bad\u{202e}"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_srx-mcp"))
            .args(&bad_args)
            .output()
            .unwrap_or_else(|e| panic!("spawn srx-mcp: {e}"));
        assert!(
            !out.status.success(),
            "expected failure for args {bad_args:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains('\u{202e}') && !stderr.contains("../escape"),
            "stderr leaked raw value: {stderr}"
        );
    }
}

#[test]
fn thread_handoff_and_checkpoint_tools_enforce_policy_scrubbing_and_shared_checkout_guard()
-> Result<(), McpError> {
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let plan = call_ctx(AgentMode::Plan, TrustRank::OperatorSigned, false, false);
    let build = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, false);
    let approved = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, true);

    // tools/list exposes all 6 new tools.
    let list_resp = server.handle_jsonrpc(
        &JsonRpcRequest::new(1, McpMethod::ToolsList, json!({})),
        &plan,
    );
    let tool_names: Vec<&str> = list_resp
        .result
        .as_ref()
        .and_then(|r| r["tools"].as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t["name"].as_str())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for required in [
        "srx.thread.list",
        "srx.thread.create",
        "srx.thread.handoff",
        "srx.checkpoint.list",
        "srx.checkpoint.create",
        "srx.checkpoint.revert",
    ] {
        assert!(
            tool_names.contains(&required),
            "tools/list missing {required}: {tool_names:?}"
        );
    }

    // Plan mode allows read-only list tools and denies all mutating thread/checkpoint tools.
    assert!(
        server
            .call_tool("srx.thread.list", &json!({}), &plan)
            .is_ok()
    );
    assert!(matches!(
        server.call_tool(
            "srx.thread.create",
            &json!({"title": "main", "provider": "claude", "model": "sonnet-4"}),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.thread.handoff",
            &json!({"source_thread_id": "thr-1", "target_provider": "codex", "target_model": "gpt-5"}),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.checkpoint.create",
            &json!({"thread_id": "thr-1", "turn_index": 1}),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.checkpoint.revert",
            &json!({"thread_id": "thr-1", "checkpoint_id": "cp-1", "revert_files": true}),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));

    // Build mode without human_approved allows thread create + checkpoint create,
    // and denies destructive checkpoint revert.
    let thr = server.call_tool(
        "srx.thread.create",
        &json!({"title": "parity-main", "provider": "claude", "model": "sonnet-4"}),
        &build,
    )?;
    let thr_id = thr["thread_id"].as_str().unwrap_or_default().to_owned();
    assert!(!thr_id.is_empty());
    assert!(
        server
            .call_tool("srx.checkpoint.list", &json!({"thread_id": thr_id}), &plan)
            .is_ok()
    );

    let cp = server.call_tool(
        "srx.checkpoint.create",
        &json!({"thread_id": thr_id, "turn_index": 1, "label": "turn-1"}),
        &build,
    )?;
    let cp_id = cp["checkpoint_id"].as_str().unwrap_or_default().to_owned();
    let tree_oid = cp["tree_oid"].as_str().unwrap_or_default().to_owned();
    assert!(!cp_id.is_empty());
    assert_eq!(tree_oid.len(), 40);

    assert!(matches!(
        server.call_tool(
            "srx.checkpoint.revert",
            &json!({"thread_id": thr_id, "checkpoint_id": cp_id, "revert_files": true}),
            &build
        ),
        Err(McpError::PolicyDenied { .. })
    ));

    // Approved build mode permits checkpoint revert when sole owner of checkout.
    let rev_ok = server.call_tool(
        "srx.checkpoint.revert",
        &json!({
            "thread_id": thr_id,
            "checkpoint_id": cp_id,
            "revert_files": true,
            "expected_tree_oid": tree_oid
        }),
        &approved,
    )?;
    assert_eq!(rev_ok["reverted_files"].as_bool(), Some(true));

    // Input hardening: invalid provider, malformed OID, and traversal thread_id fail closed.
    assert!(matches!(
        server.call_tool(
            "srx.thread.create",
            &json!({"title": "bad", "provider": "unknown", "model": "m"}),
            &build
        ),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.checkpoint.revert",
            &json!({
                "thread_id": thr_id,
                "checkpoint_id": cp_id,
                "revert_files": true,
                "expected_tree_oid": "not-a-hex-oid"
            }),
            &approved
        ),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.checkpoint.list",
            &json!({"thread_id": "../evil"}),
            &plan
        ),
        Err(McpError::FrameInvalid { .. })
    ));

    // Shared-checkout handoff scrubs secrets and blocks revert_files=true on the shared checkout.
    let handoff_shared = server.call_tool(
        "srx.thread.handoff",
        &json!({
            "source_thread_id": thr_id,
            "target_provider": "codex",
            "target_model": "gpt-5",
            "summary": "handoff token=sk-proj-1234567890abcdefghijklmnop",
            "create_worktree": false
        }),
        &build,
    )?;
    let scrubbed = handoff_shared["scrubbed_summary"]
        .as_str()
        .unwrap_or_default();
    assert!(!scrubbed.contains("sk-proj-"));
    assert!(matches!(
        server.call_tool(
            "srx.checkpoint.revert",
            &json!({"thread_id": thr_id, "checkpoint_id": cp_id, "revert_files": true}),
            &approved
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    // Metadata-only revert (revert_files=false) remains allowed.
    let rev_meta = server.call_tool(
        "srx.checkpoint.revert",
        &json!({"thread_id": thr_id, "checkpoint_id": cp_id, "revert_files": false}),
        &approved,
    )?;
    assert_eq!(rev_meta["reverted_files"].as_bool(), Some(false));

    // Isolated handoff (create_worktree=true) can revert files in its own worktree cleanly.
    let handoff_iso = server.call_tool(
        "srx.thread.handoff",
        &json!({
            "source_thread_id": thr_id,
            "target_provider": "opencode",
            "target_model": "local-default",
            "create_worktree": true
        }),
        &build,
    )?;
    let iso_thr_id = handoff_iso["target_thread"]["thread_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let iso_cp = server.call_tool(
        "srx.checkpoint.create",
        &json!({"thread_id": iso_thr_id, "turn_index": 1}),
        &build,
    )?;
    let iso_cp_id = iso_cp["checkpoint_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let iso_rev = server.call_tool(
        "srx.checkpoint.revert",
        &json!({"thread_id": iso_thr_id, "checkpoint_id": iso_cp_id, "revert_files": true}),
        &approved,
    )?;
    assert_eq!(iso_rev["reverted_files"].as_bool(), Some(true));

    // New thread steering, model switch, archive, and usage tools.
    let shared_peer_id = handoff_shared["target_thread"]["thread_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    for required in [
        "srx.thread.archive",
        "srx.thread.settle",
        "srx.thread.unsettle",
        "srx.thread.switch_model",
        "srx.thread.queue_push",
        "srx.thread.queue_list",
        "srx.usage.summary",
    ] {
        assert!(
            tool_names.contains(&required),
            "tools/list missing {required}: {tool_names:?}"
        );
    }

    // Plan mode allows read-only queue_list and usage.summary, denies mutating tools.
    assert!(
        server
            .call_tool(
                "srx.thread.queue_list",
                &json!({"thread_id": thr_id}),
                &plan
            )
            .is_ok()
    );
    let usage = server.call_tool("srx.usage.summary", &json!({}), &plan)?;
    assert_eq!(usage["active_model"].as_str(), Some("local-default"));
    assert_eq!(usage["circuit_breaker_state"].as_str(), Some("closed"));
    assert!(matches!(
        server.call_tool(
            "srx.thread.archive",
            &json!({"thread_id": shared_peer_id}),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.thread.settle",
            &json!({"thread_id": shared_peer_id}),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.thread.unsettle",
            &json!({"thread_id": shared_peer_id}),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.thread.switch_model",
            &json!({"thread_id": thr_id, "provider": "codex", "model": "gpt-5"}),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.thread.queue_push",
            &json!({"thread_id": thr_id, "mode": "steer", "prompt": "focus"}),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));

    // Switch model updates provider/model; invalid provider fails closed.
    let switched = server.call_tool(
        "srx.thread.switch_model",
        &json!({"thread_id": thr_id, "provider": "codex", "model": "gpt-5", "reason": "speed"}),
        &build,
    )?;
    assert_eq!(switched["provider"].as_str(), Some("codex"));
    assert_eq!(switched["model"].as_str(), Some("gpt-5"));
    assert!(matches!(
        server.call_tool(
            "srx.thread.switch_model",
            &json!({"thread_id": thr_id, "provider": "invalid", "model": "x"}),
            &build
        ),
        Err(McpError::FrameInvalid { .. })
    ));

    // Queue push scrubs secrets and rejects invalid mode.
    let pushed = server.call_tool(
        "srx.thread.queue_push",
        &json!({
            "thread_id": thr_id,
            "mode": "steer",
            "prompt": "use token=sk-proj-1234567890abcdefghijklmnop"
        }),
        &build,
    )?;
    assert_eq!(pushed["mode"].as_str(), Some("steer"));
    assert!(
        !pushed["prompt"]
            .as_str()
            .unwrap_or_default()
            .contains("sk-proj-")
    );
    assert!(matches!(
        server.call_tool(
            "srx.thread.queue_push",
            &json!({"thread_id": thr_id, "mode": "bogus", "prompt": "x"}),
            &build
        ),
        Err(McpError::FrameInvalid { .. })
    ));
    let q_list = server.call_tool(
        "srx.thread.queue_list",
        &json!({"thread_id": thr_id}),
        &plan,
    )?;
    assert_eq!(q_list.as_array().map(Vec::len), Some(1));

    // Settle and unsettle transition cleanly in Build mode.
    let settled = server.call_tool(
        "srx.thread.settle",
        &json!({"thread_id": shared_peer_id}),
        &build,
    )?;
    assert_eq!(settled["status"].as_str(), Some("settled"));
    let unsettled = server.call_tool(
        "srx.thread.unsettle",
        &json!({"thread_id": shared_peer_id}),
        &build,
    )?;
    assert_eq!(unsettled["status"].as_str(), Some("active"));

    // Archiving the shared-checkout peer thread unblocks revert_files=true on the source thread.
    let archived = server.call_tool(
        "srx.thread.archive",
        &json!({"thread_id": shared_peer_id}),
        &build,
    )?;
    assert_eq!(archived["status"].as_str(), Some("archived"));
    assert!(
        server
            .call_tool(
                "srx.thread.settle",
                &json!({"thread_id": shared_peer_id}),
                &build,
            )
            .is_err()
    );
    assert!(
        server
            .call_tool(
                "srx.thread.unsettle",
                &json!({"thread_id": shared_peer_id}),
                &build,
            )
            .is_err()
    );
    assert!(
        server
            .call_tool(
                "srx.thread.queue_push",
                &json!({"thread_id": shared_peer_id, "mode": "steer", "prompt": "blocked"}),
                &build,
            )
            .is_err()
    );
    let rev_after_archive = server.call_tool(
        "srx.checkpoint.revert",
        &json!({"thread_id": thr_id, "checkpoint_id": cp_id, "revert_files": true}),
        &approved,
    )?;
    assert_eq!(rev_after_archive["reverted_files"].as_bool(), Some(true));

    Ok(())
}

#[test]
fn schedule_lifecycle_and_subagent_delegation_enforce_policy_and_scrub() -> Result<(), McpError> {
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let plan = call_ctx(AgentMode::Plan, TrustRank::OperatorSigned, false, false);
    let build = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, false);
    let approved = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, true);

    let list_names: Vec<String> = server
        .list_tools()
        .into_iter()
        .map(|t| t.stub.name)
        .collect();
    for expected in [
        "srx.schedule.list",
        "srx.schedule.toggle",
        "srx.schedule.delete",
        "srx.schedule.run_now",
        "srx.subagent.list",
        "srx.subagent.spawn",
        "srx.subagent.message",
        "srx.subagent.kill",
    ] {
        assert!(
            list_names.iter().any(|n| n == expected),
            "missing tool {expected}"
        );
    }

    // Plan mode permits read-only list tools and denies all mutations.
    assert!(
        server
            .call_tool("srx.schedule.list", &json!({}), &plan)
            .is_ok()
    );
    assert!(
        server
            .call_tool("srx.subagent.list", &json!({}), &plan)
            .is_ok()
    );
    for (tool, args) in [
        (
            "srx.schedule.toggle",
            json!({"automation_id": "sched-1", "enabled": false}),
        ),
        ("srx.schedule.run_now", json!({"automation_id": "sched-1"})),
        ("srx.schedule.delete", json!({"automation_id": "sched-1"})),
        (
            "srx.subagent.spawn",
            json!({"type_name": "research", "role": "scout", "prompt": "check"}),
        ),
        (
            "srx.subagent.message",
            json!({"conversation_id": "sa-1", "message": "hi"}),
        ),
        ("srx.subagent.kill", json!({"kill_all": true})),
    ] {
        assert!(
            matches!(
                server.call_tool(tool, &args, &plan),
                Err(McpError::PolicyDenied { .. })
            ),
            "expected Plan mode denial for {tool}"
        );
    }

    // Schedule lifecycle: create -> list -> toggle -> run_now -> delete (approval gated).
    let created = server.call_tool(
        "srx.schedule.create",
        &json!({
            "name": "nightly",
            "cron_expr": "0 3 * * *",
            "prompt": "check token=sk-proj-1234567890abcdefghijklmnop"
        }),
        &build,
    )?;
    let sched_id = created["schedule_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let scheds = server.call_tool("srx.schedule.list", &json!({}), &plan)?;
    assert_eq!(scheds.as_array().map(Vec::len), Some(1));
    assert!(
        !scheds.to_string().contains("sk-proj-"),
        "schedule.list leaked secret"
    );

    let toggled = server.call_tool(
        "srx.schedule.toggle",
        &json!({"automation_id": sched_id, "enabled": false}),
        &build,
    )?;
    assert_eq!(toggled["enabled"].as_bool(), Some(false));

    let triggered = server.call_tool(
        "srx.schedule.run_now",
        &json!({"automation_id": sched_id}),
        &build,
    )?;
    assert!(triggered["last_run_ns"].is_i64());

    assert!(matches!(
        server.call_tool(
            "srx.schedule.delete",
            &json!({"automation_id": sched_id}),
            &build
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    let deleted = server.call_tool(
        "srx.schedule.delete",
        &json!({"automation_id": sched_id}),
        &approved,
    )?;
    assert_eq!(deleted["deleted"].as_bool(), Some(true));
    assert_eq!(
        server
            .call_tool("srx.schedule.list", &json!({}), &plan)?
            .as_array()
            .map(Vec::len),
        Some(0)
    );

    // Subagent lifecycle: validate workspace_mode, spawn, message, kill XOR, approval gate.
    assert!(matches!(
        server.call_tool(
            "srx.subagent.spawn",
            &json!({
                "type_name": "research",
                "role": "scout",
                "prompt": "go",
                "workspace_mode": "invalid"
            }),
            &build
        ),
        Err(McpError::FrameInvalid { .. })
    ));
    let sa1 = server.call_tool(
        "srx.subagent.spawn",
        &json!({
            "type_name": "research",
            "role": "scout token=sk-proj-1234567890abcdefghijklmnop",
            "prompt": "check token=sk-proj-1234567890abcdefghijklmnop",
            "workspace_mode": "branch"
        }),
        &build,
    )?;
    let sa1_id = sa1["conversation_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(sa1["workspace_mode"].as_str(), Some("branch"));
    assert!(!sa1.to_string().contains("sk-proj-"));

    let msg = server.call_tool(
        "srx.subagent.message",
        &json!({
            "conversation_id": sa1_id,
            "message": "note token=sk-proj-1234567890abcdefghijklmnop"
        }),
        &build,
    )?;
    assert_eq!(msg["inbox_len"].as_u64(), Some(2));

    // Unapproved kill denied; invalid XOR denied.
    assert!(matches!(
        server.call_tool(
            "srx.subagent.kill",
            &json!({"conversation_id": sa1_id}),
            &build
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    assert!(matches!(
        server.call_tool("srx.subagent.kill", &json!({}), &approved),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.subagent.kill",
            &json!({"conversation_id": sa1_id, "kill_all": true}),
            &approved
        ),
        Err(McpError::FrameInvalid { .. })
    ));

    let killed_one = server.call_tool(
        "srx.subagent.kill",
        &json!({"conversation_id": sa1_id}),
        &approved,
    )?;
    assert_eq!(killed_one["killed_count"].as_u64(), Some(1));

    let _ = server.call_tool(
        "srx.subagent.spawn",
        &json!({"type_name": "research", "role": "a", "prompt": "one"}),
        &build,
    )?;
    let _ = server.call_tool(
        "srx.subagent.spawn",
        &json!({"type_name": "research", "role": "b", "prompt": "two"}),
        &build,
    )?;
    let killed_all =
        server.call_tool("srx.subagent.kill", &json!({"kill_all": true}), &approved)?;
    assert_eq!(killed_all["killed_count"].as_u64(), Some(2));
    assert_eq!(
        server
            .call_tool("srx.subagent.list", &json!({}), &plan)?
            .as_array()
            .map(Vec::len),
        Some(0)
    );

    Ok(())
}

#[test]
fn review_ship_and_redacted_pairing_tools_enforce_policy_and_redact_tickets() -> Result<(), McpError>
{
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let plan = call_ctx(AgentMode::Plan, TrustRank::OperatorSigned, false, false);
    let build = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, false);
    let approved = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, true);

    assert!(
        server
            .call_tool("srx.approval.list", &json!({}), &plan)
            .is_ok()
    );
    assert!(server.call_tool("srx.pair.list", &json!({}), &plan).is_ok());

    let wt = server.call_tool(
        "srx.worktree.create",
        &json!({"slug": "review-wt", "base_ref": "main"}),
        &build,
    )?;
    let wt_id = wt["worktree_id"].as_str().unwrap_or_default().to_owned();
    assert!(
        server
            .call_tool(
                "srx.worktree.diff_summary",
                &json!({"worktree_id": wt_id}),
                &plan
            )
            .is_ok()
    );
    let pr = server.call_tool(
        "srx.worktree.pr_draft",
        &json!({"worktree_id": wt_id, "base_branch": "main", "title": "ship token=sk-proj-1234567890abcdefghijklmnop"}),
        &plan,
    )?;
    assert!(!pr.to_string().contains("sk-proj-"));

    // All 4 destructive tools require explicit human approval.
    for (tool, args) in [
        ("srx.worktree.remove", json!({"worktree_id": wt_id})),
        ("srx.session.kill", json!({"session_id": "sess-1"})),
        ("srx.pair.create", json!({"surface": "mobile"})),
        ("srx.pair.revoke", json!({"device_id": "dev-1"})),
    ] {
        assert!(
            matches!(
                server.call_tool(tool, &args, &plan),
                Err(McpError::PolicyDenied { .. })
            ),
            "expected Plan denial for {tool}"
        );
        assert!(
            matches!(
                server.call_tool(tool, &args, &build),
                Err(McpError::PolicyDenied { .. })
            ),
            "expected unapproved Build denial for {tool}"
        );
    }

    let removed = server.call_tool(
        "srx.worktree.remove",
        &json!({"worktree_id": wt_id, "force": true}),
        &approved,
    )?;
    assert_eq!(removed["removed"].as_bool(), Some(true));

    let sess = server.call_tool("srx.session.create", &json!({"name": "tmp"}), &build)?;
    let sess_id = sess["session_id"].as_str().unwrap_or_default().to_owned();
    let killed = server.call_tool(
        "srx.session.kill",
        &json!({"session_id": sess_id}),
        &approved,
    )?;
    assert_eq!(killed["killed"].as_bool(), Some(true));

    // Pairing validation + strict ticket_code redaction.
    assert!(matches!(
        server.call_tool("srx.pair.create", &json!({"surface": "watch"}), &approved),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.pair.create",
            &json!({"surface": "mobile", "ttl_secs": 15}),
            &approved
        ),
        Err(McpError::FrameInvalid { .. })
    ));
    let dev = server.call_tool(
        "srx.pair.create",
        &json!({"surface": "mobile", "ttl_secs": 60}),
        &approved,
    )?;
    assert_eq!(dev["ticket_issued"].as_bool(), Some(true));
    assert!(dev.get("ticket_code").is_none());
    let dev_id = dev["id"].as_str().unwrap_or_default().to_owned();
    let listed = server.call_tool("srx.pair.list", &json!({}), &plan)?;
    assert!(!listed.to_string().contains("ticket_code"));
    let rev = server.call_tool("srx.pair.revoke", &json!({"device_id": dev_id}), &approved)?;
    assert_eq!(rev["revoked"].as_bool(), Some(true));

    Ok(())
}

#[test]
fn diff_comments_customizations_and_diag_tools_enforce_policy_and_validation()
-> Result<(), McpError> {
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let plan = call_ctx(AgentMode::Plan, TrustRank::OperatorSigned, false, false);
    let build = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, false);

    // Read-only tools succeed in Plan mode.
    assert!(
        server
            .call_tool("srx.customization.list", &json!({}), &plan)
            .is_ok()
    );
    let diag = server.call_tool("srx.diag.bundle", &json!({}), &plan)?;
    assert_eq!(diag["cedar_schema_valid"].as_bool(), Some(true));
    assert!(
        server
            .call_tool("srx.diff_comment.list", &json!({}), &plan)
            .is_ok()
    );

    let wt = server.call_tool(
        "srx.worktree.create",
        &json!({"slug": "diff-wt", "base_ref": "main"}),
        &build,
    )?;
    let wt_id = wt["worktree_id"].as_str().unwrap_or_default().to_owned();
    let file_diff = server.call_tool(
        "srx.worktree.diff_file",
        &json!({"worktree_id": wt_id, "rel_path": "src/lib.rs"}),
        &plan,
    )?;
    assert_eq!(file_diff["rel_path"].as_str(), Some("src/lib.rs"));

    // Path traversal rejected.
    assert!(matches!(
        server.call_tool(
            "srx.worktree.diff_file",
            &json!({"worktree_id": wt_id, "rel_path": "../secret.txt"}),
            &plan
        ),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.diff_comment.add",
            &json!({
                "file_path": "/abs/path.rs",
                "content_hash": "abc",
                "line_start": 1,
                "line_end": 1,
                "author": "reviewer",
                "body": "bad"
            }),
            &build
        ),
        Err(McpError::FrameInvalid { .. })
    ));

    // Line range validation and Plan denial.
    assert!(matches!(
        server.call_tool(
            "srx.diff_comment.add",
            &json!({
                "file_path": "src/lib.rs",
                "content_hash": "abc",
                "line_start": 5,
                "line_end": 2,
                "author": "reviewer",
                "body": "inverted"
            }),
            &build
        ),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.diff_comment.add",
            &json!({
                "file_path": "src/lib.rs",
                "content_hash": "abc",
                "line_start": 1,
                "line_end": 2,
                "author": "reviewer",
                "body": "blocked in plan"
            }),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));

    // Add, scrub, list, and resolve round-trip.
    let added = server.call_tool(
        "srx.diff_comment.add",
        &json!({
            "worktree_id": wt_id,
            "file_path": "src/lib.rs",
            "content_hash": "hash123",
            "line_start": 1,
            "line_end": 3,
            "author": "reviewer",
            "body": "leak token=sk-proj-1234567890abcdefghijklmnop"
        }),
        &build,
    )?;
    assert!(!added.to_string().contains("sk-proj-"));
    let ann_id = added["annotation_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(added["resolved"].as_bool(), Some(false));

    let listed = server.call_tool(
        "srx.diff_comment.list",
        &json!({"worktree_id": wt_id}),
        &plan,
    )?;
    assert_eq!(listed.as_array().map(Vec::len), Some(1));

    assert!(matches!(
        server.call_tool(
            "srx.diff_comment.resolve",
            &json!({"annotation_id": ann_id, "resolved": true}),
            &plan
        ),
        Err(McpError::PolicyDenied { .. })
    ));
    let resolved = server.call_tool(
        "srx.diff_comment.resolve",
        &json!({"annotation_id": ann_id, "resolved": true}),
        &build,
    )?;
    assert_eq!(resolved["updated"].as_bool(), Some(true));
    assert_eq!(resolved["resolved"].as_bool(), Some(true));

    Ok(())
}

#[test]
fn workspace_status_fork_bg_tasks_and_machines_enforce_policy_and_bounds() -> Result<(), McpError> {
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let plan = call_ctx(AgentMode::Plan, TrustRank::OperatorSigned, false, false);
    let build = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, false);

    assert!(
        server
            .call_tool("srx.bg_tasks.summary", &json!({}), &plan)
            .is_ok()
    );
    assert!(
        server
            .call_tool("srx.machine.list", &json!({}), &plan)
            .is_ok()
    );

    let wt = server.call_tool(
        "srx.worktree.create",
        &json!({"slug": "ws-wt", "base_ref": "main"}),
        &build,
    )?;
    let wt_id = wt["worktree_id"].as_str().unwrap_or_default().to_owned();

    // Read-only workspace & status tools succeed in Plan mode.
    let status = server.call_tool("srx.worktree.status", &json!({"worktree_id": wt_id}), &plan)?;
    assert_eq!(status["exists"].as_bool(), Some(true));
    assert!(
        server
            .call_tool(
                "srx.workspace.file_list",
                &json!({"worktree_id": wt_id}),
                &plan
            )
            .is_ok()
    );
    assert!(
        server
            .call_tool(
                "srx.workspace.file_read",
                &json!({"worktree_id": wt_id, "rel_path": "README.md"}),
                &plan
            )
            .is_ok()
    );

    // Traversal and range bounds rejected fail-closed.
    for (tool, args) in [
        (
            "srx.workspace.file_list",
            json!({"worktree_id": wt_id, "rel_dir": "../secret"}),
        ),
        (
            "srx.workspace.file_list",
            json!({"worktree_id": wt_id, "limit": 0}),
        ),
        (
            "srx.workspace.file_list",
            json!({"worktree_id": wt_id, "limit": 513}),
        ),
        (
            "srx.workspace.file_read",
            json!({"worktree_id": wt_id, "rel_path": "/etc/passwd"}),
        ),
        (
            "srx.workspace.file_read",
            json!({"worktree_id": wt_id, "rel_path": "a.rs", "max_bytes": 0}),
        ),
        (
            "srx.workspace.file_read",
            json!({"worktree_id": wt_id, "rel_path": "a.rs", "max_bytes": 70000}),
        ),
        ("srx.bg_tasks.summary", json!({"limit": 201})),
    ] {
        assert!(
            matches!(
                server.call_tool(tool, &args, &plan),
                Err(McpError::FrameInvalid { .. })
            ),
            "expected FrameInvalid for {tool} with {args}"
        );
    }

    // Session fork denied in Plan mode, succeeds in-place and isolated in Build mode.
    assert!(matches!(
        server.call_tool("srx.session.fork", &json!({"session_id": "sess-1"}), &plan),
        Err(McpError::PolicyDenied { .. })
    ));
    let in_place = server.call_tool(
        "srx.session.fork",
        &json!({"session_id": "sess-1", "turn_index": 2}),
        &build,
    )?;
    assert!(in_place["worktree_slug"].is_null());
    let isolated = server.call_tool(
        "srx.session.fork",
        &json!({
            "session_id": "sess-1",
            "isolated_worktree": true,
            "worktree_slug": "fork-iso"
        }),
        &build,
    )?;
    assert_eq!(isolated["worktree_slug"].as_str(), Some("fork-iso"));

    Ok(())
}

#[test]
fn chat_sessions_and_backends_enforce_policy_validation_and_redaction() -> Result<(), McpError> {
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let plan = call_ctx(AgentMode::Plan, TrustRank::OperatorSigned, false, false);
    let build = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, false);
    let approved = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, true);

    assert!(server.call_tool("srx.chat.list", &json!({}), &plan).is_ok());
    let backends = server.call_tool("srx.chat.backends", &json!({}), &plan)?;
    assert!(!backends.to_string().contains("keyring_ref"));

    // Plan mode blocks mutations and destructive delete.
    for (tool, args) in [
        ("srx.chat.create", json!({"title": "blocked"})),
        (
            "srx.chat.update",
            json!({"session_id": "chat-1", "title": "x"}),
        ),
        ("srx.chat.delete", json!({"session_id": "chat-1"})),
    ] {
        assert!(matches!(
            server.call_tool(tool, &args, &plan),
            Err(McpError::PolicyDenied { .. })
        ));
    }

    // Invalid agent_mode and empty update rejected fail-closed.
    assert!(matches!(
        server.call_tool("srx.chat.create", &json!({"agent_mode": "yolo"}), &build),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        server.call_tool("srx.chat.update", &json!({"session_id": "chat-1"}), &build),
        Err(McpError::FrameInvalid { .. })
    ));

    // Create, scrub, get, update/archive, list filtering, and human-approved delete.
    let created = server.call_tool(
        "srx.chat.create",
        &json!({
            "title": "audit token=sk-proj-1234567890abcdefghijklmnop",
            "agent_mode": "plan"
        }),
        &build,
    )?;
    assert!(!created.to_string().contains("sk-proj-"));
    assert_eq!(created["agent_mode"].as_str(), Some("Plan"));
    let sid = created["session_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    let got = server.call_tool("srx.chat.get", &json!({"session_id": sid}), &plan)?;
    assert_eq!(got["session"]["session_id"].as_str(), Some(sid.as_str()));

    let updated = server.call_tool(
        "srx.chat.update",
        &json!({"session_id": sid, "title": "renamed", "archived": true}),
        &build,
    )?;
    assert_eq!(updated["title"].as_str(), Some("renamed"));
    assert_eq!(updated["archived"].as_bool(), Some(true));

    assert_eq!(
        server
            .call_tool("srx.chat.list", &json!({"include_archived": false}), &plan)?
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    assert_eq!(
        server
            .call_tool("srx.chat.list", &json!({"include_archived": true}), &plan)?
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    assert!(matches!(
        server.call_tool("srx.chat.delete", &json!({"session_id": sid}), &build),
        Err(McpError::PolicyDenied { .. })
    ));
    let deleted = server.call_tool("srx.chat.delete", &json!({"session_id": sid}), &approved)?;
    assert_eq!(deleted["deleted"].as_bool(), Some(true));

    Ok(())
}

#[test]
fn orchestration_runs_tasks_workers_and_gates_enforce_policy_and_bounds() -> Result<(), McpError> {
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let plan = call_ctx(AgentMode::Plan, TrustRank::OperatorSigned, false, false);
    let build = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, false);

    assert!(server.call_tool("srx.run.list", &json!({}), &plan).is_ok());

    // Plan mode denies all mutations; gate.resolve must never be exposed.
    for (tool, args) in [
        ("srx.run.create", json!({"name": "r"})),
        (
            "srx.run.update",
            json!({"run_id": "run-1", "status": "stopped"}),
        ),
        (
            "srx.task.create",
            json!({"run_id": "run-1", "title": "t", "spec": "s"}),
        ),
        (
            "srx.gate.create",
            json!({"run_id": "run-1", "question": "q?", "options": ["yes", "no"]}),
        ),
    ] {
        assert!(matches!(
            server.call_tool(tool, &args, &plan),
            Err(McpError::PolicyDenied { .. })
        ));
    }
    assert!(matches!(
        server.call_tool("srx.gate.resolve", &json!({}), &build),
        Err(McpError::ToolNotFound { .. })
    ));

    // Bounds validation fails closed.
    for (tool, args) in [
        ("srx.run.create", json!({"name": "bad", "max_depth": 0})),
        ("srx.run.create", json!({"name": "bad", "max_depth": 9})),
        (
            "srx.run.update",
            json!({"run_id": "run-1", "status": "paused"}),
        ),
        (
            "srx.gate.create",
            json!({"run_id": "run-1", "question": "q?", "options": ["only-one"]}),
        ),
    ] {
        assert!(matches!(
            server.call_tool(tool, &args, &build),
            Err(McpError::FrameInvalid { .. })
        ));
    }

    // Create run (scrubbed), task with dependency, open gate (scrubbed), list, and complete run.
    let run = server.call_tool(
        "srx.run.create",
        &json!({"name": "wave token=sk-proj-1234567890abcdefghijklmnop", "max_depth": 2}),
        &build,
    )?;
    assert!(!run.to_string().contains("sk-proj-"));
    let run_id = run["id"].as_str().unwrap_or_default().to_owned();

    let t1 = server.call_tool(
        "srx.task.create",
        &json!({"run_id": run_id, "title": "step1", "spec": "do work"}),
        &build,
    )?;
    let t1_id = t1["id"].as_str().unwrap_or_default().to_owned();
    let _t2 = server.call_tool(
        "srx.task.create",
        &json!({
            "run_id": run_id,
            "title": "step2",
            "spec": "verify",
            "depends_on": [t1_id]
        }),
        &build,
    )?;

    let gate = server.call_tool(
        "srx.gate.create",
        &json!({
            "run_id": run_id,
            "task_id": t1_id,
            "question": "ship token=sk-proj-1234567890abcdefghijklmnop?",
            "options": ["approve", "reject"]
        }),
        &build,
    )?;
    assert!(!gate.to_string().contains("sk-proj-"));
    assert_eq!(gate["status"].as_str(), Some("open"));

    assert_eq!(
        server
            .call_tool("srx.task.list", &json!({"run_id": run_id}), &plan)?
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        server
            .call_tool("srx.worker.list", &json!({"run_id": run_id}), &plan)?
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    assert_eq!(
        server
            .call_tool("srx.gate.list", &json!({"run_id": run_id}), &plan)?
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    let done = server.call_tool(
        "srx.run.update",
        &json!({"run_id": run_id, "status": "completed"}),
        &build,
    )?;
    assert_eq!(done["status"].as_str(), Some("completed"));

    Ok(())
}

#[test]
fn mailbox_worktree_card_wakeup_and_autopilot_enforce_policy_and_validation() -> Result<(), McpError>
{
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let plan = call_ctx(AgentMode::Plan, TrustRank::OperatorSigned, false, false);
    let build = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, false);

    // Plan mode blocks mutations and allows read-only calls.
    for (tool, args) in [
        (
            "srx.mailbox.send",
            json!({"run_id": "run-1", "sender": "a", "recipient": "b", "body": "hi"}),
        ),
        (
            "srx.worktree.update_card",
            json!({"worktree_id": "wt-1", "card_state": "in-review"}),
        ),
    ] {
        assert!(matches!(
            server.call_tool(tool, &args, &plan),
            Err(McpError::PolicyDenied { .. })
        ));
    }

    // Invalid card_state and empty/unknown IDs fail closed.
    assert!(matches!(
        server.call_tool(
            "srx.worktree.update_card",
            &json!({"worktree_id": "wt-1", "card_state": "archived"}),
            &build,
        ),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        server.call_tool("srx.wakeup.list", &json!({"workspace_id": "../bad"}), &plan),
        Err(McpError::FrameInvalid { .. })
    ));
    assert!(matches!(
        server.call_tool(
            "srx.wakeup.explain",
            &json!({"wakeup_id": "00000000-0000-0000-0000-000000000000"}),
            &plan,
        ),
        Err(McpError::FrameInvalid { .. })
    ));

    // Mailbox send (scrubbed) and read-only check leave read == false.
    let run = server.call_tool("srx.run.create", &json!({"name": "mb-wave"}), &build)?;
    let run_id = run["id"].as_str().unwrap_or_default().to_owned();
    let sent = server.call_tool(
        "srx.mailbox.send",
        &json!({
            "run_id": run_id,
            "sender": "coord",
            "recipient": "worker-1",
            "body": "hello token=sk-proj-1234567890abcdefghijklmnop"
        }),
        &build,
    )?;
    assert!(!sent.to_string().contains("sk-proj-"));
    assert_eq!(sent["read"].as_bool(), Some(false));
    let checked = server.call_tool(
        "srx.mailbox.check",
        &json!({"run_id": run_id, "recipient": "worker-1"}),
        &plan,
    )?;
    assert_eq!(checked.as_array().map(Vec::len), Some(1));
    assert_eq!(checked[0]["read"].as_bool(), Some(false));

    // Worktree card update transitions cleanly.
    let wt = server.call_tool(
        "srx.worktree.create",
        &json!({"slug": "card-wt", "base_ref": "main"}),
        &build,
    )?;
    let wt_id = wt["worktree_id"].as_str().unwrap_or_default().to_owned();
    let card = server.call_tool(
        "srx.worktree.update_card",
        &json!({"worktree_id": wt_id, "card_state": "in-review"}),
        &build,
    )?;
    assert_eq!(card["card_state"].as_str(), Some("in-review"));

    // Wakeup list returns empty array for valid workspace ID; autopilot explain reads schedule.
    let wakeups = server.call_tool(
        "srx.wakeup.list",
        &json!({"workspace_id": "11111111-1111-1111-1111-111111111111"}),
        &plan,
    )?;
    assert_eq!(wakeups.as_array().map(Vec::len), Some(0));

    let sched = server.call_tool(
        "srx.schedule.create",
        &json!({"name": "ap-test", "cron_expr": "0 3 * * *", "prompt": "audit"}),
        &build,
    )?;
    let sched_id = sched["schedule_id"].as_str().unwrap_or_default().to_owned();
    let exp = server.call_tool(
        "srx.autopilot.explain",
        &json!({"automation_id": sched_id}),
        &plan,
    )?;
    assert_eq!(exp["draft_only"].as_bool(), Some(true));
    assert_eq!(exp["automation_id"].as_str(), Some(sched_id.as_str()));

    Ok(())
}

#[test]
fn workspace_file_list_accepts_a_daemon_cursor_that_fails_path_rules() -> Result<(), McpError> {
    let server = AppControlServer::new(PermitAllPolicy, InMemoryAppControlBackend::new());
    let plan = call_ctx(AgentMode::Plan, TrustRank::OperatorSigned, false, false);
    let build = call_ctx(AgentMode::Build, TrustRank::OperatorSigned, false, false);
    let wt = server.call_tool(
        "srx.worktree.create",
        &json!({"slug": "cursor-wt", "base_ref": "main"}),
        &build,
    )?;
    let wt_id = wt["worktree_id"].as_str().unwrap_or_default().to_owned();

    // `srxd` sets `next_cursor` to the last entry's `rel_path`, which is a plain file name. These
    // names are valid cursors although they break the `rel_dir` path rules.
    for cursor in ["a..b", "-flag.txt", "src/a..b", "name "] {
        let args = json!({"worktree_id": wt_id, "limit": 1, "cursor": cursor});
        assert!(
            server
                .call_tool("srx.workspace.file_list", &args, &plan)
                .is_ok(),
            "cursor {cursor:?} must reach the backend"
        );
    }
    // Control and BiDi characters, and an empty cursor, still fail closed.
    for cursor in ["", "a\u{202E}b", "a\nb", &"x".repeat(2049)] {
        let args = json!({"worktree_id": wt_id, "limit": 1, "cursor": cursor});
        assert!(
            matches!(
                server.call_tool("srx.workspace.file_list", &args, &plan),
                Err(McpError::FrameInvalid { .. })
            ),
            "cursor {cursor:?} must be rejected"
        );
    }
    Ok(())
}
