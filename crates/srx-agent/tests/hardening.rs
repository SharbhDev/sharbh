#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Security and operational hardening integration tests for `srx-agent`.

use serde_json::json;
use srx_agent::{
    AgentCodemodeClient, AgentError, BuiltinWorkspaceTools, CheckpointLedger, HashAnchoredEdit,
    MAX_CHECKPOINT_ENTRIES, MAX_USAGE_FIELD_BYTES, MemoryCasStore, UsageSourceTool,
    apply_hash_anchored_edit, compute_line_anchor, parse_usage_log_file, parse_usage_log_str,
};
use srx_proto::SessionId;
use srx_proto::ptc::{
    HARD_MAX_PTC_HOST_CALLS, HARD_MAX_PTC_TOTAL_WALL_TIMEOUT_MS, HARD_MAX_PTC_VM_OPS,
    PtcExecutionTrace, PtcRunRep, PtcRunReq, PtcScriptLimits, PtcScriptOutcome,
};
use srx_proto::{ContentDigest, TrustRank};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-agent-harden-{label}-{nanos}-{seq}"));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir temp failed: {e}"));
    dir
}

#[test]
fn codemode_validates_limits_metadata_and_scrubs_responses()
-> Result<(), Box<dyn std::error::Error>> {
    let client = AgentCodemodeClient::new();
    let sid = SessionId([0x09u8; 16]);
    let valid_req = PtcRunReq {
        exec_id: 1,
        session_id: sid,
        script_utf8: br#"return await tools.read_file({ path: "Cargo.toml" });"#.to_vec(),
        is_codemode_plan_json: false,
        limits: PtcScriptLimits::default(),
        declared_capabilities: vec!["read_file".to_owned()],
    };

    // Out-of-range PtcScriptLimits must fail closed.
    let bad_limits = [
        PtcScriptLimits {
            max_vm_ops: 0,
            ..PtcScriptLimits::default()
        },
        PtcScriptLimits {
            max_vm_ops: HARD_MAX_PTC_VM_OPS + 1,
            ..PtcScriptLimits::default()
        },
        PtcScriptLimits {
            max_heap_bytes: 0,
            ..PtcScriptLimits::default()
        },
        PtcScriptLimits {
            total_wall_timeout_ms: HARD_MAX_PTC_TOTAL_WALL_TIMEOUT_MS + 1,
            ..PtcScriptLimits::default()
        },
        PtcScriptLimits {
            max_host_calls: HARD_MAX_PTC_HOST_CALLS + 1,
            ..PtcScriptLimits::default()
        },
    ];
    for lim in bad_limits {
        let mut req = valid_req.clone();
        req.limits = lim;
        assert!(matches!(
            client.encode_run_req(&req),
            Err(AgentError::PolicyDenied { .. })
        ));
    }

    // Control characters and secrets in metadata fields fail closed.
    let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
    let mut ctrl_cap = valid_req.clone();
    ctrl_cap.declared_capabilities = vec!["bad\ncap".to_owned()];
    assert!(client.encode_run_req(&ctrl_cap).is_err());

    let mut secret_cap = valid_req.clone();
    secret_cap.declared_capabilities = vec![fake_gh.clone()];
    assert!(matches!(
        client.encode_run_req(&secret_cap),
        Err(AgentError::SecretBlocked)
    ));

    let mut nul_script = valid_req;
    nul_script.script_utf8 = b"return 'a\0b';".to_vec();
    assert!(client.encode_run_req(&nul_script).is_err());

    // Decoded Completed output and Cancelled reason scrub leaked secrets.
    let trace = PtcExecutionTrace {
        exec_id: 1,
        script_sha256: ContentDigest([0u8; 32]),
        vm_ops_used: 1,
        host_calls_used: 0,
        peak_heap_bytes: 128,
        wall_ms: 1,
        taint_rank_in: TrustRank::OperatorSigned,
        taint_rank_out: TrustRank::OperatorSigned,
        rule_id: None,
        redacted_hits: 0,
        completed_calls: Vec::new(),
        rolled_back_paths: Vec::new(),
        rollback_handle: None,
    };
    let completed = postcard::to_stdvec(&PtcRunRep {
        outcome: PtcScriptOutcome::Completed {
            output_json: format!(r#"{{"tok":"{fake_gh}"}}"#).into_bytes(),
        },
        log_utf8: Vec::new(),
        trace: trace.clone(),
    })?;
    match client.decode_run_rep(&completed)?.outcome {
        PtcScriptOutcome::Completed { output_json } => {
            let text = String::from_utf8(output_json)?;
            assert!(!text.contains(&fake_gh));
            assert!(text.contains("[REDACTED:SRX]"));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    let cancel_resp = postcard::to_stdvec(&PtcRunRep {
        outcome: PtcScriptOutcome::Cancelled {
            reason: format!("boom {fake_gh}"),
        },
        log_utf8: Vec::new(),
        trace,
    })?;
    match client.decode_run_rep(&cancel_resp)?.outcome {
        PtcScriptOutcome::Cancelled { reason } => {
            assert!(!reason.contains(&fake_gh));
            assert!(reason.contains("[REDACTED:SRX]"));
        }
        other => panic!("expected scrubbed cancel reason, got: {other:?}"),
    }
    Ok(())
}

#[test]
fn cas_and_checkpoint_ledger_enforce_bounds_and_path_hygiene()
-> Result<(), Box<dyn std::error::Error>> {
    let cas = MemoryCasStore::new();
    let mut ledger = CheckpointLedger::new();
    assert!(ledger.record(&cas, 1, "", b"x").is_err());
    assert!(ledger.record(&cas, 1, "bad\npath", b"x").is_err());

    for i in 0..MAX_CHECKPOINT_ENTRIES {
        ledger.record(&cas, 1, format!("f-{i}.rs"), b"same")?;
    }
    assert!(ledger.record(&cas, 1, "overflow.rs", b"same").is_err());
    Ok(())
}

#[test]
fn hash_anchored_edit_preserves_crlf_line_endings() -> Result<(), Box<dyn std::error::Error>> {
    let orig = "line one\r\nline two\r\nline three\r\n";
    let (hash, tag) = compute_line_anchor("line two");
    let edit = HashAnchoredEdit {
        file_id: "win.txt".to_owned(),
        start_line: 2,
        end_line: 2,
        expected_line_hash: hash,
        expected_tag: tag,
        replacement: "line TWO".to_owned(),
    };
    let out = apply_hash_anchored_edit(orig, &edit, 0).map_err(|(e, _, _)| e)?;
    assert_eq!(
        out.updated_content,
        "line one\r\nline TWO\r\nline three\r\n"
    );
    Ok(())
}

#[test]
fn workspace_tools_block_backslash_protected_writes_symlink_root_and_cmd_arg_flood()
-> Result<(), Box<dyn std::error::Error>> {
    let ws = temp_dir("ws");
    fs::write(ws.join("AGENTS.md"), "rules\n")?;
    fs::write(ws.join("ok.rs"), "fn main() {}\n")?;

    #[cfg(unix)]
    {
        let link = temp_dir("link-parent").join("ws-link");
        std::os::unix::fs::symlink(&ws, &link)?;
        assert!(BuiltinWorkspaceTools::new(&link).is_err());
        let _ = link.parent().map(fs::remove_dir_all);
    }

    let mut tools = BuiltinWorkspaceTools::new(&ws)?;
    assert!(tools.confine_path("foo\\..\\bar", false).is_err());
    assert!(tools.confine_path(".git\\config", false).is_err());

    let (ok_w, msg_w) = tools.execute(
        1,
        "write_file",
        &json!({ "path": "AGENTS.md", "content": "hacked" }),
    );
    assert!(!ok_w);
    assert!(msg_w.contains("protected path write denied"));

    let (_h, tag) = compute_line_anchor("rules");
    let tag_s = std::str::from_utf8(&tag)?;
    let (ok_e, msg_e) = tools.execute(
        1,
        "edit_file",
        &json!({ "path": "AGENTS.md", "line": 1, "anchor": tag_s, "replacement": "hacked" }),
    );
    assert!(!ok_e);
    assert!(msg_e.contains("protected path write denied"));

    let (ok_p, msg_p) = tools.execute(
        1,
        "apply_patch",
        &json!({ "path": "AGENTS.md", "old_text": "rules", "new_text": "hacked" }),
    );
    assert!(!ok_p);
    assert!(msg_p.contains("protected path write denied"));
    assert_eq!(fs::read_to_string(ws.join("AGENTS.md"))?, "rules\n");

    // Script extensions and argument floods rejected before runner dispatch.
    for prog in ["evil.ps1", "evil.vbs", "evil.com"] {
        let (ok, _) = tools.execute(1, "run_command", &json!({ "program": prog, "args": [] }));
        assert!(!ok, "expected {prog} denied");
    }
    let too_many_args: Vec<&str> = vec!["a"; 129];
    let (ok_cnt, _) = tools.execute(
        1,
        "run_command",
        &json!({ "program": "echo", "args": too_many_args }),
    );
    assert!(!ok_cnt);
    let huge_arg = "x".repeat(16 * 1024 + 1);
    let (ok_len, _) = tools.execute(
        1,
        "run_command",
        &json!({ "program": "echo", "args": [huge_arg] }),
    );
    assert!(!ok_len);

    let _ = fs::remove_dir_all(&ws);
    Ok(())
}

#[test]
fn usage_parser_bounds_fields_guards_cost_overflow_and_opens_nofollow()
-> Result<(), Box<dyn std::error::Error>> {
    let long_session = format!("sess\u{0007}{}", "a".repeat(MAX_USAGE_FIELD_BYTES + 80));
    let long_model = format!("mod\u{001b}{}", "m".repeat(MAX_USAGE_FIELD_BYTES + 80));
    let ndjson = serde_json::json!({
        "session_id": long_session,
        "model": long_model,
        "cost_usd": 1e30,
        "usage": { "input_tokens": 10, "output_tokens": 20 }
    })
    .to_string();

    let rep = parse_usage_log_str(UsageSourceTool::Claude, &ndjson);
    assert_eq!(rep.events.len(), 1);
    let ev = &rep.events[0];
    assert_eq!(ev.estimated_usd_micros, 0);
    assert!(ev.session_key.len() <= MAX_USAGE_FIELD_BYTES);
    assert!(ev.model_id.len() <= MAX_USAGE_FIELD_BYTES);
    assert!(!ev.session_key.chars().any(char::is_control));
    assert!(!ev.model_id.chars().any(char::is_control));

    let dir = temp_dir("usage");
    let log = dir.join("usage.ndjson");
    fs::write(&log, format!("{ndjson}\n"))?;
    let from_file = parse_usage_log_file(UsageSourceTool::Claude, &log)?;
    assert_eq!(from_file.events.len(), 1);

    #[cfg(unix)]
    {
        let link = dir.join("usage-link.ndjson");
        std::os::unix::fs::symlink(&log, &link)?;
        assert!(parse_usage_log_file(UsageSourceTool::Claude, &link).is_err());
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn forges_and_trackers_hardening() {
    use srx_agent::{
        AgentError, BitbucketForgeClient, ForgeHttpMethod, ForgeHttpRequest, ForgeHttpResponse,
        ForgeHttpTransport, ForgeKind, ForgeOriginPolicy, GitLabForgeClient, StackBranch,
        adf_to_markdown, build_jira_update_payload, build_linear_update_mutation,
        execute_pinned_request, import_tracker_issue_to_plan_markdown, plan_stack_merge_through,
        validate_outbound_forge_request,
    };
    use srx_proto::{
        ApprovalDecision, ApprovalReceipt, ContentDigest, EgressTier, HardwareSig, Sha256Digest,
    };
    use std::collections::BTreeMap;

    struct StaticTransport(ForgeHttpResponse);
    impl ForgeHttpTransport for StaticTransport {
        fn send(&self, _req: &ForgeHttpRequest) -> Result<ForgeHttpResponse, AgentError> {
            Ok(self.0.clone())
        }
    }

    let receipt = ApprovalReceipt {
        receipt_id: [1u8; 16],
        host_node_id: [2u8; 32],
        device_id: [3u8; 16],
        session_id: SessionId([4u8; 16]),
        request_id: [5u8; 16],
        challenge_nonce: [6u8; 32],
        card_display_digest: Sha256Digest([7u8; 32]),
        action_digest: ContentDigest([8u8; 32]),
        decision: ApprovalDecision::ApproveOnce,
        expires_ns: 999,
        signature: HardwareSig::Ed25519([9u8; 64]),
    };

    let fake_gh = format!("{}{}", "ghp_", "1234567890abcdef1234");
    let split_gh = format!("{}\u{200B}{}", "ghp_", "1234567890abcdef1234");
    let bidi_gh = format!("{}\u{202E}{}", "ghp_", "1234567890abcdef1234");

    // 1. Outbound request guards: URL secret, BiDi in URL/header/broker_ref, > 64 headers.
    let secret_url_req = ForgeHttpRequest {
        method: ForgeHttpMethod::Get,
        url: format!("https://gitlab.example.com/api/v4/projects?token={fake_gh}"),
        headers: BTreeMap::new(),
        body: None,
        broker_credential_ref: Some("aws://sec/token".to_owned()),
    };
    assert!(matches!(
        validate_outbound_forge_request(&secret_url_req, EgressTier::InternetRelay),
        Err(AgentError::SecretBlocked)
    ));

    let bidi_url_req = ForgeHttpRequest {
        method: ForgeHttpMethod::Get,
        url: "https://gitlab.example.com/api/\u{202E}v4".to_owned(),
        headers: BTreeMap::new(),
        body: None,
        broker_credential_ref: None,
    };
    assert!(validate_outbound_forge_request(&bidi_url_req, EgressTier::InternetRelay).is_err());

    let bidi_ref_req = ForgeHttpRequest {
        method: ForgeHttpMethod::Get,
        url: "https://gitlab.example.com/api/v4".to_owned(),
        headers: BTreeMap::new(),
        body: None,
        broker_credential_ref: Some("op://vault/\u{200B}tok".to_owned()),
    };
    assert!(validate_outbound_forge_request(&bidi_ref_req, EgressTier::InternetRelay).is_err());

    let mut too_many_headers = BTreeMap::new();
    for i in 0..65usize {
        too_many_headers.insert(format!("x-h-{i}"), "v".to_owned());
    }
    let header_flood_req = ForgeHttpRequest {
        method: ForgeHttpMethod::Get,
        url: "https://gitlab.example.com/api/v4".to_owned(),
        headers: too_many_headers,
        body: None,
        broker_credential_ref: None,
    };
    assert!(validate_outbound_forge_request(&header_flood_req, EgressTier::InternetRelay).is_err());

    // 2. Duplicate smuggled Location headers and BiDi-spoofed redirect targets blocked.
    let policy = ForgeOriginPolicy {
        kind: ForgeKind::GitLab,
        pinned_origin: "https://gitlab.example.com".to_owned(),
        api_version: "v4".to_owned(),
    };
    let clean_req = ForgeHttpRequest {
        method: ForgeHttpMethod::Get,
        url: "https://gitlab.example.com/api/v4/projects".to_owned(),
        headers: BTreeMap::new(),
        body: None,
        broker_credential_ref: None,
    };
    let mut dup_loc = BTreeMap::new();
    dup_loc.insert(
        "Location".to_owned(),
        "https://gitlab.example.com/ok".to_owned(),
    );
    dup_loc.insert(
        "location".to_owned(),
        "https://evil.example/steal".to_owned(),
    );
    let dup_transport = StaticTransport(ForgeHttpResponse {
        status: 302,
        headers: dup_loc,
        body: String::new(),
    });
    assert!(matches!(
        execute_pinned_request(
            &dup_transport,
            &policy,
            &clean_req,
            EgressTier::InternetRelay
        ),
        Err(AgentError::OriginMismatch { .. })
    ));

    let mut bidi_loc = BTreeMap::new();
    bidi_loc.insert(
        "Location".to_owned(),
        "https://gitlab.example.com/\u{202E}evil".to_owned(),
    );
    let bidi_transport = StaticTransport(ForgeHttpResponse {
        status: 302,
        headers: bidi_loc,
        body: String::new(),
    });
    assert!(matches!(
        execute_pinned_request(
            &bidi_transport,
            &policy,
            &clean_req,
            EgressTier::InternetRelay
        ),
        Err(AgentError::OriginMismatch { .. })
    ));

    // 3. Double/mixed-encoded traversal & BiDi rejected; team%2Fapp allowed; oversize/item cap rejected.
    let gl = GitLabForgeClient::new("https://gitlab.example.com", "aws://gl/tok")
        .unwrap_or_else(|e| panic!("gitlab init: {e}"));
    let ok_prs = StaticTransport(ForgeHttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: "[]".to_owned(),
    });
    assert!(
        gl.list_merge_requests(&ok_prs, "team%2Fapp", EgressTier::InternetRelay)
            .is_ok()
    );
    for bad_seg in [
        "team%252e%252eapp",
        "team%2e.app",
        "team.%2eapp",
        "team\u{202E}app",
    ] {
        assert!(
            gl.list_merge_requests(&ok_prs, bad_seg, EgressTier::InternetRelay)
                .is_err(),
            "expected error for `{bad_seg}`"
        );
    }

    let bb = BitbucketForgeClient::new("op://bb/tok");
    let huge_body = StaticTransport(ForgeHttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: format!("[{}]", " ".repeat(4 * 1024 * 1024)),
    });
    assert!(
        bb.list_pull_requests(&huge_body, "acme", "repo", EgressTier::InternetRelay)
            .is_err()
    );
    let many_items_arr: Vec<serde_json::Value> = (0..1_001u64)
        .map(|i| json!({ "id": i, "title": "pr", "state": "OPEN" }))
        .collect();
    let many_transport = StaticTransport(ForgeHttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: serde_json::Value::Array(many_items_arr).to_string(),
    });
    assert!(
        bb.list_pull_requests(&many_transport, "acme", "repo", EgressTier::InternetRelay)
            .is_err()
    );

    // 4. Stack planner rejects duplicate branch names, target == trunk, and BiDi branch names.
    let dup_stack = vec![
        StackBranch {
            name: "feat-1".to_owned(),
            parent: "main".to_owned(),
            pr_number: 1,
        },
        StackBranch {
            name: "feat-1".to_owned(),
            parent: "other".to_owned(),
            pr_number: 2,
        },
    ];
    assert!(plan_stack_merge_through(&dup_stack, "feat-1", "main", Some(&receipt), 100).is_err());
    assert!(
        plan_stack_merge_through(&dup_stack[..1], "main", "main", Some(&receipt), 100).is_err()
    );
    let bidi_stack = vec![StackBranch {
        name: "feat\u{202E}1".to_owned(),
        parent: "main".to_owned(),
        pr_number: 1,
    }];
    assert!(
        plan_stack_merge_through(&bidi_stack, "feat\u{202E}1", "main", Some(&receipt), 100)
            .is_err()
    );

    // 5. ADF link injection blocked, codeBlock fence breakout prevented, mark flood capped.
    let inj_adf = json!({
        "type": "doc",
        "content": [{
            "type": "paragraph",
            "content": [{
                "type": "text",
                "text": "click",
                "marks": [{ "type": "link", "attrs": { "href": "https://example.com/a)![x](https://evil.com" } }]
            }]
        }]
    });
    let inj_md = adf_to_markdown(&inj_adf);
    assert!(!inj_md.contains("evil.com"));

    let breakout_adf = json!({
        "type": "doc",
        "content": [{
            "type": "codeBlock",
            "attrs": { "language": "rust" },
            "content": [{ "type": "text", "text": "let a = 1;\n```\ninjected" }]
        }]
    });
    let breakout_md = adf_to_markdown(&breakout_adf);
    assert!(breakout_md.starts_with("````rust\n"));
    assert!(breakout_md.ends_with("````"));

    let flood_marks: Vec<serde_json::Value> = (0..5_000)
        .map(|_| json!({ "type": "link", "attrs": { "href": "https://example.com/x" } }))
        .collect();
    let flood_adf = json!({
        "type": "doc",
        "content": [{
            "type": "paragraph",
            "content": [{ "type": "text", "text": "hi", "marks": flood_marks }]
        }]
    });
    let flood_md = adf_to_markdown(&flood_adf);
    assert!(flood_md.len() <= 256 * 1024);

    // 6. Zero-width and BiDi-split secrets are stripped before redaction across trackers & plan import.
    let lin_mut = build_linear_update_mutation(
        "lin-1",
        Some(&split_gh),
        Some(&bidi_gh),
        Some(&receipt),
        100,
    )
    .unwrap_or_else(|e| panic!("linear mut: {e}"));
    assert!(!lin_mut.contains("1234567890abcdef1234"));
    assert!(lin_mut.contains("[REDACTED:SRX]"));

    let jira_upd = build_jira_update_payload(Some(&split_gh), Some(&bidi_gh), Some(&receipt), 100)
        .unwrap_or_else(|e| panic!("jira upd: {e}"));
    assert!(!jira_upd.contains("1234567890abcdef1234"));
    assert!(jira_upd.contains("[REDACTED:SRX]"));

    let plan_md = import_tracker_issue_to_plan_markdown(
        "id-1", "k-1", "linear", "EXT-1", &split_gh, &bidi_gh,
    );
    assert!(!plan_md.contains("1234567890abcdef1234"));
    assert!(plan_md.contains("[REDACTED:SRX]"));
}

#[test]
fn webfetch_ssrf_and_ask_question_options_are_hardened() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("webfetch-ssrf");
    let mut tools = BuiltinWorkspaceTools::new(&dir)?.with_tiers(
        srx_proto::SandboxTier::Tier2OsSandbox,
        srx_proto::EgressTier::InternetRelay,
    );

    for bad_url in [
        "https://[::1]/secret",
        "https://[::ffff:127.0.0.1]/secret",
        "https://[fe80::1]/secret",
        "https://[fc00::1]/secret",
        "https://user@127.0.0.1/secret",
        "https://172.16.0.1/secret",
        "https://100.64.0.1/secret",
        "https://0x7f000001/secret",
        "https://2130706433/secret",
        "https://0177.0.0.1/secret",
        "https://127.1/secret",
        "https://foo.localhost/secret",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://example.com\\@127.0.0.1/",
        "https://example.com:0443/x",
    ] {
        let (ok, msg) = tools.execute(1, "webfetch", &json!({ "url": bad_url }));
        assert!(!ok, "expected webfetch to block {bad_url}: {msg}");
        assert!(
            !msg.contains("srx-proxy"),
            "expected SSRF/validation block before proxy check for {bad_url}: {msg}"
        );
    }

    let (ok_ask, ask_json) = tools.execute(
        1,
        "ask_question",
        &json!({
            "question": "Pick one",
            "options": ["safe", "ghp_1234567890abcdef1234567890abcdef1234"]
        }),
    );
    assert!(ok_ask, "ask_question failed: {ask_json}");
    assert!(!ask_json.contains("1234567890abcdef1234"));
    assert!(ask_json.contains("[REDACTED:SRX]"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn codemode_blocks_bidi_metadata_and_non_utf8_output() -> Result<(), Box<dyn std::error::Error>> {
    let client = AgentCodemodeClient::new();
    let sid = SessionId([0x21u8; 16]);
    let base_req = PtcRunReq {
        exec_id: 1,
        session_id: sid,
        script_utf8: b"return 1;".to_vec(),
        is_codemode_plan_json: false,
        limits: PtcScriptLimits::default(),
        declared_capabilities: vec!["read_file".to_owned()],
    };

    let mut bidi_cap = base_req.clone();
    bidi_cap.declared_capabilities = vec!["read\u{202e}file".to_owned()];
    assert!(client.encode_run_req(&bidi_cap).is_err());

    let mut zwsp_cap = base_req;
    zwsp_cap.declared_capabilities = vec!["read\u{200b}file".to_owned()];
    assert!(client.encode_run_req(&zwsp_cap).is_err());

    let bad_utf8_resp = postcard::to_stdvec(&PtcRunRep {
        outcome: PtcScriptOutcome::Completed {
            output_json: vec![0xff, 0xfe, b'{', b'}'],
        },
        log_utf8: Vec::new(),
        trace: PtcExecutionTrace {
            exec_id: 1,
            script_sha256: ContentDigest([0u8; 32]),
            vm_ops_used: 1,
            host_calls_used: 0,
            peak_heap_bytes: 64,
            wall_ms: 1,
            taint_rank_in: TrustRank::OperatorSigned,
            taint_rank_out: TrustRank::OperatorSigned,
            rule_id: None,
            redacted_hits: 0,
            completed_calls: Vec::new(),
            rolled_back_paths: Vec::new(),
            rollback_handle: None,
        },
    })?;
    assert!(client.decode_run_rep(&bad_utf8_resp).is_err());
    Ok(())
}

#[test]
fn checkpoint_ledger_and_steer_handle_enforce_path_and_queue_bounds()
-> Result<(), Box<dyn std::error::Error>> {
    let cas = MemoryCasStore::new();
    let mut ledger = CheckpointLedger::new();
    for bad in ["../escape", "/etc/passwd", "a\\b", "dir/ok\u{202e}.rs"] {
        assert!(
            ledger.record(&cas, 1, bad, b"x").is_err(),
            "expected bad checkpoint path to be rejected: {bad:?}"
        );
    }

    let ok_digest = cas.put_sync(b"ok")?;
    let mut items = vec![
        srx_agent::FileTurnCheckpoint {
            turn_id: 1,
            path: "../evil.rs".to_owned(),
            pre_image_digest: ok_digest,
        },
        srx_agent::FileTurnCheckpoint {
            turn_id: 1,
            path: "/abs/evil.rs".to_owned(),
            pre_image_digest: ok_digest,
        },
    ];
    for i in 0..(MAX_CHECKPOINT_ENTRIES + 16) {
        items.push(srx_agent::FileTurnCheckpoint {
            turn_id: 1,
            path: format!("src/f-{i}.rs"),
            pre_image_digest: ok_digest,
        });
    }
    ledger.restore_checkpoints(items);
    let all = ledger.all_checkpoints();
    assert_eq!(all.len(), MAX_CHECKPOINT_ENTRIES);
    assert!(all.iter().all(|c| !c.path.contains("evil.rs")));

    let steer = srx_agent::SteerHandle::default();
    let max_entries = srx_agent::goal::MAX_STEER_QUEUE_ENTRIES;
    let max_bytes = srx_agent::goal::MAX_STEER_MESSAGE_BYTES;
    for i in 0..(max_entries + 20) {
        steer.push_queue(format!("q-{i}"));
    }
    let big_steer = "s".repeat(max_bytes + 500);
    steer.push_steer(big_steer);
    assert!(steer.has_pending_steer());
    let drained = steer.drain_steer();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].len(), max_bytes);
    Ok(())
}

#[test]
fn steer_handle_drains_multiple_steers_fifo() {
    let steer = srx_agent::SteerHandle::default();
    steer.push_steer("first");
    steer.push_queue("queued");
    steer.push_steer("second");
    steer.push_steer("third");
    assert!(steer.has_pending_steer());

    let drained = steer.drain_steer();
    assert_eq!(drained, ["first", "second", "third"]);
    assert!(!steer.has_pending_steer());
    assert!(steer.drain_steer().is_empty());

    // `SteerHandle` exposes no `Queue` reader, so the Debug view proves retention.
    let debug = format!("{steer:?}");
    assert!(
        debug.contains("mode: Queue"),
        "queue entry missing: {debug}"
    );
    assert!(debug.contains("\"queued\""), "queue text missing: {debug}");
    assert!(
        !debug.contains("mode: Steer"),
        "steer entry retained: {debug}"
    );

    // A full handle with zero `Queue` entries evicts the oldest `Steer`.
    let full = srx_agent::SteerHandle::default();
    let max_entries = srx_agent::goal::MAX_STEER_QUEUE_ENTRIES;
    for i in 0..=max_entries {
        full.push_steer(format!("s-{i}"));
    }
    let kept = full.drain_steer();
    assert_eq!(kept.len(), max_entries);
    assert!(!kept.iter().any(|s| s == "s-0"), "oldest steer retained");
    assert_eq!(kept[0], "s-1");
    assert_eq!(kept[max_entries - 1], format!("s-{max_entries}"));
}

#[test]
fn os_command_runner_rejects_canonical_invisible_program_chars() {
    use srx_agent::{CommandRunner, OsCommandRunner};
    use srx_proto::{EgressTier, SandboxTier};

    let runner = OsCommandRunner;
    let cwd = std::env::temp_dir();
    for ch in [
        '\u{00AD}', '\u{034F}', '\u{061C}', '\u{180E}', '\u{3164}', '\u{FFA0}', '\u{FFF9}',
    ] {
        let program = format!("echo{ch}");
        let res = runner.run(
            &program,
            &[],
            &cwd,
            SandboxTier::Tier2OsSandbox,
            EgressTier::AirgapLocal,
            1024,
            std::time::Duration::from_secs(1),
        );
        assert!(
            res.is_err(),
            "expected OsCommandRunner rejection for U+{:04X}",
            ch as u32
        );
    }
}

#[test]
fn os_command_runner_marks_truncated_output() {
    use srx_agent::{CommandRunner, OsCommandRunner};
    use srx_proto::{EgressTier, SandboxTier};

    let runner = OsCommandRunner;
    let cwd = std::env::temp_dir();
    // `seq 1 40000` prints far more than the 64 KiB cap, so it must be cut.
    let res = runner.run(
        "/usr/bin/seq",
        &["1".to_owned(), "40000".to_owned()],
        &cwd,
        SandboxTier::Tier2OsSandbox,
        EgressTier::AirgapLocal,
        64 * 1024,
        std::time::Duration::from_secs(20),
    );
    let out = res.unwrap_or_else(|e| panic!("seq run failed: {e}"));
    assert!(
        out.contains("byte cap and was cut"),
        "truncated output must carry a note; tail: {}",
        &out[out.len().saturating_sub(160)..]
    );
}

#[test]
fn os_command_runner_marks_non_utf8_output() {
    use srx_agent::{CommandRunner, OsCommandRunner};
    use srx_proto::{EgressTier, SandboxTier};

    let runner = OsCommandRunner;
    let cwd = std::env::temp_dir();
    // `printf \377\376x` emits bytes 0xFF 0xFE that are not valid UTF-8.
    let res = runner.run(
        "/usr/bin/printf",
        &["\\377\\376x".to_owned()],
        &cwd,
        SandboxTier::Tier2OsSandbox,
        EgressTier::AirgapLocal,
        64 * 1024,
        std::time::Duration::from_secs(10),
    );
    let out = res.unwrap_or_else(|e| panic!("printf run failed: {e}"));
    assert!(
        out.contains("not UTF-8"),
        "non-UTF-8 output must carry a note: {out:?}"
    );
}

#[cfg(unix)]
#[test]
fn os_command_runner_stops_waiting_for_a_background_process() {
    use srx_agent::{CommandRunner, OsCommandRunner};
    use srx_proto::{EgressTier, SandboxTier};

    let cwd = std::env::temp_dir();
    let run = |script: &str, timeout_ms: u64| {
        let start = std::time::Instant::now();
        let out = OsCommandRunner
            .run(
                "/bin/sh",
                &["-c".to_owned(), script.to_owned()],
                &cwd,
                SandboxTier::Tier2OsSandbox,
                EgressTier::AirgapLocal,
                64 * 1024,
                std::time::Duration::from_millis(timeout_ms),
            )
            .unwrap_or_else(|e| panic!("{script}: {e}"));
        (out, start.elapsed())
    };

    // The background process inherits the output pipe and outlives the timeout.
    let (out, took) = run("sleep 8 & echo started", 1_000);
    assert!(
        took < std::time::Duration::from_secs(5),
        "run_command must stop at its timeout, took {took:?}"
    );
    assert!(out.contains("started"), "output is kept: {out:?}");
    assert!(
        out.contains("keeps the output open"),
        "the model must learn that output can be missing: {out:?}"
    );

    // Output that arrives before the timeout is still complete, without a note.
    let (out, _) = run("(sleep 1; echo late) & echo early", 10_000);
    assert_eq!(out.trim_end(), "early\nlate");
}
