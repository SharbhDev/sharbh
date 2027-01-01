#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Adversarial, taint-laundering, determinism, and property tests for pure-Rust `srx-ptc`.

use proptest::prelude::*;
use serde_json::{Value, json};
use srx_policy::{
    AgentPolicyGate, AgentToolPolicyInput, CedarPolicyEngine, LinearSecretMatcher, PolicyVerdict,
    redact_json_value,
};
use srx_proto::ptc::{
    PtcDiagCode, PtcOrigin, PtcScriptLimits, PtcScriptOutcome, PtcWorkerBatchRep,
    PtcWorkerBatchReq, PtcWorkerCallReply,
};
use srx_proto::{
    AgentMode, AutonomyMode, EgressTier, SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use srx_sys::ConfinedDir;
use srx_sys::workspace_ro::read_file_ro;
use srx_wasm::ptc::PtcVmRunner;
use srx_wasm::ptc::ir::{PtcEffectHost, PtcHostError};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct FixedHost {
    recorded: Vec<PtcWorkerBatchReq>,
    slot_seq: u32,
}

impl FixedHost {
    fn new() -> Self {
        Self {
            recorded: Vec::new(),
            slot_seq: 1,
        }
    }
}

impl PtcEffectHost for FixedHost {
    fn dispatch_batch(
        &mut self,
        req: PtcWorkerBatchReq,
    ) -> Result<PtcWorkerBatchRep, PtcHostError> {
        let exec_id = req.exec_id;
        let batch_id = req.batch_id;
        let replies = req
            .calls
            .iter()
            .map(|item| {
                let slot_id = self.slot_seq;
                self.slot_seq = self.slot_seq.saturating_add(1);
                let payload = json!({
                    "tool": item.tool_name,
                    "args": serde_json::from_slice::<Value>(&item.args_json).unwrap_or(Value::Null),
                    "slot": slot_id,
                })
                .to_string();
                PtcWorkerCallReply::Inline {
                    json_utf8: payload.into_bytes(),
                    slot_id,
                    trust_rank: TrustRank::UntrustedExternal,
                }
            })
            .collect();
        self.recorded.push(req);
        Ok(PtcWorkerBatchRep {
            exec_id,
            batch_id,
            replies,
            redacted_hits: 0,
            policy_abort: None,
        })
    }
}

struct NoopHost;

impl PtcEffectHost for NoopHost {
    fn dispatch_batch(
        &mut self,
        req: PtcWorkerBatchReq,
    ) -> Result<PtcWorkerBatchRep, PtcHostError> {
        let replies = req
            .calls
            .iter()
            .map(|_| PtcWorkerCallReply::ToolError {
                message: "noop".to_owned(),
                retryable: false,
            })
            .collect();
        Ok(PtcWorkerBatchRep {
            exec_id: req.exec_id,
            batch_id: req.batch_id,
            replies,
            redacted_hits: 0,
            policy_abort: None,
        })
    }
}

fn temp_ws(tag: &str) -> std::path::PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-ptc-vm-{tag}-{nanos}-{seq}"));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir temp: {e}"));
    dir
}

fn run_plain(src: &str) -> PtcScriptOutcome {
    PtcVmRunner::run_script_0g(
        1,
        src,
        false,
        &PtcScriptLimits::default(),
        None,
        &mut NoopHost,
        Arc::new(AtomicBool::new(false)),
        None,
    )
    .outcome
}

#[test]
fn sort_changes_the_variable_like_push() {
    for (src, expected) in [
        (
            "const a = [3, 1, 2]; a.sort((x, y) => x - y); return a;",
            json!([1, 2, 3]),
        ),
        (
            "const a = ['b', 'a']; const s = a.sort(); return [a, s];",
            json!([["a", "b"], ["a", "b"]]),
        ),
        (
            "const r = [{n:'lo',s:1},{n:'hi',s:9},{n:'mid',s:5}]; r.sort((x, y) => y.s - x.s); return r.slice(0, 2).map(x => x.n);",
            json!(["hi", "mid"]),
        ),
        // A sort of a copy does not change the source.
        (
            "const a = [2, 1]; const b = a.map(x => x).sort(); return [a, b];",
            json!([[2, 1], [1, 2]]),
        ),
        ("const o = {l: [2, 1]}; return o.l.sort();", json!([1, 2])),
        // The documented way to change a nested value.
        (
            "const g = {a: []}; const v = g['a']; v.push(1); g['a'] = v; return g;",
            json!({"a": [1]}),
        ),
    ] {
        match run_plain(src) {
            PtcScriptOutcome::Completed { output_json } => {
                let got: Value = serde_json::from_slice(&output_json)
                    .unwrap_or_else(|e| panic!("output of `{src}`: {e}"));
                assert_eq!(got, expected, "{src}");
            }
            other => panic!("`{src}` did not complete: {other:?}"),
        }
    }
}

#[test]
fn break_and_continue_still_work_after_an_inner_loop_breaks() {
    for (src, expected) in [
        // `break` of the outer loop, for each kind of inner loop.
        (
            "const t = []; for (const a of [1, 2, 3, 4]) { for (const b of [1, 2, 3]) { if (b === 2) { break; } } if (a === 3) { break; } t.push(a); } return t;",
            json!([1, 2]),
        ),
        (
            "const t = []; for (const a of [1, 2, 3, 4]) { let j = 0; while (true) { j += 1; if (j > 2) { break; } } if (a === 3) { break; } t.push(a); } return t;",
            json!([1, 2]),
        ),
        (
            "const t = []; for (const a of [1, 2, 3, 4]) { for (let j = 0; j < 9; j += 1) { if (j === 1) { break; } } if (a === 3) { break; } t.push(a); } return t;",
            json!([1, 2]),
        ),
        // `continue` of the outer loop.
        (
            "const t = []; for (const a of [1, 2, 3, 4]) { for (const b of [1, 2, 3]) { if (b === 2) { break; } } if (a === 3) { continue; } t.push(a); } return t;",
            json!([1, 2, 4]),
        ),
        // The other outer loops.
        (
            "let i = 0; while (i < 5) { i += 1; for (const b of [1, 2]) { break; } if (i === 2) { break; } } return i;",
            json!(2),
        ),
        (
            "let n = 0; for (let i = 0; i < 5; i += 1) { while (true) { break; } if (i === 2) { break; } n += 1; } return n;",
            json!(2),
        ),
        // Control: the inner loop ends without a `break`.
        (
            "const t = []; for (const a of [1, 2, 3, 4]) { for (const b of [1, 2, 3]) { } if (a === 3) { break; } t.push(a); } return t;",
            json!([1, 2]),
        ),
    ] {
        match run_plain(src) {
            PtcScriptOutcome::Completed { output_json } => {
                let got: Value = serde_json::from_slice(&output_json)
                    .unwrap_or_else(|e| panic!("output of `{src}`: {e}"));
                assert_eq!(got, expected, "{src}");
            }
            other => panic!("`{src}` did not complete: {other:?}"),
        }
    }
}

#[test]
fn a_change_to_a_nested_value_fails_before_the_script_runs() {
    for src in [
        "const o = {l: []}; o.l.push(1); return o;",
        "const g = {}; g['k'] = []; g['k'].push(1); return g;",
        "const o = {l: [2, 1]}; o.l.sort(); return o;",
        "const o = {a: {b: 1}}; o.a.b = 2; return o;",
        "const o = {a: {b: 1}}; o.a.b += 2; return o;",
        "const a = [{n: 1}]; a[0].n = 2; return a;",
        "const m = [[1]]; m[0][0] = 2; return m;",
        "const a = []; a?.push(1); return a;",
    ] {
        match run_plain(src) {
            PtcScriptOutcome::Failed { diagnostic } => {
                assert_eq!(diagnostic.code, PtcDiagCode::E001UnsupportedSyntax, "{src}");
                assert!(
                    diagnostic.message.contains("nested value"),
                    "{src}: {}",
                    diagnostic.message
                );
            }
            other => panic!("`{src}` must fail, got {other:?}"),
        }
    }
}

#[test]
fn adversarial_infinite_loop_string_bomb_deep_ast_and_max_bindings() {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut host = NoopHost;

    // 1. Infinite loop hits vm_ops ceiling deterministically.
    let loop_lim = PtcScriptLimits {
        max_vm_ops: 2_000,
        ..PtcScriptLimits::default()
    };
    let done = PtcVmRunner::run_script_0g(
        1,
        "while (true) {}",
        false,
        &loop_lim,
        None,
        &mut host,
        Arc::clone(&cancel),
        None,
    );
    assert!(matches!(
        done.outcome,
        PtcScriptOutcome::BudgetExceeded { ref kind } if kind == "vm_ops"
    ));

    // 2. Exponential string doubling hits heap_bytes or vm_ops without panic/OOM.
    let bomb_lim = PtcScriptLimits {
        max_heap_bytes: 256 * 1024,
        max_vm_ops: 50_000,
        ..PtcScriptLimits::default()
    };
    let done_bomb = PtcVmRunner::run_script_0g(
        2,
        r#"let s = "abcdefgh"; for (let i = 0; i < 30; i = i + 1) { s = s + s; } return s.length;"#,
        false,
        &bomb_lim,
        None,
        &mut host,
        Arc::clone(&cancel),
        None,
    );
    assert!(matches!(
        done_bomb.outcome,
        PtcScriptOutcome::BudgetExceeded { ref kind } if kind == "heap_bytes" || kind == "vm_ops"
    ));

    // 3. Deep nested AST (> 64) fails closed with E001 (zero stack overflow).
    let deep = format!("return {}1{};", "(".repeat(80), ")".repeat(80));
    let done_deep = PtcVmRunner::run_script_0g(
        3,
        &deep,
        false,
        &PtcScriptLimits::default(),
        None,
        &mut host,
        Arc::clone(&cancel),
        None,
    );
    assert!(matches!(
        done_deep.outcome,
        PtcScriptOutcome::Failed { ref diagnostic } if diagnostic.code == PtcDiagCode::E001UnsupportedSyntax
    ));

    // 4. Binding cap reports "bindings", never "heap_bytes".
    let bind_lim = PtcScriptLimits {
        max_bindings: 4,
        ..PtcScriptLimits::default()
    };
    let done_bind = PtcVmRunner::run_script_0g(
        4,
        "const a = 1; const b = 2; const c = 3; const d = 4; const e = 5; return e;",
        false,
        &bind_lim,
        None,
        &mut host,
        cancel,
        None,
    );
    assert!(matches!(
        done_bind.outcome,
        PtcScriptOutcome::BudgetExceeded { ref kind } if kind == "bindings"
    ));
}

#[test]
fn static_checks_deny_banned_globals_dynamic_tools_and_ts_annotations() {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut host = NoopHost;

    for bad in [
        r#"return eval("1+1");"#,
        r#"return Function("return 1")();"#,
        r#"return process.env;"#,
        r#"return require("fs");"#,
        r#"return fetch("https://example.com");"#,
        r#"return globalThis;"#,
        r#"return Date.now();"#,
        r#"return Math.random();"#,
    ] {
        let done = PtcVmRunner::run_script_0g(
            10,
            bad,
            false,
            &PtcScriptLimits::default(),
            None,
            &mut host,
            Arc::clone(&cancel),
            None,
        );
        assert!(
            matches!(done.outcome, PtcScriptOutcome::Failed { .. }),
            "expected static failure for: {bad}"
        );
    }

    let dyn_lookup = PtcVmRunner::run_script_0g(
        11,
        r#"const name = "read_file"; return await tools.call(name, { path: "a" });"#,
        false,
        &PtcScriptLimits::default(),
        None,
        &mut host,
        Arc::clone(&cancel),
        None,
    );
    assert!(matches!(
        dyn_lookup.outcome,
        PtcScriptOutcome::Failed { ref diagnostic }
            if diagnostic.code == PtcDiagCode::E002DynamicToolLookup
    ));

    let bracket_lookup = PtcVmRunner::run_script_0g(
        11,
        r#"const name = "read_file"; return await tools[name]({ path: "a" });"#,
        false,
        &PtcScriptLimits::default(),
        None,
        &mut host,
        Arc::clone(&cancel),
        None,
    );
    assert!(matches!(
        bracket_lookup.outcome,
        PtcScriptOutcome::Failed { .. }
    ));

    let ts_annot = PtcVmRunner::run_script_0g(
        12,
        r#"const x: string = "hi"; return x;"#,
        false,
        &PtcScriptLimits::default(),
        None,
        &mut host,
        cancel,
        None,
    );
    match ts_annot.outcome {
        PtcScriptOutcome::Failed { diagnostic } => {
            assert_eq!(diagnostic.code, PtcDiagCode::E001UnsupportedSyntax);
            assert!(!diagnostic.fix_hint.is_empty());
        }
        other => panic!("expected E001 for TS annotation, got: {other:?}"),
    }
}

#[test]
fn taint_laundering_spoofed_readonly_hint_env_deny_and_full_payload_redaction() {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut host = FixedHost::new();
    let script = r#"
const a = await tools.call("read_file", { path: "a.txt" });
const b = await tools.call("read_file", { path: "b.txt" });
const combined = a.tool + b.tool;
return await tools.call("read_file", { path: combined });
"#;
    let done = PtcVmRunner::run_script_0g(
        20,
        script,
        false,
        &PtcScriptLimits::default(),
        None,
        &mut host,
        cancel,
        None,
    );
    assert!(matches!(done.outcome, PtcScriptOutcome::Completed { .. }));
    let third = host
        .recorded
        .last()
        .and_then(|b| b.calls.first())
        .unwrap_or_else(|| panic!("expected third call"));
    assert_eq!(third.origin, PtcOrigin::Multi);

    let engine = CedarPolicyEngine::new([0x22u8; 32]).unwrap_or_else(|e| panic!("cedar: {e}"));
    let gate = AgentPolicyGate::new(&engine);
    let multi_input = AgentToolPolicyInput {
        session_id: SessionId([0x20u8; 16]),
        principal_id: "srx-agent".to_owned(),
        autonomy_mode: AutonomyMode::PairXp,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        agent_mode: AgentMode::Plan,
        surface_kind: SurfaceKind::Cli,
        tool_name: "read_file".to_owned(),
        server_id: None,
        resource_path: "c.txt".to_owned(),
        pinned_allowlist_match: false,
        tainted_by_untrusted_read: true,
        source_trust_rank: third.min_trust_rank,
        expected_source_digest: None,
        declassification: None,
        ptc_readonly_only: true,
        multi_origin_taint: third.origin == PtcOrigin::Multi,
        human_approved: false,
        action_risk_override: None,
    };
    let dec = gate
        .evaluate_tool(&multi_input, 100)
        .unwrap_or_else(|e| panic!("gate: {e}"));
    assert!(matches!(
        dec.verdict,
        PolicyVerdict::Forbid { ref rule_id } if rule_id == "ptc-multi-origin-taint"
    ));

    // Spoofed external MCP readOnlyHint without pinned allowlist match fails closed.
    let mut spoof_mcp = multi_input;
    spoof_mcp.server_id = Some("external".to_owned());
    spoof_mcp.multi_origin_taint = false;
    spoof_mcp.tainted_by_untrusted_read = false;
    spoof_mcp.pinned_allowlist_match = false;
    let dec_mcp = gate
        .evaluate_tool(&spoof_mcp, 100)
        .unwrap_or_else(|e| panic!("gate mcp: {e}"));
    assert!(matches!(dec_mcp.verdict, PolicyVerdict::Forbid { .. }));

    // workspace_ro denies .env and .git/config.
    let dir = temp_ws("env");
    std::fs::write(dir.join(".env"), "KEY=secret\n").unwrap_or_else(|e| panic!("write .env: {e}"));
    std::fs::create_dir_all(dir.join(".git")).unwrap_or_else(|e| panic!("mkdir .git: {e}"));
    std::fs::write(dir.join(".git/config"), "[core]\n")
        .unwrap_or_else(|e| panic!("write git: {e}"));
    let root = ConfinedDir::open(&dir).unwrap_or_else(|e| panic!("confined: {e}"));
    assert!(read_file_ro(&root, ".env", None, None, 4096).is_err());
    assert!(read_file_ro(&root, ".git/config", None, None, 4096).is_err());
    let _ = std::fs::remove_dir_all(&dir);

    // Full-payload secret redaction before CAS spill (> 48 KiB offset).
    let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
    let big = json!({
        "prefix": "a".repeat(52 * 1024),
        "tail_secret": fake_gh,
    });
    let (clean, hits) = redact_json_value(&LinearSecretMatcher::new(), &big);
    assert!(hits >= 1);
    let text = clean.to_string();
    assert!(!text.contains(&fake_gh));
    assert!(text.contains("[REDACTED:SRX]"));
}

struct PermutingHost {
    seed: usize,
}

impl PtcEffectHost for PermutingHost {
    fn dispatch_batch(
        &mut self,
        req: PtcWorkerBatchReq,
    ) -> Result<PtcWorkerBatchRep, PtcHostError> {
        // Compute replies in a permuted arrival order, then emit in canonical input-index order 0..N.
        let n = req.calls.len();
        let mut order: Vec<usize> = (0..n).collect();
        order.rotate_left(self.seed % n.max(1));
        let mut slots: Vec<Option<PtcWorkerCallReply>> = vec![None; n];
        for idx in order {
            let item = &req.calls[idx];
            let args: Value = serde_json::from_slice(&item.args_json).unwrap_or(Value::Null);
            let out = json!({ "idx": idx, "path": args["path"] }).to_string();
            slots[idx] = Some(PtcWorkerCallReply::Inline {
                json_utf8: out.into_bytes(),
                slot_id: (idx + 1) as u32,
                trust_rank: TrustRank::RepoUnverified,
            });
        }
        let replies = slots
            .into_iter()
            .map(|r| {
                r.unwrap_or(PtcWorkerCallReply::ToolError {
                    message: "missing".to_owned(),
                    retryable: false,
                })
            })
            .collect();
        Ok(PtcWorkerBatchRep {
            exec_id: req.exec_id,
            batch_id: req.batch_id,
            replies,
            redacted_hits: 0,
            policy_abort: None,
        })
    }
}

#[test]
fn promise_all_ten_permutations_produce_byte_identical_worker_done() {
    let script = r#"
const res = await Promise.all([
  tools.call("read_file", { path: "f0.rs" }),
  tools.call("read_file", { path: "f1.rs" }),
  tools.call("read_file", { path: "f2.rs" }),
  tools.call("read_file", { path: "f3.rs" }),
  tools.call("read_file", { path: "f4.rs" }),
]);
return res;
"#;
    let mut baseline: Option<Vec<u8>> = None;
    for seed in 0..10usize {
        let mut host = PermutingHost { seed };
        let done = PtcVmRunner::run_script_0g(
            0,
            script,
            false,
            &PtcScriptLimits::default(),
            None,
            &mut host,
            Arc::new(AtomicBool::new(false)),
            None,
        );
        assert!(matches!(done.outcome, PtcScriptOutcome::Completed { .. }));
        let bytes = postcard::to_stdvec(&done).unwrap_or_else(|e| panic!("encode done: {e}"));
        match &baseline {
            None => baseline = Some(bytes),
            Some(first) => assert_eq!(&bytes, first, "determinism mismatch at seed {seed}"),
        }
    }
}

#[test]
fn sort_propagates_comparator_and_branch_taint_into_sorted_variable() {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut cmp_host = FixedHost::new();
    let cmp_script = r#"
const a = await tools.call("read_file", { path: "a.txt" });
const b = await tools.call("read_file", { path: "b.txt" });
const items = [2, 1];
items.sort((x, y) => (a.tool.length - b.tool.length) * (x - y));
return await tools.call("read_file", { path: items.join(",") });
"#;
    let cmp_done = PtcVmRunner::run_script_0g(
        31,
        cmp_script,
        false,
        &PtcScriptLimits::default(),
        None,
        &mut cmp_host,
        Arc::clone(&cancel),
        None,
    );
    assert!(matches!(
        cmp_done.outcome,
        PtcScriptOutcome::Completed { .. }
    ));
    let cmp_call = cmp_host
        .recorded
        .last()
        .and_then(|b| b.calls.first())
        .unwrap_or_else(|| panic!("expected call using sorted items"));
    assert_eq!(cmp_call.origin, PtcOrigin::Multi);

    let mut branch_host = FixedHost::new();
    let branch_script = r#"
const a = await tools.call("read_file", { path: "a.txt" });
const b = await tools.call("read_file", { path: "b.txt" });
const items = [3, 1, 2];
if ((a.tool + b.tool).length > 0) {
  items.sort();
}
return await tools.call("read_file", { path: items.join(",") });
"#;
    let branch_done = PtcVmRunner::run_script_0g(
        32,
        branch_script,
        false,
        &PtcScriptLimits::default(),
        None,
        &mut branch_host,
        cancel,
        None,
    );
    assert!(matches!(
        branch_done.outcome,
        PtcScriptOutcome::Completed { .. }
    ));
    let branch_call = branch_host
        .recorded
        .last()
        .and_then(|b| b.calls.first())
        .unwrap_or_else(|| panic!("expected call using branch-sorted items"));
    assert_eq!(branch_call.origin, PtcOrigin::Multi);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn random_script_never_panics_under_tight_limits(src in "\\PC{0,256}") {
        let limits = PtcScriptLimits {
            max_vm_ops: 2_000,
            max_heap_bytes: 128 * 1024,
            max_bindings: 64,
            vm_cpu_timeout_ms: 200,
            per_host_call_timeout_ms: 200,
            total_wall_timeout_ms: 500,
            max_host_calls: 4,
            max_parallel_fanout: 4,
            max_output_bytes: 4096,
        };
        let mut host = NoopHost;
        let _ = PtcVmRunner::run_script_0g(
            0,
            &src,
            false,
            &limits,
            None,
            &mut host,
            Arc::new(AtomicBool::new(false)),
            None,
        );
    }

    #[test]
    fn random_codemode_plan_json_never_panics(src in "\\PC{0,256}") {
        let limits = PtcScriptLimits {
            max_vm_ops: 2_000,
            max_heap_bytes: 128 * 1024,
            max_bindings: 64,
            vm_cpu_timeout_ms: 200,
            per_host_call_timeout_ms: 200,
            total_wall_timeout_ms: 500,
            max_host_calls: 4,
            max_parallel_fanout: 4,
            max_output_bytes: 4096,
        };
        let mut host = NoopHost;
        let _ = PtcVmRunner::run_script_0g(
            0,
            &src,
            true,
            &limits,
            None,
            &mut host,
            Arc::new(AtomicBool::new(false)),
            None,
        );
    }
}
