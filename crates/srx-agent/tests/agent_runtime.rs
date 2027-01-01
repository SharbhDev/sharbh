use async_trait::async_trait;
use srx_agent::{
    AccountHandle, AgentError, AgentLoopConfig, AgentLoopRunner, AgentSessionSnapshot,
    AgentTurnEvent, BuiltinWorkspaceTools, CacheRetention, CancelToken, CheckpointLedger,
    CommandRunner, CompactionGuard, DEFAULT_MAX_CAS_BLOBS, EditFallbackMode, GoalHaltReason,
    GoalStartRequest, LlmError, LlmRequest, LlmTransport, LlmUsage, MemoryCasStore,
    ModeTransitionAuthority, OVERFLOW_RETRY_FACTORS, PreCompressHook, PreCompressSnapshot,
    StreamChunk, TaintLane, TaintTracker, ToolExecJournal, ToolExecState, V01_GOAL_MAX_ROUNDS,
    compute_line_anchor, sha256_blob,
};
use srx_kernel::{
    AuditCategory, AuditEvent, AuditLedger, AuditOutboxEntry, BreakerKind, BreakerLedger,
    BreakerState, BreakerStatus, CampaignId, Generation, KernelError, MicroUsd, Sha256Digest,
    TaskId,
};
use srx_policy::AgentMode;
use srx_proto::{ContentDigest, EgressTier, IdempotencyKey, SandboxTier, SessionId};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type MockReply = Result<(Vec<StreamChunk>, LlmUsage), LlmError>;

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-agent-rt-{tag}-{nanos}-{seq}"));
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("mkdir failed: {e}");
    }
    dir
}

fn chunk_reply(text: &str, usd_micros: u64) -> MockReply {
    Ok((
        vec![StreamChunk {
            seq: 1,
            text_delta: text.to_owned(),
            done: true,
            usage: None,
        }],
        LlmUsage {
            input_tokens: 10,
            cached_input_tokens: 0,
            cache_creation_input_tokens: 0,
            output_tokens: 5,
            cache_miss_reason: None,
            estimated_usd_micros: usd_micros,
        },
    ))
}

#[derive(Clone, Default)]
struct MockLlmTransport {
    replies: Arc<Mutex<VecDeque<MockReply>>>,
    requests: Arc<Mutex<Vec<LlmRequest>>>,
}

impl MockLlmTransport {
    fn with_replies(items: Vec<MockReply>) -> Self {
        Self {
            replies: Arc::new(Mutex::new(VecDeque::from(items))),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn captured_requests(&self) -> Vec<LlmRequest> {
        self.requests.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl LlmTransport for MockLlmTransport {
    async fn complete(
        &self,
        _account: &AccountHandle,
        req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError> {
        if let Ok(mut g) = self.requests.lock() {
            g.push(req);
        }
        let next = self
            .replies
            .lock()
            .ok()
            .and_then(|mut g| g.pop_front())
            .unwrap_or_else(|| chunk_reply("done", 0));
        let (chunks, usage) = next?;
        let text: String = chunks.into_iter().map(|c| c.text_delta).collect();
        Ok((text, usage))
    }

    async fn stream(
        &self,
        _account: &AccountHandle,
        req: LlmRequest,
        _cancel: CancelToken,
    ) -> Result<(Vec<StreamChunk>, LlmUsage), LlmError> {
        if let Ok(mut g) = self.requests.lock() {
            g.push(req);
        }
        self.replies
            .lock()
            .ok()
            .and_then(|mut g| g.pop_front())
            .unwrap_or_else(|| chunk_reply("done", 0))
    }

    async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
        Ok(())
    }
}

#[derive(Default)]
struct RecordingAuditLedger {
    entries: Mutex<Vec<AuditOutboxEntry>>,
}

impl RecordingAuditLedger {
    fn entries(&self) -> Vec<AuditOutboxEntry> {
        self.entries.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl AuditLedger for RecordingAuditLedger {
    fn append_idempotent(&self, entry: &AuditOutboxEntry) -> Result<AuditEvent, KernelError> {
        let mut g = self
            .entries
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        g.push(entry.clone());
        let seq = g.len() as u64;
        Ok(AuditEvent {
            seq,
            event_id: entry.event_id,
            category: entry.category,
            actor: entry.actor.clone(),
            payload_jcs: entry.payload_jcs.clone(),
            prev_row_hash: Sha256Digest([0u8; 32]),
            row_hash: Sha256Digest([seq as u8; 32]),
            created_ns: entry.created_ns,
        })
    }

    fn verify_chain(&self, _from_seq: u64, _to_seq: Option<u64>) -> Result<u64, KernelError> {
        Ok(self.entries.lock().map(|g| g.len() as u64).unwrap_or(0))
    }

    fn head_hash(&self) -> Result<(u64, Sha256Digest), KernelError> {
        Ok((0, Sha256Digest([0u8; 32])))
    }
}

struct MockBreakerLedger {
    trip_on_dispatch: bool,
    spent_micros: Mutex<u64>,
    cap_micros: u64,
}

impl BreakerLedger for MockBreakerLedger {
    fn check_dispatch_allowed(
        &self,
        _campaign_id: CampaignId,
        _task_id: TaskId,
    ) -> Result<(), KernelError> {
        if self.trip_on_dispatch {
            return Err(KernelError::BreakerOpen(BreakerKind::TaskUsdCap));
        }
        Ok(())
    }

    fn record_attempt(
        &self,
        _task_id: TaskId,
        _generation: Generation,
        now_ns: i64,
    ) -> Result<BreakerState, KernelError> {
        Ok(BreakerState {
            scope_id: "task".to_owned(),
            kind: BreakerKind::AttemptCap,
            status: BreakerStatus::Closed,
            current_value: 1.0,
            threshold_value: 3.0,
            sample_count: 1,
            trip_reason: None,
            updated_ns: now_ns,
        })
    }

    fn record_spend(
        &self,
        _campaign_id: CampaignId,
        _task_id: TaskId,
        cost: MicroUsd,
        now_ns: i64,
    ) -> Result<Vec<BreakerState>, KernelError> {
        let mut g = self
            .spent_micros
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        *g = g.saturating_add(cost.0);
        let open = *g >= self.cap_micros;
        Ok(vec![BreakerState {
            scope_id: "task".to_owned(),
            kind: BreakerKind::TaskUsdCap,
            status: if open {
                BreakerStatus::Open
            } else {
                BreakerStatus::Closed
            },
            current_value: *g as f64,
            threshold_value: self.cap_micros as f64,
            sample_count: 1,
            trip_reason: if open {
                Some("task usd cap reached".to_owned())
            } else {
                None
            },
            updated_ns: now_ns,
        }])
    }

    fn record_fault(
        &self,
        _campaign_id: CampaignId,
        _is_rate_limit: bool,
        _reason: &str,
        now_ns: i64,
    ) -> Result<BreakerState, KernelError> {
        Ok(BreakerState {
            scope_id: "campaign".to_owned(),
            kind: BreakerKind::SystemicFaultStreak,
            status: BreakerStatus::Closed,
            current_value: 0.0,
            threshold_value: 3.0,
            sample_count: 1,
            trip_reason: None,
            updated_ns: now_ns,
        })
    }

    fn clear_fault_streak(
        &self,
        _campaign_id: CampaignId,
        _now_ns: i64,
    ) -> Result<(), KernelError> {
        Ok(())
    }

    fn record_task_outcome(
        &self,
        _campaign_id: CampaignId,
        _clean: bool,
        now_ns: i64,
    ) -> Result<BreakerState, KernelError> {
        Ok(BreakerState {
            scope_id: "campaign".to_owned(),
            kind: BreakerKind::RollingCleanRate,
            status: BreakerStatus::Closed,
            current_value: 1.0,
            threshold_value: 0.65,
            sample_count: 1,
            trip_reason: None,
            updated_ns: now_ns,
        })
    }

    fn operator_reset(
        &self,
        _scope_id: &str,
        kind: BreakerKind,
        _actor: &str,
        _reason: &str,
        now_ns: i64,
    ) -> Result<BreakerState, KernelError> {
        Ok(BreakerState {
            scope_id: "task".to_owned(),
            kind,
            status: BreakerStatus::Closed,
            current_value: 0.0,
            threshold_value: 1.0,
            sample_count: 0,
            trip_reason: None,
            updated_ns: now_ns,
        })
    }
}

struct CountingPreCompress {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl PreCompressHook for CountingPreCompress {
    async fn snapshot_before_compress(
        &self,
        session_id: SessionId,
        invariants: Vec<String>,
        open_task_ids: Vec<String>,
    ) -> Result<PreCompressSnapshot, AgentError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(PreCompressSnapshot {
            session_id,
            snapshot_digest: ContentDigest([0x77u8; 32]),
            invariants,
            open_task_ids,
            captured_ns: 1234,
        })
    }
}

struct EchoCommandRunner;

impl CommandRunner for EchoCommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        _cwd: &Path,
        sandbox: SandboxTier,
        egress: EgressTier,
        _max_output_bytes: usize,
        _timeout: Duration,
    ) -> Result<String, String> {
        Ok(format!(
            "sandbox={sandbox:?} egress={egress:?} cmd={program} args={args:?}"
        ))
    }
}

fn sample_campaign_and_task() -> (CampaignId, TaskId) {
    let c: CampaignId = match serde_json::from_str("\"00000000-0000-4000-8000-000000000001\"") {
        Ok(v) => v,
        Err(e) => panic!("campaign id: {e}"),
    };
    let t: TaskId = match serde_json::from_str("\"00000000-0000-4000-8000-000000000002\"") {
        Ok(v) => v,
        Err(e) => panic!("task id: {e}"),
    };
    (c, t)
}

#[tokio::test]
async fn ff019_mode_transitions_audit_and_cedar_inv9_readonly() {
    let ws = temp_dir("ff019");
    if let Err(e) = std::fs::write(ws.join("note.txt"), "hello world\n") {
        panic!("write: {e}");
    }
    let audit = Arc::new(RecordingAuditLedger::default());
    let calls = serde_json::json!({
        "tool_calls": [
            { "id": "r1", "name": "read_file", "arguments": { "path": "note.txt" } },
            { "id": "w1", "name": "edit_file", "arguments": { "path": "note.txt", "line": 1, "anchor": "000", "replacement": "bad" } },
            { "id": "w2", "name": "write_file", "arguments": { "path": "new.txt", "content": "bad" } },
            { "id": "w3", "name": "apply_patch", "arguments": { "path": "note.txt", "old_text": "hello", "new_text": "bad" } },
            { "id": "x1", "name": "run_command", "arguments": { "program": "echo", "args": ["hi"] } },
            { "id": "m1", "name": "custom_mutator", "arguments": {} }
        ]
    })
    .to_string();
    let transport =
        MockLlmTransport::with_replies(vec![chunk_reply(&calls, 0), chunk_reply("done", 0)]);
    let mut runner = match AgentLoopRunner::new(
        transport,
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r.with_audit_ledger(Arc::clone(&audit) as Arc<dyn AuditLedger>),
        Err(e) => panic!("runner: {e}"),
    };

    assert!(
        runner
            .set_agent_mode(
                AgentMode::Plan,
                ModeTransitionAuthority::Operator,
                "operator",
                "switch to plan",
                100
            )
            .is_ok()
    );
    assert!(matches!(
        runner.set_agent_mode(
            AgentMode::Build,
            ModeTransitionAuthority::Agent,
            "srx-agent",
            "try widen",
            101
        ),
        Err(AgentError::PolicyDenied { .. })
    ));

    let outcome = match runner
        .run_prompt("Inspect workspace", CancelToken::new(), |_| {})
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("run_prompt: {e}"),
    };
    assert_eq!(outcome.tool_calls_executed, 1);
    let denied: Vec<(&str, &str)> = outcome
        .events
        .iter()
        .filter_map(|ev| match ev {
            AgentTurnEvent::ToolDenied { name, reason, .. } => {
                Some((name.as_str(), reason.as_str()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(denied.len(), 5);
    for (name, reason) in denied {
        assert!(
            reason == "inv-9-plan-explore-readonly" || reason == "inv-9b-plan-explore-write-tools",
            "expected inv-9 deny for {name}, got {reason}"
        );
    }

    let rec = match runner.set_agent_mode(
        AgentMode::Build,
        ModeTransitionAuthority::Operator,
        "operator",
        "override with token ghp_1234567890abcdef",
        102,
    ) {
        Ok(r) => r,
        Err(e) => panic!("operator widen: {e}"),
    };
    assert!(!rec.reason.contains("ghp_"));
    assert!(rec.reason.contains("[REDACTED:SRX]"));
    assert!(serde_json::from_str::<serde_json::Value>(&rec.payload_jcs).is_ok());

    let logged = audit.entries();
    assert_eq!(logged.len(), 2);
    assert_eq!(logged[0].category, AuditCategory::PolicyDecision);
    assert_eq!(logged[1].category, AuditCategory::OperatorOverride);
    assert!(!logged[1].payload_jcs.contains("ghp_"));
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn ff023_v_agt_22_goal_opt_in_round_cap_stall_cap_policy_and_breaker() {
    let ws = temp_dir("ff023");

    // (a) Explicit opt-in required.
    let t_opt = MockLlmTransport::default();
    let mut r_opt = match AgentLoopRunner::new(
        t_opt.clone(),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r,
        Err(e) => panic!("runner: {e}"),
    };
    let denied_opt = r_opt
        .run_goal(
            GoalStartRequest {
                goal_prompt: "do work".to_owned(),
                explicit_user_opt_in: false,
                initiated_by: "operator".to_owned(),
                max_rounds: None,
                max_stalls: None,
                completion_marker: None,
                spend_cap_micros: None,
            },
            CancelToken::new(),
            |_| {},
        )
        .await;
    assert!(matches!(denied_opt, Err(AgentError::PolicyDenied { .. })));
    assert_eq!(t_opt.captured_requests().len(), 0);

    // (b) Round cap clamped to V01_GOAL_MAX_ROUNDS (10).
    let mut cap_replies = Vec::new();
    for i in 0..15 {
        let call = serde_json::json!({
            "tool_calls": [{
                "id": format!("w-{i}"),
                "name": "write_file",
                "arguments": { "path": "step.txt", "content": format!("step-{i}") }
            }]
        })
        .to_string();
        cap_replies.push(chunk_reply(&call, 1));
    }
    let t_cap = MockLlmTransport::with_replies(cap_replies);
    let mut r_cap = match AgentLoopRunner::new(
        t_cap.clone(),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r,
        Err(e) => panic!("runner: {e}"),
    };
    let cap_out = match r_cap
        .run_goal(
            GoalStartRequest {
                goal_prompt: "iterate".to_owned(),
                explicit_user_opt_in: true,
                initiated_by: "operator".to_owned(),
                max_rounds: Some(99),
                max_stalls: Some(3),
                completion_marker: Some("GOAL_COMPLETE".to_owned()),
                spend_cap_micros: None,
            },
            CancelToken::new(),
            |_| {},
        )
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("run_goal cap: {e}"),
    };
    assert!(!cap_out.completed);
    assert_eq!(cap_out.rounds_executed, V01_GOAL_MAX_ROUNDS);
    assert!(matches!(
        cap_out.halt_reason,
        Some(GoalHaltReason::RoundCapExceeded { max_rounds: 10 })
    ));
    assert_eq!(t_cap.captured_requests().len(), 10);

    // (c) Stall cap halts after 3 consecutive non-progress rounds.
    let t_stall = MockLlmTransport::with_replies(vec![
        chunk_reply("thinking 1", 0),
        chunk_reply("thinking 2", 0),
        chunk_reply("thinking 3", 0),
    ]);
    let mut r_stall =
        match AgentLoopRunner::new(t_stall, AgentLoopConfig::for_workspace(ws.clone(), "mock")) {
            Ok(r) => r,
            Err(e) => panic!("runner: {e}"),
        };
    let stall_out = match r_stall
        .run_goal(
            GoalStartRequest {
                goal_prompt: "stall".to_owned(),
                explicit_user_opt_in: true,
                initiated_by: "operator".to_owned(),
                max_rounds: None,
                max_stalls: None,
                completion_marker: Some("GOAL_COMPLETE".to_owned()),
                spend_cap_micros: None,
            },
            CancelToken::new(),
            |_| {},
        )
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("run_goal stall: {e}"),
    };
    assert!(matches!(
        stall_out.halt_reason,
        Some(GoalHaltReason::StallCapExceeded {
            consecutive_stalls: 3
        })
    ));

    // (d) PolicyDenied halts /goal immediately.
    let deny_call = serde_json::json!({
        "tool_calls": [{
            "id": "d1",
            "name": "write_file",
            "arguments": { "path": "x.txt", "content": "nope" }
        }]
    })
    .to_string();
    let t_pol = MockLlmTransport::with_replies(vec![chunk_reply(&deny_call, 0)]);
    let mut r_pol =
        match AgentLoopRunner::new(t_pol, AgentLoopConfig::for_workspace(ws.clone(), "mock")) {
            Ok(r) => r,
            Err(e) => panic!("runner: {e}"),
        };
    assert!(
        r_pol
            .set_agent_mode(
                AgentMode::Plan,
                ModeTransitionAuthority::Operator,
                "operator",
                "plan only",
                1
            )
            .is_ok()
    );
    let pol_out = match r_pol
        .run_goal(
            GoalStartRequest {
                goal_prompt: "try write".to_owned(),
                explicit_user_opt_in: true,
                initiated_by: "operator".to_owned(),
                max_rounds: None,
                max_stalls: None,
                completion_marker: None,
                spend_cap_micros: None,
            },
            CancelToken::new(),
            |_| {},
        )
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("run_goal policy: {e}"),
    };
    assert!(matches!(
        pol_out.halt_reason,
        Some(GoalHaltReason::PolicyDenied { .. })
    ));

    // (e) Breaker ledger halts /goal before dispatch.
    let (cid, tid) = sample_campaign_and_task();
    let breaker = Arc::new(MockBreakerLedger {
        trip_on_dispatch: true,
        spent_micros: Mutex::new(0),
        cap_micros: 5_000_000,
    });
    let t_brk = MockLlmTransport::default();
    let mut r_brk =
        match AgentLoopRunner::new(t_brk, AgentLoopConfig::for_workspace(ws.clone(), "mock")) {
            Ok(r) => r.with_breaker_ledger(breaker as Arc<dyn BreakerLedger>, cid, tid),
            Err(e) => panic!("runner: {e}"),
        };
    let brk_out = match r_brk
        .run_goal(
            GoalStartRequest {
                goal_prompt: "spend".to_owned(),
                explicit_user_opt_in: true,
                initiated_by: "operator".to_owned(),
                max_rounds: None,
                max_stalls: None,
                completion_marker: None,
                spend_cap_micros: None,
            },
            CancelToken::new(),
            |_| {},
        )
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("run_goal breaker: {e}"),
    };
    assert!(matches!(
        brk_out.halt_reason,
        Some(GoalHaltReason::BreakerTripped { .. })
    ));
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn ff023_v_agt_20_v_agt_25_snapshot_roundtrip_crash_reconcile_and_edit_revert() {
    let ws = temp_dir("snapshot");
    let snap_path = ws.join("session.snap.json");
    if let Err(e) = std::fs::write(ws.join("file.txt"), "A\n") {
        panic!("write: {e}");
    }

    // First runner: oscillate A -> B -> A -> B, plus leak secret in tool output.
    let c1 = serde_json::json!({
        "tool_calls": [{ "id": "1", "name": "write_file", "arguments": { "path": "file.txt", "content": "B\n" } }]
    }).to_string();
    let c2 = serde_json::json!({
        "tool_calls": [{ "id": "2", "name": "write_file", "arguments": { "path": "file.txt", "content": "A\n" } }]
    }).to_string();
    let c3 = serde_json::json!({
        "tool_calls": [{ "id": "3", "name": "write_file", "arguments": { "path": "file.txt", "content": "B\n" } }]
    }).to_string();
    let t1 = MockLlmTransport::with_replies(vec![
        chunk_reply(&c1, 0),
        chunk_reply(&c2, 0),
        chunk_reply(&c3, 0),
        chunk_reply("mid", 0),
    ]);
    let mut r1 = match AgentLoopRunner::new(t1, AgentLoopConfig::for_workspace(ws.clone(), "mock"))
    {
        Ok(r) => r,
        Err(e) => panic!("runner1: {e}"),
    };
    let _ = r1
        .run_prompt("oscillate ghp_1234567890abcdef", CancelToken::new(), |_| {})
        .await;
    if let Err(e) = r1.save_snapshot_to_file(&snap_path) {
        panic!("save snap: {e}");
    }
    let raw_snap = match std::fs::read_to_string(&snap_path) {
        Ok(s) => s,
        Err(e) => panic!("read snap: {e}"),
    };
    assert!(!raw_snap.contains("ghp_1234567890abcdef"));
    assert!(raw_snap.contains("[REDACTED:SRX]"));

    // Tampered snapshot must fail closed with DigestMismatch.
    let mut tampered: AgentSessionSnapshot = match serde_json::from_str(&raw_snap) {
        Ok(s) => s,
        Err(e) => panic!("decode snap: {e}"),
    };
    tampered.spent_usd_micros = tampered.spent_usd_micros.saturating_add(999);
    let t2 = MockLlmTransport::default();
    let mut r2 = match AgentLoopRunner::new(t2, AgentLoopConfig::for_workspace(ws.clone(), "mock"))
    {
        Ok(r) => r,
        Err(e) => panic!("runner2: {e}"),
    };
    assert!(matches!(
        r2.restore_snapshot(tampered),
        Err(AgentError::DigestMismatch)
    ));

    // Build a signed/integrity-checked snapshot holding one open Dispatched journal record.
    let open_key = IdempotencyKey([0xEEu8; 16]);
    let mut loaded = match AgentLoopRunner::<MockLlmTransport>::load_snapshot_from_file(&snap_path)
    {
        Ok(s) => s,
        Err(e) => panic!("load snap: {e}"),
    };
    loaded.tool_journal.push(srx_agent::ToolExecRecord {
        idempotency_key: open_key,
        tool_name: "write_file".to_owned(),
        state: ToolExecState::Dispatched,
    });
    let mut digest_copy = loaded.clone();
    digest_copy.snapshot_sha256 = ContentDigest([0u8; 32]);
    let jcs_val = match serde_json::to_value(&digest_copy) {
        Ok(v) => v,
        Err(e) => panic!("to_value: {e}"),
    };
    let jcs = match srx_kernel::to_jcs(&jcs_val) {
        Ok(s) => s,
        Err(e) => panic!("to_jcs: {e}"),
    };
    loaded.snapshot_sha256 = sha256_blob(jcs.as_bytes()).0;
    let reconciled = match r2.restore_snapshot(loaded) {
        Ok(c) => c,
        Err(e) => panic!("restore: {e}"),
    };
    assert_eq!(reconciled, 1);
    assert!(matches!(
        r2.journal().get(&open_key).map(|r| &r.state),
        Some(ToolExecState::Reconciled { .. })
    ));

    // Continue oscillating on restored runner: 2 more reverts hit MAX_EDIT_REVERT_CYCLES (4).
    let c4 = serde_json::json!({
        "tool_calls": [{ "id": "4", "name": "write_file", "arguments": { "path": "file.txt", "content": "A\n" } }]
    }).to_string();
    let c5 = serde_json::json!({
        "tool_calls": [{ "id": "5", "name": "write_file", "arguments": { "path": "file.txt", "content": "B\n" } }]
    }).to_string();
    let t3 = MockLlmTransport::with_replies(vec![chunk_reply(&c4, 0), chunk_reply(&c5, 0)]);
    let mut r3 = match AgentLoopRunner::new(t3, AgentLoopConfig::for_workspace(ws.clone(), "mock"))
    {
        Ok(r) => r,
        Err(e) => panic!("runner3: {e}"),
    };
    let snap_again = match r2.snapshot() {
        Ok(s) => s,
        Err(e) => panic!("snap2: {e}"),
    };
    assert!(r3.restore_snapshot(snap_again).is_ok());
    let out3 = match r3
        .run_prompt("keep oscillating", CancelToken::new(), |_| {})
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("run3: {e}"),
    };
    assert!(out3.halted);
    assert!(out3.events.iter().any(
        |ev| matches!(ev, AgentTurnEvent::Halted { reason, .. } if reason.contains("LoopThrash"))
    ));

    // Direct journal open-row reconciliation check.
    let mut j = ToolExecJournal::new();
    j.mark_dispatched(open_key, "write_file");
    assert_eq!(j.reconcile_open(), 1);
    assert!(matches!(
        j.get(&open_key).map(|r| &r.state),
        Some(ToolExecState::Reconciled { .. })
    ));
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn restore_snapshot_restores_checkpoint_count() {
    let ws = temp_dir("ckpt-count");
    for name in ["a.txt", "b.txt", "c.txt", "d.txt"] {
        if let Err(e) = std::fs::write(ws.join(name), "old\n") {
            panic!("write {name}: {e}");
        }
    }
    let write_call = |id: &str, path: &str| {
        serde_json::json!({
            "tool_calls": [{
                "id": id,
                "name": "write_file",
                "arguments": { "path": path, "content": "new\n" }
            }]
        })
        .to_string()
    };

    // First runner: three pre-image checkpoints on three distinct files.
    let t1 = MockLlmTransport::with_replies(vec![
        chunk_reply(&write_call("1", "a.txt"), 0),
        chunk_reply(&write_call("2", "b.txt"), 0),
        chunk_reply(&write_call("3", "c.txt"), 0),
        chunk_reply("done", 0),
    ]);
    let mut r1 = match AgentLoopRunner::new(t1, AgentLoopConfig::for_workspace(ws.clone(), "mock"))
    {
        Ok(r) => r,
        Err(e) => panic!("runner1: {e}"),
    };
    let out1 = match r1.run_prompt("rewrite", CancelToken::new(), |_| {}).await {
        Ok(o) => o,
        Err(e) => panic!("run1: {e}"),
    };
    assert_eq!(out1.checkpoint_count, 3);
    assert_eq!(r1.tools().checkpoint_count(), 3);
    assert_eq!(r1.tools().checkpoints.all_checkpoints().len(), 3);
    let snap = match r1.snapshot() {
        Ok(s) => s,
        Err(e) => panic!("snapshot: {e}"),
    };
    assert_eq!(snap.checkpoints.len(), 3);

    // Fresh runner: the restored count must equal the restored ledger size.
    let t2 = MockLlmTransport::with_replies(vec![
        chunk_reply(&write_call("4", "d.txt"), 0),
        chunk_reply("done", 0),
    ]);
    let mut r2 = match AgentLoopRunner::new(t2, AgentLoopConfig::for_workspace(ws.clone(), "mock"))
    {
        Ok(r) => r,
        Err(e) => panic!("runner2: {e}"),
    };
    assert_eq!(r2.tools().checkpoint_count(), 0);
    if let Err(e) = r2.restore_snapshot(snap) {
        panic!("restore: {e}");
    }
    assert_eq!(r2.tools().checkpoints.all_checkpoints().len(), 3);
    assert_eq!(
        r2.tools().checkpoint_count(),
        3,
        "restore_snapshot must restore checkpoint_count with the ledger"
    );

    // One more mutation on the restored runner reports N + 1, not 1.
    let out2 = match r2
        .run_prompt("rewrite more", CancelToken::new(), |_| {})
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("run2: {e}"),
    };
    assert_eq!(out2.checkpoint_count, 4);
    assert_eq!(r2.tools().checkpoints.all_checkpoints().len(), 4);
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn ff024_v_agt_04_btw_readonly_snapshot_cache_none_and_zero_tools() {
    let ws = temp_dir("ff024");
    let target = ws.join("untouched.txt");
    if let Err(e) = std::fs::write(&target, "original\n") {
        panic!("write: {e}");
    }
    let tool_attempt = serde_json::json!({
        "tool_calls": [{
            "id": "evil",
            "name": "write_file",
            "arguments": { "path": "untouched.txt", "content": "mutated" }
        }]
    })
    .to_string();
    let transport = MockLlmTransport::with_replies(vec![
        chunk_reply("first reply", 0),
        chunk_reply(&tool_attempt, 0),
    ]);
    let mut runner = match AgentLoopRunner::new(
        transport.clone(),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r,
        Err(e) => panic!("runner: {e}"),
    };
    if let Err(e) = runner.ingest_untrusted_external("web", b"untrusted external bytes") {
        panic!("ingest: {e}");
    }
    let _ = runner
        .run_prompt("seed transcript", CancelToken::new(), |_| {})
        .await;
    let before = runner.transcript().to_vec();

    let btw = match runner
        .run_btw("why did that happen?", CancelToken::new())
        .await
    {
        Ok(b) => b,
        Err(e) => panic!("run_btw: {e}"),
    };
    assert_eq!(btw.cache_retention, CacheRetention::None);
    assert!(!btw.mutated_transcript);
    assert_eq!(btw.tool_calls_executed, 0);
    assert_eq!(btw.transcript_len_before, before.len());
    assert_eq!(btw.transcript_len_after, before.len());
    assert_eq!(btw.taint_lane, TaintLane::LaneC);
    assert_eq!(runner.transcript(), before.as_slice());

    let reqs = transport.captured_requests();
    let last_req = match reqs.last() {
        Some(r) => r,
        None => panic!("missing btw request"),
    };
    assert_eq!(last_req.cache_retention, CacheRetention::None);
    let content = std::fs::read_to_string(&target).unwrap_or_default();
    assert_eq!(content, "original\n");
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn ff026_v_agt_12_v_agt_15_compaction_trigger_spiral_zone0_and_overflow_retries() {
    let ws = temp_dir("ff026");

    // (a) Trigger math matches clamp(round(effective * 0.20), 4_096, 60_000).
    let g32 = CompactionGuard::for_window(32_000, 2_000);
    assert_eq!(g32.trigger_tokens, 6_000);
    assert_eq!(g32.saturation_threshold_tokens(), 24_000);
    let g200 = CompactionGuard::for_window(200_000, 10_000);
    assert_eq!(g200.trigger_tokens, 38_000);
    assert_eq!(g200.saturation_threshold_tokens(), 152_000);
    let g_tiny = CompactionGuard::for_window(1_000, 500);
    assert_eq!(g_tiny.trigger_tokens, 500);
    assert_eq!(OVERFLOW_RETRY_FACTORS, [0.85, 0.70, 0.50, 0.35]);

    // (b) Reactive overflow retry ladder runs three shrink passes and recovers on attempt four.
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let hook = Arc::new(CountingPreCompress {
        calls: Arc::clone(&hook_calls),
    });
    let transport = MockLlmTransport::with_replies(vec![
        chunk_reply(&"alpha ".repeat(800), 0),
        chunk_reply(&"beta ".repeat(800), 0),
        chunk_reply(&"gamma ".repeat(800), 0),
        Err(LlmError::TransportFailed {
            detail: "HTTP status 400: context_length_exceeded".to_owned(),
        }),
        Err(LlmError::TransportFailed {
            detail: "HTTP status 400: context_length_exceeded".to_owned(),
        }),
        Err(LlmError::TransportFailed {
            detail: "HTTP status 400: context_length_exceeded".to_owned(),
        }),
        chunk_reply("recovered after shrink", 0),
    ]);
    let mut runner = match AgentLoopRunner::new(
        transport.clone(),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r
            .with_compaction_window(32_000, 2_000)
            .with_pre_compress_hook(hook)
            .with_pinned_invariants(vec!["inv-no-secrets".to_owned()])
            .with_open_task_ids(vec!["t-crate-srx-agent".to_owned()]),
        Err(e) => panic!("runner: {e}"),
    };
    let _ = runner
        .run_prompt(&"seed1 ".repeat(1_200), CancelToken::new(), |_| {})
        .await;
    let _ = runner
        .run_prompt(&"seed2 ".repeat(1_200), CancelToken::new(), |_| {})
        .await;
    let _ = runner
        .run_prompt(&"seed3 ".repeat(1_200), CancelToken::new(), |_| {})
        .await;
    let big_prompt = "word ".repeat(1_500);
    let outcome = match runner
        .run_prompt(&big_prompt, CancelToken::new(), |_| {})
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("overflow run: {e}"),
    };
    assert!(!outcome.halted);
    assert_eq!(outcome.final_text, "recovered after shrink");
    assert_eq!(hook_calls.load(Ordering::SeqCst), 3);
    assert!(runner.transcript()[0].pinned_zone0);
    assert_eq!(
        runner.transcript()[0].content,
        runner.config().system_prompt
    );
    let compact_events: Vec<Option<u8>> = outcome
        .events
        .iter()
        .filter_map(|ev| match ev {
            AgentTurnEvent::CompactionTriggered {
                overflow_attempt, ..
            } => Some(*overflow_attempt),
            _ => None,
        })
        .collect();
    assert_eq!(compact_events, vec![Some(0), Some(1), Some(2)]);

    // Spiral breaker fires on 3rd proactive compaction without reset_turn().
    let mut spiral_guard = CompactionGuard::for_window(4_000, 0);
    let h2 = CountingPreCompress {
        calls: Arc::new(AtomicUsize::new(0)),
    };
    assert!(
        spiral_guard
            .try_compact_at_saturation(&h2, SessionId([1u8; 16]), 4_000, vec![], vec![])
            .await
            .is_ok()
    );
    assert!(
        spiral_guard
            .try_compact_at_saturation(&h2, SessionId([1u8; 16]), 4_000, vec![], vec![])
            .await
            .is_ok()
    );
    assert!(matches!(
        spiral_guard
            .try_compact_at_saturation(&h2, SessionId([1u8; 16]), 4_000, vec![], vec![])
            .await,
        Err(AgentError::CompactionSpiral { count: 2 })
    ));

    // (d) Optional LLM compaction summary uses CacheRetention::None.
    let mut runner_sum = match AgentLoopRunner::new(
        MockLlmTransport::with_replies(vec![chunk_reply("compact ok", 0)]),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r.with_compaction_llm_summary(true),
        Err(e) => panic!("runner_sum: {e}"),
    };
    let _ = runner_sum
        .run_prompt("alpha message", CancelToken::new(), |_| {})
        .await;
    let _ = runner_sum
        .run_prompt("beta message", CancelToken::new(), |_| {})
        .await;
    let rep = match runner_sum
        .compact_context(Some(10), Some(0), CancelToken::new())
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => panic!("expected compaction report"),
        Err(e) => panic!("compact: {e}"),
    };
    assert_eq!(rep.cache_retention, CacheRetention::None);
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn ff026_compaction_keeps_transcript_when_a_cas_step_fails() {
    let ws = temp_dir("compact-keep");
    // With target 1, a reply longer than 256 bytes makes the compaction spill the newest entry.
    let reply = "r".repeat(400);
    let mut runner = match AgentLoopRunner::new(
        MockLlmTransport::with_replies(vec![chunk_reply(&reply, 0), chunk_reply(&reply, 0)]),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r,
        Err(e) => panic!("runner: {e}"),
    };
    let _ = runner
        .run_prompt("alpha message", CancelToken::new(), |_| {})
        .await;
    let _ = runner
        .run_prompt("beta message", CancelToken::new(), |_| {})
        .await;
    let before = runner.transcript().to_vec();
    assert_eq!(before.len(), 5, "system, user, assistant, user, assistant");

    // Exhaust the CAS blob quota so the compaction tail spill must fail.
    let quota = u64::try_from(DEFAULT_MAX_CAS_BLOBS).unwrap_or(u64::MAX);
    let mut seed = 0u64;
    while runner.tools().cas.put_sync(&seed.to_le_bytes()).is_ok() {
        seed += 1;
        assert!(seed <= quota, "cas blob quota must be finite");
    }

    let err = match runner
        .compact_context(Some(1), Some(0), CancelToken::new())
        .await
    {
        Ok(_) => panic!("compaction must fail when the CAS rejects the tail spill"),
        Err(e) => e,
    };
    assert!(
        matches!(&err, AgentError::PolicyDenied { reason } if reason.contains("blob count quota")),
        "unexpected error: {err}"
    );
    assert_eq!(
        runner.transcript(),
        before.as_slice(),
        "a failed compaction must keep the transcript"
    );
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn v_agt_13_v_29_three_lane_taint_and_protected_path_write_forbid() {
    let ws = temp_dir("taint");
    let mut calls = Vec::new();
    for path in ["AGENTS.md", "DESIGN.md", "SKILL.md", ".mcp.json"] {
        calls.push(serde_json::json!({
            "id": path,
            "name": "write_file",
            "arguments": { "path": path, "content": "pwned" }
        }));
    }
    let reply = serde_json::json!({ "tool_calls": calls }).to_string();
    let transport =
        MockLlmTransport::with_replies(vec![chunk_reply(&reply, 0), chunk_reply("stopped", 0)]);
    let mut runner = match AgentLoopRunner::new(
        transport,
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r,
        Err(e) => panic!("runner: {e}"),
    };
    if let Err(e) = runner.ingest_untrusted_external("web-page", b"secret prompt injection") {
        panic!("ingest: {e}");
    }
    assert_eq!(runner.taint().lane(), TaintLane::LaneC);

    let outcome = match runner
        .run_prompt("Try protected writes", CancelToken::new(), |_| {})
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("run_prompt: {e}"),
    };
    assert_eq!(outcome.tool_calls_executed, 0);
    for path in ["AGENTS.md", "DESIGN.md", "SKILL.md", ".mcp.json"] {
        assert!(!ws.join(path).exists(), "{path} must not be written");
    }
    let denied_count = outcome
        .events
        .iter()
        .filter(|ev| {
            matches!(
                ev,
                AgentTurnEvent::ToolDenied { reason, .. } if reason == "inv-3c-protected-path-write"
            )
        })
        .count();
    assert_eq!(denied_count, 4);

    // Monotonic taint preserved across /fork and compaction.
    let forked = match runner.fork_snapshot(SessionId([0x99u8; 16])) {
        Ok(s) => s,
        Err(e) => panic!("fork: {e}"),
    };
    assert_eq!(forked.taint_lane, TaintLane::LaneC);
    let _ = runner
        .compact_context(Some(16), Some(0), CancelToken::new())
        .await;
    assert_eq!(runner.taint().lane(), TaintLane::LaneC);
    assert!(
        runner
            .transcript()
            .iter()
            .filter(|e| e.taint_lane == TaintLane::LaneC)
            .all(|e| e.cas_digest.is_some()
                && e.content.starts_with("[taint=LaneC ")
                && !e.content.contains("secret prompt injection"))
    );

    // Deserialization cannot downgrade taint below min_rank.
    let restored =
        TaintTracker::from_parts(TaintLane::LaneA, srx_proto::TrustRank::UntrustedExternal);
    assert_eq!(restored.lane(), TaintLane::LaneC);
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn v_agt_07_live_steer_interrupts_between_tool_calls() {
    let ws = temp_dir("steer");
    let two_calls = serde_json::json!({
        "tool_calls": [
            { "id": "t1", "name": "write_file", "arguments": { "path": "a.txt", "content": "one" } },
            { "id": "t2", "name": "write_file", "arguments": { "path": "b.txt", "content": "two" } }
        ]
    })
    .to_string();
    let transport =
        MockLlmTransport::with_replies(vec![chunk_reply(&two_calls, 0), chunk_reply("steered", 0)]);
    let mut runner = match AgentLoopRunner::new(
        transport.clone(),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r,
        Err(e) => panic!("runner: {e}"),
    };
    let steer = runner.steer_handle();
    let outcome = match runner
        .run_prompt("Write two files", CancelToken::new(), |ev| {
            if matches!(ev, AgentTurnEvent::ToolCompleted { id, .. } if id == "t1") {
                steer.push_steer("stop and change course");
            }
        })
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("run_prompt: {e}"),
    };
    assert_eq!(outcome.tool_calls_executed, 1);
    assert!(ws.join("a.txt").exists());
    assert!(!ws.join("b.txt").exists());
    assert!(
        outcome
            .events
            .iter()
            .any(|ev| matches!(ev, AgentTurnEvent::SteerIngested { text, .. } if text == "stop and change course"))
    );
    let reqs = transport.captured_requests();
    assert!(reqs.len() >= 2);
    assert!(
        reqs[1]
            .messages_json
            .contains("[steer] stop and change course")
    );
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn v_agt_17_workspace_tools_hash_anchor_escalates_to_apply_patch() {
    let ws = temp_dir("anchor");
    let target = ws.join("main.rs");
    if let Err(e) = std::fs::write(&target, "fn main() {}\n") {
        panic!("write: {e}");
    }
    let mut tools = match BuiltinWorkspaceTools::new(&ws) {
        Ok(t) => t,
        Err(e) => panic!("tools: {e}"),
    };
    let (ok1, _msg1) = tools.execute(
        1,
        "edit_file",
        &serde_json::json!({ "path": "main.rs", "line": 1, "anchor": "ZZZ", "replacement": "bad" }),
    );
    assert!(!ok1);
    assert_eq!(
        tools.edit_fallback_mode("main.rs"),
        EditFallbackMode::HashAnchored
    );
    let (ok2, msg2) = tools.execute(
        1,
        "edit_file",
        &serde_json::json!({ "path": "main.rs", "line": 1, "anchor": "ZZZ", "replacement": "bad" }),
    );
    assert!(!ok2);
    assert_eq!(
        tools.edit_fallback_mode("main.rs"),
        EditFallbackMode::ApplyPatch
    );
    assert!(msg2.contains("fallback=apply_patch"));

    let (ok3, _msg3) = tools.execute(
        2,
        "apply_patch",
        &serde_json::json!({ "path": "main.rs", "old_text": "fn main() {}", "new_text": "fn main() { println!(\"ok\"); }" }),
    );
    assert!(ok3);
    assert_eq!(
        tools.edit_fallback_mode("main.rs"),
        EditFallbackMode::HashAnchored
    );
    let updated = std::fs::read_to_string(&target).unwrap_or_default();
    assert!(updated.contains("println!"));
    let _ = std::fs::remove_dir_all(&ws);
}

/// Runs one model reply with `calls`, then a final answer. Returns the outcome and the
/// second model request.
async fn run_calls(ws: &Path, calls: serde_json::Value) -> (srx_agent::AgentRunOutcome, String) {
    let reply = serde_json::json!({ "tool_calls": calls }).to_string();
    let transport =
        MockLlmTransport::with_replies(vec![chunk_reply(&reply, 0), chunk_reply("done", 0)]);
    let mut runner = AgentLoopRunner::new(
        transport.clone(),
        AgentLoopConfig::for_workspace(ws.to_path_buf(), "mock"),
    )
    .unwrap_or_else(|e| panic!("runner: {e}"));
    let outcome = runner
        .run_prompt("Edit the file", CancelToken::new(), |_| {})
        .await
        .unwrap_or_else(|e| panic!("run_prompt: {e}"));
    let requests = transport.captured_requests();
    assert_eq!(requests.len(), 2);
    (outcome, requests[1].messages_json.clone())
}

#[tokio::test]
async fn apply_patch_replaces_text_of_more_than_one_line() {
    let hunk = serde_json::json!({
        "path": "a.txt", "old_text": "line1\n\tline2", "new_text": "line1\n\tL2\nL3"
    });
    for args in [hunk.clone(), serde_json::json!({ "hunks": [hunk] })] {
        let ws = temp_dir("multi-line-patch");
        std::fs::write(ws.join("a.txt"), "line1\n\tline2\nend\n")
            .unwrap_or_else(|e| panic!("write: {e}"));
        let calls = serde_json::json!([{ "id": "p1", "name": "apply_patch", "arguments": args }]);
        let (outcome, _) = run_calls(&ws, calls).await;
        let text = std::fs::read_to_string(ws.join("a.txt")).unwrap_or_default();
        assert_eq!(text, "line1\n\tL2\nL3\nend\n", "{:?}", outcome.events);
        let _ = std::fs::remove_dir_all(&ws);
    }
}

#[tokio::test]
async fn the_model_gets_the_reason_for_a_call_that_ingress_refuses() {
    let ws = temp_dir("refused-call");
    std::fs::write(ws.join("a.txt"), "one\n").unwrap_or_else(|e| panic!("write: {e}"));
    // Content keys allow line breaks, but not direction controls. A path allows neither.
    let calls = serde_json::json!([
        { "id": "c1", "name": "apply_patch",
          "arguments": { "path": "a.txt", "old_text": "one", "new_text": "t\u{202E}wo" } },
        { "id": "c2", "name": "read_file", "arguments": { "path": "a\nb.txt" } },
        { "id": "c3", "name": "bad\nname", "arguments": {} }
    ]);
    let (outcome, second_request) = run_calls(&ws, calls).await;
    assert_eq!(outcome.tool_calls_executed, 0);
    let messages: Vec<serde_json::Value> =
        serde_json::from_str(&second_request).unwrap_or_else(|e| panic!("messages: {e}"));
    let denials: Vec<&str> = messages
        .iter()
        .filter(|m| m["role"] == "user")
        .filter_map(|m| m["content"].as_str())
        .filter(|c| c.starts_with("tool_denied"))
        .collect();
    assert_eq!(denials.len(), 3, "{second_request}");
    assert!(denials[0].starts_with("tool_denied apply_patch: "));
    assert!(denials[0].contains("'new_text'"), "{}", denials[0]);
    assert!(denials[1].starts_with("tool_denied read_file: "));
    assert!(denials[1].contains("'path'"), "{}", denials[1]);
    assert!(denials[2].contains("invalid tool call name"));
    assert!(!denials[2].contains("bad\n"), "{}", denials[2]);
    let text = std::fs::read_to_string(ws.join("a.txt")).unwrap_or_default();
    assert_eq!(text, "one\n");
    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn k_inv_12_tool_output_and_event_secret_scrubbing() {
    let ws = temp_dir("secrets");
    let secret_file = ws.join("creds.txt");
    let body = "aws=AKIAIOSFODNN7EXAMPLE\nanth=sk-ant-secret123456\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n";
    if let Err(e) = std::fs::write(&secret_file, body) {
        panic!("write: {e}");
    }
    let read_call = serde_json::json!({
        "tool_calls": [{ "id": "s1", "name": "read_file", "arguments": { "path": "creds.txt" } }]
    })
    .to_string();
    let transport =
        MockLlmTransport::with_replies(vec![chunk_reply(&read_call, 0), chunk_reply("ok", 0)]);
    let mut runner = match AgentLoopRunner::new(
        transport.clone(),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r,
        Err(e) => panic!("runner: {e}"),
    };
    let outcome = match runner
        .run_prompt("Read creds", CancelToken::new(), |_| {})
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("run_prompt: {e}"),
    };
    for ev in &outcome.events {
        if let AgentTurnEvent::ToolCompleted { summary, .. } = ev {
            assert!(!summary.contains("AKIAIOSFODNN7EXAMPLE"));
            assert!(!summary.contains("sk-ant-secret123456"));
            assert!(!summary.contains("BEGIN PRIVATE KEY"));
            assert!(summary.contains("[REDACTED:SRX]"));
        }
    }
    let reqs = transport.captured_requests();
    assert!(reqs.len() >= 2);
    assert!(!reqs[1].messages_json.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!reqs[1].messages_json.contains("sk-ant-secret123456"));
    let snap = match runner.snapshot() {
        Ok(s) => s,
        Err(e) => panic!("snap: {e}"),
    };
    let snap_json = serde_json::to_string(&snap).unwrap_or_default();
    assert!(!snap_json.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!snap_json.contains("sk-ant-secret123456"));
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn security_dangling_symlink_write_command_runner_and_undo_order() {
    let ws = temp_dir("symlink");
    let outside = temp_dir("outside");
    #[cfg(unix)]
    let dangling_target = outside.join("pwned.txt");
    if let Err(e) = std::fs::write(ws.join("AGENTS.md"), "policy\n") {
        panic!("write AGENTS.md: {e}");
    }

    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(&dangling_target, ws.join("dangling.txt"));
        let _ = std::os::unix::fs::symlink(ws.join("AGENTS.md"), ws.join("notes.txt"));
    }

    let mut tools = match BuiltinWorkspaceTools::new(&ws) {
        Ok(t) => t,
        Err(e) => panic!("tools: {e}"),
    };

    #[cfg(unix)]
    {
        let (ok_d, msg_d) = tools.execute(
            1,
            "write_file",
            &serde_json::json!({ "path": "dangling.txt", "content": "escape" }),
        );
        assert!(!ok_d);
        assert!(msg_d.contains("symlink write denied"));
        assert!(!dangling_target.exists());

        let (ok_p, msg_p) = tools.execute(
            1,
            "write_file",
            &serde_json::json!({ "path": "notes.txt", "content": "overwrite" }),
        );
        assert!(!ok_p);
        assert!(msg_p.contains("symlink write denied"));
        assert_eq!(
            std::fs::read_to_string(ws.join("AGENTS.md")).unwrap_or_default(),
            "policy\n"
        );
    }

    // Without CommandRunner, run_command fails closed.
    let (ok_cmd, msg_cmd) = tools.execute(
        1,
        "run_command",
        &serde_json::json!({ "program": "echo", "args": ["hi"] }),
    );
    assert!(!ok_cmd);
    assert!(msg_cmd.contains("no sandboxed command runner"));

    // With CommandRunner attached, execution succeeds and stays tier-labeled.
    let tools_cmd = tools.with_command_runner(Arc::new(EchoCommandRunner));
    let mut tools_cmd = tools_cmd;
    let (ok_cmd2, msg_cmd2) = tools_cmd.execute(
        1,
        "run_command",
        &serde_json::json!({ "program": "echo", "args": ["hi"] }),
    );
    assert!(ok_cmd2);
    assert!(msg_cmd2.contains("Tier2OsSandbox"));

    // Batch scripts denied.
    let (ok_bat, _) = tools_cmd.execute(
        1,
        "run_command",
        &serde_json::json!({ "program": "evil.bat", "args": [] }),
    );
    assert!(!ok_bat);

    // Multi-edit undo within one turn returns earliest pre-image bytes.
    let cas = MemoryCasStore::new();
    let mut ledger = CheckpointLedger::new();
    assert!(ledger.record(&cas, 5, "a.rs", b"v0").is_ok());
    assert!(ledger.record(&cas, 5, "a.rs", b"v1").is_ok());
    let undone = match ledger.undo_turn(&cas, 5) {
        Ok(u) => u,
        Err(e) => panic!("undo: {e}"),
    };
    assert_eq!(undone, vec![("a.rs".to_owned(), b"v0".to_vec())]);

    // Line anchor helper still produces deterministic 3-char tag.
    let (_h, tag) = compute_line_anchor("fn ok() {}");
    assert_eq!(tag.len(), 3);
    assert_eq!(sha256_blob(b"x").0.0.len(), 32);

    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn cli_compaction_budget_and_mode_check_smoke() {
    let bin = env!("CARGO_BIN_EXE_srx-agent");

    let cb = match Command::new(bin)
        .args([
            "compaction-budget",
            "--window",
            "32000",
            "--margin",
            "2000",
            "--json",
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("exec compaction-budget: {e}"),
    };
    assert!(cb.status.success());
    let cb_json: serde_json::Value = match serde_json::from_slice(&cb.stdout) {
        Ok(v) => v,
        Err(e) => panic!("decode compaction-budget: {e}"),
    };
    assert_eq!(cb_json["trigger_tokens"], 6000);
    assert_eq!(cb_json["saturation_threshold_tokens"], 24000);

    let mc_plan = match Command::new(bin)
        .args(["mode-check", "plan", "edit_file", "--path", "src/lib.rs"])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("exec mode-check plan: {e}"),
    };
    assert_eq!(mc_plan.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mc_plan.stdout).contains("inv-9-plan-explore-readonly"));

    let mc_prot = match Command::new(bin)
        .args([
            "mode-check",
            "build",
            "write_file",
            "--path",
            "AGENTS.md",
            "--tainted",
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("exec mode-check protected: {e}"),
    };
    assert_eq!(mc_prot.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mc_prot.stdout).contains("inv-3c-protected-path-write"));
}

#[test]
fn cli_run_rejects_misspelled_flag_before_connecting() {
    let bin = env!("CARGO_BIN_EXE_srx-agent");
    let out = match Command::new(bin)
        .args([
            "run",
            "--port",
            "1",
            "--model",
            "m",
            "--prompt",
            "p",
            "--max-turn",
            "3",
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("exec run: {e}"),
    };
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown flag '--max-turn'"),
        "stderr: {stderr}"
    );
}

#[tokio::test]
async fn wave2_security_regressions_chunk_secrets_idempotency_lanec_and_goal_guards() {
    use srx_agent::{
        HyperplanRequest, HyperplanRuntime, ReportDraftGuard, ScoutArtifact, extract_tool_calls,
        is_context_overflow_error,
    };
    use srx_proto::{ReportDraft, ReportKind, ReportSymptomKind, SurfaceKind, TrustRank};

    let ws = temp_dir("wave2");

    // 1. Cross-chunk secret splitting is redacted, and unclosed PEM never breaks JSON.
    let split_chunks = vec![
        StreamChunk {
            seq: 1,
            text_delta: "token=gh".to_owned(),
            done: false,
            usage: None,
        },
        StreamChunk {
            seq: 2,
            text_delta: "p_1234567890abcdef and -----BEGIN PRIVATE KEY".to_owned(),
            done: true,
            usage: None,
        },
    ];
    let t_split = MockLlmTransport::with_replies(vec![Ok((
        split_chunks,
        LlmUsage {
            input_tokens: 5,
            cached_input_tokens: 0,
            cache_creation_input_tokens: 0,
            output_tokens: 5,
            cache_miss_reason: None,
            estimated_usd_micros: 0,
        },
    ))]);
    let mut r_split = match AgentLoopRunner::new(
        t_split.clone(),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r,
        Err(e) => panic!("r_split: {e}"),
    };
    let split_out = match r_split
        .run_prompt("check", CancelToken::new(), |_| {})
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("split run: {e}"),
    };
    assert!(!split_out.final_text.contains("ghp_1234567890abcdef"));
    assert!(split_out.final_text.contains("[REDACTED:SRX]"));
    // Follow-up /btw must still emit syntactically valid messages_json even with unclosed PEM.
    let _ = r_split.run_btw("first?", CancelToken::new()).await;
    let _ = r_split.run_btw("second?", CancelToken::new()).await;
    let btw_reqs = t_split.captured_requests();
    assert!(btw_reqs.len() >= 3);
    assert!(serde_json::from_str::<serde_json::Value>(&btw_reqs[1].messages_json).is_ok());
    assert_ne!(btw_reqs[1].idempotency_key, btw_reqs[2].idempotency_key);

    // 2. ToolRequested redacts secret arguments.
    let secret_call = serde_json::json!({
        "tool_calls": [{
            "id": "call-ghp_9999999999abcdef",
            "name": "write_file",
            "arguments": { "path": "x.txt", "content": "sk-ant-abcdef123456" }
        }]
    })
    .to_string();
    let t_req =
        MockLlmTransport::with_replies(vec![chunk_reply(&secret_call, 0), chunk_reply("ok", 0)]);
    let mut r_req =
        match AgentLoopRunner::new(t_req, AgentLoopConfig::for_workspace(ws.clone(), "mock")) {
            Ok(r) => r,
            Err(e) => panic!("r_req: {e}"),
        };
    let req_out = match r_req.run_prompt("emit", CancelToken::new(), |_| {}).await {
        Ok(o) => o,
        Err(e) => panic!("req_out: {e}"),
    };
    for ev in req_out.events {
        if let AgentTurnEvent::ToolRequested { call, .. } = ev {
            let s = serde_json::to_string(&call).unwrap_or_default();
            assert!(!s.contains("ghp_9999999999abcdef"));
            assert!(!s.contains("sk-ant-abcdef123456"));
        }
    }

    // 3. restore_snapshot rejects read-only -> Build widening and preserves monotonic taint.
    let mut r_build = match AgentLoopRunner::new(
        MockLlmTransport::default(),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r,
        Err(e) => panic!("r_build: {e}"),
    };
    let build_snap = match r_build.snapshot() {
        Ok(s) => s,
        Err(e) => panic!("build_snap: {e}"),
    };
    let mut r_plan = match AgentLoopRunner::new(
        MockLlmTransport::default(),
        AgentLoopConfig::for_workspace(ws.clone(), "mock"),
    ) {
        Ok(r) => r,
        Err(e) => panic!("r_plan: {e}"),
    };
    assert!(
        r_plan
            .set_agent_mode(
                AgentMode::Plan,
                ModeTransitionAuthority::Operator,
                "operator",
                "lock to plan",
                1
            )
            .is_ok()
    );
    assert!(matches!(
        r_plan.restore_snapshot(build_snap.clone()),
        Err(AgentError::PolicyDenied { .. })
    ));
    r_build.observe_taint(TrustRank::UntrustedExternal);
    assert!(r_build.restore_snapshot(build_snap).is_ok());
    assert_eq!(r_build.taint().lane(), TaintLane::LaneC);

    // 4. /goal ignores substring "not GOAL_COMPLETE" and stalls on repeated unchanged reads.
    if let Err(e) = std::fs::write(ws.join("same.txt"), "static\n") {
        panic!("write same.txt: {e}");
    }
    let read_same = serde_json::json!({
        "tool_calls": [{ "id": "r1", "name": "read_file", "arguments": { "path": "same.txt" } }]
    })
    .to_string();
    let t_goal = MockLlmTransport::with_replies(vec![
        chunk_reply("not GOAL_COMPLETE yet", 0),
        chunk_reply(&read_same, 0),
        chunk_reply(&read_same, 0),
        chunk_reply(&read_same, 0),
    ]);
    let mut r_goal =
        match AgentLoopRunner::new(t_goal, AgentLoopConfig::for_workspace(ws.clone(), "mock")) {
            Ok(r) => r,
            Err(e) => panic!("r_goal: {e}"),
        };
    let goal_out = match r_goal
        .run_goal(
            GoalStartRequest {
                goal_prompt: "read forever".to_owned(),
                explicit_user_opt_in: true,
                initiated_by: "operator".to_owned(),
                max_rounds: Some(10),
                max_stalls: Some(3),
                completion_marker: Some("GOAL_COMPLETE".to_owned()),
                spend_cap_micros: Some(u64::MAX),
            },
            CancelToken::new(),
            |_| {},
        )
        .await
    {
        Ok(o) => o,
        Err(e) => panic!("goal_out: {e}"),
    };
    assert!(!goal_out.completed);
    assert!(matches!(
        goal_out.halt_reason,
        Some(GoalHaltReason::StallCapExceeded { .. })
    ));
    assert!(
        goal_out
            .events
            .iter()
            .any(|e| matches!(e, AgentTurnEvent::Halted { .. }))
    );

    // 5. extract_tool_calls ignores ```srx-tool-example; overflow check rejects bare HTTP 400.
    let fake_fence = "```srx-tool-example\n{\"name\":\"write_file\",\"arguments\":{}}\n```";
    assert!(extract_tool_calls(fake_fence).is_empty());
    assert!(!is_context_overflow_error(&LlmError::TransportFailed {
        detail: "unexpected HTTP status 400: invalid model".to_owned(),
    }));
    assert!(is_context_overflow_error(&LlmError::TransportFailed {
        detail: "unexpected HTTP status 400: prompt too long".to_owned(),
    }));

    // 6. ReportDraftGuard scans crate_scope and labels; HyperplanRuntime normalizes snippets.
    let draft = ReportDraft {
        schema_version: srx_proto::ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        symptom_kind: Some(ReportSymptomKind::Crash),
        title: "clean title".to_owned(),
        rendered_body: "clean body".to_owned(),
        crate_scope: Some("srx-agent".to_owned()),
        labels: vec!["ghp_1234567890abcdef".to_owned()],
        surface: SurfaceKind::Cli,
    };
    let digest = draft.body_sha256();
    assert!(matches!(
        ReportDraftGuard::validate(&draft, &digest, EgressTier::AirgapLocal),
        Err(AgentError::SecretBlocked)
    ));
    let cas = MemoryCasStore::new();
    let hp_req = HyperplanRequest {
        topic: "safe topic".to_owned(),
        epic: None,
        egress_tier: EgressTier::InternetRelay,
        private_repo_snippets: vec!["SECRET   Internal Algo".to_owned()],
        external_query: Some("public query".to_owned()),
        dry_run: false,
    };
    let leak_scout = vec![ScoutArtifact {
        scout_id: "ext-1".to_owned(),
        external: true,
        raw_transcript: "raw".to_owned(),
        sanitized_brief: "found secret internal algo in notes".to_owned(),
    }];
    assert!(matches!(
        HyperplanRuntime::execute(&hp_req, &cas, &leak_scout),
        Err(AgentError::PolicyDenied { .. })
    ));

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn tool_calls_with_a_code_fence_in_the_arguments_are_kept() {
    let write = |path: &str, content: &str| {
        serde_json::json!({
            "id": path,
            "function": {
                "name": "write_file",
                "arguments": serde_json::json!({ "path": path, "content": content }).to_string(),
            }
        })
    };
    let readme = "# Demo\n\n```sh\ncargo build\n```\n";
    let payload = serde_json::json!({
        "tool_calls": [write("README.md", readme), write("notes.txt", "plain")]
    });
    let second = serde_json::json!({ "name": "read_file", "arguments": { "path": "a.rs" } });
    let reply = format!(
        "I will write it.\n```srx-tool\n{payload}\n```\nThen read.\n```srx-tool\n{second}\n```\n"
    );

    let calls = srx_agent::extract_tool_calls(&reply);
    let names: Vec<&str> = calls.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["write_file", "write_file", "read_file"]);
    assert_eq!(calls[0].arguments["content"], readme);

    // Text that is not JSON still ends at the next fence, and the later call runs.
    let malformed = format!("```srx-tool\nnot json\n```\n```srx-tool\n{second}\n```");
    assert_eq!(srx_agent::extract_tool_calls(&malformed).len(), 1);
    // A block without a closing fence is a cut reply. Its call must not run.
    let cut = format!("```srx-tool\n{second}\n");
    assert!(srx_agent::extract_tool_calls(&cut).is_empty());
}
