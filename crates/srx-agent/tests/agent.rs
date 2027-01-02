use async_trait::async_trait;
use proptest::prelude::*;
use srx_agent::{
    AgentError, BrowserSnapshotRef, BtwRunner, ByoExecutionTier, CacheRetention, CasStore,
    CheckpointLedger, CompactionGuard, CrossAgentDiscovery, EditFallbackMode, FencedSessionPivot,
    ForgeKind, ForgeOriginPolicy, GoalLoopGuard, HashAnchoredEdit, InboxMode, InstructionPayload,
    LoopThrashGuard, MemoryCasStore, OSC7501_FALLBACK_WINDOW_MS, PivotSource, PreCompressHook,
    PreCompressSnapshot, PromptAssembler, PromptBudget, ReportDraftGuard, ReportRoute,
    RuleApplyMode, RuleLoader, SessionInbox, SkillStub, TaintLane, TaintTracker, ToolExecJournal,
    ToolExecState, apply_hash_anchored_edit, compute_line_anchor, sha256_blob,
};
use srx_proto::{
    ActionRisk, ContentDigest, EgressTier, IdempotencyKey, ProtoVersion, ReportDraft, ReportKind,
    ReportSymptomKind, SessionId, SurfaceKind, TrustRank,
};

struct TestPreCompress;

#[async_trait]
impl PreCompressHook for TestPreCompress {
    async fn snapshot_before_compress(
        &self,
        session_id: SessionId,
        invariants: Vec<String>,
        open_task_ids: Vec<String>,
    ) -> Result<PreCompressSnapshot, AgentError> {
        Ok(PreCompressSnapshot {
            session_id,
            snapshot_digest: ContentDigest([5u8; 32]),
            invariants,
            open_task_ids,
            captured_ns: 42,
        })
    }
}

proptest! {
    #[test]
    fn v_agt_02_cas_round_trip(bytes in proptest::collection::vec(any::<u8>(), 1024..8192)) {
        let cas = MemoryCasStore::new();
        let digest = cas.put_sync(&bytes).unwrap_or_else(|e| panic!("put: {e}"));
        let full = cas.read_span_sync(digest, 0, bytes.len() as u32).unwrap_or_else(|e| panic!("read: {e}"));
        prop_assert_eq!(full, bytes);
    }
}

#[tokio::test]
async fn v_agt_01_06_14_prompt_budget_dedup_and_frozen_tools() {
    let mut assembler = PromptAssembler::new();
    let skills: Vec<SkillStub> = (0..12)
        .map(|i| SkillStub {
            name: format!("skill-{i}"),
            summary: "Short helper summary.".to_owned(),
            manual_only: false,
        })
        .chain([SkillStub::manual("hyperplan", "Manual door excluded.")])
        .collect();
    let p1 = assembler
        .assemble(
            PromptBudget::Minimal,
            "You are Sharbh.",
            &skills,
            "Keep changes minimal.",
        )
        .unwrap_or_else(|e| panic!("assemble 1: {e}"));
    assert!(p1.estimated_tokens < 1_000);
    assert!(p1.inline_skills.len() <= 8);
    assert_eq!(p1.overflow_skill_count, 4);
    assert!(!p1.inline_skills.iter().any(|s| s.manual_only));
    assert!(matches!(p1.instruction, InstructionPayload::Full { .. }));

    let p2 = assembler
        .assemble(
            PromptBudget::Minimal,
            "You are Sharbh.",
            &skills,
            "Keep changes minimal.",
        )
        .unwrap_or_else(|e| panic!("assemble 2: {e}"));
    assert!(matches!(
        p2.instruction,
        InstructionPayload::DigestRef { .. }
    ));
    assert_eq!(p1.frozen_tools, p2.frozen_tools);
}

#[test]
fn v_agt_03_17_hash_anchored_edit_and_escalation() {
    let src = "fn main() {\n    let x = 1;\n}\n";
    let (hash, tag) = compute_line_anchor("    let x = 1;");
    let ok_edit = HashAnchoredEdit {
        file_id: "main.rs".to_owned(),
        start_line: 2,
        end_line: 2,
        expected_line_hash: hash,
        expected_tag: tag,
        replacement: "    let x = 2;".to_owned(),
    };
    let out = apply_hash_anchored_edit(src, &ok_edit, 0)
        .unwrap_or_else(|_| panic!("expected valid edit"));
    assert!(out.updated_content.contains("let x = 2;"));
    assert_eq!(out.fallback_mode, EditFallbackMode::HashAnchored);

    let stale = HashAnchoredEdit {
        expected_line_hash: [0u8; 8],
        expected_tag: *b"000",
        ..ok_edit
    };
    let (err, mode, fresh) = apply_hash_anchored_edit(src, &stale, 1)
        .err()
        .unwrap_or_else(|| panic!("expected stale anchor error"));
    assert!(matches!(err, AgentError::StaleAnchor { line: 2 }));
    assert_eq!(mode, EditFallbackMode::ApplyPatch);
    assert_eq!(fresh.len(), 3);
}

#[test]
fn v_agt_04_05_10_13_19_btw_taint_rules_and_discovery() {
    let (resp, len_after) = BtwRunner::run("why did this fail?", 12);
    assert_eq!(resp.cache_retention, CacheRetention::None);
    assert!(!resp.mutated_transcript);
    assert_eq!(len_after, 12);

    let mut taint = TaintTracker::new();
    taint.observe(TrustRank::UntrustedExternal);
    let forked = taint.fork();
    assert_eq!(forked.lane(), TaintLane::LaneC);
    assert!(forked.lane_c_stub_only());
    assert!(matches!(
        forked.allow_escalation(ActionRisk::DestructiveOrPrivilege),
        Err(AgentError::PolicyDenied { .. })
    ));

    let default_disc = CrossAgentDiscovery::default();
    assert!(!default_disc.enabled);
    assert!(matches!(
        default_disc.load_profile(".cursor/agents", "rogue", 3),
        Err(AgentError::PolicyDenied { .. })
    ));
    let enabled_disc = CrossAgentDiscovery { enabled: true };
    assert!(matches!(
        enabled_disc.load_profile(".cursor/agents", "rogue", 3),
        Err(AgentError::PolicyDenied { .. })
    ));
    let safe_prof = enabled_disc
        .load_profile(".cursor/agents", "helper", 2)
        .unwrap_or_else(|e| panic!("load safe profile: {e}"));
    assert_eq!(safe_prof.trust_rank, TrustRank::UntrustedExternal);

    let fe_rule = RuleLoader::from_committed_head(
        ".srx/rules/ui.md",
        RuleApplyMode::GlobMatch {
            globs: vec!["apps/web/**".to_owned()],
        },
        "Use CSS vars.",
    );
    assert_eq!(fe_rule.trust_rank, TrustRank::RepoUnverified);
    assert!(RuleLoader::matches_path(&fe_rule, "apps/web/app.ts"));
    assert!(!RuleLoader::matches_path(
        &fe_rule,
        "crates/srx-agent/src/lib.rs"
    ));
}

#[tokio::test]
async fn v_agt_07_09_12_15_16_20_22_23_25_27_runtime_guards() {
    let mut guard = CompactionGuard::for_window(200_000, 10_000);
    assert_eq!(guard.trigger_tokens, 38_000);
    let snap = guard
        .try_compact(
            &TestPreCompress,
            SessionId([1u8; 16]),
            40_000,
            vec!["no-secrets".to_owned()],
            vec!["t1".to_owned()],
        )
        .await
        .unwrap_or_else(|e| panic!("compact 1: {e}"));
    assert!(snap.is_some());
    let _ = guard
        .try_compact(
            &TestPreCompress,
            SessionId([1u8; 16]),
            40_000,
            vec![],
            vec![],
        )
        .await
        .unwrap_or_else(|e| panic!("compact 2: {e}"));
    assert!(matches!(
        guard
            .try_compact(
                &TestPreCompress,
                SessionId([1u8; 16]),
                40_000,
                vec![],
                vec![]
            )
            .await,
        Err(AgentError::CompactionSpiral { .. })
    ));
    let small = CompactionGuard::for_window(32_000, 2_000);
    assert_eq!(small.trigger_tokens, 6_000);
    assert_eq!(BrowserSnapshotRef::DEFAULT_INLINE_TOKEN_CAP, 1500);

    let mut inbox = SessionInbox::new();
    inbox.push(InboxMode::Queue, "later");
    inbox.push(InboxMode::Steer, "now");
    assert!(inbox.has_pending_steer());
    assert_eq!(inbox.pop_next().map(|m| m.text), Some("now".to_owned()));

    let mut journal = ToolExecJournal::new();
    let key = IdempotencyKey([7u8; 16]);
    journal.mark_dispatched(key, "write_file");
    assert_eq!(journal.reconcile_open(), 1);
    assert!(matches!(
        journal.get(&key).map(|r| &r.state),
        Some(ToolExecState::Reconciled { .. })
    ));

    let mut goal = GoalLoopGuard::default();
    assert!(goal.record_round(false).is_ok());
    assert!(goal.record_round(false).is_ok());
    assert!(matches!(
        goal.record_round(false),
        Err(AgentError::GoalHalted { .. })
    ));

    let mut thrash = LoopThrashGuard::new();
    let err_hash = sha256_blob(b"compile error").0.0;
    assert!(thrash.record_error(err_hash).is_ok());
    assert!(thrash.record_error(err_hash).is_ok());
    assert!(matches!(
        thrash.record_error(err_hash),
        Err(AgentError::LoopThrash { .. })
    ));

    let cas = MemoryCasStore::new();
    assert!(cas.put(b"hello").await.is_ok());
    let mut ledger = CheckpointLedger::new();
    ledger
        .record(&cas, 1, "a.rs", b"old bytes")
        .unwrap_or_else(|e| panic!("record cp: {e}"));
    let restored = ledger
        .undo_turn(&cas, 1)
        .unwrap_or_else(|e| panic!("undo cp: {e}"));
    assert_eq!(restored, vec![("a.rs".to_owned(), b"old bytes".to_vec())]);

    let pivot = FencedSessionPivot {
        provider_session_id: "sess-1".to_owned(),
        tier: ByoExecutionTier::ByoProxyInjected,
        source: PivotSource::Osc7501Fallback,
        idle_fence_confirmed: true,
        elapsed_since_output_ms: OSC7501_FALLBACK_WINDOW_MS - 1,
    };
    assert!(!pivot.can_pivot());
    let pivot_ready = FencedSessionPivot {
        elapsed_since_output_ms: OSC7501_FALLBACK_WINDOW_MS,
        ..pivot
    };
    assert!(pivot_ready.can_pivot());
    assert_eq!(
        pivot_ready.authorize_transition(0, 0, false, srx_agent::FencedPivotDirection::ToPtyResume),
        Ok(1)
    );
    assert_eq!(
        pivot_ready.authorize_transition(0, 1, true, srx_agent::FencedPivotDirection::ToChatUi),
        Err(srx_agent::FencedPivotError::FenceTokenMismatch {
            expected: 0,
            actual: 1
        })
    );
    assert_eq!(
        pivot_ready.authorize_transition(1, 1, true, srx_agent::FencedPivotDirection::ToPtyResume),
        Err(srx_agent::FencedPivotError::AlreadyInTargetMode)
    );
    assert_eq!(
        pivot_ready.authorize_transition(1, 1, true, srx_agent::FencedPivotDirection::ToChatUi),
        Ok(2)
    );

    let forge = ForgeOriginPolicy {
        kind: ForgeKind::Gitea,
        pinned_origin: "https://git.internal".to_owned(),
        api_version: "7.1".to_owned(),
    };
    assert!(forge.check_redirect("https://git.internal/api/v1").is_ok());
    assert!(matches!(
        forge.check_redirect("https://evil.example/steal"),
        Err(AgentError::OriginMismatch { .. })
    ));
    assert_eq!(
        ForgeOriginPolicy::azure_fallback_version("7.1"),
        Some("6.1")
    );
    assert_eq!(
        ForgeOriginPolicy::azure_fallback_version("6.1"),
        Some("5.1")
    );

    let clean_draft = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::Cli,
        symptom_kind: Some(ReportSymptomKind::Crash),
        title: "Crash on empty input".to_owned(),
        rendered_body: "Steps: run srx with empty input.".to_owned(),
        crate_scope: Some("srx".to_owned()),
        labels: vec!["bug".to_owned()],
    };
    let digest = clean_draft.body_sha256();
    assert!(matches!(
        ReportDraftGuard::validate(&clean_draft, &digest, EgressTier::AirgapLocal),
        Ok(ReportRoute::OfflineBundle { .. })
    ));
    let secret_draft = ReportDraft {
        rendered_body: "leak ghp_1234567890abcdef".to_owned(),
        ..clean_draft
    };
    let s_digest = secret_draft.body_sha256();
    assert!(matches!(
        ReportDraftGuard::validate(&secret_draft, &s_digest, EgressTier::AirgapLocal),
        Err(AgentError::SecretBlocked)
    ));
}

#[test]
fn hardening_origin_glob_prompt_discovery_and_edit_delete() {
    let forge = ForgeOriginPolicy {
        kind: ForgeKind::GitHub,
        pinned_origin: "https://git.internal".to_owned(),
        api_version: "7.1".to_owned(),
    };
    assert!(forge.check_redirect("https://GIT.INTERNAL:443/api").is_ok());
    for bad_url in [
        "https://git.internal.evil.com/x",
        "https://git.internal@evil.com/x",
        "https://git.internal:8443/x",
        r"https://git.internal\@evil.com/x",
        "https://git.internal/x\n",
    ] {
        assert!(
            matches!(
                forge.check_redirect(bad_url),
                Err(AgentError::OriginMismatch { .. })
            ),
            "expected origin mismatch for {bad_url}"
        );
    }

    let mut assembler = PromptAssembler::new();
    let big_instr = "word ".repeat(1_200);
    assert!(matches!(
        assembler.assemble(PromptBudget::Minimal, "sys", &[], &big_instr),
        Err(AgentError::PromptBudgetExceeded { .. })
    ));
    let retry = assembler
        .assemble(PromptBudget::Full, "sys", &[], &big_instr)
        .unwrap_or_else(|e| panic!("full assemble: {e}"));
    assert!(matches!(retry.instruction, InstructionPayload::Full { .. }));

    let rule = RuleLoader::from_committed_head(
        ".srx/rules/ui.md",
        RuleApplyMode::GlobMatch {
            globs: vec!["apps/web/**".to_owned()],
        },
        "ui",
    );
    assert!(!RuleLoader::matches_path(&rule, "apps/web-evil/app.ts"));
    assert!(RuleLoader::matches_path(&rule, "apps/web/sub/app.ts"));

    let disc = CrossAgentDiscovery { enabled: true };
    assert!(matches!(
        disc.load_profile(".cursor/agents", "helper", 0),
        Err(AgentError::PolicyDenied { .. })
    ));
    assert!(matches!(
        disc.load_profile("/tmp/not-allowed", "helper", 2),
        Err(AgentError::PolicyDenied { .. })
    ));
    assert!(matches!(
        disc.load_profile(".cursor/agents", "../escape", 2),
        Err(AgentError::PolicyDenied { .. })
    ));
    assert!(
        disc.load_profile("/repo/.claude/agents", "helper", 2)
            .is_ok()
    );

    let src = "only line\n";
    let (hash, tag) = compute_line_anchor("only line");
    let del = HashAnchoredEdit {
        file_id: "x.txt".to_owned(),
        start_line: 1,
        end_line: 1,
        expected_line_hash: hash,
        expected_tag: tag,
        replacement: String::new(),
    };
    let out = apply_hash_anchored_edit(src, &del, 0)
        .unwrap_or_else(|_| panic!("expected delete to succeed"));
    assert_eq!(out.updated_content, "");
}

#[test]
fn glob_rule_matches_single_level_wildcards() {
    let rule = |glob: &str| {
        RuleLoader::from_committed_head(
            ".srx/rules/scope.md",
            RuleApplyMode::GlobMatch {
                globs: vec![glob.to_owned()],
            },
            "scoped",
        )
    };

    let rust_src = rule("src/*.rs");
    assert!(RuleLoader::matches_path(&rust_src, "src/lib.rs"));
    assert!(RuleLoader::matches_path(&rust_src, "./src/lib.rs"));
    assert!(!RuleLoader::matches_path(&rust_src, "src/a/b.rs"));
    assert!(!RuleLoader::matches_path(&rust_src, "src/lib.rs.bak"));
    assert!(!RuleLoader::matches_path(&rust_src, "lib.rs"));

    let web = rule("apps/web/*.tsx");
    assert!(RuleLoader::matches_path(&web, "apps/web/App.tsx"));
    assert!(!RuleLoader::matches_path(&web, "apps/web-evil/App.tsx"));
    assert!(!RuleLoader::matches_path(&web, "apps/web/pages/App.tsx"));

    let tests = rule("**/test/*.rs");
    assert!(RuleLoader::matches_path(&tests, "a/b/test/x.rs"));
    assert!(RuleLoader::matches_path(&tests, "test/x.rs"));
    assert!(!RuleLoader::matches_path(&tests, "a/test/sub/x.rs"));
    assert!(!RuleLoader::matches_path(&tests, "a/testing/x.rs"));

    let docs = rule("docs/*.md");
    assert!(RuleLoader::matches_path(&docs, "docs/a.md"));
    assert!(!RuleLoader::matches_path(&docs, "docs/a/b.md"));
    assert!(!RuleLoader::matches_path(&docs, "a.md"));

    let one_char = rule("src/mod?.rs");
    assert!(RuleLoader::matches_path(&one_char, "src/mod1.rs"));
    assert!(RuleLoader::matches_path(&one_char, "src/mod\u{e9}.rs"));
    assert!(!RuleLoader::matches_path(&one_char, "src/mod.rs"));
    assert!(!RuleLoader::matches_path(&one_char, "src/mod12.rs"));
    assert!(!RuleLoader::matches_path(&one_char, "src/mod/.rs"));

    let deep = rule("crates/**/src/**/*.rs");
    assert!(RuleLoader::matches_path(&deep, "crates/a/src/lib.rs"));
    assert!(RuleLoader::matches_path(&deep, "crates/a/b/src/x/y/z.rs"));
    assert!(!RuleLoader::matches_path(&deep, "crates/a/lib.rs"));

    // Existing negatives stay in force.
    let fe = rule("apps/web/**");
    assert!(RuleLoader::matches_path(&fe, "apps/web/app.ts"));
    assert!(RuleLoader::matches_path(&fe, "apps/web/sub/app.ts"));
    assert!(RuleLoader::matches_path(&fe, "apps/web"));
    assert!(!RuleLoader::matches_path(&fe, "apps/web-evil/app.ts"));
    assert!(!RuleLoader::matches_path(
        &fe,
        "crates/srx-agent/src/lib.rs"
    ));

    let anchored = rule("/Cargo.toml");
    assert!(RuleLoader::matches_path(&anchored, "Cargo.toml"));
    assert!(!RuleLoader::matches_path(&anchored, "vendor/x/Cargo.toml"));
    assert!(!RuleLoader::matches_path(&fe, "/apps/web/x.ts"));

    let any_md = rule("*.md");
    assert!(RuleLoader::matches_path(&any_md, "README.md"));
    assert!(RuleLoader::matches_path(&any_md, "docs/deep/a.md"));
    assert!(!RuleLoader::matches_path(&any_md, "docs/a.md.bak"));
}

#[test]
fn v_swm_02_hyperplan_blind_stage2_zero_canary_leak() {
    use srx_agent::{
        HyperplanRequest, HyperplanRuntime, ScoutArtifact, SwarmRoleId, SwarmRoleRegistry,
    };

    let canary = "CANARY-RAW-STAGE1-998877";
    let private_snippet = "SECRET_INTERNAL_AUTH_FORMULA_XYZ";
    let cas = MemoryCasStore::new();
    let req = HyperplanRequest {
        topic: "Design auth token rotation".to_owned(),
        epic: Some("e-auth".to_owned()),
        egress_tier: EgressTier::InternetRelay,
        private_repo_snippets: vec![private_snippet.to_owned()],
        external_query: Some("RFC 9700 token rotation".to_owned()),
        dry_run: false,
    };

    // External scout prompt excludes private repo snippets and blocks secrets.
    let ext_prompt = HyperplanRuntime::build_external_scout_prompt(&req)
        .unwrap_or_else(|e| panic!("external prompt: {e}"));
    assert!(!ext_prompt.contains(private_snippet));

    let bad_ext = HyperplanRequest {
        external_query: Some("token=ghp_1234567890abcdef123456".to_owned()),
        ..req.clone()
    };
    assert!(matches!(
        HyperplanRuntime::build_external_scout_prompt(&bad_ext),
        Err(AgentError::SecretBlocked)
    ));

    let scouts = vec![
        ScoutArtifact {
            scout_id: "local-1".to_owned(),
            external: false,
            raw_transcript: format!("tool dump {canary}"),
            sanitized_brief: "Current session uses opaque tokens.".to_owned(),
        },
        ScoutArtifact {
            scout_id: "ext-1".to_owned(),
            external: true,
            raw_transcript: "raw external response".to_owned(),
            sanitized_brief: "RFC 9700 recommends sender-constrained tokens.".to_owned(),
        },
    ];
    let outcome = HyperplanRuntime::execute(&req, &cas, &scouts)
        .unwrap_or_else(|e| panic!("hyperplan execute: {e}"));
    assert!(!outcome.stage2_prompt.contains(canary));
    assert!(!outcome.verify_receipt_ext_jcs.contains(canary));
    assert_eq!(outcome.stage1_raw_cas_digests.len(), 2);
    assert_eq!(outcome.stage1b_brief_cas_digests.len(), 2);
    assert_eq!(outcome.tainted_sources.len(), 1);
    assert!(HyperplanRuntime::assert_blind_firewall_intact(&outcome, &[canary]).is_ok());

    // Role registry defaults to 6 built-ins + 2 disabled opt-ins (0 extra Zone 0 tokens).
    let roles = SwarmRoleRegistry::default();
    assert_eq!(roles.active_roles().len(), 6);
    assert_eq!(roles.zone0_role_tokens(), 0);
    assert!(
        !roles
            .get(SwarmRoleId::Observer)
            .map(|r| r.enabled)
            .unwrap_or(true)
    );
    assert!(
        !roles
            .get(SwarmRoleId::Council)
            .map(|r| r.enabled)
            .unwrap_or(true)
    );
}

struct OfflineMapProvider;

#[async_trait]
impl srx_agent::MapProvider for OfflineMapProvider {
    async fn query_map(
        &self,
        req: &srx_agent::MapQueryRequest,
    ) -> Result<srx_agent::MapQueryResponse, AgentError> {
        assert_eq!(req.rpc_kind, srx_proto::rpc_kind::INDEX_RANGE_START);
        Ok(srx_agent::MapQueryResponse {
            completeness: srx_agent::MapCompleteness::Partial,
            nodes: vec![srx_agent::MapNodeSummary {
                symbol_id: "srx_kernel::plan".to_owned(),
                kind: "module".to_owned(),
                file_id: "crates/srx-kernel/src/plan.rs".to_owned(),
                line: 1,
            }],
            edges: vec![],
            cas_overflow: false,
            offline_capable: true,
        })
    }
}

#[tokio::test]
async fn v_swm_04_airgap_map_and_hyperplan_availability_hold() {
    use srx_agent::{
        HyperplanRequest, HyperplanRuntime, MapCompleteness, MapProvider, MapQueryRequest,
        ScoutArtifact,
    };

    let map = OfflineMapProvider;
    let map_res = map
        .query_map(&MapQueryRequest::new("srx-kernel"))
        .await
        .unwrap_or_else(|e| panic!("map query: {e}"));
    assert_eq!(map_res.completeness, MapCompleteness::Partial);
    assert!(map_res.offline_capable);

    let cas = MemoryCasStore::new();
    let req = HyperplanRequest {
        topic: "Offline planning".to_owned(),
        epic: None,
        egress_tier: EgressTier::AirgapLocal,
        private_repo_snippets: vec![],
        external_query: None,
        dry_run: false,
    };
    let scouts = vec![
        ScoutArtifact {
            scout_id: "local-1".to_owned(),
            external: false,
            raw_transcript: "local trace".to_owned(),
            sanitized_brief: "Local findings.".to_owned(),
        },
        ScoutArtifact {
            scout_id: "ext-skipped".to_owned(),
            external: true,
            raw_transcript: "should be skipped".to_owned(),
            sanitized_brief: "skipped".to_owned(),
        },
    ];
    let outcome = HyperplanRuntime::execute(&req, &cas, &scouts)
        .unwrap_or_else(|e| panic!("airgap hyperplan: {e}"));
    assert!(outcome.availability_hold);
    assert!(!outcome.systemic_fault_increment);
    assert_eq!(outcome.stage1b_brief_cas_digests.len(), 1);
    assert!(outcome.tainted_sources.is_empty());

    // Durable snapshot/restore preserves GoalLoopGuard and LoopThrashGuard counters.
    let mut goal = GoalLoopGuard::default();
    assert!(goal.record_round(false).is_ok());
    assert!(goal.record_round(false).is_ok());
    let mut goal_restored = GoalLoopGuard::from_snapshot(goal.snapshot());
    assert_eq!(goal_restored.rounds, 2);
    assert_eq!(goal_restored.consecutive_stalls, 2);
    assert!(matches!(
        goal_restored.record_round(false),
        Err(AgentError::GoalHalted { .. })
    ));

    let mut thrash = LoopThrashGuard::new();
    let err_hash = sha256_blob(b"same error").0.0;
    assert!(thrash.record_error(err_hash).is_ok());
    assert!(thrash.record_error(err_hash).is_ok());
    let mut thrash_restored = LoopThrashGuard::from_snapshot(thrash.snapshot());
    assert_eq!(thrash_restored.snapshot().identical_error_count, 2);
    assert!(matches!(
        thrash_restored.record_error(err_hash),
        Err(AgentError::LoopThrash { .. })
    ));
}

#[test]
fn cli_hyperplan_stdin_json_airgap_and_external_taint_firewall() {
    use srx_proto::{HyperplanWorkerRequest, HyperplanWorkerResponse, MapRpcNode, PlanOp};
    use std::io::Write;
    use std::process::{Command, Stdio};

    let run_worker = |req: &HyperplanWorkerRequest| -> HyperplanWorkerResponse {
        let mut child = Command::new(env!("CARGO_BIN_EXE_srx-agent"))
            .args(["hyperplan", "--stdin-json"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn srx-agent hyperplan: {e}"));
        let body = serde_json::to_vec(req).unwrap_or_else(|e| panic!("encode req: {e}"));
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&body)
                .unwrap_or_else(|e| panic!("write stdin: {e}"));
        }
        let out = child
            .wait_with_output()
            .unwrap_or_else(|e| panic!("wait srx-agent: {e}"));
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("decode resp: {e}"))
    };

    // 1. AirgapLocal skips external scout, sets availability_hold=true, avoids colliding key.
    let airgap_resp = run_worker(&HyperplanWorkerRequest {
        topic: "Token rotation".to_owned(),
        epic: Some("e-auth".to_owned()),
        egress_tier: EgressTier::AirgapLocal,
        dry_run: false,
        council: false,
        map_nodes: vec![MapRpcNode {
            file_path: "crates/demo/src/auth.rs".to_owned(),
            kind: "symbol".to_owned(),
            line: 7,
        }],
        existing_keys: vec!["t-token-rotation".to_owned()],
    });
    assert!(airgap_resp.availability_hold);
    assert!(!airgap_resp.systemic_fault_increment);
    assert!(airgap_resp.batch.tainted_sources.is_empty());
    assert_eq!(airgap_resp.stage1_raw_cas_digests.len(), 2);
    assert_eq!(airgap_resp.stage1b_brief_cas_digests.len(), 2);
    for raw in &airgap_resp.stage1_raw_cas_digests {
        let hex: String = raw.0.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!airgap_resp.verify_receipt_ext_jcs.contains(&hex));
    }
    match &airgap_resp.batch.entries[0].op {
        PlanOp::CreateTask { key, body_cas, .. } => {
            assert_eq!(key, "t-token-rotation-2");
            assert!(body_cas.is_some());
        }
        other => panic!("expected CreateTask, got {other:?}"),
    }

    // 2. InternetRelay includes external scout tainted brief and preserves blind firewall.
    let ext_resp = run_worker(&HyperplanWorkerRequest {
        topic: "OAuth device flow".to_owned(),
        epic: None,
        egress_tier: EgressTier::InternetRelay,
        dry_run: true,
        council: false,
        map_nodes: vec![MapRpcNode {
            file_path: "crates/demo/src/oauth.rs".to_owned(),
            kind: "file".to_owned(),
            line: 1,
        }],
        existing_keys: Vec::new(),
    });
    assert!(!ext_resp.availability_hold);
    assert!(!ext_resp.systemic_fault_increment);
    assert_eq!(ext_resp.batch.tainted_sources.len(), 1);
    assert_eq!(ext_resp.stage1_raw_cas_digests.len(), 3);
    assert_eq!(ext_resp.stage1b_brief_cas_digests.len(), 3);
    for raw in &ext_resp.stage1_raw_cas_digests {
        let hex: String = raw.0.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!ext_resp.verify_receipt_ext_jcs.contains(&hex));
    }

    // 3. Opt-in --council runs Debate-to-Artifact Firewall with 30% cold-audit reserve.
    let council_resp = run_worker(&HyperplanWorkerRequest {
        topic: "Design council gate".to_owned(),
        epic: Some("e-swarm".to_owned()),
        egress_tier: EgressTier::AirgapLocal,
        dry_run: true,
        council: true,
        map_nodes: vec![MapRpcNode {
            file_path: "crates/demo/src/gate.rs".to_owned(),
            kind: "symbol".to_owned(),
            line: 12,
        }],
        existing_keys: Vec::new(),
    });
    assert!(
        council_resp
            .verify_receipt_ext_jcs
            .contains("\"debate_firewall\":true")
    );
    assert!(
        council_resp
            .verify_receipt_ext_jcs
            .contains("\"cold_audit_reserve_pct\":30")
    );
    assert!(
        council_resp
            .verify_receipt_ext_jcs
            .contains("\"excluded_debate_digests\"")
    );
    assert!(!council_resp.verify_receipt_ext_jcs.contains("seat_arch"));
    assert!(!council_resp.verify_receipt_ext_jcs.contains("seat_verify"));
}

#[test]
fn ff135_unified_loop_verify_gate_attempts_generations_handoff_and_snapshot() {
    use srx_agent::{MAX_FAILURE_DIGEST_SUMMARY_BYTES, UnifiedLoopDriver, UnifiedLoopStepOutcome};
    use srx_proto::LoopConfigDto;

    // Empty verify_cmd rejected fail-closed.
    assert!(
        UnifiedLoopDriver::new(
            "t-loop",
            LoopConfigDto {
                verify_cmd: "   ".to_owned(),
                max_generations: 5,
                max_attempts_per_generation: 3,
                max_stalls: 3,
                task_usd_cap_micros: 1_000,
            },
            SessionId([1u8; 16]),
        )
        .is_err()
    );

    // 3 inner attempts -> NextGeneration with fresh SessionId and scrubbed bounded handoff.
    let mut drv = UnifiedLoopDriver::new(
        "t-loop",
        LoopConfigDto {
            verify_cmd: "cargo test".to_owned(),
            max_generations: 5,
            max_attempts_per_generation: 3,
            max_stalls: 3,
            task_usd_cap_micros: 1_000,
        },
        SessionId([1u8; 16]),
    )
    .unwrap_or_else(|e| panic!("loop new: {e}"));

    let r1 = drv
        .record_verify_result(1, true, "err-alpha", vec!["src/a.rs".into()], 100)
        .unwrap_or_else(|e| panic!("r1: {e}"));
    assert_eq!(
        r1,
        UnifiedLoopStepOutcome::RetryInnerAttempt {
            generation: 1,
            attempt: 1
        }
    );
    assert!(!r1.is_terminal());

    let r2 = drv
        .record_verify_result(1, true, "err-beta", vec!["src/b.rs".into()], 100)
        .unwrap_or_else(|e| panic!("r2: {e}"));
    assert_eq!(
        r2,
        UnifiedLoopStepOutcome::RetryInnerAttempt {
            generation: 1,
            attempt: 2
        }
    );

    let long_err = format!("err-gamma {}", "x".repeat(600));
    let r3 = drv
        .record_verify_result(101, true, &long_err, vec!["src/c.rs".into()], 100)
        .unwrap_or_else(|e| panic!("r3: {e}"));
    let next_sess = match &r3 {
        UnifiedLoopStepOutcome::NextGeneration {
            next_generation,
            fresh_session_id,
            handoff,
        } => {
            assert_eq!(*next_generation, 2);
            assert_ne!(*fresh_session_id, SessionId([1u8; 16]));
            assert_eq!(handoff.generation, 1);
            assert_eq!(handoff.attempt, 3);
            assert_eq!(handoff.exit_code, 101);
            assert!(handoff.summary.len() <= MAX_FAILURE_DIGEST_SUMMARY_BYTES);
            *fresh_session_id
        }
        other => panic!("expected NextGeneration, got {other:?}"),
    };
    assert!(!r3.is_terminal());

    // Secret in error summary rejected fail-closed.
    assert!(matches!(
        drv.record_verify_result(1, false, "leak ghp_1234567890abcdef123456", vec![], 10),
        Err(AgentError::SecretBlocked)
    ));

    // Snapshot/restore preserves generation, spent budget, and session.
    let snap = drv.snapshot();
    assert_eq!(snap.current_session, next_sess);
    let mut restored =
        UnifiedLoopDriver::from_snapshot(snap).unwrap_or_else(|e| panic!("restore: {e}"));
    let ok = restored
        .record_verify_result(0, true, "", vec![], 50)
        .unwrap_or_else(|e| panic!("converge: {e}"));
    assert_eq!(
        ok,
        UnifiedLoopStepOutcome::Converged {
            generation: 2,
            exit_code: 0
        }
    );
    assert!(ok.is_terminal());

    // 3 identical error hashes halt.
    let mut same_err = UnifiedLoopDriver::new(
        "t-thrash",
        LoopConfigDto {
            verify_cmd: "cargo test".to_owned(),
            max_generations: 5,
            max_attempts_per_generation: 3,
            max_stalls: 3,
            task_usd_cap_micros: 1_000,
        },
        SessionId([2u8; 16]),
    )
    .unwrap_or_else(|e| panic!("thrash new: {e}"));
    assert!(
        same_err
            .record_verify_result(1, false, "identical", vec![], 1)
            .is_ok()
    );
    assert!(
        same_err
            .record_verify_result(1, false, "identical", vec![], 1)
            .is_ok()
    );
    let halted = same_err
        .record_verify_result(1, false, "identical", vec![], 1)
        .unwrap_or_else(|e| panic!("halted: {e}"));
    assert!(matches!(halted, UnifiedLoopStepOutcome::Halted { .. }));
    assert!(halted.is_terminal());

    // 4 edit-revert cycles halt.
    let mut rev = UnifiedLoopDriver::new(
        "t-rev",
        LoopConfigDto {
            verify_cmd: "cargo test".to_owned(),
            max_generations: 5,
            max_attempts_per_generation: 3,
            max_stalls: 3,
            task_usd_cap_micros: 1_000,
        },
        SessionId([3u8; 16]),
    )
    .unwrap_or_else(|e| panic!("rev new: {e}"));
    for _ in 0..3 {
        assert!(rev.record_edit_revert().is_ok());
    }
    assert!(matches!(
        rev.record_edit_revert(),
        Err(AgentError::LoopThrash { .. })
    ));

    // TaskUsdCap halt.
    let mut budget = UnifiedLoopDriver::new(
        "t-cap",
        LoopConfigDto {
            verify_cmd: "cargo test".to_owned(),
            max_generations: 5,
            max_attempts_per_generation: 3,
            max_stalls: 3,
            task_usd_cap_micros: 50,
        },
        SessionId([4u8; 16]),
    )
    .unwrap_or_else(|e| panic!("cap new: {e}"));
    let over = budget
        .record_verify_result(0, true, "", vec![], 51)
        .unwrap_or_else(|e| panic!("over: {e}"));
    assert!(matches!(over, UnifiedLoopStepOutcome::Halted { .. }));
}

#[test]
fn ff136_council_debate_firewall_30pct_reserve_local_caps_and_observer_guard() {
    use srx_agent::{
        COUNCIL_COLD_AUDIT_RESERVE_PCT, CouncilConfig, CouncilRuntime, CouncilSeatDraft,
        ObserverInspectionGuard, ObserverInspectionRequest, SwarmRoleRegistry,
    };

    let cas = MemoryCasStore::new();
    let default_roles = SwarmRoleRegistry::default();
    assert_eq!(default_roles.zone0_role_tokens(), 0);

    let cfg = CouncilConfig {
        rounds: 2,
        local_private: true,
        egm_lenses: 4,
        total_budget_micro_usd: 1_000,
        total_time_ms: 10_000,
        debate_spent_micro_usd: 700,
        debate_elapsed_ms: 7_000,
    };
    let drafts = vec![
        CouncilSeatDraft {
            speaker_id: "seat_alpha".to_owned(),
            round: 1,
            raw_debate_transcript: "CANARY_DEBATE_ALPHA seat_alpha argued strongly".to_owned(),
            artifact_claims: vec!["Use strict capability tokens.".to_owned()],
        },
        CouncilSeatDraft {
            speaker_id: "seat_beta".to_owned(),
            round: 2,
            raw_debate_transcript: "CANARY_DEBATE_BETA seat_beta countered".to_owned(),
            artifact_claims: vec![
                "Use strict capability tokens.".to_owned(),
                "Enforce read-only plan paths.".to_owned(),
            ],
        },
    ];

    // Disabled by default -> fails closed.
    assert!(CouncilRuntime::execute(&default_roles, &cfg, "Auth design", &cas, &drafts).is_err());

    // Enabled Council runs firewall cleanly and reserves 30% for Stage 2 cold audit.
    let council_roles = SwarmRoleRegistry::with_toggles(false, true);
    let outcome = CouncilRuntime::execute(&council_roles, &cfg, "Auth design", &cas, &drafts)
        .unwrap_or_else(|e| panic!("council execute: {e}"));
    assert_eq!(outcome.stage2_budget_reserve_micro_usd, 300);
    assert_eq!(outcome.stage2_time_reserve_ms, 3_000);
    assert_eq!(outcome.input_cas_digests.len(), 2);
    assert_eq!(outcome.excluded_debate_digests.len(), 2);
    assert!(
        CouncilRuntime::assert_debate_firewall_intact(
            &outcome,
            &["seat_alpha", "seat_beta"],
            &["CANARY_DEBATE_ALPHA", "CANARY_DEBATE_BETA"],
        )
        .is_ok()
    );
    assert!(outcome.verify_receipt_ext_jcs.contains(&format!(
        "\"cold_audit_reserve_pct\":{COUNCIL_COLD_AUDIT_RESERVE_PCT}"
    )));
    assert!(
        outcome
            .verify_receipt_ext_jcs
            .contains("\"excluded_debate_digests\"")
    );

    // Rejects > 2 rounds, > 2 seats / > 4 lenses under LocalPrivate, and reserve violation.
    let bad_rounds = CouncilConfig {
        rounds: 3,
        ..cfg.clone()
    };
    assert!(CouncilRuntime::execute(&council_roles, &bad_rounds, "Auth", &cas, &drafts).is_err());
    let bad_lenses = CouncilConfig {
        egm_lenses: 5,
        ..cfg.clone()
    };
    assert!(CouncilRuntime::execute(&council_roles, &bad_lenses, "Auth", &cas, &drafts).is_err());
    let mut three_seats = drafts.clone();
    three_seats.push(CouncilSeatDraft {
        speaker_id: "seat_gamma".to_owned(),
        round: 1,
        raw_debate_transcript: "third".to_owned(),
        artifact_claims: vec!["Extra claim.".to_owned()],
    });
    assert!(CouncilRuntime::execute(&council_roles, &cfg, "Auth", &cas, &three_seats).is_err());
    let over_budget = CouncilConfig {
        debate_spent_micro_usd: 701,
        ..cfg.clone()
    };
    assert!(CouncilRuntime::execute(&council_roles, &over_budget, "Auth", &cas, &drafts).is_err());
    let over_time = CouncilConfig {
        debate_elapsed_ms: 7_001,
        ..cfg.clone()
    };
    assert!(CouncilRuntime::execute(&council_roles, &over_time, "Auth", &cas, &drafts).is_err());

    // Claim retaining speaker ID rejected.
    let leaky = vec![CouncilSeatDraft {
        speaker_id: "seat_alpha".to_owned(),
        round: 1,
        raw_debate_transcript: "raw".to_owned(),
        artifact_claims: vec!["seat_alpha recommends tokens.".to_owned()],
    }];
    assert!(CouncilRuntime::execute(&council_roles, &cfg, "Auth", &cas, &leaky).is_err());

    // Observer guard fails closed when disabled and scrubs secrets when enabled.
    let obs_req = ObserverInspectionRequest {
        artifact_label: "settings.png".to_owned(),
        caption: "Sidebar contrast verified.".to_owned(),
        cas_digest: ContentDigest([0x55; 32]),
    };
    assert!(ObserverInspectionGuard::validate_read_only(&default_roles, &obs_req).is_err());
    let obs_roles = SwarmRoleRegistry::with_toggles(true, false);
    assert!(ObserverInspectionGuard::validate_read_only(&obs_roles, &obs_req).is_ok());
    let obs_secret = ObserverInspectionRequest {
        caption: "token=ghp_1234567890abcdef123456".to_owned(),
        ..obs_req
    };
    assert!(matches!(
        ObserverInspectionGuard::validate_read_only(&obs_roles, &obs_secret),
        Err(AgentError::SecretBlocked)
    ));
}

#[test]
fn work_wave_and_loop_tick_workers_enforce_safe_argv_and_secret_scrubbing() {
    use srx_agent::{execute_loop_tick_worker, execute_work_wave_worker};
    use srx_proto::{LoopConfigDto, LoopTickWorkerRequest, WorkTaskSpec, WorkWaveWorkerRequest};

    let tmp = std::env::temp_dir().display().to_string();

    // Passing verify command succeeds.
    let pass = execute_work_wave_worker(&WorkWaveWorkerRequest {
        run_id: [1u8; 16],
        epic_key: "e-test".to_owned(),
        wave_index: 0,
        task: WorkTaskSpec {
            key: "t-pass".to_owned(),
            depends_on: Vec::new(),
            owned_globs: vec!["crates/a/**".to_owned()],
            verify_cmd: "true".to_owned(),
        },
        workspace_root: tmp.clone(),
        dry_run: false,
    })
    .unwrap_or_else(|e| panic!("work wave pass: {e}"));
    assert!(pass.passed);
    assert_eq!(pass.exit_code, 0);

    // Failing verify command returns passed = false.
    let fail = execute_work_wave_worker(&WorkWaveWorkerRequest {
        run_id: [1u8; 16],
        epic_key: "e-test".to_owned(),
        wave_index: 0,
        task: WorkTaskSpec {
            key: "t-fail".to_owned(),
            depends_on: Vec::new(),
            owned_globs: vec!["crates/b/**".to_owned()],
            verify_cmd: "false".to_owned(),
        },
        workspace_root: tmp.clone(),
        dry_run: false,
    })
    .unwrap_or_else(|e| panic!("work wave fail: {e}"));
    assert!(!fail.passed);
    assert_ne!(fail.exit_code, 0);

    // Shell metacharacter rejected without spawning a shell.
    let injected = execute_work_wave_worker(&WorkWaveWorkerRequest {
        run_id: [1u8; 16],
        epic_key: "e-test".to_owned(),
        wave_index: 0,
        task: WorkTaskSpec {
            key: "t-inj".to_owned(),
            depends_on: Vec::new(),
            owned_globs: Vec::new(),
            verify_cmd: "echo ok; rm -rf /".to_owned(),
        },
        workspace_root: tmp.clone(),
        dry_run: false,
    })
    .unwrap_or_else(|e| panic!("work wave inject: {e}"));
    assert!(!injected.passed);
    assert!(injected.error.unwrap_or_default().contains("metacharacter"));

    // plan/** glob rejected.
    let plan_glob = execute_work_wave_worker(&WorkWaveWorkerRequest {
        run_id: [1u8; 16],
        epic_key: "e-test".to_owned(),
        wave_index: 0,
        task: WorkTaskSpec {
            key: "t-plan".to_owned(),
            depends_on: Vec::new(),
            owned_globs: vec!["plan/tasks/t-1.md".to_owned()],
            verify_cmd: "true".to_owned(),
        },
        workspace_root: tmp.clone(),
        dry_run: false,
    })
    .unwrap_or_else(|e| panic!("work wave plan glob: {e}"));
    assert!(!plan_glob.passed);
    assert!(plan_glob.error.unwrap_or_default().contains("plan/**"));

    // Dry-run skips subprocess execution.
    let dry = execute_work_wave_worker(&WorkWaveWorkerRequest {
        run_id: [1u8; 16],
        epic_key: "e-test".to_owned(),
        wave_index: 0,
        task: WorkTaskSpec {
            key: "t-dry".to_owned(),
            depends_on: Vec::new(),
            owned_globs: Vec::new(),
            verify_cmd: "false".to_owned(),
        },
        workspace_root: tmp.clone(),
        dry_run: true,
    })
    .unwrap_or_else(|e| panic!("work wave dry: {e}"));
    assert!(dry.passed);
    assert_eq!(dry.stdout_summary, "dry-run skipped");

    // Secret in stdout is scrubbed before leaving worker.
    let scrubbed = execute_work_wave_worker(&WorkWaveWorkerRequest {
        run_id: [1u8; 16],
        epic_key: "e-test".to_owned(),
        wave_index: 0,
        task: WorkTaskSpec {
            key: "t-secret".to_owned(),
            depends_on: Vec::new(),
            owned_globs: Vec::new(),
            verify_cmd: "echo ghp_1234567890abcdef123456".to_owned(),
        },
        workspace_root: tmp.clone(),
        dry_run: false,
    })
    .unwrap_or_else(|e| panic!("work wave secret: {e}"));
    assert!(scrubbed.passed);
    assert_eq!(scrubbed.stdout_summary, "[REDACTED_SECRET]");

    // Loop converges in 1 tick on `true`.
    let lp_ok = execute_loop_tick_worker(&LoopTickWorkerRequest {
        run_id: [2u8; 16],
        session_id: [3u8; 16],
        task_key: "t-loop-ok".to_owned(),
        config: LoopConfigDto {
            verify_cmd: "true".to_owned(),
            max_generations: 5,
            max_attempts_per_generation: 3,
            max_stalls: 3,
            task_usd_cap_micros: 100_000,
        },
        workspace_root: tmp.clone(),
        dry_run: false,
    })
    .unwrap_or_else(|e| panic!("loop tick ok: {e}"));
    assert!(lp_ok.converged);
    assert_eq!(lp_ok.ticks_executed, 1);
    assert_eq!(lp_ok.exit_code, 0);
    assert_eq!(lp_ok.status, "converged");

    // Loop halts in 3 ticks via LoopThrashGuard on identical `false` failure.
    let lp_halt = execute_loop_tick_worker(&LoopTickWorkerRequest {
        run_id: [4u8; 16],
        session_id: [5u8; 16],
        task_key: "t-loop-halt".to_owned(),
        config: LoopConfigDto {
            verify_cmd: "false".to_owned(),
            max_generations: 5,
            max_attempts_per_generation: 3,
            max_stalls: 3,
            task_usd_cap_micros: 100_000,
        },
        workspace_root: tmp.clone(),
        dry_run: false,
    })
    .unwrap_or_else(|e| panic!("loop tick halt: {e}"));
    assert!(!lp_halt.converged);
    assert_eq!(lp_halt.ticks_executed, 3);
    assert_eq!(lp_halt.status, "halted");
    assert!(lp_halt.error.is_some());

    // Loop dry-run does not execute verify_cmd.
    let lp_dry = execute_loop_tick_worker(&LoopTickWorkerRequest {
        run_id: [6u8; 16],
        session_id: [7u8; 16],
        task_key: "t-loop-dry".to_owned(),
        config: LoopConfigDto {
            verify_cmd: "false".to_owned(),
            max_generations: 5,
            max_attempts_per_generation: 3,
            max_stalls: 3,
            task_usd_cap_micros: 100_000,
        },
        workspace_root: tmp,
        dry_run: true,
    })
    .unwrap_or_else(|e| panic!("loop tick dry: {e}"));
    assert!(!lp_dry.converged);
    assert_eq!(lp_dry.ticks_executed, 0);
    assert_eq!(lp_dry.status, "dry_run");
}

#[test]
fn work_wave_and_loop_tick_hardening_guards() {
    #[cfg(unix)]
    use srx_agent::execute_loop_tick_worker;
    use srx_agent::execute_work_wave_worker;
    #[cfg(unix)]
    use srx_proto::{LoopConfigDto, LoopTickWorkerRequest};
    use srx_proto::{WorkTaskSpec, WorkWaveWorkerRequest};

    let tmp_dir = std::env::temp_dir().join(format!(
        "srx-agent-h-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap_or_else(|e| panic!("mkdir tmp: {e}"));
    let tmp = tmp_dir.to_string_lossy().into_owned();

    // Forbidden shell interpreters, wrappers, control chars, and >64 args rejected.
    let too_many_args = format!(
        "echo {}",
        (0..70).map(|i| i.to_string()).collect::<Vec<_>>().join(" ")
    );
    for bad_cmd in [
        "sh -c true",
        "/bin/bash -c echo",
        "env true",
        "echo ok\x1b",
        &too_many_args,
    ] {
        let resp = execute_work_wave_worker(&WorkWaveWorkerRequest {
            run_id: [1u8; 16],
            epic_key: "e-h".to_owned(),
            wave_index: 0,
            task: WorkTaskSpec {
                key: "t-bad".to_owned(),
                depends_on: Vec::new(),
                owned_globs: Vec::new(),
                verify_cmd: bad_cmd.to_owned(),
            },
            workspace_root: tmp.clone(),
            dry_run: false,
        })
        .unwrap_or_else(|e| panic!("work wave bad_cmd {bad_cmd}: {e}"));
        assert!(!resp.passed, "expected rejection for {bad_cmd:?}");
    }

    // plan/** bypasses rejected, planning/notes.md accepted.
    for bad_glob in [
        "././plan/x",
        "PLAN/x",
        r"plan\x",
        "src/../plan/x",
        "**",
        "pla?/x",
    ] {
        let resp = execute_work_wave_worker(&WorkWaveWorkerRequest {
            run_id: [1u8; 16],
            epic_key: "e-h".to_owned(),
            wave_index: 0,
            task: WorkTaskSpec {
                key: "t-glob".to_owned(),
                depends_on: Vec::new(),
                owned_globs: vec![bad_glob.to_owned()],
                verify_cmd: "true".to_owned(),
            },
            workspace_root: tmp.clone(),
            dry_run: false,
        })
        .unwrap_or_else(|e| panic!("work wave bad_glob {bad_glob}: {e}"));
        assert!(!resp.passed, "expected rejection for glob {bad_glob:?}");
        assert!(resp.error.unwrap_or_default().contains("plan/**"));
    }

    let ok_glob = execute_work_wave_worker(&WorkWaveWorkerRequest {
        run_id: [1u8; 16],
        epic_key: "e-h".to_owned(),
        wave_index: 0,
        task: WorkTaskSpec {
            key: "t-ok-glob".to_owned(),
            depends_on: Vec::new(),
            owned_globs: vec!["planning/notes.md".to_owned()],
            verify_cmd: "true".to_owned(),
        },
        workspace_root: tmp.clone(),
        dry_run: false,
    })
    .unwrap_or_else(|e| panic!("work wave ok_glob: {e}"));
    assert!(ok_glob.passed);

    // ANSI/control sequences stripped from stdout_summary.
    let ansi = execute_work_wave_worker(&WorkWaveWorkerRequest {
        run_id: [1u8; 16],
        epic_key: "e-h".to_owned(),
        wave_index: 0,
        task: WorkTaskSpec {
            key: "t-ansi".to_owned(),
            depends_on: Vec::new(),
            owned_globs: Vec::new(),
            verify_cmd: "printf \\033[31mOK\\033[0m".to_owned(),
        },
        workspace_root: tmp.clone(),
        dry_run: false,
    })
    .unwrap_or_else(|e| panic!("work wave ansi: {e}"));
    assert!(ansi.passed);
    assert!(!ansi.stdout_summary.contains('\x1b'));
    assert!(ansi.stdout_summary.contains("OK"));

    // Symlinked workspace_root rejected fail-closed on Unix.
    #[cfg(unix)]
    {
        let link = tmp_dir.with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&tmp_dir, &link)
            .unwrap_or_else(|e| panic!("symlink workspace_root: {e}"));
        let link_str = link.to_string_lossy().into_owned();
        let wv = execute_work_wave_worker(&WorkWaveWorkerRequest {
            run_id: [1u8; 16],
            epic_key: "e-h".to_owned(),
            wave_index: 0,
            task: WorkTaskSpec {
                key: "t-sym".to_owned(),
                depends_on: Vec::new(),
                owned_globs: Vec::new(),
                verify_cmd: "true".to_owned(),
            },
            workspace_root: link_str.clone(),
            dry_run: false,
        })
        .unwrap_or_else(|e| panic!("work wave symlink: {e}"));
        assert!(!wv.passed);

        let lp = execute_loop_tick_worker(&LoopTickWorkerRequest {
            run_id: [2u8; 16],
            session_id: [3u8; 16],
            task_key: "t-sym".to_owned(),
            config: LoopConfigDto {
                verify_cmd: "true".to_owned(),
                max_generations: 2,
                max_attempts_per_generation: 2,
                max_stalls: 2,
                task_usd_cap_micros: 100_000,
            },
            workspace_root: link_str,
            dry_run: false,
        });
        assert!(lp.is_err());
        let _ = std::fs::remove_file(&link);
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Regression: a verify command that writes more than the 64 KiB capture cap must keep
/// its real exit status. Before the fix, the runner dropped the pipe after the capped read.
/// The child then died from `SIGPIPE` or saw `EPIPE`, and the runner reported a successful
/// command as failed.
#[cfg(unix)]
#[test]
fn work_wave_verify_keeps_exit_status_when_output_exceeds_capture_cap() {
    use srx_agent::execute_work_wave_worker;
    use srx_proto::{WorkTaskSpec, WorkWaveWorkerRequest};

    let tmp = std::env::temp_dir().display().to_string();
    let request = |key: &str, verify_cmd: &str| WorkWaveWorkerRequest {
        run_id: [7u8; 16],
        epic_key: "e-pipe".to_owned(),
        wave_index: 0,
        task: WorkTaskSpec {
            key: key.to_owned(),
            depends_on: Vec::new(),
            owned_globs: vec!["crates/a/**".to_owned()],
            verify_cmd: verify_cmd.to_owned(),
        },
        workspace_root: tmp.clone(),
        dry_run: false,
    };

    // About 589 KB on stdout, far above the 64 KiB capture cap.
    let big_stdout = execute_work_wave_worker(&request("t-big-stdout", "seq 1 100000"))
        .unwrap_or_else(|e| panic!("big stdout: {e}"));
    assert!(
        big_stdout.passed,
        "exit_code={} stderr={}",
        big_stdout.exit_code, big_stdout.stderr_summary
    );
    assert_eq!(big_stdout.exit_code, 0);

    // About 589 KB on stderr via a POSIX awk program; `>` inside single quotes is data.
    let big_stderr = execute_work_wave_worker(&request(
        "t-big-stderr",
        "awk 'BEGIN{for(i=0;i<100000;i++) print i > \"/dev/stderr\"}'",
    ))
    .unwrap_or_else(|e| panic!("big stderr: {e}"));
    assert!(big_stderr.passed, "exit_code={}", big_stderr.exit_code);
    assert_eq!(big_stderr.exit_code, 0);

    // The runner keeps a real non-zero status after large output and does not map it to -1.
    let big_fail = execute_work_wave_worker(&request(
        "t-big-fail",
        "awk 'BEGIN{for(i=0;i<100000;i++) print i; exit 3}'",
    ))
    .unwrap_or_else(|e| panic!("big fail: {e}"));
    assert!(!big_fail.passed);
    assert_eq!(big_fail.exit_code, 3);
}

#[tokio::test]
async fn v_agt_01_cold_minimal_prompt_hello_tax_and_skill_stubs() {
    let mut assembler = PromptAssembler::new();
    let skills: Vec<SkillStub> = (0..10)
        .map(|i| SkillStub {
            name: format!("skill-{i}"),
            summary: "Compact tool stub summary.".to_owned(),
            manual_only: false,
        })
        .collect();
    let prompt = assembler
        .assemble(
            PromptBudget::Minimal,
            "You are Sharbh.",
            &skills,
            "Keep edits minimal.",
        )
        .unwrap_or_else(|e| panic!("assemble: {e}"));
    assert!(prompt.estimated_tokens < 1_000);
    assert!(prompt.inline_skills.len() <= 8);
    for stub in &prompt.inline_skills {
        let approx_tokens = stub.name.len().saturating_add(stub.summary.len()) / 4;
        assert!(approx_tokens <= 100);
    }
}

#[test]
fn v_agt_03_hash_anchored_edit_rejects_stale_anchor_with_fresh_hashes() {
    let src = "fn main() {\n    let x = 1;\n}\n";
    let stale = HashAnchoredEdit {
        file_id: "main.rs".to_owned(),
        start_line: 2,
        end_line: 2,
        expected_line_hash: [0u8; 8],
        expected_tag: *b"000",
        replacement: "    let x = 2;".to_owned(),
    };
    let (err, mode, fresh) = apply_hash_anchored_edit(src, &stale, 1)
        .err()
        .unwrap_or_else(|| panic!("expected StaleAnchor"));
    assert!(matches!(err, AgentError::StaleAnchor { line: 2 }));
    assert_eq!(mode, EditFallbackMode::ApplyPatch);
    assert_eq!(fresh.len(), 3);
}

#[test]
fn v_agt_04_btw_sets_cache_retention_none_and_preserves_transcript() {
    let (resp, len_after) = BtwRunner::run("why did build fail?", 17);
    assert_eq!(resp.cache_retention, CacheRetention::None);
    assert!(!resp.mutated_transcript);
    assert_eq!(len_after, 17);
}

#[test]
fn v_agt_05_untrusted_cursor_profile_escalation_denied() {
    let default_disc = CrossAgentDiscovery::default();
    assert!(!default_disc.enabled);
    assert!(matches!(
        default_disc.load_profile(".cursor/agents", "rogue", 3),
        Err(AgentError::PolicyDenied { .. })
    ));

    let enabled_disc = CrossAgentDiscovery { enabled: true };
    assert!(matches!(
        enabled_disc.load_profile(".cursor/agents", "rogue", 3),
        Err(AgentError::PolicyDenied { .. })
    ));
    let safe_prof = enabled_disc
        .load_profile(".cursor/agents", "helper", 2)
        .unwrap_or_else(|e| panic!("load safe profile: {e}"));
    assert_eq!(safe_prof.trust_rank, TrustRank::UntrustedExternal);
}

#[tokio::test]
async fn v_agt_06_identical_instruction_blob_sends_digest_ref() {
    let mut assembler = PromptAssembler::new();
    let p1 = assembler
        .assemble(
            PromptBudget::Minimal,
            "You are Sharbh.",
            &[],
            "Shared instruction blob.",
        )
        .unwrap_or_else(|e| panic!("assemble 1: {e}"));
    assert!(matches!(p1.instruction, InstructionPayload::Full { .. }));

    let p2 = assembler
        .assemble(
            PromptBudget::Minimal,
            "You are Sharbh.",
            &[],
            "Shared instruction blob.",
        )
        .unwrap_or_else(|e| panic!("assemble 2: {e}"));
    assert!(matches!(
        p2.instruction,
        InstructionPayload::DigestRef { .. }
    ));
}

#[tokio::test]
async fn v_agt_09_browser_snapshot_cas_and_diff_under_1500_tokens() {
    let cas = MemoryCasStore::new();
    let dom1 = format!("<html><body>{}</body></html>", "node ".repeat(14_000));
    let dom2 = format!(
        "<html><body>{}updated</body></html>",
        "node ".repeat(14_000)
    );
    let d1 = cas
        .put(dom1.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("put 1: {e}"));
    let d2 = cas
        .put(dom2.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("put 2: {e}"));
    let roundtrip = cas
        .read_cas_span(d2, 0, dom2.len() as u32)
        .await
        .unwrap_or_else(|e| panic!("read 2: {e}"));
    assert_eq!(roundtrip, dom2.as_bytes());

    let snap_ref = BrowserSnapshotRef {
        snapshot_id: d2.0,
        delta_from: Some(d1.0),
        element_refs_digest: sha256_blob(b"updated").0,
        inline_token_cap: BrowserSnapshotRef::DEFAULT_INLINE_TOKEN_CAP,
    };
    assert_eq!(snap_ref.delta_from, Some(d1.0));
    assert!(snap_ref.inline_token_cap <= 1_500);
}

#[test]
fn v_agt_10_glob_match_rule_and_committed_head_repo_unverified() {
    let fe_rule = RuleLoader::from_committed_head(
        ".srx/rules/ui.md",
        RuleApplyMode::GlobMatch {
            globs: vec!["apps/web/**".to_owned()],
        },
        "Use CSS vars.",
    );
    assert_eq!(fe_rule.trust_rank, TrustRank::RepoUnverified);
    assert!(RuleLoader::matches_path(&fe_rule, "apps/web/app.ts"));
    assert!(!RuleLoader::matches_path(
        &fe_rule,
        "crates/srx-agent/src/lib.rs"
    ));
}

#[tokio::test]
async fn v_agt_12_pre_compress_snapshot_clamps_trigger_and_breaks_spiral() {
    let mut guard = CompactionGuard::for_window(200_000, 10_000);
    assert_eq!(guard.trigger_tokens, 38_000);
    let snap = guard
        .try_compact(
            &TestPreCompress,
            SessionId([12u8; 16]),
            40_000,
            vec!["no-secrets".to_owned()],
            vec!["t-12".to_owned()],
        )
        .await
        .unwrap_or_else(|e| panic!("compact 1: {e}"));
    assert!(snap.is_some());
    let _ = guard
        .try_compact(
            &TestPreCompress,
            SessionId([12u8; 16]),
            40_000,
            vec![],
            vec![],
        )
        .await
        .unwrap_or_else(|e| panic!("compact 2: {e}"));
    assert!(matches!(
        guard
            .try_compact(
                &TestPreCompress,
                SessionId([12u8; 16]),
                40_000,
                vec![],
                vec![]
            )
            .await,
        Err(AgentError::CompactionSpiral { .. })
    ));

    let small = CompactionGuard::for_window(32_000, 2_000);
    assert_eq!(small.trigger_tokens, 6_000);
}
