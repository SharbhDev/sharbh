use srx_kernel::*;
use srx_proto::PlanItemId;
use srx_store::*;
use uuid::Uuid;

fn make_node(task_id: Uuid, campaign_id: Uuid, state: NodeState) -> DagNode {
    DagNode {
        task_id: TaskId(task_id),
        campaign_id: CampaignId(campaign_id),
        change_id: ChangeId([1u8; 16]),
        kind: NodeKind::Edit,
        state,
        generation: Generation(1),
        attempt: 0,
        rework_of: None,
        rework_policy: ReworkPolicy {
            max_generations: 3,
            max_attempts_per_generation: 3,
        },
        priority: ResourcePriority::Foreground,
        payload_sha256: Sha256Digest([2u8; 32]),
        created_ns: 100,
        updated_ns: 100,
    }
}

#[test]
fn schema_counts_and_future_version_rejection() {
    let kernel = match KernelStore::open_in_memory() {
        Ok(k) => k,
        Err(e) => panic!("kernel open failed: {e}"),
    };
    assert_eq!(kernel.user_version(), Ok(KERNEL_SCHEMA_VERSION));
    assert_eq!(kernel.table_count(), Ok(KERNEL_V13_TABLE_COUNT));

    let audit = match AuditStore::open_in_memory(BreakerConfig::default()) {
        Ok(a) => a,
        Err(e) => panic!("audit open failed: {e}"),
    };
    assert_eq!(audit.table_count(), Ok(7));
    assert_eq!(audit.trigger_count(), Ok(14));

    // Future user_version fails closed on reopen.
    let db_path = std::env::temp_dir().join(format!("srx-store-ver-{}.db", Uuid::now_v7()));
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap_or_else(|e| panic!("open: {e}"));
        conn.execute_batch("PRAGMA user_version = 99;")
            .unwrap_or_else(|e| panic!("pragma: {e}"));
    }
    assert!(KernelStore::open(&db_path).is_err());
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn dag_idempotency_single_lease_and_worker_quarantine() {
    let kernel = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("open: {e}"));
    let camp = Uuid::now_v7();
    let t1 = Uuid::now_v7();
    let key = IdempotencyKey([0xAA; 16]);
    let sub = TaskSubmission {
        idempotency_key: key,
        request_sha256: Sha256Digest([0x11; 32]),
        ttl_ns: 60_000_000_000,
        node: make_node(t1, camp, NodeState::Ready),
        edges: Vec::new(),
    };

    // K-INV-02: first commit, replay, conflict.
    assert!(matches!(
        kernel.submit_task(&sub, 1_000),
        Ok(IdempotencyOutcome::Committed { .. })
    ));
    assert!(matches!(
        kernel.submit_task(&sub, 2_000),
        Ok(IdempotencyOutcome::Replayed { .. })
    ));
    let mut mutated = sub.clone();
    mutated.request_sha256 = Sha256Digest([0x22; 32]);
    assert!(matches!(
        kernel.submit_task(&mutated, 3_000),
        Ok(IdempotencyOutcome::Conflict { .. })
    ));

    // Self-loop cycle rejected.
    let t_cyc = Uuid::now_v7();
    let cyc_sub = TaskSubmission {
        idempotency_key: IdempotencyKey([0xBB; 16]),
        request_sha256: Sha256Digest([0x33; 32]),
        ttl_ns: 60_000_000_000,
        node: make_node(t_cyc, camp, NodeState::Ready),
        edges: vec![DagEdge {
            campaign_id: CampaignId(camp),
            from_task: TaskId(t_cyc),
            to_task: TaskId(t_cyc),
            kind: EdgeKind::DependsOn,
            created_ns: 1_000,
        }],
    };
    assert!(matches!(
        kernel.submit_task(&cyc_sub, 1_000),
        Err(KernelError::DagCycle(_))
    ));

    // K-INV-01: single-active lease exclusivity and fencing monotonicity.
    let w1 = WorkerId(Uuid::now_v7());
    let w2 = WorkerId(Uuid::now_v7());
    let lease = kernel
        .claim_lease(TaskId(t1), w1, 10_000, 1_000)
        .unwrap_or_else(|e| panic!("claim1 failed: {e}"));
    assert!(matches!(
        kernel.claim_lease(TaskId(t1), w2, 10_000, 1_500),
        Err(KernelError::LeaseHeld(_))
    ));
    assert_eq!(kernel.reclaim_expired(20_000), Ok(1));
    let lease2 = kernel
        .claim_lease(TaskId(t1), w2, 10_000, 20_001)
        .unwrap_or_else(|e| panic!("claim2 failed: {e}"));
    assert!(lease2.fencing_token > lease.fencing_token);

    // K-INV-10: 5 crashes inside 60 s quarantines worker and blocks lease claims.
    let w_bad = WorkerId(Uuid::now_v7());
    for i in 0..4 {
        let h = kernel
            .record_worker_crash(w_bad, "boom", i * 1_000_000_000)
            .unwrap_or_else(|e| panic!("crash: {e}"));
        assert_eq!(h.state, WorkerState::Backoff);
    }
    let h5 = kernel
        .record_worker_crash(w_bad, "boom", 59_000_000_000)
        .unwrap_or_else(|e| panic!("crash5: {e}"));
    assert_eq!(h5.state, WorkerState::Quarantined);
    assert!(matches!(
        kernel.claim_lease(TaskId(t1), w_bad, 10_000, 60_000_000_000),
        Err(KernelError::WorkerQuarantined(_, _))
    ));

    // 5th crash at 61 s falls outside 60 s window and stays in Backoff.
    let w_ok = WorkerId(Uuid::now_v7());
    for i in 0..4 {
        let _ = kernel.record_worker_crash(w_ok, "blip", i * 100_000_000);
    }
    let h_late = kernel
        .record_worker_crash(w_ok, "blip", 61_000_000_000)
        .unwrap_or_else(|e| panic!("late crash: {e}"));
    assert_eq!(h_late.state, WorkerState::Backoff);

    // Backoff cooldown blocks claim_lease until next_eligible_ns.
    assert!(matches!(
        kernel.claim_lease(
            TaskId(t1),
            w_ok,
            10_000,
            h_late.next_eligible_ns.saturating_sub(1)
        ),
        Err(KernelError::WorkerQuarantined(_, _))
    ));
    assert!(kernel.reclaim_expired(h_late.next_eligible_ns + 1).is_ok());
    let lease_after_backoff = kernel
        .claim_lease(TaskId(t1), w_ok, 10_000, h_late.next_eligible_ns)
        .unwrap_or_else(|e| panic!("claim after backoff failed: {e}"));

    // Renewing an already-expired lease fails closed.
    assert!(matches!(
        kernel.renew_lease(
            lease_after_backoff.lease_id,
            lease_after_backoff.fencing_token,
            10_000,
            lease_after_backoff.expires_ns + 1
        ),
        Err(KernelError::LeaseFenced(_))
    ));
}

#[test]
fn audit_triggers_hash_chain_outbox_and_breakers() {
    let kernel = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("open: {e}"));
    let audit = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("audit: {e}"));

    let camp = CampaignId(Uuid::now_v7());
    let task = TaskId(Uuid::now_v7());
    let sub = TaskSubmission {
        idempotency_key: IdempotencyKey([0xCC; 16]),
        request_sha256: Sha256Digest([0x44; 32]),
        ttl_ns: 60_000_000_000,
        node: make_node(task.0, camp.0, NodeState::Ready),
        edges: Vec::new(),
    };
    let _ = kernel
        .submit_task(&sub, 100)
        .unwrap_or_else(|e| panic!("submit: {e}"));

    // K-INV-06: outbox relay mirrors once and deduplicates retries.
    let relay = SqliteOutboxRelay::new(&kernel, &audit);
    assert_eq!(relay.pending_count(), Ok(1));
    assert_eq!(relay.drain_batch(10, 200), Ok(1));
    assert_eq!(relay.pending_count(), Ok(0));
    assert_eq!(audit.verify_chain(1, None), Ok(1));

    // K-INV-03: Seed 1 row in each of the other 6 audit tables and verify UPDATE and DELETE abort on all 7.
    let zero16 = "X'00000000000000000000000000000000'";
    let zero32 = "X'0000000000000000000000000000000000000000000000000000000000000000'";
    let zero48 = "X'000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'";
    for seed in [
        format!(
            "INSERT INTO breaker_events (event_id, scope_id, kind, status, current_value, threshold_value, sample_count, delta_jcs, prev_row_hash, row_hash, created_ns) VALUES ({zero16}, 's', 'AttemptCap', 'Closed', 0.0, 3.0, 0, '{{}}', {zero32}, {zero32}, 1)"
        ),
        format!(
            "INSERT INTO oracle_receipts (receipt_id, campaign_id, suite_id, verdict_jcs, prev_row_hash, row_hash, created_ns) VALUES ({zero16}, {zero16}, 'suite', '{{}}', {zero32}, {zero32}, 1)"
        ),
        format!(
            "INSERT INTO attestations (attestation_id, subject_digest, dsse_envelope_jcs, prev_row_hash, row_hash, created_ns) VALUES ({zero16}, {zero32}, '{{}}', {zero32}, {zero32}, 1)"
        ),
        format!(
            "INSERT INTO tombstones (tombstone_id, target_table, target_event_id, reason, actor, prev_row_hash, row_hash, created_ns) VALUES ({zero16}, 'audit_events', {zero16}, 'fix', 'sarvex', {zero32}, {zero32}, 1)"
        ),
        format!(
            "INSERT INTO compute_receipts (receipt_id, idempotency_key, request_digest, change_id, class, target_id, target_kind, platform_os, platform_arch, input_digest, duration_ms, llm_ms, remote_compute_ms, queue_ms, human_wait_ms, local_tool_ms, cost_micro_usd, prev_row_hash, row_hash, created_ns) VALUES ({zero16}, {zero16}, {zero32}, {zero16}, 'Build', 'local', 'Local', 'macos', 'arm64', {zero32}, 1, 0, 0, 0, 0, 1, 0, {zero32}, {zero32}, 1)"
        ),
        format!(
            "INSERT INTO verify_receipts (envelope_id, change_id, lane, bucket, evidence_tier, assurance_rank, disposition, status_tag, verdict, attribution, read_only_ok, pre_tree_sha384, post_tree_sha384, prev_row_hash, row_hash, created_ns) VALUES ({zero16}, {zero16}, 'Lane0', 'Deterministic', 2, 1, 2, 'Verified', 'Pass', 'srx', 1, {zero48}, {zero48}, {zero32}, {zero32}, 1)"
        ),
    ] {
        audit
            .execute_raw(&seed)
            .unwrap_or_else(|e| panic!("seed failed: {e}"));
    }

    for table in [
        "audit_events",
        "breaker_events",
        "oracle_receipts",
        "attestations",
        "tombstones",
        "compute_receipts",
        "verify_receipts",
    ] {
        assert!(
            audit
                .execute_raw(&format!("UPDATE {table} SET seq = 999"))
                .is_err(),
            "UPDATE must abort on {table}"
        );
        assert!(
            audit.execute_raw(&format!("DELETE FROM {table}")).is_err(),
            "DELETE must abort on {table}"
        );
    }

    // Tampered row_hash on a fresh DB (bypassing trigger via DROP TRIGGER) is caught by verify_chain.
    let tampered = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("tamper db: {e}"));
    let _ = tampered
        .append_idempotent(&AuditOutboxEntry {
            outbox_seq: OutboxSeq(1),
            event_id: Uuid::now_v7(),
            category: AuditCategory::TaskLifecycle,
            actor: "kernel".into(),
            payload_jcs: "{}".into(),
            created_ns: 1,
        })
        .unwrap_or_else(|e| panic!("append: {e}"));
    assert_eq!(tampered.verify_chain(1, None), Ok(1));
    let _ = tampered.execute_raw("DROP TRIGGER trg_audit_no_update");
    let _ = tampered.execute_raw(&format!("UPDATE audit_events SET row_hash = {zero32}"));
    assert!(tampered.verify_chain(1, None).is_err());

    // K-INV-09: HTTP 429 excluded from SystemicFaultStreak; RollingCleanRate 12/20 vs 13/20.
    let f_rl = audit
        .record_fault(camp, true, "429", 100)
        .unwrap_or_else(|e| panic!("rl fault: {e}"));
    assert_eq!(f_rl.status, BreakerStatus::Closed);
    assert_eq!(f_rl.current_value, 0.0);

    for _ in 0..2 {
        let s = audit
            .record_fault(camp, false, "crash", 200)
            .unwrap_or_else(|e| panic!("fault: {e}"));
        assert_eq!(s.status, BreakerStatus::Closed);
    }
    let tripped = audit
        .record_fault(camp, false, "crash", 300)
        .unwrap_or_else(|e| panic!("fault3: {e}"));
    assert_eq!(tripped.status, BreakerStatus::Open);
    assert!(matches!(
        audit.check_dispatch_allowed(camp, task),
        Err(KernelError::BreakerOpen(BreakerKind::SystemicFaultStreak))
    ));
    let reset = audit
        .operator_reset(
            &camp.0.to_string(),
            BreakerKind::SystemicFaultStreak,
            "sarvex",
            "fixed",
            400,
        )
        .unwrap_or_else(|e| panic!("reset: {e}"));
    assert_eq!(reset.status, BreakerStatus::Closed);

    // 12/20 clean = 0.60 < 0.65 => Open.
    let camp_fail = CampaignId(Uuid::now_v7());
    for i in 0..20 {
        let st = audit
            .record_task_outcome(camp_fail, i < 12, i)
            .unwrap_or_else(|e| panic!("outcome: {e}"));
        if i == 19 {
            assert_eq!(st.status, BreakerStatus::Open);
        }
    }
    // 13/20 clean = 0.65 >= 0.65 => Closed.
    let camp_ok = CampaignId(Uuid::now_v7());
    for i in 0..20 {
        let st = audit
            .record_task_outcome(camp_ok, i < 13, i)
            .unwrap_or_else(|e| panic!("outcome: {e}"));
        if i == 19 {
            assert_eq!(st.status, BreakerStatus::Closed);
        }
    }

    // AttemptCap tripping on Generation(1) blocks check_dispatch_allowed until operator_reset.
    let att_camp = CampaignId(Uuid::now_v7());
    let att_task = TaskId(Uuid::now_v7());
    for attempt in 1..=3 {
        let st = audit
            .record_attempt(att_task, Generation(1), attempt * 10)
            .unwrap_or_else(|e| panic!("attempt {attempt}: {e}"));
        if attempt == 3 {
            assert_eq!(st.status, BreakerStatus::Open);
        }
    }
    assert!(matches!(
        audit.check_dispatch_allowed(att_camp, att_task),
        Err(KernelError::BreakerOpen(BreakerKind::AttemptCap))
    ));
    let att_reset = audit
        .operator_reset(
            &format!("{}:g1", att_task.0),
            BreakerKind::AttemptCap,
            "sarvex",
            "cleared",
            100,
        )
        .unwrap_or_else(|e| panic!("attempt reset: {e}"));
    assert_eq!(att_reset.status, BreakerStatus::Closed);
    assert!(audit.check_dispatch_allowed(att_camp, att_task).is_ok());

    // clear_fault_streak succeeds while Closed and fails once Open.
    let streak_camp = CampaignId(Uuid::now_v7());
    let _ = audit
        .record_fault(streak_camp, false, "blip", 10)
        .unwrap_or_else(|e| panic!("fault1: {e}"));
    assert!(audit.clear_fault_streak(streak_camp, 20).is_ok());
    for i in 0..3 {
        let _ = audit
            .record_fault(streak_camp, false, "crash", 30 + i)
            .unwrap_or_else(|e| panic!("fault trip: {e}"));
    }
    assert!(matches!(
        audit.clear_fault_streak(streak_camp, 40),
        Err(KernelError::BreakerOpen(BreakerKind::SystemicFaultStreak))
    ));

    // RollingCleanRate stays Open on extra clean outcomes, and operator_reset isolates pre-reset failures.
    let stayed_open = audit
        .record_task_outcome(camp_fail, true, 50)
        .unwrap_or_else(|e| panic!("extra clean outcome: {e}"));
    assert_eq!(stayed_open.status, BreakerStatus::Open);
    let _ = audit
        .operator_reset(
            &camp_fail.0.to_string(),
            BreakerKind::RollingCleanRate,
            "sarvex",
            "reset rolling",
            60,
        )
        .unwrap_or_else(|e| panic!("rolling reset: {e}"));
    let post_reset = audit
        .record_task_outcome(camp_fail, true, 70)
        .unwrap_or_else(|e| panic!("post-reset outcome: {e}"));
    assert_eq!(post_reset.status, BreakerStatus::Closed);
    assert_eq!(post_reset.sample_count, 1);

    // Sequence gap detected by verify_chain.
    let gapped = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("gapped db: {e}"));
    for seq in 1..=2u64 {
        let _ = gapped
            .append_idempotent(&AuditOutboxEntry {
                outbox_seq: OutboxSeq(seq),
                event_id: Uuid::now_v7(),
                category: AuditCategory::TaskLifecycle,
                actor: "kernel".into(),
                payload_jcs: "{}".into(),
                created_ns: seq as i64,
            })
            .unwrap_or_else(|e| panic!("append gapped: {e}"));
    }
    assert_eq!(gapped.verify_chain(1, None), Ok(2));
    let _ = gapped.execute_raw("DROP TRIGGER trg_audit_no_delete");
    let _ = gapped.execute_raw("DELETE FROM audit_events WHERE seq = 1");
    assert!(gapped.verify_chain(1, None).is_err());
}

#[test]
fn checkpoint_non_rewind_env_refs_ports_and_plan_exec_links() {
    let kernel = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("open: {e}"));

    // KRN-FF-01: reject plaintext secret canary in workspace_env_refs.
    assert!(
        kernel
            .insert_workspace_env_ref(
                [1u8; 16],
                "OPENAI_API_KEY",
                "keychain",
                "sk-proj-canary",
                10
            )
            .is_err()
    );
    assert!(
        kernel
            .insert_workspace_env_ref([1u8; 16], "OPENAI_API_KEY", "keychain", "srx.openai", 10)
            .is_ok()
    );

    // W-02: collision-free port leases.
    let p1 = kernel
        .allocate_port("wt-a", "SRX_PORT_WEB", 10)
        .unwrap_or_else(|e| panic!("alloc1: {e}"));
    let p2 = kernel
        .allocate_port("wt-a", "SRX_PORT_API", 11)
        .unwrap_or_else(|e| panic!("alloc2: {e}"));
    assert_ne!(p1.port, p2.port);
    assert_eq!(kernel.release_worktree("wt-a", 12), Ok(2));

    // KRN-FF-08 & plan_exec_links: active link uniqueness + overlay mismatch + selective campaign revert.
    let camp = CampaignId(Uuid::now_v7());
    let task_id = TaskId(Uuid::now_v7());
    let run_id = Uuid::now_v7();
    let _ = kernel
        .submit_task(
            &TaskSubmission {
                idempotency_key: IdempotencyKey([0xDD; 16]),
                request_sha256: Sha256Digest([0x55; 32]),
                ttl_ns: 60_000_000_000,
                node: make_node(task_id.0, camp.0, NodeState::Ready),
                edges: Vec::new(),
            },
            10,
        )
        .unwrap_or_else(|e| panic!("submit: {e}"));
    kernel
        .insert_session_and_run([9u8; 16], run_id, camp, 10)
        .unwrap_or_else(|e| panic!("run: {e}"));
    let plan_id = PlanItemId([7u8; 16]);
    let fm = Sha256Digest([3u8; 32]);
    let b3 = ContentDigest([4u8; 32]);
    kernel
        .upsert_plan_exec_link(&PlanExecLinkRecord {
            plan_item_id: plan_id,
            workspace_id: [1u8; 16],
            campaign_id: camp,
            task_id,
            run_id,
            frontmatter_sha256: fm,
            content_blake3: b3,
            link_state: "Active".into(),
            linked_ns: 15,
        })
        .unwrap_or_else(|e| panic!("link: {e}"));

    // Body drift triggers PlanOverlayMismatch even with unchanged frontmatter.
    let mismatch = kernel
        .check_plan_overlay_mismatch(plan_id, fm, ContentDigest([9u8; 32]))
        .unwrap_or_else(|e| panic!("check mismatch: {e}"));
    assert!(mismatch.is_some());

    // Activity event survives checkpoint revert; plan_exec_links transitions to Reverted.
    let _ = kernel
        .insert_activity_event(None, [1u8; 32], 1, "info", "keep across revert", 20)
        .unwrap_or_else(|e| panic!("activity: {e}"));

    let cp_id = CheckpointId(Uuid::now_v7());
    let draft = HolisticCheckpoint {
        checkpoint_id: cp_id,
        parent_checkpoint_id: None,
        campaign_id: camp,
        change_id: ChangeId([1u8; 16]),
        worktree_oid: Oid::from_slice(RepoHashAlgo::Sha256, &[0xAA; 32])
            .unwrap_or_else(|| panic!("oid")),
        session_log_offset: ByteOffset(0),
        sqlite_snapshot_id: "snap-1".into(),
        db_branch: None,
        effect_class: EffectClass::Reversible,
        phase: CheckpointPhase::Preparing,
        created_ns: 20,
        updated_ns: 20,
    };
    let _ = kernel
        .begin_checkpoint(&draft, 20)
        .unwrap_or_else(|e| panic!("begin: {e}"));
    // K-INV-05: Preparing checkpoint cannot be reverted.
    assert!(matches!(
        kernel.revert_to_checkpoint(cp_id, "sarvex", 25),
        Err(KernelError::CheckpointNotCommitted(_))
    ));
    let _ = kernel
        .commit_checkpoint(cp_id, 30)
        .unwrap_or_else(|e| panic!("commit: {e}"));
    let reverted = kernel
        .revert_to_checkpoint(cp_id, "sarvex", 40)
        .unwrap_or_else(|e| panic!("revert: {e}"));
    assert_eq!(reverted.phase, CheckpointPhase::Reverted);
    assert_eq!(kernel.activity_event_count(), Ok(1));
    assert_eq!(
        kernel.plan_exec_link_state(plan_id, task_id),
        Ok(Some("Reverted".into()))
    );
}

#[test]
fn report_audit_entry_appends_and_verifies_hash_chain() {
    use srx_proto::ProtoVersion;

    let audit = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("audit: {e}"));
    let matcher = LinearSecretMatcher::new();
    let ctx = PathRedactionContext {
        repo_root: Some("/Users/dev/sharbh".to_owned()),
        home_dir: Some("/Users/dev".to_owned()),
    };
    let draft = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Feature,
        surface: SurfaceKind::Tui,
        symptom_kind: None,
        title: "[feature]: private-draft-title".to_owned(),
        rendered_body: "body with /Users/dev/sharbh/Cargo.toml".to_owned(),
        crate_scope: Some("srx-store".to_owned()),
        labels: vec!["enhancement".to_owned()],
    };
    let (sanitized, validated) = ReportEngine::validate_and_redact(&draft, &ctx, &matcher)
        .unwrap_or_else(|e| panic!("validate: {e}"));
    let bundle = ReportEngine::build_offline_bundle(&draft, &validated.body_sha256, &ctx, &matcher)
        .unwrap_or_else(|e| panic!("bundle: {e}"));
    let entry = ReportEngine::build_audit_entry(
        OutboxSeq(1),
        Uuid::now_v7(),
        "sarvex",
        &sanitized,
        &validated,
        &bundle.receipt,
        100,
    )
    .unwrap_or_else(|e| panic!("entry: {e}"));

    let ev1 = audit
        .append_idempotent(&entry)
        .unwrap_or_else(|e| panic!("append1: {e}"));
    let ev2 = audit
        .append_idempotent(&entry)
        .unwrap_or_else(|e| panic!("append2: {e}"));
    assert_eq!(ev1.seq, ev2.seq);
    assert_eq!(ev1.row_hash, ev2.row_hash);
    assert!(!ev1.payload_jcs.contains("private-draft-title"));
    assert!(!ev1.payload_jcs.contains("Cargo.toml"));
    assert_eq!(audit.verify_chain(1, None), Ok(1));
}

#[test]
fn report_outbox_relays_idempotently_from_kernel_to_audit_store() {
    use srx_proto::ProtoVersion;

    let kernel = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("kernel: {e}"));
    let audit = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("audit: {e}"));
    let matcher = LinearSecretMatcher::new();
    let ctx = PathRedactionContext {
        repo_root: Some("/Users/dev/sharbh".to_owned()),
        home_dir: Some("/Users/dev".to_owned()),
    };
    let draft = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::Cli,
        symptom_kind: Some(ReportSymptomKind::Crash),
        title: "[bug]: private-outbox-title".to_owned(),
        rendered_body: "repro at /Users/dev/sharbh/src/lib.rs".to_owned(),
        crate_scope: Some("srx-kernel".to_owned()),
        labels: vec!["bug".to_owned()],
    };
    let (sanitized, validated) = ReportEngine::validate_and_redact(&draft, &ctx, &matcher)
        .unwrap_or_else(|e| panic!("validate: {e}"));
    let bundle = ReportEngine::build_offline_bundle(&draft, &validated.body_sha256, &ctx, &matcher)
        .unwrap_or_else(|e| panic!("bundle: {e}"));
    let entry = ReportEngine::build_audit_entry(
        OutboxSeq(0),
        Uuid::now_v7(),
        "sarvex",
        &sanitized,
        &validated,
        &bundle.receipt,
        150,
    )
    .unwrap_or_else(|e| panic!("entry: {e}"));

    let seq1 = kernel
        .enqueue_audit_outbox(&entry)
        .unwrap_or_else(|e| panic!("enqueue1: {e}"));
    let seq2 = kernel
        .enqueue_audit_outbox(&entry)
        .unwrap_or_else(|e| panic!("enqueue2: {e}"));
    assert_eq!(seq1, seq2);

    let relay = SqliteOutboxRelay::new(&kernel, &audit);
    assert_eq!(relay.pending_count(), Ok(1));
    assert_eq!(relay.drain_batch(10, 200), Ok(1));
    assert_eq!(relay.pending_count(), Ok(0));
    assert_eq!(relay.drain_batch(10, 201), Ok(0));
    assert_eq!(audit.verify_chain(1, None), Ok(1));
}

#[test]
fn concurrent_wal_outbox_and_audit_chain_remain_intact() {
    let dir = std::env::temp_dir().join(format!(
        "srx-store-wal-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let kernel_path = dir.join("srx-kernel.db");
    let audit_path = dir.join("srx-audit.db");

    // Open single-writer on-disk DBs once and write concurrently across 4 threads.
    let shared_event_id = Uuid::now_v7();
    let total_unique = 4usize * 5usize + 1usize; // 4 threads * 5 unique + 1 shared
    let kernel_shared = std::sync::Arc::new(
        KernelStore::open(&kernel_path).unwrap_or_else(|e| panic!("kernel open: {e}")),
    );
    let audit_shared = std::sync::Arc::new(
        AuditStore::open(&audit_path, BreakerConfig::default())
            .unwrap_or_else(|e| panic!("audit open: {e}")),
    );
    let mut handles = Vec::new();
    for worker in 0..4usize {
        let k = std::sync::Arc::clone(&kernel_shared);
        let a = std::sync::Arc::clone(&audit_shared);
        handles.push(std::thread::spawn(move || -> Result<(), KernelError> {
            let shared_entry = AuditOutboxEntry {
                outbox_seq: OutboxSeq(0),
                event_id: shared_event_id,
                category: AuditCategory::PolicyDecision,
                actor: "srx:cli".to_owned(),
                payload_jcs: "{\"event\":\"shared\"}".to_owned(),
                created_ns: 100,
            };
            let _ = k.enqueue_audit_outbox(&shared_entry)?;
            let _ = a.append_idempotent(&shared_entry)?;
            for idx in 0..5usize {
                let entry = AuditOutboxEntry {
                    outbox_seq: OutboxSeq(0),
                    event_id: Uuid::now_v7(),
                    category: AuditCategory::PolicyDecision,
                    actor: "srx:cli".to_owned(),
                    payload_jcs: format!("{{\"idx\":{idx},\"worker\":{worker}}}"),
                    created_ns: 100 + (worker * 10 + idx) as i64,
                };
                let _ = k.enqueue_audit_outbox(&entry)?;
                if idx % 2 == 0 {
                    let _ = a.append_idempotent(&entry)?;
                }
            }
            Ok(())
        }));
    }
    for h in handles {
        let res = h
            .join()
            .unwrap_or_else(|_| panic!("worker thread panicked"));
        if let Err(e) = res {
            panic!("concurrent WAL worker failed: {e}");
        }
    }
    drop(kernel_shared);
    drop(audit_shared);

    let kernel = KernelStore::open(&kernel_path).unwrap_or_else(|e| panic!("kernel reopen: {e}"));
    let audit = AuditStore::open(&audit_path, BreakerConfig::default())
        .unwrap_or_else(|e| panic!("audit reopen: {e}"));
    let relay = SqliteOutboxRelay::new(&kernel, &audit);
    let _ = relay
        .drain_batch(100, 999)
        .unwrap_or_else(|e| panic!("drain failed: {e}"));
    assert_eq!(relay.pending_count(), Ok(0));
    assert_eq!(audit.verify_chain(1, None), Ok(total_unique as u64));

    // Reusing an existing event_id with mismatched payload/actor fails closed.
    let conflict_entry = AuditOutboxEntry {
        outbox_seq: OutboxSeq(0),
        event_id: shared_event_id,
        category: AuditCategory::PolicyDecision,
        actor: "srx:other".to_owned(),
        payload_jcs: "{\"event\":\"tampered\"}".to_owned(),
        created_ns: 101,
    };
    assert!(kernel.enqueue_audit_outbox(&conflict_entry).is_err());
    assert!(audit.append_idempotent(&conflict_entry).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v_swm_03_spend_generation_cas_pins_and_audit_receipts() {
    let dir = std::env::temp_dir().join(format!(
        "srx-store-swm03-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let kernel_path = dir.join("srx-kernel.db");
    let audit_path = dir.join("srx-audit.db");

    let camp = CampaignId(Uuid::now_v7());
    let task_id = TaskId(Uuid::now_v7());
    let run_id = Uuid::now_v7();
    let change_id = ChangeId([0x42; 16]);
    let worker_id = WorkerId(Uuid::now_v7());
    let cp_id = CheckpointId(Uuid::now_v7());
    let t0 = 10_000_000_000_000_000i64;

    {
        let kernel = KernelStore::open(&kernel_path).unwrap_or_else(|e| panic!("open k: {e}"));
        let audit = AuditStore::open(&audit_path, BreakerConfig::default())
            .unwrap_or_else(|e| panic!("open a: {e}"));
        assert_eq!(kernel.table_count(), Ok(KERNEL_V13_TABLE_COUNT));
        assert_eq!(audit.table_count(), Ok(7));
        assert_eq!(audit.trigger_count(), Ok(14));

        let plan_node =
            new_synthetic_plan_node(task_id, camp, change_id, Sha256Digest([0x11; 32]), 3, t0);
        let _ = kernel
            .submit_task(
                &TaskSubmission {
                    idempotency_key: IdempotencyKey([0x71; 16]),
                    request_sha256: Sha256Digest([0x72; 32]),
                    ttl_ns: 60_000_000_000,
                    node: plan_node,
                    edges: Vec::new(),
                },
                t0,
            )
            .unwrap_or_else(|e| panic!("submit plan node: {e}"));

        // Nested lease depth <= 4 allowed; depth 5 rejected.
        assert!(matches!(
            kernel.claim_nested_lease(task_id, worker_id, Some(run_id), 5, 10_000, t0),
            Err(KernelError::PolicyDenied(_))
        ));
        let lease = kernel
            .claim_nested_lease(task_id, worker_id, Some(run_id), 4, 10_000, t0)
            .unwrap_or_else(|e| panic!("claim depth 4 failed: {e}"));
        assert!(matches!(
            kernel.claim_nested_lease(task_id, worker_id, Some(run_id), 1, 10_000, t0 + 1),
            Err(KernelError::LeaseHeld(_))
        ));
        kernel
            .release_lease(
                lease.lease_id,
                lease.fencing_token,
                NodeState::Ready,
                t0 + 2,
            )
            .unwrap_or_else(|e| panic!("release lease failed: {e}"));

        // Spend reservations survive checkpoint revert.
        kernel
            .reserve_spend(
                "leg-1",
                "llm",
                Some(camp),
                Some(task_id),
                None,
                "req-1",
                "local/qwen",
                MicroUsd(250_000),
                t0 + 60_000_000_000,
                t0,
            )
            .unwrap_or_else(|e| panic!("reserve_spend: {e}"));
        kernel
            .settle_spend("leg-1", MicroUsd(180_000), false, t0 + 10)
            .unwrap_or_else(|e| panic!("settle_spend: {e}"));

        let _ = kernel
            .advance_node_generation(task_id, t0 + 20)
            .unwrap_or_else(|e| panic!("advance_gen: {e}"));
        kernel
            .record_rolling_clean_terminal(camp, task_id, true, t0 + 30)
            .unwrap_or_else(|e| panic!("rolling_clean: {e}"));

        // CAS pins: one expired (> 7d) and one fresh hyperplan_run pin.
        let old_run = Uuid::now_v7();
        let new_run = Uuid::now_v7();
        kernel
            .pin_cas_owner(ContentDigest([0x01; 32]), "hyperplan_run", old_run, t0)
            .unwrap_or_else(|e| panic!("pin old: {e}"));
        let t_later = t0 + HYPERPLAN_CAS_PIN_TTL_NS + 1_000;
        kernel
            .pin_cas_owner(ContentDigest([0x02; 32]), "hyperplan_run", new_run, t_later)
            .unwrap_or_else(|e| panic!("pin new: {e}"));

        let draft = HolisticCheckpoint {
            checkpoint_id: cp_id,
            parent_checkpoint_id: None,
            campaign_id: camp,
            change_id,
            worktree_oid: Oid::from_slice(RepoHashAlgo::Sha256, &[0xBB; 32])
                .unwrap_or_else(|| panic!("oid")),
            session_log_offset: ByteOffset(0),
            sqlite_snapshot_id: "snap-swm03".into(),
            db_branch: None,
            effect_class: EffectClass::Reversible,
            phase: CheckpointPhase::Preparing,
            created_ns: t_later,
            updated_ns: t_later,
        };
        let _ = kernel
            .begin_checkpoint(&draft, t_later)
            .unwrap_or_else(|e| panic!("begin cp: {e}"));
        let _ = kernel
            .commit_checkpoint(cp_id, t_later + 1)
            .unwrap_or_else(|e| panic!("commit cp: {e}"));
        let _ = kernel
            .revert_to_checkpoint(cp_id, "sarvex", t_later + 2)
            .unwrap_or_else(|e| panic!("revert cp: {e}"));

        // run_orphan_gc sweeps only the expired > 7 d hyperplan_run pin.
        let gc = kernel
            .run_orphan_gc(t_later + 10)
            .unwrap_or_else(|e| panic!("orphan gc: {e}"));
        assert_eq!(gc.removed_cas_blobs, 1);
        assert_eq!(kernel.unpin_cas_owner("hyperplan_run", new_run), Ok(1));

        // Audit ext_jcs, verify_receipts, and compute_receipts with availability_hold.
        let _ = audit
            .append_event_with_ext(
                &AuditOutboxEntry {
                    outbox_seq: OutboxSeq(1),
                    event_id: Uuid::now_v7(),
                    category: AuditCategory::PolicyDecision,
                    actor: "srx:agent".into(),
                    payload_jcs: r#"{"event":"hyperplan_stage2"}"#.into(),
                    created_ns: t_later,
                },
                r#"{"run_id":"r1","stage":"stage2"}"#,
            )
            .unwrap_or_else(|e| panic!("append_event_with_ext: {e}"));
        assert_eq!(audit.verify_chain(1, None), Ok(1));

        let (vseq, _) = audit
            .record_verify_receipt(&SwarmVerifyReceiptInput {
                envelope_id: Uuid::now_v7(),
                change_id,
                lane: "Lane0".into(),
                bucket: "Deterministic".into(),
                evidence_tier: 2,
                assurance_rank: 1,
                disposition: 2,
                status_tag: "Verified".into(),
                verdict: "Pass".into(),
                attribution: "srx".into(),
                read_only_ok: true,
                pre_tree_sha384: Sha384Digest([0xAA; 48]),
                post_tree_sha384: Sha384Digest([0xBB; 48]),
                ext_jcs: r#"{"input_cas_digests":[]}"#.into(),
                created_ns: t_later,
            })
            .unwrap_or_else(|e| panic!("record_verify_receipt: {e}"));
        assert_eq!(vseq, 1);

        let (cseq, _) = audit
            .record_compute_receipt(&SwarmComputeReceiptInput {
                receipt_id: Uuid::now_v7(),
                idempotency_key: IdempotencyKey([0x91; 16]),
                leg_id: "scout-ext".into(),
                request_digest: Sha256Digest([0x12; 32]),
                change_id,
                class: "ExternalScout".into(),
                target_id: "offline".into(),
                target_kind: "None".into(),
                platform_os: "macos".into(),
                platform_arch: "arm64".into(),
                input_digest: Sha256Digest([0x13; 32]),
                output_digest: None,
                exit_code: None,
                availability_hold: true,
                duration_ms: 0,
                llm_ms: 0,
                remote_compute_ms: 0,
                queue_ms: 0,
                human_wait_ms: 0,
                local_tool_ms: 0,
                cost_micro_usd: MicroUsd(0),
                ext_jcs: r#"{"reason":"AirgapLocal"}"#.into(),
                created_ns: t_later,
            })
            .unwrap_or_else(|e| panic!("record_compute_receipt: {e}"));
        assert_eq!(cseq, 1);

        for attempt in 1..=3 {
            let st = audit
                .record_attempt(task_id, Generation(2), t_later + attempt)
                .unwrap_or_else(|e| panic!("record_attempt {attempt}: {e}"));
            if attempt == 3 {
                assert_eq!(st.status, BreakerStatus::Open);
            }
        }
    }

    // Reopen both DBs from disk and confirm persistence across daemon restart and revert.
    let kernel = KernelStore::open(&kernel_path).unwrap_or_else(|e| panic!("reopen k: {e}"));
    let audit = AuditStore::open(&audit_path, BreakerConfig::default())
        .unwrap_or_else(|e| panic!("reopen a: {e}"));
    assert_eq!(
        kernel.sum_task_spend_micro_usd(task_id),
        Ok(MicroUsd(180_000))
    );
    let node = kernel
        .get_node(task_id)
        .unwrap_or_else(|e| panic!("get_node: {e}"))
        .unwrap_or_else(|| panic!("node missing"));
    assert_eq!(node.generation, Generation(2));
    assert_eq!(node.attempt, 0);
    assert!(kernel.list_active_resource_grants(t0).is_ok());
    assert_eq!(audit.table_count(), Ok(7));
    assert_eq!(audit.trigger_count(), Ok(14));
    assert_eq!(audit.verify_chain(1, None), Ok(1));
    assert_eq!(
        audit.latest_compute_availability_hold(change_id),
        Ok(Some(true))
    );
    assert!(matches!(
        audit.check_dispatch_allowed(camp, task_id),
        Err(KernelError::BreakerOpen(BreakerKind::AttemptCap))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_store_read_only_open_recent_events_and_symlink_rejection() {
    use srx_kernel::{AuditCategory, AuditLedger, AuditOutboxEntry, OutboxSeq};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("sx-st-ro-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let db_path = dir.join("srx-audit.db");

    {
        let writer = AuditStore::open(&db_path, BreakerConfig::default())
            .unwrap_or_else(|e| panic!("open writer: {e}"));
        let categories = [
            AuditCategory::PolicyDecision,
            AuditCategory::WorkerHealth,
            AuditCategory::PolicyDecision,
            AuditCategory::WorkerHealth,
        ];
        for (idx, cat) in categories.into_iter().enumerate() {
            let entry = AuditOutboxEntry {
                outbox_seq: OutboxSeq((idx + 1) as u64),
                event_id: Uuid::now_v7(),
                category: cat,
                actor: format!("actor-{}", idx + 1),
                payload_jcs: format!("{{\"n\":{}}}", idx + 1),
                created_ns: (idx as i64) + 100,
            };
            let _ = writer
                .append_idempotent(&entry)
                .unwrap_or_else(|e| panic!("append {idx}: {e}"));
        }
    }

    let ro = AuditStore::open_read_only(&db_path).unwrap_or_else(|e| panic!("open ro: {e}"));
    assert_eq!(ro.table_count(), Ok(7));
    assert_eq!(ro.trigger_count(), Ok(14));
    assert_eq!(ro.verify_chain(1, None), Ok(4));

    let last_two = ro
        .recent_events(2, None)
        .unwrap_or_else(|e| panic!("recent 2: {e}"));
    let seqs: Vec<u64> = last_two.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![3, 4]);

    let policies = ro
        .recent_events(10, Some(AuditCategory::PolicyDecision))
        .unwrap_or_else(|e| panic!("recent policy: {e}"));
    let p_seqs: Vec<u64> = policies.iter().map(|e| e.seq).collect();
    assert_eq!(p_seqs, vec![1, 3]);

    // Mutating operations must fail on read-only connection.
    assert!(ro.execute_raw("DELETE FROM audit_events").is_err());

    // Missing path must fail without creating a database file.
    let missing = dir.join("does-not-exist.db");
    assert!(AuditStore::open_read_only(&missing).is_err());
    assert!(!missing.exists());

    // Symlinked DB path must be rejected on Unix.
    #[cfg(unix)]
    {
        let link = dir.join("audit-link.db");
        std::os::unix::fs::symlink(&db_path, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(AuditStore::open_read_only(&link).is_err());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn store_hardening_binds_migration_backup_path_and_rejects_bad_intent_or_audit_paths() {
    use rusqlite::params;
    use srx_store::{FileEditIntentRecord, KernelStore};
    use std::path::Path;

    // AuditStore::open_read_only rejects control characters.
    assert!(AuditStore::open_read_only(Path::new("/tmp/bad\naudio.db")).is_err());

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("sx-st-bak-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let db_path = dir.join("srx-kernel.db");
    let victim = dir.join("victim.txt");
    let victim_bak = dir.join("other.pre-v2.bak");
    std::fs::write(&victim, b"keep-me").unwrap_or_else(|e| panic!("write victim: {e}"));
    std::fs::write(&victim_bak, b"keep-bak").unwrap_or_else(|e| panic!("write victim_bak: {e}"));

    let store = KernelStore::open_at(&db_path, 1_000).unwrap_or_else(|e| panic!("open: {e}"));

    // Tampered migration_backup_path pointing outside this DB's own backup must fail closed.
    let raw_conn = rusqlite::Connection::open(&db_path).unwrap_or_else(|e| panic!("raw open: {e}"));
    for target in [&victim, &victim_bak] {
        let t_str = target.to_string_lossy().into_owned();
        raw_conn
            .execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('migration_backup_path', ?1)",
                params![t_str],
            )
            .unwrap_or_else(|e| panic!("inject path: {e}"));
        raw_conn
            .execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('migration_completed_ns', '1000')",
                [],
            )
            .unwrap_or_else(|e| panic!("inject ts: {e}"));
        assert!(
            store
                .finalize_migration_backup(1_000 + srx_store::MIGRATION_BACKUP_HOLD_NS)
                .is_err()
        );
        assert!(
            target.exists(),
            "tampered target deleted: {}",
            target.display()
        );
    }
    drop(raw_conn);

    // file_edit_intents rejects Windows drive prefix and > 1024-byte rel_path.
    for bad_rel in ["C:src/lib.rs".to_owned(), "a".repeat(1_025)] {
        assert!(
            store
                .upsert_file_edit_intent(&FileEditIntentRecord {
                    intent_id: Uuid::now_v7(),
                    worktree_id: [1u8; 16],
                    rel_path: bad_rel,
                    holder_session_id: [2u8; 16],
                    intent_kind: "Edit".to_owned(),
                    expires_ns: 200,
                    created_ns: 100,
                })
                .is_err()
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_open_brand_new_db_handles_create_race() {
    let dir = std::env::temp_dir().join(format!(
        "srx-store-create-race-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let kernel_path = dir.join("srx-kernel.db");

    let thread_count = 8usize;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(thread_count));
    let mut handles = Vec::with_capacity(thread_count);
    for _ in 0..thread_count {
        let kp = kernel_path.clone();
        let b = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || -> Result<(), KernelError> {
            b.wait();
            let _store = KernelStore::open(&kp)?;
            Ok(())
        }));
    }
    let mut ok_count = 0usize;
    for h in handles {
        let res = h
            .join()
            .unwrap_or_else(|_| panic!("cold-open worker panicked"));
        match res {
            Ok(()) => ok_count += 1,
            Err(KernelError::Storage(msg)) => assert!(
                msg.contains("database custody lock"),
                "unexpected storage error on cold-open race: {msg}"
            ),
            Err(other) => panic!("unexpected error on cold-open race: {other:?}"),
        }
    }
    assert!(
        ok_count >= 1,
        "at least one concurrent cold-open must succeed"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(&kernel_path).unwrap_or_else(|e| panic!("stat: {e}"));
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let link_path = dir.join("srx-kernel-link.db");
        std::os::unix::fs::symlink(&kernel_path, &link_path)
            .unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(KernelStore::open(&link_path).is_err());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn list_active_resource_grants_excludes_released_rows() {
    let kernel = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("open store: {e}"));
    kernel.set_host_budget_bytes(16 * 1024 * 1024 * 1024);
    let t0 = 1_000i64;
    let long_ttl_ns = 600_000_000_000i64;
    let short_ttl_ns = 5_000i64;

    let mk_req = |holder_id, ttl_ns| ResourceRequest {
        holder_id,
        task_id: None,
        priority: ResourcePriority::Foreground,
        cpu_rss_bytes: 96 * 1024 * 1024,
        gpu_vram_bytes: 0,
        codec_slots: 0,
        ttl_ns,
        parent_grant_id: None,
        enqueued_ns: t0,
        pid: None,
        single_gpu_cap: false,
    };

    let released = kernel
        .request_slot(&mk_req(WorkerId(Uuid::now_v7()), long_ttl_ns), t0)
        .unwrap_or_else(|e| panic!("request released grant: {e}"))
        .unwrap_or_else(|| panic!("expected released grant"));
    let held = kernel
        .request_slot(&mk_req(WorkerId(Uuid::now_v7()), long_ttl_ns), t0)
        .unwrap_or_else(|e| panic!("request held grant: {e}"))
        .unwrap_or_else(|| panic!("expected held grant"));
    let short = kernel
        .request_slot(&mk_req(WorkerId(Uuid::now_v7()), short_ttl_ns), t0)
        .unwrap_or_else(|e| panic!("request short grant: {e}"))
        .unwrap_or_else(|| panic!("expected short grant"));
    kernel
        .release_slot(released.grant_id, t0)
        .unwrap_or_else(|e| panic!("release_slot: {e}"));

    // The released grant keeps a future `expires_ns` but must not appear as active.
    let active = kernel
        .list_active_resource_grants(t0 + 1)
        .unwrap_or_else(|e| panic!("list active grants: {e}"));
    let active_ids: Vec<Uuid> = active.iter().map(|g| g.grant_id).collect();
    assert!(
        !active_ids.contains(&released.grant_id),
        "released grant listed as active"
    );
    assert!(active_ids.contains(&held.grant_id), "held grant missing");
    assert!(
        active_ids.contains(&short.grant_id),
        "unexpired short grant missing"
    );
    assert_eq!(active.len(), 2);
    assert!(active.iter().all(|g| g.expires_ns > t0 + 1));

    // After the short TTL passes, only the long-lived held grant stays active.
    let later = t0 + short_ttl_ns + 1;
    let active_later = kernel
        .list_active_resource_grants(later)
        .unwrap_or_else(|e| panic!("list active grants later: {e}"));
    assert_eq!(active_later.len(), 1);
    assert_eq!(
        active_later.first().map(|g| g.grant_id),
        Some(held.grant_id)
    );
}
