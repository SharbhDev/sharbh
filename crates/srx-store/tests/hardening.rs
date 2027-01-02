#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Security and operational hardening integration tests for `srx-store`.

use srx_kernel::{
    AuditCategory, AuditLedger, AuditOutboxEntry, BreakerConfig, BreakerKind, BreakerLedger,
    CampaignId, ChangeId, ContentDigest, IdempotencyKey, MicroUsd, OutboxRelay, OutboxSeq,
    Sha256Digest, SwarmComputeReceiptInput, SwarmVerifyReceiptInput, TaskId,
};
use srx_proto::TrustRank;
use srx_store::{
    AuditStore, BotMemoryIndexRecord, BotTriggerRecord, CacheLedgerRecord, CloudLeaseRecord,
    DebugHypothesisRecord, DebugProbeRecord, FileEditIntentRecord,
    ImportedTranscriptManifestRecord, KernelStore, LocalAutomationRecord, MAX_AUDIT_EXT_JCS_BYTES,
    MAX_AUDIT_PAYLOAD_BYTES, SqliteOutboxRelay, UnifiedLoopRunRecord,
};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("srx-store-harden-{label}-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir temp failed: {e}"));
    dir
}

fn sample_entry(event_id: Uuid, actor: &str, payload_jcs: &str, seq: u64) -> AuditOutboxEntry {
    AuditOutboxEntry {
        outbox_seq: OutboxSeq(seq),
        event_id,
        category: AuditCategory::PolicyDecision,
        actor: actor.to_owned(),
        payload_jcs: payload_jcs.to_owned(),
        created_ns: 1_000 + seq as i64,
    }
}

#[test]
fn db_open_enforces_unix_0600_rejects_control_paths_and_symlink_sidecars() {
    let dir = temp_dir("open");
    let kernel_path = dir.join("srx-kernel.db");
    let audit_path = dir.join("srx-audit.db");

    assert!(KernelStore::open(Path::new("/tmp/bad\nkernel.db")).is_err());
    assert!(AuditStore::open(Path::new("/tmp/bad\raudit.db"), BreakerConfig::default()).is_err());

    let k = KernelStore::open(&kernel_path).unwrap_or_else(|e| panic!("open kernel: {e}"));
    let a = AuditStore::open(&audit_path, BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit: {e}"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&kernel_path, &audit_path] {
            let mode = fs::symlink_metadata(p)
                .unwrap_or_else(|e| panic!("stat db: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 for {}", p.display());
        }
    }
    drop(k);
    drop(a);

    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"untouched").unwrap_or_else(|e| panic!("write victim: {e}"));

        let k_wal_db = dir.join("k-wal-test.db");
        std::os::unix::fs::symlink(&victim, format!("{}-wal", k_wal_db.display()))
            .unwrap_or_else(|e| panic!("symlink wal: {e}"));
        assert!(KernelStore::open(&k_wal_db).is_err());

        let a_shm_db = dir.join("a-shm-test.db");
        std::os::unix::fs::symlink(&victim, format!("{}-shm", a_shm_db.display()))
            .unwrap_or_else(|e| panic!("symlink shm: {e}"));
        assert!(AuditStore::open(&a_shm_db, BreakerConfig::default()).is_err());

        // Read-only open must also reject symlinked -wal sidecar.
        let ro_db = dir.join("ro-sidecar.db");
        let _ = AuditStore::open(&ro_db, BreakerConfig::default())
            .unwrap_or_else(|e| panic!("init ro db: {e}"));
        let ro_wal = PathBuf::from(format!("{}-wal", ro_db.display()));
        let _ = fs::remove_file(&ro_wal);
        std::os::unix::fs::symlink(&victim, &ro_wal)
            .unwrap_or_else(|e| panic!("symlink ro wal: {e}"));
        assert!(AuditStore::open_read_only(&ro_db).is_err());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_store_enforces_payload_ext_actor_and_u64_receipt_bounds() {
    let audit = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit mem: {e}"));

    // Invalid actor (empty / control char).
    assert!(
        audit
            .append_idempotent(&sample_entry(Uuid::now_v7(), "  ", "{}", 1))
            .is_err()
    );
    assert!(
        audit
            .append_idempotent(&sample_entry(Uuid::now_v7(), "bad\nactor", "{}", 1))
            .is_err()
    );

    // Oversized payload_jcs and ext_jcs.
    let huge_payload = format!(r#"{{"p":"{}"}}"#, "x".repeat(MAX_AUDIT_PAYLOAD_BYTES));
    assert!(
        audit
            .append_idempotent(&sample_entry(Uuid::now_v7(), "sarvex", &huge_payload, 1))
            .is_err()
    );
    let huge_ext = format!(r#"{{"e":"{}"}}"#, "x".repeat(MAX_AUDIT_EXT_JCS_BYTES));
    assert!(
        audit
            .append_event_with_ext(&sample_entry(Uuid::now_v7(), "sarvex", "{}", 1), &huge_ext)
            .is_err()
    );

    // u64::MAX in compute receipt must fail instead of wrapping negative.
    let input = SwarmComputeReceiptInput {
        receipt_id: Uuid::now_v7(),
        idempotency_key: IdempotencyKey([0x11; 16]),
        leg_id: "primary".to_owned(),
        request_digest: Sha256Digest([0x22; 32]),
        change_id: ChangeId([0x33; 16]),
        class: "cpu".to_owned(),
        target_id: "local".to_owned(),
        target_kind: "host".to_owned(),
        platform_os: "macos".to_owned(),
        platform_arch: "aarch64".to_owned(),
        input_digest: Sha256Digest([0x44; 32]),
        output_digest: None,
        exit_code: Some(0),
        availability_hold: false,
        duration_ms: u64::MAX,
        llm_ms: 0,
        remote_compute_ms: 0,
        queue_ms: 0,
        human_wait_ms: 0,
        local_tool_ms: 0,
        cost_micro_usd: MicroUsd(1),
        ext_jcs: "{}".to_owned(),
        created_ns: 100,
    };
    assert!(audit.record_compute_receipt(&input).is_err());

    let bad_cost = SwarmComputeReceiptInput {
        duration_ms: 10,
        cost_micro_usd: MicroUsd(u64::MAX),
        ..input
    };
    assert!(audit.record_compute_receipt(&bad_cost).is_err());

    // verify_chain rejects from_seq > i64::MAX.
    assert!(audit.verify_chain((i64::MAX as u64) + 1, None).is_err());

    // operator_reset rejects empty/control scope_id, actor, and reason.
    assert!(
        audit
            .operator_reset("", BreakerKind::AttemptCap, "sarvex", "ok", 10)
            .is_err()
    );
    assert!(
        audit
            .operator_reset("scope-1", BreakerKind::AttemptCap, "bad\n", "ok", 10)
            .is_err()
    );
    assert!(
        audit
            .operator_reset("scope-1", BreakerKind::AttemptCap, "sarvex", "   ", 10)
            .is_err()
    );
}

#[test]
fn breaker_spend_and_reset_stay_atomic_and_chain_verifies() {
    let audit = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit mem: {e}"));
    let camp = CampaignId(Uuid::now_v7());
    let task = TaskId(Uuid::now_v7());

    let states = audit
        .record_spend(camp, task, MicroUsd(500), 10)
        .unwrap_or_else(|e| panic!("record_spend: {e}"));
    assert_eq!(states.len(), 2);
    assert_eq!(states[0].kind, BreakerKind::TaskUsdCap);
    assert_eq!(states[1].kind, BreakerKind::CampaignUsdCap);

    let reset = audit
        .operator_reset(
            &task.0.to_string(),
            BreakerKind::TaskUsdCap,
            "sarvex",
            "clear",
            20,
        )
        .unwrap_or_else(|e| panic!("operator_reset: {e}"));
    assert_eq!(reset.kind, BreakerKind::TaskUsdCap);

    let _ = audit
        .append_idempotent(&sample_entry(Uuid::now_v7(), "sarvex", r#"{"ok":true}"#, 1))
        .unwrap_or_else(|e| panic!("append event: {e}"));
    assert_eq!(
        audit
            .verify_chain(1, None)
            .unwrap_or_else(|e| panic!("verify_chain: {e}")),
        1
    );
}

#[test]
fn outbox_relay_uses_bounded_drain_and_o1_pending_count() {
    let kernel = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("open kernel: {e}"));
    let audit = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit: {e}"));
    let relay = SqliteOutboxRelay::new(&kernel, &audit);

    for i in 1..=3u64 {
        let _ = kernel
            .enqueue_audit_outbox(&sample_entry(Uuid::now_v7(), "sarvex", r#"{"n":1}"#, i))
            .unwrap_or_else(|e| panic!("enqueue {i}: {e}"));
    }
    assert_eq!(
        relay
            .pending_count()
            .unwrap_or_else(|e| panic!("pending_count: {e}")),
        3
    );
    assert_eq!(
        relay
            .drain_batch(0, 500)
            .unwrap_or_else(|e| panic!("drain 0: {e}")),
        0
    );
    assert_eq!(
        kernel
            .unmirrored_outbox_entries(0)
            .unwrap_or_else(|e| panic!("entries 0: {e}"))
            .len(),
        0
    );
    assert_eq!(
        relay
            .drain_batch(usize::MAX, 500)
            .unwrap_or_else(|e| panic!("drain all: {e}")),
        3
    );
    assert_eq!(
        relay
            .pending_count()
            .unwrap_or_else(|e| panic!("pending after drain: {e}")),
        0
    );
}

#[test]
fn outbox_rejects_entries_the_audit_ledger_would_refuse() {
    let kernel = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("open kernel: {e}"));
    let audit = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit: {e}"));
    let relay = SqliteOutboxRelay::new(&kernel, &audit);

    assert!(
        kernel
            .enqueue_audit_outbox(&sample_entry(Uuid::now_v7(), "bad\nactor", "{}", 1))
            .is_err(),
        "control character in actor must fail at enqueue"
    );
    assert!(
        kernel
            .enqueue_audit_outbox(&sample_entry(Uuid::now_v7(), "bad\u{202E}actor", "{}", 2))
            .is_err(),
        "BiDi character in actor must fail at enqueue"
    );
    assert!(
        kernel
            .enqueue_audit_outbox(&sample_entry(Uuid::now_v7(), "  ", "{}", 3))
            .is_err(),
        "blank actor must fail at enqueue"
    );
    let oversize = format!(r#"{{"blob":"{}"}}"#, "x".repeat(MAX_AUDIT_PAYLOAD_BYTES));
    assert!(
        kernel
            .enqueue_audit_outbox(&sample_entry(Uuid::now_v7(), "sarvex", &oversize, 4))
            .is_err(),
        "payload above MAX_AUDIT_PAYLOAD_BYTES must fail at enqueue"
    );
    assert_eq!(
        relay
            .pending_count()
            .unwrap_or_else(|e| panic!("pending_count: {e}")),
        0
    );

    let _ = kernel
        .enqueue_audit_outbox(&sample_entry(Uuid::now_v7(), "sarvex", r#"{"n":1}"#, 5))
        .unwrap_or_else(|e| panic!("enqueue clean entry: {e}"));
    assert_eq!(
        relay
            .drain_batch(10, 500)
            .unwrap_or_else(|e| panic!("drain: {e}")),
        1
    );
    assert_eq!(
        relay
            .pending_count()
            .unwrap_or_else(|e| panic!("pending after drain: {e}")),
        0
    );
}

/// Documents the relay stall that the producer guard prevents: a row that bypasses the guard
/// heads every batch and blocks all younger rows. A follow-up may park such a row instead.
#[test]
fn outbox_relay_still_stalls_on_a_pre_guard_row() {
    let dir = temp_dir("outbox-stall");
    let kernel_path = dir.join("srx-kernel.db");
    let kernel = KernelStore::open(&kernel_path).unwrap_or_else(|e| panic!("open kernel: {e}"));
    let audit = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit: {e}"));
    let relay = SqliteOutboxRelay::new(&kernel, &audit);

    let raw = rusqlite::Connection::open(&kernel_path).unwrap_or_else(|e| panic!("raw open: {e}"));
    raw.execute(
        "INSERT INTO audit_outbox (event_id, category, actor, payload_jcs, created_ns)
         VALUES (?1, 'PolicyDecision', ?2, '{}', 1)",
        rusqlite::params![Uuid::now_v7().as_bytes().as_slice(), "bad\nactor"],
    )
    .unwrap_or_else(|e| panic!("raw insert: {e}"));
    let _ = kernel
        .enqueue_audit_outbox(&sample_entry(Uuid::now_v7(), "sarvex", r#"{"n":1}"#, 2))
        .unwrap_or_else(|e| panic!("enqueue clean entry: {e}"));

    for attempt in 0..2 {
        assert!(
            relay.drain_batch(10, 500).is_err(),
            "rejected head row must fail drain attempt {attempt}"
        );
        assert_eq!(
            relay
                .pending_count()
                .unwrap_or_else(|e| panic!("pending_count: {e}")),
            2,
            "no row is mirrored while the head row is rejected"
        );
    }
    drop(raw);
    drop(kernel);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn file_edit_intents_rejects_backslash_paths() {
    let kernel = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("open kernel: {e}"));
    for bad in ["src\\main.rs", "foo\\..\\bar"] {
        assert!(
            kernel
                .upsert_file_edit_intent(&FileEditIntentRecord {
                    intent_id: Uuid::now_v7(),
                    worktree_id: [0x11; 16],
                    rel_path: bad.to_owned(),
                    holder_session_id: [0x22; 16],
                    intent_kind: "Edit".to_owned(),
                    expires_ns: 9_999,
                    created_ns: 100,
                })
                .is_err(),
            "expected backslash path rejected: {bad}"
        );
    }
}

#[test]
fn db_open_rejects_traversal_bidi_journal_symlink_fifo_and_sets_sidecar_0600() {
    let dir = temp_dir("db-deep");
    assert!(KernelStore::open(&dir.join("..").join("escape.db")).is_err());
    assert!(KernelStore::open(&dir.join("bad\u{202E}.db")).is_err());
    assert!(KernelStore::open(&dir.join("bad\u{200B}.db")).is_err());
    assert!(AuditStore::open(&dir.join("..").join("a.db"), BreakerConfig::default()).is_err());
    assert!(AuditStore::open(&dir.join("bad\u{2028}.db"), BreakerConfig::default()).is_err());
    assert!(AuditStore::open_read_only(&dir.join("..").join("ro.db")).is_err());
    assert!(AuditStore::open_read_only(&dir.join("bad\u{202E}.db")).is_err());

    let k_path = dir.join("sidecar.db");
    let k = KernelStore::open(&k_path).unwrap_or_else(|e| panic!("open k: {e}"));
    let a_path = dir.join("audit-sidecar.db");
    let a = AuditStore::open(&a_path, BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open a: {e}"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for base in [&k_path, &a_path] {
            for suffix in ["-wal", "-shm"] {
                let sc = PathBuf::from(format!("{}{suffix}", base.display()));
                if let Ok(meta) = fs::symlink_metadata(&sc) {
                    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
                }
            }
        }
    }
    drop(k);
    drop(a);

    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"keep").unwrap_or_else(|e| panic!("write victim: {e}"));
        let jrn_db = dir.join("jrn.db");
        std::os::unix::fs::symlink(&victim, format!("{}-journal", jrn_db.display()))
            .unwrap_or_else(|e| panic!("symlink journal: {e}"));
        assert!(KernelStore::open(&jrn_db).is_err());
        assert!(AuditStore::open(&jrn_db, BreakerConfig::default()).is_err());

        let fifo_db = dir.join("fifo.db");
        let st = std::process::Command::new("mkfifo").arg(&fifo_db).status();
        if matches!(st, Ok(s) if s.success()) {
            assert!(KernelStore::open(&fifo_db).is_err());
            assert!(AuditStore::open(&fifo_db, BreakerConfig::default()).is_err());
            assert!(AuditStore::open_read_only(&fifo_db).is_err());
        }

        let wal_fifo_db = dir.join("wal-fifo.db");
        let wal_fifo = dir.join("wal-fifo.db-wal");
        let st_wal = std::process::Command::new("mkfifo").arg(&wal_fifo).status();
        if matches!(st_wal, Ok(s) if s.success()) {
            assert!(KernelStore::open(&wal_fifo_db).is_err());
            assert!(AuditStore::open(&wal_fifo_db, BreakerConfig::default()).is_err());
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_rejects_bidi_invisible_and_oversized_ext_jcs_on_receipts() {
    let audit = AuditStore::open_in_memory(BreakerConfig::default())
        .unwrap_or_else(|e| panic!("open audit mem: {e}"));

    for bad in ["sarvex\u{202E}", "sarvex\u{2028}", "sarvex\u{200B}"] {
        assert!(
            audit
                .append_idempotent(&sample_entry(Uuid::now_v7(), bad, "{}", 1))
                .is_err()
        );
        assert!(
            audit
                .operator_reset(bad, BreakerKind::AttemptCap, "sarvex", "ok", 10)
                .is_err()
        );
        assert!(
            audit
                .operator_reset("scope-1", BreakerKind::AttemptCap, bad, "ok", 10)
                .is_err()
        );
        assert!(
            audit
                .operator_reset("scope-1", BreakerKind::AttemptCap, "sarvex", bad, 10)
                .is_err()
        );
    }

    let huge_ext = format!(r#"{{"pad":"{}"}}"#, "x".repeat(MAX_AUDIT_EXT_JCS_BYTES));
    let verify_in = SwarmVerifyReceiptInput {
        envelope_id: Uuid::now_v7(),
        change_id: ChangeId([0x11; 16]),
        lane: "unit".to_owned(),
        bucket: "deterministic".to_owned(),
        evidence_tier: 1,
        assurance_rank: 1,
        disposition: 0,
        status_tag: "ok".to_owned(),
        verdict: "pass".to_owned(),
        attribution: "srx".to_owned(),
        read_only_ok: true,
        pre_tree_sha384: srx_proto::Sha384Digest([0x22; 48]),
        post_tree_sha384: srx_proto::Sha384Digest([0x22; 48]),
        ext_jcs: huge_ext.clone(),
        created_ns: 10,
    };
    assert!(audit.record_verify_receipt(&verify_in).is_err());
    assert!(
        audit
            .record_verify_receipt(&SwarmVerifyReceiptInput {
                ext_jcs: "{}".to_owned(),
                lane: "unit\u{202E}".to_owned(),
                ..verify_in
            })
            .is_err()
    );

    let compute_in = SwarmComputeReceiptInput {
        receipt_id: Uuid::now_v7(),
        idempotency_key: IdempotencyKey([0x33; 16]),
        leg_id: "leg-1".to_owned(),
        request_digest: Sha256Digest([0x44; 32]),
        change_id: ChangeId([0x55; 16]),
        class: "build".to_owned(),
        target_id: "local".to_owned(),
        target_kind: "local".to_owned(),
        platform_os: "macos".to_owned(),
        platform_arch: "aarch64".to_owned(),
        input_digest: Sha256Digest([0x66; 32]),
        output_digest: None,
        exit_code: Some(0),
        availability_hold: false,
        duration_ms: 10,
        llm_ms: 0,
        remote_compute_ms: 0,
        queue_ms: 0,
        human_wait_ms: 0,
        local_tool_ms: 10,
        cost_micro_usd: MicroUsd(1),
        ext_jcs: huge_ext,
        created_ns: 10,
    };
    assert!(audit.record_compute_receipt(&compute_in).is_err());
    assert!(
        audit
            .record_compute_receipt(&SwarmComputeReceiptInput {
                ext_jcs: "{}".to_owned(),
                target_id: "local\u{200B}".to_owned(),
                ..compute_in
            })
            .is_err()
    );
}

#[test]
fn kernel_store_rejects_bidi_traversal_and_invalid_v2_v4_inputs() {
    let kernel = KernelStore::open_in_memory().unwrap_or_else(|e| panic!("open kernel: {e}"));

    for bad_path in ["src/bad\u{202E}.rs", "src/bad./a.rs", "src//a.rs"] {
        assert!(
            kernel
                .upsert_file_edit_intent(&FileEditIntentRecord {
                    intent_id: Uuid::now_v7(),
                    worktree_id: [1; 16],
                    rel_path: bad_path.to_owned(),
                    holder_session_id: [2; 16],
                    intent_kind: "Edit".to_owned(),
                    expires_ns: 99,
                    created_ns: 1,
                })
                .is_err()
        );
    }

    assert!(
        kernel
            .upsert_local_automation(&LocalAutomationRecord {
                automation_id: [1; 16],
                repo_root: "/repo/../escape".to_owned(),
                cron_expr: "* * * * *".to_owned(),
                prompt_text: "hi".to_owned(),
                autonomy_mode: 1,
                egress_tier: 0,
                enabled: true,
                last_run_ns: None,
                created_ns: 1,
                timezone: None,
                last_scheduled_utc_ns: None,
                max_usd_per_day_micro_usd: None,
            })
            .is_err()
    );
    assert!(
        kernel
            .upsert_local_automation(&LocalAutomationRecord {
                automation_id: [2; 16],
                repo_root: "/repo".to_owned(),
                cron_expr: "* * * * *".to_owned(),
                prompt_text: "hi\u{202E}".to_owned(),
                autonomy_mode: 1,
                egress_tier: 0,
                enabled: true,
                last_run_ns: None,
                created_ns: 1,
                timezone: None,
                last_scheduled_utc_ns: None,
                max_usd_per_day_micro_usd: None,
            })
            .is_err()
    );

    assert!(
        kernel
            .save_unified_loop_run(&UnifiedLoopRunRecord {
                task_key: "loop\u{2028}".to_owned(),
                snapshot_json: "{}".to_owned(),
                generation: 1,
                terminal: false,
                updated_ns: 1,
            })
            .is_err()
    );

    assert!(
        kernel
            .upsert_bot_trigger(&BotTriggerRecord {
                trigger_id: Uuid::now_v7(),
                bot_id: "bot\u{200B}".to_owned(),
                source_kind: "webhook".to_owned(),
                filter_expr: "all".to_owned(),
                autonomy_mode: 1,
                enabled: true,
                created_ns: 1,
            })
            .is_err()
    );

    assert!(
        kernel
            .upsert_bot_memory_index(&BotMemoryIndexRecord {
                entry_id: Uuid::now_v7(),
                bot_id: "bot\u{202E}".to_owned(),
                file_path: "docs/a.md".to_owned(),
                trust_rank: 0,
                content_sha256: [0; 32],
                updated_ns: 1,
            })
            .is_err()
    );

    assert!(
        kernel
            .insert_imported_transcript_manifest(&ImportedTranscriptManifestRecord {
                manifest_id: Uuid::now_v7(),
                source_tool: "claude\u{202E}".to_owned(),
                cas_digest: ContentDigest([0; 32]),
                trust_rank: TrustRank::UntrustedExternal,
                imported_ns: 1,
            })
            .is_err()
    );

    assert!(
        kernel
            .upsert_cache_ledger(&CacheLedgerRecord {
                target_id: "t\u{202E}".to_owned(),
                cache_key: "k".to_owned(),
                owner_marker: "srx".to_owned(),
                bytes: 1,
                last_used_ns: 1,
            })
            .is_err()
    );

    let lease_id = Uuid::now_v7();
    assert!(
        kernel
            .insert_cloud_lease(&CloudLeaseRecord {
                lease_id,
                client_token: "tok".to_owned(),
                provider: "aws".to_owned(),
                instance_id: None,
                region: "us-east-1".to_owned(),
                spend_cap_micro_usd: 100,
                state: "pending".to_owned(),
                reap_attempts: 0,
                started_ns: 500,
                expires_ns: 100,
            })
            .is_err()
    );
    assert!(
        kernel
            .update_cloud_lease_state(lease_id, "bad\u{200B}", 0, None)
            .is_err()
    );

    assert!(
        kernel
            .upsert_debug_hypothesis(&DebugHypothesisRecord {
                hypothesis_id: Uuid::now_v7(),
                session_id: Uuid::now_v7(),
                statement: "bad\u{202E}stmt".to_owned(),
                status: "open".to_owned(),
                updated_ns: 1,
            })
            .is_err()
    );
    assert!(
        kernel
            .insert_debug_probe(&DebugProbeRecord {
                probe_id: Uuid::now_v7(),
                session_id: Uuid::now_v7(),
                file_id: "../escape.rs".to_owned(),
                line_no: 1,
                is_source_marker: false,
                marker_digest: None,
                removed: false,
                created_ns: 1,
            })
            .is_err()
    );
}

#[test]
fn db_open_and_cas_eviction_reject_symlink_ancestors_and_padded_paths() {
    let dir = temp_dir("ancestor-pad");
    let padded_root = PathBuf::from(format!(" {}", dir.display()));
    let padded_k = padded_root.join("kernel.db");
    let padded_leaf_k = dir.join(" kernel.db");
    assert!(KernelStore::open(&padded_k).is_err());
    assert!(KernelStore::open(&padded_leaf_k).is_err());
    assert!(AuditStore::open(&padded_root.join("audit.db"), BreakerConfig::default()).is_err());
    assert!(AuditStore::open(&dir.join(" audit.db"), BreakerConfig::default()).is_err());
    assert!(srx_store::collab::CollabDb::open(&padded_root.join("collab.db")).is_err());
    assert!(srx_store::collab::CollabDb::open(&dir.join(" collab.db")).is_err());

    #[cfg(unix)]
    {
        let real = dir.join("real");
        let sub = real.join("sub");
        let sym = dir.join("sym");
        fs::create_dir_all(&sub).unwrap_or_else(|e| panic!("mkdir sub: {e}"));
        std::os::unix::fs::symlink(&real, &sym).unwrap_or_else(|e| panic!("symlink: {e}"));

        assert!(KernelStore::open(&sym.join("k.db")).is_err());
        assert!(KernelStore::open(&sym.join("sub").join("k.db")).is_err());
        assert!(AuditStore::open(&sym.join("sub").join("a.db"), BreakerConfig::default()).is_err());
        assert!(srx_store::collab::CollabDb::open(&sym.join("sub").join("c.db")).is_err());

        let kernel =
            KernelStore::open_in_memory().unwrap_or_else(|e| panic!("open_in_memory: {e}"));
        assert!(
            kernel
                .evict_unpinned_blake3_artifacts(&sym.join("sub"), 0)
                .is_err()
        );
        assert!(
            kernel
                .evict_unpinned_blake3_artifacts(&PathBuf::from(format!(" {}", real.display())), 0)
                .is_err()
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
