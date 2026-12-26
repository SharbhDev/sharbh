//! Integration tests for 31 d quota windows, canonical account IDs, Trust Rings, Draining hysteresis, and rotation ledger.

use async_trait::async_trait;
use srx_llm::{
    AccountHandle, AuthKind, BlobDigest, CredentialPool, LlmError, MAX_ROTATION_LEDGER,
    PoolSyncSink, PoolSyncUpdate, QuarantineState, QuotaPolicy, QuotaSource, QuotaTracker,
    QuotaWindowKind, RotationStrategy, RotationTrigger, StickyCredentialPool, TokenRefresher,
    TrustRing, account_fingerprint, canonical_account_id, scrub_handle_label,
};
use srx_proto::ContentDigest;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

struct NoopRefresher;

#[async_trait]
impl TokenRefresher for NoopRefresher {
    async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
        Ok(())
    }
}

struct CaptureSink(Arc<Mutex<Vec<PoolSyncUpdate>>>);

impl PoolSyncSink for CaptureSink {
    fn sync_account(&self, row: PoolSyncUpdate) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(row);
    }
}

#[test]
fn quota_tracker_preserves_31d_windows_provenance_fallbacks_and_staleness() {
    let clock = Arc::new(AtomicI64::new(1_000_000_000_000));
    let clock_fn = Arc::clone(&clock);
    let tracker = QuotaTracker::with_clock(
        QuotaPolicy::default(),
        Arc::new(move || clock_fn.load(Ordering::SeqCst)),
    );
    let key = "anthropic:acct01";
    let seven_days_ms = 7 * 86_400_000u64;
    let thirty_days_ms = 30 * 86_400_000u64;

    // 1) Local rolling ledger writes LocalLedger and retains 30 d reset.
    tracker.record_local_usage_at(
        key,
        5_000,
        QuotaWindowKind::Rolling30d,
        Some(100_000),
        thirty_days_ms,
        clock.load(Ordering::SeqCst),
    );
    let snap = tracker
        .snapshot(key)
        .unwrap_or_else(|| panic!("expected snapshot"));
    assert_eq!(snap.source, QuotaSource::LocalLedger);
    assert_eq!(snap.limit_kind, Some(QuotaWindowKind::Rolling30d));
    assert_eq!(snap.remaining_tokens, Some(95_000));
    assert_eq!(
        snap.quota_reset_at_ns,
        Some(1_000_000_000_000 + (thirty_days_ms as i64) * 1_000_000)
    );

    // 2) Official header reconciles with local ledger and preserves 7 d / 30 d reset.
    let now = clock.load(Ordering::SeqCst) + 60_000_000_000;
    clock.store(now, Ordering::SeqCst);
    tracker.record_headers_at(
        key,
        &[
            ("x-srx-quota-reset-ms".to_owned(), seven_days_ms.to_string()),
            ("x-srx-limit-kind".to_owned(), "rolling_7d".to_owned()),
            ("x-ratelimit-reset".to_owned(), "not-a-date".to_owned()),
            (
                "x-ratelimit-remaining-tokens".to_owned(),
                "90000".to_owned(),
            ),
        ],
        now,
    );
    let reconciled = tracker
        .snapshot(key)
        .unwrap_or_else(|| panic!("expected reconciled snapshot"));
    assert_eq!(reconciled.source, QuotaSource::Reconciled);
    assert_eq!(reconciled.limit_kind, Some(QuotaWindowKind::Rolling7d));
    assert_eq!(reconciled.header_parse_fallbacks, 1);
    assert_eq!(reconciled.remaining_tokens, Some(90_000));
    assert!(reconciled.quota_reset_at_ns.unwrap_or(0) >= now + (seven_days_ms as i64) * 1_000_000);

    // 3) Staleness check responds to clock movement.
    assert!(!tracker.is_stale(key, 1_000));
    clock.store(now + 5_000_000_000, Ordering::SeqCst);
    assert!(tracker.is_stale(key, 1_000));
    assert_eq!(
        tracker
            .snapshot(key)
            .unwrap_or_else(|| panic!("expected snapshot"))
            .staleness_ms(now + 5_000_000_000),
        5_000
    );

    // 4) quota_window includes long quota_reset_at_ns (> 24 h).
    let win = tracker
        .quota_window(key)
        .unwrap_or_else(|| panic!("expected window"));
    assert!(win.reset_at_ns > 1_000_000_000_000 + 2 * 86_400_000_000_000);

    // 5) Expiring past 30 d clears quota_reset_at_ns and limit_kind.
    clock.store(
        1_000_000_000_000 + (thirty_days_ms as i64) * 1_000_000 + 1,
        Ordering::SeqCst,
    );
    let expired = tracker
        .snapshot(key)
        .unwrap_or_else(|| panic!("expected expired snapshot"));
    assert_eq!(expired.quota_reset_at_ns, None);
    assert_eq!(expired.limit_kind, None);
}

#[tokio::test]
async fn canonical_account_id_and_scrubbed_pool_sync_prevent_pii_leaks() {
    let id1 = canonical_account_id("OpenAI", "user@example.com");
    let id2 = canonical_account_id(" openai ", "user@example.com");
    assert_eq!(id1, id2);
    let fp = account_fingerprint(id1);
    assert_eq!(fp.len(), 12);
    assert!(
        fp.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );

    assert_eq!(
        scrub_handle_label("user@example.com", id1),
        format!("acct-{fp}")
    );
    assert_eq!(
        scrub_handle_label("sk-secret-123456", id1),
        format!("acct-{fp}")
    );
    assert_eq!(scrub_handle_label("work-seat", id1), "work-seat");

    let updates = Arc::new(Mutex::new(Vec::new()));
    let pool = StickyCredentialPool::new(Arc::new(NoopRefresher));
    pool.set_sync_sink(Arc::new(CaptureSink(Arc::clone(&updates))));
    let email_handle = AccountHandle("alice@corp.example".to_owned());
    pool.add_account_with_ring(
        "openai",
        email_handle.clone(),
        1,
        AuthKind::OAuth,
        TrustRing::OrgZdr,
    )
    .await;
    let _ = pool.report_status(&email_handle, 403, None).await;

    let captured = updates.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0].account_id,
        canonical_account_id("openai", "alice@corp.example")
    );
    assert_eq!(
        captured[0].account_fp,
        account_fingerprint(captured[0].account_id)
    );
    assert!(!captured[0].handle_label.contains('@'));
    assert_eq!(
        captured[0].handle_label,
        format!("acct-{}", captured[0].account_fp)
    );
}

#[tokio::test]
async fn trust_ring_blocks_org_to_personal_mesh_and_silent_local_downgrade() {
    let pool = StickyCredentialPool::new(Arc::new(NoopRefresher));
    let org = AccountHandle("org-zdr-1".to_owned());
    let personal = AccountHandle("personal-1".to_owned());
    let mesh = AccountHandle("mesh-1".to_owned());
    let local = AccountHandle("local-1".to_owned());
    pool.add_account_with_ring(
        "anthropic",
        org.clone(),
        1,
        AuthKind::OAuth,
        TrustRing::OrgZdr,
    )
    .await;
    pool.add_account_with_ring(
        "anthropic",
        personal.clone(),
        1,
        AuthKind::OAuth,
        TrustRing::Personal,
    )
    .await;
    pool.add_account_with_ring(
        "anthropic",
        mesh.clone(),
        1,
        AuthKind::OAuth,
        TrustRing::Mesh,
    )
    .await;
    pool.add_account_with_ring(
        "anthropic",
        local.clone(),
        1,
        AuthKind::StaticApiKey,
        TrustRing::Local,
    )
    .await;

    let prefix = BlobDigest(ContentDigest([7u8; 32]));
    let lease = pool
        .select_for_thread(
            "anthropic",
            "t-org",
            RotationStrategy::StickyCache,
            prefix,
            Some(TrustRing::OrgZdr),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("expected org lease: {e}"));
    assert_eq!(lease.handle(), &org);
    drop(lease);

    // Exhaust OrgZdr; must NOT rotate to Personal, Mesh, or Local without opt-in.
    let _ = pool.report_status(&org, 429, Some(30_000)).await;
    let err = pool
        .select_for_thread(
            "anthropic",
            "t-org",
            RotationStrategy::StickyCache,
            prefix,
            Some(TrustRing::OrgZdr),
            false,
        )
        .await;
    assert!(err.is_err());

    // Opt-in local downgrade succeeds cleanly.
    let local_lease = pool
        .select_for_thread(
            "anthropic",
            "t-org",
            RotationStrategy::StickyCache,
            prefix,
            Some(TrustRing::OrgZdr),
            true,
        )
        .await
        .unwrap_or_else(|e| panic!("expected local downgrade lease: {e}"));
    assert_eq!(local_lease.handle(), &local);
}

#[tokio::test]
async fn draining_hysteresis_keeps_warm_thread_and_fans_out_new_threads() {
    let clock = Arc::new(AtomicI64::new(5_000_000_000));
    let clock_fn = Arc::clone(&clock);
    let pool = StickyCredentialPool::with_clock(
        Arc::new(NoopRefresher),
        Arc::new(move || clock_fn.load(Ordering::SeqCst)),
    );
    let acct_a = AccountHandle("acct-a".to_owned());
    let acct_b = AccountHandle("acct-b".to_owned());
    pool.add_account_with_ring(
        "openai",
        acct_a.clone(),
        1,
        AuthKind::OAuth,
        TrustRing::OrgZdr,
    )
    .await;
    pool.add_account_with_ring(
        "openai",
        acct_b.clone(),
        1,
        AuthKind::OAuth,
        TrustRing::OrgZdr,
    )
    .await;

    let prefix = BlobDigest(ContentDigest([3u8; 32]));
    // 1) thread-1 pins to acct-a.
    let l1 = pool
        .select_for_thread(
            "openai",
            "thread-1",
            RotationStrategy::StickyCache,
            prefix,
            Some(TrustRing::OrgZdr),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("l1: {e}"));
    assert_eq!(l1.handle(), &acct_a);
    drop(l1);

    // 2) Mark acct-a Draining: warm thread-1 stays on acct-a; new thread-2 fans out to acct-b.
    assert!(pool.set_account_draining(&acct_a, true));
    let l1_warm = pool
        .select_for_thread(
            "openai",
            "thread-1",
            RotationStrategy::StickyCache,
            prefix,
            Some(TrustRing::OrgZdr),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("l1_warm: {e}"));
    assert_eq!(l1_warm.handle(), &acct_a);
    drop(l1_warm);

    let l2 = pool
        .select_for_thread(
            "openai",
            "thread-2",
            RotationStrategy::StickyCache,
            prefix,
            Some(TrustRing::OrgZdr),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("l2: {e}"));
    assert_eq!(l2.handle(), &acct_b);
    drop(l2);

    // 3) 429 on acct-a migrates & re-anchors thread-1 to acct-b (no ping-pong after cooldown).
    let state = pool.report_status(&acct_a, 429, Some(1_000)).await;
    assert!(matches!(state, QuarantineState::Cooldown { .. }));
    let l1_rot = pool
        .select_for_thread(
            "openai",
            "thread-1",
            RotationStrategy::StickyCache,
            prefix,
            Some(TrustRing::OrgZdr),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("l1_rot: {e}"));
    assert_eq!(l1_rot.handle(), &acct_b);
    drop(l1_rot);

    clock.store(10_000_000_000, Ordering::SeqCst);
    let l1_after = pool
        .select_for_thread(
            "openai",
            "thread-1",
            RotationStrategy::StickyCache,
            prefix,
            Some(TrustRing::OrgZdr),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("l1_after: {e}"));
    assert_eq!(l1_after.handle(), &acct_b);

    let ledger = pool.rotation_ledger();
    assert!(
        ledger
            .iter()
            .any(|r| r.trigger == RotationTrigger::SoftCapDrain)
    );
    assert!(ledger.iter().any(|r| {
        r.trigger == RotationTrigger::RateLimited429
            && r.cache_rebuild_expected
            && r.from_account_fp.is_some()
    }));
}

#[tokio::test]
async fn rotation_ledger_is_bounded_to_256_and_contains_no_raw_emails() {
    let pool = StickyCredentialPool::new(Arc::new(NoopRefresher));
    let a = AccountHandle("alpha@corp.example".to_owned());
    let b = AccountHandle("beta@corp.example".to_owned());
    pool.add_account_with_ring("openai", a.clone(), 1, AuthKind::OAuth, TrustRing::OrgZdr)
        .await;
    pool.add_account_with_ring("openai", b.clone(), 1, AuthKind::OAuth, TrustRing::OrgZdr)
        .await;

    for i in 0..300usize {
        let tid = format!("t-{i}");
        assert!(pool.pin_thread_account("openai", &tid, if i % 2 == 0 { &a } else { &b }));
    }
    let ledger = pool.rotation_ledger();
    assert_eq!(ledger.len(), MAX_ROTATION_LEDGER);
    assert_eq!(ledger[0].thread_id.as_deref(), Some("t-44"));
    assert_eq!(
        ledger[MAX_ROTATION_LEDGER - 1].thread_id.as_deref(),
        Some("t-299")
    );
    assert!(ledger.iter().all(|r| {
        !r.to_account_fp.contains('@')
            && r.from_account_fp
                .as_deref()
                .is_none_or(|f| !f.contains('@'))
            && !r.note.contains('@')
    }));
}

#[tokio::test]
async fn hyper_client_captures_2xx_and_429_rate_limit_headers_into_quota_tracker() {
    use srx_llm::{
        CacheRetention, CancelToken, EngineKind, GrammarConstraint, HyperLocalClient, LlmRequest,
        LlmTransport, ModelIntent, quota_key,
    };
    use srx_proto::{IdempotencyKey, SessionId};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind loopback: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));

    let server = tokio::spawn(async move {
        // Response 1: 200 SSE with rolling 7d quota headers.
        let (mut s1, _) = listener
            .accept()
            .await
            .unwrap_or_else(|e| panic!("accept 1: {e}"));
        let mut buf = vec![0u8; 4096];
        let _ = s1.read(&mut buf).await;
        let seven_days_ms = 7u64 * 86_400_000;
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
        let resp1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nx-ratelimit-limit-tokens: 500000\r\nx-ratelimit-remaining-tokens: 420000\r\nx-srx-quota-reset-ms: {seven_days_ms}\r\nx-srx-limit-kind: rolling_7d\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
            sse.len()
        );
        let _ = s1.write_all(resp1.as_bytes()).await;

        // Response 2: 429 with Retry-After + x-srx-quota-reset-ms.
        let (mut s2, _) = listener
            .accept()
            .await
            .unwrap_or_else(|e| panic!("accept 2: {e}"));
        let _ = s2.read(&mut buf).await;
        let body2 = "{\"error\":\"rate_limited\"}";
        let resp2 = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 120\r\nx-srx-quota-reset-ms: 18000000\r\nx-srx-limit-kind: rolling_5h\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
            body2.len()
        );
        let _ = s2.write_all(resp2.as_bytes()).await;
    });

    let client = HyperLocalClient::new(
        format!("http://{addr}"),
        EngineKind::LlamaServer,
        None,
        Some("test-model".to_owned()),
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"));
    let now_ns = 1_000_000_000_000i64;
    let tracker = QuotaTracker::with_clock(QuotaPolicy::default(), Arc::new(move || now_ns));
    let handle = AccountHandle("work-seat".to_owned());
    let key = quota_key("openai", &handle);
    let make_req = |n: u8| LlmRequest {
        session: SessionId([n; 16]),
        idempotency_key: IdempotencyKey([n; 16]),
        prefix_hash: BlobDigest(ContentDigest([n; 32])),
        model_id: "test-model".to_owned(),
        intent: ModelIntent::Deep,
        cache_retention: CacheRetention::Default,
        grammar: GrammarConstraint::None,
        max_output_tokens: 16,
        messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
        declassification_receipt_b64: None,
        upstream_host: None,
        upstream_scheme: None,
        upstream_path: None,
        wire_protocol: None,
        trace_ctx: None,
    };

    // 1) 2xx SSE headers feed OfficialHeader + Rolling7d > 24 h.
    let mut rx = client
        .stream(&handle, make_req(1), CancelToken::new())
        .await
        .unwrap_or_else(|e| panic!("stream 1: {e}"));
    while rx.recv().await.is_some() {}
    let hdrs1 = client
        .take_last_rate_limit_headers()
        .unwrap_or_else(|| panic!("expected 2xx rate-limit headers"));
    tracker.record_headers_at(&key, &hdrs1, now_ns);
    let snap1 = tracker
        .snapshot(&key)
        .unwrap_or_else(|| panic!("expected snap1"));
    assert_eq!(snap1.source, QuotaSource::OfficialHeader);
    assert_eq!(snap1.limit_kind, Some(QuotaWindowKind::Rolling7d));
    assert_eq!(snap1.remaining_tokens, Some(420_000));
    assert_eq!(
        snap1.quota_reset_at_ns,
        Some(now_ns + (7i64 * 86_400_000) * 1_000_000)
    );

    // 2) 429 headers still captured into QuotaTracker.
    let err = client
        .stream(&handle, make_req(2), CancelToken::new())
        .await;
    assert!(err.is_err());
    let hdrs2 = client
        .take_last_rate_limit_headers()
        .unwrap_or_else(|| panic!("expected 429 rate-limit headers"));
    tracker.record_headers_at(&key, &hdrs2, now_ns);
    let snap2 = tracker
        .snapshot(&key)
        .unwrap_or_else(|| panic!("expected snap2"));
    assert!(snap2.retry_after_until_ns.is_some());
    assert_eq!(snap2.limit_kind, Some(QuotaWindowKind::Rolling5h));

    let _ = server.await;
}

#[tokio::test]
async fn hyper_client_and_quota_tracker_parse_gateway_x_srx_quota_reset_at_up_to_31d() {
    use srx_llm::{
        CacheRetention, EngineKind, GrammarConstraint, HyperLocalClient, LlmError, LlmRequest,
        LlmTransport, MAX_QUOTA_WINDOW_MS, ModelIntent, RateLimitHeaders, quota_key,
    };
    use srx_proto::{IdempotencyKey, SessionId};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Direct parser checks: 7d preserved, 90d clamped to 31d, past -> 0, invalid -> fallback.
    let base_secs: u64 = 1_800_000_000;
    let base_ns: i64 = (base_secs as i64) * 1_000_000_000;

    let (rl_7d, fb_7d) = RateLimitHeaders::from_headers_with_fallbacks(
        &[
            ("x-srx-limit-kind".to_owned(), "rolling_7d".to_owned()),
            (
                "x-srx-quota-reset-at".to_owned(),
                (base_secs + 7 * 86_400).to_string(),
            ),
        ],
        base_ns,
    );
    assert_eq!(fb_7d, 0);
    assert_eq!(rl_7d.limit_kind, Some(QuotaWindowKind::Rolling7d));
    assert_eq!(rl_7d.quota_reset_ms, Some(7 * 86_400_000));

    let (rl_90d, fb_90d) = RateLimitHeaders::from_headers_with_fallbacks(
        &[(
            "x-srx-quota-reset-at".to_owned(),
            (base_secs + 90 * 86_400).to_string(),
        )],
        base_ns,
    );
    assert_eq!(fb_90d, 0);
    assert_eq!(rl_90d.quota_reset_ms, Some(MAX_QUOTA_WINDOW_MS));

    let (rl_past, fb_past) = RateLimitHeaders::from_headers_with_fallbacks(
        &[(
            "x-srx-quota-reset-at".to_owned(),
            (base_secs - 10).to_string(),
        )],
        base_ns,
    );
    assert_eq!(fb_past, 0);
    assert_eq!(rl_past.quota_reset_ms, Some(0));

    for bad in ["not-a-timestamp", "0"] {
        let (rl_bad, fb_bad) = RateLimitHeaders::from_headers_with_fallbacks(
            &[("x-srx-quota-reset-at".to_owned(), bad.to_owned())],
            base_ns,
        );
        assert_eq!(rl_bad.quota_reset_ms, None, "bad={bad}");
        assert_eq!(fb_bad, 1, "bad={bad}");
    }

    // 2. Live mock gateway: 429 with ONLY X-Srx-Limit-Kind + X-Srx-Quota-Reset-At (no Retry-After).
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let reset_epoch_secs = now_secs + 7 * 86_400;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock gateway: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));

    let server = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        let Ok((mut s1, _)) = listener.accept().await else {
            return;
        };
        let _ = s1.read(&mut buf).await;
        let b1 = r#"{"error":"rolling_7d_exhausted"}"#;
        let r1 = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nx-srx-limit-kind: rolling_7d\r\nx-srx-quota-reset-at: {reset_epoch_secs}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
            b1.len()
        );
        let _ = s1.write_all(r1.as_bytes()).await;

        // Response 2: 200 OK with zero rate-limit headers must clear prior captured headers.
        let Ok((mut s2, _)) = listener.accept().await else {
            return;
        };
        let _ = s2.read(&mut buf).await;
        let b2 = r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#;
        let r2 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b2}",
            b2.len()
        );
        let _ = s2.write_all(r2.as_bytes()).await;
    });

    let client = HyperLocalClient::new(
        format!("http://{addr}"),
        EngineKind::Proxy,
        None,
        None,
        Some("srx_gw_test_tok".to_owned()),
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"));
    let handle = AccountHandle("gw-reset-at".to_owned());
    let key = quota_key("gateway", &handle);
    let make_req = |n: u8| LlmRequest {
        session: SessionId([n; 16]),
        idempotency_key: IdempotencyKey([n; 16]),
        prefix_hash: BlobDigest(ContentDigest([n; 32])),
        model_id: "test-model".to_owned(),
        intent: ModelIntent::Standard,
        cache_retention: CacheRetention::Default,
        grammar: GrammarConstraint::None,
        max_output_tokens: 16,
        messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
        declassification_receipt_b64: Some("cmVjZWlwdA==".to_owned()),
        upstream_host: Some("api.sharbh.dev".to_owned()),
        upstream_scheme: None,
        upstream_path: None,
        wire_protocol: None,
        trace_ctx: None,
    };

    let before_ns = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);
    let err = match client.complete(&handle, make_req(1)).await {
        Err(e) => e,
        Ok(_) => panic!("expected 429 QuotaWindowExhausted"),
    };
    let (window, reset_at_ns) = match err {
        LlmError::QuotaWindowExhausted {
            window,
            reset_at_ns,
        } => (window, reset_at_ns),
        other => panic!("expected QuotaWindowExhausted, got {other:?}"),
    };
    assert_eq!(window, QuotaWindowKind::Rolling7d);
    assert!(
        reset_at_ns.saturating_sub(before_ns) >= 6 * 86_400 * 1_000_000_000,
        "expected ~7d reset horizon, got delta={}ns",
        reset_at_ns.saturating_sub(before_ns)
    );

    let captured = client
        .take_last_rate_limit_headers()
        .unwrap_or_else(|| panic!("expected captured x-srx-quota-reset-at headers"));
    assert!(captured.iter().any(|(k, _)| k == "x-srx-quota-reset-at"));
    let tracker = QuotaTracker::with_clock(QuotaPolicy::default(), Arc::new(move || base_ns));
    let epoch_7d = (base_secs + 7 * 86_400).to_string();
    tracker.record_headers_at(
        &key,
        &[
            ("x-srx-limit-kind".to_owned(), "rolling_7d".to_owned()),
            ("x-srx-quota-reset-at".to_owned(), epoch_7d),
        ],
        base_ns,
    );
    let snap = tracker
        .snapshot(&key)
        .unwrap_or_else(|| panic!("expected quota snapshot"));
    assert_eq!(snap.source, QuotaSource::OfficialHeader);
    assert_eq!(snap.limit_kind, Some(QuotaWindowKind::Rolling7d));
    assert_eq!(
        snap.quota_reset_at_ns,
        Some(base_ns + (7i64 * 86_400_000) * 1_000_000)
    );

    // Response 2 with no rate-limit headers must clear any captured header state.
    let (txt, _) = client
        .complete(&handle, make_req(2))
        .await
        .unwrap_or_else(|e| panic!("call 2 ok: {e}"));
    assert_eq!(txt, "ok");
    assert!(
        client.take_last_rate_limit_headers().is_none(),
        "stale rate-limit headers must be cleared on responses without them"
    );

    let _ = server.await;
}

#[tokio::test]
async fn hyper_client_honors_gateway_burst_reset_and_millisecond_retry_headers() {
    use srx_llm::http::MAX_RETRY_AFTER_MS;
    use srx_llm::{
        CacheRetention, EngineKind, GrammarConstraint, HyperLocalClient, LlmError, LlmRequest,
        LlmTransport, ModelIntent,
    };
    use srx_proto::{IdempotencyKey, SessionId};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let base_secs = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0);
    let burst_reset_at = base_secs + 12;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock gateway: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));

    let server = tokio::spawn(async move {
        let responses = [
            format!(
                "HTTP/1.1 429 Too Many Requests\r\nX-Srx-Limit-Kind: burst\r\nX-Srx-Quota-Reset-At: {burst_reset_at}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            "HTTP/1.1 429 Too Many Requests\r\nX-Srx-Quota-Reset-Ms: 4250\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
            "HTTP/1.1 529 Overloaded\r\nRetry-After-Ms: 2750\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
            "HTTP/1.1 529 Overloaded\r\nX-Retry-After-Ms: 999999\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
        ];
        for resp in responses {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let client = HyperLocalClient::new(
        format!("http://{addr}"),
        EngineKind::Proxy,
        None,
        None,
        Some("srx_gw_test".to_owned()),
        0,
    )
    .unwrap_or_else(|e| panic!("build client: {e}"));
    let handle = AccountHandle("gw-burst".to_owned());
    let make_req = |n: u8| LlmRequest {
        session: SessionId([n; 16]),
        idempotency_key: IdempotencyKey([n; 16]),
        prefix_hash: srx_proto::BlobDigest(ContentDigest([0u8; 32])),
        model_id: "claude-sonnet-4".to_owned(),
        intent: ModelIntent::Standard,
        cache_retention: CacheRetention::Default,
        grammar: GrammarConstraint::None,
        max_output_tokens: 16,
        messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
        declassification_receipt_b64: Some("cmVjZWlwdA==".to_owned()),
        upstream_host: Some("api.sharbh.dev".to_owned()),
        upstream_scheme: None,
        upstream_path: None,
        wire_protocol: None,
        trace_ctx: None,
    };

    match client.complete(&handle, make_req(1)).await {
        Err(LlmError::RateLimited { retry_after_ms }) => {
            assert!(
                (10_000..=13_000).contains(&retry_after_ms),
                "expected ~12s burst retry_after_ms, got {retry_after_ms}"
            );
        }
        other => panic!("expected RateLimited for burst reset-at, got {other:?}"),
    }
    assert!(matches!(
        client.complete(&handle, make_req(2)).await,
        Err(LlmError::RateLimited {
            retry_after_ms: 4_250
        })
    ));
    assert!(matches!(
        client.complete(&handle, make_req(3)).await,
        Err(LlmError::RateLimited {
            retry_after_ms: 2_750
        })
    ));
    assert!(matches!(
        client.complete(&handle, make_req(4)).await,
        Err(LlmError::RateLimited { retry_after_ms }) if retry_after_ms == MAX_RETRY_AFTER_MS
    ));

    let _ = server.await;
}

#[tokio::test]
async fn pool_telemetry_tracks_cache_miss_thrash_header_fallback_and_refresh_timeout() {
    use async_trait::async_trait;
    use srx_llm::{PoolTelemetrySnapshot, RotationStrategy, StickyCredentialPool, TokenRefresher};
    use std::sync::atomic::{AtomicI64, Ordering};

    struct TimeoutRefresher;
    #[async_trait]
    impl TokenRefresher for TimeoutRefresher {
        async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
            Err(LlmError::TransportFailed {
                detail: "token refresh timed out".to_owned(),
            })
        }
    }

    let clock = Arc::new(AtomicI64::new(100_000_000_000));
    let clock_c = Arc::clone(&clock);
    let pool = StickyCredentialPool::with_clock(
        Arc::new(TimeoutRefresher),
        Arc::new(move || clock_c.load(Ordering::SeqCst)),
    );
    assert_eq!(pool.telemetry_snapshot(), PoolTelemetrySnapshot::default());

    let h1 = AccountHandle("acct-a".to_owned());
    let h2 = AccountHandle("acct-b".to_owned());
    pool.add_account_with_kind("openai", h1.clone(), 100, AuthKind::OAuth)
        .await;
    pool.add_account_with_kind("openai", h2.clone(), 100, AuthKind::OAuth)
        .await;
    let prefix = BlobDigest(ContentDigest([7u8; 32]));

    // Initial pin for thread-1 -> acct-a (no cache miss yet).
    let picked1 = pool
        .select_for_thread(
            "openai",
            "thread-1",
            RotationStrategy::StickyCache,
            prefix,
            None,
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("pick1: {e}"));
    assert_eq!(picked1.handle(), &h1);
    drop(picked1);
    assert_eq!(
        pool.telemetry_snapshot()
            .cache_miss_on_account_rotation_total,
        0
    );

    // First rotation inside 60 s -> acct-b (cache miss = 1, thrash = 0).
    let _ = pool.report_status(&h1, 429, Some(60_000)).await;
    clock.fetch_add(5_000_000_000, Ordering::SeqCst);
    let picked2 = pool
        .select_for_thread(
            "openai",
            "thread-1",
            RotationStrategy::StickyCache,
            prefix,
            None,
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("pick2: {e}"));
    assert_eq!(picked2.handle(), &h2);
    drop(picked2);
    assert_eq!(
        pool.telemetry_snapshot()
            .cache_miss_on_account_rotation_total,
        1
    );
    assert_eq!(pool.telemetry_snapshot().rotation_thrash_total, 0);

    // Second rotation on same thread inside 60 s -> acct-a (cache miss = 2, thrash = 1).
    let _ = pool.reset_account(&h1).await;
    let _ = pool.report_status(&h2, 429, Some(60_000)).await;
    clock.fetch_add(5_000_000_000, Ordering::SeqCst);
    let picked3 = pool
        .select_for_thread(
            "openai",
            "thread-1",
            RotationStrategy::StickyCache,
            prefix,
            None,
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("pick3: {e}"));
    assert_eq!(picked3.handle(), &h1);
    drop(picked3);
    let snap = pool.telemetry_snapshot();
    assert_eq!(snap.cache_miss_on_account_rotation_total, 2);
    assert_eq!(snap.rotation_thrash_total, 1);

    // Header parse fallback increments counter.
    pool.record_quota_header_parse_fallback();
    assert_eq!(
        pool.telemetry_snapshot().quota_header_parse_fallback_total,
        1
    );

    // Refresh timeout increments counter.
    let _ = pool.report_status(&h1, 401, None).await;
    assert!(pool.refresh_once(&h1).await.is_err());
    assert_eq!(pool.telemetry_snapshot().oauth_refresh_timeout_total, 1);
}
