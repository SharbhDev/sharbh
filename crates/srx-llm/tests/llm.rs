use async_trait::async_trait;
use srx_llm::{
    AccountHandle, AirgapLlmGate, BlobDigest, CacheRetention, CancelToken, CredentialPool,
    EngineKind, GrammarConstraint, GrammarValidator, HyperLocalClient, LlmError, LlmRequest,
    LlmTransport, LlmUsage, LocalEndpointProbe, ModelCatalog, ModelIntent, ModelResidencyRequest,
    QuarantineState, RotationStrategy, RuntimeClass, StaticModelCatalog, StickyCredentialPool,
    StreamChunk, TokenRefresher, VramLeaseGuard,
};
use srx_proto::{ContentDigest, EgressTier, IdempotencyKey, SessionId};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc};

struct CountingRefresher {
    calls: AtomicU64,
}

#[async_trait]
impl TokenRefresher for CountingRefresher {
    async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
        tokio::time::sleep(Duration::from_millis(20)).await;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct GatedRefresher {
    calls: AtomicU64,
    started: Notify,
    release: Notify,
}

#[async_trait]
impl TokenRefresher for GatedRefresher {
    async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        self.release.notified().await;
        Ok(())
    }
}

struct StallTransport {
    stall_ms: u64,
}

#[async_trait]
impl LlmTransport for StallTransport {
    async fn complete(
        &self,
        _account: &AccountHandle,
        _req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError> {
        Ok((
            "ok".to_owned(),
            LlmUsage {
                input_tokens: 1,
                cached_input_tokens: 0,
                cache_creation_input_tokens: 0,
                output_tokens: 1,
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            },
        ))
    }

    async fn stream(
        &self,
        _account: &AccountHandle,
        _req: LlmRequest,
        cancel: CancelToken,
    ) -> Result<mpsc::Receiver<Result<StreamChunk, LlmError>>, LlmError> {
        if cancel.is_cancelled() {
            return Err(LlmError::StreamCancelled);
        }
        cancel.cancel();
        if cancel.is_cancelled() {
            return Err(LlmError::StreamCancelled);
        }
        let (_tx, rx) = mpsc::channel(1);
        Ok(rx)
    }

    async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
        tokio::time::sleep(Duration::from_millis(self.stall_ms)).await;
        Ok(())
    }
}

#[tokio::test]
async fn v_llm_01_single_flight_oauth_refresh() {
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = Arc::new(StickyCredentialPool::new(refresher.clone()));
    let acct = AccountHandle("acct-1".to_owned());
    pool.add_account("anthropic", acct.clone(), 1).await;
    let state = pool.report_status(&acct, 401, None).await;
    assert!(matches!(state, QuarantineState::AuthExpired { .. }));

    let mut handles = Vec::new();
    for _ in 0..16 {
        let p = pool.clone();
        let a = acct.clone();
        handles.push(tokio::spawn(async move { p.refresh_once(&a).await }));
    }
    for h in handles {
        let res = h.await.unwrap_or_else(|e| panic!("join: {e}"));
        assert!(res.is_ok());
    }
    assert_eq!(refresher.calls.load(Ordering::SeqCst), 1);
    assert_eq!(pool.refresh_count(), 1);
    assert_eq!(pool.state_of(&acct).await, Some(QuarantineState::Active));
}

#[tokio::test]
async fn v_llm_01_stale_401_keeps_in_flight_refresh() {
    let refresher = Arc::new(GatedRefresher {
        calls: AtomicU64::new(0),
        started: Notify::new(),
        release: Notify::new(),
    });
    let pool = Arc::new(StickyCredentialPool::new(refresher.clone()));
    let acct = AccountHandle("acct-gated".to_owned());
    pool.add_account("anthropic", acct.clone(), 1).await;
    let state = pool.report_status(&acct, 401, None).await;
    assert_eq!(
        state,
        QuarantineState::AuthExpired {
            refresh_in_flight: false
        }
    );

    let refresh = {
        let p = pool.clone();
        let a = acct.clone();
        tokio::spawn(async move { p.refresh_once(&a).await })
    };
    tokio::time::timeout(Duration::from_secs(5), refresher.started.notified())
        .await
        .unwrap_or_else(|_| panic!("refresher did not start"));
    assert_eq!(
        pool.state_of(&acct).await,
        Some(QuarantineState::AuthExpired {
            refresh_in_flight: true
        })
    );

    // A concurrent request that still carries the stale token reports `401` mid-refresh.
    let state = pool.report_status(&acct, 401, None).await;
    assert_eq!(
        state,
        QuarantineState::AuthExpired {
            refresh_in_flight: true
        },
        "a stale 401 must not reset an in-flight refresh"
    );

    refresher.release.notify_one();
    let res = refresh.await.unwrap_or_else(|e| panic!("join: {e}"));
    assert!(res.is_ok());
    assert_eq!(refresher.calls.load(Ordering::SeqCst), 1);
    assert_eq!(pool.refresh_count(), 1);
    assert_eq!(pool.state_of(&acct).await, Some(QuarantineState::Active));
}

#[tokio::test]
async fn v_llm_02_and_03_rate_limit_cooldown_and_billing_quarantine() {
    let clock = Arc::new(AtomicU64::new(1_000_000_000));
    let clock_ref = clock.clone();
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = StickyCredentialPool::with_clock(
        refresher,
        Arc::new(move || clock_ref.load(Ordering::SeqCst) as i64),
    );
    let a = AccountHandle("rate".to_owned());
    let b = AccountHandle("bill".to_owned());
    pool.add_account("openai", a.clone(), 1).await;
    pool.add_account("openai", b.clone(), 1).await;

    let s1 = pool.report_status(&a, 429, Some(500)).await;
    assert!(matches!(
        s1,
        QuarantineState::Cooldown { retry_count: 1, .. }
    ));

    let s2 = pool.report_status(&a, 529, Some(500)).await;
    assert!(matches!(
        s2,
        QuarantineState::Cooldown { retry_count: 2, .. }
    ));

    let s3 = pool.report_status(&a, 429, Some(500)).await;
    assert!(matches!(
        s3,
        QuarantineState::Quarantined { reason_code: 429 }
    ));

    let sb = pool.report_status(&b, 402, None).await;
    assert_eq!(sb, QuarantineState::Quarantined { reason_code: 402 });

    let err = pool
        .select(
            "openai",
            RotationStrategy::StickyCache,
            BlobDigest(ContentDigest([1u8; 32])),
        )
        .await;
    assert!(matches!(err, Err(LlmError::PoolExhausted { .. })));
    clock.store(9_000_000_000, Ordering::SeqCst);
}

#[tokio::test]
async fn v_llm_04_sticky_cache_pins_same_account() {
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = StickyCredentialPool::new(refresher);
    let a1 = AccountHandle("a1".to_owned());
    let a2 = AccountHandle("a2".to_owned());
    pool.add_account("anthropic", a1.clone(), 1).await;
    pool.add_account("anthropic", a2, 1).await;

    let prefix = BlobDigest(ContentDigest([7u8; 32]));
    let first = pool
        .select("anthropic", RotationStrategy::StickyCache, prefix)
        .await
        .unwrap_or_else(|e| panic!("select: {e}"));
    for _ in 0..20 {
        let next = pool
            .select("anthropic", RotationStrategy::StickyCache, prefix)
            .await
            .unwrap_or_else(|e| panic!("select: {e}"));
        assert_eq!(next.handle(), first.handle());
    }
}

#[tokio::test]
async fn v_llm_05_and_12_vram_unload_and_16gb_residency() {
    let mut guard = VramLeaseGuard::new(16_384);
    guard.soft_unload_timeout_ms = 50;
    let res = guard.revoke_lease(&StallTransport { stall_ms: 200 }).await;
    assert!(matches!(
        res,
        Err(LlmError::UnloadTimeout { timeout_ms: 50 })
    ));
    assert!(guard.was_force_killed());

    let ok_res = guard.revoke_lease(&StallTransport { stall_ms: 5 }).await;
    assert!(ok_res.is_ok());
    assert!(!guard.was_force_killed());

    // 14B Q4 (~9 GB + KV) exceeds usable headroom on 16 GB host (V-LLM-12).
    let too_big = ModelResidencyRequest {
        model_label: "14b-q4".to_owned(),
        weights_mb: 9_200,
        kv_cache_q8_mb: 2_048,
        kv_quant: "Q8_0".to_owned(),
    };
    assert!(matches!(
        guard.admit_model(&too_big, 9_216, 100_000_000_000),
        Err(LlmError::InsufficientMemory { .. })
    ));

    let bad_quant = ModelResidencyRequest {
        model_label: "7b-q4".to_owned(),
        weights_mb: 4_800,
        kv_cache_q8_mb: 1_024,
        kv_quant: "FP16".to_owned(),
    };
    assert!(matches!(
        guard.admit_model(&bad_quant, 9_216, 100_000_000_000),
        Err(LlmError::UnsupportedKvQuant { .. })
    ));

    let fits = ModelResidencyRequest {
        model_label: "7b-q4".to_owned(),
        weights_mb: 4_800,
        kv_cache_q8_mb: 1_024,
        kv_quant: "Q8_0".to_owned(),
    };
    assert!(guard.admit_model(&fits, 9_216, 100_000_000_000).is_ok());
    // Hysteresis blocks immediate swap inside 30 s.
    assert!(matches!(
        guard.admit_model(&fits, 9_216, 110_000_000_000),
        Err(LlmError::ResidencyHysteresisActive { .. })
    ));
    assert!(guard.admit_model(&fits, 9_216, 135_000_000_000).is_ok());
}

#[test]
fn v_llm_07_08_grammar_and_airgap_gate() {
    let gate = AirgapLlmGate::new(EgressTier::AirgapLocal);
    assert!(matches!(
        gate.check_remote_allowed(
            ModelIntent::Standard,
            None,
            srx_proto::MeshPrivateScope::LocalOnly
        ),
        Err(LlmError::AirgapBlocked)
    ));
    assert!(
        gate.check_remote_allowed(
            ModelIntent::Standard,
            Some(RuntimeClass::SupervisedAirgap),
            srx_proto::MeshPrivateScope::LocalOnly,
        )
        .is_ok()
    );
    assert_eq!(
        gate.route_intent(ModelIntent::Deep),
        ModelIntent::LocalPrivate
    );

    assert!(GrammarValidator::validate(&GrammarConstraint::JsonObject, r#"{"ok":true}"#).is_ok());
    assert!(matches!(
        GrammarValidator::validate(&GrammarConstraint::JsonObject, r#"{"ok":"#),
        Err(LlmError::GrammarRejected)
    ));

    let schema = r#"{"type":"object","required":["tool","args"]}"#;
    assert!(
        GrammarValidator::validate(
            &GrammarConstraint::JsonSchema(schema.to_owned()),
            r#"{"tool":"read","args":{}}"#
        )
        .is_ok()
    );
    assert!(matches!(
        GrammarValidator::validate(
            &GrammarConstraint::JsonSchema(schema.to_owned()),
            r#"{"tool":"read"}"#
        ),
        Err(LlmError::GrammarRejected)
    ));

    let catalog = StaticModelCatalog::new();
    assert_eq!(catalog.provider_count(), 42);
    assert_eq!(catalog.context_window("claude-sonnet-4"), Some(200_000));
    assert_eq!(catalog.provider_for_model("qwen-3-32b"), Some("cerebras"));
    assert_eq!(
        catalog.provider_for_model("qwen3-coder-30b-a3b"),
        Some("verda")
    );
    assert!(catalog.providers().contains(&"huggingface"));
    assert!(catalog.providers().contains(&"opencode-zen"));
    assert!(catalog.providers().contains(&"opencode-go"));
    assert!(catalog.providers().contains(&"gateway"));
    assert_eq!(
        catalog.catalog_digest(),
        StaticModelCatalog::new().catalog_digest()
    );
    assert!(
        HyperLocalClient::new(
            "http://8.8.8.8:443".to_owned(),
            EngineKind::LlamaServer,
            None,
            None,
            None,
            0,
        )
        .is_err()
    );
    assert!(
        HyperLocalClient::new(
            "http://127.0.0.1:8080".to_owned(),
            EngineKind::LlamaServer,
            None,
            None,
            None,
            0,
        )
        .is_ok()
    );
}

#[tokio::test]
async fn v_llm_11_and_13_stream_cancel_and_local_probe() {
    let transport = StallTransport { stall_ms: 0 };
    let req = LlmRequest {
        session: SessionId([1u8; 16]),
        idempotency_key: IdempotencyKey([2u8; 16]),
        prefix_hash: BlobDigest(ContentDigest([3u8; 32])),
        model_id: "claude-sonnet-4".to_owned(),
        intent: ModelIntent::Standard,
        cache_retention: CacheRetention::Default,
        grammar: GrammarConstraint::None,
        max_output_tokens: 64,
        messages_json: "[]".to_owned(),
        declassification_receipt_b64: None,
        upstream_host: None,
        upstream_scheme: None,
        upstream_path: None,
        wire_protocol: None,
        trace_ctx: None,
    };
    let cancel = CancelToken::new();
    assert!(matches!(
        transport
            .stream(&AccountHandle("a".to_owned()), req, cancel)
            .await,
        Err(LlmError::StreamCancelled)
    ));

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"))
        .port();
    let srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let body = r#"{"models":[{"name":"qwen2.5-coder:3b"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let probe = LocalEndpointProbe::with_targets(150, vec![("mock-ollama".to_owned(), port)]);
    let found = probe.probe_all().await;
    let _ = srv.await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].engine, "ollama");
    assert_eq!(found[0].runtime_class, RuntimeClass::DiscoveredBestEffort);
    assert!(found[0].latency_ms < 150);
}

#[tokio::test]
async fn loopback_http_hardening_grammar_and_pool_safety() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    assert!(
        HyperLocalClient::new(
            "http://127.0.0.1:0".to_owned(),
            EngineKind::LlamaServer,
            None,
            None,
            None,
            0,
        )
        .is_err()
    );

    let req = LlmRequest {
        session: SessionId([1u8; 16]),
        idempotency_key: IdempotencyKey([2u8; 16]),
        prefix_hash: BlobDigest(ContentDigest([3u8; 32])),
        model_id: "local-gguf".to_owned(),
        intent: ModelIntent::LocalPrivate,
        cache_retention: CacheRetention::Default,
        grammar: GrammarConstraint::None,
        max_output_tokens: 32,
        messages_json: "[]".to_owned(),
        declassification_receipt_b64: None,
        upstream_host: None,
        upstream_scheme: None,
        upstream_path: None,
        wire_protocol: None,
        trace_ctx: None,
    };

    let bad_acct = AccountHandle("a\r\nX-Injected: 1".to_owned());
    let dummy = HyperLocalClient::new(
        "http://127.0.0.1:9".to_owned(),
        EngineKind::LlamaServer,
        None,
        None,
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("transport: {e}"));
    assert!(matches!(
        dummy.complete(&bad_acct, req.clone()).await,
        Err(LlmError::TransportFailed { .. })
    ));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"))
        .port();
    let ok_json = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
    let ok_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ok_json}",
        ok_json.len()
    );
    let server = tokio::spawn(async move {
        let responses = [
            "HTTP/1.1 402 Payment Required\r\nContent-Length: 0\r\n\r\n".to_owned(),
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_owned(),
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n"
                .to_owned(),
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_owned(),
            ok_resp,
        ];
        for resp in responses {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let client = HyperLocalClient::new(
        format!("http://127.0.0.1:{port}"),
        EngineKind::LlamaServer,
        None,
        None,
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"));
    let acct = AccountHandle("acct-ok".to_owned());
    assert!(matches!(
        client.complete(&acct, req.clone()).await,
        Err(LlmError::BillingExhausted)
    ));
    assert!(matches!(
        client.complete(&acct, req.clone()).await,
        Err(LlmError::PermissionDenied { status: 401 })
    ));
    assert!(matches!(
        client.complete(&acct, req.clone()).await,
        Err(LlmError::RateLimited {
            retry_after_ms: 2_000
        })
    ));
    assert!(matches!(
        client.complete(&acct, req.clone()).await,
        Err(LlmError::TransportFailed { .. })
    ));
    let (ok_body, _) = client
        .complete(&acct, req)
        .await
        .unwrap_or_else(|e| panic!("expected 200 ok: {e}"));
    assert_eq!(ok_body, "ok");
    let _ = server.await;

    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = StickyCredentialPool::new(refresher);
    let h_max = AccountHandle("max-retry".to_owned());
    let h_402 = AccountHandle("bill-cap".to_owned());
    let h_403 = AccountHandle("forbidden".to_owned());
    pool.add_account("openai", h_max.clone(), 1).await;
    pool.add_account("openai", h_402.clone(), 1).await;
    pool.add_account("openai", h_403.clone(), 1).await;
    assert_eq!(
        pool.report_status(&h_max, 429, Some(u64::MAX)).await,
        QuarantineState::Quarantined { reason_code: 429 }
    );
    let _ = pool.report_status(&h_402, 402, None).await;
    let _ = pool.report_status(&h_403, 403, None).await;
    assert!(matches!(
        pool.refresh_once(&h_402).await,
        Err(LlmError::BillingExhausted)
    ));
    assert!(matches!(
        pool.refresh_once(&h_403).await,
        Err(LlmError::PermissionDenied { status: 403 })
    ));

    assert!(matches!(
        GrammarValidator::validate(&GrammarConstraint::JsonSchema("123".to_owned()), "{}"),
        Err(LlmError::GrammarRejected)
    ));
    assert!(matches!(
        GrammarValidator::validate(
            &GrammarConstraint::JsonSchema(r#"{"required":[1]}"#.to_owned()),
            "{}"
        ),
        Err(LlmError::GrammarRejected)
    ));
    assert!(
        GrammarValidator::validate(
            &GrammarConstraint::JsonSchema(r#"{"type":"integer"}"#.to_owned()),
            "42"
        )
        .is_ok()
    );
    assert!(
        GrammarValidator::validate(
            &GrammarConstraint::JsonSchema(r#"{"type":"null"}"#.to_owned()),
            "null"
        )
        .is_ok()
    );
}

// ---------------------------------------------------------------------------
// FF-031 quota tracker, FF-038 router, V-AGT-25 cost math, and hardening tests
// ---------------------------------------------------------------------------

use srx_llm::{
    CacheMissReason, DEFAULT_LOW_RATIO_BPS, FallbackLadder, LlmRouter, MAX_PARSED_DURATION_MS,
    MAX_STICKY_PINS, QuotaDecision, QuotaPolicy, QuotaTracker, RateLimitHeaders, RouteCandidate,
    estimate_cost_micros, parse_duration_ms, parse_reset_delay_ms, quota_key,
};
use std::collections::VecDeque;
use std::process::Command;
use std::sync::Mutex as StdMutex;

fn make_req(
    session_byte: u8,
    idem_byte: u8,
    prefix_byte: u8,
    intent: ModelIntent,
    retention: CacheRetention,
    grammar: GrammarConstraint,
) -> LlmRequest {
    LlmRequest {
        session: SessionId([session_byte; 16]),
        idempotency_key: IdempotencyKey([idem_byte; 16]),
        prefix_hash: BlobDigest(ContentDigest([prefix_byte; 32])),
        model_id: "initial".to_owned(),
        intent,
        cache_retention: retention,
        grammar,
        max_output_tokens: 128,
        messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
        declassification_receipt_b64: None,
        upstream_host: None,
        upstream_scheme: None,
        upstream_path: None,
        wire_protocol: None,
        trace_ctx: None,
    }
}

fn zero_usage() -> LlmUsage {
    LlmUsage {
        input_tokens: 1_000,
        cached_input_tokens: 0,
        cache_creation_input_tokens: 0,
        output_tokens: 200,
        cache_miss_reason: None,
        estimated_usd_micros: 0,
    }
}

#[derive(Clone)]
struct RecordedCall {
    account: AccountHandle,
    model_id: String,
    idempotency_key: IdempotencyKey,
}

enum ScriptStep {
    CompleteOk(String, LlmUsage),
    StreamOk(Vec<StreamChunk>, LlmUsage),
    Err(LlmError),
}

struct ScriptedTransport {
    steps: StdMutex<VecDeque<ScriptStep>>,
    calls: StdMutex<Vec<RecordedCall>>,
}

impl ScriptedTransport {
    fn new(steps: Vec<ScriptStep>) -> Self {
        Self {
            steps: StdMutex::new(steps.into()),
            calls: StdMutex::new(Vec::new()),
        }
    }

    fn recorded(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait]
impl LlmTransport for ScriptedTransport {
    async fn complete(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError> {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedCall {
                account: account.clone(),
                model_id: req.model_id,
                idempotency_key: req.idempotency_key,
            });
        let step = self
            .steps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front();
        match step {
            Some(ScriptStep::CompleteOk(text, usage)) => Ok((text, usage)),
            Some(ScriptStep::Err(e)) => Err(e),
            Some(ScriptStep::StreamOk(_, _)) => Err(LlmError::TransportFailed {
                detail: "unexpected stream step in complete".to_owned(),
            }),
            None => Err(LlmError::TransportFailed {
                detail: "script exhausted".to_owned(),
            }),
        }
    }

    async fn stream(
        &self,
        account: &AccountHandle,
        req: LlmRequest,
        cancel: CancelToken,
    ) -> Result<mpsc::Receiver<Result<StreamChunk, LlmError>>, LlmError> {
        if cancel.is_cancelled() {
            return Err(LlmError::StreamCancelled);
        }
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedCall {
                account: account.clone(),
                model_id: req.model_id,
                idempotency_key: req.idempotency_key,
            });
        let step = self
            .steps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front();
        match step {
            Some(ScriptStep::StreamOk(chunks, usage)) => {
                let (tx, rx) = mpsc::channel(chunks.len().max(1));
                let last_idx = chunks.len().saturating_sub(1);
                for (i, mut c) in chunks.into_iter().enumerate() {
                    if i == last_idx && c.usage.is_none() {
                        c.usage = Some(usage.clone());
                    }
                    let _ = tx.send(Ok(c)).await;
                }
                Ok(rx)
            }
            Some(ScriptStep::Err(e)) => Err(e),
            Some(ScriptStep::CompleteOk(_, _)) => Err(LlmError::TransportFailed {
                detail: "unexpected complete step in stream".to_owned(),
            }),
            None => Err(LlmError::TransportFailed {
                detail: "script exhausted".to_owned(),
            }),
        }
    }

    async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
        Ok(())
    }
}

struct FailingRefresher {
    calls: AtomicU64,
}

#[async_trait]
impl TokenRefresher for FailingRefresher {
    async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(LlmError::PermissionDenied { status: 401 })
    }
}

#[test]
fn ff_031_duration_date_and_header_parsing() {
    // Base timestamp: 2026-12-20T19:00:00Z
    let base_ns: i64 = 1_797_793_200_000_000_000;

    assert_eq!(parse_duration_ms("500ms"), Some(500));
    assert_eq!(parse_duration_ms("1.5s"), Some(1_500));
    assert_eq!(parse_duration_ms("1m30s"), Some(90_000));
    assert_eq!(parse_duration_ms("2"), Some(2_000));
    assert_eq!(parse_duration_ms("1d"), Some(MAX_PARSED_DURATION_MS));
    assert_eq!(parse_duration_ms("999999h"), Some(MAX_PARSED_DURATION_MS));
    assert_eq!(parse_duration_ms("-5s"), None);
    assert_eq!(parse_duration_ms("+5s"), None);
    assert_eq!(parse_duration_ms(""), None);
    assert_eq!(parse_duration_ms("abc"), None);
    assert_eq!(parse_duration_ms("1.s"), None);
    assert_eq!(parse_duration_ms("1s\n"), None);
    assert_eq!(parse_duration_ms("1\r\ns"), None);

    // RFC 3339 UTC +30s
    assert_eq!(
        parse_reset_delay_ms("2026-12-20T19:00:30Z", base_ns),
        Some(30_000)
    );
    // Past RFC 3339 clamps to 0
    assert_eq!(
        parse_reset_delay_ms("2026-12-20T18:59:00Z", base_ns),
        Some(0)
    );
    // Invalid calendar date rejected
    assert_eq!(parse_reset_delay_ms("2026-02-29T00:00:00Z", base_ns), None);
    // IMF-fixdate HTTP-date +45s
    assert_eq!(
        parse_reset_delay_ms("Sun, 20 Dec 2026 19:00:45 GMT", base_ns),
        Some(45_000)
    );
    // Unix epoch seconds & milliseconds
    assert_eq!(parse_reset_delay_ms("1797793215", base_ns), Some(15_000));
    assert_eq!(parse_reset_delay_ms("1797793215500", base_ns), Some(15_500));

    let headers = RateLimitHeaders::from_http_lines(
        [
            "Retry-After: 5",
            "Retry-After-Ms: 2500",
            "X-RateLimit-Limit-Requests: 100",
            "X-RateLimit-Remaining-Requests: 1",
            "X-RateLimit-Reset-Requests: 4s",
            "Anthropic-RateLimit-Tokens-Limit: 100000",
            "Anthropic-RateLimit-Tokens-Remaining: 2000",
            "Anthropic-RateLimit-Tokens-Reset: 8s",
        ],
        base_ns,
    );
    assert_eq!(headers.retry_after_ms, Some(5_000));
    assert_eq!(headers.limit_requests, Some(100));
    assert_eq!(headers.remaining_requests, Some(1));
    assert_eq!(headers.reset_requests_ms, Some(4_000));
    assert_eq!(headers.limit_tokens, Some(100_000));
    assert_eq!(headers.remaining_tokens, Some(2_000));
    assert_eq!(headers.reset_tokens_ms, Some(8_000));

    let acct = AccountHandle("sk-secret-raw-handle".to_owned());
    let key = quota_key("anthropic", &acct);
    assert!(key.starts_with("anthropic:"));
    assert!(!key.contains("sk-secret-raw-handle"));
    assert_eq!(key, quota_key("anthropic", &acct));
}

#[test]
fn ff_031_quota_tracker_decisions_expiry_tiny_bucket_and_eviction() {
    let clock = Arc::new(AtomicU64::new(10_000_000_000));
    let c_ref = clock.clone();
    let policy = QuotaPolicy {
        min_remaining_requests: 2,
        min_remaining_tokens: 4_096,
        low_ratio_bps: DEFAULT_LOW_RATIO_BPS,
        max_pause_ms: 5_000,
        max_tracked_keys: 2,
    };
    let tracker = QuotaTracker::with_clock(
        policy,
        Arc::new(move || c_ref.load(Ordering::SeqCst) as i64),
    );

    // Unknown key allows
    assert_eq!(tracker.evaluate("openai:k1"), QuotaDecision::Allow);

    // Tiny bucket (limit=2, remaining=2) is NOT low
    tracker.record(
        "openai:tiny",
        &RateLimitHeaders {
            limit_requests: Some(2),
            remaining_requests: Some(2),
            reset_requests_ms: Some(3_000),
            ..RateLimitHeaders::default()
        },
    );
    assert_eq!(tracker.evaluate("openai:tiny"), QuotaDecision::Allow);

    // Low remaining within max_pause_ms -> Pause
    tracker.record(
        "anthropic:low",
        &RateLimitHeaders {
            limit_requests: Some(100),
            remaining_requests: Some(1),
            reset_requests_ms: Some(2_000),
            ..RateLimitHeaders::default()
        },
    );
    assert!(matches!(
        tracker.evaluate("anthropic:low"),
        QuotaDecision::Pause { wait_ms: 2_000, .. }
    ));

    // QuotaWindow matches specs/agent.md §6.1 fields
    let win = tracker
        .quota_window("anthropic:low")
        .unwrap_or_else(|| panic!("expected quota window"));
    assert_eq!(win.provider_id, "anthropic");
    assert_eq!(win.remaining_requests, Some(1));
    assert_eq!(win.reset_credits, None);

    // Advancing clock past reset expires window back to Allow
    clock.fetch_add(3_000_000_000, Ordering::SeqCst);
    assert_eq!(tracker.evaluate("anthropic:low"), QuotaDecision::Allow);

    // Exceeding max_pause_ms -> Fallback
    tracker.record_retry_after("anthropic:low", 12_000);
    assert!(matches!(
        tracker.evaluate("anthropic:low"),
        QuotaDecision::Fallback {
            wait_ms: Some(12_000),
            ..
        }
    ));

    // Bounded eviction (max_tracked_keys = 2): inserting third evicts oldest ("openai:tiny")
    clock.fetch_add(1_000_000, Ordering::SeqCst);
    tracker.record_retry_after("google:new", 1_000);
    assert_eq!(tracker.len(), 2);
    assert!(tracker.snapshot("openai:tiny").is_none());
    assert!(tracker.snapshot("google:new").is_some());
}

#[tokio::test]
async fn ff_038_router_happy_path_cost_and_stream_monotonicity() {
    let catalog = Arc::new(StaticModelCatalog::new());
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = Arc::new(StickyCredentialPool::new(refresher));
    pool.add_account("anthropic", AccountHandle("a1".to_owned()), 1)
        .await;
    let transport = Arc::new(ScriptedTransport::new(vec![
        ScriptStep::CompleteOk(r#"{"ok":true}"#.to_owned(), zero_usage()),
        ScriptStep::StreamOk(
            vec![
                StreamChunk {
                    seq: 1,
                    text_delta: r#"{"a":"#.to_owned(),
                    done: false,
                    usage: None,
                },
                StreamChunk {
                    seq: 2,
                    text_delta: "1}".to_owned(),
                    done: true,
                    usage: None,
                },
            ],
            zero_usage(),
        ),
        ScriptStep::StreamOk(
            vec![
                StreamChunk {
                    seq: 2,
                    text_delta: "bad".to_owned(),
                    done: false,
                    usage: None,
                },
                StreamChunk {
                    seq: 2,
                    text_delta: "dup".to_owned(),
                    done: true,
                    usage: None,
                },
            ],
            zero_usage(),
        ),
    ]));
    let quota = Arc::new(QuotaTracker::default());
    let router = LlmRouter::new(
        catalog.clone(),
        pool,
        transport.clone(),
        quota,
        FallbackLadder::default_ladder(),
        EgressTier::InternetRelay,
    );

    // claude-sonnet-4: $3/MTok in, $15/MTok out -> 1000 in ($0.003) + 200 out ($0.003) = 6000 micros
    let out = router
        .route_complete(
            make_req(
                1,
                10,
                1,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::JsonObject,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("complete: {e}"));
    assert_eq!(out.value, r#"{"ok":true}"#);
    assert_eq!(out.model_id, "claude-sonnet-4");
    assert_eq!(out.usage.estimated_usd_micros, 6_000);
    assert_eq!(out.attempts, 1);

    let stream_out = router
        .route_stream(
            make_req(
                1,
                11,
                1,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::JsonObject,
            ),
            None,
            CancelToken::new(),
        )
        .await
        .unwrap_or_else(|e| panic!("stream: {e}"));
    assert_eq!(stream_out.value.len(), 2);
    assert_eq!(stream_out.usage.estimated_usd_micros, 6_000);

    // Non-monotonic chunk sequence rejected as TransportFailed
    let bad = router
        .route_stream(
            make_req(
                1,
                12,
                1,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
            CancelToken::new(),
        )
        .await;
    assert!(matches!(bad, Err(LlmError::TransportFailed { .. })));

    // Cached input discount and local zero-cost model
    assert_eq!(
        estimate_cost_micros(catalog.as_ref(), "claude-sonnet-4", 1_000, 1_000, 0),
        300
    );
    assert_eq!(
        estimate_cost_micros(catalog.as_ref(), "local-gguf", 5_000, 0, 5_000),
        0
    );
}

#[tokio::test]
async fn ff_038_router_401_single_refresh_402_403_quarantine_and_429_failover() {
    let catalog = Arc::new(StaticModelCatalog::new());
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = Arc::new(StickyCredentialPool::new(refresher.clone()));
    let a1 = AccountHandle("anth-1".to_owned());
    let a2 = AccountHandle("anth-2".to_owned());
    let o1 = AccountHandle("oai-1".to_owned());
    pool.add_account("anthropic", a1.clone(), 1).await;
    pool.add_account("anthropic", a2.clone(), 1).await;
    pool.add_account("openai", o1.clone(), 1).await;

    let transport = Arc::new(ScriptedTransport::new(vec![
        // a1 gets 401 -> refresh once -> retries a1 -> gets 401 again (no second refresh!)
        ScriptStep::Err(LlmError::PermissionDenied { status: 401 }),
        ScriptStep::Err(LlmError::PermissionDenied { status: 401 }),
        // rotates to a2 -> gets 402 -> immediate quarantine, no retry on a2
        ScriptStep::Err(LlmError::BillingExhausted),
        // fails over to openai o1 -> gets 429 -> cooldown + failover to google (exhausted pool)
        ScriptStep::Err(LlmError::RateLimited {
            retry_after_ms: 2_000,
        }),
    ]));
    let quota = Arc::new(QuotaTracker::default());
    let router = LlmRouter::new(
        catalog,
        pool.clone(),
        transport.clone(),
        quota.clone(),
        FallbackLadder::default_ladder(),
        EgressTier::InternetRelay,
    );

    let req = make_req(
        2,
        77,
        9,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    let err = router.route_complete(req, None).await;
    // Prior root error preserved with explicit precedence (BillingExhausted > RateLimited > PoolExhausted).
    assert!(matches!(err, Err(LlmError::BillingExhausted)));
    assert_eq!(refresher.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        pool.state_of(&a2).await,
        Some(QuarantineState::Quarantined { reason_code: 402 })
    );
    // All attempts preserved the exact caller idempotency key and followed exact account/model order.
    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 4);
    assert!(
        recorded
            .iter()
            .all(|c| c.idempotency_key == IdempotencyKey([77u8; 16]))
    );
    let acct_order: Vec<&str> = recorded.iter().map(|c| c.account.0.as_str()).collect();
    assert_eq!(acct_order, vec!["anth-1", "anth-1", "anth-2", "oai-1"]);
    let model_order: Vec<&str> = recorded.iter().map(|c| c.model_id.as_str()).collect();
    assert_eq!(
        model_order,
        vec![
            "claude-sonnet-4",
            "claude-sonnet-4",
            "claude-sonnet-4",
            "gpt-5"
        ]
    );
    assert!(quota.snapshot(&quota_key("openai", &o1)).is_some());

    // 403 triggers immediate quarantine with zero refresh calls.
    let r2 = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let p2 = Arc::new(StickyCredentialPool::new(r2.clone()));
    let f1 = AccountHandle("forbid-1".to_owned());
    p2.add_account("anthropic", f1.clone(), 1).await;
    let t2 = Arc::new(ScriptedTransport::new(vec![ScriptStep::Err(
        LlmError::PermissionDenied { status: 403 },
    )]));
    let router2 = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        p2.clone(),
        t2,
        Arc::new(QuotaTracker::default()),
        FallbackLadder::default_ladder().with_candidates(
            ModelIntent::Standard,
            vec![RouteCandidate::new(
                "anthropic",
                "claude-sonnet-4",
                "claude",
                false,
            )],
        ),
        EgressTier::InternetRelay,
    );
    let res = router2
        .route_complete(
            make_req(
                3,
                1,
                1,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await;
    assert!(matches!(
        res,
        Err(LlmError::PermissionDenied { status: 403 })
    ));
    assert_eq!(r2.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        p2.state_of(&f1).await,
        Some(QuarantineState::Quarantined { reason_code: 403 })
    );
}

#[tokio::test]
async fn ff_038_router_proactive_quota_airgap_verify_and_fast_fail() {
    // 1) Proactive quota Fallback skips anthropic without touching transport.
    let pool = Arc::new(StickyCredentialPool::new(Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    })));
    pool.add_account("anthropic", AccountHandle("a1".to_owned()), 1)
        .await;
    pool.add_account("openai", AccountHandle("o1".to_owned()), 1)
        .await;
    let quota = Arc::new(QuotaTracker::new(QuotaPolicy {
        max_pause_ms: 500,
        ..QuotaPolicy::default()
    }));
    quota.record_retry_after("anthropic", 5_000);
    let transport = Arc::new(ScriptedTransport::new(vec![ScriptStep::CompleteOk(
        "from-openai".to_owned(),
        zero_usage(),
    )]));
    let router = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool.clone(),
        transport.clone(),
        quota,
        FallbackLadder::default_ladder(),
        EgressTier::InternetRelay,
    );
    let out = router
        .route_complete(
            make_req(
                4,
                2,
                2,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("failover: {e}"));
    assert_eq!(out.provider, "openai");
    assert_eq!(transport.recorded().len(), 1);

    // 2) AirgapLocal blocks remote-only ladder and explicit LocalPrivate filters remote.
    let remote_only = FallbackLadder::default_ladder().with_candidates(
        ModelIntent::LocalPrivate,
        vec![RouteCandidate::new("openai", "gpt-5", "gpt", false)],
    );
    assert!(matches!(
        remote_only.resolve(ModelIntent::Standard, EgressTier::AirgapLocal, None),
        Err(LlmError::AirgapBlocked)
    ));
    assert!(matches!(
        remote_only.resolve(ModelIntent::LocalPrivate, EgressTier::InternetRelay, None),
        Err(LlmError::AirgapBlocked)
    ));

    // 3) Verify excludes author family case-insensitively.
    let verify_resolved = FallbackLadder::default_ladder()
        .resolve(ModelIntent::Verify, EgressTier::InternetRelay, Some("GPT"))
        .unwrap_or_else(|e| panic!("verify resolve: {e}"));
    assert!(verify_resolved.iter().all(|c| c.family != "gpt"));
    let single_family = FallbackLadder::default_ladder().with_candidates(
        ModelIntent::Verify,
        vec![RouteCandidate::new("openai", "gpt-5", "gpt", false)],
    );
    assert!(matches!(
        single_family.resolve(ModelIntent::Verify, EgressTier::InternetRelay, Some("gpt")),
        Err(LlmError::NoEligibleCandidate {
            intent: ModelIntent::Verify
        })
    ));

    // 4) GrammarRejected and StreamCancelled fail fast without fallback or pool penalty.
    let t_grammar = Arc::new(ScriptedTransport::new(vec![ScriptStep::CompleteOk(
        "not-json".to_owned(),
        zero_usage(),
    )]));
    let r_grammar = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool.clone(),
        t_grammar.clone(),
        Arc::new(QuotaTracker::default()),
        FallbackLadder::default_ladder(),
        EgressTier::InternetRelay,
    );
    assert!(matches!(
        r_grammar
            .route_complete(
                make_req(
                    5,
                    3,
                    3,
                    ModelIntent::Standard,
                    CacheRetention::Default,
                    GrammarConstraint::JsonObject,
                ),
                None,
            )
            .await,
        Err(LlmError::GrammarRejected)
    ));
    assert_eq!(t_grammar.recorded().len(), 1);
    assert_eq!(
        pool.state_of(&AccountHandle("a1".to_owned())).await,
        Some(QuarantineState::Active)
    );

    let pre_cancelled = CancelToken::new();
    pre_cancelled.cancel();
    assert!(matches!(
        r_grammar
            .route_stream(
                make_req(
                    5,
                    4,
                    3,
                    ModelIntent::Standard,
                    CacheRetention::Default,
                    GrammarConstraint::None,
                ),
                None,
                pre_cancelled,
            )
            .await,
        Err(LlmError::StreamCancelled)
    ));
}

#[tokio::test]
async fn ff_038_router_all_five_cache_miss_reasons_and_v_agt_25_switch_math() {
    let clock = Arc::new(AtomicU64::new(1_000_000_000));
    let c_ref = clock.clone();
    let pool = Arc::new(StickyCredentialPool::new(Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    })));
    let a1 = AccountHandle("anth-a".to_owned());
    let a2 = AccountHandle("anth-b".to_owned());
    pool.add_account("anthropic", a1.clone(), 1).await;
    pool.add_account("anthropic", a2.clone(), 1).await;

    let cached_hit = LlmUsage {
        input_tokens: 1_000,
        cached_input_tokens: 800,
        cache_creation_input_tokens: 0,
        output_tokens: 50,
        cache_miss_reason: None,
        estimated_usd_micros: 0,
    };
    let evicted = LlmUsage {
        input_tokens: 1_000,
        cached_input_tokens: 0,
        cache_creation_input_tokens: 0,
        output_tokens: 50,
        cache_miss_reason: None,
        estimated_usd_micros: 0,
    };
    let transport = Arc::new(ScriptedTransport::new(vec![
        // 1: initial warm turn
        ScriptStep::CompleteOk("1".to_owned(), cached_hit.clone()),
        // 2: CacheRetention::None
        ScriptStep::CompleteOk("2".to_owned(), cached_hit.clone()),
        // 3: PrefixChanged
        ScriptStep::CompleteOk("3".to_owned(), cached_hit.clone()),
        // 4: TtlExpired
        ScriptStep::CompleteOk("4".to_owned(), cached_hit.clone()),
        // 5: ProviderEvicted
        ScriptStep::CompleteOk("5".to_owned(), evicted),
        // 6: AccountRotated (after a1 cools down)
        ScriptStep::Err(LlmError::RateLimited {
            retry_after_ms: 1_000,
        }),
        ScriptStep::CompleteOk("6".to_owned(), cached_hit),
    ]));
    let router = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool,
        transport,
        Arc::new(QuotaTracker::default()),
        FallbackLadder::default_ladder(),
        EgressTier::InternetRelay,
    )
    .with_clock(Arc::new(move || c_ref.load(Ordering::SeqCst) as i64))
    .with_cache_ttl_ms(10_000);

    let o1 = router
        .route_complete(
            make_req(
                9,
                1,
                10,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("o1: {e}"));
    assert_eq!(o1.usage.cache_miss_reason, None);

    let o2 = router
        .route_complete(
            make_req(
                9,
                2,
                10,
                ModelIntent::Standard,
                CacheRetention::None,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("o2: {e}"));
    assert_eq!(
        o2.usage.cache_miss_reason,
        Some(CacheMissReason::CacheRetentionNone)
    );

    let o3 = router
        .route_complete(
            make_req(
                9,
                3,
                11,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("o3: {e}"));
    assert_eq!(
        o3.usage.cache_miss_reason,
        Some(CacheMissReason::PrefixChanged)
    );

    clock.fetch_add(15_000_000_000, Ordering::SeqCst);
    let o4 = router
        .route_complete(
            make_req(
                9,
                4,
                11,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("o4: {e}"));
    assert_eq!(
        o4.usage.cache_miss_reason,
        Some(CacheMissReason::TtlExpired)
    );

    let o5 = router
        .route_complete(
            make_req(
                9,
                5,
                11,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("o5: {e}"));
    assert_eq!(
        o5.usage.cache_miss_reason,
        Some(CacheMissReason::ProviderEvicted)
    );

    let o6 = router
        .route_complete(
            make_req(
                9,
                6,
                11,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("o6: {e}"));
    assert_eq!(o6.account, a2);
    assert_eq!(
        o6.usage.cache_miss_reason,
        Some(CacheMissReason::AccountRotated)
    );

    // V-AGT-25 cache-switch break-even math
    assert!(
        router
            .estimate_cache_switch("unknown-model", "gpt-5", 10_000, 500, 200, 5)
            .is_none()
    );
    let est_switch = router
        .estimate_cache_switch("claude-opus-4", "devstral-small", 50_000, 1_000, 500, 10)
        .unwrap_or_else(|| panic!("estimate"));
    assert!(est_switch.is_worth_switching);
    assert!(est_switch.switch_cost_micros < est_switch.stay_cost_micros);
    assert_eq!(est_switch.break_even_turns, Some(1));

    let est_stay = router
        .estimate_cache_switch("devstral-small", "claude-opus-4", 50_000, 1_000, 500, 10)
        .unwrap_or_else(|| panic!("estimate"));
    assert!(!est_stay.is_worth_switching);
    assert_eq!(est_stay.break_even_turns, None);

    let est_zero = router
        .estimate_cache_switch("claude-opus-4", "devstral-small", 50_000, 1_000, 500, 0)
        .unwrap_or_else(|| panic!("estimate"));
    assert!(!est_zero.is_worth_switching);
}

#[tokio::test]
async fn wave1_hardening_regressions_pool_guard_probe_and_cli() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1) Pool: failed refresh quarantines 401 so queued waiters do NOT trigger a refresh storm.
    let fail_ref = Arc::new(FailingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = Arc::new(StickyCredentialPool::new(fail_ref.clone()));
    let acct = AccountHandle("expired-acct".to_owned());
    pool.add_account("anthropic", acct.clone(), 1).await;
    // Duplicate add_account updates weight instead of duplicating slot.
    pool.add_account("anthropic", acct.clone(), 5).await;
    let _ = pool.report_status(&acct, 401, None).await;
    let mut waiters = Vec::new();
    for _ in 0..8 {
        let p = pool.clone();
        let a = acct.clone();
        waiters.push(tokio::spawn(async move { p.refresh_once(&a).await }));
    }
    for w in waiters {
        let res = w.await.unwrap_or_else(|e| panic!("join: {e}"));
        assert!(matches!(
            res,
            Err(LlmError::PermissionDenied { status: 401 })
        ));
    }
    assert_eq!(fail_ref.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        pool.state_of(&acct).await,
        Some(QuarantineState::Quarantined { reason_code: 401 })
    );
    // Stale 200/401/429 must never clear Quarantined.
    assert_eq!(
        pool.report_status(&acct, 200, None).await,
        QuarantineState::Quarantined { reason_code: 401 }
    );
    assert_eq!(
        pool.report_status(&acct, 429, Some(100)).await,
        QuarantineState::Quarantined { reason_code: 401 }
    );

    // Sticky pin eviction cap.
    let healthy = AccountHandle("pin-acct".to_owned());
    pool.add_account("openai", healthy, 1).await;
    for i in 0..(MAX_STICKY_PINS + 20) {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let _ = pool
            .select(
                "openai",
                RotationStrategy::StickyCache,
                BlobDigest(ContentDigest(bytes)),
            )
            .await;
    }
    assert_eq!(pool.sticky_pin_count(), MAX_STICKY_PINS);

    // 2) Guard: Ebnf fails closed, recursive JsonSchema validates additionalProperties & depth.
    assert!(matches!(
        GrammarValidator::validate(&GrammarConstraint::Ebnf("root ::= \"a\"".to_owned()), "a"),
        Err(LlmError::GrammarRejected)
    ));
    let nested_schema = r#"{"type":"object","required":["items"],"additionalProperties":false,"properties":{"items":{"type":"array","items":{"type":"object","required":["id"],"properties":{"id":{"type":"integer"}}}}}}"#;
    assert!(
        GrammarValidator::validate(
            &GrammarConstraint::JsonSchema(nested_schema.to_owned()),
            r#"{"items":[{"id":7}]}"#
        )
        .is_ok()
    );
    assert!(matches!(
        GrammarValidator::validate(
            &GrammarConstraint::JsonSchema(nested_schema.to_owned()),
            r#"{"items":[{"id":7}],"extra":true}"#
        ),
        Err(LlmError::GrammarRejected)
    ));
    assert!(matches!(
        GrammarValidator::validate(
            &GrammarConstraint::JsonSchema(nested_schema.to_owned()),
            r#"{"items":[{"id":"nope"}]}"#
        ),
        Err(LlmError::GrammarRejected)
    ));

    // 3) HyperLocalClient: space smuggling rejected, 429 Retry-After mapped, cancel aborts hung stream.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"))
        .port();
    let srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let resp =
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Length: 0\r\n\r\n";
            let _ = s.write_all(resp.as_bytes()).await;
        }
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = s.write_all(header.as_bytes()).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let client = HyperLocalClient::new(
        format!("http://127.0.0.1:{port}"),
        EngineKind::LlamaServer,
        None,
        None,
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"));
    let req = make_req(
        7,
        7,
        7,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    let ctrl = AccountHandle("acct\nX-Bad: 1".to_owned());
    assert!(matches!(
        client.complete(&ctrl, req.clone()).await,
        Err(LlmError::TransportFailed { .. })
    ));

    let good = AccountHandle("acct-loop".to_owned());
    assert!(matches!(
        client.complete(&good, req.clone()).await,
        Err(LlmError::RateLimited {
            retry_after_ms: 3_000
        })
    ));

    let cancel = CancelToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel_bg.cancel();
    });
    let mut rx = tokio::time::timeout(
        Duration::from_millis(500),
        client.stream(&good, req, cancel),
    )
    .await
    .unwrap_or_else(|_| panic!("stream open hung"))
    .unwrap_or_else(|e| panic!("stream open failed: {e}"));
    let cancelled = tokio::time::timeout(Duration::from_millis(500), rx.recv())
        .await
        .unwrap_or_else(|_| panic!("stream cancel hung"));
    assert!(matches!(cancelled, Some(Err(LlmError::StreamCancelled))));
    srv.abort();

    // 4) CLI smoke tests for status and route
    let bin = env!("CARGO_BIN_EXE_srx-llm");
    let status_out = Command::new(bin)
        .args(["status"])
        .output()
        .unwrap_or_else(|e| panic!("status cmd: {e}"));
    assert!(status_out.status.success());
    let status_str = String::from_utf8_lossy(&status_out.stdout);
    let expected_flag = if cfg!(feature = "local-infer") {
        "on"
    } else {
        "off"
    };
    assert!(status_str.contains(&format!("srx-llm mode=interop local_infer={expected_flag}")));

    let status_json = Command::new(bin)
        .args(["status", "--json"])
        .output()
        .unwrap_or_else(|e| panic!("status json: {e}"));
    assert!(status_json.status.success());
    let parsed_status: serde_json::Value = serde_json::from_slice(&status_json.stdout)
        .unwrap_or_else(|e| panic!("parse status json: {e}"));
    assert_eq!(parsed_status["mode"], "interop");
    assert_eq!(parsed_status["local_infer"], cfg!(feature = "local-infer"));

    let route_json = Command::new(bin)
        .args([
            "route",
            "--intent",
            "verify",
            "--egress",
            "internet",
            "--author-family",
            "gpt",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("route json: {e}"));
    assert!(route_json.status.success());
    let parsed_route: serde_json::Value = serde_json::from_slice(&route_json.stdout)
        .unwrap_or_else(|e| panic!("parse route json: {e}"));
    let cands = parsed_route["candidates"]
        .as_array()
        .unwrap_or_else(|| panic!("candidates array"));
    assert!(!cands.is_empty());
    assert!(cands.iter().all(|c| c["family"] != "gpt"));
}

#[tokio::test]
async fn wave2_security_and_correctness_regressions() {
    use srx_llm::DEFAULT_FALLBACK_RESET_MS;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1) UTF-8 slice panic DoS regression in parse_rfc3339_utc_ms.
    let base_ns: i64 = 1_797_793_200_000_000_000;
    assert_eq!(parse_reset_delay_ms("2026-12-20T19:00:€Z", base_ns), None);
    assert_eq!(parse_reset_delay_ms("2026-12-20T19:00:0éZ", base_ns), None);

    // 2) RFC 9110: integer Retry-After is relative delay-seconds, never past Unix epoch.
    let retry_headers = RateLimitHeaders::from_http_lines(["Retry-After: 1700000000"], base_ns);
    assert_eq!(retry_headers.retry_after_ms, Some(MAX_PARSED_DURATION_MS));

    // 3) remaining == 0 without reset header receives DEFAULT_FALLBACK_RESET_MS and expires cleanly.
    let clock = Arc::new(AtomicU64::new(50_000_000_000));
    let c_ref = clock.clone();
    let tracker = QuotaTracker::with_clock(
        QuotaPolicy::default(),
        Arc::new(move || c_ref.load(Ordering::SeqCst) as i64),
    );
    tracker.record(
        "anthropic:empty",
        &RateLimitHeaders {
            remaining_requests: Some(0),
            ..RateLimitHeaders::default()
        },
    );
    assert!(matches!(
        tracker.evaluate("anthropic:empty"),
        QuotaDecision::Fallback { .. }
    ));
    clock.fetch_add(DEFAULT_FALLBACK_RESET_MS * 1_000_000, Ordering::SeqCst);
    // snapshot() and quota_window() expire elapsed windows without calling evaluate().
    let expired_snap = tracker
        .snapshot("anthropic:empty")
        .unwrap_or_else(|| panic!("expected snapshot"));
    assert_eq!(expired_snap.remaining_requests, None);
    let expired_win = tracker
        .quota_window("anthropic:empty")
        .unwrap_or_else(|| panic!("expected quota window"));
    assert_eq!(expired_win.remaining_requests, None);
    assert_eq!(tracker.evaluate("anthropic:empty"), QuotaDecision::Allow);

    // 4) GrammarValidator rejects unsupported JSON Schema keywords fail-closed.
    assert!(matches!(
        GrammarValidator::validate(
            &GrammarConstraint::JsonSchema(r##"{"type":"object","$ref":"#/$defs/a"}"##.to_owned()),
            "{}"
        ),
        Err(LlmError::GrammarRejected)
    ));
    assert!(matches!(
        GrammarValidator::validate(
            &GrammarConstraint::JsonSchema(r#"{"anyOf":[{"type":"string"}]}"#.to_owned()),
            r#""ok""#
        ),
        Err(LlmError::GrammarRejected)
    ));

    // 5) FallbackLadder::resolve fails closed when Verify lacks author_family.
    let ladder = FallbackLadder::default_ladder();
    assert!(matches!(
        ladder.resolve(ModelIntent::Verify, EgressTier::InternetRelay, None),
        Err(LlmError::NoEligibleCandidate {
            intent: ModelIntent::Verify
        })
    ));
    assert!(matches!(
        ladder.resolve(ModelIntent::Verify, EgressTier::InternetRelay, Some("  ")),
        Err(LlmError::NoEligibleCandidate {
            intent: ModelIntent::Verify
        })
    ));

    // 6) AirgapLocal router without local_transport fails closed (never uses remote transport).
    let pool = Arc::new(StickyCredentialPool::new(Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    })));
    pool.add_account("ollama", AccountHandle("local-1".to_owned()), 1)
        .await;
    pool.add_account("anthropic", AccountHandle("rem-1".to_owned()), 1)
        .await;
    let remote_t = Arc::new(ScriptedTransport::new(vec![ScriptStep::CompleteOk(
        "should-not-run".to_owned(),
        zero_usage(),
    )]));
    let airgap_router = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool.clone(),
        remote_t.clone(),
        Arc::new(QuotaTracker::default()),
        FallbackLadder::default_ladder(),
        EgressTier::AirgapLocal,
    );
    assert!(matches!(
        airgap_router
            .route_complete(
                make_req(
                    20,
                    1,
                    1,
                    ModelIntent::Standard,
                    CacheRetention::Default,
                    GrammarConstraint::None,
                ),
                None,
            )
            .await,
        Err(LlmError::AirgapBlocked)
    ));
    assert!(remote_t.recorded().is_empty());

    // 7) CacheRetention::None with a different prefix does NOT overwrite SessionAffinity.
    let warm_hit = LlmUsage {
        input_tokens: 1_000,
        cached_input_tokens: 900,
        cache_creation_input_tokens: 0,
        output_tokens: 50,
        cache_miss_reason: None,
        estimated_usd_micros: 0,
    };
    let t_aff = Arc::new(ScriptedTransport::new(vec![
        ScriptStep::CompleteOk("warm-1".to_owned(), warm_hit.clone()),
        ScriptStep::CompleteOk("transient".to_owned(), warm_hit.clone()),
        ScriptStep::CompleteOk("warm-2".to_owned(), warm_hit),
        ScriptStep::StreamOk(
            vec![
                StreamChunk {
                    seq: 1,
                    text_delta: "a".to_owned(),
                    done: true,
                    usage: None,
                },
                StreamChunk {
                    seq: 2,
                    text_delta: "extra".to_owned(),
                    done: false,
                    usage: None,
                },
            ],
            zero_usage(),
        ),
    ]));
    let r_aff = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool.clone(),
        t_aff,
        Arc::new(QuotaTracker::default()),
        FallbackLadder::default_ladder(),
        EgressTier::InternetRelay,
    );
    let _ = r_aff
        .route_complete(
            make_req(
                21,
                1,
                42,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("warm-1: {e}"));
    let tr = r_aff
        .route_complete(
            make_req(
                21,
                2,
                99,
                ModelIntent::Standard,
                CacheRetention::None,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("transient: {e}"));
    assert_eq!(
        tr.usage.cache_miss_reason,
        Some(CacheMissReason::CacheRetentionNone)
    );
    let w2 = r_aff
        .route_complete(
            make_req(
                21,
                3,
                42,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("warm-2: {e}"));
    assert_eq!(w2.usage.cache_miss_reason, None);

    // 8) Trailing chunk after done: true is rejected.
    let bad_trail = r_aff
        .route_stream(
            make_req(
                21,
                4,
                42,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
            CancelToken::new(),
        )
        .await;
    assert!(matches!(bad_trail, Err(LlmError::TransportFailed { .. })));

    // 9) HyperLocalClient rejects truncated Content-Length and conflicting Content-Length.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"))
        .port();
    let srv = tokio::spawn(async move {
        let bad_responses = [
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nok",
        ];
        for resp in bad_responses {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(resp.as_bytes()).await;
            }
        }
    });
    let client = HyperLocalClient::new(
        format!("http://127.0.0.1:{port}"),
        EngineKind::LlamaServer,
        None,
        None,
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"));
    let req = make_req(
        22,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    let acct = AccountHandle("cl-acct".to_owned());
    assert!(matches!(
        client.complete(&acct, req.clone()).await,
        Err(LlmError::TransportFailed { .. })
    ));
    assert!(matches!(
        client.complete(&acct, req).await,
        Err(LlmError::TransportFailed { .. })
    ));
    let _ = srv.await;

    // 10) refresh_once preserves Cooldown and returns BillingExhausted on mid-refresh 402 quarantine.
    let cooling = AccountHandle("cool-acct".to_owned());
    pool.add_account("openai", cooling.clone(), 1).await;
    let _ = pool.report_status(&cooling, 429, Some(5_000)).await;
    assert!(matches!(
        pool.refresh_once(&cooling).await,
        Err(LlmError::RateLimited { .. })
    ));
    assert!(matches!(
        pool.state_of(&cooling).await,
        Some(QuarantineState::Cooldown { .. })
    ));

    struct SlowOkRefresher;
    #[async_trait]
    impl TokenRefresher for SlowOkRefresher {
        async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
            tokio::time::sleep(Duration::from_millis(60)).await;
            Ok(())
        }
    }
    let race_pool = Arc::new(StickyCredentialPool::new(Arc::new(SlowOkRefresher)));
    let race_acct = AccountHandle("race-402".to_owned());
    race_pool
        .add_account("anthropic", race_acct.clone(), 1)
        .await;
    let _ = race_pool.report_status(&race_acct, 401, None).await;
    let p_bg = race_pool.clone();
    let a_bg = race_acct.clone();
    let refresher_task = tokio::spawn(async move { p_bg.refresh_once(&a_bg).await });
    tokio::time::sleep(Duration::from_millis(15)).await;
    let _ = race_pool.report_status(&race_acct, 402, None).await;
    let race_res = refresher_task
        .await
        .unwrap_or_else(|e| panic!("join race: {e}"));
    assert!(matches!(race_res, Err(LlmError::BillingExhausted)));

    // 11) CLI route rejects duplicate flags, flag-as-value, unknown flags, and verify without author-family.
    let bin = env!("CARGO_BIN_EXE_srx-llm");
    for bad_args in [
        vec!["route", "--egress", "internet", "--egress", "airgap"],
        vec!["route", "--author-family", "--json"],
        vec!["route", "--bad"],
        vec!["route", "--intent", "verify", "--egress", "internet"],
    ] {
        let out = Command::new(bin)
            .args(&bad_args)
            .output()
            .unwrap_or_else(|e| panic!("cli {bad_args:?}: {e}"));
        assert!(
            !out.status.success(),
            "expected failure for args {bad_args:?}"
        );
    }
}

#[test]
fn wave1_prompt_cache_breakpoints_anthropic_usage_merge_and_write_cost() {
    use srx_llm::{
        WireProtocol, build_provider_request_body, estimate_cost_micros_with_cache_write,
        merge_stream_usage, parse_non_stream_response, parse_sse_event,
    };

    // 1) Anthropic request hoists system + adds ephemeral cache_control (<= 4 breakpoints).
    let mut req = make_req(
        1,
        1,
        0xab,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req.model_id = "claude-sonnet-4".to_owned();
    req.messages_json = serde_json::json!([
        { "role": "system", "content": "You are Sharbh." },
        { "role": "user", "content": "first turn" },
        { "role": "assistant", "content": "ok" },
        { "role": "user", "content": "second turn" },
    ])
    .to_string();
    let anthropic_body = build_provider_request_body(WireProtocol::AnthropicMessages, &req, true)
        .unwrap_or_else(|e| panic!("anthropic body: {e}"));
    let val: serde_json::Value =
        serde_json::from_str(&anthropic_body).unwrap_or_else(|e| panic!("parse: {e}"));
    assert_eq!(val["system"][0]["type"], "text");
    assert_eq!(val["system"][0]["cache_control"]["type"], "ephemeral");
    let msgs = val["messages"]
        .as_array()
        .unwrap_or_else(|| panic!("messages array"));
    assert_eq!(msgs.len(), 3);
    assert!(msgs.iter().all(|m| m["role"] != "system"));
    assert_eq!(msgs[1]["content"][0]["cache_control"]["type"], "ephemeral");

    // CacheRetention::None omits cache_control and OpenAI prompt_cache_key.
    let mut no_cache = req.clone();
    no_cache.cache_retention = CacheRetention::None;
    let ac_none: serde_json::Value = serde_json::from_str(
        &build_provider_request_body(WireProtocol::AnthropicMessages, &no_cache, false)
            .unwrap_or_else(|e| panic!("anthropic none: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse none: {e}"));
    assert!(ac_none["system"][0].get("cache_control").is_none());
    let oai_none: serde_json::Value = serde_json::from_str(
        &build_provider_request_body(WireProtocol::OpenAiChat, &no_cache, false)
            .unwrap_or_else(|e| panic!("openai none: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse oai none: {e}"));
    assert!(oai_none.get("prompt_cache_key").is_none());

    // OpenAI Chat emits 64-hex prompt_cache_key when caching is enabled.
    let oai_cached: serde_json::Value = serde_json::from_str(
        &build_provider_request_body(WireProtocol::OpenAiChat, &req, true)
            .unwrap_or_else(|e| panic!("openai cached: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse oai cached: {e}"));
    assert_eq!(oai_cached["prompt_cache_key"], "ab".repeat(32));

    // 2) Anthropic streaming usage merge preserves message_start input + cache read/write counts.
    let start_ev = parse_sse_event(
        WireProtocol::AnthropicMessages,
        Some("message_start"),
        r#"{"type":"message_start","message":{"usage":{"input_tokens":100,"cache_read_input_tokens":800,"cache_creation_input_tokens":200,"output_tokens":1}}}"#,
    )
    .unwrap_or_else(|e| panic!("start ev: {e}"));
    let delta_ev = parse_sse_event(
        WireProtocol::AnthropicMessages,
        Some("message_delta"),
        r#"{"type":"message_delta","usage":{"output_tokens":45}}"#,
    )
    .unwrap_or_else(|e| panic!("delta ev: {e}"));
    let mut acc = start_ev.usage.unwrap_or_else(|| panic!("start usage"));
    merge_stream_usage(
        &mut acc,
        &delta_ev.usage.unwrap_or_else(|| panic!("delta usage")),
    );
    assert_eq!(acc.input_tokens, 100);
    assert_eq!(acc.cached_input_tokens, 800);
    assert_eq!(acc.cache_creation_input_tokens, 200);
    assert_eq!(acc.output_tokens, 45);

    // Non-stream Anthropic response also captures cache_creation_input_tokens.
    let (_, ns_usage) = parse_non_stream_response(
        WireProtocol::AnthropicMessages,
        r#"{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":50,"cache_read_input_tokens":400,"cache_creation_input_tokens":100,"output_tokens":20}}"#,
    )
    .unwrap_or_else(|e| panic!("non-stream: {e}"));
    let ns_u = ns_usage.unwrap_or_else(|| panic!("ns usage"));
    assert_eq!(ns_u.cache_creation_input_tokens, 100);

    // 3) Cost math includes 1.25x cache write surcharge for Anthropic exclusive input_tokens.
    let catalog = StaticModelCatalog;
    // claude-sonnet-4: $3/Mtok in, $15/Mtok out.
    // Exclusive: 100 uncached ($300), 800 cached ($240), 200 write ($750) -> 1290 micros.
    let cost = estimate_cost_micros_with_cache_write(&catalog, "claude-sonnet-4", 100, 800, 200, 0);
    assert_eq!(cost, 1_290);
}

#[tokio::test]
async fn anthropic_exclusive_cache_hit_and_provider_cost_accounting() {
    use srx_llm::estimate_cost_micros_for_provider;

    let catalog = Arc::new(StaticModelCatalog::new());
    // Pure Turn-2 cache hit where cached > input and write == 0:
    // 100 * $3/Mtok ($300) + 800 * $0.30/Mtok ($240) = 540 micros.
    assert_eq!(
        srx_llm::estimate_cost_micros_with_cache_write(
            catalog.as_ref(),
            "claude-sonnet-4",
            100,
            800,
            0,
            0,
        ),
        540
    );
    // Anthropic is always exclusive even when cached + write <= input:
    // 2000 * $3 + 500 * $0.30 + 1000 * $3.75 = 6000 + 150 + 3750 = 9900 micros.
    assert_eq!(
        estimate_cost_micros_for_provider(
            catalog.as_ref(),
            "anthropic",
            "claude-sonnet-4",
            2_000,
            500,
            1_000,
            0,
        ),
        9_900
    );
    // OpenAI remains inclusive when cached <= input (strictly cheaper than exclusive).
    let oai_inc =
        estimate_cost_micros_for_provider(catalog.as_ref(), "openai", "gpt-5", 2_000, 500, 0, 0);
    let oai_exc =
        estimate_cost_micros_for_provider(catalog.as_ref(), "anthropic", "gpt-5", 2_000, 500, 0, 0);
    assert!(oai_inc > 0 && oai_inc < oai_exc);

    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = Arc::new(StickyCredentialPool::new(refresher));
    pool.add_account("anthropic", AccountHandle("a1".to_owned()), 1)
        .await;
    let transport = Arc::new(ScriptedTransport::new(vec![ScriptStep::CompleteOk(
        r#"{"ok":true}"#.to_owned(),
        LlmUsage {
            input_tokens: 2_000,
            cached_input_tokens: 500,
            cache_creation_input_tokens: 0,
            output_tokens: 0,
            cache_miss_reason: None,
            estimated_usd_micros: 0,
        },
    )]));
    let quota = Arc::new(QuotaTracker::default());
    let router = LlmRouter::new(
        catalog,
        pool,
        transport,
        quota,
        FallbackLadder::default_ladder(),
        EgressTier::InternetRelay,
    );
    let out = router
        .route_complete(
            make_req(
                1,
                21,
                2,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::JsonObject,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("complete: {e}"));
    // 2000 uncached ($6000) + 500 cached ($150) = 6150 micros.
    assert_eq!(out.usage.estimated_usd_micros, 6_150);
}

#[test]
fn wave4o_anthropic_tools_cache_control_and_openai_cache_hit_aliases() {
    use srx_llm::{
        LlmRequestExtras, WireProtocol, build_provider_request_body_ext, parse_non_stream_response,
        parse_sse_event,
    };

    let mut req = make_req(
        1,
        30,
        0xef,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req.model_id = "claude-sonnet-4".to_owned();
    req.messages_json = serde_json::json!([
        { "role": "system", "content": "You are Sharbh." },
        { "role": "user", "content": "hi" },
        { "role": "assistant", "content": "ok" },
        { "role": "user", "content": "next" },
    ])
    .to_string();
    let extras = LlmRequestExtras {
        tools_json: Some(
            serde_json::json!([
                { "name": "read_file", "input_schema": { "type": "object" } },
                { "name": "edit_file", "input_schema": { "type": "object" } },
            ])
            .to_string(),
        ),
        ..LlmRequestExtras::default()
    };

    let body_str =
        build_provider_request_body_ext(WireProtocol::AnthropicMessages, &req, &extras, true)
            .unwrap_or_else(|e| panic!("anthropic tools body: {e}"));
    let val: serde_json::Value =
        serde_json::from_str(&body_str).unwrap_or_else(|e| panic!("parse: {e}"));
    assert!(val["tools"][0].get("cache_control").is_none());
    assert_eq!(val["tools"][1]["cache_control"]["type"], "ephemeral");
    assert_eq!(val["system"][0]["cache_control"]["type"], "ephemeral");
    assert!(body_str.matches("\"cache_control\"").count() <= 4);

    let mut no_cache = req.clone();
    no_cache.cache_retention = CacheRetention::None;
    let nc_val: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(
            WireProtocol::AnthropicMessages,
            &no_cache,
            &extras,
            false,
        )
        .unwrap_or_else(|e| panic!("anthropic tools no cache: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse nc: {e}"));
    assert!(nc_val["tools"][1].get("cache_control").is_none());

    let sse_hit = parse_sse_event(
        WireProtocol::OpenAiChat,
        None,
        r#"{"choices":[],"usage":{"prompt_tokens":120,"completion_tokens":10,"prompt_cache_hit_tokens":96}}"#,
    )
    .unwrap_or_else(|e| panic!("sse alias: {e}"));
    assert_eq!(sse_hit.usage.map(|u| u.cached_input_tokens), Some(96));

    let (_, ns_hit) = parse_non_stream_response(
        WireProtocol::OpenAiChat,
        r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":120,"completion_tokens":10,"prompt_cache_hit_tokens":96}}"#,
    )
    .unwrap_or_else(|e| panic!("ns alias: {e}"));
    assert_eq!(ns_hit.map(|u| u.cached_input_tokens), Some(96));

    let sse_timings = parse_sse_event(
        WireProtocol::OpenAiChat,
        None,
        r#"{"choices":[{"delta":{},"finish_reason":"stop"}],"timings":{"cache_n":64,"prompt_n":16,"predicted_n":8}}"#,
    )
    .unwrap_or_else(|e| panic!("sse timings: {e}"));
    let tu = sse_timings.usage.unwrap_or_else(|| panic!("timings usage"));
    assert_eq!(tu.input_tokens, 80);
    assert_eq!(tu.cached_input_tokens, 64);
    assert_eq!(tu.output_tokens, 8);
}

#[tokio::test]
async fn adr_0014_platforms_family_normalization_quota_window_and_spillover_guard() {
    use srx_llm::{
        BillingClass, PoolSyncSink, PoolSyncUpdate, QuotaWindowKind, RateLimitHeaders,
        ZdrAssurance, has_dynamic_aggregator_suffix, parse_quota_window_ms,
    };
    use std::sync::Mutex;
    use std::sync::atomic::AtomicI64;

    // 1) Catalog profiles and family normalization across <org>/<model>[:<provider>].
    let catalog = StaticModelCatalog::new();
    assert_eq!(
        catalog.family_for_model("deepseek-ai/DeepSeek-V3:together"),
        Some("deepseek")
    );
    assert_eq!(
        catalog.family_for_model("zai-org/GLM-5:fastest"),
        Some("glm")
    );
    assert_eq!(catalog.family_for_model("moonshotai/Kimi-K2"), Some("kimi"));
    assert_eq!(
        catalog.family_for_model("minimax/MiniMax-M2"),
        Some("minimax")
    );
    assert_eq!(
        catalog.family_for_model("opencode-go/qwen3-coder"),
        Some("qwen")
    );
    assert!(has_dynamic_aggregator_suffix("zai-org/GLM-5:fastest"));
    assert!(has_dynamic_aggregator_suffix(
        "deepseek-ai/DeepSeek-V3:CHEAPEST"
    ));
    assert!(has_dynamic_aggregator_suffix("meta-llama/Llama-3:auto"));
    assert!(!has_dynamic_aggregator_suffix(
        "deepseek-ai/DeepSeek-V3:together"
    ));

    let hf = catalog
        .provider_profile("huggingface")
        .unwrap_or_else(|| panic!("hf profile"));
    assert!(hf.is_aggregator);
    assert_eq!(hf.default_zdr, ZdrAssurance::SelfReportedAggregator);
    let go = catalog
        .provider_profile("opencode-go")
        .unwrap_or_else(|| panic!("go profile"));
    assert_eq!(go.default_billing, BillingClass::QuotaPack);
    assert_eq!(go.default_zdr, ZdrAssurance::Unverified);

    // 2) Rolling quota window headers parse durations up to 31 days.
    assert_eq!(parse_quota_window_ms("5h"), Some(5 * 3_600_000));
    assert_eq!(parse_quota_window_ms("7d"), Some(7 * 86_400_000));
    assert_eq!(parse_quota_window_ms("40d"), Some(31 * 86_400_000));
    let hdrs = RateLimitHeaders::from_http_lines(
        [
            "X-Srx-Quota-Reset-Ms: 18000000",
            "X-Srx-Limit-Kind: rolling_5h",
        ],
        0,
    );
    assert_eq!(hdrs.quota_reset_ms, Some(18_000_000));
    assert_eq!(hdrs.limit_kind, Some(QuotaWindowKind::Rolling5h));

    // 3) QuotaDepleted preserves status='cooldown', reason_code='quota_5h', consecutive_faults=0, and auto-recovers.
    struct CaptureSink(Arc<Mutex<Vec<PoolSyncUpdate>>>);
    impl PoolSyncSink for CaptureSink {
        fn sync_account(&self, row: PoolSyncUpdate) {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).push(row);
        }
    }
    struct NoopRefresher;
    #[async_trait]
    impl TokenRefresher for NoopRefresher {
        async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
            Ok(())
        }
    }
    let clock = Arc::new(AtomicI64::new(1_000_000_000));
    let clock_clone = Arc::clone(&clock);
    let pool = Arc::new(StickyCredentialPool::with_clock(
        Arc::new(NoopRefresher),
        Arc::new(move || clock_clone.load(Ordering::SeqCst)),
    ));
    let updates = Arc::new(Mutex::new(Vec::new()));
    pool.set_sync_sink(Arc::new(CaptureSink(Arc::clone(&updates))));
    let go_acct = AccountHandle("go-acct-1".to_owned());
    let payg_acct = AccountHandle("zen-acct-1".to_owned());
    let local_acct = AccountHandle("local-acct-1".to_owned());
    pool.add_account("opencode-go", go_acct.clone(), 1).await;
    pool.add_account("opencode-zen", payg_acct.clone(), 1).await;
    pool.add_account("ollama", local_acct.clone(), 1).await;

    let five_hours_ms = 5 * 3_600_000u64;
    let state = pool
        .report_quota_window_exhausted(&go_acct, QuotaWindowKind::Rolling5h, five_hours_ms)
        .await;
    assert!(matches!(
        state,
        QuarantineState::QuotaDepleted {
            window: QuotaWindowKind::Rolling5h,
            ..
        }
    ));
    let last = updates
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .last()
        .cloned()
        .unwrap_or_else(|| panic!("expected sync update"));
    assert_eq!(last.status_wire(), "cooldown");
    assert_eq!(last.reason_code.as_deref(), Some("quota_5h"));
    assert_eq!(last.consecutive_faults, 0);
    assert!(
        pool.select(
            "opencode-go",
            RotationStrategy::StickyCache,
            BlobDigest(srx_proto::ContentDigest([1u8; 32])),
        )
        .await
        .is_err()
    );

    // Advance past 5h window and confirm automatic recovery.
    clock.store(
        1_000_000_000 + (five_hours_ms as i64) * 1_000_000,
        Ordering::SeqCst,
    );
    let recovered = pool
        .select(
            "opencode-go",
            RotationStrategy::StickyCache,
            BlobDigest(srx_proto::ContentDigest([1u8; 32])),
        )
        .await
        .unwrap_or_else(|e| panic!("expected recovery: {e}"));
    assert_eq!(recovered.handle(), &go_acct);
    drop(recovered);

    // 4) LlmRouter blocks silent QuotaPack -> MeteredPayg spillover by default and blocks :fastest.
    struct ScriptedTransport {
        seen_models: Arc<Mutex<Vec<String>>>,
        fail_go_until_ns: i64,
    }
    #[async_trait]
    impl LlmTransport for ScriptedTransport {
        async fn complete(
            &self,
            _account: &AccountHandle,
            req: LlmRequest,
        ) -> Result<(String, LlmUsage), LlmError> {
            self.seen_models
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(req.model_id.clone());
            if req.model_id == "opencode-go/qwen3-coder" {
                return Err(LlmError::QuotaWindowExhausted {
                    window: QuotaWindowKind::Rolling5h,
                    reset_at_ns: self.fail_go_until_ns,
                });
            }
            Ok((
                "ok".to_owned(),
                LlmUsage {
                    input_tokens: 10,
                    cached_input_tokens: 0,
                    cache_creation_input_tokens: 0,
                    output_tokens: 5,
                    cache_miss_reason: None,
                    estimated_usd_micros: 0,
                },
            ))
        }
        async fn stream(
            &self,
            _account: &AccountHandle,
            _req: LlmRequest,
            _cancel: CancelToken,
        ) -> Result<mpsc::Receiver<Result<StreamChunk, LlmError>>, LlmError> {
            Err(LlmError::TransportFailed {
                detail: "unused".to_owned(),
            })
        }
        async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
            Ok(())
        }
    }

    let seen_default = Arc::new(Mutex::new(Vec::new()));
    let ladder_spill = FallbackLadder::default_ladder().with_candidates(
        ModelIntent::Standard,
        vec![
            RouteCandidate::new("huggingface", "zai-org/GLM-5:fastest", "glm", false),
            RouteCandidate::new("opencode-go", "opencode-go/qwen3-coder", "qwen", false)
                .with_billing_class(BillingClass::QuotaPack),
            RouteCandidate::new(
                "opencode-zen",
                "opencode-zen/claude-sonnet-4",
                "claude",
                false,
            )
            .with_billing_class(BillingClass::MeteredPayg),
            RouteCandidate::new("ollama", "qwen2.5-coder:7b", "qwen", true)
                .with_billing_class(BillingClass::LocalFree),
        ],
    );
    let clock_router = Arc::new(AtomicI64::new(10_000_000_000));
    let cr_clone = Arc::clone(&clock_router);
    let transport_default = Arc::new(ScriptedTransport {
        seen_models: Arc::clone(&seen_default),
        fail_go_until_ns: 10_000_000_000 + (five_hours_ms as i64) * 1_000_000,
    });
    let router_no_spill = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        Arc::clone(&pool) as Arc<dyn CredentialPool>,
        transport_default.clone() as Arc<dyn LlmTransport>,
        Arc::new(QuotaTracker::default()),
        ladder_spill.clone(),
        EgressTier::InternetRelay,
    )
    .with_clock(Arc::new(move || cr_clone.load(Ordering::SeqCst)))
    .with_local_transport(transport_default as Arc<dyn LlmTransport>);

    let out = router_no_spill
        .route_complete(
            make_req(
                99,
                1,
                7,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("expected local fallback: {e}"));
    assert_eq!(out.provider, "ollama");
    let seen = seen_default
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert_eq!(
        seen,
        vec![
            "opencode-go/qwen3-coder".to_owned(),
            "qwen2.5-coder:7b".to_owned()
        ]
    );

    // Explicit opt-in allows dynamic suffix and paid spillover.
    let pool_opt_in = Arc::new(StickyCredentialPool::with_clock(
        Arc::new(NoopRefresher),
        Arc::new(|| 10_000_000_000),
    ));
    pool_opt_in
        .add_account("opencode-go", go_acct.clone(), 1)
        .await;
    pool_opt_in
        .add_account("opencode-zen", payg_acct.clone(), 1)
        .await;
    pool_opt_in
        .add_account("ollama", local_acct.clone(), 1)
        .await;
    let seen_paid = Arc::new(Mutex::new(Vec::new()));
    let transport_paid = Arc::new(ScriptedTransport {
        seen_models: Arc::clone(&seen_paid),
        fail_go_until_ns: 10_000_000_000 + (five_hours_ms as i64) * 1_000_000,
    });
    let ladder_paid = FallbackLadder::default_ladder().with_candidates(
        ModelIntent::Standard,
        vec![
            RouteCandidate::new("opencode-go", "opencode-go/qwen3-coder", "qwen", false)
                .with_billing_class(BillingClass::QuotaPack),
            RouteCandidate::new(
                "opencode-zen",
                "opencode-zen/claude-sonnet-4",
                "claude",
                false,
            )
            .with_billing_class(BillingClass::MeteredPayg),
        ],
    );
    let router_paid = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool_opt_in as Arc<dyn CredentialPool>,
        transport_paid as Arc<dyn LlmTransport>,
        Arc::new(QuotaTracker::default()),
        ladder_paid,
        EgressTier::InternetRelay,
    )
    .with_clock(Arc::new(|| 10_000_000_000))
    .with_allow_paid_spillover(true);

    let out_paid = router_paid
        .route_complete(
            make_req(
                99,
                2,
                8,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("expected paid spillover when opted in: {e}"));
    assert_eq!(out_paid.provider, "opencode-zen");
}

#[tokio::test]
async fn phase1_responses_api_custom_path_headers_and_rolling_429_mapping() {
    use srx_llm::{
        QuotaWindowKind, WireProtocol, build_provider_request_body, parse_non_stream_response,
        parse_sse_event,
    };
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. OpenAI Responses API request body, non-stream parse, and SSE events.
    let mut req = make_req(
        5,
        0x1a,
        0xcc,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req.model_id = "gpt-5".to_owned();
    req.messages_json = serde_json::json!([
        { "role": "system", "content": "Be concise." },
        { "role": "user", "content": "Ping" }
    ])
    .to_string();
    let body_str = build_provider_request_body(WireProtocol::OpenAiResponses, &req, true)
        .unwrap_or_else(|e| panic!("responses body: {e}"));
    let body_val: serde_json::Value =
        serde_json::from_str(&body_str).unwrap_or_else(|e| panic!("parse: {e}"));
    assert_eq!(body_val["instructions"], "Be concise.");
    assert_eq!(body_val["max_output_tokens"], 128);
    assert_eq!(body_val["prompt_cache_key"], "cc".repeat(32));
    assert_eq!(body_val["input"][0]["role"], "user");

    let mut no_cache = req.clone();
    no_cache.cache_retention = CacheRetention::None;
    let nc_val: serde_json::Value = serde_json::from_str(
        &build_provider_request_body(WireProtocol::OpenAiResponses, &no_cache, false)
            .unwrap_or_else(|e| panic!("responses none: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse nc: {e}"));
    assert!(nc_val.get("prompt_cache_key").is_none());

    let (ns_text, ns_usage) = parse_non_stream_response(
        WireProtocol::OpenAiResponses,
        r#"{"output":[{"content":[{"type":"output_text","text":"Pong"}]}],"usage":{"input_tokens":12,"output_tokens":3,"input_tokens_details":{"cached_tokens":8}}}"#,
    )
    .unwrap_or_else(|e| panic!("responses ns: {e}"));
    assert_eq!(ns_text, "Pong");
    let u = ns_usage.unwrap_or_else(|| panic!("expected usage"));
    assert_eq!(u.input_tokens, 12);
    assert_eq!(u.output_tokens, 3);
    assert_eq!(u.cached_input_tokens, 8);

    let d1 = parse_sse_event(
        WireProtocol::OpenAiResponses,
        Some("response.output_text.delta"),
        r#"{"type":"response.output_text.delta","delta":"He"}"#,
    )
    .unwrap_or_else(|e| panic!("delta1: {e}"));
    assert_eq!(d1.text_delta, "He");
    assert!(!d1.done);

    let d2 = parse_sse_event(
        WireProtocol::OpenAiResponses,
        Some("response.completed"),
        r#"{"type":"response.completed","response":{"usage":{"input_tokens":20,"output_tokens":5,"input_tokens_details":{"cached_tokens":10}}}}"#,
    )
    .unwrap_or_else(|e| panic!("delta2: {e}"));
    assert!(d2.done);
    assert_eq!(d2.usage.as_ref().map(|x| x.cached_input_tokens), Some(10));
    assert!(
        parse_sse_event(
            WireProtocol::OpenAiResponses,
            Some("response.failed"),
            r#"{"type":"response.failed"}"#,
        )
        .is_err()
    );

    // 2. Proxy HyperLocalClient honors custom upstream_path, rejects traversal,
    // sends honest User-Agent + 32-hex X-Request-Id, and maps rolling 429 headers.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"))
        .port();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_bg = Arc::clone(&seen);
    let srv = tokio::spawn(async move {
        let ok_body = r#"{"output_text":"ok","usage":{"input_tokens":5,"output_tokens":2,"input_tokens_details":{}}}"#;
        let ok_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ok_body}",
            ok_body.len()
        );
        let responses = [
            ok_resp.as_str(),
            "HTTP/1.1 429 Too Many Requests\r\nX-Srx-Limit-Kind: rolling_5h\r\nX-Srx-Quota-Reset-Ms: 18000000\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 429 Too Many Requests\r\nX-Srx-Limit-Kind: rolling_7d\r\nX-Srx-Quota-Reset-Ms: 604800000\r\nContent-Length: 0\r\n\r\n",
        ];
        for resp in responses {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                seen_bg
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                let _ = s.write_all(resp.as_bytes()).await;
            }
        }
    });

    let client = HyperLocalClient::new(
        format!("http://127.0.0.1:{port}"),
        EngineKind::Proxy,
        None,
        None,
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"));
    let acct = AccountHandle("zen".to_owned());

    let mut bad_path_req = req.clone();
    bad_path_req.declassification_receipt_b64 = Some("cmVjZWlwdA==".to_owned());
    bad_path_req.upstream_host = Some("opencode.ai".to_owned());
    bad_path_req.upstream_path = Some("/zen/../evil".to_owned());
    assert!(client.complete(&acct, bad_path_req).await.is_err());

    let mut zen_req = req.clone();
    zen_req.declassification_receipt_b64 = Some("cmVjZWlwdA==".to_owned());
    zen_req.upstream_host = Some("opencode.ai".to_owned());
    zen_req.upstream_path = Some("/zen/v1/responses".to_owned());
    let (txt, _) = client
        .complete(&acct, zen_req.clone())
        .await
        .unwrap_or_else(|e| panic!("zen complete: {e}"));
    assert_eq!(txt, "ok");

    let err_complete = client.complete(&acct, zen_req.clone()).await;
    assert!(matches!(
        err_complete,
        Err(LlmError::QuotaWindowExhausted {
            window: QuotaWindowKind::Rolling5h,
            ..
        })
    ));

    let err_stream = client.stream(&acct, zen_req, CancelToken::new()).await;
    assert!(matches!(
        err_stream,
        Err(LlmError::QuotaWindowExhausted {
            window: QuotaWindowKind::Rolling7d,
            ..
        })
    ));

    let _ = srv.await;
    let reqs = seen.lock().unwrap_or_else(|e| e.into_inner());
    let first = reqs[0].to_ascii_lowercase();
    assert!(first.starts_with("post /zen/v1/responses "));
    assert!(first.contains("user-agent: sharbh-srx/"));
    assert!(first.contains(&format!("x-request-id: {}", "1a".repeat(16))));
}

#[test]
fn phase2_cas_sibling_provenance_preserves_sidecar_and_rejects_tamper() {
    use sha2::{Digest, Sha256};
    use srx_llm::{HubTrustTier, WeightCasStore, WeightProvenance, verify_model};
    use srx_proto::{CANONICAL_CHAT_TEMPLATE_OVERRIDE, HUB_PROVENANCE_SCHEMA_VERSION};

    let tmp = std::env::temp_dir().join(format!("srx-llm-prov-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let weights_dir = tmp.join("weights");
    let src_dir = tmp.join("src");
    std::fs::create_dir_all(&src_dir).unwrap_or_else(|e| panic!("mkdir src: {e}"));

    let gguf_bytes = b"GGUF\x03\x00\x00\x00demo-model-payload-for-provenance";
    let src_file = src_dir.join("demo.gguf");
    std::fs::write(&src_file, gguf_bytes).unwrap_or_else(|e| panic!("write gguf: {e}"));
    let sha_hex: String = Sha256::digest(gguf_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let store = WeightCasStore::new(weights_dir.clone(), 1);
    // Legacy import without provenance.json returns Ok(None).
    let legacy_imp = store
        .import(&src_file)
        .unwrap_or_else(|e| panic!("legacy import: {e}"));
    assert_eq!(legacy_imp.sha256, sha_hex);
    assert!(
        store
            .read_provenance(&sha_hex)
            .unwrap_or_else(|e| panic!("read none: {e}"))
            .is_none()
    );

    // SignedManifest provenance preserves sidecar.json and writes 0400 provenance.json.
    let signed_prov = WeightProvenance {
        schema_version: HUB_PROVENANCE_SCHEMA_VERSION,
        weight_sha256: sha_hex.clone(),
        manifest_sha256: Some("a".repeat(64)),
        dsse_key_id: Some("weights-1".to_owned()),
        mirror_origin: "https://hub.sharbh.dev/weights/demo.gguf".to_owned(),
        commit_oid: Some("b".repeat(40)),
        license_spdx: "Apache-2.0".to_owned(),
        trust_rank: HubTrustTier::SignedManifest,
        ingested_utc_secs: 1_800_000_000,
        chat_template_override: CANONICAL_CHAT_TEMPLATE_OVERRIDE.to_owned(),
    };
    let imp = store
        .import_with_provenance(&src_file, &signed_prov)
        .unwrap_or_else(|e| panic!("signed import: {e}"));
    assert_eq!(imp.sha256, sha_hex);
    let sidecar = verify_model(&store.model_path(&sha_hex))
        .unwrap_or_else(|e| panic!("sidecar unchanged: {e}"));
    assert_eq!(sidecar.sha256, sha_hex);
    let loaded = store
        .read_provenance(&sha_hex)
        .unwrap_or_else(|e| panic!("read signed: {e}"))
        .unwrap_or_else(|| panic!("expected Some(provenance)"));
    assert_eq!(loaded, signed_prov);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(store.provenance_path(&sha_hex))
            .unwrap_or_else(|e| panic!("stat prov: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o400);
    }

    // UserPinned provenance round-trips cleanly.
    let pinned_prov = WeightProvenance {
        schema_version: HUB_PROVENANCE_SCHEMA_VERSION,
        weight_sha256: sha_hex.clone(),
        manifest_sha256: None,
        dsse_key_id: None,
        mirror_origin: "https://huggingface.co/org/repo/resolve/bbbb/model.gguf".to_owned(),
        commit_oid: Some("c".repeat(40)),
        license_spdx: "CC-BY-4.0".to_owned(),
        trust_rank: HubTrustTier::UserPinned,
        ingested_utc_secs: 1_800_000_100,
        chat_template_override: CANONICAL_CHAT_TEMPLATE_OVERRIDE.to_owned(),
    };
    store
        .import_with_provenance(&src_file, &pinned_prov)
        .unwrap_or_else(|e| panic!("pinned import: {e}"));
    assert_eq!(
        store
            .read_provenance(&sha_hex)
            .unwrap_or_else(|e| panic!("read pinned: {e}")),
        Some(pinned_prov.clone())
    );

    // Reject Blocked trust tier, missing commit_oid on UserPinned, and digest mismatch.
    let mut blocked = pinned_prov.clone();
    blocked.trust_rank = HubTrustTier::Blocked;
    assert!(store.import_with_provenance(&src_file, &blocked).is_err());

    let mut no_commit = pinned_prov.clone();
    no_commit.commit_oid = None;
    assert!(store.import_with_provenance(&src_file, &no_commit).is_err());

    let mut bad_sha = pinned_prov;
    bad_sha.weight_sha256 = "d".repeat(64);
    assert!(store.import_with_provenance(&src_file, &bad_sha).is_err());

    // Reject symlinked provenance.json.
    #[cfg(unix)]
    {
        let prov_path = store.provenance_path(&sha_hex);
        std::fs::remove_file(&prov_path).unwrap_or_else(|e| panic!("rm prov: {e}"));
        let target = src_dir.join("evil.json");
        std::fs::write(&target, b"{}").unwrap_or_else(|e| panic!("write evil: {e}"));
        std::os::unix::fs::symlink(&target, &prov_path).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(srx_llm::read_weight_provenance(&store.model_path(&sha_hex)).is_err());
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn phase3_gateway_headers_amber_backpressure_pack_bulk_guard_and_canary_probe() {
    use sha2::{Digest, Sha256};
    use srx_llm::{
        AmberBackpressureController, BillingClass, CanaryProbeSpec, ModelIntent,
        check_pack_bulk_admission, evaluate_canary_response, parse_gateway_headers_from_map,
        parse_gateway_response_headers,
    };
    use srx_proto::{CanaryProbeVerdict, QuotaBackpressureState, QuotaWindowKind, ZdrAssurance};

    let headers = vec![
        ("X-Srx-Upstream-Provider".to_owned(), "together".to_owned()),
        ("X-Srx-Sticky-Hit".to_owned(), "true".to_owned()),
        (
            "X-Srx-Zdr-Assurance".to_owned(),
            "contractual_dpa_pinned".to_owned(),
        ),
        ("X-Srx-Cost-Micros".to_owned(), "1850".to_owned()),
        (
            "X-Srx-Quota-Remaining-Micros".to_owned(),
            "250000".to_owned(),
        ),
        ("X-Srx-Quota-Reset-At".to_owned(), "1800005000".to_owned()),
        ("X-Srx-Quota-State".to_owned(), "amber".to_owned()),
        ("X-Srx-Limit-Kind".to_owned(), "rolling_5h".to_owned()),
        (
            "X-Srx-Route-Attestation".to_owned(),
            "eyJ0ZXN0IjoxfQ==".to_owned(),
        ),
    ];
    let meta = parse_gateway_response_headers(&headers);
    assert_eq!(meta.upstream_provider.as_deref(), Some("together"));
    assert_eq!(meta.sticky_hit, Some(true));
    assert_eq!(meta.zdr_assurance, Some(ZdrAssurance::ContractualDpaPinned));
    assert_eq!(meta.cost_micros, Some(1850));
    assert_eq!(meta.quota_remaining_micros, Some(250_000));
    assert_eq!(meta.quota_reset_at_secs, Some(1_800_005_000));
    assert_eq!(meta.quota_state, Some(QuotaBackpressureState::Amber));
    assert_eq!(meta.limit_kind, Some(QuotaWindowKind::Rolling5h));
    assert_eq!(
        meta.route_attestation_raw.as_deref(),
        Some("eyJ0ZXN0IjoxfQ==")
    );

    // BiDi / oversized values rejected safely.
    let bad = vec![
        (
            "x-srx-upstream-provider".to_owned(),
            "together\u{202E}evil".to_owned(),
        ),
        ("x-srx-route-attestation".to_owned(), "A".repeat(9000)),
    ];
    let bad_meta = parse_gateway_response_headers(&bad);
    assert!(bad_meta.upstream_provider.is_none());
    assert!(bad_meta.route_attestation_raw.is_none());

    // HeaderMap wrapper round-trip.
    let mut hmap = hyper::HeaderMap::new();
    hmap.insert(
        "x-srx-quota-state",
        hyper::header::HeaderValue::from_static("amber"),
    );
    assert_eq!(
        parse_gateway_headers_from_map(&hmap).quota_state,
        Some(QuotaBackpressureState::Amber)
    );

    // Amber backpressure throttles fan-out to <= 2 and shifts Quick/EditPredict locally.
    let bp = AmberBackpressureController::new();
    assert_eq!(bp.effective_fanout_slots("gateway", 8), 8);
    assert!(!bp.should_route_intent_locally("gateway", ModelIntent::Quick));
    bp.record_state("gateway", QuotaBackpressureState::Amber);
    assert_eq!(bp.effective_fanout_slots("gateway", 8), 2);
    assert!(bp.should_route_intent_locally("gateway", ModelIntent::Quick));
    assert!(bp.should_route_intent_locally("gateway", ModelIntent::EditPredict));
    assert!(!bp.should_route_intent_locally("gateway", ModelIntent::Standard));
    bp.record_state("gateway", QuotaBackpressureState::Red);
    assert_eq!(bp.effective_fanout_slots("gateway", 8), 0);

    // Pack bulk wave denied (403); MeteredPayg and non-bulk Pack allowed.
    assert!(check_pack_bulk_admission(BillingClass::MeteredPayg, true).is_ok());
    assert!(check_pack_bulk_admission(BillingClass::QuotaPack, false).is_ok());
    assert!(matches!(
        check_pack_bulk_admission(BillingClass::QuotaPack, true),
        Err(LlmError::PermissionDenied { status: 403 })
    ));

    // Canary probe evaluator.
    let canonical = r#"{"ok":true,"v":1}"#;
    let expected_sha: String = Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let spec = CanaryProbeSpec {
        probe_id: "json-v1".to_owned(),
        upstream_provider: "gateway".to_owned(),
        model_id: "gateway/qwen3-coder".to_owned(),
        required_json_keys: vec!["ok".to_owned(), "v".to_owned()],
        expected_canonical_sha256: expected_sha,
    };
    assert_eq!(
        evaluate_canary_response(&spec, canonical, 10).verdict,
        CanaryProbeVerdict::Healthy
    );
    assert_eq!(
        evaluate_canary_response(&spec, r#"{"ok":true,"v":2}"#, 11).verdict,
        CanaryProbeVerdict::QuantizationDegraded
    );
    assert_eq!(
        evaluate_canary_response(&spec, "not-json", 12).verdict,
        CanaryProbeVerdict::FormatCorrupted
    );
}

#[test]
fn wave4t_gemini_and_bedrock_system_hoist_cache_points_and_usage() {
    use srx_llm::sse::{
        WireProtocol, build_provider_request_body_ext, parse_non_stream_response, parse_sse_event,
    };
    use srx_llm::{LlmRequestExtras, estimate_cost_micros_for_provider};

    let msgs = serde_json::json!([
        { "role": "system", "content": "Follow Sharbh rules." },
        { "role": "user", "content": "First question" },
        { "role": "assistant", "content": "First answer" },
        { "role": "user", "content": "Follow-up" },
    ])
    .to_string();
    let tools = serde_json::json!([{ "name": "read_file" }]).to_string();
    let extras = LlmRequestExtras {
        tools_json: Some(tools),
        ..LlmRequestExtras::default()
    };
    let mut req = make_req(
        42,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req.messages_json = msgs;

    // Gemini hoists system prompt into systemInstruction and keeps only user/model in contents.
    let g_body: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(WireProtocol::GoogleGemini, &req, &extras, true)
            .unwrap_or_else(|e| panic!("gemini body: {e}")),
    )
    .unwrap_or_else(|e| panic!("gemini json: {e}"));
    assert_eq!(
        g_body["systemInstruction"]["parts"][0]["text"],
        "Follow Sharbh rules."
    );
    assert_eq!(g_body["contents"].as_array().map(Vec::len), Some(3));
    assert_eq!(g_body["contents"][1]["role"], "model");

    // Gemini SSE finishReason sets done: true and extracts cachedContentTokenCount.
    let g_delta = parse_sse_event(
        WireProtocol::GoogleGemini,
        None,
        r#"{"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":120,"cachedContentTokenCount":80,"candidatesTokenCount":5}}"#,
    )
    .unwrap_or_else(|e| panic!("gemini sse: {e}"));
    assert!(g_delta.done);
    let gu = g_delta
        .usage
        .unwrap_or_else(|| panic!("expected gemini usage"));
    assert_eq!(gu.input_tokens, 120);
    assert_eq!(gu.cached_input_tokens, 80);
    assert_eq!(gu.output_tokens, 5);

    // Bedrock hoists system and adds cachePoint on system, toolConfig.tools, and messages[len-2].
    let b_body: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(WireProtocol::AwsBedrockConverse, &req, &extras, true)
            .unwrap_or_else(|e| panic!("bedrock body: {e}")),
    )
    .unwrap_or_else(|e| panic!("bedrock json: {e}"));
    assert_eq!(b_body["system"][0]["text"], "Follow Sharbh rules.");
    assert_eq!(b_body["system"][1]["cachePoint"]["type"], "default");
    assert_eq!(
        b_body["toolConfig"]["tools"][1]["cachePoint"]["type"],
        "default"
    );
    assert_eq!(b_body["messages"].as_array().map(Vec::len), Some(3));
    assert_eq!(
        b_body["messages"][1]["content"][1]["cachePoint"]["type"],
        "default"
    );

    // CacheRetention::None omits all cachePoint entries.
    req.cache_retention = CacheRetention::None;
    let b_none =
        build_provider_request_body_ext(WireProtocol::AwsBedrockConverse, &req, &extras, false)
            .unwrap_or_else(|e| panic!("bedrock none body: {e}"));
    assert!(!b_none.contains("cachePoint"));

    // Bedrock SSE metadata.usage and non-stream usage parse cacheRead/cacheWrite tokens.
    let b_delta = parse_sse_event(
        WireProtocol::AwsBedrockConverse,
        None,
        r#"{"metadata":{"usage":{"inputTokens":200,"cacheReadInputTokens":800,"cacheWriteInputTokens":100,"outputTokens":40}}}"#,
    )
    .unwrap_or_else(|e| panic!("bedrock sse: {e}"));
    let bu = b_delta
        .usage
        .unwrap_or_else(|| panic!("expected bedrock sse usage"));
    assert_eq!(bu.input_tokens, 200);
    assert_eq!(bu.cached_input_tokens, 800);
    assert_eq!(bu.cache_creation_input_tokens, 100);
    assert_eq!(bu.output_tokens, 40);

    let (b_text, b_ns_usage) = parse_non_stream_response(
        WireProtocol::AwsBedrockConverse,
        r#"{"output":{"message":{"content":[{"text":"done"}]}},"usage":{"inputTokens":150,"cacheReadInputTokens":50,"cacheWriteInputTokens":25,"outputTokens":10}}"#,
    )
    .unwrap_or_else(|e| panic!("bedrock non-stream: {e}"));
    assert_eq!(b_text, "done");
    let bnu = b_ns_usage.unwrap_or_else(|| panic!("expected bedrock non-stream usage"));
    assert_eq!(bnu.input_tokens, 150);
    assert_eq!(bnu.cached_input_tokens, 50);
    assert_eq!(bnu.cache_creation_input_tokens, 25);
    assert_eq!(bnu.output_tokens, 10);

    // Bedrock exclusive input_tokens cost semantics match Anthropic (even when cached + write <= input).
    let catalog = StaticModelCatalog::new();
    let anth = estimate_cost_micros_for_provider(
        &catalog,
        "anthropic",
        "claude-sonnet-4",
        1_000,
        500,
        200,
        100,
    );
    let br1 = estimate_cost_micros_for_provider(
        &catalog,
        "amazon-bedrock",
        "claude-sonnet-4",
        1_000,
        500,
        200,
        100,
    );
    let br2 = estimate_cost_micros_for_provider(
        &catalog,
        "bedrock",
        "claude-sonnet-4",
        1_000,
        500,
        200,
        100,
    );
    assert_eq!(br1, anth);
    assert_eq!(br2, anth);
}

struct MockTransport {
    provider: &'static str,
}

#[async_trait::async_trait]
impl LlmTransport for MockTransport {
    async fn complete(
        &self,
        _account: &AccountHandle,
        _req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError> {
        Ok((
            format!("from-{}", self.provider),
            LlmUsage {
                input_tokens: 10,
                cached_input_tokens: 0,
                cache_creation_input_tokens: 0,
                output_tokens: 5,
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            },
        ))
    }

    async fn stream(
        &self,
        _account: &AccountHandle,
        _req: LlmRequest,
        _cancel: CancelToken,
    ) -> Result<tokio::sync::mpsc::Receiver<Result<StreamChunk, LlmError>>, LlmError> {
        Err(LlmError::TransportFailed {
            detail: "unused".to_owned(),
        })
    }

    async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
        Ok(())
    }
}

#[tokio::test]
async fn hyper_client_captures_gateway_headers_cost_sticky_miss_and_updates_backpressure() {
    use srx_llm::QuotaWindowKind;
    use srx_proto::QuotaBackpressureState;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock gateway: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));
    let seen_req1 = Arc::new(std::sync::Mutex::new(String::new()));
    let seen_req1_bg = Arc::clone(&seen_req1);
    let server = tokio::spawn(async move {
        // Response 1: 200 OK with amber state, sticky_hit=false, and cost_micros=4321.
        let Ok((mut s1, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        let n1 = s1.read(&mut buf).await.unwrap_or(0);
        if let Ok(mut g) = seen_req1_bg.lock() {
            *g = String::from_utf8_lossy(&buf[..n1]).to_ascii_lowercase();
        }
        let b1 = r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":20,"completion_tokens":10}}"#;
        let r1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nx-srx-upstream-provider: secondary\r\nx-srx-sticky-hit: false\r\nx-srx-zdr-assurance: contractual_dpa_pinned\r\nx-srx-cost-micros: 4321\r\nx-srx-quota-state: amber\r\nx-srx-limit-kind: rolling_5h\r\nx-srx-route-attestation: stub_att\r\nConnection: close\r\n\r\n{b1}",
            b1.len()
        );
        let _ = s1.write_all(r1.as_bytes()).await;

        // Response 2: 429 with red state and rolling_5h window.
        let Ok((mut s2, _)) = listener.accept().await else {
            return;
        };
        let _ = s2.read(&mut buf).await;
        let b2 = r#"{"error":{"message":"rolling quota exhausted"}}"#;
        let r2 = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nx-srx-quota-state: red\r\nx-srx-limit-kind: rolling_5h\r\nretry-after: 120\r\nConnection: close\r\n\r\n{b2}",
            b2.len()
        );
        let _ = s2.write_all(r2.as_bytes()).await;
    });

    let bp = Arc::new(srx_llm::AmberBackpressureController::new());
    let client = HyperLocalClient::new(
        format!("http://{addr}"),
        EngineKind::Proxy,
        None,
        None,
        Some("srx_gw_test_tok".to_owned()),
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"))
    .with_backpressure(Arc::clone(&bp), "gateway");

    let mut req = make_req(
        7,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req.upstream_host = Some("api.sharbh.dev".to_owned());
    req.declassification_receipt_b64 = Some("cmVjZWlwdA==".to_owned());
    let acct = AccountHandle("acct-gw".to_owned());

    let (text, usage) = client
        .complete(&acct, req.clone())
        .await
        .unwrap_or_else(|e| panic!("call 1: {e}"));
    assert_eq!(text, "ok");
    assert_eq!(usage.estimated_usd_micros, 4321);
    assert_eq!(
        usage.cache_miss_reason,
        Some(CacheMissReason::UpstreamHostChanged)
    );
    let meta = client
        .last_gateway_meta()
        .unwrap_or_else(|| panic!("expected gateway meta"));
    assert_eq!(meta.upstream_provider.as_deref(), Some("secondary"));
    assert_eq!(meta.sticky_hit, Some(false));
    assert_eq!(meta.cost_micros, Some(4321));
    assert_eq!(meta.quota_state, Some(QuotaBackpressureState::Amber));
    assert_eq!(meta.limit_kind, Some(QuotaWindowKind::Rolling5h));
    assert_eq!(meta.route_attestation_raw.as_deref(), Some("stub_att"));
    assert_eq!(bp.state_of("gateway"), QuotaBackpressureState::Amber);
    assert_eq!(bp.effective_fanout_slots("gateway", 8), 2);

    let err = match client.complete(&acct, req).await {
        Err(e) => e,
        Ok(_) => panic!("expected 429 QuotaWindowExhausted"),
    };
    assert!(matches!(
        err,
        LlmError::QuotaWindowExhausted {
            window: QuotaWindowKind::Rolling5h,
            ..
        }
    ));
    assert_eq!(bp.state_of("gateway"), QuotaBackpressureState::Red);
    let _ = server.await;
    let raw1 = seen_req1.lock().map(|g| g.clone()).unwrap_or_default();
    let req_id_hdr = raw1
        .lines()
        .find_map(|l| l.strip_prefix("x-request-id:"))
        .map(str::trim)
        .unwrap_or("");
    let idem_hdr = raw1
        .lines()
        .find_map(|l| l.strip_prefix("idempotency-key:"))
        .map(str::trim)
        .unwrap_or("");
    assert_eq!(req_id_hdr.len(), 32, "expected 32-hex x-request-id: {raw1}");
    assert_eq!(
        idem_hdr, req_id_hdr,
        "expected matching idempotency-key: {raw1}"
    );
}

#[tokio::test]
async fn router_offloads_quick_and_edit_predict_to_local_under_gateway_amber_backpressure() {
    use srx_proto::QuotaBackpressureState;

    let bp = Arc::new(srx_llm::AmberBackpressureController::new());
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = Arc::new(StickyCredentialPool::new(refresher));
    pool.add_account("gateway", AccountHandle("gw-1".to_owned()), 1)
        .await;
    pool.add_account("ollama", AccountHandle("local-1".to_owned()), 1)
        .await;
    let quota = Arc::new(QuotaTracker::default());
    let ladder = FallbackLadder::default_ladder()
        .with_candidates(
            ModelIntent::Quick,
            vec![
                RouteCandidate::new("gateway", "m-gw", "gw", false),
                RouteCandidate::new("ollama", "qwen2.5-coder:7b", "qwen", true),
            ],
        )
        .with_candidates(
            ModelIntent::Standard,
            vec![
                RouteCandidate::new("gateway", "m-gw", "gw", false),
                RouteCandidate::new("ollama", "qwen2.5-coder:7b", "qwen", true),
            ],
        );
    let router = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool,
        Arc::new(MockTransport { provider: "cloud" }),
        quota,
        ladder,
        EgressTier::InternetRelay,
    )
    .with_local_transport(Arc::new(MockTransport { provider: "local" }))
    .with_backpressure(Arc::clone(&bp));

    // Under Green, Quick uses gateway.
    let out_green = router
        .route_complete(
            make_req(
                10,
                1,
                1,
                ModelIntent::Quick,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("green quick: {e}"));
    assert_eq!(out_green.provider, "gateway");
    assert_eq!(out_green.value, "from-cloud");

    // Under Amber, Quick and EditPredict offload locally while Standard stays on gateway.
    bp.record_state("gateway", QuotaBackpressureState::Amber);
    assert_eq!(router.effective_fanout_slots("gateway", 6), 2);
    let out_quick = router
        .route_complete(
            make_req(
                11,
                1,
                1,
                ModelIntent::Quick,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("amber quick: {e}"));
    assert_eq!(out_quick.provider, "ollama");
    assert_eq!(out_quick.value, "from-local");

    let out_ep = router
        .route_complete(
            make_req(
                12,
                1,
                1,
                ModelIntent::EditPredict,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("amber edit_predict: {e}"));
    assert_eq!(out_ep.provider, "ollama");
    assert_eq!(out_ep.value, "from-local");

    let out_std = router
        .route_complete(
            make_req(
                13,
                1,
                1,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("amber standard: {e}"));
    assert_eq!(out_std.provider, "gateway");
}

#[tokio::test]
async fn router_demotes_red_gateway_candidate_behind_healthy_fallback() {
    use srx_proto::QuotaBackpressureState;

    let bp = Arc::new(srx_llm::AmberBackpressureController::new());
    bp.record_state("gateway", QuotaBackpressureState::Red);
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = Arc::new(StickyCredentialPool::new(refresher));
    pool.add_account("gateway", AccountHandle("gw-1".to_owned()), 1)
        .await;
    pool.add_account("openai", AccountHandle("oa-1".to_owned()), 1)
        .await;
    let ladder = FallbackLadder::default_ladder().with_candidates(
        ModelIntent::Standard,
        vec![
            RouteCandidate::new("gateway", "m-gw", "gw", false),
            RouteCandidate::new("openai", "gpt-5", "gpt", false),
        ],
    );
    let router = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool,
        Arc::new(MockTransport { provider: "cloud" }),
        Arc::new(QuotaTracker::default()),
        ladder,
        EgressTier::InternetRelay,
    )
    .with_backpressure(bp);

    let out = router
        .route_complete(
            make_req(
                20,
                1,
                1,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("red fallback: {e}"));
    assert_eq!(out.provider, "openai");
    assert_eq!(out.attempts, 1);
}

#[tokio::test]
async fn hyper_client_stream_done_sse_applies_gateway_cost_sticky_miss_and_backpressure() {
    use srx_llm::QuotaWindowKind;
    use srx_proto::QuotaBackpressureState;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind sse mock: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));
    let server = tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf).await;
        let sse_body = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n",
            "data: [DONE]\n\n"
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nx-srx-upstream-provider: fallback-b\r\nx-srx-sticky-hit: false\r\nx-srx-cost-micros: 2468\r\nx-srx-quota-state: amber\r\nx-srx-limit-kind: rolling_5h\r\nConnection: close\r\n\r\n{sse_body}",
            sse_body.len()
        );
        let _ = s.write_all(resp.as_bytes()).await;
    });

    let bp = Arc::new(srx_llm::AmberBackpressureController::new());
    let client = HyperLocalClient::new(
        format!("http://{addr}"),
        EngineKind::Proxy,
        None,
        None,
        Some("srx_gw_sse_tok".to_owned()),
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"))
    .with_backpressure(Arc::clone(&bp), "gateway");

    let mut req = make_req(
        30,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req.upstream_host = Some("api.sharbh.dev".to_owned());
    req.declassification_receipt_b64 = Some("cmVjZWlwdA==".to_owned());
    let mut rx = client
        .stream(
            &AccountHandle("acct-sse".to_owned()),
            req,
            CancelToken::new(),
        )
        .await
        .unwrap_or_else(|e| panic!("stream open: {e}"));

    let mut text = String::new();
    let mut done_usage = None;
    while let Some(item) = rx.recv().await {
        let chunk = item.unwrap_or_else(|e| panic!("chunk err: {e}"));
        text.push_str(&chunk.text_delta);
        if chunk.done {
            done_usage = chunk.usage;
            break;
        }
    }
    assert_eq!(text, "hello");
    let usage = done_usage.unwrap_or_else(|| panic!("expected usage on [DONE]"));
    assert_eq!(usage.estimated_usd_micros, 2468);
    assert_eq!(
        usage.cache_miss_reason,
        Some(CacheMissReason::UpstreamHostChanged)
    );
    let meta = client
        .last_gateway_meta()
        .unwrap_or_else(|| panic!("expected gateway meta"));
    assert_eq!(meta.upstream_provider.as_deref(), Some("fallback-b"));
    assert_eq!(meta.sticky_hit, Some(false));
    assert_eq!(meta.cost_micros, Some(2468));
    assert_eq!(meta.quota_state, Some(QuotaBackpressureState::Amber));
    assert_eq!(meta.limit_kind, Some(QuotaWindowKind::Rolling5h));
    assert_eq!(bp.state_of("gateway"), QuotaBackpressureState::Amber);
    let _ = server.await;
}

#[tokio::test]
async fn router_bulk_wave_skips_quota_pack_to_local_or_metered_and_denies_pack_only() {
    use srx_llm::BillingClass;

    // Case A: bulk wave skips QuotaPack and runs on local fallback on attempt 1.
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = Arc::new(StickyCredentialPool::new(refresher.clone()));
    pool.add_account("gateway", AccountHandle("gw-pack".to_owned()), 1)
        .await;
    pool.add_account("ollama", AccountHandle("local-1".to_owned()), 1)
        .await;
    let ladder_fallback = FallbackLadder::default_ladder().with_candidates(
        ModelIntent::Standard,
        vec![
            RouteCandidate::new("gateway", "m-gw", "gw", false)
                .with_billing_class(BillingClass::QuotaPack),
            RouteCandidate::new("ollama", "qwen2.5-coder:7b", "qwen", true),
        ],
    );
    let router_fallback = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool,
        Arc::new(MockTransport { provider: "cloud" }),
        Arc::new(QuotaTracker::default()),
        ladder_fallback,
        EgressTier::InternetRelay,
    )
    .with_local_transport(Arc::new(MockTransport { provider: "local" }));
    let out = router_fallback
        .route_complete_bulk(
            make_req(
                31,
                1,
                1,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
            true,
        )
        .await
        .unwrap_or_else(|e| panic!("bulk fallback: {e}"));
    assert_eq!(out.provider, "ollama");
    assert_eq!(out.value, "from-local");
    assert_eq!(out.attempts, 1);

    // Case B: pack-only ladder denies bulk wave with 403 PermissionDenied.
    let pool_pack = Arc::new(StickyCredentialPool::new(refresher));
    pool_pack
        .add_account("gateway", AccountHandle("gw-pack-only".to_owned()), 1)
        .await;
    let ladder_pack_only = FallbackLadder::default_ladder().with_candidates(
        ModelIntent::Standard,
        vec![
            RouteCandidate::new("gateway", "m-gw", "gw", false)
                .with_billing_class(BillingClass::QuotaPack),
        ],
    );
    let router_pack_only = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool_pack,
        Arc::new(MockTransport { provider: "cloud" }),
        Arc::new(QuotaTracker::default()),
        ladder_pack_only,
        EgressTier::InternetRelay,
    );
    let err = match router_pack_only
        .route_complete_bulk(
            make_req(
                32,
                1,
                1,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
            true,
        )
        .await
    {
        Err(e) => e,
        Ok(_) => panic!("expected 403 PermissionDenied for pack-only bulk wave"),
    };
    assert!(matches!(err, LlmError::PermissionDenied { status: 403 }));
}

#[test]
fn wave4v_gemini_last_turn_attachments_and_array_content_extraction() {
    use srx_llm::sse::{WireProtocol, build_provider_request_body_ext};
    use srx_llm::{LlmAttachment, LlmRequestExtras};

    let mut req = make_req(
        41,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req.model_id = "gemini-2.5-pro".to_owned();
    req.messages_json = serde_json::json!([
        {
            "role": "system",
            "content": [
                { "type": "text", "text": "Sys A" },
                { "type": "text", "text": "Sys B" }
            ]
        },
        {
            "role": "user",
            "content": [
                { "type": "text", "text": "First turn" }
            ]
        },
        {
            "role": "assistant",
            "content": "Ack"
        },
        {
            "role": "user",
            "content": "Inspect image"
        }
    ])
    .to_string();

    let extras = LlmRequestExtras {
        attachments: vec![LlmAttachment {
            media_type: "image/png".to_owned(),
            base64_data: "iVBORw0KGgo=".to_owned(),
        }],
        ..LlmRequestExtras::default()
    };

    let gemini_body: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(WireProtocol::GoogleGemini, &req, &extras, true)
            .unwrap_or_else(|e| panic!("gemini body: {e}")),
    )
    .unwrap_or_else(|e| panic!("gemini json: {e}"));
    assert_eq!(
        gemini_body
            .pointer("/systemInstruction/parts/0/text")
            .and_then(|v| v.as_str()),
        Some("Sys A\nSys B")
    );
    let first_parts = gemini_body
        .pointer("/contents/0/parts")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("missing contents[0].parts"));
    assert_eq!(first_parts.len(), 1);
    assert_eq!(
        first_parts[0].get("text").and_then(|v| v.as_str()),
        Some("First turn")
    );
    assert!(first_parts[0].get("inlineData").is_none());

    let last_parts = gemini_body
        .pointer("/contents/2/parts")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("missing contents[2].parts"));
    assert_eq!(last_parts.len(), 2);
    assert_eq!(
        last_parts[0].get("text").and_then(|v| v.as_str()),
        Some("Inspect image")
    );
    assert_eq!(
        last_parts[1]
            .pointer("/inlineData/mimeType")
            .and_then(|v| v.as_str()),
        Some("image/png")
    );

    let bedrock_body: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(
            WireProtocol::AwsBedrockConverse,
            &req,
            &LlmRequestExtras::default(),
            false,
        )
        .unwrap_or_else(|e| panic!("bedrock body: {e}")),
    )
    .unwrap_or_else(|e| panic!("bedrock json: {e}"));
    assert_eq!(
        bedrock_body
            .pointer("/system/0/text")
            .and_then(|v| v.as_str()),
        Some("Sys A\nSys B")
    );
    assert_eq!(
        bedrock_body
            .pointer("/system/1/cachePoint/type")
            .and_then(|v| v.as_str()),
        Some("default")
    );
    assert_eq!(
        bedrock_body
            .pointer("/messages/0/content/0/text")
            .and_then(|v| v.as_str()),
        Some("First turn")
    );

    let responses_body: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(
            WireProtocol::OpenAiResponses,
            &req,
            &LlmRequestExtras::default(),
            true,
        )
        .unwrap_or_else(|e| panic!("responses body: {e}")),
    )
    .unwrap_or_else(|e| panic!("responses json: {e}"));
    assert_eq!(
        responses_body.get("instructions").and_then(|v| v.as_str()),
        Some("Sys A\nSys B")
    );
}

#[tokio::test]
async fn hyper_client_verifies_ed25519_route_attestation_and_fails_closed_on_tamper_revocation_or_mismatch()
 {
    use ed25519_dalek::SigningKey;
    use srx_llm::GatewayAttestationVerifier;
    use srx_policy::{encode_route_attestation_header, sign_route_attestation};
    use srx_proto::RouteAttestationPayload;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hex_lower_32(bytes: &[u8; 32]) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(64);
        for b in bytes {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn extract_req_id(raw: &str) -> String {
        raw.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("x-request-id")
                    .then(|| v.trim().to_owned())
            })
            .unwrap_or_default()
    }

    let sk_ok = SigningKey::from_bytes(&[17u8; 32]);
    let pk_ok_hex = hex_lower_32(&sk_ok.verifying_key().to_bytes());
    let sk_revoked = SigningKey::from_bytes(&[23u8; 32]);
    let pk_revoked_hex = hex_lower_32(&sk_revoked.verifying_key().to_bytes());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock gateway: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));

    let server = tokio::spawn(async move {
        let mut buf = [0u8; 4096];

        // Turn 1: complete with valid signature binding exact x-request-id and cost_micros=4321.
        let Ok((mut s1, _)) = listener.accept().await else {
            return;
        };
        let n1 = s1.read(&mut buf).await.unwrap_or(0);
        let req1 = String::from_utf8_lossy(&buf[..n1]);
        let req_id_1 = extract_req_id(&req1);
        let payload_1 = RouteAttestationPayload {
            request_id: req_id_1,
            upstream_provider: "together".to_owned(),
            model_id: "deepseek-ai/DeepSeek-V3".to_owned(),
            zdr_contract_id: "zdr-dpa-1".to_owned(),
            cache_hit_tokens: 64,
            cost_micros: 4321,
        };
        let att_1 = sign_route_attestation(&payload_1, "gw-k1", &sk_ok)
            .unwrap_or_else(|e| panic!("sign att 1: {e}"));
        let hdr_1 =
            encode_route_attestation_header(&att_1).unwrap_or_else(|e| panic!("encode att 1: {e}"));
        let b1 = r#"{"choices":[{"message":{"content":"attested-ok"}}],"usage":{"prompt_tokens":12,"completion_tokens":4}}"#;
        let r1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nx-srx-route-attestation: {hdr_1}\r\nConnection: close\r\n\r\n{b1}",
            b1.len()
        );
        let _ = s1.write_all(r1.as_bytes()).await;

        // Turn 2: stream with valid signature bound to wrong request_id.
        let Ok((mut s2, _)) = listener.accept().await else {
            return;
        };
        let _ = s2.read(&mut buf).await;
        let payload_2 = RouteAttestationPayload {
            request_id: "0000000000000000000000000000dead".to_owned(),
            upstream_provider: "together".to_owned(),
            model_id: "deepseek-ai/DeepSeek-V3".to_owned(),
            zdr_contract_id: "zdr-dpa-1".to_owned(),
            cache_hit_tokens: 0,
            cost_micros: 1111,
        };
        let att_2 = sign_route_attestation(&payload_2, "gw-k1", &sk_ok)
            .unwrap_or_else(|e| panic!("sign att 2: {e}"));
        let hdr_2 =
            encode_route_attestation_header(&att_2).unwrap_or_else(|e| panic!("encode att 2: {e}"));
        let b2 = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n";
        let r2 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nx-srx-route-attestation: {hdr_2}\r\nConnection: close\r\n\r\n{b2}",
            b2.len()
        );
        let _ = s2.write_all(r2.as_bytes()).await;

        // Turn 3: complete signed by revoked key.
        let Ok((mut s3, _)) = listener.accept().await else {
            return;
        };
        let n3 = s3.read(&mut buf).await.unwrap_or(0);
        let req3 = String::from_utf8_lossy(&buf[..n3]);
        let req_id_3 = extract_req_id(&req3);
        let payload_3 = RouteAttestationPayload {
            request_id: req_id_3,
            upstream_provider: "together".to_owned(),
            model_id: "deepseek-ai/DeepSeek-V3".to_owned(),
            zdr_contract_id: "zdr-dpa-1".to_owned(),
            cache_hit_tokens: 0,
            cost_micros: 55,
        };
        let att_3 = sign_route_attestation(&payload_3, "gw-revoked", &sk_revoked)
            .unwrap_or_else(|e| panic!("sign att 3: {e}"));
        let hdr_3 =
            encode_route_attestation_header(&att_3).unwrap_or_else(|e| panic!("encode att 3: {e}"));
        let r3 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nx-srx-route-attestation: {hdr_3}\r\nConnection: close\r\n\r\n{b1}",
            b1.len()
        );
        let _ = s3.write_all(r3.as_bytes()).await;

        // Turn 4: complete missing attestation when required.
        let Ok((mut s4, _)) = listener.accept().await else {
            return;
        };
        let _ = s4.read(&mut buf).await;
        let r4 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
            b1.len()
        );
        let _ = s4.write_all(r4.as_bytes()).await;

        // Turn 5: HTTP 429 without attestation must return RateLimited, not attestation error.
        let Ok((mut s5, _)) = listener.accept().await else {
            return;
        };
        let _ = s5.read(&mut buf).await;
        let b5 = r#"{"error":{"message":"slow down"}}"#;
        let r5 = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nRetry-After: 2\r\nConnection: close\r\n\r\n{b5}",
            b5.len()
        );
        let _ = s5.write_all(r5.as_bytes()).await;
    });

    let verifier = GatewayAttestationVerifier::new()
        .with_trusted_key("gw-k1", pk_ok_hex)
        .with_trusted_key("gw-revoked", pk_revoked_hex)
        .with_revoked_key("gw-revoked")
        .with_required(true);
    let client = HyperLocalClient::new(
        format!("http://{addr}"),
        EngineKind::Proxy,
        None,
        None,
        Some("srx_gw_test_tok".to_owned()),
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"))
    .with_attestation_verifier(verifier);
    let acct = AccountHandle("acct-gw-att".to_owned());

    let mut req1 = make_req(
        41,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req1.upstream_host = Some("api.sharbh.dev".to_owned());
    req1.declassification_receipt_b64 = Some("cmVjZWlwdA==".to_owned());
    let (text, usage) = client
        .complete(&acct, req1)
        .await
        .unwrap_or_else(|e| panic!("turn 1 complete: {e}"));
    assert_eq!(text, "attested-ok");
    assert_eq!(usage.estimated_usd_micros, 4321);
    let verified = client
        .last_verified_attestation()
        .unwrap_or_else(|| panic!("expected verified attestation"));
    assert_eq!(verified.key_id, "gw-k1");
    assert_eq!(verified.payload.cost_micros, 4321);
    assert_eq!(verified.payload.cache_hit_tokens, 64);

    // Turn 2: mismatched request_id fails closed and clears previous attestation.
    let mut req2 = make_req(
        42,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req2.upstream_host = Some("api.sharbh.dev".to_owned());
    req2.declassification_receipt_b64 = Some("cmVjZWlwdA==".to_owned());
    let err2 = match client.stream(&acct, req2, CancelToken::new()).await {
        Err(e) => e,
        Ok(_) => panic!("expected RouteAttestationInvalid on mismatched request_id"),
    };
    assert!(matches!(err2, LlmError::RouteAttestationInvalid { .. }));
    assert!(
        client.last_verified_attestation().is_none(),
        "stale attestation must be cleared on failure"
    );

    // Turn 3: revoked key fails closed.
    let mut req3 = make_req(
        43,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req3.upstream_host = Some("api.sharbh.dev".to_owned());
    req3.declassification_receipt_b64 = Some("cmVjZWlwdA==".to_owned());
    let err3 = match client.complete(&acct, req3).await {
        Err(e) => e,
        Ok(_) => panic!("expected RouteAttestationInvalid on revoked key"),
    };
    assert!(matches!(err3, LlmError::RouteAttestationInvalid { .. }));

    // Turn 4: missing required attestation fails closed.
    let mut req4 = make_req(
        44,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req4.upstream_host = Some("api.sharbh.dev".to_owned());
    req4.declassification_receipt_b64 = Some("cmVjZWlwdA==".to_owned());
    let err4 = match client.complete(&acct, req4).await {
        Err(e) => e,
        Ok(_) => panic!("expected RouteAttestationInvalid on missing header"),
    };
    assert!(matches!(err4, LlmError::RouteAttestationInvalid { .. }));

    // Turn 5: HTTP 429 without attestation maps to RateLimited, not RouteAttestationInvalid.
    let mut req5 = make_req(
        45,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req5.upstream_host = Some("api.sharbh.dev".to_owned());
    req5.declassification_receipt_b64 = Some("cmVjZWlwdA==".to_owned());
    let err5 = match client.complete(&acct, req5).await {
        Err(e) => e,
        Ok(_) => panic!("expected RateLimited on HTTP 429"),
    };
    assert!(matches!(err5, LlmError::RateLimited { .. }));
    let _ = server.await;
}

struct InvalidAttestationTransport;

#[async_trait]
impl LlmTransport for InvalidAttestationTransport {
    async fn complete(
        &self,
        _account: &AccountHandle,
        _req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError> {
        Err(LlmError::RouteAttestationInvalid {
            detail: "bad signature".to_owned(),
        })
    }

    async fn stream(
        &self,
        _account: &AccountHandle,
        _req: LlmRequest,
        _cancel: CancelToken,
    ) -> Result<mpsc::Receiver<Result<StreamChunk, LlmError>>, LlmError> {
        Err(LlmError::RouteAttestationInvalid {
            detail: "bad signature".to_owned(),
        })
    }

    async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
        Ok(())
    }
}

#[tokio::test]
async fn router_fails_closed_immediately_on_invalid_route_attestation() {
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
    });
    let pool = Arc::new(StickyCredentialPool::new(refresher));
    pool.add_account("gateway", AccountHandle("gw-att".to_owned()), 1)
        .await;
    pool.add_account("ollama", AccountHandle("local-fallback".to_owned()), 1)
        .await;
    let ladder = FallbackLadder::default_ladder().with_candidates(
        ModelIntent::Standard,
        vec![
            RouteCandidate::new("gateway", "m-gw", "gw", false),
            RouteCandidate::new("ollama", "qwen2.5-coder:7b", "qwen", true),
        ],
    );
    let router = LlmRouter::new(
        Arc::new(StaticModelCatalog::new()),
        pool,
        Arc::new(InvalidAttestationTransport),
        Arc::new(QuotaTracker::default()),
        ladder,
        EgressTier::InternetRelay,
    )
    .with_local_transport(Arc::new(MockTransport { provider: "local" }));

    let err = match router
        .route_complete(
            make_req(
                50,
                1,
                1,
                ModelIntent::Standard,
                CacheRetention::Default,
                GrammarConstraint::None,
            ),
            None,
        )
        .await
    {
        Err(e) => e,
        Ok(_) => panic!("expected immediate fail-closed RouteAttestationInvalid"),
    };
    assert!(matches!(err, LlmError::RouteAttestationInvalid { .. }));
}

#[test]
fn wave4w_multimodal_attachments_preserve_array_blocks_and_validate_strictly() {
    use srx_llm::sse::{WireProtocol, build_provider_request_body_ext};
    use srx_llm::{LlmAttachment, LlmRequestExtras};

    for ok_mime in ["image/png", "image/jpeg", "application/pdf"] {
        assert!(
            LlmAttachment {
                media_type: ok_mime.to_owned(),
                base64_data: "iVBORw0KGgo=".to_owned(),
            }
            .validate()
            .is_ok(),
            "expected valid attachment for {ok_mime}"
        );
    }
    for (bad_mime, bad_data) in [
        ("image/png;charset=utf-8", "iVBORw0KGgo="),
        ("image/png,evil", "iVBORw0KGgo="),
        ("image/\u{202E}png", "iVBORw0KGgo="),
        ("image/png/extra", "iVBORw0KGgo="),
        ("image/png", ""),
        ("image/png", "bad data!"),
    ] {
        assert!(
            LlmAttachment {
                media_type: bad_mime.to_owned(),
                base64_data: bad_data.to_owned(),
            }
            .validate()
            .is_err(),
            "expected rejection for mime={bad_mime:?} data={bad_data:?}"
        );
    }

    let mut req = make_req(
        42,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req.model_id = "claude-sonnet-4".to_owned();
    req.messages_json = serde_json::json!([
        { "role": "system", "content": "Stay concise." },
        { "role": "user", "content": "Earlier user turn" },
        { "role": "assistant", "content": "Earlier assistant reply" },
        {
            "role": "user",
            "content": [
                { "type": "text", "text": "Existing block 1" },
                { "type": "text", "text": "Existing block 2" }
            ]
        }
    ])
    .to_string();

    let png_extras = LlmRequestExtras {
        attachments: vec![LlmAttachment {
            media_type: "image/png".to_owned(),
            base64_data: "iVBORw0KGgo=".to_owned(),
        }],
        ..LlmRequestExtras::default()
    };

    let chat_body: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(WireProtocol::OpenAiChat, &req, &png_extras, true)
            .unwrap_or_else(|e| panic!("openai chat body: {e}")),
    )
    .unwrap_or_else(|e| panic!("openai chat json: {e}"));
    let chat_last = chat_body
        .pointer("/messages/3/content")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("missing openai chat last content"));
    assert_eq!(chat_last.len(), 3);
    assert_eq!(
        chat_last[0].get("text").and_then(|v| v.as_str()),
        Some("Existing block 1")
    );
    assert_eq!(
        chat_last[1].get("text").and_then(|v| v.as_str()),
        Some("Existing block 2")
    );
    assert_eq!(
        chat_last[2]
            .pointer("/image_url/url")
            .and_then(|v| v.as_str()),
        Some("data:image/png;base64,iVBORw0KGgo=")
    );
    assert_eq!(
        chat_body
            .pointer("/messages/1/content")
            .and_then(|v| v.as_str()),
        Some("Earlier user turn")
    );

    let anth_body: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(WireProtocol::AnthropicMessages, &req, &png_extras, true)
            .unwrap_or_else(|e| panic!("anthropic body: {e}")),
    )
    .unwrap_or_else(|e| panic!("anthropic json: {e}"));
    let anth_last = anth_body
        .pointer("/messages/2/content")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("missing anthropic last content"));
    assert_eq!(anth_last.len(), 3);
    assert_eq!(
        anth_last[0].get("text").and_then(|v| v.as_str()),
        Some("Existing block 1")
    );
    assert_eq!(
        anth_last[1].get("text").and_then(|v| v.as_str()),
        Some("Existing block 2")
    );
    assert_eq!(
        anth_last[2]
            .pointer("/source/type")
            .and_then(|v| v.as_str()),
        Some("base64")
    );
    assert_eq!(
        anth_body
            .pointer("/messages/1/content/0/cache_control/type")
            .and_then(|v| v.as_str()),
        Some("ephemeral")
    );

    let resp_body: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(WireProtocol::OpenAiResponses, &req, &png_extras, true)
            .unwrap_or_else(|e| panic!("responses body: {e}")),
    )
    .unwrap_or_else(|e| panic!("responses json: {e}"));
    let resp_last = resp_body
        .pointer("/input/2/content")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("missing responses last content"));
    assert_eq!(resp_last.len(), 3);
    assert_eq!(
        resp_last[0].get("text").and_then(|v| v.as_str()),
        Some("Existing block 1")
    );
    assert_eq!(
        resp_last[1].get("text").and_then(|v| v.as_str()),
        Some("Existing block 2")
    );
    assert_eq!(
        resp_last[2].get("type").and_then(|v| v.as_str()),
        Some("input_image")
    );
    assert_eq!(
        resp_last[2].get("image_url").and_then(|v| v.as_str()),
        Some("data:image/png;base64,iVBORw0KGgo=")
    );

    let br_body: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(WireProtocol::AwsBedrockConverse, &req, &png_extras, true)
            .unwrap_or_else(|e| panic!("bedrock png body: {e}")),
    )
    .unwrap_or_else(|e| panic!("bedrock png json: {e}"));
    assert_eq!(
        br_body
            .pointer("/messages/1/content/1/cachePoint/type")
            .and_then(|v| v.as_str()),
        Some("default")
    );
    assert_eq!(
        br_body
            .pointer("/messages/2/content/1/image/format")
            .and_then(|v| v.as_str()),
        Some("png")
    );
    assert_eq!(
        br_body
            .pointer("/messages/2/content/1/image/source/bytes")
            .and_then(|v| v.as_str()),
        Some("iVBORw0KGgo=")
    );

    let pdf_extras = LlmRequestExtras {
        attachments: vec![LlmAttachment {
            media_type: "application/pdf".to_owned(),
            base64_data: "JVBERi0xLjQK".to_owned(),
        }],
        ..LlmRequestExtras::default()
    };
    let br_pdf: serde_json::Value = serde_json::from_str(
        &build_provider_request_body_ext(WireProtocol::AwsBedrockConverse, &req, &pdf_extras, true)
            .unwrap_or_else(|e| panic!("bedrock pdf body: {e}")),
    )
    .unwrap_or_else(|e| panic!("bedrock pdf json: {e}"));
    assert_eq!(
        br_pdf
            .pointer("/messages/2/content/1/document/format")
            .and_then(|v| v.as_str()),
        Some("pdf")
    );

    let bad_br = LlmRequestExtras {
        attachments: vec![LlmAttachment {
            media_type: "audio/wav".to_owned(),
            base64_data: "UklGRg==".to_owned(),
        }],
        ..LlmRequestExtras::default()
    };
    assert!(
        build_provider_request_body_ext(WireProtocol::AwsBedrockConverse, &req, &bad_br, true)
            .is_err()
    );
}

#[tokio::test]
async fn hyper_client_fails_closed_preflight_when_all_pinned_gateway_keys_are_revoked() {
    use srx_llm::GatewayAttestationVerifier;
    use std::collections::{BTreeMap, BTreeSet};

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind listener: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));
    let accepted = Arc::new(AtomicU64::new(0));
    let accepted_bg = Arc::clone(&accepted);
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => {
                    if res.is_ok() {
                        accepted_bg.fetch_add(1, Ordering::SeqCst);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    let mut trusted = BTreeMap::new();
    trusted.insert(
        "gw-1".to_owned(),
        "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737".to_owned(),
    );
    let mut revoked = BTreeSet::new();
    revoked.insert("gw-1".to_owned());
    let verifier = GatewayAttestationVerifier::from_maps(trusted, revoked, true);
    assert_eq!(verifier.active_key_count(), 0);
    assert!(!verifier.has_active_keys());

    let client = HyperLocalClient::new(
        format!("http://{addr}"),
        EngineKind::Proxy,
        None,
        None,
        Some("srx_gw_test_tok".to_owned()),
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"))
    .with_attestation_verifier(verifier);

    let mut req = make_req(
        61,
        1,
        1,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    req.upstream_host = Some("api.sharbh.dev".to_owned());
    req.declassification_receipt_b64 = Some("cmVjZWlwdA==".to_owned());
    let acct = AccountHandle("acct-preflight".to_owned());

    let err_complete = match client.complete(&acct, req.clone()).await {
        Err(e) => e,
        Ok(_) => panic!("expected pre-flight RouteAttestationInvalid on complete"),
    };
    assert!(matches!(
        err_complete,
        LlmError::RouteAttestationInvalid { .. }
    ));

    let err_stream = match client.stream(&acct, req.clone(), CancelToken::new()).await {
        Err(e) => e,
        Ok(_) => panic!("expected pre-flight RouteAttestationInvalid on stream"),
    };
    assert!(matches!(
        err_stream,
        LlmError::RouteAttestationInvalid { .. }
    ));

    // Empty trusted keys with require_attestation=true also fails closed before network I/O.
    let empty_client = HyperLocalClient::new(
        format!("http://{addr}"),
        EngineKind::Proxy,
        None,
        None,
        Some("srx_gw_test_tok".to_owned()),
        0,
    )
    .unwrap_or_else(|e| panic!("empty client: {e}"))
    .with_attestation_verifier(GatewayAttestationVerifier::new().with_required(true));
    let err_empty = match empty_client.complete(&acct, req).await {
        Err(e) => e,
        Ok(_) => panic!("expected pre-flight RouteAttestationInvalid on empty keys"),
    };
    assert!(matches!(
        err_empty,
        LlmError::RouteAttestationInvalid { .. }
    ));

    let _ = stop_tx.send(());
    let _ = srv.await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "zero network connections must occur on pre-flight revocation rejection"
    );
}

#[tokio::test]
async fn hyper_client_clears_stale_gateway_meta_and_rejects_duplicate_or_non_utf8_attestation() {
    use ed25519_dalek::SigningKey;
    use srx_llm::GatewayAttestationVerifier;
    use srx_policy::{encode_route_attestation_header, sign_route_attestation};
    use srx_proto::RouteAttestationPayload;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hex_lower_32(bytes: &[u8; 32]) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(64);
        for b in bytes {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn extract_req_id(raw: &str) -> String {
        raw.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("x-request-id")
                    .then(|| v.trim().to_owned())
            })
            .unwrap_or_default()
    }

    let sk = SigningKey::from_bytes(&[41u8; 32]);
    let pk_hex = hex_lower_32(&sk.verifying_key().to_bytes());
    let body_json = r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock gateway: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));

    let server = tokio::spawn(async move {
        let mut buf = [0u8; 4096];

        // Request 1: valid signed attestation without X-Srx-Cost-Micros header.
        let Ok((mut s1, _)) = listener.accept().await else {
            return;
        };
        let n1 = s1.read(&mut buf).await.unwrap_or(0);
        let req1 = String::from_utf8_lossy(&buf[..n1]);
        let payload1 = RouteAttestationPayload {
            request_id: extract_req_id(&req1),
            upstream_provider: "anthropic".to_owned(),
            model_id: "claude-sonnet-4".to_owned(),
            zdr_contract_id: "zdr-dpa-1".to_owned(),
            cache_hit_tokens: 16,
            cost_micros: 777,
        };
        let att1 =
            sign_route_attestation(&payload1, "k1", &sk).unwrap_or_else(|e| panic!("sign 1: {e}"));
        let hdr1 = encode_route_attestation_header(&att1).unwrap_or_else(|e| panic!("enc 1: {e}"));
        let r1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Srx-Upstream-Provider: anthropic\r\nX-Srx-Route-Attestation: {hdr1}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
            body_json.len()
        );
        let _ = s1.write_all(r1.as_bytes()).await;

        // Request 2: plain JSON with zero X-Srx-* headers.
        let Ok((mut s2, _)) = listener.accept().await else {
            return;
        };
        let _ = s2.read(&mut buf).await;
        let r2 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
            body_json.len()
        );
        let _ = s2.write_all(r2.as_bytes()).await;

        // Request 3: duplicate X-Srx-Route-Attestation headers (dummy + valid).
        let Ok((mut s3, _)) = listener.accept().await else {
            return;
        };
        let n3 = s3.read(&mut buf).await.unwrap_or(0);
        let req3 = String::from_utf8_lossy(&buf[..n3]);
        let payload3 = RouteAttestationPayload {
            request_id: extract_req_id(&req3),
            upstream_provider: "anthropic".to_owned(),
            model_id: "claude-sonnet-4".to_owned(),
            zdr_contract_id: "zdr-dpa-1".to_owned(),
            cache_hit_tokens: 16,
            cost_micros: 777,
        };
        let att3 =
            sign_route_attestation(&payload3, "k1", &sk).unwrap_or_else(|e| panic!("sign 3: {e}"));
        let hdr3 = encode_route_attestation_header(&att3).unwrap_or_else(|e| panic!("enc 3: {e}"));
        let r3 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Srx-Route-Attestation: dummy\r\nX-Srx-Route-Attestation: {hdr3}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
            body_json.len()
        );
        let _ = s3.write_all(r3.as_bytes()).await;

        // Request 4: raw non-UTF-8 X-Srx-Route-Attestation header bytes.
        let Ok((mut s4, _)) = listener.accept().await else {
            return;
        };
        let _ = s4.read(&mut buf).await;
        let mut r4 = Vec::new();
        r4.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Srx-Route-Attestation: ",
        );
        r4.extend_from_slice(&[0xff, 0xfe]);
        r4.extend_from_slice(
            format!(
                "\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
                body_json.len()
            )
            .as_bytes(),
        );
        let _ = s4.write_all(&r4).await;
    });

    let verifier = GatewayAttestationVerifier::new()
        .with_trusted_key("k1", pk_hex)
        .with_required(false);
    let client = HyperLocalClient::new(
        format!("http://{addr}"),
        EngineKind::Proxy,
        None,
        None,
        Some("srx_gw_test_tok".to_owned()),
        0,
    )
    .unwrap_or_else(|e| panic!("build client: {e}"))
    .with_attestation_verifier(verifier);

    let make_req = |idem: u8| LlmRequest {
        session: SessionId([1u8; 16]),
        idempotency_key: IdempotencyKey([idem; 16]),
        prefix_hash: BlobDigest(ContentDigest([2u8; 32])),
        model_id: "claude-sonnet-4".to_owned(),
        intent: ModelIntent::Standard,
        cache_retention: CacheRetention::Default,
        grammar: GrammarConstraint::None,
        max_output_tokens: 64,
        messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
        declassification_receipt_b64: Some("rcpt-test".to_owned()),
        upstream_host: Some("api.sharbh.dev".to_owned()),
        upstream_scheme: Some("https".to_owned()),
        upstream_path: Some("/v1/chat/completions".to_owned()),
        wire_protocol: None,
        trace_ctx: None,
    };

    let acct = AccountHandle("gw-acct".to_owned());

    // 1. Valid attestation backfills cost_micros into usage and cached gateway meta.
    let (_t1, u1) = client
        .complete(&acct, make_req(1))
        .await
        .unwrap_or_else(|e| panic!("req 1: {e}"));
    assert_eq!(u1.estimated_usd_micros, 777);
    let m1 = client
        .last_gateway_meta()
        .unwrap_or_else(|| panic!("expected gateway meta after req 1"));
    assert_eq!(m1.upstream_provider.as_deref(), Some("anthropic"));
    assert_eq!(m1.cost_micros, Some(777));
    assert!(client.last_verified_attestation().is_some());

    // 2. Response without X-Srx-* headers clears stale metadata and verified attestation.
    let (_t2, _u2) = client
        .complete(&acct, make_req(2))
        .await
        .unwrap_or_else(|e| panic!("req 2: {e}"));
    assert!(client.last_gateway_meta().is_none());
    assert!(client.last_verified_attestation().is_none());

    // 3. Duplicate attestation headers fail closed.
    let e3 = client.complete(&acct, make_req(3)).await;
    assert!(
        matches!(e3, Err(LlmError::RouteAttestationInvalid { ref detail }) if detail.contains("duplicate")),
        "expected duplicate attestation rejection, got {e3:?}"
    );
    assert!(client.last_verified_attestation().is_none());

    // 4. Non-UTF-8 attestation header bytes fail closed.
    let e4 = client.complete(&acct, make_req(4)).await;
    assert!(
        matches!(e4, Err(LlmError::RouteAttestationInvalid { ref detail }) if detail.contains("non-UTF-8")),
        "expected non-UTF-8 attestation rejection, got {e4:?}"
    );
    assert!(client.last_verified_attestation().is_none());

    let _ = server.await;
}

#[test]
fn wave4z_anthropic_sse_error_event_fails_closed() {
    let err = srx_llm::sse::parse_sse_event(
        srx_llm::sse::WireProtocol::AnthropicMessages,
        Some("error"),
        r#"{"type":"error","error":{"type":"overloaded_error","message":"busy"}}"#,
    );
    assert!(
        matches!(
            err,
            Err(LlmError::TransportFailed { ref detail }) if detail.contains("overloaded_error")
        ),
        "expected overloaded_error, got {err:?}"
    );

    let sanitized = srx_llm::sse::parse_sse_event(
        srx_llm::sse::WireProtocol::AnthropicMessages,
        None,
        r#"{"type":"error","error":{"type":"bad type\r\ninjected"}}"#,
    );
    assert!(
        matches!(
            sanitized,
            Err(LlmError::TransportFailed { ref detail }) if detail == "Anthropic stream error: unknown"
        ),
        "expected sanitized unknown error, got {sanitized:?}"
    );
}

#[test]
fn wave5a_multi_protocol_grammar_framing_non_stream_parity_and_stream_errors() {
    use srx_llm::sse::{WireProtocol, build_provider_request_body, parse_non_stream_response};

    let schema = r#"{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"]}"#;
    let mut req = make_req(
        51,
        1,
        51,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::JsonObject,
    );
    req.model_id = "test-model".to_owned();
    req.messages_json = r#"[{"role":"user","content":"hi"}]"#.to_owned();

    // 1. JsonObject and JsonSchema framing for OpenAiChat, OpenAiResponses, and GoogleGemini.
    let chat_obj: serde_json::Value = serde_json::from_str(
        &build_provider_request_body(WireProtocol::OpenAiChat, &req, false)
            .unwrap_or_else(|e| panic!("chat json_object: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse chat obj: {e}"));
    assert_eq!(chat_obj["response_format"]["type"], "json_object");

    let resp_obj: serde_json::Value = serde_json::from_str(
        &build_provider_request_body(WireProtocol::OpenAiResponses, &req, false)
            .unwrap_or_else(|e| panic!("responses json_object: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse resp obj: {e}"));
    assert_eq!(resp_obj["text"]["format"]["type"], "json_object");

    let gem_obj: serde_json::Value = serde_json::from_str(
        &build_provider_request_body(WireProtocol::GoogleGemini, &req, false)
            .unwrap_or_else(|e| panic!("gemini json_object: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse gem obj: {e}"));
    assert_eq!(
        gem_obj["generationConfig"]["responseMimeType"],
        "application/json"
    );

    req.grammar = GrammarConstraint::JsonSchema(schema.to_owned());
    let chat_sch: serde_json::Value = serde_json::from_str(
        &build_provider_request_body(WireProtocol::OpenAiChat, &req, false)
            .unwrap_or_else(|e| panic!("chat json_schema: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse chat sch: {e}"));
    assert_eq!(chat_sch["response_format"]["type"], "json_schema");
    assert_eq!(chat_sch["response_format"]["json_schema"]["strict"], true);

    let resp_sch: serde_json::Value = serde_json::from_str(
        &build_provider_request_body(WireProtocol::OpenAiResponses, &req, false)
            .unwrap_or_else(|e| panic!("responses json_schema: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse resp sch: {e}"));
    assert_eq!(resp_sch["text"]["format"]["type"], "json_schema");
    assert_eq!(resp_sch["text"]["format"]["strict"], true);

    let gem_sch: serde_json::Value = serde_json::from_str(
        &build_provider_request_body(WireProtocol::GoogleGemini, &req, false)
            .unwrap_or_else(|e| panic!("gemini json_schema: {e}")),
    )
    .unwrap_or_else(|e| panic!("parse gem sch: {e}"));
    assert_eq!(
        gem_sch["generationConfig"]["responseSchema"]["type"],
        "object"
    );

    // 2. Ebnf and invalid/non-object JsonSchema fail closed across all 5 cloud protocols.
    for proto in [
        WireProtocol::OpenAiChat,
        WireProtocol::OpenAiResponses,
        WireProtocol::AnthropicMessages,
        WireProtocol::GoogleGemini,
        WireProtocol::AwsBedrockConverse,
    ] {
        for bad_grammar in [
            GrammarConstraint::Ebnf("root ::= \"x\"".to_owned()),
            GrammarConstraint::JsonSchema("{bad".to_owned()),
            GrammarConstraint::JsonSchema("123".to_owned()),
        ] {
            req.grammar = bad_grammar;
            assert!(
                matches!(
                    build_provider_request_body(proto, &req, false),
                    Err(LlmError::GrammarRejected)
                ),
                "expected GrammarRejected for {proto:?}"
            );
        }
    }

    // 3. Non-stream timings synthesis (OpenAiChat) and tool-call extraction (Gemini, Bedrock).
    let (oai_txt, oai_usage) = parse_non_stream_response(
        WireProtocol::OpenAiChat,
        r#"{"choices":[{"message":{"content":"hi"}}],"timings":{"cache_n":40,"prompt_n":10,"predicted_n":7}}"#,
    )
    .unwrap_or_else(|e| panic!("oai non-stream timings: {e}"));
    assert_eq!(oai_txt, "hi");
    let ou = oai_usage.unwrap_or_else(|| panic!("expected synthesized timings usage"));
    assert_eq!(ou.input_tokens, 50);
    assert_eq!(ou.cached_input_tokens, 40);
    assert_eq!(ou.output_tokens, 7);

    let (gem_txt, _) = parse_non_stream_response(
        WireProtocol::GoogleGemini,
        r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"read","args":{"p":"a"}}}]}}]}"#,
    )
    .unwrap_or_else(|e| panic!("gem non-stream tool: {e}"));
    assert!(gem_txt.contains("\"name\":\"read\""));

    let (br_txt, br_usage) = parse_non_stream_response(
        WireProtocol::AwsBedrockConverse,
        r#"{"output":{"message":{"content":[{"toolUse":{"name":"grep","input":{"q":"x"}}}]}},"metadata":{"usage":{"inputTokens":20,"outputTokens":5,"cacheReadInputTokens":100,"cacheWriteInputTokens":12}}}"#,
    )
    .unwrap_or_else(|e| panic!("br non-stream tool: {e}"));
    assert!(br_txt.contains("\"name\":\"grep\""));
    let bu = br_usage.unwrap_or_else(|| panic!("expected bedrock metadata.usage"));
    assert_eq!(bu.input_tokens, 20);
    assert_eq!(bu.output_tokens, 5);
    assert_eq!(bu.cached_input_tokens, 100);
    assert_eq!(bu.cache_creation_input_tokens, 12);

    // 4. Mid-stream errors propagate with sanitized error codes across OpenAI, Gemini, Bedrock.
    let oai_err = srx_llm::sse::parse_sse_event(
        WireProtocol::OpenAiChat,
        None,
        r#"{"error":{"type":"server_error"}}"#,
    );
    assert!(matches!(
        oai_err,
        Err(LlmError::TransportFailed { ref detail }) if detail == "OpenAI stream error: server_error"
    ));
    let gem_err = srx_llm::sse::parse_sse_event(
        WireProtocol::GoogleGemini,
        None,
        r#"{"error":{"status":"RESOURCE_EXHAUSTED"}}"#,
    );
    assert!(matches!(
        gem_err,
        Err(LlmError::TransportFailed { ref detail }) if detail == "Gemini stream error: RESOURCE_EXHAUSTED"
    ));
    let gem_bad = srx_llm::sse::parse_sse_event(
        WireProtocol::GoogleGemini,
        None,
        r#"{"error":{"status":"bad\nstatus"}}"#,
    );
    assert!(matches!(
        gem_bad,
        Err(LlmError::TransportFailed { ref detail }) if detail == "Gemini stream error: unknown"
    ));
    let br_err = srx_llm::sse::parse_sse_event(
        WireProtocol::AwsBedrockConverse,
        None,
        r#"{"throttlingException":{"message":"slow down"}}"#,
    );
    assert!(matches!(
        br_err,
        Err(LlmError::TransportFailed { ref detail }) if detail == "Bedrock stream error: throttlingException"
    ));
}

/// Formats `now + delta_secs` as an RFC 9110 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
fn http_date_after_secs(delta_secs: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let total = now.saturating_add(delta_secs);
    let days = i64::try_from(total / 86_400).unwrap_or(0);
    let secs = total % 86_400;
    // Civil date from days since 1970-01-01 (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let weekday = usize::try_from((days + 4).rem_euclid(7)).unwrap_or(0);
    let month_idx = usize::try_from(month - 1).unwrap_or(0);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[weekday],
        day,
        MONTHS[month_idx],
        year,
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    )
}

#[tokio::test]
async fn hyper_local_client_maps_http_date_retry_after_on_529() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"))
        .port();
    let retry_date = http_date_after_secs(30);
    let responses = [
        format!(
            "HTTP/1.1 529 Overloaded\r\nRetry-After: {retry_date}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
        format!(
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {retry_date}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    ];
    let srv = tokio::spawn(async move {
        for resp in responses {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(resp.as_bytes()).await;
            }
        }
    });

    let client = HyperLocalClient::new(
        format!("http://127.0.0.1:{port}"),
        EngineKind::LlamaServer,
        None,
        None,
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"));
    let req = make_req(
        9,
        9,
        9,
        ModelIntent::Standard,
        CacheRetention::Default,
        GrammarConstraint::None,
    );
    let acct = AccountHandle("acct-retry-date".to_owned());

    // 1) 529 with `Retry-After` as an HTTP-date 30 s ahead (RFC 9110 §10.2.3).
    match client.complete(&acct, req.clone()).await {
        Err(LlmError::RateLimited { retry_after_ms }) => assert!(
            (25_000..=30_000).contains(&retry_after_ms),
            "529 HTTP-date Retry-After mapped to {retry_after_ms} ms"
        ),
        other => panic!("expected RateLimited for 529 HTTP-date, got {other:?}"),
    }

    // 2) 429 with the same HTTP-date keeps its delay.
    match client.complete(&acct, req).await {
        Err(LlmError::RateLimited { retry_after_ms }) => assert!(
            (25_000..=30_000).contains(&retry_after_ms),
            "429 HTTP-date Retry-After mapped to {retry_after_ms} ms"
        ),
        other => panic!("expected RateLimited for 429 HTTP-date, got {other:?}"),
    }

    srv.await.unwrap_or_else(|e| panic!("server: {e}"));
}
