//! Phase 1D integration tests for router, pool, probe, CAS, and Hyper client (`T-INF-01..18`).

use async_trait::async_trait;
use srx_llm::{
    AccountHandle, AuthKind, BlobDigest, CacheRetention, CancelToken, CredentialPool, EngineKind,
    GrammarConstraint, HyperLocalClient, LlmError, LlmRequest, LlmTransport, LocalEndpointProbe,
    ModelIntent, QuarantineState, RotationStrategy, RouteDecision, RouterState, RuntimeClass,
    StickyCredentialPool, TokenRefresher, VramLeaseGuard, import_model, select_route, verify_model,
};
use srx_proto::{ContentDigest, EgressTier, IdempotencyKey, SessionId, StandardProfile};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct CountingRefresher {
    calls: AtomicU64,
    should_fail: bool,
}

#[async_trait]
impl TokenRefresher for CountingRefresher {
    async fn refresh(&self, _account: &AccountHandle) -> Result<(), LlmError> {
        tokio::time::sleep(Duration::from_millis(20)).await;
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.should_fail {
            Err(LlmError::PermissionDenied { status: 401 })
        } else {
            Ok(())
        }
    }
}

fn short_tmp(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!("srx-{tag}-{nanos}"));
    let _ = std::fs::create_dir_all(&p);
    p
}

fn sample_req(model: &str, grammar: GrammarConstraint) -> LlmRequest {
    LlmRequest {
        session: SessionId([1u8; 16]),
        idempotency_key: IdempotencyKey([2u8; 16]),
        prefix_hash: BlobDigest(ContentDigest([3u8; 32])),
        model_id: model.to_owned(),
        intent: ModelIntent::LocalPrivate,
        cache_retention: CacheRetention::Default,
        grammar,
        max_output_tokens: 64,
        messages_json: r#"[{"role":"user","content":"ping"}]"#.to_owned(),
        declassification_receipt_b64: None,
        upstream_host: None,
        upstream_scheme: None,
        upstream_path: None,
        wire_protocol: None,
        trace_ctx: None,
    }
}

// T-INF-01: Single-flight OAuth refresh deduplicates 16 concurrent callers to 1 refresh.
#[tokio::test]
async fn oauth_single_flight_refresh() {
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
        should_fail: false,
    });
    let pool = Arc::new(StickyCredentialPool::new(refresher.clone()));
    let acct = AccountHandle("oauth-acct".to_owned());
    pool.add_account_with_kind("anthropic", acct.clone(), 1, AuthKind::OAuth)
        .await;
    assert!(matches!(
        pool.report_status(&acct, 401, None).await,
        QuarantineState::AuthExpired { .. }
    ));

    let mut tasks = Vec::new();
    for _ in 0..16 {
        let p = pool.clone();
        let a = acct.clone();
        tasks.push(tokio::spawn(async move { p.refresh_once(&a).await }));
    }
    for t in tasks {
        assert!(t.await.unwrap_or_else(|e| panic!("join: {e}")).is_ok());
    }
    assert_eq!(refresher.calls.load(Ordering::SeqCst), 1);
    assert_eq!(pool.state_of(&acct).await, Some(QuarantineState::Active));
}

// T-INF-02: HTTP 402 quarantines immediately and keeps active lease guards balanced.
#[tokio::test]
async fn http_402_billing_quarantine() {
    let pool = StickyCredentialPool::new(Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
        should_fail: false,
    }));
    let acct = AccountHandle("bill-acct".to_owned());
    pool.add_account("openai", acct.clone(), 1).await;

    let guard = pool
        .select(
            "openai",
            RotationStrategy::StickyCache,
            BlobDigest(ContentDigest([9u8; 32])),
        )
        .await
        .unwrap_or_else(|e| panic!("select: {e}"));
    assert_eq!(guard.active_count(), 1);
    drop(guard);

    assert_eq!(
        pool.report_status(&acct, 402, None).await,
        QuarantineState::Quarantined { reason_code: 402 }
    );
    assert!(matches!(
        pool.refresh_once(&acct).await,
        Err(LlmError::BillingExhausted)
    ));
    assert!(matches!(
        pool.select(
            "openai",
            RotationStrategy::LeastLoaded,
            BlobDigest(ContentDigest([9u8; 32])),
        )
        .await,
        Err(LlmError::PoolExhausted { .. })
    ));
}

// T-INF-03: StaticApiKey 401 quarantines with zero refresh; OAuth 401 refreshes once then quarantines.
#[tokio::test]
async fn static_key_401_and_oauth_401() {
    let refresher = Arc::new(CountingRefresher {
        calls: AtomicU64::new(0),
        should_fail: true,
    });
    let pool = StickyCredentialPool::new(refresher.clone());
    let static_acct = AccountHandle("static-key".to_owned());
    let oauth_acct = AccountHandle("oauth-key".to_owned());
    pool.add_account_with_kind("openai", static_acct.clone(), 1, AuthKind::StaticApiKey)
        .await;
    pool.add_account_with_kind("anthropic", oauth_acct.clone(), 1, AuthKind::OAuth)
        .await;

    let _ = pool.report_status(&static_acct, 401, None).await;
    assert!(matches!(
        pool.refresh_once(&static_acct).await,
        Err(LlmError::PermissionDenied { status: 401 })
    ));
    assert_eq!(refresher.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        pool.state_of(&static_acct).await,
        Some(QuarantineState::Quarantined { reason_code: 401 })
    );

    let _ = pool.report_status(&oauth_acct, 401, None).await;
    assert!(matches!(
        pool.refresh_once(&oauth_acct).await,
        Err(LlmError::PermissionDenied { status: 401 })
    ));
    assert_eq!(refresher.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        pool.state_of(&oauth_acct).await,
        Some(QuarantineState::Quarantined { reason_code: 401 })
    );
}

// T-INF-05: Probe rejects spoofed HTTP 200 on 8080 and Ollama `:cloud` / `remote_host` models.
#[tokio::test]
async fn rejects_spoofed_8080_and_ollama_cloud() {
    let spoof = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind spoof: {e}"));
    let spoof_port = spoof.local_addr().unwrap_or_else(|e| panic!("{e}")).port();
    let spoof_task = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut s, _)) = spoof.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nplain-html";
                let _ = s.write_all(resp.as_bytes()).await;
            }
        }
    });

    let ollama_cloud = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind ollama: {e}"));
    let cloud_port = ollama_cloud
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    let cloud_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = ollama_cloud.accept().await {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let body = r#"{"models":[{"name":"deepseek-v3:cloud"},{"name":"llama3:8b","remote_host":"https://remote.example"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let ollama_ok = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind ollama ok: {e}"));
    let ok_port = ollama_ok
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    let ok_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = ollama_ok.accept().await {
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

    let probe = LocalEndpointProbe::with_targets(
        150,
        vec![
            ("llama-server".to_owned(), spoof_port),
            ("ollama-cloud".to_owned(), cloud_port),
            ("ollama-local".to_owned(), ok_port),
        ],
    );
    let found = probe.probe_all().await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].engine, "ollama");
    assert_eq!(found[0].port, ok_port);
    assert_eq!(found[0].runtime_class, RuntimeClass::DiscoveredBestEffort);

    spoof_task.abort();
    cloud_task.abort();
    ok_task.abort();
}

// T-INF-08: CAS rejects symlink source, symlinked model, and modified sidecar/model metadata.
#[test]
fn cas_rejects_symlink_and_modified_sidecar() {
    let dir = short_tmp("cas");
    let src = dir.join("tiny.gguf");
    let weights = dir.join("weights");
    std::fs::write(&src, b"GGUF\x03\x00\x00\x00payload-bytes")
        .unwrap_or_else(|e| panic!("write gguf: {e}"));

    #[cfg(unix)]
    {
        let link = dir.join("link.gguf");
        std::os::unix::fs::symlink(&src, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(matches!(
            import_model(&link, &weights, 1),
            Err(LlmError::WeightDigestMismatch { .. })
        ));
    }

    let imported = import_model(&src, &weights, 1).unwrap_or_else(|e| panic!("import: {e}"));
    let model_path = weights.join(&imported.sha256).join("model.gguf");
    assert!(verify_model(&model_path).is_ok());

    // Tamper sidecar byte_size -> verify_model rejects.
    let sidecar_path = weights.join(&imported.sha256).join("sidecar.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sidecar_path, std::fs::Permissions::from_mode(0o600));
    }
    let sc_text = std::fs::read_to_string(&sidecar_path).unwrap_or_else(|e| panic!("{e}"));
    let mut sc_val: serde_json::Value =
        serde_json::from_str(&sc_text).unwrap_or_else(|e| panic!("{e}"));
    sc_val["byte_size"] = serde_json::json!(99999u64);
    std::fs::write(
        &sidecar_path,
        serde_json::to_vec(&sc_val).unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        verify_model(&model_path),
        Err(LlmError::WeightDigestMismatch { .. })
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

// T-INF-14: LanVpnMesh denies cloud fallback without LAN endpoint; Verify holds under AirgapLocal.
#[test]
fn lan_vpn_and_verify_hold() {
    assert!(matches!(
        select_route(
            ModelIntent::Standard,
            EgressTier::LanVpnMesh,
            None,
            false,
            None,
            StandardProfile::Hybrid,
            srx_proto::MeshPrivateScope::LocalOnly,
        ),
        RouteDecision::Deny(_)
    ));
    assert!(matches!(
        select_route(
            ModelIntent::Standard,
            EgressTier::LanVpnMesh,
            None,
            false,
            Some("http://10.0.0.5:8080"),
            StandardProfile::Hybrid,
            srx_proto::MeshPrivateScope::LocalOnly,
        ),
        RouteDecision::LanVpn(ep) if ep == "http://10.0.0.5:8080"
    ));
    assert!(matches!(
        select_route(
            ModelIntent::Verify,
            EgressTier::AirgapLocal,
            Some((RuntimeClass::SupervisedAirgap, EngineKind::LlamaServer)),
            false,
            None,
            StandardProfile::LocalOnly,
            srx_proto::MeshPrivateScope::LocalOnly,
        ),
        RouteDecision::Hold(_)
    ));
    assert!(matches!(
        select_route(
            ModelIntent::LocalPrivate,
            EgressTier::InternetRelay,
            Some((RuntimeClass::DiscoveredBestEffort, EngineKind::Ollama)),
            false,
            None,
            StandardProfile::Hybrid,
            srx_proto::MeshPrivateScope::LocalOnly,
        ),
        RouteDecision::Hold(_)
    ));
    assert!(matches!(
        select_route(
            ModelIntent::Standard,
            EgressTier::InternetRelay,
            None,
            false,
            None,
            StandardProfile::LocalOnly,
            srx_proto::MeshPrivateScope::LocalOnly,
        ),
        RouteDecision::Hold(_)
    ));
}

// T-INF-15: EditPredict cancels the active foreground CancelToken.
#[test]
fn edit_predict_cancels_foreground() {
    let fg = CancelToken::new();
    let mut state = RouterState {
        active_fg_cancel: Some(fg.clone()),
    };
    assert!(!fg.is_cancelled());
    assert!(state.cancel_foreground());
    assert!(fg.is_cancelled());
    assert!(!state.cancel_foreground());
}

// T-INF-18: HyperLocalClient sends engine-specific grammar, soft_unload, and maps VRAM/HTTP errors.
#[tokio::test]
async fn http_sse_unload_and_vram_errors() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_srv = seen.clone();

    let srv = tokio::spawn(async move {
        // 1: llama-server chat with EBNF grammar
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            seen_srv
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let body = r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":2,"completion_tokens":1}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
        // 2: llama-server soft_unload -> POST /slots/0?action=erase
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap_or(0);
            seen_srv
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
            let _ = s.write_all(resp.as_bytes()).await;
        }
        // 3: ollama soft_unload -> POST /api/chat keep_alive=0
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap_or(0);
            seen_srv
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let llama = HyperLocalClient::new(
        format!("http://127.0.0.1:{port}"),
        EngineKind::LlamaServer,
        None,
        None,
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("llama: {e}"));
    let (txt, usage) = llama
        .complete(
            &AccountHandle("local".to_owned()),
            sample_req(
                "local-gguf",
                GrammarConstraint::Ebnf("root ::= \"ok\"".to_owned()),
            ),
        )
        .await
        .unwrap_or_else(|e| panic!("complete: {e}"));
    assert_eq!(txt, "ok");
    assert_eq!(usage.input_tokens, 2);
    assert!(llama.soft_unload(2_000).await.is_ok());

    let ollama = HyperLocalClient::new(
        format!("http://127.0.0.1:{port}"),
        EngineKind::Ollama,
        None,
        Some("qwen2.5-coder:3b".to_owned()),
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("ollama: {e}"));
    assert!(ollama.soft_unload(2_000).await.is_ok());
    let _ = srv.await;

    let reqs = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(reqs.len(), 3);
    assert!(reqs[0].contains("\"grammar\""));
    assert!(reqs[1].starts_with("POST /slots/0?action=erase"));
    assert!(reqs[2].contains("\"keep_alive\":0"));

    // Verify Q8_0/Q4_0 accepted and FP16 rejected with MiB messaging.
    let mut guard = VramLeaseGuard::new(16_384);
    let ok_q4 = srx_llm::ModelResidencyRequest {
        model_label: "7b-q4".to_owned(),
        weights_mb: 4_800,
        kv_cache_q8_mb: 1_024,
        kv_quant: "Q4_0".to_owned(),
    };
    assert!(guard.admit_model(&ok_q4, 9_216, 100_000_000_000).is_ok());
    let bad = srx_llm::ModelResidencyRequest {
        kv_quant: "FP16".to_owned(),
        ..ok_q4
    };
    assert!(matches!(
        guard.admit_model(&bad, 9_216, 150_000_000_000),
        Err(LlmError::UnsupportedKvQuant { .. })
    ));
}

#[test]
fn cas_hardening_symlink_root_sidecar_sha_cap_and_reimport() {
    #[cfg(unix)]
    use srx_llm::WeightCasStore;

    let dir = short_tmp("cas-hard");
    let src = dir.join("tiny.gguf");
    std::fs::write(&src, b"GGUF\x03\x00\x00\x00hardening-bytes")
        .unwrap_or_else(|e| panic!("write gguf: {e}"));

    let real_weights = dir.join("real-weights");
    std::fs::create_dir_all(&real_weights).unwrap_or_else(|e| panic!("mkdir real: {e}"));

    #[cfg(unix)]
    {
        let link_weights = dir.join("link-weights");
        std::os::unix::fs::symlink(&real_weights, &link_weights)
            .unwrap_or_else(|e| panic!("symlink weights: {e}"));
        assert!(matches!(
            import_model(&src, &link_weights, 1),
            Err(LlmError::WeightDigestMismatch { .. })
        ));
    }

    let imported = import_model(&src, &real_weights, 1).unwrap_or_else(|e| panic!("import: {e}"));
    let entry_dir = real_weights.join(&imported.sha256);
    let model_path = entry_dir.join("model.gguf");
    let sidecar_path = entry_dir.join("sidecar.json");

    // Symlinked subdirectory inside weights_dir is ignored by model_count and default_model.
    #[cfg(unix)]
    {
        let fake_sha = "a".repeat(64);
        let fake_dir = real_weights.join(&fake_sha);
        std::os::unix::fs::symlink(&entry_dir, &fake_dir)
            .unwrap_or_else(|e| panic!("symlink entry: {e}"));
        let store = WeightCasStore::new(real_weights.clone(), 1);
        assert_eq!(store.model_count(), 1);
        assert_eq!(
            store.default_model().map(|(sha, _)| sha),
            Some(imported.sha256.clone())
        );
        let _ = std::fs::remove_file(&fake_dir);
    }

    // Tamper sidecar sha256 against parent CAS directory name -> rejected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sidecar_path, std::fs::Permissions::from_mode(0o600));
    }
    let sc_text = std::fs::read_to_string(&sidecar_path).unwrap_or_else(|e| panic!("{e}"));
    let mut sc_val: serde_json::Value =
        serde_json::from_str(&sc_text).unwrap_or_else(|e| panic!("{e}"));
    sc_val["sha256"] = serde_json::json!("b".repeat(64));
    std::fs::write(
        &sidecar_path,
        serde_json::to_vec(&sc_val).unwrap_or_else(|e| panic!("{e}")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        verify_model(&model_path),
        Err(LlmError::WeightDigestMismatch { .. })
    ));

    // Oversized sidecar (> 64 KiB) -> rejected.
    let bloated = vec![b' '; 65 * 1024];
    std::fs::write(&sidecar_path, bloated).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        verify_model(&model_path),
        Err(LlmError::WeightDigestMismatch { .. })
    ));

    // Re-importing after sidecar tampering must NOT take the idempotent shortcut and must repair it.
    let reimported =
        import_model(&src, &real_weights, 1).unwrap_or_else(|e| panic!("reimport: {e}"));
    assert_eq!(reimported.sha256, imported.sha256);
    assert!(verify_model(&model_path).is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_hardening_proxy_headers_unload_timeout_line_cap_and_eof_ndjson() {
    // 1. Proxy rejects invalid upstream_host and blank declassification_receipt_b64.
    let proxy = HyperLocalClient::new(
        "http://127.0.0.1:9".to_owned(),
        EngineKind::Proxy,
        None,
        None,
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("proxy: {e}"));
    let mut bad_host = sample_req("m", GrammarConstraint::None);
    bad_host.upstream_host = Some("api.example.com/evil".to_owned());
    bad_host.declassification_receipt_b64 = Some("valid-receipt".to_owned());
    assert!(matches!(
        proxy
            .complete(&AccountHandle("a".to_owned()), bad_host)
            .await,
        Err(LlmError::TransportFailed { .. })
    ));
    let mut blank_receipt = sample_req("m", GrammarConstraint::None);
    blank_receipt.upstream_host = Some("api.example.com".to_owned());
    blank_receipt.declassification_receipt_b64 = Some("   ".to_owned());
    assert!(matches!(
        proxy
            .complete(&AccountHandle("a".to_owned()), blank_receipt)
            .await,
        Err(LlmError::AirgapBlocked)
    ));

    // 2. soft_unload honors timeout_ms against a stalling listener.
    let stall_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind stall: {e}"));
    let stall_port = stall_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    let stall_task = tokio::spawn(async move {
        if let Ok((_sock, _)) = stall_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
    let llama_stall = HyperLocalClient::new(
        format!("http://127.0.0.1:{stall_port}"),
        EngineKind::LlamaServer,
        None,
        None,
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("llama_stall: {e}"));
    assert!(matches!(
        llama_stall.soft_unload(50).await,
        Err(LlmError::UnloadTimeout { timeout_ms: 50 })
    ));
    stall_task.abort();

    // 3. stream() rejects an unterminated > 1 MiB line.
    let big_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind big: {e}"));
    let big_port = big_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    let big_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = big_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let body = vec![b'x'; 1024 * 1024 + 64];
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(hdr.as_bytes()).await;
            let _ = s.write_all(&body).await;
        }
    });
    let big_client = HyperLocalClient::new(
        format!("http://127.0.0.1:{big_port}"),
        EngineKind::LlamaServer,
        None,
        None,
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("big_client: {e}"));
    let mut rx = big_client
        .stream(
            &AccountHandle("local".to_owned()),
            sample_req("m", GrammarConstraint::None),
            CancelToken::new(),
        )
        .await
        .unwrap_or_else(|e| panic!("stream big: {e}"));
    let first = rx.recv().await;
    assert!(matches!(first, Some(Err(LlmError::TransportFailed { .. }))));
    big_task.abort();

    // 4. stream() decodes a trailing Ollama NDJSON done line with no trailing newline.
    let eof_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind eof: {e}"));
    let eof_port = eof_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    let eof_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = eof_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let body = r#"{"message":{"content":"eof-ok"},"done":true,"prompt_eval_count":3,"eval_count":2}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let ollama_eof = HyperLocalClient::new(
        format!("http://127.0.0.1:{eof_port}"),
        EngineKind::Ollama,
        None,
        Some("qwen".to_owned()),
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("ollama_eof: {e}"));
    let mut rx = ollama_eof
        .stream(
            &AccountHandle("local".to_owned()),
            sample_req("qwen", GrammarConstraint::None),
            CancelToken::new(),
        )
        .await
        .unwrap_or_else(|e| panic!("stream eof: {e}"));
    let chunk = rx
        .recv()
        .await
        .unwrap_or_else(|| panic!("missing eof chunk"))
        .unwrap_or_else(|e| panic!("eof chunk err: {e}"));
    assert_eq!(chunk.text_delta, "eof-ok");
    assert!(chunk.done);
    assert_eq!(chunk.usage.map(|u| u.output_tokens), Some(2));
    eof_task.abort();
}

/// Ollama sends `{"error":"..."}` as a stream line when the model runner stops.
#[tokio::test]
async fn ollama_error_line_fails_the_stream() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("{e}"))
        .port();
    let server = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let body = concat!(
                r#"{"message":{"content":"The answer is"},"done":false}"#,
                "\n",
                r#"{"error":"model runner has unexpectedly stopped"}"#,
                "\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let client = HyperLocalClient::new(
        format!("http://127.0.0.1:{port}"),
        EngineKind::Ollama,
        None,
        Some("qwen".to_owned()),
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("client: {e}"));
    let mut rx = client
        .stream(
            &AccountHandle("local".to_owned()),
            sample_req("qwen", GrammarConstraint::None),
            CancelToken::new(),
        )
        .await
        .unwrap_or_else(|e| panic!("stream: {e}"));
    let first = rx.recv().await;
    assert!(
        matches!(&first, Some(Ok(chunk)) if chunk.text_delta == "The answer is" && !chunk.done),
        "{first:?}"
    );
    let second = rx.recv().await;
    assert!(
        matches!(&second, Some(Err(LlmError::TransportFailed { detail }))
            if detail.contains("model runner has unexpectedly stopped")),
        "{second:?}"
    );
    assert!(rx.recv().await.is_none(), "no chunk follows the error");
    server.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn worker_client_wakes_pending_calls_on_disconnect() {
    use srx_llm::SrxdWorkerClient;
    use srx_proto::{
        ClientHello, ProtoVersion, Ready, ServerHandshakeReply, ServerHello, decode_handshake_msg,
        encode_handshake_msg,
    };
    use tokio::net::UnixListener;

    let dir = short_tmp("cli-disc");
    let sock_path = dir.join("w.sock");
    let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind uds: {e}"));
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("chmod uds: {e}"));

    let srv = tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let mut len_buf = [0u8; 4];
        if s.read_exact(&mut len_buf).await.is_err() {
            return;
        }
        let body_len = u32::from_le_bytes(len_buf) as usize;
        let mut buf = vec![0u8; 4 + body_len];
        buf[..4].copy_from_slice(&len_buf);
        if s.read_exact(&mut buf[4..]).await.is_err() {
            return;
        }
        let Ok(_hello) = decode_handshake_msg::<ClientHello>(&buf) else {
            return;
        };
        let reply = ServerHandshakeReply::Ok(ServerHello {
            negotiated: ProtoVersion::CURRENT,
            daemon_nonce: [7u8; 32],
            requires_reconnect_mac: false,
            session_caps: 0,
        });
        let Ok(bytes) = encode_handshake_msg(&reply) else {
            return;
        };
        if s.write_all(&bytes).await.is_err() {
            return;
        }
        if s.read_exact(&mut len_buf).await.is_err() {
            return;
        }
        let body_len = u32::from_le_bytes(len_buf) as usize;
        let mut rbuf = vec![0u8; 4 + body_len];
        rbuf[..4].copy_from_slice(&len_buf);
        if s.read_exact(&mut rbuf[4..]).await.is_err() {
            return;
        }
        let Ok(_ready) = decode_handshake_msg::<Ready>(&rbuf) else {
            return;
        };
        // Read the RPC request frame and drop the socket without replying.
        let mut hdr = [0u8; 16];
        let _ = s.read(&mut hdr).await;
        drop(s);
    });

    let (client, _inbound_rx) = SrxdWorkerClient::connect(&sock_path)
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    let call_res: Result<serde_json::Value, LlmError> = tokio::time::timeout(
        Duration::from_secs(1),
        client.call_json(srx_proto::rpc_kind::CMD_LLM_STATUS, &serde_json::json!({})),
    )
    .await
    .unwrap_or_else(|_| panic!("call_json hung after server disconnect"));
    assert!(matches!(call_res, Err(LlmError::TransportFailed { .. })));

    let _ = srv.await;
    let _ = std::fs::remove_dir_all(&dir);
}

async fn spawn_mock_http_json(
    expected_path_prefix: &'static str,
    status: &'static str,
    content_type: &'static str,
    body: &'static str,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind mock server: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("mock addr: {e}"))
        .port();
    let task = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let resp = if first.contains(expected_path_prefix) {
                format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned()
            };
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    (port, task)
}

#[tokio::test]
async fn probe_fingerprints_2026_runners_within_budget_and_rejects_spoofs() {
    let (sglang_port, t1) = spawn_mock_http_json(
        "GET /v1/models ",
        "200 OK",
        "application/json",
        r#"{"data":[{"id":"qwen","owned_by":"sglang"}]}"#,
    )
    .await;
    let (dmr_port, t2) = spawn_mock_http_json(
        "GET /engines/llama.cpp/v1/models ",
        "200 OK",
        "application/json",
        r#"{"data":[{"id":"ai/qwen2.5-coder","owned_by":"docker"}]}"#,
    )
    .await;
    let (kt_port, t3) = spawn_mock_http_json(
        "GET /v1/models ",
        "200 OK",
        "application/json",
        r#"{"data":[{"id":"deepseek-r1","owned_by":"ktransformers"}]}"#,
    )
    .await;
    let (omlx_port, t4) = spawn_mock_http_json(
        "GET /v1/models ",
        "200 OK",
        "application/json",
        r#"{"data":[{"id":"qwen3-4b","owned_by":"omlx"}]}"#,
    )
    .await;
    let (vmlx_port, t5) = spawn_mock_http_json(
        "GET /v1/models ",
        "200 OK",
        "application/json",
        r#"{"data":[{"id":"qwen3-4b","owned_by":"vllm-mlx"}]}"#,
    )
    .await;
    let (spoof_port, t6) = spawn_mock_http_json(
        "GET /engines/",
        "200 OK",
        "text/html",
        "<html>not a model runner</html>",
    )
    .await;

    let probe = LocalEndpointProbe::with_targets(
        150,
        vec![
            ("sglang".to_owned(), sglang_port),
            ("docker-model-runner".to_owned(), dmr_port),
            ("ktransformers".to_owned(), kt_port),
            ("omlx".to_owned(), omlx_port),
            ("vllm".to_owned(), vmlx_port),
            ("docker-model-runner".to_owned(), spoof_port),
        ],
    );
    let found = probe.probe_all().await;
    assert_eq!(found.len(), 5, "unexpected probe results: {found:?}");
    let by_port: std::collections::BTreeMap<u16, &str> =
        found.iter().map(|e| (e.port, e.engine.as_str())).collect();
    assert_eq!(by_port.get(&sglang_port).copied(), Some("sglang"));
    assert_eq!(by_port.get(&dmr_port).copied(), Some("docker-model-runner"));
    assert_eq!(by_port.get(&kt_port).copied(), Some("ktransformers"));
    assert_eq!(by_port.get(&omlx_port).copied(), Some("omlx"));
    assert_eq!(by_port.get(&vmlx_port).copied(), Some("vllm-mlx"));
    assert!(!by_port.contains_key(&spoof_port));
    assert!(
        found
            .iter()
            .all(|e| e.runtime_class == RuntimeClass::DiscoveredBestEffort)
    );

    for t in [t1, t2, t3, t4, t5, t6] {
        t.abort();
    }
}

#[tokio::test]
async fn http_client_routes_2026_engine_slugs_and_docker_model_runner_path() {
    assert_eq!(EngineKind::parse_slug("sglang"), Some(EngineKind::Sglang));
    assert_eq!(EngineKind::parse_slug("omlx"), Some(EngineKind::Omlx));
    assert_eq!(
        EngineKind::parse_slug("vllm-mlx"),
        Some(EngineKind::VllmMlx)
    );
    assert_eq!(
        EngineKind::parse_slug("docker-model-runner"),
        Some(EngineKind::DockerModelRunner)
    );
    assert_eq!(
        EngineKind::parse_slug("dmr"),
        Some(EngineKind::DockerModelRunner)
    );
    assert_eq!(
        EngineKind::parse_slug("ktransformers"),
        Some(EngineKind::Ktransformers)
    );
    assert_eq!(
        EngineKind::parse_slug("ramalama"),
        Some(EngineKind::LlamaServer)
    );
    assert_eq!(
        EngineKind::parse_slug("ik_llama.cpp"),
        Some(EngineKind::LlamaServer)
    );

    let (dmr_port, dmr_srv) = spawn_mock_http_json(
        "POST /engines/llama.cpp/v1/chat/completions ",
        "200 OK",
        "application/json",
        r#"{"choices":[{"message":{"content":"dmr-ok"}}],"usage":{"prompt_tokens":4,"completion_tokens":2}}"#,
    )
    .await;
    let dmr = HyperLocalClient::new(
        format!("http://127.0.0.1:{dmr_port}"),
        EngineKind::DockerModelRunner,
        None,
        Some("ai/qwen2.5-coder".to_owned()),
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("dmr client: {e}"));
    let (dmr_text, _) = dmr
        .complete(
            &AccountHandle("local".to_owned()),
            sample_req("ai/qwen2.5-coder", GrammarConstraint::None),
        )
        .await
        .unwrap_or_else(|e| panic!("dmr complete: {e}"));
    assert_eq!(dmr_text, "dmr-ok");

    let (sg_port, sg_srv) = spawn_mock_http_json(
        "POST /v1/chat/completions ",
        "200 OK",
        "application/json",
        r#"{"choices":[{"message":{"content":"sg-ok"}}],"usage":{"prompt_tokens":4,"completion_tokens":2}}"#,
    )
    .await;
    let sg = HyperLocalClient::new(
        format!("http://127.0.0.1:{sg_port}"),
        EngineKind::Sglang,
        None,
        Some("qwen".to_owned()),
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("sglang client: {e}"));
    let (sg_text, _) = sg
        .complete(
            &AccountHandle("local".to_owned()),
            sample_req("qwen", GrammarConstraint::None),
        )
        .await
        .unwrap_or_else(|e| panic!("sglang complete: {e}"));
    assert_eq!(sg_text, "sg-ok");

    dmr_srv.abort();
    sg_srv.abort();
}

#[tokio::test]
async fn probe_and_http_client_support_mistral_rs_without_shadowing_lm_studio() {
    assert_eq!(EngineKind::MistralRs.as_str(), "mistral-rs");
    for slug in ["mistral-rs", "mistral_rs", "mistral.rs", "mistralrs"] {
        assert_eq!(EngineKind::parse_slug(slug), Some(EngineKind::MistralRs));
    }

    let (mrs_port, t1) = spawn_mock_http_json(
        "GET /v1/models ",
        "200 OK",
        "application/json",
        r#"{"data":[{"id":"default","owned_by":"mistral.rs"}]}"#,
    )
    .await;
    let (lms_port, t2) = spawn_mock_http_json(
        "GET /v1/models ",
        "200 OK",
        "application/json",
        r#"{"data":[{"id":"qwen","owned_by":"organization_owner"}]}"#,
    )
    .await;
    let (mrs_hint_port, t3) = spawn_mock_http_json(
        "GET /v1/models ",
        "200 OK",
        "application/json",
        r#"{"data":[{"id":"default","owned_by":"local"}]}"#,
    )
    .await;

    let probe = LocalEndpointProbe::with_targets(
        150,
        vec![
            ("lm-studio".to_owned(), mrs_port),
            ("lm-studio".to_owned(), lms_port),
            ("mistral-rs".to_owned(), mrs_hint_port),
        ],
    );
    let found = probe.probe_all().await;
    assert_eq!(found.len(), 3, "unexpected probe results: {found:?}");
    let by_port: std::collections::BTreeMap<u16, &str> =
        found.iter().map(|e| (e.port, e.engine.as_str())).collect();
    assert_eq!(by_port.get(&mrs_port).copied(), Some("mistral-rs"));
    assert_eq!(by_port.get(&lms_port).copied(), Some("lm-studio"));
    assert_eq!(by_port.get(&mrs_hint_port).copied(), Some("mistral-rs"));
    assert!(
        found
            .iter()
            .all(|e| e.runtime_class == RuntimeClass::DiscoveredBestEffort)
    );

    let (chat_port, chat_srv) = spawn_mock_http_json(
        "POST /v1/chat/completions ",
        "200 OK",
        "application/json",
        r#"{"choices":[{"message":{"content":"mistralrs-ok"}}],"usage":{"prompt_tokens":4,"completion_tokens":2}}"#,
    )
    .await;
    let mrs = HyperLocalClient::new(
        format!("http://127.0.0.1:{chat_port}"),
        EngineKind::MistralRs,
        None,
        Some("default".to_owned()),
        None,
        0,
    )
    .unwrap_or_else(|e| panic!("mistral-rs client: {e}"));
    let (mrs_text, _) = mrs
        .complete(
            &AccountHandle("local".to_owned()),
            sample_req("default", GrammarConstraint::None),
        )
        .await
        .unwrap_or_else(|e| panic!("mistral-rs complete: {e}"));
    assert_eq!(mrs_text, "mistralrs-ok");

    for t in [t1, t2, t3, chat_srv] {
        t.abort();
    }
}
