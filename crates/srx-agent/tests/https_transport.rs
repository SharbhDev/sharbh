//! HTTPS provider routes through `srx-proxy` (`C-01`): local TLS server plus test CA only.

#![forbid(unsafe_code)]

use ed25519_dalek::SigningKey;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::PrivateKeyDer;
use srx_agent::{
    AccountHandle, CacheRetention, CancelToken, GrammarConstraint, HttpsRoute, LlmError,
    LlmRequest, LlmTransport, LoopbackProxyTransport, ModelIntent, StreamEvent, WireProtocol,
};
use srx_proto::{EgressTier, IdempotencyKey, SessionId};
use srx_sandbox::InMemoryBrokerResolver;
use srx_sandbox::proxy_server::{ProxyRunConfig, run_proxy_with_options};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FAKE_KEY: &str = "test-provider-key-0123456789";
const SEED: [u8; 32] = [7u8; 32];

struct TestPki {
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
}

fn test_pki(names: &[&str]) -> Result<TestPki, Box<dyn std::error::Error>> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "srx-test-ca");
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_params =
        CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())?;
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let leaf = leaf_params.signed_by(&leaf_key, &issuer)?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::try_from(leaf_key.serialize_der())?,
        )?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone())?;
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TestPki {
        server: Arc::new(server),
        client: Arc::new(client),
    })
}

/// One-connection TLS provider that records the request and replays SSE `frames`.
async fn fake_provider(
    server: Arc<rustls::ServerConfig>,
    frames: Vec<&'static str>,
    gap: Duration,
) -> Result<(SocketAddr, Arc<Mutex<String>>), Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(String::new()));
    let seen_task = Arc::clone(&seen);
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(server).accept(tcp).await else {
            return;
        };
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let Ok(n) = tls.read(&mut buf).await else {
                return;
            };
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&req);
            let Some((head, body)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            let want = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if body.len() >= want {
                break;
            }
        }
        *seen_task.lock().unwrap_or_else(|e| e.into_inner()) =
            String::from_utf8_lossy(&req).into_owned();
        let head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        if tls.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        for frame in frames {
            tokio::time::sleep(gap).await;
            if tls.write_all(frame.as_bytes()).await.is_err() || tls.flush().await.is_err() {
                return;
            }
        }
        let _ = tls.shutdown().await;
    });
    Ok((addr, seen))
}

/// Runs the real scoped proxy in process, trusting `tls` and dialing `upstream`.
async fn start_proxy(
    route: &HttpsRoute,
    tls: Option<Arc<rustls::ClientConfig>>,
    upstream: SocketAddr,
) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let cfg: ProxyRunConfig =
        serde_json::from_str(&route.proxy_config_json(SessionId([1u8; 16]))?)?;
    let mut resolver = InMemoryBrokerResolver::new();
    resolver.insert("keychain://sharbh/test", FAKE_KEY)?;
    let pubkey = SigningKey::from_bytes(&SEED).verifying_key().to_bytes();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(run_proxy_with_options(
        cfg,
        pubkey,
        Some(Arc::new(resolver)),
        tls,
        Some(upstream),
        move |addr| {
            let _ = tx.send(addr);
        },
    ));
    Ok(rx.await?)
}

fn request() -> LlmRequest {
    LlmRequest {
        session: SessionId([1u8; 16]),
        idempotency_key: IdempotencyKey([2u8; 16]),
        prefix_hash: srx_agent::BlobDigest(srx_proto::ContentDigest([0u8; 32])),
        model_id: "test-model".to_owned(),
        intent: ModelIntent::Standard,
        cache_retention: CacheRetention::Default,
        grammar: GrammarConstraint::None,
        max_output_tokens: 64,
        messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
        tools_json: None,
        trace_ctx: None,
    }
}

fn account() -> AccountHandle {
    AccountHandle("acct-1".to_owned())
}

fn internet_route(provider: &str) -> Result<HttpsRoute, LlmError> {
    Ok(HttpsRoute::preset(provider)?
        .with_credential("keychain://sharbh/test")?
        .with_egress(EgressTier::InternetRelay))
}

const ANTHROPIC_FRAMES: [&str; 4] = [
    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":12,\"output_tokens\":1}}}\n\n",
    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n",
    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\"}}\n\n",
    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n",
];

const OPENAI_FRAMES: [&str; 3] = [
    "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n",
    "data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":2}}\n\n",
    "data: [DONE]\n\n",
];

// Content frames that carry `finish_reason: null` (so the server uses the
// field), then a connection-close with no finish_reason value and no `[DONE]`:
// a cut connection-close stream (issue #2136).
const OPENAI_CUT_FRAMES: [&str; 2] = [
    "data: {\"choices\":[{\"delta\":{\"content\":\"The full \"},\"finish_reason\":null}]}\n\n",
    "data: {\"choices\":[{\"delta\":{\"content\":\"answer.\"},\"finish_reason\":null}]}\n\n",
];

// A finish_reason frame with no trailing `[DONE]`, then the server closes:
// a valid Connection-close end that must still complete (issue #2136 guard).
const OPENAI_FINISH_NO_DONE_FRAMES: [&str; 2] = [
    "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"},\"finish_reason\":null}]}\n\n",
    "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
];

fn text_of(chunks: &[srx_agent::StreamChunk]) -> String {
    chunks.iter().map(|c| c.text_delta.as_str()).collect()
}

#[tokio::test]
async fn anthropic_turn_streams_over_tls_with_proxy_injected_key() -> TestResult {
    let pki = test_pki(&["api.anthropic.com"])?;
    let (upstream, seen) = fake_provider(
        pki.server,
        ANTHROPIC_FRAMES.to_vec(),
        Duration::from_millis(1),
    )
    .await?;
    let route = internet_route("anthropic")?;
    let proxy = start_proxy(&route, Some(pki.client), upstream).await?;
    let transport = route.transport(proxy, SEED)?;

    let (chunks, usage) = transport
        .stream(&account(), request(), CancelToken::new())
        .await?;

    assert_eq!(text_of(&chunks), "Hello");
    assert_eq!(usage.input_tokens, 12);
    assert_eq!(usage.output_tokens, 5);
    let sent = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(sent.starts_with("POST /v1/messages HTTP/1.1\r\n"), "{sent}");
    let lower = sent.to_ascii_lowercase();
    assert!(lower.contains("host: api.anthropic.com\r\n"));
    assert!(lower.contains("anthropic-version: 2023-06-01\r\n"));
    assert!(sent.contains(&format!("x-api-key: {FAKE_KEY}\r\n")));
    assert!(!lower.contains("x-srx-"), "internal headers leaked: {sent}");
    Ok(())
}

#[tokio::test]
async fn openai_compatible_base_url_keeps_its_path_prefix() -> TestResult {
    let pki = test_pki(&["openrouter.ai"])?;
    let (upstream, seen) =
        fake_provider(pki.server, OPENAI_FRAMES.to_vec(), Duration::from_millis(1)).await?;
    let route =
        HttpsRoute::from_base_url("https://openrouter.ai/api/v1", WireProtocol::OpenAiChat)?
            .with_credential("keychain://sharbh/test")?
            .with_egress(EgressTier::InternetRelay);
    let proxy = start_proxy(&route, Some(pki.client), upstream).await?;
    let transport = route.transport(proxy, SEED)?;

    let mut handle = transport
        .stream_events(&account(), request(), CancelToken::new())
        .await?;
    let mut text = String::new();
    while let Some(ev) = handle.recv().await {
        match ev? {
            StreamEvent::Delta(chunk) => text.push_str(&chunk.text_delta),
            StreamEvent::Done(_) => break,
            _ => {}
        }
    }

    assert_eq!(text, "Hello");
    let sent = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        sent.starts_with("POST /api/v1/chat/completions HTTP/1.1\r\n"),
        "{sent}"
    );
    assert!(sent.contains(&format!("authorization: Bearer {FAKE_KEY}\r\n")));
    assert!(
        sent.contains("\"max_tokens\":"),
        "compatible servers keep max_tokens: {sent}"
    );
    Ok(())
}

#[tokio::test]
async fn openai_endpoint_receives_the_current_output_limit_field() -> TestResult {
    let pki = test_pki(&["api.openai.com"])?;
    let (upstream, seen) =
        fake_provider(pki.server, OPENAI_FRAMES.to_vec(), Duration::from_millis(1)).await?;
    let route = internet_route("openai")?;
    let proxy = start_proxy(&route, Some(pki.client), upstream).await?;

    let (chunks, _) = route
        .transport(proxy, SEED)?
        .stream(&account(), request(), CancelToken::new())
        .await?;

    assert_eq!(text_of(&chunks), "Hello");
    let sent = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(sent.contains("\"max_completion_tokens\":"), "{sent}");
    assert!(!sent.contains("\"max_tokens\":"), "{sent}");
    Ok(())
}

#[tokio::test]
async fn untrusted_provider_certificate_is_refused() -> TestResult {
    let pki = test_pki(&["api.anthropic.com"])?;
    let (upstream, seen) = fake_provider(
        pki.server,
        ANTHROPIC_FRAMES.to_vec(),
        Duration::from_millis(1),
    )
    .await?;
    let route = internet_route("anthropic")?;
    // Default trust store (webpki roots): the test CA must not be accepted.
    let proxy = start_proxy(&route, None, upstream).await?;
    let transport = route.transport(proxy, SEED)?;

    let res = transport
        .stream(&account(), request(), CancelToken::new())
        .await;

    assert!(
        matches!(res, Err(LlmError::TransportFailed { .. })),
        "{res:?}"
    );
    assert!(seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    Ok(())
}

#[test]
fn default_egress_tier_is_airgap_and_refuses_https() -> TestResult {
    let route = HttpsRoute::preset("anthropic")?;
    assert_eq!(route.egress(), EgressTier::AirgapLocal);
    assert!(route.proxy_config_json(SessionId([1u8; 16])).is_err());
    Ok(())
}

#[test]
fn route_rejects_plaintext_urls_and_raw_secrets() -> TestResult {
    use WireProtocol::OpenAiChat;
    for bad in [
        "http://api.openai.com/v1",
        "https://user:pw@api.openai.com/v1",
        "https://api.openai.com/v1?x=1",
        "https:///v1",
        "https://api.openai.com/v1/../admin",
        "https://api.openai.com/v1\r\nX: y",
    ] {
        assert!(HttpsRoute::from_base_url(bad, OpenAiChat).is_err(), "{bad}");
    }
    assert!(
        HttpsRoute::preset("openai")?
            .with_credential("sk-raw-secret-value")
            .is_err()
    );
    // The spawned proxy resolves keychain references only; fail before the run starts.
    for unresolvable in [
        "op://Engineering/Linear/api_key",
        "aws://us-east-1/sharbh/key",
    ] {
        assert!(
            HttpsRoute::preset("openai")?
                .with_credential(unresolvable)
                .is_err(),
            "{unresolvable}"
        );
    }
    assert!(HttpsRoute::preset("nope").is_err());
    Ok(())
}

#[test]
fn proxy_config_carries_only_the_secret_reference() -> TestResult {
    let json = internet_route("openai")?.proxy_config_json(SessionId([1u8; 16]))?;
    assert!(json.contains("keychain://sharbh/test"));
    assert!(!json.contains(FAKE_KEY));
    let cfg: ProxyRunConfig = serde_json::from_str(&json)?;
    assert_eq!(cfg.upstream_base_url, "https://api.openai.com");
    assert_eq!(cfg.proxy.allowlist.len(), 1);
    assert_eq!(cfg.proxy.allowlist[0].path_prefix, "/v1/chat/completions");
    Ok(())
}

async fn slow_loopback(
    frames: Vec<&'static str>,
    gap: Duration,
) -> Result<u16, Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        let head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        if sock.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        for frame in frames {
            tokio::time::sleep(gap).await;
            if sock.write_all(frame.as_bytes()).await.is_err() {
                return;
            }
        }
    });
    Ok(port)
}

#[tokio::test]
async fn batch_stream_timeout_is_idle_based_not_total() -> TestResult {
    let mut frames = vec![OPENAI_FRAMES[0]; 8];
    frames.push(OPENAI_FRAMES[2]);
    let port = slow_loopback(frames, Duration::from_millis(60)).await?;
    let transport = LoopbackProxyTransport::new("127.0.0.1", port)?
        .with_idle_timeout(Duration::from_millis(300));

    let (chunks, _) = transport
        .stream(&account(), request(), CancelToken::new())
        .await?;

    assert_eq!(text_of(&chunks), "Hel".repeat(8));
    Ok(())
}

#[tokio::test]
async fn stalled_batch_stream_times_out() -> TestResult {
    let port = slow_loopback(vec![OPENAI_FRAMES[0]], Duration::from_secs(5)).await?;
    let transport = LoopbackProxyTransport::new("127.0.0.1", port)?
        .with_idle_timeout(Duration::from_millis(100));

    let res = transport
        .stream(&account(), request(), CancelToken::new())
        .await;

    assert!(
        matches!(res, Err(LlmError::TransportFailed { .. })),
        "{res:?}"
    );
    Ok(())
}

#[tokio::test]
async fn custom_https_port_is_forwarded_in_upstream_host_header() -> TestResult {
    let pki = test_pki(&["proxy.example.test"])?;
    let (upstream, seen) =
        fake_provider(pki.server, OPENAI_FRAMES.to_vec(), Duration::from_millis(1)).await?;
    let route = HttpsRoute::from_base_url(
        "https://proxy.example.test:8443/v1",
        WireProtocol::OpenAiChat,
    )?
    .with_credential("keychain://sharbh/test")?
    .with_egress(EgressTier::InternetRelay);
    let proxy = start_proxy(&route, Some(pki.client), upstream).await?;

    let (chunks, _) = route
        .transport(proxy, SEED)?
        .stream(&account(), request(), CancelToken::new())
        .await?;

    assert_eq!(text_of(&chunks), "Hello");
    let sent = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let lower = sent.to_ascii_lowercase();
    assert!(
        lower.contains("host: proxy.example.test:8443\r\n"),
        "custom port missing from upstream Host header: {sent}"
    );

    // Even if a loopback client omits `:8443`, `srx-proxy` canonicalizes Host for RemoteHttps.
    let pki2 = test_pki(&["proxy.example.test"])?;
    let (upstream2, seen2) = fake_provider(
        pki2.server,
        OPENAI_FRAMES.to_vec(),
        Duration::from_millis(1),
    )
    .await?;
    let proxy2 = start_proxy(&route, Some(pki2.client), upstream2).await?;
    let transport_without_port =
        LoopbackProxyTransport::new(&proxy2.ip().to_string(), proxy2.port())?
            .with_protocol(WireProtocol::OpenAiChat)
            .with_upstream_host("proxy.example.test")?
            .with_request_path("/v1/chat/completions")?
            .with_receipt_seed(SEED);
    let (chunks2, _) = transport_without_port
        .stream(&account(), request(), CancelToken::new())
        .await?;
    assert_eq!(text_of(&chunks2), "Hello");
    let sent2 = seen2.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        sent2
            .to_ascii_lowercase()
            .contains("host: proxy.example.test:8443\r\n"),
        "srx-proxy must canonicalize Host port for RemoteHttps: {sent2}"
    );
    Ok(())
}

#[test]
fn catalog_provider_presets_resolve_to_pinned_https_routes() -> TestResult {
    use srx_agent::PRESET_PROVIDERS;

    assert!(PRESET_PROVIDERS.len() >= 20);
    for &name in PRESET_PROVIDERS {
        let route = HttpsRoute::preset(name)?;
        assert_eq!(route.egress(), EgressTier::AirgapLocal, "{name}");
        let json = route
            .with_credential("keychain://sharbh/test")?
            .with_egress(EgressTier::InternetRelay)
            .proxy_config_json(SessionId([2u8; 16]))?;
        let cfg: ProxyRunConfig = serde_json::from_str(&json)?;
        assert!(cfg.upstream_base_url.starts_with("https://"), "{name}");
        assert_eq!(cfg.proxy.allowlist.len(), 1, "{name}");
    }

    let check_path = |provider: &str, expected_host: &str, expected_path: &str| -> TestResult {
        let json = HttpsRoute::preset(provider)?
            .with_credential("keychain://sharbh/test")?
            .with_egress(EgressTier::InternetRelay)
            .proxy_config_json(SessionId([3u8; 16]))?;
        let cfg: ProxyRunConfig = serde_json::from_str(&json)?;
        assert_eq!(cfg.proxy.allowlist[0].host, expected_host);
        assert_eq!(cfg.proxy.allowlist[0].path_prefix, expected_path);
        Ok(())
    };
    check_path("anthropic", "api.anthropic.com", "/v1/messages")?;
    check_path("openai", "api.openai.com", "/v1/chat/completions")?;
    check_path("openrouter", "openrouter.ai", "/api/v1/chat/completions")?;
    check_path(
        "google",
        "generativelanguage.googleapis.com",
        "/v1beta/openai/chat/completions",
    )?;
    check_path(
        "gemini",
        "generativelanguage.googleapis.com",
        "/v1beta/openai/chat/completions",
    )?;
    check_path("groq", "api.groq.com", "/openai/v1/chat/completions")?;
    check_path(
        "fireworks",
        "api.fireworks.ai",
        "/inference/v1/chat/completions",
    )?;
    check_path("perplexity", "api.perplexity.ai", "/chat/completions")?;
    check_path("xai", "api.x.ai", "/v1/chat/completions")?;
    check_path("deepseek", "api.deepseek.com", "/v1/chat/completions")?;
    check_path(
        "huggingface",
        "router.huggingface.co",
        "/v1/chat/completions",
    )?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn route_proxy_passes_parent_pid_watcher_flag() -> TestResult {
    use srx_agent::RouteProxy;
    use std::os::unix::fs::PermissionsExt;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "srx-route-proxy-pid-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    let argv_file = dir.join("argv.txt");
    let stub = dir.join("fake-proxy");
    std::fs::write(
        &stub,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '{{\"listen_addr\":\"127.0.0.1:1\"}}\\n'\nsleep 30\n",
            argv_file.display()
        ),
    )?;
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700))?;

    let route = internet_route("openai")?;
    let (proxy, _transport) = RouteProxy::spawn(&route, &stub, SessionId([4u8; 16])).await?;
    let argv = std::fs::read_to_string(&argv_file)?;
    drop(proxy);
    let _ = std::fs::remove_dir_all(&dir);

    let lines: Vec<&str> = argv.lines().collect();
    let idx = lines
        .iter()
        .position(|line| *line == "--parent-pid")
        .ok_or("missing --parent-pid in RouteProxy::spawn args")?;
    assert_eq!(
        lines.get(idx + 1).copied(),
        Some(std::process::id().to_string().as_str())
    );
    Ok(())
}

#[tokio::test]
async fn cut_openai_stream_reports_transport_error_not_completion() -> TestResult {
    // The server sends content with `finish_reason: null` in each frame, then
    // closes before any finish_reason value and without `[DONE]`. The turn must
    // fail as a transport error, not complete with a half answer (issue #2136).
    let port = slow_loopback(OPENAI_CUT_FRAMES.to_vec(), Duration::from_millis(1)).await?;
    let transport = LoopbackProxyTransport::new("127.0.0.1", port)?;

    let mut handle = transport
        .stream_events(&account(), request(), CancelToken::new())
        .await?;

    let mut saw_done = false;
    let mut err_detail: Option<String> = None;
    while let Some(ev) = handle.recv().await {
        match ev {
            Ok(StreamEvent::Done(_)) => saw_done = true,
            Ok(_) => {}
            Err(LlmError::TransportFailed { detail }) => {
                err_detail = Some(detail);
                break;
            }
            Err(other) => panic!("unexpected stream error: {other:?}"),
        }
    }

    assert!(!saw_done, "a cut stream must not report a completed turn");
    let Some(detail) = err_detail else {
        panic!("a cut stream must yield a transport error");
    };
    // `model_failure_note` maps a "stream closed" detail to the user note
    // "The model answer stopped early. Retry." and exit 1.
    assert!(
        detail.starts_with("stream closed"),
        "cut detail must map to the stopped-early note: {detail}"
    );
    Ok(())
}

#[tokio::test]
async fn openai_finish_reason_without_done_still_completes() -> TestResult {
    // A finish_reason frame with no trailing `[DONE]` is a valid end, so a
    // provider that omits `[DONE]` keeps working (issue #2136 guard).
    let port = slow_loopback(
        OPENAI_FINISH_NO_DONE_FRAMES.to_vec(),
        Duration::from_millis(1),
    )
    .await?;
    let transport = LoopbackProxyTransport::new("127.0.0.1", port)?;

    let mut handle = transport
        .stream_events(&account(), request(), CancelToken::new())
        .await?;

    let mut text = String::new();
    let mut saw_done = false;
    while let Some(ev) = handle.recv().await {
        match ev {
            Ok(StreamEvent::Delta(chunk)) => text.push_str(&chunk.text_delta),
            Ok(StreamEvent::Done(_)) => {
                saw_done = true;
                break;
            }
            Ok(_) => {}
            Err(e) => panic!("finish without [DONE] must not error: {e:?}"),
        }
    }

    assert!(
        saw_done,
        "a finish_reason without [DONE] must complete the turn"
    );
    assert_eq!(text, "Hello");
    Ok(())
}
