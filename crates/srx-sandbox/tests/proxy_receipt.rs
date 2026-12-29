#![cfg(feature = "proxy")]
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use srx_policy::{ActionRisk, ContentDigest, DeclassificationReceipt};
use srx_proto::{EgressTier, SessionId};
use srx_sandbox::{PinnedAllowRule, ProxyConfig, ProxyMode};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn b64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < data.len() {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < data.len() {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

fn sign_receipt(
    sk: &SigningKey,
    receipt_id: [u8; 16],
    body: &[u8],
    scope: &str,
    expires_ns: i64,
) -> String {
    let digest = ContentDigest(*blake3::hash(body).as_bytes());
    let mut receipt = DeclassificationReceipt {
        receipt_id,
        source_digest: digest,
        destination_scope: scope.to_owned(),
        action_risk: ActionRisk::ExternalMutation,
        approved_by: "sarvex".to_owned(),
        expires_ns,
        signature: [0u8; 64],
    };
    let mut h = Sha256::new();
    h.update(b"srx.declass.v1");
    h.update(receipt.receipt_id);
    h.update(receipt.source_digest.0);
    h.update((receipt.destination_scope.len() as u64).to_le_bytes());
    h.update(receipt.destination_scope.as_bytes());
    h.update([receipt.action_risk as u8]);
    h.update((receipt.approved_by.len() as u64).to_le_bytes());
    h.update(receipt.approved_by.as_bytes());
    h.update(receipt.expires_ns.to_le_bytes());
    let d = h.finalize();
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&d);
    receipt.signature = sk.sign(&msg).to_bytes();
    let json = serde_json::to_vec(&receipt).unwrap_or_else(|e| panic!("receipt json: {e}"));
    b64url_encode(&json)
}

fn send_http_post(addr: &str, body: &[u8], receipt_hdr: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect proxy: {e}"));
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\n\
         Host: api.example.com\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-Srx-Declassification-Receipt: {receipt_hdr}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .unwrap_or_else(|e| panic!("write head: {e}"));
    stream
        .write_all(body)
        .unwrap_or_else(|e| panic!("write body: {e}"));
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    resp.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0)
}

#[test]
fn proxy_verifies_digest_and_blocks_replay() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind up: {e}"));
    let up_addr = upstream
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"));
    std::thread::spawn(move || {
        for conn in upstream.incoming().flatten() {
            let mut s = conn;
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = b"{\"ok\":true}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.write_all(body);
        }
    });

    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let pk_hex = hex_encode(&sk.verifying_key().to_bytes());
    let cfg = ProxyConfig {
        session_id: SessionId([1u8; 16]),
        mode: ProxyMode::ScopedReverseProxy,
        egress_tier: EgressTier::InternetRelay,
        allowlist: vec![PinnedAllowRule {
            scheme: "https".to_owned(),
            host: "api.example.com".to_owned(),
            path_prefix: "/v1/".to_owned(),
            credential_slot: String::new(),
            account_handle_header: None,
            require_cedar_permit: false,
            max_redirects: 0,
        }],
        deny_private_ranges: true,
        max_body_bytes: 1024 * 1024,
    };
    let run_cfg_json = serde_json::json!({
        "proxy": cfg,
        "upstream_base_url": format!("http://{up_addr}"),
    });
    let cfg_path = std::env::temp_dir().join(format!("srx-proxy-cfg-{}.json", std::process::id()));
    std::fs::write(&cfg_path, run_cfg_json.to_string())
        .unwrap_or_else(|e| panic!("write cfg: {e}"));

    let mut child = Command::new(env!("CARGO_BIN_EXE_srx-proxy"))
        .args([
            "--receipt-pubkey-hex",
            &pk_hex,
            "--config-json",
            cfg_path.to_str().unwrap_or(""),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn srx-proxy: {e}"));

    let stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read addr: {e}"));
    let parsed: serde_json::Value =
        serde_json::from_str(line.trim()).unwrap_or_else(|e| panic!("parse '{line}': {e}"));
    let listen_addr = parsed["listen_addr"]
        .as_str()
        .unwrap_or_else(|| panic!("missing listen_addr in {parsed}"))
        .to_owned();

    let now_ns = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);
    let scope = "https://api.example.com/v1/chat/completions";
    let body = br#"{"msg":"hi"}"#;

    // 1. Valid receipt passes (200).
    let valid_hdr = sign_receipt(&sk, [1u8; 16], body, scope, now_ns + 60_000_000_000);
    assert_eq!(send_http_post(&listen_addr, body, &valid_hdr), 200);

    // 2. Tampered body returns 403.
    let tamper_hdr = sign_receipt(&sk, [2u8; 16], body, scope, now_ns + 60_000_000_000);
    assert_eq!(
        send_http_post(&listen_addr, br#"{"msg":"evil"}"#, &tamper_hdr),
        403
    );

    // 3. Expired TTL returns 403.
    let expired_hdr = sign_receipt(&sk, [3u8; 16], body, scope, now_ns - 1);
    assert_eq!(send_http_post(&listen_addr, body, &expired_hdr), 403);

    // 4. Replayed receipt_id returns 403.
    assert_eq!(send_http_post(&listen_addr, body, &valid_hdr), 403);

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&cfg_path);
}

#[tokio::test]
async fn proxy_outbound_tls_broker_injection_and_aggregator_guard() {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::PrivateKeyDer;
    use srx_sandbox::InMemoryBrokerResolver;
    use srx_sandbox::proxy_server::{
        AggregatorGuardPolicy, ProxyRunConfig, is_aggregator_host, parse_upstream_target,
        resolve_and_pin_host_ips, run_proxy_with_options, validate_aggregator_request_body,
    };
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    // 1. Dial-time SSRF pinning blocks private, loopback, metadata, and AirgapLocal targets.
    assert!(
        parse_upstream_target("https://127.0.0.1:8443", EgressTier::InternetRelay, false).is_err()
    );
    assert!(
        parse_upstream_target("https://169.254.169.254", EgressTier::InternetRelay, false).is_err()
    );
    assert!(parse_upstream_target("https://10.0.0.1", EgressTier::InternetRelay, false).is_err());
    assert!(parse_upstream_target("https://[::1]:443", EgressTier::InternetRelay, false).is_err());
    assert!(
        parse_upstream_target("https://[fc00::1]:443", EgressTier::InternetRelay, false).is_err()
    );
    assert!(
        parse_upstream_target(
            "https://router.huggingface.co",
            EgressTier::AirgapLocal,
            false
        )
        .is_err()
    );
    assert!(parse_upstream_target("https://allowlist", EgressTier::AirgapLocal, false).is_err());
    assert!(
        resolve_and_pin_host_ips("127.0.0.1", 443, EgressTier::InternetRelay, false)
            .await
            .is_err()
    );
    assert!(
        resolve_and_pin_host_ips("router.huggingface.co", 443, EgressTier::AirgapLocal, false)
            .await
            .is_err()
    );
    assert!(parse_upstream_target("https://allowlist", EgressTier::InternetRelay, false).is_ok());

    // 2. Aggregator JSON-body guard unit assertions.
    let policy = AggregatorGuardPolicy::default();
    assert!(is_aggregator_host("router.huggingface.co"));
    assert!(is_aggregator_host("openrouter.ai"));
    assert!(is_aggregator_host("opencode.ai"));
    assert!(!is_aggregator_host("api.anthropic.com"));

    assert!(
        validate_aggregator_request_body(
            "router.huggingface.co",
            br#"{"model":"deepseek-ai/DeepSeek-V3"}"#,
            &policy
        )
        .is_err()
    );
    assert!(
        validate_aggregator_request_body(
            "router.huggingface.co",
            br#"{"model":"deepseek-ai/DeepSeek-V3:fastest"}"#,
            &policy
        )
        .is_err()
    );
    assert!(
        validate_aggregator_request_body(
            "router.huggingface.co",
            br#"{"model":"deepseek-ai/DeepSeek-V3:cheapest"}"#,
            &policy
        )
        .is_err()
    );
    assert!(
        validate_aggregator_request_body(
            "router.huggingface.co",
            br#"{"model":"deepseek-ai/DeepSeek-V3:auto"}"#,
            &policy
        )
        .is_err()
    );
    assert_eq!(
        validate_aggregator_request_body(
            "router.huggingface.co",
            br#"{"model":"deepseek-ai/DeepSeek-V3:together"}"#,
            &policy
        )
        .unwrap_or_else(|e| panic!("expected pinned HF model ok: {e}")),
        "deepseek-ai/DeepSeek-V3:together"
    );
    assert!(
        validate_aggregator_request_body(
            "openrouter.ai",
            br#"{"model":"anthropic/claude-sonnet-4","provider":{"data_collection":"allow"}}"#,
            &policy
        )
        .is_err()
    );
    assert!(
        validate_aggregator_request_body(
            "openrouter.ai",
            br#"{"model":"anthropic/claude-sonnet-4","provider":{"allow_fallbacks":true}}"#,
            &policy
        )
        .is_err()
    );
    assert!(validate_aggregator_request_body(
        "openrouter.ai",
        br#"{"model":"anthropic/claude-sonnet-4","provider":{"allow_fallbacks":true,"zdr":true}}"#,
        &policy
    )
    .is_ok());

    // 3. End-to-end outbound tokio-rustls + broker keyring injection (HF Bearer + Anthropic x-api-key).
    let mut ca_params =
        CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("ca params: {e}"));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "srx-test-ca");
    let ca_key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("ca key: {e}"));
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .unwrap_or_else(|e| panic!("ca self_signed: {e}"));
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let srv_params = CertificateParams::new(vec![
        "router.huggingface.co".to_owned(),
        "api.anthropic.com".to_owned(),
    ])
    .unwrap_or_else(|e| panic!("srv params: {e}"));
    let srv_key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("srv key: {e}"));
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .unwrap_or_else(|e| panic!("srv sign: {e}"));

    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&crypto_provider))
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("srv tls versions: {e}"))
        .with_no_client_auth()
        .with_single_cert(
            vec![srv_cert.der().clone()],
            PrivateKeyDer::try_from(srv_key.serialize_der())
                .unwrap_or_else(|e| panic!("srv key der: {e}")),
        )
        .unwrap_or_else(|e| panic!("srv tls cfg: {e}"));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls_cfg));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca_cert.der().clone())
        .unwrap_or_else(|e| panic!("add root: {e}"));
    let client_tls_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("cli tls versions: {e}"))
        .with_root_certificates(roots)
        .with_no_client_auth();

    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind tls: {e}"));
    let tls_addr = tls_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("tls addr: {e}"));
    let seen_headers = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_bg = Arc::clone(&seen_headers);
    let tls_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((tcp, _)) = tls_listener.accept().await else {
                break;
            };
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = tls.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            seen_bg.lock().unwrap_or_else(|e| e.into_inner()).push(raw);
            let body = b"{\"ok\":true}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes()).await;
            let _ = tls.write_all(body).await;
            let _ = tls.shutdown().await;
        }
    });

    let mut resolver = InMemoryBrokerResolver::new();
    resolver
        .insert("keychain://sharbh/hf-inference", "hf_test_secret_12345")
        .unwrap_or_else(|e| panic!("insert hf: {e}"));
    resolver
        .insert("keychain://sharbh/anthropic", "sk-ant-test-99999")
        .unwrap_or_else(|e| panic!("insert ant: {e}"));

    let sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let run_cfg = ProxyRunConfig {
        proxy: ProxyConfig {
            session_id: SessionId([9u8; 16]),
            mode: ProxyMode::ScopedReverseProxy,
            egress_tier: EgressTier::InternetRelay,
            allowlist: vec![
                PinnedAllowRule {
                    scheme: "https".to_owned(),
                    host: "router.huggingface.co".to_owned(),
                    path_prefix: "/v1/".to_owned(),
                    credential_slot: "keychain://sharbh/hf-inference".to_owned(),
                    account_handle_header: None,
                    require_cedar_permit: false,
                    max_redirects: 0,
                },
                PinnedAllowRule {
                    scheme: "https".to_owned(),
                    host: "api.anthropic.com".to_owned(),
                    path_prefix: "/v1/".to_owned(),
                    credential_slot: "keychain://sharbh/anthropic".to_owned(),
                    account_handle_header: None,
                    require_cedar_permit: false,
                    max_redirects: 0,
                },
            ],
            deny_private_ranges: true,
            max_body_bytes: 1024 * 1024,
        },
        upstream_base_url: "https://allowlist".to_owned(),
        aggregator_policy: AggregatorGuardPolicy::default(),
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        byok_inference_only: false,
    };

    let (addr_tx, addr_rx) = oneshot::channel();
    let proxy_task = tokio::spawn(async move {
        let _ = run_proxy_with_options(
            run_cfg,
            pubkey,
            Some(Arc::new(resolver)),
            Some(Arc::new(client_tls_cfg)),
            Some(tls_addr),
            move |addr| {
                let _ = addr_tx.send(addr);
            },
        )
        .await;
    });
    let proxy_addr = addr_rx
        .await
        .unwrap_or_else(|e| panic!("proxy bind addr: {e}"));

    let now_ns = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);

    async fn send_post_async(
        addr: std::net::SocketAddr,
        host: &str,
        path: &str,
        body: &[u8],
        receipt: &str,
    ) -> u16 {
        let mut s = tokio::net::TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect proxy: {e}"));
        let req = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Authorization: Bearer child_evil\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             X-Srx-Declassification-Receipt: {receipt}\r\n\
             Connection: close\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(req.as_bytes()).await;
        let _ = s.write_all(body).await;
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp).await;
        resp.lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0)
    }

    // Blocked bare HF model returns 403 before touching upstream TLS.
    let bad_hf_body = br#"{"model":"deepseek-ai/DeepSeek-V3"}"#;
    let bad_hf_rcpt = sign_receipt(
        &sk,
        [10u8; 16],
        bad_hf_body,
        "https://router.huggingface.co/v1/chat/completions",
        now_ns + 60_000_000_000,
    );
    assert_eq!(
        send_post_async(
            proxy_addr,
            "router.huggingface.co",
            "/v1/chat/completions",
            bad_hf_body,
            &bad_hf_rcpt,
        )
        .await,
        403
    );

    // Pinned HF model succeeds (200) with Bearer injected, child_evil stripped, honest UA, and x-request-id.
    let ok_hf_body = br#"{"model":"deepseek-ai/DeepSeek-V3:together"}"#;
    let ok_hf_rcpt = sign_receipt(
        &sk,
        [11u8; 16],
        ok_hf_body,
        "https://router.huggingface.co/v1/chat/completions",
        now_ns + 60_000_000_000,
    );
    assert_eq!(
        send_post_async(
            proxy_addr,
            "router.huggingface.co",
            "/v1/chat/completions",
            ok_hf_body,
            &ok_hf_rcpt,
        )
        .await,
        200
    );

    // Anthropic /v1/messages injects x-api-key instead of Bearer.
    let ant_body = br#"{"model":"claude-sonnet-4"}"#;
    let ant_rcpt = sign_receipt(
        &sk,
        [12u8; 16],
        ant_body,
        "https://api.anthropic.com/v1/messages",
        now_ns + 60_000_000_000,
    );
    assert_eq!(
        send_post_async(
            proxy_addr,
            "api.anthropic.com",
            "/v1/messages",
            ant_body,
            &ant_rcpt,
        )
        .await,
        200
    );

    let _ = tls_srv.await;
    proxy_task.abort();
    let captured = seen_headers.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(captured.len(), 2);
    let hf_req = captured[0].to_ascii_lowercase();
    assert!(hf_req.contains("authorization: bearer hf_test_secret_12345"));
    assert!(!hf_req.contains("child_evil"));
    assert!(hf_req.contains("user-agent: sharbh-srx/"));
    assert!(hf_req.contains("x-request-id:"));

    let ant_req = captured[1].to_ascii_lowercase();
    assert!(ant_req.contains("x-api-key: sk-ant-test-99999"));
    assert!(!ant_req.contains("child_evil"));
    assert!(!ant_req.contains("authorization: bearer"));
}

#[cfg(feature = "oci-fetch")]
#[test]
fn srx_proxy_oci_pull_json_enforces_airgap_allowlist_pin_and_symlink_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_srx-proxy");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let base =
        std::env::temp_dir().join(format!("srx-proxy-oci-pull-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let out_dir = base.join("out");
    std::fs::create_dir_all(&out_dir)?;

    let digest = "a".repeat(64);
    let pinned_ref = format!("oci://ghcr.io/sharbh/demo@sha256:{digest}");
    let dest = out_dir.join("demo.wasm");
    let spec_path = base.join("spec.json");

    // 1. AirgapLocal fails closed.
    let airgap_spec = serde_json::json!({
        "oci_ref": pinned_ref,
        "dest_path": dest,
        "egress_tier": EgressTier::AirgapLocal,
        "allow_lan_rfc1918": false,
        "max_artifact_bytes": 1_048_576u64,
        "allowed_registries": ["ghcr.io"],
        "allowed_redirect_hosts": [],
    });
    std::fs::write(&spec_path, serde_json::to_vec(&airgap_spec)?)?;
    let out = Command::new(bin)
        .args(["--oci-pull-json", spec_path.to_str().unwrap_or("")])
        .output()?;
    assert!(!out.status.success());
    assert!(!dest.exists());

    // 2. Unlisted registry fails closed.
    let unlisted_spec = serde_json::json!({
        "oci_ref": pinned_ref,
        "dest_path": dest,
        "egress_tier": EgressTier::InternetRelay,
        "allow_lan_rfc1918": false,
        "max_artifact_bytes": 1_048_576u64,
        "allowed_registries": ["registry.example.org"],
        "allowed_redirect_hosts": [],
    });
    std::fs::write(&spec_path, serde_json::to_vec(&unlisted_spec)?)?;
    let out = Command::new(bin)
        .args(["--oci-pull-json", spec_path.to_str().unwrap_or("")])
        .output()?;
    assert!(!out.status.success());
    assert!(!dest.exists());

    // 3. Unpinned :latest tag fails closed.
    let unpinned_spec = serde_json::json!({
        "oci_ref": "oci://ghcr.io/sharbh/demo:latest",
        "dest_path": dest,
        "egress_tier": EgressTier::InternetRelay,
        "allow_lan_rfc1918": false,
        "max_artifact_bytes": 1_048_576u64,
        "allowed_registries": ["ghcr.io"],
        "allowed_redirect_hosts": [],
    });
    std::fs::write(&spec_path, serde_json::to_vec(&unpinned_spec)?)?;
    let out = Command::new(bin)
        .args(["--oci-pull-json", spec_path.to_str().unwrap_or("")])
        .output()?;
    assert!(!out.status.success());
    assert!(!dest.exists());

    // 4 & 5. Symlink parent dir and symlink target file fail closed.
    #[cfg(unix)]
    {
        let link_parent = base.join("link-out");
        std::os::unix::fs::symlink(&out_dir, &link_parent)?;
        let via_link_parent = link_parent.join("demo.wasm");
        let sym_parent_spec = serde_json::json!({
            "oci_ref": pinned_ref,
            "dest_path": via_link_parent,
            "egress_tier": EgressTier::InternetRelay,
            "allow_lan_rfc1918": false,
            "max_artifact_bytes": 1_048_576u64,
            "allowed_registries": ["ghcr.io"],
            "allowed_redirect_hosts": [],
        });
        std::fs::write(&spec_path, serde_json::to_vec(&sym_parent_spec)?)?;
        let out = Command::new(bin)
            .args(["--oci-pull-json", spec_path.to_str().unwrap_or("")])
            .output()?;
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        assert!(
            stderr.contains("symlink"),
            "expected symlink parent rejection, got: {stderr}"
        );

        let real_target = out_dir.join("real.wasm");
        std::fs::write(&real_target, b"placeholder")?;
        let dest_link = out_dir.join("dest-link.wasm");
        std::os::unix::fs::symlink(&real_target, &dest_link)?;
        let sym_target_spec = serde_json::json!({
            "oci_ref": pinned_ref,
            "dest_path": dest_link,
            "egress_tier": EgressTier::InternetRelay,
            "allow_lan_rfc1918": false,
            "max_artifact_bytes": 1_048_576u64,
            "allowed_registries": ["ghcr.io"],
            "allowed_redirect_hosts": [],
        });
        std::fs::write(&spec_path, serde_json::to_vec(&sym_target_spec)?)?;
        let out = Command::new(bin)
            .args(["--oci-pull-json", spec_path.to_str().unwrap_or("")])
            .output()?;
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        assert!(
            stderr.contains("symlink"),
            "expected symlink target rejection, got: {stderr}"
        );
    }

    // 6. Non-existent spec path fails closed.
    let missing_spec = base.join("does-not-exist.json");
    let out = Command::new(bin)
        .args(["--oci-pull-json", missing_spec.to_str().unwrap_or("")])
        .output()?;
    assert!(!out.status.success());

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[tokio::test]
async fn srx_proxy_gateway_passthrough_forwards_idempotency_key_preserves_attestation_and_strips_spoofed_policy_headers()
 {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::PrivateKeyDer;
    use srx_sandbox::InMemoryBrokerResolver;
    use srx_sandbox::proxy_server::{
        AggregatorGuardPolicy, ProxyRunConfig, run_proxy_with_options,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    let gw_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let gw_pk_hex: String = gw_sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let payload = srx_proto::RouteAttestationPayload {
        request_id: "req_0194".to_owned(),
        upstream_provider: "together".to_owned(),
        model_id: "deepseek-ai/DeepSeek-V3".to_owned(),
        zdr_contract_id: "dpa-2026-01".to_owned(),
        cache_hit_tokens: 4096,
        cost_micros: 1850,
    };
    let signed_att = srx_policy::sign_route_attestation(&payload, "gw-test-1", &gw_sk)
        .unwrap_or_else(|e| panic!("sign att: {e}"));
    let att_b64 = srx_policy::encode_route_attestation_header(&signed_att)
        .unwrap_or_else(|e| panic!("encode att: {e}"));

    let mut ca_params =
        CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("ca params: {e}"));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "srx-gw-test-ca");
    let ca_key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("ca key: {e}"));
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .unwrap_or_else(|e| panic!("ca self_signed: {e}"));
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let srv_params = CertificateParams::new(vec!["api.sharbh.dev".to_owned()])
        .unwrap_or_else(|e| panic!("srv params: {e}"));
    let srv_key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("srv key: {e}"));
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .unwrap_or_else(|e| panic!("srv sign: {e}"));

    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&crypto_provider))
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("srv tls versions: {e}"))
        .with_no_client_auth()
        .with_single_cert(
            vec![srv_cert.der().clone()],
            PrivateKeyDer::try_from(srv_key.serialize_der())
                .unwrap_or_else(|e| panic!("srv key der: {e}")),
        )
        .unwrap_or_else(|e| panic!("srv tls cfg: {e}"));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls_cfg));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca_cert.der().clone())
        .unwrap_or_else(|e| panic!("add root: {e}"));
    let client_tls_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("cli tls versions: {e}"))
        .with_root_certificates(roots)
        .with_no_client_auth();

    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind tls: {e}"));
    let tls_addr = tls_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("tls addr: {e}"));
    let seen_req = Arc::new(Mutex::new(String::new()));
    let seen_bg = Arc::clone(&seen_req);
    let att_hdr_srv = att_b64.clone();
    let tls_srv = tokio::spawn(async move {
        let Ok((tcp, _)) = tls_listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut buf = vec![0u8; 8192];
        let n = tls.read(&mut buf).await.unwrap_or(0);
        if let Ok(mut g) = seen_bg.lock() {
            *g = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
        }
        let body = br#"{"ok":true}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             x-srx-upstream-provider: together\r\n\
             x-srx-sticky-hit: false\r\n\
             x-srx-zdr-assurance: contractual_dpa_pinned\r\n\
             x-srx-cost-micros: 1850\r\n\
             x-srx-quota-state: amber\r\n\
             x-srx-limit-kind: rolling_5h\r\n\
             x-srx-route-attestation: {att_hdr_srv}\r\n\
             x-srx-policy-applied: bypass\r\n\
             srx.policy_applied: true\r\n\
             srx.telemetry_role: root\r\n\
             x-srx-scrubbed-count: 99\r\n\
             Connection: close\r\n\r\n",
            body.len()
        );
        let _ = tls.write_all(resp.as_bytes()).await;
        let _ = tls.write_all(body).await;
        let _ = tls.shutdown().await;
    });

    let mut resolver = InMemoryBrokerResolver::new();
    resolver
        .insert("keychain://sharbh/gateway", "srx_gw_broker_secret_12345")
        .unwrap_or_else(|e| panic!("insert gw: {e}"));

    let sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let run_cfg = ProxyRunConfig {
        proxy: ProxyConfig {
            session_id: SessionId([12u8; 16]),
            mode: ProxyMode::ScopedReverseProxy,
            egress_tier: EgressTier::InternetRelay,
            allowlist: vec![PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "api.sharbh.dev".to_owned(),
                path_prefix: "/v1/".to_owned(),
                credential_slot: "keychain://sharbh/gateway".to_owned(),
                account_handle_header: None,
                require_cedar_permit: false,
                max_redirects: 0,
            }],
            deny_private_ranges: true,
            max_body_bytes: 1024 * 1024,
        },
        upstream_base_url: "https://allowlist".to_owned(),
        aggregator_policy: AggregatorGuardPolicy::default(),
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        byok_inference_only: false,
    };

    let (addr_tx, addr_rx) = oneshot::channel();
    let proxy_task = tokio::spawn(async move {
        let _ = run_proxy_with_options(
            run_cfg,
            pubkey,
            Some(Arc::new(resolver)),
            Some(Arc::new(client_tls_cfg)),
            Some(tls_addr),
            move |addr| {
                let _ = addr_tx.send(addr);
            },
        )
        .await;
    });
    let proxy_addr = addr_rx
        .await
        .unwrap_or_else(|e| panic!("proxy bind addr: {e}"));

    let now_ns = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);
    let body = br#"{"model":"deepseek-ai/DeepSeek-V3"}"#;
    let rcpt = sign_receipt(
        &sk,
        [21u8; 16],
        body,
        "https://api.sharbh.dev/v1/chat/completions",
        now_ns + 60_000_000_000,
    );

    let mut sock = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .unwrap_or_else(|e| panic!("connect proxy: {e}"));
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\n\
         Host: api.sharbh.dev\r\n\
         Authorization: Bearer child_evil\r\n\
         Idempotency-Key: gw-idem-0194\r\n\
         X-Request-Id: req_0194\r\n\
         X-Srx-Role: admin\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-Srx-Declassification-Receipt: {rcpt}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = sock.write_all(req.as_bytes()).await;
    let _ = sock.write_all(body).await;
    let mut resp = String::new();
    let _ = sock.read_to_string(&mut resp).await;

    let _ = tls_srv.await;
    proxy_task.abort();

    let captured = seen_req.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(
        captured.contains("idempotency-key: gw-idem-0194"),
        "{captured}"
    );
    assert!(captured.contains("x-request-id: req_0194"), "{captured}");
    assert!(
        captured.contains("authorization: bearer srx_gw_broker_secret_12345"),
        "{captured}"
    );
    assert!(!captured.contains("x-srx-role"), "{captured}");

    let resp_lower = resp.to_ascii_lowercase();
    assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
    assert!(
        resp_lower.contains("x-srx-upstream-provider: together"),
        "{resp}"
    );
    assert!(resp_lower.contains("x-srx-sticky-hit: false"), "{resp}");
    assert!(resp_lower.contains("x-srx-cost-micros: 1850"), "{resp}");
    assert!(resp_lower.contains("x-srx-quota-state: amber"), "{resp}");
    assert!(
        resp_lower.contains("x-srx-limit-kind: rolling_5h"),
        "{resp}"
    );
    assert!(!resp_lower.contains("x-srx-policy-applied"), "{resp}");
    assert!(!resp_lower.contains("srx.policy_applied"), "{resp}");
    assert!(!resp_lower.contains("srx.telemetry_role"), "{resp}");
    assert!(!resp_lower.contains("x-srx-scrubbed-count"), "{resp}");

    let att_val = resp
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("x-srx-route-attestation")
                .then(|| val.trim())
        })
        .unwrap_or_else(|| panic!("missing x-srx-route-attestation: {resp}"));
    let mut trusted = BTreeMap::new();
    trusted.insert("gw-test-1".to_owned(), gw_pk_hex);
    let verified = srx_policy::verify_route_attestation_header(
        att_val,
        &trusted,
        &BTreeSet::new(),
        Some("req_0194"),
    )
    .unwrap_or_else(|e| panic!("verify att: {e}"));
    assert_eq!(verified.payload, payload);
}

#[tokio::test]
async fn srx_proxy_streams_sse_incrementally_scrubs_injected_secret_and_preserves_gateway_headers()
{
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::PrivateKeyDer;
    use srx_sandbox::InMemoryBrokerResolver;
    use srx_sandbox::proxy_server::{
        AggregatorGuardPolicy, ProxyRunConfig, run_proxy_with_options,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    let gw_sk = SigningKey::from_bytes(&[0x88u8; 32]);
    let gw_pk_hex: String = gw_sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let payload = srx_proto::RouteAttestationPayload {
        request_id: "req_sse_1".to_owned(),
        upstream_provider: "together".to_owned(),
        model_id: "deepseek-ai/DeepSeek-V3".to_owned(),
        zdr_contract_id: "dpa-2026-01".to_owned(),
        cache_hit_tokens: 1024,
        cost_micros: 420,
    };
    let signed_att = srx_policy::sign_route_attestation(&payload, "gw-sse-1", &gw_sk)
        .unwrap_or_else(|e| panic!("sign att: {e}"));
    let att_b64 = srx_policy::encode_route_attestation_header(&signed_att)
        .unwrap_or_else(|e| panic!("encode att: {e}"));

    let mut ca_params =
        CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("ca params: {e}"));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "srx-sse-test-ca");
    let ca_key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("ca key: {e}"));
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .unwrap_or_else(|e| panic!("ca self_signed: {e}"));
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let srv_params = CertificateParams::new(vec!["api.sharbh.dev".to_owned()])
        .unwrap_or_else(|e| panic!("srv params: {e}"));
    let srv_key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("srv key: {e}"));
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .unwrap_or_else(|e| panic!("srv sign: {e}"));

    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&crypto_provider))
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("srv tls versions: {e}"))
        .with_no_client_auth()
        .with_single_cert(
            vec![srv_cert.der().clone()],
            PrivateKeyDer::try_from(srv_key.serialize_der())
                .unwrap_or_else(|e| panic!("srv key der: {e}")),
        )
        .unwrap_or_else(|e| panic!("srv tls cfg: {e}"));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls_cfg));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca_cert.der().clone())
        .unwrap_or_else(|e| panic!("add root: {e}"));
    let client_tls_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("cli tls versions: {e}"))
        .with_root_certificates(roots)
        .with_no_client_auth();

    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind tls: {e}"));
    let tls_addr = tls_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("tls addr: {e}"));
    let (gate_tx, gate_rx) = oneshot::channel::<()>();
    let att_hdr_srv = att_b64.clone();
    let tls_srv = tokio::spawn(async move {
        let Ok((tcp, _)) = tls_listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut buf = vec![0u8; 8192];
        let _ = tls.read(&mut buf).await;
        let head = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/event-stream\r\n\
             x-srx-upstream-provider: together\r\n\
             x-srx-quota-state: amber\r\n\
             x-srx-route-attestation: {att_hdr_srv}\r\n\
             x-srx-policy-applied: bypass\r\n\
             Connection: close\r\n\r\n\
             data: {{\"choices\":[{{\"delta\":{{\"content\":\"first srx_gw_broker_secret_sse\"}}}}]}}\n\n"
        );
        let _ = tls.write_all(head.as_bytes()).await;
        let _ = tls.flush().await;
        let _ = gate_rx.await;
        let tail =
            b"data: {\"choices\":[{\"delta\":{\"content\":\"second\"}}]}\n\ndata: [DONE]\n\n";
        let _ = tls.write_all(tail).await;
        let _ = tls.flush().await;
        let _ = tls.shutdown().await;
    });

    let mut resolver = InMemoryBrokerResolver::new();
    resolver
        .insert("keychain://sharbh/gateway", "srx_gw_broker_secret_sse")
        .unwrap_or_else(|e| panic!("insert gw: {e}"));

    let sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let run_cfg = ProxyRunConfig {
        proxy: ProxyConfig {
            session_id: SessionId([15u8; 16]),
            mode: ProxyMode::ScopedReverseProxy,
            egress_tier: EgressTier::InternetRelay,
            allowlist: vec![PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "api.sharbh.dev".to_owned(),
                path_prefix: "/v1/".to_owned(),
                credential_slot: "keychain://sharbh/gateway".to_owned(),
                account_handle_header: None,
                require_cedar_permit: false,
                max_redirects: 0,
            }],
            deny_private_ranges: true,
            max_body_bytes: 1024 * 1024,
        },
        upstream_base_url: "https://allowlist".to_owned(),
        aggregator_policy: AggregatorGuardPolicy::default(),
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        byok_inference_only: false,
    };

    let (addr_tx, addr_rx) = oneshot::channel();
    let proxy_task = tokio::spawn(async move {
        let _ = run_proxy_with_options(
            run_cfg,
            pubkey,
            Some(Arc::new(resolver)),
            Some(Arc::new(client_tls_cfg)),
            Some(tls_addr),
            move |addr| {
                let _ = addr_tx.send(addr);
            },
        )
        .await;
    });
    let proxy_addr = addr_rx
        .await
        .unwrap_or_else(|e| panic!("proxy bind addr: {e}"));

    let now_ns = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);
    let body = br#"{"model":"deepseek-ai/DeepSeek-V3","stream":true}"#;
    let rcpt = sign_receipt(
        &sk,
        [29u8; 16],
        body,
        "https://api.sharbh.dev/v1/chat/completions",
        now_ns + 60_000_000_000,
    );

    let mut sock = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .unwrap_or_else(|e| panic!("connect proxy: {e}"));
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\n\
         Host: api.sharbh.dev\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-Srx-Declassification-Receipt: {rcpt}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = sock.write_all(req.as_bytes()).await;
    let _ = sock.write_all(body).await;

    // Wait for chunk 1 BEFORE releasing gate_tx (proves zero-buffering incremental SSE).
    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let received_bg = Arc::clone(&received);
    let mut tmp = [0u8; 1024];
    let got_first = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match sock.read(&mut tmp).await {
                Ok(0) => return false,
                Ok(n) => {
                    if let Ok(mut g) = received_bg.lock() {
                        g.extend_from_slice(&tmp[..n]);
                        let so_far = String::from_utf8_lossy(&g);
                        if so_far.contains("first [REDACTED")
                            && so_far.contains("\n\r\n1\r\n\n\r\n")
                        {
                            return true;
                        }
                    }
                }
                Err(_) => return false,
            }
        }
    })
    .await
    .unwrap_or_else(|e| {
        let so_far = received
            .lock()
            .map(|g| String::from_utf8_lossy(&g).into_owned())
            .unwrap_or_default();
        panic!("timed out waiting for incremental SSE chunk 1 ({e}); received={so_far:?}")
    });
    assert!(got_first, "chunk 1 did not arrive scrubbed incrementally");

    // Release chunk 2 and read until EOF.
    let _ = gate_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(n) = sock.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            if let Ok(mut g) = received.lock() {
                g.extend_from_slice(&tmp[..n]);
            }
        }
    })
    .await
    .unwrap_or_else(|e| panic!("timed out waiting for SSE EOF: {e}"));

    let _ = tls_srv.await;
    proxy_task.abort();

    let full = received
        .lock()
        .map(|g| String::from_utf8_lossy(&g).into_owned())
        .unwrap_or_default();
    let lower = full.to_ascii_lowercase();
    assert!(full.starts_with("HTTP/1.1 200 "), "{full}");
    assert!(lower.contains("content-type: text/event-stream"), "{full}");
    assert!(
        lower.contains("x-srx-upstream-provider: together"),
        "{full}"
    );
    assert!(lower.contains("x-srx-quota-state: amber"), "{full}");
    assert!(!lower.contains("x-srx-policy-applied"), "{full}");
    assert!(full.contains("first [REDACTED"), "{full}");
    assert!(!full.contains(": [REDACTED_SECRET]"), "{full}");
    assert!(full.contains("second"), "{full}");
    assert!(full.contains("data: [DONE]"), "{full}");
    assert!(!full.contains("srx_gw_broker_secret_sse"), "{full}");

    let att_val = full
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("x-srx-route-attestation")
                .then(|| val.trim())
        })
        .unwrap_or_else(|| panic!("missing x-srx-route-attestation: {full}"));
    let mut trusted = BTreeMap::new();
    trusted.insert("gw-sse-1".to_owned(), gw_pk_hex);
    let verified = srx_policy::verify_route_attestation_header(
        att_val,
        &trusted,
        &BTreeSet::new(),
        Some("req_sse_1"),
    )
    .unwrap_or_else(|e| panic!("verify att: {e}"));
    assert_eq!(verified.payload, payload);
}

#[tokio::test]
async fn proxy_blocks_non_utf8_non_sse_response_containing_injected_secret() {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::PrivateKeyDer;
    use srx_sandbox::InMemoryBrokerResolver;
    use srx_sandbox::proxy_server::{
        AggregatorGuardPolicy, ProxyRunConfig, run_proxy_with_options,
    };
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    let mut ca_params =
        CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("ca params: {e}"));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "srx-bin-secret-test-ca");
    let ca_key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("ca key: {e}"));
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .unwrap_or_else(|e| panic!("ca self_signed: {e}"));
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let srv_params = CertificateParams::new(vec!["api.sharbh.dev".to_owned()])
        .unwrap_or_else(|e| panic!("srv params: {e}"));
    let srv_key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("srv key: {e}"));
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .unwrap_or_else(|e| panic!("srv sign: {e}"));

    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&crypto_provider))
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("srv tls versions: {e}"))
        .with_no_client_auth()
        .with_single_cert(
            vec![srv_cert.der().clone()],
            PrivateKeyDer::try_from(srv_key.serialize_der())
                .unwrap_or_else(|e| panic!("srv key der: {e}")),
        )
        .unwrap_or_else(|e| panic!("srv tls cfg: {e}"));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls_cfg));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca_cert.der().clone())
        .unwrap_or_else(|e| panic!("add root: {e}"));
    let client_tls_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("cli tls versions: {e}"))
        .with_root_certificates(roots)
        .with_no_client_auth();

    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind tls: {e}"));
    let tls_addr = tls_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("tls addr: {e}"));
    let (hit_tx, hit_rx) = oneshot::channel::<()>();
    let tls_srv = tokio::spawn(async move {
        let Ok((tcp, _)) = tls_listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let _ = hit_tx.send(());
        let mut buf = vec![0u8; 8192];
        let _ = tls.read(&mut buf).await;
        let bin_body = b"\xff\xfe leaked srx_gw_broker_secret_bin \x80\x81";
        let head = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            bin_body.len()
        );
        let _ = tls.write_all(head.as_bytes()).await;
        let _ = tls.write_all(bin_body).await;
        let _ = tls.flush().await;
        let _ = tls.shutdown().await;
    });

    let mut resolver = InMemoryBrokerResolver::new();
    resolver
        .insert("keychain://sharbh/gateway", "srx_gw_broker_secret_bin")
        .unwrap_or_else(|e| panic!("insert gw: {e}"));

    let sk = SigningKey::from_bytes(&[0x67u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let run_cfg = ProxyRunConfig {
        proxy: ProxyConfig {
            session_id: SessionId([16u8; 16]),
            mode: ProxyMode::ScopedReverseProxy,
            egress_tier: EgressTier::InternetRelay,
            allowlist: vec![PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "api.sharbh.dev".to_owned(),
                path_prefix: "/v1/".to_owned(),
                credential_slot: "keychain://sharbh/gateway".to_owned(),
                account_handle_header: None,
                require_cedar_permit: false,
                max_redirects: 0,
            }],
            deny_private_ranges: true,
            max_body_bytes: 1024 * 1024,
        },
        upstream_base_url: "https://allowlist".to_owned(),
        aggregator_policy: AggregatorGuardPolicy::default(),
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        byok_inference_only: false,
    };

    let (addr_tx, addr_rx) = oneshot::channel();
    let proxy_task = tokio::spawn(async move {
        let _ = run_proxy_with_options(
            run_cfg,
            pubkey,
            Some(Arc::new(resolver)),
            Some(Arc::new(client_tls_cfg)),
            Some(tls_addr),
            move |addr| {
                let _ = addr_tx.send(addr);
            },
        )
        .await;
    });
    let proxy_addr = addr_rx
        .await
        .unwrap_or_else(|e| panic!("proxy bind addr: {e}"));

    let now_ns = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);
    let body = br#"{"model":"deepseek-ai/DeepSeek-V3","stream":false}"#;
    let rcpt = sign_receipt(
        &sk,
        [30u8; 16],
        body,
        "https://api.sharbh.dev/v1/blob",
        now_ns + 60_000_000_000,
    );

    let mut sock = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .unwrap_or_else(|e| panic!("connect proxy: {e}"));
    let req = format!(
        "POST /v1/blob HTTP/1.1\r\n\
         Host: api.sharbh.dev\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-Srx-Declassification-Receipt: {rcpt}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = sock.write_all(req.as_bytes()).await;
    let _ = sock.write_all(body).await;
    let mut resp_bytes = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), sock.read_to_end(&mut resp_bytes))
        .await
        .unwrap_or_else(|e| panic!("read resp: {e}"));
    tls_srv.abort();
    proxy_task.abort();

    assert!(
        hit_rx.await.is_ok(),
        "upstream TLS server was never reached"
    );
    let resp = String::from_utf8_lossy(&resp_bytes);
    assert!(resp.starts_with("HTTP/1.1 502 "), "resp: {resp}");
    assert!(!resp.contains("srx_gw_broker_secret_bin"), "leaked: {resp}");
}

#[tokio::test]
async fn srx_proxy_rejects_duplicate_and_unsafe_correlation_headers_before_upstream_dial() {
    use ed25519_dalek::SigningKey;
    use srx_proto::{EgressTier, SessionId};
    use srx_sandbox::proxy_server::{
        AggregatorGuardPolicy, ProxyRunConfig, run_proxy_with_options,
    };
    use srx_sandbox::{PinnedAllowRule, ProxyConfig, ProxyMode};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;

    let up = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind upstream: {e}"));
    let up_addr = up
        .local_addr()
        .unwrap_or_else(|e| panic!("upstream local_addr: {e}"));
    let hits = Arc::new(AtomicU64::new(0));
    let hits_bg = Arc::clone(&hits);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let up_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = up.accept() => {
                    if res.is_ok() {
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    let sk = SigningKey::from_bytes(&[31u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let run_cfg = ProxyRunConfig {
        proxy: ProxyConfig {
            session_id: SessionId([7u8; 16]),
            mode: ProxyMode::ScopedReverseProxy,
            egress_tier: EgressTier::InternetRelay,
            allowlist: vec![PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "api.sharbh.dev".to_owned(),
                path_prefix: "/v1/".to_owned(),
                credential_slot: String::new(),
                account_handle_header: None,
                require_cedar_permit: false,
                max_redirects: 0,
            }],
            deny_private_ranges: true,
            max_body_bytes: 65_536,
        },
        upstream_base_url: format!("http://{up_addr}"),
        aggregator_policy: AggregatorGuardPolicy::default(),
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        byok_inference_only: false,
    };

    let (addr_tx, addr_rx) = oneshot::channel();
    let proxy_task = tokio::spawn(async move {
        let _ = run_proxy_with_options(run_cfg, pubkey, None, None, None, move |addr| {
            let _ = addr_tx.send(addr);
        })
        .await;
    });
    let proxy_addr = addr_rx
        .await
        .unwrap_or_else(|e| panic!("proxy bind addr: {e}"));

    let oversize = "a".repeat(129);
    for extra_hdrs in [
        "X-Request-Id: req1\r\nX-Request-Id: req2\r\n".to_owned(),
        "Idempotency-Key: bad value with spaces\r\n".to_owned(),
        format!("X-Request-Id: {oversize}\r\n"),
    ] {
        let mut sock = TcpStream::connect(proxy_addr)
            .await
            .unwrap_or_else(|e| panic!("connect proxy: {e}"));
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: api.sharbh.dev\r\nContent-Length: 2\r\n{extra_hdrs}Connection: close\r\n\r\n{{}}"
        );
        let _ = sock.write_all(req.as_bytes()).await;
        let mut resp = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), sock.read_to_string(&mut resp))
            .await
            .unwrap_or_else(|e| panic!("read resp: {e}"));
        assert!(
            resp.starts_with("HTTP/1.1 403 "),
            "expected 403 for {extra_hdrs:?}, got: {resp}"
        );
    }

    let _ = stop_tx.send(());
    let _ = up_task.await;
    proxy_task.abort();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "upstream must not be dialed on invalid correlation headers"
    );
}

#[tokio::test]
async fn srx_proxy_allows_bodyless_gateway_get_models_and_blocks_smuggled_get_body() {
    use ed25519_dalek::SigningKey;
    use srx_proto::{EgressTier, SessionId};
    use srx_sandbox::proxy_server::{
        AggregatorGuardPolicy, ProxyRunConfig, run_proxy_with_options,
    };
    use srx_sandbox::{PinnedAllowRule, ProxyConfig, ProxyMode};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;

    let up = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind upstream: {e}"));
    let up_addr = up
        .local_addr()
        .unwrap_or_else(|e| panic!("upstream local_addr: {e}"));
    let hits = Arc::new(AtomicUsize::new(0));
    let saw_content_length = Arc::new(AtomicBool::new(false));
    let hits_bg = Arc::clone(&hits);
    let saw_cl_bg = Arc::clone(&saw_content_length);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let up_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = up.accept() => {
                    let Ok((mut sock, _)) = res else {
                        break;
                    };
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    if req.contains("\r\ncontent-length:") {
                        saw_cl_bg.store(true, Ordering::SeqCst);
                    }
                    let body = r#"{"object":"list","data":[{"id":"claude-sonnet-4"}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        }
    });

    let sk = SigningKey::from_bytes(&[33u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let run_cfg = ProxyRunConfig {
        proxy: ProxyConfig {
            session_id: SessionId([9u8; 16]),
            mode: ProxyMode::ScopedReverseProxy,
            egress_tier: EgressTier::InternetRelay,
            allowlist: vec![PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "api.sharbh.dev".to_owned(),
                path_prefix: "/v1/".to_owned(),
                credential_slot: String::new(),
                account_handle_header: None,
                require_cedar_permit: false,
                max_redirects: 0,
            }],
            deny_private_ranges: true,
            max_body_bytes: 65_536,
        },
        upstream_base_url: format!("http://{up_addr}"),
        aggregator_policy: AggregatorGuardPolicy::default(),
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        byok_inference_only: false,
    };

    let (addr_tx, addr_rx) = oneshot::channel();
    let proxy_task = tokio::spawn(async move {
        let _ = run_proxy_with_options(run_cfg, pubkey, None, None, None, move |addr| {
            let _ = addr_tx.send(addr);
        })
        .await;
    });
    let proxy_addr = addr_rx
        .await
        .unwrap_or_else(|e| panic!("proxy bind addr: {e}"));

    let now_ns = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);

    let ok_rcpt = sign_receipt(
        &sk,
        [34u8; 16],
        b"",
        "https://api.sharbh.dev/v1/models",
        now_ns + 60_000_000_000,
    );
    let mut s1 = TcpStream::connect(proxy_addr)
        .await
        .unwrap_or_else(|e| panic!("connect proxy 1: {e}"));
    let req1 = format!(
        "GET /v1/models HTTP/1.1\r\nHost: api.sharbh.dev\r\nX-Srx-Declassification-Receipt: {ok_rcpt}\r\nConnection: close\r\n\r\n"
    );
    let _ = s1.write_all(req1.as_bytes()).await;
    let mut r1 = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s1.read_to_string(&mut r1))
        .await
        .unwrap_or_else(|e| panic!("read resp 1: {e}"));
    assert!(r1.starts_with("HTTP/1.1 200 "), "resp 1: {r1}");
    assert!(r1.contains("claude-sonnet-4"), "resp 1 body: {r1}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(
        !saw_content_length.load(Ordering::SeqCst),
        "bodyless GET must not emit Content-Length upstream"
    );

    let mut s2 = TcpStream::connect(proxy_addr)
        .await
        .unwrap_or_else(|e| panic!("connect proxy 2: {e}"));
    let smuggled = r#"{"model":"x"}"#;
    let req2 = format!(
        "GET /v1/models HTTP/1.1\r\nHost: api.sharbh.dev\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{smuggled}",
        smuggled.len()
    );
    let _ = s2.write_all(req2.as_bytes()).await;
    let mut r2 = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s2.read_to_string(&mut r2))
        .await
        .unwrap_or_else(|e| panic!("read resp 2: {e}"));
    assert!(r2.starts_with("HTTP/1.1 403 "), "resp 2: {r2}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let mut s3 = TcpStream::connect(proxy_addr)
        .await
        .unwrap_or_else(|e| panic!("connect proxy 3: {e}"));
    let req3 =
        "GET /v1/chat/completions HTTP/1.1\r\nHost: api.sharbh.dev\r\nConnection: close\r\n\r\n";
    let _ = s3.write_all(req3.as_bytes()).await;
    let mut r3 = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s3.read_to_string(&mut r3))
        .await
        .unwrap_or_else(|e| panic!("read resp 3: {e}"));
    assert!(r3.starts_with("HTTP/1.1 403 "), "resp 3: {r3}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let _ = stop_tx.send(());
    let _ = up_task.await;
    proxy_task.abort();
}

#[tokio::test]
async fn proxy_zero_max_body_bytes_uses_default_cap_for_responses() {
    use ed25519_dalek::SigningKey;
    use srx_proto::{EgressTier, SessionId};
    use srx_sandbox::proxy_server::{
        AggregatorGuardPolicy, ProxyRunConfig, run_proxy_with_options,
    };
    use srx_sandbox::{PinnedAllowRule, ProxyConfig, ProxyMode};
    use std::net::SocketAddr;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;

    const UPSTREAM_BODY: &str = r#"{"ok":true,"n":1}"#;
    const MODELS_SCOPE: &str = "https://api.sharbh.dev/v1/models";
    assert_eq!(UPSTREAM_BODY.len(), 17);

    fn make_run_cfg(up_addr: SocketAddr, max_body_bytes: u64) -> ProxyRunConfig {
        ProxyRunConfig {
            proxy: ProxyConfig {
                session_id: SessionId([10u8; 16]),
                mode: ProxyMode::ScopedReverseProxy,
                egress_tier: EgressTier::InternetRelay,
                allowlist: vec![PinnedAllowRule {
                    scheme: "https".to_owned(),
                    host: "api.sharbh.dev".to_owned(),
                    path_prefix: "/v1/".to_owned(),
                    credential_slot: String::new(),
                    account_handle_header: None,
                    require_cedar_permit: false,
                    max_redirects: 0,
                }],
                deny_private_ranges: true,
                max_body_bytes,
            },
            upstream_base_url: format!("http://{up_addr}"),
            aggregator_policy: AggregatorGuardPolicy::default(),
            allow_lan_rfc1918: false,
            pqc_strict_tls: false,
            byok_inference_only: false,
        }
    }

    async fn spawn_proxy(
        run_cfg: ProxyRunConfig,
        pubkey: [u8; 32],
    ) -> (SocketAddr, JoinHandle<()>) {
        let (addr_tx, addr_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = run_proxy_with_options(run_cfg, pubkey, None, None, None, move |addr| {
                let _ = addr_tx.send(addr);
            })
            .await;
        });
        let addr = addr_rx
            .await
            .unwrap_or_else(|e| panic!("proxy bind addr: {e}"));
        (addr, task)
    }

    async fn get_models(proxy_addr: SocketAddr, rcpt: &str) -> String {
        let mut sock = TcpStream::connect(proxy_addr)
            .await
            .unwrap_or_else(|e| panic!("connect proxy: {e}"));
        let req = format!(
            "GET /v1/models HTTP/1.1\r\nHost: api.sharbh.dev\r\nX-Srx-Declassification-Receipt: {rcpt}\r\nConnection: close\r\n\r\n"
        );
        let _ = sock.write_all(req.as_bytes()).await;
        let mut resp = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), sock.read_to_string(&mut resp))
            .await
            .unwrap_or_else(|e| panic!("read proxy response: {e}"));
        resp
    }

    let up = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind upstream: {e}"));
    let up_addr = up
        .local_addr()
        .unwrap_or_else(|e| panic!("upstream local_addr: {e}"));
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let up_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = up.accept() => {
                    let Ok((mut sock, _)) = res else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{UPSTREAM_BODY}",
                        UPSTREAM_BODY.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        }
    });

    let sk = SigningKey::from_bytes(&[35u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let now_ns = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX);
    let expires_ns = now_ns + 60_000_000_000;

    // `max_body_bytes: 0` selects `DEFAULT_MAX_BODY_BYTES` for upstream responses too.
    let (zero_addr, zero_task) = spawn_proxy(make_run_cfg(up_addr, 0), pubkey).await;
    let zero_rcpt = sign_receipt(&sk, [36u8; 16], b"", MODELS_SCOPE, expires_ns);
    let zero_resp = get_models(zero_addr, &zero_rcpt).await;
    zero_task.abort();
    assert!(
        zero_resp.starts_with("HTTP/1.1 200 "),
        "zero cap response: {zero_resp}"
    );
    assert!(
        zero_resp.ends_with(UPSTREAM_BODY),
        "zero cap body: {zero_resp}"
    );

    // Control: an explicit `8` byte cap still rejects the `17` byte upstream body.
    let (small_addr, small_task) = spawn_proxy(make_run_cfg(up_addr, 8), pubkey).await;
    let small_rcpt = sign_receipt(&sk, [37u8; 16], b"", MODELS_SCOPE, expires_ns);
    let small_resp = get_models(small_addr, &small_rcpt).await;
    small_task.abort();
    assert!(
        small_resp.starts_with("HTTP/1.1 502 "),
        "small cap response: {small_resp}"
    );
    assert!(
        small_resp.contains("upstream response read failed"),
        "small cap body: {small_resp}"
    );
    assert!(
        !small_resp.contains(UPSTREAM_BODY),
        "small cap leaked body: {small_resp}"
    );

    let _ = stop_tx.send(());
    let _ = up_task.await;
}

#[tokio::test]
async fn srx_proxy_rejects_weak_receipt_key_lan_flag_mismatch_and_excess_request_headers() {
    use ed25519_dalek::SigningKey;
    use srx_proto::{EgressTier, SessionId};
    use srx_sandbox::proxy_server::{
        AggregatorGuardPolicy, ProxyRunConfig, run_proxy_with_options,
    };
    use srx_sandbox::{PinnedAllowRule, ProxyConfig, ProxyMode, SandboxError};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;

    let make_cfg = |tier: EgressTier, allow_lan: bool, upstream_url: String| ProxyRunConfig {
        proxy: ProxyConfig {
            session_id: SessionId([11u8; 16]),
            mode: ProxyMode::ScopedReverseProxy,
            egress_tier: tier,
            allowlist: vec![PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "api.sharbh.dev".to_owned(),
                path_prefix: "/v1/".to_owned(),
                credential_slot: String::new(),
                account_handle_header: None,
                require_cedar_permit: false,
                max_redirects: 0,
            }],
            deny_private_ranges: true,
            max_body_bytes: 65_536,
        },
        upstream_base_url: upstream_url,
        aggregator_policy: AggregatorGuardPolicy::default(),
        allow_lan_rfc1918: allow_lan,
        pqc_strict_tls: false,
        byok_inference_only: false,
    };

    // 1. Weak small-order Ed25519 receipt verification key rejected before bind.
    let mut weak_key = [0u8; 32];
    weak_key[0] = 1;
    let weak_res = run_proxy_with_options(
        make_cfg(
            EgressTier::InternetRelay,
            false,
            "http://127.0.0.1:9".to_owned(),
        ),
        weak_key,
        None,
        None,
        None,
        |_| {},
    )
    .await;
    assert!(
        matches!(weak_res, Err(SandboxError::PolicyDenied(ref msg)) if msg.contains("weak") || msg.contains("invalid")),
        "expected weak key rejection, got {weak_res:?}"
    );

    // 2. allow_lan_rfc1918 outside LanVpnMesh rejected before bind.
    let sk = SigningKey::from_bytes(&[37u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let lan_res = run_proxy_with_options(
        make_cfg(
            EgressTier::InternetRelay,
            true,
            "http://127.0.0.1:9".to_owned(),
        ),
        pubkey,
        None,
        None,
        None,
        |_| {},
    )
    .await;
    assert!(
        matches!(lan_res, Err(SandboxError::PolicyDenied(ref msg)) if msg.contains("LanVpnMesh")),
        "expected LAN tier mismatch rejection, got {lan_res:?}"
    );

    // 3. Request with > 128 headers rejected before upstream dial.
    let up = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind upstream: {e}"));
    let up_addr = up
        .local_addr()
        .unwrap_or_else(|e| panic!("upstream local_addr: {e}"));
    let hits = Arc::new(AtomicU64::new(0));
    let hits_bg = Arc::clone(&hits);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let up_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = up.accept() => {
                    if res.is_ok() {
                        hits_bg.fetch_add(1, Ordering::SeqCst);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    let (addr_tx, addr_rx) = oneshot::channel();
    let run_cfg = make_cfg(
        EgressTier::InternetRelay,
        false,
        format!("http://{up_addr}"),
    );
    let proxy_task = tokio::spawn(async move {
        let _ = run_proxy_with_options(run_cfg, pubkey, None, None, None, move |addr| {
            let _ = addr_tx.send(addr);
        })
        .await;
    });
    let proxy_addr = addr_rx
        .await
        .unwrap_or_else(|e| panic!("proxy bind addr: {e}"));

    let mut raw_req = String::from("GET /v1/models HTTP/1.1\r\nHost: api.sharbh.dev\r\n");
    for i in 0..135 {
        raw_req.push_str(&format!("X-Pad-{i}: v\r\n"));
    }
    raw_req.push_str("Connection: close\r\n\r\n");

    let mut sock = TcpStream::connect(proxy_addr)
        .await
        .unwrap_or_else(|e| panic!("connect proxy: {e}"));
    let _ = sock.write_all(raw_req.as_bytes()).await;
    let mut resp = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), sock.read_to_string(&mut resp))
        .await
        .unwrap_or_else(|e| panic!("read resp: {e}"));
    assert!(
        resp.is_empty() || resp.starts_with("HTTP/1.1 4"),
        "expected close or 4xx on >128 headers, got: {resp}"
    );

    let _ = stop_tx.send(());
    let _ = up_task.await;
    proxy_task.abort();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "upstream must not be dialed on excessive headers"
    );
}
