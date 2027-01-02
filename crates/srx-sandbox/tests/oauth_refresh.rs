//! Broker-side OAuth refresh grant (`C-02`): local TLS token server plus test CA only.

#![cfg(feature = "proxy")]
#![forbid(unsafe_code)]

use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::PrivateKeyDer;
use srx_proto::EgressTier;
use srx_sandbox::oauth_refresh::{
    OAUTH_TOKEN_ENDPOINT_ALLOWLIST, OAuthRefreshError, OAuthRefreshRequest, refresh_oauth_tokens,
    refresh_oauth_tokens_exclusive,
};
use srx_sandbox::proxy_server::build_rustls_client_config;
use srx_sandbox_sys::{InMemoryKeychainStore, KeychainRef, KeychainStore};
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ACCESS_REF: &str = "keychain://sharbh/oauth-access";
const REFRESH_REF: &str = "keychain://sharbh/oauth-refresh";
const TOKEN_URL: &str = "https://auth.example.com/oauth/token";
const ALLOW: &[&str] = &[TOKEN_URL];

struct TestPki {
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
}

fn test_pki(name: &str) -> Result<TestPki, Box<dyn std::error::Error>> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "srx-test-ca");
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let leaf = CertificateParams::new(vec![name.to_owned()])?.signed_by(&leaf_key, &issuer)?;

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

/// One-connection TLS token endpoint answering with `status`, `extra` headers, and `body`.
async fn token_server(
    server: Arc<rustls::ServerConfig>,
    status: &'static str,
    extra: &'static str,
    body: &'static str,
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
            let Some((head, sent)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            let want = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if sent.len() >= want {
                break;
            }
        }
        *seen_task.lock().unwrap_or_else(|e| e.into_inner()) =
            String::from_utf8_lossy(&req).into_owned();
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = tls.write_all(resp.as_bytes()).await;
        let _ = tls.shutdown().await;
    });
    Ok((addr, seen))
}

fn request() -> OAuthRefreshRequest {
    OAuthRefreshRequest {
        refresh_ref: REFRESH_REF.to_owned(),
        egress_tier: EgressTier::InternetRelay,
        allow_lan_rfc1918: false,
        resource_uri: None,
        lock_dir: None,
    }
}

fn record(token_url: &str, refresh: &str, access_ref: &str) -> String {
    serde_json::json!({
        "token_url": token_url,
        "client_id": "srx-cli",
        "access_ref": access_ref,
        "refresh_token": refresh,
    })
    .to_string()
}

fn seeded_store(
    token_url: &str,
    access_ref: &str,
) -> Result<InMemoryKeychainStore, Box<dyn std::error::Error>> {
    let store = InMemoryKeychainStore::new();
    store.write_secret(&KeychainRef::parse(ACCESS_REF)?, "old-access")?;
    store.write_secret(
        &KeychainRef::parse(REFRESH_REF)?,
        &record(token_url, "old-refresh+/=&x", access_ref),
    )?;
    Ok(store)
}

fn read(store: &InMemoryKeychainStore, uri: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(store
        .read_secret(&KeychainRef::parse(uri)?)?
        .as_str()
        .to_owned())
}

fn stored_refresh(store: &InMemoryKeychainStore) -> Result<String, Box<dyn std::error::Error>> {
    let value: serde_json::Value = serde_json::from_str(&read(store, REFRESH_REF)?)?;
    Ok(value["refresh_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned())
}

fn assert_untouched(store: &InMemoryKeychainStore) -> TestResult {
    assert_eq!(read(store, ACCESS_REF)?, "old-access");
    assert_eq!(stored_refresh(store)?, "old-refresh+/=&x");
    Ok(())
}

#[tokio::test]
async fn refresh_grant_rotates_both_tokens_in_the_broker_store() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, seen) = token_server(
        pki.server,
        "200 OK",
        "",
        r#"{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}"#,
    )
    .await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;

    refresh_oauth_tokens(&request(), ALLOW, &store, pki.client, Some(addr)).await?;

    assert_eq!(read(&store, ACCESS_REF)?, "new-access");
    assert_eq!(stored_refresh(&store)?, "new-refresh");
    let sent = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(sent.starts_with("POST /oauth/token HTTP/1.1\r\n"), "{sent}");
    let lower = sent.to_ascii_lowercase();
    assert!(lower.contains("host: auth.example.com\r\n"));
    assert!(lower.contains("content-type: application/x-www-form-urlencoded\r\n"));
    assert!(sent.ends_with(
        "grant_type=refresh_token&refresh_token=old-refresh%2B%2F%3D%26x&client_id=srx-cli"
    ));
    Ok(())
}

#[tokio::test]
async fn response_without_new_refresh_token_keeps_the_old_one() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, _seen) =
        token_server(pki.server, "200 OK", "", r#"{"access_token":"new-access"}"#).await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;

    refresh_oauth_tokens(&request(), ALLOW, &store, pki.client, Some(addr)).await?;

    assert_eq!(read(&store, ACCESS_REF)?, "new-access");
    assert_eq!(stored_refresh(&store)?, "old-refresh+/=&x");
    Ok(())
}

#[tokio::test]
async fn invalid_grant_is_rejected_and_keeps_stored_tokens() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, _seen) = token_server(
        pki.server,
        "400 Bad Request",
        "",
        r#"{"error":"invalid_grant"}"#,
    )
    .await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;

    let res = refresh_oauth_tokens(&request(), ALLOW, &store, pki.client, Some(addr)).await;

    assert!(
        matches!(res, Err(OAuthRefreshError::Rejected { status: 400 })),
        "{res:?}"
    );
    assert_untouched(&store)
}

#[tokio::test]
async fn redirects_are_not_followed() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, _seen) = token_server(
        pki.server,
        "307 Temporary Redirect",
        "Location: https://evil.example.net/token\r\n",
        "",
    )
    .await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;

    let res = refresh_oauth_tokens(&request(), ALLOW, &store, pki.client, Some(addr)).await;

    assert!(matches!(res, Err(OAuthRefreshError::Failed(_))), "{res:?}");
    assert_untouched(&store)
}

#[tokio::test]
async fn untrusted_certificate_or_unlisted_endpoint_sends_nothing() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, seen) = token_server(pki.server, "200 OK", "", "{}").await?;
    let store = seeded_store("https://evil.example.net/token", ACCESS_REF)?;
    let unlisted = refresh_oauth_tokens(
        &request(),
        ALLOW,
        &store,
        Arc::clone(&pki.client),
        Some(addr),
    )
    .await;
    assert!(
        matches!(unlisted, Err(OAuthRefreshError::Failed(_))),
        "{unlisted:?}"
    );

    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;
    let webpki_only = Arc::new(build_rustls_client_config()?);
    let untrusted = refresh_oauth_tokens(&request(), ALLOW, &store, webpki_only, Some(addr)).await;
    assert!(
        matches!(untrusted, Err(OAuthRefreshError::Failed(_))),
        "{untrusted:?}"
    );
    assert!(seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    assert_untouched(&store)
}

#[tokio::test]
async fn airgap_plaintext_and_self_overwrite_are_refused_before_connecting() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, seen) = token_server(pki.server, "200 OK", "", "{}").await?;
    let mut airgap = request();
    airgap.egress_tier = EgressTier::AirgapLocal;
    let plain_url = "http://auth.example.com/oauth/token";
    let cases = [
        (airgap, seeded_store(TOKEN_URL, ACCESS_REF)?, ALLOW),
        (
            request(),
            seeded_store(plain_url, ACCESS_REF)?,
            &[plain_url][..],
        ),
        (request(), seeded_store(TOKEN_URL, REFRESH_REF)?, ALLOW),
    ];

    for (req, store, allow) in cases {
        let res =
            refresh_oauth_tokens(&req, allow, &store, Arc::clone(&pki.client), Some(addr)).await;
        assert!(matches!(res, Err(OAuthRefreshError::Failed(_))), "{res:?}");
        assert_untouched(&store)?;
    }
    assert!(seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    Ok(())
}

#[tokio::test]
async fn errors_never_carry_token_bytes() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, _seen) = token_server(
        pki.server,
        "200 OK",
        "",
        r#"{"access_token":["leak-canary-token"]}"#,
    )
    .await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;

    let res = refresh_oauth_tokens(&request(), ALLOW, &store, pki.client, Some(addr)).await;

    let Err(err) = res else {
        return Err("malformed token response must fail".into());
    };
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("leak-canary-token"), "{shown}");
    assert!(!shown.contains("old-refresh"), "{shown}");
    Ok(())
}

#[test]
fn built_in_allowlist_is_https_only() {
    assert!(!OAUTH_TOKEN_ENDPOINT_ALLOWLIST.is_empty());
    for url in OAUTH_TOKEN_ENDPOINT_ALLOWLIST {
        assert!(url.starts_with("https://"), "{url}");
    }
}

#[test]
fn proxy_binary_reads_the_spec_from_stdin_and_enforces_airgap() -> TestResult {
    let mut child = Command::new(env!("CARGO_BIN_EXE_srx-proxy"))
        .arg("--oauth-refresh-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("no child stdin")?
        .write_all(br#"{"refresh_ref":"keychain://sharbh-test/absent","egress_tier":0}"#)?;

    let out = child.wait_with_output()?;

    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("airgap"), "{stderr}");
    Ok(())
}

fn scratch_lock_dir(tag: &str) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    Ok(std::env::temp_dir().join(format!("srx-oauth-{tag}-{}-{nanos}", std::process::id())))
}

/// Two brokers for one record must not both present the same rotating refresh token.
#[tokio::test]
async fn concurrent_refreshes_submit_the_refresh_token_once() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    // The token server accepts one connection only.
    let (addr, seen) = token_server(
        pki.server,
        "200 OK",
        "",
        r#"{"access_token":"new-access","refresh_token":"new-refresh"}"#,
    )
    .await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;
    let locks = scratch_lock_dir("concurrent")?;
    let req = request();
    let run = || {
        refresh_oauth_tokens_exclusive(
            &locks,
            &req,
            ALLOW,
            &store,
            Arc::clone(&pki.client),
            Some(addr),
        )
    };

    let (first, second) = tokio::join!(run(), run());
    let _ = std::fs::remove_dir_all(&locks);

    first?;
    second?;
    assert_eq!(read(&store, ACCESS_REF)?, "new-access");
    assert_eq!(stored_refresh(&store)?, "new-refresh");
    let sent = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(sent.contains("refresh_token=old-refresh"), "{sent}");
    Ok(())
}

#[tokio::test]
async fn rotated_refresh_token_is_kept_when_the_access_token_is_unusable() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, _seen) = token_server(
        pki.server,
        "200 OK",
        "",
        r#"{"refresh_token":"new-refresh"}"#,
    )
    .await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;

    let res = refresh_oauth_tokens(&request(), ALLOW, &store, pki.client, Some(addr)).await;

    assert!(matches!(res, Err(OAuthRefreshError::Failed(_))), "{res:?}");
    assert_eq!(read(&store, ACCESS_REF)?, "old-access");
    assert_eq!(stored_refresh(&store)?, "new-refresh");
    Ok(())
}

#[tokio::test]
async fn rotated_refresh_token_with_control_chars_is_rejected_without_overwriting() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, _seen) = token_server(
        pki.server,
        "200 OK",
        "",
        r#"{"access_token":"new-access","refresh_token":"bad\nrefresh"}"#,
    )
    .await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;

    let res = refresh_oauth_tokens(&request(), ALLOW, &store, pki.client, Some(addr)).await;

    assert!(matches!(res, Err(OAuthRefreshError::Failed(_))), "{res:?}");
    assert_untouched(&store)
}

#[tokio::test]
async fn malformed_endpoint_urls_are_rejected_even_if_allowlisted() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, seen) = token_server(pki.server, "200 OK", "", "{}").await?;
    for bad in [
        "https://auth.example.com/oauth/token?foo=bar",
        "https://auth.example.com/oauth/../token",
        "https://auth.example.com/oauth//token",
        "https://-bad.example.com/oauth/token",
        "https://bad-.example.com/oauth/token",
        "https://auth..example.com/oauth/token",
        "https://auth.example.com./oauth/token",
    ] {
        let store = seeded_store(bad, ACCESS_REF)?;
        let res = refresh_oauth_tokens(
            &request(),
            &[bad],
            &store,
            Arc::clone(&pki.client),
            Some(addr),
        )
        .await;
        assert!(
            matches!(res, Err(OAuthRefreshError::Failed(_))),
            "{bad}: {res:?}"
        );
        assert_untouched(&store)?;
    }
    assert!(seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn exclusive_refresh_rejects_unsafe_lock_dir_and_lock_file() -> TestResult {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{PermissionsExt, symlink};

    let pki = test_pki("auth.example.com")?;
    let (addr, seen) = token_server(pki.server, "200 OK", "", "{}").await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;
    let req = request();
    let lock_name: String = Sha256::digest(REFRESH_REF.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let lock_file_name = format!("oauth-{lock_name}.lock");

    // 1. Symlinked lock_dir.
    let base = scratch_lock_dir("unsafe-base")?;
    let real_dir = base.join("real");
    let link_dir = base.join("link");
    std::fs::create_dir_all(&real_dir)?;
    std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700))?;
    symlink(&real_dir, &link_dir)?;
    let res = refresh_oauth_tokens_exclusive(
        &link_dir,
        &req,
        ALLOW,
        &store,
        Arc::clone(&pki.client),
        Some(addr),
    )
    .await;
    assert!(matches!(res, Err(OAuthRefreshError::Failed(_))), "{res:?}");

    // 2. World-writable lock_dir.
    let open_dir = base.join("open");
    std::fs::create_dir_all(&open_dir)?;
    std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777))?;
    let res = refresh_oauth_tokens_exclusive(
        &open_dir,
        &req,
        ALLOW,
        &store,
        Arc::clone(&pki.client),
        Some(addr),
    )
    .await;
    assert!(matches!(res, Err(OAuthRefreshError::Failed(_))), "{res:?}");

    // 3. Symlinked lock file.
    let sym_dir = base.join("symfile");
    std::fs::create_dir_all(&sym_dir)?;
    std::fs::set_permissions(&sym_dir, std::fs::Permissions::from_mode(0o700))?;
    let target_file = base.join("target.lock");
    std::fs::write(&target_file, b"")?;
    std::fs::set_permissions(&target_file, std::fs::Permissions::from_mode(0o600))?;
    symlink(&target_file, sym_dir.join(&lock_file_name))?;
    let res = refresh_oauth_tokens_exclusive(
        &sym_dir,
        &req,
        ALLOW,
        &store,
        Arc::clone(&pki.client),
        Some(addr),
    )
    .await;
    assert!(matches!(res, Err(OAuthRefreshError::Failed(_))), "{res:?}");

    // 4. Hardlinked lock file.
    let hard_dir = base.join("hardfile");
    std::fs::create_dir_all(&hard_dir)?;
    std::fs::set_permissions(&hard_dir, std::fs::Permissions::from_mode(0o700))?;
    let orig_file = base.join("orig.lock");
    std::fs::write(&orig_file, b"")?;
    std::fs::set_permissions(&orig_file, std::fs::Permissions::from_mode(0o600))?;
    std::fs::hard_link(&orig_file, hard_dir.join(&lock_file_name))?;
    let res = refresh_oauth_tokens_exclusive(
        &hard_dir,
        &req,
        ALLOW,
        &store,
        Arc::clone(&pki.client),
        Some(addr),
    )
    .await;
    assert!(matches!(res, Err(OAuthRefreshError::Failed(_))), "{res:?}");

    let _ = std::fs::remove_dir_all(&base);
    assert!(seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    assert_untouched(&store)
}

#[tokio::test]
async fn refresh_sends_rfc8707_resource_indicator_and_blocks_audience_mismatch() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, seen) = token_server(
        pki.server,
        "200 OK",
        "",
        r#"{"access_token":"new-access","refresh_token":"new-refresh"}"#,
    )
    .await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;
    let mut req = request();
    req.resource_uri = Some("https://mcp.example.com/v1".to_owned());

    refresh_oauth_tokens(&req, ALLOW, &store, Arc::clone(&pki.client), Some(addr)).await?;
    let sent = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        sent.contains("resource=https%3A%2F%2Fmcp.example.com%2Fv1"),
        "expected RFC 8707 resource parameter in body: {sent}"
    );

    // Changing resource_uri against a pinned refresh record must fail closed.
    let mut wrong_aud = request();
    wrong_aud.resource_uri = Some("https://evil.example.com/v1".to_owned());
    let mismatch = refresh_oauth_tokens(
        &wrong_aud,
        ALLOW,
        &store,
        Arc::clone(&pki.client),
        Some(addr),
    )
    .await;
    assert!(
        matches!(mismatch, Err(OAuthRefreshError::Failed(_))),
        "{mismatch:?}"
    );

    for bad_uri in [
        "http://remote.example.com/v1",
        "https://mcp.example.com/v1?x=1",
        "https://mcp.example.com/../v1",
    ] {
        let mut bad_req = request();
        bad_req.resource_uri = Some(bad_uri.to_owned());
        let res =
            refresh_oauth_tokens(&bad_req, ALLOW, &store, Arc::clone(&pki.client), Some(addr))
                .await;
        assert!(
            matches!(res, Err(OAuthRefreshError::Failed(_))),
            "expected failure for {bad_uri}: {res:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn rejected_refresh_persists_reauth_required_and_blocks_retry() -> TestResult {
    let pki = test_pki("auth.example.com")?;
    let (addr, _seen) = token_server(
        pki.server,
        "400 Bad Request",
        "",
        r#"{"error":"invalid_grant"}"#,
    )
    .await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;

    let first = refresh_oauth_tokens(
        &request(),
        ALLOW,
        &store,
        Arc::clone(&pki.client),
        Some(addr),
    )
    .await;
    assert!(
        matches!(first, Err(OAuthRefreshError::Rejected { status: 400 })),
        "{first:?}"
    );

    // Follow-up retry must fail with Rejected { status: 401 } without dialing the server.
    let dead_addr: SocketAddr = "127.0.0.1:1".parse()?;
    let second = refresh_oauth_tokens(
        &request(),
        ALLOW,
        &store,
        Arc::clone(&pki.client),
        Some(dead_addr),
    )
    .await;
    assert!(
        matches!(second, Err(OAuthRefreshError::Rejected { status: 401 })),
        "{second:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn refresh_exclusive_returns_lock_timeout_when_record_lock_held() -> TestResult {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    let pki = test_pki("auth.example.com")?;
    let (addr, seen) = token_server(
        pki.server,
        "200 OK",
        "",
        r#"{"access_token":"new-access","refresh_token":"new-refresh"}"#,
    )
    .await?;
    let store = seeded_store(TOKEN_URL, ACCESS_REF)?;
    let locks = scratch_lock_dir("lock-timeout")?;
    let _ = std::fs::remove_dir_all(&locks);
    std::fs::create_dir_all(&locks)?;
    std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o700))?;

    let lock_hash: String = Sha256::digest(REFRESH_REF.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let lock_file = locks.join(format!("oauth-{lock_hash}.lock"));
    let holder = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_file)?;
    std::fs::set_permissions(&lock_file, std::fs::Permissions::from_mode(0o600))?;
    holder.try_lock()?;

    let res = refresh_oauth_tokens_exclusive(
        &locks,
        &request(),
        ALLOW,
        &store,
        Arc::clone(&pki.client),
        Some(addr),
    )
    .await;
    drop(holder);
    let _ = std::fs::remove_dir_all(&locks);

    assert!(
        matches!(res, Err(OAuthRefreshError::LockTimeout)),
        "{res:?}"
    );
    assert!(seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    Ok(())
}

fn valid_jwks_body() -> &'static str {
    r#"{"keys":[
      {"kty":"OKP","crv":"Ed25519","kid":"ed-1","use":"sig","alg":"EdDSA","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
      {"kty":"EC","crv":"P-256","kid":"ec-1","use":"sig","alg":"ES256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"},
      {"kty":"RSA","kid":"rsa-1","use":"sig","alg":"RS256","n":"AQAB","e":"AQAB"}
    ]}"#
}

#[tokio::test]
async fn jwks_sync_persists_valid_snapshot_0600_and_verifies_digest() -> TestResult {
    use srx_sandbox::oauth_refresh::{OAuthJwksSyncRequest, sync_oauth_jwks_snapshot};

    let jwks_url = "https://auth.example.com/.well-known/jwks.json";
    let pki = test_pki("auth.example.com")?;
    let (addr, _seen) = token_server(pki.server, "200 OK", "", valid_jwks_body()).await?;
    let dir = scratch_lock_dir("jwks-valid")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let snap = dir.join("idp.jwks.json");
    let req = OAuthJwksSyncRequest {
        jwks_url: jwks_url.to_owned(),
        snapshot_path: snap.to_str().ok_or("non-utf8 path")?.to_owned(),
        egress_tier: EgressTier::InternetRelay,
        allow_lan_rfc1918: false,
        signed_issuers_path: None,
        signed_issuers_pubkey_hex: None,
    };

    let receipt = sync_oauth_jwks_snapshot(&req, &[jwks_url], pki.client, Some(addr)).await?;
    assert_eq!(receipt.schema_ver, 1);
    assert_eq!(receipt.key_count, 3);
    assert_eq!(receipt.sha256_hex.len(), 64);

    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&snap)?)?;
    assert_eq!(saved["key_count"], 3);
    assert_eq!(saved["sha256_hex"], receipt.sha256_hex);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&snap)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn jwks_sync_rejects_airgap_unlisted_redirect_invalid_keys_and_symlinks() -> TestResult {
    use srx_sandbox::oauth_refresh::{
        MAX_JWKS_KEYS, OAuthJwksSyncRequest, sync_oauth_jwks_snapshot, validate_jwks_document,
    };

    let jwks_url = "https://auth.example.com/.well-known/jwks.json";
    let dir = scratch_lock_dir("jwks-reject")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let snap = dir.join("out.json");
    let snap_str = snap.to_str().ok_or("non-utf8 path")?.to_owned();
    let pki = test_pki("auth.example.com")?;

    // 1. AirgapLocal fails closed.
    let airgap_req = OAuthJwksSyncRequest {
        jwks_url: jwks_url.to_owned(),
        snapshot_path: snap_str.clone(),
        egress_tier: EgressTier::AirgapLocal,
        allow_lan_rfc1918: false,
        signed_issuers_path: None,
        signed_issuers_pubkey_hex: None,
    };
    assert!(
        sync_oauth_jwks_snapshot(&airgap_req, &[jwks_url], Arc::clone(&pki.client), None)
            .await
            .is_err()
    );

    // 2. Non-allowlisted URL fails closed.
    let unlisted_req = OAuthJwksSyncRequest {
        jwks_url: "https://evil.example.com/.well-known/jwks.json".to_owned(),
        snapshot_path: snap_str.clone(),
        egress_tier: EgressTier::InternetRelay,
        allow_lan_rfc1918: false,
        signed_issuers_path: None,
        signed_issuers_pubkey_hex: None,
    };
    assert!(
        sync_oauth_jwks_snapshot(&unlisted_req, &[jwks_url], Arc::clone(&pki.client), None)
            .await
            .is_err()
    );

    // 3. 302 redirect fails closed.
    let (redir_addr, _seen) = token_server(
        Arc::clone(&pki.server),
        "302 Found",
        "Location: https://other.example.com/jwks\r\n",
        "",
    )
    .await?;
    let ok_req = OAuthJwksSyncRequest {
        jwks_url: jwks_url.to_owned(),
        snapshot_path: snap_str.clone(),
        egress_tier: EgressTier::InternetRelay,
        allow_lan_rfc1918: false,
        signed_issuers_path: None,
        signed_issuers_pubkey_hex: None,
    };
    assert!(
        sync_oauth_jwks_snapshot(
            &ok_req,
            &[jwks_url],
            Arc::clone(&pki.client),
            Some(redir_addr)
        )
        .await
        .is_err()
    );

    // 4. Document validator rejects duplicate keys, private key material, oct, duplicate kid, and > MAX_JWKS_KEYS.
    assert!(validate_jwks_document(br#"{"keys":[],"keys":[]}"#).is_err());
    assert!(
        validate_jwks_document(
            br#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AAAA","d":"BBBB"}]}"#
        )
        .is_err()
    );
    assert!(validate_jwks_document(br#"{"keys":[{"kty":"oct","k":"AAAA"}]}"#).is_err());
    assert!(
        validate_jwks_document(
            br#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"dup","x":"AAAA"},{"kty":"OKP","crv":"Ed25519","kid":"dup","x":"BBBB"}]}"#
        )
        .is_err()
    );
    let too_many: Vec<serde_json::Value> = (0..=MAX_JWKS_KEYS)
        .map(|i| serde_json::json!({"kty":"OKP","crv":"Ed25519","kid":format!("k{i}"),"x":"AAAA"}))
        .collect();
    let too_many_bytes = serde_json::to_vec(&serde_json::json!({"keys": too_many}))?;
    assert!(validate_jwks_document(&too_many_bytes).is_err());

    // 5. Symlink destination and parent rejected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_file = dir.join("real.json");
        std::fs::write(&real_file, b"{}")?;
        let link_file = dir.join("link.json");
        symlink(&real_file, &link_file)?;
        let mut sym_req = ok_req.clone();
        sym_req.snapshot_path = link_file.to_str().ok_or("non-utf8")?.to_owned();
        assert!(
            sync_oauth_jwks_snapshot(&sym_req, &[jwks_url], Arc::clone(&pki.client), None)
                .await
                .is_err()
        );
        let real_dir = dir.join("realdir");
        std::fs::create_dir_all(&real_dir)?;
        let link_dir = dir.join("linkdir");
        symlink(&real_dir, &link_dir)?;
        let mut sym_dir_req = ok_req;
        sym_dir_req.snapshot_path = link_dir
            .join("out.json")
            .to_str()
            .ok_or("non-utf8")?
            .to_owned();
        assert!(
            sync_oauth_jwks_snapshot(&sym_dir_req, &[jwks_url], Arc::clone(&pki.client), None)
                .await
                .is_err()
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn jwks_sync_authorizes_signed_oauth_issuers_and_rejects_tampered() -> TestResult {
    use ed25519_dalek::{Signer, SigningKey};
    use srx_sandbox::oauth_refresh::{
        OAuthJwksSyncRequest, SignedOAuthIssuerEntry, SignedOAuthIssuersFile,
        canonical_oauth_issuers_bytes, sync_oauth_jwks_snapshot,
    };

    let dir = scratch_lock_dir("jwks-signed")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let pk_hex: String = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let entries = vec![SignedOAuthIssuerEntry {
        issuer_url: "https://idp.tenant.example.com/t1".to_owned(),
        token_url: "https://idp.tenant.example.com/t1/oauth/token".to_owned(),
    }];
    let msg = canonical_oauth_issuers_bytes(1, &entries);
    let sig_hex: String = sk
        .sign(&msg)
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let issuers_path = dir.join("oauth-issuers.json");
    let issuers_doc = SignedOAuthIssuersFile {
        schema_ver: 1,
        issuers: entries.clone(),
        signature_hex: sig_hex,
    };
    std::fs::write(&issuers_path, serde_json::to_vec(&issuers_doc)?)?;

    let pki = test_pki("idp.tenant.example.com")?;
    let (addr, _seen) = token_server(pki.server, "200 OK", "", valid_jwks_body()).await?;
    let snap = dir.join("tenant.jwks.json");
    let ok_req = OAuthJwksSyncRequest {
        jwks_url: "https://idp.tenant.example.com/t1/.well-known/jwks.json".to_owned(),
        snapshot_path: snap.to_str().ok_or("non-utf8")?.to_owned(),
        egress_tier: EgressTier::InternetRelay,
        allow_lan_rfc1918: false,
        signed_issuers_path: Some(issuers_path.to_str().ok_or("non-utf8")?.to_owned()),
        signed_issuers_pubkey_hex: Some(pk_hex.clone()),
    };
    let receipt =
        sync_oauth_jwks_snapshot(&ok_req, &[], Arc::clone(&pki.client), Some(addr)).await?;
    assert_eq!(receipt.key_count, 3);

    // Sibling prefix (/t10 vs /t1) must be denied.
    let mut prefix_req = ok_req.clone();
    prefix_req.jwks_url = "https://idp.tenant.example.com/t10/.well-known/jwks.json".to_owned();
    assert!(
        sync_oauth_jwks_snapshot(&prefix_req, &[], Arc::clone(&pki.client), Some(addr))
            .await
            .is_err()
    );

    // Tampered manifest signature must be denied.
    let bad_doc = SignedOAuthIssuersFile {
        schema_ver: 1,
        issuers: entries,
        signature_hex: "00".repeat(64),
    };
    std::fs::write(&issuers_path, serde_json::to_vec(&bad_doc)?)?;
    assert!(
        sync_oauth_jwks_snapshot(&ok_req, &[], pki.client, Some(addr))
            .await
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
