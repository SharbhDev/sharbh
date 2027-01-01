//! Tier 1 external tests for zero-SQLite `srx-relay` edge capability-URL authorization (`ADR-0046`).

use ed25519_dalek::SigningKey;
use ring::digest::{SHA256, digest};
use srx_relay::{
    EDGE_INGRESS_CONFIG_FILENAME, EdgeIngressEndpointEntry, EdgeIngressTable,
    parse_and_authorize_webhook_path, sign_relay_arrival_attestation,
    verify_relay_arrival_attestation,
};
use std::path::PathBuf;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "srx-relay-edge-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(input: &[u8]) -> String {
    let d = digest(&SHA256, input);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn edge_ingress_json_enforces_0600_mode_and_authorizes_cap_url() -> TestResult {
    let tmp = TempDir::new("cap")?;
    let cfg_path = tmp.0.join(EDGE_INGRESS_CONFIG_FILENAME);
    let cap_token = "cap_live_secret_token_0123456789";
    let disabled_token = "cap_disabled_token_9876543210";
    let json = serde_json::json!({
        "schema_ver": 1,
        "endpoints": [
            {
                "endpoint_id": vec![1u8; 16],
                "provider": "github",
                "route_slug": "repo-pr",
                "cap_token_sha256_hex": sha256_hex(cap_token.as_bytes()),
                "enabled": true,
                "max_body_bytes": 65536
            },
            {
                "endpoint_id": vec![2u8; 16],
                "provider": "stripe",
                "route_slug": "billing",
                "cap_token_sha256_hex": sha256_hex(disabled_token.as_bytes()),
                "enabled": false,
                "max_body_bytes": 65536
            }
        ]
    });
    std::fs::write(&cfg_path, serde_json::to_vec(&json)?)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644))?;
        assert!(
            EdgeIngressTable::load_from_state_dir(&tmp.0).is_err(),
            "world-readable edge-ingress.json must be rejected"
        );
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let table = EdgeIngressTable::load_from_state_dir(&tmp.0)?;
    assert_eq!(table.len(), 2);

    let ok_path = format!("/webhooks/github/repo-pr/{cap_token}");
    let hit = parse_and_authorize_webhook_path(&ok_path, &table)
        .ok_or("expected valid cap URL to authorize")?;
    assert_eq!(hit.endpoint_id, [1u8; 16]);

    // Wrong token, disabled endpoint, extra segment, and unknown route must fail closed.
    assert!(
        parse_and_authorize_webhook_path("/webhooks/github/repo-pr/wrong_token", &table).is_none()
    );
    assert!(
        parse_and_authorize_webhook_path(
            &format!("/webhooks/stripe/billing/{disabled_token}"),
            &table
        )
        .is_none()
    );
    assert!(parse_and_authorize_webhook_path(&format!("{ok_path}/extra"), &table).is_none());
    assert!(
        parse_and_authorize_webhook_path(&format!("/webhooks/github/other/{cap_token}"), &table)
            .is_none()
    );

    // Duplicate (provider, route_slug) is rejected during table build.
    let dup = EdgeIngressTable::from_entries(vec![
        EdgeIngressEndpointEntry {
            endpoint_id: [3u8; 16],
            provider: "github".to_owned(),
            route_slug: "dup".to_owned(),
            cap_token_sha256_hex: sha256_hex(b"a"),
            enabled: true,
            max_body_bytes: 4096,
            recipient_node_id_hex: None,
        },
        EdgeIngressEndpointEntry {
            endpoint_id: [4u8; 16],
            provider: "github".to_owned(),
            route_slug: "dup".to_owned(),
            cap_token_sha256_hex: sha256_hex(b"b"),
            enabled: true,
            max_body_bytes: 4096,
            recipient_node_id_hex: None,
        },
    ]);
    assert!(dup.is_err());
    Ok(())
}

#[test]
fn relay_arrival_attestation_verifies_exact_body_and_rejects_tampering() -> TestResult {
    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let pk = sk.verifying_key().to_bytes();
    let wrong_pk = SigningKey::from_bytes(&[0x66; 32])
        .verifying_key()
        .to_bytes();
    let body = br#"{"action":"opened","number":42}"#;

    let att =
        sign_relay_arrival_attestation(&sk, [0x11; 16], "github", "repo-pr", 1_760_000_000, body)?;
    verify_relay_arrival_attestation(&pk, &att, body)?;

    assert!(verify_relay_arrival_attestation(&pk, &att, b"tampered body").is_err());
    assert!(verify_relay_arrival_attestation(&wrong_pk, &att, body).is_err());

    let mut bad_ts = att.clone();
    bad_ts.arrival_secs += 1;
    assert!(verify_relay_arrival_attestation(&pk, &bad_ts, body).is_err());
    Ok(())
}

fn decode_hex_32(raw: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if raw.len() != 64 {
        return Err("expected 64 hex chars".into());
    }
    let mut out = [0u8; 32];
    for (i, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char).to_digit(16).ok_or("bad hex")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("bad hex")?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

async fn send_post(
    addr: std::net::SocketAddr,
    path: &str,
    body: &[u8],
) -> Result<String, Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        addr.port(),
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_gateway_routes_edge_webhook_cap_and_signs_arrival() -> TestResult {
    let tmp = TempDir::new("gateway")?;
    let cap_token = "cap_gateway_secret_abcdef0123456789";
    let cfg_path = tmp.0.join(EDGE_INGRESS_CONFIG_FILENAME);
    let json = serde_json::json!({
        "schema_ver": 1,
        "endpoints": [
            {
                "endpoint_id": vec![0xAAu8; 16],
                "provider": "github",
                "route_slug": "repo-pr",
                "cap_token_sha256_hex": sha256_hex(cap_token.as_bytes()),
                "enabled": true,
                "max_body_bytes": 1024
            }
        ]
    });
    std::fs::write(&cfg_path, serde_json::to_vec(&json)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
    let sd_srv = std::sync::Arc::clone(&shutdown);
    let mut cfg = srx_relay::GatewayConfig::loopback(tmp.0.clone());
    cfg.listen_addr = addr.to_string();
    let srv = tokio::spawn(async move { srx_relay::serve_gateway(cfg, listener, sd_srv).await });

    let ok_body = br#"{"event":"push"}"#;
    let ok_path = format!("/webhooks/github/repo-pr/{cap_token}");
    let ok_resp = send_post(addr, &ok_path, ok_body).await?;
    assert!(
        ok_resp.starts_with("HTTP/1.1 202"),
        "expected 202, got: {ok_resp}"
    );
    let body_text = ok_resp.split_once("\r\n\r\n").ok_or("missing HTTP body")?.1;
    let parsed: serde_json::Value = serde_json::from_str(body_text)?;
    assert_eq!(parsed["accepted"], true);
    let pk_hex = parsed["relay_pubkey_hex"]
        .as_str()
        .ok_or("missing relay_pubkey_hex")?;
    let pk = decode_hex_32(pk_hex)?;
    let att: srx_relay::RelayArrivalAttestation =
        serde_json::from_value(parsed["attestation"].clone())?;
    verify_relay_arrival_attestation(&pk, &att, ok_body)?;

    let bad_resp = send_post(addr, "/webhooks/github/repo-pr/bad_cap", ok_body).await?;
    assert!(
        bad_resp.starts_with("HTTP/1.1 401"),
        "expected 401, got: {bad_resp}"
    );

    let big_body = vec![b'x'; 2048];
    let big_resp = send_post(addr, &ok_path, &big_body).await?;
    assert!(
        big_resp.starts_with("HTTP/1.1 413"),
        "expected 413, got: {big_resp}"
    );

    shutdown.notify_waiters();
    let _ = srv.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_gateway_enqueues_edge_webhook_into_blind_mailbox() -> TestResult {
    let tmp = TempDir::new("enqueue")?;
    let cap_token = "cap_enqueue_secret_abcdef0123456789";
    let recipient_hex = "42".repeat(32);
    let bearer = "tok-edge-enqueue-test";
    let cfg_path = tmp.0.join(EDGE_INGRESS_CONFIG_FILENAME);
    let json = serde_json::json!({
        "schema_ver": 1,
        "endpoints": [
            {
                "endpoint_id": vec![0xBBu8; 16],
                "provider": "github",
                "route_slug": "repo-pr",
                "cap_token_sha256_hex": sha256_hex(cap_token.as_bytes()),
                "enabled": true,
                "max_body_bytes": 4096,
                "recipient_node_id_hex": recipient_hex,
            }
        ]
    });
    std::fs::write(&cfg_path, serde_json::to_vec(&json)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
    let sd_srv = std::sync::Arc::clone(&shutdown);
    let mut cfg = srx_relay::GatewayConfig::loopback(tmp.0.clone());
    cfg.listen_addr = addr.to_string();
    cfg.bearer_token = Some(bearer.to_owned());
    let srv = tokio::spawn(async move { srx_relay::serve_gateway(cfg, listener, sd_srv).await });

    let ok_body = br#"{"action":"opened"}"#;
    let ok_path = format!("/webhooks/github/repo-pr/{cap_token}");
    let ok_resp = send_post(addr, &ok_path, ok_body).await?;
    assert!(
        ok_resp.starts_with("HTTP/1.1 202"),
        "expected 202, got: {ok_resp}"
    );
    let body_text = ok_resp.split_once("\r\n\r\n").ok_or("missing HTTP body")?.1;
    let parsed: serde_json::Value = serde_json::from_str(body_text)?;
    assert_eq!(parsed["mailbox_enqueued"], true);
    assert_eq!(parsed["envelopes_enqueued"], 1);

    // Peek mailbox and confirm one envelope was deposited for recipient_hex.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let peek_body = serde_json::to_vec(&serde_json::json!({
        "recipient_node_id_hex": recipient_hex,
        "after_seq": 0,
        "limit": 8,
    }))?;
    let head = format!(
        "POST /api/v1/identity/mailbox/peek HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        addr.port(),
        peek_body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&peek_body).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let peek_text = String::from_utf8_lossy(&raw);
    assert!(peek_text.starts_with("HTTP/1.1 200"), "got: {peek_text}");
    let peek_json: serde_json::Value =
        serde_json::from_str(peek_text.split_once("\r\n\r\n").ok_or("missing body")?.1)?;
    let envs = peek_json["envelopes"]
        .as_array()
        .ok_or("missing envelopes array")?;
    assert_eq!(envs.len(), 1);

    shutdown.notify_waiters();
    let _ = srv.await;
    Ok(())
}

#[test]
fn edge_ingress_rejects_dup_tokens_weak_keys_symlink_dir_and_deep_json() -> TestResult {
    // Duplicate cap_token_sha256 across distinct endpoints must fail closed.
    let shared_sha = sha256_hex(b"shared_cap_token");
    let dup_tok = EdgeIngressTable::from_entries(vec![
        EdgeIngressEndpointEntry {
            endpoint_id: [10u8; 16],
            provider: "github".to_owned(),
            route_slug: "r1".to_owned(),
            cap_token_sha256_hex: shared_sha.clone(),
            enabled: true,
            max_body_bytes: 4096,
            recipient_node_id_hex: None,
        },
        EdgeIngressEndpointEntry {
            endpoint_id: [11u8; 16],
            provider: "stripe".to_owned(),
            route_slug: "r2".to_owned(),
            cap_token_sha256_hex: shared_sha,
            enabled: true,
            max_body_bytes: 4096,
            recipient_node_id_hex: None,
        },
    ]);
    assert!(dup_tok.is_err());

    // Unsupported provider with ANSI/BiDi must sanitize error output.
    let prov_err = match EdgeIngressTable::from_entries(vec![EdgeIngressEndpointEntry {
        endpoint_id: [12u8; 16],
        provider: "bad\x1b[31m\u{202E}".to_owned(),
        route_slug: "r3".to_owned(),
        cap_token_sha256_hex: sha256_hex(b"tok3"),
        enabled: true,
        max_body_bytes: 4096,
        recipient_node_id_hex: None,
    }]) {
        Err(e) => e.to_string(),
        Ok(_) => return Err("expected unsupported provider error".into()),
    };
    assert!(!prov_err.contains('\x1b'));
    assert!(!prov_err.contains('\u{202E}'));

    // Reject zero endpoint_id, negative arrival_secs, zero pubkey, and weak small-order Ed25519 key.
    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let pk = sk.verifying_key().to_bytes();
    let body = br#"{"ok":true}"#;
    assert!(
        sign_relay_arrival_attestation(&sk, [0u8; 16], "github", "repo-pr", 1_760_000_000, body)
            .is_err()
    );
    assert!(sign_relay_arrival_attestation(&sk, [1u8; 16], "github", "repo-pr", -1, body).is_err());
    let att =
        sign_relay_arrival_attestation(&sk, [1u8; 16], "github", "repo-pr", 1_760_000_000, body)?;
    assert!(verify_relay_arrival_attestation(&[0u8; 32], &att, body).is_err());
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1; // Edwards25519 identity point (small-order weak key).
    assert!(verify_relay_arrival_attestation(&weak_pk, &att, body).is_err());
    let mut bad_att = att.clone();
    bad_att.arrival_secs = -5;
    assert!(verify_relay_arrival_attestation(&pk, &bad_att, body).is_err());

    // Reject deeply nested JSON and symlink state_dir.
    let tmp = TempDir::new("deep")?;
    let cfg_path = tmp.0.join(EDGE_INGRESS_CONFIG_FILENAME);
    let deep = format!("{{\"a\":{}1{}}}", "[".repeat(20), "]".repeat(20));
    std::fs::write(&cfg_path, deep)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }
    assert!(EdgeIngressTable::load_from_state_dir(&tmp.0).is_err());

    #[cfg(unix)]
    {
        let link = tmp.0.join("sym-dir");
        std::os::unix::fs::symlink(&tmp.0, &link)?;
        assert!(EdgeIngressTable::load_from_state_dir(&link).is_err());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_gateway_rolls_back_partial_multi_chunk_webhook_on_backpressure() -> TestResult {
    let tmp = TempDir::new("partial")?;
    let cap_token = "cap_partial_secret_abcdef0123456789";
    let recipient = [0x43u8; 32];
    let recipient_hex = "43".repeat(32);
    let bearer = "tok-edge-partial-test";
    let cfg_path = tmp.0.join(EDGE_INGRESS_CONFIG_FILENAME);
    let json = serde_json::json!({
        "schema_ver": 1,
        "endpoints": [
            {
                "endpoint_id": vec![0xCCu8; 16],
                "provider": "github",
                "route_slug": "repo-pr",
                "cap_token_sha256_hex": sha256_hex(cap_token.as_bytes()),
                "enabled": true,
                "max_body_bytes": 65536,
                "recipient_node_id_hex": recipient_hex,
            }
        ]
    });
    std::fs::write(&cfg_path, serde_json::to_vec(&json)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }

    // Seed the recipient mailbox to two slots below the per-recipient cap.
    let seeded = srx_relay::MAX_MAILBOX_PER_RECIPIENT_V3.saturating_sub(2);
    let now_ns = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos(),
    )?;
    {
        let mut store = srx_relay::SegmentedMailboxStore::open(
            tmp.0.join("mailbox"),
            srx_relay::MAX_MAILBOX_GLOBAL_BYTES,
            now_ns,
        )?;
        for i in 0..seeded {
            let mut id = [0xEEu8; 16];
            id[..8].copy_from_slice(&(u64::try_from(i)?.saturating_add(1)).to_le_bytes());
            let env = srx_relay::BlindMailboxEnvelope::new_padded(
                id,
                recipient,
                [0x44u8; 32],
                now_ns.saturating_add(3_600_000_000_000),
                b"seed",
            )?;
            store.deposit(env, now_ns)?;
        }
        assert_eq!(store.pending_count(), seeded);
    }
    let mailbox_dir = tmp.0.join("mailbox");
    let segment_bytes = || -> Result<u64, Box<dyn std::error::Error>> {
        let mut total = 0u64;
        for entry in std::fs::read_dir(&mailbox_dir)? {
            total = total.saturating_add(entry?.metadata()?.len());
        }
        Ok(total)
    };
    let seeded_bytes = segment_bytes()?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
    let sd_srv = std::sync::Arc::clone(&shutdown);
    let mut cfg = srx_relay::GatewayConfig::loopback(tmp.0.clone());
    cfg.listen_addr = addr.to_string();
    cfg.bearer_token = Some(bearer.to_owned());
    let srv = tokio::spawn(async move { srx_relay::serve_gateway(cfg, listener, sd_srv).await });

    // A `40 KB` body encodes to more than two `60 KiB` chunks, so the set does not fit.
    let big_body = vec![b'x'; 40_000];
    let ok_path = format!("/webhooks/github/repo-pr/{cap_token}");
    for _ in 0..2 {
        let resp = send_post(addr, &ok_path, &big_body).await?;
        assert!(
            resp.starts_with("HTTP/1.1 503"),
            "expected 503, got: {resp}"
        );
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let head = format!(
        "GET /api/v1/identity/mailbox/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {bearer}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    stream.write_all(head.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let status_text = String::from_utf8_lossy(&raw);
    assert!(
        status_text.starts_with("HTTP/1.1 200"),
        "got: {status_text}"
    );
    let status_json: serde_json::Value =
        serde_json::from_str(status_text.split_once("\r\n\r\n").ok_or("missing body")?.1)?;
    assert_eq!(
        status_json["pending_envelopes"], seeded,
        "a failed multi-chunk webhook must not leave partial chunks in the mailbox"
    );

    shutdown.notify_waiters();
    let _ = srv.await;
    assert_eq!(
        segment_bytes()?,
        seeded_bytes,
        "a multi-chunk webhook that cannot fit must not write mailbox segment records"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_gateway_replies_413_when_relayed_webhook_exceeds_chunk_limit() -> TestResult {
    let tmp = TempDir::new("oversize")?;
    let cap_token = "cap_oversize_secret_abcdef0123456789";
    let recipient_hex = "45".repeat(32);
    let cfg_path = tmp.0.join(EDGE_INGRESS_CONFIG_FILENAME);
    let json = serde_json::json!({
        "schema_ver": 1,
        "endpoints": [
            {
                "endpoint_id": vec![0xDDu8; 16],
                "provider": "github",
                "route_slug": "repo-pr",
                "cap_token_sha256_hex": sha256_hex(cap_token.as_bytes()),
                "enabled": true,
                "max_body_bytes": srx_relay::MAX_EDGE_WEBHOOK_BODY_BYTES,
                "recipient_node_id_hex": recipient_hex,
            }
        ]
    });
    std::fs::write(&cfg_path, serde_json::to_vec(&json)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
    let sd_srv = std::sync::Arc::clone(&shutdown);
    let mut cfg = srx_relay::GatewayConfig::loopback(tmp.0.clone());
    cfg.listen_addr = addr.to_string();
    let srv = tokio::spawn(async move { srx_relay::serve_gateway(cfg, listener, sd_srv).await });

    // A `300 KiB` body passes `max_body_bytes` but its relayed payload exceeds `16` chunks.
    let big_body = vec![b'x'; 300 * 1024];
    let ok_path = format!("/webhooks/github/repo-pr/{cap_token}");
    let resp = send_post(addr, &ok_path, &big_body)
        .await
        .unwrap_or_else(|e| format!("<read error: {e}>"));
    assert!(
        resp.starts_with("HTTP/1.1 413 Payload Too Large"),
        "expected 413 reply, got: {resp:?}"
    );
    let body_text = resp.split_once("\r\n\r\n").ok_or("missing HTTP body")?.1;
    let parsed: serde_json::Value = serde_json::from_str(body_text)?;
    assert!(parsed["error"].is_string(), "expected JSON error body");

    shutdown.notify_waiters();
    let _ = srv.await;
    Ok(())
}
