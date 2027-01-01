//! Integration tests for `VER-SURF-67` (`specs/surfaces.md` §6.8):
//! Document vs. Worker CSP split, `COOP`/`COEP`, `PairingTicket` auth, SAS mismatch,
//! `/r/<slug>` single-use handoff, camera abort (`SRX-WEB-E05`), live Cedar policy check,
//! `ZeroizeOnDrop` logout revocation, and path-traversal confinement.

use serde_json::Value;
use srx_proto::EgressTier;
use srx_web::{
    DOCUMENT_CSP, MAX_PAIRING_PER_IP, WebAuthState, WebError, WebSecurityConfig, WebServer,
    system_now_ns, validate_config,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

struct RawResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

fn send_http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> RawResp {
    let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect failed: {e}"));
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream
        .write_all(req.as_bytes())
        .unwrap_or_else(|e| panic!("write failed: {e}"));
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .unwrap_or_else(|e| panic!("read failed: {e}"));
    let (head, body_part) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("HTTP/1.1 0");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    RawResp {
        status,
        headers,
        body: body_part.to_owned(),
    }
}

fn spawn_one_shot(server: std::sync::Arc<WebServer>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let _ = server.serve_once();
    })
}

fn url_encode(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[test]
fn ver_surf_67_document_vs_worker_csp_and_isolation_headers() {
    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        root_dir: None,
        workspace_dir: None,
        state_dir: None,
        relay_urls: vec!["https://relay.sharbh.dev".to_owned()],
        egress: EgressTier::InternetRelay,
        allow_remote: false,
        surface_config_path: None,
    };
    let server =
        std::sync::Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind failed: {e}")));
    let addr = server.local_addr();

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let doc = send_http(addr, "GET", "/", &[], "");
    let _ = h.join();

    assert_eq!(doc.status, 200);
    assert_eq!(
        doc.headers
            .get("cross-origin-opener-policy")
            .map(String::as_str),
        Some("same-origin")
    );
    assert_eq!(
        doc.headers
            .get("cross-origin-embedder-policy")
            .map(String::as_str),
        Some("require-corp")
    );
    assert_eq!(
        doc.headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    assert_eq!(
        doc.headers.get("permissions-policy").map(String::as_str),
        Some("camera=(self), microphone=(), geolocation=()")
    );
    assert_eq!(
        doc.headers
            .get("content-security-policy")
            .map(String::as_str),
        Some(DOCUMENT_CSP)
    );
    assert!(!doc.headers.contains_key("set-cookie"));
    assert!(!doc.body.to_ascii_lowercase().contains("<script"));
    assert!(!doc.body.to_ascii_lowercase().contains("style=\""));

    let h2 = spawn_one_shot(std::sync::Arc::clone(&server));
    let wrk = send_http(addr, "GET", "/worker", &[], "");
    let _ = h2.join();
    assert_eq!(wrk.status, 200);
    let wcsp = wrk
        .headers
        .get("content-security-policy")
        .cloned()
        .unwrap_or_default();
    assert!(wcsp.contains("connect-src 'self' https://relay.sharbh.dev"));

    // AirgapLocal rejects any external relay URL (SRX-WEB-E03).
    let airgap_bad = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        root_dir: None,
        workspace_dir: None,
        state_dir: None,
        relay_urls: vec!["https://relay.sharbh.dev".to_owned()],
        egress: EgressTier::AirgapLocal,
        allow_remote: false,
        surface_config_path: None,
    };
    let err = validate_config(&airgap_bad).err();
    assert_eq!(err.as_ref().map(WebError::code), Some("SRX-WEB-E03"));

    // Wildcard and insecure http:// relay URLs fail closed (SRX-WEB-E03).
    for bad in [
        "http://relay.sharbh.dev",
        "https://*.sharbh.dev",
        "https://a.dev; script-src *",
    ] {
        let cfg_bad = WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            root_dir: None,
            workspace_dir: None,
            state_dir: None,
            relay_urls: vec![bad.to_owned()],
            egress: EgressTier::InternetRelay,
            allow_remote: false,
            surface_config_path: None,
        };
        assert_eq!(
            validate_config(&cfg_bad).err().as_ref().map(WebError::code),
            Some("SRX-WEB-E03"),
            "expected SRX-WEB-E03 for {bad}"
        );
    }

    // Remote bind requires explicit --allow-remote.
    let remote_refused = WebSecurityConfig {
        bind: "0.0.0.0:8443".to_owned(),
        root_dir: None,
        workspace_dir: None,
        state_dir: None,
        relay_urls: Vec::new(),
        egress: EgressTier::AirgapLocal,
        allow_remote: false,
        surface_config_path: None,
    };
    assert!(validate_config(&remote_refused).is_err());
}

#[test]
fn ver_surf_67_pairing_ticket_ttl_replay_tamper_sas_slug_and_camera() {
    let mut auth = WebAuthState::new();
    let now = system_now_ns();

    // TTL > 120s rejected (SRX-WEB-E02).
    assert_eq!(
        auth.mint_ticket(121, None, now)
            .err()
            .as_ref()
            .map(WebError::code),
        Some("SRX-WEB-E02")
    );

    // Valid ticket claims once and rejects replay.
    let ticket = auth
        .mint_ticket(60, None, now)
        .unwrap_or_else(|e| panic!("mint failed: {e}"));
    let summary = auth
        .claim_ticket(&ticket, "127.0.0.1", None, now)
        .unwrap_or_else(|e| panic!("claim failed: {e}"));
    assert_eq!(summary.sas_code.len(), 7);
    assert!(summary.sas_code.contains('-'));
    assert_eq!(
        auth.claim_ticket(&ticket, "127.0.0.1", None, now)
            .err()
            .as_ref()
            .map(WebError::code),
        Some("SRX-WEB-E02")
    );

    // Expired ticket rejected.
    let exp_ticket = auth
        .mint_ticket(10, None, now - 20_000_000_000)
        .unwrap_or_else(|e| panic!("mint failed: {e}"));
    assert_eq!(
        auth.claim_ticket(&exp_ticket, "127.0.0.1", None, now)
            .err()
            .as_ref()
            .map(WebError::code),
        Some("SRX-WEB-E02")
    );

    // Tampered signature rejected.
    let mut bad_sig = auth
        .mint_ticket(60, None, now)
        .unwrap_or_else(|e| panic!("mint failed: {e}"));
    bad_sig.host_sig[0] ^= 0xFF;
    assert_eq!(
        auth.claim_ticket(&bad_sig, "127.0.0.1", None, now)
            .err()
            .as_ref()
            .map(WebError::code),
        Some("SRX-WEB-E02")
    );

    // Mismatched SAS fails closed (SRX-WEB-E04).
    let sas_ticket = auth
        .mint_ticket(60, None, now)
        .unwrap_or_else(|e| panic!("mint failed: {e}"));
    assert_eq!(
        auth.claim_ticket(&sas_ticket, "127.0.0.1", Some("000-000"), now)
            .err()
            .as_ref()
            .map(WebError::code),
        Some("SRX-WEB-E04")
    );

    // Single-use /r/<slug>.
    let slug_ticket = auth
        .mint_ticket(60, None, now)
        .unwrap_or_else(|e| panic!("mint failed: {e}"));
    let slug = auth
        .register_slug(slug_ticket, now)
        .unwrap_or_else(|e| panic!("register_slug failed: {e}"));
    assert!(auth.claim_slug(&slug, "127.0.0.1", now).is_ok());
    assert_eq!(
        auth.claim_slug(&slug, "127.0.0.1", now)
            .err()
            .as_ref()
            .map(WebError::code),
        Some("SRX-WEB-E02")
    );

    // Camera abort returns SRX-WEB-E05.
    assert_eq!(
        WebAuthState::handle_camera_abort("denied").code(),
        "SRX-WEB-E05"
    );

    // Per-IP rate limit overflow returns SRX-WEB-E02.
    let mut rl_auth = WebAuthState::new();
    for _ in 0..MAX_PAIRING_PER_IP {
        let t = rl_auth
            .mint_ticket(60, None, now)
            .unwrap_or_else(|e| panic!("mint failed: {e}"));
        let _ = rl_auth.claim_ticket(&t, "10.0.0.9", None, now);
    }
    let overflow = rl_auth
        .mint_ticket(60, None, now)
        .unwrap_or_else(|e| panic!("mint failed: {e}"));
    assert_eq!(
        rl_auth
            .claim_ticket(&overflow, "10.0.0.9", None, now)
            .err()
            .as_ref()
            .map(WebError::code),
        Some("SRX-WEB-E02")
    );
}

#[test]
fn ver_surf_67_live_cedar_policy_and_logout_zeroization() {
    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();

    // Unauthenticated policy probe returns 401.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let unauth = send_http(
        addr,
        "POST",
        "/api/v1/policy/check",
        &[("Content-Type", "application/json")],
        r#"{"action":"ReadFile","resource_id":"src/lib.rs"}"#,
    );
    let _ = h.join();
    assert_eq!(unauth.status, 401);

    // Mint + claim over JSON API.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let minted = send_http(addr, "POST", "/api/v1/pair/mint", &[], "");
    let _ = h.join();
    assert_eq!(minted.status, 200);
    let mint_val: Value =
        serde_json::from_str(&minted.body).unwrap_or_else(|e| panic!("bad mint json: {e}"));
    let claim_payload = serde_json::json!({ "ticket": mint_val["ticket"] }).to_string();

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let claimed = send_http(
        addr,
        "POST",
        "/api/v1/pair/claim",
        &[("Content-Type", "application/json")],
        &claim_payload,
    );
    let _ = h.join();
    assert_eq!(claimed.status, 200);
    assert!(!claimed.headers.contains_key("set-cookie"));
    let claim_val: Value =
        serde_json::from_str(&claimed.body).unwrap_or_else(|e| panic!("bad claim json: {e}"));
    let tok = claim_val["session_token"].as_str().unwrap_or("").to_owned();
    assert!(!tok.is_empty());
    let bearer = format!("Bearer {tok}");

    // Protected ForcePush must NOT be permitted without approval.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let denied = send_http(
        addr,
        "POST",
        "/api/v1/policy/check",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        r#"{"action":"ForcePush","resource_id":"origin/main"}"#,
    );
    let _ = h.join();
    assert_eq!(denied.status, 200);
    let dval: Value =
        serde_json::from_str(&denied.body).unwrap_or_else(|e| panic!("bad decision json: {e}"));
    assert_eq!(dval["cedar_forbid"], true);

    // Safe ReadFile is permitted.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let allowed = send_http(
        addr,
        "POST",
        "/api/v1/policy/check",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        r#"{"action":"ReadFile","resource_id":"src/lib.rs"}"#,
    );
    let _ = h.join();
    assert_eq!(allowed.status, 200);
    let aval: Value =
        serde_json::from_str(&allowed.body).unwrap_or_else(|e| panic!("bad decision json: {e}"));
    assert_eq!(aval["cedar_allow"], true);

    // Logout revokes and zeroizes session key.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let out = send_http(
        addr,
        "POST",
        "/api/v1/logout",
        &[("Authorization", &bearer)],
        "",
    );
    let _ = h.join();
    assert_eq!(out.status, 200);
    let oval: Value =
        serde_json::from_str(&out.body).unwrap_or_else(|e| panic!("bad logout json: {e}"));
    assert_eq!(oval["revoked"], true);
    assert_eq!(oval["zeroized"], true);

    // Reusing revoked token fails 401.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let after = send_http(
        addr,
        "POST",
        "/api/v1/policy/check",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        r#"{"action":"ReadFile","resource_id":"src/lib.rs"}"#,
    );
    let _ = h.join();
    assert_eq!(after.status, 401);
}

#[test]
fn ver_surf_67_path_traversal_and_html_form_flow() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("srx-web-root-{nanos}"));
    let _ = fs::create_dir_all(tmp.join("assets"));
    fs::write(tmp.join("assets/ok.css"), "body{}").unwrap_or_else(|e| panic!("write failed: {e}"));

    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            root_dir: Some(tmp.clone()),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let trav = send_http(addr, "GET", "/assets/../../etc/passwd", &[], "");
    let _ = h.join();
    assert_eq!(trav.status, 403);

    // HTML form loopback pair -> live Cedar probe -> logout.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let paired = send_http(addr, "POST", "/pair/local", &[], "");
    let _ = h.join();
    assert_eq!(paired.status, 200);
    assert!(paired.body.contains("Session Active"));
    assert!(paired.body.contains("SAS:"));
    assert!(!paired.body.to_ascii_lowercase().contains("<script"));
    assert!(!paired.body.to_ascii_lowercase().contains("style=\""));

    let marker = "name=\"session_token\" value=\"";
    let start = paired
        .body
        .find(marker)
        .map(|i| i + marker.len())
        .unwrap_or_else(|| panic!("missing hidden session_token input"));
    let end = paired.body[start..]
        .find('"')
        .map(|i| start + i)
        .unwrap_or(start);
    let token = &paired.body[start..end];

    let form_body = format!(
        "session_token={}&action=ForcePush&resource_id=origin%2Fmain&autonomy=PairXp&sandbox=Tier2OsSandbox",
        url_encode(token)
    );
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let probe = send_http(
        addr,
        "POST",
        "/workspace/policy",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &form_body,
    );
    let _ = h.join();
    assert_eq!(probe.status, 200);
    assert!(probe.body.contains("FORBID"));

    let logout_body = format!("session_token={}", url_encode(token));
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let out = send_http(
        addr,
        "POST",
        "/logout",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &logout_body,
    );
    let _ = h.join();
    assert_eq!(out.status, 200);
    assert!(
        out.body
            .contains("Session revoked and ephemeral key zeroized.")
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn ver_surf_67_hardening_self_signed_ticket_csrf_smuggling_and_bounds() {
    use ed25519_dalek::SigningKey;
    use srx_web::{is_loopback_bind, mint_signed_ticket, validate_relay_url};

    // 1. Foreign/self-signed PairingTicket rejected by WebAuthState and HTTP /api/v1/pair/claim.
    let mut auth = WebAuthState::new();
    let now = system_now_ns();
    let attacker_key = SigningKey::from_bytes(&[0x42; 32]);
    let forged = mint_signed_ticket(&attacker_key, 60, now, None, 1)
        .unwrap_or_else(|e| panic!("mint forged failed: {e}"));
    let err = auth.claim_ticket(&forged, "127.0.0.1", None, now).err();
    assert_eq!(err.as_ref().map(WebError::code), Some("SRX-WEB-E02"));

    // 2. Relay URL CSP injection and malformed bind checks.
    for bad_relay in [
        "https://a.dev'unsafe-inline'",
        "https://a.dev,https://b.dev",
    ] {
        assert_eq!(
            validate_relay_url(bad_relay, EgressTier::InternetRelay)
                .err()
                .as_ref()
                .map(WebError::code),
            Some("SRX-WEB-E03"),
            "expected SRX-WEB-E03 for {bad_relay}"
        );
    }
    assert!(!is_loopback_bind("localhost:notaport"));

    // 3. Spin up server with static root for HTTP smuggling, CSRF, forged ticket, and symlink checks.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("srx-web-harden-{nanos}"));
    let _ = fs::create_dir_all(tmp.join("assets"));
    fs::write(tmp.join("assets/ok.css"), "body{}").unwrap_or_else(|e| panic!("write css: {e}"));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(tmp.join("assets/ok.css"), tmp.join("assets/link.css"))
            .unwrap_or_else(|e| panic!("symlink: {e}"));
    }

    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            root_dir: Some(tmp.clone()),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();

    // Forged ticket rejected 401 over HTTP.
    let forged_body = serde_json::json!({ "ticket": forged }).to_string();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let forged_resp = send_http(
        addr,
        "POST",
        "/api/v1/pair/claim",
        &[("Content-Type", "application/json")],
        &forged_body,
    );
    let _ = h.join();
    assert_eq!(forged_resp.status, 401);

    // Cross-site POSTs rejected with 403.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let csrf_origin = send_http(
        addr,
        "POST",
        "/pair/local",
        &[("Origin", "https://evil.example")],
        "",
    );
    let _ = h.join();
    assert_eq!(csrf_origin.status, 403);

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let csrf_fetch = send_http(
        addr,
        "POST",
        "/api/v1/pair/mint",
        &[("Sec-Fetch-Site", "cross-site")],
        "",
    );
    let _ = h.join();
    assert_eq!(csrf_fetch.status, 403);

    // Same-origin POST succeeds with 200.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let same_origin = send_http(
        addr,
        "POST",
        "/pair/local",
        &[("Origin", "http://127.0.0.1")],
        "",
    );
    let _ = h.join();
    assert_eq!(same_origin.status, 200);

    // Origin: null rejected unless paired with Sec-Fetch-Site: same-origin (Chromium no-referrer form POST).
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let null_no_fetch = send_http(addr, "POST", "/pair/local", &[("Origin", "null")], "");
    let _ = h.join();
    assert_eq!(null_no_fetch.status, 403);

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let null_cross = send_http(
        addr,
        "POST",
        "/pair/local",
        &[("Origin", "null"), ("Sec-Fetch-Site", "cross-site")],
        "",
    );
    let _ = h.join();
    assert_eq!(null_cross.status, 403);

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let null_same = send_http(
        addr,
        "POST",
        "/pair/local",
        &[("Origin", "null"), ("Sec-Fetch-Site", "same-origin")],
        "",
    );
    let _ = h.join();
    assert_eq!(null_same.status, 200);

    // HTTP smuggling guards: Transfer-Encoding, duplicate Content-Length, invalid Content-Length, oversize.
    let raw_cases: [(&str, u16); 4] = [
        (
            "POST /api/v1/pair/mint HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            400,
        ),
        (
            "POST /api/v1/pair/mint HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            400,
        ),
        (
            "POST /api/v1/pair/mint HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: abc\r\nConnection: close\r\n\r\n",
            400,
        ),
        (
            "POST /api/v1/pair/mint HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 70000\r\nConnection: close\r\n\r\n",
            413,
        ),
    ];
    for (raw_req, expected_status) in raw_cases {
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
        s.write_all(raw_req.as_bytes())
            .unwrap_or_else(|e| panic!("write: {e}"));
        let mut raw_resp = String::new();
        let _ = s.read_to_string(&mut raw_resp);
        let _ = h.join();
        let status = raw_resp
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        assert_eq!(status, expected_status, "resp={raw_resp}");
    }

    // Dot segment and symlink inside root_dir/assets/ rejected with 403.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let dot_resp = send_http(addr, "GET", "/assets/./ok.css", &[], "");
    let _ = h.join();
    assert_eq!(dot_resp.status, 403);

    #[cfg(unix)]
    {
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let sym_resp = send_http(addr, "GET", "/assets/link.css", &[], "");
        let _ = h.join();
        assert_eq!(sym_resp.status, 403);
    }

    let _ = fs::remove_dir_all(&tmp);
}
#[test]
fn ver_surf_67_workspace_explorer_sticky_policy_invites_and_trinity_css() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let ws = std::env::temp_dir().join(format!("srx-web-ws-{nanos}"));
    let _ = fs::create_dir_all(ws.join("src"));
    let _ = fs::create_dir_all(ws.join(".git"));
    let _ = fs::create_dir_all(ws.join("plan/tasks"));
    fs::write(ws.join("src/lib.rs"), "pub fn hello() -> u32 { 42 }\n")
        .unwrap_or_else(|e| panic!("write lib.rs failed: {e}"));
    fs::write(
        ws.join("plan/tasks/t-demo.md"),
        "<!-- srx:plan:meta -->\n```toml\nkey = \"t-demo\"\nkind = \"task\"\ntitle = \"Demo Plan Task\"\nstatus = \"done\"\npriority = \"p0\"\nepic = \"e-demo\"\n```\n# Demo\n",
    )
    .unwrap_or_else(|e| panic!("write plan task failed: {e}"));
    fs::write(
        ws.join("plan/tasks/t-demo-dep.md"),
        "<!-- srx:plan:meta -->\n```toml\nkey = \"t-demo-dep\"\nkind = \"task\"\ntitle = \"Dependent Demo Task\"\nstatus = \"todo\"\npriority = \"p1\"\nepic = \"e-demo\"\ndepends_on = [\"t-demo\"]\n```\n# Demo Dep\n",
    )
    .unwrap_or_else(|e| panic!("write plan dep task failed: {e}"));
    fs::write(ws.join(".env"), "SECRET=nope\nhello\n")
        .unwrap_or_else(|e| panic!("write .env failed: {e}"));
    fs::write(ws.join(".git/config"), "[core]\nhello\n")
        .unwrap_or_else(|e| panic!("write git failed: {e}"));

    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            workspace_dir: Some(ws.clone()),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();

    // 1. Dynamic /assets/app.css includes srx-icons 10-family Trinity CSS.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let css = send_http(addr, "GET", "/assets/app.css", &[], "");
    let _ = h.join();
    assert_eq!(css.status, 200);
    for needle in [
        ":root:has(#fam-shulni:checked)",
        ":root:has(#fam-prangri:checked)",
        ":root:has(#fam-hc:checked)",
        ":root:has(#fam-shulni:checked):has(#mode-day:checked)",
        "--syn-kw:",
        ".tok-kw",
        ":root:has(#cvd-safe:checked)",
    ] {
        assert!(css.body.contains(needle), "app.css missing '{needle}'");
    }

    // 2. Mint + claim Operator session.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let minted = send_http(addr, "POST", "/api/v1/pair/mint", &[], "");
    let _ = h.join();
    let mv: Value = serde_json::from_str(&minted.body).unwrap_or_else(|e| panic!("{e}"));
    let claim_body = serde_json::json!({ "ticket": mv["ticket"] }).to_string();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let claimed = send_http(
        addr,
        "POST",
        "/api/v1/pair/claim",
        &[("Content-Type", "application/json")],
        &claim_body,
    );
    let _ = h.join();
    let cv: Value = serde_json::from_str(&claimed.body).unwrap_or_else(|e| panic!("{e}"));
    let tok = cv["session_token"].as_str().unwrap_or("").to_owned();
    let bearer = format!("Bearer {tok}");

    // 3. Tree listing hides .env and .git, shows src/.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let tree = send_http(
        addr,
        "GET",
        "/api/v1/workspace/tree",
        &[("Authorization", &bearer)],
        "",
    );
    let _ = h.join();
    assert_eq!(tree.status, 200);
    assert!(tree.body.contains("\"src\""));
    assert!(!tree.body.contains(".env"));
    assert!(!tree.body.contains(".git"));

    // 4. Safe file preview allowed; traversal / .env / .git/config rejected with 403.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let ok_file = send_http(
        addr,
        "POST",
        "/api/v1/workspace/file",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        r#"{"path":"src/lib.rs"}"#,
    );
    let _ = h.join();
    assert_eq!(ok_file.status, 200);
    assert!(ok_file.body.contains("pub fn hello()"));

    for blocked in ["../etc/passwd", ".env", ".git/config"] {
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let bad = send_http(
            addr,
            "POST",
            "/api/v1/workspace/file",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &bearer),
            ],
            &serde_json::json!({ "path": blocked }).to_string(),
        );
        let _ = h.join();
        assert_eq!(bad.status, 403, "expected 403 for {blocked}");
    }

    // 4b. Unauthenticated search fails 401; authenticated search finds src/lib.rs and hides .env/.git.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let unauth_search = send_http(
        addr,
        "POST",
        "/api/v1/workspace/search",
        &[("Content-Type", "application/json")],
        r#"{"query":"hello"}"#,
    );
    let _ = h.join();
    assert_eq!(unauth_search.status, 401);

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let search_resp = send_http(
        addr,
        "POST",
        "/api/v1/workspace/search",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        r#"{"query":"hello"}"#,
    );
    let _ = h.join();
    assert_eq!(search_resp.status, 200);
    assert!(search_resp.body.contains("src/lib.rs"));
    assert!(!search_resp.body.contains(".env"));
    assert!(!search_resp.body.contains(".git/config"));

    // 4c. Live plan/ board API returns t-demo metadata.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let plan_resp = send_http(
        addr,
        "GET",
        "/api/v1/workspace/plan",
        &[("Authorization", &bearer)],
        "",
    );
    let _ = h.join();
    assert_eq!(plan_resp.status, 200);
    assert!(plan_resp.body.contains("t-demo"));
    assert!(plan_resp.body.contains("Demo Plan Task"));

    // 4d. HTML code viewer renders syntax-highlighted Rust spans.
    let browse_body = format!(
        "session_token={}&dir=src&file=src%2Flib.rs",
        url_encode(&tok)
    );
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let view_html = send_http(
        addr,
        "POST",
        "/workspace/browse",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &browse_body,
    );
    let _ = h.join();
    assert_eq!(view_html.status, 200);
    assert!(view_html.body.contains("<span class=\"tok-kw\">pub</span>"));
    assert!(view_html.body.contains("t-demo"));
    assert!(view_html.body.contains("t-demo-dep"));
    assert!(view_html.body.contains("<svg class=\"plan-dag-svg\""));
    assert!(view_html.body.contains("<pre class=\"plan-mermaid\">"));
    assert!(view_html.body.contains("n_t_demo --&gt; n_t_demo_dep"));
    assert!(!view_html.body.contains("<script"));

    // 5. Sticky Cedar policy form keeps submitted action and resource_id.
    let form_body = format!(
        "session_token={}&action=ForcePush&resource_id=origin%2Fmain&autonomy=Manual&sandbox=Tier1MicroVm&tainted=1",
        url_encode(&tok)
    );
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let sticky = send_http(
        addr,
        "POST",
        "/workspace/policy",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &form_body,
    );
    let _ = h.join();
    assert_eq!(sticky.status, 200);
    assert!(sticky.body.contains("FORBID"));
    assert!(sticky.body.contains("value=\"ForcePush\" selected"));
    assert!(sticky.body.contains("value=\"origin/main\""));
    assert!(sticky.body.contains("value=\"Manual\" selected"));
    assert!(sticky.body.contains("value=\"Tier1MicroVm\" selected"));

    // 6. Operator mints single-use /r/<slug> invite; peer claims once; replay fails.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let inv = send_http(
        addr,
        "POST",
        "/api/v1/workspace/invite",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        r#"{"role":"Observer","ttl_secs":60}"#,
    );
    let _ = h.join();
    assert_eq!(inv.status, 200);
    let iv: Value = serde_json::from_str(&inv.body).unwrap_or_else(|e| panic!("{e}"));
    let handoff = iv["handoff_path"].as_str().unwrap_or("").to_owned();

    // A browser opens the invite link with GET. The page must have the form that claims it, and
    // a second visit must show the same page.
    for _ in 0..2 {
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let landing = send_http(addr, "GET", &handoff, &[], "");
        let _ = h.join();
        assert_eq!(landing.status, 200);
        assert!(landing.body.contains(&format!("action=\"{handoff}\"")));
    }

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let claim_slug = send_http(addr, "POST", &handoff, &[], "");
    let _ = h.join();
    assert_eq!(claim_slug.status, 200);
    assert!(claim_slug.body.contains("Role: Observer"));

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let replay = send_http(addr, "POST", &handoff, &[], "");
    let _ = h.join();
    assert_eq!(replay.status, 401);
    assert!(replay.body.contains("SRX-WEB-E02"));

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let used = send_http(addr, "GET", &handoff, &[], "");
    let _ = h.join();
    assert_eq!(used.status, 404, "a used invite link has no claim page");

    // 7. Revoke All clears every session.
    let rev_body = format!("session_token={}", url_encode(&tok));
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let rev = send_http(
        addr,
        "POST",
        "/workspace/revoke-all",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &rev_body,
    );
    let _ = h.join();
    assert_eq!(rev.status, 200);
    assert!(rev.body.contains("Revoked 2 session(s)"));

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let after = send_http(
        addr,
        "GET",
        "/api/v1/workspace/tree",
        &[("Authorization", &bearer)],
        "",
    );
    let _ = h.join();
    assert_eq!(after.status, 401);

    let _ = fs::remove_dir_all(&ws);
}

#[cfg(unix)]
#[test]
fn ver_surf_67_workspace_symlink_bypass_and_observer_revoke_all_denied() {
    use std::os::unix::fs::symlink;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let ws = std::env::temp_dir().join(format!("srx-web-sym-{nanos}"));
    let _ = fs::create_dir_all(ws.join("src"));
    let _ = fs::create_dir_all(ws.join(".git"));
    let _ = fs::create_dir_all(ws.join(".ssh"));
    let _ = fs::create_dir_all(ws.join(".aws"));
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap_or_else(|e| panic!("write .env: {e}"));
    fs::write(ws.join(".git/config"), "[core]\n").unwrap_or_else(|e| panic!("write git: {e}"));
    fs::write(ws.join(".ssh/id_rsa"), "PRIVATE\n").unwrap_or_else(|e| panic!("write ssh: {e}"));
    fs::write(ws.join(".aws/credentials"), "KEY\n").unwrap_or_else(|e| panic!("write aws: {e}"));
    fs::write(ws.join(".npmrc"), "//token\n").unwrap_or_else(|e| panic!("write npmrc: {e}"));
    symlink(ws.join(".env"), ws.join("src/leak.txt"))
        .unwrap_or_else(|e| panic!("symlink file: {e}"));
    symlink(ws.join(".git"), ws.join("src/gitdir")).unwrap_or_else(|e| panic!("symlink dir: {e}"));

    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            workspace_dir: Some(ws.clone()),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let minted = send_http(addr, "POST", "/api/v1/pair/mint", &[], "");
    let _ = h.join();
    let mv: Value = serde_json::from_str(&minted.body).unwrap_or_else(|e| panic!("{e}"));
    let claim_body = serde_json::json!({ "ticket": mv["ticket"] }).to_string();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let claimed = send_http(
        addr,
        "POST",
        "/api/v1/pair/claim",
        &[("Content-Type", "application/json")],
        &claim_body,
    );
    let _ = h.join();
    let cv: Value = serde_json::from_str(&claimed.body).unwrap_or_else(|e| panic!("{e}"));
    let op_tok = cv["session_token"].as_str().unwrap_or("").to_owned();
    let op_bearer = format!("Bearer {op_tok}");

    // Symlink file and symlink directory targets rejected 403.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let tree_sym = send_http(
        addr,
        "GET",
        "/api/v1/workspace/tree?dir=src/gitdir",
        &[("Authorization", &op_bearer)],
        "",
    );
    let _ = h.join();
    assert_eq!(tree_sym.status, 403);

    for blocked in [
        "src/leak.txt",
        "src/gitdir/config",
        ".ssh/id_rsa",
        ".aws/credentials",
        ".npmrc",
    ] {
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let bad = send_http(
            addr,
            "POST",
            "/api/v1/workspace/file",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            &serde_json::json!({ "path": blocked }).to_string(),
        );
        let _ = h.join();
        assert_eq!(bad.status, 403, "expected 403 for {blocked}");
    }

    // Unknown peer role rejected 400 on invite.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let bad_role = send_http(
        addr,
        "POST",
        "/api/v1/workspace/invite",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &op_bearer),
        ],
        r#"{"role":"SuperAdmin","ttl_secs":60}"#,
    );
    let _ = h.join();
    assert_eq!(bad_role.status, 400);

    // Observer session cannot call /workspace/revoke-all; Operator session stays alive.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let inv = send_http(
        addr,
        "POST",
        "/api/v1/workspace/invite",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &op_bearer),
        ],
        r#"{"role":"Observer","ttl_secs":60}"#,
    );
    let _ = h.join();
    let iv: Value = serde_json::from_str(&inv.body).unwrap_or_else(|e| panic!("{e}"));
    let handoff = iv["handoff_path"].as_str().unwrap_or("").to_owned();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let obs_page = send_http(addr, "POST", &handoff, &[], "");
    let _ = h.join();
    let marker = "name=\"session_token\" value=\"";
    let start = obs_page
        .body
        .find(marker)
        .map(|i| i + marker.len())
        .unwrap_or_else(|| panic!("missing observer token"));
    let end = obs_page.body[start..]
        .find('"')
        .map(|i| start + i)
        .unwrap_or(start);
    let obs_tok = &obs_page.body[start..end];

    let rev_body = format!("session_token={}", url_encode(obs_tok));
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let rev_denied = send_http(
        addr,
        "POST",
        "/workspace/revoke-all",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &rev_body,
    );
    let _ = h.join();
    assert_eq!(rev_denied.status, 403);

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let still_ok = send_http(
        addr,
        "GET",
        "/api/v1/workspace/tree",
        &[("Authorization", &op_bearer)],
        "",
    );
    let _ = h.join();
    assert_eq!(still_ok.status, 200);

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn ver_surf_67_tv_wallboard_scoped_search_and_audit_ledger() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let ws = std::env::temp_dir().join(format!("srx-web-tv-{nanos}"));
    let _ = fs::create_dir_all(ws.join("src"));
    let _ = fs::create_dir_all(ws.join("docs"));
    let _ = fs::create_dir_all(ws.join(".git"));
    let _ = fs::create_dir_all(ws.join("plan/tasks"));
    fs::write(ws.join("src/lib.rs"), "pub fn hello() -> u32 { 42 }\n")
        .unwrap_or_else(|e| panic!("write lib.rs: {e}"));
    fs::write(ws.join("docs/guide.md"), "hello from docs\n")
        .unwrap_or_else(|e| panic!("write guide.md: {e}"));
    fs::write(ws.join(".git/config"), "hello from git\n")
        .unwrap_or_else(|e| panic!("write git config: {e}"));
    fs::write(
        ws.join("plan/tasks/t-tv.md"),
        "<!-- srx:plan:meta -->\n```toml\nkey = \"t-tv\"\nkind = \"task\"\ntitle = \"Rotate sk-1234567890abcdefghijklmnop safely\"\nstatus = \"done\"\npriority = \"p0\"\nepic = \"e-demo\"\n```\n# TV\n",
    )
    .unwrap_or_else(|e| panic!("write plan task: {e}"));

    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            workspace_dir: Some(ws.clone()),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();

    // 1. GET /?mode=tv renders read-only 10-foot wallboard with 5% overscan, zero forms, redacted secrets.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let tv = send_http(addr, "GET", "/?mode=tv", &[], "");
    let _ = h.join();
    assert_eq!(tv.status, 200);
    assert_eq!(
        tv.headers
            .get("cross-origin-opener-policy")
            .map(String::as_str),
        Some("same-origin")
    );
    assert_eq!(
        tv.headers
            .get("cross-origin-embedder-policy")
            .map(String::as_str),
        Some("require-corp")
    );
    assert!(tv.body.contains("tv-shell"));
    assert!(tv.body.contains("Overscan: 5%"));
    assert!(tv.body.contains("LIVE READ-ONLY"));
    assert!(!tv.body.contains("<form"));
    assert!(!tv.body.contains("session_token"));
    assert!(!tv.body.contains("PairingTicket"));
    assert!(!tv.body.contains("sk-1234567890abcdefghijklmnop"));

    // 2. POST /tv rejected fail-closed with 403 (INV-SURF-10).
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let tv_post = send_http(addr, "POST", "/tv", &[], "");
    let _ = h.join();
    assert_eq!(tv_post.status, 403);

    // 3. Audit endpoint rejects unauthenticated requests.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let unauth_audit = send_http(addr, "GET", "/api/v1/workspace/audit", &[], "");
    let _ = h.join();
    assert_eq!(unauth_audit.status, 401);

    // 4. Pair session, run scoped search, reject traversal/.git scopes, verify audit ring has zero raw tokens.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let minted = send_http(addr, "POST", "/api/v1/pair/mint", &[], "");
    let _ = h.join();
    let mv: Value = serde_json::from_str(&minted.body).unwrap_or_else(|e| panic!("{e}"));
    let claim_body = serde_json::json!({ "ticket": mv["ticket"] }).to_string();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let claimed = send_http(
        addr,
        "POST",
        "/api/v1/pair/claim",
        &[("Content-Type", "application/json")],
        &claim_body,
    );
    let _ = h.join();
    let cv: Value = serde_json::from_str(&claimed.body).unwrap_or_else(|e| panic!("{e}"));
    let tok = cv["session_token"].as_str().unwrap_or("").to_owned();
    let bearer = format!("Bearer {tok}");

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let scoped = send_http(
        addr,
        "POST",
        "/api/v1/workspace/search",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        r#"{"query":"hello","scope":"src"}"#,
    );
    let _ = h.join();
    assert_eq!(scoped.status, 200);
    assert!(scoped.body.contains("src/lib.rs"));
    assert!(!scoped.body.contains("docs/guide.md"));

    for bad_scope in ["../", ".git"] {
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let bad = send_http(
            addr,
            "POST",
            "/api/v1/workspace/search",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &bearer),
            ],
            &serde_json::json!({ "query": "hello", "scope": bad_scope }).to_string(),
        );
        let _ = h.join();
        assert_eq!(bad.status, 403, "expected 403 for scope {bad_scope}");
    }

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let audit = send_http(
        addr,
        "GET",
        "/api/v1/workspace/audit",
        &[("Authorization", &bearer)],
        "",
    );
    let _ = h.join();
    assert_eq!(audit.status, 200);
    assert!(audit.body.contains("pair_claim"));
    assert!(audit.body.contains("search"));
    assert!(audit.body.contains("tv_mutation"));
    assert!(!audit.body.contains(&tok));

    // 5. DiffTokens CSS, jump-to-line highlight, and /api/v1/workspace/diff.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let css = send_http(addr, "GET", "/assets/app.css", &[], "");
    let _ = h.join();
    assert_eq!(css.status, 200);
    for needle in [
        "--diff-add-bg:",
        "--diff-del-bg:",
        ".diff-add",
        ".code-line--hit",
    ] {
        assert!(css.body.contains(needle), "app.css missing '{needle}'");
    }

    let browse_body = format!(
        "session_token={}&dir=src&file=src%2Flib.rs&line=1",
        url_encode(&tok)
    );
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let jumped = send_http(
        addr,
        "POST",
        "/workspace/browse",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &browse_body,
    );
    let _ = h.join();
    assert_eq!(jumped.status, 200);
    assert!(jumped.body.contains("id=\"L1\" class=\"code-line--hit\""));

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let unauth_diff = send_http(
        addr,
        "POST",
        "/api/v1/workspace/diff",
        &[("Content-Type", "application/json")],
        r#"{"path_a":"src/lib.rs","path_b":"docs/guide.md"}"#,
    );
    let _ = h.join();
    assert_eq!(unauth_diff.status, 401);

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let ok_diff = send_http(
        addr,
        "POST",
        "/api/v1/workspace/diff",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        r#"{"path_a":"src/lib.rs","path_b":"docs/guide.md"}"#,
    );
    let _ = h.join();
    assert_eq!(ok_diff.status, 200);
    assert!(ok_diff.body.contains("\"added\":1"));
    assert!(ok_diff.body.contains("\"removed\":1"));

    for bad_payload in [
        r#"{"path_a":".env","path_b":"src/lib.rs"}"#,
        r#"{"path_a":"../etc/passwd","path_b":"src/lib.rs"}"#,
    ] {
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let bad_diff = send_http(
            addr,
            "POST",
            "/api/v1/workspace/diff",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &bearer),
            ],
            bad_payload,
        );
        let _ = h.join();
        assert_eq!(bad_diff.status, 403);
    }

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn ver_surf_67_hardening_highlight_workspace_audit_and_remote_tv() {
    use srx_web::highlight::{MAX_HIGHLIGHT_LINE_BYTES, highlight_line};
    use srx_web::workspace::{is_sensitive_path, load_plan_board, search_workspace_files_scoped};

    // 1. Highlight UTF-8 escape safety and MAX_HIGHLIGHT_LINE_BYTES fallback.
    let utf8_out = highlight_line("src/lib.rs", "\"a\\é\" + 1");
    assert!(utf8_out.contains("tok-str"));
    let huge = "<".repeat(MAX_HIGHLIGHT_LINE_BYTES + 10);
    let huge_out = highlight_line("src/lib.rs", &huge);
    assert!(!huge_out.contains("<span"));
    assert!(huge_out.contains("&lt;"));

    // 2. Sensitive path expansion blocks .srx and .p8/.jwk.
    assert!(is_sensitive_path(".srx/state.db"));
    assert!(is_sensitive_path("keys/dev.p8"));
    assert!(is_sensitive_path("keys/dev.jwk"));

    // 3. Search hits and plan titles redact secrets.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let ws = std::env::temp_dir().join(format!("srx-web-hard-{nanos}"));
    let _ = fs::create_dir_all(ws.join("src"));
    let _ = fs::create_dir_all(ws.join("plan/tasks"));
    fs::write(
        ws.join("src/main.rs"),
        "let tok = \"ghp_SecretToken123456\";\n",
    )
    .unwrap_or_else(|e| panic!("write main.rs: {e}"));
    fs::write(
        ws.join("plan/tasks/t-sec.md"),
        "<!-- srx:plan:meta -->\n```toml\nkey = \"t-sec\"\nkind = \"task\"\ntitle = \"Drop sk-1234567890abcdefghijklmnop\"\nstatus = \"todo\"\npriority = \"p0\"\n```\n",
    )
    .unwrap_or_else(|e| panic!("write plan task: {e}"));

    let hits = search_workspace_files_scoped(&ws, "src", "ghp_", EgressTier::AirgapLocal)
        .unwrap_or_else(|e| panic!("search failed: {e}"));
    assert_eq!(hits.len(), 1);
    assert!(!hits[0].line_text.contains("ghp_SecretToken123456"));

    let board = load_plan_board(&ws, EgressTier::AirgapLocal)
        .unwrap_or_else(|e| panic!("plan board failed: {e}"));
    assert_eq!(board.tasks.len(), 1);
    assert!(
        !board.tasks[0]
            .title
            .contains("sk-1234567890abcdefghijklmnop")
    );

    // 4. Audit anti-flood: unauthenticated POST /logout logs nothing; POST /api/v1/workspace/file logs file_read.
    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            workspace_dir: Some(ws.clone()),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let minted = send_http(addr, "POST", "/api/v1/pair/mint", &[], "");
    let _ = h.join();
    let mv: Value = serde_json::from_str(&minted.body).unwrap_or_else(|e| panic!("{e}"));
    let claim_body = serde_json::json!({ "ticket": mv["ticket"] }).to_string();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let claimed = send_http(
        addr,
        "POST",
        "/api/v1/pair/claim",
        &[("Content-Type", "application/json")],
        &claim_body,
    );
    let _ = h.join();
    let cv: Value = serde_json::from_str(&claimed.body).unwrap_or_else(|e| panic!("{e}"));
    let tok = cv["session_token"].as_str().unwrap_or("").to_owned();
    let bearer = format!("Bearer {tok}");

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let _ = send_http(
        addr,
        "POST",
        "/logout",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        "session_token=bogus-invalid-token",
    );
    let _ = h.join();

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let fresp = send_http(
        addr,
        "POST",
        "/api/v1/workspace/file",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        r#"{"path":"src/main.rs"}"#,
    );
    let _ = h.join();
    assert_eq!(fresp.status, 200);

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let audit = send_http(
        addr,
        "GET",
        "/api/v1/workspace/audit",
        &[("Authorization", &bearer)],
        "",
    );
    let _ = h.join();
    assert_eq!(audit.status, 200);
    assert!(!audit.body.contains("\"logout\""));
    assert!(audit.body.contains("\"file_read\""));

    // 5. Non-loopback bind is refused even with allow_remote=true (LAN TLS stays on srx-pair).
    let remote_err = WebServer::bind(WebSecurityConfig {
        bind: "0.0.0.0:0".to_owned(),
        allow_remote: true,
        workspace_dir: Some(ws.clone()),
        ..WebSecurityConfig::default()
    })
    .err()
    .unwrap_or_else(|| panic!("expected non-loopback bind refusal"));
    assert_eq!(remote_err.http_status(), 403);
    assert!(
        remote_err.to_string().contains("LAN TLS stays on srx-pair"),
        "unexpected remote bind error: {remote_err}"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn ver_surf_67_daemon_bridge_rbac_and_live_unix_ipc() {
    // 1. Standalone mode (state_dir: None): 401 unauth, 200 connected: false when paired.
    let standalone = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let saddr = standalone.local_addr();
    let h = spawn_one_shot(std::sync::Arc::clone(&standalone));
    let unauth = send_http(saddr, "GET", "/api/v1/daemon/snapshot", &[], "");
    let _ = h.join();
    assert_eq!(unauth.status, 401);

    let h = spawn_one_shot(std::sync::Arc::clone(&standalone));
    let minted = send_http(saddr, "POST", "/api/v1/pair/mint", &[], "");
    let _ = h.join();
    let mv: Value = serde_json::from_str(&minted.body).unwrap_or_else(|e| panic!("{e}"));
    let claim_body = serde_json::json!({ "ticket": mv["ticket"] }).to_string();
    let h = spawn_one_shot(std::sync::Arc::clone(&standalone));
    let claimed = send_http(
        saddr,
        "POST",
        "/api/v1/pair/claim",
        &[("Content-Type", "application/json")],
        &claim_body,
    );
    let _ = h.join();
    let cv: Value = serde_json::from_str(&claimed.body).unwrap_or_else(|e| panic!("{e}"));
    let tok = cv["session_token"].as_str().unwrap_or("").to_owned();
    let bearer = format!("Bearer {tok}");

    let h = spawn_one_shot(std::sync::Arc::clone(&standalone));
    let snap = send_http(
        saddr,
        "GET",
        "/api/v1/daemon/snapshot",
        &[("Authorization", &bearer)],
        "",
    );
    let _ = h.join();
    assert_eq!(snap.status, 200);
    assert!(snap.body.contains("\"connected\":false"));

    #[cfg(unix)]
    {
        use srx_proto::{
            CMD_APPROVAL_DECIDE, CMD_APPROVAL_LIST, CMD_PING, CMD_RUN_LIST, CMD_RUN_UPDATE,
            CMD_SESSION_KILL, CMD_SESSION_LIST, CMD_SESSION_READ, CMD_SESSION_SPAWN,
            CMD_SESSION_WRITE, CMD_WORKTREE_DIFF, CMD_WORKTREE_LIST, FrameFlags, KIND_SERVER_HELLO,
            LiveSessionInfo, PendingApprovalRecord, ProtoVersion, RpcEnvelope, RunRecord,
            SessionReadResp, SocketPlane, StreamSeqTracker, WorktreeCardState, WorktreeDiffResp,
            WorktreeRecord, read_wire_frame, write_wire_frame,
        };
        use std::os::unix::net::UnixListener;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let state_dir = std::env::temp_dir().join(format!("srx-web-ipc-{nanos}"));
        fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let sock_path = state_dir.join("client.sock");
        let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind uds: {e}"));

        let mock_thread = std::thread::spawn(move || {
            let wt = WorktreeRecord {
                id: "wt-1".to_owned(),
                slug: "demo-wt".to_owned(),
                branch: "feat/demo".to_owned(),
                path: "/tmp/demo-wt".to_owned(),
                base_ref: "main".to_owned(),
                card_state: WorktreeCardState::InProgress,
                created_ns: 1,
                updated_ns: 1,
            };
            let mut run = RunRecord {
                id: "run-1".to_owned(),
                name: "Nightly Swarm".to_owned(),
                worktree_id: Some("wt-1".to_owned()),
                max_depth: 2,
                status: "active".to_owned(),
                created_ns: 1,
            };
            let mut approval = PendingApprovalRecord {
                id: "ap-1".to_owned(),
                session_id: None,
                title: "Approve push".to_owned(),
                scope: "git:push".to_owned(),
                status: "pending".to_owned(),
                created_ns: 1,
                decided_ns: None,
                thread_id: None,
                action_digest: None,
                action_risk: None,
                payload_blake3: None,
                assurance_ext: None,
            };
            let mut sessions: Vec<LiveSessionInfo> = Vec::new();
            let mut pty_buf = String::new();

            for _ in 0..10 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut rx = StreamSeqTracker::new();
                let Ok((_hdr, _hello)) = read_wire_frame(&mut stream, true, &mut rx) else {
                    continue;
                };
                let mut hello_bytes = Vec::with_capacity(36);
                hello_bytes.extend_from_slice(&[
                    srx_proto::PROTO_MAJOR as u8,
                    srx_proto::PROTO_MINOR as u8,
                ]);
                hello_bytes.extend_from_slice(&[7u8; 32]);
                hello_bytes.extend_from_slice(&[0, 0]);
                let sh = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: KIND_SERVER_HELLO,
                    body_bytes: hello_bytes,
                    ext_bytes: Vec::new(),
                };
                let _ = write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    FrameFlags::empty(),
                    0,
                    &sh,
                    true,
                );
                let Ok((_rhdr, _ready)) = read_wire_frame(&mut stream, true, &mut rx) else {
                    continue;
                };
                let mut tx_seq = 1u64;
                while let Ok((_chdr, env)) = read_wire_frame(&mut stream, false, &mut rx) {
                    let resp_bytes = match env.kind {
                        CMD_PING => b"{\"ok\":true}".to_vec(),
                        CMD_WORKTREE_LIST => {
                            serde_json::to_vec(&vec![wt.clone()]).unwrap_or_default()
                        }
                        CMD_RUN_LIST => serde_json::to_vec(&vec![run.clone()]).unwrap_or_default(),
                        CMD_APPROVAL_LIST => {
                            serde_json::to_vec(&vec![approval.clone()]).unwrap_or_default()
                        }
                        CMD_APPROVAL_DECIDE => {
                            let val: Value = serde_json::from_slice(&env.body_bytes)
                                .unwrap_or_else(|_| Value::Null);
                            let allow = val["allow"].as_bool().unwrap_or(false);
                            approval.status = if allow { "approved" } else { "denied" }.to_owned();
                            approval.decided_ns = Some(2);
                            serde_json::to_vec(&approval).unwrap_or_default()
                        }
                        CMD_RUN_UPDATE => {
                            let val: Value = serde_json::from_slice(&env.body_bytes)
                                .unwrap_or_else(|_| Value::Null);
                            if let Some(st) = val["status"].as_str() {
                                run.status = st.to_owned();
                            }
                            serde_json::to_vec(&run).unwrap_or_default()
                        }
                        CMD_WORKTREE_DIFF => {
                            let val: Value = serde_json::from_slice(&env.body_bytes)
                                .unwrap_or_else(|_| Value::Null);
                            let id = val["id"].as_str().unwrap_or("wt-1").to_owned();
                            let resp = WorktreeDiffResp {
                                worktree_id: id,
                                diff_utf8: "@@ -1 +1 @@\n-old\n+new\n".to_owned(),
                                truncated: false,
                            };
                            serde_json::to_vec(&resp).unwrap_or_default()
                        }
                        CMD_SESSION_LIST => serde_json::to_vec(&sessions).unwrap_or_default(),
                        CMD_SESSION_SPAWN => {
                            let info = LiveSessionInfo {
                                session_id: "sess-1".to_owned(),
                                worktree_id: Some("wt-1".to_owned()),
                                cwd: "/tmp".to_owned(),
                                program: "/bin/sh".to_owned(),
                                pid: 4242,
                                cols: 120,
                                rows: 32,
                                last_seq: 0,
                                alive: true,
                                exit_code: None,
                                created_ns: 1,
                            };
                            sessions.push(info.clone());
                            serde_json::to_vec(&info).unwrap_or_default()
                        }
                        CMD_SESSION_WRITE => {
                            let val: Value = serde_json::from_slice(&env.body_bytes)
                                .unwrap_or_else(|_| Value::Null);
                            let data = val["data_utf8"].as_str().unwrap_or("");
                            pty_buf.push_str("\x1b[32mSHARBH_WEB_PTY_OK\x1b[0m\t");
                            pty_buf.push_str("secret=sk-1234567890abcdefghijklmnop\n");
                            pty_buf.push_str(data);
                            b"{\"written\":true}".to_vec()
                        }
                        CMD_SESSION_READ => {
                            let resp = SessionReadResp {
                                session_id: "sess-1".to_owned(),
                                next_seq: 2,
                                data_utf8: pty_buf.clone(),
                                alive: sessions.first().map(|s| s.alive).unwrap_or(false),
                                exit_code: sessions.first().and_then(|s| s.exit_code),
                            };
                            serde_json::to_vec(&resp).unwrap_or_default()
                        }
                        CMD_SESSION_KILL => {
                            if let Some(s) = sessions.first_mut() {
                                s.alive = false;
                                s.exit_code = Some(0);
                            }
                            b"{\"killed\":true}".to_vec()
                        }
                        _ => b"{}".to_vec(),
                    };
                    let resp = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: env.kind,
                        body_bytes: resp_bytes,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::empty(),
                        tx_seq,
                        &resp,
                        false,
                    )
                    .is_err()
                    {
                        break;
                    }
                    tx_seq = tx_seq.saturating_add(1);
                }
            }
        });

        let server = std::sync::Arc::new(
            WebServer::bind(WebSecurityConfig {
                bind: "127.0.0.1:0".to_owned(),
                state_dir: Some(state_dir.clone()),
                ..WebSecurityConfig::default()
            })
            .unwrap_or_else(|e| panic!("bind failed: {e}")),
        );
        let addr = server.local_addr();

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let minted = send_http(addr, "POST", "/api/v1/pair/mint", &[], "");
        let _ = h.join();
        let mv: Value = serde_json::from_str(&minted.body).unwrap_or_else(|e| panic!("{e}"));
        let claim_body = serde_json::json!({ "ticket": mv["ticket"] }).to_string();
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let claimed = send_http(
            addr,
            "POST",
            "/api/v1/pair/claim",
            &[("Content-Type", "application/json")],
            &claim_body,
        );
        let _ = h.join();
        let cv: Value = serde_json::from_str(&claimed.body).unwrap_or_else(|e| panic!("{e}"));
        let op_tok = cv["session_token"].as_str().unwrap_or("").to_owned();
        let op_bearer = format!("Bearer {op_tok}");

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let inv = send_http(
            addr,
            "POST",
            "/api/v1/workspace/invite",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            r#"{"role":"Observer","ttl_secs":60}"#,
        );
        let _ = h.join();
        let iv: Value = serde_json::from_str(&inv.body).unwrap_or_else(|e| panic!("{e}"));
        let handoff = iv["handoff_path"].as_str().unwrap_or("").to_owned();
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let obs_page = send_http(addr, "POST", &handoff, &[], "");
        let _ = h.join();
        let marker = "name=\"session_token\" value=\"";
        let start = obs_page
            .body
            .find(marker)
            .map(|i| i + marker.len())
            .unwrap_or_else(|| panic!("missing observer token"));
        let end = obs_page.body[start..]
            .find('"')
            .map(|i| start + i)
            .unwrap_or(start);
        let obs_bearer = format!("Bearer {}", &obs_page.body[start..end]);

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let live_snap = send_http(
            addr,
            "GET",
            "/api/v1/daemon/snapshot",
            &[("Authorization", &op_bearer)],
            "",
        );
        let _ = h.join();
        assert_eq!(live_snap.status, 200);
        assert!(live_snap.body.contains("\"connected\":true"));
        assert!(live_snap.body.contains("demo-wt"));
        assert!(live_snap.body.contains("Nightly Swarm"));
        assert!(live_snap.body.contains("Approve push"));

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let obs_ap = send_http(
            addr,
            "POST",
            "/api/v1/daemon/approval",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &obs_bearer),
            ],
            r#"{"approval_id":"ap-1","allow":true,"actor":"obs","note":null}"#,
        );
        let _ = h.join();
        assert_eq!(obs_ap.status, 403);

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let obs_run = send_http(
            addr,
            "POST",
            "/api/v1/daemon/run",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &obs_bearer),
            ],
            r#"{"run_id":"run-1","status":"stopped"}"#,
        );
        let _ = h.join();
        assert_eq!(obs_run.status, 403);

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let bad_run = send_http(
            addr,
            "POST",
            "/api/v1/daemon/run",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            r#"{"run_id":"run-1","status":"nuke"}"#,
        );
        let _ = h.join();
        assert_eq!(bad_run.status, 400);

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let ok_ap = send_http(
            addr,
            "POST",
            "/api/v1/daemon/approval",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            r#"{"approval_id":"ap-1","allow":true,"actor":"op","note":null}"#,
        );
        let _ = h.join();
        assert_eq!(ok_ap.status, 200);
        assert!(ok_ap.body.contains("\"status\":\"approved\""));

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let ok_run = send_http(
            addr,
            "POST",
            "/api/v1/daemon/run",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            r#"{"run_id":"run-1","status":"stopped"}"#,
        );
        let _ = h.join();
        assert_eq!(ok_run.status, 200);
        assert!(ok_run.body.contains("\"status\":\"stopped\""));

        // Worktree unified diff (read-only: allowed for Observer).
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let wt_diff = send_http(
            addr,
            "POST",
            "/api/v1/daemon/worktree-diff",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &obs_bearer),
            ],
            r#"{"id":"wt-1","cached":false}"#,
        );
        let _ = h.join();
        assert_eq!(wt_diff.status, 200);
        assert!(wt_diff.body.contains("+new"));

        // Observer denied on PTY mutating RPCs.
        for (path, body) in [
            (
                "/api/v1/daemon/session/spawn",
                r#"{"worktree_id":null,"cwd":null,"program":"/bin/sh","args":[],"cols":80,"rows":24}"#,
            ),
            (
                "/api/v1/daemon/session/write",
                r#"{"session_id":"sess-1","data_utf8":"echo hi\n"}"#,
            ),
            ("/api/v1/daemon/session/kill", r#"{"session_id":"sess-1"}"#),
        ] {
            let h = spawn_one_shot(std::sync::Arc::clone(&server));
            let resp = send_http(
                addr,
                "POST",
                path,
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", &obs_bearer),
                ],
                body,
            );
            let _ = h.join();
            assert_eq!(resp.status, 403, "expected 403 for observer on {path}");
        }

        // Operator spawns, writes, reads (scrubbed), and kills live PTY.
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let sp = send_http(
            addr,
            "POST",
            "/api/v1/daemon/session/spawn",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            r#"{"worktree_id":null,"cwd":null,"program":"/bin/sh","args":[],"cols":120,"rows":32}"#,
        );
        let _ = h.join();
        assert_eq!(sp.status, 200);
        assert!(sp.body.contains("\"session_id\":\"sess-1\""));

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let wr = send_http(
            addr,
            "POST",
            "/api/v1/daemon/session/write",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            r#"{"session_id":"sess-1","data_utf8":"echo SHARBH_WEB_PTY_OK\n"}"#,
        );
        let _ = h.join();
        assert_eq!(wr.status, 200);
        assert!(wr.body.contains("\"written\":true"));

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let rd = send_http(
            addr,
            "POST",
            "/api/v1/daemon/session/read",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &obs_bearer),
            ],
            r#"{"session_id":"sess-1","after_seq":0,"max_bytes":4096}"#,
        );
        let _ = h.join();
        assert_eq!(rd.status, 200);
        assert!(rd.body.contains("SHARBH_WEB_PTY_OK"));
        assert!(!rd.body.contains("\\u001b"));
        assert!(!rd.body.contains("sk-1234567890abcdefghijklmnop"));

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let kl = send_http(
            addr,
            "POST",
            "/api/v1/daemon/session/kill",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &op_bearer),
            ],
            r#"{"session_id":"sess-1"}"#,
        );
        let _ = h.join();
        assert_eq!(kl.status, 200);
        assert!(kl.body.contains("\"killed\":true"));

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let post_snap = send_http(
            addr,
            "GET",
            "/api/v1/daemon/snapshot",
            &[("Authorization", &op_bearer)],
            "",
        );
        let _ = h.join();
        assert_eq!(post_snap.status, 200);
        assert!(post_snap.body.contains("\"alive\":false"));

        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let audit = send_http(
            addr,
            "GET",
            "/api/v1/workspace/audit",
            &[("Authorization", &op_bearer)],
            "",
        );
        let _ = h.join();
        assert_eq!(audit.status, 200);
        assert!(audit.body.contains("daemon_approval"));
        assert!(audit.body.contains("daemon_run"));
        assert!(audit.body.contains("daemon_wt_diff"));
        assert!(audit.body.contains("pty_spawn"));
        assert!(audit.body.contains("pty_write"));
        assert!(audit.body.contains("pty_read"));
        assert!(audit.body.contains("pty_kill"));

        let _ = mock_thread.join();
        let _ = fs::remove_dir_all(&state_dir);
    }
}

#[cfg(unix)]
#[test]
fn ver_surf_67_hardening_daemon_ipc_symlinks_validation_and_diff_redaction() {
    use srx_proto::{
        ApprovalDecideReq, CMD_APPROVAL_LIST, CMD_PING, CMD_RUN_LIST, CMD_WORKTREE_LIST,
        FrameFlags, KIND_SERVER_HELLO, PendingApprovalRecord, ProtoVersion, RpcEnvelope, RunRecord,
        RunUpdateReq, SocketPlane, StreamSeqTracker, read_wire_frame, write_wire_frame,
    };
    use srx_web::workspace::diff_workspace_files;
    use srx_web::{decide_daemon_approval, query_daemon_snapshot, update_daemon_run};
    use std::os::unix::net::UnixListener;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("sw-dh-{nanos}"));
    let _ = fs::create_dir_all(dir.join("ws"));
    let _ = fs::create_dir_all(dir.join("real-state"));

    // 1. Diff output redacts secrets.
    fs::write(dir.join("ws/a.txt"), "token = ghp_SecretDiffToken12345\n")
        .unwrap_or_else(|e| panic!("write a.txt: {e}"));
    fs::write(dir.join("ws/b.txt"), "token = clean\n")
        .unwrap_or_else(|e| panic!("write b.txt: {e}"));
    let diff = diff_workspace_files(&dir.join("ws"), "a.txt", "b.txt", EgressTier::AirgapLocal)
        .unwrap_or_else(|e| panic!("diff failed: {e}"));
    assert!(
        diff.lines
            .iter()
            .all(|l| !l.text.contains("ghp_SecretDiffToken12345"))
    );

    // 2. Approval/run validation rejects empty IDs, control chars, and oversized note.
    let real_state = dir.join("real-state");
    assert!(matches!(
        decide_daemon_approval(
            &real_state,
            &ApprovalDecideReq {
                approval_id: "   ".to_owned(),
                allow: true,
                actor: "op".to_owned(),
                note: None,
                payload_blake3: None,
            },
        ),
        Err(WebError::BadRequest(_))
    ));
    assert!(matches!(
        decide_daemon_approval(
            &real_state,
            &ApprovalDecideReq {
                approval_id: "ap-1".to_owned(),
                allow: true,
                actor: "op\nbad".to_owned(),
                note: None,
                payload_blake3: None,
            },
        ),
        Err(WebError::BadRequest(_))
    ));
    assert!(matches!(
        decide_daemon_approval(
            &real_state,
            &ApprovalDecideReq {
                approval_id: "ap-1".to_owned(),
                allow: true,
                actor: "op".to_owned(),
                note: Some("x".repeat(513)),
                payload_blake3: None,
            },
        ),
        Err(WebError::BadRequest(_))
    ));
    assert!(matches!(
        update_daemon_run(
            &real_state,
            &RunUpdateReq {
                run_id: "bad\rrun".to_owned(),
                status: "stopped".to_owned(),
            },
        ),
        Err(WebError::BadRequest(_))
    ));

    // 3. Symlinked state_dir and symlinked client.sock fail closed.
    let link_state = dir.join("link-state");
    std::os::unix::fs::symlink(&real_state, &link_state)
        .unwrap_or_else(|e| panic!("symlink state_dir: {e}"));
    assert!(!query_daemon_snapshot(Some(&link_state)).connected);
    assert!(matches!(
        decide_daemon_approval(
            &link_state,
            &ApprovalDecideReq {
                approval_id: "ap-1".to_owned(),
                allow: true,
                actor: "op".to_owned(),
                note: None,
                payload_blake3: None,
            },
        ),
        Err(WebError::Forbidden(_))
    ));

    let fake_sock = dir.join("fake.sock");
    fs::write(&fake_sock, b"").unwrap_or_else(|e| panic!("write fake: {e}"));
    let sock_link = real_state.join("client.sock");
    std::os::unix::fs::symlink(&fake_sock, &sock_link)
        .unwrap_or_else(|e| panic!("symlink sock: {e}"));
    assert!(!query_daemon_snapshot(Some(&real_state)).connected);
    assert!(matches!(
        decide_daemon_approval(
            &real_state,
            &ApprovalDecideReq {
                approval_id: "ap-1".to_owned(),
                allow: true,
                actor: "op".to_owned(),
                note: None,
                payload_blake3: None,
            },
        ),
        Err(WebError::Forbidden(_))
    ));
    let _ = fs::remove_file(&sock_link);

    // 4. Live mock client.sock redacts secrets in snapshot and hides host path.
    let listener = UnixListener::bind(&sock_link).unwrap_or_else(|e| panic!("bind mock sock: {e}"));
    let mock = std::thread::spawn(move || {
        let run = RunRecord {
            id: "run-s".to_owned(),
            name: "Key sk-1234567890abcdefghijklmnop".to_owned(),
            worktree_id: None,
            max_depth: 1,
            status: "active".to_owned(),
            created_ns: 1,
        };
        let approval = PendingApprovalRecord {
            id: "ap-s".to_owned(),
            session_id: None,
            title: "Leak ghp_SecretApproval999".to_owned(),
            scope: "push".to_owned(),
            status: "pending".to_owned(),
            created_ns: 1,
            decided_ns: None,
            thread_id: None,
            action_digest: None,
            action_risk: None,
            payload_blake3: None,
            assurance_ext: None,
        };
        if let Ok((mut stream, _)) = listener.accept() {
            let mut rx = StreamSeqTracker::new();
            if read_wire_frame(&mut stream, true, &mut rx).is_ok() {
                let mut hello_bytes = Vec::with_capacity(36);
                hello_bytes.extend_from_slice(&[
                    srx_proto::PROTO_MAJOR as u8,
                    srx_proto::PROTO_MINOR as u8,
                ]);
                hello_bytes.extend_from_slice(&[7u8; 32]);
                hello_bytes.extend_from_slice(&[0, 0]);
                let sh = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: KIND_SERVER_HELLO,
                    body_bytes: hello_bytes,
                    ext_bytes: Vec::new(),
                };
                let _ = write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    FrameFlags::empty(),
                    0,
                    &sh,
                    true,
                );
                if read_wire_frame(&mut stream, true, &mut rx).is_ok() {
                    let mut tx_seq = 1u64;
                    while let Ok((_hdr, env)) = read_wire_frame(&mut stream, false, &mut rx) {
                        let body_bytes = match env.kind {
                            CMD_PING => b"{\"ok\":true}".to_vec(),
                            CMD_WORKTREE_LIST => b"[]".to_vec(),
                            CMD_RUN_LIST => {
                                serde_json::to_vec(&vec![run.clone()]).unwrap_or_default()
                            }
                            CMD_APPROVAL_LIST => {
                                serde_json::to_vec(&vec![approval.clone()]).unwrap_or_default()
                            }
                            _ => b"{}".to_vec(),
                        };
                        let resp = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::empty(),
                            tx_seq,
                            &resp,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        tx_seq = tx_seq.saturating_add(1);
                    }
                }
            }
        }
    });
    let snap = query_daemon_snapshot(Some(&real_state));
    assert!(snap.connected);
    assert_eq!(snap.status_message, "Connected to srxd (client.sock)");
    assert!(!snap.runs[0].name.contains("sk-1234567890abcdefghijklmnop"));
    assert!(!snap.approvals[0].title.contains("ghp_SecretApproval999"));
    let _ = mock.join();

    // 5. POST /workspace/daemon/approval with invalid allow=maybe fails closed without hitting srxd.
    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            state_dir: Some(real_state.clone()),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let paired = send_http(addr, "POST", "/pair/local", &[], "");
    let _ = h.join();
    let marker = "name=\"session_token\" value=\"";
    let start = paired
        .body
        .find(marker)
        .map(|i| i + marker.len())
        .unwrap_or_else(|| panic!("missing session token"));
    let end = paired.body[start..]
        .find('"')
        .map(|i| start + i)
        .unwrap_or(start);
    let tok = paired.body[start..end].to_owned();
    let form = format!(
        "session_token={}&approval_id=ap-s&allow=maybe",
        url_encode(&tok)
    );
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let bad_allow = send_http(
        addr,
        "POST",
        "/workspace/daemon/approval",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &form,
    );
    let _ = h.join();
    assert_eq!(bad_allow.status, 200);
    assert!(bad_allow.body.contains("alert-bad"));
    assert!(bad_allow.body.contains("invalid allow value"));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn ver_surf_67_hardening_pty_spawn_read_write_and_worktree_diff_guards() {
    use srx_proto::{
        CMD_WORKTREE_DIFF, FrameFlags, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope, SocketPlane,
        StreamSeqTracker, WorktreeDiffResp, read_wire_frame, write_wire_frame,
    };
    use std::os::unix::net::UnixListener;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("sw-pty-h-{nanos}"));
    let ws = root.join("ws");
    let outside = root.join("outside");
    let state_dir = root.join("state");
    fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
    fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));

    let sock_path = state_dir.join("client.sock");
    let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind mock: {e}"));
    let mock = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut served_diff = false;
            let mut rx = StreamSeqTracker::new();
            if read_wire_frame(&mut stream, true, &mut rx).is_ok() {
                let mut hello_bytes = Vec::with_capacity(36);
                hello_bytes.extend_from_slice(&[
                    srx_proto::PROTO_MAJOR as u8,
                    srx_proto::PROTO_MINOR as u8,
                ]);
                hello_bytes.extend_from_slice(&[9u8; 32]);
                hello_bytes.extend_from_slice(&[0, 0]);
                let sh = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: KIND_SERVER_HELLO,
                    body_bytes: hello_bytes,
                    ext_bytes: Vec::new(),
                };
                let _ = write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    FrameFlags::empty(),
                    0,
                    &sh,
                    true,
                );
                if read_wire_frame(&mut stream, true, &mut rx).is_ok() {
                    let mut tx_seq = 1u64;
                    while let Ok((_hdr, env)) = read_wire_frame(&mut stream, false, &mut rx) {
                        let body_bytes = if env.kind == CMD_WORKTREE_DIFF {
                            served_diff = true;
                            serde_json::to_vec(&WorktreeDiffResp {
                                worktree_id: "wt-1\x1b[31m".to_owned(),
                                diff_utf8: "+\x1b_apc-hidden\x1b\\\u{202E}ok token=sk-1234567890abcdefghijklmnop\n".to_owned(),
                                truncated: false,
                            })
                            .unwrap_or_default()
                        } else {
                            b"[]".to_vec()
                        };
                        let resp = RpcEnvelope {
                            proto_version: ProtoVersion::CURRENT,
                            kind: env.kind,
                            body_bytes,
                            ext_bytes: Vec::new(),
                        };
                        if write_wire_frame(
                            &mut stream,
                            SocketPlane::Client,
                            FrameFlags::empty(),
                            tx_seq,
                            &resp,
                            false,
                        )
                        .is_err()
                        {
                            break;
                        }
                        tx_seq = tx_seq.saturating_add(1);
                    }
                }
            }
            if served_diff {
                break;
            }
        }
    });

    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            workspace_dir: Some(ws),
            state_dir: Some(state_dir),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind server: {e}")),
    );
    let addr = server.local_addr();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let paired = send_http(addr, "POST", "/pair/local", &[], "");
    let _ = h.join();
    let marker = "name=\"session_token\" value=\"";
    let start = paired
        .body
        .find(marker)
        .map(|i| i + marker.len())
        .unwrap_or_else(|| panic!("missing session token"));
    let end = paired.body[start..]
        .find('"')
        .map(|i| start + i)
        .unwrap_or(start);
    let tok = paired.body[start..end].to_owned();
    let bearer = format!("Bearer {tok}");

    // Spawn escaping workspace_dir -> 403.
    let esc_body = serde_json::json!({
        "worktree_id": null,
        "cwd": outside.display().to_string(),
        "program": "/bin/sh",
        "args": [],
        "cols": 80,
        "rows": 24,
    })
    .to_string();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let r = send_http(
        addr,
        "POST",
        "/api/v1/daemon/session/spawn",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        &esc_body,
    );
    let _ = h.join();
    assert_eq!(r.status, 403);

    // Spawn with cols=0 -> 400; oversized args -> 400.
    for body in [
        r#"{"worktree_id":null,"cwd":null,"program":"/bin/sh","args":[],"cols":0,"rows":24}"#
            .to_owned(),
        serde_json::json!({
            "worktree_id": null,
            "cwd": null,
            "program": "/bin/sh",
            "args": vec!["x"; 40],
            "cols": 80,
            "rows": 24,
        })
        .to_string(),
    ] {
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let r = send_http(
            addr,
            "POST",
            "/api/v1/daemon/session/spawn",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &bearer),
            ],
            &body,
        );
        let _ = h.join();
        assert_eq!(r.status, 400);
    }

    // Read with max_bytes=0 and max_bytes=1_000_000 -> 400.
    for body in [
        r#"{"session_id":"sess-1","after_seq":0,"max_bytes":0}"#,
        r#"{"session_id":"sess-1","after_seq":0,"max_bytes":1000000}"#,
    ] {
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let r = send_http(
            addr,
            "POST",
            "/api/v1/daemon/session/read",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &bearer),
            ],
            body,
        );
        let _ = h.join();
        assert_eq!(r.status, 400);
    }

    // Write empty and NUL byte -> 400.
    for body in [
        r#"{"session_id":"sess-1","data_utf8":""}"#,
        "{\"session_id\":\"sess-1\",\"data_utf8\":\"echo\\u0000hi\"}",
    ] {
        let h = spawn_one_shot(std::sync::Arc::clone(&server));
        let r = send_http(
            addr,
            "POST",
            "/api/v1/daemon/session/write",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &bearer),
            ],
            body,
        );
        let _ = h.join();
        assert_eq!(r.status, 400);
    }

    // Worktree diff strips ANSI/APC/BiDi and redacts secrets.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let wd = send_http(
        addr,
        "POST",
        "/api/v1/daemon/worktree-diff",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &bearer),
        ],
        r#"{"id":"wt-1","cached":false}"#,
    );
    let _ = h.join();
    assert_eq!(wd.status, 200, "wd.body={}", wd.body);
    assert!(!wd.body.contains("apc-hidden"));
    assert!(!wd.body.contains("\\u202e"));
    assert!(!wd.body.contains("sk-1234567890abcdefghijklmnop"));

    let _ = mock.join();
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn plan_mutate_routes_enforce_operator_role_zero_js_and_audit() {
    use srx_proto::{
        FrameFlags, KIND_CLIENT_HELLO, KIND_SERVER_HELLO, PlanListItem, PlanListResponse,
        PlanMutationOp, PlanMutationResponse, ProtoVersion, RpcEnvelope, SocketPlane,
        StreamSeqTracker, read_wire_frame, rpc_kind, write_wire_frame,
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        % 1_000_000_000;
    let dir = std::env::temp_dir().join(format!("sw-pm-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    let state_dir = dir.join("state");
    let ws_dir = dir.join("ws");
    let _ = fs::create_dir_all(&state_dir);
    let _ = fs::create_dir_all(ws_dir.join("plan/tasks"));
    fs::write(
        ws_dir.join("plan/tasks/t-alpha.md"),
        "<!-- srx:plan:meta -->\n```toml\nkey = \"t-alpha\"\nkind = \"task\"\ntitle = \"Alpha\"\nstatus = \"todo\"\npriority = \"p1\"\nepic = \"e-demo\"\n```\n# Alpha\n",
    )
    .unwrap_or_else(|e| panic!("write t-alpha: {e}"));

    let sock_path = state_dir.join("client.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock_path)
        .unwrap_or_else(|e| panic!("bind mock sock: {e}"));
    let mock = std::thread::spawn(move || {
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut rx_seq = StreamSeqTracker::new();
            let Ok((_h, hello)) = read_wire_frame(&mut stream, true, &mut rx_seq) else {
                continue;
            };
            if hello.kind != KIND_CLIENT_HELLO {
                continue;
            }
            let mut sh_bytes = Vec::with_capacity(36);
            sh_bytes
                .extend_from_slice(&[srx_proto::PROTO_MAJOR as u8, srx_proto::PROTO_MINOR as u8]);
            sh_bytes.extend_from_slice(&[5u8; 32]);
            sh_bytes.extend_from_slice(&[0u8, 0u8]);
            let sh = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: KIND_SERVER_HELLO,
                body_bytes: sh_bytes,
                ext_bytes: Vec::new(),
            };
            if write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::empty(),
                0,
                &sh,
                true,
            )
            .is_err()
            {
                continue;
            }
            if read_wire_frame(&mut stream, true, &mut rx_seq).is_err() {
                continue;
            }
            let mut tx_seq = 1u64;
            while let Ok((_hdr, env)) = read_wire_frame(&mut stream, false, &mut rx_seq) {
                let body = match env.kind {
                    rpc_kind::PLAN_LIST => serde_json::to_vec(&PlanListResponse {
                        items: vec![PlanListItem {
                            key: "t-alpha".to_owned(),
                            kind: "task".to_owned(),
                            title: "Alpha".to_owned(),
                            status: "todo".to_owned(),
                            priority: "p1".to_owned(),
                            epic: None,
                            depends_on: Vec::new(),
                            labels: Vec::new(),
                            content_blake3_hex: "1".repeat(64),
                        }],
                        diagnostics: Vec::new(),
                    })
                    .unwrap_or_default(),
                    rpc_kind::PLAN_MUTATE => {
                        let op: PlanMutationOp = serde_json::from_slice(&env.body_bytes).unwrap_or(
                            PlanMutationOp::SetStatus {
                                key: "t-alpha".to_owned(),
                                status: "done".to_owned(),
                                expected_blake3_hex: None,
                            },
                        );
                        let (key, status, deleted) = match op {
                            PlanMutationOp::CreateTask { key, .. } => {
                                (key, "todo".to_owned(), false)
                            }
                            PlanMutationOp::SetStatus { key, status, .. } => (key, status, false),
                            PlanMutationOp::AddDep { key, .. }
                            | PlanMutationOp::RemoveDep { key, .. } => {
                                (key, "todo".to_owned(), false)
                            }
                            PlanMutationOp::UpdateTask { key, .. } => {
                                (key, "todo".to_owned(), false)
                            }
                            PlanMutationOp::DeleteTask { key, .. } => {
                                (key, "deleted".to_owned(), true)
                            }
                        };
                        serde_json::to_vec(&PlanMutationResponse {
                            item: PlanListItem {
                                key,
                                kind: "task".to_owned(),
                                title: "Alpha".to_owned(),
                                status,
                                priority: "p1".to_owned(),
                                epic: None,
                                depends_on: Vec::new(),
                                labels: Vec::new(),
                                content_blake3_hex: "2".repeat(64),
                            },
                            diagnostics: Vec::new(),
                            readme_synced: true,
                            deleted,
                        })
                        .unwrap_or_default()
                    }
                    _ => b"[]".to_vec(),
                };
                let resp = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: env.kind,
                    body_bytes: body,
                    ext_bytes: Vec::new(),
                };
                if write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    FrameFlags::RESPONSE,
                    tx_seq,
                    &resp,
                    false,
                )
                .is_err()
                {
                    break;
                }
                tx_seq = tx_seq.saturating_add(1);
            }
        }
    });

    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            state_dir: Some(state_dir),
            workspace_dir: Some(ws_dir),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let minted = send_http(addr, "POST", "/api/v1/pair/mint", &[], "");
    let _ = h.join();
    let mv: Value = serde_json::from_str(&minted.body).unwrap_or_else(|e| panic!("{e}"));
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let claimed = send_http(
        addr,
        "POST",
        "/api/v1/pair/claim",
        &[("Content-Type", "application/json")],
        &serde_json::json!({ "ticket": mv["ticket"] }).to_string(),
    );
    let _ = h.join();
    let cv: Value = serde_json::from_str(&claimed.body).unwrap_or_else(|e| panic!("{e}"));
    let op_tok = cv["session_token"].as_str().unwrap_or("").to_owned();
    let op_bearer = format!("Bearer {op_tok}");

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let inv = send_http(
        addr,
        "POST",
        "/api/v1/workspace/invite",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &op_bearer),
        ],
        r#"{"role":"Observer","ttl_secs":60}"#,
    );
    let _ = h.join();
    let iv: Value = serde_json::from_str(&inv.body).unwrap_or_else(|e| panic!("{e}"));
    let handoff = iv["handoff_path"].as_str().unwrap_or("").to_owned();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let obs_page = send_http(addr, "POST", &handoff, &[], "");
    let _ = h.join();
    let marker = "name=\"session_token\" value=\"";
    let start = obs_page
        .body
        .find(marker)
        .map(|i| i + marker.len())
        .unwrap_or_else(|| panic!("missing observer token"));
    let end = obs_page.body[start..]
        .find('"')
        .map(|i| start + i)
        .unwrap_or(start);
    let obs_tok = obs_page.body[start..end].to_owned();
    let obs_bearer = format!("Bearer {obs_tok}");

    // Observer denied on JSON and form mutate routes.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let obs_api = send_http(
        addr,
        "POST",
        "/api/v1/daemon/plan/mutate",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &obs_bearer),
        ],
        r#"{"op":"set_status","key":"t-alpha","status":"done"}"#,
    );
    let _ = h.join();
    assert_eq!(obs_api.status, 403);

    let obs_form_body = format!(
        "session_token={}&op=set_status&key=t-alpha&status=done",
        url_encode(&obs_tok)
    );
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let obs_form = send_http(
        addr,
        "POST",
        "/workspace/plan/mutate",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &obs_form_body,
    );
    let _ = h.join();
    assert_eq!(obs_form.status, 403);

    // Operator succeeds on JSON mutate and zero-JS form mutate with strict CSP intact.
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let op_api = send_http(
        addr,
        "POST",
        "/api/v1/daemon/plan/mutate",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &op_bearer),
        ],
        r#"{"op":"set_status","key":"t-alpha","status":"in_progress"}"#,
    );
    let _ = h.join();
    assert_eq!(op_api.status, 200);
    assert!(op_api.body.contains("\"status\":\"in_progress\""));

    let op_form_body = format!(
        "session_token={}&op=set_status&key=t-alpha&status=done",
        url_encode(&op_tok)
    );
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let op_form = send_http(
        addr,
        "POST",
        "/workspace/plan/mutate",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &op_form_body,
    );
    let _ = h.join();
    assert_eq!(op_form.status, 200);
    assert!(op_form.body.contains("alert-ok"));
    assert!(op_form.body.contains("Edit Plan Tasks"));
    assert!(!op_form.body.contains("<script"));
    assert!(!op_form.body.contains("style=\""));

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let audit = send_http(
        addr,
        "GET",
        "/api/v1/workspace/audit",
        &[("Authorization", &op_bearer)],
        "",
    );
    let _ = h.join();
    assert_eq!(audit.status, 200);
    assert!(audit.body.contains("daemon_plan"));

    let _ = mock.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn web_workspace_relay_url_and_ticket_hardening() {
    use srx_web::security::{MAX_RELAY_URL_BYTES, validate_relay_url};
    use srx_web::workspace::{is_sensitive_path, resolve_confined_workspace_path};

    for sensitive in [
        ".pgpass",
        "dir/.git-credentials",
        "infra/terraform.tfstate",
        "credentials.json",
    ] {
        assert!(
            is_sensitive_path(sensitive),
            "expected sensitive: {sensitive}"
        );
    }

    let dir = std::env::temp_dir().join(format!("srx-web-hardening-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    assert!(resolve_confined_workspace_path(&dir, "bad\u{202E}file.rs").is_err());
    assert!(resolve_confined_workspace_path(&dir, "bad\u{0085}file.rs").is_err());

    #[cfg(unix)]
    {
        use srx_web::workspace::read_workspace_file;
        let target = dir.join("real.txt");
        let link = dir.join("link.txt");
        fs::write(&target, b"ok").unwrap_or_else(|e| panic!("write: {e}"));
        std::os::unix::fs::symlink(&target, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(read_workspace_file(&dir, "link.txt", EgressTier::AirgapLocal).is_err());
    }

    let too_long = format!("https://example.com/{}", "a".repeat(MAX_RELAY_URL_BYTES));
    for bad in [
        too_long.as_str(),
        "https://[]",
        "https://[::1",
        "https://[::1]:0",
        "https://[::1]:bad",
    ] {
        assert!(
            validate_relay_url(bad, EgressTier::InternetRelay).is_err(),
            "expected reject relay url: {bad}"
        );
    }
    assert!(validate_relay_url("https://[::1]:8443/relay", EgressTier::InternetRelay).is_ok());

    let now = system_now_ns();
    let mut auth = WebAuthState::new();
    let mut zero_ticket = auth
        .mint_ticket(60, None, now)
        .unwrap_or_else(|e| panic!("mint: {e}"));
    zero_ticket.nonce = [0u8; 32];
    assert!(matches!(
        auth.claim_ticket(&zero_ticket, "127.0.0.1", None, now),
        Err(WebError::PairingTicketRejected(_))
    ));
    let mut zero_id_ticket = auth
        .mint_ticket(60, None, now)
        .unwrap_or_else(|e| panic!("mint2: {e}"));
    zero_id_ticket.ticket_id = [0u8; 16];
    assert!(matches!(
        auth.claim_ticket(&zero_id_ticket, "127.0.0.1", None, now),
        Err(WebError::PairingTicketRejected(_))
    ));
    assert!(auth.mint_ticket(60, Some("a\nb".to_owned()), now).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ver_surf_67_icons_svg_sprite_route_csp_hygiene_and_use_sanitizer() {
    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let resp = send_http(addr, "GET", "/assets/icons.svg", &[], "");
    let _ = h.join();
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.headers.get("content-type").map(String::as_str),
        Some("image/svg+xml; charset=utf-8")
    );
    assert_eq!(
        resp.headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers
            .get("cross-origin-resource-policy")
            .map(String::as_str),
        Some("same-origin")
    );
    assert!(resp.body.contains(r#"id="srx-i-sharbh-mark""#));
    assert!(resp.body.contains(r#"id="srx-i-git-branch""#));
    assert!(resp.body.contains(r#"id="srx-i-terminal""#));
    assert!(resp.body.contains(r#"id="srx-i-file-rust""#));
    assert!(resp.body.contains(r#"id="srx-i-file-shulni""#));
    assert!(resp.body.contains(r#"id="srx-i-folder-src""#));
    assert!(!resp.body.contains("<script"));
    assert!(!resp.body.contains("style="));
    let scrubbed = resp.body.replace("http://www.w3.org/2000/svg", "");
    assert!(!scrubbed.contains("http://") && !scrubbed.contains("https://"));
    assert!(
        srx_icons::validate_repo_icon("icons.svg", resp.body.as_bytes()).is_ok(),
        "sprite failed validate_repo_icon (len={})",
        resp.body.len()
    );

    let safe_use = srx_web::render_icon_use(
        "git-branch\" onclick=\"alert(1)",
        srx_icons::OpticalSize::Size16,
        "muted\"><script>",
    );
    assert!(!safe_use.contains("onclick=\""));
    assert!(!safe_use.contains("<script>"));
    assert!(safe_use.contains("srx-icon-16"));
    assert!(safe_use.contains(r#"<use href="/assets/icons.svg#srx-i-git-branchonclickalert1"/>"#));

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let css = send_http(addr, "GET", "/assets/app.css", &[], "");
    let _ = h.join();
    assert_eq!(css.status, 200);
    for needle in [
        ".srx-icon",
        ".srx-icon-16",
        ".srx-icon-24",
        ".srx-icon-sprite",
    ] {
        assert!(css.body.contains(needle), "app.css missing '{needle}'");
    }
}

#[test]
fn ver_surf_67_ui_pages_reference_only_valid_icons_sprite_symbols() {
    fn assert_page_icons(label: &str, html: &str, sprite: &str, min_refs: usize) {
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"), "{label} contains <script");
        assert!(
            !lower.contains("style=\""),
            "{label} contains inline style="
        );
        let needle = "href=\"/assets/icons.svg#srx-i-";
        let mut count = 0usize;
        let mut rest = html;
        while let Some(pos) = rest.find(needle) {
            let after = &rest[pos + needle.len()..];
            let end = after
                .find('"')
                .unwrap_or_else(|| panic!("{label}: unterminated icon href"));
            let sym_id = &after[..end];
            let expected = format!("id=\"srx-i-{sym_id}\"");
            assert!(
                sprite.contains(&expected),
                "{label} references missing sprite symbol '{expected}'"
            );
            count += 1;
            rest = &after[end..];
        }
        assert!(
            count >= min_refs,
            "{label} referenced only {count} icon(s), expected >= {min_refs}"
        );
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let ws = std::env::temp_dir().join(format!("srx-web-icons-{nanos}"));
    let _ = fs::create_dir_all(ws.join("src"));
    let _ = fs::create_dir_all(ws.join("plan/tasks"));
    fs::write(ws.join("src/main.rs"), "fn main() {}\n")
        .unwrap_or_else(|e| panic!("write main.rs failed: {e}"));
    fs::write(ws.join("README.md"), "# Demo\n")
        .unwrap_or_else(|e| panic!("write README.md failed: {e}"));
    fs::write(ws.join("notes.txt"), "hello\n")
        .unwrap_or_else(|e| panic!("write notes.txt failed: {e}"));
    fs::write(
        ws.join("plan/tasks/t-ic.md"),
        "<!-- srx:plan:meta -->\n```toml\nkey = \"t-ic\"\nkind = \"task\"\ntitle = \"Icon check\"\nstatus = \"done\"\npriority = \"p1\"\nepic = \"e-ic\"\n```\n# Icon check\n",
    )
    .unwrap_or_else(|e| panic!("write task failed: {e}"));

    let sprite = srx_web::build_icons_sprite_svg();
    let pairing_html =
        srx_web::ui::render_pairing_page(EgressTier::AirgapLocal, true, "deadbeef", None, 0);
    assert_page_icons("pairing", &pairing_html, &sprite, 6);

    let slug_html = srx_web::ui::render_slug_page(EgressTier::AirgapLocal, "abc123");
    assert_page_icons("slug", &slug_html, &sprite, 3);

    let err_html =
        srx_web::ui::render_error_page(EgressTier::AirgapLocal, "SRX-WEB-E01", "Test failure");
    assert_page_icons("error", &err_html, &sprite, 2);

    let server = std::sync::Arc::new(
        WebServer::bind(WebSecurityConfig {
            bind: "127.0.0.1:0".to_owned(),
            workspace_dir: Some(ws.clone()),
            ..WebSecurityConfig::default()
        })
        .unwrap_or_else(|e| panic!("bind failed: {e}")),
    );
    let addr = server.local_addr();

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let tv_resp = send_http(addr, "GET", "/?mode=tv", &[], "");
    let _ = h.join();
    assert_eq!(tv_resp.status, 200);
    assert_page_icons("tv", &tv_resp.body, &sprite, 4);

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let minted = send_http(addr, "POST", "/api/v1/pair/mint", &[], "");
    let _ = h.join();
    let mv: Value = serde_json::from_str(&minted.body).unwrap_or_else(|e| panic!("{e}"));
    let claim_body = serde_json::json!({ "ticket": mv["ticket"] }).to_string();
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let claimed = send_http(
        addr,
        "POST",
        "/api/v1/pair/claim",
        &[("Content-Type", "application/json")],
        &claim_body,
    );
    let _ = h.join();
    let cv: Value = serde_json::from_str(&claimed.body).unwrap_or_else(|e| panic!("{e}"));
    let tok = cv["session_token"].as_str().unwrap_or("").to_owned();

    let browse_body = format!("session_token={}&dir=&file=src%2Fmain.rs", url_encode(&tok));
    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let ws_resp = send_http(
        addr,
        "POST",
        "/workspace/browse",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &browse_body,
    );
    let _ = h.join();
    assert_eq!(ws_resp.status, 200);
    assert_page_icons("workspace", &ws_resp.body, &sprite, 12);
    assert!(
        ws_resp
            .body
            .contains(r#"href="/assets/icons.svg#srx-i-folder-src""#)
    );
    assert!(
        ws_resp
            .body
            .contains(r#"href="/assets/icons.svg#srx-i-file-rust""#)
    );
    assert!(
        ws_resp
            .body
            .contains(r#"href="/assets/icons.svg#srx-i-file-readme""#)
    );

    let css = srx_web::build_app_css();
    for cls in [
        ".srx-ft-kw",
        ".srx-ft-fn",
        ".srx-ft-ty",
        ".srx-ft-str",
        ".srx-ft-num",
        ".srx-ft-cmt",
        ".srx-ft-prop",
        ".srx-ft-op",
    ] {
        assert!(css.contains(cls), "app.css missing '{cls}'");
    }

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn ver_surf_67_file_icon_resolver_uses_syntax_tints_and_demotes_bidi() {
    use srx_icons::OpticalSize;

    let rs = srx_web::render_file_icon_use("crates/srx-ui/src/lib.rs", false, OpticalSize::Size16);
    assert!(rs.contains(r#"href="/assets/icons.svg#srx-i-file-rust""#));
    assert!(rs.contains("srx-ft-"));

    let dir = srx_web::render_file_icon_use("src", true, OpticalSize::Size16);
    assert!(dir.contains(r#"href="/assets/icons.svg#srx-i-folder-src""#));

    let bidi = srx_web::render_file_icon_use("main\u{202E}gpj.rs", false, OpticalSize::Size16);
    assert!(bidi.contains(r#"href="/assets/icons.svg#srx-i-file-generic""#));
    assert!(bidi.contains("srx-icon-muted"));
    assert!(!bidi.contains("srx-ft-"));
}

#[test]
fn ver_surf_67_workspace_exposes_7_views_settings_density_and_zero_js() {
    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        root_dir: None,
        workspace_dir: None,
        state_dir: None,
        relay_urls: Vec::new(),
        egress: EgressTier::AirgapLocal,
        allow_remote: false,
        surface_config_path: None,
    };
    let server =
        std::sync::Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind failed: {e}")));
    let addr = server.local_addr();
    let sprite = srx_web::build_icons_sprite_svg();

    let h = spawn_one_shot(std::sync::Arc::clone(&server));
    let resp = send_http(addr, "POST", "/pair/local", &[], "");
    let _ = h.join();
    assert_eq!(resp.status, 200);
    assert!(!resp.body.to_ascii_lowercase().contains("<script"));
    assert!(!resp.body.to_ascii_lowercase().contains("style=\""));
    assert!(resp.body.contains(r#"href="/marketplace""#));
    assert!(resp.body.contains("id=\"density-compact\""));
    assert!(resp.body.contains("id=\"density-normal\" checked"));
    assert!(resp.body.contains("id=\"density-comfortable\""));
    assert!(!resp.body.contains("density-spacious"));
    for view in [
        "workbench",
        "threads",
        "workflows",
        "diff",
        "control",
        "plugins",
        "settings",
    ] {
        assert!(
            resp.body.contains(&format!("data-view=\"{view}\"")),
            "workspace missing data-view=\"{view}\""
        );
    }
    assert!(resp.body.contains("Keyboard &amp; DX Reference"));
    assert!(resp.body.contains("Appearance, Themes &amp; Density"));

    for chunk in resp.body.split("/assets/icons.svg#").skip(1) {
        let sym: String = chunk
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        assert!(
            sprite.contains(&format!("id=\"{sym}\"")),
            "workspace referenced missing icon symbol '{sym}'"
        );
    }

    let css = srx_web::build_app_css();
    for rule in [
        ".ws-nav",
        ".ws-tab",
        ".ws-view",
        ".density-switch",
        ".dx-kbd",
    ] {
        assert!(css.contains(rule), "app.css missing '{rule}'");
    }
}

#[cfg(unix)]
#[test]
fn daemon_snapshot_fetches_host_discovery_on_one_connection() {
    use srx_proto::{
        CMD_HOST_DISCOVERY_STATUS, CMD_PING, EXT_CAP_HOST_DISCOVERY_V1, EXT_TAG_CAP_EXT_V2,
        ExtTlvEntry, FrameFlags, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope, ServerHello,
        SocketPlane, StreamSeqTracker, decode_cap_ext_v2, decode_ext_tlv, encode_cap_ext_v2,
        encode_ext_tlv, read_wire_frame, write_wire_frame,
    };
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-web-snap1-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let listener =
        UnixListener::bind(dir.join("client.sock")).unwrap_or_else(|e| panic!("bind: {e}"));
    listener
        .set_nonblocking(true)
        .unwrap_or_else(|e| panic!("nonblocking: {e}"));
    let accepted = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (accepted_c, stop_c) = (Arc::clone(&accepted), Arc::clone(&stop));
    // One thread serves one connection at a time, like a single-threaded peer.
    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            accepted_c.fetch_add(1, Ordering::AcqRel);
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut rx = StreamSeqTracker::new();
            let Ok((_h, hello)) = read_wire_frame(&mut stream, true, &mut rx) else {
                continue;
            };
            let asked = decode_ext_tlv(&hello.ext_bytes, &[EXT_TAG_CAP_EXT_V2])
                .ok()
                .and_then(|es| es.into_iter().find(|e| e.tag == EXT_TAG_CAP_EXT_V2))
                .and_then(|e| decode_cap_ext_v2(&e.value).ok())
                .is_some_and(|toks| toks.iter().any(|t| t == EXT_CAP_HOST_DISCOVERY_V1));
            let ext_bytes = if asked {
                encode_cap_ext_v2(&[EXT_CAP_HOST_DISCOVERY_V1])
                    .and_then(|value| {
                        encode_ext_tlv(&[ExtTlvEntry {
                            tag: EXT_TAG_CAP_EXT_V2,
                            flags: 0,
                            value,
                        }])
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let sh = ServerHello {
                negotiated: ProtoVersion::CURRENT,
                daemon_nonce: [9u8; 32],
                requires_reconnect_mac: false,
                session_caps: 0,
            };
            let sh_env = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: KIND_SERVER_HELLO,
                body_bytes: postcard::to_allocvec(&sh).unwrap_or_default(),
                ext_bytes,
            };
            let plane = SocketPlane::Client;
            if write_wire_frame(&mut stream, plane, FrameFlags::empty(), 0, &sh_env, true).is_err()
                || read_wire_frame(&mut stream, true, &mut rx).is_err()
            {
                continue;
            }
            let mut tx_seq = 1u64;
            while let Ok((_h, env)) = read_wire_frame(&mut stream, false, &mut rx) {
                let body = match env.kind {
                    CMD_PING => b"{\"ok\":true}".to_vec(),
                    CMD_HOST_DISCOVERY_STATUS => {
                        serde_json::to_vec(&srx_proto::HostDiscoveryStatusResp {
                            discovery_epoch: 42,
                            probe_stage: srx_proto::ProbeStage::default(),
                            debounced: false,
                            retry_after_ms: 0,
                            defaults: srx_proto::HostDetectedDefaultsDto::default(),
                            accounts: Vec::new(),
                            diagnostics: srx_proto::HostDiscoveryDiagnostics::default(),
                        })
                        .unwrap_or_default()
                    }
                    _ => b"{}".to_vec(),
                };
                let resp = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: env.kind,
                    body_bytes: body,
                    ext_bytes: Vec::new(),
                };
                if write_wire_frame(
                    &mut stream,
                    plane,
                    FrameFlags::empty(),
                    tx_seq,
                    &resp,
                    false,
                )
                .is_err()
                {
                    break;
                }
                tx_seq += 1;
            }
        }
    });

    let snap = srx_web::query_daemon_snapshot(Some(&dir));
    stop.store(true, Ordering::Release);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        snap.connected,
        "snapshot must connect: {}",
        snap.status_message
    );
    assert_eq!(
        accepted.load(Ordering::Acquire),
        1,
        "query_daemon_snapshot must use exactly one srxd connection"
    );
    assert_eq!(
        snap.host_discovery.map(|h| h.discovery_epoch),
        Some(42),
        "host discovery must come from the snapshot connection"
    );
}
