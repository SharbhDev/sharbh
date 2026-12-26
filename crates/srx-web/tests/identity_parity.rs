#![forbid(unsafe_code)]

//! Integration tests for `srx-web` `/api/v1/daemon/identity` and `/api/v1/daemon/identity/devices`
//! authentication, fail-closed defaults, and Kiosk RBAC enforcement.

use srx_proto::EgressTier;
use srx_web::{WebSecurityConfig, WebServer};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    bearer: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(addr)?;
    let auth = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, body_part) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .unwrap_or("HTTP/1.1 0")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, body_part.to_owned()))
}

fn call_once(
    server: &Arc<WebServer>,
    method: &str,
    path: &str,
    body: &str,
    bearer: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let srv = Arc::clone(server);
    let h = thread::spawn(move || {
        let _ = srv.serve_once();
    });
    let resp = send_http(server.local_addr(), method, path, body, bearer)?;
    let _ = h.join();
    Ok(resp)
}

fn mint_operator_token(server: &Arc<WebServer>) -> Result<String, Box<dyn std::error::Error>> {
    let (ms, mb) = call_once(server, "POST", "/api/v1/pair/mint", "{}", None)?;
    assert_eq!(ms, 200, "mint body: {mb}");
    let mj: serde_json::Value = serde_json::from_str(&mb)?;
    let (cs, cb) = call_once(
        server,
        "POST",
        "/api/v1/pair/claim",
        &serde_json::json!({ "ticket": mj["ticket"] }).to_string(),
        None,
    )?;
    assert_eq!(cs, 200, "claim body: {cb}");
    let cj: serde_json::Value = serde_json::from_str(&cb)?;
    Ok(cj["session_token"]
        .as_str()
        .ok_or("missing session_token")?
        .to_owned())
}

fn mint_role_token(
    server: &Arc<WebServer>,
    op_tok: &str,
    role: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let (is, ib) = call_once(
        server,
        "POST",
        "/api/v1/workspace/invite",
        &serde_json::json!({ "role": role, "ttl_secs": 60 }).to_string(),
        Some(op_tok),
    )?;
    assert_eq!(is, 200, "invite {role} body: {ib}");
    let ij: serde_json::Value = serde_json::from_str(&ib)?;
    let handoff = ij["handoff_path"].as_str().ok_or("missing handoff_path")?;
    let (hs, hb) = call_once(server, "POST", handoff, "", None)?;
    assert_eq!(hs, 200, "handoff status={hs}");
    let needle = "name=\"session_token\" value=\"";
    let start = hb.find(needle).ok_or("missing session_token input")? + needle.len();
    let end = hb[start..]
        .find('"')
        .ok_or("unterminated session_token input")?;
    Ok(hb[start..start + end].to_owned())
}

#[test]
fn identity_endpoints_enforce_auth_defaults_and_kiosk_denial()
-> Result<(), Box<dyn std::error::Error>> {
    let srv = Arc::new(WebServer::bind(WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        egress: EgressTier::AirgapLocal,
        ..WebSecurityConfig::default()
    })?);

    // Unauthenticated access returns 401 on both endpoints.
    let (s, _) = call_once(&srv, "GET", "/api/v1/daemon/identity", "", None)?;
    assert_eq!(s, 401);
    let (s, _) = call_once(&srv, "GET", "/api/v1/daemon/identity/devices", "", None)?;
    assert_eq!(s, 401);

    // Operator receives inactive default when no state_dir is attached.
    let op_tok = mint_operator_token(&srv)?;
    let (s, body) = call_once(&srv, "GET", "/api/v1/daemon/identity", "", Some(&op_tok))?;
    assert_eq!(s, 200, "{body}");
    let val: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(val["active"], false);

    let (s, body) = call_once(
        &srv,
        "GET",
        "/api/v1/daemon/identity/devices",
        "",
        Some(&op_tok),
    )?;
    assert_eq!(s, 200, "{body}");
    let list: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(list["devices"].as_array().map(Vec::len), Some(0));

    // Observer can read status and device list.
    let obs_tok = mint_role_token(&srv, &op_tok, "Observer")?;
    let (s, _) = call_once(
        &srv,
        "GET",
        "/api/v1/daemon/identity/devices",
        "",
        Some(&obs_tok),
    )?;
    assert_eq!(s, 200);

    // KioskViewer can read Vault-0 identity status badge, but cannot list devices/federation/profiles (403).
    let kiosk_tok = mint_role_token(&srv, &op_tok, "KioskViewer")?;
    let (s, _) = call_once(&srv, "GET", "/api/v1/daemon/identity", "", Some(&kiosk_tok))?;
    assert_eq!(s, 200);
    let (s, _) = call_once(
        &srv,
        "GET",
        "/api/v1/daemon/identity/devices",
        "",
        Some(&kiosk_tok),
    )?;
    assert_eq!(s, 403);
    for route in [
        "/api/v1/daemon/identity/federation",
        "/api/v1/daemon/identity/profiles",
    ] {
        let (s, _) = call_once(&srv, "GET", route, "", None)?;
        assert_eq!(s, 401, "missing bearer must return 401 for {route}");
        let (s, body) = call_once(&srv, "GET", route, "", Some(&op_tok))?;
        assert_eq!(s, 200, "operator 200 for {route}: {body}");
        let (s, _) = call_once(&srv, "GET", route, "", Some(&obs_tok))?;
        assert_eq!(s, 200, "observer 200 for {route}");
        let (s, _) = call_once(&srv, "GET", route, "", Some(&kiosk_tok))?;
        assert_eq!(s, 403, "kiosk 403 for {route}");
    }

    // All 5 mutating POST identity endpoints require Operator role (401 unauth, 403 Observer/Kiosk).
    let mutating_routes = [
        (
            "/api/v1/daemon/identity/device/add",
            serde_json::json!({
                "node_id_hex": "11".repeat(32),
                "device_label": "tablet-1",
                "surface_kind": "tablet"
            })
            .to_string(),
        ),
        (
            "/api/v1/daemon/identity/device/revoke",
            serde_json::json!({ "node_id_hex": "11".repeat(32) }).to_string(),
        ),
        (
            "/api/v1/daemon/identity/link-tv",
            serde_json::json!({
                "pairing_code": "PAIR-1234",
                "device_label": "living-tv"
            })
            .to_string(),
        ),
        (
            "/api/v1/daemon/identity/federation/bind",
            serde_json::json!({
                "jwt": "jwt",
                "jwks_json": "{}",
                "expected_issuer": "https://idp.example.com",
                "expected_audience": "sharbh",
                "source_trust_rank": 4
            })
            .to_string(),
        ),
        (
            "/api/v1/daemon/identity/federation/revoke",
            serde_json::json!({ "attestation_id_hex": "22".repeat(32) }).to_string(),
        ),
    ];
    for (route, payload) in &mutating_routes {
        let (s, _) = call_once(&srv, "POST", route, payload, None)?;
        assert_eq!(s, 401, "missing bearer must return 401 for {route}");
        let (s, _) = call_once(&srv, "POST", route, payload, Some(&obs_tok))?;
        assert_eq!(s, 403, "observer must return 403 for {route}");
        let (s, _) = call_once(&srv, "POST", route, payload, Some(&kiosk_tok))?;
        assert_eq!(s, 403, "kiosk must return 403 for {route}");
    }

    // AirgapLocal blocks federation bind even for Operator sessions.
    let (s, body) = call_once(
        &srv,
        "POST",
        "/api/v1/daemon/identity/federation/bind",
        "{}",
        Some(&op_tok),
    )?;
    assert_eq!(s, 403, "AirgapLocal must block federation bind: {body}");

    // All 4 zero-JS HTML form routes enforce session_token (401) and Operator-only RBAC (403).
    let form_routes = [
        (
            "/workspace/daemon/identity/device/add",
            format!(
                "dir=.&node_id_hex={}&device_label=tab&surface_kind=tablet",
                "11".repeat(32)
            ),
        ),
        (
            "/workspace/daemon/identity/device/revoke",
            format!("dir=.&node_id_hex={}", "11".repeat(32)),
        ),
        (
            "/workspace/daemon/identity/link-tv",
            "dir=.&pairing_code=ABCD-1234&device_label=tv-1".to_owned(),
        ),
        (
            "/workspace/daemon/identity/federation/revoke",
            format!("dir=.&attestation_id_hex={}", "22".repeat(32)),
        ),
    ];
    for (route, fields) in &form_routes {
        let (s, _) = call_once(&srv, "POST", route, fields, None)?;
        assert_eq!(s, 401, "missing session_token must return 401 for {route}");
        let bad_body = format!("session_token=invalid-tok&{fields}");
        let (s, _) = call_once(&srv, "POST", route, &bad_body, None)?;
        assert_eq!(s, 401, "invalid session_token must return 401 for {route}");
        let obs_body = format!("session_token={obs_tok}&{fields}");
        let (s, _) = call_once(&srv, "POST", route, &obs_body, None)?;
        assert_eq!(s, 403, "observer form must return 403 for {route}");
        let kiosk_body = format!("session_token={kiosk_tok}&{fields}");
        let (s, _) = call_once(&srv, "POST", route, &kiosk_body, None)?;
        assert_eq!(s, 403, "kiosk form must return 403 for {route}");
    }
    Ok(())
}
