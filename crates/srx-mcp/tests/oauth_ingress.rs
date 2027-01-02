//! External Tier 1 tests for OAuth 2.1 HTTP MCP (`RFC 9728`, `RFC 8707`, `PKCE S256`,
//! `OAuthTokenVault`, `srx-proxy` refresh plan, and reverse-RPC gating; `ADR-0046`).

use srx_mcp::{
    InboundOAuthConfig, InboundOAuthTokenSpec, LoopbackHttpServer, MCP_HTTP_PATH,
    McpReverseRpcPolicy, McpServerReverseMethod, OAUTH_PROTECTED_RESOURCE_PATH, RemoteMcpEndpoint,
    build_remote_pkce_authorize_url, gate_inbound_reverse_rpc, prepare_proxy_oauth_refresh,
    prepare_remote_oauth_discovery, resolve_remote_bearer_from_vault,
};
use srx_proto::{EgressTier, TrustRank};
use srx_sandbox::{BoundAccessToken, OAuthTokenVault, PinnedAllowRule, PkceChallenge};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn send_http(addr: SocketAddr, raw: &str) -> Result<String, std::io::Error> {
    let mut stream = TcpStream::connect(addr)?;
    stream.write_all(raw.as_bytes())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn header_value<'a>(resp: &'a str, name: &str) -> Option<&'a str> {
    resp.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

fn body_of(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("")
}

fn sample_remote_endpoint() -> RemoteMcpEndpoint {
    RemoteMcpEndpoint {
        scheme: "https".to_owned(),
        host: "mcp.example.test".to_owned(),
        port: 443,
        path_prefix: "/mcp".to_owned(),
        proxy_listen_addr: "127.0.0.1:0".to_owned(),
        allow_rule: PinnedAllowRule {
            scheme: "https".to_owned(),
            host: "mcp.example.test".to_owned(),
            path_prefix: "/mcp".to_owned(),
            credential_slot: "keychain://mcp/example".to_owned(),
            account_handle_header: None,
            require_cedar_permit: true,
            max_redirects: 0,
        },
    }
}

#[test]
fn inbound_http_serves_rfc9728_checks_origin_audience_and_tool_scope() -> TestResult {
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let op_token = "operator_static_token_1234567890_abcdef";
    let scoped_token = "scoped_oauth_token_0987654321_xyz123";
    let wrong_aud_token = "wrong_audience_token_1111111111_222222";
    let expired_token = "expired_oauth_token_3333333333_444444";

    let raw_server = LoopbackHttpServer::bind("127.0.0.1:0".parse()?, op_token)?;
    let addr = raw_server.local_addr();
    let port = addr.port();
    let resource_uri = format!("http://127.0.0.1:{port}{MCP_HTTP_PATH}");
    let expected_meta_url = format!("http://127.0.0.1:{port}{OAUTH_PROTECTED_RESOURCE_PATH}");

    let mut allowlist = BTreeMap::new();
    allowlist.insert(
        "read:status".to_owned(),
        BTreeSet::from(["srx.status".to_owned()]),
    );
    let cfg = InboundOAuthConfig {
        authorization_servers: vec!["https://auth.example.test".to_owned()],
        scopes_supported: vec!["read:status".to_owned()],
        scope_tool_allowlist: allowlist,
        tokens: vec![
            InboundOAuthTokenSpec::from_plaintext_token(
                scoped_token,
                &resource_uri,
                BTreeSet::from(["read:status".to_owned()]),
                Some(now_secs + 3600),
            )?,
            InboundOAuthTokenSpec::from_plaintext_token(
                wrong_aud_token,
                "https://other.example.test/mcp",
                BTreeSet::from(["read:status".to_owned()]),
                Some(now_secs + 3600),
            )?,
            InboundOAuthTokenSpec::from_plaintext_token(
                expired_token,
                &resource_uri,
                BTreeSet::from(["read:status".to_owned()]),
                Some(now_secs.saturating_sub(1)),
            )?,
        ],
        cap_pubkey: None,
    };
    let server = Arc::new(raw_server.with_oauth_config(cfg)?);
    let srv_bg = Arc::clone(&server);
    let handle = std::thread::spawn(move || {
        srv_bg.serve_requests(8, |_msg| {
            Some(br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#.to_vec())
        })
    });

    // 1. Spoofed Host rejected before metadata discovery (403).
    let spoof = send_http(
        addr,
        &format!("GET {OAUTH_PROTECTED_RESOURCE_PATH} HTTP/1.1\r\nHost: evil.example\r\n\r\n"),
    )?;
    assert!(spoof.starts_with("HTTP/1.1 403 "));

    // 2. Valid RFC 9728 discovery returns 200 JSON matching resource URI.
    let meta_resp = send_http(
        addr,
        &format!("GET {OAUTH_PROTECTED_RESOURCE_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    )?;
    assert!(meta_resp.starts_with("HTTP/1.1 200 "));
    let meta_json: serde_json::Value = serde_json::from_str(body_of(&meta_resp))?;
    assert_eq!(meta_json["resource"], resource_uri);

    // 3. Missing bearer returns 401 with resource_metadata challenge.
    let unauth = send_http(
        addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )?;
    assert!(unauth.starts_with("HTTP/1.1 401 "));
    assert_eq!(
        header_value(&unauth, "www-authenticate"),
        Some(
            format!(r#"Bearer error="invalid_token", resource_metadata="{expected_meta_url}""#)
                .as_str()
        )
    );

    // 4. Wrong RFC 8707 audience returns 401.
    let wrong_aud = send_http(
        addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {wrong_aud_token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )?;
    assert!(wrong_aud.starts_with("HTTP/1.1 401 "));

    // 5. Expired token returns 401.
    let expired = send_http(
        addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {expired_token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )?;
    assert!(expired.starts_with("HTTP/1.1 401 "));

    // 6. Initialize session with scoped OAuth token.
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let init = send_http(
        addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {scoped_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{init_body}",
            init_body.len()
        ),
    )?;
    assert!(init.starts_with("HTTP/1.1 200 "));
    let session_id = header_value(&init, "mcp-session-id")
        .ok_or("missing mcp-session-id")?
        .to_owned();

    // 7. In-scope tool succeeds.
    let ok_call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.status","arguments":{}}}"#;
    let ok_resp = send_http(
        addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {scoped_token}\r\nMcp-Session-Id: {session_id}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ok_call}",
            ok_call.len()
        ),
    )?;
    assert!(ok_resp.starts_with("HTTP/1.1 200 "));
    let ok_json: serde_json::Value = serde_json::from_str(body_of(&ok_resp))?;
    assert_eq!(ok_json["result"]["ok"], true);

    // 8. Out-of-scope tool is denied with HTTP 403 insufficient_scope and JSON-RPC -32001.
    let bad_call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"srx.exec","arguments":{}}}"#;
    let bad_resp = send_http(
        addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {scoped_token}\r\nMcp-Session-Id: {session_id}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad_call}",
            bad_call.len()
        ),
    )?;
    assert!(bad_resp.starts_with("HTTP/1.1 403 "));
    assert_eq!(
        header_value(&bad_resp, "www-authenticate"),
        Some(
            format!(
                r#"Bearer error="insufficient_scope", resource_metadata="{expected_meta_url}""#
            )
            .as_str()
        )
    );
    let bad_json: serde_json::Value = serde_json::from_str(body_of(&bad_resp))?;
    assert_eq!(bad_json["error"]["code"], -32001);

    handle.join().map_err(|_| "server thread panicked")??;
    Ok(())
}

#[test]
fn outbound_oauth_custody_and_reverse_rpc_gate_fail_closed() -> TestResult {
    let ep = sample_remote_endpoint();
    let meta_raw = br#"{"resource":"https://mcp.example.test/mcp","authorization_servers":["https://auth.example.test"],"scopes_supported":["read"]}"#;

    // AirgapLocal blocks remote RFC 9728 discovery.
    assert!(
        prepare_remote_oauth_discovery(
            meta_raw,
            &ep,
            &["https://auth.example.test".to_owned()],
            EgressTier::AirgapLocal,
        )
        .is_err()
    );
    // Untrusted issuer rejected.
    assert!(
        prepare_remote_oauth_discovery(
            meta_raw,
            &ep,
            &["https://other.example.test".to_owned()],
            EgressTier::InternetRelay,
        )
        .is_err()
    );
    // Allowlisted issuer succeeds.
    let meta = prepare_remote_oauth_discovery(
        meta_raw,
        &ep,
        &["https://auth.example.test".to_owned()],
        EgressTier::InternetRelay,
    )?;
    assert_eq!(
        meta.authorization_servers,
        vec!["https://auth.example.test"]
    );

    // PKCE S256 authorize URL binds RFC 8707 resource.
    let pkce = PkceChallenge::generate()?;
    let auth_url = build_remote_pkce_authorize_url(
        "https://auth.example.test/authorize",
        "srx-client",
        "http://127.0.0.1:4123/cb",
        &ep,
        "read",
        &pkce,
    )?;
    assert!(auth_url.contains("code_challenge_method=S256"));
    assert!(auth_url.contains("resource=https%3A%2F%2Fmcp.example.test"));

    // OAuthTokenVault resolves strictly on exact (origin, issuer, scope) and non-expiry.
    let mut vault = OAuthTokenVault::new();
    vault.store_token(BoundAccessToken::new(
        "tok_abc_12345",
        "https://mcp.example.test",
        "https://auth.example.test",
        "read",
        2_000,
    )?)?;
    assert_eq!(
        resolve_remote_bearer_from_vault(&vault, &ep, "https://auth.example.test", "read", 1_500)?,
        "tok_abc_12345"
    );
    assert!(
        resolve_remote_bearer_from_vault(&vault, &ep, "https://auth.example.test", "write", 1_500)
            .is_err()
    );
    assert!(
        resolve_remote_bearer_from_vault(&vault, &ep, "https://auth.example.test", "read", 2_000)
            .is_err()
    );

    // Refresh plan blocks AirgapLocal and non-keychain refs.
    assert!(
        prepare_proxy_oauth_refresh("keychain://mcp/refresh", EgressTier::AirgapLocal).is_err()
    );
    assert!(prepare_proxy_oauth_refresh("env://SECRET", EgressTier::InternetRelay).is_err());
    let plan = prepare_proxy_oauth_refresh("keychain://mcp/refresh", EgressTier::InternetRelay)?;
    assert!(!plan.allow_lan_rfc1918);

    // Reverse-RPC gate denies disallowed methods and tags/scrubs allowed payloads.
    let sampling_frame = br#"{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"prompt":"leak sk-proj-1234567890abcdefghijklmnop"}}"#;
    assert!(gate_inbound_reverse_rpc(sampling_frame, &McpReverseRpcPolicy::default()).is_err());
    let allowed = gate_inbound_reverse_rpc(
        sampling_frame,
        &McpReverseRpcPolicy {
            allow_roots_list: false,
            allow_elicitation: false,
            allow_sampling: true,
            human_approved: true,
            ..McpReverseRpcPolicy::default()
        },
    )?;
    assert_eq!(
        allowed.method,
        McpServerReverseMethod::SamplingCreateMessage
    );
    assert_eq!(allowed.trust_rank, TrustRank::UntrustedExternal);
    assert!(
        !allowed
            .params
            .to_string()
            .contains("sk-proj-1234567890abcdefghijklmnop")
    );

    let unknown = br#"{"jsonrpc":"2.0","id":1,"method":"host/exec","params":{}}"#;
    assert!(gate_inbound_reverse_rpc(unknown, &McpReverseRpcPolicy::default()).is_err());
    Ok(())
}

#[test]
fn oauth_config_rejects_malformed_issuers_zero_or_duplicate_tokens_and_batch_bypass() -> TestResult
{
    let static_token = "a".repeat(40);
    let scoped_token = "s".repeat(40);
    let bad_issuers = [
        "https://trusted.example@evil.example",
        "https://trusted.example\\@evil.example",
        "https://",
        "http://127.0.0.1:0",
        "http://127.0.0.1:abc",
        "https://auth.example/\x1b[31m\u{202E}bad",
        "http://evil.example",
    ];
    for issuer in bad_issuers {
        let srv = LoopbackHttpServer::bind("127.0.0.1:0".parse()?, &static_token)?;
        let cfg = InboundOAuthConfig {
            authorization_servers: vec![issuer.to_owned()],
            scopes_supported: vec!["read".to_owned()],
            scope_tool_allowlist: BTreeMap::new(),
            tokens: Vec::new(),
            cap_pubkey: None,
        };
        let err = match srv.with_oauth_config(cfg) {
            Err(e) => e.to_string(),
            Ok(_) => return Err(format!("expected issuer '{issuer}' to be rejected").into()),
        };
        assert!(!err.contains('\x1b'), "raw ESC leaked in error: {err}");
        assert!(!err.contains('\u{202E}'), "raw BiDi leaked in error: {err}");
    }

    // Reject all-zero token digest.
    let srv_zero = LoopbackHttpServer::bind("127.0.0.1:0".parse()?, &static_token)?;
    let port_zero = srv_zero.local_addr().port();
    let cfg_zero = InboundOAuthConfig {
        authorization_servers: vec!["https://auth.example.test".to_owned()],
        scopes_supported: vec!["read".to_owned()],
        scope_tool_allowlist: BTreeMap::new(),
        tokens: vec![InboundOAuthTokenSpec {
            token_sha256: [0u8; 32],
            audience: format!("http://127.0.0.1:{port_zero}{MCP_HTTP_PATH}"),
            scopes: BTreeSet::from(["read".to_owned()]),
            expires_at_secs: None,
        }],
        cap_pubkey: None,
    };
    assert!(srv_zero.with_oauth_config(cfg_zero).is_err());

    // Reject duplicate token digests.
    let srv_dup = LoopbackHttpServer::bind("127.0.0.1:0".parse()?, &static_token)?;
    let port_dup = srv_dup.local_addr().port();
    let aud_dup = format!("http://127.0.0.1:{port_dup}{MCP_HTTP_PATH}");
    let spec_a = InboundOAuthTokenSpec::from_plaintext_token(
        &scoped_token,
        aud_dup.clone(),
        BTreeSet::from(["read".to_owned()]),
        None,
    )?;
    let spec_b = InboundOAuthTokenSpec::from_plaintext_token(
        &scoped_token,
        aud_dup,
        BTreeSet::from(["read".to_owned()]),
        None,
    )?;
    let cfg_dup = InboundOAuthConfig {
        authorization_servers: vec!["https://auth.example.test".to_owned()],
        scopes_supported: vec!["read".to_owned()],
        scope_tool_allowlist: BTreeMap::new(),
        tokens: vec![spec_a, spec_b],
        cap_pubkey: None,
    };
    assert!(srv_dup.with_oauth_config(cfg_dup).is_err());

    // JSON-RPC batch array must be rejected with 400 (prevents scope_tool_allowlist bypass).
    let raw_srv = LoopbackHttpServer::bind("127.0.0.1:0".parse()?, &static_token)?;
    let addr = raw_srv.local_addr();
    let port = addr.port();
    let aud = format!("http://127.0.0.1:{port}{MCP_HTTP_PATH}");
    let mut allow = BTreeMap::new();
    allow.insert("read".to_owned(), BTreeSet::from(["srx.status".to_owned()]));
    let cfg = InboundOAuthConfig {
        authorization_servers: vec!["https://auth.example.test".to_owned()],
        scopes_supported: vec!["read".to_owned()],
        scope_tool_allowlist: allow,
        tokens: vec![InboundOAuthTokenSpec::from_plaintext_token(
            &scoped_token,
            aud,
            BTreeSet::from(["read".to_owned()]),
            None,
        )?],
        cap_pubkey: None,
    };
    let srv = Arc::new(raw_srv.with_oauth_config(cfg)?);
    let srv_bg = Arc::clone(&srv);
    let handle = std::thread::spawn(move || {
        srv_bg.serve_requests(2, |_msg| {
            Some(br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#.to_vec())
        })
    });
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let init = send_http(
        addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {scoped_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{init_body}",
            init_body.len()
        ),
    )?;
    let session_id = header_value(&init, "mcp-session-id")
        .ok_or("missing mcp-session-id")?
        .to_owned();
    let batch_body = r#"[{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"srx.exec","arguments":{}}}]"#;
    let batch_resp = send_http(
        addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {scoped_token}\r\nMcp-Session-Id: {session_id}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{batch_body}",
            batch_body.len()
        ),
    )?;
    assert!(
        batch_resp.starts_with("HTTP/1.1 400 "),
        "expected 400 for batch array, got: {batch_resp}"
    );
    handle.join().map_err(|_| "server thread panicked")??;
    Ok(())
}

#[test]
fn reverse_rpc_gate_validates_jsonrpc_params_and_sanitizes_method_errors() {
    let policy = McpReverseRpcPolicy {
        allow_roots_list: true,
        allow_elicitation: true,
        allow_sampling: true,
        human_approved: true,
        ..McpReverseRpcPolicy::default()
    };
    assert!(gate_inbound_reverse_rpc(br#"{"method":"roots/list","params":{}}"#, &policy).is_err());
    assert!(
        gate_inbound_reverse_rpc(
            br#"{"jsonrpc":"1.0","method":"roots/list","params":{}}"#,
            &policy
        )
        .is_err()
    );
    assert!(
        gate_inbound_reverse_rpc(
            br#"{"jsonrpc":"2.0","method":"roots/list","params":"scalar"}"#,
            &policy
        )
        .is_err()
    );
    let ctrl_err = match gate_inbound_reverse_rpc(
        br#"{"jsonrpc":"2.0","method":"bad\u001b\u202e","params":{}}"#,
        &policy,
    ) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected control/bidi method to fail"),
    };
    assert!(!ctrl_err.contains('\x1b'));
    assert!(!ctrl_err.contains('\u{202E}'));
}

fn sign_mcp_cap_token(
    sk: &ed25519_dalek::SigningKey,
    audience: &str,
    scopes: &[&str],
    expires_ns: i64,
    jti: [u8; 16],
) -> String {
    use ed25519_dalek::Signer;
    let mut payload = Vec::new();
    payload.extend_from_slice(srx_mcp::MCP_CAP_TOKEN_DOMAIN);
    payload.extend_from_slice(&(audience.len() as u16).to_le_bytes());
    payload.extend_from_slice(audience.as_bytes());
    payload.extend_from_slice(&(scopes.len() as u16).to_le_bytes());
    for scope in scopes {
        payload.extend_from_slice(&(scope.len() as u16).to_le_bytes());
        payload.extend_from_slice(scope.as_bytes());
    }
    payload.extend_from_slice(&expires_ns.to_le_bytes());
    payload.extend_from_slice(&jti);
    let sig = sk.sign(&payload);
    payload.extend_from_slice(&sig.to_bytes());
    srx_sandbox::oauth::encode_base64url_no_pad(&payload)
}

#[test]
fn offline_mcp_cap_token_accepts_valid_and_rejects_wrong_aud_expired_or_tampered() -> TestResult {
    use ed25519_dalek::SigningKey;
    let static_token = "a".repeat(40);
    let sk = SigningKey::from_bytes(&[0x33; 32]);
    let pk = sk.verifying_key().to_bytes();

    let raw_srv = LoopbackHttpServer::bind("127.0.0.1:0".parse()?, &static_token)?;
    let addr = raw_srv.local_addr();
    let port = addr.port();
    let aud = format!("http://127.0.0.1:{port}{MCP_HTTP_PATH}");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let valid_exp_ns = (now_secs + 300) * 1_000_000_000;
    let expired_ns = (now_secs - 60) * 1_000_000_000;

    let valid_tok = sign_mcp_cap_token(&sk, &aud, &["read"], valid_exp_ns, [0xAA; 16]);
    let wrong_aud_tok = sign_mcp_cap_token(
        &sk,
        "http://127.0.0.1:9999/mcp",
        &["read"],
        valid_exp_ns,
        [0xBB; 16],
    );
    let expired_tok = sign_mcp_cap_token(&sk, &aud, &["read"], expired_ns, [0xCC; 16]);
    let mut tampered_tok = valid_tok.clone();
    tampered_tok.pop();
    tampered_tok.push(if valid_tok.ends_with('A') { 'B' } else { 'A' });

    // Unit-level verification checks.
    let parsed = srx_mcp::verify_offline_mcp_cap_token(&valid_tok, &pk, now_secs * 1_000_000_000)?;
    assert_eq!(parsed.audience, aud);
    assert!(parsed.scopes.contains("read"));
    assert!(
        srx_mcp::verify_offline_mcp_cap_token(&expired_tok, &pk, now_secs * 1_000_000_000).is_err()
    );
    assert!(
        srx_mcp::verify_offline_mcp_cap_token(&tampered_tok, &pk, now_secs * 1_000_000_000)
            .is_err()
    );

    let mut allow = BTreeMap::new();
    allow.insert("read".to_owned(), BTreeSet::from(["srx.status".to_owned()]));
    let cfg = InboundOAuthConfig {
        authorization_servers: vec!["https://auth.example.test".to_owned()],
        scopes_supported: vec!["read".to_owned()],
        scope_tool_allowlist: allow,
        tokens: Vec::new(),
        cap_pubkey: Some(pk),
    };
    let srv = Arc::new(raw_srv.with_oauth_config(cfg)?);
    let srv_bg = Arc::clone(&srv);
    let handle = std::thread::spawn(move || {
        srv_bg.serve_requests(4, |_msg| {
            Some(br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#.to_vec())
        })
    });

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let ok_resp = send_http(
        addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {valid_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )?;
    assert!(
        ok_resp.starts_with("HTTP/1.1 200"),
        "expected 200, got: {ok_resp}"
    );

    for bad in [&wrong_aud_tok, &expired_tok, &tampered_tok] {
        let resp = send_http(
            addr,
            &format!(
                "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {bad}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )?;
        assert!(
            resp.starts_with("HTTP/1.1 401"),
            "expected 401, got: {resp}"
        );
    }
    handle.join().map_err(|_| "server thread panicked")??;
    Ok(())
}

#[test]
fn prepare_proxy_oauth_refresh_for_endpoint_binds_origin_and_blocks_airgap() -> TestResult {
    let ep = RemoteMcpEndpoint {
        scheme: "https".to_owned(),
        host: "MCP.Example.Test".to_owned(),
        port: 443,
        path_prefix: "/v1/mcp".to_owned(),
        proxy_listen_addr: "127.0.0.1:9".to_owned(),
        allow_rule: PinnedAllowRule {
            scheme: "https".to_owned(),
            host: "mcp.example.test".to_owned(),
            path_prefix: "/v1/mcp".to_owned(),
            credential_slot: "keychain://srx/oauth".to_owned(),
            account_handle_header: None,
            require_cedar_permit: true,
            max_redirects: 0,
        },
    };
    let plan = srx_mcp::prepare_proxy_oauth_refresh_for_endpoint(
        "keychain://srx/oauth",
        &ep,
        EgressTier::InternetRelay,
        None,
    )?;
    assert_eq!(plan.refresh_ref, "keychain://srx/oauth");
    assert_eq!(
        plan.resource_uri.as_deref(),
        Some("https://mcp.example.test")
    );
    assert!(!plan.allow_lan_rfc1918);
    assert!(
        srx_mcp::prepare_proxy_oauth_refresh_for_endpoint(
            "keychain://srx/oauth",
            &ep,
            EgressTier::AirgapLocal,
            None,
        )
        .is_err()
    );
    assert!(
        srx_mcp::prepare_proxy_oauth_refresh_for_endpoint(
            "env://OAUTH_TOKEN",
            &ep,
            EgressTier::InternetRelay,
            None,
        )
        .is_err()
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn invoke_proxy_oauth_refresh_maps_exits_passes_stdin_and_scrubs_env() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-mcp-refresh-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let script = dir.join("fake-proxy");
    let capture = dir.join("stdin.json");
    let body = format!(
        "#!/bin/sh\nif [ \"$1\" != \"--oauth-refresh-stdin\" ]; then exit 99; fi\nif [ -n \"$SRX_TEST_SECRET\" ]; then exit 98; fi\ncat > \"{}\"\nexit \"$FAKE_EXIT\"\n",
        capture.display()
    );
    std::fs::write(&script, body)?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;

    let ep = RemoteMcpEndpoint {
        scheme: "https".to_owned(),
        host: "mcp.example.test".to_owned(),
        port: 443,
        path_prefix: "/mcp".to_owned(),
        proxy_listen_addr: "127.0.0.1:9".to_owned(),
        allow_rule: PinnedAllowRule {
            scheme: "https".to_owned(),
            host: "mcp.example.test".to_owned(),
            path_prefix: "/mcp".to_owned(),
            credential_slot: "keychain://srx/oauth".to_owned(),
            account_handle_header: None,
            require_cedar_permit: true,
            max_redirects: 0,
        },
    };
    let plan = srx_mcp::prepare_proxy_oauth_refresh_for_endpoint(
        "keychain://srx/oauth",
        &ep,
        EgressTier::InternetRelay,
        None,
    )?;

    // Build small wrapper scripts per exit code since env_clear() strips FAKE_EXIT.
    for (code, label) in [(0, "ok"), (75, "lock"), (2, "reauth"), (1, "fail")] {
        let wrapper = dir.join(format!("fake-proxy-{label}"));
        let content = format!(
            "#!/bin/sh\nif [ \"$1\" != \"--oauth-refresh-stdin\" ]; then exit 99; fi\nif [ -n \"$SRX_TEST_SECRET\" ]; then exit 98; fi\ncat > \"{}\"\nexit {code}\n",
            capture.display()
        );
        std::fs::write(&wrapper, content)?;
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700))?;
        let res = srx_mcp::invoke_proxy_oauth_refresh(&wrapper, &plan);
        match code {
            0 => assert_eq!(res?, srx_mcp::ProxyOAuthRefreshOutcome::Refreshed),
            75 => assert_eq!(res?, srx_mcp::ProxyOAuthRefreshOutcome::LockTimeout),
            2 => assert_eq!(res?, srx_mcp::ProxyOAuthRefreshOutcome::ReauthRequired),
            _ => assert!(res.is_err(), "expected error on exit {code}"),
        }
        let captured: serde_json::Value = serde_json::from_slice(&std::fs::read(&capture)?)?;
        assert_eq!(captured["refresh_ref"], "keychain://srx/oauth");
        assert_eq!(captured["resource_uri"], "https://mcp.example.test");
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn loopback_http_sse_is_disabled_by_default_and_fails_closed_when_enabled() -> TestResult {
    use srx_mcp::{InboundSseConfig, MAX_SSE_EVENT_BYTES, MAX_SSE_QUEUE_PER_SESSION};
    use std::time::Duration;

    let token = "sse_operator_token_0123456789_abcdefgh";

    // 1. Default server without with_sse_config rejects GET /mcp with 405.
    let disabled = LoopbackHttpServer::bind("127.0.0.1:0".parse()?, token)?;
    let disabled_addr = disabled.local_addr();
    let disabled_port = disabled_addr.port();
    let disabled_arc = Arc::new(disabled);
    let disabled_srv = Arc::clone(&disabled_arc);
    let disabled_thread = std::thread::spawn(move || disabled_srv.serve_requests(1, |_| None));
    let resp_405 = send_http(
        disabled_addr,
        &format!(
            "GET {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{disabled_port}\r\nAuthorization: Bearer {token}\r\nAccept: text/event-stream\r\n\r\n"
        ),
    )?;
    assert!(resp_405.starts_with("HTTP/1.1 405 "), "{resp_405}");
    disabled_thread.join().map_err(|_| "server panicked")??;

    // 2. SSE-enabled server with fail-closed default McpReverseRpcPolicy.
    let strict_srv = Arc::new(
        LoopbackHttpServer::bind("127.0.0.1:0".parse()?, token)?.with_sse_config(
            InboundSseConfig {
                reverse_rpc_policy: McpReverseRpcPolicy::default(),
                max_connections: 1,
                max_events_per_stream: 4,
                idle_timeout: Duration::from_millis(200),
            },
        )?,
    );
    let addr = strict_srv.local_addr();
    let port = addr.port();
    let srv_task = Arc::clone(&strict_srv);
    let handle = std::thread::spawn(move || {
        srv_task.serve_requests(6, |_msg| {
            Some(br#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}"#.to_vec())
        })
    });

    // Host spoof -> 403.
    let spoof = send_http(
        addr,
        &format!(
            "GET {MCP_HTTP_PATH} HTTP/1.1\r\nHost: evil.example:{port}\r\nAuthorization: Bearer {token}\r\nAccept: text/event-stream\r\n\r\n"
        ),
    )?;
    assert!(spoof.starts_with("HTTP/1.1 403 "));

    // Missing auth -> 401.
    let unauth = send_http(
        addr,
        &format!(
            "GET {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\n\r\n"
        ),
    )?;
    assert!(unauth.starts_with("HTTP/1.1 401 "));

    // Wrong Accept -> 406.
    let bad_accept = send_http(
        addr,
        &format!(
            "GET {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\n\r\n"
        ),
    )?;
    assert!(bad_accept.starts_with("HTTP/1.1 406 "));

    // Missing session -> 400.
    let no_sess = send_http(
        addr,
        &format!(
            "GET {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nAccept: text/event-stream\r\n\r\n"
        ),
    )?;
    assert!(no_sess.starts_with("HTTP/1.1 400 "));

    // Unknown session -> 404.
    let unknown_sess = send_http(
        addr,
        &format!(
            "GET {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nAccept: text/event-stream\r\nMcp-Session-Id: deadbeef\r\n\r\n"
        ),
    )?;
    assert!(unknown_sess.starts_with("HTTP/1.1 404 "));

    // Initialize a valid session and verify fail-closed enqueue rejections.
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let init = send_http(
        addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{init_body}",
            init_body.len()
        ),
    )?;
    assert!(init.starts_with("HTTP/1.1 200 "));
    let session_id = header_value(&init, "mcp-session-id")
        .ok_or("missing session id")?
        .to_owned();

    for denied_frame in [
        r#"{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"elicitation/create","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"roots/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"resources/subscribe","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"host/exec","params":{}}"#,
    ] {
        assert!(
            strict_srv
                .enqueue_sse_reverse_rpc(&session_id, denied_frame.as_bytes())
                .is_err(),
            "expected deny for {denied_frame}"
        );
    }
    let oversized = vec![b'a'; MAX_SSE_EVENT_BYTES + 1];
    assert!(
        strict_srv
            .enqueue_sse_reverse_rpc(&session_id, &oversized)
            .is_err()
    );
    handle.join().map_err(|_| "strict server panicked")??;

    // 3. Permitted policy streams bounded SSE, enforces max_connections=1 (503), and closes on DELETE.
    let open_srv = Arc::new(
        LoopbackHttpServer::bind("127.0.0.1:0".parse()?, token)?.with_sse_config(
            InboundSseConfig {
                reverse_rpc_policy: McpReverseRpcPolicy {
                    allow_sampling: true,
                    human_approved: true,
                    ..McpReverseRpcPolicy::default()
                },
                max_connections: 1,
                max_events_per_stream: 4,
                idle_timeout: Duration::from_millis(500),
            },
        )?,
    );
    let open_addr = open_srv.local_addr();
    let open_port = open_addr.port();
    let open_task = Arc::clone(&open_srv);
    let open_handle = std::thread::spawn(move || {
        open_task.serve_requests(5, |_msg| {
            Some(br#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}"#.to_vec())
        })
    });

    let init2 = send_http(
        open_addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{open_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{init_body}",
            init_body.len()
        ),
    )?;
    let sid2 = header_value(&init2, "mcp-session-id")
        .ok_or("missing sid2")?
        .to_owned();

    // Queue overflow beyond MAX_SSE_QUEUE_PER_SESSION fails closed.
    let sample_frame =
        br#"{"jsonrpc":"2.0","id":10,"method":"sampling/createMessage","params":{"ok":true}}"#;
    for i in 0..MAX_SSE_QUEUE_PER_SESSION {
        let id = open_srv.enqueue_sse_reverse_rpc(&sid2, sample_frame)?;
        assert_eq!(id, (i + 1) as u64);
    }
    assert!(
        open_srv
            .enqueue_sse_reverse_rpc(&sid2, sample_frame)
            .is_err()
    );

    // Reset queue by using a fresh session for live stream + 503 overflow + DELETE close.
    open_srv.close_sse_session(&sid2);
    let init3 = send_http(
        open_addr,
        &format!(
            "POST {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{open_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{init_body}",
            init_body.len()
        ),
    )?;
    let sid3 = header_value(&init3, "mcp-session-id")
        .ok_or("missing sid3")?
        .to_owned();
    let event_id = open_srv.enqueue_sse_reverse_rpc(&sid3, sample_frame)?;
    let sse_req = format!(
        "GET {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{open_port}\r\nAuthorization: Bearer {token}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid3}\r\n\r\n"
    );
    let mut s1 = TcpStream::connect(open_addr)?;
    s1.write_all(sse_req.as_bytes())?;
    let mut head_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") {
        if s1.read(&mut byte)? == 0 {
            break;
        }
        head_buf.push(byte[0]);
    }
    let first_chunk = String::from_utf8_lossy(&head_buf).into_owned();
    assert!(first_chunk.starts_with("HTTP/1.1 200 "), "{first_chunk}");
    assert!(
        first_chunk
            .to_ascii_lowercase()
            .contains("content-type: text/event-stream"),
        "{first_chunk}"
    );
    let mut evt_buf = Vec::new();
    while !evt_buf.ends_with(b"\n\n") {
        if s1.read(&mut byte)? == 0 {
            break;
        }
        evt_buf.push(byte[0]);
    }
    let event_text = String::from_utf8_lossy(&evt_buf).into_owned();
    assert!(
        event_text.contains(&format!("id: {event_id}\n")),
        "{event_text}"
    );
    assert!(event_text.contains("event: message\n"), "{event_text}");
    assert!(
        event_text.contains("sampling/createMessage"),
        "{event_text}"
    );

    // Concurrent second SSE stream hits max_connections=1 -> 503.
    let overflow = send_http(open_addr, &sse_req)?;
    assert!(overflow.starts_with("HTTP/1.1 503 "), "{overflow}");

    // DELETE closes session and terminates the waiting SSE stream cleanly.
    let del = send_http(
        open_addr,
        &format!(
            "DELETE {MCP_HTTP_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{open_port}\r\nAuthorization: Bearer {token}\r\nMcp-Session-Id: {sid3}\r\n\r\n"
        ),
    )?;
    assert!(del.starts_with("HTTP/1.1 200 "), "{del}");
    let mut tail = Vec::new();
    s1.read_to_end(&mut tail)?;
    open_handle.join().map_err(|_| "open server panicked")??;
    Ok(())
}
