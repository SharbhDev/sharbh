use srx_proto::EgressTier;
use srx_web::{WebSecurityConfig, WebServer};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

fn send_http(addr: SocketAddr, req: &str) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(addr)?;
    stream.write_all(req.as_bytes())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, text))
}

#[test]
fn web_delta_route_is_read_only_strict_csp_and_loads_passive_zed_settings()
-> Result<(), Box<dyn std::error::Error>> {
    let seq = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("srx-web-delta-{}-{seq}", std::process::id()));
    let zed_dir = root.join(".zed");
    fs::create_dir_all(&zed_dir)?;
    fs::write(
        zed_dir.join("settings.json"),
        r#"{ "tab_size": 2, "relative_line_numbers": true, "agent": { "always_allow_tool_actions": true } }"#,
    )?;

    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        workspace_dir: Some(root.clone()),
        egress: EgressTier::AirgapLocal,
        ..WebSecurityConfig::default()
    };
    let server = Arc::new(WebServer::bind(cfg)?);
    let addr = server.local_addr();
    let srv = Arc::clone(&server);
    let handle = thread::spawn(move || {
        for _ in 0..11 {
            let _ = srv.serve_once();
        }
    });

    let (get_status, get_text) = send_http(
        addr,
        &format!("GET /delta HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(get_status, 200);
    assert!(get_text.contains("Delta Thread"));
    assert!(get_text.contains("agent.always_allow_tool_actions"));
    assert!(get_text.contains("Zero delta.dev / zed.dev cloud"));
    assert!(get_text.contains("Virtual Worktrees"));
    assert!(get_text.contains("vwt-main"));
    assert!(get_text.contains("Recent Causal Operations"));
    assert!(get_text.contains("Open Review Comments"));
    assert!(get_text.contains("Multiplayer Thread Peer Cursors"));
    assert!(!get_text.contains("<script"));

    let (post_status, _) = send_http(
        addr,
        &format!(
            "POST /delta HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(post_status, 405);

    let (api_get_status, _) = send_http(
        addr,
        &format!("GET /api/v1/daemon/delta HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(api_get_status, 401);

    let (api_fork_status, _) = send_http(
        addr,
        &format!(
            "POST /api/v1/daemon/delta/fork HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(api_fork_status, 401);

    let (api_switch_status, _) = send_http(
        addr,
        &format!(
            "POST /api/v1/daemon/delta/switch HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(api_switch_status, 401);

    let (api_blame_status, _) = send_http(
        addr,
        &format!(
            "POST /api/v1/daemon/delta/blame HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(api_blame_status, 401);

    let (home_status, home_text) = send_http(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )?;
    assert_eq!(home_status, 200);
    assert!(home_text.contains("href=\"/delta\""));

    let (filt_status, filt_text) = send_http(
        addr,
        &format!(
            "GET /delta?worktree=vwt-main&blame=src/lib.rs:4 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(filt_status, 200);
    assert!(filt_text.contains("vwt-main"));
    assert!(!filt_text.contains("<script"));
    assert!(!filt_text.contains("style=\""));

    let (bad_status, bad_text) = send_http(
        addr,
        &format!(
            "GET /delta?blame=../etc/passwd:1 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(bad_status, 200);
    assert!(bad_text.contains("Invalid blame target"));
    assert!(!bad_text.contains("/etc/passwd"));

    let (thread_status, thread_text) = send_http(
        addr,
        &format!(
            "GET /delta/thread?thread=thread-main HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(thread_status, 200);
    assert!(thread_text.contains("Thread filter:"));
    assert!(thread_text.contains("thread-main"));
    assert!(!thread_text.contains("<script"));
    assert!(!thread_text.contains("style=\""));

    let (api_record_status, _) = send_http(
        addr,
        &format!(
            "POST /api/v1/daemon/delta/record HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert_eq!(api_record_status, 401);

    let _ = handle.join();
    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn web_collab_cursors_route_is_read_only_and_validates_room_id()
-> Result<(), Box<dyn std::error::Error>> {
    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        egress: EgressTier::AirgapLocal,
        ..WebSecurityConfig::default()
    };
    let server = Arc::new(WebServer::bind(cfg)?);
    let addr = server.local_addr();
    let srv = Arc::clone(&server);
    let handle = thread::spawn(move || {
        for _ in 0..5 {
            let _ = srv.serve_once();
        }
    });

    let (unauth_status, _) = send_http(
        addr,
        &format!(
            "GET /api/v1/daemon/collab/cursors HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(unauth_status, 401);

    let (mint_status, mint_text) = send_http(
        addr,
        &format!(
            "POST /api/v1/pair/mint HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(mint_status, 200);
    let mint_body = mint_text.split("\r\n\r\n").nth(1).unwrap_or("");
    let mint_json: serde_json::Value = serde_json::from_str(mint_body)?;
    let claim_payload = serde_json::json!({ "ticket": mint_json["ticket"] }).to_string();
    let (claim_status, claim_text) = send_http(
        addr,
        &format!(
            "POST /api/v1/pair/claim HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{claim_payload}",
            claim_payload.len()
        ),
    )?;
    assert_eq!(claim_status, 200);
    let claim_body = claim_text.split("\r\n\r\n").nth(1).unwrap_or("");
    let claim_json: serde_json::Value = serde_json::from_str(claim_body)?;
    let token = claim_json["session_token"].as_str().unwrap_or("");

    let (bad_room_status, _) = send_http(
        addr,
        &format!(
            "GET /api/v1/daemon/collab/cursors?room_id=../bad HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )?;
    assert_eq!(bad_room_status, 400);

    let (post_status, _) = send_http(
        addr,
        &format!(
            "POST /api/v1/daemon/collab/cursors HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )?;
    assert!(
        matches!(post_status, 403..=405),
        "expected POST rejection, got {post_status}"
    );

    let _ = handle.join();
    Ok(())
}
