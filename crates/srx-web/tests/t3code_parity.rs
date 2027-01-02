//! RBAC and fail-closed HTTP tests for Checkpoint `0J` T3 Code parity HTML form routes.

use serde_json::Value;
use srx_proto::EgressTier;
use srx_web::{WebSecurityConfig, WebServer};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;

fn send_http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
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
    let status = head
        .lines()
        .next()
        .unwrap_or("HTTP/1.1 0")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_owned())
}

fn spawn_one_shot(server: Arc<WebServer>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let _ = server.serve_once();
    })
}

fn extract_hidden_token(html: &str) -> String {
    let marker = "name=\"session_token\" value=\"";
    let start = html
        .find(marker)
        .map(|i| i + marker.len())
        .unwrap_or_else(|| panic!("missing session_token input"));
    let end = html[start..].find('"').map(|i| start + i).unwrap_or(start);
    html[start..end].to_owned()
}

fn url_encode_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[test]
fn t3code_html_form_routes_enforce_auth_and_operator_rbac() {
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
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind failed: {e}")));
    let addr = server.local_addr();

    let routes = [
        "/workspace/daemon/thread/queue",
        "/workspace/daemon/thread/handoff",
        "/workspace/daemon/thread/checkpoint",
        "/workspace/daemon/thread/revert",
        "/workspace/daemon/thread/settle",
        "/workspace/daemon/thread/unsettle",
        "/workspace/daemon/thread/archive",
        "/workspace/daemon/worktree/commit",
        "/workspace/daemon/worktree/push",
        "/workspace/daemon/worktree/pr-draft",
    ];

    // Missing session_token -> 401 SRX-WEB-E03.
    for route in routes {
        let h = spawn_one_shot(Arc::clone(&server));
        let (status, body) = send_http(
            addr,
            "POST",
            route,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            "thread_id=thr-1",
        );
        let _ = h.join();
        assert_eq!(status, 401, "expected 401 for missing token on {route}");
        assert!(
            body.contains("SRX-WEB-E03"),
            "expected SRX-WEB-E03 on {route}"
        );
    }

    // Mint an Operator session, invite an Observer session, and claim it.
    let h = spawn_one_shot(Arc::clone(&server));
    let (_, op_html) = send_http(addr, "POST", "/pair/local", &[], "");
    let _ = h.join();
    let op_tok = extract_hidden_token(&op_html);
    let op_bearer = format!("Bearer {op_tok}");

    let h = spawn_one_shot(Arc::clone(&server));
    let (inv_status, inv_body) = send_http(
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
    assert_eq!(inv_status, 200);
    let iv: Value = serde_json::from_str(&inv_body).unwrap_or_else(|e| panic!("{e}"));
    let handoff = iv["handoff_path"].as_str().unwrap_or("").to_owned();

    let h = spawn_one_shot(Arc::clone(&server));
    let (_, obs_html) = send_http(addr, "POST", &handoff, &[], "");
    let _ = h.join();
    let obs_tok = extract_hidden_token(&obs_html);
    let obs_form = format!(
        "session_token={}&thread_id=thr-1&worktree_id=wt-1&checkpoint_id=cp-1&prompt=hi&message=msg",
        url_encode_simple(&obs_tok)
    );

    // Observer session -> 403 SRX-WEB-E05 on every mutating T3 HTML POST route.
    for route in routes {
        let h = spawn_one_shot(Arc::clone(&server));
        let (status, body) = send_http(
            addr,
            "POST",
            route,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &obs_form,
        );
        let _ = h.join();
        assert_eq!(status, 403, "expected 403 for Observer on {route}");
        assert!(
            body.contains("SRX-WEB-E05"),
            "expected SRX-WEB-E05 on {route}"
        );
    }
}

#[cfg(unix)]
#[test]
fn t3code_web_operator_html_forms_round_trip_live_srxd() {
    use std::path::PathBuf;
    use std::process::{Child, Command};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
    let srxd_bin = exe
        .ancestors()
        .map(|p| p.join("srxd"))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("missing sibling srxd binary (build srxd first)"));

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root: PathBuf = std::env::temp_dir().join(format!("srx-web-t3-live-{nanos}"));
    let state_dir = root.join("state");
    let work_dir = root.join("work");
    let _ = std::fs::create_dir_all(&state_dir);
    let _ = std::fs::create_dir_all(&work_dir);
    let _ = std::fs::write(work_dir.join("README.md"), "# live test\n");
    for args in [
        &["init", "-q"][..],
        &["config", "user.name", "Sharbh Test"][..],
        &["config", "user.email", "test@sharbh.dev"][..],
        &["config", "commit.gpgsign", "false"][..],
        &["add", "README.md"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let status = Command::new("git")
            .current_dir(&work_dir)
            .args(args)
            .status()
            .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
        assert!(status.success(), "git {args:?} failed");
    }

    let _srxd = ChildGuard(
        Command::new(&srxd_bin)
            .args([
                "--state-dir",
                &state_dir.to_string_lossy(),
                "--workspace",
                &work_dir.to_string_lossy(),
            ])
            .spawn()
            .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
    );
    let sock_path = state_dir.join("client.sock");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sock_path.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(sock_path.exists(), "srxd client.sock did not appear");

    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        root_dir: None,
        workspace_dir: Some(work_dir.clone()),
        state_dir: Some(state_dir.clone()),
        relay_urls: Vec::new(),
        egress: EgressTier::AirgapLocal,
        allow_remote: false,
        surface_config_path: None,
    };
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind: {e}")));
    let addr = server.local_addr();

    let h = spawn_one_shot(Arc::clone(&server));
    let (pair_status, op_html) = send_http(addr, "POST", "/pair/local", &[], "");
    let _ = h.join();
    assert_eq!(pair_status, 200);
    let op_tok = extract_hidden_token(&op_html);
    let tok_enc = url_encode_simple(&op_tok);

    // 1. Create thread via HTML POST form.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, body) = send_http(
        addr,
        "POST",
        "/workspace/daemon/thread/create",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("session_token={tok_enc}&title=Live+T3+Thread&provider=claude&model=default"),
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(body.contains("alert-ok"), "create failed: {body}");
    assert!(body.contains("Live T3 Thread"));
    assert!(!body.to_ascii_lowercase().contains("<script"));
    assert!(!body.contains("style=\""));

    let marker = "name=\"thread_id\" value=\"";
    let t_start = body
        .find(marker)
        .map(|i| i + marker.len())
        .unwrap_or_else(|| panic!("missing thread_id input"));
    let t_end = body[t_start..]
        .find('"')
        .map(|i| t_start + i)
        .unwrap_or(t_start);
    let tid = url_encode_simple(&body[t_start..t_end]);

    // 2. Swap provider/model.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, body) = send_http(
        addr,
        "POST",
        "/workspace/daemon/thread/model",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("session_token={tok_enc}&thread_id={tid}&provider=codex&model=o4-mini"),
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(body.contains("codex/o4-mini"));

    // 3. Steer prompt.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, body) = send_http(
        addr,
        "POST",
        "/workspace/daemon/thread/queue",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("session_token={tok_enc}&thread_id={tid}&mode=steer&prompt=Keep+APIs"),
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(body.contains("Queued steer prompt"));

    // 4. Save checkpoint.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, body) = send_http(
        addr,
        "POST",
        "/workspace/daemon/thread/checkpoint",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("session_token={tok_enc}&thread_id={tid}&turn_index=1&label=pre-edit"),
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(body.contains("Saved checkpoint"));

    // 5. Handoff to opencode.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, body) = send_http(
        addr,
        "POST",
        "/workspace/daemon/thread/handoff",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!(
            "session_token={tok_enc}&thread_id={tid}&target_provider=opencode&target_model=default"
        ),
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(body.contains("Handed off"));

    // 6. Persist T3 Code settings via HTML POST form against live srxd.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, body) = send_http(
        addr,
        "POST",
        "/workspace/daemon/settings",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!(
            "session_token={tok_enc}&default_thread_provider=codex&default_thread_env_mode=local&default_prompt_delivery=queue&default_pr_base_branch=develop&control_plane_port_offset=10"
        ),
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(body.contains("alert-ok"), "settings save failed: {body}");
    assert!(body.contains("Control-Plane: 127.0.0.1:3783"));
    assert!(body.contains("Default Provider: codex"));
    assert!(body.contains("Default Env: local"));
    assert!(body.contains("Prompt Mode: queue"));
    assert!(body.contains("PR Base: develop"));
    assert!(body.contains("<option value=\"codex\" selected>codex</option>"));
    assert!(body.contains("<option value=\"local\" selected>local</option>"));
    assert!(body.contains("<option value=\"queue\" selected>queue</option>"));

    // 6b. Create a thread using env_mode=local via HTML POST form.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, body) = send_http(
        addr,
        "POST",
        "/workspace/daemon/thread/create",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!(
            "session_token={tok_enc}&title=Local+Env+Thread&provider=codex&model=default&env_mode=local"
        ),
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(body.contains("Local Env Thread"));
    assert!(body.contains("env=Local"));
    assert!(body.contains("id=\"t3-pf-all\""));
    assert!(body.contains("id=\"t3-pf-codex\""));
    assert!(body.contains("class=\"t3-thread-item\" data-provider=\"codex\""));

    // 6b. Settle and unsettle thread before archiving.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, body) = send_http(
        addr,
        "POST",
        "/workspace/daemon/thread/settle",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("session_token={tok_enc}&thread_id={tid}"),
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(body.contains("Settled thread"));
    assert!(body.contains("/workspace/daemon/thread/unsettle"));
    assert!(!body.to_ascii_lowercase().contains("<script"));
    assert!(!body.contains("style=\""));

    let h = spawn_one_shot(Arc::clone(&server));
    let (st, body) = send_http(
        addr,
        "POST",
        "/workspace/daemon/thread/unsettle",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("session_token={tok_enc}&thread_id={tid}"),
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(body.contains("Unsettled thread"));
    assert!(body.contains("/workspace/daemon/thread/settle"));
    assert!(!body.to_ascii_lowercase().contains("<script"));
    assert!(!body.contains("style=\""));

    // 7. Archive thread.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, body) = send_http(
        addr,
        "POST",
        "/workspace/daemon/thread/archive",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("session_token={tok_enc}&thread_id={tid}"),
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(body.contains("Archived thread"));
    assert!(!body.to_ascii_lowercase().contains("<script"));
    assert!(!body.contains("style=\""));

    let _ = std::fs::remove_dir_all(&root);
}

fn send_http_with_headers(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, std::collections::BTreeMap<String, String>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect failed: {e}"));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .unwrap_or_else(|e| panic!("write failed: {e}"));
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .unwrap_or_else(|e| panic!("read failed: {e}"));
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = if split + 4 <= raw.len() {
        raw[split + 4..].to_vec()
    } else {
        Vec::new()
    };
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap_or("HTTP/1.1 0")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = std::collections::BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    (status, headers, body)
}

#[test]
fn editor_island_uses_live_routes_and_split_csp() {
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
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind failed: {e}")));
    let addr = server.local_addr();

    let h = spawn_one_shot(Arc::clone(&server));
    let (st_home, h_home, _) = send_http_with_headers(addr, "GET", "/", &[]);
    let _ = h.join();
    assert_eq!(st_home, 200);
    assert_eq!(
        h_home.get("content-security-policy").map(String::as_str),
        Some(srx_web::DOCUMENT_CSP)
    );
    assert!(srx_web::DOCUMENT_CSP.contains("script-src 'none'"));
    assert!(srx_web::DOCUMENT_CSP.contains("img-src 'self'"));

    let h = spawn_one_shot(Arc::clone(&server));
    let (st_ed, h_ed, b_ed) = send_http_with_headers(addr, "GET", "/editor?path=src/lib.rs", &[]);
    let _ = h.join();
    assert_eq!(st_ed, 200);
    assert_eq!(
        h_ed.get("content-security-policy").map(String::as_str),
        Some(srx_web::EDITOR_DOCUMENT_CSP)
    );
    let html = String::from_utf8_lossy(&b_ed);
    assert!(html.contains("/assets/app.css"));
    assert!(!html.contains("href=\"/app.css\""));
    assert!(!html.contains("href=\"/diff\""));
    assert!(!html.contains("href=\"/plan\""));
}

#[test]
fn media_blob_route_enforces_auth_raster_allowlist_and_sandbox_headers() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("srx-web-media-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let png_bytes: Vec<u8> = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01".to_vec();
    std::fs::write(root.join("ok.png"), &png_bytes).unwrap_or_else(|e| panic!("write png: {e}"));
    std::fs::write(
        root.join("bad.svg"),
        b"<svg xmlns='http://www.w3.org/2000/svg'></svg>",
    )
    .unwrap_or_else(|e| panic!("write svg: {e}"));
    std::fs::write(root.join("fake.png"), b"<svg></svg>")
        .unwrap_or_else(|e| panic!("write fake: {e}"));

    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        root_dir: None,
        workspace_dir: Some(root.clone()),
        state_dir: None,
        relay_urls: Vec::new(),
        egress: EgressTier::AirgapLocal,
        allow_remote: false,
        surface_config_path: None,
    };
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind failed: {e}")));
    let addr = server.local_addr();

    // Missing Bearer token -> 401.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, _, _) = send_http_with_headers(addr, "GET", "/api/v1/media/blob?path=ok.png", &[]);
    let _ = h.join();
    assert_eq!(st, 401);

    // Mint an Operator session token via local loopback pairing.
    let h = spawn_one_shot(Arc::clone(&server));
    let (_, op_html) = send_http(addr, "POST", "/pair/local", &[], "");
    let _ = h.join();
    let op_tok = extract_hidden_token(&op_html);
    let op_bearer = format!("Bearer {op_tok}");
    let auth_hdr = [("Authorization", op_bearer.as_str())];

    // Valid PNG -> 200 with sandbox CSP and nosniff.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, hdrs, body) =
        send_http_with_headers(addr, "GET", "/api/v1/media/blob?path=ok.png", &auth_hdr);
    let _ = h.join();
    assert_eq!(st, 200);
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some("image/png")
    );
    assert_eq!(
        hdrs.get("content-security-policy").map(String::as_str),
        Some("sandbox")
    );
    assert_eq!(
        hdrs.get("x-content-type-options").map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(body, png_bytes);

    // SVG extension -> 403.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, _, _) =
        send_http_with_headers(addr, "GET", "/api/v1/media/blob?path=bad.svg", &auth_hdr);
    let _ = h.join();
    assert_eq!(st, 403);

    // Fake .png containing SVG bytes -> 403.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, _, _) =
        send_http_with_headers(addr, "GET", "/api/v1/media/blob?path=fake.png", &auth_hdr);
    let _ = h.join();
    assert_eq!(st, 403);

    // Traversal -> 403.
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, _, _) = send_http_with_headers(
        addr,
        "GET",
        "/api/v1/media/blob?path=../escape.png",
        &auth_hdr,
    );
    let _ = h.join();
    assert_eq!(st, 403);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn browser_takeover_nav_and_form_session_token_enforce_operator_rbac() {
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
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind failed: {e}")));
    let addr = server.local_addr();

    // /pair/local workspace nav includes a POST /browser form with hidden session_token.
    let h = spawn_one_shot(Arc::clone(&server));
    let (pair_st, op_html) = send_http(addr, "POST", "/pair/local", &[], "");
    let _ = h.join();
    assert_eq!(pair_st, 200);
    let op_tok = extract_hidden_token(&op_html);
    let expected_nav = format!(
        "<form method=\"post\" action=\"/browser\"><input type=\"hidden\" name=\"session_token\" value=\"{op_tok}\"><button type=\"submit\" class=\"nav-btn\">Browser</button></form>"
    );
    assert!(
        op_html.contains(&expected_nav),
        "expected Browser POST nav form in /pair/local"
    );
    let expected_spaces_nav = format!(
        "<form method=\"post\" action=\"/spaces\"><input type=\"hidden\" name=\"session_token\" value=\"{op_tok}\"><button type=\"submit\" class=\"nav-btn\">Spaces</button></form>"
    );
    let expected_frontier_nav = format!(
        "<form method=\"post\" action=\"/frontier\"><input type=\"hidden\" name=\"session_token\" value=\"{op_tok}\"><button type=\"submit\" class=\"nav-btn\">Frontier</button></form>"
    );
    assert!(
        op_html.contains(&expected_spaces_nav),
        "expected Spaces POST nav form in /pair/local"
    );
    assert!(
        op_html.contains(&expected_frontier_nav),
        "expected Frontier POST nav form in /pair/local"
    );

    // POST /browser with Operator session_token renders styled page with session_token in all forms.
    let op_form = format!("session_token={}", url_encode_simple(&op_tok));
    let h = spawn_one_shot(Arc::clone(&server));
    let (st, html) = send_http(
        addr,
        "POST",
        "/browser",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &op_form,
    );
    let _ = h.join();
    assert_eq!(st, 200);
    assert!(html.contains("href=\"/assets/app.css\""));
    assert!(html.contains("Operator session active"));
    let tok_input = format!("<input type=\"hidden\" name=\"session_token\" value=\"{op_tok}\">");
    assert_eq!(html.matches(&tok_input).count(), 20);
    for action in [
        "action=\"/workspace\"",
        "action=\"/review\"",
        "action=\"/contracts\"",
        "action=\"/repro\"",
        "action=\"/twin\"",
        "action=\"/speculate\"",
        "action=\"/checkers\"",
        "action=\"/envelopes\"",
        "action=\"/evolution\"",
    ] {
        assert!(html.contains(action), "missing {action} on /browser");
    }

    // Observer session_token on POST /browser omits Operator session_token.
    let op_bearer = format!("Bearer {op_tok}");
    let h = spawn_one_shot(Arc::clone(&server));
    let (inv_st, inv_body) = send_http(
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
    assert_eq!(inv_st, 200);
    let iv: Value = serde_json::from_str(&inv_body).unwrap_or_else(|e| panic!("{e}"));
    let handoff = iv["handoff_path"].as_str().unwrap_or("").to_owned();

    let h = spawn_one_shot(Arc::clone(&server));
    let (_, obs_html) = send_http(addr, "POST", &handoff, &[], "");
    let _ = h.join();
    let obs_tok = extract_hidden_token(&obs_html);
    let obs_form = format!("session_token={}", url_encode_simple(&obs_tok));

    let h = spawn_one_shot(Arc::clone(&server));
    let (obs_st, obs_page) = send_http(
        addr,
        "POST",
        "/browser",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &obs_form,
    );
    let _ = h.join();
    assert_eq!(obs_st, 200);
    assert!(obs_page.contains("Read-only session"));
    assert!(!obs_page.contains("name=\"session_token\""));

    // Invalid token on POST /browser also omits session_token.
    let h = spawn_one_shot(Arc::clone(&server));
    let (bad_st, bad_page) = send_http(
        addr,
        "POST",
        "/browser",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        "session_token=invalid-token",
    );
    let _ = h.join();
    assert_eq!(bad_st, 200);
    assert!(!bad_page.contains("name=\"session_token\""));

    // Missing token on POST /browser/open -> 403.
    let h = spawn_one_shot(Arc::clone(&server));
    let (miss_st, miss_body) = send_http(
        addr,
        "POST",
        "/browser/open",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        "session_id=vp-1&url=https%3A%2F%2Fportal.example.com",
    );
    let _ = h.join();
    assert_eq!(miss_st, 403);
    assert!(miss_body.contains("Operator role"));

    // Observer token on POST /browser/open -> 403.
    let h = spawn_one_shot(Arc::clone(&server));
    let (deny_st, _) = send_http(
        addr,
        "POST",
        "/browser/open",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("{obs_form}&session_id=vp-1&url=https%3A%2F%2Fportal.example.com"),
    );
    let _ = h.join();
    assert_eq!(deny_st, 403);

    // Operator form session_token passes RBAC (not 403) and renders styled page with daemon error.
    let h = spawn_one_shot(Arc::clone(&server));
    let (ok_st, ok_page) = send_http(
        addr,
        "POST",
        "/browser/open",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("{op_form}&session_id=vp-1&url=https%3A%2F%2Fportal.example.com"),
    );
    let _ = h.join();
    assert_eq!(ok_st, 200);
    assert!(ok_page.contains("href=\"/assets/app.css\""));
    assert!(ok_page.contains("Operator session active"));
    assert!(ok_page.contains("requires connected srxd daemon"));
    assert_eq!(ok_page.matches(&tok_input).count(), 20);
    for action in [
        "action=\"/workspace\"",
        "action=\"/review\"",
        "action=\"/contracts\"",
        "action=\"/repro\"",
        "action=\"/twin\"",
        "action=\"/speculate\"",
        "action=\"/checkers\"",
        "action=\"/envelopes\"",
        "action=\"/evolution\"",
    ] {
        assert!(
            ok_page.contains(action),
            "missing {action} on /browser/open"
        );
    }
}

#[test]
fn spaces_and_frontier_nav_and_form_session_token_enforce_operator_rbac() {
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
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind failed: {e}")));
    let addr = server.local_addr();

    // Mint Operator session via /pair/local and Observer session via invite handoff.
    let h = spawn_one_shot(Arc::clone(&server));
    let (pair_st, op_html) = send_http(addr, "POST", "/pair/local", &[], "");
    let _ = h.join();
    assert_eq!(pair_st, 200);
    let op_tok = extract_hidden_token(&op_html);
    let op_form = format!("session_token={}", url_encode_simple(&op_tok));
    let tok_input = format!("<input type=\"hidden\" name=\"session_token\" value=\"{op_tok}\">");

    let op_bearer = format!("Bearer {op_tok}");
    let h = spawn_one_shot(Arc::clone(&server));
    let (inv_st, inv_body) = send_http(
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
    assert_eq!(inv_st, 200);
    let iv: Value = serde_json::from_str(&inv_body).unwrap_or_else(|e| panic!("{e}"));
    let handoff = iv["handoff_path"].as_str().unwrap_or("").to_owned();

    let h = spawn_one_shot(Arc::clone(&server));
    let (_, obs_html) = send_http(addr, "POST", &handoff, &[], "");
    let _ = h.join();
    let obs_tok = extract_hidden_token(&obs_html);
    let obs_form = format!("session_token={}", url_encode_simple(&obs_tok));

    // POST /spaces with Operator token -> styled page with 18 hidden session_token inputs (5 action + 13 nav).
    let h = spawn_one_shot(Arc::clone(&server));
    let (sp_st, sp_page) = send_http(
        addr,
        "POST",
        "/spaces",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &op_form,
    );
    let _ = h.join();
    assert_eq!(sp_st, 200);
    assert!(sp_page.contains("href=\"/assets/app.css\""));
    assert!(sp_page.contains("Operator session active"));
    assert_eq!(sp_page.matches(&tok_input).count(), 18);
    for action in [
        "action=\"/workspace\"",
        "action=\"/review\"",
        "action=\"/contracts\"",
        "action=\"/repro\"",
        "action=\"/twin\"",
        "action=\"/speculate\"",
        "action=\"/checkers\"",
        "action=\"/envelopes\"",
        "action=\"/evolution\"",
    ] {
        assert!(sp_page.contains(action), "missing {action} on /spaces");
    }

    // Observer and invalid tokens omit session_token on POST /spaces.
    for body in [obs_form.as_str(), "session_token=invalid-token"] {
        let h = spawn_one_shot(Arc::clone(&server));
        let (st, page) = send_http(
            addr,
            "POST",
            "/spaces",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            body,
        );
        let _ = h.join();
        assert_eq!(st, 200);
        assert!(page.contains("Read-only session"));
        assert!(!page.contains("name=\"session_token\""));
    }

    // POST /spaces/create missing or Observer token -> 403; Operator form token -> 200 styled error.
    for body in [
        "space_id=demo-space&genesis_node_json=%7B%7D".to_owned(),
        format!("{obs_form}&space_id=demo-space&genesis_node_json=%7B%7D"),
    ] {
        let h = spawn_one_shot(Arc::clone(&server));
        let (st, _) = send_http(
            addr,
            "POST",
            "/spaces/create",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &body,
        );
        let _ = h.join();
        assert_eq!(st, 403);
    }
    let h = spawn_one_shot(Arc::clone(&server));
    let (sp_ok_st, sp_ok_page) = send_http(
        addr,
        "POST",
        "/spaces/create",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("{op_form}&space_id=demo-space&genesis_node_json=%7B%7D"),
    );
    let _ = h.join();
    assert_eq!(sp_ok_st, 200);
    assert!(sp_ok_page.contains("href=\"/assets/app.css\""));
    assert!(sp_ok_page.contains("Operator session active"));
    assert!(sp_ok_page.contains("requires connected srxd daemon"));
    assert_eq!(sp_ok_page.matches(&tok_input).count(), 18);

    // POST /frontier with Operator token -> styled page with 16 hidden session_token inputs (3 action + 13 nav).
    let h = spawn_one_shot(Arc::clone(&server));
    let (fr_st, fr_page) = send_http(
        addr,
        "POST",
        "/frontier",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &op_form,
    );
    let _ = h.join();
    assert_eq!(fr_st, 200);
    assert!(fr_page.contains("href=\"/assets/app.css\""));
    assert!(fr_page.contains("Operator session active"));
    assert_eq!(fr_page.matches(&tok_input).count(), 16);
    for action in [
        "action=\"/workspace\"",
        "action=\"/review\"",
        "action=\"/contracts\"",
        "action=\"/repro\"",
        "action=\"/twin\"",
        "action=\"/speculate\"",
        "action=\"/checkers\"",
        "action=\"/envelopes\"",
        "action=\"/evolution\"",
    ] {
        assert!(fr_page.contains(action), "missing {action} on /frontier");
    }

    // Observer and invalid tokens omit session_token on POST /frontier.
    for body in [obs_form.as_str(), "session_token=invalid-token"] {
        let h = spawn_one_shot(Arc::clone(&server));
        let (st, page) = send_http(
            addr,
            "POST",
            "/frontier",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            body,
        );
        let _ = h.join();
        assert_eq!(st, 200);
        assert!(page.contains("Read-only session"));
        assert!(!page.contains("name=\"session_token\""));
    }

    // POST /frontier/rules/quarantine missing or Observer token -> 403; Operator form token -> 200 styled error.
    for body in [
        "rule_id=demo-rule".to_owned(),
        format!("{obs_form}&rule_id=demo-rule"),
    ] {
        let h = spawn_one_shot(Arc::clone(&server));
        let (st, _) = send_http(
            addr,
            "POST",
            "/frontier/rules/quarantine",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &body,
        );
        let _ = h.join();
        assert_eq!(st, 403);
    }
    let h = spawn_one_shot(Arc::clone(&server));
    let (fr_ok_st, fr_ok_page) = send_http(
        addr,
        "POST",
        "/frontier/rules/quarantine",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &format!("{op_form}&rule_id=demo-rule"),
    );
    let _ = h.join();
    assert_eq!(fr_ok_st, 200);
    assert!(fr_ok_page.contains("href=\"/assets/app.css\""));
    assert!(fr_ok_page.contains("Operator session active"));
    assert!(fr_ok_page.contains("requires connected srxd daemon"));
    assert_eq!(fr_ok_page.matches(&tok_input).count(), 16);
}

#[test]
fn roam_and_outliner_routes_render_sharbh_dark_theme_shell_zero_js() {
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
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind failed: {e}")));
    let addr = server.local_addr();

    for path in ["/roam", "/notes", "/journal"] {
        let h = spawn_one_shot(Arc::clone(&server));
        let (st, html) = send_http(addr, "GET", path, &[], "");
        let _ = h.join();
        assert_eq!(st, 200, "expected 200 on {path}");
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"), "unexpected <script> on {path}");
        assert!(!lower.contains("style="), "unexpected style= on {path}");
        assert!(
            html.contains("href=\"/assets/app.css\""),
            "missing app.css on {path}"
        );
        assert!(
            html.contains("href=\"/assets/theme/sharbh/dark/std.css\""),
            "missing dark theme css on {path}"
        );
        assert!(
            html.contains("class=\"site-header\""),
            "missing site-header on {path}"
        );
    }
}

#[test]
fn review_and_contract_renderers_use_unified_sharbh_dark_theme_shell() {
    use srx_proto::{
        ContractBatchGetResp, ContractBatchState, ContractBatchSummary, ContractStage,
        ContractTargetKind, ReviewQueueStatusResp, ReviewReceiptCard, ReviewTier,
    };
    use srx_web::{
        ContractDetailPageModel, ContractListPageModel, ReviewDetailPageModel,
        ReviewQueuePageModel, render_contract_detail_page, render_contract_list_page,
        render_review_detail_page, render_review_queue_page,
    };

    let review_queue = render_review_queue_page(&ReviewQueuePageModel {
        status: ReviewQueueStatusResp {
            repo_id: "sharbh".to_owned(),
            pending_human_count: 0,
            max_pending_human: 5,
            dispatch_paused: false,
            global_epoch: 1,
            repo_epoch: 1,
            effective_frozen: false,
            auto_merge_allowed: false,
        },
        items: Vec::new(),
        csrf_token: "a".repeat(64),
        notice: None,
        read_only: true,
    });
    let review_detail = render_review_detail_page(&ReviewDetailPageModel {
        receipt: ReviewReceiptCard {
            review_id: [0x11; 16],
            tier: ReviewTier::StandardReview,
            trigger_sentence: "Manual review required.".to_owned(),
            claim_proven: "Checks passed.".to_owned(),
            unverified_assumptions: Vec::new(),
            batch_approval_required: false,
            policy_epoch: 1,
            effective_frozen: false,
        },
        obligations: Vec::new(),
        walkthrough: None,
        future_cost: None,
        taste_priors: Vec::new(),
        repo_root_hash: [0u8; 32],
        expected_reset_epoch: 0,
        global_epoch: 1,
        repo_epoch: 1,
        proof_bundle_blake3: [0x22; 32],
        wave_digest: [0x33; 32],
        active_step: 0,
        csrf_token: "b".repeat(64),
        notice: None,
        read_only: true,
    });
    let contract_list = render_contract_list_page(&ContractListPageModel {
        batches: Vec::new(),
        notice: None,
        read_only: true,
    });
    let contract_detail = render_contract_detail_page(&ContractDetailPageModel {
        detail: ContractBatchGetResp {
            summary: ContractBatchSummary {
                batch_id: [0x44; 16],
                project_id: [0x55; 16],
                contract_tx_id: [0x66; 16],
                target_kind: ContractTargetKind::OpenApi,
                stage: ContractStage::Expand,
                state: ContractBatchState::Draft,
                repo_count: 1,
                skew_ok: false,
                revert_verified: false,
                manifest_cas_blake3: [0x77; 32],
                updated_ns: 1_000,
            },
            repos: Vec::new(),
            skew_matrix: Vec::new(),
            traceparent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01".to_owned(),
        },
        csrf_token: "c".repeat(64),
        notice: None,
        read_only: false,
    });

    for (label, html) in [
        ("review_queue", review_queue),
        ("review_detail", review_detail),
        ("contract_list", contract_list),
        ("contract_detail", contract_detail),
    ] {
        let lower = html.to_ascii_lowercase();
        assert!(
            html.contains("href=\"/assets/app.css\""),
            "missing /assets/app.css on {label}"
        );
        assert!(
            !html.contains("href=\"/app.css\""),
            "broken /app.css href on {label}"
        );
        assert!(
            html.contains("href=\"/assets/theme/sharbh/dark/std.css\""),
            "missing dark theme css on {label}"
        );
        assert!(
            html.contains(
                "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            ),
            "missing viewport meta on {label}"
        );
        assert!(
            html.contains("class=\"site-header\""),
            "missing site-header on {label}"
        );
        assert!(
            html.contains("href=\"/workspace\""),
            "missing /workspace nav link on {label}"
        );
        assert!(
            html.contains("href=\"/repro\""),
            "missing /repro nav link on {label}"
        );
        assert!(
            html.contains("href=\"/twin\""),
            "missing /twin nav link on {label}"
        );
        assert!(
            html.contains("href=\"/speculate\""),
            "missing /speculate nav link on {label}"
        );
        assert!(
            html.contains("href=\"/checkers\""),
            "missing /checkers nav link on {label}"
        );
        assert!(
            html.contains("href=\"/envelopes\""),
            "missing /envelopes nav link on {label}"
        );
        assert!(
            html.contains("href=\"/evolution\""),
            "missing /evolution nav link on {label}"
        );
        assert!(
            html.contains("class=\"footer\""),
            "missing footer on {label}"
        );
        assert!(!lower.contains("<script"), "unexpected <script> on {label}");
        assert!(!lower.contains("style="), "unexpected style= on {label}");
    }
}

#[test]
fn repro_renderers_use_unified_sharbh_dark_theme_shell() {
    use srx_proto::{DivergencePoint, FidelityBadge, ReproInspectResp, ReproOutcome, ScrubMode};
    use srx_web::repro::{
        ReproDetailPageModel, ReproListPageModel, render_repro_detail_page, render_repro_list_page,
    };

    let item = ReproInspectResp {
        repro_id: [0xAB; 16],
        trace_id: "trace-1".to_owned(),
        repo_id: "sharbh".to_owned(),
        linked_turn_id: [0x01; 16],
        tape_cas_blake3: [0x02; 32],
        outcome: ReproOutcome::TapeDiverged,
        scrub_mode: ScrubMode::PseudonymizedEphemeral,
        fidelity: FidelityBadge {
            captured_boundaries: vec!["http".to_owned()],
            stubbed_boundaries: vec!["tz:UTC".to_owned()],
            dropped_fields: 1,
            airgap_only: true,
        },
        divergence: Some(DivergencePoint {
            turn_seq: 0,
            span_key: "http.get".to_owned(),
            reason: "mismatch".to_owned(),
        }),
        proof_decayed: false,
        created_ns: 1_000,
    };

    let list_html = render_repro_list_page(&ReproListPageModel {
        items: vec![item.clone()],
        notice: None,
        read_only: true,
    });
    let detail_html = render_repro_detail_page(&ReproDetailPageModel {
        item,
        csrf_token: "d".repeat(64),
        notice: None,
        read_only: false,
    });

    for (label, html) in [("repro_list", list_html), ("repro_detail", detail_html)] {
        let lower = html.to_ascii_lowercase();
        assert!(
            html.contains("href=\"/assets/app.css\""),
            "missing /assets/app.css on {label}"
        );
        assert!(
            !html.contains("href=\"/app.css\""),
            "broken /app.css href on {label}"
        );
        assert!(
            html.contains("href=\"/assets/theme/sharbh/dark/std.css\""),
            "missing dark theme css on {label}"
        );
        assert!(
            html.contains(
                "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            ),
            "missing viewport meta on {label}"
        );
        assert!(
            html.contains("class=\"site-header\""),
            "missing site-header on {label}"
        );
        assert!(
            html.contains("href=\"/workspace\""),
            "missing /workspace nav link on {label}"
        );
        assert!(
            html.contains("href=\"/repro\""),
            "missing /repro nav link on {label}"
        );
        assert!(
            html.contains("href=\"/twin\""),
            "missing /twin nav link on {label}"
        );
        assert!(
            html.contains("href=\"/speculate\""),
            "missing /speculate nav link on {label}"
        );
        assert!(
            html.contains("href=\"/checkers\""),
            "missing /checkers nav link on {label}"
        );
        assert!(
            html.contains("href=\"/envelopes\""),
            "missing /envelopes nav link on {label}"
        );
        assert!(
            html.contains("href=\"/evolution\""),
            "missing /evolution nav link on {label}"
        );
        assert!(
            html.contains("class=\"footer\""),
            "missing footer on {label}"
        );
        assert!(!lower.contains("<script"), "unexpected <script> on {label}");
        assert!(!lower.contains("style="), "unexpected style= on {label}");
    }
}

#[test]
fn all_srx_web_html_shells_load_app_css_without_broken_root_path() {
    use std::fs;
    use std::path::{Path, PathBuf};

    fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let entries =
            fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
        for entry in entries {
            let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![manifest.join("index.html")];
    collect_rs_files(&manifest.join("src"), &mut files);
    files.sort();

    for path in files {
        let src =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        assert!(
            !src.contains("href=\"/app.css\"") && !src.contains("href=\\\"/app.css\\\""),
            "broken root /app.css href found in {}",
            path.display()
        );
        let lower = src.to_ascii_lowercase();
        let mut offset = 0usize;
        while let Some(rel) = lower[offset..].find("<!doctype html") {
            let start = offset + rel;
            let mut end = (start + 600).min(src.len());
            while end > start && !src.is_char_boundary(end) {
                end -= 1;
            }
            let snippet = &src[start..end];
            assert!(
                snippet.contains("/assets/app.css"),
                "<!doctype html shell missing /assets/app.css in {} at byte {start}",
                path.display()
            );
            offset = start + "<!doctype html".len();
        }
    }
}

fn send_http_raw_with_headers(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> (u16, std::collections::BTreeMap<String, String>, String) {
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
    let status = lines
        .next()
        .unwrap_or("HTTP/1.1 0")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = std::collections::BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    (status, headers, body_part.to_owned())
}

#[test]
fn workspace_nav_and_rfc_post_handoff_authenticate_review_contracts_repro() {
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
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind failed: {e}")));
    let addr = server.local_addr();

    // 1. /pair/local returns 200 with zero Set-Cookie and renders all 12 Workspace POST nav forms.
    let h = spawn_one_shot(Arc::clone(&server));
    let (pair_st, pair_hdrs, op_html) =
        send_http_raw_with_headers(addr, "POST", "/pair/local", &[], "");
    let _ = h.join();
    assert_eq!(pair_st, 200);
    assert!(!pair_hdrs.contains_key("set-cookie"));
    for action in [
        "action=\"/browser\"",
        "action=\"/spaces\"",
        "action=\"/frontier\"",
        "action=\"/workspace\"",
        "action=\"/review\"",
        "action=\"/contracts\"",
        "action=\"/repro\"",
        "action=\"/twin\"",
        "action=\"/speculate\"",
        "action=\"/checkers\"",
        "action=\"/envelopes\"",
        "action=\"/evolution\"",
    ] {
        assert!(
            op_html.contains(action),
            "missing {action} in Workspace nav"
        );
    }
    let op_tok = extract_hidden_token(&op_html);
    let op_form = format!("session_token={}", url_encode_simple(&op_tok));

    // 2. Unauthenticated and invalid POSTs fail closed with 401 and no Set-Cookie.
    for path in [
        "/workspace",
        "/review",
        "/contracts",
        "/repro",
        "/twin",
        "/speculate",
        "/checkers",
        "/envelopes",
        "/evolution",
    ] {
        for body in ["", "session_token=invalid-token"] {
            let h = spawn_one_shot(Arc::clone(&server));
            let (st, hdrs, _) = send_http_raw_with_headers(
                addr,
                "POST",
                path,
                &[("Content-Type", "application/x-www-form-urlencoded")],
                body,
            );
            let _ = h.join();
            assert_eq!(st, 401, "expected 401 on {path}");
            assert!(!hdrs.contains_key("set-cookie"));
        }
    }

    // 3. Valid Operator form POST redirects via 303 with HttpOnly SameSite=Strict cookie.
    for (path, heading) in [
        ("/workspace", "Sharbh Workspace"),
        ("/review", "Sharbh Review Queue"),
        ("/contracts", "Cross-Repo Contracts"),
        ("/repro", "Incident Replays"),
        ("/twin", "Live Incident Twins"),
        ("/speculate", "Speculative Draft"),
        ("/checkers", "Lane 1 Checkers"),
        ("/envelopes", "Delegated Policy Envelopes"),
        ("/evolution", "Off-Box LoRA &amp; Evolution"),
    ] {
        let h = spawn_one_shot(Arc::clone(&server));
        let (st, hdrs, _) = send_http_raw_with_headers(
            addr,
            "POST",
            path,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &op_form,
        );
        let _ = h.join();
        assert_eq!(st, 303, "expected 303 on {path}");
        assert_eq!(hdrs.get("location").map(String::as_str), Some(path));
        let set_cookie = hdrs
            .get("set-cookie")
            .unwrap_or_else(|| panic!("missing Set-Cookie on {path}"));
        assert!(set_cookie.contains("srx_session="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let cookie_pair = set_cookie.split(';').next().unwrap_or("");

        let h = spawn_one_shot(Arc::clone(&server));
        let (get_st, _, get_body) =
            send_http_raw_with_headers(addr, "GET", path, &[("Cookie", cookie_pair)], "");
        let _ = h.join();
        assert_eq!(get_st, 200, "expected 200 on GET {path}");
        assert!(get_body.contains(heading), "missing heading on GET {path}");
        assert!(get_body.contains("href=\"/assets/app.css\""));
        assert!(get_body.contains("href=\"/assets/theme/sharbh/dark/std.css\""));
        let lower = get_body.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("style="));
    }

    // 4. Observer handoff succeeds into read-only /contracts view.
    let op_bearer = format!("Bearer {op_tok}");
    let h = spawn_one_shot(Arc::clone(&server));
    let (inv_st, inv_body) = send_http(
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
    assert_eq!(inv_st, 200);
    let iv: Value = serde_json::from_str(&inv_body).unwrap_or_else(|e| panic!("{e}"));
    let handoff = iv["handoff_path"].as_str().unwrap_or("").to_owned();

    let h = spawn_one_shot(Arc::clone(&server));
    let (_, obs_html) = send_http(addr, "POST", &handoff, &[], "");
    let _ = h.join();
    let obs_tok = extract_hidden_token(&obs_html);
    let obs_form = format!("session_token={}", url_encode_simple(&obs_tok));

    let h = spawn_one_shot(Arc::clone(&server));
    let (obs_post_st, obs_hdrs, _) = send_http_raw_with_headers(
        addr,
        "POST",
        "/contracts",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &obs_form,
    );
    let _ = h.join();
    assert_eq!(obs_post_st, 303);
    let obs_cookie = obs_hdrs
        .get("set-cookie")
        .unwrap_or_else(|| panic!("missing Set-Cookie for Observer"))
        .split(';')
        .next()
        .unwrap_or("");
    let h = spawn_one_shot(Arc::clone(&server));
    let (obs_get_st, _, obs_body) =
        send_http_raw_with_headers(addr, "GET", "/contracts", &[("Cookie", obs_cookie)], "");
    let _ = h.join();
    assert_eq!(obs_get_st, 200);
    assert!(obs_body.contains("Read-only session: changes are disabled."));

    // 5. Observer handoff succeeds into read-only /twin view with zero POST forms.
    let h = spawn_one_shot(Arc::clone(&server));
    let (obs_twin_post_st, obs_twin_hdrs, _) = send_http_raw_with_headers(
        addr,
        "POST",
        "/twin",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &obs_form,
    );
    let _ = h.join();
    assert_eq!(obs_twin_post_st, 303);
    let obs_twin_cookie = obs_twin_hdrs
        .get("set-cookie")
        .unwrap_or_else(|| panic!("missing Set-Cookie for Observer /twin"))
        .split(';')
        .next()
        .unwrap_or("");
    let h = spawn_one_shot(Arc::clone(&server));
    let (obs_twin_get_st, _, obs_twin_body) =
        send_http_raw_with_headers(addr, "GET", "/twin", &[("Cookie", obs_twin_cookie)], "");
    let _ = h.join();
    assert_eq!(obs_twin_get_st, 200);
    assert!(obs_twin_body.contains("Read-only session: stop actions are disabled."));
    assert!(!obs_twin_body.contains("<form method=\"post\""));

    // 6. Observer handoff succeeds into read-only /workspace, /speculate, /checkers, /envelopes, and /evolution views with zero POST forms.
    for (path, expected) in [
        (
            "/workspace",
            "Read-only session: chat mutations are disabled.",
        ),
        (
            "/speculate",
            "Read-only session: open, discard, and freeze actions are disabled.",
        ),
        ("/checkers", "Lane 1 Checkers"),
        ("/envelopes", "Delegated Policy Envelopes"),
        ("/evolution", "Off-Box LoRA &amp; Evolution"),
    ] {
        let h = spawn_one_shot(Arc::clone(&server));
        let (post_st, hdrs, _) = send_http_raw_with_headers(
            addr,
            "POST",
            path,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &obs_form,
        );
        let _ = h.join();
        assert_eq!(post_st, 303, "expected 303 for Observer {path}");
        let cookie = hdrs
            .get("set-cookie")
            .unwrap_or_else(|| panic!("missing Set-Cookie for Observer {path}"))
            .split(';')
            .next()
            .unwrap_or("");
        let h = spawn_one_shot(Arc::clone(&server));
        let (get_st, _, body) =
            send_http_raw_with_headers(addr, "GET", path, &[("Cookie", cookie)], "");
        let _ = h.join();
        assert_eq!(get_st, 200, "expected 200 for Observer GET {path}");
        assert!(body.contains(expected), "missing expected text on {path}");
        assert!(
            !body.contains("<form method=\"post\""),
            "unexpected POST form on read-only {path}"
        );
    }
}
