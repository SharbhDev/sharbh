//! Integration tests for RSCode / native IDE parity endpoints and HTML panel inside `srx-web`.

use srx_proto::EgressTier;
use srx_web::ui::{PolicyProbeInput, WorkspaceView, render_workspace_page};
use srx_web::{
    DaemonSnapshot, WebSecurityConfig, WebServer, WebSessionSummary, WorkspacePlanBoard,
};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;

fn send_http_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    bearer: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
    let auth = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .unwrap_or_else(|e| panic!("write: {e}"));
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .unwrap_or_else(|e| panic!("read: {e}"));
    let (head, body_part) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .unwrap_or("HTTP/1.1 0")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_owned(), body_part.to_owned())
}

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    bearer: Option<&str>,
) -> (u16, String) {
    let (status, _head, body_part) = send_http_raw(addr, method, path, body, bearer);
    (status, body_part)
}

fn call_once_raw(
    server: &Arc<WebServer>,
    method: &str,
    path: &str,
    body: &str,
    bearer: Option<&str>,
) -> (u16, String, String) {
    let srv = Arc::clone(server);
    let h = thread::spawn(move || {
        let _ = srv.serve_once();
    });
    let resp = send_http_raw(server.local_addr(), method, path, body, bearer);
    let _ = h.join();
    resp
}

fn call_once(
    server: &Arc<WebServer>,
    method: &str,
    path: &str,
    body: &str,
    bearer: Option<&str>,
) -> (u16, String) {
    let srv = Arc::clone(server);
    let h = thread::spawn(move || {
        let _ = srv.serve_once();
    });
    let resp = send_http(server.local_addr(), method, path, body, bearer);
    let _ = h.join();
    resp
}

#[test]
fn web_ide_state_import_vscode_and_workspace_html() {
    let dir = std::env::temp_dir().join(format!("srx-web-ide-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join(".vscode")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    fs::write(
        dir.join(".vscode/settings.json"),
        "// comment\n{ \"editor.minimap.enabled\": false, \"telemetry.enableTelemetry\": true }\n",
    )
    .unwrap_or_else(|e| panic!("write settings: {e}"));
    fs::write(
        dir.join(".vscode/keybindings.json"),
        "[{ \"key\": \"ctrl+p\", \"command\": \"workbench.action.quickOpen\" }]\n",
    )
    .unwrap_or_else(|e| panic!("write keybindings: {e}"));

    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        egress: EgressTier::AirgapLocal,
        workspace_dir: Some(dir.clone()),
        ..WebSecurityConfig::default()
    };
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind: {e}")));

    // Mint + claim a loopback session token.
    let (mint_status, mint_body) = call_once(
        &server,
        "POST",
        "/api/v1/pair/mint",
        "{\"role\":\"Operator\"}",
        None,
    );
    assert_eq!(mint_status, 200, "mint body: {mint_body}");
    let mint_json: serde_json::Value =
        serde_json::from_str(&mint_body).unwrap_or_else(|e| panic!("mint json: {e}"));
    let claim_body = serde_json::json!({ "ticket": mint_json["ticket"] }).to_string();
    let (claim_status, claim_body) =
        call_once(&server, "POST", "/api/v1/pair/claim", &claim_body, None);
    assert_eq!(claim_status, 200, "claim body: {claim_body}");
    let claim_json: serde_json::Value =
        serde_json::from_str(&claim_body).unwrap_or_else(|e| panic!("claim json: {e}"));
    let bearer = claim_json
        .get("session_token")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("missing session_token: {claim_body}"));

    // GET /api/v1/ide/state
    let (state_status, state_body) =
        call_once(&server, "GET", "/api/v1/ide/state", "", Some(bearer));
    assert_eq!(state_status, 200, "state body: {state_body}");
    let state_json: serde_json::Value =
        serde_json::from_str(&state_body).unwrap_or_else(|e| panic!("state json: {e}"));
    assert_eq!(state_json["trust_default"], "Restricted");
    assert_eq!(state_json["vscode_settings"], true);
    assert_eq!(state_json["vscode_keybindings"], true);
    assert!(
        state_json["locales"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "en"))
    );

    // POST /api/v1/ide/import-vscode (fail-closed dry-run)
    let (imp_status, imp_body) = call_once(
        &server,
        "POST",
        "/api/v1/ide/import-vscode",
        "{}",
        Some(bearer),
    );
    assert_eq!(imp_status, 200, "import body: {imp_body}");
    let imp_json: serde_json::Value =
        serde_json::from_str(&imp_body).unwrap_or_else(|e| panic!("import json: {e}"));
    assert_eq!(imp_json["applied"], false);
    assert_eq!(imp_json["auto_run_denied"], true);
    assert_eq!(
        imp_json["blocked_security_keys"],
        serde_json::json!(["telemetry.enableTelemetry"])
    );
    assert_eq!(imp_json["keybindings_imported"], 1);

    // KioskViewer may read IDE state (200) but is forbidden from importing (403).
    let (inv_status, inv_body) = call_once(
        &server,
        "POST",
        "/api/v1/workspace/invite",
        "{\"role\":\"KioskViewer\",\"ttl_secs\":60}",
        Some(bearer),
    );
    assert_eq!(inv_status, 200, "kiosk invite body: {inv_body}");
    let inv_json: serde_json::Value =
        serde_json::from_str(&inv_body).unwrap_or_else(|e| panic!("kiosk invite json: {e}"));
    let handoff = inv_json
        .get("handoff_path")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("missing handoff_path: {inv_body}"));
    let (k_claim_status, k_claim_html) = call_once(&server, "POST", handoff, "", None);
    assert_eq!(k_claim_status, 200, "kiosk claim status: {k_claim_status}");
    let marker = "name=\"session_token\" value=\"";
    let start = k_claim_html
        .find(marker)
        .unwrap_or_else(|| panic!("missing session_token hidden input in kiosk HTML"))
        + marker.len();
    let end = k_claim_html[start..]
        .find('"')
        .unwrap_or_else(|| panic!("unterminated session_token hidden input"))
        + start;
    let kiosk_bearer = &k_claim_html[start..end];
    let (k_state_status, k_state_body) =
        call_once(&server, "GET", "/api/v1/ide/state", "", Some(kiosk_bearer));
    assert_eq!(k_state_status, 200, "kiosk state body: {k_state_body}");
    let (k_imp_status, k_imp_body) = call_once(
        &server,
        "POST",
        "/api/v1/ide/import-vscode",
        "{}",
        Some(kiosk_bearer),
    );
    assert_eq!(k_imp_status, 403, "kiosk import body: {k_imp_body}");

    let _ = fs::remove_dir_all(&dir);

    // Workspace HTML contains IDE Workbench panel with zero <script tags.
    let session = WebSessionSummary {
        session_token: "tok".to_owned(),
        sas_code: "123-456".to_owned(),
        role: "Operator".to_owned(),
        expires_ns: 1_000_000_000,
        gpu_backend: "webgpu-glyph-grid".to_owned(),
        theme_family: "sharbh".to_owned(),
        theme_slug: "sharbh-dark".to_owned(),
        cvd_safe: false,
        ui_density: srx_kit::UiDensity::Normal,
        morph_profile: "f2".to_owned(),
    };
    let board = WorkspacePlanBoard::default();
    let daemon = DaemonSnapshot::default();
    let probe = PolicyProbeInput::default();
    let html = render_workspace_page(&WorkspaceView {
        egress: EgressTier::AirgapLocal,
        session: &session,
        active_sessions: 1,
        workspace_label: "sharbh",
        current_dir: "",
        entries: &[],
        open_file: None,
        highlight_line: None,
        diff_view: None,
        search_query: "",
        search_scope_dir: false,
        search_hits: &[],
        plan_board: &board,
        daemon: &daemon,
        active_session_output: None,
        worktree_diff: None,
        audit_events: &[],
        probe_form: &probe,
        decision: None,
        minted_invite: None,
        notice: None,
        browser_snapshot: None,
    });
    assert!(html.contains("IDE Workbench &amp; Trust Posture"));
    assert!(html.contains("Restricted Mode (fail-closed)"));
    assert!(html.contains("srx ide import-vscode"));
    assert!(!html.to_ascii_lowercase().contains("<script"));
}

#[test]
fn web_stage3_ide_route_shell_drawer_endpoints_and_tools_drawer() {
    // Valid 1x1 PNG header + minimal chunk fixture for confined media stat check.
    const TINY_PNG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F,
        0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00,
        0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    let dir = std::env::temp_dir().join(format!("srx-web-stage3-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    fs::write(dir.join("pixel.png"), TINY_PNG).unwrap_or_else(|e| panic!("write png: {e}"));

    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        egress: EgressTier::AirgapLocal,
        workspace_dir: Some(dir.clone()),
        ..WebSecurityConfig::default()
    };
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind: {e}")));

    // GET /ide serves the strict-CSP workbench island matching GET /editor.
    let (ed_status, ed_head, ed_body) = call_once_raw(&server, "GET", "/editor", "", None);
    let (ide_status, ide_head, ide_body) = call_once_raw(&server, "GET", "/ide", "", None);
    assert_eq!(ed_status, 200);
    assert_eq!(ide_status, 200);
    assert_eq!(ide_body, ed_body);
    assert!(
        ide_head
            .to_ascii_lowercase()
            .contains("content-security-policy:"),
        "missing CSP on /ide: {ide_head}"
    );
    assert_eq!(
        ed_head.lines().find(|l| l
            .to_ascii_lowercase()
            .starts_with("content-security-policy:")),
        ide_head.lines().find(|l| l
            .to_ascii_lowercase()
            .starts_with("content-security-policy:"))
    );
    for forbidden in ["localStorage", "sessionStorage", "indexedDB"] {
        assert!(!ide_body.contains(forbidden), "unexpected {forbidden}");
    }

    // Unauthenticated reads fail closed (401).
    let (u1, _) = call_once(&server, "GET", "/api/v1/tasks/summary", "", None);
    let (u2, _) = call_once(&server, "GET", "/api/v1/workers/health", "", None);
    assert_eq!(u1, 401);
    assert_eq!(u2, 401);

    // Mint Operator and KioskViewer sessions.
    let (mint_status, mint_body) = call_once(
        &server,
        "POST",
        "/api/v1/pair/mint",
        "{\"role\":\"Operator\"}",
        None,
    );
    assert_eq!(mint_status, 200, "mint: {mint_body}");
    let mint_json: serde_json::Value =
        serde_json::from_str(&mint_body).unwrap_or_else(|e| panic!("mint json: {e}"));
    let claim_req = serde_json::json!({ "ticket": mint_json["ticket"] }).to_string();
    let (claim_status, claim_body) =
        call_once(&server, "POST", "/api/v1/pair/claim", &claim_req, None);
    assert_eq!(claim_status, 200, "claim: {claim_body}");
    let claim_json: serde_json::Value =
        serde_json::from_str(&claim_body).unwrap_or_else(|e| panic!("claim json: {e}"));
    let op_bearer = claim_json["session_token"]
        .as_str()
        .unwrap_or_else(|| panic!("missing session_token: {claim_body}"));

    let (inv_status, inv_body) = call_once(
        &server,
        "POST",
        "/api/v1/workspace/invite",
        "{\"role\":\"KioskViewer\",\"ttl_secs\":60}",
        Some(op_bearer),
    );
    assert_eq!(inv_status, 200, "invite: {inv_body}");
    let inv_json: serde_json::Value =
        serde_json::from_str(&inv_body).unwrap_or_else(|e| panic!("invite json: {e}"));
    let handoff = inv_json["handoff_path"]
        .as_str()
        .unwrap_or_else(|| panic!("missing handoff_path: {inv_body}"));
    let (k_status, k_html) = call_once(&server, "POST", handoff, "", None);
    assert_eq!(k_status, 200);
    let marker = "name=\"session_token\" value=\"";
    let start = k_html
        .find(marker)
        .unwrap_or_else(|| panic!("missing kiosk session_token"))
        + marker.len();
    let end = k_html[start..]
        .find('"')
        .unwrap_or_else(|| panic!("unterminated kiosk session_token"))
        + start;
    let kiosk_bearer = &k_html[start..end];

    // Both Operator and KioskViewer can read summary and dormant worker health.
    for tok in [op_bearer, kiosk_bearer] {
        let (ts, tb) = call_once(&server, "GET", "/api/v1/tasks/summary", "", Some(tok));
        assert_eq!(ts, 200, "tasks summary: {tb}");
        let tj: serde_json::Value =
            serde_json::from_str(&tb).unwrap_or_else(|e| panic!("tasks json: {e}"));
        assert_eq!(tj["active_count"], 0);

        let (ws, wb) = call_once(&server, "GET", "/api/v1/workers/health", "", Some(tok));
        assert_eq!(ws, 200, "workers health: {wb}");
        let wj: serde_json::Value =
            serde_json::from_str(&wb).unwrap_or_else(|e| panic!("workers json: {e}"));
        assert_eq!(wj["state"], "Dormant");
    }

    // KioskViewer is blocked on all mutating Stage 3 POST endpoints (403).
    let (kr, _) = call_once(
        &server,
        "POST",
        "/api/v1/workers/restart",
        "{}",
        Some(kiosk_bearer),
    );
    let (km, _) = call_once(
        &server,
        "POST",
        "/api/v1/media/open",
        "{\"worktree_id\":\"main\",\"rel_path\":\"pixel.png\"}",
        Some(kiosk_bearer),
    );
    let (kp, _) = call_once(
        &server,
        "POST",
        "/api/v1/plugins/slot-action",
        "{\"plugin_id\":\"acme/lint\",\"slot_id\":\"s1\",\"action_id\":\"run\"}",
        Some(kiosk_bearer),
    );
    assert_eq!(kr, 403);
    assert_eq!(km, 403);
    assert_eq!(kp, 403);

    // Operator POST checks.
    let (or_status, or_body) = call_once(
        &server,
        "POST",
        "/api/v1/workers/restart",
        "",
        Some(op_bearer),
    );
    assert_eq!(or_status, 400, "restart body: {or_body}");
    assert!(or_body.contains("No --state-dir configured"));

    let (om_status, om_body) = call_once(
        &server,
        "POST",
        "/api/v1/media/open",
        "{\"worktree_id\":\"main\",\"rel_path\":\"pixel.png\"}",
        Some(op_bearer),
    );
    assert_eq!(om_status, 200, "media open body: {om_body}");
    let om_json: serde_json::Value =
        serde_json::from_str(&om_body).unwrap_or_else(|e| panic!("media json: {e}"));
    assert_eq!(om_json["mime_type"], "image/png");
    assert_eq!(om_json["inline_preview_allowed"], true);

    let (bad_m_status, _) = call_once(
        &server,
        "POST",
        "/api/v1/media/open",
        "{\"worktree_id\":\"main\",\"rel_path\":\"../escape.png\"}",
        Some(op_bearer),
    );
    assert!(
        bad_m_status == 400 || bad_m_status == 403,
        "expected 400/403 for traversal, got {bad_m_status}"
    );

    let (bad_p_status, bad_p_body) = call_once(
        &server,
        "POST",
        "/api/v1/plugins/slot-action",
        "{\"plugin_id\":\"../evil\",\"slot_id\":\"s1\",\"action_id\":\"run\"}",
        Some(op_bearer),
    );
    assert_eq!(bad_p_status, 400, "bad plugin_id body: {bad_p_body}");

    let (miss_sd_status, miss_sd_body) = call_once(
        &server,
        "POST",
        "/api/v1/plugins/slot-action",
        "{\"plugin_id\":\"acme/lint\",\"slot_id\":\"s1\",\"action_id\":\"run\"}",
        Some(op_bearer),
    );
    assert_eq!(
        miss_sd_status, 400,
        "missing state_dir body: {miss_sd_body}"
    );
    assert!(miss_sd_body.contains("No --state-dir configured"));

    // Strict SHELL_DRAWER_V1 query/identifier/payload validation rejects bad inputs (400).
    for q in [
        "/api/v1/tasks/summary?limit=0",
        "/api/v1/tasks/summary?limit=abc",
        "/api/v1/tasks/summary?include_completed=maybe",
    ] {
        let (st, body) = call_once(&server, "GET", q, "", Some(op_bearer));
        assert_eq!(st, 400, "expected 400 for {q}, got {st}: {body}");
    }
    let long_wt = "w".repeat(129);
    for bad_media in [
        "{\"worktree_id\":\"main\",\"rel_path\":\"pixel\u{202E}.png\"}".to_owned(),
        "{\"worktree_id\":\"main\",\"rel_path\":\"pixel\u{E0041}.png\"}".to_owned(),
        "{\"worktree_id\":\"a/b\",\"rel_path\":\"pixel.png\"}".to_owned(),
        format!("{{\"worktree_id\":\"{long_wt}\",\"rel_path\":\"pixel.png\"}}"),
    ] {
        let (st, body) = call_once(
            &server,
            "POST",
            "/api/v1/media/open",
            &bad_media,
            Some(op_bearer),
        );
        assert_eq!(
            st, 400,
            "expected 400 for media body {bad_media}, got {st}: {body}"
        );
    }
    let big_payload = serde_json::json!({
        "plugin_id": "acme/lint",
        "slot_id": "s1",
        "action_id": "run",
        "payload_json": format!("{{\"pad\":\"{}\"}}", "x".repeat(17 * 1024)),
    })
    .to_string();
    for bad_slot in [
        "{\"plugin_id\":\"acme/lint\",\"slot_id\":\"s\u{E0041}1\",\"action_id\":\"run\"}".to_owned(),
        "{\"plugin_id\":\"acme/lint\",\"slot_id\":\"s1\",\"action_id\":\"run\",\"payload_json\":\"{bad\"}".to_owned(),
        big_payload,
    ] {
        let (st, body) = call_once(
            &server,
            "POST",
            "/api/v1/plugins/slot-action",
            &bad_slot,
            Some(op_bearer),
        );
        assert_eq!(st, 400, "expected 400 for slot-action, got {st}: {body}");
    }

    let _ = fs::remove_dir_all(&dir);

    // 0 B JS 7-tool CSS drawer checks.
    let session = WebSessionSummary {
        session_token: "tok".to_owned(),
        sas_code: "123-456".to_owned(),
        role: "Operator".to_owned(),
        expires_ns: 1_000_000_000,
        gpu_backend: "webgpu-glyph-grid".to_owned(),
        theme_family: "sharbh".to_owned(),
        theme_slug: "sharbh-dark".to_owned(),
        cvd_safe: false,
        ui_density: srx_kit::UiDensity::Normal,
        morph_profile: "f2".to_owned(),
    };
    let board = WorkspacePlanBoard::default();
    let daemon = DaemonSnapshot::default();
    let probe = PolicyProbeInput::default();
    let html = render_workspace_page(&WorkspaceView {
        egress: EgressTier::AirgapLocal,
        session: &session,
        active_sessions: 1,
        workspace_label: "sharbh",
        current_dir: "",
        entries: &[],
        open_file: None,
        highlight_line: None,
        diff_view: None,
        search_query: "",
        search_scope_dir: false,
        search_hits: &[],
        plan_board: &board,
        daemon: &daemon,
        active_session_output: None,
        worktree_diff: None,
        audit_events: &[],
        probe_form: &probe,
        decision: None,
        minted_invite: None,
        notice: None,
        browser_snapshot: None,
    });
    assert!(html.contains("ws-tools-drawer"));
    assert!(html.contains("href=\"/ide\""));
    for label in [
        "Open File",
        "Review",
        "Terminal",
        "Browser",
        "Media",
        "Plugins",
        "Background Tasks",
    ] {
        assert!(html.contains(label), "missing tool label {label}");
    }
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(!html.contains("style=\""));
    for forbidden in ["localStorage", "sessionStorage", "indexedDB"] {
        assert!(!html.contains(forbidden), "unexpected {forbidden}");
    }
}

#[test]
fn batch_av_outliner_routes_enforce_rbac_vault_root_confinement_and_ssr_validation() {
    let ws = std::env::temp_dir().join(format!("srx-web-outliner-ws-{}", std::process::id()));
    let outside = std::env::temp_dir().join(format!("srx-web-outliner-out-{}", std::process::id()));
    let state_dir =
        std::env::temp_dir().join(format!("srx-web-outliner-state-{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&outside);
    let _ = fs::remove_dir_all(&state_dir);
    fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
    fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));

    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        egress: EgressTier::AirgapLocal,
        workspace_dir: Some(ws.clone()),
        state_dir: Some(state_dir.clone()),
        ..WebSecurityConfig::default()
    };
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind: {e}")));

    // SSR path and slug validation reject traversal and bad slugs with 400.
    let (s1, _) = call_once(&server, "GET", "/journal?path=../escape.md", "", None);
    let (s2, _) = call_once(&server, "GET", "/outliner?path=../escape.md", "", None);
    let (s3, _) = call_once(&server, "GET", "/neighbors?slug=bad/slug", "", None);
    assert_eq!(s1, 400);
    assert_eq!(s2, 400);
    assert_eq!(s3, 400);

    // Mint Operator and KioskViewer sessions.
    let (mint_status, mint_body) = call_once(
        &server,
        "POST",
        "/api/v1/pair/mint",
        "{\"role\":\"Operator\"}",
        None,
    );
    assert_eq!(mint_status, 200, "mint: {mint_body}");
    let mint_json: serde_json::Value =
        serde_json::from_str(&mint_body).unwrap_or_else(|e| panic!("mint json: {e}"));
    let claim_body = serde_json::json!({ "ticket": mint_json["ticket"] }).to_string();
    let (claim_status, claim_body) =
        call_once(&server, "POST", "/api/v1/pair/claim", &claim_body, None);
    assert_eq!(claim_status, 200, "claim: {claim_body}");
    let claim_json: serde_json::Value =
        serde_json::from_str(&claim_body).unwrap_or_else(|e| panic!("claim json: {e}"));
    let op_bearer = claim_json["session_token"]
        .as_str()
        .unwrap_or_else(|| panic!("missing session_token"));

    let (inv_status, inv_body) = call_once(
        &server,
        "POST",
        "/api/v1/workspace/invite",
        "{\"role\":\"KioskViewer\",\"ttl_secs\":60}",
        Some(op_bearer),
    );
    assert_eq!(inv_status, 200, "kiosk invite: {inv_body}");
    let inv_json: serde_json::Value =
        serde_json::from_str(&inv_body).unwrap_or_else(|e| panic!("inv json: {e}"));
    let handoff = inv_json["handoff_path"]
        .as_str()
        .unwrap_or_else(|| panic!("missing handoff_path"));
    let (k_claim_status, k_claim_html) = call_once(&server, "POST", handoff, "", None);
    assert_eq!(k_claim_status, 200);
    let marker = "name=\"session_token\" value=\"";
    let start = k_claim_html
        .find(marker)
        .unwrap_or_else(|| panic!("missing session_token hidden input"))
        + marker.len();
    let end = k_claim_html[start..]
        .find('"')
        .unwrap_or_else(|| panic!("unterminated session_token"))
        + start;
    let kiosk_bearer = &k_claim_html[start..end];

    // KioskViewer cannot patch outliner files.
    let patch_body = serde_json::json!({
        "vault_root": ws.to_string_lossy(),
        "rel_path": "journals/today.md",
        "expected_blake3": vec![0u8; 32],
        "edits": []
    })
    .to_string();
    let (k_patch, _) = call_once(
        &server,
        "POST",
        "/api/v1/outliner/patch",
        &patch_body,
        Some(kiosk_bearer),
    );
    assert_eq!(k_patch, 403);

    // Out-of-workspace vault_root is rejected on both read and write outliner routes.
    let outside_status = serde_json::json!({
        "vault_root": outside.to_string_lossy()
    })
    .to_string();
    let (out_st, _) = call_once(
        &server,
        "POST",
        "/api/v1/outliner/status",
        &outside_status,
        Some(op_bearer),
    );
    assert_eq!(out_st, 403);

    let outside_patch = serde_json::json!({
        "vault_root": outside.to_string_lossy(),
        "rel_path": "journals/today.md",
        "expected_blake3": vec![0u8; 32],
        "edits": []
    })
    .to_string();
    let (out_pa, _) = call_once(
        &server,
        "POST",
        "/api/v1/outliner/patch",
        &outside_patch,
        Some(op_bearer),
    );
    assert_eq!(out_pa, 403);

    // Asset endpoint rejects SVG and traversal before reading files.
    let (svg_st, _) = call_once(
        &server,
        "GET",
        "/api/v1/outliner/asset?path=assets/evil.svg",
        "",
        Some(op_bearer),
    );
    assert_eq!(svg_st, 400);
    let (trav_st, _) = call_once(
        &server,
        "GET",
        "/api/v1/outliner/asset?path=../escape.png",
        "",
        Some(op_bearer),
    );
    assert_eq!(trav_st, 403);

    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&outside);
    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn web_sublime_wave7c_editor_route_fail_closed_unauth_and_hydrates_auth() {
    let base = std::env::temp_dir().join(format!("srx-web-wave7c-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("ws");
    let state_dir = base.join("state");
    fs::create_dir_all(ws.join("src")).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    fs::write(
        ws.join("src/demo.rs"),
        "fn secret_needle() {}\nlet y = secret_needle();\nlet z = 3;\n",
    )
    .unwrap_or_else(|e| panic!("write demo: {e}"));

    let cfg = WebSecurityConfig {
        bind: "127.0.0.1:0".to_owned(),
        egress: EgressTier::AirgapLocal,
        workspace_dir: Some(ws.clone()),
        state_dir: Some(state_dir.clone()),
        ..WebSecurityConfig::default()
    };
    let server = Arc::new(WebServer::bind(cfg).unwrap_or_else(|e| panic!("bind: {e}")));

    // Unauthenticated request stays fail-closed: serves scratch island with zero file content leak.
    let (u_st, u_head, u_body) = call_once_raw(
        &server,
        "GET",
        "/editor?path=src/demo.rs&find=secret_needle",
        "",
        None,
    );
    assert_eq!(u_st, 200);
    assert!(u_head.contains(srx_web::EDITOR_DOCUMENT_CSP));
    assert!(u_body.contains("Scratch island"));
    assert!(!u_body.contains("fn secret_needle()"));

    // Mint Operator session and confirm authenticated request hydrates file + <mark> highlights.
    let (mint_st, mint_body) = call_once(
        &server,
        "POST",
        "/api/v1/pair/mint",
        "{\"role\":\"Operator\"}",
        None,
    );
    assert_eq!(mint_st, 200, "mint: {mint_body}");
    let mint_json: serde_json::Value =
        serde_json::from_str(&mint_body).unwrap_or_else(|e| panic!("mint json: {e}"));
    let claim_req = serde_json::json!({ "ticket": mint_json["ticket"] }).to_string();
    let (claim_st, claim_body) = call_once(&server, "POST", "/api/v1/pair/claim", &claim_req, None);
    assert_eq!(claim_st, 200, "claim: {claim_body}");
    let claim_json: serde_json::Value =
        serde_json::from_str(&claim_body).unwrap_or_else(|e| panic!("claim json: {e}"));
    let op_bearer = claim_json["session_token"]
        .as_str()
        .unwrap_or_else(|| panic!("missing session_token"));

    let (a_st, a_head, a_body) = call_once_raw(
        &server,
        "GET",
        "/editor?path=src/demo.rs&find=secret_needle&goto=2",
        "",
        Some(op_bearer),
    );
    assert_eq!(a_st, 200);
    assert!(a_head.contains(srx_web::EDITOR_DOCUMENT_CSP));
    assert!(a_body.contains("Workspace buffer"));
    assert!(a_body.contains("srx-ed-match-active"));
    assert!(a_body.contains("1/2"));
    assert!(a_body.contains("Ln 2, Col 1"));
    assert!(!a_body.to_ascii_lowercase().contains("<script"));
    assert!(!a_body.to_ascii_lowercase().contains("style=\""));

    let _ = fs::remove_dir_all(&base);
}
