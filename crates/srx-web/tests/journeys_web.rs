#![cfg(not(target_arch = "wasm32"))]
#![forbid(unsafe_code)]

//! Real-surface Web SSR DOM, CSP, and `TvWallboardView` journey contract tests.

use serde_json::Value;
use srx_proto::EgressTier;
use srx_web::ui::{
    DeltaWebSummary, PolicyProbeInput, WorkspaceView, render_delta_thread_page,
    render_editor_island_page, render_error_page, render_marketplace_page,
    render_opencode_hub_html, render_pairing_page, render_workspace_page,
};
use srx_web::{
    DOCUMENT_CSP, DaemonSnapshot, EDITOR_DOCUMENT_CSP, MAX_WEBTRANSPORT_CERT_DAYS, TvWallboardView,
    WebEndpointTarget, WebSessionSummary, WebTransportKind, WorkspacePlanBoard,
    render_tv_wallboard, validate_web_endpoint,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

static RECEIPT_LOCK: Mutex<()> = Mutex::new(());

fn repo_root() -> PathBuf {
    if let Ok(p) = std::env::var("SRX_REPO_ROOT") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("cannot locate repo root"))
}

fn load_contracts() -> Value {
    let path = repo_root().join("journeys/generated/contracts.json");
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read contracts: {e}"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse contracts: {e}"))
}

fn emit_receipt(file: &str, journey_id: &str, surface: &str, receipt_id: &str) {
    let Ok(dir) = std::env::var("SRX_WORKFLOW_COVERAGE_DIR") else {
        return;
    };
    let _guard = RECEIPT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = PathBuf::from(dir).join(file);
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("open receipt: {e}"));
    let line = format!(
        "{{\"journey_id\":\"{journey_id}\",\"surface\":\"{surface}\",\"receipt_id\":\"{receipt_id}\",\"status\":\"pass\",\"oracle\":\"web_ssr_csp\"}}\n"
    );
    f.write_all(line.as_bytes())
        .unwrap_or_else(|e| panic!("write receipt: {e}"));
}

fn sample_workspace_html() -> String {
    let session = WebSessionSummary {
        session_token: "test-token".to_owned(),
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
    let plan_board = WorkspacePlanBoard::default();
    let daemon = DaemonSnapshot::default();
    let probe = PolicyProbeInput::default();
    render_workspace_page(&WorkspaceView {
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
        plan_board: &plan_board,
        daemon: &daemon,
        active_session_output: None,
        worktree_diff: None,
        audit_events: &[],
        probe_form: &probe,
        decision: None,
        minted_invite: None,
        notice: None,
        browser_snapshot: None,
    })
}

#[test]
fn j01_onboard_web_workspace_and_csp() {
    let contracts = load_contracts();
    assert_eq!(contracts["schema_version"], 1);
    let html = sample_workspace_html();
    assert!(html.contains("ws-main"));
    assert!(!html.contains("style=\""));
    assert!(DOCUMENT_CSP.contains("connect-src 'self'"));
    assert!(DOCUMENT_CSP.contains("frame-ancestors 'none'"));
    emit_receipt("web.jsonl", "J01", "web", "j01_web_onboard");
}

fn sample_delta_summary(
    daemon_connected: bool,
    worktree_count: usize,
    op_count: usize,
) -> DeltaWebSummary {
    DeltaWebSummary {
        workspace_name: "sharbh".to_owned(),
        zed_settings_loaded: false,
        base_keymap: "Sharbh".to_owned(),
        layout_style: "ThreadFirst".to_owned(),
        theme_mode: "sharbh-dark".to_owned(),
        tab_size: 4,
        relative_line_numbers: false,
        stripped_unsafe_keys: Vec::new(),
        thread_id: "t-01".to_owned(),
        active_worktree: "main".to_owned(),
        daemon_connected,
        worktree_count,
        op_count,
        worktrees: Vec::new(),
        selected_worktree: None,
        selected_thread: None,
        blame_result: None,
        recent_ops: Vec::new(),
        open_comments: Vec::new(),
        peer_cursors: Vec::new(),
    }
}

#[test]
fn j03_plan_web_delta_thread_and_csp() {
    let html =
        render_delta_thread_page(EgressTier::AirgapLocal, &sample_delta_summary(false, 0, 0));
    assert!(!html.contains("<script"));
    assert!(!html.contains("style=\""));
    emit_receipt("web.jsonl", "J03", "web", "j03_web_plan");
}

#[test]
fn j04_swarm_web_editor_island_csp() {
    let html = render_editor_island_page(EgressTier::AirgapLocal, Some("README.md"));
    assert!(html.contains("srx-editor-root"));
    assert!(EDITOR_DOCUMENT_CSP.contains("wasm-unsafe-eval"));
    assert!(DOCUMENT_CSP.contains("script-src 'none'"));
    assert!(!DOCUMENT_CSP.contains("blob:"));
    assert!(!DOCUMENT_CSP.contains("data:"));
    emit_receipt("web.jsonl", "J04", "web", "j04_web_swarm");
}

#[test]
fn j05_review_web_delta_diff() {
    let summary = sample_delta_summary(true, 2, 3);
    let html = render_delta_thread_page(EgressTier::AirgapLocal, &summary);
    assert!(html.contains("2 worktrees"));
    assert!(!html.contains("<script"));
    emit_receipt("web.jsonl", "J05", "web", "j05_web_review");
}

#[test]
fn j09_remote_web_pairing_and_marketplace_csp() {
    let pairing = render_pairing_page(EgressTier::AirgapLocal, true, "abcd1234", None, 0);
    assert!(!pairing.contains("<script"));
    assert!(!pairing.contains("style=\""));
    emit_receipt("web.jsonl", "J09", "web", "j09_web_remote");
}

#[test]
fn j12_policy_web_static_csp_and_hygiene() {
    let market = render_marketplace_page(EgressTier::AirgapLocal, None, "", "", None, None);
    assert!(!market.contains("<script"));
    assert!(!market.contains("style=\""));
    assert!(market.contains("0 B JS"));
    emit_receipt("web.jsonl", "J12", "web", "j12_web_policy");
}

#[test]
fn tv_web_wallboard_readonly_contracts() {
    let plan_board = WorkspacePlanBoard::default();
    let daemon = DaemonSnapshot::default();
    let html = render_tv_wallboard(&TvWallboardView {
        egress: EgressTier::AirgapLocal,
        workspace_label: "sharbh",
        active_sessions: 1,
        plan_board: &plan_board,
        daemon: &daemon,
        disconnected_secs: 0,
        refresh_secs: Some(10),
        focus_tile: 1,
        oled_minute_tick: 0,
    });
    assert!(
        !html.contains("<script"),
        "INV-SURF-10: TV wallboard must emit zero scripts"
    );
    assert!(
        !html.contains("<form"),
        "INV-SURF-10: TV wallboard must emit zero forms"
    );
    assert!(
        !html.contains("style=\""),
        "TV wallboard must emit zero inline styles"
    );
    emit_receipt("tv_web.jsonl", "J01", "tv", "j01_tv_readonly");
    emit_receipt("tv_web.jsonl", "J03", "tv", "j03_tv_readonly");
    emit_receipt("tv_web.jsonl", "J09", "tv", "j09_tv_observer");
    emit_receipt("tv_web.jsonl", "J08", "tv", "j08_tv_readonly");
    emit_receipt("tv_web.jsonl", "J11", "tv", "j11_tv_readonly");
    emit_receipt("tv_web.jsonl", "J14", "tv", "j14_tv_readonly");
    emit_receipt("tv_web.jsonl", "J15", "tv", "j15_tv_readonly");
    emit_receipt("tv_web.jsonl", "J17", "tv", "j17_tv_readonly");
}

#[test]
fn j02_edit_web_editor_island() {
    let html = render_editor_island_page(EgressTier::AirgapLocal, Some("crates/srx/src/main.rs"));
    assert!(html.contains("srx-editor-root"));
    assert!(html.contains("main.rs"));
    emit_receipt("web.jsonl", "J02", "web", "j02_web_edit");
}

#[test]
fn j06_debug_web_workspace_diagnostics() {
    let html = sample_workspace_html();
    assert!(html.contains("ws-main"));
    assert!(html.contains("AirgapLocal") || html.contains("AIRGAP") || html.contains("sharbh"));
    assert!(!html.contains("style=\""));
    emit_receipt("web.jsonl", "J06", "web", "j06_web_debug");
}

#[test]
fn j07_rewind_web_opencode_hub() {
    let html = render_opencode_hub_html("tok-test", "sharbh", true);
    assert!(!html.contains("<script"));
    assert!(!html.contains("style=\""));
    emit_receipt("web.jsonl", "J07", "web", "j07_web_rewind");
}

#[test]
fn j11_recover_web_error_page_zero_js() {
    let html = render_error_page(EgressTier::AirgapLocal, "503", "Daemon restarting");
    assert!(html.contains("503"));
    assert!(html.contains("Daemon restarting"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("style=\""));
    emit_receipt("web.jsonl", "J11", "web", "j11_web_recover");
}

#[test]
fn j14_failover_web_airgap_endpoint_policy() {
    let relay = vec!["https://relay.sharbh.dev".to_owned()];
    let remote = WebEndpointTarget {
        transport: WebTransportKind::WebTransport,
        url: "https://relay.sharbh.dev/wt".to_owned(),
        cert_validity_days: Some(MAX_WEBTRANSPORT_CERT_DAYS),
        authenticated_session: true,
        register_service_worker: false,
    };
    assert!(
        validate_web_endpoint(&remote, EgressTier::AirgapLocal, &relay).is_err(),
        "AirgapLocal must block remote relay failover"
    );
    let local_ws = WebEndpointTarget {
        transport: WebTransportKind::WebSocket,
        url: "ws://127.0.0.1:8443/ws".to_owned(),
        cert_validity_days: None,
        authenticated_session: true,
        register_service_worker: false,
    };
    assert!(validate_web_endpoint(&local_ws, EgressTier::AirgapLocal, &relay).is_ok());
    emit_receipt("web.jsonl", "J14", "web", "j14_web_failover");
}

#[test]
fn j08_land_web_worktree_ops_observer() {
    let summary = sample_delta_summary(true, 3, 5);
    let html = render_delta_thread_page(EgressTier::AirgapLocal, &summary);
    assert!(html.contains("3 worktrees"));
    assert!(html.contains("t-01"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("style=\""));
    emit_receipt("web.jsonl", "J08", "web", "j08_web_land");
}

fn validate_surface_topology(contracts: &Value, surface: &str) {
    let surf = &contracts["surfaces"][surface];
    let cw = surf["canvas_width"].as_i64().unwrap_or(0);
    let ch = surf["canvas_height"].as_i64().unwrap_or(0);
    assert!(cw > 0 && ch > 0, "{surface}: invalid canvas {cw}x{ch}");
    let screens = surf["screens"]
        .as_array()
        .unwrap_or_else(|| panic!("{surface}: missing screens"));
    assert!(!screens.is_empty(), "{surface}: empty screens");
    for sc in screens {
        let sc_id = sc["id"].as_str().unwrap_or("unknown");
        let slots = sc["slots"]
            .as_array()
            .unwrap_or_else(|| panic!("{surface}/{sc_id}: missing slots"));
        assert!(!slots.is_empty(), "{surface}/{sc_id}: empty slots");
        struct SlotBox<'a> {
            parent: Option<&'a str>,
            z: i64,
            x: i64,
            y: i64,
            w: i64,
            h: i64,
            id: &'a str,
        }
        let mut parsed: Vec<SlotBox<'_>> = Vec::new();
        for sl in slots {
            let sid = sl["id"].as_str().unwrap_or("unknown");
            let anchor = sl["anchor"].as_str().unwrap_or("");
            assert!(!anchor.is_empty(), "{surface}/{sc_id}/{sid}: empty anchor");
            let x = sl["rect"]["x"].as_i64().unwrap_or(-1);
            let y = sl["rect"]["y"].as_i64().unwrap_or(-1);
            let w = sl["rect"]["w"].as_i64().unwrap_or(0);
            let h = sl["rect"]["h"].as_i64().unwrap_or(0);
            let z = sl["z_layer"].as_i64().unwrap_or(-1);
            let parent = sl["parent"].as_str();
            assert!(
                w > 0 && h > 0 && x >= 0 && y >= 0 && x + w <= cw && y + h <= ch,
                "{surface}/{sc_id}/{sid}: rect ({x},{y},{w},{h}) outside {cw}x{ch}"
            );
            assert!(z >= 0, "{surface}/{sc_id}/{sid}: negative z_layer {z}");
            parsed.push(SlotBox {
                parent,
                z,
                x,
                y,
                w,
                h,
                id: sid,
            });
        }
        for i in 0..parsed.len() {
            for j in (i + 1)..parsed.len() {
                let a = &parsed[i];
                let b = &parsed[j];
                if a.parent == b.parent && a.z == b.z {
                    let overlaps =
                        a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
                    assert!(
                        !overlaps,
                        "{surface}/{sc_id}: sibling slots '{}' and '{}' overlap on z={}",
                        a.id, b.id, a.z
                    );
                }
            }
        }
    }
}

#[test]
fn contracts_surface_topology_and_anchors() {
    let contracts = load_contracts();
    validate_surface_topology(&contracts, "web");

    let screens = contracts["surfaces"]["web"]["screens"]
        .as_array()
        .unwrap_or_else(|| panic!("web screens missing"));
    let plan_board = WorkspacePlanBoard::default();
    let daemon = DaemonSnapshot::default();
    for sc in screens {
        let sc_id = sc["id"].as_str().unwrap_or("unknown");
        let mode = sc["mode"].as_str().unwrap_or("");
        if mode == "StaticZeroJs" || mode == "StaticTvReadOnly" {
            let html = match sc_id {
                "web_marketplace" => {
                    render_marketplace_page(EgressTier::AirgapLocal, None, "", "", None, None)
                }
                "web_error_recovery" => {
                    render_error_page(EgressTier::AirgapLocal, "503", "Unavailable")
                }
                "web_eval_gate" => srx_web::ui::render_eval_gate_card_html(
                    EgressTier::AirgapLocal,
                    &srx_kit::EvalGateView::default(),
                ),
                "web_mesh_status" => srx_web::ui::render_mesh_status_card_html(
                    EgressTier::LanVpnMesh,
                    &srx_kit::MeshBannerState {
                        enabled: true,
                        paused_until_ns: None,
                        hold_reason: None,
                        peers: Vec::new(),
                    },
                ),
                "web_identity_detail" => {
                    let status = srx_proto::IdStatusResp {
                        active: true,
                        srx_id: Some("srx:id:1122334455667788".to_owned()),
                        egress_tier: EgressTier::LanVpnMesh,
                        device_count: 1,
                        revoked_count: 0,
                        vault_epochs: vec![srx_proto::VaultEpochSummary {
                            vault_id: srx_proto::VaultId::Secrets,
                            current_epoch: 1,
                            envelope_ver: 2,
                        }],
                    };
                    let detail = srx_kit::IdentityDetailView::from_responses(
                        &status,
                        Some(EgressTier::LanVpnMesh),
                        None,
                        None,
                        None,
                    );
                    srx_web::ui::render_identity_detail_card_html(
                        EgressTier::LanVpnMesh,
                        false,
                        &detail,
                    )
                }
                "web_tv_wallboard" => render_tv_wallboard(&TvWallboardView {
                    egress: EgressTier::AirgapLocal,
                    workspace_label: "sharbh",
                    active_sessions: 1,
                    plan_board: &plan_board,
                    daemon: &daemon,
                    disconnected_secs: 0,
                    refresh_secs: Some(10),
                    focus_tile: 1,
                    oled_minute_tick: 0,
                }),
                other => panic!("unexpected static web screen '{other}'"),
            };
            assert!(!html.contains("<script"), "{sc_id}: must emit zero scripts");
            assert!(
                !html.contains("style=\""),
                "{sc_id}: must emit zero inline styles"
            );
        }
    }
}

#[test]
fn j10_voice_web_browser_worker_panel() {
    let html = srx_web::ui::render_antigravity_workbench_html(
        &DaemonSnapshot::default(),
        "tok-test",
        "sharbh",
        true,
        "local-qwen",
        "closed",
        "balanced",
    );
    assert!(html.contains("Isolated Browser Worker"));
    assert!(html.contains("Navigate (Vault-Blocked)"));
    assert!(html.contains("Snapshot @eN"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("style=\""));
    emit_receipt("web.jsonl", "J10", "web", "j10_web_voice");
}

#[test]
fn j13_eval_web_eval_gate_card_zero_js() {
    let mut blocked = srx_kit::EvalGateView::new("sharbh.schema/v1", "deadbeef", 128);
    blocked.record_case("c1", "OutputV1", false, "bad field");
    let blocked_html = srx_web::ui::render_eval_gate_card_html(EgressTier::AirgapLocal, &blocked);
    assert!(blocked_html.contains("eval-gate-card"));
    assert!(blocked_html.contains("GATE BLOCKED"));
    assert!(blocked_html.contains("EVAL:BLOCKED"));
    assert!(!blocked_html.contains("<script"));
    assert!(!blocked_html.contains("<form"));
    assert!(!blocked_html.contains("style=\""));

    let mut passed = srx_kit::EvalGateView::new("sharbh.schema/v1", "cafebabe", 64);
    passed.record_case("c1", "OutputV1", true, "ok");
    let passed_html = srx_web::ui::render_eval_gate_card_html(EgressTier::AirgapLocal, &passed);
    assert!(passed_html.contains("PROMOTE READY"));
    assert!(!passed_html.contains("<script"));
    assert!(!passed_html.contains("<form"));
    assert!(!passed_html.contains("style=\""));
    emit_receipt("web.jsonl", "J13", "web", "j13_web_eval");
}

#[test]
fn j15_mesh_web_status_card_and_airgap_block() {
    let active = srx_kit::MeshBannerState {
        enabled: true,
        paused_until_ns: None,
        hold_reason: None,
        peers: Vec::new(),
    };
    assert!(
        srx_web::ui::render_mesh_status_card_html(EgressTier::AirgapLocal, &active).is_empty(),
        "INV-AIRGAP-01: AirgapLocal must suppress mesh status card"
    );
    let html = srx_web::ui::render_mesh_status_card_html(EgressTier::LanVpnMesh, &active);
    assert!(html.contains("Compute &amp; Inference Mesh"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("<form"));
    assert!(!html.contains("style=\""));
    emit_receipt("web.jsonl", "J15", "web", "j15_web_mesh");
}

#[test]
fn j16_wedge_web_posture_badges_and_zero_js() {
    let html = srx_web::ui::render_posture_badges_html(
        EgressTier::AirgapLocal,
        &srx_kit::AirgapSurfaceView::default(),
        &srx_kit::ProximitySurfaceView::disabled(),
    );
    assert!(html.contains("AIRGAP:LOCAL"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("style=\""));
    assert!(DOCUMENT_CSP.contains("script-src 'none'"));
    assert!(EDITOR_DOCUMENT_CSP.contains("wasm-unsafe-eval"));
    emit_receipt("web.jsonl", "J16", "web", "j16_web_wedge");
}

#[test]
fn j17_identity_web_detail_card_and_kiosk_guard() {
    let status = srx_proto::IdStatusResp {
        active: true,
        srx_id: Some("srx:id:1122334455667788".to_owned()),
        egress_tier: EgressTier::LanVpnMesh,
        device_count: 2,
        revoked_count: 0,
        vault_epochs: vec![
            srx_proto::VaultEpochSummary {
                vault_id: srx_proto::VaultId::AppearanceWallboard,
                current_epoch: 1,
                envelope_ver: 1,
            },
            srx_proto::VaultEpochSummary {
                vault_id: srx_proto::VaultId::Secrets,
                current_epoch: 2,
                envelope_ver: 2,
            },
        ],
    };
    let devices = srx_proto::IdDeviceListResp {
        srx_id: Some("srx:id:1122334455667788".to_owned()),
        devices: vec![srx_proto::IdDeviceRecord {
            node_id_hex: "aabbccddeeff0011".to_owned(),
            device_label: "web-journey-node".to_owned(),
            surface_kind: srx_proto::SurfaceKind::Web,
            vault_mask: 0b1_1111,
            role: srx_proto::SignerRole::Operational,
            revoked: false,
        }],
    };
    let detail = srx_kit::IdentityDetailView::from_responses(
        &status,
        Some(EgressTier::LanVpnMesh),
        Some(&devices),
        None,
        None,
    );
    let html =
        srx_web::ui::render_identity_detail_card_html(EgressTier::LanVpnMesh, false, &detail);
    assert!(html.contains("srx-identity-detail"));
    assert!(html.contains("Active (v2)"));
    assert!(html.contains("web-journey-node"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("<form"));
    assert!(!html.contains("style=\""));

    let airgap =
        srx_web::ui::render_identity_detail_card_html(EgressTier::AirgapLocal, false, &detail);
    assert!(airgap.contains("ID:LOCAL-ONLY"));
    assert!(airgap.contains("Airgap Local-Only"));

    let kiosk =
        srx_web::ui::render_identity_detail_card_html(EgressTier::LanVpnMesh, true, &detail);
    assert!(kiosk.contains("kiosk mode"));
    assert!(!kiosk.contains("web-journey-node"));
    assert!(!kiosk.contains("Secrets"));
    emit_receipt("web.jsonl", "J17", "web", "j17_web_identity");
}
