#![cfg(feature = "gpui-headless")]
#![forbid(unsafe_code)]

//! Real-surface GPUI headless journey contract tests (`journeys/generated/contracts.json`).

use gpui::{
    Bounds, EntityInputHandler, Modifiers, Pixels, Point, TestAppContext, VisualTestContext, point,
    px, size,
};
use serde_json::Value;
use srx_icons::theme::ThemeId;
use srx_kit::hotexit::{
    HOT_EXIT_SCHEMA_VERSION, HotExitDeltaEntry, HotExitManifest, decode_manifest,
    encode_manifest_checked,
};
use srx_kit::{APPROVAL_ESC_MICRO_HINT, WorkspaceMode};
use srx_ui::gpui_app::{InputTarget, MainStageOverlay, SharbhDesktopView};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

static RECEIPT_LOCK: Mutex<()> = Mutex::new(());
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse contracts.json: {e}"))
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
        .unwrap_or_else(|e| panic!("open receipt {}: {e}", path.display()));
    let line = format!(
        "{{\"journey_id\":\"{journey_id}\",\"surface\":\"{surface}\",\"receipt_id\":\"{receipt_id}\",\"status\":\"pass\",\"oracle\":\"gpui_visual\"}}\n"
    );
    f.write_all(line.as_bytes())
        .unwrap_or_else(|e| panic!("write receipt: {e}"));
}

fn must_bounds(vcx: &mut VisualTestContext, selector: &'static str) -> Bounds<Pixels> {
    let b = vcx
        .debug_bounds(selector)
        .unwrap_or_else(|| panic!("[WF:desktop:{selector}] missing debug_bounds"));
    assert!(
        f32::from(b.size.width) > 0.0 && f32::from(b.size.height) > 0.0,
        "[WF:desktop:{selector}] zero-size bounds {b:?}"
    );
    b
}

fn center(b: Bounds<Pixels>) -> Point<Pixels> {
    point(
        b.origin.x + b.size.width * 0.5,
        b.origin.y + b.size.height * 0.5,
    )
}

fn open_view(
    cx: &mut TestAppContext,
    kiosk_tv: bool,
) -> (gpui::Entity<SharbhDesktopView>, &mut VisualTestContext) {
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view =
            SharbhDesktopView::with_workspace(None, None, kiosk_tv, ThemeId::SharbhDark, false);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    (view, vcx)
}

#[test]
fn j01_onboard_desktop_bounds_and_modes() {
    let contracts = load_contracts();
    assert_eq!(contracts["schema_version"], 1);
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);

    let root = must_bounds(vcx, "sharbh-desktop-root");
    assert!(f32::from(root.size.width) >= 1350.0);
    let _ = must_bounds(vcx, "btn-titlebar-palette");
    let _ = must_bounds(vcx, "btn-rail-toggle");
    let _ = must_bounds(vcx, "status-trust-badge");
    let ide_btn = must_bounds(vcx, "btn-mode-ide");
    vcx.simulate_click(center(ide_btn), Modifiers::none());
    vcx.run_until_parked();
    let mode = view.read_with(vcx, |v, _| v.shell.layout.mode);
    assert_eq!(mode, WorkspaceMode::IdeFull);
    let _ = must_bounds(vcx, "btn-inspector-toggle");
    let _ = must_bounds(vcx, "status-morph-chip");

    emit_receipt("desktop.jsonl", "J01", "desktop", "j01_desktop_onboard");
}

#[test]
fn j03_plan_safety_capsule_blocks_escape() {
    let contracts = load_contracts();
    assert!(
        contracts["journeys"]
            .as_array()
            .is_some_and(|a| a.len() == 17)
    );
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);

    view.update(vcx, |v, cx| {
        v.open_approval_capsule();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let _ = must_bounds(vcx, "safety-capsule-scrim");
    let card = must_bounds(vcx, "safety-capsule-card");
    assert!(f32::from(card.size.width) >= 500.0);

    // Forbidden transition VER-SURF-27: Esc must NOT dismiss SafetyCapsuleCard.
    let handled = view.update(vcx, |v, cx| {
        let h = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
        h
    });
    let _ = handled;
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let (still_open, hint_visible) = view.read_with(vcx, |v, _| {
        (v.approval_capsule_open, v.approval_esc_hint_visible)
    });
    assert!(
        still_open,
        "VER-SURF-27: Escape must not close SafetyCapsuleCard"
    );
    assert!(hint_visible, "Esc micro-hint must become visible");
    let _ = must_bounds(vcx, "capsule-esc-hint");
    assert!(!APPROVAL_ESC_MICRO_HINT.is_empty());

    // Re-read minimize button bounds after Esc micro-hint shifts the centered card.
    let min_btn = must_bounds(vcx, "capsule-btn-minimize");
    vcx.simulate_click(center(min_btn), Modifiers::none());
    vcx.run_until_parked();
    let minimized = view.read_with(vcx, |v, _| !v.approval_capsule_open);
    assert!(minimized, "Minimize button must minimize capsule");

    emit_receipt("desktop.jsonl", "J03", "desktop", "j03_desktop_capsule");
}

#[test]
fn j04_swarm_desktop_overlays_and_mode_morph() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);

    let palette_btn = must_bounds(vcx, "btn-titlebar-palette");
    vcx.simulate_click(center(palette_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let pcard = must_bounds(vcx, "palette-card");
    vcx.simulate_click(
        point(pcard.origin.x + px(40.0), pcard.origin.y + px(20.0)),
        Modifiers::none(),
    );
    vcx.run_until_parked();
    assert!(view.read_with(vcx, |v, _| v.palette_open));
    vcx.simulate_click(point(px(16.0), px(16.0)), Modifiers::none());
    vcx.run_until_parked();
    assert!(view.read_with(vcx, |v, _| !v.palette_open));

    let settings_btn = must_bounds(vcx, "btn-settings-toggle");
    vcx.simulate_click(center(settings_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let _ = must_bounds(vcx, "settings-card");

    emit_receipt("desktop.jsonl", "J04", "desktop", "j04_desktop_swarm");
}

#[test]
fn j05_review_desktop_inspector_and_tabs() {
    let mut cx = TestAppContext::single();
    let (_view, vcx) = open_view(&mut cx, false);

    let insp_btn = must_bounds(vcx, "btn-inspector-toggle");
    vcx.simulate_click(center(insp_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let _ = must_bounds(vcx, "btn-inspector-toggle");

    emit_receipt("desktop.jsonl", "J05", "desktop", "j05_desktop_review");
}

#[test]
fn j09_remote_desktop_settings_and_beacon() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);

    let settings_btn = must_bounds(vcx, "btn-settings-toggle");
    vcx.simulate_click(center(settings_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let scard = must_bounds(vcx, "settings-card");
    vcx.simulate_click(
        point(scard.origin.x + px(40.0), scard.origin.y + px(20.0)),
        Modifiers::none(),
    );
    vcx.run_until_parked();
    assert!(view.read_with(vcx, |v, _| v.settings_open));

    emit_receipt("desktop.jsonl", "J09", "desktop", "j09_desktop_remote");
}

#[test]
fn j12_policy_desktop_morph_popover_and_status() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);

    let chip = must_bounds(vcx, "status-morph-chip");
    vcx.simulate_click(center(chip), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(view.read_with(vcx, |v, _| v.morph_popover_open));
    let _ = must_bounds(vcx, "morph-popover-overlay");

    emit_receipt("desktop.jsonl", "J12", "desktop", "j12_desktop_policy");
}

#[test]
fn j04_tv_kiosk_gpui_overscan_and_readonly() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, true);

    let root = must_bounds(vcx, "sharbh-tv-kiosk-root");
    let safe = must_bounds(vcx, "tv-wallboard-safe-frame");
    assert!(f32::from(safe.size.width) <= f32::from(root.size.width));
    assert!(f32::from(safe.size.height) <= f32::from(root.size.height));
    let _ = must_bounds(vcx, "tv-tile-1");

    // INV-SURF-10: TV Kiosk must reject mutating palette actions.
    let res = view.update(vcx, |v, _| {
        v.execute_palette_action("workspace: toggle trust")
    });
    assert!(res.is_err(), "INV-SURF-10: TV kiosk must stay read-only");

    emit_receipt("tv_gpui.jsonl", "J04", "tv", "j04_tv_gpui_observer");
    emit_receipt("tv_gpui.jsonl", "J12", "tv", "j12_tv_readonly");
    emit_receipt("tv_gpui.jsonl", "J02", "tv", "j02_tv_readonly");
    emit_receipt("tv_gpui.jsonl", "J06", "tv", "j06_tv_readonly");
    emit_receipt("tv_gpui.jsonl", "J07", "tv", "j07_tv_readonly");
    emit_receipt("tv_gpui.jsonl", "J16", "tv", "j16_tv_readonly");
}

#[test]
fn j02_edit_desktop_tabs_and_ime() {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("srx-ui-journeys-j02-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    assert!(fs::write(dir.join("a.rs"), "fn alpha() {}\n").is_ok());
    assert!(fs::write(dir.join("b.rs"), "fn beta() {}\n").is_ok());

    let mut cx = TestAppContext::single();
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view = SharbhDesktopView::with_workspace(
            None,
            Some(dir.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    view.update(vcx, |v, cx| {
        assert!(v.open_workspace_file("a.rs").is_ok(), "open a.rs");
        assert!(v.open_workspace_file("b.rs").is_ok(), "open b.rs");
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        assert!(v.focus_input(InputTarget::EditorCanvas).is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let close_a = must_bounds(vcx, "code-tab-close-a.rs");
    vcx.simulate_click(center(close_a), Modifiers::none());
    vcx.run_until_parked();
    let still_has_a = view.read_with(vcx, |v, _| v.open_tabs.iter().any(|t| t == "a.rs"));
    assert!(!still_has_a, "closing tab a.rs must not reopen it");

    let accepts =
        vcx.update(|window, cx| view.update(cx, |v, cx| v.accepts_text_input(window, cx)));
    assert!(accepts, "EditorCanvas must accept IME input");
    let _ = fs::remove_dir_all(&dir);
    emit_receipt("desktop.jsonl", "J02", "desktop", "j02_desktop_edit");
}

#[test]
fn j06_debug_desktop_problems_and_inspector() {
    let mut cx = TestAppContext::single();
    let (_view, vcx) = open_view(&mut cx, false);
    let root = must_bounds(vcx, "sharbh-desktop-root");
    let problems = must_bounds(vcx, "status-problems-count");
    let insp = must_bounds(vcx, "btn-inspector-toggle");
    assert!(f32::from(problems.origin.y + problems.size.height) <= f32::from(root.size.height));
    assert!(f32::from(insp.origin.x + insp.size.width) <= f32::from(root.size.width));
    assert!(
        f32::from(problems.origin.y) >= f32::from(insp.origin.y + insp.size.height),
        "status-problems-count must sit below titlebar inspector toggle"
    );
    emit_receipt("desktop.jsonl", "J06", "desktop", "j06_desktop_debug");
}

#[test]
fn j07_rewind_desktop_mode_and_focus_restore() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);
    view.update(vcx, |v, cx| {
        v.active_input = InputTarget::ChatComposer;
        v.open_morph_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(view.read_with(vcx, |v, _| v.morph_popover_open));
    let handled = view.update(vcx, |v, cx| {
        let h = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
        h
    });
    assert!(handled, "Esc must close morph popover");
    vcx.run_until_parked();
    let (open, target) = view.read_with(vcx, |v, _| (v.morph_popover_open, v.active_input));
    assert!(!open);
    assert_eq!(target, InputTarget::ChatComposer);
    emit_receipt("desktop.jsonl", "J07", "desktop", "j07_desktop_rewind");
}

#[test]
fn j11_recover_desktop_hotexit_and_resize() {
    let manifest = HotExitManifest {
        schema_version: HOT_EXIT_SCHEMA_VERSION,
        profile_hash: "0123abcd".to_owned(),
        entries: vec![HotExitDeltaEntry {
            doc_id: "doc-1".to_owned(),
            path: Some("src/lib.rs".to_owned()),
            base_blake3_hex: "00".repeat(32),
            delta_bytes: b"pub fn recovered() {}\n".to_vec(),
            updated_unix_ms: 1_000,
        }],
    };
    let encoded = encode_manifest_checked(&manifest, 64 * 1024)
        .unwrap_or_else(|e| panic!("encode hotexit: {e}"));
    let decoded = decode_manifest(&encoded).unwrap_or_else(|e| panic!("decode hotexit: {e}"));
    assert_eq!(decoded, manifest);

    let mut cx = TestAppContext::single();
    let (_view, vcx) = open_view(&mut cx, false);
    for (w, h) in [(320.0, 240.0), (800.0, 600.0), (1360.0, 860.0)] {
        vcx.simulate_resize(size(px(w), px(h)));
        vcx.run_until_parked();
        assert!(vcx.refresh().is_ok(), "headless resize failed at {w}x{h}");
    }
    emit_receipt("desktop.jsonl", "J11", "desktop", "j11_desktop_recover");
}

#[test]
fn j14_failover_desktop_trust_and_settings() {
    let contracts = load_contracts();
    let screens = contracts["surfaces"]["desktop"]["screens"]
        .as_array()
        .unwrap_or_else(|| panic!("desktop screens missing"));
    assert!(screens.len() >= 9, "expected >= 9 desktop wireframes");

    let mut cx = TestAppContext::single();
    let (_view, vcx) = open_view(&mut cx, false);
    let _ = must_bounds(vcx, "status-trust-badge");
    let settings_btn = must_bounds(vcx, "btn-settings-toggle");
    vcx.simulate_click(center(settings_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let _ = must_bounds(vcx, "settings-card");
    emit_receipt("desktop.jsonl", "J14", "desktop", "j14_desktop_failover");
}

#[test]
fn j08_land_desktop_diff_inspector_observer() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);

    let ide_btn = must_bounds(vcx, "btn-mode-ide");
    vcx.simulate_click(center(ide_btn), Modifiers::none());
    vcx.run_until_parked();
    assert_eq!(
        view.read_with(vcx, |v, _| v.shell.layout.mode),
        WorkspaceMode::IdeFull
    );

    let insp_btn = must_bounds(vcx, "btn-inspector-toggle");
    vcx.simulate_click(center(insp_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let _ = must_bounds(vcx, "btn-inspector-toggle");
    let _ = must_bounds(vcx, "status-problems-count");
    let _ = must_bounds(vcx, "status-trust-badge");
    emit_receipt("desktop.jsonl", "J08", "desktop", "j08_desktop_land");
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
    validate_surface_topology(&contracts, "desktop");

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);

    // ThreadFirst anchors.
    for sel in [
        "btn-titlebar-palette",
        "btn-rail-toggle",
        "btn-mode-thread",
        "status-trust-badge",
    ] {
        let _ = must_bounds(vcx, sel);
    }

    // IdeFull and diff_review anchors.
    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    for sel in [
        "btn-mode-ide",
        "btn-rail-toggle",
        "sharbh-desktop-root",
        "btn-inspector-toggle",
        "status-morph-chip",
        "status-problems-count",
    ] {
        let _ = must_bounds(vcx, sel);
    }

    // Palette overlay.
    let palette_btn = must_bounds(vcx, "btn-titlebar-palette");
    vcx.simulate_click(center(palette_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let _ = must_bounds(vcx, "palette-card");
    view.update(vcx, |v, cx| {
        let _ = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
    });
    vcx.run_until_parked();

    // Settings overlay.
    let settings_btn = must_bounds(vcx, "btn-settings-toggle");
    vcx.simulate_click(center(settings_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let _ = must_bounds(vcx, "settings-card");
    view.update(vcx, |v, cx| {
        let _ = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
    });
    vcx.run_until_parked();

    // Morph popover overlay.
    view.update(vcx, |v, cx| {
        v.open_morph_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let _ = must_bounds(vcx, "morph-popover-overlay");
    view.update(vcx, |v, cx| {
        let _ = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
    });
    vcx.run_until_parked();

    // SafetyCapsule overlay (with Esc micro-hint visible).
    view.update(vcx, |v, cx| {
        v.open_approval_capsule();
        let _ = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    for sel in [
        "safety-capsule-scrim",
        "safety-capsule-card",
        "capsule-btn-minimize",
        "capsule-esc-hint",
    ] {
        let _ = must_bounds(vcx, sel);
    }

    // TV Kiosk anchors.
    let mut tv_cx = TestAppContext::single();
    let (_tv_view, tv_vcx) = open_view(&mut tv_cx, true);
    for sel in ["sharbh-tv-kiosk-root", "tv-wallboard-safe-frame"] {
        let _ = must_bounds(tv_vcx, sel);
    }

    // Browser QA tab anchors.
    let mut br_cx = TestAppContext::single();
    let (br_view, br_vcx) = open_view(&mut br_cx, false);
    br_view.update(br_vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        assert!(v.open_tool(srx_kit::ToolId::Browser).is_ok());
        cx.notify();
    });
    br_vcx.run_until_parked();
    assert!(br_vcx.refresh().is_ok());
    for sel in ["browser-qa-tab", "input-browser-url", "btn-browser-open"] {
        let _ = must_bounds(br_vcx, sel);
    }

    // Eval Gate tab anchors.
    br_view.update(br_vcx, |v, cx| {
        v.open_stage_overlay(MainStageOverlay::Eval);
        cx.notify();
    });
    br_vcx.run_until_parked();
    assert!(br_vcx.refresh().is_ok());
    for sel in [
        "eval-gate-panel",
        "eval-grammar-header",
        "eval-gate-verdict",
    ] {
        let _ = must_bounds(br_vcx, sel);
    }
}

#[test]
fn j10_voice_desktop_browser_qa_and_gate() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        assert!(v.open_tool(srx_kit::ToolId::Browser).is_ok());
        assert!(v.focus_input(InputTarget::BrowserUrl).is_ok());
        assert!(v.oc.settings.voice_safety_gate);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let _ = must_bounds(vcx, "browser-qa-tab");
    let _ = must_bounds(vcx, "input-browser-url");
    let _ = must_bounds(vcx, "btn-browser-open");
    let accepts =
        vcx.update(|window, cx| view.update(cx, |v, cx| v.accepts_text_input(window, cx)));
    assert!(accepts, "BrowserUrl must accept IME input");

    emit_receipt("desktop.jsonl", "J10", "desktop", "j10_desktop_voice");
}

#[test]
fn j13_eval_desktop_structured_gate() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);

    // Fail-closed: failing case blocks promotion.
    view.update(vcx, |v, cx| {
        v.eval_gate = srx_kit::EvalGateView::new("sharbh.schema/v1", "deadbeef", 128);
        v.eval_gate
            .record_case("c1", "OutputV1", false, "missing field");
        assert!(!v.eval_gate.can_promote());
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.open_stage_overlay(MainStageOverlay::Eval);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    for sel in [
        "eval-gate-panel",
        "eval-grammar-header",
        "eval-gate-verdict",
    ] {
        let _ = must_bounds(vcx, sel);
    }

    // Clean passing gate allows promotion.
    view.update(vcx, |v, cx| {
        let mut clean = srx_kit::EvalGateView::new("sharbh.schema/v1", "cafebabe", 64);
        clean.record_case("c1", "OutputV1", true, "valid schema");
        assert!(clean.can_promote());
        v.eval_gate = clean;
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(view.read_with(vcx, |v, _| v.eval_gate.can_promote()));
    emit_receipt("desktop.jsonl", "J13", "desktop", "j13_desktop_eval");
}

#[test]
fn j15_mesh_desktop_status_and_airgap_override() {
    let override_state = srx_kit::MeshBannerState::for_airgap_override();
    assert!(!override_state.enabled);
    assert!(override_state.peers.is_empty());

    let mut cx = TestAppContext::single();
    let (_view, vcx) = open_view(&mut cx, false);
    let _ = must_bounds(vcx, "status-trust-badge");
    let _ = must_bounds(vcx, "status-morph-chip");
    emit_receipt("desktop.jsonl", "J15", "desktop", "j15_desktop_mesh");
}

#[test]
fn j16_wedge_desktop_trust_and_capsule_containment() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);
    view.update(vcx, |v, cx| {
        v.open_approval_capsule();
        let _ = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let still_open = view.read_with(vcx, |v, _| v.approval_capsule_open);
    assert!(still_open, "J16: Escape must not dismiss SafetyCapsuleCard");
    let _ = must_bounds(vcx, "safety-capsule-card");
    let _ = must_bounds(vcx, "capsule-esc-hint");
    let _ = must_bounds(vcx, "status-trust-badge");
    emit_receipt("desktop.jsonl", "J16", "desktop", "j16_desktop_wedge");
}

#[test]
fn j17_identity_desktop_popover_and_kiosk_guard() {
    let status = srx_proto::IdStatusResp {
        active: true,
        srx_id: Some("srx:id:1122334455667788".to_owned()),
        egress_tier: srx_proto::EgressTier::LanVpnMesh,
        device_count: 2,
        revoked_count: 1,
        vault_epochs: vec![
            srx_proto::VaultEpochSummary {
                vault_id: srx_proto::VaultId::AppearanceWallboard,
                current_epoch: 1,
                envelope_ver: 1,
            },
            srx_proto::VaultEpochSummary {
                vault_id: srx_proto::VaultId::Secrets,
                current_epoch: 4,
                envelope_ver: 2,
            },
        ],
    };
    let devices = srx_proto::IdDeviceListResp {
        srx_id: Some("srx:id:1122334455667788".to_owned()),
        devices: vec![srx_proto::IdDeviceRecord {
            node_id_hex: "aabbccddeeff0011".to_owned(),
            device_label: "desktop-journey".to_owned(),
            surface_kind: srx_proto::SurfaceKind::DesktopGui,
            vault_mask: 0b1_1111,
            role: srx_proto::SignerRole::DeviceAdmin,
            revoked: false,
        }],
    };
    let detail = srx_kit::IdentityDetailView::from_responses(
        &status,
        Some(srx_proto::EgressTier::LanVpnMesh),
        Some(&devices),
        None,
        None,
    );

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_view(&mut cx, false);
    view.update(vcx, |v, cx| {
        v.shell.set_airgap_posture(
            srx_proto::EgressTier::LanVpnMesh,
            srx_proto::HostRadioAdvisory::Partial,
        );
        v.shell.set_identity_detail(detail.clone());
        v.open_identity_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let _ = must_bounds(vcx, "identity-popover-overlay");
    let _ = must_bounds(vcx, "status-identity-badge");
    let _ = must_bounds(vcx, "status-trust-badge");

    view.update(vcx, |v, cx| {
        assert!(v.handle_key_input_full("escape", None, false, false, false, false));
        assert!(!v.identity_popover_open);
        v.shell.set_airgap_posture(
            srx_proto::EgressTier::AirgapLocal,
            srx_proto::HostRadioAdvisory::Partial,
        );
        assert!(v.shell.identity_view.is_airgap_paused());
        cx.notify();
    });

    let mut kiosk = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
    kiosk.shell.set_airgap_posture(
        srx_proto::EgressTier::LanVpnMesh,
        srx_proto::HostRadioAdvisory::Partial,
    );
    kiosk.shell.set_identity_detail(detail);
    let tv_lines = kiosk.shell.identity_detail_lines().join("\n");
    assert!(tv_lines.contains("Kiosk mode"));
    assert!(!tv_lines.contains("desktop-journey"));
    assert!(!tv_lines.contains("Secrets"));
    emit_receipt("desktop.jsonl", "J17", "desktop", "j17_desktop_identity");
}
