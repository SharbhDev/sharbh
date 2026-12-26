#![cfg(feature = "gpui-headless")]
#![forbid(unsafe_code)]

//! Red-First headless GPUI `VisualTestContext` integration tests (`design/testing.md`).

use gpui::{
    Bounds, EntityInputHandler, Modifiers, Pixels, Point, ScrollDelta, ScrollEvent, ScrollHandle,
    TestAppContext, VisualTestContext, point, px, size,
};
use proptest::prelude::*;
use srx_icons::theme::ThemeId;
use srx_kit::{PaneSplitAxis, PlanNode, ThreadCardKind, WorkspaceMode};
use srx_ui::antigravity::ThreadCard;
use srx_ui::gpui::input::{
    TextInputImeState, byte_to_utf16_offset, utf16_len, utf16_to_byte_offset,
};
use srx_ui::gpui::inspector::DIFF_LIST_MIN_PX;
use srx_ui::gpui_app::{
    BottomDrawerTab, InputTarget, InspectorTab, MainStageOverlay, SharbhDesktopView,
};
use srx_ui::ide::{LspOverlayDiagnostic, ScmGraphCommit};
use srx_ui::subsystems::{OutputLogLevel, UiProcessEntry, UiTaskEntry};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_workspace(tag: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-gpui-headless-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        std::fs::create_dir_all(&dir).is_ok(),
        "create temp workspace"
    );
    assert!(
        std::fs::write(dir.join("a.rs"), "fn alpha() {}\n").is_ok(),
        "write a.rs"
    );
    assert!(
        std::fs::write(dir.join("b.rs"), "fn beta() {}\n").is_ok(),
        "write b.rs"
    );
    dir
}

fn bounds_center(bounds: Bounds<Pixels>) -> Point<Pixels> {
    point(
        bounds.origin.x + bounds.size.width * 0.5,
        bounds.origin.y + bounds.size.height * 0.5,
    )
}

fn must_some<T>(value: Option<T>, label: &str) -> T {
    match value {
        Some(v) => v,
        None => panic!("expected Some for {label}"),
    }
}

fn open_test_view(
    cx: &mut TestAppContext,
    workspace: Option<PathBuf>,
) -> (gpui::Entity<SharbhDesktopView>, &mut VisualTestContext) {
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view =
            SharbhDesktopView::with_workspace(None, workspace, false, ThemeId::SharbhDark, false);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();
    (view, vcx)
}

#[test]
fn palette_card_click_does_not_close_palette() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        v.open_palette();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let card_bounds = must_some(
        vcx.debug_bounds("palette-card"),
        "palette-card bounds recorded",
    );
    // Click inside the search header (non-actionable chrome) rather than an action row in `list`.
    let header_pt = point(
        card_bounds.origin.x + px(40.0),
        card_bounds.origin.y + px(20.0),
    );
    vcx.simulate_click(header_pt, Modifiers::none());
    vcx.run_until_parked();

    let still_open = view.read_with(vcx, |v, _| v.palette_open);
    assert!(
        still_open,
        "clicking inside palette-card must not bubble to palette-scrim and close the modal"
    );

    vcx.simulate_click(point(px(20.0), px(20.0)), Modifiers::none());
    vcx.run_until_parked();
    let closed = view.read_with(vcx, |v, _| !v.palette_open);
    assert!(
        closed,
        "clicking palette-scrim outside card must close palette"
    );
}

#[test]
fn settings_card_click_does_not_close_settings() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        v.open_settings();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let card_bounds = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card bounds recorded",
    );
    vcx.simulate_click(bounds_center(card_bounds), Modifiers::none());
    vcx.run_until_parked();

    let still_open = view.read_with(vcx, |v, _| v.settings_open);
    assert!(
        still_open,
        "clicking inside settings-card must not bubble to settings-scrim and close the modal"
    );

    vcx.simulate_click(point(px(20.0), px(20.0)), Modifiers::none());
    vcx.run_until_parked();
    let closed = view.read_with(vcx, |v, _| !v.settings_open);
    assert!(
        closed,
        "clicking settings-scrim outside card must close settings"
    );
}

#[test]
fn code_tab_close_click_does_not_reopen_tab() {
    let ws = make_temp_workspace("tab-close");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));

    view.update(vcx, |v, cx| {
        assert!(v.open_workspace_file("a.rs").is_ok(), "open a.rs");
        assert!(v.open_workspace_file("b.rs").is_ok(), "open b.rs");
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let close_bounds = must_some(
        vcx.debug_bounds("code-tab-close-a.rs"),
        "code-tab-close-a.rs bounds recorded",
    );
    vcx.simulate_click(bounds_center(close_bounds), Modifiers::none());
    vcx.run_until_parked();

    let (still_listed, active_rel) = view.read_with(vcx, |v, _| {
        (
            v.open_tabs.iter().any(|t| t == "a.rs"),
            v.workspace.active_doc.as_ref().map(|d| d.rel_path.clone()),
        )
    });
    let _ = std::fs::remove_dir_all(&ws);
    assert!(
        !still_listed,
        "clicking code-tab-close-a.rs must not bubble to code-tab-a.rs and reopen a.rs"
    );
    assert_ne!(
        active_rel.as_deref(),
        Some("a.rs"),
        "active document must not be a.rs after closing its tab"
    );
}

#[test]
fn ime_input_reaches_window_and_all_input_targets() {
    let ws = make_temp_workspace("ime");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));

    let string_targets = [
        InputTarget::QuickOpen,
        InputTarget::WorkspaceSearch,
        InputTarget::EditorFind,
        InputTarget::EditorLine,
        InputTarget::SessionCommand,
        InputTarget::ChatComposer,
        InputTarget::InlineCommand,
        InputTarget::BrowserUrl,
        InputTarget::SettingsSearch,
        InputTarget::SchedulePrompt,
        InputTarget::ScheduleCron,
    ];

    for target in string_targets {
        view.update(vcx, |v, cx| {
            v.palette_open = false;
            v.settings_open = false;
            v.approval_capsule_open = false;
            assert!(v.focus_input(target).is_ok(), "focus {target:?}");
            match target {
                InputTarget::QuickOpen => v.workspace.quick_open_query.clear(),
                InputTarget::WorkspaceSearch => v.workspace.workspace_search_query.clear(),
                InputTarget::EditorFind => v.editor_find_buf.clear(),
                InputTarget::EditorLine => v.editor_line_buf.clear(),
                InputTarget::SessionCommand => v.session_input_buf.clear(),
                InputTarget::ChatComposer => v.oc.chat_composer.input.clear(),
                InputTarget::InlineCommand => v.ide_assist.inline_cmd_prompt.clear(),
                InputTarget::BrowserUrl => v.browser_tool.url.clear(),
                InputTarget::SettingsSearch => v.settings_desk.search.clear(),
                InputTarget::SchedulePrompt => v.tasks_tool.schedule_prompt.clear(),
                InputTarget::ScheduleCron => v.tasks_tool.schedule_cron.clear(),
                _ => {}
            }
            cx.notify();
        });
        vcx.run_until_parked();
        let _ = vcx.refresh();

        vcx.update(|window, cx| {
            view.update(cx, |v, cx| {
                v.replace_text_in_range(None, "hello", window, cx);
            });
        });

        let value = view.read_with(vcx, |v, _| match target {
            InputTarget::QuickOpen => v.workspace.quick_open_query.clone(),
            InputTarget::WorkspaceSearch => v.workspace.workspace_search_query.clone(),
            InputTarget::EditorFind => v.editor_find_buf.clone(),
            InputTarget::EditorLine => v.editor_line_buf.clone(),
            InputTarget::SessionCommand => v.session_input_buf.clone(),
            InputTarget::ChatComposer => v.oc.chat_composer.input.clone(),
            InputTarget::InlineCommand => v.ide_assist.inline_cmd_prompt.clone(),
            InputTarget::BrowserUrl => v.browser_tool.url.clone(),
            InputTarget::SettingsSearch => v.settings_desk.search.clone(),
            InputTarget::SchedulePrompt => v.tasks_tool.schedule_prompt.clone(),
            InputTarget::ScheduleCron => v.tasks_tool.schedule_cron.clone(),
            _ => String::new(),
        });
        assert_eq!(
            value, "hello",
            "EntityInputHandler IME input must commit into {target:?}"
        );
    }

    // Keystroke simulation on ChatComposer must insert exactly once (no double insertion).
    view.update(vcx, |v, cx| {
        assert!(
            v.focus_input(InputTarget::ChatComposer).is_ok(),
            "focus ChatComposer"
        );
        v.oc.chat_composer.input.clear();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    vcx.simulate_input("x");
    let once = view.read_with(vcx, |v, _| v.oc.chat_composer.input.clone());
    assert_eq!(once, "x", "simulate_input must insert exactly once");

    // Palette modal override.
    view.update(vcx, |v, cx| {
        v.palette_open = true;
        v.palette_query.clear();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            v.replace_text_in_range(None, "open", window, cx);
        });
    });
    let pal = view.read_with(vcx, |v, _| v.palette_query.clone());
    assert_eq!(pal, "open", "palette_open must receive IME input");

    // EditorCanvas (rope-backed TextBuffer).
    view.update(vcx, |v, cx| {
        v.palette_open = false;
        assert!(v.open_workspace_file("a.rs").is_ok(), "open a.rs");
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        assert!(
            v.focus_input(InputTarget::EditorCanvas).is_ok(),
            "focus EditorCanvas"
        );
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            v.replace_text_in_range(None, "Z", window, cx);
        });
    });
    let doc_text = view.read_with(vcx, |v, _| {
        v.workspace
            .active_doc
            .as_ref()
            .map(|d| {
                d.visible_lines(0, 1)
                    .into_iter()
                    .map(|(_, s)| s)
                    .collect::<String>()
            })
            .unwrap_or_default()
    });
    assert!(
        doc_text.contains('Z'),
        "EditorCanvas must receive committed IME text, got: {doc_text:?}"
    );

    // TerminalLive accepts IME preedit and commit without panic.
    view.update(vcx, |v, cx| {
        assert!(
            v.focus_input(InputTarget::TerminalLive).is_ok(),
            "focus TerminalLive"
        );
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            v.replace_text_in_range(None, "ls", window, cx);
        });
    });
    let (registered, term_commit) = view.read_with(vcx, |v, _| {
        (
            v.ime_state.has_registered_bounds(),
            v.ime_state.last_terminal_commit.clone(),
        )
    });
    assert!(
        registered,
        "window.handle_input must register bounds during paint"
    );
    assert_eq!(
        term_commit.as_deref(),
        Some("ls"),
        "TerminalLive must record committed IME text"
    );

    // Verify shaped glyph metrics on bounds_for_range and character_index_for_point.
    view.update(vcx, |v, cx| {
        assert!(
            v.focus_input(InputTarget::ChatComposer).is_ok(),
            "focus ChatComposer"
        );
        v.oc.chat_composer.input = "abcdef".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let (b0, b1, idx_start, idx_end) = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            let elem = Bounds::new(point(px(10.0), px(20.0)), size(px(300.0), px(24.0)));
            let b0 = must_some(
                v.bounds_for_range(0..1, elem, window, cx),
                "bounds for 0..1",
            );
            let b1 = must_some(
                v.bounds_for_range(1..2, elem, window, cx),
                "bounds for 1..2",
            );
            let idx_start = must_some(
                v.character_index_for_point(point(b0.origin.x, b0.origin.y + px(2.0)), window, cx),
                "char index at start",
            );
            let idx_end = must_some(
                v.character_index_for_point(
                    point(elem.origin.x + elem.size.width, b0.origin.y + px(2.0)),
                    window,
                    cx,
                ),
                "char index at end",
            );
            (b0, b1, idx_start, idx_end)
        })
    });
    assert!(
        b1.origin.x > b0.origin.x,
        "bounds_for_range must advance origin.x across characters: b0={b0:?} b1={b1:?}"
    );
    assert!(
        idx_end > idx_start,
        "character_index_for_point must distinguish line start ({idx_start}) vs end ({idx_end})"
    );

    // Approval capsule blocks IME input.
    view.update(vcx, |v, cx| {
        v.approval_capsule_open = true;
        v.oc.chat_composer.input = "keep".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let accepts =
        vcx.update(|window, cx| view.update(cx, |v, cx| v.accepts_text_input(window, cx)));
    assert!(!accepts, "approval_capsule_open must disable IME input");
    vcx.simulate_input("blocked");
    let kept = view.read_with(vcx, |v, _| v.oc.chat_composer.input.clone());
    let _ = std::fs::remove_dir_all(&ws);
    assert_eq!(kept, "keep", "approval_capsule_open must block IME commits");
}

proptest! {
    #[test]
    fn proptest_ime_utf16_and_headless_render_smoke(sample in ".*") {
        let len_u16 = utf16_len(&sample);
        let end_byte = utf16_to_byte_offset(&sample, len_u16);
        prop_assert_eq!(end_byte, sample.len());
        prop_assert_eq!(byte_to_utf16_offset(&sample, sample.len()), len_u16);
        let ime = TextInputImeState::default();
        prop_assert_eq!(ime.display_with_preedit(&sample), sample);
    }
}

#[test]
fn headless_render_smoke_across_viewports() {
    let mut cx = TestAppContext::single();
    let (_view, vcx) = open_test_view(&mut cx, None);
    for (w, h) in [(320.0, 240.0), (800.0, 600.0), (1360.0, 860.0)] {
        vcx.simulate_resize(size(px(w), px(h)));
        vcx.run_until_parked();
        assert!(vcx.refresh().is_ok(), "render must succeed at {w}x{h}");
    }
}

#[test]
fn morph_popover_renders_persists_surface_config_and_restores_focus_in_headless_gpui() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-ui-gpui-morph-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok(), "create temp dir");
    let cfg_path = dir.join("config.toml");

    view.update(vcx, |v, cx| {
        v.active_input = InputTarget::ChatComposer;
        v.set_surface_config_path(Some(cfg_path.clone()));
        v.open_morph_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "morph popover render must succeed");
    let (is_open, active_input) =
        view.read_with(vcx, |v, _| (v.morph_popover_open, v.active_input));
    assert!(is_open, "morph popover must be open");
    assert_eq!(active_input, InputTarget::None);

    for (profile, pct, insp_tab) in [
        (srx_proto::FidelityProfile::Plain, 0, InspectorTab::Diff),
        (srx_proto::FidelityProfile::Solid, 20, InspectorTab::Plan),
        (srx_proto::FidelityProfile::Flat, 40, InspectorTab::Agents),
        (
            srx_proto::FidelityProfile::Balanced,
            60,
            InspectorTab::Plugins,
        ),
        (srx_proto::FidelityProfile::Layered, 80, InspectorTab::Diff),
        (srx_proto::FidelityProfile::Optical, 100, InspectorTab::Plan),
    ] {
        for mode in [
            srx_kit::WorkspaceMode::ThreadFirst,
            srx_kit::WorkspaceMode::IdeFull,
        ] {
            view.update(vcx, |v, cx| {
                v.inspector_open = true;
                v.inspector_tab = insp_tab;
                v.set_workspace_mode(mode);
                v.apply_morph_slider_change(false, pct, Some(profile));
                cx.notify();
            });
            vcx.run_until_parked();
            assert!(
                vcx.refresh().is_ok(),
                "morph sweep render must succeed for {profile:?} in {mode:?} ({insp_tab:?})"
            );
        }
    }

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(srx_kit::WorkspaceMode::ThreadFirst);
        v.apply_morph_slider_change(false, 80, Some(srx_proto::FidelityProfile::Balanced));
        v.apply_backdrop_mode_change(srx_kit::BackdropMode::Opaque);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "post-change morph render must succeed"
    );

    let text = std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| panic!("read cfg: {e}"));
    let parsed = srx_kit::read_user_global_surface_config_from_text(&text);
    assert_eq!(
        parsed.profile,
        Some(srx_kit::SurfaceProfilePref::Fixed(
            srx_proto::FidelityProfile::Balanced
        ))
    );
    assert_eq!(parsed.level_pct, Some(80));
    assert_eq!(parsed.backdrop_mode, Some(srx_kit::BackdropMode::Opaque));

    let handled = view.update(vcx, |v, cx| {
        let handled = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
        handled
    });
    assert!(handled, "escape must close morph popover");
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "post-close render must succeed");
    let (is_open, active_input) =
        view.read_with(vcx, |v, _| (v.morph_popover_open, v.active_input));
    assert!(!is_open, "morph popover must be closed after escape");
    assert_eq!(active_input, InputTarget::ChatComposer);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn live_critical_pressure_push_triggers_gpui_yield_reclaim_and_flat_render() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    let push = srx_proto::UiPressurePush {
        seq: 10,
        pressure: srx_proto::PressureLevel::Critical,
        psi_some_avg10_bps: 3_000,
        available_bytes: 512 * 1024 * 1024,
        llm_active: true,
    };
    let (applied, ack_opt) = view.update(vcx, |v, cx| {
        v.shell.offscreen_targets.allocate(8 * 1024 * 1024);
        let res = v.apply_live_pressure_events(std::slice::from_ref(&push));
        cx.notify();
        res
    });
    assert_eq!(applied, 1);
    let ack = ack_opt.unwrap_or_else(|| panic!("expected critical pressure yield ack"));
    assert_eq!(ack.seq, 10);
    assert_eq!(ack.reclaimed_bytes, 8 * 1024 * 1024);
    assert_eq!(ack.active_profile, srx_proto::FidelityProfile::Flat);
    assert!(ack.effects_paused);
    let allocated_after = view.read_with(vcx, |v, _| v.shell.offscreen_targets.allocated_bytes());
    assert_eq!(allocated_after, 0);

    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "post-yield critical Flat render must succeed"
    );

    // Re-applying identical seq=10 push is deduplicated with no yield ack.
    let (dup_applied, dup_ack) = view.update(vcx, |v, _| v.apply_live_pressure_events(&[push]));
    assert_eq!(dup_applied, 0);
    assert!(dup_ack.is_none());
}

#[test]
fn quota_popover_renders_switches_window_persists_sidecar_and_closes_on_escape() {
    let dir = std::env::temp_dir().join(format!("srx-quota-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let mut cx = TestAppContext::single();
    let state_dir = dir.clone();
    let ws_dir = dir.clone();
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view = SharbhDesktopView::with_workspace_deferred(
            Some(state_dir),
            Some(ws_dir),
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
    let _ = vcx.refresh();

    view.update(vcx, |v, cx| {
        let mut live = v.shell.live_state().clone();
        live.quota_summary = Some(srx_proto::QuotaSummaryResp {
            quota_revision: 5,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("a1b2c3d4e5f6".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 1,
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "a1b2c3d4e5f6".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work-seat".to_owned(),
                window_kind: "rolling_7d".to_owned(),
                billing_class: "quota_pack".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                source: "official_header".to_owned(),
                draining: true,
                limit_requests: Some(200),
                remaining_requests: Some(50),
                limit_tokens: Some(1_000_000),
                remaining_tokens: Some(250_000),
                reset_at_ns: None,
                staleness_ms: 19,
                updated_ns: 1_000,
            }],
        });
        live.pool_status = Some(srx_proto::PoolStatusResp {
            quota_revision: 5,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "a1b2c3d4e5f6".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work-seat".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "active".to_owned(),
                draining: true,
                reason_code: None,
                consecutive_faults: 1,
                weight: 100,
                token_epoch: 2,
                cooldown_until_ns: None,
                updated_ns: 1_000,
            }],
        });
        let _ = v.shell.apply_live_state_snapshot(live);
        assert!(v.focus_input(InputTarget::ChatComposer).is_ok());
        v.open_quota_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "quota popover open render must succeed"
    );

    view.update(vcx, |v, cx| {
        v.select_quota_window("rolling_7d");
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "quota popover 7d render must succeed"
    );

    let sidecar = dir.join(srx_ui::QUOTA_PANEL_FILENAME);
    let saved = srx_ui::load_or_default_quota_panel_file(&sidecar)
        .unwrap_or_else(|e| panic!("load quota-panel sidecar: {e}"));
    assert_eq!(saved.selected_window, "rolling_7d");
    assert!(saved.popover_open);

    let handled = view.update(vcx, |v, cx| {
        let handled = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
        handled
    });
    assert!(handled, "escape must close quota popover");
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "post-close render must succeed");
    let (is_open, active_input) =
        view.read_with(vcx, |v, _| (v.quota_panel.popover_open, v.active_input));
    assert!(!is_open, "quota popover must be closed after escape");
    assert_eq!(active_input, InputTarget::ChatComposer);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn quota_rotation_divider_and_exhausted_popover_render_in_headless_gpui() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(1_000_000_000);

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::ThreadFirst);
        let mut live1 = v.shell.live_state().clone();
        live1.quota_summary = Some(srx_proto::QuotaSummaryResp {
            quota_revision: 1,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("fp1111111111".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: Vec::new(),
        });
        let _ = v.shell.apply_live_state_snapshot(live1);
        v.observe_quota_rotation();

        let mut live2 = v.shell.live_state().clone();
        live2.quota_summary = Some(srx_proto::QuotaSummaryResp {
            quota_revision: 2,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("fp2222222222".to_owned()),
            quarantined_accounts: 1,
            draining_accounts: 0,
            windows: Vec::new(),
        });
        live2.pool_status = Some(srx_proto::PoolStatusResp {
            quota_revision: 2,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp1111111111".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "quarantined".to_owned(),
                draining: false,
                reason_code: Some("429_rate_limit".to_owned()),
                consecutive_faults: 3,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: Some(now_ns + 600_000_000_000),
                updated_ns: now_ns,
            }],
        });
        let _ = v.shell.apply_live_state_snapshot(live2);
        v.observe_quota_rotation();
        assert!(v.rotation_notice.is_some(), "expected rotation notice");
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "thread stage rotation divider render must succeed"
    );

    view.update(vcx, |v, cx| {
        let mut live3 = v.shell.live_state().clone();
        live3.pool_status = Some(srx_proto::PoolStatusResp {
            quota_revision: 3,
            accounts: vec![
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp1111111111".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "work".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "cooldown".to_owned(),
                    draining: false,
                    reason_code: Some("429_rate_limit".to_owned()),
                    consecutive_faults: 2,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: Some(now_ns + 900_000_000_000),
                    updated_ns: now_ns,
                },
                srx_proto::PoolAccountStatusDto {
                    account_fp: "fp2222222222".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "team".to_owned(),
                    auth_kind: "oauth".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: "reauth_required".to_owned(),
                    draining: false,
                    reason_code: Some("401_expired".to_owned()),
                    consecutive_faults: 3,
                    weight: 100,
                    token_epoch: 1,
                    cooldown_until_ns: None,
                    updated_ns: now_ns,
                },
            ],
        });
        let _ = v.shell.apply_live_state_snapshot(live3);
        v.open_quota_popover();
        v.set_quota_override_scope(srx_ui::gpui_app::QuotaOverrideScope::NextTurn);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "exhausted quota popover render must succeed"
    );

    view.update(vcx, |v, cx| {
        v.pin_back_rotated_account();
        assert!(
            v.rotation_notice.as_ref().is_some_and(|n| n.dismissed),
            "pin back must dismiss rotation notice"
        );
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "post-pin-back render must succeed");
}

// Phase 1 CiTier 1 deterministic layout-geometry harness helpers (`design/reliability.md`).

fn assert_non_zero_bounds(bounds: Bounds<Pixels>, label: &str) {
    assert!(
        bounds.size.width > px(0.0) && bounds.size.height > px(0.0),
        "{label} must have non-zero size, got {bounds:?}"
    );
}

fn assert_bounds_contained(inner: Bounds<Pixels>, outer: Bounds<Pixels>, eps: Pixels, label: &str) {
    let inner_right = inner.origin.x + inner.size.width;
    let inner_bottom = inner.origin.y + inner.size.height;
    let outer_right = outer.origin.x + outer.size.width;
    let outer_bottom = outer.origin.y + outer.size.height;
    assert!(
        inner.origin.x + eps >= outer.origin.x
            && inner.origin.y + eps >= outer.origin.y
            && inner_right <= outer_right + eps
            && inner_bottom <= outer_bottom + eps,
        "{label} must be contained within outer bounds (eps={eps:?}): inner={inner:?} outer={outer:?}"
    );
}

fn assert_siblings_disjoint(a: Bounds<Pixels>, b: Bounds<Pixels>, eps: Pixels, label: &str) {
    let a_right = a.origin.x + a.size.width;
    let a_bottom = a.origin.y + a.size.height;
    let b_right = b.origin.x + b.size.width;
    let b_bottom = b.origin.y + b.size.height;
    let overlap_x = (if a_right < b_right { a_right } else { b_right })
        - (if a.origin.x > b.origin.x {
            a.origin.x
        } else {
            b.origin.x
        });
    let overlap_y = (if a_bottom < b_bottom {
        a_bottom
    } else {
        b_bottom
    }) - (if a.origin.y > b.origin.y {
        a.origin.y
    } else {
        b.origin.y
    });
    assert!(
        overlap_x <= eps || overlap_y <= eps,
        "{label} must not overlap beyond eps={eps:?}: a={a:?} b={b:?} overlap=({overlap_x:?}, {overlap_y:?})"
    );
}

fn assert_bounds_stable(before: Bounds<Pixels>, after: Bounds<Pixels>, eps: Pixels, label: &str) {
    let dx = (before.origin.x - after.origin.x).abs();
    let dy = (before.origin.y - after.origin.y).abs();
    let dw = (before.size.width - after.size.width).abs();
    let dh = (before.size.height - after.size.height).abs();
    assert!(
        dx <= eps && dy <= eps && dw <= eps && dh <= eps,
        "{label} shifted beyond eps={eps:?}: before={before:?} after={after:?}"
    );
}

#[test]
fn phase1_layout_audit_baseline_at_1360x860() {
    let eps = px(1.0);
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    let root = must_some(
        vcx.debug_bounds("sharbh-desktop-root"),
        "sharbh-desktop-root",
    );
    assert_bounds_stable(
        root,
        Bounds::new(point(px(0.0), px(0.0)), size(px(1360.0), px(860.0))),
        eps,
        "sharbh-desktop-root at 1360x860",
    );

    let titlebar_ids = [
        "btn-titlebar-palette",
        "btn-mode-thread",
        "btn-mode-ide",
        "btn-titlebar-approval-beacon",
    ];
    let mut titlebar_bounds = Vec::with_capacity(titlebar_ids.len());
    for id in titlebar_ids {
        let b = must_some(vcx.debug_bounds(id), id);
        assert_non_zero_bounds(b, id);
        assert_bounds_contained(b, root, eps, id);
        titlebar_bounds.push((id, b));
    }
    for i in 0..titlebar_bounds.len() {
        for j in (i + 1)..titlebar_bounds.len() {
            let (id_a, ba) = titlebar_bounds[i];
            let (id_b, bb) = titlebar_bounds[j];
            assert_siblings_disjoint(ba, bb, eps, &format!("{id_a} vs {id_b}"));
        }
    }

    // Palette overlay and first row selector.
    view.update(vcx, |v, cx| {
        v.open_palette();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let pal_card = must_some(vcx.debug_bounds("palette-card"), "palette-card");
    let pal_item_0 = must_some(vcx.debug_bounds("pal-item-0"), "pal-item-0");
    assert_non_zero_bounds(pal_card, "palette-card");
    assert_non_zero_bounds(pal_item_0, "pal-item-0");
    assert_bounds_contained(pal_card, root, eps, "palette-card");
    assert_bounds_contained(pal_item_0, pal_card, eps, "pal-item-0");

    // Settings overlay and Appearance nav selector.
    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.open_settings();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let set_card = must_some(vcx.debug_bounds("settings-card"), "settings-card");
    let set_appearance = must_some(vcx.debug_bounds("set-sec-Appearance"), "set-sec-Appearance");
    assert_non_zero_bounds(set_card, "settings-card");
    assert_non_zero_bounds(set_appearance, "set-sec-Appearance");
    assert_bounds_contained(set_card, root, eps, "settings-card");
    assert_bounds_contained(set_appearance, set_card, eps, "set-sec-Appearance");

    // Safety capsule overlay and minimize control.
    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.open_approval_capsule();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let cap_card = must_some(
        vcx.debug_bounds("safety-capsule-card"),
        "safety-capsule-card",
    );
    let cap_min = must_some(
        vcx.debug_bounds("capsule-btn-minimize"),
        "capsule-btn-minimize",
    );
    assert_non_zero_bounds(cap_card, "safety-capsule-card");
    assert_non_zero_bounds(cap_min, "capsule-btn-minimize");
    assert_bounds_contained(cap_card, root, eps, "safety-capsule-card");
    assert_bounds_contained(cap_min, cap_card, eps, "capsule-btn-minimize");
}

#[test]
fn wave3_tools_pill_and_progressive_editor_tab_strip_headless_e2e() {
    let ws = make_temp_workspace("wave3-tools-tabs");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));

    let tools_bounds = must_some(
        vcx.debug_bounds("btn-titlebar-tools"),
        "btn-titlebar-tools bounds recorded",
    );
    let settings_bounds = must_some(
        vcx.debug_bounds("btn-settings-toggle"),
        "btn-settings-toggle bounds recorded",
    );
    assert!(
        tools_bounds.origin.x + tools_bounds.size.width <= px(1360.0),
        "btn-titlebar-tools must fit inside 1360px titlebar, got {tools_bounds:?}"
    );
    assert!(
        settings_bounds.origin.x + settings_bounds.size.width <= px(1360.0),
        "btn-settings-toggle must fit inside 1360px titlebar, got {settings_bounds:?}"
    );
    vcx.simulate_click(bounds_center(tools_bounds), Modifiers::none());
    vcx.run_until_parked();
    let palette_opened = view.read_with(vcx, |v, _| v.palette_open);
    assert!(
        palette_opened,
        "clicking btn-titlebar-tools must open the command palette"
    );

    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.set_workspace_mode(WorkspaceMode::ThreadFirst);
        assert!(v.open_workspace_file("a.rs").is_ok(), "open a.rs");
        v.close_stage_overlay();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let (palette_closed, strip_single) =
        view.read_with(vcx, |v, _| (!v.palette_open, v.show_editor_tab_strip()));
    assert!(palette_closed, "close_overlays must close the palette");
    assert!(
        !strip_single,
        "single clean buffer in ThreadFirst must hide the editor tab strip"
    );
    assert!(
        vcx.debug_bounds("code-tab-close-a.rs").is_none(),
        "code-tab-close-a.rs must not be rendered when tab strip is hidden"
    );

    view.update(vcx, |v, cx| {
        assert!(v.open_workspace_file("b.rs").is_ok(), "open b.rs");
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let strip_multi = view.read_with(vcx, |v, _| v.show_editor_tab_strip());
    assert!(
        strip_multi,
        "opening a second buffer must reveal the editor tab strip"
    );

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        vcx.debug_bounds("code-tab-close-a.rs").is_some(),
        "code-tab-close-a.rs must be rendered when tab strip is visible in IdeFull"
    );

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn wave3_browser_and_media_right_drawer_render_headless_e2e() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let initial_tab = view.read_with(vcx, |v, _| v.active_stage_overlay);

    view.update(vcx, |v, cx| {
        assert!(v.open_tool(srx_kit::ToolId::Browser).is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        vcx.debug_bounds("insp-browser-body").is_some(),
        "insp-browser-body must render in right ToolDrawer"
    );
    let after_browser_tab = view.read_with(vcx, |v, _| v.active_stage_overlay);
    assert_eq!(
        after_browser_tab, initial_tab,
        "opening Browser tool in right drawer must not hijack active_tab"
    );

    view.update(vcx, |v, cx| {
        assert!(v.open_tool(srx_kit::ToolId::Media).is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        vcx.debug_bounds("insp-media-body").is_some(),
        "insp-media-body must render in right ToolDrawer"
    );
    let after_media_tab = view.read_with(vcx, |v, _| v.active_stage_overlay);
    assert_eq!(
        after_media_tab, initial_tab,
        "opening Media tool in right drawer must not hijack active_tab"
    );
}

// Issue #1283 scroll architecture regression checks.

fn bounds_bottom(bounds: Bounds<Pixels>) -> Pixels {
    bounds.origin.y + bounds.size.height
}

fn static_selector(selector: String) -> &'static str {
    Box::leak(selector.into_boxed_str())
}

fn wheel_down(vcx: &mut VisualTestContext, at: Point<Pixels>, dy: f32) {
    vcx.simulate_event(ScrollEvent {
        position: at,
        delta: ScrollDelta::Pixels(point(px(0.0), px(-dy))),
        ..Default::default()
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
}

/// Returns true when `inner` is fully inside `outer` on the vertical axis.
fn inside_vertically(inner: Bounds<Pixels>, outer: Bounds<Pixels>) -> bool {
    let eps = px(1.0);
    inner.origin.y + eps >= outer.origin.y && bounds_bottom(inner) <= bounds_bottom(outer) + eps
}

/// Scrolls `viewport` down in steps. Returns true when `target` is fully inside `viewport`.
fn scroll_until_inside(
    vcx: &mut VisualTestContext,
    viewport: &'static str,
    target: &'static str,
    max_steps: usize,
) -> bool {
    for _ in 0..=max_steps {
        let _ = vcx.refresh();
        let vp = must_some(vcx.debug_bounds(viewport), viewport);
        if let Some(t) = vcx.debug_bounds(target)
            && inside_vertically(t, vp)
        {
            return true;
        }
        wheel_down(vcx, bounds_center(vp), 300.0);
    }
    false
}

fn two_hunk_diff() -> String {
    let mut diff = String::new();
    for file in 0..2usize {
        diff.push_str(&format!(
            "diff --git a/src/f{file}.rs b/src/f{file}.rs\n--- a/src/f{file}.rs\n+++ b/src/f{file}.rs\n@@ -1,30 +1,30 @@\n"
        ));
        for line in 0..30usize {
            diff.push_str(&format!("+let v_{file}_{line} = {line};\n"));
        }
    }
    diff
}

fn open_diff_inspector(
    cx: &mut TestAppContext,
) -> (gpui::Entity<SharbhDesktopView>, &mut VisualTestContext) {
    let (view, vcx) = open_test_view(cx, None);
    let diff = two_hunk_diff();
    view.update(vcx, |v, cx| {
        assert_eq!(v.load_unified_diff(&diff), 2, "load 2 diff hunks");
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        v.inspector_open = true;
        v.inspector_tab = InspectorTab::Diff;
        // A new handle records bounds only if the pane tracks it in this frame.
        v.inspector_scroll = ScrollHandle::new();
        cx.notify();
    });
    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();
    (view, vcx)
}

fn diff_list_viewport(
    view: &gpui::Entity<SharbhDesktopView>,
    vcx: &mut VisualTestContext,
) -> (Bounds<Pixels>, Point<Pixels>, Point<Pixels>) {
    view.read_with(vcx, |v, _| {
        let state = v.diff_scroll.0.borrow();
        (
            state.base_handle.bounds(),
            state.base_handle.offset(),
            state.base_handle.max_offset(),
        )
    })
}

#[test]
fn issue_1283_inspector_diff_list_fits_pane_with_single_scroll_owner() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_diff_inspector(&mut cx);

    // The `uniform_list` viewport itself must fit the pane, not only its wrapper.
    let pane = must_some(vcx.debug_bounds("inspector-scroll"), "inspector-scroll");
    let (list, _, max) = diff_list_viewport(&view, vcx);
    assert!(
        list.size.height > px(0.0),
        "diff list viewport must have height: {list:?}"
    );
    assert!(
        inside_vertically(list, pane),
        "diff list viewport must fit the inspector pane at 880x560: list={list:?} pane={pane:?}"
    );
    assert!(
        max.y > px(0.0),
        "60 diff lines must overflow the list at 880x560, max={max:?}"
    );

    // Single scroll owner: the pane does not track the outer handle in the Diff tab.
    let outer = view.read_with(vcx, |v, _| v.inspector_scroll.bounds());
    assert_eq!(
        outer.size.height,
        px(0.0),
        "Diff tab: inspector-scroll must not be a scroll container, got {outer:?}"
    );
    for _ in 0..3 {
        wheel_down(vcx, bounds_center(list), 200.0);
    }
    let (_, inner_offset, _) = diff_list_viewport(&view, vcx);
    assert!(
        inner_offset.y < px(0.0),
        "wheel over the diff list must scroll the diff list, got {inner_offset:?}"
    );

    // Other tabs keep the outer pane as their scroll owner.
    view.update(vcx, |v, cx| {
        v.inspector_tab = InspectorTab::Plan;
        v.inspector_scroll = ScrollHandle::new();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let plan_outer = view.read_with(vcx, |v, _| v.inspector_scroll.bounds());
    assert!(
        plan_outer.size.height > px(0.0),
        "Plan tab: inspector-scroll must stay the scroll owner, got {plan_outer:?}"
    );

    // A tall window must grow the list past the old fixed 360 px height.
    view.update(vcx, |v, cx| {
        v.inspector_tab = InspectorTab::Diff;
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(1440.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let pane_tall = must_some(
        vcx.debug_bounds("inspector-scroll"),
        "inspector-scroll tall",
    );
    let (list_tall, _, _) = diff_list_viewport(&view, vcx);
    assert!(
        list_tall.size.height > px(400.0),
        "diff list viewport must grow with a tall window, got {list_tall:?}"
    );
    assert!(
        inside_vertically(list_tall, pane_tall),
        "diff list viewport must fit the pane at 1360x1440: list={list_tall:?} pane={pane_tall:?}"
    );
}

fn suspended_ptc_rep(steps: u32) -> srx_proto::PtcRunRep {
    let calls = (0..steps)
        .map(|index| srx_proto::PtcCallSummary {
            index,
            tool_name: format!("tool_{index}"),
            ok: true,
            byte_len: 64,
            trust_rank: srx_proto::TrustRank::ToolOutput,
        })
        .collect();
    srx_proto::PtcRunRep {
        outcome: srx_proto::PtcScriptOutcome::Suspended {
            checkpoint_id: [0x33; 16],
            approval_nonce: [0x44; 32],
            tool_name: "http_post".to_owned(),
            server_id: Some("deploy".to_owned()),
            resource_path: "https://example.test".to_owned(),
            action_risk: srx_proto::ActionRisk::ExternalMutation,
            non_reversible: true,
            reason: "Confirm external deploy".to_owned(),
            expires_ns: 1_000_000,
        },
        log_utf8: Vec::new(),
        trace: srx_proto::PtcExecutionTrace {
            exec_id: 42,
            script_sha256: srx_proto::ContentDigest([0x12; 32]),
            vm_ops_used: 90,
            host_calls_used: steps,
            peak_heap_bytes: 2_048,
            wall_ms: 8,
            taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
            taint_rank_out: srx_proto::TrustRank::ToolOutput,
            rule_id: None,
            redacted_hits: 0,
            completed_calls: calls,
            rolled_back_paths: Vec::new(),
            rollback_handle: None,
        },
    }
}

#[test]
fn issue_1283_inspector_diff_controls_stay_inside_short_pane() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_diff_inspector(&mut cx);
    view.update(vcx, |v, cx| {
        // Keep one human hunk so that the list stays after Reject Agent.
        v.shell.diff_review.hunks[0].is_human_edit = true;
        assert!(v.reject_all_agent_hunks().is_ok(), "reject agent hunks");
        assert!(
            v.shell.diff_review.active_toast.is_some(),
            "undo toast open"
        );
        v.shell.apply_ptc_run_rep(&suspended_ptc_rep(40));
        assert!(v.shell.ptc_trace.is_some(), "PTC trace loaded");
        // Minimize the approval capsule so that its scrim does not take the wheel events.
        v.shell.overlays.dismiss(srx_kit::OverlayKind::ApprovalCard);
        v.shell.ide_mut().scm_graph.set_commits(
            (0..10)
                .map(|i| ScmGraphCommit {
                    oid: format!("c{i:07}"),
                    short_message: format!("commit {i}"),
                    author: "dev".to_owned(),
                    parents: Vec::new(),
                    refs: Vec::new(),
                    lane: 0,
                })
                .collect(),
        );
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let pane = must_some(vcx.debug_bounds("inspector-scroll"), "inspector-scroll");
    let restore = must_some(
        vcx.debug_bounds("insp-diff-undo-restore"),
        "insp-diff-undo-restore",
    );
    let scm = must_some(vcx.debug_bounds("insp-diff-scm"), "insp-diff-scm");
    let (list, _, _) = diff_list_viewport(&view, vcx);
    assert!(
        inside_vertically(restore, pane),
        "Restore must stay inside the inspector at 880x560: restore={restore:?} pane={pane:?}"
    );
    assert!(
        inside_vertically(scm, pane),
        "SCM card must stay inside the inspector at 880x560: scm={scm:?} pane={pane:?}"
    );
    // `DIFF_LIST_MIN_PX` is the height of the bordered list box. The viewport is 2 px less.
    let list_box = must_some(vcx.debug_bounds("insp-diff-list"), "insp-diff-list");
    assert!(
        list_box.size.height >= px(DIFF_LIST_MIN_PX - 1.0) && inside_vertically(list_box, pane),
        "diff list box must keep its minimum height inside the pane: box={list_box:?} pane={pane:?}"
    );
    assert!(
        list.size.height > px(0.0) && inside_vertically(list, pane),
        "diff list viewport must stay inside the pane: list={list:?} pane={pane:?}"
    );
    let toolbar = must_some(vcx.debug_bounds("insp-diff-load"), "insp-diff-load");
    assert!(
        inside_vertically(toolbar, pane),
        "Diff toolbar must stay inside the inspector: toolbar={toolbar:?} pane={pane:?}"
    );

    // The approval banner sits below 40 PTC step rows. The header scroll must reach it.
    let header = must_some(vcx.debug_bounds("insp-diff-header"), "insp-diff-header");
    let banner = must_some(vcx.debug_bounds("insp-ptc-approval"), "insp-ptc-approval");
    assert!(
        !inside_vertically(banner, header),
        "precondition: the approval banner must start out of view: banner={banner:?} header={header:?}"
    );
    assert!(
        scroll_until_inside(vcx, "insp-diff-header", "insp-ptc-approval", 30),
        "PTC approval banner must be reachable by scroll in the Diff header"
    );
}

#[test]
fn issue_1283_bottom_drawer_tabs_scroll_to_last_row() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        for i in 0..24u32 {
            v.shell
                .ide_mut()
                .lsp_overlay
                .diagnostics
                .push(LspOverlayDiagnostic {
                    path: "src/a.rs".to_owned(),
                    line: i,
                    character: 0,
                    severity: 1,
                    code: None,
                    message: format!("problem {i}"),
                });
            let subs = v.shell.subsystems_mut();
            subs.output
                .append("Sharbh", OutputLogLevel::Info, &format!("output {i}"));
            subs.debug.console_lines.push(format!("debug {i}"));
            assert!(
                subs.tasks
                    .register(UiTaskEntry {
                        label: format!("task {i}"),
                        group: "build".to_owned(),
                        depends_on: Vec::new(),
                        source: "test".to_owned(),
                        auto_run_denied: false,
                    })
                    .is_ok(),
                "register task {i}"
            );
            assert!(
                subs.processes
                    .upsert(UiProcessEntry {
                        pid: 4000 + i,
                        name: format!("worker {i}"),
                        kind: "worker".to_owned(),
                        protected_daemon: false,
                        rss_kib: 1024,
                    })
                    .is_ok(),
                "upsert process {i}"
            );
        }
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        v.inspector_open = false;
        v.terminal_drawer_open = true;
        v.terminal_maximized = false;
        v.terminal_split_axis = PaneSplitAxis::Vertical;
        cx.notify();
    });
    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();

    // Check every tab and report all failures together.
    let mut failures = Vec::new();
    for tab in [
        BottomDrawerTab::Problems,
        BottomDrawerTab::Output,
        BottomDrawerTab::DebugConsole,
        BottomDrawerTab::Tasks,
        BottomDrawerTab::Processes,
    ] {
        view.update(vcx, |v, cx| {
            v.bottom_drawer_tab = tab;
            cx.notify();
        });
        vcx.run_until_parked();
        let _ = vcx.refresh();
        let body = must_some(vcx.debug_bounds("bottom-drawer-body"), "bottom-drawer-body");
        let (Some(first), Some(last)) = (
            vcx.debug_bounds("drawer-row-0"),
            vcx.debug_bounds("drawer-row-23"),
        ) else {
            failures.push(format!("{tab:?}: 24 rows must render"));
            continue;
        };
        // Each tab must open at the top, also after the previous tab scrolled to its end.
        if first.origin.y + px(1.0) < body.origin.y {
            failures.push(format!(
                "{tab:?}: must open at the top: row0={first:?} body={body:?}"
            ));
        }
        if inside_vertically(last, body) {
            failures.push(format!(
                "{tab:?}: precondition: row 23 must start out of view: row23={last:?} body={body:?}"
            ));
        }
        if !scroll_until_inside(vcx, "bottom-drawer-body", "drawer-row-23", 20) {
            failures.push(format!(
                "{tab:?}: last row must be reachable by scroll at 880x560 stacked"
            ));
        }
    }
    assert!(failures.is_empty(), "drawer tab failures: {failures:#?}");
}

#[test]
fn issue_1283_secondary_overlay_scrolls_to_last_item() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        for i in 0..60usize {
            v.eval_gate
                .record_case(&format!("case-{i}"), "schema", i % 2 == 0, "detail");
            v.shell.plan_board.nodes.push(PlanNode {
                id: format!("n{i}"),
                label: format!("node {i}"),
                epic: "epic".to_owned(),
                status: "todo".to_owned(),
            });
        }
        v.open_stage_overlay(MainStageOverlay::Roadmap);
        cx.notify();
    });
    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    // Scroll the Roadmap far down, then switch overlays. Eval must open at its top.
    let viewport = must_some(
        vcx.debug_bounds("workbench-subview-scroll"),
        "workbench-subview-scroll",
    );
    for _ in 0..20 {
        wheel_down(vcx, bounds_center(viewport), 300.0);
    }
    view.update(vcx, |v, cx| {
        v.open_stage_overlay(MainStageOverlay::Eval);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let viewport = must_some(
        vcx.debug_bounds("workbench-subview-scroll"),
        "workbench-subview-scroll",
    );
    let panel = must_some(vcx.debug_bounds("eval-gate-panel"), "eval-gate-panel");
    assert!(
        panel.origin.y + px(1.0) >= viewport.origin.y,
        "Eval must open at its top, not at the Roadmap offset: panel={panel:?} viewport={viewport:?}"
    );

    let verdict = must_some(vcx.debug_bounds("eval-gate-verdict"), "eval-gate-verdict");
    assert!(
        bounds_bottom(verdict) > bounds_bottom(viewport),
        "precondition: 60 eval cases must overflow the overlay at 880x560"
    );
    assert!(
        scroll_until_inside(vcx, "workbench-subview-scroll", "eval-gate-verdict", 30),
        "last overlay item must be reachable by scroll at 880x560"
    );
}

#[test]
fn issue_1283_thread_feed_virtualizes_cards_and_reaches_newest() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let first_turn = 1_000u64;
    let card_count = 240u64;

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::ThreadFirst);
        v.close_stage_overlay();
        v.oc.thread_cards.clear();
        for i in 0..card_count {
            v.oc.thread_cards.push(ThreadCard {
                turn_id: first_turn + i,
                kind: ThreadCardKind::ToolCall,
                title: format!("card {i}"),
                body: "x ".repeat(20 + (i as usize % 7) * 30),
                worktree_id: None,
                change_ids: Vec::new(),
                forked_from_turn: None,
            });
        }
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let selectors: Vec<&'static str> = (0..card_count)
        .map(|i| static_selector(format!("thread-card-{}", first_turn + i)))
        .collect();
    let rendered = selectors
        .iter()
        .filter(|sel| vcx.debug_bounds(sel).is_some())
        .count();
    assert!(
        rendered > 0 && rendered < 40,
        "thread feed must build only visible cards, built {rendered} of {card_count}"
    );

    // Composer input must not rebuild the full feed either.
    view.update(vcx, |v, cx| {
        v.active_input = InputTarget::ChatComposer;
        v.oc.chat_composer.input.push_str("hello");
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let rendered_after_input = selectors
        .iter()
        .filter(|sel| vcx.debug_bounds(sel).is_some())
        .count();
    assert!(
        rendered_after_input > 0 && rendered_after_input < 40,
        "composer input must not rebuild all cards, built {rendered_after_input}"
    );

    let newest = selectors[selectors.len() - 1];
    assert!(
        scroll_until_inside(vcx, "thread-feed", newest, 400),
        "newest card must be reachable by scroll"
    );

    // A new card at the end must join the list and stay reachable.
    let appended = view.update(vcx, |v, cx| {
        let id = v.oc.push_thread_card(
            ThreadCardKind::Prompt,
            "appended",
            "appended body",
            None,
            Vec::new(),
        );
        cx.notify();
        id
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let appended_sel = static_selector(format!("thread-card-{appended}"));
    assert!(
        scroll_until_inside(vcx, "thread-feed", appended_sel, 20),
        "appended card must be reachable by scroll"
    );
}
