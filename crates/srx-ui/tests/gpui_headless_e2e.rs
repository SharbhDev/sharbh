#![cfg(feature = "gpui-headless")]
#![forbid(unsafe_code)]

//! Red-First headless GPUI `VisualTestContext` integration tests (`design/testing.md`).

use gpui::{
    Bounds, EntityInputHandler, Modifiers, MouseButton, MouseDownEvent, Pixels, Point,
    TestAppContext, VisualTestContext, point, px, size,
};
use proptest::prelude::*;
use srx_icons::theme::ThemeId;
use srx_kit::WorkspaceMode;
use srx_ui::gpui::input::{
    TextInputImeState, byte_to_utf16_offset, utf16_len, utf16_to_byte_offset,
};
use srx_ui::gpui_app::{InputTarget, InspectorTab, SharbhDesktopView};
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

#[test]
fn issue_1288_terminal_bounds_clipping_drag_release_jump_bottom_and_ime_preedit() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    // Seed a live terminal emulator with 60 rows (1080 px > 860 px window height) and scrollback.
    view.update(vcx, |v, cx| {
        let mut term = srx_ui::terminal::TerminalScreen::new(80, 60);
        for i in 0..100 {
            term.feed(&format!("row-{i:02} 日本語 🚀 hello\r\n"));
        }
        term.scroll_up(10);
        v.terminal_emulators.insert("s-e2e".to_owned(), term);
        v.selected_session = Some("s-e2e".to_owned());
        v.terminal_drawer_open = true;
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    // 1. Terminal grid paint must clip and stop past bounds.bottom() (fewer painted rows than 60).
    let painted_rows = view.read_with(vcx, |v, _| v.last_term_painted_rows());
    assert!(
        painted_rows > 0 && painted_rows < 60,
        "terminal grid paint must stop at bounds.bottom() during debounce (painted {painted_rows} of 60 rows)"
    );

    // 2. Clicking pty-jump-bottom must snap to bottom WITHOUT starting a drag selection.
    let jump_bounds = must_some(
        vcx.debug_bounds("pty-jump-bottom"),
        "pty-jump-bottom bounds recorded when scrolled up",
    );
    vcx.simulate_click(bounds_center(jump_bounds), Modifiers::none());
    vcx.run_until_parked();
    let (scroll_off, dragging, sel) = view.read_with(vcx, |v, _| {
        let off = v
            .terminal_emulators
            .get("s-e2e")
            .map(srx_ui::terminal::TerminalScreen::scroll_offset)
            .unwrap_or(999);
        (off, v.term_dragging, v.term_selection)
    });
    assert_eq!(
        scroll_off, 0,
        "clicking pty-jump-bottom must snap to live bottom"
    );
    assert!(
        !dragging,
        "clicking pty-jump-bottom must not leak mouse-down to pty-live-viewport"
    );
    assert!(
        sel.is_none(),
        "clicking pty-jump-bottom must not start a terminal selection"
    );

    // 3. Click-drag inside pty-live-viewport and release mouse OUTSIDE viewport -> clears term_dragging.
    let vp_bounds = must_some(
        vcx.debug_bounds("pty-live-viewport"),
        "pty-live-viewport bounds recorded",
    );
    let inside_pt = bounds_center(vp_bounds);
    let outside_pt = point(px(20.0), px(20.0));
    vcx.simulate_mouse_down(inside_pt, MouseButton::Left, Modifiers::none());
    vcx.run_until_parked();
    assert!(
        view.read_with(vcx, |v, _| v.term_dragging),
        "mouse down inside pty-live-viewport must start drag selection"
    );
    vcx.simulate_mouse_move(outside_pt, MouseButton::Left, Modifiers::none());
    vcx.simulate_mouse_up(outside_pt, MouseButton::Left, Modifiers::none());
    vcx.run_until_parked();
    assert!(
        !view.read_with(vcx, |v, _| v.term_dragging),
        "releasing mouse outside pty-live-viewport must clear term_dragging via root on_mouse_up"
    );

    // 4. Triple-click inside pty-live-viewport must clamp selection to term.cols() - 1 (79, not 399).
    vcx.simulate_event(MouseDownEvent {
        position: inside_pt,
        modifiers: Modifiers::none(),
        button: MouseButton::Left,
        click_count: 3,
        first_mouse: false,
    });
    vcx.run_until_parked();
    let (triple_sel, cols) = view.read_with(vcx, |v, _| {
        let c = v
            .terminal_emulators
            .get("s-e2e")
            .map(srx_ui::terminal::TerminalScreen::cols)
            .unwrap_or(0);
        (v.term_selection, c)
    });
    let ((r0, c0), (r1, c1)) = must_some(triple_sel, "triple-click selection");
    assert_eq!(r0, r1);
    assert_eq!(c0, 0);
    assert_eq!(
        c1,
        cols.saturating_sub(1),
        "triple-click must end at term.cols().saturating_sub(1), not hardcoded 399"
    );

    // 5. Active IME preedit renders inline in TerminalGridElement when focused on TerminalLive.
    view.update(vcx, |v, cx| {
        // Place cursor on row 0 so preedit is guaranteed visible inside the clipped drawer bounds.
        if let Some(term) = v.terminal_emulators.get_mut("s-e2e") {
            term.feed("\x1b[2J\x1b[Hprompt> ");
        }
        assert!(v.focus_input(InputTarget::TerminalLive).is_ok());
        v.ime_state.preedit = Some(srx_editor::ImePreedit {
            anchor: srx_proto::CharOffset(0),
            text: "にほんご".to_owned(),
            cursor_range: Some((0, 4)),
        });
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let painted_pre = view.read_with(vcx, |v, _| v.last_term_painted_ime_preedit());
    assert_eq!(
        painted_pre.as_deref(),
        Some("にほんご"),
        "TerminalGridElement must paint active ime_state.preedit when TerminalLive is focused"
    );

    // When focus leaves TerminalLive, IME preedit is no longer painted in the terminal grid.
    view.update(vcx, |v, cx| {
        v.active_input = InputTarget::None;
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_eq!(
        view.read_with(vcx, |v, _| v.last_term_painted_ime_preedit()),
        None,
        "TerminalGridElement must not paint preedit when TerminalLive is unfocused"
    );
}

#[test]
fn issue_1286_code_click_bubbling_focus_border_stability_and_cua_navigation() {
    let ws = make_temp_workspace("issue-1286");
    let mut long_file = String::new();
    long_file.push_str("fn alpha_long_line() {\n");
    long_file.push_str(&format!("    let msg = \"{}\";\n", "x".repeat(160)));
    for i in 3..=120 {
        long_file.push_str(&format!("    let v_{i} = {i};\n"));
    }
    long_file.push_str("}\n");
    assert!(
        std::fs::write(ws.join("long.rs"), &long_file).is_ok(),
        "write long.rs"
    );

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));

    view.update(vcx, |v, cx| {
        assert!(v.open_workspace_file("long.rs").is_ok(), "open long.rs");
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        v.active_input = InputTarget::None;
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    // 1. Focus border stability on code-scroll-container: 0 px content shift across focus changes.
    let ln1_unfocused = must_some(vcx.debug_bounds("code-ln-1"), "code-ln-1 unfocused");
    view.update(vcx, |v, cx| {
        assert!(v.focus_input(InputTarget::EditorCanvas).is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let ln1_focused = must_some(vcx.debug_bounds("code-ln-1"), "code-ln-1 focused");
    assert_eq!(
        ln1_unfocused.origin, ln1_focused.origin,
        "focusing EditorCanvas must not shift code-scroll-container content (0 px border delta)"
    );
    assert_eq!(
        ln1_unfocused.size, ln1_focused.size,
        "focusing EditorCanvas must keep code-ln-1 size identical"
    );

    // 2. Clicking code-ln-2 must retain EditorLine focus (must not bubble to code-scroll-container).
    let ln2_bounds = must_some(vcx.debug_bounds("code-ln-2"), "code-ln-2 bounds");
    let ln2_code_pt = point(
        ln2_bounds.origin.x + px(140.0),
        ln2_bounds.origin.y + ln2_bounds.size.height * 0.5,
    );
    vcx.simulate_click(ln2_code_pt, Modifiers::none());
    vcx.run_until_parked();
    let (active_after_ln, cur_after_ln) = view.read_with(vcx, |v, _| {
        (
            v.active_input,
            v.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        )
    });
    assert_eq!(
        active_after_ln,
        InputTarget::EditorLine,
        "clicking code-ln-2 must stop propagation and retain InputTarget::EditorLine"
    );
    assert_eq!(cur_after_ln, Some(1));

    // 3. Clicking code-bp-1 must toggle breakpoint WITHOUT changing cursor_line or active_input.
    let bp1_bounds = must_some(vcx.debug_bounds("code-bp-1"), "code-bp-1 bounds");
    vcx.simulate_click(bounds_center(bp1_bounds), Modifiers::none());
    vcx.run_until_parked();
    let (active_after_bp, cur_after_bp, bp_count) = view.read_with(vcx, |v, _| {
        (
            v.active_input,
            v.workspace.active_doc.as_ref().map(|d| d.cursor_line),
            v.zed_dap
                .breakpoints()
                .iter()
                .filter(|b| b.rel_path == "long.rs" && b.line_1based == 1)
                .count(),
        )
    });
    assert_eq!(
        bp_count, 1,
        "clicking code-bp-1 must toggle breakpoint on line 1"
    );
    assert_eq!(
        cur_after_bp,
        Some(1),
        "clicking code-bp-1 must not bubble to code-ln-1 and change cursor_line"
    );
    assert_eq!(
        active_after_bp,
        InputTarget::EditorLine,
        "clicking code-bp-1 must not bubble and change active_input"
    );

    // 3b. Clicking code-fold-1 must toggle fold WITHOUT changing cursor_line or active_input.
    let vis_before_fold = view.read_with(vcx, |v, _| {
        v.workspace
            .active_doc
            .as_ref()
            .map(srx_ui::workspace::EditorDocument::visible_line_count)
            .unwrap_or(0)
    });
    let fold1_bounds = must_some(vcx.debug_bounds("code-fold-1"), "code-fold-1 bounds");
    vcx.simulate_click(bounds_center(fold1_bounds), Modifiers::none());
    vcx.run_until_parked();
    let (active_after_fold, cur_after_fold, vis_after_fold) = view.read_with(vcx, |v, _| {
        (
            v.active_input,
            v.workspace.active_doc.as_ref().map(|d| d.cursor_line),
            v.workspace
                .active_doc
                .as_ref()
                .map(srx_ui::workspace::EditorDocument::visible_line_count)
                .unwrap_or(0),
        )
    });
    assert!(
        vis_after_fold < vis_before_fold,
        "clicking code-fold-1 must collapse fold ({vis_after_fold} < {vis_before_fold})"
    );
    assert_eq!(
        cur_after_fold,
        Some(1),
        "clicking code-fold-1 must not bubble or mutate cursor_line"
    );
    assert_eq!(
        active_after_fold,
        InputTarget::EditorLine,
        "clicking code-fold-1 must not bubble or overwrite active_input"
    );
    // Unfold line 1 so subsequent CUA line navigation sees all lines.
    vcx.simulate_click(bounds_center(fold1_bounds), Modifiers::none());
    vcx.run_until_parked();

    // 4. CUA character, word, line, and document navigation, selection, delete, and atomic undo.
    view.update(vcx, |v, cx| {
        assert!(v.focus_input(InputTarget::EditorCanvas).is_ok());
        if let Some(d) = v.workspace.active_doc.as_mut() {
            d.cursor_line = 1;
            d.cursor_col = 0;
            d.sync_cursor_state_from_line_col();
        }
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let caret_start = must_some(
        vcx.debug_bounds("code-editor-caret"),
        "code-editor-caret must render when EditorCanvas has focus",
    );

    view.update(vcx, |v, cx| {
        assert!(v.handle_key_input_full("end", None, false, false, false, false));
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let col_at_end = view.read_with(vcx, |v, _| {
        v.workspace.active_doc.as_ref().map(|d| d.cursor_col)
    });
    assert!(
        col_at_end.unwrap_or(0) > 160,
        "CUA End on 160-char line must move caret to line end, got {col_at_end:?}"
    );
    let caret_end = must_some(
        vcx.debug_bounds("code-editor-caret"),
        "code-editor-caret after End",
    );
    assert!(
        caret_end.origin.x > caret_start.origin.x,
        "visible caret must advance horizontally on CUA End"
    );

    view.update(vcx, |v, cx| {
        assert!(v.handle_key_input_full("home", None, false, false, false, false));
        assert!(v.handle_key_input_full("right", None, false, false, false, false));
        assert!(v.handle_key_input_full("right", None, false, false, false, false));
        assert!(v.handle_key_input_full("left", None, false, false, false, false));
        cx.notify();
    });
    let col_after_lr = view.read_with(vcx, |v, _| {
        v.workspace.active_doc.as_ref().map(|d| d.cursor_col)
    });
    assert_eq!(
        col_after_lr,
        Some(1),
        "Home + Right + Right + Left must land on col 1"
    );

    // Navigate down 80 lines so code_scroll.scroll_to_item tracks cursor_line into view.
    let (cur_line_after_down, queued_scroll_target) = view.update(vcx, |v, cx| {
        for _ in 0..80 {
            assert!(v.handle_key_input_full("down", None, false, false, false, false));
        }
        assert!(v.handle_key_input_full("up", None, false, false, false, false));
        cx.notify();
        (
            v.workspace.active_doc.as_ref().map(|d| d.cursor_line),
            v.code_scroll.logical_scroll_top_index(),
        )
    });
    assert_eq!(cur_line_after_down, Some(80));
    assert_eq!(
        queued_scroll_target, 80,
        "code_scroll.scroll_to_item must queue cursor_line=80 on CUA navigation"
    );
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        vcx.debug_bounds("code-ln-81").is_some(),
        "code-ln-81 must scroll into the virtualized viewport after CUA Down"
    );
    assert!(
        vcx.debug_bounds("code-ln-1").is_none(),
        "code-ln-1 must scroll out of the virtualized viewport after jump to line 81"
    );

    // Verify horizontal scroll for the 160-char line (max_offset.x > 0).
    let max_h_scroll: f32 = view.read_with(vcx, |v, _| {
        v.code_scroll.0.borrow().base_handle.max_offset().x.into()
    });
    assert!(
        max_h_scroll > 0.0,
        "code-scroll-viewport must allow horizontal scroll for 160-char lines (max_offset.x={max_h_scroll})"
    );

    // Cmd+A selects the entire document buffer and copy_editor_selection returns full text.
    view.update(vcx, |v, cx| {
        assert!(v.handle_key_input_full("a", Some("a"), false, true, false, false));
        cx.notify();
    });
    let copied = view.update(vcx, |v, _| v.copy_editor_selection());
    assert_eq!(
        copied.as_deref(),
        Some(long_file.as_str()),
        "Cmd+A in CUA mode must select the entire document"
    );

    // Word navigation, document navigation, Delete, atomic selection replace + undo, and CRLF.
    use srx_editor::TextBuffer as _;
    let crlf_path = ws.join("crlf.rs");
    let _ = std::fs::write(&crlf_path, "alpha beta\r\ngamma delta\r\n");
    view.update(vcx, |v, cx| {
        assert!(v.open_workspace_file("crlf.rs").is_ok());
        assert!(v.focus_input(InputTarget::EditorCanvas).is_ok());
        // Alt+Shift+Right selects "alpha " (word + trailing space); typing "X" replaces atomically.
        assert!(v.handle_key_input_full("right", None, false, false, true, true));
        let sel = v
            .workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.selected_text());
        assert_eq!(sel.as_deref(), Some("alpha "));
        assert!(v.handle_key_input_full("x", Some("X"), false, false, false, false));
        // Single Cmd+Z must restore "alpha " atomically.
        assert!(v.handle_key_input_full("z", Some("z"), false, true, false, false));
        let restored = v.workspace.active_doc.as_ref().and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        });
        assert_eq!(restored.as_deref(), Some("alpha beta\r\ngamma delta\r\n"));

        // Pasting "(" must insert literal "(" without auto-close pair "()".
        assert!(v.handle_key_input_full("home", None, true, false, false, false));
        assert!(v.paste_into_editor("(").is_ok());
        let after_paste = v.workspace.active_doc.as_ref().and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        });
        assert_eq!(
            after_paste.as_deref(),
            Some("(alpha beta\r\ngamma delta\r\n")
        );
        // Delete removes the next char ('a'); Ctrl+End jumps to document end.
        assert!(v.handle_key_input_full("delete", None, false, false, false, false));
        assert!(v.handle_key_input_full("end", None, true, false, false, false));
        let end_line = v.workspace.active_doc.as_ref().map(|d| d.cursor_line);
        assert_eq!(end_line, Some(2));

        // CRLF: Right from end of line 0 crosses "\r\n" in one keypress to line 1 col 0.
        assert!(v.handle_key_input_full("home", None, true, false, false, false));
        assert!(v.handle_key_input_full("end", None, false, false, false, false));
        assert!(v.handle_key_input_full("right", None, false, false, false, false));
        let pos = v
            .workspace
            .active_doc
            .as_ref()
            .map(|d| (d.cursor_line, d.cursor_col));
        assert_eq!(pos, Some((1, 0)));
        cx.notify();
    });

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn issue_1286_tv_kiosk_tile_focus_causes_zero_layout_shift() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1920.0), px(1080.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let inner1_before = must_some(
        vcx.debug_bounds("tv-tile-inner-1"),
        "tv-tile-inner-1 focused",
    );
    let inner2_before = must_some(
        vcx.debug_bounds("tv-tile-inner-2"),
        "tv-tile-inner-2 unfocused",
    );

    // Move TV D-pad focus from tile 1 to tile 2.
    view.update(vcx, |v, cx| {
        assert!(v.handle_key_input_full("right", None, false, false, false, false));
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let inner1_after = must_some(
        vcx.debug_bounds("tv-tile-inner-1"),
        "tv-tile-inner-1 unfocused",
    );
    let inner2_after = must_some(
        vcx.debug_bounds("tv-tile-inner-2"),
        "tv-tile-inner-2 focused",
    );

    assert_eq!(
        inner1_before, inner1_after,
        "unfocusing tv-tile-1 must cause 0 px content shift"
    );
    assert_eq!(
        inner2_before, inner2_after,
        "focusing tv-tile-2 must cause 0 px content shift"
    );
}
