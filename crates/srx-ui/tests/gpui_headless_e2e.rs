#![cfg(feature = "gpui-headless")]
#![forbid(unsafe_code)]

//! Red-First headless GPUI `VisualTestContext` integration tests (`design/testing.md`).

use gpui::{
    Bounds, EntityInputHandler, Modifiers, Pixels, Point, TestAppContext, VisualTestContext, point,
    px, size,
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
fn issue_1283_inspector_diff_single_scroll_owner_and_dynamic_height() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        let mut hunks = Vec::new();
        for hunk_idx in 0..3u8 {
            let mut lines = String::from("@@ -1,20 +1,24 @@\n");
            for line_no in 0..24 {
                lines.push_str(&format!("+let line_{hunk_idx}_{line_no} = {line_no};\n"));
            }
            hunks.push(srx_kit::ReviewHunkEntry {
                path: format!("crates/srx-ui/src/file_{hunk_idx}.rs"),
                text: lines,
                is_human_edit: false,
                change_id: srx_proto::ChangeId([hunk_idx.saturating_add(1); 16]),
            });
        }
        v.shell.diff_review.hunks = hunks;
        v.inspector_open = true;
        v.inspector_tab = InspectorTab::Diff;
        cx.notify();
    });

    // Verify compact 880x560 window has one scroll owner and no hardcoded 360 px overflow.
    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    assert!(
        vcx.debug_bounds("inspector-scroll").is_none(),
        "InspectorTab::Diff must not wrap diff list inside inspector-scroll"
    );
    let pane_bounds = must_some(
        vcx.debug_bounds("inspector-diff-pane"),
        "inspector-diff-pane bounds recorded",
    );
    let list_bounds = must_some(
        vcx.debug_bounds("insp-diff-virtual-list"),
        "insp-diff-virtual-list bounds recorded",
    );
    assert!(
        list_bounds.size.height > px(100.0) && list_bounds.size.height < px(360.0),
        "Diff virtual list height must fit 880x560 viewport dynamically, got {:?}",
        list_bounds.size.height
    );
    assert!(
        list_bounds.bottom() <= pane_bounds.bottom() + px(1.0),
        "Diff virtual list must stay inside inspector-diff-pane bounds"
    );
    let max_y_compact = view.read_with(vcx, |v, _| {
        v.diff_scroll.0.borrow().base_handle.max_offset().y
    });
    assert!(
        max_y_compact > px(0.0),
        "Diff virtual list must scroll overflow lines at 880x560, got max_offset.y={max_y_compact:?}"
    );

    // Verify tall 2560x1440 window expands the diff list beyond 360 px.
    vcx.simulate_resize(size(px(2560.0), px(1440.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let tall_list_bounds = must_some(
        vcx.debug_bounds("insp-diff-virtual-list"),
        "insp-diff-virtual-list bounds at 2560x1440",
    );
    assert!(
        tall_list_bounds.size.height > px(600.0),
        "Diff virtual list must fill tall viewport instead of fixed 360 px, got {:?}",
        tall_list_bounds.size.height
    );

    // Verify non-Diff inspector tabs still mount inspector-scroll.
    view.update(vcx, |v, cx| {
        v.inspector_tab = InspectorTab::Approvals;
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        vcx.debug_bounds("inspector-scroll").is_some(),
        "Non-Diff inspector tabs must mount inspector-scroll"
    );
    assert!(
        vcx.debug_bounds("inspector-diff-pane").is_none(),
        "Non-Diff inspector tabs must not mount inspector-diff-pane"
    );
}

#[test]
fn issue_1283_bottom_drawer_tabs_scroll_overflow_items() {
    use srx_ui::gpui_app::BottomDrawerTab;
    use srx_ui::ide::LspOverlayDiagnostic;
    use srx_ui::subsystems::{OutputLogLevel, OutputPanelLine, UiProcessEntry, UiTaskEntry};

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        v.terminal_drawer_open = true;
        v.terminal_maximized = false;
        v.terminal_split_axis = srx_kit::PaneSplitAxis::Vertical;
        v.split_ratio = 0.58;

        for idx in 0..24u32 {
            v.shell
                .ide_mut()
                .lsp_overlay
                .diagnostics
                .push(LspOverlayDiagnostic {
                    path: format!("src/mod_{idx}.rs"),
                    line: idx,
                    character: 1,
                    severity: 1,
                    code: Some(format!("E0{idx:03}")),
                    message: format!("Diagnostic row {idx} for scroll verification"),
                });
            v.shell
                .subsystems_mut()
                .output
                .channels
                .entry("Sharbh".to_owned())
                .or_default()
                .push(OutputPanelLine {
                    level: OutputLogLevel::Info,
                    text: format!("Output channel line {idx}"),
                });
            v.shell
                .subsystems_mut()
                .debug
                .console_lines
                .push(format!("Debug console entry {idx}"));
            v.shell.subsystems_mut().tasks.tasks.push(UiTaskEntry {
                label: format!("cargo-task-{idx}"),
                group: "build".to_owned(),
                depends_on: Vec::new(),
                source: "workspace".to_owned(),
                auto_run_denied: false,
            });
            v.shell
                .subsystems_mut()
                .processes
                .processes
                .push(UiProcessEntry {
                    pid: 4_000 + idx,
                    name: format!("srx-worker-{idx}"),
                    kind: "worker".to_owned(),
                    protected_daemon: false,
                    rss_kib: 12_288 + u64::from(idx),
                });
        }
        cx.notify();
    });

    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let non_terminal_tabs = [
        BottomDrawerTab::Problems,
        BottomDrawerTab::Output,
        BottomDrawerTab::DebugConsole,
        BottomDrawerTab::Tasks,
        BottomDrawerTab::Processes,
    ];
    for tab in non_terminal_tabs {
        view.update(vcx, |v, cx| {
            v.drawer_scroll.set_offset(point(px(0.0), px(0.0)));
            v.bottom_drawer_tab = tab;
            cx.notify();
        });
        vcx.run_until_parked();
        let _ = vcx.refresh();

        assert!(
            vcx.debug_bounds("bottom-drawer-scroll").is_some(),
            "Drawer tab {tab:?} must mount bottom-drawer-scroll"
        );
        let max_y = view.read_with(vcx, |v, _| v.drawer_scroll.max_offset().y);
        assert!(
            max_y > px(0.0),
            "Drawer tab {tab:?} must expose positive scroll range, got max_offset.y={max_y:?}"
        );
        view.update(vcx, |v, cx| {
            v.drawer_scroll.set_offset(point(px(0.0), -max_y));
            cx.notify();
        });
        vcx.run_until_parked();
        let _ = vcx.refresh();
        let offset_y = view.read_with(vcx, |v, _| v.drawer_scroll.offset().y);
        assert!(
            offset_y < px(0.0),
            "Drawer tab {tab:?} must accept scroll offset, got offset.y={offset_y:?}"
        );
    }
}

#[test]
fn issue_1283_stage_overlays_outliner_and_inspector_media_browser_scroll() {
    use srx_ui::gpui_app::MainStageOverlay;
    use srx_ui::security::PreviewRenderOutput;
    use srx_ui::workspace::{FilePreviewKind, WorkspacePreviewPayload};

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        // Populate excess Board worktrees.
        let mut live = v.shell.live_state().clone();
        for idx in 0..20usize {
            live.worktrees.push(srx_proto::WorktreeRecord {
                id: format!("wt-{idx}"),
                slug: format!("worktree-slug-{idx}"),
                branch: format!("feat/scroll-{idx}"),
                path: format!("/tmp/wt-{idx}"),
                base_ref: "main".to_owned(),
                card_state: srx_proto::WorktreeCardState::Todo,
                created_ns: 1,
                updated_ns: 1,
            });
        }
        v.shell.apply_live_state_snapshot(live);

        // Populate excess Roadmap nodes and edges.
        for idx in 0..20usize {
            v.shell.plan_board.nodes.push(srx_kit::PlanNode {
                id: format!("t-{idx:02}"),
                label: format!("Roadmap task {idx}"),
                epic: "e-scroll".to_owned(),
                status: "todo".to_owned(),
            });
            if idx > 0 {
                v.shell.plan_board.edges.push(srx_kit::PlanEdge {
                    from: format!("t-{:02}", idx - 1),
                    to: format!("t-{idx:02}"),
                    cycle_conflict: false,
                });
            }
        }
        let layout = v.shell.plan_board.compute_layout(false, &[]);
        v.plan_layout = Some(layout);

        // Populate excess Proposals map and swarm events.
        let nodes = (0..12u32)
            .map(|idx| srx_proto::MapRpcNode {
                file_path: format!("crates/srx-ui/src/node_{idx}.rs"),
                kind: "file".to_owned(),
                line: idx + 1,
            })
            .collect();
        v.last_map = Some(srx_proto::MapRpcResponse {
            completeness: "complete".to_owned(),
            offline_capable: true,
            total_scanned: 12,
            nodes,
        });
        for seq in 1..=8u64 {
            v.shell.swarm_events.push(srx_proto::SwarmPushEvent {
                seq,
                run_id: [seq as u8; 16],
                kind: "wave_update".to_owned(),
                task_key: format!("t-{seq}"),
                wave_index: 1,
                generation: 1,
                attempt: 1,
                status: "running".to_owned(),
                exit_code: None,
                summary: format!("Swarm event {seq} summary text"),
                timestamp_ns: 1_700_000_000_000 + seq as i64,
            });
        }

        // Populate excess Report draft.
        let long_report = (0..45)
            .map(|i| format!("Diagnostic line {i}: scroll verification payload"))
            .collect::<Vec<_>>()
            .join("\n");
        let draft_res = v.draft_sanitized_report(
            "Scroll verification report".to_owned(),
            long_report,
            "/repo",
            "/home",
        );
        assert!(draft_res.is_ok(), "draft_sanitized_report must succeed");

        // Populate excess Eval cases.
        for idx in 0..20usize {
            v.eval_gate.cases.push(srx_kit::EvalCaseSummary {
                id: format!("eval-{idx:02}"),
                schema_name: "patch.v1".to_owned(),
                passed: true,
                detail: format!("Eval case {idx} verified"),
            });
        }

        // Populate excess Markdown preview for InspectorTab::Media.
        let md_lines = (0..60)
            .map(|i| format!("- Preview line {i}: verified scrollable Markdown"))
            .collect::<Vec<_>>()
            .join("\n");
        v.workspace.active_preview = Some(WorkspacePreviewPayload {
            rel_path: "README.md".to_owned(),
            kind: FilePreviewKind::Markdown,
            size_bytes: md_lines.len() as u64,
            output: PreviewRenderOutput::Markdown {
                safe_text: md_lines,
                mermaid_blocks: Vec::new(),
            },
        });

        // Populate excess browser @eN refs for InspectorTab::Browser.
        for idx in 0..20u64 {
            v.browser_tool.refs.push(srx_proto::BrowserElementRefDto {
                handle: format!("@e{idx}"),
                frame_epoch: 1,
                role: "button".to_owned(),
                accessible_name: format!("Action button {idx}"),
            });
        }

        // Populate excess Outliner blocks.
        let outliner_md = (0..40)
            .map(|i| format!("- Outliner block item {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        v.outliner
            .load_document("journals/scroll_test.md", &outliner_md);
        cx.notify();
    });

    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let overlays = [
        MainStageOverlay::Board,
        MainStageOverlay::Roadmap,
        MainStageOverlay::Proposals,
        MainStageOverlay::Report,
        MainStageOverlay::Eval,
    ];
    for overlay in overlays {
        view.update(vcx, |v, cx| {
            v.open_stage_overlay(overlay);
            cx.notify();
        });
        vcx.run_until_parked();
        let _ = vcx.refresh();

        assert!(
            vcx.debug_bounds("stage-overlay-scroll").is_some(),
            "Overlay {overlay:?} must mount stage-overlay-scroll"
        );
        let max_y = view.read_with(vcx, |v, _| v.overlay_scroll.max_offset().y);
        assert!(
            max_y > px(0.0),
            "Overlay {overlay:?} must scroll overflow content, got max_offset.y={max_y:?}"
        );
    }

    // Verify Outliner stage scrolls overflow blocks.
    view.update(vcx, |v, cx| {
        v.close_stage_overlay();
        v.outliner.active = true;
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        vcx.debug_bounds("outliner-blocks-scroll").is_some(),
        "Outliner stage must mount outliner-blocks-scroll"
    );
    let outliner_max_y = view.read_with(vcx, |v, _| v.outliner_scroll.max_offset().y);
    assert!(
        outliner_max_y > px(0.0),
        "Outliner stage must scroll overflow blocks, got max_offset.y={outliner_max_y:?}"
    );

    // Verify InspectorTab::Media and InspectorTab::Browser scroll inside inspector-scroll.
    for tab in [InspectorTab::Media, InspectorTab::Browser] {
        view.update(vcx, |v, cx| {
            v.outliner.active = false;
            v.inspector_open = true;
            v.inspector_tab = tab;
            v.inspector_scroll.set_offset(point(px(0.0), px(0.0)));
            cx.notify();
        });
        vcx.run_until_parked();
        let _ = vcx.refresh();
        assert!(
            vcx.debug_bounds("inspector-scroll").is_some(),
            "InspectorTab::{tab:?} must mount inspector-scroll"
        );
        let insp_max_y = view.read_with(vcx, |v, _| v.inspector_scroll.max_offset().y);
        assert!(
            insp_max_y > px(0.0),
            "InspectorTab::{tab:?} must scroll overflow content, got max_offset.y={insp_max_y:?}"
        );
    }
}

#[test]
fn issue_1283_thread_first_feed_virtualizes_large_card_list_on_composer_input() {
    use srx_kit::ThreadCardKind;
    use srx_ui::antigravity::ThreadCard;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::ThreadFirst);
        v.close_stage_overlay();
        v.oc.thread_cards.clear();
        for idx in 1..=250u64 {
            let kind = match idx % 3 {
                0 => ThreadCardKind::CommandBlock,
                1 => ThreadCardKind::Prompt,
                _ => ThreadCardKind::ToolCall,
            };
            v.oc.thread_cards.push(ThreadCard {
                turn_id: idx,
                kind,
                title: format!("Turn {idx} action"),
                body: format!("Card {idx} summary output for virtualized feed."),
                worktree_id: None,
                change_ids: Vec::new(),
                forked_from_turn: None,
            });
        }
        cx.notify();
    });

    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    assert!(
        vcx.debug_bounds("thread-feed-scroll").is_some(),
        "ThreadFirst stage must mount thread-feed-scroll"
    );
    let (item_count, initial_rendered, max_y) = view.read_with(vcx, |v, _| {
        (
            v.thread_list_state.item_count(),
            v.last_thread_feed_rendered_items(),
            v.thread_list_state.max_offset_for_scrollbar().y,
        )
    });
    assert_eq!(item_count, 250, "ListState must track all 250 thread cards");
    assert!(
        max_y > px(0.0),
        "Virtualized thread feed must expose positive scroll range, got max_y={max_y:?}"
    );
    assert!(
        initial_rendered > 0 && initial_rendered < 40,
        "Virtualized thread feed must render bounded visible cards (rendered {initial_rendered} of 250)"
    );
    assert!(
        vcx.debug_bounds("thread-card-1").is_some(),
        "Top visible card must render at initial scroll position"
    );
    assert!(
        vcx.debug_bounds("thread-card-250").is_none(),
        "Off-screen tail card must not render before scroll"
    );

    // Type into ChatComposer and verify every keystroke keeps rendered work bounded.
    view.update(vcx, |v, cx| {
        let _ = v.focus_input(InputTarget::ChatComposer);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    for ch in "hello world".chars() {
        let s = ch.to_string();
        view.update(vcx, |v, cx| {
            let _ = v.handle_key_input_full(&s, Some(&s), false, false, false, false);
            cx.notify();
        });
        vcx.run_until_parked();
        let _ = vcx.refresh();
        let rendered_on_key = view.read_with(vcx, |v, _| v.last_thread_feed_rendered_items());
        assert!(
            rendered_on_key > 0 && rendered_on_key < 40,
            "Composer keystroke must keep rendered card count bounded (actual: {rendered_on_key})"
        );
    }

    // Scroll to the end. Verify the tail card renders and the top card leaves the viewport.
    view.update(vcx, |v, cx| {
        v.thread_list_state.scroll_to_end();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    assert!(
        vcx.debug_bounds("thread-card-250").is_some(),
        "Tail card 250 must render after end scroll"
    );
    assert!(
        vcx.debug_bounds("thread-card-1").is_none(),
        "Feed must drop top card 1 after end scroll"
    );

    // Simulate MAX_CHAT_HISTORY sliding-window eviction (drain head + append tail):
    // scroll anchor must stay near the bottom instead of snapping back to the top card.
    view.update(vcx, |v, cx| {
        v.oc.thread_cards.remove(0);
        v.oc.thread_cards.push(srx_ui::antigravity::ThreadCard {
            turn_id: 251,
            kind: srx_kit::ThreadCardKind::Prompt,
            title: "Turn 251".to_owned(),
            body: "Sliding-window appended turn.".to_owned(),
            worktree_id: None,
            change_ids: Vec::new(),
            forked_from_turn: None,
        });
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        vcx.debug_bounds("thread-card-2").is_none(),
        "Sliding-window eviction must not snap scroll back to the top card"
    );

    // External ListState mismatch and clear (N -> 0 -> 1) must sync without panic.
    view.update(vcx, |v, cx| {
        v.thread_list_state.reset(0);
        v.oc.thread_cards.push(srx_ui::antigravity::ThreadCard {
            turn_id: 252,
            kind: srx_kit::ThreadCardKind::Prompt,
            title: "Turn 252".to_owned(),
            body: "Recovery after mismatch.".to_owned(),
            worktree_id: None,
            change_ids: Vec::new(),
            forked_from_turn: None,
        });
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_eq!(
        view.read_with(vcx, |v, _| v.thread_list_state.item_count()),
        251
    );

    view.update(vcx, |v, cx| {
        v.oc.thread_cards.clear();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_eq!(
        view.read_with(vcx, |v, _| v.thread_list_state.item_count()),
        0
    );
}
