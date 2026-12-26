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
fn issue_1282_viewport_width_budget_titlebar_and_statusbar_at_880x560_and_1024x600() {
    use srx_ui::gpui::splits::ResizeHandle;
    use srx_ui::{MAX_INSPECTOR_WIDTH_PX, MAX_RAIL_WIDTH_PX, MIN_CENTER_STAGE_WIDTH_PX};

    let eps = px(1.0);
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    for (vw, vh) in [
        (880.0_f32, 560.0_f32),
        (1024.0_f32, 600.0_f32),
        (1080.0_f32, 600.0_f32),
    ] {
        vcx.simulate_resize(size(px(vw), px(vh)));
        vcx.run_until_parked();

        for mode in [WorkspaceMode::ThreadFirst, WorkspaceMode::IdeFull] {
            view.update(vcx, |v, cx| {
                v.set_workspace_mode(mode);
                v.sidebar_collapsed = false;
                v.inspector_open = true;
                v.rail_width_px = MAX_RAIL_WIDTH_PX;
                v.inspector_width_px = MAX_INSPECTOR_WIDTH_PX;
                v.status_message = "Long operational status message that truncates with ellipsis inside narrow viewports".to_owned();
                cx.notify();
            });
            vcx.run_until_parked();
            assert!(vcx.refresh().is_ok());

            let root = must_some(
                vcx.debug_bounds("sharbh-desktop-root"),
                "sharbh-desktop-root",
            );
            assert_bounds_stable(
                root,
                Bounds::new(point(px(0.0), px(0.0)), size(px(vw), px(vh))),
                eps,
                "root viewport bounds",
            );

            // Center stage keeps >= 320 px width and inspector stays inside viewport width.
            let rail = must_some(vcx.debug_bounds("workbench-rail"), "workbench-rail");
            let center = must_some(vcx.debug_bounds("workbench-center"), "workbench-center");
            let inspector = must_some(
                vcx.debug_bounds("workbench-inspector"),
                "workbench-inspector",
            );
            assert_non_zero_bounds(rail, "workbench-rail");
            assert_non_zero_bounds(center, "workbench-center");
            assert_non_zero_bounds(inspector, "workbench-inspector");
            assert!(
                f32::from(center.size.width) >= MIN_CENTER_STAGE_WIDTH_PX - 1.0,
                "center width must stay >= {MIN_CENTER_STAGE_WIDTH_PX} at {vw}x{vh} ({mode:?}), got {center:?}"
            );
            assert_bounds_contained(rail, root, eps, "workbench-rail");
            assert_bounds_contained(center, root, eps, "workbench-center");
            assert_bounds_contained(inspector, root, eps, "workbench-inspector");
            assert_siblings_disjoint(rail, center, eps, "rail vs center");
            assert_siblings_disjoint(center, inspector, eps, "center vs inspector");

            // Dragging sash-rail right from a compressed layout must widen rail monotonically.
            if (vw - 880.0).abs() < 1.0 && mode == WorkspaceMode::ThreadFirst {
                let sash = must_some(vcx.debug_bounds("sash-rail"), "sash-rail");
                let start_pt = bounds_center(sash);
                let before_rail_w = f32::from(rail.size.width);
                vcx.simulate_mouse_down(start_pt, gpui::MouseButton::Left, Modifiers::none());
                vcx.simulate_mouse_move(
                    point(start_pt.x + px(40.0), start_pt.y),
                    Some(gpui::MouseButton::Left),
                    Modifiers::none(),
                );
                vcx.simulate_mouse_up(
                    point(start_pt.x + px(40.0), start_pt.y),
                    gpui::MouseButton::Left,
                    Modifiers::none(),
                );
                vcx.run_until_parked();
                assert!(vcx.refresh().is_ok());
                let rail_after_drag =
                    must_some(vcx.debug_bounds("workbench-rail"), "rail after sash drag");
                let center_after_drag = must_some(
                    vcx.debug_bounds("workbench-center"),
                    "center after sash drag",
                );
                assert!(
                    f32::from(rail_after_drag.size.width) > before_rail_w + 10.0,
                    "rightward rail drag must widen rail from {before_rail_w}, got {:?}",
                    rail_after_drag.size.width
                );
                assert!(
                    f32::from(center_after_drag.size.width) >= MIN_CENTER_STAGE_WIDTH_PX - 1.0,
                    "center width after sash drag must stay >= {MIN_CENTER_STAGE_WIDTH_PX}, got {center_after_drag:?}"
                );
            }

            // Stepping resize with finite or non-finite deltas must preserve valid bounds.
            view.update(vcx, |v, cx| {
                v.step_resize(ResizeHandle::Rail, f32::NAN);
                v.step_resize(ResizeHandle::Inspector, f32::INFINITY);
                v.step_resize(ResizeHandle::CenterSplit, f32::NAN);
                v.step_resize(ResizeHandle::Rail, 400.0);
                v.step_resize(ResizeHandle::Inspector, 400.0);
                cx.notify();
            });
            vcx.run_until_parked();
            assert!(vcx.refresh().is_ok());
            let (stored_rail, stored_insp, stored_split) = view.read_with(vcx, |v, _| {
                (v.rail_width_px, v.inspector_width_px, v.split_ratio)
            });
            assert!(stored_rail.is_finite(), "rail_width_px must stay finite");
            assert!(
                stored_insp.is_finite(),
                "inspector_width_px must stay finite"
            );
            assert!(stored_split.is_finite(), "split_ratio must stay finite");
            let center_after_step = must_some(
                vcx.debug_bounds("workbench-center"),
                "workbench-center after step_resize",
            );
            let insp_after_step = must_some(
                vcx.debug_bounds("workbench-inspector"),
                "workbench-inspector after step_resize",
            );
            assert!(
                f32::from(center_after_step.size.width) >= MIN_CENTER_STAGE_WIDTH_PX - 1.0,
                "center width after step_resize must stay >= {MIN_CENTER_STAGE_WIDTH_PX} at {vw}x{vh}, got {center_after_step:?}"
            );
            assert_bounds_contained(insp_after_step, root, eps, "inspector after step_resize");

            // 2 & 3. Titlebar groups and trailing buttons (including Settings) stay disjoint and inside [0, vw].
            let titlebar = must_some(vcx.debug_bounds("titlebar-root"), "titlebar-root");
            let tb_left = must_some(vcx.debug_bounds("titlebar-left"), "titlebar-left");
            let tb_palette = must_some(
                vcx.debug_bounds("btn-titlebar-palette"),
                "btn-titlebar-palette",
            );
            let tb_right = must_some(vcx.debug_bounds("titlebar-right"), "titlebar-right");
            assert_bounds_contained(tb_left, titlebar, eps, "titlebar-left");
            assert_bounds_contained(tb_palette, titlebar, eps, "btn-titlebar-palette");
            assert_bounds_contained(tb_right, titlebar, eps, "titlebar-right");
            assert_siblings_disjoint(tb_left, tb_palette, eps, "titlebar-left vs palette");
            assert_siblings_disjoint(tb_palette, tb_right, eps, "palette vs titlebar-right");

            let right_btn_ids = [
                "btn-mode-thread",
                "btn-mode-ide",
                "btn-titlebar-approval-beacon",
                "btn-rail-toggle",
                "btn-inspector-toggle",
                "btn-titlebar-tools",
                "btn-new-pty",
                "btn-split-cycle",
                "btn-settings-toggle",
            ];
            let mut btn_bounds = Vec::with_capacity(right_btn_ids.len());
            for id in right_btn_ids {
                let b = must_some(vcx.debug_bounds(id), id);
                assert_non_zero_bounds(b, id);
                assert_bounds_contained(b, root, eps, id);
                btn_bounds.push((id, b));
            }
            for i in 0..btn_bounds.len() {
                for j in (i + 1)..btn_bounds.len() {
                    let (ia, ba) = btn_bounds[i];
                    let (ib, bb) = btn_bounds[j];
                    assert_siblings_disjoint(ba, bb, eps, &format!("{ia} vs {ib} at {vw}x{vh}"));
                }
            }

            // Status bar clusters and key chips stay disjoint and contained inside [0, vw].
            let statusbar = must_some(vcx.debug_bounds("statusbar-root"), "statusbar-root");
            let st_left = must_some(
                vcx.debug_bounds("status-left-cluster"),
                "status-left-cluster",
            );
            let st_msg = must_some(vcx.debug_bounds("status-message"), "status-message");
            let st_right = must_some(
                vcx.debug_bounds("status-right-cluster"),
                "status-right-cluster",
            );
            assert_bounds_contained(st_left, statusbar, eps, "status-left-cluster");
            assert_bounds_contained(st_msg, statusbar, eps, "status-message");
            assert_bounds_contained(st_right, statusbar, eps, "status-right-cluster");
            assert_siblings_disjoint(st_left, st_msg, eps, "status-left vs status-message");
            assert_siblings_disjoint(st_msg, st_right, eps, "status-message vs status-right");
            assert_siblings_disjoint(st_left, st_right, eps, "status-left vs status-right");

            let trust = must_some(vcx.debug_bounds("status-trust-badge"), "status-trust-badge");
            let probs = must_some(
                vcx.debug_bounds("status-problems-count"),
                "status-problems-count",
            );
            let morph = must_some(vcx.debug_bounds("status-morph-chip"), "status-morph-chip");
            assert_bounds_contained(trust, statusbar, eps, "status-trust-badge");
            assert_bounds_contained(probs, statusbar, eps, "status-problems-count");
            assert_bounds_contained(morph, statusbar, eps, "status-morph-chip");
            assert_siblings_disjoint(trust, probs, eps, "trust vs problems");
            assert_siblings_disjoint(probs, morph, eps, "problems vs morph");
        }
    }
}

#[test]
fn issue_1284_modals_and_overlays_unclipped_and_non_trapping_at_880x560() {
    use srx_proto::PendingApprovalRecord;
    use srx_ui::gpui_app::SettingsSection;

    let eps = px(1.0);
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let root = Bounds::new(point(px(0.0), px(0.0)), size(px(880.0), px(560.0)));

    // 1. SafetyCapsule with 1 decided + 10 pending approvals stays inside 880x560, scrolls to
    // the selected pending item, preserves card height across selection, and allows Minimize.
    view.update(vcx, |v, cx| {
        let mut live = v.shell.live_state().clone();
        let mut approvals = vec![PendingApprovalRecord {
            id: "ap-decided-0".to_owned(),
            session_id: Some("sess-1".to_owned()),
            title: "Completed approval record before pending items".to_owned(),
            scope: "tool.exec.completed".to_owned(),
            status: "approved".to_owned(),
            created_ns: 900,
            decided_ns: Some(950),
            thread_id: Some("th-1".to_owned()),
            action_digest: None,
            action_risk: Some("read".to_owned()),
            payload_blake3: None,
        }];
        approvals.extend((0..10).map(|i| PendingApprovalRecord {
            id: format!("ap-{i}"),
            session_id: Some("sess-1".to_owned()),
            title: format!("Approval action #{i} for explicit review"),
            scope: format!("tool.exec.step_{i}"),
            status: "pending".to_owned(),
            created_ns: 1_000 + i as i64,
            decided_ns: None,
            thread_id: Some("th-1".to_owned()),
            action_digest: None,
            action_risk: Some("mutating".to_owned()),
            payload_blake3: None,
        }));
        live.approvals = approvals;
        live.pending_approval_count = 10;
        let _ = v.shell.apply_live_state_snapshot(live);
        v.open_approval_capsule();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let cap_card = must_some(
        vcx.debug_bounds("safety-capsule-card"),
        "safety-capsule-card with 10 approvals",
    );
    let cap_min = must_some(
        vcx.debug_bounds("capsule-btn-minimize"),
        "capsule-btn-minimize with 10 approvals",
    );
    let ap0_selected_h = must_some(
        vcx.debug_bounds("cap-ap-card-ap-0"),
        "cap-ap-card-ap-0 selected",
    )
    .size
    .height;
    assert_non_zero_bounds(cap_card, "safety-capsule-card");
    assert_non_zero_bounds(cap_min, "capsule-btn-minimize");
    assert_bounds_contained(cap_card, root, eps, "safety-capsule-card at 880x560");
    assert_bounds_contained(cap_min, cap_card, eps, "capsule-btn-minimize inside card");
    assert_bounds_contained(cap_min, root, eps, "capsule-btn-minimize at 880x560");

    // Moving selection off ap-0 preserves card height (constant border width).
    view.update(vcx, |v, cx| {
        let _ = v.handle_key_input_full("down", None, false, false, false, false);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let ap0_unselected_h = must_some(
        vcx.debug_bounds("cap-ap-card-ap-0"),
        "cap-ap-card-ap-0 unselected",
    )
    .size
    .height;
    assert!(
        (f32::from(ap0_selected_h) - f32::from(ap0_unselected_h)).abs() <= 0.5,
        "approval card height must stay constant across selection: {ap0_selected_h:?} vs {ap0_unselected_h:?}"
    );

    // Stepping down to the last pending approval scrolls cap-ap-card-ap-9 inside the card.
    for _ in 0..8 {
        view.update(vcx, |v, cx| {
            let _ = v.handle_key_input_full("down", None, false, false, false, false);
            cx.notify();
        });
    }
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let ap9_card = must_some(
        vcx.debug_bounds("cap-ap-card-ap-9"),
        "cap-ap-card-ap-9 scrolled into view",
    );
    assert_bounds_contained(
        ap9_card,
        cap_card,
        eps,
        "cap-ap-card-ap-9 inside safety-capsule-card",
    );

    // Click Minimize to close the capsule (never trapped).
    vcx.simulate_click(bounds_center(cap_min), Modifiers::none());
    vcx.run_until_parked();
    assert!(
        view.read_with(vcx, |v, _| !v.approval_capsule_open),
        "click on capsule-btn-minimize must minimize SafetyCapsule"
    );

    // 2. Settings modal: all 10 nav sections including Diagnostics & Report stay inside settings-card.
    view.update(vcx, |v, cx| {
        v.open_settings();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let set_card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card at 880x560",
    );
    let set_diag = must_some(
        vcx.debug_bounds("set-sec-Diagnostics"),
        "set-sec-Diagnostics",
    );
    let set_report = must_some(vcx.debug_bounds("set-sec-Report"), "set-sec-Report");
    assert_bounds_contained(set_card, root, eps, "settings-card at 880x560");
    assert_bounds_contained(set_diag, set_card, eps, "set-sec-Diagnostics inside card");
    assert_bounds_contained(set_report, set_card, eps, "set-sec-Report inside card");

    vcx.simulate_click(bounds_center(set_report), Modifiers::none());
    vcx.run_until_parked();
    assert_eq!(
        view.read_with(vcx, |v, _| v.settings_section),
        SettingsSection::Report,
        "clicking set-sec-Report must activate SettingsSection::Report"
    );

    // 3. Command Palette at 880x560: pressing Down 15 times scrolls pal-item-15 inside palette-card.
    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.open_palette();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let entry_count = view.read_with(vcx, |v, _| v.filtered_palette_entries().len());
    assert!(
        entry_count > 15,
        "expected > 15 default palette entries, got {entry_count}"
    );
    for _ in 0..15 {
        view.update(vcx, |v, cx| {
            let _ = v.handle_key_input_full("down", None, false, false, false, false);
            cx.notify();
        });
    }
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    // Run one more frame after layout-triggered scroll adjustment.
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    assert_eq!(view.read_with(vcx, |v, _| v.palette_selected), 15);
    let pal_card = must_some(vcx.debug_bounds("palette-card"), "palette-card at 880x560");
    let pal_item_15 = must_some(
        vcx.debug_bounds("pal-item-15"),
        "pal-item-15 scrolled into view",
    );
    assert_bounds_contained(pal_card, root, eps, "palette-card at 880x560");
    assert_bounds_contained(
        pal_item_15,
        pal_card,
        eps,
        "pal-item-15 inside palette-card",
    );

    // 4. Morph popover: fits inside 880x560, stays open on inner click, dismisses on outside click.
    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.open_morph_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let morph_pop = must_some(
        vcx.debug_bounds("morph-popover-overlay"),
        "morph-popover-overlay at 880x560",
    );
    assert_bounds_contained(morph_pop, root, eps, "morph-popover-overlay at 880x560");
    // Clicking inside popover header does not dismiss it.
    vcx.simulate_click(
        point(morph_pop.origin.x + px(24.0), morph_pop.origin.y + px(14.0)),
        Modifiers::none(),
    );
    vcx.run_until_parked();
    assert!(
        view.read_with(vcx, |v, _| v.morph_popover_open),
        "clicking inside morph-popover-overlay must keep it open"
    );
    // Click outside morph popover to dismiss it.
    vcx.simulate_click(point(px(20.0), px(20.0)), Modifiers::none());
    vcx.run_until_parked();
    assert!(
        view.read_with(vcx, |v, _| !v.morph_popover_open),
        "click outside morph-popover-overlay must dismiss it"
    );

    // 5. Quota popover: fits inside 880x560, stays open on inner click, dismisses on outside click.
    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.open_quota_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let quota_pop = must_some(
        vcx.debug_bounds("quota-popover-overlay"),
        "quota-popover-overlay at 880x560",
    );
    assert_bounds_contained(quota_pop, root, eps, "quota-popover-overlay at 880x560");
    vcx.simulate_click(
        point(quota_pop.origin.x + px(24.0), quota_pop.origin.y + px(14.0)),
        Modifiers::none(),
    );
    vcx.run_until_parked();
    assert!(
        view.read_with(vcx, |v, _| v.quota_panel.popover_open),
        "click inside quota-popover-overlay must keep it open"
    );
    vcx.simulate_click(point(px(20.0), px(20.0)), Modifiers::none());
    vcx.run_until_parked();
    assert!(
        view.read_with(vcx, |v, _| !v.quota_panel.popover_open),
        "click outside quota-popover-overlay must dismiss it"
    );

    // 6. Identity popover: fits inside 880x560, stays open on inner click, dismisses on Escape and outside click.
    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.shell.identity_view.active = true;
        v.open_identity_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let id_pop = must_some(
        vcx.debug_bounds("identity-popover-overlay"),
        "identity-popover-overlay at 880x560",
    );
    assert_bounds_contained(id_pop, root, eps, "identity-popover-overlay at 880x560");
    vcx.simulate_click(
        point(id_pop.origin.x + px(24.0), id_pop.origin.y + px(14.0)),
        Modifiers::none(),
    );
    vcx.run_until_parked();
    assert!(
        view.read_with(vcx, |v, _| v.identity_popover_open),
        "click inside identity-popover-overlay must keep it open"
    );
    view.update(vcx, |v, cx| {
        let _ = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        view.read_with(vcx, |v, _| !v.identity_popover_open),
        "Escape must dismiss identity-popover-overlay"
    );

    view.update(vcx, |v, cx| {
        v.open_identity_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    vcx.simulate_click(point(px(20.0), px(20.0)), Modifiers::none());
    vcx.run_until_parked();
    assert!(
        view.read_with(vcx, |v, _| !v.identity_popover_open),
        "click outside identity-popover-overlay must dismiss it"
    );
}
