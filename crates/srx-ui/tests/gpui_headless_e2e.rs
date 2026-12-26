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
fn issue_1285_explorer_virtualizes_large_repos_clamps_indent_and_truncates() {
    let eps = px(1.0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ws = std::env::temp_dir().join(format!(
        "srx-ui-issue-1285-explorer-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&ws);
    assert!(std::fs::create_dir_all(&ws).is_ok(), "create explorer ws");

    for i in 0..260usize {
        let dir = ws.join(format!("dir_{:02}", i / 20));
        assert!(std::fs::create_dir_all(&dir).is_ok(), "create subdir");
        let file = dir.join(format!("file_{i:03}.rs"));
        assert!(
            std::fs::write(&file, "fn item() {}\n").is_ok(),
            "write file"
        );
    }
    let deep_dir = ws.join("a/b/c/d/e/f/g/h/i");
    assert!(
        std::fs::create_dir_all(&deep_dir).is_ok(),
        "create deep dir"
    );
    let deep_rel = "a/b/c/d/e/f/g/h/i/very_long_filename_for_ellipsis_truncation_in_narrow_rail.rs";
    assert!(
        std::fs::write(ws.join(deep_rel), "fn deep() {}\n").is_ok(),
        "write deep file"
    );

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));

    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.rail_width_px = 180.0;
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let (file_count, rows) = view.read_with(vcx, |v, _| {
        let paths: Vec<String> = v
            .workspace
            .files
            .iter()
            .map(|e| e.rel_path.clone())
            .collect();
        let tree = srx_ui::gpui::rail::build_explorer_tree_rows(&paths, &v.collapsed_dirs, false);
        (v.workspace.files.len(), tree)
    });
    assert!(
        file_count >= 261,
        "must scan >= 261 files, got {file_count}"
    );
    let rendered_files = rows.iter().filter(|r| !r.is_dir).count();
    assert_eq!(
        rendered_files, file_count,
        "explorer tree must not silently truncate past 128 or 256 files"
    );

    let rail_pane = must_some(vcx.debug_bounds("workbench-rail"), "workbench-rail");
    assert_non_zero_bounds(rail_pane, "workbench-rail");
    for id in [
        "rail-filter-All",
        "rail-filter-.rs",
        "rail-filter-.md",
        "rail-filter-TOML",
    ] {
        let chip = must_some(vcx.debug_bounds(id), id);
        assert_non_zero_bounds(chip, id);
        assert_bounds_contained(chip, rail_pane, eps, id);
    }

    let tail_path = "dir_12/file_259.rs";
    let tail_idx = must_some(
        rows.iter().position(|r| r.path == tail_path),
        "tail row index past 128",
    );
    assert!(tail_idx > 200, "tail row must sit past legacy 128 cap");
    view.update(vcx, |v, cx| {
        v.rail_tree_scroll
            .scroll_to_item(tail_idx, gpui::ScrollStrategy::Center);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let tail_bounds = must_some(
        vcx.debug_bounds("rail-file-dir_12/file_259.rs"),
        "tail file row after virtual scroll",
    );
    assert_non_zero_bounds(tail_bounds, "tail file row");
    assert_bounds_contained(tail_bounds, rail_pane, eps, "tail file row inside rail");

    let deep_idx = must_some(
        rows.iter().position(|r| r.path == deep_rel),
        "deeply nested row index",
    );
    view.update(vcx, |v, cx| {
        v.rail_tree_scroll
            .scroll_to_item(deep_idx, gpui::ScrollStrategy::Center);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let deep_bounds = must_some(
        vcx.debug_bounds(
            "rail-file-a/b/c/d/e/f/g/h/i/very_long_filename_for_ellipsis_truncation_in_narrow_rail.rs",
        ),
        "deeply nested file row",
    );
    assert_non_zero_bounds(deep_bounds, "deeply nested file row");
    assert_bounds_contained(
        deep_bounds,
        rail_pane,
        eps,
        "deeply nested row truncated inside 180 px rail",
    );

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn issue_1285_code_pane_tabs_toolbar_and_five_digit_gutter() {
    let eps = px(1.0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ws = std::env::temp_dir().join(format!(
        "srx-ui-issue-1285-code-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&ws);
    assert!(std::fs::create_dir_all(&ws).is_ok(), "create code ws");

    for i in 0..10usize {
        let name = format!("module_tab_{i:02}.rs");
        assert!(
            std::fs::write(ws.join(&name), format!("fn tab_{i}() {{}}\n")).is_ok(),
            "write tab file"
        );
    }
    let mut big_src = String::with_capacity(10_050 * 16);
    for line in 1..=10_050usize {
        big_src.push_str(&format!("let v_{line} = {line};\n"));
    }
    assert!(
        std::fs::write(ws.join("big_ten_thousand.rs"), &big_src).is_ok(),
        "write 10k-line file"
    );

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.inspector_open = true;
        v.terminal_drawer_open = true;
        v.terminal_split_axis = srx_kit::PaneSplitAxis::Horizontal;
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        for i in 0..10usize {
            assert!(
                v.open_workspace_file(&format!("module_tab_{i:02}.rs"))
                    .is_ok(),
                "open tab {i}"
            );
        }
        assert!(
            v.open_workspace_file("big_ten_thousand.rs").is_ok(),
            "open 10k-line file"
        );
        if let Some(doc) = v.workspace.active_doc.as_mut() {
            doc.dirty = true;
        }
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let code_pane = must_some(vcx.debug_bounds("code-pane"), "code-pane");
    let tab_strip = must_some(vcx.debug_bounds("code-tab-strip"), "code-tab-strip");
    let primary_bar = must_some(
        vcx.debug_bounds("code-toolbar-primary"),
        "code-toolbar-primary",
    );
    let btn_find = must_some(vcx.debug_bounds("code-btn-find"), "code-btn-find");
    let btn_revert = must_some(vcx.debug_bounds("code-btn-revert"), "code-btn-revert");
    let btn_save = must_some(vcx.debug_bounds("code-btn-save"), "code-btn-save");

    assert_bounds_contained(tab_strip, code_pane, eps, "code-tab-strip inside code-pane");
    assert_bounds_contained(
        primary_bar,
        code_pane,
        eps,
        "code-toolbar-primary inside code-pane",
    );
    for (label, b) in [
        ("code-btn-find", btn_find),
        ("code-btn-revert", btn_revert),
        ("code-btn-save", btn_save),
    ] {
        assert_non_zero_bounds(b, label);
        assert_bounds_contained(b, primary_bar, eps, label);
        assert_bounds_contained(b, code_pane, eps, label);
    }
    assert_siblings_disjoint(btn_find, btn_revert, eps, "Find vs Revert");
    assert_siblings_disjoint(btn_revert, btn_save, eps, "Revert vs Save");

    let expected_gutter_w = srx_ui::gpui::code::line_number_gutter_width_px(10_050);
    let gutter_1 = must_some(vcx.debug_bounds("code-gutter-1"), "code-gutter-1");
    assert!(
        gutter_1.size.width >= px(expected_gutter_w - 1.0),
        "5-digit gutter must scale to >= {expected_gutter_w} px, got {:?}",
        gutter_1.size.width
    );

    view.update(vcx, |v, cx| {
        v.code_scroll
            .scroll_to_item(9_999, gpui::ScrollStrategy::Center);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let gutter_10000 = must_some(vcx.debug_bounds("code-gutter-10000"), "code-gutter-10000");
    assert!(
        gutter_10000.size.width >= px(expected_gutter_w - 1.0),
        "line 10000 gutter width must fit 5 digits, got {:?}",
        gutter_10000.size.width
    );
    assert_bounds_contained(gutter_10000, code_pane, eps, "gutter 10000 in code-pane");

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn issue_1285_terminal_header_and_drawer_do_not_clip_actions_in_narrow_split() {
    let eps = px(1.0);
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1024.0), px(600.0)));

    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.inspector_open = false;
        v.terminal_drawer_open = true;
        v.terminal_split_axis = srx_kit::PaneSplitAxis::Horizontal;
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();

        let mut live = v.shell.live_state().clone();
        live.connected = true;
        live.sessions = (1..=5usize)
            .map(|i| srx_proto::LiveSessionInfo {
                session_id: format!("sess-{i}"),
                worktree_id: None,
                cwd: "/tmp".to_owned(),
                program: format!("/usr/local/bin/interactive_shell_{i}"),
                pid: 1000 + i as u32,
                cols: 80,
                rows: 24,
                last_seq: 1,
                alive: true,
                exit_code: None,
                created_ns: i as i64,
            })
            .collect();
        v.apply_daemon_snapshot(live);
        v.term_selection = Some(((0, 0), (0, 6)));
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let pty_pane = must_some(vcx.debug_bounds("pty-pane"), "pty-pane");
    let pty_header = must_some(vcx.debug_bounds("pty-header"), "pty-header");
    let drawer_bar = must_some(vcx.debug_bounds("pty-drawer-bar"), "pty-drawer-bar");
    let btn_new = must_some(vcx.debug_bounds("pty-btn-new"), "pty-btn-new");
    let btn_copy = must_some(vcx.debug_bounds("pty-btn-copy"), "pty-btn-copy");
    let btn_clear = must_some(vcx.debug_bounds("pty-btn-clear"), "pty-btn-clear");
    let btn_kill = must_some(vcx.debug_bounds("pty-btn-kill"), "pty-btn-kill");

    assert_bounds_contained(pty_header, pty_pane, eps, "pty-header in pty-pane");
    assert_bounds_contained(drawer_bar, pty_pane, eps, "pty-drawer-bar in pty-pane");
    for (label, b) in [
        ("pty-btn-new", btn_new),
        ("pty-btn-copy", btn_copy),
        ("pty-btn-clear", btn_clear),
        ("pty-btn-kill", btn_kill),
    ] {
        assert_non_zero_bounds(b, label);
        assert_bounds_contained(b, pty_header, eps, label);
        assert_bounds_contained(b, pty_pane, eps, label);
    }
    assert_siblings_disjoint(btn_copy, btn_clear, eps, "Copy vs Clear");
    assert_siblings_disjoint(btn_clear, btn_kill, eps, "Clear vs Kill");
}

#[test]
fn issue_1285_thread_first_wraps_and_inspector_diff_hunk_and_rows_stay_bounded() {
    let eps = px(1.0);
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(880.0), px(560.0)));

    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.rail_width_px = 180.0;
        v.inspector_open = true;
        v.inspector_width_px = 328.0;
        v.inspector_tab = InspectorTab::Diff;
        v.set_workspace_mode(WorkspaceMode::ThreadFirst);
        v.close_stage_overlay();

        v.shell.diff_review.hunks = vec![srx_kit::ReviewHunkEntry {
            path: "crates/srx-ui/src/deeply/nested/very_long_diff_path_that_must_truncate_with_ellipsis.rs"
                .to_owned(),
            change_id: srx_proto::ChangeId([0xAB; 16]),
            is_human_edit: false,
            text: format!(
                "@@ -1,2 +1,3 @@\n+    let long_diff_line = \"{}\";\n-    let old_line = 0;\n",
                "x".repeat(220)
            ),
        }];
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let thread_stage = must_some(vcx.debug_bounds("thread-stage"), "thread-stage");
    let thread_header = must_some(vcx.debug_bounds("thread-header"), "thread-header");
    let delta_bar = must_some(vcx.debug_bounds("thread-delta-bar"), "thread-delta-bar");
    let btn_ide = must_some(
        vcx.debug_bounds("thread-btn-ide-view"),
        "thread-btn-ide-view",
    );
    let btn_preview = must_some(vcx.debug_bounds("delta-btn-preview"), "delta-btn-preview");
    assert_bounds_contained(thread_header, thread_stage, eps, "thread-header in stage");
    assert_bounds_contained(delta_bar, thread_stage, eps, "delta-bar in stage");
    assert_bounds_contained(btn_ide, thread_stage, eps, "IDE View button in stage");
    assert_bounds_contained(btn_preview, thread_stage, eps, "Preview button in stage");

    let insp_pane = must_some(
        vcx.debug_bounds("workbench-inspector"),
        "workbench-inspector",
    );
    let insp_tabs = must_some(vcx.debug_bounds("insp-tab-strip"), "insp-tab-strip");
    assert_bounds_contained(insp_tabs, insp_pane, eps, "insp-tab-strip in inspector");
    assert!(
        insp_tabs.size.height <= px(44.0),
        "inspector tab strip must stay a compact single scrollable row (<= 44 px), got {:?}",
        insp_tabs.size.height
    );

    let hunk_hdr = must_some(vcx.debug_bounds("insp-hunk-hdr-0"), "insp-hunk-hdr-0");
    let btn_accept = must_some(vcx.debug_bounds("insp-hunk-accept-0"), "insp-hunk-accept-0");
    let btn_reject = must_some(vcx.debug_bounds("insp-hunk-reject-0"), "insp-hunk-reject-0");
    let diff_line = must_some(vcx.debug_bounds("insp-diff-line-2"), "insp-diff-line-2");

    assert_bounds_contained(
        hunk_hdr,
        insp_pane,
        eps,
        "hunk header inside 328 px inspector",
    );
    assert_bounds_contained(
        btn_accept,
        hunk_hdr,
        eps,
        "Accept button inside hunk header",
    );
    assert_bounds_contained(
        btn_reject,
        hunk_hdr,
        eps,
        "Reject button inside hunk header",
    );
    assert_bounds_contained(btn_accept, insp_pane, eps, "Accept button inside inspector");
    assert_bounds_contained(btn_reject, insp_pane, eps, "Reject button inside inspector");
    assert_siblings_disjoint(btn_accept, btn_reject, eps, "Accept vs Reject");

    let row_h = px(srx_ui::gpui::inspector::DIFF_ROW_H_PX);
    assert!(
        (hunk_hdr.size.height - row_h).abs() <= eps,
        "hunk header must match uniform diff row height {row_h:?}, got {:?}",
        hunk_hdr.size.height
    );
    assert!(
        (diff_line.size.height - row_h).abs() <= eps,
        "long diff line must stay single-line height {row_h:?}, got {:?}",
        diff_line.size.height
    );
    assert_bounds_contained(
        diff_line,
        insp_pane,
        eps,
        "long diff line clipped inside 328 px inspector",
    );
}
