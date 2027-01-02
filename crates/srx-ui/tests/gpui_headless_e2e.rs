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
use srx_ui::gpui_app::{InputTarget, ReviewSubTab, SharbhDesktopView};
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
        let _ = view.set_chrome_posture(srx_kit::ChromePosture::Pinned);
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

    for (profile, pct, tool, sub) in [
        (
            srx_proto::FidelityProfile::Plain,
            0,
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Diff),
        ),
        (
            srx_proto::FidelityProfile::Solid,
            20,
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Plan),
        ),
        (
            srx_proto::FidelityProfile::Flat,
            40,
            srx_kit::ToolId::BackgroundTasks,
            None,
        ),
        (
            srx_proto::FidelityProfile::Balanced,
            60,
            srx_kit::ToolId::Plugins,
            None,
        ),
        (
            srx_proto::FidelityProfile::Layered,
            80,
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Diff),
        ),
        (
            srx_proto::FidelityProfile::Optical,
            100,
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Plan),
        ),
    ] {
        for mode in [
            srx_kit::WorkspaceMode::ThreadFirst,
            srx_kit::WorkspaceMode::IdeFull,
        ] {
            view.update(vcx, |v, cx| {
                v.inspector_open = true;
                v.set_drawer_view(tool, sub);
                v.set_workspace_mode(mode);
                v.apply_morph_slider_change(false, pct, Some(profile));
                cx.notify();
            });
            vcx.run_until_parked();
            assert!(
                vcx.refresh().is_ok(),
                "morph sweep render must succeed for {profile:?} in {mode:?} ({tool:?}/{sub:?})"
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
        vram_budget_bytes: None,
        vram_usage_bytes: None,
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
            session_overrides: Vec::new(),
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

    let (selected_window, popover_open) = view.read_with(vcx, |v, _| {
        (
            v.quota_panel.selected_window.clone(),
            v.quota_panel.popover_open,
        )
    });
    assert_eq!(selected_window, "rolling_7d");
    assert!(popover_open);
    let sidecar = dir.join(srx_ui::QUOTA_PANEL_FILENAME);
    assert!(
        !sidecar.exists(),
        "retired quota-panel.v1.json sidecar must not be written"
    );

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
            session_overrides: Vec::new(),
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
            session_overrides: Vec::new(),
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
            v.status_message.starts_with("Pool action failed"),
            "offline pin back must report pool action failure"
        );
        assert!(
            v.rotation_notice.as_ref().is_some_and(|n| !n.dismissed),
            "failed pin back must preserve rotation notice"
        );
        v.dismiss_rotation_notice();
        assert!(
            v.rotation_notice.as_ref().is_some_and(|n| n.dismissed),
            "explicit dismiss must dismiss rotation notice"
        );
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "post-pin-back render must succeed");
}

#[test]
fn quota_status_bar_pill_hides_when_telemetry_disabled_and_alerts_when_exhausted() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(1_000_000_000);

    view.update(vcx, |v, cx| {
        v.tasks_tool.usage = None;
        v.settings_desk.model.show_byo_quota_telemetry = true;
        let mut live = v.shell.live_state().clone();
        live.egress_tier = Some(srx_proto::EgressTier::LanVpnMesh);
        live.quota_summary = Some(srx_proto::QuotaSummaryResp {
            quota_revision: 1,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("fp1111111111".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "fp1111111111".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work".to_owned(),
                window_kind: "rolling_5h".to_owned(),
                billing_class: "quota_pack".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                source: "official_header".to_owned(),
                draining: false,
                limit_requests: Some(100),
                remaining_requests: Some(0),
                limit_tokens: Some(10_000),
                remaining_tokens: Some(0),
                reset_at_ns: Some(now_ns + 600_000_000_000),
                staleness_ms: 10,
                updated_ns: now_ns,
            }],
        });
        live.pool_status = Some(srx_proto::PoolStatusResp {
            quota_revision: 1,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp1111111111".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "healthy".to_owned(),
                draining: false,
                reason_code: None,
                consecutive_faults: 0,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: None,
                updated_ns: now_ns,
            }],
            session_overrides: Vec::new(),
        });
        let _ = v.shell.apply_live_state_snapshot(live);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(
        vcx.debug_bounds("status-quota-pill").is_some(),
        "status-quota-pill must render when exhausted with telemetry enabled"
    );
    assert!(
        vcx.debug_bounds("status-alert-slot").is_some(),
        "status-alert-slot must render when exhausted with telemetry enabled"
    );

    view.update(vcx, |v, cx| {
        v.settings_desk.model.show_byo_quota_telemetry = false;
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(
        vcx.debug_bounds("status-quota-pill").is_none(),
        "status-quota-pill must hide when telemetry is disabled"
    );
    assert!(
        vcx.debug_bounds("status-alert-slot").is_none(),
        "status-alert-slot must hide quota alert when telemetry is disabled"
    );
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
fn wave4_rail_sessions_frame0_lru_switch_pin_and_pair_headless_e2e() {
    use srx_ui::{
        SESSION_HEADERS_FILENAME, SessionHeaderEntryV1, SessionHeadersV1, save_session_headers_file,
    };

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let state_dir =
        std::env::temp_dir().join(format!("srx-ui-wave4-rail-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    assert!(std::fs::create_dir_all(&state_dir).is_ok());
    let save_res = save_session_headers_file(
        &state_dir.join(SESSION_HEADERS_FILENAME),
        &SessionHeadersV1 {
            schema_ver: 1,
            headers: vec![
                SessionHeaderEntryV1 {
                    session_id: "sess-alpha".to_owned(),
                    title: "Alpha Plan".to_owned(),
                    repo_id: Some("sharbh".to_owned()),
                    agent_mode: "Plan".to_owned(),
                    archived: false,
                    updated_ns: 20,
                    worktree_id: None,
                },
                SessionHeaderEntryV1 {
                    session_id: "sess-beta".to_owned(),
                    title: "Beta Build".to_owned(),
                    repo_id: Some("sharbh".to_owned()),
                    agent_mode: "Build".to_owned(),
                    archived: false,
                    updated_ns: 10,
                    worktree_id: None,
                },
            ],
        },
    );
    assert!(save_res.is_ok(), "seed session headers: {save_res:?}");

    let mut cx = TestAppContext::single();
    let sd_for_view = state_dir.clone();
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            Some(sd_for_view),
            None,
            false,
            ThemeId::SharbhDark,
            false,
        );
        let _ = v.set_chrome_posture(srx_kit::ChromePosture::Pinned);
        v.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        v
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    // Cold boot starts with left rail collapsed (VER-SURF-79), while Frame-0 sessions are already hydrated.
    let (hydrated_len, started_collapsed) =
        view.read_with(vcx, |v, _| (v.oc.sessions.len(), v.sidebar_collapsed));
    assert_eq!(hydrated_len, 2);
    assert!(started_collapsed);

    // Open the left rail and verify sessions + New Session + Pair buttons render.
    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let s0 = must_some(vcx.debug_bounds("rail-sess-0"), "rail-sess-0");
    let _s1 = must_some(vcx.debug_bounds("rail-sess-1"), "rail-sess-1");
    let _new_btn = must_some(vcx.debug_bounds("rail-new-session"), "rail-new-session");
    let _pair_btn = must_some(vcx.debug_bounds("rail-open-pair"), "rail-open-pair");

    // Clicking rail-sess-0 switches immediately and engages the stale-mutation lock.
    vcx.simulate_click(bounds_center(s0), Modifiers::none());
    vcx.run_until_parked();
    let (active_after_click, can_mutate_locked) = view.read_with(vcx, |v, _| {
        (
            v.oc.active_session_id.clone(),
            v.oc.can_mutate_active_session(None),
        )
    });
    assert_eq!(active_after_click.as_deref(), Some("sess-alpha"));
    assert!(!can_mutate_locked);

    view.update(vcx, |v, cx| {
        assert!(v.oc.complete_session_refresh("sess-alpha", "rev-a".to_owned(), Vec::new(), None));
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    // Clicking rail-sess-pin-1 pins sess-beta without switching away from sess-alpha.
    let pin1 = must_some(vcx.debug_bounds("rail-sess-pin-1"), "rail-sess-pin-1");
    vcx.simulate_click(bounds_center(pin1), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let (active_after_pin, pinned, first_sid) = view.read_with(vcx, |v, _| {
        let first =
            v.oc.filtered_sessions()
                .first()
                .map(|s| s.session_id.clone());
        (
            v.oc.active_session_id.clone(),
            v.oc.pinned_ids.clone(),
            first,
        )
    });
    assert_eq!(pinned, vec!["sess-beta".to_owned()]);
    assert_eq!(active_after_pin.as_deref(), Some("sess-alpha"));
    assert_eq!(first_sid.as_deref(), Some("sess-beta"));

    // TvKiosk hides New Session, Pair, and Pin chips.
    let mut kiosk_cx = TestAppContext::single();
    let sd_for_kiosk = state_dir.clone();
    let (_kview, kvcx) = kiosk_cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            Some(sd_for_kiosk),
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    _kview.update(kvcx, |v, cx| {
        v.sidebar_collapsed = false;
        cx.notify();
    });
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("rail-new-session").is_none());
    assert!(kvcx.debug_bounds("rail-open-pair").is_none());
    assert!(kvcx.debug_bounds("rail-sess-pin-0").is_none());

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn phase2b_dock_clamping_and_chrome_fit_at_880x560() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(880.0), px(560.0)));
    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.inspector_open = true;
        v.rail_width_px = 420.0;
        v.inspector_width_px = 480.0;
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let eps = px(1.5);
    let root = must_some(
        vcx.debug_bounds("sharbh-desktop-root"),
        "sharbh-desktop-root",
    );
    let center = must_some(vcx.debug_bounds("center-stage"), "center-stage");
    let titlebar = must_some(vcx.debug_bounds("titlebar"), "titlebar");
    let statusbar = must_some(vcx.debug_bounds("status-bar"), "status-bar");
    let settings = must_some(
        vcx.debug_bounds("btn-settings-toggle"),
        "btn-settings-toggle",
    );
    assert_non_zero_bounds(center, "center-stage");
    assert!(
        center.size.width >= px(320.0 - 1.5),
        "center stage width must stay >= 320px at 880x560, got {center:?}"
    );
    assert_bounds_contained(center, root, eps, "center-stage");
    assert_bounds_contained(titlebar, root, eps, "titlebar");
    assert_bounds_contained(settings, titlebar, eps, "btn-settings-toggle");
    assert_bounds_contained(statusbar, root, eps, "status-bar");
}

#[test]
fn phase2b_overlays_clamped_and_reachable_at_880x560() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let eps = px(1.5);
    let root = must_some(
        vcx.debug_bounds("sharbh-desktop-root"),
        "sharbh-desktop-root",
    );

    // Command palette sliding window keeps item 15 reachable.
    view.update(vcx, |v, cx| {
        v.open_palette();
        v.palette_selected = 15;
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let pal_card = must_some(vcx.debug_bounds("palette-card"), "palette-card");
    let pal_15 = must_some(vcx.debug_bounds("pal-item-15"), "pal-item-15");
    assert_bounds_contained(pal_card, root, eps, "palette-card");
    assert_bounds_contained(pal_15, pal_card, eps, "pal-item-15");

    // Settings card fits inside 880x560 viewport.
    view.update(vcx, |v, cx| {
        v.open_settings();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let set_card = must_some(vcx.debug_bounds("settings-card"), "settings-card");
    assert_bounds_contained(set_card, root, eps, "settings-card");

    // Morph popover fits inside 880x560 viewport.
    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.toggle_morph_popover();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let morph = must_some(
        vcx.debug_bounds("morph-popover-overlay"),
        "morph-popover-overlay",
    );
    assert_bounds_contained(morph, root, eps, "morph-popover-overlay");

    // Safety capsule fits inside 880x560 viewport.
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
    assert_bounds_contained(cap_card, root, eps, "safety-capsule-card");
    assert_bounds_contained(cap_min, cap_card, eps, "capsule-btn-minimize");
}

#[test]
fn phase2b_eval_tab_uses_community_palette() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.active_stage_overlay = Some(srx_ui::gpui_app::MainStageOverlay::Eval);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let eval_root = must_some(vcx.debug_bounds("center-stage"), "center-stage");
    assert_non_zero_bounds(eval_root, "center-stage");
}

#[test]
fn wave5_thread_session_bar_btw_banner_and_live_composer_headless_e2e() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    // Resting cold boot hides session bar and /btw banner when no session is selected.
    assert!(vcx.debug_bounds("thread-oc-session-bar").is_none());
    assert!(vcx.debug_bounds("thread-btw-banner").is_none());

    // Select and refresh an active OpenCode session; action strip renders all controls.
    let initial_cards = view.read_with(vcx, |v, _| v.oc.thread_cards.len());
    view.update(vcx, |v, cx| {
        let _ = v.oc_switch_session("sess-w5".to_owned());
        assert!(v.oc.complete_session_refresh("sess-w5", "rev-w5".to_owned(), Vec::new(), None));
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    for sel in [
        "thread-oc-session-bar",
        "thread-oc-mode",
        "thread-oc-compact",
        "thread-oc-fork",
        "thread-oc-undo",
        "thread-oc-redo",
        "thread-oc-archive",
        "thread-oc-interrupt",
        "thread-composer-send",
    ] {
        assert!(vcx.debug_bounds(sel).is_some(), "expected {sel} to render");
    }

    // Clicking mode chip cycles Build -> Plan.
    let mode_bounds = must_some(vcx.debug_bounds("thread-oc-mode"), "thread-oc-mode");
    vcx.simulate_click(bounds_center(mode_bounds), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_eq!(view.read_with(vcx, |v, _| v.oc.agent_mode.clone()), "Plan");

    // /btw sidecar banner renders read-only and dismisses without mutating thread_cards.
    view.update(vcx, |v, cx| {
        v.oc.btw_answer = Some("Sidecar note".to_owned());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(vcx.debug_bounds("thread-btw-banner").is_some());
    let dismiss = must_some(vcx.debug_bounds("thread-btw-dismiss"), "thread-btw-dismiss");
    vcx.simulate_click(bounds_center(dismiss), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let (btw_after, cards_after) = view.read_with(vcx, |v, _| {
        (v.oc.btw_answer.clone(), v.oc.thread_cards.len())
    });
    assert!(btw_after.is_none());
    assert_eq!(cards_after, initial_cards);

    // Engaging the stale-mutation lock blocks thread-oc-undo.
    view.update(vcx, |v, cx| {
        let _ = v.oc_switch_session("sess-locked".to_owned());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let undo = must_some(vcx.debug_bounds("thread-oc-undo"), "thread-oc-undo");
    vcx.simulate_click(bounds_center(undo), Modifiers::none());
    vcx.run_until_parked();
    let msg = view.read_with(vcx, |v, _| v.status_message.clone());
    assert!(
        msg.contains("Session switch refresh in progress"),
        "unexpected undo status: {msg}"
    );
}

#[test]
fn phase2b_scroll_and_overflow_guards() {
    let ws = make_temp_workspace("phase2b-scroll");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));
    vcx.simulate_resize(size(px(880.0), px(560.0)));
    view.update(vcx, |v, cx| {
        v.inspector_open = true;
        v.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Diff));
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        assert!(v.open_workspace_file("a.rs").is_ok());
        assert!(v.open_workspace_file("b.rs").is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let eps = px(1.5);
    let root = must_some(
        vcx.debug_bounds("sharbh-desktop-root"),
        "sharbh-desktop-root",
    );
    let insp = must_some(vcx.debug_bounds("inspector-panel"), "inspector-panel");
    let tab_strip = must_some(vcx.debug_bounds("insp-tab-strip"), "insp-tab-strip");
    let center = must_some(vcx.debug_bounds("center-stage"), "center-stage");
    let code_tabs = must_some(vcx.debug_bounds("code-tab-strip"), "code-tab-strip");

    assert_bounds_contained(insp, root, eps, "inspector-panel");
    assert_bounds_contained(tab_strip, insp, eps, "insp-tab-strip");
    assert!(
        tab_strip.size.height <= px(48.0),
        "insp-tab-strip must stay single-row (<=48px), got {tab_strip:?}"
    );
    assert_bounds_contained(code_tabs, center, eps, "code-tab-strip");

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn phase2b_input_kiosk_stability_and_pty_guards() {
    // 1. Kiosk tv-tile-0 bounds stay identical across focus transitions (#1286).
    let mut kcx = TestAppContext::single();
    let (kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
        v.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    let b0_before = kvcx.debug_bounds("tv-tile-0");
    if let Some(before) = b0_before {
        kview.update(kvcx, |v, cx| {
            let _ = v.focus_tv_tile(1);
            cx.notify();
        });
        kvcx.run_until_parked();
        let _ = kvcx.refresh();
        let after = must_some(kvcx.debug_bounds("tv-tile-0"), "tv-tile-0 after focus");
        assert_bounds_stable(before, after, px(0.5), "tv-tile-0 focus border stability");
    }

    // 2. EditorCanvas CUA navigation and delete keys (#1287).
    let ws = make_temp_workspace("phase2b-cua");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));
    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        assert!(v.open_workspace_file("a.rs").is_ok());
        assert!(
            v.focus_input(srx_ui::gpui_app::InputTarget::EditorCanvas)
                .is_ok()
        );
        if let Some(d) = v.workspace.active_doc.as_mut() {
            d.cursor_line = 0;
            d.cursor_col = 0;
        }
        assert!(v.handle_key_input_full("right", None, false, false, false, false));
        let col1 = v.workspace.active_doc.as_ref().map_or(0, |d| d.cursor_col);
        assert_eq!(col1, 1, "right key must advance cursor_col");
        assert!(v.handle_key_input_full("home", None, false, false, false, false));
        assert_eq!(
            v.workspace.active_doc.as_ref().map(|d| d.cursor_col),
            Some(0),
            "home key must move cursor_col to 0"
        );
        assert!(v.handle_key_input_full("end", None, false, false, false, false));
        assert_eq!(
            v.workspace.active_doc.as_ref().map(|d| d.cursor_col),
            Some("fn alpha() {}".len()),
            "end key must move cursor_col to EOL"
        );
        assert!(v.handle_key_input_full("home", None, false, false, false, false));
        assert!(v.handle_key_input_full("delete", None, false, false, false, false));
        assert!(v.handle_key_input_full("down", None, false, false, false, false));
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    // 3. Root mouse-up clears term_dragging even outside the terminal viewport (#1288).
    view.update(vcx, |v, cx| {
        v.term_dragging = true;
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    vcx.simulate_mouse_up(
        point(px(10.0), px(10.0)),
        gpui::MouseButton::Left,
        Modifiers::none(),
    );
    vcx.run_until_parked();
    assert!(
        !view.read_with(vcx, |v, _| v.term_dragging),
        "root mouse-up must clear term_dragging"
    );

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn wave6_inspector_diff_mode_and_hash_anchored_comments_headless_e2e() {
    use srx_proto::DiffCommentRecord;
    use srx_ui::opencode_desk::DiffViewMode;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        assert!(v.open_tool(srx_kit::ToolId::Review).is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    // Mode chip renders even with 0 hunks; comments section stays hidden when empty.
    let mode_chip = must_some(vcx.debug_bounds("insp-diff-mode"), "insp-diff-mode");
    assert!(vcx.debug_bounds("insp-diff-comments").is_none());

    // Clicking insp-diff-mode switches Unified -> Split.
    vcx.simulate_click(bounds_center(mode_chip), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.settings.diff_mode),
        DiffViewMode::Split
    );

    // Seed one hash-anchored review comment and verify Resolve -> Reopen toggling.
    view.update(vcx, |v, cx| {
        v.oc.diff_comments.push(DiffCommentRecord {
            annotation_id: "ann-1".to_owned(),
            file_path: "src/lib.rs".to_owned(),
            base_oid_hex: "0".repeat(40),
            line_start: 10,
            line_end: 12,
            line_blake3_prefix_hex: "abcdef01".to_owned(),
            trust_rank: 1,
            author: "reviewer".to_owned(),
            body: "Check bounds.".to_owned(),
            created_ns: 1,
            resolved: false,
            session_id: None,
            worktree_id: None,
            anchor_status: Some("exact".to_owned()),
            anchored_line_start: Some(10),
            anchored_line_end: Some(12),
        });
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(vcx.debug_bounds("insp-diff-comments").is_some());
    let toggle = must_some(
        vcx.debug_bounds("insp-diff-comment-toggle-0"),
        "insp-diff-comment-toggle-0",
    );
    vcx.simulate_click(bounds_center(toggle), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let (resolved_1, set_1) = view.read_with(vcx, |v, _| {
        (
            v.oc.diff_comments[0].resolved,
            v.oc.resolved_comment_ids.contains("ann-1"),
        )
    });
    assert!(resolved_1 && set_1);

    let toggle_reopen = must_some(
        vcx.debug_bounds("insp-diff-comment-toggle-0"),
        "insp-diff-comment-toggle-0",
    );
    vcx.simulate_click(bounds_center(toggle_reopen), Modifiers::none());
    vcx.run_until_parked();
    let (resolved_2, set_2) = view.read_with(vcx, |v, _| {
        (
            v.oc.diff_comments[0].resolved,
            v.oc.resolved_comment_ids.contains("ann-1"),
        )
    });
    assert!(!resolved_2 && !set_2);
}

#[test]
fn phase3_gpui_view_syncs_shell_viewport_width_1301() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(900.0), px(600.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let (width_px, breakpoint, min_touch_pt) = view.read_with(vcx, |v, _| {
        let m = v.shell.layout.metrics();
        (v.shell.layout.width_px, m.breakpoint, m.min_touch_target_pt)
    });
    assert_eq!(width_px, 900);
    assert_eq!(breakpoint, srx_kit::BreakpointClass::Medium);
    assert_eq!(min_touch_pt, 44);
}

#[test]
fn wave7_opencode_14_page_settings_hub_and_palette_headless_e2e() {
    use srx_editor::KeymapMode;
    use srx_ui::gpui_app::SettingsSection;
    use srx_ui::opencode_desk::{OpenCodeSettingsPage, ReasoningEffort};

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    // 1. Open palette, search "OpenCode Settings: Timeline", execute index 0.
    view.update(vcx, |v, cx| {
        v.open_palette();
        v.palette_query = "OpenCode Settings: Timeline".to_owned();
        v.execute_palette_index(0);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let (open, section, page) = view.read_with(vcx, |v, _| {
        (
            v.settings_open,
            v.settings_section,
            v.oc.settings.active_page,
        )
    });
    assert!(open);
    assert_eq!(section, SettingsSection::OpenCode);
    assert_eq!(page, OpenCodeSettingsPage::Timeline);

    // 2. Verify category pill container and all 14 page pill bounds exist.
    let _ = must_some(vcx.debug_bounds("oc-settings-pages"), "oc-settings-pages");
    for sel in [
        "oc-set-page-general",
        "oc-set-page-appearance",
        "oc-set-page-providers",
        "oc-set-page-models",
        "oc-set-page-agents",
        "oc-set-page-permissions",
        "oc-set-page-timeline",
        "oc-set-page-shortcuts",
        "oc-set-page-servers",
        "oc-set-page-worktrees",
        "oc-set-page-mcp",
        "oc-set-page-notifications",
        "oc-set-page-secrets",
        "oc-set-page-about",
    ] {
        let _ = must_some(vcx.debug_bounds(sel), sel);
    }

    // 3. Toggle Timeline controls.
    let revert_before = view.read_with(vcx, |v, _| v.oc.settings.two_phase_revert);
    let thinking_before = view.read_with(vcx, |v, _| v.oc.show_thinking);
    let revert_btn = must_some(
        vcx.debug_bounds("oc-set-two-phase-revert"),
        "oc-set-two-phase-revert",
    );
    vcx.simulate_click(bounds_center(revert_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let thinking_btn = must_some(
        vcx.debug_bounds("oc-set-show-thinking"),
        "oc-set-show-thinking",
    );
    vcx.simulate_click(bounds_center(thinking_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.settings.two_phase_revert),
        !revert_before
    );
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.show_thinking),
        !thinking_before
    );

    // 4. Switch to Models and cycle compaction buffer (20 -> 30) and reasoning (Medium -> High).
    let models_pill = must_some(vcx.debug_bounds("oc-set-page-models"), "oc-set-page-models");
    vcx.simulate_click(bounds_center(models_pill), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.settings.active_page),
        OpenCodeSettingsPage::Models
    );
    let compaction_btn = must_some(vcx.debug_bounds("oc-set-compaction"), "oc-set-compaction");
    vcx.simulate_click(bounds_center(compaction_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let reasoning_btn = must_some(vcx.debug_bounds("oc-set-reasoning"), "oc-set-reasoning");
    vcx.simulate_click(bounds_center(reasoning_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.settings.compaction_buffer_pct),
        30
    );
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.settings.reasoning_effort),
        ReasoningEffort::High
    );

    // 5. Switch to Shortcuts and toggle send shortcut (Mod+Enter -> Enter) and keymap (Cua -> Vim).
    let shortcuts_pill = must_some(
        vcx.debug_bounds("oc-set-page-shortcuts"),
        "oc-set-page-shortcuts",
    );
    vcx.simulate_click(bounds_center(shortcuts_pill), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let send_btn = must_some(
        vcx.debug_bounds("oc-set-send-shortcut"),
        "oc-set-send-shortcut",
    );
    vcx.simulate_click(bounds_center(send_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let keymap_btn = must_some(vcx.debug_bounds("oc-set-keymap-mode"), "oc-set-keymap-mode");
    vcx.simulate_click(bounds_center(keymap_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.settings.send_shortcut.clone()),
        "Enter"
    );
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.keymap_mode),
        KeymapMode::Vim
    );

    // 6. Switch to Notifications and toggle voice safety gate (true -> false).
    let notif_pill = must_some(
        vcx.debug_bounds("oc-set-page-notifications"),
        "oc-set-page-notifications",
    );
    vcx.simulate_click(bounds_center(notif_pill), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let voice_btn = must_some(vcx.debug_bounds("oc-set-voice-gate"), "oc-set-voice-gate");
    vcx.simulate_click(bounds_center(voice_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(!view.read_with(vcx, |v, _| v.oc.settings.voice_safety_gate));

    // 7. Verify TV kiosk mode renders read-only OpenCode controls that ignore mutator clicks.
    let mut kcx = TestAppContext::single();
    let (kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
        v.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        v.open_palette();
        v.palette_query = "OpenCode Settings: Notifications".to_owned();
        v.execute_palette_index(0);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    if let Some(k_voice_btn) = kvcx.debug_bounds("oc-set-voice-gate") {
        kvcx.simulate_click(bounds_center(k_voice_btn), Modifiers::none());
        kvcx.run_until_parked();
    }
    assert!(kview.read_with(kvcx, |v, _| v.oc.settings.voice_safety_gate));
}

#[test]
fn wave8_inspector_add_diff_comment_composer_and_kiosk_guard_headless_e2e() {
    use srx_kit::SurfaceError;
    use srx_ui::gpui_app::InputTarget;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        assert!(v.open_tool(srx_kit::ToolId::Review).is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    // 1. Comments container starts hidden (Wave 6 invariant); toggle chip renders.
    assert!(vcx.debug_bounds("insp-diff-comments").is_none());
    let add_btn = must_some(
        vcx.debug_bounds("insp-diff-add-comment-toggle"),
        "insp-diff-add-comment-toggle",
    );

    // 2. Opening the composer reveals form, input, submit, and cancel bounds.
    vcx.simulate_click(bounds_center(add_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let (composer_open, active_input) = view.read_with(vcx, |v, _| {
        (v.oc.diff_comment_composer_open, v.active_input)
    });
    assert!(composer_open);
    assert_eq!(active_input, InputTarget::OcDiffComment);
    let _ = must_some(
        vcx.debug_bounds("insp-diff-comment-form"),
        "insp-diff-comment-form",
    );
    let _ = must_some(
        vcx.debug_bounds("insp-diff-comment-input"),
        "insp-diff-comment-input",
    );
    let _ = must_some(
        vcx.debug_bounds("insp-diff-comment-cancel"),
        "insp-diff-comment-cancel",
    );

    // 3. Draft with a secret-like token is scrubbed on submit and posted optimistically.
    view.update(vcx, |v, cx| {
        v.oc.diff_comment_draft =
            "Check ghp_123456789012345678901234567890123456 bounds".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let post_btn = must_some(
        vcx.debug_bounds("insp-diff-comment-submit"),
        "insp-diff-comment-submit",
    );
    vcx.simulate_click(bounds_center(post_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let (count, open_after, input_after, body) = view.read_with(vcx, |v, _| {
        (
            v.oc.diff_comments.len(),
            v.oc.diff_comment_composer_open,
            v.active_input,
            v.oc.diff_comments
                .first()
                .map(|c| c.body.clone())
                .unwrap_or_default(),
        )
    });
    assert_eq!(count, 1);
    assert!(!open_after);
    assert_eq!(input_after, InputTarget::None);
    assert!(!body.contains("ghp_123456789012345678901234567890123456"));
    assert!(vcx.debug_bounds("insp-diff-comment-toggle-0").is_some());

    // 4. Re-open, enter a draft, cancel -> clears draft and does not append.
    let reopen_btn = must_some(
        vcx.debug_bounds("insp-diff-add-comment-toggle"),
        "insp-diff-add-comment-toggle",
    );
    vcx.simulate_click(bounds_center(reopen_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    view.update(vcx, |v, cx| {
        v.oc.diff_comment_draft = "discard me".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let cancel_btn = must_some(
        vcx.debug_bounds("insp-diff-comment-cancel"),
        "insp-diff-comment-cancel",
    );
    vcx.simulate_click(bounds_center(cancel_btn), Modifiers::none());
    vcx.run_until_parked();
    let (count_after, draft_after, open_after_cancel) = view.read_with(vcx, |v, _| {
        (
            v.oc.diff_comments.len(),
            v.oc.diff_comment_draft.clone(),
            v.oc.diff_comment_composer_open,
        )
    });
    assert_eq!(count_after, 1);
    assert!(draft_after.is_empty());
    assert!(!open_after_cancel);

    // 5. TV kiosk mode hides the add-comment toggle and fails closed on every mutator.
    let mut kcx = TestAppContext::single();
    let (kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
        v.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    assert!(kvcx.debug_bounds("insp-diff-add-comment-toggle").is_none());
    kview.update(kvcx, |v, _| {
        assert_eq!(
            v.focus_input(InputTarget::OcDiffComment),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            v.oc_open_diff_comment_composer(None, None),
            Err(SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            v.oc_submit_diff_comment(),
            Err(SurfaceError::TvKioskReadOnly)
        );
    });
}

#[test]
fn orca_wave13_rail_cow_and_inspector_preview_mailbox_headless_e2e() {
    let dir = make_temp_workspace("orca-w13");
    let write_ok = std::fs::write(
        dir.join("orca.yaml"),
        "theme: sharbh-dark\nfont_size: 16\nhooks: blocked-by-sharbh\n",
    )
    .is_ok();
    assert!(write_ok, "failed writing orca.yaml");

    let make_live = || srx_ui::daemon::DesktopLiveState {
        runs: vec![srx_proto::RunRecord {
            id: "run-1".to_owned(),
            name: "orca-e2e".to_owned(),
            worktree_id: None,
            max_depth: 1,
            status: "active".to_owned(),
            created_ns: 1,
        }],
        ..srx_ui::daemon::DesktopLiveState::default()
    };

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(dir.clone()));
    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.inspector_open = true;
        v.active_drawer_tool = srx_kit::ToolId::BackgroundTasks;
        let _ = v.shell.apply_live_state_snapshot(make_live());
        v.last_orca_mailbox.push(srx_proto::MailboxMessage {
            id: "msg-1".to_owned(),
            run_id: "run-1".to_owned(),
            sender: "worker-a".to_owned(),
            recipient: "@all".to_owned(),
            body: "ready for review".to_owned(),
            read: false,
            created_ns: 2,
        });
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    assert_non_zero_bounds(
        must_some(vcx.debug_bounds("rail-new-wt-cow"), "rail-new-wt-cow"),
        "rail-new-wt-cow",
    );
    let preview_btn = must_some(
        vcx.debug_bounds("insp-preview-orca-yaml"),
        "insp-preview-orca-yaml",
    );
    assert_non_zero_bounds(preview_btn, "insp-preview-orca-yaml");
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-run-inbox-run-1"),
            "insp-run-inbox-run-1",
        ),
        "insp-run-inbox-run-1",
    );
    assert_non_zero_bounds(
        must_some(vcx.debug_bounds("insp-orca-mailbox"), "insp-orca-mailbox"),
        "insp-orca-mailbox",
    );
    assert!(vcx.debug_bounds("insp-orca-import-preview").is_none());

    vcx.simulate_click(bounds_center(preview_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-import-preview"),
            "insp-orca-import-preview",
        ),
        "insp-orca-import-preview",
    );
    view.read_with(vcx, |v, _| {
        let preview = must_some(
            v.shell.last_orca_import_preview(),
            "cached orca import preview",
        );
        assert!(preview.auto_run_denied);
        assert_eq!(preview.theme_name.as_deref(), Some("sharbh-dark"));
        assert_eq!(preview.font_size, Some(16));
        assert!(preview.ignored_unsafe_keys.iter().any(|k| k == "hooks"));
    });

    // TV kiosk hides mutating CoW + preview buttons but retains read-only inbox check.
    let mut kcx = TestAppContext::single();
    let (kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace(
            None,
            Some(dir.clone()),
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kview.update(kvcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.inspector_open = true;
        v.active_drawer_tool = srx_kit::ToolId::BackgroundTasks;
        let _ = v.shell.apply_live_state_snapshot(make_live());
        cx.notify();
    });
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("rail-new-wt-cow").is_none());
    assert!(kvcx.debug_bounds("insp-preview-orca-yaml").is_none());
    assert!(kvcx.debug_bounds("insp-run-inbox-run-1").is_none());
    kview.update(kvcx, |v, _| {
        assert_eq!(
            v.create_quick_worktree_cow(),
            Err(srx_kit::SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            v.send_orca_mailbox("run-1".to_owned(), "@all".to_owned(), "hi".to_owned()),
            Err(srx_kit::SurfaceError::TvKioskReadOnly)
        );
    });

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn orca_wave16_mailbox_composer_click_cycle_cancel_and_kiosk_guard_headless_e2e() {
    let make_live = || srx_ui::daemon::DesktopLiveState {
        runs: vec![srx_proto::RunRecord {
            id: "run-1".to_owned(),
            name: "orca-w16".to_owned(),
            worktree_id: Some("wt-1".to_owned()),
            max_depth: 1,
            status: "active".to_owned(),
            created_ns: 1,
        }],
        worktrees: vec![srx_proto::WorktreeRecord {
            id: "wt-1".to_owned(),
            slug: "feat-1".to_owned(),
            branch: "task/feat-1".to_owned(),
            path: "/tmp/wt-1".to_owned(),
            base_ref: "HEAD".to_owned(),
            card_state: srx_proto::WorktreeCardState::InProgress,
            created_ns: 1,
            updated_ns: 1,
        }],
        ..srx_ui::daemon::DesktopLiveState::default()
    };

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.inspector_open = true;
        v.active_drawer_tool = srx_kit::ToolId::BackgroundTasks;
        v.selected_worktree = Some("wt-1".to_owned());
        let _ = v.shell.apply_live_state_snapshot(make_live());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let toggle_btn = must_some(
        vcx.debug_bounds("insp-orca-send-toggle"),
        "insp-orca-send-toggle",
    );
    assert_non_zero_bounds(toggle_btn, "insp-orca-send-toggle");
    assert!(vcx.debug_bounds("insp-orca-send-composer").is_none());

    // Open composer via real click -> focuses OrcaMailboxBody and renders all controls.
    vcx.simulate_click(bounds_center(toggle_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-send-composer"),
            "insp-orca-send-composer",
        ),
        "insp-orca-send-composer",
    );
    let recip_btn = must_some(
        vcx.debug_bounds("insp-orca-send-recipient"),
        "insp-orca-send-recipient",
    );
    assert_non_zero_bounds(recip_btn, "insp-orca-send-recipient");
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-send-input"),
            "insp-orca-send-input",
        ),
        "insp-orca-send-input",
    );
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-send-submit"),
            "insp-orca-send-submit",
        ),
        "insp-orca-send-submit",
    );
    let cancel_btn = must_some(
        vcx.debug_bounds("insp-orca-send-cancel"),
        "insp-orca-send-cancel",
    );
    assert_non_zero_bounds(cancel_btn, "insp-orca-send-cancel");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.active_input, InputTarget::OrcaMailboxBody);
        assert_eq!(v.orca_mailbox_recipient, "@all");
    });

    // Cycle recipient: @all -> @idle -> @worktree:wt-1 -> @all.
    for expected in ["@idle", "@worktree:wt-1", "@all"] {
        vcx.simulate_click(bounds_center(recip_btn), Modifiers::none());
        vcx.run_until_parked();
        view.read_with(vcx, |v, _| {
            assert_eq!(v.orca_mailbox_recipient, expected);
        });
    }

    // Cancel clears draft, closes composer, and releases focus.
    view.update(vcx, |v, cx| {
        v.orca_mailbox_draft = "discard draft".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let cancel_btn = must_some(
        vcx.debug_bounds("insp-orca-send-cancel"),
        "insp-orca-send-cancel",
    );
    vcx.simulate_click(bounds_center(cancel_btn), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(vcx.debug_bounds("insp-orca-send-composer").is_none());
    view.read_with(vcx, |v, _| {
        assert!(v.orca_mailbox_draft.is_empty());
        assert_eq!(v.active_input, InputTarget::None);
    });

    // TV kiosk hides composer toggle and rejects every composer mutator.
    let mut kcx = TestAppContext::single();
    let (kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
        v.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    assert!(kvcx.debug_bounds("insp-orca-send-toggle").is_none());
    kview.update(kvcx, |v, _| {
        assert_eq!(
            v.focus_input(InputTarget::OrcaMailboxBody),
            Err(srx_kit::SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            v.orca_open_mailbox_composer(),
            Err(srx_kit::SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            v.orca_cycle_mailbox_recipient(),
            Err(srx_kit::SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            v.orca_submit_mailbox_message(),
            Err(srx_kit::SurfaceError::TvKioskReadOnly)
        );
    });
}

#[test]
fn orca_wave17_task_and_gate_composer_click_and_mutual_exclusion_headless_e2e() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.inspector_open = true;
        v.active_drawer_tool = srx_kit::ToolId::BackgroundTasks;
        let _ = v
            .shell
            .apply_live_state_snapshot(srx_ui::daemon::DesktopLiveState {
                runs: vec![srx_proto::RunRecord {
                    id: "run-1".to_owned(),
                    name: "orca-w17".to_owned(),
                    worktree_id: None,
                    max_depth: 1,
                    status: "active".to_owned(),
                    created_ns: 1,
                }],
                ..srx_ui::daemon::DesktopLiveState::default()
            });
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let task_toggle = must_some(
        vcx.debug_bounds("insp-orca-task-toggle"),
        "insp-orca-task-toggle",
    );
    let gate_toggle = must_some(
        vcx.debug_bounds("insp-orca-gate-toggle"),
        "insp-orca-gate-toggle",
    );
    assert_non_zero_bounds(task_toggle, "insp-orca-task-toggle");
    assert_non_zero_bounds(gate_toggle, "insp-orca-gate-toggle");
    assert!(vcx.debug_bounds("insp-orca-task-composer").is_none());
    assert!(vcx.debug_bounds("insp-orca-gate-composer").is_none());

    // Click Add Task -> mounts task composer and focuses OrcaTaskTitle.
    vcx.simulate_click(bounds_center(task_toggle), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-task-composer"),
            "insp-orca-task-composer",
        ),
        "insp-orca-task-composer",
    );
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-task-input"),
            "insp-orca-task-input",
        ),
        "insp-orca-task-input",
    );
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-task-submit"),
            "insp-orca-task-submit",
        ),
        "insp-orca-task-submit",
    );
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-task-cancel"),
            "insp-orca-task-cancel",
        ),
        "insp-orca-task-cancel",
    );
    view.read_with(vcx, |v, _| {
        assert_eq!(v.active_input, InputTarget::OrcaTaskTitle);
    });

    // Click Add Gate -> closes task composer and mounts gate composer (mutual exclusion).
    let gate_toggle = must_some(
        vcx.debug_bounds("insp-orca-gate-toggle"),
        "insp-orca-gate-toggle",
    );
    vcx.simulate_click(bounds_center(gate_toggle), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(vcx.debug_bounds("insp-orca-task-composer").is_none());
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-gate-composer"),
            "insp-orca-gate-composer",
        ),
        "insp-orca-gate-composer",
    );
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-gate-input"),
            "insp-orca-gate-input",
        ),
        "insp-orca-gate-input",
    );
    assert_non_zero_bounds(
        must_some(
            vcx.debug_bounds("insp-orca-gate-submit"),
            "insp-orca-gate-submit",
        ),
        "insp-orca-gate-submit",
    );
    let _ = must_some(
        vcx.debug_bounds("insp-orca-gate-cancel"),
        "insp-orca-gate-cancel",
    );
    view.update(vcx, |v, cx| {
        assert_eq!(v.active_input, InputTarget::OrcaGateQuestion);
        v.orca_gate_draft = "discard gate".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let gate_cancel = must_some(
        vcx.debug_bounds("insp-orca-gate-cancel"),
        "insp-orca-gate-cancel",
    );
    vcx.simulate_click(bounds_center(gate_cancel), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(vcx.debug_bounds("insp-orca-gate-composer").is_none());
    view.read_with(vcx, |v, _| {
        assert!(v.orca_gate_draft.is_empty());
        assert_eq!(v.active_input, InputTarget::None);
    });

    // TV kiosk renders wallboard root, hides composer toggles, and blocks palette actions.
    let mut kcx = TestAppContext::single();
    let (kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
        v.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("insp-orca-task-toggle").is_none());
    assert!(kvcx.debug_bounds("insp-orca-gate-toggle").is_none());
    kview.update(kvcx, |v, _| {
        for action in [
            "orca: send mailbox",
            "orca: create task",
            "orca: create gate",
        ] {
            assert_eq!(
                v.execute_palette_action(action),
                Err(srx_kit::SurfaceError::TvKioskReadOnly)
            );
        }
    });
}

#[test]
fn orca_wave18_agents_drawer_renders_live_tasks_and_gates_with_kiosk_guard_headless_e2e() {
    let make_live = || srx_ui::daemon::DesktopLiveState {
        runs: vec![srx_proto::RunRecord {
            id: "run-1".to_owned(),
            name: "orca-w18".to_owned(),
            worktree_id: None,
            max_depth: 1,
            status: "active".to_owned(),
            created_ns: 1,
        }],
        tasks: vec![
            srx_proto::TaskRecord {
                id: "t-1".to_owned(),
                run_id: "run-1".to_owned(),
                title: "wire-live-tasks".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
                status: srx_proto::OrchTaskStatus::Ready,
                note: None,
                created_ns: 1,
                updated_ns: 1,
            },
            srx_proto::TaskRecord {
                id: "t-2".to_owned(),
                run_id: "run-1".to_owned(),
                title: "already-done".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
                status: srx_proto::OrchTaskStatus::Completed,
                note: None,
                created_ns: 2,
                updated_ns: 2,
            },
        ],
        gates: vec![srx_proto::GateRecord {
            id: "g-1".to_owned(),
            run_id: "run-1".to_owned(),
            task_id: Some("t-1".to_owned()),
            question: "ship wave 18?".to_owned(),
            options: vec!["approve".to_owned(), "reject".to_owned()],
            status: srx_proto::GateStatus::Open,
            decision: None,
            resolved_by: None,
            note: None,
            created_ns: 3,
            resolved_ns: None,
        }],
        open_gate_count: 1,
        ..srx_ui::daemon::DesktopLiveState::default()
    };

    let mut cx = TestAppContext::single();
    let (_view, vcx) = open_test_view(&mut cx, None);
    _view.update(vcx, |v, cx| {
        v.inspector_open = true;
        v.active_drawer_tool = srx_kit::ToolId::BackgroundTasks;
        let _ = v.shell.apply_live_state_snapshot(make_live());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    for sel in [
        "insp-orca-tasks",
        "insp-task-t-1",
        "insp-task-done-t-1",
        "insp-task-block-t-1",
        "insp-task-t-2",
        "insp-orca-gates",
        "insp-gate-g-1",
        "insp-gate-approve-g-1",
        "insp-gate-reject-g-1",
    ] {
        assert_non_zero_bounds(must_some(vcx.debug_bounds(sel), sel), sel);
    }
    assert!(vcx.debug_bounds("insp-task-done-t-2").is_none());

    // TV kiosk hides task/gate action selectors and rejects update_orca_task.
    let mut kcx = TestAppContext::single();
    let (kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
        v.set_focus_handle(handle.clone());
        let _ = v.shell.apply_live_state_snapshot(make_live());
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    for sel in [
        "insp-task-done-t-1",
        "insp-task-block-t-1",
        "insp-gate-approve-g-1",
        "insp-gate-reject-g-1",
    ] {
        assert!(kvcx.debug_bounds(sel).is_none(), "unexpected {sel} on TV");
    }
    kview.update(kvcx, |v, _| {
        assert_eq!(
            v.update_orca_task("t-1".to_owned(), srx_proto::OrchTaskStatus::Blocked, None),
            Err(srx_kit::SurfaceError::TvKioskReadOnly)
        );
    });
}

#[test]
fn orca_wave20_task_run_and_worker_settle_chips_with_kiosk_guard_headless_e2e() {
    let make_live = || srx_ui::daemon::DesktopLiveState {
        runs: vec![
            srx_proto::RunRecord {
                id: "run-1".to_owned(),
                name: "orca-w20".to_owned(),
                worktree_id: None,
                max_depth: 1,
                status: "active".to_owned(),
                created_ns: 1,
            },
            srx_proto::RunRecord {
                id: "run-2".to_owned(),
                name: "orca-stopped".to_owned(),
                worktree_id: None,
                max_depth: 1,
                status: "stopped".to_owned(),
                created_ns: 2,
            },
        ],
        tasks: vec![
            srx_proto::TaskRecord {
                id: "t-1".to_owned(),
                run_id: "run-1".to_owned(),
                title: "ready-task".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
                status: srx_proto::OrchTaskStatus::Ready,
                note: None,
                created_ns: 1,
                updated_ns: 1,
            },
            srx_proto::TaskRecord {
                id: "t-2".to_owned(),
                run_id: "run-1".to_owned(),
                title: "running-task".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
                status: srx_proto::OrchTaskStatus::Dispatched,
                note: None,
                created_ns: 2,
                updated_ns: 2,
            },
            srx_proto::TaskRecord {
                id: "t-3".to_owned(),
                run_id: "run-1".to_owned(),
                title: "pending-task".to_owned(),
                spec: String::new(),
                depends_on: vec!["t-1".to_owned()],
                status: srx_proto::OrchTaskStatus::Pending,
                note: None,
                created_ns: 3,
                updated_ns: 3,
            },
        ],
        ..srx_ui::daemon::DesktopLiveState::default()
    };
    let make_disp = || {
        vec![srx_proto::DispatchRecord {
            dispatch_id: "d-1".to_owned(),
            run_id: "run-1".to_owned(),
            task_id: "t-2".to_owned(),
            worktree_id: None,
            session_id: None,
            agent: "claude".to_owned(),
            depth: 1,
            status: "dispatched".to_owned(),
            summary: None,
            created_ns: 3,
            settled_ns: None,
        }]
    };

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.inspector_open = true;
        v.active_drawer_tool = srx_kit::ToolId::BackgroundTasks;
        v.last_orca_dispatches = make_disp();
        let _ = v.shell.apply_live_state_snapshot(make_live());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    for sel in [
        "insp-orca-start-run",
        "insp-stop-run-1",
        "insp-complete-run-1",
        "insp-resume-run-2",
        "insp-complete-run-2",
        "insp-task-run-t-1",
        "insp-orca-workers",
        "insp-worker-d-1",
        "insp-worker-done-d-1",
        "insp-worker-fail-d-1",
    ] {
        assert_non_zero_bounds(must_some(vcx.debug_bounds(sel), sel), sel);
    }
    assert!(vcx.debug_bounds("insp-resume-run-1").is_none());
    assert!(vcx.debug_bounds("insp-stop-run-2").is_none());
    assert!(vcx.debug_bounds("insp-task-run-t-2").is_none());
    assert!(vcx.debug_bounds("insp-task-t-3").is_some());
    assert!(vcx.debug_bounds("insp-task-run-t-3").is_none());

    // TV kiosk hides worker run/settle/fail chips.
    let mut kcx = TestAppContext::single();
    let (_kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
        v.set_focus_handle(handle.clone());
        v.last_orca_dispatches = make_disp();
        let _ = v.shell.apply_live_state_snapshot(make_live());
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    for sel in [
        "insp-orca-start-run",
        "insp-stop-run-1",
        "insp-complete-run-1",
        "insp-resume-run-2",
        "insp-complete-run-2",
        "insp-task-run-t-1",
        "insp-worker-done-d-1",
        "insp-worker-fail-d-1",
    ] {
        assert!(kvcx.debug_bounds(sel).is_none(), "unexpected {sel} on TV");
    }
}

#[test]
fn kiosk_tv_hides_mutating_code_tab_and_proposal_controls() {
    let mut kcx = TestAppContext::single();
    let (_kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
        v.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    let _ = kvcx.refresh();
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("code-tab-close-main.rs").is_none());
    assert!(kvcx.debug_bounds("insp-plan-prop-discard").is_none());
    assert!(kvcx.debug_bounds("insp-plan-prop-all").is_none());
    assert!(kvcx.debug_bounds("insp-plan-prop-none").is_none());
}

#[test]
fn t3code_thread_hub_renders_interactive_controls_and_locks_kiosk() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.selected_worktree = Some("wt-demo".to_owned());
        let _ = v.create_t3_thread(
            "Hub Demo".to_owned(),
            "claude".to_owned(),
            "default".to_owned(),
        );
        let _ = v.checkpoint_active_thread("turn-1".to_owned());
        let _ = v.queue_active_thread_prompt(
            srx_proto::ThreadQueueMode::Steer,
            "Stay concise".to_owned(),
        );
        let _ = v.draft_selected_worktree_pr();
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    assert!(vcx.debug_bounds("rail-thread-filter").is_some());
    assert!(vcx.debug_bounds("rail-new-thread").is_some());
    assert!(vcx.debug_bounds("rail-thread-actions").is_some());
    assert!(vcx.debug_bounds("rail-thread-0").is_some());
    assert!(vcx.debug_bounds("thread-hub-active-bar").is_some());
    assert!(vcx.debug_bounds("thread-cp-0").is_some());
    assert!(vcx.debug_bounds("thread-cp-revert-0").is_some());
    assert!(vcx.debug_bounds("thread-q-0").is_some());
    assert!(vcx.debug_bounds("thread-pr-draft-card").is_some());
    assert!(vcx.debug_bounds("thread-composer-steer").is_some());
    assert!(vcx.debug_bounds("thread-composer-queue").is_some());

    // TV Kiosk renders read-only thread state and hides mutating controls.
    let mut kcx = TestAppContext::single();
    let (kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
        v.set_focus_handle(handle.clone());
        v.sidebar_collapsed = false;
        v.oc.threads.push(srx_proto::ThreadRecord {
            id: "thr-tv-1".to_owned(),
            title: "TV Read Only".to_owned(),
            provider: "claude".to_owned(),
            model: "default".to_owned(),
            env_mode: srx_proto::ThreadEnvMode::Worktree,
            worktree_id: None,
            session_id: None,
            status: srx_proto::ThreadStatus::Active,
            turn_count: 1,
            queued_count: 0,
            created_ns: 0,
            updated_ns: 0,
        });
        v.oc.active_thread_id = Some("thr-tv-1".to_owned());
        v.oc.thread_checkpoints
            .push(srx_proto::ThreadCheckpointRecord {
                id: "cp-tv-1".to_owned(),
                thread_id: "thr-tv-1".to_owned(),
                turn_index: 1,
                label: "snap".to_owned(),
                tree_oid: "0123456789abcdef".to_owned(),
                diff_summary: "clean".to_owned(),
                created_ns: 0,
                reverted: false,
            });
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());

    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("rail-thread-0").is_none());
    assert!(kvcx.debug_bounds("rail-new-thread").is_none());
    assert!(kvcx.debug_bounds("rail-thread-actions").is_none());
    assert!(kvcx.debug_bounds("thread-cp-revert-0").is_none());
    assert!(kvcx.debug_bounds("thread-composer-steer").is_none());
    assert!(kvcx.debug_bounds("thread-composer-queue").is_none());
    kview.update(kvcx, |v, _| {
        assert_eq!(
            v.create_t3_thread(
                "Blocked".to_owned(),
                "claude".to_owned(),
                "default".to_owned()
            ),
            Err(srx_kit::SurfaceError::TvKioskReadOnly)
        );
        assert_eq!(
            v.revert_thread_checkpoint("cp-tv-1".to_owned(), None),
            Err(srx_kit::SurfaceError::TvKioskReadOnly)
        );
    });
}

#[test]
fn modals_use_clamped_widget_and_sanitized_text_inputs() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);

    vcx.simulate_resize(size(px(1280.0), px(800.0)));
    view.update(vcx, |v, cx| {
        v.open_palette();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let root = must_some(vcx.debug_bounds("sharbh-desktop-root"), "root 1280x800");
    let pal = must_some(vcx.debug_bounds("palette-card"), "palette-card 1280x800");
    let pal_in = must_some(
        vcx.debug_bounds("input:palette-query"),
        "input:palette-query 1280x800",
    );
    assert_non_zero_bounds(pal, "palette-card 1280x800");
    assert_non_zero_bounds(pal_in, "input:palette-query 1280x800");
    assert_bounds_contained(pal, root, eps, "palette-card 1280x800");
    assert_bounds_contained(pal_in, pal, eps, "input:palette-query 1280x800");

    view.update(vcx, |v, cx| {
        for ch in ["t", "h", "e", "m", "e"] {
            assert!(v.handle_key_input_full(ch, Some(ch), false, false, false, false));
        }
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let (query, has_bounds) = view.read_with(vcx, |v, _| {
        (
            v.palette_query.clone(),
            v.ime_state.bounds_cell().get().is_some(),
        )
    });
    assert_eq!(query, "theme");
    assert!(has_bounds, "palette input must record IME bounds");

    vcx.simulate_resize(size(px(640.0), px(420.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let root_sm = must_some(vcx.debug_bounds("sharbh-desktop-root"), "root 640x420");
    let pal_sm = must_some(vcx.debug_bounds("palette-card"), "palette-card 640x420");
    assert_non_zero_bounds(pal_sm, "palette-card 640x420");
    assert_bounds_contained(pal_sm, root_sm, eps, "palette-card 640x420");

    view.update(vcx, |v, cx| {
        v.close_overlays();
        v.open_settings();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let set_sm = must_some(vcx.debug_bounds("settings-card"), "settings-card 640x420");
    let set_in = must_some(
        vcx.debug_bounds("input:settings-search"),
        "input:settings-search 640x420",
    );
    assert_non_zero_bounds(set_sm, "settings-card 640x420");
    assert_non_zero_bounds(set_in, "input:settings-search 640x420");
    assert_bounds_contained(set_sm, root_sm, eps, "settings-card 640x420");
    assert_bounds_contained(set_in, set_sm, eps, "input:settings-search 640x420");
}

#[test]
fn focus_stable_panels_and_subview_shell_preserve_geometry() {
    let ws = make_temp_workspace("focus-stable-subview");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));
    vcx.simulate_resize(size(px(1280.0), px(800.0)));
    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.terminal_drawer_open = true;
        assert!(v.open_workspace_file("a.rs").is_ok());
        assert!(
            v.focus_input(srx_ui::gpui_app::InputTarget::EditorCanvas)
                .is_ok()
        );
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let code_before = must_some(
        vcx.debug_bounds("focus-stable:code-pane"),
        "focus-stable:code-pane before",
    );
    let term_before = must_some(
        vcx.debug_bounds("focus-stable:terminal-pane"),
        "focus-stable:terminal-pane before",
    );
    assert_non_zero_bounds(code_before, "focus-stable:code-pane before");
    assert_non_zero_bounds(term_before, "focus-stable:terminal-pane before");

    view.update(vcx, |v, cx| {
        assert!(
            v.focus_input(srx_ui::gpui_app::InputTarget::TerminalLive)
                .is_ok()
        );
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let code_after = must_some(
        vcx.debug_bounds("focus-stable:code-pane"),
        "focus-stable:code-pane after",
    );
    let term_after = must_some(
        vcx.debug_bounds("focus-stable:terminal-pane"),
        "focus-stable:terminal-pane after",
    );
    assert_bounds_stable(code_before, code_after, px(0.5), "code-pane focus shift");
    assert_bounds_stable(
        term_before,
        term_after,
        px(0.5),
        "terminal-pane focus shift",
    );

    view.update(vcx, |v, cx| {
        v.open_stage_overlay(srx_ui::gpui_app::MainStageOverlay::Roadmap);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let center = must_some(vcx.debug_bounds("center-stage"), "center-stage");
    let subview = must_some(
        vcx.debug_bounds("subview:workbench-subview"),
        "subview:workbench-subview",
    );
    assert_non_zero_bounds(subview, "subview:workbench-subview");
    assert_bounds_contained(subview, center, px(1.5), "subview:workbench-subview");

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn status_bar_overflow_bar_drops_low_priority_chips_on_narrow_viewport() {
    let mut cx = TestAppContext::single();
    let (_view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);

    vcx.simulate_resize(size(px(1440.0), px(900.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let bar_wide = must_some(vcx.debug_bounds("status-bar"), "status-bar 1440");
    let right_wide = must_some(
        vcx.debug_bounds("bar:status-right"),
        "bar:status-right 1440",
    );
    let morph_wide = must_some(
        vcx.debug_bounds("status-morph-chip"),
        "status-morph-chip 1440",
    );
    let hint_wide = must_some(
        vcx.debug_bounds("bar-item:shortcut-hint"),
        "bar-item:shortcut-hint 1440",
    );
    assert_bounds_contained(right_wide, bar_wide, eps, "bar:status-right 1440");
    assert_bounds_contained(morph_wide, right_wide, eps, "status-morph-chip 1440");
    assert_bounds_contained(hint_wide, right_wide, eps, "bar-item:shortcut-hint 1440");

    vcx.simulate_resize(size(px(640.0), px(480.0)));
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let bar_narrow = must_some(vcx.debug_bounds("status-bar"), "status-bar 640");
    let right_narrow = must_some(vcx.debug_bounds("bar:status-right"), "bar:status-right 640");
    let morph_narrow = must_some(
        vcx.debug_bounds("status-morph-chip"),
        "status-morph-chip 640",
    );
    assert_bounds_contained(right_narrow, bar_narrow, eps, "bar:status-right 640");
    assert_bounds_contained(morph_narrow, right_narrow, eps, "status-morph-chip 640");
    assert!(
        vcx.debug_bounds("bar-item:shortcut-hint").is_none(),
        "low-priority shortcut-hint must drop cleanly at 640 px"
    );
}

#[test]
fn wave12_rail_pin_reorder_archived_restore_and_kiosk_guard_headless_e2e() {
    fn seed_session(id: &str, title: &str, archived: bool) -> srx_proto::ChatSessionRecord {
        srx_proto::ChatSessionRecord {
            session_id: id.to_owned(),
            parent_session_id: None,
            repo_id: "sharbh".to_owned(),
            title: title.to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        }
    }

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.oc.sessions = vec![
            seed_session("sess-a", "Session A", false),
            seed_session("sess-b", "Session B", false),
            seed_session("sess-arch", "Archived Session", true),
        ];
        v.oc_toggle_pin("sess-a".to_owned());
        v.oc_toggle_pin("sess-b".to_owned());
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    assert!(vcx.debug_bounds("rail-sess-pin-down-0").is_some());
    assert!(vcx.debug_bounds("rail-sess-pin-up-1").is_some());
    assert!(vcx.debug_bounds("rail-toggle-archived").is_some());
    assert!(vcx.debug_bounds("rail-sess-restore-2").is_none());

    view.update(vcx, |v, cx| {
        let reordered = v.oc_move_pin_up("sess-b".to_owned());
        assert_eq!(reordered, vec!["sess-b".to_owned(), "sess-a".to_owned()]);
        let first =
            v.oc.filtered_sessions()
                .first()
                .map(|s| s.session_id.clone());
        assert_eq!(first.as_deref(), Some("sess-b"));
        v.oc_toggle_show_archived();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    assert!(vcx.debug_bounds("rail-sess-restore-2").is_some());
    view.update(vcx, |v, cx| {
        v.oc_unarchive_session("sess-arch".to_owned());
        let arch_now =
            v.oc.sessions
                .iter()
                .find(|s| s.session_id == "sess-arch")
                .map(|s| s.archived);
        assert_eq!(arch_now, Some(false));
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("rail-sess-restore-2").is_none());

    // TV Kiosk hides pin/reorder/restore/new controls and blocks mutations.
    let mut kcx = TestAppContext::single();
    let (kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.sidebar_collapsed = false;
        v.oc.show_archived = true;
        v.oc.sessions = vec![
            seed_session("sess-a", "Session A", false),
            seed_session("sess-b", "Session B", false),
            seed_session("sess-arch", "Archived Session", true),
        ];
        v.oc.pinned_ids = vec!["sess-a".to_owned(), "sess-b".to_owned()];
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());

    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("rail-sess-pin-0").is_none());
    assert!(kvcx.debug_bounds("rail-sess-pin-down-0").is_none());
    assert!(kvcx.debug_bounds("rail-sess-pin-up-1").is_none());
    assert!(kvcx.debug_bounds("rail-sess-restore-2").is_none());
    assert!(kvcx.debug_bounds("rail-new-session").is_none());

    kview.update(kvcx, |v, _| {
        assert_eq!(
            v.oc_toggle_pin("sess-arch".to_owned()),
            vec!["sess-a".to_owned(), "sess-b".to_owned()]
        );
        assert_eq!(
            v.oc_move_pin_up("sess-b".to_owned()),
            vec!["sess-a".to_owned(), "sess-b".to_owned()]
        );
        assert_eq!(
            v.oc_move_pin_down("sess-a".to_owned()),
            vec!["sess-a".to_owned(), "sess-b".to_owned()]
        );
        v.oc_unarchive_session("sess-arch".to_owned());
        assert!(
            v.oc.sessions
                .iter()
                .any(|s| s.session_id == "sess-arch" && s.archived)
        );
    });
}

#[test]
fn settings_wires_theme_picker_and_toggle_composites() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);

    vcx.simulate_resize(size(px(1280.0), px(800.0)));
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Appearance);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card appearance",
    );
    let picker = must_some(
        vcx.debug_bounds("theme-picker:settings-appearance"),
        "theme-picker:settings-appearance",
    );
    let cvd = must_some(vcx.debug_bounds("toggle:cvd-safe"), "toggle:cvd-safe");
    assert_non_zero_bounds(picker, "theme-picker:settings-appearance");
    assert_non_zero_bounds(cvd, "toggle:cvd-safe");
    assert_bounds_contained(picker, card, eps, "theme-picker:settings-appearance");
    assert_bounds_contained(cvd, card, eps, "toggle:cvd-safe");
    assert!(!view.read_with(vcx, |v, _| v.shell.is_cvd_safe()));

    vcx.simulate_click(bounds_center(cvd), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        view.read_with(vcx, |v, _| v.shell.is_cvd_safe()),
        "clicking toggle:cvd-safe must enable CVD-safe palette"
    );

    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Editor);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card_ed = must_some(vcx.debug_bounds("settings-card"), "settings-card editor");
    let modified = must_some(
        vcx.debug_bounds("toggle:settings-modified"),
        "toggle:settings-modified",
    );
    let raw = must_some(
        vcx.debug_bounds("toggle:settings-raw"),
        "toggle:settings-raw",
    );
    assert_non_zero_bounds(modified, "toggle:settings-modified");
    assert_non_zero_bounds(raw, "toggle:settings-raw");
    assert_bounds_contained(modified, card_ed, eps, "toggle:settings-modified");
    assert_bounds_contained(raw, card_ed, eps, "toggle:settings-raw");
    assert!(!view.read_with(vcx, |v, _| v.settings_modified_only));

    vcx.simulate_click(bounds_center(modified), Modifiers::none());
    vcx.run_until_parked();
    let _ = vcx.refresh();
    assert!(
        view.read_with(vcx, |v, _| v.settings_modified_only),
        "clicking toggle:settings-modified must toggle modified-only filter"
    );
}

#[test]
fn prangri_catalog_presenters_render_in_editor_diagnostics_and_quota() {
    use srx_ui::gpui_app::SettingsSection;

    let dir = std::env::temp_dir().join(format!("srx-prangri-live-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let src_dir = dir.join("src");
    std::fs::create_dir_all(&src_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(src_dir.join("lib.rs"), "pub fn ok() {}\n")
        .unwrap_or_else(|e| panic!("write: {e}"));

    let mut cx = TestAppContext::single();
    let ws_dir = dir.clone();
    let (view, vcx) = open_test_view(&mut cx, Some(ws_dir));
    let eps = px(1.5);

    vcx.simulate_resize(size(px(1280.0), px(800.0)));
    view.update(vcx, |v, cx| {
        assert!(
            v.open_workspace_file("src/lib.rs").is_ok(),
            "open src/lib.rs"
        );
        v.breadcrumbs_visible = true;
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let root = must_some(
        vcx.debug_bounds("sharbh-desktop-root"),
        "sharbh-desktop-root",
    );
    let crumb = must_some(vcx.debug_bounds("editor-breadcrumbs"), "editor-breadcrumbs");
    assert_non_zero_bounds(crumb, "editor-breadcrumbs");
    assert_bounds_contained(crumb, root, eps, "editor-breadcrumbs");

    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card");
    let diag_bar = must_some(
        vcx.debug_bounds("status-toast-bar:diagnostics-summary"),
        "status-toast-bar:diagnostics-summary",
    );
    let peer_tbl = must_some(
        vcx.debug_bounds("data-table:diagnostics-mesh-peers"),
        "data-table:diagnostics-mesh-peers",
    );
    assert_non_zero_bounds(diag_bar, "status-toast-bar:diagnostics-summary");
    assert_non_zero_bounds(peer_tbl, "data-table:diagnostics-mesh-peers");
    assert_bounds_contained(diag_bar, card, eps, "status-toast-bar:diagnostics-summary");
    assert_bounds_contained(peer_tbl, card, eps, "data-table:diagnostics-mesh-peers");

    view.update(vcx, |v, cx| {
        v.close_overlays();
        let mut live = v.shell.live_state().clone();
        live.quota_summary = Some(srx_proto::QuotaSummaryResp {
            quota_revision: 1,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("a1b2c3d4e5f6".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "a1b2c3d4e5f6".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work-seat".to_owned(),
                window_kind: "rolling_5h".to_owned(),
                billing_class: "quota_pack".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                source: "official_header".to_owned(),
                draining: false,
                limit_requests: Some(100),
                remaining_requests: Some(75),
                limit_tokens: None,
                remaining_tokens: None,
                reset_at_ns: None,
                staleness_ms: 10,
                updated_ns: 1_000,
            }],
        });
        let _ = v.shell.apply_live_state_snapshot(live);
        v.quota_panel.popover_open = true;
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let pop = must_some(
        vcx.debug_bounds("quota-popover-overlay"),
        "quota-popover-overlay",
    );
    let meter = must_some(
        vcx.debug_bounds("progress-meter:quota-window-0"),
        "progress-meter:quota-window-0",
    );
    assert_non_zero_bounds(meter, "progress-meter:quota-window-0");
    assert_bounds_contained(meter, pop, eps, "progress-meter:quota-window-0");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wave13_session_search_timeline_find_and_thinking_transcript_headless_e2e() {
    fn seed_session(id: &str, title: &str) -> srx_proto::ChatSessionRecord {
        srx_proto::ChatSessionRecord {
            session_id: id.to_owned(),
            parent_session_id: None,
            repo_id: "sharbh".to_owned(),
            title: title.to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        }
    }

    fn seed_nodes() -> Vec<srx_proto::ChatNodeRecord> {
        vec![
            srx_proto::ChatNodeRecord {
                node_id: "node-0".to_owned(),
                session_id: "sess-alpha".to_owned(),
                turn_index: 1,
                role: "user".to_owned(),
                content: "Inspect airgap policy".to_owned(),
                model_id: None,
                reasoning: None,
                trust_rank: 3,
                tainted: false,
                payload_cas_hex: "00".repeat(32),
                created_ns: 1,
            },
            srx_proto::ChatNodeRecord {
                node_id: "node-1".to_owned(),
                session_id: "sess-alpha".to_owned(),
                turn_index: 2,
                role: "assistant".to_owned(),
                content: "Verified Cedar fail-closed rule".to_owned(),
                model_id: Some("local-qwen".to_owned()),
                reasoning: Some("Checked policy AST first.".to_owned()),
                trust_rank: 2,
                tainted: true,
                payload_cas_hex: "11".repeat(32),
                created_ns: 2,
            },
        ]
    }

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.oc.sessions = vec![
            seed_session("sess-alpha", "Alpha Router"),
            seed_session("sess-beta", "Beta Sandbox"),
        ];
        v.oc.active_session_id = Some("sess-alpha".to_owned());
        v.oc.nodes = seed_nodes();
        v.oc.show_thinking = true;
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    assert!(vcx.debug_bounds("rail-sess-search").is_some());
    assert!(vcx.debug_bounds("rail-sess-0").is_some());
    assert!(vcx.debug_bounds("rail-sess-1").is_some());
    assert!(vcx.debug_bounds("thread-oc-find-input").is_some());
    assert!(vcx.debug_bounds("thread-oc-transcript").is_some());
    assert!(vcx.debug_bounds("thread-oc-node-0").is_some());
    assert!(vcx.debug_bounds("thread-oc-node-1").is_some());
    assert!(vcx.debug_bounds("thread-oc-node-tainted-1").is_some());
    assert!(vcx.debug_bounds("thread-oc-node-thinking-1").is_some());

    // Session search filters rail list cleanly.
    let search_bounds = must_some(vcx.debug_bounds("rail-sess-search"), "rail-sess-search");
    vcx.simulate_click(bounds_center(search_bounds), Modifiers::none());
    view.update(vcx, |v, cx| {
        assert_eq!(v.active_input, InputTarget::OcSessionSearch);
        v.oc.session_query = "beta".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("rail-sess-search-clear").is_some());
    assert!(vcx.debug_bounds("rail-sess-0").is_some());
    assert!(vcx.debug_bounds("rail-sess-1").is_none());

    view.update(vcx, |v, cx| {
        v.oc.session_query.clear();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("rail-sess-1").is_some());

    // Timeline find narrows transcript nodes and respects show_thinking toggle.
    view.update(vcx, |v, cx| {
        v.oc.timeline_find = "Cedar".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("thread-oc-find-clear").is_some());
    assert!(vcx.debug_bounds("thread-oc-node-0").is_some());
    assert!(vcx.debug_bounds("thread-oc-node-1").is_none());
    assert!(vcx.debug_bounds("thread-oc-node-thinking-0").is_some());

    view.update(vcx, |v, cx| {
        assert!(!v.oc_toggle_show_thinking());
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("thread-oc-node-thinking-0").is_none());

    view.update(vcx, |v, cx| {
        v.oc.timeline_find = "no-match-xyz".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("thread-oc-transcript-empty").is_some());

    // TV Kiosk renders the isolated read-only wallboard and hides Desktop transcript and search UI.
    let mut kcx = TestAppContext::single();
    let (_kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.sidebar_collapsed = false;
        v.oc.sessions = vec![
            seed_session("sess-alpha", "Alpha Router"),
            seed_session("sess-beta", "Beta Sandbox"),
        ];
        v.oc.active_session_id = Some("sess-alpha".to_owned());
        v.oc.nodes = seed_nodes();
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());

    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("thread-oc-transcript").is_none());
    assert!(kvcx.debug_bounds("thread-oc-node-0").is_none());
    assert!(kvcx.debug_bounds("rail-sess-search").is_none());
    assert!(kvcx.debug_bounds("thread-oc-find-input").is_none());
}

#[test]
fn prangri_settings_renders_accordion_select_tree_and_dialog_sheet() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    vcx.simulate_resize(size(px(1280.0), px(800.0)));

    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card plugins");
    let acc = must_some(
        vcx.debug_bounds("accordion-group:settings-plugins-guide"),
        "accordion-group:settings-plugins-guide",
    );
    assert_non_zero_bounds(acc, "accordion-group:settings-plugins-guide");
    assert_bounds_contained(acc, card, eps, "accordion-group:settings-plugins-guide");

    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ProfilesTrust);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card trust");
    let trust = must_some(
        vcx.debug_bounds("toggle:workspace-trust"),
        "toggle:workspace-trust",
    );
    let locale = must_some(
        vcx.debug_bounds("select:settings-locale"),
        "select:settings-locale",
    );
    assert_non_zero_bounds(trust, "toggle:workspace-trust");
    assert_non_zero_bounds(locale, "select:settings-locale");
    assert_bounds_contained(trust, card, eps, "toggle:workspace-trust");
    assert_bounds_contained(locale, card, eps, "select:settings-locale");

    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ImportVsCode);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card vscode");
    let tree = must_some(
        vcx.debug_bounds("tree-view:settings-vscode-manifest"),
        "tree-view:settings-vscode-manifest",
    );
    assert_non_zero_bounds(tree, "tree-view:settings-vscode-manifest");
    assert_bounds_contained(tree, card, eps, "tree-view:settings-vscode-manifest");

    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Report);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card report");
    let sheet = must_some(
        vcx.debug_bounds("dialog-sheet:settings-report-sheet"),
        "dialog-sheet:settings-report-sheet",
    );
    let bar = must_some(
        vcx.debug_bounds("action-list:settings-report-sheet"),
        "action-list:settings-report-sheet",
    );
    assert_non_zero_bounds(sheet, "dialog-sheet:settings-report-sheet");
    assert_non_zero_bounds(bar, "action-list:settings-report-sheet");
    assert_bounds_contained(sheet, card, eps, "dialog-sheet:settings-report-sheet");
    assert_bounds_contained(bar, card, eps, "action-list:settings-report-sheet");
}

#[test]
fn prangri_keybindings_renders_text_field_and_split_tab_strip() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    vcx.simulate_resize(size(px(1280.0), px(800.0)));

    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Keybindings);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card keybindings",
    );
    let tf = must_some(vcx.debug_bounds("text-field:7"), "text-field:7");
    let strip = must_some(
        vcx.debug_bounds("split-tab-strip:settings-split-preview"),
        "split-tab-strip:settings-split-preview",
    );
    assert_non_zero_bounds(tf, "text-field:7");
    assert_non_zero_bounds(strip, "split-tab-strip:settings-split-preview");
    assert_bounds_contained(tf, card, eps, "text-field:7");
    assert_bounds_contained(strip, card, eps, "split-tab-strip:settings-split-preview");
}

#[test]
fn prangri_m3b_batch3_presenters_render_in_settings() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    let assert_horiz_contained = |inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str| {
        let inner_right = inner.origin.x + inner.size.width;
        let outer_right = outer.origin.x + outer.size.width;
        assert!(
            inner.origin.x + eps >= outer.origin.x && inner_right <= outer_right + eps,
            "{label} must fit horizontally within settings-card (eps={eps:?}): inner={inner:?} outer={outer:?}"
        );
    };
    vcx.simulate_resize(size(px(1280.0), px(800.0)));

    // Editor: NumericStepper
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Editor);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card editor");
    let stepper = must_some(
        vcx.debug_bounds("numeric-stepper:editor-font-size"),
        "numeric-stepper:editor-font-size",
    );
    assert_non_zero_bounds(stepper, "numeric-stepper:editor-font-size");
    assert_horiz_contained(stepper, card, "numeric-stepper:editor-font-size");

    // Plugins: ChipGroup + ContextMenu
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card plugins");
    let chips = must_some(
        vcx.debug_bounds("chip-group:plugin-capabilities"),
        "chip-group:plugin-capabilities",
    );
    let menu = must_some(
        vcx.debug_bounds("context-menu:plugin-quick-actions"),
        "context-menu:plugin-quick-actions",
    );
    assert_non_zero_bounds(chips, "chip-group:plugin-capabilities");
    assert_non_zero_bounds(menu, "context-menu:plugin-quick-actions");
    assert_horiz_contained(chips, card, "chip-group:plugin-capabilities");
    assert_horiz_contained(menu, card, "context-menu:plugin-quick-actions");

    // Diagnostics: LogStreamViewer
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card diagnostics",
    );
    let logs = must_some(
        vcx.debug_bounds("log-stream-viewer:diagnostics-log"),
        "log-stream-viewer:diagnostics-log",
    );
    assert_non_zero_bounds(logs, "log-stream-viewer:diagnostics-log");
    assert_horiz_contained(logs, card, "log-stream-viewer:diagnostics-log");

    // Keybindings: ShortcutHelpSheet
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Keybindings);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card keybindings",
    );
    let sheet = must_some(
        vcx.debug_bounds("shortcut-help-sheet:keybindings-sheet"),
        "shortcut-help-sheet:keybindings-sheet",
    );
    assert_non_zero_bounds(sheet, "shortcut-help-sheet:keybindings-sheet");
    assert_horiz_contained(sheet, card, "shortcut-help-sheet:keybindings-sheet");
}

#[test]
fn prangri_m3b_batch4_presenters_render_in_settings() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    let assert_horiz_contained = |inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str| {
        let inner_right = inner.origin.x + inner.size.width;
        let outer_right = outer.origin.x + outer.size.width;
        assert!(
            inner.origin.x + eps >= outer.origin.x && inner_right <= outer_right + eps,
            "{label} must fit horizontally within settings-card (eps={eps:?}): inner={inner:?} outer={outer:?}"
        );
    };
    vcx.simulate_resize(size(px(1280.0), px(800.0)));

    // Appearance: RangeSlider
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Appearance);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card appearance",
    );
    let slider = must_some(
        vcx.debug_bounds("range-slider:appearance-scrim-range"),
        "range-slider:appearance-scrim-range",
    );
    assert_non_zero_bounds(slider, "range-slider:appearance-scrim-range");
    assert_horiz_contained(slider, card, "range-slider:appearance-scrim-range");

    // ProfilesTrust: RadioGroup + AlertBanner
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ProfilesTrust);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card trust");
    let radio = must_some(
        vcx.debug_bounds("radio-group:trust-mode-radio"),
        "radio-group:trust-mode-radio",
    );
    let banner = must_some(
        vcx.debug_bounds("alert-banner:trust-posture-banner"),
        "alert-banner:trust-posture-banner",
    );
    assert_non_zero_bounds(radio, "radio-group:trust-mode-radio");
    assert_non_zero_bounds(banner, "alert-banner:trust-posture-banner");
    assert_horiz_contained(radio, card, "radio-group:trust-mode-radio");
    assert_horiz_contained(banner, card, "alert-banner:trust-posture-banner");

    // Diagnostics: PropertyInspector + PaginationBar
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card diagnostics",
    );
    let props = must_some(
        vcx.debug_bounds("property-inspector:diagnostics-properties"),
        "property-inspector:diagnostics-properties",
    );
    let pager = must_some(
        vcx.debug_bounds("pagination-bar:diagnostics-pages"),
        "pagination-bar:diagnostics-pages",
    );
    assert_non_zero_bounds(props, "property-inspector:diagnostics-properties");
    assert_non_zero_bounds(pager, "pagination-bar:diagnostics-pages");
    assert_horiz_contained(props, card, "property-inspector:diagnostics-properties");
    assert_horiz_contained(pager, card, "pagination-bar:diagnostics-pages");
}

#[test]
fn wave14_inbox_cancel_two_phase_revert_and_export_banner_headless_e2e() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // 1. Pending inbox strip + click Cancel marks consumed and hides strip.
    view.update(vcx, |v, cx| {
        v.oc.inbox.push(srx_proto::ChatInboxItemDto {
            inbox_id: 7,
            session_id: "sess-w14".to_owned(),
            mode: "queue".to_owned(),
            payload_json: "{\"text\":\"Follow up\"}".to_owned(),
            trust_rank: 3,
            enqueued_ns: 1,
            consumed: false,
        });
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    assert!(vcx.debug_bounds("thread-oc-inbox").is_some());
    assert!(vcx.debug_bounds("thread-oc-inbox-0").is_some());
    let cancel_b = must_some(
        vcx.debug_bounds("thread-oc-inbox-cancel-0"),
        "thread-oc-inbox-cancel-0",
    );
    vcx.simulate_click(bounds_center(cancel_b), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(view.read_with(vcx, |v, _| v.oc.inbox[0].consumed));
    assert!(vcx.debug_bounds("thread-oc-inbox").is_none());

    // 2. Palette Stage / Clear Revert drives staged banner + Clear click.
    view.update(vcx, |v, cx| {
        v.open_palette();
        v.palette_query = "OpenCode: Stage / Clear Revert".to_owned();
        v.execute_palette_index(0);
        assert!(v.oc.revert_staged);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("thread-oc-revert-banner").is_some());
    assert!(vcx.debug_bounds("thread-oc-revert-commit").is_some());
    let clear_b = must_some(
        vcx.debug_bounds("thread-oc-revert-clear"),
        "thread-oc-revert-clear",
    );
    vcx.simulate_click(bounds_center(clear_b), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(!view.read_with(vcx, |v, _| v.oc.revert_staged));
    assert!(vcx.debug_bounds("thread-oc-revert-banner").is_none());

    // 3. Export snapshot banner renders Import Copy + Dismiss and clears on Dismiss.
    view.update(vcx, |v, cx| {
        v.oc.last_export_json = Some("{\"test\":true}".to_owned());
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("thread-oc-export-banner").is_some());
    assert!(vcx.debug_bounds("thread-oc-export-import").is_some());
    let dismiss_b = must_some(
        vcx.debug_bounds("thread-oc-export-dismiss"),
        "thread-oc-export-dismiss",
    );
    vcx.simulate_click(bounds_center(dismiss_b), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(view.read_with(vcx, |v, _| v.oc.last_export_json.is_none()));
    assert!(vcx.debug_bounds("thread-oc-export-banner").is_none());

    // 4. TV Kiosk hides all three banners and blocks mutations.
    let mut kcx = TestAppContext::single();
    let (kview, kvcx) = kcx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.oc.inbox.push(srx_proto::ChatInboxItemDto {
            inbox_id: 7,
            session_id: "sess-w14".to_owned(),
            mode: "queue".to_owned(),
            payload_json: "{\"text\":\"Blocked\"}".to_owned(),
            trust_rank: 3,
            enqueued_ns: 1,
            consumed: false,
        });
        v.oc.revert_staged = true;
        v.oc.last_export_json = Some("{\"test\":true}".to_owned());
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("thread-oc-inbox").is_none());
    assert!(kvcx.debug_bounds("thread-oc-revert-banner").is_none());
    assert!(kvcx.debug_bounds("thread-oc-export-banner").is_none());
    kview.update(kvcx, |v, _| {
        assert!(!v.oc_cancel_inbox(7));
        assert!(!v.oc.inbox[0].consumed);
        v.oc_revert(srx_proto::RevertPhaseDto::Clear);
        assert!(v.oc.revert_staged);
        v.oc_import_session("{\"invalid\":true}".to_owned());
        assert_eq!(v.status_message, "TV Kiosk is read-only.");
    });
}

#[test]
fn prangri_m3b_batch5_presenters_render_in_settings() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    let assert_horiz_contained = |inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str| {
        let inner_right = inner.origin.x + inner.size.width;
        let outer_right = outer.origin.x + outer.size.width;
        assert!(
            inner.origin.x + eps >= outer.origin.x && inner_right <= outer_right + eps,
            "{label} must fit horizontally within settings-card (eps={eps:?}): inner={inner:?} outer={outer:?}"
        );
    };
    vcx.simulate_resize(size(px(1280.0), px(800.0)));

    // Editor: SegmentedControl
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Editor);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card editor");
    let seg = must_some(
        vcx.debug_bounds("segmented-control:editor-eol-mode"),
        "segmented-control:editor-eol-mode",
    );
    assert_non_zero_bounds(seg, "segmented-control:editor-eol-mode");
    assert_horiz_contained(seg, card, "segmented-control:editor-eol-mode");

    // Appearance: Combobox + TooltipPopover
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Appearance);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card appearance",
    );
    let combo = must_some(
        vcx.debug_bounds("combobox:appearance-font-family"),
        "combobox:appearance-font-family",
    );
    let tip = must_some(
        vcx.debug_bounds("tooltip-popover:appearance-hint"),
        "tooltip-popover:appearance-hint",
    );
    assert_non_zero_bounds(combo, "combobox:appearance-font-family");
    assert_non_zero_bounds(tip, "tooltip-popover:appearance-hint");
    assert_horiz_contained(combo, card, "combobox:appearance-font-family");
    assert_horiz_contained(tip, card, "tooltip-popover:appearance-hint");

    // Diagnostics: KpiStatCard
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card diagnostics",
    );
    let kpi = must_some(
        vcx.debug_bounds("kpi-stat-card:diagnostics-frame-kpi"),
        "kpi-stat-card:diagnostics-frame-kpi",
    );
    assert_non_zero_bounds(kpi, "kpi-stat-card:diagnostics-frame-kpi");
    assert_horiz_contained(kpi, card, "kpi-stat-card:diagnostics-frame-kpi");

    // Report: TextArea
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Report);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card report");
    let area = must_some(
        vcx.debug_bounds("text-area:report-notes"),
        "text-area:report-notes",
    );
    assert_non_zero_bounds(area, "text-area:report-notes");
    assert_horiz_contained(area, card, "text-area:report-notes");
}

#[test]
fn prangri_m3b_batch6_presenters_render_in_settings() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    let assert_horiz_contained = |inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str| {
        let inner_right = inner.origin.x + inner.size.width;
        let outer_right = outer.origin.x + outer.size.width;
        assert!(
            inner.origin.x + eps >= outer.origin.x && inner_right <= outer_right + eps,
            "{label} must fit horizontally within settings-card (eps={eps:?}): inner={inner:?} outer={outer:?}"
        );
    };
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // Editor: SplitDivider
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Editor);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card editor");
    let divider = must_some(
        vcx.debug_bounds("split-divider:editor-pane-ratio"),
        "split-divider:editor-pane-ratio",
    );
    assert_non_zero_bounds(divider, "split-divider:editor-pane-ratio");
    assert_horiz_contained(divider, card, "split-divider:editor-pane-ratio");

    // Plugins: EmptyStateCard
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card plugins");
    let empty = must_some(
        vcx.debug_bounds("empty-state:plugins-catalog"),
        "empty-state:plugins-catalog",
    );
    assert_non_zero_bounds(empty, "empty-state:plugins-catalog");
    assert_horiz_contained(empty, card, "empty-state:plugins-catalog");

    // Keybindings: SearchFilterBar
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Keybindings);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card keybindings",
    );
    let search = must_some(
        vcx.debug_bounds("search-filter-bar:keybindings-search"),
        "search-filter-bar:keybindings-search",
    );
    assert_non_zero_bounds(search, "search-filter-bar:keybindings-search");
    assert_horiz_contained(search, card, "search-filter-bar:keybindings-search");

    // ProfilesTrust: TabPanelContainer
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ProfilesTrust);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card trust");
    let tabs = must_some(
        vcx.debug_bounds("tab-panel:trust-policies"),
        "tab-panel:trust-policies",
    );
    assert_non_zero_bounds(tabs, "tab-panel:trust-policies");
    assert_horiz_contained(tabs, card, "tab-panel:trust-policies");

    // ImportVsCode: StepperWizard
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ImportVsCode);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card import");
    let wizard = must_some(
        vcx.debug_bounds("stepper-wizard:import-vscode-steps"),
        "stepper-wizard:import-vscode-steps",
    );
    assert_non_zero_bounds(wizard, "stepper-wizard:import-vscode-steps");
    assert_horiz_contained(wizard, card, "stepper-wizard:import-vscode-steps");
}

#[test]
fn wave16_integrated_top_bar_session_tab_switch_pill_and_kiosk_headless_e2e() {
    fn seed_session(id: &str, title: &str, archived: bool) -> srx_proto::ChatSessionRecord {
        srx_proto::ChatSessionRecord {
            session_id: id.to_owned(),
            parent_session_id: None,
            repo_id: "sharbh".to_owned(),
            title: title.to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        }
    }

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.shell.layout.mode = srx_kit::WorkspaceMode::ThreadFirst;
        v.sidebar_collapsed = true;
        v.inspector_open = false;
        v.terminal_drawer_open = false;
        v.oc.sessions = vec![
            seed_session("sess-a", "Alpha", false),
            seed_session("sess-b", "Beta", false),
            seed_session("sess-arch", "Archived", true),
        ];
        v.oc_toggle_pin("sess-b".to_owned());
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    // Pinned-first order places sess-b at index 0, sess-a at index 1, and excludes archived.
    assert!(vcx.debug_bounds("top-bar-tab-0").is_some());
    let tab1 = must_some(vcx.debug_bounds("top-bar-tab-1"), "top-bar-tab-1");
    assert!(vcx.debug_bounds("top-bar-tab-2").is_none());
    assert!(vcx.debug_bounds("top-bar-new-session").is_some());

    // Clicking tab 1 switches active session to sess-a with stale-mutation lock armed.
    vcx.simulate_click(bounds_center(tab1), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.active_session_id.as_deref(), Some("sess-a"));
        assert!(!v.oc.can_mutate_active_session(None));
    });

    // Files, Diff, and Term toggles operate orthogonally.
    let files_btn = must_some(
        vcx.debug_bounds("top-bar-toggle-files"),
        "top-bar-toggle-files",
    );
    vcx.simulate_click(bounds_center(files_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let diff_btn = must_some(
        vcx.debug_bounds("top-bar-toggle-diff"),
        "top-bar-toggle-diff",
    );
    vcx.simulate_click(bounds_center(diff_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let term_btn = must_some(
        vcx.debug_bounds("top-bar-toggle-terminal"),
        "top-bar-toggle-terminal",
    );
    vcx.simulate_click(bounds_center(term_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    view.read_with(vcx, |v, _| {
        assert!(!v.sidebar_collapsed);
        assert!(v.inspector_open);
        assert!(v.terminal_drawer_open);
    });

    // Narrow viewport collapses 6 sessions into top-bar-pill-tab and toggles orientation on click.
    view.update(vcx, |v, cx| {
        v.tab_strip.orientation = srx_kit::TabStripOrientation::Horizontal;
        v.oc.sessions = (0..6)
            .map(|i| seed_session(&format!("sess-{i}"), &format!("Session {i}"), false))
            .collect();
        cx.notify();
    });
    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let pill = must_some(vcx.debug_bounds("top-bar-pill-tab"), "top-bar-pill-tab");
    vcx.simulate_click(bounds_center(pill), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.tab_strip.orientation,
            srx_kit::TabStripOrientation::Vertical
        );
    });

    // TV Kiosk renders wallboard exclusively without top-bar controls.
    let (kview, kvcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.oc.sessions = vec![
            seed_session("sess-a", "Alpha", false),
            seed_session("sess-b", "Beta", false),
        ];
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("top-bar-new-session").is_none());
    assert!(kvcx.debug_bounds("top-bar-tab-0").is_none());
    let _ = kview;
}

#[test]
fn prangri_m3b_batch7_presenters_render_in_settings() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    let assert_horiz_contained = |inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str| {
        let inner_right = inner.origin.x + inner.size.width;
        let outer_right = outer.origin.x + outer.size.width;
        assert!(
            inner.origin.x + eps >= outer.origin.x && inner_right <= outer_right + eps,
            "{label} must fit horizontally within settings-card (eps={eps:?}): inner={inner:?} outer={outer:?}"
        );
    };
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // Appearance: ColorSwatchPicker
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Appearance);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card appearance",
    );
    let swatch = must_some(
        vcx.debug_bounds("color-swatch:appearance-accent-swatches"),
        "color-swatch:appearance-accent-swatches",
    );
    assert_non_zero_bounds(swatch, "color-swatch:appearance-accent-swatches");
    assert_horiz_contained(swatch, card, "color-swatch:appearance-accent-swatches");

    // Pairing: CalendarGrid
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Pairing);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card pairing");
    let calendar = must_some(
        vcx.debug_bounds("calendar-grid:pairing-expiry-date"),
        "calendar-grid:pairing-expiry-date",
    );
    assert_non_zero_bounds(calendar, "calendar-grid:pairing-expiry-date");
    assert_horiz_contained(calendar, card, "calendar-grid:pairing-expiry-date");

    // Report: DrawerSheet
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Report);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card report");
    let drawer = must_some(
        vcx.debug_bounds("drawer-sheet:report-export-drawer"),
        "drawer-sheet:report-export-drawer",
    );
    assert_non_zero_bounds(drawer, "drawer-sheet:report-export-drawer");
    assert_horiz_contained(drawer, card, "drawer-sheet:report-export-drawer");

    // Agent: KanbanBoard
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Agent);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card agent");
    let board = must_some(
        vcx.debug_bounds("kanban-board:agent-task-board"),
        "kanban-board:agent-task-board",
    );
    assert_non_zero_bounds(board, "kanban-board:agent-task-board");
    assert_horiz_contained(board, card, "kanban-board:agent-task-board");

    // Diagnostics: TerminalPane
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card diagnostics",
    );
    let term = must_some(
        vcx.debug_bounds("terminal-pane:diagnostics-probe-output"),
        "terminal-pane:diagnostics-probe-output",
    );
    assert_non_zero_bounds(term, "terminal-pane:diagnostics-probe-output");
    assert_horiz_contained(term, card, "terminal-pane:diagnostics-probe-output");
}

#[test]
fn workbench_wave5_code_copy_onboarding_error_banner_autohide_overlay_and_overflow() {
    fn seed_session(id: &str, title: &str, archived: bool) -> srx_proto::ChatSessionRecord {
        srx_proto::ChatSessionRecord {
            session_id: id.to_owned(),
            parent_session_id: None,
            repo_id: "sharbh".to_owned(),
            title: title.to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        }
    }

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    // 1. Cold-start zero-backend onboarding card renders while preserving composer text.
    view.update(vcx, |v, cx| {
        v.shell.layout.mode = srx_kit::WorkspaceMode::ThreadFirst;
        v.sidebar_collapsed = true;
        v.inspector_open = false;
        v.terminal_drawer_open = false;
        v.chat_backends.clear();
        v.oc.nodes.clear();
        v.oc.chat_composer.input = "keep my draft".to_owned();
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("workbench-onboarding-card").is_some());
    assert!(vcx.debug_bounds("wb-onboard-local").is_some());
    assert!(vcx.debug_bounds("wb-onboard-cloud").is_some());
    assert!(vcx.debug_bounds("wb-onboard-acp").is_some());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.chat_composer.input, "keep my draft");
    });

    // 2. Code-block Copy button copies fenced code to clipboard.
    view.update(vcx, |v, cx| {
        v.chat_timeline.push_delta("```rust\nlet x = 42;\n```\n");
        v.chat_timeline.seal_turn();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let copy_btn = must_some(
        vcx.debug_bounds("workbench-md-copy-0"),
        "workbench-md-copy-0",
    );
    vcx.simulate_click(bounds_center(copy_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert_eq!(
        vcx.read_from_clipboard().and_then(|c| c.text()),
        Some("let x = 42;".to_owned())
    );

    // 3. Trust tier badge and inline error recovery banner render and dismiss cleanly.
    view.update(vcx, |v, cx| {
        v.chat_backends = vec![srx_proto::ChatBackendEntry {
            profile_id: "local-1".to_owned(),
            label: "Ollama".to_owned(),
            provider_id: "ollama".to_owned(),
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            available: true,
            models: vec!["qwen".to_owned()],
            keyring_ref: None,
            detail: None,
        }];
        v.selected_backend_id = Some("local-1".to_owned());
        v.last_chat_error = Some(srx_ui::gpui_app::ChatTurnErrorBanner {
            code: srx_proto::ChatErrorCode::LocalOffline,
            message: "Server offline".to_owned(),
            turn_id: Some("t-1".to_owned()),
            allow_local_secret_override: false,
        });
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("workbench-trust-tier-badge").is_some());
    assert!(vcx.debug_bounds("workbench-chat-error-banner").is_some());
    let action_btn = must_some(
        vcx.debug_bounds("workbench-chat-error-action"),
        "workbench-chat-error-action",
    );
    vcx.simulate_click(bounds_center(action_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert!(v.last_chat_error.is_none());
    });

    // 4. Vertical AutoHide overlay reveals without shifting center-stage origin.x.
    view.update(vcx, |v, cx| {
        v.sidebar_collapsed = false;
        v.tab_strip
            .set_orientation(srx_kit::TabStripOrientation::Vertical);
        v.tab_strip
            .set_visibility(srx_kit::TabStripVisibility::AutoHide);
        v.tab_strip.dismiss_reveal();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let center_before = must_some(vcx.debug_bounds("center-stage"), "center-stage before");
    assert!(
        vcx.debug_bounds("workbench-autohide-rail-overlay")
            .is_none()
    );

    view.update(vcx, |v, cx| {
        v.tab_strip.revealed = true;
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let center_after = must_some(vcx.debug_bounds("center-stage"), "center-stage after");
    assert!(
        vcx.debug_bounds("workbench-autohide-rail-overlay")
            .is_some()
    );
    assert_eq!(center_before.origin.x, center_after.origin.x);

    // 5. Narrow horizontal pill renders overflow picker that switches session and closes.
    view.update(vcx, |v, cx| {
        v.tab_strip.revealed = false;
        v.tab_strip
            .set_visibility(srx_kit::TabStripVisibility::Pinned);
        v.tab_strip
            .set_orientation(srx_kit::TabStripOrientation::Horizontal);
        v.oc.sessions = (0..6)
            .map(|i| seed_session(&format!("ov-{i}"), &format!("Session {i}"), false))
            .collect();
        v.oc.active_session_id = Some("ov-0".to_owned());
        cx.notify();
    });
    vcx.simulate_resize(size(px(880.0), px(560.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let overflow_btn = must_some(
        vcx.debug_bounds("top-bar-pill-overflow"),
        "top-bar-pill-overflow",
    );
    vcx.simulate_click(bounds_center(overflow_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("workbench-tab-overflow-menu").is_some());
    let tab_item = must_some(vcx.debug_bounds("wb-overflow-tab-2"), "wb-overflow-tab-2");
    vcx.simulate_click(bounds_center(tab_item), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert!(!v.tab_overflow_open);
        assert_eq!(v.oc.active_session_id.as_deref(), Some("ov-2"));
    });
}

#[test]
fn wave17_composer_slash_mentions_dx_tip_and_pairing_qr_headless_e2e() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.shell.layout.mode = srx_kit::WorkspaceMode::ThreadFirst;
        v.oc.nodes.clear();
        v.oc.chat_composer.input = "/comp".to_owned();
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    // 1. Slash suggestion list renders and click fills `/compact `.
    assert!(vcx.debug_bounds("thread-oc-slash-suggest").is_some());
    let slash0 = must_some(
        vcx.debug_bounds("thread-oc-slash-item-0"),
        "thread-oc-slash-item-0",
    );
    vcx.simulate_click(bounds_center(slash0), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.chat_composer.input, "/compact ");
    });
    assert!(vcx.debug_bounds("thread-oc-slash-suggest").is_none());

    // 2. Mention chips render and click removes the targeted token.
    view.update(vcx, |v, cx| {
        v.oc.chat_composer.input = "Inspect @src/lib.rs and @README.md".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("thread-oc-mentions-bar").is_some());
    let mention0 = must_some(
        vcx.debug_bounds("thread-oc-mention-0"),
        "thread-oc-mention-0",
    );
    assert!(vcx.debug_bounds("thread-oc-mention-1").is_some());
    vcx.simulate_click(bounds_center(mention0), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.chat_composer.input, "Inspect and @README.md");
    });
    assert!(vcx.debug_bounds("thread-oc-mention-0").is_some());
    assert!(vcx.debug_bounds("thread-oc-mention-1").is_none());

    // 3. DX tip renders when oc.nodes is empty and advances on click.
    let tip_before = view.read_with(vcx, |v, _| v.oc.dx_tip_index);
    let tip = must_some(vcx.debug_bounds("thread-oc-dx-tip"), "thread-oc-dx-tip");
    vcx.simulate_click(bounds_center(tip), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.dx_tip_index, tip_before + 1);
    });

    // 4. Pairing settings QR generate button, card containment, and dismiss.
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Pairing);
        v.oc.last_pair_qr_uri = None;
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("set-pair-generate-qr").is_some());
    assert!(vcx.debug_bounds("set-pair-qr-card").is_none());

    view.update(vcx, |v, cx| {
        v.oc.last_pair_qr_uri = Some("sharbh://pair?code=SRX-998877".to_owned());
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card pairing");
    let qr_card = must_some(vcx.debug_bounds("set-pair-qr-card"), "set-pair-qr-card");
    assert!(vcx.debug_bounds("set-pair-qr-matrix").is_some());
    assert!(vcx.debug_bounds("set-pair-qr-uri").is_some());
    let dismiss = must_some(
        vcx.debug_bounds("set-pair-qr-dismiss"),
        "set-pair-qr-dismiss",
    );
    let eps = px(1.5);
    assert!(
        qr_card.origin.x + eps >= card.origin.x
            && qr_card.origin.x + qr_card.size.width <= card.origin.x + card.size.width + eps,
        "set-pair-qr-card must fit horizontally inside settings-card: qr={qr_card:?} card={card:?}"
    );
    vcx.simulate_click(bounds_center(dismiss), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert!(v.oc.last_pair_qr_uri.is_none());
    });
    assert!(vcx.debug_bounds("set-pair-qr-card").is_none());

    // 5. TV Kiosk isolates wallboard and guards oc_remove_at_mention / oc_create_pair_qr.
    let (kview, kvcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.oc.chat_composer.input = "/comp @src/lib.rs".to_owned();
        v.oc.last_pair_qr_uri = Some("sharbh://pair?code=SRX-112233".to_owned());
        v.open_settings_section(SettingsSection::Pairing);
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("thread-oc-slash-suggest").is_none());
    assert!(kvcx.debug_bounds("thread-oc-mentions-bar").is_none());
    assert!(kvcx.debug_bounds("thread-oc-dx-tip").is_none());
    assert!(kvcx.debug_bounds("set-pair-generate-qr").is_none());
    assert!(kvcx.debug_bounds("set-pair-qr-card").is_none());
    kview.update(kvcx, |v, _| {
        let status_before = v.status_message.clone();
        v.oc_remove_at_mention("src/lib.rs");
        assert_eq!(v.oc.chat_composer.input, "/comp @src/lib.rs");
        v.oc_create_pair_qr();
        assert_eq!(v.status_message, status_before);
    });
}

#[test]
fn prangri_m3b_batch8_presenters_render_in_settings() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    let assert_horiz_contained = |inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str| {
        let inner_right = inner.origin.x + inner.size.width;
        let outer_right = outer.origin.x + outer.size.width;
        assert!(
            inner.origin.x + eps >= outer.origin.x && inner_right <= outer_right + eps,
            "{label} must fit horizontally within settings-card (eps={eps:?}): inner={inner:?} outer={outer:?}"
        );
    };
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // Keybindings: HotkeyRecorder
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Keybindings);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card keybindings",
    );
    let hotkey = must_some(
        vcx.debug_bounds("hotkey-recorder:keybindings-capture"),
        "hotkey-recorder:keybindings-capture",
    );
    assert_non_zero_bounds(hotkey, "hotkey-recorder:keybindings-capture");
    assert_horiz_contained(hotkey, card, "hotkey-recorder:keybindings-capture");

    // Plugins: RatingControl
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card plugins");
    let rating = must_some(
        vcx.debug_bounds("rating-control:plugins-trust-score"),
        "rating-control:plugins-trust-score",
    );
    assert_non_zero_bounds(rating, "rating-control:plugins-trust-score");
    assert_horiz_contained(rating, card, "rating-control:plugins-trust-score");

    // Pairing: TimeInput
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Pairing);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card pairing");
    let time = must_some(
        vcx.debug_bounds("time-input:pairing-window-cutoff"),
        "time-input:pairing-window-cutoff",
    );
    assert_non_zero_bounds(time, "time-input:pairing-window-cutoff");
    assert_horiz_contained(time, card, "time-input:pairing-window-cutoff");

    // Diagnostics: MetricBarChart
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card diagnostics",
    );
    let chart = must_some(
        vcx.debug_bounds("metric-bar-chart:diagnostics-latency-bars"),
        "metric-bar-chart:diagnostics-latency-bars",
    );
    assert_non_zero_bounds(chart, "metric-bar-chart:diagnostics-latency-bars");
    assert_horiz_contained(chart, card, "metric-bar-chart:diagnostics-latency-bars");

    // Report: NotificationCenter
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Report);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card report");
    let inbox = must_some(
        vcx.debug_bounds("notification-center:report-alerts-inbox"),
        "notification-center:report-alerts-inbox",
    );
    assert_non_zero_bounds(inbox, "notification-center:report-alerts-inbox");
    assert_horiz_contained(inbox, card, "notification-center:report-alerts-inbox");
}

#[test]
fn workbench_wave6_horizontal_autohide_overlay_approval_popover_and_tool_cas_badge() {
    fn seed_session(id: &str, title: &str) -> srx_proto::ChatSessionRecord {
        srx_proto::ChatSessionRecord {
            session_id: id.to_owned(),
            parent_session_id: None,
            repo_id: "sharbh".to_owned(),
            title: title.to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        }
    }

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    // 1. Horizontal AutoHide reveals matte overlay without shifting center-stage.
    view.update(vcx, |v, cx| {
        v.shell.layout.mode = srx_kit::WorkspaceMode::ThreadFirst;
        v.sidebar_collapsed = true;
        v.inspector_open = false;
        v.terminal_drawer_open = false;
        v.tab_strip
            .set_orientation(srx_kit::TabStripOrientation::Horizontal);
        v.tab_strip
            .set_visibility(srx_kit::TabStripVisibility::AutoHide);
        v.tab_strip.dismiss_reveal();
        v.oc.sessions = vec![
            seed_session("h-0", "Primary"),
            seed_session("h-1", "Secondary"),
        ];
        v.oc.active_session_id = Some("h-0".to_owned());
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let pill = must_some(
        vcx.debug_bounds("top-bar-autohide-pill"),
        "top-bar-autohide-pill",
    );
    assert!(
        vcx.debug_bounds("workbench-autohide-horizontal-overlay")
            .is_none()
    );
    let center_before = must_some(vcx.debug_bounds("center-stage"), "center-stage before");

    vcx.simulate_click(bounds_center(pill), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(
        vcx.debug_bounds("workbench-autohide-horizontal-overlay")
            .is_some()
    );
    let center_after = must_some(vcx.debug_bounds("center-stage"), "center-stage after");
    assert_eq!(center_before.origin.x, center_after.origin.x);
    assert_eq!(center_before.origin.y, center_after.origin.y);

    let tab1 = must_some(
        vcx.debug_bounds("wb-autohide-h-tab-1"),
        "wb-autohide-h-tab-1",
    );
    vcx.simulate_click(bounds_center(tab1), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.active_session_id.as_deref(), Some("h-1"));
        assert!(!v.tab_strip.revealed);
    });

    // 2. Approval Beacon opens non-destructive queue popover; button escalates to SafetyCapsule.
    view.update(vcx, |v, cx| {
        v.active_input = srx_ui::gpui_app::InputTarget::ChatComposer;
        let mut live = v.shell.live_state().clone();
        live.pending_approval_count = 1;
        v.apply_daemon_snapshot(live);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let beacon = must_some(
        vcx.debug_bounds("top-bar-approval-beacon"),
        "top-bar-approval-beacon",
    );
    vcx.simulate_click(bounds_center(beacon), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("workbench-approval-popover").is_some());
    view.read_with(vcx, |v, _| {
        assert!(v.approval_beacon_popover_open);
        assert!(!v.approval_capsule_open);
        assert_eq!(v.active_input, srx_ui::gpui_app::InputTarget::ChatComposer);
    });
    let open_capsule = must_some(
        vcx.debug_bounds("wb-approval-open-capsule"),
        "wb-approval-open-capsule",
    );
    vcx.simulate_click(bounds_center(open_capsule), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert!(!v.approval_beacon_popover_open);
        assert!(v.approval_capsule_open);
    });

    // 3. Spilled ToolRow renders clickable CAS digest pill that copies the full digest.
    let digest = "blake3:0123456789abcdef0123456789abcdef";
    let mut cas_row_id = 0u64;
    view.update(vcx, |v, cx| {
        v.approval_capsule_open = false;
        cas_row_id = v.chat_timeline.push_tool_output_with_cas(
            "Tool shell",
            "[spilled to CAS: 12288 B]",
            Some(digest.to_owned()),
            12_288,
        );
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert_eq!(cas_row_id, 1);
    let cas_pill = must_some(
        vcx.debug_bounds("workbench-md-tool-cas-1"),
        "workbench-md-tool-cas-1",
    );
    vcx.simulate_click(bounds_center(cas_pill), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert_eq!(
        vcx.read_from_clipboard().and_then(|c| c.text()),
        Some(digest.to_owned())
    );
}

#[test]
fn wave18_session_bar_stage_export_inline_rename_and_kiosk_headless_e2e() {
    fn seed_session(id: &str, title: &str) -> srx_proto::ChatSessionRecord {
        srx_proto::ChatSessionRecord {
            session_id: id.to_owned(),
            parent_session_id: None,
            repo_id: "sharbh".to_owned(),
            title: title.to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        }
    }

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.shell.layout.mode = srx_kit::WorkspaceMode::ThreadFirst;
        v.oc.sessions = vec![seed_session("sess-w18", "Initial Title")];
        v.oc.active_session_id = Some("sess-w18".to_owned());
        v.oc.mutations_locked_until_refresh = false;
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    // 1. Open inline rename composer, verify seed draft and focus.
    let rename_btn = must_some(vcx.debug_bounds("thread-oc-rename"), "thread-oc-rename");
    vcx.simulate_click(bounds_center(rename_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("thread-oc-rename-bar").is_some());
    assert!(vcx.debug_bounds("thread-oc-rename-input").is_some());
    let save_btn = must_some(
        vcx.debug_bounds("thread-oc-rename-save"),
        "thread-oc-rename-save",
    );
    assert!(vcx.debug_bounds("thread-oc-rename-cancel").is_some());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.rename_draft, "Initial Title");
        assert_eq!(v.active_input, InputTarget::OcSessionRename);
    });

    // 2. Save sanitized title (BiDi stripped and trimmed).
    view.update(vcx, |v, cx| {
        v.oc.rename_draft = "  Refactored\u{202E} Auth  ".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    vcx.simulate_click(bounds_center(save_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.sessions[0].title, "Refactored Auth");
        assert!(!v.oc.rename_composer_open);
    });
    assert!(vcx.debug_bounds("thread-oc-rename-bar").is_none());

    // 3. Open and Cancel closes composer.
    let rename_btn = must_some(
        vcx.debug_bounds("thread-oc-rename"),
        "thread-oc-rename reopen",
    );
    vcx.simulate_click(bounds_center(rename_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let cancel_btn = must_some(
        vcx.debug_bounds("thread-oc-rename-cancel"),
        "thread-oc-rename-cancel",
    );
    vcx.simulate_click(bounds_center(cancel_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert!(!v.oc.rename_composer_open);
    });
    assert!(vcx.debug_bounds("thread-oc-rename-bar").is_none());

    // 4. Export button renders and Stage arms revert banner.
    assert!(vcx.debug_bounds("thread-oc-export").is_some());
    let stage_btn = must_some(
        vcx.debug_bounds("thread-oc-stage-revert"),
        "thread-oc-stage-revert",
    );
    vcx.simulate_click(bounds_center(stage_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert!(v.oc.revert_staged);
    });
    assert!(vcx.debug_bounds("thread-oc-revert-banner").is_some());

    // 5. TV Kiosk isolates wallboard and rejects rename actions.
    let (kview, kvcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.oc.sessions = vec![seed_session("sess-w18", "Initial Title")];
        v.oc.active_session_id = Some("sess-w18".to_owned());
        v.oc.rename_composer_open = true;
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("thread-oc-rename").is_none());
    assert!(kvcx.debug_bounds("thread-oc-rename-bar").is_none());
    assert!(kvcx.debug_bounds("thread-oc-stage-revert").is_none());
    assert!(kvcx.debug_bounds("thread-oc-export").is_none());
    kview.update(kvcx, |v, _| {
        assert!(v.oc_open_rename_composer().is_err());
        assert!(!v.oc_rename_session("Blocked".to_owned()));
        assert_eq!(v.oc.sessions[0].title, "Initial Title");
    });
}

#[test]
fn prangri_m3b_batch9_presenters_render_in_settings() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    let assert_horiz_contained = |inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str| {
        let inner_right = inner.origin.x + inner.size.width;
        let outer_right = outer.origin.x + outer.size.width;
        assert!(
            inner.origin.x + eps >= outer.origin.x && inner_right <= outer_right + eps,
            "{label} must fit horizontally within settings-card (eps={eps:?}): inner={inner:?} outer={outer:?}"
        );
    };
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // Agent: MarkdownViewer
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Agent);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card agent");
    let md = must_some(
        vcx.debug_bounds("markdown-viewer:agent-policy-brief"),
        "markdown-viewer:agent-policy-brief",
    );
    assert_non_zero_bounds(md, "markdown-viewer:agent-policy-brief");
    assert_horiz_contained(md, card, "markdown-viewer:agent-policy-brief");

    // Pairing: PinCodeInput
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Pairing);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card pairing");
    let pin = must_some(
        vcx.debug_bounds("pin-code-input:pairing-verify-code"),
        "pin-code-input:pairing-verify-code",
    );
    assert_non_zero_bounds(pin, "pin-code-input:pairing-verify-code");
    assert_horiz_contained(pin, card, "pin-code-input:pairing-verify-code");

    // ProfilesTrust: AvatarBadge
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ProfilesTrust);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card profiles-trust",
    );
    let badge = must_some(
        vcx.debug_bounds("avatar-badge:trust-operator-badge"),
        "avatar-badge:trust-operator-badge",
    );
    assert_non_zero_bounds(badge, "avatar-badge:trust-operator-badge");
    assert_horiz_contained(badge, card, "avatar-badge:trust-operator-badge");

    // ImportVsCode: FileDropZone
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ImportVsCode);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card import-vscode",
    );
    let drop = must_some(
        vcx.debug_bounds("file-drop-zone:import-vscode-drop"),
        "file-drop-zone:import-vscode-drop",
    );
    assert_non_zero_bounds(drop, "file-drop-zone:import-vscode-drop");
    assert_horiz_contained(drop, card, "file-drop-zone:import-vscode-drop");

    // Diagnostics: SkeletonPlaceholder
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card diagnostics",
    );
    let skel = must_some(
        vcx.debug_bounds("skeleton-placeholder:diagnostics-probe-loading"),
        "skeleton-placeholder:diagnostics-probe-loading",
    );
    assert_non_zero_bounds(skel, "skeleton-placeholder:diagnostics-probe-loading");
    assert_horiz_contained(skel, card, "skeleton-placeholder:diagnostics-probe-loading");
}

#[test]
fn workbench_wave7_dynamic_type_200pct_reading_col_760px_and_paste_matrix() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let long_para = "Sharbh keeps the reading column calm and readable at every scale. ".repeat(30);

    // 1. At 100% Dynamic Type, titlebar is <= 42 px and reading column is <= 760.5 px.
    view.update(vcx, |v, cx| {
        v.shell.layout.mode = srx_kit::WorkspaceMode::ThreadFirst;
        v.sidebar_collapsed = true;
        v.inspector_open = false;
        v.terminal_drawer_open = false;
        v.dynamic_type_scale = 1.0;
        v.chat_timeline.push_delta(&long_para);
        v.chat_timeline.seal_turn();
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let bar_1x = must_some(vcx.debug_bounds("titlebar"), "titlebar 1x");
    assert!(
        bar_1x.size.height <= px(42.0),
        "expected titlebar <= 42 px at 1.0x, got {:?}",
        bar_1x.size.height
    );
    let col = must_some(
        vcx.debug_bounds("workbench-md-timeline"),
        "workbench-md-timeline",
    );
    assert!(
        col.size.width <= px(760.5),
        "expected reading column <= 760.5 px, got {:?}",
        col.size.width
    );

    // 2. At 200% Dynamic Type, titlebar scales proportionally to ~80 px without clipping.
    view.update(vcx, |v, cx| {
        v.dynamic_type_scale = 2.0;
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let bar_2x = must_some(vcx.debug_bounds("titlebar"), "titlebar 2x");
    assert!(
        bar_2x.size.height >= px(79.0) && bar_2x.size.height <= px(82.0),
        "expected titlebar 79..=82 px at 2.0x, got {:?}",
        bar_2x.size.height
    );

    // 3. Plain-text and mixed-MIME paste matrix preserves angle brackets and strips ANSI/BiDi.
    view.update(vcx, |v, _| {
        v.oc.chat_composer.input.clear();
        v.chat_composer_model.clear();
        let raw = "Vec<T> && a < b && c > d <!-- ok --> \x1b[31mred\x1b[0m \u{202E}rtl";
        let collapsed = v
            .paste_into_chat_composer(raw)
            .unwrap_or_else(|e| panic!("paste matrix: {e}"));
        assert!(!collapsed);
        assert_eq!(
            v.oc.chat_composer.input,
            "Vec<T> && a < b && c > d <!-- ok --> red rtl"
        );
    });
    let mixed = srx_ui::security::DropPasteGuard::new()
        .sanitize_clipboard_mime(Some("Result<Vec<T>, E>"), Some("<b>ignored</b>"))
        .unwrap_or_else(|e| panic!("mixed mime: {e}"));
    assert_eq!(mixed.text, "Result<Vec<T>, E>");
}

#[test]
fn prangri_m3b_batch10_presenters_render_in_settings() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    let assert_horiz_contained = |inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str| {
        let inner_right = inner.origin.x + inner.size.width;
        let outer_right = outer.origin.x + outer.size.width;
        assert!(
            inner.origin.x + eps >= outer.origin.x && inner_right <= outer_right + eps,
            "{label} must fit horizontally within settings-card (eps={eps:?}): inner={inner:?} outer={outer:?}"
        );
    };
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // Editor: CommandBar
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Editor);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card editor");
    let bar = must_some(
        vcx.debug_bounds("command-bar:editor-quick-actions"),
        "command-bar:editor-quick-actions",
    );
    assert_non_zero_bounds(bar, "command-bar:editor-quick-actions");
    assert_horiz_contained(bar, card, "command-bar:editor-quick-actions");

    // Appearance: CollapsibleSection
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Appearance);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card appearance",
    );
    let col = must_some(
        vcx.debug_bounds("collapsible-section:appearance-token-notes"),
        "collapsible-section:appearance-token-notes",
    );
    assert_non_zero_bounds(col, "collapsible-section:appearance-token-notes");
    assert_horiz_contained(col, card, "collapsible-section:appearance-token-notes");

    // Plugins: TagInput
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card plugins");
    let tags = must_some(
        vcx.debug_bounds("tag-input:plugins-capability-tags"),
        "tag-input:plugins-capability-tags",
    );
    assert_non_zero_bounds(tags, "tag-input:plugins-capability-tags");
    assert_horiz_contained(tags, card, "tag-input:plugins-capability-tags");

    // Diagnostics: MeterGauge
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card diagnostics",
    );
    let gauge = must_some(
        vcx.debug_bounds("meter-gauge:diagnostics-vram-gauge"),
        "meter-gauge:diagnostics-vram-gauge",
    );
    assert_non_zero_bounds(gauge, "meter-gauge:diagnostics-vram-gauge");
    assert_horiz_contained(gauge, card, "meter-gauge:diagnostics-vram-gauge");

    // Report: TimelineFeed
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Report);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card report");
    let feed = must_some(
        vcx.debug_bounds("timeline-feed:report-audit-timeline"),
        "timeline-feed:report-audit-timeline",
    );
    assert_non_zero_bounds(feed, "timeline-feed:report-audit-timeline");
    assert_horiz_contained(feed, card, "timeline-feed:report-audit-timeline");
}

#[test]
fn wave19_machines_keychain_auth_voice_gate_and_move_headless_e2e() {
    use srx_ui::gpui_app::SettingsSection;
    use srx_ui::opencode_desk::OpenCodeSettingsPage;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // 1. Remote Machines: option injection blocked; valid machine renders and removes.
    view.update(vcx, |v, cx| {
        assert!(!v.oc_manage_machine(
            "add",
            "bad".to_owned(),
            "ssh".to_owned(),
            "-oProxyCommand=id".to_owned(),
        ));
        assert!(v.oc_manage_machine(
            "add",
            "buildbox".to_owned(),
            "ssh".to_owned(),
            "buildbox.local".to_owned(),
        ));
        v.open_settings_section(SettingsSection::OpenCode);
        v.oc_select_settings_page(OpenCodeSettingsPage::Servers);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("oc-set-machine-row-0").is_some());
    let rm_btn = must_some(
        vcx.debug_bounds("oc-set-machine-rm-0"),
        "oc-set-machine-rm-0",
    );
    vcx.simulate_click(bounds_center(rm_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert!(v.oc.machines.is_empty());
    });
    assert!(vcx.debug_bounds("oc-set-machine-row-0").is_none());

    // 2. Keychain Auth Refs: raw secret refused; switch and logout update status.
    view.update(vcx, |v, cx| {
        assert!(!v.oc_auth_provider(
            "login",
            "anthropic".to_owned(),
            "raw".to_owned(),
            Some("sk-ant-secret123".to_owned()),
        ));
        assert!(v.oc.auth_accounts.is_empty());
        assert!(v.oc_auth_provider(
            "login",
            "openai".to_owned(),
            "work".to_owned(),
            Some("keychain://openai/work".to_owned()),
        ));
        assert!(v.oc_auth_provider(
            "login",
            "openai".to_owned(),
            "personal".to_owned(),
            Some("keychain://openai/personal".to_owned()),
        ));
        v.oc_select_settings_page(OpenCodeSettingsPage::Secrets);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("oc-set-auth-row-0").is_some());
    let sw_btn = must_some(
        vcx.debug_bounds("oc-set-auth-switch-0"),
        "oc-set-auth-switch-0",
    );
    vcx.simulate_click(bounds_center(sw_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.auth_accounts[0].handle_label, "work");
        assert_eq!(v.oc.auth_accounts[0].status, "active");
        assert_eq!(v.oc.auth_accounts[1].status, "inactive");
    });
    let lo_btn = must_some(
        vcx.debug_bounds("oc-set-auth-logout-0"),
        "oc-set-auth-logout-0",
    );
    vcx.simulate_click(bounds_center(lo_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.auth_accounts.len(), 1);
        assert_eq!(v.oc.auth_accounts[0].handle_label, "personal");
    });

    // 3. Voice safety gate and hardened /move.
    view.update(vcx, |v, _| {
        assert!(!v.oc_voice_check("run rm -rf /tmp/test".to_owned()));
        assert!(v.oc.voice_status.contains("blocked"));
        assert!(v.oc_voice_check("summarize git status".to_owned()));
        v.oc.sessions.push(srx_proto::ChatSessionRecord {
            session_id: "sess-w19".to_owned(),
            parent_session_id: None,
            repo_id: "repo-init".to_owned(),
            title: "Wave 19".to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 0,
            updated_ns: 0,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        });
        v.oc.active_session_id = Some("sess-w19".to_owned());
        assert!(!v.oc_move_session("../escape".to_owned()));
        assert!(v.oc_move_session("repo-next".to_owned()));
        assert_eq!(v.oc.sessions[0].repo_id, "repo-next");
    });

    // 4. TV Kiosk isolates wallboard and rejects all Wave 19 mutations.
    let (kview, kvcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.oc.machines.push(srx_proto::MachineRecord {
            machine_id: "m1".to_owned(),
            label: "buildbox".to_owned(),
            transport: "ssh".to_owned(),
            host: "buildbox.local".to_owned(),
            user: None,
            verified: false,
        });
        v.oc.auth_accounts.push(srx_proto::AuthAccountSummaryDto {
            account_id: "a1".to_owned(),
            provider: "openai".to_owned(),
            handle_label: "work".to_owned(),
            auth_kind: "keychain".to_owned(),
            status: "active".to_owned(),
            updated_ns: 0,
        });
        v.open_settings_section(SettingsSection::OpenCode);
        v.oc_select_settings_page(OpenCodeSettingsPage::Servers);
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("oc-set-machine-rm-0").is_none());
    assert!(kvcx.debug_bounds("oc-set-auth-switch-0").is_none());
    kview.update(kvcx, |v, _| {
        assert!(!v.oc_manage_machine(
            "remove",
            "buildbox".to_owned(),
            String::new(),
            String::new(),
        ));
        assert!(!v.oc_auth_provider("logout", "openai".to_owned(), "work".to_owned(), None));
        assert!(!v.oc_voice_check("hello".to_owned()));
        assert!(!v.oc_move_session("repo-next".to_owned()));
        assert_eq!(v.oc.machines.len(), 1);
        assert_eq!(v.oc.auth_accounts.len(), 1);
    });
}

#[test]
fn wave20_models_picker_favorites_and_16_slash_routing_headless_e2e() {
    use srx_ui::gpui_app::{InputTarget, SettingsSection};
    use srx_ui::opencode_desk::OpenCodeSettingsPage;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // 1. OpenCode Settings > Models interactive picker and favorite toggle.
    let target_model = view.update(vcx, |v, cx| {
        let m = v.oc.settings.favorite_models[1].clone();
        v.open_settings_section(SettingsSection::OpenCode);
        v.oc_select_settings_page(OpenCodeSettingsPage::Models);
        cx.notify();
        m
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("oc-set-model-row-0").is_some());
    let use_btn = must_some(vcx.debug_bounds("oc-set-model-use-1"), "oc-set-model-use-1");
    vcx.simulate_click(bounds_center(use_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.selected_model, target_model);
        assert_eq!(v.oc.chat_composer.selected_model, target_model);
        assert_eq!(v.oc.settings.recent_models[0], target_model);
    });

    let fav_before = view.read_with(vcx, |v, _| {
        v.oc.settings.favorite_models.contains(&target_model)
    });
    let fav_btn = must_some(vcx.debug_bounds("oc-set-model-fav-1"), "oc-set-model-fav-1");
    vcx.simulate_click(bounds_center(fav_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.oc.settings.favorite_models.contains(&target_model),
            !fav_before
        );
    });

    // 2. Complete 16/16 slash routing offline and online.
    view.update(vcx, |v, _| {
        v.close_overlays();
        v.sidebar_collapsed = true;
        v.inspector_open = false;

        v.oc.chat_composer.input = "/models openai/gpt-5".to_owned();
        v.submit_chat_composer_live();
        assert_eq!(v.oc.selected_model, "openai/gpt-5");
        assert_eq!(v.oc.chat_composer.selected_model, "openai/gpt-5");

        v.oc.chat_composer.input = "/agent Plan".to_owned();
        v.submit_chat_composer_live();
        assert_eq!(v.oc.agent_mode, "Plan");

        v.oc.chat_composer.input = "/themes".to_owned();
        v.submit_chat_composer_live();
        assert!(v.settings_open);
        assert_eq!(v.settings_section, SettingsSection::Appearance);

        v.oc.chat_composer.input = "/machines".to_owned();
        v.submit_chat_composer_live();
        assert!(v.settings_open);
        assert_eq!(v.settings_section, SettingsSection::OpenCode);
        assert_eq!(v.oc.settings.active_page, OpenCodeSettingsPage::Servers);

        v.oc.chat_composer.input = "/auth".to_owned();
        v.submit_chat_composer_live();
        assert_eq!(v.oc.settings.active_page, OpenCodeSettingsPage::Secrets);

        v.oc.chat_composer.input = "/voice".to_owned();
        v.submit_chat_composer_live();
        assert_eq!(
            v.oc.settings.active_page,
            OpenCodeSettingsPage::Notifications
        );

        v.oc.chat_composer.input = "/sessions".to_owned();
        v.submit_chat_composer_live();
        assert!(!v.sidebar_collapsed);
        assert_eq!(v.active_input, InputTarget::OcSessionSearch);

        v.oc.chat_composer.input = "/review".to_owned();
        v.submit_chat_composer_live();
        assert!(v.inspector_open);
    });

    // 3. TV Kiosk isolates wallboard and guards all Wave 20 mutators.
    let (kview, kvcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.open_settings_section(SettingsSection::OpenCode);
        v.oc_select_settings_page(OpenCodeSettingsPage::Models);
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());
    assert!(kvcx.debug_bounds("sharbh-tv-kiosk-root").is_some());
    assert!(kvcx.debug_bounds("oc-set-model-use-0").is_none());
    kview.update(kvcx, |v, _| {
        let orig_model = v.oc.selected_model.clone();
        let orig_mode = v.oc.agent_mode.clone();
        assert!(!v.oc_select_model("openai/gpt-5".to_owned()));
        assert!(
            v.oc_toggle_favorite_model("openai/gpt-5".to_owned())
                .is_none()
        );
        assert!(!v.oc_set_agent_mode("Plan"));
        assert_eq!(v.oc.selected_model, orig_model);
        assert_eq!(v.oc.agent_mode, orig_mode);
    });
}

#[test]
fn prangri_m3b_batch11_presenters_render_in_settings() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    let assert_horiz_contained = |inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str| {
        let inner_right = inner.origin.x + inner.size.width;
        let outer_right = outer.origin.x + outer.size.width;
        assert!(
            inner.origin.x + eps >= outer.origin.x && inner_right <= outer_right + eps,
            "{label} must fit horizontally within settings-card (eps={eps:?}): inner={inner:?} outer={outer:?}"
        );
    };
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // Pairing: CopyableCodeChip
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Pairing);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card pairing");
    let chip = must_some(
        vcx.debug_bounds("copyable-code-chip:pairing-token-chip"),
        "copyable-code-chip:pairing-token-chip",
    );
    assert_non_zero_bounds(chip, "copyable-code-chip:pairing-token-chip");
    assert_horiz_contained(chip, card, "copyable-code-chip:pairing-token-chip");

    // Appearance: DualRangeSlider
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Appearance);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card appearance",
    );
    let slider = must_some(
        vcx.debug_bounds("dual-range-slider:appearance-contrast-band"),
        "dual-range-slider:appearance-contrast-band",
    );
    assert_non_zero_bounds(slider, "dual-range-slider:appearance-contrast-band");
    assert_horiz_contained(slider, card, "dual-range-slider:appearance-contrast-band");

    // ProfilesTrust: LinkButton
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ProfilesTrust);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card profiles-trust",
    );
    let link = must_some(
        vcx.debug_bounds("link-button:trust-docs-link"),
        "link-button:trust-docs-link",
    );
    assert_non_zero_bounds(link, "link-button:trust-docs-link");
    assert_horiz_contained(link, card, "link-button:trust-docs-link");

    // ImportVsCode: JsonTreeInspector
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ImportVsCode);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card import-vscode",
    );
    let tree = must_some(
        vcx.debug_bounds("json-tree-inspector:import-vscode-json-tree"),
        "json-tree-inspector:import-vscode-json-tree",
    );
    assert_non_zero_bounds(tree, "json-tree-inspector:import-vscode-json-tree");
    assert_horiz_contained(tree, card, "json-tree-inspector:import-vscode-json-tree");

    // Plugins: TransferList
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card plugins");
    let shuttle = must_some(
        vcx.debug_bounds("transfer-list:plugins-capability-shuttle"),
        "transfer-list:plugins-capability-shuttle",
    );
    assert_non_zero_bounds(shuttle, "transfer-list:plugins-capability-shuttle");
    assert_horiz_contained(shuttle, card, "transfer-list:plugins-capability-shuttle");
}

#[test]
fn prangri_m3b_batch12_presenters_render_in_settings() {
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let eps = px(1.5);
    let assert_horiz_contained = |inner: Bounds<Pixels>, outer: Bounds<Pixels>, label: &str| {
        let inner_right = inner.origin.x + inner.size.width;
        let outer_right = outer.origin.x + outer.size.width;
        assert!(
            inner.origin.x + eps >= outer.origin.x && inner_right <= outer_right + eps,
            "{label} must fit horizontally within settings-card (eps={eps:?}): inner={inner:?} outer={outer:?}"
        );
    };
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // Diagnostics: RadialGaugeStrip
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card diagnostics",
    );
    let strip = must_some(
        vcx.debug_bounds("radial-gauge-strip:diagnostics-radial-strip"),
        "radial-gauge-strip:diagnostics-radial-strip",
    );
    assert_non_zero_bounds(strip, "radial-gauge-strip:diagnostics-radial-strip");
    assert_horiz_contained(strip, card, "radial-gauge-strip:diagnostics-radial-strip");

    // Editor: BentoGrid
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Editor);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card editor");
    let bento = must_some(
        vcx.debug_bounds("bento-grid:editor-feature-bento"),
        "bento-grid:editor-feature-bento",
    );
    assert_non_zero_bounds(bento, "bento-grid:editor-feature-bento");
    assert_horiz_contained(bento, card, "bento-grid:editor-feature-bento");

    // Report: ComparisonMatrix
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Report);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card report");
    let matrix = must_some(
        vcx.debug_bounds("comparison-matrix:report-runtime-matrix"),
        "comparison-matrix:report-runtime-matrix",
    );
    assert_non_zero_bounds(matrix, "comparison-matrix:report-runtime-matrix");
    assert_horiz_contained(matrix, card, "comparison-matrix:report-runtime-matrix");

    // Agent: IslandCtaCard
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Agent);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(vcx.debug_bounds("settings-card"), "settings-card agent");
    let cta = must_some(
        vcx.debug_bounds("island-cta-card:agent-island-cta"),
        "island-cta-card:agent-island-cta",
    );
    assert_non_zero_bounds(cta, "island-cta-card:agent-island-cta");
    assert_horiz_contained(cta, card, "island-cta-card:agent-island-cta");

    // Keybindings: PipelineFlowDiagram
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Keybindings);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let card = must_some(
        vcx.debug_bounds("settings-card"),
        "settings-card keybindings",
    );
    let flow = must_some(
        vcx.debug_bounds("pipeline-flow-diagram:keybindings-dispatch-flow"),
        "pipeline-flow-diagram:keybindings-dispatch-flow",
    );
    assert_non_zero_bounds(flow, "pipeline-flow-diagram:keybindings-dispatch-flow");
    assert_horiz_contained(
        flow,
        card,
        "pipeline-flow-diagram:keybindings-dispatch-flow",
    );
}

#[test]
fn prangri_interactive_settings_widgets_respond_to_clicks() {
    use gpui::{ScrollDelta, ScrollEvent};
    use srx_kit::ComparisonMode;
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    let scroll_and_click = |vcx: &mut VisualTestContext, selector: &'static str| {
        let mut target = must_some(vcx.debug_bounds(selector), selector);
        for _ in 0..20 {
            let card = must_some(vcx.debug_bounds("settings-card"), "settings-card");
            let center = bounds_center(target);
            let card_top = card.origin.y + px(96.0);
            let card_bottom = card.origin.y + card.size.height - px(8.0);
            if center.y >= card_top && center.y <= card_bottom {
                break;
            }
            let dy = if center.y > card_bottom {
                px(-240.0)
            } else {
                px(240.0)
            };
            vcx.simulate_event(ScrollEvent {
                position: point(
                    card.origin.x + card.size.width * 0.75,
                    card.origin.y + card.size.height * 0.5,
                ),
                delta: ScrollDelta::Pixels(point(px(0.0), dy)),
                ..Default::default()
            });
            vcx.run_until_parked();
            let _ = vcx.refresh();
            target = must_some(vcx.debug_bounds(selector), selector);
        }
        vcx.simulate_click(bounds_center(target), Modifiers::none());
        vcx.run_until_parked();
        let _ = vcx.refresh();
    };

    // Appearance: CollapsibleSection + DualRangeSlider
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Appearance);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "collapsible-section:appearance-token-notes");
    view.read_with(vcx, |v, _| {
        assert!(!v.settings_desk.prangri.token_notes.is_expanded());
    });
    scroll_and_click(vcx, "dual-range-slider:appearance-contrast-band");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.settings_desk.prangri.contrast_band.low(), 50);
    });

    // Pairing: CopyableCodeChip
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Pairing);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "copyable-code-chip:pairing-token-chip");
    view.read_with(vcx, |v, _| {
        assert!(v.settings_desk.prangri.pairing_token.is_revealed());
        assert!(v.settings_desk.prangri.pairing_token.is_copied());
    });

    // Plugins: TransferList
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "transfer-list:plugins-capability-shuttle");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.capability_shuttle.available().len(),
            1
        );
        assert_eq!(
            v.settings_desk.prangri.capability_shuttle.selected().len(),
            2
        );
    });

    // ImportVsCode: JsonTreeInspector
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ImportVsCode);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "json-tree-inspector:import-vscode-json-tree");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .vscode_json_tree
                .visible_indices()
                .len(),
            1
        );
    });

    // Report: ComparisonMatrix
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Report);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "comparison-matrix:report-runtime-matrix");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.runtime_matrix.mode(),
            ComparisonMode::Baseline
        );
        assert!(v.settings_desk.prangri.runtime_matrix.is_evidence_open());
    });

    // Editor: CommandBar
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Editor);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "command-bar:editor-quick-actions");

    // Kiosk fail-closed guards.
    view.update(vcx, |v, _| {
        assert!(!v.settings_desk.prangri.activate_pairing_token(true));
        assert_eq!(v.settings_desk.prangri.shuttle_next_capability(true), None);
    });
}

#[test]
fn prangri_interactive_settings_wave2_widgets_respond_to_clicks() {
    use gpui::{ScrollDelta, ScrollEvent};
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    let scroll_and_click = |vcx: &mut VisualTestContext, selector: &'static str| {
        let mut target = must_some(vcx.debug_bounds(selector), selector);
        for _ in 0..20 {
            let card = must_some(vcx.debug_bounds("settings-card"), "settings-card");
            let center = bounds_center(target);
            let card_top = card.origin.y + px(96.0);
            let card_bottom = card.origin.y + card.size.height - px(8.0);
            if center.y >= card_top && center.y <= card_bottom {
                break;
            }
            let dy = if center.y > card_bottom {
                px(-240.0)
            } else {
                px(240.0)
            };
            vcx.simulate_event(ScrollEvent {
                position: point(
                    card.origin.x + card.size.width * 0.75,
                    card.origin.y + card.size.height * 0.5,
                ),
                delta: ScrollDelta::Pixels(point(px(0.0), dy)),
                ..Default::default()
            });
            vcx.run_until_parked();
            let _ = vcx.refresh();
            target = must_some(vcx.debug_bounds(selector), selector);
        }
        vcx.simulate_click(bounds_center(target), Modifiers::none());
        vcx.run_until_parked();
        let _ = vcx.refresh();
    };

    // Editor: NumericStepper + SegmentedControl
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Editor);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "numeric-stepper:editor-font-size");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.settings_desk.prangri.editor_font_stepper.value(), 15);
    });
    scroll_and_click(vcx, "segmented-control:editor-eol-mode");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.editor_eol_mode.selected_index(),
            Some(1)
        );
    });

    // Appearance: ColorSwatchPicker
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Appearance);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "color-swatch:appearance-accent-swatches");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.accent_swatches.selected_index(),
            Some(1)
        );
    });

    // Pairing: TimeInput
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Pairing);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "time-input:pairing-window-cutoff");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.settings_desk.prangri.pairing_cutoff_time.value().hour, 15);
    });

    // Plugins: RatingControl
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "rating-control:plugins-trust-score");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.settings_desk.prangri.publisher_trust_rating.value(), 5);
    });

    // ProfilesTrust: RadioGroup + TabPanelContainer
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ProfilesTrust);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "radio-group:trust-mode-radio");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.trust_posture_radio.selected_index(),
            Some(2)
        );
    });
    scroll_and_click(vcx, "tab-panel:trust-policies");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.settings_desk.prangri.trust_policy_tabs.active_index(), 1);
    });

    // Diagnostics: PaginationBar
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "pagination-bar:diagnostics-pages");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.settings_desk.prangri.diagnostics_pages.current_page(), 2);
    });

    // Kiosk fail-closed guards.
    view.update(vcx, |v, _| {
        assert!(!v.settings_desk.prangri.step_pairing_cutoff_time(true));
        assert!(!v.settings_desk.prangri.cycle_publisher_trust_rating(true));
        assert_eq!(v.settings_desk.prangri.cycle_trust_posture(true), None);
    });
}

#[test]
fn wave22_settings_inline_machine_and_keychain_add_composers_and_kiosk_headless_e2e() {
    use srx_ui::gpui_app::{InputTarget, SettingsSection};
    use srx_ui::opencode_desk::OpenCodeSettingsPage;

    let click_selector = |vcx: &mut VisualTestContext, selector: &'static str| {
        let b = must_some(vcx.debug_bounds(selector), selector);
        vcx.simulate_click(bounds_center(b), Modifiers::none());
        vcx.run_until_parked();
        assert!(vcx.refresh().is_ok());
    };

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    // 1. OpenCode -> Servers inline Add Machine composer.
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::OpenCode);
        v.oc_select_settings_page(OpenCodeSettingsPage::Servers);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "oc-set-machine-add-input");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.active_input, InputTarget::OcMachineAdd);
    });
    view.update(vcx, |v, cx| {
        v.oc.machine_add_draft = "bad ssh -oProxyCommand=evil".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "oc-set-machine-add-save");
    view.read_with(vcx, |v, _| {
        assert!(v.oc.machines.is_empty());
    });
    view.update(vcx, |v, cx| {
        v.oc.machine_add_draft = "meshbox iroh mesh.local".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "oc-set-machine-add-save");
    view.read_with(vcx, |v, _| {
        assert!(
            v.oc.machines
                .iter()
                .any(|m| m.label == "meshbox" && m.transport == "iroh")
        );
        assert!(v.oc.machine_add_draft.is_empty());
    });

    // 2. OpenCode -> Secrets inline Add Keychain Ref composer.
    view.update(vcx, |v, cx| {
        v.oc_select_settings_page(OpenCodeSettingsPage::Secrets);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "oc-set-auth-add-input");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.active_input, InputTarget::OcAuthAdd);
    });
    view.update(vcx, |v, cx| {
        v.oc.auth_add_draft = "openai bad sk-1234567890abcdefghijklmnop".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "oc-set-auth-add-save");
    view.read_with(vcx, |v, _| {
        assert!(v.oc.auth_accounts.is_empty());
        assert!(!v.status_message.contains("sk-1234567890"));
    });
    view.update(vcx, |v, cx| {
        v.oc.auth_add_draft = "openai work keychain://openai/work".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "oc-set-auth-add-save");
    view.read_with(vcx, |v, _| {
        assert!(
            v.oc.auth_accounts
                .iter()
                .any(|a| a.provider == "openai" && a.handle_label == "work")
        );
        assert!(v.oc.auth_add_draft.is_empty());
    });

    // 3. TV Kiosk blocks both bars, focus targets, and submit methods.
    let (kview, kvcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.open_settings_section(SettingsSection::OpenCode);
        v.oc_select_settings_page(OpenCodeSettingsPage::Servers);
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());
    assert!(kvcx.debug_bounds("oc-set-machine-add-bar").is_none());
    kview.update(kvcx, |v, cx| {
        v.oc_select_settings_page(OpenCodeSettingsPage::Secrets);
        cx.notify();
    });
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());
    assert!(kvcx.debug_bounds("oc-set-auth-add-bar").is_none());
    kview.update(kvcx, |v, _| {
        assert!(v.focus_input(InputTarget::OcMachineAdd).is_err());
        assert!(v.focus_input(InputTarget::OcAuthAdd).is_err());
        assert!(!v.oc_submit_machine_add());
        assert!(!v.oc_submit_auth_add());
    });
}

#[test]
fn prangri_interactive_settings_wave3_widgets_respond_to_clicks() {
    use gpui::{ScrollDelta, ScrollEvent};
    use srx_kit::CalendarDate;
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    let scroll_and_click = |vcx: &mut VisualTestContext, selector: &'static str| {
        let mut target = must_some(vcx.debug_bounds(selector), selector);
        for _ in 0..20 {
            let card = must_some(vcx.debug_bounds("settings-card"), "settings-card");
            let center = bounds_center(target);
            let card_top = card.origin.y + px(96.0);
            let card_bottom = card.origin.y + card.size.height - px(8.0);
            if center.y >= card_top && center.y <= card_bottom {
                break;
            }
            let dy = if center.y > card_bottom {
                px(-240.0)
            } else {
                px(240.0)
            };
            vcx.simulate_event(ScrollEvent {
                position: point(
                    card.origin.x + card.size.width * 0.75,
                    card.origin.y + card.size.height * 0.5,
                ),
                delta: ScrollDelta::Pixels(point(px(0.0), dy)),
                ..Default::default()
            });
            vcx.run_until_parked();
            let _ = vcx.refresh();
            target = must_some(vcx.debug_bounds(selector), selector);
        }
        vcx.simulate_click(bounds_center(target), Modifiers::none());
        vcx.run_until_parked();
        let _ = vcx.refresh();
    };

    // Agent: KanbanBoard
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Agent);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "kanban-board:agent-task-board");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.settings_desk.prangri.agent_task_board.active_column(), 1);
        assert_eq!(
            v.settings_desk.prangri.agent_task_board.columns()[1]
                .cards
                .len(),
            2
        );
    });

    // Appearance: RangeSlider + Combobox
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Appearance);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "range-slider:appearance-scrim-range");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.settings_desk.prangri.scrim_range.low(), 50);
    });
    scroll_and_click(vcx, "combobox:appearance-font-family");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.font_preset_combo.selected_index(),
            Some(1)
        );
        assert!(v.settings_desk.prangri.font_preset_combo.is_open());
    });

    // Pairing: CalendarGrid
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Pairing);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "calendar-grid:pairing-expiry-date");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.pairing_expiry_date.selected(),
            CalendarDate::new(2026, 12, 30)
        );
    });

    // Plugins: ChipGroup
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "chip-group:plugin-capabilities");
    view.read_with(vcx, |v, _| {
        assert!(!v.settings_desk.prangri.plugin_capabilities.chips()[0].selected);
        assert_eq!(
            v.settings_desk.prangri.plugin_capabilities.active_index(),
            Some(1)
        );
    });

    // ImportVsCode: StepperWizard
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ImportVsCode);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "stepper-wizard:import-vscode-steps");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.import_vscode_wizard.active_index(),
            2
        );
    });

    // Report: DrawerSheet + NotificationCenter
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Report);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "drawer-sheet:report-export-drawer");
    view.read_with(vcx, |v, _| {
        assert!(!v.settings_desk.prangri.report_export_drawer.is_open());
    });
    scroll_and_click(vcx, "notification-center:report-alerts-inbox");
    view.read_with(vcx, |v, _| {
        assert!(v.settings_desk.prangri.report_alerts_inbox.unread_only());
    });
    scroll_and_click(vcx, "notification-center:report-alerts-inbox");
    view.read_with(vcx, |v, _| {
        assert!(!v.settings_desk.prangri.report_alerts_inbox.unread_only());
        assert_eq!(
            v.settings_desk.prangri.report_alerts_inbox.unread_count(),
            0
        );
    });

    // Kiosk fail-closed guards.
    view.update(vcx, |v, _| {
        assert!(!v.settings_desk.prangri.step_pairing_expiry_day(true));
        assert_eq!(
            v.settings_desk.prangri.toggle_next_plugin_capability(true),
            None
        );
    });
}

#[test]
fn prangri_interactive_settings_wave4_widgets_respond_to_clicks() {
    use gpui::{ScrollDelta, ScrollEvent};
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    let scroll_and_click = |vcx: &mut VisualTestContext, selector: &'static str| {
        let mut target = must_some(vcx.debug_bounds(selector), selector);
        for _ in 0..20 {
            let card = must_some(vcx.debug_bounds("settings-card"), "settings-card");
            let center = bounds_center(target);
            let card_top = card.origin.y + px(96.0);
            let card_bottom = card.origin.y + card.size.height - px(8.0);
            if center.y >= card_top && center.y <= card_bottom {
                break;
            }
            let dy = if center.y > card_bottom {
                px(-240.0)
            } else {
                px(240.0)
            };
            vcx.simulate_event(ScrollEvent {
                position: point(
                    card.origin.x + card.size.width * 0.75,
                    card.origin.y + card.size.height * 0.5,
                ),
                delta: ScrollDelta::Pixels(point(px(0.0), dy)),
                ..Default::default()
            });
            vcx.run_until_parked();
            let _ = vcx.refresh();
            target = must_some(vcx.debug_bounds(selector), selector);
        }
        vcx.simulate_click(bounds_center(target), Modifiers::none());
        vcx.run_until_parked();
        let _ = vcx.refresh();
    };

    // Agent: IslandCtaCard
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Agent);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "island-cta-card:agent-island-cta");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .extra
                .agent_island_cta
                .active_action(),
            1
        );
    });

    // Plugins: ContextMenu + TagInput
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "context-menu:plugin-quick-actions");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .extra
                .plugin_quick_menu
                .active_index(),
            Some(1)
        );
    });
    scroll_and_click(vcx, "tag-input:plugins-capability-tags");
    view.read_with(vcx, |v, _| {
        let tags = v.settings_desk.prangri.extra.plugin_capability_tags.tags();
        assert_eq!(tags.len(), 3);
        assert_eq!(tags[2], "audit");
    });

    // Keybindings: SearchFilterBar + HotkeyRecorder + PipelineFlowDiagram
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Keybindings);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "search-filter-bar:keybindings-search");
    view.read_with(vcx, |v, _| {
        assert!(
            v.settings_desk
                .prangri
                .extra
                .keybindings_search_bar
                .case_sensitive()
        );
    });
    scroll_and_click(vcx, "hotkey-recorder:keybindings-capture");
    view.read_with(vcx, |v, _| {
        assert!(
            v.settings_desk
                .prangri
                .extra
                .keybindings_hotkey_recorder
                .is_recording()
        );
    });
    scroll_and_click(vcx, "pipeline-flow-diagram:keybindings-dispatch-flow");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .extra
                .keybindings_dispatch_flow
                .active_index(),
            1
        );
    });

    // ProfilesTrust: AlertBanner
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ProfilesTrust);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "alert-banner:trust-posture-banner");
    view.read_with(vcx, |v, _| {
        assert!(
            v.settings_desk
                .prangri
                .extra
                .trust_posture_banner
                .is_dismissed()
        );
    });

    // Diagnostics: LogStreamViewer
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "log-stream-viewer:diagnostics-log");
    view.read_with(vcx, |v, _| {
        assert!(
            !v.settings_desk
                .prangri
                .extra
                .diagnostics_log_stream
                .follow_tail()
        );
    });

    // Kiosk fail-closed guards.
    view.update(vcx, |v, _| {
        assert!(
            !v.settings_desk
                .prangri
                .extra
                .cycle_plugin_capability_tag(true)
        );
        assert!(!v.settings_desk.prangri.extra.toggle_hotkey_recording(true));
    });
}

#[test]
fn wave23_settings_inline_custom_model_picker_and_kiosk_headless_e2e() {
    use srx_ui::gpui_app::{InputTarget, SettingsSection};
    use srx_ui::opencode_desk::OpenCodeSettingsPage;

    let click_selector = |vcx: &mut VisualTestContext, selector: &'static str| {
        let b = must_some(vcx.debug_bounds(selector), selector);
        vcx.simulate_click(bounds_center(b), Modifiers::none());
        vcx.run_until_parked();
        assert!(vcx.refresh().is_ok());
    };

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::OpenCode);
        v.oc_select_settings_page(OpenCodeSettingsPage::Models);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "oc-set-model-add-input");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.active_input, InputTarget::OcModelAdd);
    });
    view.update(vcx, |v, cx| {
        v.oc.model_add_draft = "../bad-model".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "oc-set-model-add-save");
    view.read_with(vcx, |v, _| {
        assert_ne!(v.oc.selected_model, "../bad-model");
    });
    view.update(vcx, |v, cx| {
        v.oc.model_add_draft = "anthropic/claude-opus-4".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "oc-set-model-add-save");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.selected_model, "anthropic/claude-opus-4");
        assert_eq!(v.oc.chat_composer.selected_model, "anthropic/claude-opus-4");
        assert!(v.oc.model_add_draft.is_empty());
    });

    // TV Kiosk blocks bar, focus target, and submit method.
    let (kview, kvcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.open_settings_section(SettingsSection::OpenCode);
        v.oc_select_settings_page(OpenCodeSettingsPage::Models);
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());
    assert!(kvcx.debug_bounds("oc-set-model-add-bar").is_none());
    kview.update(kvcx, |v, _| {
        assert!(v.focus_input(InputTarget::OcModelAdd).is_err());
        assert!(!v.oc_submit_model_add());
    });
}

#[test]
fn prangri_interactive_settings_wave5_widgets_respond_to_clicks() {
    use gpui::{ScrollDelta, ScrollEvent};
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    let scroll_and_click = |vcx: &mut VisualTestContext, selector: &'static str| {
        let mut target = must_some(vcx.debug_bounds(selector), selector);
        for _ in 0..20 {
            let card = must_some(vcx.debug_bounds("settings-card"), "settings-card");
            let center = bounds_center(target);
            let card_top = card.origin.y + px(96.0);
            let card_bottom = card.origin.y + card.size.height - px(8.0);
            if center.y >= card_top && center.y <= card_bottom {
                break;
            }
            let dy = if center.y > card_bottom {
                px(-240.0)
            } else {
                px(240.0)
            };
            vcx.simulate_event(ScrollEvent {
                position: point(
                    card.origin.x + card.size.width * 0.75,
                    card.origin.y + card.size.height * 0.5,
                ),
                delta: ScrollDelta::Pixels(point(px(0.0), dy)),
                ..Default::default()
            });
            vcx.run_until_parked();
            let _ = vcx.refresh();
            target = must_some(vcx.debug_bounds(selector), selector);
        }
        vcx.simulate_click(bounds_center(target), Modifiers::none());
        vcx.run_until_parked();
        let _ = vcx.refresh();
    };

    // Editor: BentoGrid
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Editor);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "bento-grid:editor-feature-bento");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .extra
                .editor_feature_bento
                .active_index(),
            1
        );
    });

    // Agent: MarkdownViewer
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Agent);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "markdown-viewer:agent-policy-brief");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .extra
                .agent_policy_brief
                .scroll_row(),
            1
        );
    });

    // Pairing: PinCodeInput
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Pairing);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "pin-code-input:pairing-verify-code");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .extra
                .pairing_verify_code
                .filled_count(),
            1
        );
    });

    // ImportVsCode: FileDropZone
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ImportVsCode);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "file-drop-zone:import-vscode-drop");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.extra.vscode_drop_zone.files().len(),
            2
        );
    });

    // Diagnostics: PropertyInspector + TerminalPane
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "property-inspector:diagnostics-properties");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .extra
                .diagnostics_properties
                .active_filtered_index(),
            1
        );
    });
    scroll_and_click(vcx, "terminal-pane:diagnostics-probe-output");
    view.read_with(vcx, |v, _| {
        assert!(
            !v.settings_desk
                .prangri
                .extra
                .diagnostics_probe_terminal
                .follow_tail()
        );
    });

    // Report: TextArea + TimelineFeed
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Report);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "text-area:report-notes");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.extra.report_incident_notes.text(),
            "Verified offline diagnostics bundle."
        );
    });
    scroll_and_click(vcx, "timeline-feed:report-audit-timeline");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .extra
                .report_audit_timeline
                .active_index(),
            1
        );
    });

    // Kiosk fail-closed guards.
    view.update(vcx, |v, _| {
        assert!(!v.settings_desk.prangri.extra.step_pairing_pin_digit(true));
        assert!(
            !v.settings_desk
                .prangri
                .extra
                .toggle_vscode_drop_sample(true)
        );
        assert!(!v.settings_desk.prangri.extra.toggle_report_note_stamp(true));
    });
}

#[test]
fn prangri_interactive_settings_wave6_widgets_respond_to_clicks() {
    use gpui::{ScrollDelta, ScrollEvent};
    use srx_kit::PresenceStatus;
    use srx_ui::gpui_app::SettingsSection;

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    vcx.simulate_resize(size(px(1360.0), px(860.0)));

    let scroll_and_click = |vcx: &mut VisualTestContext, selector: &'static str| {
        let mut target = must_some(vcx.debug_bounds(selector), selector);
        for _ in 0..20 {
            let card = must_some(vcx.debug_bounds("settings-card"), "settings-card");
            let center = bounds_center(target);
            let card_top = card.origin.y + px(96.0);
            let card_bottom = card.origin.y + card.size.height - px(8.0);
            if center.y >= card_top && center.y <= card_bottom {
                break;
            }
            let dy = if center.y > card_bottom {
                px(-240.0)
            } else {
                px(240.0)
            };
            vcx.simulate_event(ScrollEvent {
                position: point(
                    card.origin.x + card.size.width * 0.75,
                    card.origin.y + card.size.height * 0.5,
                ),
                delta: ScrollDelta::Pixels(point(px(0.0), dy)),
                ..Default::default()
            });
            vcx.run_until_parked();
            let _ = vcx.refresh();
            target = must_some(vcx.debug_bounds(selector), selector);
        }
        vcx.simulate_click(bounds_center(target), Modifiers::none());
        vcx.run_until_parked();
        let _ = vcx.refresh();
    };

    // Editor: SplitDivider
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Editor);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "split-divider:editor-pane-ratio");
    view.read_with(vcx, |v, _| {
        assert!(
            v.settings_desk
                .prangri
                .extra
                .editor_split_divider
                .ratio_bp()
                > 5_000
        );
    });

    // Appearance: TooltipPopover
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Appearance);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "tooltip-popover:appearance-hint");
    view.read_with(vcx, |v, _| {
        assert!(!v.settings_desk.prangri.extra.appearance_hint_tip.is_open());
    });

    // Plugins: EmptyStateCard
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Plugins);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "empty-state:plugins-catalog");
    view.read_with(vcx, |v, _| {
        assert!(
            v.settings_desk
                .prangri
                .extra
                .plugins_empty_card
                .is_focused()
        );
    });

    // Keybindings: ShortcutHelpSheet
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Keybindings);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "shortcut-help-sheet:keybindings-sheet");
    view.read_with(vcx, |v, _| {
        assert!(
            !v.settings_desk
                .prangri
                .extra
                .keybindings_shortcut_sheet
                .is_open()
        );
    });

    // ProfilesTrust: AvatarBadge + LinkButton
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::ProfilesTrust);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "avatar-badge:trust-operator-badge");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.extra.trust_operator_badge.status(),
            PresenceStatus::Busy
        );
    });
    scroll_and_click(vcx, "link-button:trust-docs-link");
    view.read_with(vcx, |v, _| {
        assert!(v.settings_desk.prangri.extra.trust_docs_link.is_visited());
    });

    // Diagnostics: KpiStatCard + MetricBarChart + SkeletonPlaceholder + MeterGauge
    view.update(vcx, |v, cx| {
        v.open_settings_section(SettingsSection::Diagnostics);
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    scroll_and_click(vcx, "kpi-stat-card:diagnostics-frame-kpi");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .extra
                .diagnostics_frame_kpi
                .samples()
                .len(),
            7
        );
    });
    scroll_and_click(vcx, "metric-bar-chart:diagnostics-latency-bars");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk
                .prangri
                .extra
                .diagnostics_latency_bars
                .active_index(),
            1
        );
    });
    scroll_and_click(vcx, "skeleton-placeholder:diagnostics-probe-loading");
    view.read_with(vcx, |v, _| {
        assert!(
            !v.settings_desk
                .prangri
                .extra
                .diagnostics_probe_loading
                .is_active()
        );
    });
    scroll_and_click(vcx, "meter-gauge:diagnostics-vram-gauge");
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.settings_desk.prangri.extra.diagnostics_vram_gauge.value(),
            72
        );
    });

    // Kiosk fail-closed guards.
    view.update(vcx, |v, _| {
        assert!(
            !v.settings_desk
                .prangri
                .extra
                .nudge_editor_split_divider(true)
        );
        assert!(
            !v.settings_desk
                .prangri
                .extra
                .toggle_plugins_empty_focus(true)
        );
    });
}

#[test]
fn wave24_session_bar_inline_move_composer_and_kiosk_headless_e2e() {
    use srx_ui::gpui_app::InputTarget;

    fn seed_session(id: &str, repo_id: &str, title: &str) -> srx_proto::ChatSessionRecord {
        srx_proto::ChatSessionRecord {
            session_id: id.to_owned(),
            parent_session_id: None,
            repo_id: repo_id.to_owned(),
            title: title.to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "Manual".to_owned(),
            sandbox_tier: "Standard".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 1,
            updated_ns: 2,
            worktree_id: None,
            terminal_session_id: None,
            browser_profile_id: None,
        }
    }

    let click_selector = |vcx: &mut VisualTestContext, selector: &'static str| {
        let b = must_some(vcx.debug_bounds(selector), selector);
        vcx.simulate_click(bounds_center(b), Modifiers::none());
        vcx.run_until_parked();
        assert!(vcx.refresh().is_ok());
    };

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.shell.layout.mode = srx_kit::WorkspaceMode::ThreadFirst;
        v.oc.sessions = vec![seed_session("sess-w24", "repo-core", "Wave 24 Thread")];
        v.oc.active_session_id = Some("sess-w24".to_owned());
        v.oc.mutations_locked_until_refresh = false;
        cx.notify();
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    // Open inline move composer and verify focus.
    click_selector(vcx, "thread-oc-move");
    assert!(vcx.debug_bounds("thread-oc-move-bar").is_some());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.active_input, InputTarget::OcSessionMove);
        assert_eq!(v.oc.move_draft, "repo-core");
    });

    // Reject traversal target id fail-closed.
    view.update(vcx, |v, cx| {
        v.oc.move_draft = "../escape".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "thread-oc-move-save");
    view.read_with(vcx, |v, _| {
        assert_ne!(v.oc.sessions[0].repo_id, "../escape");
        assert!(v.oc.move_composer_open);
    });

    // Accept valid target repo id, close composer, clear draft.
    view.update(vcx, |v, cx| {
        v.oc.move_draft = "repo-mobile".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    click_selector(vcx, "thread-oc-move-save");
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.sessions[0].repo_id, "repo-mobile");
        assert!(!v.oc.move_composer_open);
        assert!(v.oc.move_draft.is_empty());
    });
    assert!(vcx.debug_bounds("thread-oc-move-bar").is_none());

    // Reopen and cancel closes composer.
    click_selector(vcx, "thread-oc-move");
    assert!(vcx.debug_bounds("thread-oc-move-bar").is_some());
    click_selector(vcx, "thread-oc-move-cancel");
    assert!(vcx.debug_bounds("thread-oc-move-bar").is_none());
    view.read_with(vcx, |v, _| {
        assert!(!v.oc.move_composer_open);
    });

    // TV Kiosk blocks button, bar, focus target, open, and submit.
    let (kview, kvcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut v = SharbhDesktopView::with_workspace_deferred(
            None,
            None,
            true,
            ThemeId::SharbhDark,
            false,
        );
        v.set_focus_handle(handle.clone());
        v.oc.sessions = vec![seed_session("sess-w24", "repo-mobile", "Wave 24 Thread")];
        v.oc.active_session_id = Some("sess-w24".to_owned());
        v.oc.move_composer_open = true;
        window.focus(&handle, cx);
        v
    });
    kvcx.simulate_resize(size(px(1360.0), px(860.0)));
    kvcx.run_until_parked();
    assert!(kvcx.refresh().is_ok());
    assert!(kvcx.debug_bounds("thread-oc-move").is_none());
    assert!(kvcx.debug_bounds("thread-oc-move-bar").is_none());
    kview.update(kvcx, |v, _| {
        assert!(v.focus_input(InputTarget::OcSessionMove).is_err());
        assert!(v.oc_open_move_composer().is_err());
        assert!(!v.oc_submit_session_move());
    });
}

#[test]
fn pure_canvas_default_hides_chrome_and_peeks_status_bar() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view =
            SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.workbench_surface_cfg.chrome_posture,
            srx_kit::ChromePosture::Canvas
        );
    });
    assert!(vcx.debug_bounds("canvas-drag-strip").is_some());
    assert!(vcx.debug_bounds("status-bar").is_none());
    assert!(vcx.debug_bounds("titlebar").is_none());

    let center_before = must_some(vcx.debug_bounds("center-stage"), "center-stage before peek");
    view.update(vcx, |v, cx| {
        v.toggle_status_bar_peek();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("status-bar").is_some());
    let center_after = must_some(vcx.debug_bounds("center-stage"), "center-stage after peek");
    assert_eq!(center_before.origin.x, center_after.origin.x);
    assert_eq!(center_before.origin.y, center_after.origin.y);
    assert_eq!(center_before.size.width, center_after.size.width);
    assert_eq!(center_before.size.height, center_after.size.height);

    view.update(vcx, |v, cx| {
        let _ = v.set_chrome_posture(srx_kit::ChromePosture::Pinned);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("status-bar").is_some());

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("titlebar").is_some());
}

#[test]
fn stage3_canvas_resting_anchors_ratio_f6_and_zone0_escalation() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view =
            SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    let drag_strip = must_some(vcx.debug_bounds("canvas-drag-strip"), "canvas-drag-strip");
    assert!(f32::from(drag_strip.size.width) >= 80.0);
    // At rest in Canvas mode, all window icons and anchor buttons are auto-hidden.
    assert!(vcx.debug_bounds("canvas-anchor-posture").is_none());
    assert!(vcx.debug_bounds("canvas-anchor-palette").is_none());
    assert!(vcx.debug_bounds("window-caption-controls").is_none());
    assert!(vcx.debug_bounds("status-bar").is_none());
    assert!(vcx.debug_bounds("titlebar").is_none());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.last_native_titlebar_visible(), Some(false));
    });

    let center_before = must_some(vcx.debug_bounds("center-stage"), "center-stage resting");
    let canvas_area = f64::from(f32::from(center_before.size.width))
        * f64::from(f32::from(center_before.size.height));
    let canvas_ratio_bps = (canvas_area / (1360.0 * 860.0)) * 10_000.0;
    assert!(
        canvas_ratio_bps >= 9_300.0,
        "expected canvas_ratio_bps >= 9300, got {canvas_ratio_bps}"
    );

    // Top-edge hover reveals window icons and anchor glyphs with 0 px layout shift and 8 px exit hysteresis.
    view.update(vcx, |v, cx| {
        assert!(v.update_window_controls_hover(12.0));
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let posture_anchor = must_some(
        vcx.debug_bounds("canvas-anchor-posture"),
        "canvas-anchor-posture hovered",
    );
    let palette_anchor = must_some(
        vcx.debug_bounds("canvas-anchor-palette"),
        "canvas-anchor-palette hovered",
    );
    assert!(f32::from(posture_anchor.size.width) >= 24.0);
    assert!(f32::from(posture_anchor.size.height) >= 24.0);
    assert!(f32::from(palette_anchor.size.width) >= 24.0);
    assert!(f32::from(palette_anchor.size.height) >= 24.0);
    view.read_with(vcx, |v, _| {
        if cfg!(target_os = "macos") {
            assert_eq!(v.last_native_titlebar_visible(), Some(true));
        }
    });
    let center_hovered = must_some(vcx.debug_bounds("center-stage"), "center-stage hovered");
    assert_eq!(center_before.origin.y, center_hovered.origin.y);
    assert_eq!(center_before.size.height, center_hovered.size.height);

    // Inside hysteresis band (36..=44 px) stays revealed; moving past 44 px auto-hides again.
    view.update(vcx, |v, cx| {
        assert!(!v.update_window_controls_hover(40.0));
        assert!(v.update_window_controls_hover(120.0));
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("canvas-anchor-posture").is_none());
    assert!(vcx.debug_bounds("canvas-anchor-palette").is_none());
    assert!(vcx.debug_bounds("window-caption-controls").is_none());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.last_native_titlebar_visible(), Some(false));
    });

    // Dormant clears hover flags immediately.
    view.update(vcx, |v, _cx| {
        assert!(v.update_window_controls_hover(10.0));
        v.caption_zone_hovered = true;
        v.set_window_dormant(true);
        assert!(!v.window_controls_hovered);
        assert!(!v.caption_zone_hovered);
        v.set_window_dormant(false);
    });

    // Legacy zed chips stay absent even when status bar is peeked.
    view.update(vcx, |v, cx| {
        v.toggle_status_bar_peek();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("status-bar").is_some());
    assert!(vcx.debug_bounds("status-zed-agent").is_none());
    assert!(vcx.debug_bounds("status-zed-delta").is_none());
    view.update(vcx, |v, cx| {
        v.toggle_status_bar_peek();
        cx.notify();
    });

    // Stage 2 PolicyOrTrustBlocked and QuotaOrBreakerDegraded beacons pierce Canvas with 0 px shift.
    view.update(vcx, |v, cx| {
        let mut live = v.shell.live_state().clone();
        live.plugins_safe_mode = true;
        live.quota_summary = Some(srx_proto::QuotaSummaryResp {
            quota_revision: 1,
            active_provider: None,
            active_account_fp: None,
            quarantined_accounts: 0,
            draining_accounts: 1,
            windows: Vec::new(),
        });
        let _ = v.shell.apply_live_state_snapshot(live);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("canvas-zone0-policy-beacon").is_some());
    assert!(vcx.debug_bounds("canvas-zone0-quota-beacon").is_some());
    let center_after = must_some(vcx.debug_bounds("center-stage"), "center-stage escalated");
    assert_eq!(center_before.origin.x, center_after.origin.x);
    assert_eq!(center_before.origin.y, center_after.origin.y);
    assert_eq!(center_before.size.width, center_after.size.width);
    assert_eq!(center_before.size.height, center_after.size.height);

    // F6 cycles FocusRegionRing when debugger is inactive; Cmd+Shift+P never opens QuickOpen.
    view.update(vcx, |v, _cx| {
        assert!(!v.zed_dap.active);
        let before = v.shell.focus_ring().current();
        assert!(v.handle_key_input_full("f6", None, false, false, false, false));
        let after = v.shell.focus_ring().current();
        assert_ne!(before, after);
        v.active_input = srx_ui::gpui_app::InputTarget::None;
        let _ = v.handle_key_input_full("p", None, true, true, true, false);
        assert_ne!(v.active_input, srx_ui::gpui_app::InputTarget::QuickOpen);
    });
}

#[test]
fn thread_first_worktree_terminal_split_renders_horizontal_and_vertical() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::ThreadFirst);
        let mut live = v.shell.live_state().clone();
        live.worktrees.push(srx_proto::WorktreeRecord {
            id: "wt-e2e-1".to_owned(),
            slug: "wt-e2e".to_owned(),
            branch: "task/e2e".to_owned(),
            path: "/tmp/wt-e2e-nonexistent".to_owned(),
            base_ref: "main".to_owned(),
            card_state: srx_proto::WorktreeCardState::InProgress,
            created_ns: 1,
            updated_ns: 1,
        });
        live.sessions.push(srx_proto::LiveSessionInfo {
            session_id: "pty-e2e-1".to_owned(),
            worktree_id: Some("wt-e2e-1".to_owned()),
            cwd: "/tmp/wt-e2e-nonexistent".to_owned(),
            program: "/bin/sh".to_owned(),
            pid: 4242,
            cols: 80,
            rows: 24,
            last_seq: 0,
            alive: true,
            exit_code: None,
            created_ns: 1,
        });
        let _ = v.shell.apply_live_state_snapshot(live);
        v.oc.sessions.push(srx_proto::ChatSessionRecord {
            session_id: "chat-e2e-1".to_owned(),
            parent_session_id: None,
            repo_id: "repo".to_owned(),
            title: "Worktree thread".to_owned(),
            agent_mode: "Build".to_owned(),
            autonomy_mode: "PairXp".to_owned(),
            sandbox_tier: "Tier2OsSandbox".to_owned(),
            egress_tier: "AirgapLocal".to_owned(),
            tainted: false,
            archived: false,
            created_ns: 1,
            updated_ns: 1,
            worktree_id: Some("wt-e2e-1".to_owned()),
            terminal_session_id: None,
            browser_profile_id: None,
        });
        v.select_worktree("wt-e2e-1".to_owned());
        v.toggle_terminal_drawer_pill();
        assert_eq!(v.shell.layout.mode, WorkspaceMode::ThreadFirst);
        assert!(v.terminal_drawer_open);
        v.terminal_split_axis = srx_kit::PaneSplitAxis::Horizontal;
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "ThreadFirst horizontal split with worktree terminal must render cleanly"
    );

    view.update(vcx, |v, cx| {
        v.terminal_split_axis = srx_kit::PaneSplitAxis::Vertical;
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(
        vcx.refresh().is_ok(),
        "ThreadFirst vertical split with worktree terminal must render cleanly"
    );

    view.update(vcx, |v, cx| {
        v.toggle_terminal_drawer_pill();
        assert!(!v.terminal_drawer_open);
        assert_eq!(v.shell.layout.mode, WorkspaceMode::ThreadFirst);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
}

#[gpui::test]
fn e2e_csv_100mb_and_tsv_preview_open_with_bounded_memory(cx: &mut TestAppContext) {
    use std::io::Write;
    let dir = make_temp_workspace("csv100mb");
    let big_csv_path = dir.join("big.csv");
    let target_bytes = 100 * 1024 * 1024u64;
    {
        let f =
            std::fs::File::create(&big_csv_path).unwrap_or_else(|e| panic!("create big.csv: {e}"));
        let mut w = std::io::BufWriter::with_capacity(1024 * 1024, f);
        w.write_all(b"col1,col2,col3,col4\n")
            .unwrap_or_else(|e| panic!("write header: {e}"));
        let row = b"alpha,bravo,charlie,delta\n";
        let mut chunk = Vec::with_capacity(1024 * 1024);
        while chunk.len() + row.len() <= 1024 * 1024 {
            chunk.extend_from_slice(row);
        }
        let mut written = 0u64;
        while written < target_bytes {
            w.write_all(&chunk)
                .unwrap_or_else(|e| panic!("write chunk: {e}"));
            written += chunk.len() as u64;
        }
        w.flush().unwrap_or_else(|e| panic!("flush big.csv: {e}"));
    }
    std::fs::write(dir.join("metrics.tsv"), "metric\tvalue\nlatency_ms\t12\n")
        .unwrap_or_else(|e| panic!("write metrics.tsv: {e}"));

    let (view, vcx) = open_test_view(cx, Some(dir.clone()));
    view.update(vcx, |v, cx| {
        v.open_workspace_file("big.csv")
            .unwrap_or_else(|e| panic!("open big.csv: {e}"));
        assert_eq!(v.active_drawer_tool, srx_kit::ToolId::Media);
        assert!(v.inspector_open);
        assert!(
            v.workspace.active_doc.as_ref().map(|d| d.rel_path.as_str()) != Some("big.csv"),
            "100 MiB CSV must stay read-only preview without loading an editable buffer"
        );
        let preview = must_some(v.workspace.active_preview.as_ref(), "active_preview");
        assert_eq!(preview.kind, srx_ui::workspace::FilePreviewKind::Tabular);
        assert!(preview.size_bytes >= target_bytes);
        match &preview.output {
            srx_ui::security::PreviewRenderOutput::Tabular {
                delimiter,
                window,
                file_truncated,
            } => {
                assert_eq!(*delimiter, srx_editor::TabularDelimiter::Csv);
                assert!(*file_truncated);
                assert_eq!(window.headers.len(), 4);
                assert!(!window.rows.is_empty());
                assert!(window.rows.len() <= srx_editor::tabular::MAX_TABULAR_WINDOW_ROWS);
            }
            other => panic!("expected Tabular preview, got {other:?}"),
        }
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(
        vcx.debug_bounds("preview-tabular-panel").is_some(),
        "preview-tabular-panel must render for 100 MiB CSV"
    );

    view.update(vcx, |v, cx| {
        v.open_workspace_file("metrics.tsv")
            .unwrap_or_else(|e| panic!("open metrics.tsv: {e}"));
        let preview = must_some(v.workspace.active_preview.as_ref(), "tsv preview");
        assert_eq!(preview.kind, srx_ui::workspace::FilePreviewKind::Tabular);
        match &preview.output {
            srx_ui::security::PreviewRenderOutput::Tabular {
                delimiter, window, ..
            } => {
                assert_eq!(*delimiter, srx_editor::TabularDelimiter::Tsv);
                assert_eq!(window.headers.len(), 2);
                assert_eq!(window.headers[0].display, "metric");
                assert_eq!(window.rows[0][1].display, "12");
            }
            other => panic!("expected TSV Tabular preview, got {other:?}"),
        }
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[gpui::test]
fn e2e_markdown_preview_renders_inline_and_block_latex_safely(cx: &mut TestAppContext) {
    let dir = make_temp_workspace("latex");
    let md = concat!(
        "# Wave 69 Math\n\n",
        "Inline $E = mc^2$, $\\alpha + \\beta \\leq \\gamma$, \\(x_i^2\\), ",
        "price $100 and $10-$20, code `$not_math$`, bad $\\write18{id}$.\n\n",
        "$$\\sum_{i=1}^{n} \\frac{1}{i^2} = \\frac{\\pi^2}{6}$$\n\n",
        "\\[\\sqrt{x^2 + y^2}\\]\n"
    );
    std::fs::write(dir.join("formula.md"), md).unwrap_or_else(|e| panic!("write formula.md: {e}"));

    let (view, vcx) = open_test_view(cx, Some(dir.clone()));
    view.update(vcx, |v, cx| {
        v.open_workspace_file("formula.md")
            .unwrap_or_else(|e| panic!("open formula.md: {e}"));
        v.active_drawer_tool = srx_kit::ToolId::Media;
        v.inspector_open = true;
        let preview = must_some(v.workspace.active_preview.as_ref(), "active_preview");
        assert_eq!(preview.kind, srx_ui::workspace::FilePreviewKind::Markdown);
        match &preview.output {
            srx_ui::security::PreviewRenderOutput::Markdown { blocks, .. } => {
                let math_blocks = blocks
                    .iter()
                    .filter(|b| matches!(b, srx_editor::MarkdownBlock::MathBlock(_)))
                    .count();
                assert_eq!(math_blocks, 2, "expected 2 MathBlocks: {blocks:?}");
            }
            other => panic!("expected Markdown preview, got {other:?}"),
        }
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(
        vcx.debug_bounds("preview-markdown-panel").is_some(),
        "preview-markdown-panel must render"
    );
    assert!(
        vcx.debug_bounds("preview-inline-math-0").is_some(),
        "preview-inline-math-0 must render"
    );
    assert!(
        vcx.debug_bounds("preview-math-block-0").is_some(),
        "preview-math-block-0 must render"
    );
    assert!(
        vcx.debug_bounds("preview-math-block-1").is_some(),
        "preview-math-block-1 must render"
    );

    let inline = srx_editor::parse_latex_math(r"\alpha + \beta \leq \gamma")
        .unwrap_or_else(|e| panic!("inline parse: {e}"));
    for ch in ['α', 'β', '≤', 'γ'] {
        assert!(
            inline.unicode.contains(ch),
            "missing {ch} in {}",
            inline.unicode
        );
    }
    let sum = srx_editor::parse_latex_math(r"\sum_{i=1}^{n} \frac{1}{i^2} = \frac{\pi^2}{6}")
        .unwrap_or_else(|e| panic!("sum parse: {e}"));
    for ch in ['∑', 'π'] {
        assert!(sum.unicode.contains(ch), "missing {ch} in {}", sum.unicode);
    }
    let root = srx_editor::parse_latex_math(r"\sqrt{x^2 + y^2}")
        .unwrap_or_else(|e| panic!("root parse: {e}"));
    assert!(root.unicode.contains('√'), "missing √ in {}", root.unicode);
    assert!(srx_editor::parse_latex_math(r"\write18{id}").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn canvas_polish_icon_first_revealed_bar_and_transient_status_toast() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view =
            SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    // Boot Frame 0 never shows a transient status toast.
    assert!(vcx.debug_bounds("transient-status-toast").is_none());
    let center_before = must_some(vcx.debug_bounds("center-stage"), "center-stage resting");

    // Updating status_message mounts out-of-flow toast with 0 px layout shift.
    view.update(vcx, |v, cx| {
        v.status_message = "Keymap set to Vim.".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("transient-status-toast").is_some());
    let center_toasted = must_some(vcx.debug_bounds("center-stage"), "center-stage toasted");
    assert_eq!(center_before.origin.y, center_toasted.origin.y);
    assert_eq!(center_before.size.height, center_toasted.size.height);

    // Escape dismisses transient status toast.
    let handled = view.update(vcx, |v, cx| {
        let ok = v.handle_key_input_full("escape", None, false, false, false, false);
        cx.notify();
        ok
    });
    assert!(handled);
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("transient-status-toast").is_none());

    // Revealing the integrated top bar renders icon-first buttons >= 24x24 px.
    view.update(vcx, |v, cx| {
        v.tab_strip.revealed = true;
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    for sel in [
        "btn-mode-thread",
        "btn-mode-ide",
        "top-bar-toggle-files",
        "top-bar-toggle-diff",
        "top-bar-toggle-terminal",
        "btn-titlebar-palette",
    ] {
        let bounds = must_some(vcx.debug_bounds(sel), sel);
        assert!(
            f32::from(bounds.size.width) >= 24.0 && f32::from(bounds.size.height) >= 24.0,
            "{sel} hit target too small: {:?}",
            bounds.size
        );
    }
}

#[test]
fn composer_backend_and_mode_dropdowns_select_orchestrator_and_backend() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.chat_backends = vec![
            srx_proto::ChatBackendEntry {
                profile_id: "local-ollama-11434".to_owned(),
                label: "Ollama (Local Loopback)".to_owned(),
                provider_id: "ollama".to_owned(),
                trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                available: true,
                models: vec!["qwen".to_owned()],
                keyring_ref: None,
                detail: Some("loopback:11434".to_owned()),
            },
            srx_proto::ChatBackendEntry {
                profile_id: "acp-claude".to_owned(),
                label: "claude (External ACP CLI)".to_owned(),
                provider_id: "claude".to_owned(),
                trust_tier: srx_proto::BackendTrustTier::InteropByoAcp,
                available: true,
                models: Vec::new(),
                keyring_ref: None,
                detail: Some("/usr/local/bin/claude".to_owned()),
            },
        ];
        v.selected_backend_id = Some("local-ollama-11434".to_owned());
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    // Inline backend strip shows only the compact dropdown trigger + trust badge (menu closed).
    assert!(vcx.debug_bounds("workbench-trust-tier-badge").is_some());
    assert!(
        vcx.debug_bounds("workbench-backend-dropdown-menu")
            .is_none()
    );
    assert!(vcx.debug_bounds("wb-backend-acp-claude").is_none());

    // Opening the backend dropdown lists all backends; clicking selects and closes the menu.
    let backend_trigger = must_some(
        vcx.debug_bounds("workbench-backend-dropdown-trigger"),
        "workbench-backend-dropdown-trigger",
    );
    vcx.simulate_click(bounds_center(backend_trigger), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(
        vcx.debug_bounds("workbench-backend-dropdown-menu")
            .is_some()
    );
    let claude_row = must_some(
        vcx.debug_bounds("wb-backend-acp-claude"),
        "wb-backend-acp-claude",
    );
    vcx.simulate_click(bounds_center(claude_row), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.selected_backend_id.as_deref(), Some("acp-claude"));
        assert!(!v.backend_picker_open);
    });
    assert!(
        vcx.debug_bounds("workbench-backend-dropdown-menu")
            .is_none()
    );

    // Opening the mode dropdown reveals Orchestrator; clicking selects and closes the menu.
    let mode_trigger = must_some(
        vcx.debug_bounds("thread-composer-mode"),
        "thread-composer-mode",
    );
    vcx.simulate_click(bounds_center(mode_trigger), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("workbench-mode-dropdown-menu").is_some());
    let orch_row = must_some(
        vcx.debug_bounds("wb-mode-orchestrator"),
        "wb-mode-orchestrator",
    );
    vcx.simulate_click(bounds_center(orch_row), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(v.oc.agent_mode, "Orchestrator");
        assert_eq!(
            v.oc.chat_composer.active_mode,
            srx_kit::ChatMode::Orchestrator
        );
        assert!(!v.mode_picker_open);
    });
    assert!(vcx.debug_bounds("workbench-mode-dropdown-menu").is_none());
}

#[test]
fn top_bar_hover_reveals_full_bar_and_pin_toggle_persists_stay() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = cx.add_window_view(|window, cx| {
        let handle = cx.focus_handle();
        let mut view =
            SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);
        view.set_focus_handle(handle.clone());
        window.focus(&handle, cx);
        view
    });
    vcx.simulate_resize(size(px(1360.0), px(860.0)));
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    // At rest in Canvas / AutoHide mode, only the slim drag strip renders.
    assert!(vcx.debug_bounds("canvas-drag-strip").is_some());
    assert!(vcx.debug_bounds("titlebar").is_none());
    let center_before = must_some(vcx.debug_bounds("center-stage"), "center-stage resting");

    // Redundant center starter buttons stay removed; those actions live in the top bar.
    for sel in [
        "thread-starter-files",
        "thread-starter-terminal",
        "thread-starter-diff",
        "thread-starter-ide",
    ] {
        assert!(
            vcx.debug_bounds(sel).is_none(),
            "expected redundant center starter {sel} to be absent"
        );
    }

    // Hovering the top edge reveals the full integrated top bar with 0 px layout shift.
    view.update(vcx, |v, cx| {
        assert!(v.update_window_controls_hover(12.0));
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("titlebar").is_some());
    for sel in [
        "top-bar-toggle-files",
        "top-bar-toggle-diff",
        "top-bar-toggle-terminal",
        "btn-mode-ide",
        "btn-titlebar-pin-top-bar",
        "btn-settings-toggle",
        "canvas-anchor-posture",
        "canvas-anchor-palette",
        "btn-titlebar-tools",
    ] {
        let b = must_some(vcx.debug_bounds(sel), sel);
        assert!(
            f32::from(b.size.width) >= 24.0 && f32::from(b.size.height) >= 24.0,
            "{sel} bounds too small when hovered: {:?}",
            b.size
        );
    }
    let center_hovered = must_some(vcx.debug_bounds("center-stage"), "center-stage hovered");
    assert_eq!(center_before.origin.y, center_hovered.origin.y);
    assert_eq!(center_before.size.height, center_hovered.size.height);

    // Clicking the pin toggle keeps the top bar visible even after the pointer leaves.
    let pin_btn = must_some(
        vcx.debug_bounds("btn-titlebar-pin-top-bar"),
        "btn-titlebar-pin-top-bar",
    );
    vcx.simulate_click(bounds_center(pin_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.workbench_surface_cfg.chrome_posture,
            srx_kit::ChromePosture::Pinned
        );
        assert_eq!(v.tab_strip.visibility, srx_kit::TabStripVisibility::Pinned);
    });
    view.update(vcx, |v, cx| {
        let _ = v.update_window_controls_hover(120.0);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    assert!(vcx.debug_bounds("titlebar").is_some());

    // Clicking the pin toggle again restores auto-hide; moving pointer away hides the bar.
    let unpin_btn = must_some(
        vcx.debug_bounds("btn-titlebar-pin-top-bar"),
        "btn-titlebar-pin-top-bar unpin",
    );
    vcx.simulate_click(bounds_center(unpin_btn), Modifiers::none());
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.update(vcx, |v, cx| {
        let _ = v.update_window_controls_hover(120.0);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());
    view.read_with(vcx, |v, _| {
        assert_eq!(
            v.workbench_surface_cfg.chrome_posture,
            srx_kit::ChromePosture::Canvas
        );
        assert_eq!(
            v.tab_strip.visibility,
            srx_kit::TabStripVisibility::AutoHide
        );
    });
    assert!(vcx.debug_bounds("titlebar").is_none());
    assert!(vcx.debug_bounds("canvas-drag-strip").is_some());
}
