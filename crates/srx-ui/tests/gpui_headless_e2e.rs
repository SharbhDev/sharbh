#![cfg(feature = "gpui-headless")]
#![forbid(unsafe_code)]

//! Red-First headless GPUI `VisualTestContext` integration tests (`design/testing.md`).

use gpui::{
    Background, Bounds, EntityInputHandler, Hsla, Modifiers, Pixels, Point, TestAppContext,
    VisualTestContext, point, px, size,
};
use proptest::prelude::*;
use srx_icons::community::{CommunityThemeId, ThemeRef};
use srx_icons::theme::ThemeId;
use srx_kit::WorkspaceMode;
use srx_kit::density::UiDensity;
use srx_ui::gpui::input::{
    TextInputImeState, byte_to_utf16_offset, utf16_len, utf16_to_byte_offset,
};
use srx_ui::gpui_app::{
    InputTarget, InspectorTab, MainStageOverlay, SharbhDesktopView, rgba8_to_gpui,
};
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
        let window = Bounds::new(point(px(0.0), px(0.0)), size(px(w), px(h)));
        let root = must_some(
            vcx.debug_bounds("sharbh-desktop-root"),
            "sharbh-desktop-root",
        );
        assert_bounds_stable(
            root,
            window,
            px(1.0),
            &format!("sharbh-desktop-root at {w}x{h}"),
        );
        let titlebar = must_some(vcx.debug_bounds("titlebar-root"), "titlebar-root");
        let statusbar = must_some(vcx.debug_bounds("statusbar-root"), "statusbar-root");
        assert_non_zero_bounds(titlebar, "titlebar-root");
        assert_non_zero_bounds(statusbar, "statusbar-root");
        assert!(
            titlebar.origin.y.abs() <= px(1.0) && (titlebar.size.width - px(w)).abs() <= px(1.0),
            "titlebar-root must span the top edge at {w}x{h}: {titlebar:?}"
        );
        assert!(
            (statusbar.origin.y + statusbar.size.height - px(h)).abs() <= px(1.0)
                && (statusbar.size.width - px(w)).abs() <= px(1.0),
            "statusbar-root must span the bottom edge at {w}x{h}: {statusbar:?}"
        );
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

// Issue #1289 CiTier 1 `LayoutAudit` geometry matrix (`ADR-0026`, `ADR-0028`).

/// All window sizes that the layout audit covers.
const AUDIT_VIEWPORTS: [(f32, f32); 4] = [
    (320.0, 240.0),
    (880.0, 560.0),
    (1024.0, 600.0),
    (1360.0, 860.0),
];

/// Window sizes at or above the native `window_min_size` of 880x560.
const AUDIT_MIN_SIZE_VIEWPORTS: [(f32, f32); 3] =
    [(880.0, 560.0), (1024.0, 600.0), (1360.0, 860.0)];

/// Window size below the native `window_min_size`. Only headless windows reach this size.
const AUDIT_FLOOR_VIEWPORTS: [(f32, f32); 1] = [(320.0, 240.0)];

/// Density presets that the layout audit covers.
const AUDIT_DENSITIES: [UiDensity; 3] = [
    UiDensity::Normal,
    UiDensity::Compact,
    UiDensity::Comfortable,
];

/// Workspace modes that the layout audit covers.
const AUDIT_MODES: [WorkspaceMode; 2] = [WorkspaceMode::ThreadFirst, WorkspaceMode::IdeFull];

/// Major workbench regions.
///
/// `titlebar-root`, the middle row, and `statusbar-root` are children of the root column.
/// `workbench-rail`, `workbench-center`, and `workbench-inspector` are children of the middle row.
/// No two of these regions can overlap.
const AUDIT_REGIONS: [&str; 5] = [
    "titlebar-root",
    "workbench-rail",
    "workbench-center",
    "workbench-inspector",
    "statusbar-root",
];

/// Titlebar controls that render in each workspace mode.
const AUDIT_TITLEBAR_CONTROLS: [&str; 10] = [
    "btn-titlebar-palette",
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

/// Titlebar controls that render only in `IdeFull`.
const AUDIT_IDE_TITLEBAR_CONTROLS: [&str; 3] =
    ["btn-tool-terminal", "btn-tool-review", "btn-tool-files"];

/// Status bar controls that render in each state.
const AUDIT_STATUS_CONTROLS: [&str; 3] = [
    "status-trust-badge",
    "status-problems-count",
    "status-morph-chip",
];

/// Status bar controls that render only with quota data.
///
/// `seed_audit_quota` supplies that data. `LayoutAudit::capture` expects these controls
/// when the live state holds a quota summary.
const AUDIT_QUOTA_STATUS_CONTROLS: [&str; 2] = ["status-alert-slot", "status-quota-pill"];

/// Settings nav selectors for all 10 sections (`render_settings`).
const AUDIT_SETTINGS_NAV: [&str; 10] = [
    "set-sec-Appearance",
    "set-sec-Editor",
    "set-sec-Agent",
    "set-sec-Plugins",
    "set-sec-Keybindings",
    "set-sec-Profiles & Trust",
    "set-sec-Import VS Code",
    "set-sec-Pairing",
    "set-sec-Diagnostics",
    "set-sec-Report",
];

/// Modal cards that the audit opens one at a time.
const AUDIT_MODAL_CARDS: [&str; 2] = ["palette-card", "settings-card"];

/// Minimum center stage width when the window is at least `AUDIT_MIN_CENTER_WINDOW_PX` wide.
const AUDIT_MIN_CENTER_PX: f32 = 320.0;

/// Center stage width on main at 880x560 with the default rail (248 px) and inspector (328 px).
///
/// This value is a floor that stops further regressions. When #1282 lands, raise it to
/// `AUDIT_MIN_CENTER_PX` and remove the ignored `layout_audit_center_keeps_min_width_across_matrix`.
const AUDIT_CENTER_FLOOR_PX: f32 = 296.0;

/// Window width at which the center stage width floor starts to apply (`window_min_size`).
const AUDIT_MIN_CENTER_WINDOW_PX: f32 = 880.0;

/// Tolerance in logical pixels for geometry comparisons.
const AUDIT_EPS_PX: f32 = 1.0;

/// One cell of the viewport, density, and mode matrix.
#[derive(Clone, Copy, Debug)]
struct AuditCase {
    width: f32,
    height: f32,
    density: UiDensity,
    mode: WorkspaceMode,
}

impl AuditCase {
    fn window(self) -> Bounds<Pixels> {
        Bounds::new(
            point(px(0.0), px(0.0)),
            size(px(self.width), px(self.height)),
        )
    }

    fn label(self) -> String {
        format!(
            "{}x{} {:?} {:?}",
            self.width, self.height, self.density, self.mode
        )
    }
}

/// Returns all cells of the matrix for `viewports` in mode, density, viewport order.
fn audit_cases(viewports: &[(f32, f32)]) -> Vec<AuditCase> {
    let mut cases = Vec::new();
    for mode in AUDIT_MODES {
        for density in AUDIT_DENSITIES {
            for &(width, height) in viewports {
                cases.push(AuditCase {
                    width,
                    height,
                    density,
                    mode,
                });
            }
        }
    }
    cases
}

/// Returns `(left, top, right, bottom)` in logical pixels.
fn audit_edges(b: Bounds<Pixels>) -> (f32, f32, f32, f32) {
    let left = f32::from(b.origin.x);
    let top = f32::from(b.origin.y);
    (
        left,
        top,
        left + f32::from(b.size.width),
        top + f32::from(b.size.height),
    )
}

/// Returns a violation line when `inner` leaves `outer` by more than `AUDIT_EPS_PX`.
fn audit_containment(id: &str, inner: Bounds<Pixels>, outer: Bounds<Pixels>) -> Option<String> {
    let (l, t, r, b) = audit_edges(inner);
    let (ol, ot, or, ob) = audit_edges(outer);
    (l + AUDIT_EPS_PX < ol
        || t + AUDIT_EPS_PX < ot
        || r > or + AUDIT_EPS_PX
        || b > ob + AUDIT_EPS_PX)
        .then(|| {
            format!(
                "{id} leaves its container: left={l} top={t} right={r} bottom={b} \
                 container=({ol}, {ot})..({or}, {ob})"
            )
        })
}

/// Returns the overlap of `a` and `b`, or `None` when the overlap has no area.
fn audit_intersection(a: Bounds<Pixels>, b: Bounds<Pixels>) -> Option<Bounds<Pixels>> {
    let (al, at, ar, ab) = audit_edges(a);
    let (bl, bt, br, bb) = audit_edges(b);
    let (l, t, r, bottom) = (al.max(bl), at.max(bt), ar.min(br), ab.min(bb));
    (r - l > 2.0 && bottom - t > 2.0)
        .then(|| Bounds::new(point(px(l), px(t)), size(px(r - l), px(bottom - t))))
}

/// Returns a point inside `window` and outside `card`, or `None` when the card covers the window.
fn audit_scrim_point(card: Bounds<Pixels>, window: Bounds<Pixels>) -> Option<Point<Pixels>> {
    let (cl, ct, cr, cb) = audit_edges(card);
    let (_, _, wr, wb) = audit_edges(window);
    [
        (20.0, 20.0),
        (wr - 20.0, 20.0),
        (20.0, wb - 20.0),
        (wr - 20.0, wb - 20.0),
    ]
    .into_iter()
    .find(|&(x, y)| x < cl || x > cr || y < ct || y > cb)
    .map(|(x, y)| point(px(x), px(y)))
}

/// Returns one violation line for each pair in `items` that overlaps on both axes.
fn audit_pairwise_overlap(items: &[(&'static str, Bounds<Pixels>)]) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..items.len() {
        for j in (i + 1)..items.len() {
            let (id_a, a) = items[i];
            let (id_b, b) = items[j];
            let (al, at, ar, ab) = audit_edges(a);
            let (bl, bt, br, bb) = audit_edges(b);
            let overlap_x = ar.min(br) - al.max(bl);
            let overlap_y = ab.min(bb) - at.max(bt);
            if overlap_x > AUDIT_EPS_PX && overlap_y > AUDIT_EPS_PX {
                out.push(format!(
                    "{id_a} overlaps {id_b} by {overlap_x}x{overlap_y}: a={a:?} b={b:?}"
                ));
            }
        }
    }
    out
}

/// Seeds quota data with one quarantined account.
///
/// The status bar then renders `status-alert-slot` and `status-quota-pill`.
fn seed_audit_quota(v: &mut SharbhDesktopView) {
    let mut live = v.shell.live_state().clone();
    live.quota_summary = Some(srx_proto::QuotaSummaryResp {
        quota_revision: 1,
        active_provider: Some("openai".to_owned()),
        active_account_fp: Some("a1b2c3d4e5f6".to_owned()),
        quarantined_accounts: 1,
        draining_accounts: 0,
        windows: vec![srx_proto::QuotaWindowStatusDto {
            account_fp: "a1b2c3d4e5f6".to_owned(),
            provider: "openai".to_owned(),
            handle_label: "work-seat".to_owned(),
            window_kind: "rolling_7d".to_owned(),
            billing_class: "quota_pack".to_owned(),
            trust_ring: "org_zdr".to_owned(),
            source: "official_header".to_owned(),
            draining: false,
            limit_requests: Some(200),
            remaining_requests: Some(50),
            limit_tokens: Some(1_000_000),
            remaining_tokens: Some(250_000),
            reset_at_ns: None,
            staleness_ms: 19,
            updated_ns: 1_000,
        }],
    });
    let _ = v.shell.apply_live_state_snapshot(live);
}

/// Opens a view for the audit with seeded quota data.
fn open_audit_view(
    cx: &mut TestAppContext,
) -> (gpui::Entity<SharbhDesktopView>, &mut VisualTestContext) {
    let (view, vcx) = open_test_view(cx, None);
    view.update(vcx, |v, cx| {
        seed_audit_quota(v);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "audit view render must succeed");
    let seeded = view.read_with(vcx, |v, _| v.shell.live_state().quota_summary.is_some());
    assert!(seeded, "seed_audit_quota must store the quota summary");
    (view, vcx)
}

/// Records the geometry of one rendered frame and collects invariant violations.
///
/// The audit reads `VisualTestContext::debug_bounds` for each region and control selector.
/// An absent region or control is a violation. Each check adds one line per violation,
/// so one test run reports all failed cells.
struct LayoutAudit {
    case: AuditCase,
    regions: Vec<(&'static str, Option<Bounds<Pixels>>)>,
    titlebar_controls: Vec<(&'static str, Option<Bounds<Pixels>>)>,
    status_controls: Vec<(&'static str, Option<Bounds<Pixels>>)>,
    ime_anchor: Option<Bounds<Pixels>>,
    violations: Vec<String>,
}

impl LayoutAudit {
    /// Applies `case` to the view with rail and inspector open, then records one frame.
    fn capture(
        view: &gpui::Entity<SharbhDesktopView>,
        vcx: &mut VisualTestContext,
        case: AuditCase,
    ) -> Self {
        view.update(vcx, |v, cx| {
            v.close_overlays();
            let mode = v.set_workspace_mode(case.mode);
            assert_eq!(mode, case.mode, "set_workspace_mode for {}", case.label());
            v.sidebar_collapsed = false;
            v.inspector_open = true;
            assert!(
                v.set_ui_density(case.density).is_ok(),
                "set_ui_density for {}",
                case.label()
            );
            assert_eq!(
                v.ui_density,
                case.density,
                "set_ui_density must store the density for {}",
                case.label()
            );
            cx.notify();
        });
        vcx.simulate_resize(size(px(case.width), px(case.height)));
        vcx.run_until_parked();
        assert!(
            vcx.refresh().is_ok(),
            "render must succeed at {}",
            case.label()
        );
        let regions = AUDIT_REGIONS
            .iter()
            .map(|id| (*id, vcx.debug_bounds(id)))
            .collect();
        let ide_controls: &[&'static str] = if case.mode == WorkspaceMode::IdeFull {
            &AUDIT_IDE_TITLEBAR_CONTROLS
        } else {
            &[]
        };
        let titlebar_controls = AUDIT_TITLEBAR_CONTROLS
            .iter()
            .chain(ide_controls)
            .map(|id| (*id, vcx.debug_bounds(id)))
            .collect();
        let quota_controls: &[&'static str] =
            if view.read_with(vcx, |v, _| v.shell.live_state().quota_summary.is_some()) {
                &AUDIT_QUOTA_STATUS_CONTROLS
            } else {
                &[]
            };
        let status_controls = AUDIT_STATUS_CONTROLS
            .iter()
            .chain(quota_controls)
            .map(|id| (*id, vcx.debug_bounds(id)))
            .collect();
        let ime_anchor = view.read_with(vcx, |v, _| v.ime_state.bounds_cell().get());
        Self {
            case,
            regions,
            titlebar_controls,
            status_controls,
            ime_anchor,
            violations: Vec::new(),
        }
    }

    fn fail(&mut self, message: String) {
        self.violations
            .push(format!("[{}] {message}", self.case.label()));
    }

    /// Returns the bounds of each item in `items`. Adds a violation for each absent item.
    fn require(
        &mut self,
        items: &[(&'static str, Option<Bounds<Pixels>>)],
    ) -> Vec<(&'static str, Bounds<Pixels>)> {
        let mut out = Vec::with_capacity(items.len());
        for &(id, bounds) in items {
            match bounds {
                Some(b) => out.push((id, b)),
                None => self.fail(format!("{id} has no debug bounds")),
            }
        }
        out
    }

    fn region(&mut self, id: &'static str) -> Option<Bounds<Pixels>> {
        let item = self.regions.iter().copied().find(|(rid, _)| *rid == id);
        let item = item.unwrap_or((id, None));
        self.require(&[item]).first().map(|(_, b)| *b)
    }

    /// Each region renders with a non-zero height.
    fn check_regions_present(&mut self) {
        let regions = self.regions.clone();
        for (id, b) in self.require(&regions) {
            if f32::from(b.size.height) <= 0.0 {
                self.fail(format!("{id} has zero height: {b:?}"));
            }
        }
    }

    /// Each region stays inside the window.
    fn check_region_containment(&mut self) {
        let window = self.case.window();
        let regions = self.regions.clone();
        for (id, b) in self.require(&regions) {
            if let Some(v) = audit_containment(id, b, window) {
                self.fail(v);
            }
        }
    }

    /// No two regions overlap by more than `AUDIT_EPS_PX` on both axes.
    fn check_region_overlap(&mut self) {
        let regions = self.regions.clone();
        let present = self.require(&regions);
        for v in audit_pairwise_overlap(&present) {
            self.fail(v);
        }
    }

    fn center_width_below(&mut self, floor: f32) {
        if self.case.width < AUDIT_MIN_CENTER_WINDOW_PX {
            return;
        }
        let Some(center) = self.region("workbench-center") else {
            return;
        };
        let width = f32::from(center.size.width);
        if width + AUDIT_EPS_PX < floor {
            let rail = self
                .region("workbench-rail")
                .map(|b| f32::from(b.size.width));
            let insp = self
                .region("workbench-inspector")
                .map(|b| f32::from(b.size.width));
            self.fail(format!(
                "workbench-center width {width} < {floor} (rail={rail:?} inspector={insp:?})"
            ));
        }
    }

    /// The center stage keeps `AUDIT_MIN_CENTER_PX` when the window is wide enough (#1282).
    fn check_center_width(&mut self) {
        self.center_width_below(AUDIT_MIN_CENTER_PX);
    }

    /// The center stage does not drop below the width that main has today.
    fn check_center_floor(&mut self) {
        self.center_width_below(AUDIT_CENTER_FLOOR_PX);
    }

    /// No two titlebar controls overlap, and no two status bar controls overlap.
    fn check_chrome_overlap(&mut self) {
        let groups = [self.titlebar_controls.clone(), self.status_controls.clone()];
        for group in groups {
            let present = self.require(&group);
            for v in audit_pairwise_overlap(&present) {
                self.fail(v);
            }
        }
    }

    /// Each titlebar control stays inside the window.
    fn check_titlebar_containment(&mut self) {
        let window = self.case.window();
        let controls = self.titlebar_controls.clone();
        for (id, b) in self.require(&controls) {
            if let Some(v) = audit_containment(id, b, window) {
                self.fail(v);
            }
        }
    }

    /// Each status bar control stays inside the window.
    fn check_status_containment(&mut self) {
        let window = self.case.window();
        let controls = self.status_controls.clone();
        for (id, b) in self.require(&controls) {
            if let Some(v) = audit_containment(id, b, window) {
                self.fail(v);
            }
        }
    }

    /// Each titlebar and status bar control stays inside the window.
    fn check_chrome_containment(&mut self) {
        self.check_titlebar_containment();
        self.check_status_containment();
    }

    /// The paint-phase IME anchor has a non-zero size (#1287).
    fn check_ime_anchor(&mut self) {
        match self.ime_anchor {
            None => self.fail("IME anchor bounds not registered".to_owned()),
            Some(b) if f32::from(b.size.width) <= 0.0 || f32::from(b.size.height) <= 0.0 => {
                self.fail(format!("IME anchor has zero size: {b:?}"));
            }
            Some(_) => {}
        }
    }
}

/// Runs `check` on each cell of the matrix for `viewports` and returns all violations.
fn run_layout_audit(viewports: &[(f32, f32)], check: fn(&mut LayoutAudit)) -> Vec<String> {
    run_layout_audit_with(viewports, true, |_| true, check)
}

/// Runs `check` on each cell of the matrix that `keep` accepts.
/// With `seed_quota` false, the view has no quota data.
fn run_layout_audit_with(
    viewports: &[(f32, f32)],
    seed_quota: bool,
    keep: fn(&AuditCase) -> bool,
    check: fn(&mut LayoutAudit),
) -> Vec<String> {
    let mut cx = TestAppContext::single();
    let (view, vcx) = if seed_quota {
        open_audit_view(&mut cx)
    } else {
        open_test_view(&mut cx, None)
    };
    let mut violations = Vec::new();
    for case in audit_cases(viewports).into_iter().filter(keep) {
        let mut audit = LayoutAudit::capture(&view, vcx, case);
        check(&mut audit);
        violations.append(&mut audit.violations);
    }
    violations
}

/// Opens the modal that owns `card` and renders one frame.
fn audit_open_modal(
    view: &gpui::Entity<SharbhDesktopView>,
    vcx: &mut VisualTestContext,
    card: &str,
) {
    let palette = card == "palette-card";
    view.update(vcx, |v, cx| {
        v.close_overlays();
        if palette {
            v.open_palette();
        } else {
            v.open_settings();
        }
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "{card} render must succeed");
}

/// Returns whether the modal that owns `card` is open.
fn audit_modal_open(
    view: &gpui::Entity<SharbhDesktopView>,
    vcx: &mut VisualTestContext,
    card: &str,
) -> bool {
    let palette = card == "palette-card";
    view.read_with(vcx, |v, _| {
        if palette {
            v.palette_open
        } else {
            v.settings_open
        }
    })
}

/// Selects the modal card invariant that `run_modal_audit` checks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ModalCheck {
    /// The card stays inside the window.
    Containment,
    /// A click on inert card chrome keeps the modal open, and a click on the scrim closes it.
    ClickIsolation,
}

/// Checks one modal card on the current frame and returns its violations.
fn audit_modal_click(
    view: &gpui::Entity<SharbhDesktopView>,
    vcx: &mut VisualTestContext,
    case: AuditCase,
    card: &str,
    bounds: Bounds<Pixels>,
) -> Vec<String> {
    let mut out = Vec::new();
    let window = case.window();
    let Some(visible) = audit_intersection(bounds, window) else {
        out.push(format!(
            "[{}] {card} has no visible area inside the window: card={bounds:?}",
            case.label()
        ));
        return out;
    };
    // The click goes to inert header chrome at (40, 20) from the card origin.
    // In `palette-card` this point is in the search header, because a click on a row runs that row.
    // In `settings-card` this point is on the "Settings" title, because body controls handle clicks.
    let (vl, vt, vr, vb) = audit_edges(visible);
    let x = (f32::from(bounds.origin.x) + 40.0).clamp(vl + 1.0, vr - 1.0);
    let y = (f32::from(bounds.origin.y) + 20.0).clamp(vt + 1.0, vb - 1.0);
    let inside = point(px(x), px(y));
    vcx.simulate_click(inside, Modifiers::none());
    vcx.run_until_parked();
    if !audit_modal_open(view, vcx, card) {
        out.push(format!(
            "[{}] click at {inside:?} inside {card} closed the modal: card={bounds:?}",
            case.label()
        ));
        audit_open_modal(view, vcx, card);
    }
    // Positive control: a click on the scrim outside the card closes the modal.
    let Some(scrim) = audit_scrim_point(bounds, window) else {
        out.push(format!(
            "[{}] {card} covers the whole window, so no scrim point is free: card={bounds:?}",
            case.label()
        ));
        return out;
    };
    vcx.simulate_click(scrim, Modifiers::none());
    vcx.run_until_parked();
    if audit_modal_open(view, vcx, card) {
        out.push(format!(
            "[{}] click at {scrim:?} on the scrim did not close {card}: card={bounds:?}",
            case.label()
        ));
    }
    out
}

/// Opens each modal card on each cell of the matrix for `viewports` and runs `check`.
fn run_modal_audit(viewports: &[(f32, f32)], check: ModalCheck) -> Vec<String> {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_audit_view(&mut cx);
    let mut violations = Vec::new();
    for case in audit_cases(viewports) {
        let _ = LayoutAudit::capture(&view, vcx, case);
        for card in AUDIT_MODAL_CARDS {
            audit_open_modal(&view, vcx, card);
            let Some(bounds) = vcx.debug_bounds(card) else {
                violations.push(format!("[{}] {card} has no debug bounds", case.label()));
                continue;
            };
            match check {
                ModalCheck::Containment => {
                    if let Some(v) = audit_containment(card, bounds, case.window()) {
                        violations.push(format!("[{}] {v}", case.label()));
                    }
                }
                ModalCheck::ClickIsolation => {
                    violations.extend(audit_modal_click(&view, vcx, case, card, bounds));
                }
            }
            view.update(vcx, |v, cx| {
                v.close_overlays();
                cx.notify();
            });
            vcx.run_until_parked();
        }
    }
    violations
}

fn assert_audit_clean(name: &str, violations: &[String]) {
    assert!(
        violations.is_empty(),
        "{name}: {} violation(s)\n{}",
        violations.len(),
        violations.join("\n")
    );
}

#[test]
fn layout_audit_regions_render_across_matrix() {
    let violations = run_layout_audit(&AUDIT_VIEWPORTS, LayoutAudit::check_regions_present);
    assert_audit_clean("regions present", &violations);
}

#[test]
fn layout_audit_regions_do_not_overlap_across_matrix() {
    let violations = run_layout_audit(&AUDIT_VIEWPORTS, LayoutAudit::check_region_overlap);
    assert_audit_clean("region sibling overlap", &violations);
}

#[test]
fn layout_audit_center_variants_render_without_overlap() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_audit_view(&mut cx);
    let mut violations = Vec::new();
    for case in audit_cases(&AUDIT_MIN_SIZE_VIEWPORTS) {
        for variant in ["outliner", "eval"] {
            let mut audit = LayoutAudit::capture(&view, vcx, case);
            view.update(vcx, |v, cx| {
                if variant == "outliner" {
                    v.outliner.active = true;
                } else {
                    v.open_stage_overlay(MainStageOverlay::Eval);
                }
                cx.notify();
            });
            vcx.run_until_parked();
            assert!(vcx.refresh().is_ok(), "{variant} render must succeed");
            let marker = if variant == "outliner" {
                "outliner-back-thread"
            } else {
                "eval-grammar-header"
            };
            if vcx.debug_bounds(marker).is_none() {
                audit.fail(format!(
                    "{marker} has no debug bounds, so {variant} did not render"
                ));
            }
            audit.regions = AUDIT_REGIONS
                .iter()
                .map(|id| (*id, vcx.debug_bounds(id)))
                .collect();
            audit.check_regions_present();
            audit.check_region_overlap();
            audit.check_region_containment();
            for v in audit.violations {
                violations.push(format!("{variant} {v}"));
            }
            view.update(vcx, |v, cx| {
                v.outliner.active = false;
                v.close_stage_overlay();
                cx.notify();
            });
        }
    }
    assert_audit_clean("center variants", &violations);
}

#[test]
fn layout_audit_regions_stay_inside_window_at_min_size_and_above() {
    let violations = run_layout_audit(
        &AUDIT_MIN_SIZE_VIEWPORTS,
        LayoutAudit::check_region_containment,
    );
    assert_audit_clean("region containment", &violations);
}

#[test]
#[ignore = "320x240 is below window_min_size 880x560: needs a policy decision (see #1282)"]
fn layout_audit_regions_stay_inside_window_below_min_size() {
    let violations = run_layout_audit(
        &AUDIT_FLOOR_VIEWPORTS,
        LayoutAudit::check_region_containment,
    );
    assert_audit_clean(
        "region containment below window_min_size (policy decision, see #1282)",
        &violations,
    );
}

#[test]
fn layout_audit_center_keeps_floor_width_across_matrix() {
    let violations = run_layout_audit(&AUDIT_MIN_SIZE_VIEWPORTS, LayoutAudit::check_center_floor);
    assert_audit_clean("center floor width", &violations);
}

#[test]
#[ignore = "blocked by #1282: rail 248 px plus inspector 328 px leave a 296 px center at 880x560"]
fn layout_audit_center_keeps_min_width_across_matrix() {
    let violations = run_layout_audit(&AUDIT_MIN_SIZE_VIEWPORTS, LayoutAudit::check_center_width);
    assert_audit_clean("center min width (blocked by #1282)", &violations);
}

// The control padding follows `DensityMetrics`, so its width grows from Compact to Comfortable.
#[test]
fn layout_audit_density_changes_titlebar_control_width_across_matrix() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_audit_view(&mut cx);
    let mut samples = Vec::new();
    for case in audit_cases(&AUDIT_VIEWPORTS) {
        let _ = LayoutAudit::capture(&view, vcx, case);
        let b = must_some(vcx.debug_bounds("btn-new-pty"), "btn-new-pty");
        samples.push((case, f32::from(b.size.width)));
    }
    let mut violations = Vec::new();
    for mode in AUDIT_MODES {
        for (w, h) in AUDIT_VIEWPORTS {
            let x_for = |d: UiDensity| {
                samples
                    .iter()
                    .find(|(c, _)| {
                        c.mode == mode && c.density == d && c.width == w && c.height == h
                    })
                    .map_or(f32::NAN, |(_, x)| *x)
            };
            let (compact, normal, comfortable) = (
                x_for(UiDensity::Compact),
                x_for(UiDensity::Normal),
                x_for(UiDensity::Comfortable),
            );
            if !(compact < normal && normal < comfortable) {
                violations.push(format!(
                    "[{w}x{h} {mode:?}] btn-new-pty width must grow with density: \
                     compact={compact} normal={normal} comfortable={comfortable}"
                ));
            }
        }
    }
    assert_audit_clean("density control width", &violations);
}

#[test]
fn layout_audit_chrome_controls_do_not_overlap_across_matrix() {
    let violations = run_layout_audit(&AUDIT_VIEWPORTS, LayoutAudit::check_chrome_overlap);
    assert_audit_clean("chrome control overlap", &violations);
}

#[test]
#[ignore = "blocked by #1282: titlebar row overflows, btn-settings-toggle leaves the window"]
fn layout_audit_titlebar_controls_stay_inside_window_at_min_size_and_above() {
    let violations = run_layout_audit(
        &AUDIT_MIN_SIZE_VIEWPORTS,
        LayoutAudit::check_titlebar_containment,
    );
    assert_audit_clean(
        "titlebar control containment (blocked by #1282)",
        &violations,
    );
}

#[test]
fn layout_audit_status_controls_stay_inside_window_at_min_size_and_above() {
    let violations = run_layout_audit_with(
        &AUDIT_MIN_SIZE_VIEWPORTS,
        false,
        |case| !is_comfortable_at_min_width(case),
        LayoutAudit::check_status_containment,
    );
    assert_audit_clean("status control containment", &violations);
}

/// Returns `true` for the `Comfortable` cells at the 880 px minimum width.
fn is_comfortable_at_min_width(case: &AuditCase) -> bool {
    case.density == UiDensity::Comfortable && case.width < 881.0
}

#[test]
#[ignore = "blocked by #1282: at 880x560 Comfortable, status-morph-chip leaves the window"]
fn layout_audit_status_controls_stay_inside_window_at_min_width_comfortable() {
    let violations = run_layout_audit_with(
        &AUDIT_MIN_SIZE_VIEWPORTS,
        false,
        is_comfortable_at_min_width,
        LayoutAudit::check_status_containment,
    );
    assert_audit_clean(
        "status control containment at 880 px Comfortable (blocked by #1282)",
        &violations,
    );
}

#[test]
#[ignore = "blocked by #1282: with quota chips the status bar overflows, status-morph-chip leaves the window"]
fn layout_audit_status_controls_with_quota_stay_inside_window_at_min_size_and_above() {
    let violations = run_layout_audit(
        &AUDIT_MIN_SIZE_VIEWPORTS,
        LayoutAudit::check_status_containment,
    );
    assert_audit_clean(
        "status control containment with quota chips (blocked by #1282)",
        &violations,
    );
}

#[test]
#[ignore = "320x240 is below window_min_size 880x560: needs a policy decision (see #1282)"]
fn layout_audit_chrome_controls_stay_inside_window_below_min_size() {
    let violations = run_layout_audit(
        &AUDIT_FLOOR_VIEWPORTS,
        LayoutAudit::check_chrome_containment,
    );
    assert_audit_clean(
        "chrome control containment below window_min_size (policy decision, see #1282)",
        &violations,
    );
}

#[test]
#[ignore = "blocked by #1287: IME anchor canvas has zero size at (0, 0)"]
fn layout_audit_ime_anchor_has_non_zero_bounds_across_matrix() {
    let violations = run_layout_audit(&AUDIT_VIEWPORTS, LayoutAudit::check_ime_anchor);
    assert_audit_clean("IME anchor (blocked by #1287)", &violations);
}

#[test]
#[ignore = "blocked by #1287: IME anchor canvas has zero size at (0, 0)"]
fn ime_anchor_bounds_follow_focused_input_target() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    let mut violations = Vec::new();
    for target in [
        InputTarget::ChatComposer,
        InputTarget::QuickOpen,
        InputTarget::SettingsSearch,
    ] {
        view.update(vcx, |v, cx| {
            assert!(v.focus_input(target).is_ok(), "focus {target:?}");
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(vcx.refresh().is_ok(), "render must succeed for {target:?}");
        let anchor = view.read_with(vcx, |v, _| v.ime_state.bounds_cell().get());
        match anchor {
            Some(b) if f32::from(b.size.width) > 0.0 && f32::from(b.size.height) > 0.0 => {}
            other => violations.push(format!("{target:?} IME anchor has zero size: {other:?}")),
        }
    }
    assert_audit_clean("IME anchor per target (blocked by #1287)", &violations);
}

#[test]
fn layout_audit_modal_cards_stay_inside_window_at_min_size_and_above() {
    let violations = run_modal_audit(&AUDIT_MIN_SIZE_VIEWPORTS, ModalCheck::Containment);
    assert_audit_clean("modal card containment", &violations);
}

#[test]
#[ignore = "blocked by #1284: below window_min_size, palette and settings cards do not clamp to 320x240"]
fn layout_audit_modal_cards_stay_inside_window_below_min_size() {
    let violations = run_modal_audit(&AUDIT_FLOOR_VIEWPORTS, ModalCheck::Containment);
    assert_audit_clean("modal card containment (blocked by #1284)", &violations);
}

#[test]
fn layout_audit_modal_card_click_isolation_at_min_size_and_above() {
    let violations = run_modal_audit(&AUDIT_MIN_SIZE_VIEWPORTS, ModalCheck::ClickIsolation);
    assert_audit_clean("modal card click isolation", &violations);
}

#[test]
#[ignore = "blocked by #1284: below window_min_size, settings-card covers the whole 320x240 window"]
fn layout_audit_modal_card_click_isolation_below_min_size() {
    let violations = run_modal_audit(&AUDIT_FLOOR_VIEWPORTS, ModalCheck::ClickIsolation);
    assert_audit_clean("modal card click isolation (blocked by #1284)", &violations);
}

/// Returns 6 pending approvals, one more than the 5 that #1284 names.
fn audit_pending_approvals() -> Vec<srx_proto::PendingApprovalRecord> {
    (0..6i64)
        .map(|i| srx_proto::PendingApprovalRecord {
            id: format!("ap-{i}"),
            session_id: None,
            title: format!("Approval {i}"),
            scope: "fs".to_owned(),
            status: "pending".to_owned(),
            created_ns: i + 1,
            decided_ns: None,
            thread_id: None,
            action_digest: None,
            action_risk: None,
            payload_blake3: None,
        })
        .collect()
}

#[test]
#[ignore = "blocked by #1284: safety-capsule-card has no max height, 6 approvals push Minimize off-screen"]
fn layout_audit_capsule_with_six_approvals_stays_inside_window() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_audit_view(&mut cx);
    let mut violations = Vec::new();
    for case in audit_cases(&AUDIT_MIN_SIZE_VIEWPORTS) {
        let _ = LayoutAudit::capture(&view, vcx, case);
        view.update(vcx, |v, cx| {
            let mut live = v.shell.live_state().clone();
            live.approvals = audit_pending_approvals();
            let _ = v.shell.apply_live_state_snapshot(live);
            v.open_approval_capsule();
            cx.notify();
        });
        vcx.run_until_parked();
        assert!(vcx.refresh().is_ok(), "capsule render must succeed");
        // Setup check: the capsule is open and its selection walks all 6 pending approvals.
        let (open, pending, selected) = view.update(vcx, |v, cx| {
            for _ in 0..6 {
                let _ = v.handle_key_input_full("down", None, false, false, false, false);
            }
            cx.notify();
            let pending = v
                .shell
                .live_state()
                .approvals
                .iter()
                .filter(|a| a.status == "pending")
                .count();
            (v.approval_capsule_open, pending, v.approval_selected)
        });
        vcx.run_until_parked();
        assert!(vcx.refresh().is_ok(), "capsule render must succeed");
        assert!(open, "approval capsule must be open for {}", case.label());
        assert_eq!(pending, 6, "6 pending approvals must reach the capsule");
        assert_eq!(selected, 5, "Down x6 must stop on the sixth approval");
        for id in ["safety-capsule-card", "capsule-btn-minimize"] {
            match vcx.debug_bounds(id) {
                None => violations.push(format!("[{}] {id} has no debug bounds", case.label())),
                Some(b) => {
                    if let Some(v) = audit_containment(id, b, case.window()) {
                        violations.push(format!("[{}] {v}", case.label()));
                    }
                }
            }
        }
        view.update(vcx, |v, cx| {
            v.close_overlays();
            v.approval_capsule_open = false;
            cx.notify();
        });
        vcx.run_until_parked();
    }
    assert_audit_clean("capsule containment (blocked by #1284)", &violations);
}

#[test]
#[ignore = "blocked by #1284: settings nav has no scroll, Diagnostics and Report leave settings-card"]
fn layout_audit_settings_nav_sections_stay_inside_card() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_audit_view(&mut cx);
    let mut violations = Vec::new();
    for case in audit_cases(&AUDIT_MIN_SIZE_VIEWPORTS) {
        let _ = LayoutAudit::capture(&view, vcx, case);
        audit_open_modal(&view, vcx, "settings-card");
        let card = must_some(vcx.debug_bounds("settings-card"), "settings-card");
        for id in AUDIT_SETTINGS_NAV {
            match vcx.debug_bounds(id) {
                None => violations.push(format!("[{}] {id} has no debug bounds", case.label())),
                Some(b) => {
                    if let Some(v) = audit_containment(id, b, card) {
                        violations.push(format!("[{}] {v}", case.label()));
                    }
                }
            }
        }
        view.update(vcx, |v, cx| {
            v.close_overlays();
            cx.notify();
        });
        vcx.run_until_parked();
    }
    assert_audit_clean("settings nav visibility (blocked by #1284)", &violations);
}

#[test]
#[ignore = "blocked by #1284: palette renders only the first 12 rows, the selected row 15 has no bounds"]
fn layout_audit_palette_selection_scrolls_into_view() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_audit_view(&mut cx);
    let mut violations = Vec::new();
    for case in audit_cases(&AUDIT_MIN_SIZE_VIEWPORTS) {
        let _ = LayoutAudit::capture(&view, vcx, case);
        audit_open_modal(&view, vcx, "palette-card");
        let selected = view.update(vcx, |v, cx| {
            assert!(
                v.filtered_palette_entries().len() > 15,
                "precondition: palette needs more than 15 entries"
            );
            for _ in 0..15 {
                let _ = v.handle_key_input_full("down", None, false, false, false, false);
            }
            cx.notify();
            v.palette_selected
        });
        vcx.run_until_parked();
        assert!(vcx.refresh().is_ok(), "palette render must succeed");
        assert_eq!(selected, 15, "Down x15 must select row 15");
        let card = must_some(vcx.debug_bounds("palette-card"), "palette-card");
        let id: &'static str = Box::leak(format!("pal-item-{selected}").into_boxed_str());
        match vcx.debug_bounds(id) {
            None => violations.push(format!("[{}] {id} has no debug bounds", case.label())),
            Some(b) => {
                if let Some(v) = audit_containment(id, b, card) {
                    violations.push(format!("[{}] {v}", case.label()));
                }
            }
        }
        view.update(vcx, |v, cx| {
            v.close_overlays();
            cx.notify();
        });
        vcx.run_until_parked();
    }
    assert_audit_clean("palette selection scroll (blocked by #1284)", &violations);
}

#[test]
fn eval_overlay_paints_active_community_palette_chrome() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);
    view.update(vcx, |v, cx| {
        v.shell
            .set_theme_ref(ThemeRef::Community(CommunityThemeId::TokyoNight), false);
        v.open_stage_overlay(MainStageOverlay::Eval);
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok(), "Eval overlay render must succeed");

    let (palette, fallback) = view.read_with(vcx, |v, _| {
        (
            *v.shell.active_palette().chrome(),
            *v.shell.active_theme().chrome(),
        )
    });
    assert_ne!(
        palette.bg_elevated, fallback.bg_elevated,
        "precondition: Tokyo Night bg_elevated must differ from the built-in fallback"
    );

    let header = must_some(
        vcx.debug_bounds("eval-grammar-header"),
        "eval-grammar-header",
    );
    let (scale, quads) = vcx.update(|window, _| (window.scale_factor(), window.painted_quads()));
    let target = header.scale(scale);
    let tol = AUDIT_EPS_PX * scale;
    let near = |a: gpui::ScaledPixels, b: gpui::ScaledPixels| (a.0 - b.0).abs() <= tol;
    let header_quads: Vec<_> = quads
        .iter()
        .filter(|q| {
            near(q.bounds.origin.x, target.origin.x)
                && near(q.bounds.origin.y, target.origin.y)
                && near(q.bounds.size.width, target.size.width)
                && near(q.bounds.size.height, target.size.height)
        })
        .collect();
    assert!(
        !header_quads.is_empty(),
        "eval-grammar-header must paint a quad at {target:?}"
    );

    let expected_bg: Background = rgba8_to_gpui(palette.bg_elevated).into();
    let fallback_bg: Background = rgba8_to_gpui(fallback.bg_elevated).into();
    let expected_border: Hsla = rgba8_to_gpui(palette.border_subtle).into();
    let painted_bg: Vec<Background> = header_quads.iter().map(|q| q.background).collect();
    let painted_border: Vec<Hsla> = header_quads.iter().map(|q| q.border_color).collect();
    assert!(
        !painted_bg.contains(&fallback_bg),
        "eval-grammar-header must not paint the built-in fallback bg_elevated {fallback_bg:?}"
    );
    assert!(
        painted_bg.contains(&expected_bg),
        "eval-grammar-header must paint Tokyo Night bg_elevated {expected_bg:?}, got {painted_bg:?}"
    );
    assert!(
        painted_border.contains(&expected_border),
        "eval-grammar-header must paint Tokyo Night border_subtle {expected_border:?}, \
         got {painted_border:?}"
    );
}
