#![cfg(feature = "gpui-headless")]
#![forbid(unsafe_code)]

//! Red-First headless GPUI `VisualTestContext` integration tests (`design/testing.md`).

use gpui::{
    Bounds, EntityInputHandler, Modifiers, Pixels, Point, TestAppContext, VisualTestContext, point,
    px, size,
};
use proptest::prelude::*;
use srx_editor::TextBuffer;
use srx_icons::theme::ThemeId;
use srx_kit::WorkspaceMode;
use srx_ui::gpui::input::{
    TextInputImeState, TextInputSlot, byte_to_utf16_offset, utf16_len, utf16_to_byte_offset,
};
use srx_ui::gpui::tokens::TERM_LINE_H;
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

fn assert_ime_bounds_inside(ime_rect: Bounds<Pixels>, host: Bounds<Pixels>, label: &str) {
    let eps = 1.5_f32;
    let ix: f32 = ime_rect.origin.x.into();
    let iy: f32 = ime_rect.origin.y.into();
    let iw: f32 = ime_rect.size.width.into();
    let ih: f32 = ime_rect.size.height.into();
    let hx: f32 = host.origin.x.into();
    let hy: f32 = host.origin.y.into();
    let hw: f32 = host.size.width.into();
    let hh: f32 = host.size.height.into();

    assert!(
        iw > 0.0 && ih > 0.0,
        "{label}: IME rect must have positive size, got {ime_rect:?}"
    );
    assert!(
        !(ix.abs() < 0.5 && iy.abs() < 0.5),
        "{label}: IME rect must not anchor at (0, 0), got {ime_rect:?}"
    );
    assert!(
        ix >= hx - eps && iy >= hy - eps && ix + iw <= hx + hw + eps && iy + ih <= hy + hh + eps,
        "{label}: IME rect {ime_rect:?} must lie inside host {host:?}"
    );
}

#[test]
fn issue_1287_ime_anchor_tracks_focused_inputs_and_never_zero_origin() {
    let ws = make_temp_workspace("ime-anchor-1287");
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));

    // 1. ChatComposer (`thread-composer-input`).
    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::ThreadFirst);
        v.close_overlays();
        assert!(v.focus_input(InputTarget::ChatComposer).is_ok());
        v.oc.chat_composer.input = "hello composer".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let chat_host = must_some(
        vcx.debug_bounds("thread-composer-input"),
        "thread-composer-input bounds",
    );
    let chat_anchor = must_some(
        view.read_with(vcx, |v, _| v.ime_state.registered_bounds()),
        "ChatComposer registered IME bounds",
    );
    let chat_caret = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            let sel = must_some(v.selected_text_range(false, window, cx), "ChatComposer sel");
            must_some(
                v.bounds_for_range(sel.range, chat_anchor, window, cx),
                "ChatComposer caret bounds",
            )
        })
    });
    assert_ime_bounds_inside(chat_anchor, chat_host, "ChatComposer anchor");
    assert_ime_bounds_inside(chat_caret, chat_host, "ChatComposer caret");

    // 2. Command Palette (`palette-search-input` inside `palette-card`).
    view.update(vcx, |v, cx| {
        v.open_palette();
        v.palette_query = "theme".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let pal_host = must_some(
        vcx.debug_bounds("palette-search-input"),
        "palette-search-input bounds",
    );
    let pal_anchor = must_some(
        view.read_with(vcx, |v, _| v.ime_state.registered_bounds()),
        "Palette registered IME bounds",
    );
    let pal_caret = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            let sel = must_some(v.selected_text_range(false, window, cx), "Palette sel");
            must_some(
                v.bounds_for_range(sel.range, pal_anchor, window, cx),
                "Palette caret bounds",
            )
        })
    });
    assert_ime_bounds_inside(pal_anchor, pal_host, "Palette anchor");
    assert_ime_bounds_inside(pal_caret, pal_host, "Palette caret");
    assert_ne!(
        chat_anchor.origin, pal_anchor.origin,
        "Palette anchor must differ from ChatComposer anchor"
    );

    // 3. Settings Search (`settings-search-box`).
    view.update(vcx, |v, cx| {
        v.open_settings();
        v.settings_desk.search = "keymap".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let set_host = must_some(
        vcx.debug_bounds("settings-search-box"),
        "settings-search-box bounds",
    );
    let set_anchor = must_some(
        view.read_with(vcx, |v, _| v.ime_state.registered_bounds()),
        "SettingsSearch registered IME bounds",
    );
    let set_caret = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            let sel = must_some(v.selected_text_range(false, window, cx), "Settings sel");
            must_some(
                v.bounds_for_range(sel.range, set_anchor, window, cx),
                "Settings caret bounds",
            )
        })
    });
    assert_ime_bounds_inside(set_anchor, set_host, "SettingsSearch anchor");
    assert_ime_bounds_inside(set_caret, set_host, "SettingsSearch caret");

    // 4. EditorFind (`code-find-input`) and EditorCanvas (`code-scroll-container`).
    view.update(vcx, |v, cx| {
        v.close_overlays();
        assert!(v.open_workspace_file("a.rs").is_ok(), "open a.rs");
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        assert!(v.focus_input(InputTarget::EditorFind).is_ok());
        v.editor_find_buf = "alpha".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let find_host = must_some(
        vcx.debug_bounds("code-find-input"),
        "code-find-input bounds",
    );
    let find_anchor = must_some(
        view.read_with(vcx, |v, _| v.ime_state.registered_bounds()),
        "EditorFind registered IME bounds",
    );
    assert_ime_bounds_inside(find_anchor, find_host, "EditorFind anchor");

    view.update(vcx, |v, cx| {
        assert!(v.focus_input(InputTarget::EditorCanvas).is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let canvas_host = must_some(
        vcx.debug_bounds("code-scroll-container"),
        "code-scroll-container bounds",
    );
    let canvas_anchor = must_some(
        view.read_with(vcx, |v, _| v.ime_state.registered_bounds()),
        "EditorCanvas registered IME bounds",
    );
    let canvas_caret = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            let sel = must_some(v.selected_text_range(false, window, cx), "EditorCanvas sel");
            must_some(
                v.bounds_for_range(sel.range, canvas_anchor, window, cx),
                "EditorCanvas caret bounds",
            )
        })
    });
    assert_ime_bounds_inside(canvas_anchor, canvas_host, "EditorCanvas anchor");
    assert_ime_bounds_inside(canvas_caret, canvas_host, "EditorCanvas caret");

    // 5. TerminalLive (`pty-live-viewport`).
    view.update(vcx, |v, cx| {
        v.open_tool(srx_kit::ToolId::Terminal).ok();
        assert!(v.focus_input(InputTarget::TerminalLive).is_ok());
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let pty_host = must_some(
        vcx.debug_bounds("pty-live-viewport"),
        "pty-live-viewport bounds",
    );
    let pty_anchor = must_some(
        view.read_with(vcx, |v, _| v.ime_state.registered_bounds()),
        "TerminalLive registered IME bounds",
    );
    let pty_caret = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            must_some(
                v.bounds_for_range(0..0, pty_anchor, window, cx),
                "TerminalLive caret bounds",
            )
        })
    });
    assert_ime_bounds_inside(pty_anchor, pty_host, "TerminalLive anchor");
    assert_ime_bounds_inside(pty_caret, pty_host, "TerminalLive caret");

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn issue_1287_editor_canvas_multiline_ime_bounds_selection_and_adjacent_lines() {
    let ws = make_temp_workspace("ime-multiline-1287");
    let mut content = String::new();
    for i in 0..220 {
        content.push_str(&format!("let line_{i:03} = {i};\n"));
    }
    assert!(
        std::fs::write(ws.join("multi.rs"), &content).is_ok(),
        "write multi.rs"
    );

    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, Some(ws.clone()));

    view.update(vcx, |v, cx| {
        assert!(v.open_workspace_file("multi.rs").is_ok(), "open multi.rs");
        v.set_workspace_mode(WorkspaceMode::IdeFull);
        v.close_stage_overlay();
        assert!(v.focus_input(InputTarget::EditorCanvas).is_ok());
        if let Some(doc) = v.workspace.active_doc.as_mut() {
            doc.cursor_line = 5;
            doc.cursor_col = 4;
            doc.sync_cursor_state_from_line_col();
        }
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let canvas_host = must_some(
        vcx.debug_bounds("code-scroll-container"),
        "code-scroll-container bounds",
    );
    let canvas_anchor = must_some(
        view.read_with(vcx, |v, _| v.ime_state.registered_bounds()),
        "EditorCanvas registered bounds",
    );

    // Verify selected_text_range tracks line 5 col 4 rather than end of document.
    let (sel_u16, doc_len_u16, b_line0, b_line5, roundtrip_u16) = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            let sel = must_some(v.selected_text_range(false, window, cx), "line 5 sel");
            let total = must_some(v.text_length_utf16(window, cx), "doc len utf16");
            let b0 = must_some(
                v.bounds_for_range(0..1, canvas_anchor, window, cx),
                "line 0 bounds",
            );
            let b5 = must_some(
                v.bounds_for_range(
                    sel.range.start..sel.range.start + 1,
                    canvas_anchor,
                    window,
                    cx,
                ),
                "line 5 bounds",
            );
            let rt = must_some(
                v.character_index_for_point(
                    point(b5.origin.x + px(1.0), b5.origin.y + px(2.0)),
                    window,
                    cx,
                ),
                "line 5 char index",
            );
            (sel, total, b0, b5, rt)
        })
    });
    assert!(
        sel_u16.range.start > 0 && sel_u16.range.end < doc_len_u16,
        "line 5 selection {sel_u16:?} must not snap to doc end ({doc_len_u16})"
    );
    let y0: f32 = b_line0.origin.y.into();
    let y5: f32 = b_line5.origin.y.into();
    assert!(
        (y5 - y0 - 5.0 * TERM_LINE_H).abs() < 1.0,
        "line 5 y ({y5}) must exceed line 0 y ({y0}) by 5 * TERM_LINE_H"
    );
    assert_ime_bounds_inside(b_line5, canvas_host, "line 5 IME bounds");
    assert_eq!(
        roundtrip_u16, sel_u16.range.start,
        "character_index_for_point on line 5 must round-trip to line 5 UTF-16 offset"
    );

    // Jump to line 200, compose CJK IME preedit, and preserve lines 199 and 201.
    let rev_before = view.update(vcx, |v, cx| {
        let rev = if let Some(doc) = v.workspace.active_doc.as_mut() {
            doc.cursor_line = 200;
            doc.cursor_col = 4;
            doc.sync_cursor_state_from_line_col();
            doc.buffer.rev()
        } else {
            panic!("active doc missing");
        };
        let _ = v.select_editor_line(200);
        assert!(v.focus_input(InputTarget::EditorCanvas).is_ok());
        if let Some(doc) = v.workspace.active_doc.as_mut() {
            doc.cursor_col = 4;
            doc.sync_cursor_state_from_line_col();
        }
        cx.notify();
        rev
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let (marked, preedit_bounds) = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            v.replace_and_mark_text_in_range(None, "にほん", Some(3..3), window, cx);
            let m = must_some(v.marked_text_range(window, cx), "marked range on line 200");
            let anchor = must_some(v.ime_state.registered_bounds(), "line 200 anchor");
            let b = must_some(
                v.bounds_for_range(m.clone(), anchor, window, cx),
                "line 200 preedit bounds",
            );
            (m, b)
        })
    });
    assert_ime_bounds_inside(preedit_bounds, canvas_host, "line 200 preedit bounds");
    let rev_during = view.read_with(vcx, |v, _| {
        v.workspace.active_doc.as_ref().map(|d| d.buffer.rev())
    });
    assert_eq!(
        rev_during,
        Some(rev_before),
        "ephemeral IME preedit must not mutate committed BufferRev"
    );

    vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            v.replace_text_in_range(Some(marked), "日本", window, cx);
        });
    });

    let (l199, l200, l201) = view.read_with(vcx, |v, _| {
        let doc = must_some(v.workspace.active_doc.as_ref(), "active doc");
        let get_line = |idx: usize| -> String {
            doc.visible_lines(idx, 1)
                .into_iter()
                .next()
                .map(|(_, s)| s)
                .unwrap_or_default()
        };
        (get_line(199), get_line(200), get_line(201))
    });
    assert_eq!(l199, "let line_199 = 199;", "line 199 must stay untouched");
    assert_eq!(
        l200, "let 日本line_200 = 200;",
        "line 200 must insert committed IME text at column 4 and keep the suffix"
    );
    assert_eq!(l201, "let line_201 = 201;", "line 201 must stay untouched");

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn issue_1287_srx_text_input_caret_selection_clipboard_scroll_and_click() {
    let mut cx = TestAppContext::single();
    let (view, vcx) = open_test_view(&mut cx, None);

    view.update(vcx, |v, cx| {
        v.set_workspace_mode(WorkspaceMode::ThreadFirst);
        assert!(v.focus_input(InputTarget::ChatComposer).is_ok());
        v.oc.chat_composer.input.clear();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    // Type text via IME input handler; buffer must contain zero literal pipe characters.
    vcx.simulate_input("abcdef");
    let text_after_type = view.read_with(vcx, |v, _| v.oc.chat_composer.input.clone());
    assert_eq!(text_after_type, "abcdef");
    assert!(!text_after_type.contains('|'));

    // Move left twice, then Shift+Left twice to select "cd".
    view.update(vcx, |v, cx| {
        assert!(v.handle_key_input_full("left", None, false, false, false, false));
        assert!(v.handle_key_input_full("left", None, false, false, false, false));
        assert!(v.handle_key_input_full("left", None, false, false, true, false));
        assert!(v.handle_key_input_full("left", None, false, false, true, false));
        cx.notify();
    });
    let sel = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            must_some(v.selected_text_range(false, window, cx), "selected range")
        })
    });
    assert_eq!(sel.range, 2..4);
    assert!(sel.reversed);

    // Copy, cut, Home, paste at start, End, Cmd+A, Backspace.
    let copied = view.update(vcx, |v, _| v.copy_active_text_input_selection());
    assert_eq!(copied.as_deref(), Some("cd"));
    let cut = view.update(vcx, |v, cx| {
        let c = v.cut_active_text_input_selection();
        cx.notify();
        c
    });
    assert_eq!(cut.as_deref(), Some("cd"));
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.chat_composer.input.clone()),
        "abef"
    );

    view.update(vcx, |v, cx| {
        assert!(v.handle_key_input_full("home", None, false, false, false, false));
        assert_eq!(v.paste_into_active_text_input("cd").ok(), Some(true));
        cx.notify();
    });
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.chat_composer.input.clone()),
        "cdabef"
    );

    view.update(vcx, |v, cx| {
        assert!(v.handle_key_input_full("end", None, false, false, false, false));
        assert!(v.handle_key_input_full("a", None, false, true, false, false));
        assert!(v.handle_key_input_full("backspace", None, false, false, false, false));
        cx.notify();
    });
    assert_eq!(
        view.read_with(vcx, |v, _| v.oc.chat_composer.input.clone()),
        ""
    );

    // Horizontal scroll on text wider than input box, keeping IME bounds inside host.
    let long_prompt = "0123456789abcdef".repeat(12);
    view.update(vcx, |v, cx| {
        v.oc.chat_composer.input = long_prompt.clone();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();

    let host = must_some(
        vcx.debug_bounds("thread-composer-input"),
        "thread-composer-input bounds",
    );
    let anchor = must_some(
        view.read_with(vcx, |v, _| v.ime_state.registered_bounds()),
        "scrolled ChatComposer anchor",
    );
    let scroll_at_end = view.read_with(vcx, |v, _| {
        v.ime_state.slot_scroll_x(TextInputSlot::ChatComposer)
    });
    assert!(
        scroll_at_end > 0.0,
        "long text must scroll horizontally (got scroll_x={scroll_at_end})"
    );
    let end_caret_bounds = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            let s = must_some(v.selected_text_range(false, window, cx), "end sel");
            must_some(
                v.bounds_for_range(s.range, anchor, window, cx),
                "scrolled end caret bounds",
            )
        })
    });
    assert_ime_bounds_inside(end_caret_bounds, host, "scrolled caret bounds");

    // Pressing Home scrolls back to x = 0.
    view.update(vcx, |v, cx| {
        assert!(v.handle_key_input_full("home", None, false, false, false, false));
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let scroll_at_home = view.read_with(vcx, |v, _| {
        v.ime_state.slot_scroll_x(TextInputSlot::ChatComposer)
    });
    assert_eq!(scroll_at_home, 0.0, "Home must scroll back to x = 0");

    // Click near start vs further right places caret at distinct positions.
    view.update(vcx, |v, cx| {
        v.oc.chat_composer.input = "alpha beta gamma".to_owned();
        cx.notify();
    });
    vcx.run_until_parked();
    let _ = vcx.refresh();
    let left_pt = point(
        host.origin.x + px(10.0),
        host.origin.y + host.size.height * 0.5,
    );
    let right_pt = point(
        host.origin.x + px(90.0),
        host.origin.y + host.size.height * 0.5,
    );
    vcx.simulate_click(left_pt, Modifiers::none());
    vcx.run_until_parked();
    let left_sel = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            must_some(v.selected_text_range(false, window, cx), "left click sel")
        })
    });
    vcx.simulate_click(right_pt, Modifiers::none());
    vcx.run_until_parked();
    let right_sel = vcx.update(|window, cx| {
        view.update(cx, |v, cx| {
            must_some(v.selected_text_range(false, window, cx), "right click sel")
        })
    });
    assert!(
        right_sel.range.start > left_sel.range.start,
        "a click further right must advance the caret: left={left_sel:?} right={right_sel:?}"
    );

    // Multiline paste normalizes newlines without panicking shape_line, and BiDi overrides fail.
    view.update(vcx, |v, cx| {
        assert!(
            v.paste_into_active_text_input("line1\r\nline2\nline3")
                .is_ok()
        );
        assert!(!v.oc.chat_composer.input.contains('\n'));
        assert!(!v.oc.chat_composer.input.contains('\r'));
        assert!(v.paste_into_active_text_input("evil\u{202E}bidi").is_err());
        cx.notify();
    });
    vcx.run_until_parked();
    assert!(vcx.refresh().is_ok());

    // TV kiosk mode blocks single-line paste and cut mutations.
    let mut kiosk_view = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert!(kiosk_view.paste_into_active_text_input("blocked").is_err());
    assert!(kiosk_view.cut_active_text_input_selection().is_none());

    // SrxTextInput key navigation also works in Palette and SettingsSearch.
    view.update(vcx, |v, cx| {
        v.open_palette();
        v.palette_query = "theme".to_owned();
        assert!(v.handle_key_input_full("left", None, false, false, false, false));
        assert!(v.handle_key_input_full("left", None, false, false, true, false));
        assert!(v.handle_key_input_full("backspace", None, false, false, false, false));
        cx.notify();
    });
    assert_eq!(
        view.read_with(vcx, |v, _| v.palette_query.clone()),
        "thee",
        "Palette must delete selected char at caret via shared SrxTextInput"
    );

    view.update(vcx, |v, cx| {
        v.open_settings();
        v.settings_desk.search = "sandbox".to_owned();
        assert!(v.handle_key_input_full("home", None, false, false, false, false));
        assert!(v.handle_key_input_full("delete", None, false, false, false, false));
        cx.notify();
    });
    assert_eq!(
        view.read_with(vcx, |v, _| v.settings_desk.search.clone()),
        "andbox",
        "SettingsSearch must support Home + Delete via shared SrxTextInput"
    );
}
