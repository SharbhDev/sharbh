use super::*;
use gpui::px;
use srx_icons::theme::spec_for;

#[test]
fn all_themes_convert_to_valid_gpui_rgba() {
    for theme_id in ThemeId::ALL {
        for cvd_safe in [false, true] {
            let chrome = spec_for(theme_id, cvd_safe).chrome();
            for token in [
                chrome.bg_canvas,
                chrome.bg_recessed,
                chrome.bg_elevated,
                chrome.fg_primary,
                chrome.accent_primary,
                chrome.status_pass,
                chrome.status_warn,
                chrome.status_fail,
            ] {
                let color = rgba8_to_gpui(token);
                assert!((0.0..=1.0).contains(&color.r));
                assert!((0.0..=1.0).contains(&color.g));
                assert!((0.0..=1.0).contains(&color.b));
                assert!((0.0..=1.0).contains(&color.a));
            }
        }
    }
}

#[test]
fn desktop_view_cycles_themes_tabs_and_blocks_kiosk_mutations() {
    let mut view = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert!(!view.shell.is_cvd_safe());
    assert!(view.toggle_cvd_safe());
    assert!(view.shell.is_cvd_safe());
    let first_theme = view.cycle_theme();
    assert_ne!(first_theme, ThemeId::SharbhDark);
    assert!(view.shell.is_cvd_safe());
    assert!(!view.toggle_cvd_safe());
    assert!(!view.shell.is_cvd_safe());

    // TV kiosk mode blocks workspace morphing.
    assert_eq!(view.toggle_workspace_mode(), WorkspaceMode::ThreadFirst);
    let mut desktop = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(desktop.toggle_workspace_mode(), WorkspaceMode::IdeFull);
    assert_eq!(desktop.toggle_workspace_mode(), WorkspaceMode::ThreadFirst);

    view.open_stage_overlay(MainStageOverlay::Proposals);
    assert_eq!(view.active_stage_overlay, Some(MainStageOverlay::Proposals));
    assert_eq!(
        view.apply_active_proposal(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    view.discard_active_proposal();
    assert!(view.shell.proposal_review.is_none());

    view.toggle_review_sub_tab(ReviewSubTab::Approvals);
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Review);
    assert_eq!(view.review_sub_tab, ReviewSubTab::Approvals);

    assert_eq!(
        view.create_quick_worktree(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        view.spawn_shell_session(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        view.decide_approval("appr-1".to_owned(), true),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        view.resolve_gate("g-1".to_owned(), "approve".to_owned()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        view.create_pair_ticket(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        view.revoke_pair("dev-1".to_owned()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        view.send_session_input("ls\n".to_owned()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        view.kill_selected_session(),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn bounded_utf8_scrollback_trims_cleanly_on_char_boundary() {
    let mut buf = String::new();
    append_bounded_utf8(&mut buf, "abc你好世界🚀end", 12);
    assert!(buf.len() <= 12);
    assert!(buf.ends_with("end"));
    // Zero cap clears buffer cleanly.
    append_bounded_utf8(&mut buf, "more", 0);
    assert!(buf.is_empty());
}

#[test]
fn unified_diff_parser_and_diff_review_preserve_human_edits_and_undo() {
    let sample = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,2 +1,3 @@
 fn a() {}
+fn b() {}
diff --git a/src/main.rs b/src/main.rs
--- a/src/main.rs
+++ b/src/main.rs
@@ -1,2 +1,2 @@
-println!(\"old\");
+println!(\"new\");
";
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let parsed = view.load_unified_diff(sample);
    assert_eq!(parsed, 2);
    assert_eq!(view.shell.diff_review.hunks[0].path, "src/lib.rs");
    assert_eq!(view.shell.diff_review.hunks[1].path, "src/main.rs");

    // Mark a manual human edit hunk that Reject All must protect (INV-SURF-17).
    view.shell.diff_review.hunks.push(ReviewHunkEntry {
        path: "src/human.rs".to_owned(),
        text: "@@ -1 +1 @@\n+let keep = true;".to_owned(),
        is_human_edit: true,
        change_id: ChangeId([7u8; 16]),
    });
    assert_eq!(
        view.toggle_diff_scope(),
        DiffScopeMode::CumulativeUnreviewed
    );
    assert!(view.reject_all_agent_hunks().is_ok());
    assert_eq!(view.shell.diff_review.hunks.len(), 1);
    assert_eq!(view.shell.diff_review.hunks[0].path, "src/human.rs");
    assert!(view.shell.diff_review.active_toast.is_some());

    assert!(view.undo_reject_all().is_ok());
    assert_eq!(view.shell.diff_review.hunks.len(), 3);
    assert!(view.accept_selected_hunk().is_ok());
    assert_eq!(view.shell.diff_review.hunks.len(), 2);

    // TV kiosk mode rejects accept, reject-all, and undo mutations.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.load_unified_diff(sample);
    assert_eq!(
        kiosk.accept_selected_hunk(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.reject_all_agent_hunks(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(kiosk.undo_reject_all(), Err(SurfaceError::TvKioskReadOnly));
}

#[test]
fn diff_tokens_convert_across_all_22_themes() {
    for theme_id in ThemeId::ALL {
        for cvd_safe in [false, true] {
            let diff = spec_for(theme_id, cvd_safe).diff();
            for token in [
                diff.add_bg,
                diff.add_fg,
                diff.del_bg,
                diff.del_fg,
                diff.hunk_bg,
                diff.hunk_fg,
            ] {
                let color = rgba8_to_gpui(token);
                assert!((0.0..=1.0).contains(&color.r));
                assert!((0.0..=1.0).contains(&color.g));
                assert!((0.0..=1.0).contains(&color.b));
                assert!((0.0..=1.0).contains(&color.a));
            }
        }
    }
}

#[test]
fn desktop_view_report_redacts_paths_blocks_secrets_and_kiosk() {
    let mut desktop = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    desktop.open_stage_overlay(MainStageOverlay::Report);
    assert_eq!(desktop.active_stage_overlay, Some(MainStageOverlay::Report));

    let validation = desktop
        .draft_sanitized_report(
            "Crash in /Users/dev/repo".to_owned(),
            "Path /Users/dev/repo and home /Users/dev".to_owned(),
            "/Users/dev/repo",
            "/Users/dev",
        )
        .unwrap_or_else(|e| panic!("report draft failed: {e}"));
    let draft = desktop
        .active_report_draft
        .as_ref()
        .unwrap_or_else(|| panic!("expected stored draft"));
    assert_eq!(draft.title, "Crash in <REPO>");
    assert_eq!(draft.rendered_body, "Path <REPO> and home <HOME>");
    assert_eq!(validation.body_sha256, draft.body_sha256());

    let canary_err = desktop.draft_sanitized_report(
        "Leak test".to_owned(),
        "token=ghp_1234567890abcdef1234567890abcdef1234".to_owned(),
        "/Users/dev/repo",
        "/Users/dev",
    );
    assert_eq!(canary_err, Err(SurfaceError::SecretBlocked));

    desktop.clear_report_draft();
    assert!(desktop.active_report_draft.is_none());
    assert!(desktop.active_report_validation.is_none());

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.draft_sanitized_report(
            "Blocked".to_owned(),
            "Should deny on kiosk".to_owned(),
            "/Users/dev/repo",
            "/Users/dev",
        ),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let dir = std::env::temp_dir().join(format!("srx-gpui-srxcap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let report = desktop
        .export_srxcap_snapshot(&dir)
        .unwrap_or_else(|e| panic!("export srxcap failed: {e}"));
    assert!(report.bytes_written > 0);
    assert!(dir.join("desktop.srxcap").is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn desktop_view_workspace_explorer_editor_preview_and_kiosk() {
    let dir = std::env::temp_dir().join(format!("srx-gpui-ws-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    std::fs::write(dir.join("src/lib.rs"), "pub fn hi() {}\n")
        .unwrap_or_else(|e| panic!("write lib.rs: {e}"));
    std::fs::write(dir.join("README.md"), "# Title\nHello\n")
        .unwrap_or_else(|e| panic!("write README.md: {e}"));
    std::fs::write(dir.join("doc.pdf"), b"%PDF-2.0\n")
        .unwrap_or_else(|e| panic!("write doc.pdf: {e}"));

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(view.workspace.files.len(), 3);
    view.set_quick_open_query("lib".to_owned());
    assert_eq!(
        view.workspace.quick_open_results(5)[0].0.rel_path,
        "src/lib.rs"
    );

    view.open_workspace_file("src/lib.rs")
        .unwrap_or_else(|e| panic!("open lib.rs: {e}"));
    assert_eq!(view.active_stage_overlay, None);
    assert_eq!(view.search_active_document("hi"), 1);
    view.append_editor_note("// note")
        .unwrap_or_else(|e| panic!("append note: {e}"));
    let saved = view
        .save_active_document()
        .unwrap_or_else(|e| panic!("save: {e}"));
    assert!(saved > 0);
    assert!(
        std::fs::read_to_string(dir.join("src/lib.rs"))
            .unwrap_or_default()
            .contains("// note")
    );

    view.open_workspace_file("README.md")
        .unwrap_or_else(|e| panic!("open README.md: {e}"));
    assert_eq!(view.active_stage_overlay, None);
    view.open_active_in_preview()
        .unwrap_or_else(|e| panic!("preview README.md: {e}"));
    assert_eq!(view.active_stage_overlay, None);
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Media);

    view.open_workspace_file("doc.pdf")
        .unwrap_or_else(|e| panic!("open doc.pdf: {e}"));
    assert_eq!(view.active_stage_overlay, None);
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Media);

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk
        .open_workspace_file("src/lib.rs")
        .unwrap_or_else(|e| panic!("kiosk open: {e}"));
    assert_eq!(
        kiosk.append_editor_note("// blocked"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.save_active_document(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.revert_active_document(),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn desktop_view_interactive_keyboard_input_editor_quick_open_sessions_and_kiosk() {
    let dir = std::env::temp_dir().join(format!("srx-gpui-kbd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    std::fs::write(dir.join("src/app.rs"), "fn alpha() {}\nfn beta() {}\n")
        .unwrap_or_else(|e| panic!("write app.rs: {e}"));

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    // Cmd/Ctrl+P activates Jump Anywhere quick-open, typing filters, Enter opens top match.
    assert!(view.handle_key_input("p", Some("p"), true, false));
    assert_eq!(view.active_stage_overlay, None);
    assert_eq!(view.active_input, InputTarget::QuickOpen);
    for ch in ["a", "p", "p"] {
        assert!(view.handle_key_input(ch, Some(ch), false, false));
    }
    assert_eq!(view.workspace.quick_open_query, "app");
    assert!(view.handle_key_input("enter", None, false, false));
    assert_eq!(view.active_input, InputTarget::None);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/app.rs")
    );

    // Select line 0, edit interactively, move down with arrow, save via Ctrl+S.
    view.select_editor_line(0)
        .unwrap_or_else(|e| panic!("select line 0: {e}"));
    assert_eq!(view.active_input, InputTarget::EditorLine);
    assert!(view.handle_key_input("k", Some("k"), true, false)); // clear buffer
    assert_eq!(view.editor_line_buf, "");
    for (k, c) in [("f", "f"), ("n", "n"), ("space", " "), ("x", "x")] {
        assert!(view.handle_key_input(k, Some(c), false, false));
    }
    assert!(view.handle_key_input("backspace", None, false, false));
    assert!(view.handle_key_input("y", Some("y"), false, false));
    assert!(view.handle_key_input("enter", None, false, false));
    assert!(view.handle_key_input("s", Some("s"), true, false));
    assert!(
        std::fs::read_to_string(dir.join("src/app.rs"))
            .unwrap_or_default()
            .starts_with("fn y\n")
    );
    assert!(view.handle_key_input("down", None, false, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(1)
    );
    assert!(view.handle_key_input("escape", None, false, false));
    assert_eq!(view.active_input, InputTarget::None);

    // Session command input captures typing and clears on Escape.
    view.focus_input(InputTarget::SessionCommand)
        .unwrap_or_else(|e| panic!("focus session cmd: {e}"));
    assert!(view.handle_key_input("l", Some("l"), false, false));
    assert!(view.handle_key_input("s", Some("s"), false, false));
    assert_eq!(view.session_input_buf, "ls");
    assert!(view.handle_key_input("backspace", None, false, false));
    assert_eq!(view.session_input_buf, "l");
    assert!(view.handle_key_input("escape", None, false, false));

    // TV kiosk blocks mutating input focus and key handling.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(
        kiosk.focus_input(InputTarget::EditorLine),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.focus_input(InputTarget::SessionCommand),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.submit_session_command(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert!(kiosk.focus_input(InputTarget::QuickOpen).is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn desktop_view_workspace_search_and_editor_find_shortcuts() {
    let dir = std::env::temp_dir().join(format!("srx-gpui-ws-search-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    std::fs::write(
        dir.join("src/main.rs"),
        "fn main() {\n    let target = \"Needle\";\n    let _ = target;\n}\n",
    )
    .unwrap_or_else(|e| panic!("write main.rs: {e}"));
    std::fs::write(dir.join("src/util.rs"), "pub fn needle() -> usize { 1 }\n")
        .unwrap_or_else(|e| panic!("write util.rs: {e}"));

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    // Cmd/Ctrl+Shift+F activates WorkspaceSearch and Enter runs FsWorkspaceSource search.
    assert!(view.handle_key_input_with_modifiers("f", Some("f"), true, false, true));
    assert_eq!(view.active_stage_overlay, None);
    assert_eq!(view.active_input, InputTarget::WorkspaceSearch);
    for ch in ["n", "e", "e", "d", "l", "e"] {
        assert!(view.handle_key_input_with_modifiers(ch, Some(ch), false, false, false));
    }
    assert!(view.handle_key_input_with_modifiers("enter", None, false, false, false));
    assert_eq!(view.workspace.workspace_search_matches.len(), 2);

    // Toggling case sensitivity narrows results to exact-case match only.
    assert!(view.toggle_workspace_search_case());
    assert_eq!(view.workspace.workspace_search_matches.len(), 1);
    assert_eq!(
        view.workspace.workspace_search_matches[0].rel_path,
        "src/util.rs"
    );
    assert!(!view.toggle_workspace_search_case());

    // Clicking a hit opens the file and selects the matching line (0-based cursor).
    let main_idx = view
        .workspace
        .workspace_search_matches
        .iter()
        .position(|m| m.rel_path == "src/main.rs")
        .unwrap_or_else(|| panic!("expected src/main.rs hit"));
    view.open_workspace_search_hit(main_idx)
        .unwrap_or_else(|e| panic!("open hit: {e}"));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| (d.rel_path.as_str(), d.cursor_line)),
        Some(("src/main.rs", 1))
    );

    // Cmd/Ctrl+F activates EditorFind and cycles through matches on repeated Enter.
    assert!(view.handle_key_input_with_modifiers("f", Some("f"), true, false, false));
    assert_eq!(view.active_input, InputTarget::EditorFind);
    for ch in ["t", "a", "r", "g", "e", "t"] {
        assert!(view.handle_key_input_with_modifiers(ch, Some(ch), false, false, false));
    }
    assert!(view.handle_key_input_with_modifiers("enter", None, false, false, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(1)
    );
    assert!(view.handle_key_input_with_modifiers("enter", None, false, false, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(2)
    );

    // TV kiosk permits read-only WorkspaceSearch and EditorFind focus.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.focus_input(InputTarget::WorkspaceSearch).is_ok());
    assert!(kiosk.focus_input(InputTarget::EditorFind).is_ok());
    assert!(kiosk.handle_key_input_with_modifiers("f", Some("f"), true, false, true));
    assert_eq!(kiosk.active_input, InputTarget::WorkspaceSearch);
    kiosk.workspace.workspace_search_query = "needle".to_owned();
    assert_eq!(kiosk.run_workspace_search(), Ok(2));
    kiosk
        .open_workspace_search_hit(main_idx)
        .unwrap_or_else(|e| panic!("kiosk open hit: {e}"));
    assert_eq!(kiosk.active_input, InputTarget::None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn workspace_search_status_counts_files_with_matches() {
    let dir = std::env::temp_dir().join(format!("srx-ui-search-status-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("hit.rs"), "fn needle() { needle(); }\n").is_ok());
    assert!(std::fs::write(dir.join("miss_a.rs"), "fn other() {}\n").is_ok());
    assert!(std::fs::write(dir.join("miss_b.rs"), "fn third() {}\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.workspace.workspace_search_query = "needle".to_owned();
    assert_eq!(view.run_workspace_search(), Ok(2));
    assert_eq!(view.status_message, "Found 2 matches in 1 file.");

    view.workspace.workspace_search_query = "third".to_owned();
    assert_eq!(view.run_workspace_search(), Ok(1));
    assert_eq!(view.status_message, "Found 1 match in 1 file.");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn desktop_view_cycles_font_profiles_with_safe_fallback() {
    let mut view = SharbhDesktopView::with_workspace_and_fonts(
        None,
        None,
        false,
        ThemeId::SharbhDark,
        false,
        Some("sharbh-nf"),
        &[],
    );
    assert_eq!(
        view.shell.font_profile().requested,
        DesktopFontProfile::SharbhNf
    );
    assert_eq!(
        view.shell.font_profile().effective,
        DesktopFontProfile::SystemNative
    );
    assert!(view.status_message.contains("fallback:"));

    assert_eq!(
        view.cycle_font_profile(&[]),
        DesktopFontProfile::SystemNative
    );
    assert_eq!(
        view.shell.font_profile().requested,
        DesktopFontProfile::SharbhNfMono
    );
    assert_eq!(
        view.cycle_font_profile(&[]),
        DesktopFontProfile::SystemNative
    );
    assert_eq!(
        view.shell.font_profile().requested,
        DesktopFontProfile::SharbhGo
    );
    assert_eq!(
        view.cycle_font_profile(&[]),
        DesktopFontProfile::SystemNative
    );
    assert_eq!(
        view.shell.font_profile().requested,
        DesktopFontProfile::SystemNative
    );
    assert!(view.status_message.contains("Font: system-native"));
}

#[test]
fn desktop_view_live_terminal_drawer_shortcuts_and_kiosk_guard() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(!view.terminal_drawer_open);
    assert!(view.sidebar_collapsed);
    assert_eq!(view.active_stage_overlay, None);

    // Cmd/Ctrl+B toggles the sidebar cleanly.
    assert!(view.handle_key_input_with_modifiers("b", Some("b"), true, false, false));
    assert!(!view.sidebar_collapsed);
    assert!(view.handle_key_input_with_modifiers("b", Some("b"), true, false, false));
    assert!(view.sidebar_collapsed);

    // Ctrl+` opens & focuses TerminalLive when closed; Cmd+` hides it; Ctrl+J reopens it.
    assert!(view.handle_key_input_with_modifiers("`", Some("`"), true, false, false));
    assert_eq!(view.active_input, InputTarget::TerminalLive);
    assert!(view.terminal_drawer_open);
    assert!(view.handle_key_input_with_modifiers("`", Some("`"), false, true, false));
    assert!(!view.terminal_drawer_open);
    assert_eq!(view.active_input, InputTarget::None);
    assert!(view.handle_key_input_with_modifiers("j", Some("j"), true, false, false));
    assert!(view.terminal_drawer_open);
    assert_eq!(view.active_input, InputTarget::TerminalLive);

    // Stream polling stays fast (50 ms) while drawer is open with a selected session.
    view.streaming_enabled = true;
    view.selected_session = Some("s-1".to_owned());
    view.active_stage_overlay = None;
    assert_eq!(view.stream_interval_ms(), None);

    // TV kiosk blocks TerminalLive focus and drawer mutations.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert!(!kiosk.terminal_drawer_open);
    assert_eq!(
        kiosk.focus_input(InputTarget::TerminalLive),
        Err(SurfaceError::TvKioskReadOnly)
    );
    kiosk.bootstrap_interactive_window();
    assert!(!kiosk.terminal_drawer_open);
}

#[test]
fn desktop_workbench_palette_settings_splits_and_raw_ctrl_pty() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(!view.terminal_drawer_open);
    assert!(!view.inspector_open);

    // Cmd+K opens palette, filters entries, and Escape restores prior focus.
    view.active_input = InputTarget::TerminalLive;
    assert!(view.handle_key_input_with_modifiers("k", Some("k"), false, true, false));
    assert!(view.palette_open);
    assert!(view.handle_key_input_with_modifiers("d", Some("d"), false, false, false));
    assert!(view.handle_key_input_with_modifiers("i", Some("i"), false, false, false));
    assert!(
        view.filtered_palette_entries()
            .iter()
            .any(|(lbl, _, _)| lbl.contains("Diff"))
    );
    assert!(view.handle_key_input_with_modifiers("escape", None, false, false, false));
    assert!(!view.palette_open);
    assert_eq!(view.active_input, InputTarget::TerminalLive);

    // Inside TerminalLive, unshifted Ctrl+K and Ctrl+P do NOT hijack palette or quick-open.
    assert!(view.handle_key_input_with_modifiers("k", Some("k"), true, false, false));
    assert!(!view.palette_open);
    assert!(view.handle_key_input_with_modifiers("p", Some("p"), true, false, false));
    assert_eq!(view.active_input, InputTarget::TerminalLive);

    // Cmd+\ cycles center split modes cleanly from CodeOnly.
    assert!(view.handle_key_input_with_modifiers("\\", Some("\\"), false, true, false));
    assert!(
        view.terminal_drawer_open
            && !view.terminal_maximized
            && view.terminal_split_axis == srx_kit::PaneSplitAxis::Horizontal
    );
    assert_eq!(view.cycle_center_split(), "stacked");
    assert_eq!(view.cycle_center_split(), "terminal_only");
    assert_eq!(view.cycle_center_split(), "code_only");

    // Cmd+, opens Settings and Escape closes it.
    assert!(view.handle_key_input_with_modifiers(",", Some(","), false, true, false));
    assert!(view.settings_open);
    assert!(view.handle_key_input_with_modifiers("escape", None, false, false, false));
    assert!(!view.settings_open);

    // TV kiosk blocks resize_selected_session and paste_into_terminal.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.resize_selected_session(100, 40),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.paste_into_terminal("echo hi"),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn desktop_attach_slash_inserts_workspace_reference() {
    let dir = std::env::temp_dir().join(format!("srx-ui-attach-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(dir.join("src/foo.rs"), "pub fn foo() {}\n")
        .unwrap_or_else(|e| panic!("write: {e}"));
    std::fs::write(dir.join(".env"), "KEY=secret\n").unwrap_or_else(|e| panic!("write env: {e}"));

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.workspace = WorkspaceWorkbenchState::new(Some(dir.clone()));
    assert!(view.focus_input(InputTarget::ChatComposer).is_ok());

    // A real workspace file is added as the same `@` reference the typeahead
    // inserts, with a trailing space, and the box stays active. Nothing is sent.
    view.oc.chat_composer.input = "/attach src/foo.rs".to_owned();
    view.submit_chat_composer_live();
    assert_eq!(view.oc.chat_composer.input, "@src/foo.rs ");
    assert!(
        !view.status_message.contains("Attached"),
        "no false attached claim: {:?}",
        view.status_message
    );
    assert!(
        view.status_message
            .contains("Added src/foo.rs to your message"),
        "status: {:?}",
        view.status_message
    );

    // A missing file keeps the user's text in the box.
    view.oc.chat_composer.input = "/attach src/missing.rs".to_owned();
    view.submit_chat_composer_live();
    assert_eq!(view.oc.chat_composer.input, "/attach src/missing.rs");
    assert!(
        view.status_message
            .contains("File not found in the workspace"),
        "status: {:?}",
        view.status_message
    );

    // A protected or secret file uses the shared sensitive-path rule.
    view.oc.chat_composer.input = "/attach .env".to_owned();
    view.submit_chat_composer_live();
    assert_eq!(view.oc.chat_composer.input, "/attach .env");
    assert!(
        view.status_message.contains("Protected file blocked"),
        "status: {:?}",
        view.status_message
    );

    // A path that escapes the workspace is blocked, not read.
    view.oc.chat_composer.input = "/attach ../escape.txt".to_owned();
    view.submit_chat_composer_live();
    assert!(
        view.status_message.contains("blocked"),
        "status: {:?}",
        view.status_message
    );

    // `/attach` alone explains how to use it.
    view.oc.chat_composer.input = "/attach".to_owned();
    view.submit_chat_composer_live();
    assert!(
        view.status_message.contains("Use /attach <file>"),
        "status: {:?}",
        view.status_message
    );

    // With a pasted chip, `/attach` is caught and the chip is kept, not sent.
    let big = "a".repeat(5000);
    assert!(view.paste_into_chat_composer(&big).unwrap_or(false));
    assert_eq!(view.chat_composer_model.chips().len(), 1);
    view.oc.chat_composer.input = "/attach src/foo.rs".to_owned();
    view.submit_chat_composer_live();
    assert_eq!(view.oc.chat_composer.input, "@src/foo.rs ");
    assert_eq!(
        view.chat_composer_model.chips().len(),
        1,
        "attach with a chip must keep the chip"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
#[test]
fn desktop_view_antigravity_chat_inline_cmd_and_tab_shortcuts() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(view.focus_input(InputTarget::ChatComposer).is_ok());
    for ch in "/plan refactor router".chars() {
        let s = ch.to_string();
        assert!(view.handle_key_input_with_modifiers(&s, Some(&s), false, false, false));
    }
    assert!(view.handle_key_input_with_modifiers("enter", None, false, false, false));
    assert_eq!(view.oc.chat_composer.active_mode, srx_kit::ChatMode::Plan);

    let before_chat = view.oc.chat_messages.len();
    view.oc.chat_composer.input = "/btw check ttl".to_owned();
    assert!(view.handle_key_input_with_modifiers("enter", None, false, false, false));
    assert_eq!(view.oc.chat_messages.len(), before_chat);
    assert!(view.oc.btw_drawer_open);
    assert_eq!(view.oc.btw_drawer.len(), 1);

    let tmp = std::env::temp_dir().join(format!("srx-ui-ag-ide-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(std::fs::create_dir_all(tmp.join("src")).is_ok());
    assert!(std::fs::write(tmp.join("src/lib.rs"), "pub fn greet() {}\n").is_ok());
    view.workspace = WorkspaceWorkbenchState::new(Some(tmp.clone()));
    assert!(view.open_workspace_file("src/lib.rs").is_ok());
    assert!(
        view.ide_assist
            .code_lenses
            .iter()
            .any(|l| l.symbol_name == "greet")
    );

    let rev = match view.workspace.active_doc.as_ref() {
        Some(doc) => doc.buffer.rev(),
        None => panic!("active doc missing"),
    };
    view.ide_assist.ide_completion.propose_inline(
        srx_editor::ByteOffset(16),
        0,
        "/*a*/ /*b*/",
        rev,
    );
    assert!(view.handle_key_input_with_modifiers("right", None, true, false, false));
    assert!(
        view.workspace
            .active_doc
            .as_ref()
            .is_some_and(|doc| doc.dirty)
    );
    assert!(view.handle_key_input_with_modifiers("escape", None, false, false, false));
    assert!(!view.ide_assist.ide_completion.is_active());

    assert!(view.handle_key_input_with_modifiers("i", Some("i"), false, true, false));
    assert_eq!(view.active_input, InputTarget::InlineCommand);
    for ch in "add docs".chars() {
        let s = ch.to_string();
        assert!(view.handle_key_input_with_modifiers(&s, Some(&s), false, false, false));
    }
    assert!(view.handle_key_input_with_modifiers("enter", None, false, false, false));
    assert_eq!(
        view.ide_assist.inline_command.as_ref().map(|ic| ic.status),
        Some(srx_editor::InlineCommandStatus::Failed)
    );
    assert!(view.status_message.contains("offline"));
    assert!(
        !view
            .workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .unwrap_or_default()
            .contains("TODO(inline)")
    );
    assert!(
        view.stage_deterministic_inline_quickfix("add docs", "/// Docs.\n".to_owned())
            .is_ok()
    );
    assert_eq!(
        view.ide_assist.inline_command.as_ref().map(|ic| ic.status),
        Some(srx_editor::InlineCommandStatus::Previewing)
    );
    view.ide_accept_inline_command();
    assert!(view.ide_assist.inline_command.is_none());
    assert!(view.ide_assist.last_inline_checkpoint.is_some());
    view.ide_undo_inline_command();
    assert!(view.ide_assist.last_inline_checkpoint.is_none());

    view.ide_assist.inline_diff = Some(srx_editor::InlineDiffOverlay::from_texts(
        "pub fn greet() {}\n",
        "pub fn greet_all() {}\n",
    ));
    if let Some(ref mut ov) = view.ide_assist.inline_diff {
        let _ = ov.accept_hunk(0);
    }
    view.ide_apply_inline_diff();
    assert!(view.ide_assist.inline_diff.is_none());

    assert!(view.focus_input(InputTarget::ChatComposer).is_ok());
    view.oc.chat_composer.input = "/pl".to_owned();
    assert!(view.handle_key_input_with_modifiers("tab", None, false, false, false));
    assert_eq!(view.oc.chat_composer.input, "/plan ");

    let _ = std::fs::remove_dir_all(&tmp);

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.focus_input(InputTarget::ChatComposer),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.focus_input(InputTarget::InlineCommand),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.focus_input(InputTarget::SchedulePrompt),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn desktop_at_mention_finds_file_beyond_first_128() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let entry = |p: &str| crate::workspace::WorkspaceFileEntry {
        rel_path: p.to_owned(),
        size_bytes: 10,
        preview_kind: crate::workspace::FilePreviewKind::Code,
    };
    let mut files: Vec<_> = (0..200)
        .map(|i| entry(&format!("src/f{i:03}.rs")))
        .collect();
    files.push(entry("src/zqxtarget.rs"));
    view.workspace.files = files;
    assert!(view.focus_input(InputTarget::ChatComposer).is_ok());

    // The only `zqx` match sits past the old 128-file search window; Tab must still find it.
    view.oc.chat_composer.input = "@zqx".to_owned();
    assert!(view.handle_key_input_with_modifiers("tab", None, false, false, false));
    assert_eq!(view.oc.chat_composer.input, "@src/zqxtarget.rs ");
}

#[test]
fn desktop_at_mention_list_navigates_applies_and_excludes_secrets() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let entry = |p: &str| crate::workspace::WorkspaceFileEntry {
        rel_path: p.to_owned(),
        size_bytes: 10,
        preview_kind: crate::workspace::FilePreviewKind::Code,
    };
    view.workspace.files = vec![
        entry("src/router.rs"),
        entry("src/router_test.rs"),
        entry(".env"),
        entry("keys/id_ed25519"),
    ];
    assert!(view.focus_input(InputTarget::ChatComposer).is_ok());

    // Typing `@rou` opens the list with both matches, the first marked.
    view.oc.chat_composer.input = "@rou".to_owned();
    let Some((cands, sel)) = view.oc_mention_list() else {
        panic!("list open");
    };
    assert_eq!(sel, 0);
    assert!(cands.contains(&"@src/router.rs".to_owned()));
    assert!(cands.contains(&"@src/router_test.rs".to_owned()));

    // Arrow down moves the selection; Enter chooses it and sends nothing.
    assert!(view.handle_key_input_with_modifiers("down", None, false, false, false));
    let Some((_, sel_after)) = view.oc_mention_list() else {
        panic!("still open");
    };
    assert_eq!(sel_after, 1);
    assert!(view.handle_key_input_with_modifiers("enter", None, false, false, false));
    assert_eq!(view.oc.chat_composer.input, "@src/router_test.rs ");

    // Protected or secret files never appear in the list.
    view.oc.chat_composer.input = "@env".to_owned();
    assert!(view.oc_mention_list().is_none());
    view.oc.chat_composer.input = "@id_ed".to_owned();
    assert!(view.oc_mention_list().is_none());

    // An email address or `@` in the middle of a word does not open the list.
    view.oc.chat_composer.input = "ping user@example.com".to_owned();
    assert!(view.oc_mention_list().is_none());

    // Esc closes the list for the current query without changing the text.
    view.oc.chat_composer.input = "@rou".to_owned();
    assert!(view.oc_mention_list().is_some());
    assert!(view.handle_key_input_with_modifiers("escape", None, false, false, false));
    assert_eq!(view.oc.chat_composer.input, "@rou");
    assert!(view.oc_mention_list().is_none());
}

#[test]
fn desktop_at_mention_enter_sends_a_complete_path_and_typing_resets_the_mark() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let entry = |p: &str| crate::workspace::WorkspaceFileEntry {
        rel_path: p.to_owned(),
        size_bytes: 10,
        preview_kind: crate::workspace::FilePreviewKind::Code,
    };
    view.workspace.files = vec![
        entry("src/router.rs"),
        entry("src/router.rs.md"),
        entry("src/route_map.rs"),
    ];
    assert!(view.focus_input(InputTarget::ChatComposer).is_ok());

    // Typing after an arrow key marks the first match of the new text again.
    view.oc.chat_composer.input = "@rout".to_owned();
    assert!(view.handle_key_input_with_modifiers("down", None, false, false, false));
    assert_eq!(view.oc_mention_list().map(|(_, sel)| sel), Some(1));
    view.oc.chat_composer.input = "@route".to_owned();
    assert_eq!(view.oc_mention_list().map(|(_, sel)| sel), Some(0));

    // Enter on a path that the user typed in full does not insert it again.
    view.oc.chat_composer.input = "explain @src/router.rs".to_owned();
    assert!(view.handle_key_input_with_modifiers("enter", None, false, false, false));
    assert_ne!(view.oc.chat_composer.input, "explain @src/router.rs ");

    // Tab still completes it.
    view.oc.chat_composer.input = "explain @src/router.rs".to_owned();
    assert!(view.handle_key_input_with_modifiers("tab", None, false, false, false));
    assert_eq!(view.oc.chat_composer.input, "explain @src/router.rs ");
}

#[test]
fn workbench_layout_persists_resizes_and_hides_legacy_aux_by_default() {
    use crate::gpui::splits::ResizeHandle;

    let dir = std::env::temp_dir().join(format!("srx-ui-layout-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());

    let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
    assert_eq!(view.rail_width_px, DEFAULT_RAIL_WIDTH_PX);
    assert_eq!(view.inspector_width_px, DEFAULT_INSPECTOR_WIDTH_PX);
    assert_eq!(view.split_ratio, DEFAULT_SPLIT_RATIO);

    view.begin_resize(ResizeHandle::Rail, point(px(1000.0), px(100.0)));
    assert!(view.update_resize(point(px(300.0), px(100.0))));
    assert_eq!(view.rail_width_px, MAX_RAIL_WIDTH_PX);
    assert!(view.finish_resize());

    view.begin_resize(ResizeHandle::Inspector, point(px(300.0), px(100.0)));
    assert!(view.update_resize(point(px(400.0), px(100.0))));
    assert_eq!(
        view.inspector_width_px,
        (DEFAULT_INSPECTOR_WIDTH_PX + 100.0).min(MAX_INSPECTOR_WIDTH_PX)
    );
    assert!(view.finish_resize());

    view.center_stage_size_px = (1000.0, 600.0);
    view.begin_resize(ResizeHandle::CenterSplit, point(px(500.0), px(100.0)));
    assert!(view.update_resize(point(px(650.0), px(100.0))));
    assert!((view.split_ratio - 0.65).abs() < 0.001);
    assert!(view.finish_resize());

    view.cycle_center_split();
    view.toggle_review_sub_tab(ReviewSubTab::Diff);

    assert!(dir.join(WORKBENCH_LAYOUT_V2_FILENAME).exists());
    assert!(!dir.join(WORKBENCH_LAYOUT_FILENAME).exists());

    let reloaded = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
    assert_eq!(reloaded.rail_width_px, MAX_RAIL_WIDTH_PX);
    assert_eq!(
        reloaded.inspector_width_px,
        (DEFAULT_INSPECTOR_WIDTH_PX + 100.0).min(MAX_INSPECTOR_WIDTH_PX)
    );
    assert!((reloaded.split_ratio - 0.65).abs() < 0.001);
    assert!(!reloaded.terminal_drawer_open);
    // Wave 3 cold-start rule: drawers always start closed while active tool persists.
    assert!(!reloaded.inspector_open);
    assert!(!reloaded.terminal_drawer_open);
    assert_eq!(reloaded.active_drawer_tool, srx_kit::ToolId::Review);
    assert_eq!(reloaded.review_sub_tab, ReviewSubTab::Diff);

    // Reset restores defaults and persists them.
    let mut reset_view = reloaded;
    reset_view.reset_resize(ResizeHandle::Rail);
    assert_eq!(reset_view.rail_width_px, DEFAULT_RAIL_WIDTH_PX);
    let after_reset = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
    assert_eq!(after_reset.rail_width_px, DEFAULT_RAIL_WIDTH_PX);

    let _ = std::fs::remove_dir_all(&dir);

    // Kiosk TV must never persist workbench-layout.v1.json or workbench-layout.v2.json.
    let kdir = std::env::temp_dir().join(format!("srx-ui-layout-kiosk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&kdir);
    assert!(std::fs::create_dir_all(&kdir).is_ok());
    let mut kiosk = SharbhDesktopView::new(Some(kdir.clone()), true, ThemeId::SharbhDark, false);
    kiosk.toggle_review_sub_tab(ReviewSubTab::Plan);
    kiosk.persist_workbench_layout();
    assert!(!kdir.join(WORKBENCH_LAYOUT_FILENAME).exists());
    assert!(!kdir.join(WORKBENCH_LAYOUT_V2_FILENAME).exists());
    let _ = std::fs::remove_dir_all(&kdir);
}

#[test]
fn workbench_layout_v2_migrates_from_v1_readonly_in_desktop_view() {
    let dir = std::env::temp_dir().join(format!("srx-ui-layout-v2-mig-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());

    let v1_path = dir.join(WORKBENCH_LAYOUT_FILENAME);
    let v2_path = dir.join(WORKBENCH_LAYOUT_V2_FILENAME);
    let v1 = WorkbenchLayoutV1 {
        schema_ver: crate::state::WORKBENCH_LAYOUT_SCHEMA_VER,
        rail_width_px: 312.0,
        rail_collapsed: false,
        inspector_width_px: 360.0,
        inspector_open: true,
        inspector_tab: "plugins".to_owned(),
        center_split: "side_by_side".to_owned(),
        split_ratio: 0.62,
        bottom_drawer_tab: "terminal".to_owned(),
    };
    assert!(crate::state::save_workbench_layout_file(&v1_path, &v1).is_ok());
    let orig_v1_bytes = std::fs::read(&v1_path).unwrap_or_else(|e| panic!("read v1: {e}"));

    let view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
    assert_eq!(view.rail_width_px, 312.0);
    assert!(!view.sidebar_collapsed);
    assert_eq!(view.inspector_width_px, 360.0);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Plugins);
    assert!((view.split_ratio - 0.62).abs() < 0.001);
    // Cold start keeps drawers forced closed even when migrating from open v1.
    assert!(!view.inspector_open);
    assert!(!view.terminal_drawer_open);

    view.persist_workbench_layout();
    assert!(v2_path.exists());
    let after_v1_bytes = std::fs::read(&v1_path).unwrap_or_else(|e| panic!("read v1 after: {e}"));
    assert_eq!(orig_v1_bytes, after_v1_bytes);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn daemon_worker_snapshot_apply_updates_state_and_evicts_dead_sessions() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.terminal_emulators
        .insert("stale-s".to_owned(), TerminalScreen::new(80, 24));
    view.session_cursors.insert("stale-s".to_owned(), 42);
    view.selected_session = Some("stale-s".to_owned());

    let snap = DesktopLiveState {
        connected: true,
        pending_approval_count: 2,
        sessions: vec![srx_proto::LiveSessionInfo {
            session_id: "live-s".to_owned(),
            worktree_id: None,
            cwd: "/tmp".to_owned(),
            program: "/bin/sh".to_owned(),
            pid: 1234,
            cols: 80,
            rows: 24,
            last_seq: 1,
            alive: true,
            exit_code: None,
            created_ns: 1,
        }],
        ..DesktopLiveState::default()
    };
    view.apply_daemon_snapshot(snap);

    assert!(view.shell.live_state().connected);
    assert!(!view.shell.boot_state.daemon_attach_deferred);
    assert!(!view.terminal_emulators.contains_key("stale-s"));
    assert!(!view.session_cursors.contains_key("stale-s"));
    assert_eq!(view.selected_session.as_deref(), Some("live-s"));
    assert!(view.status_message.contains("2 approvals"));
}

#[test]
fn hunk_change_id_is_stable_when_earlier_hunk_removed() {
    let two_hunks = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,2 +1,2 @@
-old_one
+new_one
@@ -10,2 +10,2 @@
-old_two
+new_two
";
    let only_second = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -10,2 +10,2 @@
-old_two
+new_two
";
    let parsed_two = parse_unified_diff_hunks(two_hunks);
    let parsed_one = parse_unified_diff_hunks(only_second);
    assert_eq!(parsed_two.len(), 2);
    assert_eq!(parsed_one.len(), 1);
    assert_eq!(parsed_two[1].change_id, parsed_one[0].change_id);
}

#[test]
fn diff_review_keeps_changed_lines_that_look_like_file_headers() {
    // A removed SQL or Lua comment is a `--- ` line, and an added `++ ` line is `+++ `.
    let hunk =
        "@@ -1,2 +1,2 @@\n--- Creates the users table.\n+++ done\n CREATE TABLE users (id INT);";
    let diff = format!(
        "diff --git a/schema.sql b/schema.sql\n--- a/schema.sql\n+++ b/schema.sql\n{hunk}\n@@ -9 +9 @@\n-a\n+b\n"
    );
    let (hunks, headers, truncated) = crate::gpui::state::parse_unified_diff_with_headers(&diff);
    assert!(!truncated);
    assert_eq!(hunks.len(), 2);
    assert_eq!(hunks[0].text, hunk);
    for entry in &hunks {
        assert_eq!(entry.path, "schema.sql");
        assert_eq!(
            headers.get(&entry.change_id.0),
            Some(&("--- a/schema.sql".to_owned(), "+++ b/schema.sql".to_owned()))
        );
    }
}

#[test]
fn thread_cards_provenance_and_fork_preserve_history_and_block_kiosk() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.oc.chat_composer.input = "Add retry backoff".to_owned();
    let _ = view.oc.submit_chat_composer();
    let Some((prompt_turn, prompt_title)) = view.oc.latest_prompt_turn() else {
        panic!("prompt card must exist");
    };
    assert!(prompt_title.contains("Add retry backoff"));

    let diff = "\
diff --git a/src/net.rs b/src/net.rs
--- a/src/net.rs
+++ b/src/net.rs
@@ -1,1 +1,1 @@
-let retries = 0;
+let retries = 3;
";
    assert_eq!(view.load_unified_diff(diff), 1);
    let cid = view.shell.diff_review.hunks[0].change_id;
    assert_eq!(
        view.oc.provenance_for(&cid).map(|p| p.turn_id),
        Some(prompt_turn)
    );
    view.set_workspace_mode(WorkspaceMode::IdeFull);
    assert_eq!(view.jump_to_change_provenance(cid), Some(prompt_turn));
    assert_eq!(view.shell.layout.mode, WorkspaceMode::ThreadFirst);
    assert_eq!(view.oc.selected_turn_id, Some(prompt_turn));

    let Ok(fork) = view.fork_thread_at_card(prompt_turn, false) else {
        panic!("fork should succeed");
    };
    assert_eq!(fork.source_turn_id, prompt_turn);
    assert!(view.oc.thread_cards.last().is_some_and(|c| {
        c.kind == srx_kit::ThreadCardKind::Handoff && c.forked_from_turn == Some(prompt_turn)
    }));

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.fork_thread_at_card(1, false),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn workspace_morph_50_cycles_preserves_workbench_state() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.open_tabs = vec!["Cargo.toml".to_owned(), "src/lib.rs".to_owned()];
    view.selected_worktree = Some("wt-1".to_owned());
    view.selected_session = Some("sess-1".to_owned());
    view.toggle_dir_collapsed("crates");
    let card_count = view.oc.thread_cards.len();

    for _ in 0..50 {
        let _ = view.toggle_workspace_mode();
    }
    assert_eq!(view.shell.layout.mode, WorkspaceMode::ThreadFirst);
    assert_eq!(view.open_tabs.len(), 2);
    assert_eq!(view.selected_worktree.as_deref(), Some("wt-1"));
    assert_eq!(view.selected_session.as_deref(), Some("sess-1"));
    assert!(view.collapsed_dirs.contains("crates"));
    assert_eq!(view.oc.thread_cards.len(), card_count);
}

#[test]
fn approval_capsule_blocks_escape_with_hint_and_minimizes_on_alt_a() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.active_input = InputTarget::TerminalLive;

    assert!(view.handle_key_input_full("a", Some("a"), false, false, false, true));
    assert!(view.approval_capsule_open);
    assert!(view.shell.overlays.contains(OverlayKind::ApprovalCard));
    assert!(!view.approval_esc_hint_visible);

    // Esc MUST stay blocked and surface the ASD-STE100 micro-hint.
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.approval_capsule_open);
    assert!(view.approval_esc_hint_visible);
    assert_eq!(
        view.status_message,
        crate::gpui::capsule::APPROVAL_ESC_MICRO_HINT
    );

    // Alt+A minimizes back to the beacon and restores prior terminal focus.
    assert!(view.handle_key_input_full("a", Some("a"), false, false, false, true));
    assert!(!view.approval_capsule_open);
    assert!(!view.shell.overlays.contains(OverlayKind::ApprovalCard));
    assert_eq!(view.active_input, InputTarget::TerminalLive);
}

#[test]
fn settings_modal_search_filters_entries_and_restores_focus_on_escape() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.active_input = InputTarget::ChatComposer;
    view.open_settings();
    assert!(view.settings_open);
    assert!(view.shell.overlays.contains(OverlayKind::Modal));
    assert_eq!(view.active_input, InputTarget::SettingsSearch);

    for ch in "sandbox".chars() {
        let s = ch.to_string();
        assert!(view.handle_key_input_full(&s, Some(&s), false, false, false, false));
    }
    assert_eq!(view.settings_desk.search, "sandbox");
    assert_eq!(view.settings_desk.filtered_settings().len(), 2);

    assert!(view.handle_key_input_full("backspace", None, false, false, false, false));
    assert_eq!(view.settings_desk.search, "sandbo");

    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(!view.settings_open);
    assert!(!view.shell.overlays.contains(OverlayKind::Modal));
    assert_eq!(view.active_input, InputTarget::ChatComposer);
}

#[test]
fn gpui_view_uses_gpui_surface_backend_and_flushes_part_render_guard() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let summary = match view.shell.smoke_summary() {
        Ok(s) => s,
        Err(err) => panic!("smoke_summary failed: {err}"),
    };
    assert_eq!(summary.backend, "gpui-native");
    assert_eq!(summary.tick_hz_idle, 0);

    // `smoke_summary` renders a frame whose viewport width differs from initial 1440px,
    // dirtying visible parts via `update_viewport_width`; flush that resize pass first.
    let initial = match view.flush_render_parts() {
        Ok(r) => r,
        Err(err) => panic!("initial flush_render_parts failed: {err}"),
    };
    assert!(initial.painted_count > 0);

    view.mark_region_dirty(PartRegion::MainStage);
    view.mark_region_dirty(PartRegion::StatusBar);
    let report = match view.flush_render_parts() {
        Ok(r) => r,
        Err(err) => panic!("flush_render_parts failed: {err}"),
    };
    assert!(report.was_painted(PartRegion::MainStage));
    assert!(report.was_painted(PartRegion::StatusBar));
    assert_eq!(report.painted_count, 2);

    let second = match view.flush_render_parts() {
        Ok(r) => r,
        Err(err) => panic!("second flush_render_parts failed: {err}"),
    };
    assert_eq!(second.painted_count, 0);
}

#[test]
fn adaptive_frame_pacer_halts_dormant_0hz_and_caps_kiosk_2hz() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(view.active_pacing_tier(), PacingTier::Dormant0Hz);
    assert_eq!(view.stream_interval_ms(), None);

    view.streaming_enabled = true;
    view.set_window_dormant(true);
    assert_eq!(view.active_pacing_tier(), PacingTier::Dormant0Hz);
    assert_eq!(view.stream_interval_ms(), None);

    let kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(kiosk.shell.tick_hz(true), crate::backend::TV_KIOSK_TICK_HZ);
    assert_eq!(kiosk.active_pacing_tier(), PacingTier::Dormant0Hz);
    assert_eq!(kiosk.stream_interval_ms(), None);
}

#[test]
#[allow(deprecated)]
fn palette_routes_settings_sections_capsule_and_workspace_modes() {
    use crate::gpui::tokens::DensityProfile;

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let initial_tab = view.active_stage_overlay;
    let run_palette = |v: &mut SharbhDesktopView, query: &str| {
        v.palette_query = query.to_owned();
        let entries = v.filtered_palette_entries();
        let Some(idx) = entries.iter().position(|(label, _, _)| label == query) else {
            panic!("missing palette entry: {query}");
        };
        v.execute_palette_index(idx);
    };

    run_palette(&mut view, "Open Pairing Console");
    assert!(view.settings_open);
    assert_eq!(view.settings_section, SettingsSection::Pairing);
    assert_eq!(view.active_stage_overlay, initial_tab);
    view.close_overlays();

    run_palette(&mut view, "Open Diagnostics & Report");
    assert!(view.settings_open);
    assert_eq!(view.settings_section, SettingsSection::Diagnostics);
    assert_eq!(view.active_stage_overlay, initial_tab);
    view.close_overlays();

    run_palette(&mut view, "Open Report Composer");
    assert!(view.settings_open);
    assert_eq!(view.settings_section, SettingsSection::Report);
    assert_eq!(view.active_stage_overlay, initial_tab);
    view.close_overlays();

    run_palette(&mut view, "Switch to IdeFull Mode");
    assert_eq!(view.shell.layout.mode, WorkspaceMode::IdeFull);
    assert_eq!(
        DensityProfile::for_mode(view.shell.layout.mode),
        DensityProfile::Compact
    );

    run_palette(&mut view, "Switch to ThreadFirst Mode");
    assert_eq!(view.shell.layout.mode, WorkspaceMode::ThreadFirst);
    assert_eq!(
        DensityProfile::for_mode(view.shell.layout.mode),
        DensityProfile::Spacious
    );

    run_palette(&mut view, "Toggle Approval Capsule");
    assert!(view.approval_capsule_open);
    assert!(view.shell.overlays.contains(OverlayKind::ApprovalCard));
}

#[test]
fn zed_live_palette_actions_mutate_agent_dap_repl_remote_and_collab_controllers() {
    use crate::zed_ai::AgentProfileKind;
    use crate::zed_collab::UiPeerPresence;

    let unique = format!(
        "srx-zed-gpui-live-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let dir = std::env::temp_dir().join(unique);
    if let Err(err) = std::fs::create_dir_all(&dir) {
        panic!("failed to create temp workspace dir: {err}");
    }
    let sample = dir.join("main.rs");
    if let Err(err) = std::fs::write(&sample, "fn main() {}\n") {
        let _ = std::fs::remove_dir_all(&dir);
        panic!("failed to write sample file: {err}");
    }

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    if let Err(err) = view.open_workspace_file("main.rs") {
        let _ = std::fs::remove_dir_all(&dir);
        panic!("open_workspace_file failed: {err}");
    }

    // Agent profile cycles Write -> Ask -> Minimal -> Write.
    assert_eq!(view.oc.agent_profile, AgentProfileKind::Write);
    assert!(view.execute_palette_action("agent: cycle profile").is_ok());
    assert_eq!(view.oc.agent_profile, AgentProfileKind::Ask);
    assert!(view.execute_palette_action("agent: cycle profile").is_ok());
    assert_eq!(view.oc.agent_profile, AgentProfileKind::Minimal);
    assert!(view.execute_palette_action("agent: cycle profile").is_ok());
    assert_eq!(view.oc.agent_profile, AgentProfileKind::Write);

    // Breakpoint toggles create(enabled) -> disabled -> enabled.
    assert!(
        view.execute_palette_action("debug: toggle breakpoint")
            .is_ok()
    );
    assert_eq!(view.zed_dap.breakpoints().len(), 1);
    assert!(view.zed_dap.breakpoints()[0].enabled);
    assert!(
        view.execute_palette_action("debug: toggle breakpoint")
            .is_ok()
    );
    assert!(!view.zed_dap.breakpoints()[0].enabled);
    assert!(
        view.execute_palette_action("debug: toggle breakpoint")
            .is_ok()
    );
    assert!(view.zed_dap.breakpoints()[0].enabled);

    // DAP step over updates active/paused/last_action.
    assert!(view.execute_palette_action("debug: step over").is_ok());
    assert!(view.zed_dap.active);
    assert!(view.zed_dap.paused);
    assert_eq!(view.zed_dap.last_action, Some(DapStepAction::StepOver));

    // REPL enforces workspace trust gate before queuing cells.
    assert!(view.execute_palette_action("repl: run cell").is_err());
    assert!(view.zed_repl.grant_trust("maintainer", false).is_ok());
    assert!(view.execute_palette_action("repl: run cell").is_ok());
    assert_eq!(view.zed_repl.cells().len(), 1);

    // Edit prediction accepts onto the active buffer and marks it dirty.
    let Some(rev) = view.workspace.active_doc.as_ref().map(|d| d.buffer.rev()) else {
        let _ = std::fs::remove_dir_all(&dir);
        panic!("active_doc missing");
    };
    let _ = view
        .zed_prediction
        .propose(rev, "main.rs", 0, "// header\n", "test");
    assert!(
        view.execute_palette_action("prediction: accept full")
            .is_ok()
    );
    let Some(doc) = view.workspace.active_doc.as_ref() else {
        let _ = std::fs::remove_dir_all(&dir);
        panic!("active_doc missing after prediction accept");
    };
    assert!(doc.dirty);
    let first_line = doc.buffer.line_utf8(0).unwrap_or_default();
    assert!(first_line.starts_with("// header"));

    // Collab follow toggles on, auto-unfollows on local edit, and mute toggles.
    assert!(
        view.zed_collab
            .upsert_peer_presence(UiPeerPresence {
                peer_id: "peer-1".to_owned(),
                display_name: "Peer One".to_owned(),
                doc_path: "main.rs".to_owned(),
                line: 1,
                col: 0,
                muted: false,
                deafened: false,
            })
            .is_ok()
    );
    assert!(view.execute_palette_action("collab: toggle follow").is_ok());
    assert_eq!(view.zed_collab.following_peer.as_deref(), Some("peer-1"));
    view.editor_line_buf = "// edited".to_owned();
    assert!(view.commit_editor_line().is_ok());
    assert!(view.zed_collab.following_peer.is_none());
    assert!(view.execute_palette_action("collab: toggle mute").is_ok());
    assert!(view.zed_collab.local_muted);

    // Remote list opens BackgroundTasks inspector tab and reports session counts.
    assert!(view.execute_palette_action("remote: list").is_ok());
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::BackgroundTasks);
    assert!(view.status_message.contains("Remote sessions:"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_live_palette_actions_enforce_tv_kiosk_read_only() {
    let mut view = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    for action in [
        "agent: cycle profile",
        "prediction: accept full",
        "debug: step over",
        "debug: toggle breakpoint",
        "repl: run cell",
        "collab: toggle mute",
        "replay: inspect",
        "outbox: list",
        "outbox: discard",
        "cache: explain",
        "rules: list",
        "rules: inspect",
        "rules: promote",
        "rules: quarantine",
    ] {
        let res = view.execute_palette_action(action);
        assert_eq!(
            res,
            Err(SurfaceError::TvKioskReadOnly),
            "expected TvKioskReadOnly for {action}"
        );
    }
}

#[test]
fn frontier_palette_actions_filter_and_run_standalone() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    for (query, expected_label) in [
        ("Replay: Inspect", "Replay: Inspect Tape"),
        ("Outbox: List", "Outbox: List Entries"),
        ("Outbox: Discard", "Outbox: Discard Siblings"),
        ("Cache: Explain", "Cache: Explain Prefix"),
        ("Rules: List", "Rules: List Local AST Guards"),
        ("Rules: Inspect", "Rules: Inspect"),
        ("Rules: Promote", "Rules: Promote"),
        ("Rules: Quarantine", "Rules: Quarantine"),
    ] {
        view.palette_query = query.to_owned();
        let entries = view.filtered_palette_entries();
        assert!(
            entries.iter().any(|(label, _, _)| label == expected_label),
            "missing palette entry '{expected_label}' for query '{query}'"
        );
    }
    assert!(view.execute_palette_action("replay: inspect").is_ok());
    assert!(view.status_message.contains("replay-inspect"));
    assert!(view.execute_palette_action("outbox: list").is_ok());
    assert!(view.status_message.contains("outbox-list"));
    assert!(view.execute_palette_action("outbox: discard").is_ok());
    assert!(view.status_message.contains("outbox-discard"));
    assert!(view.execute_palette_action("cache: explain").is_ok());
    assert!(view.status_message.contains("cache-explain"));
    assert!(view.execute_palette_action("rules: list").is_ok());
    assert!(view.status_message.contains("rules-list"));
    assert!(view.execute_palette_action("rules: inspect").is_ok());
    assert!(view.status_message.contains("rules-inspect"));
    assert!(view.execute_palette_action("rules: promote").is_ok());
    assert!(view.status_message.contains("rules-promote"));
    assert!(view.execute_palette_action("rules: quarantine").is_ok());
    assert!(view.status_message.contains("rules-quarantine"));

    // Connected mode with no active session, branch, or rule ID fails closed instead of querying [0; 16].
    let fake_state =
        std::env::temp_dir().join(format!("srx-ui-frontier-fc-{}", std::process::id()));
    let mut connected = SharbhDesktopView::new(Some(fake_state), false, ThemeId::SharbhDark, false);
    assert!(connected.active_frontier_session_id().is_none());
    assert!(connected.active_frontier_branch_id().is_none());
    assert!(connected.execute_palette_action("replay: inspect").is_ok());
    assert!(connected.status_message.contains("No active session"));
    assert!(connected.execute_palette_action("outbox: list").is_ok());
    assert!(connected.status_message.contains("No active branch"));
    assert!(connected.execute_palette_action("outbox: discard").is_ok());
    assert!(
        connected
            .status_message
            .contains("No active session and branch")
    );
    assert!(connected.execute_palette_action("rules: inspect").is_ok());
    assert!(connected.status_message.contains("No rule ID selected"));
    assert!(connected.execute_palette_action("rules: promote").is_ok());
    assert!(connected.status_message.contains("No rule ID selected"));
    assert!(
        connected
            .execute_palette_action("rules: quarantine")
            .is_ok()
    );
    assert!(connected.status_message.contains("No rule ID selected"));

    // Symbolic IDs hash deterministically and valid 32-hex IDs round-trip verbatim.
    connected.selected_session = Some("00112233445566778899aabbccddeeff".to_owned());
    assert_eq!(
        connected.active_frontier_session_id(),
        Some([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ])
    );
    connected.selected_worktree = Some("wt-alpha".to_owned());
    let b1 = connected.active_frontier_branch_id();
    let b2 = connected.active_frontier_branch_id();
    assert!(b1.is_some());
    assert_eq!(b1, b2);
    assert_ne!(b1, Some([0u8; 16]));
}

#[test]
fn palette_resize_commands_provide_drag_free_pane_sizing() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let run_palette = |v: &mut SharbhDesktopView, query: &str| {
        v.palette_query = query.to_owned();
        let entries = v.filtered_palette_entries();
        let Some(idx) = entries.iter().position(|(label, _, _)| label == query) else {
            panic!("missing palette entry: {query}");
        };
        v.execute_palette_index(idx);
    };

    let init_rail = view.rail_width_px;
    let init_insp = view.inspector_width_px;

    run_palette(&mut view, "Workspace: Grow Left Rail");
    assert_eq!(
        view.rail_width_px,
        (init_rail + 32.0).min(MAX_RAIL_WIDTH_PX)
    );
    run_palette(&mut view, "Workspace: Shrink Left Rail");
    assert_eq!(view.rail_width_px, init_rail);

    run_palette(&mut view, "Workspace: Grow Right Inspector");
    assert_eq!(
        view.inspector_width_px,
        (init_insp + 32.0).min(MAX_INSPECTOR_WIDTH_PX)
    );
    run_palette(&mut view, "Workspace: Shrink Right Inspector");
    assert_eq!(view.inspector_width_px, init_insp);

    for _ in 0..20 {
        run_palette(&mut view, "Workspace: Grow Left Rail");
    }
    assert_eq!(view.rail_width_px, MAX_RAIL_WIDTH_PX);

    run_palette(&mut view, "Workspace: Reset All Pane Splits");
    assert_eq!(view.rail_width_px, DEFAULT_RAIL_WIDTH_PX);
    assert_eq!(view.inspector_width_px, DEFAULT_INSPECTOR_WIDTH_PX);
    assert_eq!(view.split_ratio, DEFAULT_SPLIT_RATIO);
}

#[test]
fn diff_risk_ordering_and_boilerplate_fold_toggle() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(!view.show_boilerplate_hunks);
    assert!(view.toggle_boilerplate_hunks());
    assert!(!view.toggle_boilerplate_hunks());

    view.shell.diff_review.hunks = vec![
        srx_kit::ReviewHunkEntry {
            path: "Cargo.lock".to_owned(),
            text: "+1".to_owned(),
            is_human_edit: false,
            change_id: srx_proto::ChangeId([1u8; 16]),
        },
        srx_kit::ReviewHunkEntry {
            path: "src/main.rs".to_owned(),
            text: "+2".to_owned(),
            is_human_edit: false,
            change_id: srx_proto::ChangeId([2u8; 16]),
        },
        srx_kit::ReviewHunkEntry {
            path: "policies/auth.cedar".to_owned(),
            text: "+permit(principal);".to_owned(),
            is_human_edit: false,
            change_id: srx_proto::ChangeId([3u8; 16]),
        },
    ];
    let ordered = view.shell.diff_review.prioritized_hunk_indices();
    assert_eq!(
        ordered,
        vec![
            (2, srx_kit::DiffHunkRisk::High),
            (1, srx_kit::DiffHunkRisk::Normal),
            (0, srx_kit::DiffHunkRisk::Boilerplate),
        ]
    );
}

#[test]
fn rscode_gpui_inspector_tabs_layout_roundtrip_and_quick_access() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    for (tool, sub, expected) in [
        (srx_kit::ToolId::Review, Some(ReviewSubTab::Debug), "debug"),
        (srx_kit::ToolId::Review, Some(ReviewSubTab::Tests), "tests"),
        (
            srx_kit::ToolId::Review,
            Some(ReviewSubTab::Notebooks),
            "notebooks",
        ),
        (srx_kit::ToolId::Plugins, None, "plugins"),
    ] {
        view.set_drawer_view(tool, sub);
        let snap = view.workbench_layout_snapshot();
        assert_eq!(snap.inspector_tab, expected);
    }

    // QuickAccessPrefix filtering across `>`, `debug `, `ext `, `view `, `term `.
    view.palette_query = "debug ".to_owned();
    let dbg_items = view.filtered_palette_entries();
    assert!(!dbg_items.is_empty());
    assert!(dbg_items.iter().all(|(l, h, _)| {
        l.to_ascii_lowercase().contains("debug") || h.to_ascii_lowercase().contains("debug")
    }));

    view.palette_query = "ext ".to_owned();
    let ext_items = view.filtered_palette_entries();
    assert!(
        ext_items
            .iter()
            .any(|(l, _, _)| l == "Open WASI Plugins Panel")
    );

    view.palette_query = "view zen".to_owned();
    let zen_items = view.filtered_palette_entries();
    assert!(
        zen_items
            .iter()
            .any(|(l, _, _)| l == "View: Toggle Zen Mode")
    );

    view.palette_query = ">split".to_owned();
    let cmd_items = view.filtered_palette_entries();
    assert!(cmd_items.iter().all(|(_, h, _)| h != "Open File"));
    assert!(
        cmd_items
            .iter()
            .any(|(l, _, _)| l == "Editor: Split Group Vertical")
    );
}

#[test]
fn rscode_gpui_zen_mode_file_sync_pin_and_subsystem_actions() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.sidebar_collapsed = false;
    view.inspector_open = true;
    view.terminal_drawer_open = true;

    assert!(
        view.toggle_zen_mode()
            .unwrap_or_else(|e| panic!("enter zen: {e}"))
    );
    assert!(view.sidebar_collapsed);
    assert!(!view.inspector_open);
    assert!(!view.terminal_drawer_open);
    assert!(view.shell.ide().zen_mode.active);

    assert!(
        !view
            .toggle_zen_mode()
            .unwrap_or_else(|e| panic!("exit zen: {e}"))
    );
    assert!(!view.sidebar_collapsed);
    assert!(view.inspector_open);
    assert!(view.terminal_drawer_open);
    assert!(!view.shell.ide().zen_mode.active);

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert!(matches!(
        kiosk.toggle_zen_mode(),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    // Open a temporary workspace file and confirm IDE buffer sync + tab pinning.
    let tmp = std::env::temp_dir().join(format!("srx-rscode-gpui-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(tmp.join("demo.rs"), "pub fn demo() -> i32 { 42 }\n")
        .unwrap_or_else(|e| panic!("write: {e}"));
    view.workspace = WorkspaceWorkbenchState::new(Some(tmp.clone()));
    let _ = view.workspace.rescan();
    view.open_workspace_file("demo.rs")
        .unwrap_or_else(|e| panic!("open_workspace_file: {e}"));
    assert!(view.shell.ide().buffers.contains_key("demo.rs"));
    view.shell
        .dispatch_ide_action(crate::ide::IdeAction::TogglePinActiveTab)
        .unwrap_or_else(|e| panic!("pin tab: {e}"));
    assert!(view.shell.ide().grid.active_tab().is_some_and(|t| t.pinned));
    let _ = std::fs::remove_dir_all(&tmp);

    // Subsystem actions update Debug, Tests, and Plugins panels.
    view.execute_palette_action("debug: toggle breakpoint")
        .unwrap_or_else(|e| panic!("bp: {e}"));
    assert_eq!(view.shell.subsystems().debug.breakpoints.len(), 1);

    view.shell
        .dispatch_subsystem_action(crate::subsystems::SubsystemAction::TestToggleWatch)
        .unwrap_or_else(|e| panic!("watch: {e}"));
    assert!(view.shell.subsystems().tests.continuous_watch);

    view.shell
        .subsystems_mut()
        .plugins
        .register(crate::subsystems::PluginListEntry {
            plugin_id: "signed.test".to_owned(),
            display_name: "Signed Test".to_owned(),
            version: "0.1.0".to_owned(),
            signature_verified: true,
            installed: false,
            enabled: false,
            capabilities: vec!["read_scoped".to_owned()],
            max_fuel: 50_000,
            max_memory_bytes: 65_536,
        })
        .unwrap_or_else(|e| panic!("register plugin: {e}"));
    view.shell
        .dispatch_subsystem_action(crate::subsystems::SubsystemAction::PluginInstall {
            plugin_id: "signed.test".to_owned(),
        })
        .unwrap_or_else(|e| panic!("install plugin: {e}"));
    assert!(view.shell.subsystems().plugins.visible_plugins()[0].installed);
}

#[test]
fn proposal_checklist_toggle_select_all_and_clear_updates_status() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let id = srx_proto::PlanItemId([1u8; 16]);
    let batch = srx_proto::PlanProposalBatch {
        entries: vec![
            srx_proto::PlanProposalEntry {
                expected_blake3: None,
                op: srx_proto::PlanOp::CreateTask {
                    id,
                    key: "t-1".to_owned(),
                    kind: srx_proto::PlanKind::Task,
                    title: "First".to_owned(),
                    priority: None,
                    epic: None,
                    depends_on: Vec::new(),
                    labels: Vec::new(),
                    body_cas: None,
                },
            },
            srx_proto::PlanProposalEntry {
                expected_blake3: None,
                op: srx_proto::PlanOp::PatchBody {
                    id,
                    body_diff: "+ok".to_owned(),
                },
            },
        ],
        tainted_sources: Vec::new(),
        bundle_blake3: srx_proto::ContentDigest([0u8; 32]),
    };
    view.shell.open_proposal_review(batch, None);
    assert!(!view.toggle_proposal_entry(1));
    assert_eq!(view.status_message, "Proposal selection: 1/2.");
    view.clear_all_proposal_entries();
    assert_eq!(view.status_message, "Proposal selection: 0/2.");
    view.select_all_proposal_entries();
    assert_eq!(view.status_message, "Proposal selection: 2/2.");
    view.discard_active_proposal();
    assert!(view.shell.proposal_review.is_none());
}

#[test]
fn open_ref_uri_routes_all_targets_and_rejects_hostile_input() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    assert!(
        view.open_ref_uri("srx-ref://note/Architecture#blk-7")
            .is_ok()
    );
    assert!(view.outliner.active);
    assert_eq!(view.outliner.active_slug, "architecture");
    assert_eq!(view.outliner.embed_focus_target.as_deref(), Some("blk-7"));

    assert!(view.open_ref_uri("srx-ref://tool/review").is_ok());
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Review);
    assert_eq!(view.review_sub_tab, ReviewSubTab::Diff);

    assert!(view.open_ref_uri("srx-ref://tool/browser").is_ok());
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Browser);

    assert!(
        view.open_ref_uri("srx-ref://file/wt-1/../secret.env")
            .is_err()
    );
    assert!(
        view.open_ref_uri("srx-ref://thread/t1?relay=evil.example")
            .is_err()
    );
}

#[test]
fn palette_executes_valid_srx_ref_and_rejects_hostile_ref() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    view.open_palette();
    view.palette_query = "srx-ref://note/Architecture#blk-7".to_owned();
    let entries = view.filtered_palette_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].1, "Jump Ref");
    view.execute_palette_index(0);
    assert!(view.outliner.active);
    assert!(view.outliner.active_rel_path.contains("Architecture"));

    view.open_palette();
    view.palette_query = "srx-ref://tool/review".to_owned();
    let entries = view.filtered_palette_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].1, "Jump Ref");
    view.execute_palette_index(0);
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Review);
    assert_eq!(view.review_sub_tab, ReviewSubTab::Diff);

    for hostile in [
        "srx-ref://file/wt-1/../.env",
        "srx-ref://thread/t1?relay=evil.example",
    ] {
        let mut isolated = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
        isolated.open_palette();
        isolated.palette_query = hostile.to_owned();
        let entries = isolated.filtered_palette_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1, "Invalid Ref");
        isolated.execute_palette_index(0);
        assert!(!isolated.outliner.active);
        assert!(isolated.workspace.active_doc.is_none());
        assert!(isolated.status_message.contains("Rejected invalid"));
    }
}

#[test]
fn palette_marketplace_entry_opens_plugins_inspector_offline() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.open_palette();
    view.palette_query = "marketplace".to_owned();
    let entries = view.filtered_palette_entries();
    assert!(!entries.is_empty());
    assert_eq!(entries[0].0, "Marketplace: Browse Verified Hub Catalog");

    view.inspector_open = false;
    view.set_drawer_view(srx_kit::ToolId::Review, Some(ReviewSubTab::Approvals));
    view.execute_palette_index(0);
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Plugins);
    assert!(view.status_message.starts_with("Marketplace:"));
}

#[test]
fn t3code_palette_entries_and_offline_actions_work() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.palette_query = "thread".to_owned();
    let thr_hits = view.filtered_palette_entries();
    assert!(
        thr_hits
            .iter()
            .any(|(l, _, _)| l == "Thread Hub: New Thread")
    );
    assert!(
        thr_hits
            .iter()
            .any(|(l, _, _)| l == "Thread Hub: Cycle Provider / Model")
    );
    assert!(
        thr_hits
            .iter()
            .any(|(l, _, _)| l == "Thread Hub: Save Turn Checkpoint")
    );
    assert!(
        thr_hits
            .iter()
            .any(|(l, _, _)| l == "Thread Hub: Revert Latest Checkpoint")
    );
    assert!(
        thr_hits
            .iter()
            .any(|(l, _, _)| l == "Thread Hub: Handoff to Next Provider")
    );
    assert!(
        thr_hits
            .iter()
            .any(|(l, _, _)| l == "Thread Hub: Settle Active Thread")
    );
    assert!(
        thr_hits
            .iter()
            .any(|(l, _, _)| l == "Thread Hub: Unsettle Active Thread")
    );
    assert!(
        thr_hits
            .iter()
            .any(|(l, _, _)| l == "Thread Hub: Archive Active Thread")
    );
    view.palette_query = "worktree".to_owned();
    let wt_hits = view.filtered_palette_entries();
    assert!(
        wt_hits
            .iter()
            .any(|(l, _, _)| l == "Worktree: Commit Staged Changes")
    );
    assert!(
        wt_hits
            .iter()
            .any(|(l, _, _)| l == "Worktree: Push Branch (Policy-Gated)")
    );
    assert!(
        wt_hits
            .iter()
            .any(|(l, _, _)| l == "Worktree: Draft Pull Request")
    );
    assert!(view.push_selected_worktree("origin".to_owned()).is_err());
    assert!(view.status_message.contains("AirgapLocal"));
    view.palette_query = "approve".to_owned();
    assert!(
        view.filtered_palette_entries()
            .iter()
            .any(|(l, _, _)| l == "Pairing: Approve Pending Device")
    );

    view.create_t3_thread("Demo".to_owned(), "claude".to_owned(), "default".to_owned())
        .unwrap_or_else(|e| panic!("create thread: {e}"));
    assert_eq!(view.oc.threads.len(), 1);
    view.cycle_active_thread_provider()
        .unwrap_or_else(|e| panic!("swap provider: {e}"));
    assert_eq!(view.oc.threads[0].provider, "codex");
    view.checkpoint_active_thread("t1".to_owned())
        .unwrap_or_else(|e| panic!("checkpoint: {e}"));
    assert_eq!(view.oc.thread_checkpoints.len(), 1);
    assert_eq!(view.oc.thread_provider_filter, "all");
    view.revert_latest_thread_checkpoint()
        .unwrap_or_else(|e| panic!("revert: {e}"));
    assert!(view.status_message.contains("Reverted thread"));
    view.settle_active_thread()
        .unwrap_or_else(|e| panic!("settle: {e}"));
    assert_eq!(view.oc.threads[0].status, srx_proto::ThreadStatus::Settled);
    view.unsettle_active_thread()
        .unwrap_or_else(|e| panic!("unsettle: {e}"));
    assert_eq!(view.oc.threads[0].status, srx_proto::ThreadStatus::Active);
    view.archive_active_thread()
        .unwrap_or_else(|e| panic!("archive: {e}"));
    assert_eq!(view.oc.threads[0].status, srx_proto::ThreadStatus::Archived);
    assert!(view.settle_active_thread().is_err());
    assert!(view.unsettle_active_thread().is_err());
    assert!(!view.settings_desk.model.search_settings("3773").is_empty());
    assert!(
        !view
            .settings_desk
            .model
            .search_settings("t3.json")
            .is_empty()
    );
    assert!(!view.settings_desk.model.search_settings("steer").is_empty());

    let default_live = crate::daemon::DesktopLiveState::default();
    assert!(default_live.thread_checkpoints.is_empty());
    assert!(default_live.thread_queue.is_empty());
    let populated_live = crate::daemon::DesktopLiveState {
        connected: true,
        thread_checkpoints: view.oc.thread_checkpoints.clone(),
        thread_queue: view.oc.thread_queue.clone(),
        ..Default::default()
    };
    let roundtrip_json =
        serde_json::to_string(&populated_live).unwrap_or_else(|e| panic!("ser: {e}"));
    let roundtrip: crate::daemon::DesktopLiveState =
        serde_json::from_str(&roundtrip_json).unwrap_or_else(|e| panic!("de: {e}"));
    assert_eq!(roundtrip.thread_checkpoints.len(), 1);
    assert_eq!(roundtrip.thread_queue, populated_live.thread_queue);
}

#[test]
fn t3code_thread_hub_select_filter_composer_queue_and_revert_helpers() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.create_t3_thread(
        "First".to_owned(),
        "claude".to_owned(),
        "default".to_owned(),
    )
    .unwrap_or_else(|e| panic!("create first: {e}"));
    let first_id = view.oc.threads[0].id.clone();
    view.oc.threads[0].worktree_id = Some("wt-alpha".to_owned());

    view.create_t3_thread(
        "Second".to_owned(),
        "codex".to_owned(),
        "default".to_owned(),
    )
    .unwrap_or_else(|e| panic!("create second: {e}"));
    let second_id = view.oc.threads[1].id.clone();
    assert_eq!(
        view.oc.active_thread_id.as_deref(),
        Some(second_id.as_str())
    );

    view.select_t3_thread(first_id.clone());
    assert_eq!(view.oc.active_thread_id.as_deref(), Some(first_id.as_str()));
    assert_eq!(view.selected_worktree.as_deref(), Some("wt-alpha"));

    assert_eq!(view.cycle_thread_provider_filter(), "claude");
    assert_eq!(view.cycle_thread_provider_filter(), "codex");
    assert_eq!(view.cycle_thread_provider_filter(), "opencode");
    assert_eq!(view.cycle_thread_provider_filter(), "local");
    assert_eq!(view.cycle_thread_provider_filter(), "all");

    assert!(
        view.submit_composer_to_active_thread(srx_proto::ThreadQueueMode::Steer)
            .is_err()
    );
    view.oc.chat_composer.input = "Keep public API".to_owned();
    view.submit_composer_to_active_thread(srx_proto::ThreadQueueMode::Steer)
        .unwrap_or_else(|e| panic!("steer: {e}"));
    assert!(view.oc.chat_composer.input.is_empty());
    assert_eq!(view.oc.thread_queue.len(), 1);
    assert_eq!(
        view.oc.thread_queue[0].mode,
        srx_proto::ThreadQueueMode::Steer
    );

    view.oc.chat_composer.input = "Run tests after".to_owned();
    view.submit_composer_to_active_thread(srx_proto::ThreadQueueMode::Queue)
        .unwrap_or_else(|e| panic!("queue: {e}"));
    assert_eq!(view.oc.thread_queue.len(), 2);
    assert_eq!(
        view.oc.thread_queue[1].mode,
        srx_proto::ThreadQueueMode::Queue
    );

    view.checkpoint_active_thread("before edit".to_owned())
        .unwrap_or_else(|e| panic!("checkpoint: {e}"));
    let cp_id = view.oc.thread_checkpoints[0].id.clone();
    view.revert_thread_checkpoint(cp_id, None)
        .unwrap_or_else(|e| panic!("revert: {e}"));
    assert!(view.status_message.contains("Reverted thread"));
}

#[test]
fn live_plugin_slots_and_settings_sections_work() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.open_palette();
    view.palette_query = "Open Plugin Settings".to_owned();
    let entries = view.filtered_palette_entries();
    let idx = entries
        .iter()
        .position(|(label, _, _)| label == "Open Plugin Settings");
    assert!(idx.is_some());
    if let Some(i) = idx {
        view.execute_palette_index(i);
    }
    assert_eq!(view.settings_section, SettingsSection::Plugins);

    view.open_palette();
    view.palette_query = "Open Keybindings & DX".to_owned();
    let entries = view.filtered_palette_entries();
    let idx = entries
        .iter()
        .position(|(label, _, _)| label == "Open Keybindings & DX");
    assert!(idx.is_some());
    if let Some(i) = idx {
        view.execute_palette_index(i);
    }
    assert_eq!(view.settings_section, SettingsSection::Keybindings);

    let valid = srx_proto::UiSlotTree {
        schema_version: 1,
        plugin_id: "acme/lint".to_owned(),
        slot_id: "status".to_owned(),
        title: "Lint Status".to_owned(),
        nodes: vec![srx_proto::UiSlotNode::Text("clean".to_owned())],
    };
    let bad_ver = srx_proto::UiSlotTree {
        schema_version: 99,
        ..valid.clone()
    };
    let bad_id = srx_proto::UiSlotTree {
        plugin_id: String::new(),
        ..valid.clone()
    };
    let slots = [valid, bad_ver, bad_id];
    let filtered = crate::gpui::plugins::validated_plugin_slots(&slots);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].plugin_id, "acme/lint");
}

#[test]
fn rscode_desktop_ux_bottom_tabs_chrome_toggles_preview_and_trust() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    for (action, expected_tab, expected_slug) in [
        (
            "panel: problems",
            srx_kit::BottomPanelTab::Problems,
            "problems",
        ),
        ("panel: output", srx_kit::BottomPanelTab::Output, "output"),
        (
            "panel: debug console",
            srx_kit::BottomPanelTab::DebugConsole,
            "debug_console",
        ),
        ("panel: tasks", srx_kit::BottomPanelTab::Tasks, "tasks"),
        (
            "panel: processes",
            srx_kit::BottomPanelTab::Processes,
            "processes",
        ),
        (
            "panel: terminal",
            srx_kit::BottomPanelTab::Terminal,
            "terminal",
        ),
    ] {
        view.execute_palette_action(action)
            .unwrap_or_else(|e| panic!("{action}: {e}"));
        assert_eq!(view.bottom_drawer_tab, expected_tab);
        assert!(view.terminal_drawer_open);
        assert_eq!(
            view.workbench_layout_snapshot().bottom_drawer_tab,
            expected_slug
        );
    }

    assert!(view.minimap_visible);
    assert!(view.breadcrumbs_visible);
    assert!(view.sticky_scroll_visible);
    assert!(!view.outline_visible);
    assert!(view.execute_palette_action("view: toggle minimap").is_ok());
    assert!(!view.minimap_visible);
    assert!(
        view.execute_palette_action("view: toggle breadcrumbs")
            .is_ok()
    );
    assert!(!view.breadcrumbs_visible);
    assert!(
        view.execute_palette_action("view: toggle sticky scroll")
            .is_ok()
    );
    assert!(!view.sticky_scroll_visible);
    assert!(view.execute_palette_action("view: toggle outline").is_ok());
    assert!(view.outline_visible);
    assert!(
        view.execute_palette_action("view: toggle multi-file diff")
            .is_ok()
    );
    assert!(view.multi_diff_visible);

    // Preview mode switcher + Workspace Trust + Profiles + Output redaction + Tasks + Processes.
    view.execute_palette_action("preview: visual pdf")
        .unwrap_or_else(|e| panic!("pdf preview: {e}"));
    assert_eq!(
        view.preview_mode,
        crate::subsystems::PreviewSurfaceMode::Pdf
    );
    assert!(!view.shell.subsystems().workspace_trust.trusted);
    view.shell
        .dispatch_subsystem_action(crate::subsystems::SubsystemAction::TaskRegister(
            crate::subsystems::UiTaskEntry {
                label: "build".to_owned(),
                group: "build".to_owned(),
                depends_on: Vec::new(),
                source: ".srx/tasks.toml".to_owned(),
                auto_run_denied: false,
                command: "cargo".to_owned(),
                args: vec!["build".to_owned()],
                cwd: None,
            },
        ))
        .unwrap_or_else(|e| panic!("register task: {e}"));
    assert!(view.shell.subsystems().tasks.can_run("build").is_err());
    view.execute_palette_action("workspace: toggle trust")
        .unwrap_or_else(|e| panic!("toggle trust: {e}"));
    assert!(view.shell.subsystems().workspace_trust.trusted);
    assert!(view.shell.subsystems().tasks.can_run("build").is_ok());
    view.execute_palette_action("profile: cycle")
        .unwrap_or_else(|e| panic!("profile cycle: {e}"));
    assert_eq!(
        view.shell.subsystems().workspace_trust.active_profile,
        "Minimal"
    );
    view.shell
        .dispatch_subsystem_action(crate::subsystems::SubsystemAction::OutputAppend {
            channel: "LSP".to_owned(),
            level: crate::subsystems::OutputLogLevel::Warn,
            message: "token=sk-1234567890abcdef1234567890abcdef\u{202E}".to_owned(),
        })
        .unwrap_or_else(|e| panic!("output append: {e}"));
    let out_lines = view
        .shell
        .subsystems()
        .output
        .channels
        .get("LSP")
        .cloned()
        .unwrap_or_default();
    assert_eq!(out_lines.len(), 1);
    assert!(!out_lines[0].text.contains('\u{202E}'));

    let mut procs = crate::subsystems::ProcessExplorerPanelState::default();
    procs
        .upsert(crate::subsystems::UiProcessEntry {
            pid: 42,
            name: "srxd".to_owned(),
            kind: "daemon".to_owned(),
            protected_daemon: true,
            rss_kib: 18_432,
        })
        .unwrap_or_else(|e| panic!("upsert daemon: {e}"));
    assert!(procs.terminate(42).is_err());

    // TV kiosk blocks mutating trust/profile/preview actions while allowing read-only diff toggle.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    for action in [
        "workspace: toggle trust",
        "profile: cycle",
        "preview: simple browser",
    ] {
        assert_eq!(
            kiosk.execute_palette_action(action),
            Err(SurfaceError::TvKioskReadOnly),
            "expected TvKioskReadOnly for {action}"
        );
    }
    assert!(
        kiosk
            .execute_palette_action("view: toggle multi-file diff")
            .is_ok()
    );
}

#[test]
fn zed_delta_workflows_styles_configs_and_kiosk_guards() {
    use srx_kit::{ZedBaseKeymap, ZedLayoutStyle, ZedThemeMode};

    let unique = format!(
        "srx-zed-delta-gpui-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let dir = std::env::temp_dir().join(unique);
    let zed_dir = dir.join(".zed");
    if let Err(err) = std::fs::create_dir_all(&zed_dir) {
        panic!("mkdir failed: {err}");
    }
    let sample = dir.join("app.rs");
    if let Err(err) = std::fs::write(
        &sample,
        "// vim: set ts=2 et:\nfn alpha() {}\nfn beta() {}\n",
    ) {
        let _ = std::fs::remove_dir_all(&dir);
        panic!("write sample failed: {err}");
    }
    let _ = std::fs::write(
        zed_dir.join("snippets.json"),
        r#"{ "Note": { "prefix": "note", "body": "// NOTE: ${1:msg}$0" } }"#,
    );
    let _ = std::fs::write(
        zed_dir.join("tasks.json"),
        r#"[{ "label": "build", "command": "cargo", "args": ["build"] }]"#,
    );
    let _ = std::fs::write(
        zed_dir.join("debug.json"),
        r#"[{ "label": "dbg", "adapter": "CodeLLDB" }]"#,
    );

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    if let Err(err) = view.open_workspace_file("app.rs") {
        let _ = std::fs::remove_dir_all(&dir);
        panic!("open_workspace_file failed: {err}");
    }
    // Passive modeline parsed on open.
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.modeline.as_ref())
            .and_then(|m| m.tab_size),
        Some(2)
    );

    // Quick-open prefixes (:line, @symbol, >cmd).
    view.palette_query = ":3".to_owned();
    let line_hits = view.filtered_palette_entries();
    assert_eq!(line_hits.len(), 1);
    assert_eq!(line_hits[0].1, "Goto Line");
    view.execute_palette_index(0);
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(2)
    );

    view.palette_query = "@alpha".to_owned();
    let sym_hits = view.filtered_palette_entries();
    assert!(!sym_hits.is_empty());
    assert_eq!(sym_hits[0].1, "Goto Symbol");

    view.palette_query = ">Delta: Fork".to_owned();
    let cmd_hits = view.filtered_palette_entries();
    assert!(
        cmd_hits
            .iter()
            .any(|(l, _, _)| l.contains("Fork Virtual Worktree"))
    );

    // Style/layout/keymap/theme-mode actions.
    assert!(
        view.execute_palette_action("zed: toggle relative line numbers")
            .is_ok()
    );
    assert!(view.zed_delta.settings.relative_line_numbers);
    assert!(
        view.execute_palette_action("zed: toggle inline blame")
            .is_ok()
    );
    assert!(view.zed_delta.show_agent_blame);
    assert!(
        view.execute_palette_action("zed: toggle layout style")
            .is_ok()
    );
    assert_eq!(
        view.zed_delta.settings.layout_style,
        ZedLayoutStyle::AgenticDelta
    );
    assert!(
        view.execute_palette_action("zed: cycle base keymap")
            .is_ok()
    );
    assert_eq!(
        view.zed_delta.settings.base_keymap,
        ZedBaseKeymap::JetBrains
    );
    assert!(view.execute_palette_action("zed: cycle theme mode").is_ok());
    assert_eq!(view.zed_delta.settings.theme.mode, ZedThemeMode::Dark);

    // Trust-gated task spawn/rerun and debug start.
    assert!(view.execute_palette_action("task: spawn").is_err());
    assert!(view.execute_palette_action("debugger: start").is_err());
    assert!(view.zed_delta.grant_workspace_trust(false).is_ok());
    assert!(view.execute_palette_action("task: spawn").is_ok());
    assert!(view.execute_palette_action("task: rerun").is_ok());
    assert!(view.execute_palette_action("debugger: start").is_ok());
    assert!(view.zed_dap.active);

    // Snippet expansion + Inline Assistant + partial Edit Prediction accept.
    assert!(
        view.execute_palette_action("editor: insert snippet")
            .is_ok()
    );
    let Some(rev) = view.workspace.active_doc.as_ref().map(|d| d.buffer.rev()) else {
        let _ = std::fs::remove_dir_all(&dir);
        panic!("missing doc");
    };
    let _ = view
        .zed_prediction
        .propose(rev, "app.rs", 0, "pub fn hi() {}\n", "test");
    assert!(
        view.execute_palette_action("prediction: accept next word")
            .is_ok()
    );
    assert!(view.zed_prediction.active().is_some());

    let Some(rev2) = view.workspace.active_doc.as_ref().map(|d| d.buffer.rev()) else {
        let _ = std::fs::remove_dir_all(&dir);
        panic!("missing doc");
    };
    assert!(
        view.zed_inline
            .start("comment", rev2, 0, 0, "// AI\n", false)
            .is_ok()
    );
    assert!(
        view.execute_palette_action("editor: inline assistant accept")
            .is_ok()
    );
    assert!(view.zed_inline.draft().is_none());

    // Delta comment + blame + virtual worktree fork + self-hosted share link.
    assert!(view.execute_palette_action("delta: add comment").is_ok());
    assert_eq!(view.zed_delta.comments().len(), 1);
    assert!(view.execute_palette_action("delta: inspect blame").is_ok());
    assert!(view.execute_palette_action("delta: fork worktree").is_ok());
    assert!(view.zed_delta.worktrees().len() >= 2);
    assert!(
        view.execute_palette_action("delta: share thread link")
            .is_ok()
    );
    assert!(view.status_message.contains("srx://thread/"));

    // TV kiosk blocks all mutating Zed/Delta actions.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    for action in [
        "zed: toggle relative line numbers",
        "zed: cycle base keymap",
        "task: spawn",
        "debugger: start",
        "editor: insert snippet",
        "editor: inline assistant accept",
        "prediction: accept next word",
        "delta: fork worktree",
        "delta: switch worktree",
        "delta: rewind worktree",
        "delta: add comment",
        "delta: share thread link",
        "delta: toggle preview",
    ] {
        assert_eq!(
            kiosk.execute_palette_action(action),
            Err(SurfaceError::TvKioskReadOnly),
            "expected TvKioskReadOnly for {action}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn morph_popover_steps_levels_cycles_backdrop_and_restores_focus() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.active_input = InputTarget::ChatComposer;

    view.open_morph_popover();
    assert!(view.morph_popover_open);
    assert!(view.shell.overlays.contains(OverlayKind::MorphPopover));
    assert_eq!(view.active_input, InputTarget::None);

    // Boot defaults to Auto; Right -> F0 (Plain), Left -> Auto, "2" -> F2 (Flat), Home -> Auto, "a" -> Auto, "b" -> Vibrancy.
    assert!(view.shell.morph_slider.auto);
    assert_eq!(view.shell.morph_slider.preferred_profile, None);
    assert!(view.handle_key_input_full("right", None, false, false, false, false));
    assert!(!view.shell.morph_slider.auto);
    assert_eq!(
        view.shell.morph_slider.preferred_profile,
        Some(srx_proto::FidelityProfile::Plain)
    );
    assert!(view.handle_key_input_full("left", None, false, false, false, false));
    assert!(view.shell.morph_slider.auto);
    assert!(view.handle_key_input_full("2", Some("2"), false, false, false, false));
    assert_eq!(
        view.shell.morph_slider.preferred_profile,
        Some(srx_proto::FidelityProfile::Flat)
    );
    assert!(view.handle_key_input_full("home", None, false, false, false, false));
    assert!(view.shell.morph_slider.auto);
    assert!(view.handle_key_input_full("a", Some("a"), false, false, false, false));
    assert!(view.shell.morph_slider.auto);
    assert!(view.handle_key_input_full("b", Some("b"), false, false, false, false));
    assert_eq!(
        view.shell.host_snapshot.backdrop_mode,
        srx_kit::BackdropMode::Vibrancy
    );

    // Escape closes popover and restores prior focus.
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(!view.morph_popover_open);
    assert!(!view.shell.overlays.contains(OverlayKind::MorphPopover));
    assert_eq!(view.active_input, InputTarget::ChatComposer);

    // TV kiosk blocks opening MorphPopover and backdrop mutation.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.open_morph_popover();
    assert!(!kiosk.morph_popover_open);
    assert!(!kiosk.shell.overlays.contains(OverlayKind::MorphPopover));
    assert_eq!(
        kiosk
            .shell
            .set_backdrop_mode(srx_kit::BackdropMode::Opaque, 0),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn morph_slider_and_backdrop_changes_persist_to_surface_config_path() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-surface-persist-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let cfg_path = dir.join("config.toml");

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.set_surface_config_path(Some(cfg_path.clone()));
    view.apply_morph_slider_change(false, 40, Some(srx_proto::FidelityProfile::Flat));
    view.apply_backdrop_mode_change(srx_kit::BackdropMode::Opaque);

    let text = std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| panic!("read cfg: {e}"));
    let parsed = srx_kit::read_user_global_surface_config_from_text(&text);
    assert_eq!(
        parsed.profile,
        Some(srx_kit::SurfaceProfilePref::Fixed(
            srx_proto::FidelityProfile::Flat
        ))
    );
    assert_eq!(parsed.level_pct, Some(40));
    assert_eq!(parsed.backdrop_mode, Some(srx_kit::BackdropMode::Opaque));

    // TV kiosk refuses mutation and does not overwrite config.toml.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.set_surface_config_path(Some(cfg_path.clone()));
    kiosk.apply_morph_slider_change(false, 100, Some(srx_proto::FidelityProfile::Optical));
    kiosk.apply_backdrop_mode_change(srx_kit::BackdropMode::Vibrancy);
    let after_kiosk =
        std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| panic!("read kiosk cfg: {e}"));
    assert_eq!(after_kiosk, text);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn approval_capsule_preempts_morph_popover_and_palette_opens_it() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.open_palette();
    let idx = view
        .filtered_palette_entries()
        .iter()
        .position(|(label, _, _)| *label == "Set Morph Level")
        .unwrap_or_else(|| panic!("Set Morph Level palette entry"));
    view.execute_palette_index(idx);
    assert!(view.morph_popover_open);
    assert!(view.shell.overlays.contains(OverlayKind::MorphPopover));

    view.open_approval_capsule();
    assert!(view.approval_capsule_open);
    assert!(!view.morph_popover_open);
    assert!(!view.shell.overlays.contains(OverlayKind::MorphPopover));
    assert!(view.shell.overlays.contains(OverlayKind::ApprovalCard));

    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.approval_capsule_open);
}

#[test]
fn palette_prediction_hints_match_key_handlers() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.open_palette();
    let entries = view.filtered_palette_entries();
    let hint_for = |label: &str| {
        entries
            .iter()
            .find(|(l, _, _)| *l == label)
            .map(|(_, hint, _)| hint.to_string())
            .unwrap_or_else(|| panic!("{label} palette entry"))
    };
    assert_eq!(hint_for("Edit Prediction: Accept Full"), "Tab");
    assert_eq!(hint_for("Edit Prediction: Accept Next Word"), "Alt+Right");
    assert_eq!(hint_for("Debug: Pause"), "F6");
}

#[test]
fn palette_morph_level_full_f4_selects_layered() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.open_palette();
    let idx = view
        .filtered_palette_entries()
        .iter()
        .position(|(label, _, _)| *label == "Morph Level: Full (F4)")
        .unwrap_or_else(|| panic!("Morph Level: Full (F4) palette entry"));
    view.execute_palette_index(idx);
    assert!(!view.shell.morph_slider.auto);
    assert_eq!(
        view.shell.morph_slider.preferred_profile,
        Some(srx_proto::FidelityProfile::Layered)
    );
    assert_eq!(
        view.shell.morph_slider.level_pct,
        srx_proto::FidelityProfile::Layered.default_level_pct()
    );
}

#[test]
fn rscode_settings_scope_keybindings_locale_and_vscode_import() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(view.settings_scope, srx_kit::SettingScope::UserGlobal);
    view.set_settings_scope(srx_kit::SettingScope::Workspace);
    assert!(
        view.set_ide_setting_bool("security.workspace.trust.enabled", false)
            .is_err()
    );
    view.set_ide_setting_bool("editor.minimap.enabled", false)
        .unwrap_or_else(|e| panic!("set minimap: {e}"));
    assert!(!view.minimap_visible);
    assert!(view.toggle_settings_modified_only());
    assert!(view.toggle_settings_raw_view());

    view.shell
        .ide_mut()
        .keybindings_editor
        .set_override("custom.action", "Cmd+K", None);
    assert!(
        view.shell
            .ide()
            .keybindings_editor
            .detect_conflicts("Cmd+K", None)
            .len()
            >= 2
    );
    assert!(
        view.shell
            .ide_mut()
            .keybindings_editor
            .reset_override("custom.action")
    );

    view.set_ui_locale("de-DE")
        .unwrap_or_else(|e| panic!("locale: {e}"));
    assert_eq!(view.shell.ide().i18n.active_locale().as_str(), "de-DE");

    let tmp = std::env::temp_dir().join(format!("srx-vscode-imp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join(".vscode")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(
            tmp.join(".vscode").join("settings.json"),
            "// comment\n{ \"editor.minimap.enabled\": false, \"editor.stickyScroll.enabled\": false, \"telemetry.enableTelemetry\": true }\n",
        )
        .unwrap_or_else(|e| panic!("write settings: {e}"));
    std::fs::write(
        tmp.join(".vscode").join("keybindings.json"),
        "[{ \"key\": \"ctrl+alt+p\", \"command\": \"editor.action.formatDocument\" }]\n",
    )
    .unwrap_or_else(|e| panic!("write keybindings: {e}"));
    std::fs::write(
        tmp.join(".vscode").join("tasks.json"),
        "{ \"tasks\": [] }\n",
    )
    .unwrap_or_else(|e| panic!("write tasks: {e}"));
    view.workspace = WorkspaceWorkbenchState::new(Some(tmp.clone()));
    let summary = view
        .run_passive_vscode_import()
        .unwrap_or_else(|e| panic!("import: {e}"));
    let _ = std::fs::remove_dir_all(&tmp);
    assert_eq!(summary.settings_imported, 2);
    assert_eq!(
        summary.blocked_security_keys,
        vec!["telemetry.enableTelemetry"]
    );
    assert_eq!(summary.keybindings_imported, 1);
    assert_eq!(summary.tasks_detected, 1);
    assert!(!view.sticky_scroll_visible);

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.set_ide_setting_bool("editor.minimap.enabled", false),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.set_ui_locale("fr-FR"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.run_passive_vscode_import(),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn native_window_background_latches_opaque_above_144hz_and_for_hc_or_kiosk() {
    #[cfg(target_os = "windows")]
    let vibrancy = WindowBackgroundAppearance::MicaBackdrop;
    #[cfg(not(target_os = "windows"))]
    let vibrancy = WindowBackgroundAppearance::Blurred;

    assert_eq!(
        resolve_native_window_background(
            srx_kit::BackdropMode::Auto,
            144_000,
            None,
            false,
            ThemeId::SharbhDark,
            true,
        ),
        vibrancy
    );
    assert_eq!(
        resolve_native_window_background(
            srx_kit::BackdropMode::Auto,
            144_000,
            Some(srx_proto::FidelityProfile::Flat),
            false,
            ThemeId::SharbhDark,
            true,
        ),
        WindowBackgroundAppearance::Opaque
    );
    assert_eq!(
        resolve_native_window_background(
            srx_kit::BackdropMode::Auto,
            144_000,
            Some(srx_proto::FidelityProfile::Layered),
            false,
            ThemeId::SharbhDark,
            true,
        ),
        vibrancy
    );
    assert_eq!(
        resolve_native_window_background(
            srx_kit::BackdropMode::Auto,
            240_000,
            None,
            false,
            ThemeId::SharbhDark,
            true,
        ),
        WindowBackgroundAppearance::Opaque
    );
    assert_eq!(
        resolve_native_window_background(
            srx_kit::BackdropMode::Opaque,
            120_000,
            None,
            false,
            ThemeId::SharbhDark,
            true,
        ),
        WindowBackgroundAppearance::Opaque
    );
    for (kiosk, theme) in [
        (true, ThemeId::SharbhDark),
        (false, ThemeId::HcDark),
        (false, ThemeId::ShunyaDark),
    ] {
        assert_eq!(
            resolve_native_window_background(
                srx_kit::BackdropMode::Vibrancy,
                120_000,
                None,
                kiosk,
                theme,
                true,
            ),
            WindowBackgroundAppearance::Opaque
        );
    }
}

#[test]
fn active_pacing_tier_uses_live_host_display_refresh_mhz() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.shell.update_display_refresh_mhz(360_000, 100);
    let live = crate::daemon::DesktopLiveState {
        connected: true,
        ..Default::default()
    };
    view.shell.set_live_state_for_test(live);
    view.streaming_enabled = true;
    view.active_stage_overlay = None;
    view.terminal_drawer_open = true;
    view.selected_session = Some("s-1".to_owned());
    assert_eq!(
        view.active_pacing_tier(),
        PacingTier::InteractiveNative {
            refresh_mhz: 360_000
        }
    );
}

#[test]
fn rscode_interactive_merge_lsp_previews_layouts_and_drawer_controls() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    // Centered layout + named layout save.
    view.execute_palette_action("view: toggle centered layout")
        .unwrap_or_else(|e| panic!("centered: {e}"));
    assert!(view.centered_layout_enabled);
    view.execute_palette_action("layout: save current")
        .unwrap_or_else(|e| panic!("save layout: {e}"));

    // LSP popup dismiss.
    view.shell.ide_mut().lsp_overlay.hover_card = Some("fn main()".to_owned());
    view.execute_palette_action("lsp: dismiss popups")
        .unwrap_or_else(|e| panic!("dismiss: {e}"));
    assert!(view.shell.ide().lsp_overlay.hover_card.is_none());

    // Preview controls (PDF page/zoom, Markdown sync toggle).
    view.shell.subsystems_mut().pdf_viewer.open("spec.pdf", 5);
    view.execute_palette_action("preview: pdf next page")
        .unwrap_or_else(|e| panic!("pdf next: {e}"));
    assert_eq!(view.shell.subsystems().pdf_viewer.current_page, 2);
    view.execute_palette_action("preview: pdf prev page")
        .unwrap_or_else(|e| panic!("pdf prev: {e}"));
    assert_eq!(view.shell.subsystems().pdf_viewer.current_page, 1);
    view.execute_palette_action("preview: pdf zoom in")
        .unwrap_or_else(|e| panic!("zoom in: {e}"));
    assert_eq!(view.shell.subsystems().pdf_viewer.zoom_pct, 125);
    view.execute_palette_action("preview: pdf zoom out")
        .unwrap_or_else(|e| panic!("zoom out: {e}"));
    assert_eq!(view.shell.subsystems().pdf_viewer.zoom_pct, 100);
    view.execute_palette_action("preview: toggle markdown sync")
        .unwrap_or_else(|e| panic!("md sync: {e}"));
    assert!(view.shell.subsystems().markdown_sync.enabled);

    // 3-way merge conflict resolution on active document.
    let tmp = std::env::temp_dir().join(format!("srx-rscode-merge-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(tmp.join("conflict.rs"), "let x = 1;\n")
        .unwrap_or_else(|e| panic!("write: {e}"));
    view.workspace = WorkspaceWorkbenchState::new(Some(tmp.clone()));
    let _ = view.workspace.rescan();
    view.open_workspace_file("conflict.rs")
        .unwrap_or_else(|e| panic!("open: {e}"));
    let _ = std::fs::remove_dir_all(&tmp);
    if let Some(buf) = view.shell.ide_mut().buffers.get_mut("conflict.rs") {
        buf.open_three_way_merge("base\n", "ours\n", "theirs\n");
        assert_eq!(
            buf.merge_doc.as_ref().map_or(0, |m| m.unresolved_count()),
            1
        );
    }
    view.execute_palette_action("editor: resolve conflict ours")
        .unwrap_or_else(|e| panic!("resolve ours: {e}"));
    assert_eq!(
        view.shell
            .ide()
            .buffers
            .get("conflict.rs")
            .and_then(|b| b.merge_doc.as_ref())
            .map_or(1, |m| m.unresolved_count()),
        0
    );

    // Bottom drawer task trust gate + process explorer protection.
    view.shell
        .dispatch_subsystem_action(crate::subsystems::SubsystemAction::TaskRegister(
            crate::subsystems::UiTaskEntry {
                label: "test".to_owned(),
                group: "test".to_owned(),
                depends_on: Vec::new(),
                source: ".srx/tasks.toml".to_owned(),
                auto_run_denied: false,
                command: "cargo".to_owned(),
                args: vec!["test".to_owned()],
                cwd: None,
            },
        ))
        .unwrap_or_else(|e| panic!("task reg: {e}"));
    assert!(view.check_or_run_ui_task("test").is_err());
    view.execute_palette_action("workspace: toggle trust")
        .unwrap_or_else(|e| panic!("trust: {e}"));
    assert!(view.check_or_run_ui_task("test").is_ok());

    let _ = view
        .shell
        .subsystems_mut()
        .processes
        .upsert(crate::subsystems::UiProcessEntry {
            pid: 100,
            name: "srxd".to_owned(),
            kind: "daemon".to_owned(),
            protected_daemon: true,
            rss_kib: 10_000,
        });
    let _ = view
        .shell
        .subsystems_mut()
        .processes
        .upsert(crate::subsystems::UiProcessEntry {
            pid: 200,
            name: "worker".to_owned(),
            kind: "lsp".to_owned(),
            protected_daemon: false,
            rss_kib: 4_000,
        });
    assert!(view.terminate_ui_process(100).is_err());
    assert!(view.terminate_ui_process(200).is_ok());

    // TV kiosk denies mutating actions and allows read-only PDF navigation.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    for act in [
        "view: toggle centered layout",
        "layout: save current",
        "editor: resolve conflict ours",
        "preview: media next",
        "preview: toggle markdown sync",
    ] {
        assert_eq!(
            kiosk.execute_palette_action(act),
            Err(SurfaceError::TvKioskReadOnly),
            "expected TvKioskReadOnly for {act}"
        );
    }
    assert_eq!(
        kiosk.check_or_run_ui_task("test"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.terminate_ui_process(200),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert!(
        kiosk
            .execute_palette_action("preview: pdf next page")
            .is_ok()
    );
}

#[test]
fn cross_os_shortcuts_preserve_terminal_passthrough_and_inline_ctrl_k() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(view.active_input, InputTarget::None);

    // Ctrl+K opens palette when no inline input or TerminalLive is focused.
    assert!(view.handle_key_input_with_modifiers("k", Some("k"), true, false, false));
    assert!(view.palette_open);
    assert!(view.handle_key_input_with_modifiers("escape", None, false, false, false));
    assert!(!view.palette_open);

    // Ctrl+, opens settings; Ctrl+\ cycles split; Ctrl+Shift+I toggles inspector; Ctrl+Shift+M morphs mode.
    assert!(view.handle_key_input_with_modifiers(",", Some(","), true, false, false));
    assert!(view.settings_open);
    assert!(view.handle_key_input_with_modifiers("escape", None, false, false, false));

    let before_split = (
        view.terminal_drawer_open,
        view.terminal_maximized,
        view.terminal_split_axis,
    );
    assert!(view.handle_key_input_with_modifiers("\\", Some("\\"), true, false, false));
    assert_ne!(
        (
            view.terminal_drawer_open,
            view.terminal_maximized,
            view.terminal_split_axis
        ),
        before_split
    );

    let before_insp = view.inspector_open;
    assert!(view.handle_key_input_with_modifiers("i", Some("I"), true, false, true));
    assert_ne!(view.inspector_open, before_insp);

    let before_mode = view.shell.layout.mode;
    assert!(view.handle_key_input_with_modifiers("m", Some("M"), true, false, true));
    assert_ne!(view.shell.layout.mode, before_mode);

    // Inside TerminalLive, unshifted Ctrl+K, Ctrl+,, and Ctrl+\ do NOT trigger workbench chrome.
    view.active_input = InputTarget::TerminalLive;
    let split_in_term = (
        view.terminal_drawer_open,
        view.terminal_maximized,
        view.terminal_split_axis,
    );
    assert!(view.handle_key_input_with_modifiers("k", Some("k"), true, false, false));
    assert!(!view.palette_open);
    assert!(view.handle_key_input_with_modifiers(",", Some(","), true, false, false));
    assert!(!view.settings_open);
    assert!(view.handle_key_input_with_modifiers("\\", Some("\\"), true, false, false));
    assert_eq!(
        (
            view.terminal_drawer_open,
            view.terminal_maximized,
            view.terminal_split_axis
        ),
        split_in_term
    );
}

#[test]
fn safety_capsule_keyboard_navigation_and_morph_popover_home_end() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    // MorphPopover Home/End move to Auto (first) and Full (last).
    view.open_morph_popover();
    assert!(view.morph_popover_open);
    assert!(view.handle_key_input_with_modifiers("end", None, false, false, false));
    assert!(!view.shell.morph_slider.auto);
    assert_eq!(
        view.shell.morph_slider.preferred_profile,
        Some(srx_proto::FidelityProfile::Optical)
    );
    assert!(view.handle_key_input_with_modifiers("home", None, false, false, false));
    assert!(view.shell.morph_slider.auto);
    view.close_overlays();

    // Seed two pending approvals and verify Up/Down/Tab/Enter/D and strict Esc refusal.
    let mut live = view.shell.live_state().clone();
    live.approvals = vec![
        srx_proto::PendingApprovalRecord {
            id: "ap-1".to_owned(),
            session_id: None,
            title: "First".to_owned(),
            scope: "fs".to_owned(),
            status: "pending".to_owned(),
            created_ns: 1,
            decided_ns: None,
            thread_id: None,
            action_digest: None,
            action_risk: None,
            payload_blake3: None,
            assurance_ext: None,
        },
        srx_proto::PendingApprovalRecord {
            id: "ap-2".to_owned(),
            session_id: None,
            title: "Second".to_owned(),
            scope: "net".to_owned(),
            status: "pending".to_owned(),
            created_ns: 2,
            decided_ns: None,
            thread_id: None,
            action_digest: None,
            action_risk: None,
            payload_blake3: None,
            assurance_ext: None,
        },
    ];
    view.shell.set_live_state_for_test(live);
    view.open_approval_capsule();
    assert_eq!(view.approval_selected, 0);
    assert!(view.handle_key_input_with_modifiers("down", None, false, false, false));
    assert_eq!(view.approval_selected, 1);
    assert!(view.handle_key_input_with_modifiers("down", None, false, false, false));
    assert_eq!(view.approval_selected, 1); // clamped at last pending item
    assert!(view.handle_key_input_with_modifiers("up", None, false, false, false));
    assert_eq!(view.approval_selected, 0);
    assert!(view.handle_key_input_with_modifiers("tab", None, false, false, false));
    assert_eq!(view.approval_selected, 1);
    assert!(view.handle_key_input_with_modifiers("backtab", None, false, false, true));
    assert_eq!(view.approval_selected, 0);

    // Escape remains strictly blocked with micro-hint (VER-SURF-27).
    assert!(view.handle_key_input_with_modifiers("escape", None, false, false, false));
    assert!(view.approval_capsule_open);
    assert!(view.approval_esc_hint_visible);
    assert_eq!(
        view.status_message,
        crate::gpui::capsule::APPROVAL_ESC_MICRO_HINT
    );

    // Enter / D route through decide_approval (offline reports daemon error, never dismisses Esc).
    assert!(view.handle_key_input_with_modifiers("enter", None, false, false, false));
    assert_ne!(
        view.status_message,
        crate::gpui::capsule::APPROVAL_ESC_MICRO_HINT
    );
    assert!(view.handle_key_input_with_modifiers("d", Some("d"), false, false, false));
    assert!(view.approval_capsule_open);
}

#[test]
fn sort_diff_by_risk_manifest_retains_auth_hunk_ahead_of_oversized_lockfile() {
    let lock_body = "x".repeat(300 * 1024);
    let lock_sec = format!(
        "diff --git a/Cargo.lock b/Cargo.lock\n--- a/Cargo.lock\n+++ b/Cargo.lock\n@@ -1,1 +1,1 @@\n+{lock_body}\n"
    );
    let auth_sec = "diff --git a/crates/srx-policy/src/auth.rs b/crates/srx-policy/src/auth.rs\n--- a/crates/srx-policy/src/auth.rs\n+++ b/crates/srx-policy/src/auth.rs\n@@ -1,1 +1,1 @@\n+pub fn allow() {}\n";
    let combined = format!("{lock_sec}{auth_sec}");

    let (sorted, dropped) =
        SharbhDesktopView::sort_diff_by_risk_manifest(&combined, MAX_WORKTREE_DIFF_BYTES);
    assert_eq!(dropped, 1);
    assert!(sorted.contains("crates/srx-policy/src/auth.rs"));
    assert!(!sorted.contains("Cargo.lock"));
    assert!(sorted.len() <= MAX_WORKTREE_DIFF_BYTES);
}

#[test]
fn minimal_boot_defaults_f2_flat_and_collapsed_drawers() {
    let layout = WorkbenchLayoutV1::default();
    assert!(layout.rail_collapsed);
    assert!(!layout.inspector_open);
    assert_eq!(layout.center_split, "code_only");

    let view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(view.active_stage_overlay, None);
    assert!(view.sidebar_collapsed);
    assert!(!view.inspector_open);
    assert!(!view.terminal_drawer_open);
    assert!(view.shell.morph_slider.auto);
    assert_eq!(view.shell.morph_slider.preferred_profile, None);
    assert_eq!(
        view.shell.morph_slider.active_profile,
        view.shell.active_effect_intent().profile
    );
    #[cfg(target_os = "windows")]
    let vibrancy = WindowBackgroundAppearance::MicaBackdrop;
    #[cfg(not(target_os = "windows"))]
    let vibrancy = WindowBackgroundAppearance::Blurred;

    assert_eq!(
        resolve_native_window_background(
            srx_kit::BackdropMode::Auto,
            120_000,
            None,
            false,
            ThemeId::SharbhDark,
            true,
        ),
        vibrancy
    );
    assert_eq!(
        resolve_native_window_background(
            srx_kit::BackdropMode::Auto,
            120_000,
            None,
            false,
            ThemeId::SharbhDark,
            false,
        ),
        WindowBackgroundAppearance::Opaque
    );
    assert_eq!(view.ui_density, srx_kit::density::UiDensity::Normal);

    // Kiosk stays read-only and locked to Comfortable.
    let kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(kiosk.ui_density, srx_kit::density::UiDensity::Comfortable);
    assert_eq!(
        kiosk.effective_density().effective,
        srx_kit::density::UiDensity::Comfortable
    );
}

#[test]
fn ui_density_persists_restores_locks_kiosk_and_clamps_safety_capsule() {
    use srx_kit::density::{DensityClampReason, UiDensity, density_metrics};

    let dir = std::env::temp_dir().join(format!("srx-ui-density-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let cfg_path = dir.join("config.toml");

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.set_surface_config_path(Some(cfg_path.clone()));
    let res = view
        .set_ui_density(UiDensity::Compact)
        .unwrap_or_else(|e| panic!("set_ui_density Compact: {e}"));
    assert_eq!(res.effective, UiDensity::Compact);
    assert_eq!(view.ui_density, UiDensity::Compact);
    assert_eq!(view.effective_density_metrics().card_pad_px, 4);
    // Zone-0 SafetyCapsule stays clamped >= Normal even in Compact mode.
    assert_eq!(
        density_metrics(UiDensity::Compact).capsule_pad_px,
        density_metrics(UiDensity::Normal).capsule_pad_px
    );
    assert_eq!(
        density_metrics(UiDensity::Compact).capsule_gap_px,
        density_metrics(UiDensity::Normal).capsule_gap_px
    );
    // Terminal font metrics remain fixed across density modes.
    assert_eq!(crate::gpui::tokens::TERM_FONT_PX, 13.0);
    assert_eq!(crate::gpui::tokens::TERM_LINE_H, 18.0);

    let text = std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| panic!("read cfg: {e}"));
    let parsed = srx_kit::read_user_global_surface_config_from_text(&text);
    assert_eq!(parsed.density, Some(UiDensity::Compact));

    // Fresh desktop view restores UiDensity from UserGlobal [surface].density.
    let mut restored = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    restored.restore_surface_preferences(parsed);
    assert_eq!(restored.ui_density, UiDensity::Compact);
    assert_eq!(restored.effective_density().effective, UiDensity::Compact);

    // Morph/backdrop persistence preserves density rather than wiping it to None.
    view.apply_backdrop_mode_change(srx_kit::BackdropMode::Opaque);
    let after_backdrop =
        std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| panic!("read cfg 2: {e}"));
    assert_eq!(
        srx_kit::read_user_global_surface_config_from_text(&after_backdrop).density,
        Some(UiDensity::Compact)
    );

    // TV Kiosk refuses density mutation and unconditionally clamps restored Compact -> Comfortable.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.set_surface_config_path(Some(cfg_path.clone()));
    assert_eq!(
        kiosk.set_ui_density(UiDensity::Compact),
        Err(SurfaceError::TvKioskReadOnly)
    );
    kiosk.restore_surface_preferences(parsed);
    assert_eq!(kiosk.ui_density, UiDensity::Comfortable);
    assert_eq!(kiosk.effective_density().effective, UiDensity::Comfortable);
    assert_eq!(
        srx_kit::density::resolve_effective_density(
            UiDensity::Compact,
            srx_kit::density::DensitySource::UserGlobal,
            true,
            None
        )
        .clamp_reason,
        Some(DensityClampReason::TvKioskLocked)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn turn_zero_starter_chips_disappear_after_first_turn_and_diff_counts_match() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(view.turn_zero_starter_chips_visible());

    view.run_starter_chip_action("files");
    assert!(!view.sidebar_collapsed);
    view.run_starter_chip_action("diff");
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Review);
    assert_eq!(view.review_sub_tab, ReviewSubTab::Diff);

    let sample = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,2 +1,3 @@
-let a = 1;
+let a = 2;
+let b = 3;
";
    assert_eq!(view.load_unified_diff(sample), 1);
    assert_eq!(view.diff_line_counts(), (2, 1));

    view.oc.chat_composer.input = "hello sharbh".to_owned();
    let _ = view.oc.submit_chat_composer();
    assert!(!view.turn_zero_starter_chips_visible());
}

#[test]
fn workspace_zed_config_strips_theme_and_density_keys_inv_surf_02() {
    let dir = std::env::temp_dir().join(format!("srx-ui-zed-strip-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".zed")).unwrap_or_else(|e| panic!("mkdir .zed: {e}"));
    std::fs::write(
        dir.join(".zed/settings.json"),
        r#"{
            "theme": { "mode": "light", "dark": "EvilDark", "light": "EvilLight" },
            "ui_density": "compact",
            "density": "compact",
            "icon_theme": "evil-icons",
            "surface": { "density": "compact", "profile": "full" },
            "tab_size": 2
        }"#,
    )
    .unwrap_or_else(|e| panic!("write settings.json: {e}"));

    let mut delta = ZedDeltaWorkbench::default();
    let orig_theme = delta.settings.theme.clone();
    let loaded = delta.load_workspace_zed_configs(&dir);
    assert_eq!(loaded, 1);
    assert_eq!(delta.settings.theme, orig_theme);
    assert_eq!(delta.settings.tab_size, 2);
    for key in [
        "theme",
        "ui_density",
        "density",
        "icon_theme",
        "surface.density",
        "surface.profile",
    ] {
        assert!(
            delta.ignored_unsafe_keys.iter().any(|k| k == key),
            "expected stripped key '{key}' in {:?}",
            delta.ignored_unsafe_keys
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn single_scrollback_active_session_text_and_eviction() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(view.active_session_text().is_empty());

    let mut s1 = TerminalScreen::new(80, 24);
    s1.feed("hello wave3\r\n");
    let mut s2 = TerminalScreen::new(80, 24);
    s2.feed("stale session\r\n");
    view.terminal_emulators.insert("s-1".to_owned(), s1);
    view.terminal_emulators.insert("s-2".to_owned(), s2);
    view.session_cursors.insert("s-1".to_owned(), 10);
    view.session_cursors.insert("s-2".to_owned(), 20);
    view.last_term_dims.insert("s-1".to_owned(), (80, 24));
    view.last_term_dims.insert("s-2".to_owned(), (80, 24));
    view.selected_session = Some("s-1".to_owned());

    assert!(view.active_session_text().contains("hello wave3"));

    // Clear empties active_session_text without dropping cursor.
    view.clear_selected_session_output();
    assert!(view.active_session_text().is_empty());
    assert_eq!(view.session_cursors.get("s-1").copied(), Some(10));

    // Evicting removed sessions clears dead entries and clears stale selected_session.
    let live: BTreeSet<String> = ["s-2".to_owned()].into_iter().collect();
    view.evict_removed_sessions(&live);
    assert!(view.selected_session.is_none());
    assert!(!view.terminal_emulators.contains_key("s-1"));
    assert!(!view.session_cursors.contains_key("s-1"));
    assert!(!view.last_term_dims.contains_key("s-1"));
    assert!(view.terminal_emulators.contains_key("s-2"));
}

#[test]
fn gpui_session_read_v2_tracks_generation_clears_on_reset_and_evicts_cleanly() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.selected_session = Some("s-1".to_owned());

    // Initial v2 read adopts generation 3 and appends output.
    let changed1 = view.apply_session_read_v2_result(
        "s-1".to_owned(),
        srx_proto::SessionReadV2Resp {
            session_id: "s-1".to_owned(),
            generation: 3,
            next_seq: 5,
            oldest_available_seq: 0,
            truncated: false,
            data_utf8: "first output\r\n".to_owned(),
            alive: true,
            exit_code: None,
        },
    );
    assert!(changed1);
    assert_eq!(view.session_read_v2_params("s-1"), (5, Some(3)));
    assert_eq!(view.session_cursors.get("s-1").copied(), Some(5));
    assert!(view.active_session_text().contains("first output"));

    // Generation bump resets emulator, updates cursor/generation, and tags status_message.
    let changed2 = view.apply_session_read_v2_result(
        "s-1".to_owned(),
        srx_proto::SessionReadV2Resp {
            session_id: "s-1".to_owned(),
            generation: 4,
            next_seq: 2,
            oldest_available_seq: 0,
            truncated: false,
            data_utf8: "fresh gen\r\n".to_owned(),
            alive: true,
            exit_code: None,
        },
    );
    assert!(changed2);
    assert_eq!(view.session_read_v2_params("s-1"), (2, Some(4)));
    assert_eq!(view.session_cursors.get("s-1").copied(), Some(2));
    assert!(!view.active_session_text().contains("first output"));
    assert!(view.active_session_text().contains("fresh gen"));
    assert!(
        view.status_message.contains("[resync=GenerationChanged]"),
        "status={}",
        view.status_message
    );

    // Evicting removed session clears both cursor maps.
    let live: BTreeSet<String> = ["s-other".to_owned()].into_iter().collect();
    view.evict_removed_sessions(&live);
    assert!(!view.session_cursors.contains_key("s-1"));
    assert!(!view.session_cursor_trackers.contains_key("s-1"));
}

#[test]
fn community_theme_ref_materializes_distinct_palette_and_preserves_opaque_floors() {
    use crate::gpui::tokens::{morph_chrome_bg_palette, rgba8, zone1_overlay_bg_palette};
    use srx_icons::community::{CommunityThemeId, ThemeRef};
    use srx_kit::{EffectIntent, ShaderPassId};
    use srx_proto::FidelityProfile;

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let sharbh_bg = view.shell.active_palette().chrome().bg_canvas;
    let sharbh_accent = view.shell.active_palette().chrome().accent_primary;

    view.shell.set_theme_ref(
        ThemeRef::Community(CommunityThemeId::CatppuccinMocha),
        false,
    );
    assert_eq!(view.shell.theme_ref().slug(), "catppuccin-mocha");
    let cat_pal = view.shell.active_palette();
    assert_ne!(cat_pal.chrome().bg_canvas, sharbh_bg);
    assert_ne!(cat_pal.chrome().accent_primary, sharbh_accent);

    view.shell
        .set_theme_ref(ThemeRef::Community(CommunityThemeId::Nord), false);
    let nord_pal = view.shell.active_palette();
    assert_ne!(nord_pal.chrome().bg_canvas, cat_pal.chrome().bg_canvas);

    let full_blur = EffectIntent {
        profile: FidelityProfile::Optical,
        effect_mix_bps: 10_000,
        blur_enabled: true,
        shadow_enabled: true,
        motion_horizon_ms: 200,
        shader_pass: ShaderPassId::None,
        color_space: srx_kit::DisplayColorSpace::HdrEdr,
    };
    for id in [ThemeId::HcDark, ThemeId::HcLight, ThemeId::ShunyaDark] {
        view.shell.set_theme(id, false);
        let pal = view.shell.active_palette();
        assert_eq!(morph_chrome_bg_palette(&pal, full_blur).a, 1.0);
        assert_eq!(zone1_overlay_bg_palette(&pal, full_blur).a, 1.0);
        assert_eq!(
            zone1_overlay_bg_palette(&pal, full_blur),
            rgba8(pal.chrome().bg_overlay)
        );
    }
}

#[test]
fn desktop_community_themes_preserve_family_across_polarity_and_cvd_toggles() {
    use srx_icons::community::{CommunityThemeId, ThemeRef};
    use srx_kit::ThemePolarityMode;

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    for slug in [
        "catppuccin",
        "nord",
        "ayu",
        "rosepine",
        "tokyonight",
        "gruvbox",
        "everforest",
        "kanagawa",
        "dracula",
        "solarized",
        "github",
        "onedark",
    ] {
        let Some(tref) = ThemeRef::from_slug(slug) else {
            panic!("community slug must resolve: {slug}");
        };
        view.shell.set_theme_ref(tref, false);
        assert_eq!(view.shell.theme_ref(), tref);
    }

    view.shell.set_theme_ref(
        ThemeRef::Community(CommunityThemeId::CatppuccinMocha),
        false,
    );
    assert!(view.toggle_cvd_safe());
    assert_eq!(
        view.shell.theme_ref(),
        ThemeRef::Community(CommunityThemeId::CatppuccinMocha)
    );
    assert_eq!(
        view.shell
            .set_theme_polarity(ThemePolarityMode::Light, false),
        ThemeRef::Community(CommunityThemeId::CatppuccinLatte)
    );
    assert_eq!(
        view.shell.set_theme_polarity(ThemePolarityMode::Dark, true),
        ThemeRef::Community(CommunityThemeId::CatppuccinMocha)
    );
    assert!(view.shell.is_cvd_safe());

    view.shell
        .set_theme_ref(ThemeRef::Community(CommunityThemeId::Nord), false);
    assert_eq!(
        view.shell
            .set_theme_polarity(ThemePolarityMode::Light, true),
        ThemeRef::Community(CommunityThemeId::Nord)
    );
}

#[test]
fn virtual_diff_triage_unbounded_per_hunk_actions_and_undo_toast() {
    use srx_kit::{MAX_PARSED_HUNKS, VirtualDiffProjection, VirtualDiffRowKind};

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let mut big_diff = String::new();
    for i in 0..30usize {
        big_diff.push_str(&format!(
            "diff --git a/src/file_{i}.rs b/src/file_{i}.rs\n--- a/src/file_{i}.rs\n+++ b/src/file_{i}.rs\n@@ -1,25 +1,25 @@\n"
        ));
        for line in 0..25usize {
            big_diff.push_str(&format!("+let line_{i}_{line} = {line};\n"));
        }
    }
    let loaded = view.load_unified_diff(&big_diff);
    assert_eq!(loaded, 30);
    assert!(!view.diff_truncated);

    let proj =
        VirtualDiffProjection::from_review(&view.shell.diff_review, true, view.diff_truncated);
    assert_eq!(proj.hunk_count(), 30);
    // 30 * (1 header + 26 lines incl @@) > 12*12 cap.
    assert!(proj.total_rows() > 750);
    let sample_row = proj.slice(&view.shell.diff_review, 20..21);
    assert!(matches!(
        sample_row.first().map(|r| &r.kind),
        Some(VirtualDiffRowKind::DiffLine { line_index: 19, .. })
    ));

    // > MAX_PARSED_HUNKS sets diff_truncated.
    let mut many_hunks = String::new();
    for i in 0..(MAX_PARSED_HUNKS + 4) {
        many_hunks.push_str(&format!(
            "diff --git a/h/f{i}.rs b/h/f{i}.rs\n--- a/h/f{i}.rs\n+++ b/h/f{i}.rs\n@@ -1,1 +1,1 @@\n+x{i}\n"
        ));
    }
    let capped = view.load_unified_diff(&many_hunks);
    assert_eq!(capped, MAX_PARSED_HUNKS);
    assert!(view.diff_truncated);

    // Per-hunk Accept / Reject protects manual human edits and blocks TV kiosk.
    let mut act = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let _ = act.load_unified_diff(
        "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -1 +1 @@\n+a\n\
         diff --git a/b.rs b/b.rs\n--- a/b.rs\n+++ b/b.rs\n@@ -1 +1 @@\n+b\n\
         diff --git a/c.rs b/c.rs\n--- a/c.rs\n+++ b/c.rs\n@@ -1 +1 @@\n+c\n",
    );
    act.shell.diff_review.hunks[0].is_human_edit = true;
    let cid_human = act.shell.diff_review.hunks[0].change_id;
    let cid_accept = act.shell.diff_review.hunks[1].change_id;
    let cid_reject = act.shell.diff_review.hunks[2].change_id;

    assert!(act.reject_diff_hunk(cid_human).is_err());
    assert!(act.accept_diff_hunk(cid_accept).is_ok());
    assert!(act.reject_diff_hunk(cid_reject).is_ok());
    assert_eq!(act.shell.diff_review.hunks.len(), 1);
    assert_eq!(act.shell.diff_review.hunks[0].change_id, cid_human);

    // Add an agent hunk and round-trip reject_all_agent_hunks + undo_reject_all.
    act.shell.diff_review.hunks.push(srx_kit::ReviewHunkEntry {
        path: "agent.rs".to_owned(),
        text: "+agent".to_owned(),
        is_human_edit: false,
        change_id: srx_proto::ChangeId([9u8; 16]),
    });
    assert!(act.reject_all_agent_hunks().is_ok());
    assert!(act.shell.diff_review.active_toast.is_some());
    assert_eq!(act.shell.diff_review.hunks.len(), 1);
    assert!(act.undo_reject_all().is_ok());
    assert!(act.shell.diff_review.active_toast.is_none());
    assert_eq!(act.shell.diff_review.hunks.len(), 2);

    // TV Kiosk denies mutations.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    let _ = kiosk
        .load_unified_diff("diff --git a/k.rs b/k.rs\n--- a/k.rs\n+++ b/k.rs\n@@ -1 +1 @@\n+k\n");
    let cid_k = kiosk.shell.diff_review.hunks[0].change_id;
    assert_eq!(
        kiosk.accept_diff_hunk(cid_k),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.reject_diff_hunk(cid_k),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn gpui_sublime_post_wave4_errata_workflows() {
    let dir = std::env::temp_dir().join(format!("srx-ui-sublime-errata-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let file_path = dir.join("sample.rs");
    std::fs::write(
        &file_path,
        "fn alpha() {\n    let count = 1;\n}\nfn target_sym() {\n    let marker = 2;\n}\n",
    )
    .unwrap_or_else(|e| panic!("write sample.rs: {e}"));

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("sample.rs")
        .unwrap_or_else(|e| panic!("open sample.rs: {e}"));

    // 1. Distraction-Free Mode saves and restores chrome state.
    view.sidebar_collapsed = false;
    view.inspector_open = true;
    view.terminal_drawer_open = true;
    assert!(view.toggle_distraction_free().unwrap_or(false));
    assert!(view.distraction_free);
    assert!(view.sidebar_collapsed);
    assert!(!view.inspector_open);
    assert!(!view.terminal_drawer_open);
    assert!(!view.toggle_distraction_free().unwrap_or(true));
    assert!(!view.sidebar_collapsed);
    assert!(view.inspector_open);
    assert!(view.terminal_drawer_open);

    // Kiosk TV rejects Distraction-Free Mode.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert!(matches!(
        kiosk.toggle_distraction_free(),
        Err(srx_kit::SurfaceError::TvKioskReadOnly)
    ));

    // 2. Bookmarks toggle, navigate, and clear.
    view.select_editor_line(0)
        .unwrap_or_else(|e| panic!("select line 0: {e}"));
    assert!(
        view.execute_palette_action("editor: toggle bookmark")
            .is_ok()
    );
    view.select_editor_line(3)
        .unwrap_or_else(|e| panic!("select line 3: {e}"));
    assert!(view.toggle_bookmark().unwrap_or(false));
    assert!(
        view.workspace
            .active_doc
            .as_ref()
            .is_some_and(|d| d.is_line_bookmarked(1) && d.is_line_bookmarked(4))
    );
    assert_eq!(view.next_bookmark().unwrap_or(None), Some(0));
    assert!(view.execute_palette_action("editor: next bookmark").is_ok());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(3)
    );
    assert_eq!(view.prev_bookmark().unwrap_or(None), Some(0));
    assert!(view.clear_bookmarks().is_ok());
    assert!(
        view.workspace
            .active_doc
            .as_ref()
            .is_some_and(|d| d.bookmarked_lines().is_empty())
    );

    // 3. Soft undo / redo restores cursor without editing text.
    let before_text = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| d.buffer.to_bytes())
        .unwrap_or_default();
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
        doc.cursor_col = 0;
        doc.sync_cursor_state_from_line_col();
        doc.push_soft_undo();
        doc.cursor_line = 2;
        doc.cursor_col = 1;
        doc.sync_cursor_state_from_line_col();
    }
    assert!(view.soft_undo().unwrap_or(false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(0)
    );
    assert!(view.soft_redo().unwrap_or(false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(2)
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.buffer.to_bytes())
            .unwrap_or_default(),
        before_text
    );

    // 4. Declarative macro recording and bounded playback via EditorCanvas.
    view.active_input = InputTarget::EditorCanvas;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
        doc.cursor_col = 0;
        doc.sync_cursor_state_from_line_col();
    }
    assert!(view.handle_key_input_full("q", None, true, false, false, false));
    assert!(
        view.workspace
            .active_doc
            .as_ref()
            .is_some_and(|d| d.is_macro_recording())
    );
    assert!(view.handle_key_input_full("x", Some("x"), false, false, false, false));
    assert!(view.handle_key_input_full("y", Some("y"), false, false, false, false));
    assert!(view.handle_key_input_full("q", None, true, false, false, false));
    assert!(
        view.workspace
            .active_doc
            .as_ref()
            .is_some_and(|d| !d.is_macro_recording())
    );
    assert_eq!(view.play_last_macro().unwrap_or(0), 2);
    let line0 = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.visible_lines(0, 1).into_iter().next())
        .map(|(_, t)| t)
        .unwrap_or_default();
    assert!(
        line0.starts_with("xyxyfn alpha"),
        "unexpected line0: {line0}"
    );

    // 5. Compound Goto Anything across file:line:col, @symbol, #word, ##word, and QuickOpen.
    assert!(view.run_compound_goto("sample.rs:2:5").is_ok());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| (d.cursor_line, d.cursor_col)),
        Some((1, 4))
    );
    assert!(view.run_compound_goto("@target_sym").is_ok());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(3)
    );
    assert!(view.run_compound_goto("#marker").is_ok());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(4)
    );
    assert!(view.run_compound_goto("##count").is_ok());
    assert_eq!(view.workspace.workspace_search_query, "count");
    view.workspace.quick_open_query = "sample.rs:3:1".to_owned();
    assert!(view.submit_quick_open().is_ok());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(2)
    );

    // 6. Sublime keymap import blocks SafetyCapsuleLock chords.
    let rep = view
        .import_sublime_keymap_text(
            r#"[
                { "keys": ["ctrl+d"], "command": "find_under_expand" },
                { "keys": ["alt+a"], "command": "cancel_approval" }
            ]"#,
        )
        .unwrap_or_else(|e| panic!("import sublime keymap: {e}"));
    assert_eq!(rep.imported_count, 1);
    assert_eq!(rep.blocked_safety_chords.len(), 1);
    assert_eq!(view.imported_sublime_rules.len(), 1);

    // 7. Keymap preset Sublime selection.
    assert!(
        view.execute_palette_action("editor: keymap sublime")
            .is_ok()
    );
    assert_eq!(view.keymap_preset, srx_kit::KeymapPreset::Sublime);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_sublime_wave5_snippet_expansion_and_color_scheme_import() {
    let dir = std::env::temp_dir().join(format!("srx-ui-sublime-w5-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("main.rs"), "").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    // Valid snippet imports and expands tabstops into the active buffer.
    let rep = view
        .import_sublime_snippet_text(
            r#"<snippet><content><![CDATA[fn ${1:greet}() {}]]></content><tabTrigger>fg</tabTrigger></snippet>"#,
        )
        .unwrap_or_else(|e| panic!("snippet import: {e}"));
    assert_eq!(rep.imported_count, 1);
    let expanded = view
        .expand_sublime_snippet_trigger("fg")
        .unwrap_or_else(|e| panic!("expand snippet: {e}"));
    assert_eq!(expanded, "fn greet() {}");
    let line0 = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| {
            d.visible_lines(0, 1)
                .into_iter()
                .map(|(_, s)| s)
                .collect::<String>()
        })
        .unwrap_or_default();
    assert!(line0.contains("fn greet() {}"), "got line0={line0:?}");

    // XXE snippet is rejected fail-closed.
    assert!(
        view.import_sublime_snippet_text(
            r#"<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><snippet><content>&e;</content><tabTrigger>x</tabTrigger></snippet>"#
        )
        .is_err()
    );

    // Valid color scheme records WCAG AA pass.
    let scheme_rep = view
        .import_sublime_color_scheme_text(
            r##"{ "name": "Wave5", "globals": { "background": "#101018", "foreground": "#f0f0f8" }, "rules": [{ "scope": "keyword", "foreground": "#89b4fa" }] }"##,
        )
        .unwrap_or_else(|e| panic!("color scheme import: {e}"));
    assert!(scheme_rep.imported_count >= 3);
    assert!(view.status_message.contains("WCAG AA pass"));
    assert_eq!(
        view.imported_sublime_color_scheme
            .as_ref()
            .map(|s| s.name.as_str()),
        Some("Wave5")
    );

    // TV kiosk refuses mutating Sublime Wave 5 imports and expansion.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(
        kiosk.import_sublime_snippet_text(
            "<snippet><content>x</content><tabTrigger>t</tabTrigger></snippet>"
        ),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.expand_sublime_snippet_trigger("t"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.import_sublime_color_scheme_text("{}"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn active_pacing_tier_drops_to_dormant_0hz_when_terminal_drawer_closed() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.shell.update_display_refresh_mhz(120_000, 100);
    let live = crate::daemon::DesktopLiveState {
        connected: true,
        sessions: vec![srx_proto::LiveSessionInfo {
            session_id: "s-idle".to_owned(),
            worktree_id: None,
            cwd: "/tmp".to_owned(),
            program: "/bin/sh".to_owned(),
            pid: 42,
            cols: 80,
            rows: 24,
            last_seq: 0,
            alive: true,
            exit_code: None,
            created_ns: 0,
        }],
        ..Default::default()
    };
    view.shell.set_live_state_for_test(live);
    view.streaming_enabled = true;
    view.active_stage_overlay = None;
    view.terminal_drawer_open = false;
    view.selected_session = Some("s-idle".to_owned());

    assert_eq!(view.active_pacing_tier(), PacingTier::Dormant0Hz);
    assert_eq!(view.stream_interval_ms(), None);

    view.terminal_drawer_open = true;
    assert_eq!(
        view.active_pacing_tier(),
        PacingTier::InteractiveNative {
            refresh_mhz: 120_000
        }
    );
    assert!(view.stream_interval_ms().is_some());
}

#[test]
fn external_launcher_rejects_sensitive_paths_and_kiosk_and_marks_pdf_svg_handoff() {
    let dir = std::env::temp_dir().join(format!("srx-ui-launcher-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("assets")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(dir.join("assets/spec.pdf"), b"%PDF-1.7\n")
        .unwrap_or_else(|e| panic!("write pdf: {e}"));
    std::fs::write(dir.join("assets/arch.svg"), b"<svg></svg>")
        .unwrap_or_else(|e| panic!("write svg: {e}"));

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    for bad in [".env", ".ssh/id_ed25519", ".git/config", "certs/dev.pem"] {
        assert!(view.build_external_editor_command("zed", bad).is_err());
        assert!(
            view.build_external_open_command("viewer", &["viewer".to_owned()], bad)
                .is_err()
        );
    }
    assert!(
        view.build_external_open_command("rm", &["viewer".to_owned()], "assets/spec.pdf")
            .is_err()
    );
    let (prog, args) = view
        .build_external_open_command("viewer", &["viewer".to_owned()], "assets/spec.pdf")
        .unwrap_or_else(|e| panic!("open cmd: {e}"));
    assert_eq!(prog, "viewer");
    assert_eq!(args.first().map(String::as_str), Some("--"));

    assert!(view.open_workspace_file("assets/spec.pdf").is_ok());
    assert!(view.status_message.contains("Open in..."));
    assert!(view.open_workspace_file("assets/arch.svg").is_ok());
    assert!(view.status_message.contains("Open in..."));

    let kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(
        kiosk.build_external_editor_command("zed", "assets/spec.pdf"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_wave3_shortcuts_progressive_tabs_focus_stack_and_layout_v2() {
    let dir = std::env::temp_dir().join(format!("srx-ui-wave3-shell-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state_dir = dir.join("state");
    let ws_dir = dir.join("ws");
    std::fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    std::fs::create_dir_all(&ws_dir).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    std::fs::write(ws_dir.join("one.rs"), "pub fn one() {}\n")
        .unwrap_or_else(|e| panic!("write one.rs: {e}"));
    std::fs::write(ws_dir.join("two.rs"), "pub fn two() {}\n")
        .unwrap_or_else(|e| panic!("write two.rs: {e}"));

    let mut view = SharbhDesktopView::with_workspace(
        Some(state_dir.clone()),
        Some(ws_dir),
        false,
        ThemeId::SharbhDark,
        false,
    );

    // 1. Canonical shortcuts: Cmd+Shift+P opens launcher; Cmd+P opens QuickOpen.
    assert!(!view.palette_open);
    assert!(view.handle_key_input_full("p", None, false, true, true, false));
    assert!(view.palette_open);
    view.close_overlays();
    assert!(!view.palette_open);
    assert!(view.handle_key_input_full("p", None, false, true, false, false));
    assert_eq!(view.active_input, InputTarget::QuickOpen);

    // 2. Canonical Cmd+Alt+M morphs ThreadFirst <-> IdeFull.
    view.active_input = InputTarget::None;
    assert_eq!(view.shell.layout.mode, WorkspaceMode::ThreadFirst);
    assert!(view.handle_key_input_full("m", None, false, true, false, true));
    assert_eq!(view.shell.layout.mode, WorkspaceMode::IdeFull);
    assert!(view.handle_key_input_full("m", None, false, true, false, true));
    assert_eq!(view.shell.layout.mode, WorkspaceMode::ThreadFirst);

    // 3. Progressive Editor tab strip in ThreadFirst vs dirty vs 2nd file vs IdeFull.
    view.open_workspace_file("one.rs")
        .unwrap_or_else(|e| panic!("open one.rs: {e}"));
    assert!(!view.show_editor_tab_strip());
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.dirty = true;
    }
    assert!(view.show_editor_tab_strip());
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.dirty = false;
    }
    assert!(!view.show_editor_tab_strip());
    view.open_workspace_file("two.rs")
        .unwrap_or_else(|e| panic!("open two.rs: {e}"));
    assert!(view.show_editor_tab_strip());
    view.close_editor_tab("two.rs");
    assert!(!view.show_editor_tab_strip());
    view.set_workspace_mode(WorkspaceMode::IdeFull);
    assert!(view.show_editor_tab_strip());

    // 4. FocusRestoreStack skips stale closed drawer frames and falls back to MainStage.
    view.terminal_drawer_open = true;
    view.push_focus_frame(PartRegion::TerminalDock, None);
    view.terminal_drawer_open = false;
    let restored = view.restore_focus_frame();
    assert_eq!(restored.region, PartRegion::MainStage);

    // 5. Repo-keyed workbench-layout.v2.json persists and forces drawers closed on cold boot.
    view.inspector_open = true;
    view.terminal_drawer_open = true;
    view.persist_workbench_layout();
    let v2_path = state_dir.join(crate::state::WORKBENCH_LAYOUT_V2_FILENAME);
    assert!(v2_path.exists());
    let loaded = crate::state::load_or_migrate_workbench_layout_v2(
        &v2_path,
        Some(&state_dir.join(WORKBENCH_LAYOUT_FILENAME)),
        view.repo_root_hash,
    )
    .unwrap_or_else(|e| panic!("load v2: {e}"));
    assert_eq!(loaded.layout.repo_root_hash, view.repo_root_hash);
    assert!(!loaded.layout.drawer_open);
    assert!(!loaded.layout.terminal_drawer_open);

    // Kiosk TV must never persist workbench-layout.v2.json.
    let kdir = dir.join("kiosk");
    std::fs::create_dir_all(&kdir).unwrap_or_else(|e| panic!("mkdir kiosk: {e}"));
    let kiosk = SharbhDesktopView::new(Some(kdir.clone()), true, ThemeId::SharbhDark, false);
    kiosk.persist_workbench_layout();
    assert!(
        !kdir
            .join(crate::state::WORKBENCH_LAYOUT_V2_FILENAME)
            .exists()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn non_reversible_approval_enforces_500ms_dwell_and_allows_immediate_deny() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let rec = srx_proto::PendingApprovalRecord {
        id: "ap-nr".to_owned(),
        session_id: Some("s-1".to_owned()),
        title: "Force push main".to_owned(),
        scope: "git:force_push".to_owned(),
        status: "pending".to_owned(),
        created_ns: 1,
        decided_ns: None,
        thread_id: Some("thr-1".to_owned()),
        action_digest: Some("0123456789abcdef".to_owned()),
        action_risk: Some("Non-Reversible".to_owned()),
        payload_blake3: None,
        assurance_ext: None,
    };
    let mut live = view.shell.live_state().clone();
    live.approvals = vec![rec.clone()];
    live.pending_approval_count = 1;
    view.shell.set_live_state_for_test(live);
    view.open_approval_capsule();

    let err = view
        .decide_approval("ap-nr".to_owned(), true)
        .err()
        .unwrap_or_else(|| panic!("expected 500 ms safety dwell error"));
    assert!(
        err.to_string().contains("500 ms safety dwell"),
        "unexpected error: {err}"
    );
    assert!(crate::daemon::check_approval_dwell(&rec, false, 0).is_ok());
}

#[test]
fn desktop_view_records_boot_and_drawer_perf_telemetry_in_srxcap() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.toggle_review_sub_tab(ReviewSubTab::Diff);
    view.toggle_review_sub_tab(ReviewSubTab::Plan);
    view.toggle_inspector(None);
    view.toggle_terminal_drawer();
    view.toggle_terminal_drawer();

    let lines = view
        .shell
        .telemetry
        .export_lines()
        .unwrap_or_else(|e| panic!("export: {e}"));
    assert!(lines.iter().any(|l| l.starts_with("[shell_boot]")));
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("[shell_perf] drawer.open_us="))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("[shell_perf] drawer.switch_us="))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("[shell_perf] memory.pss_kib="))
    );
}

#[test]
fn outliner_peer_view_block_stack_and_kiosk_dormant() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(srx_kit::PART_REGION_COUNT, 6);
    assert_eq!(view.shell.layout.mode, WorkspaceMode::ThreadFirst);
    assert!(!view.outliner.active);

    // Cmd+Shift+J toggles peer MainStage Outliner without changing WorkspaceMode.
    assert!(view.handle_key_input_full("j", None, false, true, true, false));
    assert!(view.outliner.active);
    assert_eq!(view.shell.layout.mode, WorkspaceMode::ThreadFirst);

    // BlockStack mounts inside ToolDrawer.
    view.inspector_open = true;
    view.active_drawer_tool = srx_kit::ToolId::BlockStack;
    view.outliner.push_block_stack(srx_kit::BlockStackRef {
        slug: "alpha".to_owned(),
        rel_path: "pages/Alpha.md".to_owned(),
        ord: 0,
        explicit_uuid: None,
        title: "Alpha".to_owned(),
        preview_redacted: "Summary".to_owned(),
    });
    assert_eq!(view.outliner.block_stack.refs.len(), 1);
    assert_eq!(
        view.workbench_layout_v2_snapshot().active_drawer_tool,
        "block_stack"
    );

    // TV kiosk reports Dormant graph status without spawning srx-index.
    let model = crate::gpui::kiosk::build_tv_wallboard_model(&view, 1920, 1080, 0, 0);
    let tile2 = model
        .tiles
        .iter()
        .find(|t| t.tile_id == 2)
        .unwrap_or_else(|| panic!("missing tile 2"));
    assert!(
        tile2.detail_line.contains("Graph Dormant"),
        "unexpected tile 2 detail: {}",
        tile2.detail_line
    );

    // Second Cmd+Shift+J returns to ThreadFirst peer view.
    assert!(view.handle_key_input_full("j", None, false, true, true, false));
    assert!(!view.outliner.active);
}

#[test]
fn outliner_v040_live_results_update_srs_graph_whiteboard_and_pdf_cas() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::GraphDatalogQuery(
            srx_proto::GraphDatalogQueryResp {
                graph_rev: 4,
                preset: srx_proto::DatalogResultPreset::Compact,
                strata_used: 1,
                joins_used: 2,
                recursive_depth: 0,
                rows: Vec::new(),
                total_count: 3,
                next_cursor: None,
                has_more: false,
                cas_overflow_digest: None,
                diagnostic: None,
            },
        ))
    );
    assert!(
        view.outliner
            .datalog_last_summary
            .as_deref()
            .is_some_and(|s| s.contains("3 rows"))
    );

    let card = srx_proto::SrsCardEntry {
        block_id: 9,
        slug: "sm2".to_owned(),
        rel_path: "pages/sm2.md".to_owned(),
        ord: 0,
        prompt_redacted: "Recall ease floor".to_owned(),
        answer_redacted: String::new(),
        ease_bp: 2500,
        interval_days: 1,
        repetitions: 0,
        lapses: 0,
        due_epoch_s: 1_700_000_000,
        last_rating: None,
    };
    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::SrsDueList(srx_proto::SrsDueListResp {
            graph_rev: 4,
            due_total: 1,
            cards: vec![card.clone()],
            next_cursor: None,
            has_more: false,
            cas_overflow_digest: None,
        },))
    );
    assert_eq!(view.outliner.srs_due_total, 1);

    let mut reviewed = card;
    reviewed.repetitions = 1;
    reviewed.interval_days = 6;
    reviewed.last_rating = Some(srx_proto::SrsRating::Good);
    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::SrsRecordReview(
            srx_proto::SrsRecordReviewResp {
                graph_rev: 5,
                card: reviewed,
            },
        ))
    );
    assert_eq!(view.outliner.srs_due_cards[0].interval_days, 6);
    assert!(
        view.outliner
            .srs_last_rating_note
            .as_deref()
            .is_some_and(|s| s.contains("Synced 'sm2'"))
    );

    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::GraphForceLayout(
            srx_proto::GraphForceLayoutResp {
                graph_rev: 5,
                iterations_run: 10,
                truncated: false,
                nodes: Vec::new(),
                edges: Vec::new(),
            },
        ))
    );
    assert_eq!(
        view.outliner.force_layout.as_ref().map(|l| l.graph_rev),
        Some(5)
    );

    let wb_doc = srx_kit::WhiteboardDocument {
        version: 1,
        title: "Arch".to_owned(),
        shapes: Vec::new(),
    };
    let wb_yaml =
        srx_kit::render_whiteboard_yaml(&wb_doc).unwrap_or_else(|e| panic!("wb yaml: {e}"));
    let wb_hash = [0x11u8; 32];
    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::WhiteboardLoad(
            srx_proto::WhiteboardLoadResp {
                rel_path: "whiteboards/arch.srx-board.yaml".to_owned(),
                blake3: wb_hash,
                yaml_body: wb_yaml,
                exists: true,
            },
        ))
    );
    assert_eq!(
        view.outliner.active_whiteboard_slug.as_deref(),
        Some("arch")
    );
    assert_eq!(view.outliner.active_whiteboard_blake3, wb_hash);

    // CAS conflict sets banner without overwriting hash.
    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::WhiteboardPatch(
            srx_proto::WhiteboardPatchResp {
                rel_path: "whiteboards/arch.srx-board.yaml".to_owned(),
                new_blake3: [0x22u8; 32],
                conflict: true,
                secret_blocked: false,
                shape_count: 0,
            },
        ))
    );
    assert!(view.outliner.conflict_banner.is_some());
    assert_eq!(view.outliner.active_whiteboard_blake3, wb_hash);

    // Secret block pauses auto-save.
    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::WhiteboardPatch(
            srx_proto::WhiteboardPatchResp {
                rel_path: "whiteboards/arch.srx-board.yaml".to_owned(),
                new_blake3: [0x33u8; 32],
                conflict: false,
                secret_blocked: true,
                shape_count: 0,
            },
        ))
    );
    assert!(view.outliner.auto_save_paused_reason.is_some());
    assert_eq!(view.outliner.active_whiteboard_blake3, wb_hash);

    // Successful patch advances BLAKE3 and clears banners.
    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::WhiteboardPatch(
            srx_proto::WhiteboardPatchResp {
                rel_path: "whiteboards/arch.srx-board.yaml".to_owned(),
                new_blake3: [0x44u8; 32],
                conflict: false,
                secret_blocked: false,
                shape_count: 0,
            },
        ))
    );
    assert_eq!(view.outliner.active_whiteboard_blake3, [0x44u8; 32]);
    assert!(view.outliner.conflict_banner.is_none());
    assert!(view.outliner.auto_save_paused_reason.is_none());

    let pdf_sidecar = srx_kit::PdfAnnotationSidecar {
        version: 1,
        pdf_stem: "paper".to_owned(),
        annotations: Vec::new(),
    };
    let pdf_yaml =
        srx_kit::render_pdf_annot_yaml(&pdf_sidecar).unwrap_or_else(|e| panic!("pdf yaml: {e}"));
    let pdf_hash = [0x55u8; 32];
    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::PdfAnnotationList(
            srx_proto::PdfAnnotationListResp {
                rel_path: "assets/paper.srx-annot.yaml".to_owned(),
                blake3: pdf_hash,
                yaml_body: pdf_yaml,
                exists: true,
            },
        ))
    );
    assert_eq!(view.outliner.active_pdf_stem.as_deref(), Some("paper"));
    assert_eq!(view.outliner.active_pdf_blake3, pdf_hash);

    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::PdfAnnotationUpsert(
            srx_proto::PdfAnnotationUpsertResp {
                rel_path: "assets/paper.srx-annot.yaml".to_owned(),
                new_blake3: [0x66u8; 32],
                conflict: false,
                secret_blocked: false,
                annotation_count: 0,
            },
        ))
    );
    assert_eq!(view.outliner.active_pdf_blake3, [0x66u8; 32]);
}

#[test]
fn collab_peer_node_id_parser_validates_hex_and_rejects_zero() {
    let sample = [0xABu8; 32];
    let mut hex = String::with_capacity(64);
    for b in sample {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    assert_eq!(crate::zed_collab::parse_peer_node_id(&hex), Some(sample));
    assert_eq!(crate::zed_collab::parse_peer_node_id(&"0".repeat(64)), None);
    assert_eq!(crate::zed_collab::parse_peer_node_id("abcd"), None);
    assert_eq!(crate::zed_collab::parse_peer_node_id(&"z".repeat(64)), None);
    assert_eq!(crate::zed_collab::parse_peer_node_id(&"a".repeat(66)), None);

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let applied = view.apply_collab_peer_cursors(vec![srx_proto::CollabPeerCursorDto {
        node_id: sample,
        device_label: "peer-a".to_owned(),
        doc_id: "src/main.rs".to_owned(),
        line: 12,
        col: 4,
        updated_lamport: 1,
    }]);
    assert_eq!(applied, 1);
    assert!(view.zed_collab.peers().contains_key(&hex));
}

#[test]
fn outliner_datalog_input_target_typing_and_result_rows_work() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.active_input = crate::gpui::state::InputTarget::OutlinerDatalog;
    assert!(view.handle_key_input_full("t", Some("t"), false, false, false, false));
    assert!(view.handle_key_input_full("o", Some("o"), false, false, false, false));
    assert!(view.handle_key_input_full("d", Some("d"), false, false, false, false));
    assert!(view.handle_key_input_full("o", Some("o"), false, false, false, false));
    assert_eq!(view.outliner.datalog_query_input, "todo");

    // Enter triggers request_outliner_datalog_query (safe no-op when offline/no vault).
    assert!(view.handle_key_input_full("enter", None, false, false, false, false));

    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::GraphDatalogQuery(
            srx_proto::GraphDatalogQueryResp {
                graph_rev: 9,
                preset: srx_proto::DatalogResultPreset::Compact,
                strata_used: 1,
                joins_used: 1,
                recursive_depth: 0,
                rows: vec![srx_proto::GraphQueryRow {
                    slug: "plan".to_owned(),
                    rel_path: "pages/plan.md".to_owned(),
                    ord: 0,
                    body_redacted: "Ship Wave 8".to_owned(),
                    task_state: Some("TODO".to_owned()),
                    priority: Some(1),
                    due_ns: None,
                    trust_rank: srx_proto::TrustRank::OperatorSigned,
                }],
                total_count: 1,
                next_cursor: None,
                has_more: false,
                cas_overflow_digest: None,
                diagnostic: Some(srx_proto::GraphQueryDiagnostic {
                    code: "OK_NOTE".to_owned(),
                    message: "Bounded scan".to_owned(),
                }),
            },
        ))
    );
    assert_eq!(view.outliner.datalog_last_rows.len(), 1);
    assert_eq!(view.outliner.datalog_last_rows[0].slug, "plan");
    assert_eq!(
        view.outliner
            .datalog_last_diagnostic
            .as_ref()
            .map(|d| d.code.as_str()),
        Some("OK_NOTE")
    );
}

#[test]
fn outliner_block_keyboard_editing_srs_shortcuts_and_ipc_lanes() {
    use crate::daemon::{DesktopLiveAction, IpcLane};

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.outliner.active = true;
    view.outliner
        .load_document_from_disk("pages/demo.md", "- Hello\n", true);
    let disk_hash = view.outliner.persisted_blake3;
    view.outliner.focus_block(0);
    view.active_input = crate::gpui::state::InputTarget::OutlinerBlock;

    assert!(view.handle_key_input_full("!", Some("!"), false, false, false, false));
    assert_eq!(view.outliner.focused_block_content(), Some("Hello!"));
    assert!(view.outliner.dirty);
    assert_eq!(view.outliner.persisted_blake3, disk_hash);

    assert!(view.handle_key_input_full("enter", None, false, false, false, false));
    assert_eq!(view.outliner.block_tree.blocks.len(), 2);
    assert!(view.handle_key_input_full("tab", None, false, false, false, false));
    assert_eq!(view.outliner.block_tree.blocks[1].depth, 1);
    assert!(view.handle_key_input_full("enter", None, false, true, false, false));
    assert!(view.outliner.source_text.contains("TODO"));
    assert!(view.handle_key_input_full("z", Some("z"), false, true, false, false));
    assert!(!view.outliner.source_text.contains("TODO"));
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert_eq!(view.active_input, crate::gpui::state::InputTarget::None);

    // OutlinerPatchFileResp advances persisted_blake3 and clears dirty when hash matches.
    let cur_hash = *blake3::hash(view.outliner.source_text.as_bytes()).as_bytes();
    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::OutlinerPatchFile(
            srx_proto::OutlinerPatchFileResp {
                new_blake3: cur_hash,
                bytes_written: view.outliner.source_text.len() as u64,
                conflict: false,
                diagnostic: None,
            },
        ))
    );
    assert_eq!(view.outliner.persisted_blake3, cur_hash);
    assert!(!view.outliner.dirty);

    let ren_hash = [5u8; 32];
    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::OutlinerRenamePage(
            srx_proto::OutlinerRenamePageResp {
                new_rel_path: "pages/renamed_gpui.md".to_owned(),
                new_blake3: ren_hash,
                updated_files: 2,
                conflict: false,
                diagnostic: None,
            },
        ))
    );
    assert_eq!(view.outliner.active_rel_path, "pages/renamed_gpui.md");
    assert_eq!(view.outliner.persisted_blake3, ren_hash);
    assert!(!view.outliner.dirty);
    assert!(view.status_message.contains("updated 2 backlink file(s)"));

    assert!(
        view.apply_outliner_live_result(DesktopLiveResult::OutlinerDeletePage(
            srx_proto::OutlinerDeletePageResp {
                rel_path: "pages/renamed_gpui.md".to_owned(),
                deleted: true,
                broken_backlink_count: 1,
                conflict: false,
                diagnostic: None,
            },
        ))
    );
    assert!(view.outliner.active_rel_path.is_empty());
    assert!(!view.outliner.dirty);
    assert!(view.status_message.contains("1 broken backlink file(s)"));

    // SRS Space flip + 3 Good shortcut.
    view.outliner
        .select_tab(crate::gpui::outliner::DesktopOutlinerTab::Srs);
    view.outliner.set_srs_due(
        vec![srx_proto::SrsCardEntry {
            block_id: 99,
            slug: "demo".to_owned(),
            rel_path: "pages/demo.md".to_owned(),
            ord: 0,
            prompt_redacted: "Prompt".to_owned(),
            answer_redacted: "Answer".to_owned(),
            ease_bp: 2500,
            interval_days: 1,
            repetitions: 0,
            lapses: 0,
            due_epoch_s: 1_700_000_000,
            last_rating: None,
        }],
        1,
    );
    assert!(view.handle_key_input_full("space", None, false, false, false, false));
    assert!(view.outliner.srs_answer_revealed);
    assert!(view.handle_key_input_full("3", Some("3"), false, false, false, false));
    assert!(!view.outliner.srs_answer_revealed);
    assert_eq!(view.outliner.srs_due_cards[0].repetitions, 1);

    // IPC lane routing matches Wave 13 classification.
    assert_eq!(
        DesktopLiveAction::GraphStatus(srx_proto::GraphStatusReq {
            vault_root: "/v".to_owned(),
        })
        .ipc_lane(),
        IpcLane::BackgroundSheddable
    );
    assert_eq!(
        DesktopLiveAction::GraphBacklinks(srx_proto::GraphBacklinksReq {
            vault_root: "/v".to_owned(),
            target_slug: "demo".to_owned(),
            include_unlinked: false,
            cursor: None,
            limit: 10,
        })
        .ipc_lane(),
        IpcLane::InteractiveCoalesced
    );
}

#[test]
fn collab_join_and_leave_room_enforce_kiosk_and_relay_guards() {
    use crate::gpui::chrome::multiplayer_pill_label;

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.execute_palette_action("collab: join room"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("collab: leave room"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(view.execute_palette_action("collab: join room").is_err());
    assert_eq!(
        multiplayer_pill_label(
            view.zed_collab.peers().len(),
            view.zed_collab.in_call,
            view.zed_collab.following_peer.as_deref(),
        ),
        None
    );

    view.zed_collab
        .set_relay_url("https://relay.example.org/p2p", false)
        .unwrap_or_else(|e| panic!("set_relay_url failed: {e}"));
    view.execute_palette_action("collab: join room")
        .unwrap_or_else(|e| panic!("join room failed: {e}"));
    assert!(view.zed_collab.in_call);
    assert!(
        multiplayer_pill_label(
            view.zed_collab.peers().len(),
            view.zed_collab.in_call,
            view.zed_collab.following_peer.as_deref(),
        )
        .is_some()
    );

    view.execute_palette_action("collab: leave room")
        .unwrap_or_else(|e| panic!("leave room failed: {e}"));
    assert!(!view.zed_collab.in_call);
    assert!(view.zed_collab.relay_url.is_none());
    assert!(view.zed_collab.following_peer.is_none());
    assert_eq!(
        multiplayer_pill_label(
            view.zed_collab.peers().len(),
            view.zed_collab.in_call,
            view.zed_collab.following_peer.as_deref(),
        ),
        None
    );
}

#[test]
fn gpui_wave3_unified_tool_router_orthogonality_and_badges() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(!view.inspector_open);
    assert!(!view.terminal_drawer_open);

    // Orthogonal docks: Review (right ToolDrawer) and Terminal (bottom TerminalDock) stay open together.
    assert!(view.open_tool(srx_kit::ToolId::Review).is_ok());
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Review);
    assert_eq!(view.review_sub_tab, ReviewSubTab::Diff);
    assert!(view.open_tool(srx_kit::ToolId::Terminal).is_ok());
    assert!(view.inspector_open);
    assert!(view.terminal_drawer_open);

    // Remaining tools route to their canonical surfaces.
    assert!(view.open_tool(srx_kit::ToolId::OpenFile).is_ok());
    assert_eq!(view.active_stage_overlay, None);
    assert_eq!(view.active_input, InputTarget::QuickOpen);

    assert!(view.open_tool(srx_kit::ToolId::Browser).is_ok());
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Browser);
    assert_eq!(view.current_drawer_tool(), Some(srx_kit::ToolId::Browser));
    assert_eq!(view.active_stage_overlay, None);
    assert_eq!(
        view.preview_mode,
        crate::subsystems::PreviewSurfaceMode::Browser
    );
    assert_eq!(
        view.workbench_layout_v2_snapshot().active_drawer_tool,
        "browser"
    );

    assert!(view.open_tool(srx_kit::ToolId::Media).is_ok());
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Media);
    assert_eq!(view.current_drawer_tool(), Some(srx_kit::ToolId::Media));
    assert_eq!(view.active_stage_overlay, None);
    assert_eq!(
        view.preview_mode,
        crate::subsystems::PreviewSurfaceMode::Media
    );
    assert_eq!(
        view.workbench_layout_v2_snapshot().active_drawer_tool,
        "media"
    );

    assert!(view.open_tool(srx_kit::ToolId::BlockStack).is_ok());
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::BlockStack);
    assert_eq!(
        view.current_drawer_tool(),
        Some(srx_kit::ToolId::BlockStack)
    );
    assert_eq!(view.active_stage_overlay, None);

    assert!(view.open_tool(srx_kit::ToolId::Plugins).is_ok());
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Plugins);

    assert!(view.open_tool(srx_kit::ToolId::BackgroundTasks).is_ok());
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::BackgroundTasks);

    // Passive ToolBadgeCounts reflect bg_tasks rollup and diff hunks.
    view.last_bg_tasks = Some(srx_proto::BgTasksSummaryResp {
        active_count: 3,
        failed_count: 1,
        entries: vec![srx_proto::BgTaskRollupEntry {
            id: "t-1".to_owned(),
            kind: srx_proto::BgTaskRollupKind::Task,
            label: "build".to_owned(),
            state: "failed".to_owned(),
            failed: true,
        }],
        truncated: false,
    });
    let _ = view
        .load_unified_diff("diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -1 +1 @@\n+a\n");
    let badges = view.tool_badge_counts();
    assert_eq!(badges.active_tasks, 3);
    assert_eq!(badges.failed_tasks, 1);
    assert_eq!(badges.unread_review_hunks, 1);

    // Palette actions execute cleanly.
    for action in [
        "tools: open file",
        "tools: review",
        "tools: terminal",
        "tools: browser",
        "tools: media",
        "tools: plugins",
        "tools: background tasks",
        "tools: block stack",
    ] {
        assert!(
            view.execute_palette_action(action).is_ok(),
            "palette action failed: {action}"
        );
    }

    // TV kiosk denies interactive/unavailable tools and allows read-only drawer views.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    for blocked in [
        srx_kit::ToolId::OpenFile,
        srx_kit::ToolId::Browser,
        srx_kit::ToolId::Media,
        srx_kit::ToolId::Terminal,
    ] {
        assert_eq!(
            kiosk.open_tool(blocked),
            Err(SurfaceError::TvKioskReadOnly),
            "kiosk must reject {blocked:?}"
        );
    }
    for allowed in [
        srx_kit::ToolId::Review,
        srx_kit::ToolId::Plugins,
        srx_kit::ToolId::BackgroundTasks,
    ] {
        assert!(kiosk.open_tool(allowed).is_ok(), "kiosk allows {allowed:?}");
    }
}

#[test]
fn quota_popover_toggles_switches_window_blocks_tv_kiosk_and_preempts_for_approval() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(view.focus_input(InputTarget::ChatComposer).is_ok());
    view.open_quota_popover();
    assert!(view.quota_panel.popover_open);
    assert_eq!(view.active_input, InputTarget::None);

    view.select_quota_window("rolling_7d");
    assert_eq!(view.quota_panel.selected_window, "rolling_7d");
    view.select_quota_window("invalid_window");
    assert_eq!(view.quota_panel.selected_window, "rolling_5h");

    // Escape closes quota popover and restores prior focus.
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(!view.quota_panel.popover_open);
    assert_eq!(view.active_input, InputTarget::ChatComposer);

    // Approval capsule preempts an open quota popover.
    view.open_quota_popover();
    assert!(view.quota_panel.popover_open);
    view.open_approval_capsule();
    assert!(view.approval_capsule_open);
    assert!(!view.quota_panel.popover_open);

    // Read-only TV kiosk blocks account pool mutations.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.run_quota_pool_action("drain", "openai", "a1b2c3d4e5f6");
    assert!(kiosk.status_message.contains("Read-only TV kiosk"));
}

#[test]
fn identity_popover_toggles_closes_on_escape_filters_tv_kiosk_and_preempts_for_approval() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    // No-op while identity is inactive.
    view.open_identity_popover();
    assert!(!view.identity_popover_open);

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
            device_label: "studio-mac".to_owned(),
            surface_kind: srx_proto::SurfaceKind::DesktopGui,
            vault_mask: 0b1_1111,
            role: srx_proto::SignerRole::DeviceAdmin,
            revoked: false,
        }],
    };
    let fed = srx_proto::IdFederationListResp {
        bindings: vec![srx_proto::FederatedAttestationRecord {
            attestation_id_hex: "0123456789abcdef".to_owned(),
            kind: srx_proto::FederationKind::OidcJwks,
            issuer: "https://idp.example.com".to_owned(),
            subject: "SRX-RK1-SECRET".to_owned(),
            audience: "sharbh".to_owned(),
            jwks_kid: "kid-1".to_owned(),
            did_web: None,
            issued_ns: 1,
            expires_ns: 2,
            revoked: false,
        }],
    };
    let profiles = srx_proto::IdProfileListResp {
        profiles: vec![srx_proto::IdentityProfileSummary {
            slug: "work-eu".to_owned(),
            active: true,
            is_default: false,
        }],
    };
    let detail = srx_kit::IdentityDetailView::from_responses(
        &status,
        Some(srx_proto::EgressTier::LanVpnMesh),
        Some(&devices),
        Some(&fed),
        Some(&profiles),
    );
    view.shell.set_airgap_posture(
        srx_proto::EgressTier::LanVpnMesh,
        srx_proto::HostRadioAdvisory::Partial,
    );
    view.shell.set_identity_detail(detail.clone());

    assert!(view.focus_input(InputTarget::ChatComposer).is_ok());
    view.open_identity_popover();
    assert!(view.identity_popover_open);
    assert_eq!(view.active_input, InputTarget::None);

    // Escape closes identity popover and restores prior focus.
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(!view.identity_popover_open);
    assert_eq!(view.active_input, InputTarget::ChatComposer);

    // Toggle opens and closes cleanly.
    view.toggle_identity_popover();
    assert!(view.identity_popover_open);
    view.toggle_identity_popover();
    assert!(!view.identity_popover_open);

    // Approval capsule preempts an open identity popover and blocks reopening.
    view.open_identity_popover();
    assert!(view.identity_popover_open);
    view.open_approval_capsule();
    assert!(view.approval_capsule_open);
    assert!(!view.identity_popover_open);
    view.open_identity_popover();
    assert!(!view.identity_popover_open);

    // TV kiosk filters sensitive lists and keeps only Vault 0.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.shell.set_airgap_posture(
        srx_proto::EgressTier::LanVpnMesh,
        srx_proto::HostRadioAdvisory::Partial,
    );
    kiosk.shell.set_identity_detail(detail);
    let tv_lines = kiosk.shell.identity_detail_lines().join("\n");
    assert!(tv_lines.contains("V0 Appearance & Wallboard"));
    assert!(tv_lines.contains("Kiosk mode"));
    assert!(!tv_lines.contains("studio-mac"));
    assert!(!tv_lines.contains("idp.example.com"));
    assert!(!tv_lines.contains("work-eu"));
    assert!(!tv_lines.contains("Secrets"));

    // TV kiosk blocks device and federation revoke actions.
    let valid_dev = "aa".repeat(32);
    let valid_fed = "bb".repeat(32);
    assert!(matches!(
        kiosk.revoke_identity_device_from_popover(&valid_dev),
        Err(srx_kit::SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.revoke_identity_federation_from_popover(&valid_fed),
        Err(srx_kit::SurfaceError::TvKioskReadOnly)
    ));

    // Non-kiosk rejects short and recovery-kit identifiers before touching daemon.
    assert!(matches!(
        view.revoke_identity_device_from_popover("short"),
        Err(srx_kit::SurfaceError::Platform(_))
    ));
    assert!(matches!(
        view.revoke_identity_federation_from_popover("srx-rk1-secret"),
        Err(srx_kit::SurfaceError::Platform(_))
    ));
    let zero_hex = "00".repeat(32);
    assert!(matches!(
        view.revoke_identity_device_from_popover(&zero_hex),
        Err(srx_kit::SurfaceError::Platform(ref msg)) if msg.contains("all-zero")
    ));
    assert!(matches!(
        view.revoke_identity_federation_from_popover(&zero_hex),
        Err(srx_kit::SurfaceError::Platform(ref msg)) if msg.contains("all-zero")
    ));
    // Valid 64-hex passes validation and hits daemon-not-attached guard.
    assert!(matches!(
        view.revoke_identity_device_from_popover(&valid_dev),
        Err(srx_kit::SurfaceError::Platform(ref msg)) if msg.contains("daemon not attached")
    ));
    assert!(matches!(
        view.revoke_identity_federation_from_popover(&valid_fed),
        Err(srx_kit::SurfaceError::Platform(ref msg)) if msg.contains("daemon not attached")
    ));
}

#[test]
fn inline_quickfix_reanchors_across_edits_and_blocks_kiosk() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let tmp = std::env::temp_dir().join(format!("srx-ui-inline-reanchor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::create_dir_all(&tmp);
    let file = tmp.join("demo.rs");
    let _ = std::fs::write(&file, "fn alpha() {}\nfn target() {\n    let v = 1;\n}\n");
    view.workspace.root = Some(tmp.clone());
    let _ = view.workspace.open_file("demo.rs");
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 1;
    }
    view.open_inline_command_prompt();
    assert!(
        view.stage_deterministic_inline_quickfix("add doc", "/// Target doc.\n".to_owned())
            .is_ok()
    );
    // Advance BufferRev by prepending lines above the anchored line.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let rev = doc.buffer.rev();
        let _ = doc.buffer.apply_batch(
            rev,
            &[srx_editor::TextEdit {
                range: srx_editor::ByteOffset(0)..srx_editor::ByteOffset(0),
                replacement: "// prepended\n".to_owned(),
            }],
        );
    }
    assert!(
        view.stage_deterministic_inline_quickfix("add doc", "/// Target doc.\n".to_owned())
            .is_ok()
    );
    assert_eq!(
        view.ide_assist.inline_command.as_ref().map(|s| s.source),
        Some(srx_editor::InlineEditSource::DeterministicLsp)
    );
    view.ide_accept_inline_command();
    assert!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .is_some_and(|t| t.contains("/// Target doc."))
    );

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert!(
        kiosk
            .stage_deterministic_inline_quickfix("doc", "/// x\n".to_owned())
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn thread_deep_link_enforces_airgap_kiosk_and_500ms_dwell_and_deafen_implies_mute() {
    use srx_proto::EgressTier;

    let link = "srx://thread/room-7?relay=https%3A%2F%2Frelay.example.org%2Fp2p";

    // TV kiosk rejects deep links.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.open_thread_deep_link(link, 1_000, EgressTier::InternetRelay),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    // AirgapLocal, Zed Cloud, and SSRF links rejected.
    assert!(
        view.open_thread_deep_link(link, 1_000, EgressTier::AirgapLocal)
            .is_err()
    );
    assert!(
        view.open_thread_deep_link(
            "srx://thread/room-7?relay=https%3A%2F%2Fcollab.zed.dev%2Fws",
            1_000,
            EgressTier::InternetRelay,
        )
        .is_err()
    );
    assert!(
        view.open_thread_deep_link(
            "srx://thread/room-7?relay=https%3A%2F%2F169.254.169.254%2Flatest",
            1_000,
            EgressTier::InternetRelay,
        )
        .is_err()
    );

    // Valid link stages without auto-joining (past burst backoff); confirm requires >= 500 ms dwell.
    view.open_thread_deep_link(link, 20_000, EgressTier::InternetRelay)
        .unwrap_or_else(|e| panic!("open_thread_deep_link failed: {e}"));
    assert!(!view.zed_collab.in_call);
    assert!(
        view.pending_thread_join
            .as_ref()
            .is_some_and(|p| p.opened_at.elapsed().as_secs() < 60)
    );
    // Pressing Enter immediately traps input and blocks confirmation until 500 ms dwell elapses.
    assert!(view.handle_key_input("enter", None, false, false));
    assert!(view.pending_thread_join.is_some());
    assert!(!view.zed_collab.in_call);
    assert!(view.status_message.contains("dwell"));
    // Pressing Escape on a pending thread join is Esc-immune (VER-SURF-27) and shows micro-hint.
    assert!(view.handle_key_input("escape", None, false, false));
    assert!(view.pending_thread_join.is_some());
    assert_eq!(
        view.status_message,
        crate::gpui::capsule::APPROVAL_ESC_MICRO_HINT
    );
    assert!(!view.zed_collab.in_call);
    // Explicit cancel button/action clears the staged join cleanly.
    view.cancel_pending_thread_join();
    assert!(view.pending_thread_join.is_none());
    assert!(!view.zed_collab.in_call);

    // Re-stage and verify dwell API contract.
    view.open_thread_deep_link(link, 20_500, EgressTier::InternetRelay)
        .unwrap_or_else(|e| panic!("re-open_thread_deep_link failed: {e}"));
    assert!(view.confirm_pending_thread_join(499).is_err());
    assert!(!view.zed_collab.in_call);
    view.confirm_pending_thread_join(500)
        .unwrap_or_else(|e| panic!("confirm_pending_thread_join failed: {e}"));
    assert!(view.zed_collab.in_call);
    assert_eq!(view.zed_collab.active_room_id.as_deref(), Some("room-7"));
    assert!(view.pending_thread_join.is_none());

    // Leaving room clears active_room_id cleanly.
    view.execute_palette_action("collab: leave room")
        .unwrap_or_else(|e| panic!("leave room failed: {e}"));
    assert!(view.zed_collab.active_room_id.is_none());
    view.open_thread_deep_link(link, 21_000, EgressTier::InternetRelay)
        .unwrap_or_else(|e| panic!("re-open_thread_deep_link for deafen failed: {e}"));
    view.confirm_pending_thread_join(500)
        .unwrap_or_else(|e| panic!("confirm_pending_thread_join for deafen failed: {e}"));

    // Deafen implies mute.
    view.execute_palette_action("collab: toggle deafen")
        .unwrap_or_else(|e| panic!("toggle deafen failed: {e}"));
    assert!(view.zed_collab.local_deafened);
    assert!(view.zed_collab.local_muted);

    // Searchable Cmd+K palette includes all Collab actions.
    view.palette_query = ">Collab:".to_owned();
    let labels: Vec<String> = view
        .filtered_palette_entries()
        .into_iter()
        .map(|(l, _, _)| l.to_owned())
        .collect();
    for required in [
        "Collab: Join Room",
        "Collab: Leave Room",
        "Collab: Toggle Call Deafen",
        "Collab: Sync Peer Cursors",
    ] {
        assert!(
            labels.iter().any(|l| l == required),
            "missing palette entry '{required}' in {labels:?}"
        );
    }
}

#[test]
fn open_tool_records_drawer_open_switch_and_pss_telemetry() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.open_tool(srx_kit::ToolId::Review)
        .unwrap_or_else(|e| panic!("open Review failed: {e}"));
    view.open_tool(srx_kit::ToolId::Plugins)
        .unwrap_or_else(|e| panic!("open Plugins failed: {e}"));

    let lines = view
        .shell
        .telemetry
        .export_lines()
        .unwrap_or_else(|e| panic!("export: {e}"));
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("[shell_perf] drawer.open_us="))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("[shell_perf] drawer.switch_us="))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("[shell_perf] memory.pss_kib="))
    );
}

#[test]
fn quota_rotation_divider_exhaustion_summary_and_override_scope() {
    use crate::gpui::palette::{
        account_fault_summary, format_duration_remaining, pool_exhaustion_summary,
    };

    assert_eq!(format_duration_remaining(100, 100), None);
    assert_eq!(format_duration_remaining(50, 100), None);
    assert_eq!(
        format_duration_remaining(46_000_000_000, 1_000_000_000).as_deref(),
        Some("45s")
    );
    assert_eq!(
        format_duration_remaining(253_000_000_000, 1_000_000_000).as_deref(),
        Some("4m 12s")
    );
    assert_eq!(
        format_duration_remaining(8_101_000_000_000, 1_000_000_000).as_deref(),
        Some("2h 15m")
    );
    assert_eq!(
        format_duration_remaining(273_601_000_000_000, 1_000_000_000).as_deref(),
        Some("3d 4h")
    );

    let now_ns = 1_000_000_000i64;
    let healthy_pool = srx_proto::PoolStatusResp {
        quota_revision: 1,
        accounts: vec![srx_proto::PoolAccountStatusDto {
            account_fp: "fp1111111111".to_owned(),
            provider: "openai".to_owned(),
            handle_label: "work".to_owned(),
            auth_kind: "oauth".to_owned(),
            trust_ring: "org_zdr".to_owned(),
            status: "active".to_owned(),
            draining: false,
            reason_code: None,
            consecutive_faults: 0,
            weight: 100,
            token_epoch: 1,
            cooldown_until_ns: None,
            updated_ns: now_ns,
        }],
        session_overrides: Vec::new(),
    };
    assert_eq!(pool_exhaustion_summary(&healthy_pool, None, now_ns), None);

    let exhausted_pool = srx_proto::PoolStatusResp {
        quota_revision: 2,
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
                cooldown_until_ns: Some(now_ns + 840_000_000_000),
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
    };
    let summary_text = pool_exhaustion_summary(&exhausted_pool, None, now_ns)
        .unwrap_or_else(|| panic!("expected exhaustion summary"));
    assert!(summary_text.contains("All 2 accounts unavailable"));
    assert!(summary_text.contains("1 cooldown"));
    assert!(summary_text.contains("1 re-auth"));
    assert!(summary_text.contains("14m 0s"));

    let fault_line = account_fault_summary(&exhausted_pool.accounts[0], now_ns);
    assert!(fault_line.contains("faults 2/3"));
    assert!(fault_line.contains("429_rate_limit"));
    assert!(fault_line.contains("cooldown 14m 0s"));

    // Rotation detection on active account change.
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let mut live1 = view.shell.live_state().clone();
    live1.quota_summary = Some(srx_proto::QuotaSummaryResp {
        quota_revision: 1,
        active_provider: Some("openai".to_owned()),
        active_account_fp: Some("fp1111111111".to_owned()),
        quarantined_accounts: 0,
        draining_accounts: 0,
        windows: Vec::new(),
    });
    live1.pool_status = Some(healthy_pool);
    view.shell.set_live_state_for_test(live1);
    view.observe_quota_rotation();
    assert!(view.rotation_notice.is_none());

    let mut live2 = view.shell.live_state().clone();
    live2.quota_summary = Some(srx_proto::QuotaSummaryResp {
        quota_revision: 2,
        active_provider: Some("openai".to_owned()),
        active_account_fp: Some("fp2222222222".to_owned()),
        quarantined_accounts: 0,
        draining_accounts: 0,
        windows: Vec::new(),
    });
    live2.pool_status = Some(exhausted_pool);
    view.shell.set_live_state_for_test(live2);
    view.observe_quota_rotation();
    let notice = view
        .rotation_notice
        .clone()
        .unwrap_or_else(|| panic!("expected rotation notice"));
    assert_eq!(notice.from_account_fp, "fp1111111111");
    assert_eq!(notice.to_account_fp, "fp2222222222");
    assert_eq!(notice.provider, "openai");
    assert_eq!(notice.to_provider, "openai");
    assert_eq!(notice.trigger, "429_rate_limit");
    assert!(!notice.dismissed);

    // Cross-provider rotation preserves source provider and records target provider.
    let mut live3 = view.shell.live_state().clone();
    live3.quota_summary = Some(srx_proto::QuotaSummaryResp {
        quota_revision: 3,
        active_provider: Some("anthropic".to_owned()),
        active_account_fp: Some("fp3333333333".to_owned()),
        quarantined_accounts: 0,
        draining_accounts: 0,
        windows: Vec::new(),
    });
    if let Some(pool) = live3.pool_status.as_mut() {
        pool.accounts.push(srx_proto::PoolAccountStatusDto {
            account_fp: "fp3333333333".to_owned(),
            provider: "anthropic".to_owned(),
            handle_label: "claude-work".to_owned(),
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
        });
    }
    view.shell.set_live_state_for_test(live3);
    view.observe_quota_rotation();
    let cross_notice = view
        .rotation_notice
        .clone()
        .unwrap_or_else(|| panic!("expected cross-provider rotation notice"));
    assert_eq!(cross_notice.provider, "openai");
    assert_eq!(cross_notice.to_provider, "anthropic");
    assert_eq!(cross_notice.to_account_fp, "fp3333333333");
    assert_eq!(cross_notice.to_label, "claude-work");

    // Override scopes cycle cleanly.
    view.set_quota_override_scope(QuotaOverrideScope::NextTurn);
    assert_eq!(view.quota_override_scope, QuotaOverrideScope::NextTurn);
    assert_eq!(view.quota_override_scope.label(), "Next turn only");
    view.set_quota_override_scope(QuotaOverrideScope::SetDefault);
    assert_eq!(view.quota_override_scope.label(), "Set default");
    view.set_quota_override_scope(QuotaOverrideScope::PinThread);
    assert_eq!(view.quota_override_scope.label(), "Pin for this thread");

    // Read-only TV kiosk blocks pin-back and pause mutations.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.rotation_notice = Some(notice);
    kiosk.pin_back_rotated_account();
    assert!(kiosk.status_message.contains("Read-only TV kiosk"));
    assert!(kiosk.rotation_notice.as_ref().is_some_and(|n| !n.dismissed));
    kiosk.pause_rotated_account();
    assert!(kiosk.status_message.contains("Read-only TV kiosk"));
    assert!(kiosk.rotation_notice.as_ref().is_some_and(|n| !n.dismissed));
    kiosk.status_message.clear();
    kiosk.run_quota_pool_set_ring("openai", "fp1111111111", "org_zdr");
    assert!(kiosk.status_message.contains("Read-only TV kiosk"));

    // Rejected PoolActionResp (ok: false) reports failure instead of claiming success.
    let mut err_view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(
        !err_view.apply_pool_action_resp(&srx_proto::PoolActionResp {
            ok: false,
            action: "advance_epoch".to_owned(),
            account_fp: "fp1111111111".to_owned(),
            token_epoch: 2,
            quota_revision: 5,
            detail: "token_epoch conflict".to_owned(),
        })
    );
    assert_eq!(
        err_view.status_message,
        "Pool action failed: token_epoch conflict"
    );
    assert!(err_view.apply_pool_action_resp(&srx_proto::PoolActionResp {
        ok: true,
        action: "drain".to_owned(),
        account_fp: "fp1111111111".to_owned(),
        token_epoch: 2,
        quota_revision: 6,
        detail: "account marked draining".to_owned(),
    }));
    assert_eq!(
        err_view.status_message,
        "Pool action 'drain' applied to fp1111111111 (rev 6)."
    );

    // Elapsed cooldown trigger reports "pool rotation" rather than stale "rate-limit cooldown".
    let past_ns = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(i64::MAX)
    .saturating_sub(60_000_000_000);
    let mut rec_view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    rec_view.last_active_account = Some((
        "openai".to_owned(),
        "fp1111111111".to_owned(),
        "work".to_owned(),
    ));
    let mut rec_live = rec_view.shell.live_state().clone();
    rec_live.quota_summary = Some(srx_proto::QuotaSummaryResp {
        quota_revision: 7,
        active_provider: Some("openai".to_owned()),
        active_account_fp: Some("fp2222222222".to_owned()),
        quarantined_accounts: 0,
        draining_accounts: 0,
        windows: Vec::new(),
    });
    rec_live.pool_status = Some(srx_proto::PoolStatusResp {
        quota_revision: 7,
        accounts: vec![srx_proto::PoolAccountStatusDto {
            account_fp: "fp1111111111".to_owned(),
            provider: "openai".to_owned(),
            handle_label: "work".to_owned(),
            auth_kind: "oauth".to_owned(),
            trust_ring: "org_zdr".to_owned(),
            status: "cooldown".to_owned(),
            draining: false,
            reason_code: None,
            consecutive_faults: 0,
            weight: 100,
            token_epoch: 1,
            cooldown_until_ns: Some(past_ns),
            updated_ns: past_ns,
        }],
        session_overrides: Vec::new(),
    });
    rec_view.shell.set_live_state_for_test(rec_live);
    rec_view.observe_quota_rotation();
    let rec_notice = rec_view
        .rotation_notice
        .as_ref()
        .unwrap_or_else(|| panic!("expected rotation notice"));
    assert_eq!(rec_notice.trigger, "pool rotation");

    // Scoped switch without an active session falls back cleanly without panicking.
    let mut scoped_view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    scoped_view.oc.active_session_id = None;
    scoped_view.set_quota_override_scope(QuotaOverrideScope::PinThread);
    scoped_view.run_scoped_quota_switch("openai", "fp1111111111");
    assert!(
        scoped_view.status_message.starts_with("Pool action failed")
            || scoped_view
                .status_message
                .contains("No active thread; set fp1111111111 as default.")
    );

    // Unpin without an active session fails cleanly with explicit status.
    scoped_view.oc.active_session_id = None;
    scoped_view.run_quota_pool_unpin("openai", "fp1111111111");
    assert_eq!(scoped_view.status_message, "No active thread to unpin.");

    // Unpin in TV kiosk mode is blocked fail-closed.
    let mut kiosk_view = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk_view.oc.active_session_id = Some("sess-kiosk".to_owned());
    kiosk_view.run_quota_pool_unpin("openai", "fp1111111111");
    assert!(
        kiosk_view
            .status_message
            .to_ascii_lowercase()
            .contains("kiosk")
            || kiosk_view
                .status_message
                .to_ascii_lowercase()
                .contains("read-only"),
        "got: {}",
        kiosk_view.status_message
    );

    // Unpin with active session dispatches to daemon (no daemon in unit test => clean failure).
    scoped_view.oc.active_session_id = Some("sess-active".to_owned());
    scoped_view.run_quota_pool_unpin("openai", "fp1111111111");
    assert!(
        scoped_view.status_message.starts_with("Pool action failed")
            || scoped_view
                .status_message
                .contains("Cleared thread override for fp1111111111."),
        "got: {}",
        scoped_view.status_message
    );
}

#[test]
fn bg_ipc_dispatcher_runs_off_registered_main_thread_with_zero_main_thread_ipc_calls() {
    crate::daemon::register_ui_main_thread();
    let main_tid = std::thread::current().id();
    let before_calls = crate::daemon::main_thread_ipc_calls_total();
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let dispatched = view.dispatch_bg_ipc(move || {
        let worker_tid = std::thread::current().id();
        let _ = done_tx.send(worker_tid);
        Box::new(move |v| {
            v.status_message = format!("bg-ok:{worker_tid:?}");
        })
    });
    assert!(dispatched);

    let worker_tid = done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap_or_else(|e| panic!("bg IPC worker did not run: {e}"));
    assert_ne!(worker_tid, main_tid);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut drained = 0usize;
    while std::time::Instant::now() < deadline {
        drained += view.drain_daemon_worker_responses();
        if drained > 0 {
            break;
        }
        std::thread::yield_now();
    }
    assert_eq!(drained, 1);
    assert_eq!(view.status_message, format!("bg-ok:{worker_tid:?}"));
    assert_eq!(crate::daemon::main_thread_ipc_calls_total(), before_calls);
}

#[test]
fn gpui_sublime_wave5c_palette_snippets_and_color_scheme_actions() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    view.execute_palette_action("editor: sublime snippets")
        .unwrap_or_else(|e| panic!("snippets palette action failed: {e}"));
    assert_eq!(view.status_message, "No imported Sublime snippets.");

    view.execute_palette_action("editor: sublime color scheme")
        .unwrap_or_else(|e| panic!("color scheme palette action failed: {e}"));
    assert_eq!(view.status_message, "No imported Sublime color scheme.");

    let xml = "<snippet><content><![CDATA[fn ${1:demo}() {$0}]]></content><tabTrigger>fnd</tabTrigger></snippet>";
    view.import_sublime_snippet_text(xml)
        .unwrap_or_else(|e| panic!("snippet import failed: {e}"));
    let scheme_jsonc = r##"{
        "name": "Wave5C Dark",
        "globals": { "background": "#101010", "foreground": "#F0F0F0" },
        "rules": []
    }"##;
    view.import_sublime_color_scheme_text(scheme_jsonc)
        .unwrap_or_else(|e| panic!("color scheme import failed: {e}"));

    view.execute_palette_action("editor: sublime snippets")
        .unwrap_or_else(|e| panic!("snippets list action failed: {e}"));
    assert_eq!(view.status_message, "Imported Sublime snippets (1): fnd");

    view.execute_palette_action("editor: sublime color scheme")
        .unwrap_or_else(|e| panic!("color scheme show action failed: {e}"));
    assert!(view.status_message.contains("Wave5C Dark"));
    assert!(view.status_message.contains("WCAG AA pass"));

    view.execute_palette_action("editor: clear sublime color scheme")
        .unwrap_or_else(|e| panic!("clear color scheme failed: {e}"));
    assert!(view.imported_sublime_color_scheme.is_none());
    assert_eq!(
        view.status_message,
        "Cleared imported Sublime color scheme."
    );

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.execute_palette_action("editor: clear sublime color scheme"),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn gpui_sublime_wave5d_bundle_toml_load_and_wcag_gated_code_colors() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let rules = vec![srx_kit::KeybindingRule {
        chord: "Primary+D".to_owned(),
        mode: None,
        when: None,
        command_id: "editor.add_next_match".to_owned(),
    }];
    let snippets = vec![srx_kit::SublimeSnippet {
        content: "fn ${1:wave}() {$0}".to_owned(),
        tab_trigger: "w5d".to_owned(),
        scope: Some("source.rust".to_owned()),
        description: Some("Wave 5D".to_owned()),
    }];
    let (scheme, _) = srx_kit::import_sublime_color_scheme_jsonc(
        r##"{
            "name": "Wave5D Dark",
            "globals": { "background": "#101010", "foreground": "#F0F0F0" },
            "rules": []
        }"##,
    )
    .unwrap_or_else(|e| panic!("scheme import: {e}"));
    let rendered = srx_kit::render_imported_sublime_bundle_toml(
        &rules,
        &std::collections::BTreeMap::new(),
        &snippets,
        &[scheme],
    );

    let total = view
        .load_sublime_bundle_toml(&rendered)
        .unwrap_or_else(|e| panic!("bundle load: {e}"));
    assert_eq!(total, 3);
    assert_eq!(view.imported_sublime_rules.len(), 1);
    assert_eq!(view.imported_sublime_snippets.len(), 1);
    assert_eq!(
        view.active_sublime_code_colors(),
        Some((
            srx_icons::theme::Rgba8 {
                r: 0xF0,
                g: 0xF0,
                b: 0xF0,
                a: 255,
            },
            srx_icons::theme::Rgba8 {
                r: 0x10,
                g: 0x10,
                b: 0x10,
                a: 255,
            },
        ))
    );

    let tampered = r##"
[[color_schemes]]
name = "Tampered"
wcag_aa_globals_ok = true
[color_schemes.globals]
background = "#222222"
foreground = "#333333"
"##;
    let _ = view
        .load_sublime_bundle_toml(tampered)
        .unwrap_or_else(|e| panic!("tampered load: {e}"));
    assert_eq!(view.active_sublime_code_colors(), None);

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.load_sublime_bundle_toml(&rendered),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn gpui_sublime_wave5e_reload_bundle_from_disk_and_reject_symlink() {
    let dir = std::env::temp_dir().join(format!("srx-ui-sublime-w5e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let srx_dir = dir.join(".srx");
    std::fs::create_dir_all(&srx_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.workspace.root = Some(dir.clone());

    view.execute_palette_action("editor: reload sublime bundle")
        .unwrap_or_else(|e| panic!("missing reload: {e}"));
    assert_eq!(view.status_message, "No sublime.toml bundle found.");

    let bundle_path = srx_dir.join("sublime.toml");
    let valid_toml = r##"
[[snippets]]
tab_trigger = "w5e"
content = "fn wave5e() {}"

[[color_schemes]]
name = "Wave5E"
[color_schemes.globals]
background = "#101010"
foreground = "#F0F0F0"
"##;
    std::fs::write(&bundle_path, valid_toml).unwrap_or_else(|e| panic!("write bundle: {e}"));
    view.execute_palette_action("editor: reload sublime bundle")
        .unwrap_or_else(|e| panic!("reload valid: {e}"));
    assert_eq!(view.imported_sublime_snippets.len(), 1);
    assert!(view.active_sublime_code_colors().is_some());

    #[cfg(unix)]
    {
        let link_path = dir.join("link-sublime.toml");
        std::os::unix::fs::symlink(&bundle_path, &link_path)
            .unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(view.reload_sublime_bundle_from_path(&link_path).is_err());
    }

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.reload_sublime_bundle_from_path(&bundle_path),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn desktop_ptc_actions_block_tv_kiosk_and_preserve_offline_state() {
    let sid = srx_proto::SessionId([0xab; 16]);
    let rep = srx_proto::PtcRunRep {
        outcome: srx_proto::PtcScriptOutcome::Suspended {
            checkpoint_id: [0x11; 16],
            approval_nonce: [0x22; 32],
            tool_name: "deploy".to_owned(),
            server_id: None,
            resource_path: "prod".to_owned(),
            action_risk: srx_proto::ActionRisk::ExternalMutation,
            non_reversible: true,
            reason: "confirm".to_owned(),
            expires_ns: 99,
        },
        log_utf8: Vec::new(),
        trace: srx_proto::PtcExecutionTrace {
            exec_id: 7,
            script_sha256: srx_proto::ContentDigest([0x33; 32]),
            vm_ops_used: 12,
            host_calls_used: 1,
            peak_heap_bytes: 512,
            wall_ms: 5,
            taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
            taint_rank_out: srx_proto::TrustRank::VerifiedArtifact,
            rule_id: None,
            redacted_hits: 0,
            completed_calls: vec![srx_proto::PtcCallSummary {
                index: 0,
                tool_name: "read_file".to_owned(),
                ok: true,
                byte_len: 100,
                trust_rank: srx_proto::TrustRank::ToolOutput,
            }],
            rolled_back_paths: Vec::new(),
            rollback_handle: Some(srx_proto::TurnRollbackHandle {
                exec_id: 7,
                session_id: sid,
                entries: vec![srx_proto::PtcPreimageEntry {
                    rel_path: "src/lib.rs".to_owned(),
                    pre_digest: None,
                    post_digest: None,
                }],
            }),
        },
    };

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.shell.apply_ptc_run_rep(&rep);
    assert_eq!(
        kiosk.ptc_resume_decision(true),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.ptc_rollback_last(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.ptc_load_step_span(0),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let mut desk = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    desk.shell.apply_ptc_run_rep(&rep);
    if let Some(vm) = desk.shell.ptc_trace.as_mut() {
        vm.attach_spilled_slot(0, 4);
    }
    assert!(matches!(
        desk.ptc_resume_decision(true),
        Err(SurfaceError::Platform(_))
    ));
    assert!(
        desk.shell
            .ptc_trace
            .as_ref()
            .is_some_and(srx_kit::PtcTraceViewModel::can_approve)
    );
    assert!(matches!(
        desk.ptc_rollback_last(),
        Err(SurfaceError::Platform(_))
    ));
    assert!(
        desk.shell
            .ptc_trace
            .as_ref()
            .is_some_and(srx_kit::PtcTraceViewModel::can_rollback)
    );
    assert!(matches!(
        desk.ptc_load_step_span(0),
        Err(SurfaceError::Platform(_))
    ));
}

#[test]
fn gpui_sublime_wave5f_syntax_rule_roundtrip_and_wcag_token_resolution() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let raw = r##"{
        "name": "Wave5F Desktop",
        "globals": { "background": "#101010", "foreground": "#f0f0f0" },
        "rules": [
            { "name": "KwCtrl", "scope": "keyword.control", "foreground": "#89b4fa", "font_style": "bold italic" },
            { "name": "LowComment", "scope": "comment", "foreground": "#222222" }
        ]
    }"##;
    let (scheme, _) = srx_kit::import_sublime_color_scheme_jsonc(raw)
        .unwrap_or_else(|e| panic!("scheme import: {e}"));
    let rendered = srx_kit::render_imported_sublime_bundle_toml(
        &[],
        &std::collections::BTreeMap::new(),
        &[],
        &[scheme],
    );
    let _ = view
        .load_sublime_bundle_toml(&rendered)
        .unwrap_or_else(|e| panic!("bundle load: {e}"));

    let bg = srx_icons::theme::Rgba8 {
        r: 0x10,
        g: 0x10,
        b: 0x10,
        a: 255,
    };
    assert_eq!(
        view.active_sublime_token_style(crate::syntax::SyntaxRole::KeywordControl, bg),
        Some(srx_kit::SublimeResolvedTokenStyle {
            foreground_rgb: [0x89, 0xB4, 0xFA],
            bold: true,
            italic: true,
        })
    );
    assert_eq!(
        view.active_sublime_token_style(crate::syntax::SyntaxRole::Comment, bg),
        None
    );

    view.execute_palette_action("editor: clear sublime color scheme")
        .unwrap_or_else(|e| panic!("clear scheme: {e}"));
    assert_eq!(
        view.active_sublime_token_style(crate::syntax::SyntaxRole::KeywordControl, bg),
        None
    );
}

#[test]
fn media_preview_zoom_clamps_and_guards_non_finite() {
    let mut desk = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!((desk.media_preview_zoom - 1.0).abs() < f32::EPSILON);
    assert!((desk.set_media_preview_zoom(10.0) - 4.0).abs() < f32::EPSILON);
    assert!((desk.set_media_preview_zoom(0.05) - 0.25).abs() < f32::EPSILON);
    assert!((desk.set_media_preview_zoom(f32::NAN) - 1.0).abs() < f32::EPSILON);
    assert!((desk.set_media_preview_zoom(f32::INFINITY) - 1.0).abs() < f32::EPSILON);
    assert!((desk.zoom_media_preview(2.0) - 2.0).abs() < f32::EPSILON);
    assert!((desk.zoom_media_preview(-1.0) - 2.0).abs() < f32::EPSILON);
    assert!((desk.zoom_media_preview(f32::NAN) - 2.0).abs() < f32::EPSILON);
    assert!((desk.zoom_media_preview(10.0) - 4.0).abs() < f32::EPSILON);
    assert!((desk.reset_media_preview_zoom() - 1.0).abs() < f32::EPSILON);
    assert_eq!(desk.media_pdf_page, 0);
    assert_eq!(desk.step_media_pdf_page(-5), 0);
    assert_eq!(desk.step_media_pdf_page(2), 2);
    assert_eq!(desk.step_media_pdf_page(2000), 999);
    assert_eq!(desk.step_media_pdf_page(-1), 998);
    assert_eq!(
        SharbhDesktopView::media_preview_cache_key("", "docs/spec.pdf", 0),
        "media::docs/spec.pdf"
    );
    assert_eq!(
        SharbhDesktopView::media_preview_cache_key("", "docs/spec.pdf", 2),
        "media::docs/spec.pdf#p2"
    );
}

#[test]
fn live_composer_dispatches_design_media_and_browser_commands() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    view.oc.chat_composer.input = "/design overlay A G".to_owned();
    view.submit_chat_composer_live();
    assert!(
        view.browser_tool
            .design_overlay
            .is_mode_active(srx_kernel::design::OverlayMode::Alignment)
    );
    assert!(
        view.browser_tool
            .design_overlay
            .is_mode_active(srx_kernel::design::OverlayMode::Grid)
    );

    view.oc.chat_composer.input = "/design sourcemap ../bad.map 1 2".to_owned();
    view.submit_chat_composer_live();
    assert!(view.status_message.contains("Invalid sourcemap path"));

    view.oc.chat_composer.input = "/media ../secret.pdf".to_owned();
    view.submit_chat_composer_live();
    assert_eq!(view.media_pdf_page, 0);
    assert!(view.status_message.contains("Media path blocked"));

    view.oc.chat_composer.input = "/media docs/spec.pdf 3".to_owned();
    view.submit_chat_composer_live();
    assert_eq!(view.media_pdf_page, 2);

    for cmd in [
        "/browser list",
        "/browser back",
        "/browser close",
        "/browser resize 1280 720",
    ] {
        view.oc.chat_composer.input = cmd.to_owned();
        view.submit_chat_composer_live();
    }

    view.oc.chat_composer.input = "/browser resize 5000 720".to_owned();
    view.submit_chat_composer_live();
    assert!(view.status_message.contains("Usage: /browser resize"));

    view.oc.chat_composer.input = "/browser input teleport {}".to_owned();
    view.submit_chat_composer_live();
    assert!(view.status_message.contains("Browser input kind must be"));
}

#[test]
fn spaces_and_viewport_slash_commands_validate_and_deny_kiosk() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    // Validation failures fail closed with clear usage/error messages.
    view.oc.chat_composer.input = "/spaces create BAD/ID {}".to_owned();
    view.submit_chat_composer_live();
    assert!(view.status_message.contains("space_id must be"));

    view.oc.chat_composer.input = "/spaces confirm-edit alpha zz bb cc".to_owned();
    view.submit_chat_composer_live();
    assert!(view.status_message.contains("request_id_hex must be"));

    view.oc.chat_composer.input = "/spaces create alpha not-json".to_owned();
    view.submit_chat_composer_live();
    assert!(view.status_message.contains("invalid JSON"));

    view.oc.chat_composer.input =
        "/viewport open vp-1 https://portal.example.com 5000 720".to_owned();
    view.submit_chat_composer_live();
    assert!(view.status_message.contains("width must be"));

    view.oc.chat_composer.input = "/viewport input vp-1 teleport {}".to_owned();
    view.submit_chat_composer_live();
    assert!(view.status_message.contains("kind must be"));

    view.oc.chat_composer.input = "/viewport status".to_owned();
    view.submit_chat_composer_live();
    assert!(view.status_message.contains("No active viewport session"));

    // Offline daemon-not-attached fails closed cleanly.
    view.oc.chat_composer.input = "/spaces list".to_owned();
    view.submit_chat_composer_live();
    assert!(view.status_message.contains("daemon not attached"));

    // TV Kiosk blocks composer submit and direct async calls for Team Spaces (inv-18b) and Viewport (inv-19b).
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.oc.chat_composer.input = "/spaces list".to_owned();
    kiosk.submit_chat_composer_live();
    assert!(kiosk.status_message.contains("TV Kiosk is read-only"));

    assert!(!kiosk.space_list_async(srx_proto::SpaceListReq { limit: Some(8) }));
    assert!(kiosk.status_message.contains("inv-18b"));

    assert!(
        !kiosk.viewport_open_async(srx_proto::ViewportSessionOpenReq {
            session_id: "vp-1".to_owned(),
            url: "https://portal.example.com".to_owned(),
            width: None,
            height: None,
            actor_role: Some("Operator".to_owned()),
            surface_kind: Some(srx_proto::SurfaceKind::TvKiosk),
        })
    );
    assert!(kiosk.status_message.contains("inv-19b"));
}

#[test]
fn open_workspace_file_resets_media_pdf_page_on_file_switch() {
    let root = std::env::temp_dir().join(format!("srx-ui-pdf-reset-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    assert!(std::fs::create_dir_all(&root).is_ok());
    assert!(std::fs::write(root.join("a.pdf"), b"%PDF-1.7\n").is_ok());
    assert!(std::fs::write(root.join("b.pdf"), b"%PDF-1.7\n").is_ok());
    assert!(
        std::fs::write(
            root.join("diagram.svg"),
            b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"16\" height=\"16\"/>"
        )
        .is_ok()
    );

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(root.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("a.pdf").is_ok());
    assert_eq!(view.media_pdf_page, 0);
    assert_eq!(view.step_media_pdf_page(3), 3);
    assert_eq!(view.media_pdf_page, 3);

    // Re-opening the same file preserves the active PDF page.
    assert!(view.open_workspace_file("a.pdf").is_ok());
    assert_eq!(view.media_pdf_page, 3);

    // Switching to a different PDF resets media_pdf_page to 0.
    assert!(view.open_workspace_file("b.pdf").is_ok());
    assert_eq!(view.media_pdf_page, 0);

    // Switching to an SVG also resets media_pdf_page and exposes canonical cache key.
    assert_eq!(view.step_media_pdf_page(2), 2);
    assert!(view.open_workspace_file("diagram.svg").is_ok());
    assert_eq!(view.media_pdf_page, 0);
    assert!(matches!(
        view.workspace.active_preview.as_ref().map(|p| &p.output),
        Some(crate::security::PreviewRenderOutput::RawFallback { reason, .. })
            if reason.contains("SVG")
    ));
    assert_eq!(
        SharbhDesktopView::media_preview_cache_key("", "diagram.svg", 0),
        "media::diagram.svg"
    );

    // Closing other tabs while viewing a media preview keeps only the active preview tab.
    assert_eq!(view.close_other_tabs(), 2);
    assert_eq!(view.open_tabs, vec!["diagram.svg".to_owned()]);
    assert!(view.workspace.active_preview.is_some());

    // Closing all tabs clears active_preview and resets media_pdf_page.
    let _ = view.close_all_tabs();
    assert!(view.workspace.active_preview.is_none());
    assert_eq!(view.media_pdf_page, 0);

    // Closing the last preview tab individually clears active_preview and resets media_pdf_page.
    assert!(view.open_workspace_file("a.pdf").is_ok());
    assert_eq!(view.step_media_pdf_page(4), 4);
    view.close_editor_tab("a.pdf");
    assert!(view.workspace.active_preview.is_none());
    assert_eq!(view.media_pdf_page, 0);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn orca_gpui_methods_enforce_tv_kiosk_readonly_and_preview_import_fail_closed() {
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.create_quick_worktree_cow(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.create_orca_task("r1".to_owned(), "t".to_owned(), String::new(), Vec::new()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.create_orca_gate(
            "r1".to_owned(),
            None,
            "ship?".to_owned(),
            vec!["approve".to_owned(), "reject".to_owned()],
        ),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.start_orca_worker(
            "r1".to_owned(),
            "t1".to_owned(),
            "claude".to_owned(),
            None,
            Some("local".to_owned()),
            Some("check".to_owned()),
        ),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.finish_orca_worker(
            "t1".to_owned(),
            "d1".to_owned(),
            srx_proto::OrchTaskStatus::Completed,
            "ok".to_owned(),
        ),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.send_orca_mailbox("r1".to_owned(), "@all".to_owned(), "hi".to_owned()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    // TV kiosk forces mark_read = false, so offline check returns Platform(_) rather than TvKioskReadOnly.
    assert!(matches!(
        kiosk.check_orca_mailbox("r1".to_owned(), "@all".to_owned(), true),
        Err(SurfaceError::Platform(_))
    ));

    let mut desk = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let raw = "theme: sharbh-dark\nfont_size: 14\nhooks: echo pwned\ncommand: sh -c id\n";
    let preview = desk
        .preview_orca_yaml_import(raw)
        .unwrap_or_else(|e| panic!("preview_orca_yaml_import: {e}"));
    assert!(preview.auto_run_denied);
    assert_eq!(desk.shell.last_orca_import_preview(), Some(&preview));
    assert!(desk.status_message.contains("auto_run_denied=true"));
    assert!(matches!(
        desk.create_quick_worktree_cow(),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.finish_orca_worker(
            "t1".to_owned(),
            "d1".to_owned(),
            srx_proto::OrchTaskStatus::Completed,
            "ok".to_owned(),
        ),
        Err(SurfaceError::Platform(_))
    ));

    // Command palette exposes all 3 Orca entries and enforces kiosk + fail-closed preview.
    desk.palette_query = "orca:".to_owned();
    let entries = desk.filtered_palette_entries();
    assert!(
        entries
            .iter()
            .any(|(label, _, _)| label == "Orca: Create CoW Worktree")
    );
    assert!(
        entries
            .iter()
            .any(|(label, _, _)| label == "Orca: Check Selected Run Inbox")
    );
    assert!(
        entries
            .iter()
            .any(|(label, _, _)| label == "Orca: Preview Passive orca.yaml Import")
    );
    assert_eq!(
        kiosk.execute_palette_action("orca: new cow worktree"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    let mut no_ws = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(
        no_ws.execute_palette_action("orca: preview orca.yaml"),
        Ok(())
    );
    assert_eq!(
        no_ws.status_message,
        "Open a workspace to preview orca.yaml."
    );
    assert!(no_ws.shell.last_orca_import_preview().is_none());
    assert_eq!(desk.execute_palette_action("orca: check inbox"), Ok(()));
    assert!(desk.status_message.contains("Select a run"));
}

#[test]
fn orca_gpui_wave18_update_task_enforces_kiosk_guard() {
    let mut desk = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.update_orca_task(
            "t-1".to_owned(),
            srx_proto::OrchTaskStatus::Completed,
            Some("done".to_owned()),
        ),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert!(matches!(
        desk.update_orca_task(
            "t-1".to_owned(),
            srx_proto::OrchTaskStatus::Blocked,
            Some("waiting".to_owned()),
        ),
        Err(SurfaceError::Platform(_))
    ));
}

#[test]
fn orca_gpui_sanitize_and_redact_strips_ansi_bidi_and_split_secrets() {
    let bidi_secret = format!("{}ghp_\u{200B}1234567890abcdefghijklmnop", "tok=");
    let raw = format!("\x1b]52;c;ZXY=\x07\x1b[31magent\u{202E}\u{E0041}\x1b[0m {bidi_secret}");
    let clean = crate::gpui::rpc::sanitize_and_redact_orca_text(&raw);
    assert!(!clean.contains('\x1b'), "unexpected ESC in: {clean}");
    assert!(!clean.contains('\u{202E}'), "unexpected RLO in: {clean}");
    assert!(!clean.contains('\u{E0041}'), "unexpected tag in: {clean}");
    assert!(!clean.contains('\u{200B}'), "unexpected ZWSP in: {clean}");
    assert!(
        !clean.contains("1234567890abcdefghijklmnop"),
        "secret leaked in: {clean}"
    );
    assert!(clean.contains("agent"), "got: {clean}");
}

#[test]
fn orca_gpui_preview_reads_workspace_file_and_rejects_symlinks() {
    let dir = std::env::temp_dir().join(format!("srx-ui-orca-preview-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir workspace: {e}"));

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(
        view.execute_palette_action("orca: preview orca.yaml"),
        Ok(())
    );
    assert_eq!(view.status_message, "No orca.yaml found in workspace root.");
    assert!(view.shell.last_orca_import_preview().is_none());

    let orca_path = dir.join("orca.yaml");
    std::fs::write(
        &orca_path,
        "theme: sharbh-dark\nfont_size: 15\nhooks: blocked-by-sharbh\n",
    )
    .unwrap_or_else(|e| panic!("write orca.yaml: {e}"));
    assert_eq!(
        view.execute_palette_action("orca: preview orca.yaml"),
        Ok(())
    );
    let preview = view
        .shell
        .last_orca_import_preview()
        .unwrap_or_else(|| panic!("expected cached orca preview"));
    assert!(preview.auto_run_denied);
    assert_eq!(preview.theme_name.as_deref(), Some("sharbh-dark"));
    assert_eq!(preview.font_size, Some(15));
    assert!(preview.ignored_unsafe_keys.iter().any(|k| k == "hooks"));

    #[cfg(unix)]
    {
        let secret_target = dir.join("secret.yaml");
        std::fs::write(&secret_target, "theme: light\n")
            .unwrap_or_else(|e| panic!("write secret target: {e}"));
        std::fs::remove_file(&orca_path).unwrap_or_else(|e| panic!("rm orca.yaml: {e}"));
        std::os::unix::fs::symlink(&secret_target, &orca_path)
            .unwrap_or_else(|e| panic!("symlink orca.yaml: {e}"));
        assert!(matches!(
            view.execute_palette_action("orca: preview orca.yaml"),
            Err(SurfaceError::Platform(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn orca_gpui_wave17_palette_and_task_gate_composers_enforce_kiosk_guard() {
    let mut desk = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);

    desk.palette_query = "orca:".to_owned();
    let entries = desk.filtered_palette_entries();
    for expected in [
        "Orca: Start Run",
        "Orca: Create CoW Worktree",
        "Orca: Check Selected Run Inbox",
        "Orca: Preview Passive orca.yaml Import",
        "Orca: Send Mailbox Message",
        "Orca: Create Task",
        "Orca: Create Decision Gate",
    ] {
        assert!(
            entries.iter().any(|(label, _, _)| label == expected),
            "missing palette entry: {expected}"
        );
    }

    // Opening each composer via Cmd+K opens BackgroundTasks and enforces mutual exclusion.
    assert_eq!(desk.execute_palette_action("orca: send mailbox"), Ok(()));
    assert_eq!(desk.active_drawer_tool, srx_kit::ToolId::BackgroundTasks);
    assert!(desk.orca_mailbox_composer_open);
    assert!(!desk.orca_task_composer_open);
    assert!(!desk.orca_gate_composer_open);
    assert_eq!(desk.active_input, InputTarget::OrcaMailboxBody);

    assert_eq!(desk.execute_palette_action("orca: create task"), Ok(()));
    assert!(!desk.orca_mailbox_composer_open);
    assert!(desk.orca_task_composer_open);
    assert!(!desk.orca_gate_composer_open);
    assert_eq!(desk.active_input, InputTarget::OrcaTaskTitle);

    // Empty draft and missing run fail closed cleanly.
    assert!(matches!(
        desk.orca_submit_task_composer(),
        Err(SurfaceError::Platform(_))
    ));
    desk.orca_task_draft = "Wire tests".to_owned();
    assert!(matches!(
        desk.orca_submit_task_composer(),
        Err(SurfaceError::Platform(_))
    ));

    // Gate composer closes task composer and clears its draft.
    assert_eq!(desk.execute_palette_action("orca: create gate"), Ok(()));
    assert!(!desk.orca_task_composer_open);
    assert!(desk.orca_task_draft.is_empty());
    assert!(desk.orca_gate_composer_open);
    assert_eq!(desk.active_input, InputTarget::OrcaGateQuestion);

    assert!(matches!(
        desk.orca_submit_gate_composer(),
        Err(SurfaceError::Platform(_))
    ));
    desk.orca_gate_draft = "Approve rollout?".to_owned();
    assert!(matches!(
        desk.orca_submit_gate_composer(),
        Err(SurfaceError::Platform(_))
    ));

    // Escape closes active gate composer and clears draft.
    assert!(desk.handle_key_input("escape", None, false, false));
    assert!(!desk.orca_gate_composer_open);
    assert!(desk.orca_gate_draft.is_empty());
    assert_eq!(desk.active_input, InputTarget::None);

    // TV kiosk rejects all new palette actions and composer mutators.
    for action in [
        "orca: start run",
        "orca: send mailbox",
        "orca: create task",
        "orca: create gate",
    ] {
        assert_eq!(
            kiosk.execute_palette_action(action),
            Err(SurfaceError::TvKioskReadOnly),
            "kiosk should reject {action}"
        );
    }
    assert!(matches!(
        desk.execute_palette_action("orca: start run"),
        Err(SurfaceError::Platform(_))
    ));
    assert_eq!(
        kiosk.orca_open_task_composer(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.orca_submit_task_composer(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.orca_open_gate_composer(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.orca_submit_gate_composer(),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn gpui_orca_rpc_helpers_fail_fast_on_dispatched_task_non_terminal_worker_and_blank_ids() {
    let mut desk = SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);
    assert!(matches!(
        desk.update_orca_task("   ".to_owned(), srx_proto::OrchTaskStatus::Completed, None),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.update_orca_task(
            "t-1".to_owned(),
            srx_proto::OrchTaskStatus::Dispatched,
            None,
        ),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.finish_orca_worker(
            "  ".to_owned(),
            "d-1".to_owned(),
            srx_proto::OrchTaskStatus::Completed,
            String::new(),
        ),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.finish_orca_worker(
            "t-1".to_owned(),
            "".to_owned(),
            srx_proto::OrchTaskStatus::Completed,
            String::new(),
        ),
        Err(SurfaceError::Platform(_))
    ));
    for bad in [
        srx_proto::OrchTaskStatus::Dispatched,
        srx_proto::OrchTaskStatus::Pending,
        srx_proto::OrchTaskStatus::Ready,
    ] {
        assert!(matches!(
            desk.finish_orca_worker("t-1".to_owned(), "d-1".to_owned(), bad, String::new()),
            Err(SurfaceError::Platform(_))
        ));
    }

    let mut kiosk = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.update_orca_task(
            "t-1".to_owned(),
            srx_proto::OrchTaskStatus::Dispatched,
            None,
        ),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.finish_orca_worker(
            "t-1".to_owned(),
            "d-1".to_owned(),
            srx_proto::OrchTaskStatus::Dispatched,
            String::new(),
        ),
        Err(SurfaceError::TvKioskReadOnly)
    );

    assert!(matches!(
        desk.create_orca_task("  ".to_owned(), "t".to_owned(), String::new(), Vec::new()),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.create_orca_task("r1".to_owned(), "  ".to_owned(), String::new(), Vec::new()),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.create_orca_gate("  ".to_owned(), None, "ship?".to_owned(), Vec::new()),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.create_orca_gate("r1".to_owned(), None, "  ".to_owned(), Vec::new()),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.start_orca_worker(
            "  ".to_owned(),
            "t1".to_owned(),
            "claude".to_owned(),
            None,
            None,
            None,
        ),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.start_orca_worker(
            "r1".to_owned(),
            "  ".to_owned(),
            "claude".to_owned(),
            None,
            None,
            None,
        ),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.start_orca_worker(
            "r1".to_owned(),
            "t1".to_owned(),
            "  ".to_owned(),
            None,
            None,
            None,
        ),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.send_orca_mailbox("  ".to_owned(), "@all".to_owned(), "hi".to_owned()),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.send_orca_mailbox("r1".to_owned(), "  ".to_owned(), "hi".to_owned()),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.send_orca_mailbox("r1".to_owned(), "@all".to_owned(), "  ".to_owned()),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.check_orca_mailbox("  ".to_owned(), "@all".to_owned(), false),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        desk.check_orca_mailbox("r1".to_owned(), "  ".to_owned(), false),
        Err(SurfaceError::Platform(_))
    ));

    assert_eq!(
        kiosk.create_orca_task(String::new(), String::new(), String::new(), Vec::new()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.create_orca_gate(String::new(), None, String::new(), Vec::new()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.start_orca_worker(
            String::new(),
            String::new(),
            String::new(),
            None,
            None,
            None,
        ),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.send_orca_mailbox(String::new(), String::new(), String::new()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert!(matches!(
        kiosk.check_orca_mailbox("  ".to_owned(), "@all".to_owned(), false),
        Err(SurfaceError::Platform(_))
    ));
    assert!(matches!(
        kiosk.check_orca_mailbox("r1".to_owned(), "  ".to_owned(), false),
        Err(SurfaceError::Platform(_))
    ));
}

#[test]
fn gpui_sublime_wave5g_live_imported_keymap_dispatch_and_primary_i_incremental_find() {
    let dir = std::env::temp_dir().join(format!("srx-ui-sublime-w5g-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("main.rs"), "alpha\nbeta\nalpha\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    // Tampered Alt+A rule is rejected and never overrides SafetyCapsuleLock.
    let rep = view
        .import_sublime_keymap_text(
            r#"[
                {"keys":["alt+a"],"command":"find_under_expand"},
                {"keys":["super+shift+l"],"command":"toggle_bookmark"},
                {"keys":["super+d"],"command":"find_under_expand"}
            ]"#,
        )
        .unwrap_or_else(|e| panic!("import keymap: {e}"));
    assert_eq!(rep.imported_count, 2);
    assert_eq!(rep.blocked_safety_chords.len(), 1);

    // Push a tampered reserved rule directly to verify dispatch-time defense in depth.
    view.imported_sublime_rules.push(srx_kit::KeybindingRule {
        chord: "Alt+a".to_owned(),
        mode: None,
        when: None,
        command_id: "editor.toggle_bookmark".to_owned(),
    });
    view.active_input = InputTarget::EditorCanvas;
    let capsule_before = view.approval_capsule_open;
    assert!(view.handle_key_input_full("a", None, false, false, false, true));
    assert_ne!(view.approval_capsule_open, capsule_before);
    // Close the approval capsule so focus returns to EditorCanvas.
    assert!(view.handle_key_input_full("a", None, false, false, false, true));
    assert_eq!(view.approval_capsule_open, capsule_before);

    // Custom imported super+shift+l dispatches live bookmark toggle.
    assert!(view.handle_key_input_full("l", None, false, true, true, false));
    assert!(view.status_message.contains("Bookmark added on line 1."));

    // Custom imported super+d selects the next match of `alpha`.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(5),
            preferred_col: None,
        });
    }
    assert!(view.handle_key_input_full("d", None, false, true, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(2)
    );

    // Primary+I opens inline command in CUA mode, and Incremental Find in Sublime preset.
    view.set_keymap_preset(srx_kit::KeymapPreset::Cua);
    view.active_input = InputTarget::EditorCanvas;
    assert!(view.handle_key_input_full("i", None, false, true, false, false));
    assert_ne!(view.active_input, InputTarget::EditorFind);

    view.set_keymap_preset(srx_kit::KeymapPreset::Sublime);
    view.active_input = InputTarget::EditorCanvas;
    assert!(view.handle_key_input_full("i", None, false, true, false, false));
    assert_eq!(view.active_input, InputTarget::EditorFind);
    assert!(view.status_message.contains("Incremental find"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn desktop_browser_design_overlay_toggles_a_g_d() {
    let mut desk = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(desk.browser_tool.active_design_shortcuts(), "off");
    assert_eq!(
        desk.toggle_design_overlay_async('a'),
        Some(srx_kernel::design::OverlayMode::Alignment)
    );
    assert_eq!(
        desk.toggle_design_overlay_async('G'),
        Some(srx_kernel::design::OverlayMode::Grid)
    );
    assert_eq!(
        desk.toggle_design_overlay_async('d'),
        Some(srx_kernel::design::OverlayMode::Dimensions)
    );
    assert_eq!(desk.browser_tool.active_design_shortcuts(), "A G D");
    assert_eq!(desk.toggle_design_overlay_async('x'), None);
    let _ = desk.toggle_design_overlay_async('G');
    assert_eq!(desk.browser_tool.active_design_shortcuts(), "A D");
}

#[test]
fn zed_editor_keyboard_prediction_tab_alt_right_esc_tab_size_and_live_settings() {
    let dir = std::env::temp_dir().join(format!("srx-zed-e2e-phase18-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let zed_dir = dir.join(".zed");
    std::fs::create_dir_all(&zed_dir).unwrap_or_else(|e| panic!("mkdir .zed: {e}"));
    std::fs::write(dir.join("main.rs"), "fn main() {}\n")
        .unwrap_or_else(|e| panic!("write main.rs: {e}"));
    std::fs::write(
        zed_dir.join("settings.json"),
        r#"{
            "tab_size": 2,
            "base_keymap": "SublimeText",
            "theme": { "mode": "light", "light": "One Light", "dark": "Ayu Dark" }
        }"#,
    )
    .unwrap_or_else(|e| panic!("write settings.json: {e}"));
    std::fs::write(
        zed_dir.join("tasks.json"),
        r#"[{ "label": "Run tests", "command": "cargo", "args": ["test"] }]"#,
    )
    .unwrap_or_else(|e| panic!("write tasks.json: {e}"));

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.execute_palette_action("zed: import workspace config")
        .unwrap_or_else(|e| panic!("import zed config: {e}"));
    // INV-SURF-02 / tighten-only merge: workspace .zed/settings.json may never override
    // user-global theme or base_keymap; safe formatting overrides like tab_size apply.
    assert_eq!(view.shell.theme_id(), ThemeId::SharbhDark);
    assert_eq!(view.keymap_preset, srx_kit::KeymapPreset::Cua);
    assert_eq!(view.zed_delta.settings.tab_size, 2);

    // Explicit user keymap cycle (VSCode -> JetBrains -> SublimeText) updates live keymap_preset.
    view.execute_palette_action("zed: cycle base keymap")
        .unwrap_or_else(|e| panic!("cycle base keymap 1: {e}"));
    view.execute_palette_action("zed: cycle base keymap")
        .unwrap_or_else(|e| panic!("cycle base keymap 2: {e}"));
    assert_eq!(view.keymap_preset, srx_kit::KeymapPreset::Sublime);

    view.open_workspace_file("main.rs")
        .unwrap_or_else(|e| panic!("open main.rs: {e}"));
    view.active_input = InputTarget::EditorCanvas;

    // Tab with no active prediction inserts tab_size (2 spaces, not 4).
    assert!(view.handle_key_input_full("tab", None, false, false, false, false));
    let after_tab = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.buffer.line_utf8(0))
        .unwrap_or_default();
    assert!(after_tab.starts_with("  fn main()"), "got: {after_tab:?}");

    // Stage prediction: Alt+Right accepts first word, Tab accepts remainder and records Delta op.
    let (rev, rel_path) = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| (d.buffer.rev(), d.rel_path.clone()))
        .unwrap_or_else(|| panic!("active doc missing"));
    view.zed_prediction
        .propose(rev, rel_path, 0, "hello world", "test");
    let ops_before = view.zed_delta.ops().len();
    assert!(view.handle_key_input_full("right", None, false, false, false, true));
    let after_word = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.buffer.line_utf8(0))
        .unwrap_or_default();
    assert!(after_word.starts_with("hello  fn"), "got: {after_word:?}");
    assert!(view.zed_prediction.active().is_some());

    assert!(view.handle_key_input_full("tab", None, false, false, false, false));
    let after_full = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.buffer.line_utf8(0))
        .unwrap_or_default();
    assert!(
        after_full.starts_with("hello world  fn"),
        "got: {after_full:?}"
    );
    assert!(view.zed_prediction.active().is_none());
    assert!(view.zed_delta.ops().len() > ops_before);

    // Progressive Escape: dismiss prediction first, keep focus.
    let rev2 = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| d.buffer.rev())
        .unwrap_or_else(|| panic!("active doc missing"));
    view.zed_prediction
        .propose(rev2, "main.rs", 0, "stale", "test");
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.zed_prediction.active().is_none());
    assert_eq!(view.active_input, InputTarget::EditorCanvas);

    // Progressive Escape: dismiss Inline Assistant draft before blurring.
    assert!(
        view.zed_inline
            .start("comment", rev2, 0, 0, "// AI\n", false)
            .is_ok()
    );
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.zed_inline.draft().is_none());
    assert_eq!(view.active_input, InputTarget::EditorCanvas);

    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert_eq!(view.active_input, InputTarget::None);

    // Explicit user theme mode cycle switches live shell theme polarity.
    for _ in 0..3 {
        view.execute_palette_action("zed: cycle theme mode")
            .unwrap_or_else(|e| panic!("cycle theme mode: {e}"));
        if view.zed_delta.settings.theme.mode == srx_kit::ZedThemeMode::Light {
            assert_eq!(view.shell.theme_id(), ThemeId::SharbhLight);
        } else if view.zed_delta.settings.theme.mode == srx_kit::ZedThemeMode::Dark {
            assert_eq!(view.shell.theme_id(), ThemeId::SharbhDark);
        }
    }

    // Trust-gated task spawn opens terminal drawer.
    view.terminal_drawer_open = false;
    assert!(view.execute_palette_action("task: spawn").is_err());
    view.zed_delta
        .grant_workspace_trust(false)
        .unwrap_or_else(|e| panic!("grant trust: {e}"));
    view.execute_palette_action("task: spawn")
        .unwrap_or_else(|e| panic!("task spawn: {e}"));
    assert!(view.terminal_drawer_open);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decoded_raster_to_render_image_swaps_rgba_to_bgra_for_gpui_canvas() {
    let decoded = crate::media::DecodedRasterImage {
        width: 2,
        height: 1,
        rgba8: vec![
            0x11, 0x22, 0x33, 0xFF, // R=11, G=22, B=33, A=FF
            0xAA, 0xBB, 0xCC, 0x80, // R=AA, G=BB, B=CC, A=80
        ],
        byte_len: 8,
        source_blake3: [0u8; 32],
    };
    let img = crate::gpui::overlays::decoded_raster_to_render_image(&decoded)
        .unwrap_or_else(|| panic!("expected RenderImage"));
    let size = img.size(0);
    assert_eq!(i32::from(size.width), 2);
    assert_eq!(i32::from(size.height), 1);
    assert_eq!(
        img.as_bytes(0),
        Some(
            [
                0x33, 0x22, 0x11, 0xFF, // B=33, G=22, R=11, A=FF
                0xCC, 0xBB, 0xAA, 0x80, // B=CC, G=BB, R=AA, A=80
            ]
            .as_slice()
        )
    );
}

#[test]
fn active_viewport_image_clears_on_close_and_absent_frame() {
    let mut browser = crate::gpui::state::DesktopBrowserToolState::default();
    let decoded = crate::media::DecodedRasterImage {
        width: 1,
        height: 1,
        rgba8: vec![0x10, 0x20, 0x30, 0xFF],
        byte_len: 4,
        source_blake3: [0u8; 32],
    };
    browser.active_viewport = Some(srx_proto::ViewportSessionDto {
        session_id: "vp-test".to_owned(),
        tier: srx_proto::ViewportTierDto::TierA,
        origin: "http://127.0.0.1:8080".to_owned(),
        width: 1280,
        height: 720,
        frame_seq: 3,
        state: srx_proto::ViewportTakeoverStateDto::AgentActive,
    });
    browser.active_viewport_tiles = 2;
    browser.active_viewport_bytes = 512;
    browser.active_viewport_png_bytes = 128;
    browser.set_active_viewport_frame(Some(&decoded));
    assert!(browser.active_viewport_image.is_some());
    assert_eq!(browser.active_viewport_image_dims, Some((1, 1)));

    // Absent/invalid frame clears image while keeping metadata caller-managed.
    browser.set_active_viewport_frame(None);
    assert!(browser.active_viewport_image.is_none());
    assert_eq!(browser.active_viewport_image_dims, None);

    // Closing active viewport clears both metadata and live image.
    browser.set_active_viewport_frame(Some(&decoded));
    assert!(browser.active_viewport_image.is_some());
    browser.clear_active_viewport();
    assert!(browser.active_viewport.is_none());
    assert_eq!(browser.active_viewport_tiles, 0);
    assert_eq!(browser.active_viewport_bytes, 0);
    assert_eq!(browser.active_viewport_png_bytes, 0);
    assert!(browser.active_viewport_image.is_none());
    assert_eq!(browser.active_viewport_image_dims, None);
}

#[test]
fn browser_empty_url_prompts_and_focuses_input_and_keeps_pending_allow_host() {
    let mut browser = crate::gpui::state::DesktopBrowserToolState {
        pending_allow_host: Some("example.com".to_owned()),
        ..Default::default()
    };
    browser.clear_active_viewport();
    assert_eq!(browser.pending_allow_host.as_deref(), Some("example.com"));

    let mut view = SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);
    view.browser_tool.url = "   ".to_owned();
    view.browser_navigate_active();
    assert_eq!(view.active_input, InputTarget::BrowserUrl);
    assert!(view.browser_tool.status.contains("Enter a URL"));

    view.browser_tool.url = "127.0.0.1:3773".to_owned();
    view.browser_navigate_active();
    assert_eq!(view.browser_tool.url, "http://127.0.0.1:3773");
    assert!(view.browser_tool.status.contains("daemon not attached"));
}

#[test]
fn gpui_sublime_wave5h_multicursor_edit_selection_tab_snippet_and_palette() {
    let dir = std::env::temp_dir().join(format!("srx-ui-sublime-w5h-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("main.rs"), "alpha beta alpha\ngamma alpha\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());
    view.active_input = InputTarget::EditorCanvas;

    let buf_text = |v: &SharbhDesktopView| {
        v.workspace
            .active_doc
            .as_ref()
            .map(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    };

    // Place bare caret inside first `alpha`, press Primary+D twice -> selects 2 occurrences.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(2),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("d", None, false, true, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(1)
    );
    assert!(view.handle_key_input_full("d", None, false, true, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(2)
    );

    // Typing replaces BOTH matches simultaneously, keeping 2 active cursors.
    assert!(view.handle_key_input_full("z", Some("z"), false, false, false, false));
    assert_eq!(buf_text(&view), "z beta z\ngamma alpha\n");
    assert!(view.handle_key_input_full("9", Some("9"), false, false, false, false));
    assert_eq!(buf_text(&view), "z9 beta z9\ngamma alpha\n");
    assert!(view.handle_key_input_full("backspace", None, false, false, false, false));
    assert_eq!(buf_text(&view), "z beta z\ngamma alpha\n");

    // First Escape collapses to 1 cursor while staying inside EditorCanvas; second exits.
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert_eq!(view.active_input, InputTarget::EditorCanvas);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(1)
    );
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert_eq!(view.active_input, InputTarget::None);

    // Re-enter EditorCanvas, Primary+A selects all, Primary+Shift+L splits lines, Backspace clears, Undo restores.
    view.active_input = InputTarget::EditorCanvas;
    assert!(view.handle_key_input_full("a", None, false, true, false, false));
    assert!(view.handle_key_input_full("l", None, false, true, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(3)
    );
    assert!(view.handle_key_input_full("backspace", None, false, false, false, false));
    // Line 0 and 1 selections delete their text; the empty caret on trailing line 2 backspaces the second '\n'.
    assert_eq!(buf_text(&view), "\n");
    assert!(view.handle_key_input_full("z", None, false, true, false, false));
    assert_eq!(buf_text(&view), "z beta z\ngamma alpha\n");

    // Shift+Right extends selection and typing replaces selected chars.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(0),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("right", None, false, false, true, false));
    assert!(view.handle_key_input_full("right", None, false, false, true, false));
    assert!(view.handle_key_input_full("X", Some("X"), false, false, true, false));
    assert!(buf_text(&view).starts_with("Xbeta z"));

    // Tab snippet expansion replaces trigger in place.
    assert!(
        view.import_sublime_snippet_text(
            r#"<snippet><content><![CDATA[fn ${1:run}() {}]]></content><tabTrigger>fnr</tabTrigger></snippet>"#
        )
        .is_ok()
    );
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.select_all();
    }
    assert!(view.handle_key_input_full("f", Some("f"), false, false, false, false));
    assert!(view.handle_key_input_full("n", Some("n"), false, false, false, false));
    assert!(view.handle_key_input_full("r", Some("r"), false, false, false, false));
    assert!(view.handle_key_input_full("tab", None, false, false, false, false));
    assert_eq!(buf_text(&view), "fn run() {}");

    // Palette transforms permute lines and reindent live.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.select_all();
    }
    assert!(view.handle_key_input_full("b", Some("b"), false, false, false, false));
    assert!(view.handle_key_input_full("enter", None, false, false, false, false));
    assert!(view.handle_key_input_full("a", Some("a"), false, false, false, false));
    assert!(view.execute_palette_action("editor: permute lines").is_ok());
    assert_eq!(buf_text(&view), "a\nb");

    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.select_all();
        assert!(
            doc.replace_byte_range(
                srx_editor::ByteOffset(0)..doc.buffer.len_bytes(),
                "fn f() {\nlet x = 1;\n}\n",
                false,
            )
            .is_ok()
        );
    }
    assert!(view.execute_palette_action("editor: reindent").is_ok());
    assert_eq!(buf_text(&view), "fn f() {\n    let x = 1;\n}\n");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_sublime_wave5i_line_ops_comment_toggle_find_next_prev_and_cursor_lines() {
    let dir = std::env::temp_dir().join(format!("srx-ui-sublime-w5i-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("main.rs"), "alpha\nbeta\nalpha\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());
    view.active_input = InputTarget::EditorCanvas;

    let buf_text = |v: &SharbhDesktopView| {
        v.workspace
            .active_doc
            .as_ref()
            .map(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    };

    // Cmd+/ toggles comment on and off.
    assert!(view.handle_key_input_full("/", None, false, true, false, false));
    assert_eq!(buf_text(&view), "// alpha\nbeta\nalpha\n");
    assert!(view.handle_key_input_full("/", None, false, true, false, false));
    assert_eq!(buf_text(&view), "alpha\nbeta\nalpha\n");

    // Cmd+Shift+D duplicates line, Alt+Down swaps down, Ctrl+Shift+K deletes line, Undo restores.
    assert!(view.handle_key_input_full("d", None, false, true, true, false));
    assert_eq!(buf_text(&view), "alpha\nalpha\nbeta\nalpha\n");
    assert!(view.handle_key_input_full("down", None, false, false, false, true));
    assert_eq!(buf_text(&view), "alpha\nbeta\nalpha\nalpha\n");
    assert!(view.handle_key_input_full("k", None, true, false, true, false));
    assert_eq!(buf_text(&view), "alpha\nbeta\nalpha\n");
    assert!(view.handle_key_input_full("z", None, false, true, false, false));
    assert_eq!(buf_text(&view), "alpha\nbeta\nalpha\nalpha\n");

    // Indent / Outdent and Insert Line After / Before.
    assert!(view.handle_key_input_full("]", None, false, true, false, false));
    assert!(buf_text(&view).contains("    alpha"));
    assert!(view.handle_key_input_full("[", None, false, true, false, false));
    assert!(!buf_text(&view).contains("    alpha"));

    // Reset to clean 3 lines for Find Next/Prev and active_cursor_lines().
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        assert!(
            doc.replace_byte_range(
                srx_editor::ByteOffset(0)..doc.buffer.len_bytes(),
                "alpha\nbeta\nalpha\n",
                false,
            )
            .is_ok()
        );
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(0),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.execute_palette_action("editor: join lines").is_ok());
    assert_eq!(buf_text(&view), "alpha beta\nalpha\n");

    // Insert line before/after works via shortcut.
    assert!(view.handle_key_input_full("enter", None, false, true, false, false));
    assert_eq!(buf_text(&view), "alpha beta\n\nalpha\n");
    assert!(view.handle_key_input_full("enter", None, false, true, true, false));
    assert_eq!(buf_text(&view), "alpha beta\n\n\nalpha\n");

    // Find Next / Find Prev select match ranges and wrap cleanly.
    view.editor_find_buf = "alpha".to_owned();
    assert!(view.submit_editor_find().is_ok());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(0)
    );
    assert!(view.handle_key_input_full("g", None, false, true, false, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(3)
    );
    assert!(view.handle_key_input_full("g", None, false, true, true, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(0)
    );

    // active_cursor_lines highlights every multi-cursor line.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let _ = doc
            .cursors
            .select_all_matches(&doc.buffer, srx_editor::MAX_MULTI_CURSOR_LIMIT);
        let lines = doc.active_cursor_lines();
        assert!(lines.contains(&0));
        assert!(lines.contains(&3));
        assert!(!lines.contains(&1));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase20_live_dap_repl_and_typing_triggered_prediction() {
    let dir = std::env::temp_dir().join(format!("srx-zed-phase20-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let zed_dir = dir.join(".zed");
    std::fs::create_dir_all(&zed_dir).unwrap_or_else(|e| panic!("mkdir .zed: {e}"));
    std::fs::write(dir.join("main.rs"), "fn compute_delta_hash() {}\n\n")
        .unwrap_or_else(|e| panic!("write main.rs: {e}"));
    std::fs::write(dir.join("nb.py"), "# %%\n1 + 1\n2 + 2\n# %%\n")
        .unwrap_or_else(|e| panic!("write nb.py: {e}"));
    std::fs::write(
        zed_dir.join("debug.json"),
        r#"[{"label":"Debug app","adapter":"codelldb","request":"launch","program":"./app","stopOnEntry":true}]"#,
    )
    .unwrap_or_else(|e| panic!("write debug.json: {e}"));

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.execute_palette_action("zed: import workspace config")
        .unwrap_or_else(|e| panic!("import zed config: {e}"));

    // 1. Typing "comp" automatically proposes "ute_delta_hash" and Tab accepts it.
    view.open_workspace_file("main.rs")
        .unwrap_or_else(|e| panic!("open main.rs: {e}"));
    view.active_input = InputTarget::EditorCanvas;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 1;
        doc.cursor_col = 0;
        doc.sync_cursor_state_from_line_col();
    }
    for ch in ["c", "o", "m", "p"] {
        assert!(view.handle_key_input_full(ch, Some(ch), false, false, false, false));
    }
    let pred = view
        .zed_prediction
        .active()
        .unwrap_or_else(|| panic!("expected auto typing-triggered prediction"));
    assert_eq!(pred.replacement, "ute_delta_hash");
    assert_eq!(pred.reason, "local-symbol");
    let ops_before = view.zed_delta.ops().len();
    assert!(view.handle_key_input_full("tab", None, false, false, false, false));
    let line1 = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.buffer.line_utf8(1))
        .unwrap_or_default();
    assert!(line1.starts_with("compute_delta_hash"), "got: {line1:?}");
    assert!(view.zed_delta.ops().len() > ops_before);

    // 2. Trust-gated debugger: start activates DAP, sets stop_on_entry pause, logs console, opens drawer.
    view.terminal_drawer_open = false;
    assert!(view.execute_palette_action("debugger: start").is_err());
    view.zed_delta
        .grant_workspace_trust(false)
        .unwrap_or_else(|e| panic!("grant trust: {e}"));
    view.execute_palette_action("debugger: start")
        .unwrap_or_else(|e| panic!("debugger start: {e}"));
    assert!(view.zed_dap.active);
    assert!(view.zed_dap.paused);
    assert!(view.terminal_drawer_open);
    assert!(
        view.zed_dap
            .console()
            .iter()
            .any(|l| l.contains("Debug app"))
    );

    // 3. Trust-gated repl: run cell extracts the full fenced cell block and opens terminal drawer.
    view.open_workspace_file("nb.py")
        .unwrap_or_else(|e| panic!("open nb.py: {e}"));
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 1;
        doc.cursor_col = 0;
        doc.sync_cursor_state_from_line_col();
    }
    view.terminal_drawer_open = false;
    assert!(view.execute_palette_action("repl: run cell").is_err());
    view.zed_repl
        .grant_trust("local-user", false)
        .unwrap_or_else(|e| panic!("grant repl trust: {e}"));
    view.execute_palette_action("repl: run cell")
        .unwrap_or_else(|e| panic!("repl run cell: {e}"));
    assert!(view.terminal_drawer_open);
    let cells = view.zed_repl.cells();
    assert_eq!(cells.len(), 1);
    assert_eq!(cells[0].code, "1 + 1\n2 + 2");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase21_dap_steps_and_collab_p2p_actions_enforce_kiosk_and_validation() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    // 1. All DAP stepping actions update headless state cleanly.
    view.execute_palette_action("debug: continue")
        .unwrap_or_else(|e| panic!("continue: {e}"));
    assert!(view.zed_dap.active && !view.zed_dap.paused);
    view.execute_palette_action("debug: pause")
        .unwrap_or_else(|e| panic!("pause: {e}"));
    assert!(view.zed_dap.active && view.zed_dap.paused);
    for cmd in ["debug: step over", "debug: step into", "debug: step out"] {
        view.execute_palette_action(cmd)
            .unwrap_or_else(|e| panic!("{cmd}: {e}"));
        assert!(view.zed_dap.active && view.zed_dap.paused);
    }
    view.execute_palette_action("debug: stop")
        .unwrap_or_else(|e| panic!("stop: {e}"));
    assert!(!view.zed_dap.active && !view.zed_dap.paused);

    // 2. Collab P2P invite offline handling and add-peer validation.
    view.execute_palette_action("collab: copy p2p invite")
        .unwrap_or_else(|e| panic!("copy invite offline: {e}"));
    assert!(view.status_message.contains("offline"));
    assert!(view.execute_palette_action("collab: add p2p peer").is_err());
    view.zed_collab.pending_peer_addr_json = Some("bad\u{202E}json".to_owned());
    assert!(view.execute_palette_action("collab: add p2p peer").is_err());
    view.zed_collab.pending_peer_addr_json = Some(r#"{"id":"abcd"}"#.to_owned());
    view.execute_palette_action("collab: add p2p peer")
        .unwrap_or_else(|e| panic!("add peer offline: {e}"));
    assert!(view.status_message.contains("offline"));

    // 3. Palette exposes new Debug and Collab P2P entries.
    view.palette_query = ">Debug:".to_owned();
    let dbg_labels: Vec<String> = view
        .filtered_palette_entries()
        .into_iter()
        .map(|(l, _, _)| l)
        .collect();
    for required in [
        "Debug: Continue",
        "Debug: Pause",
        "Debug: Step Over",
        "Debug: Step Into",
        "Debug: Step Out",
        "Debug: Stop",
    ] {
        assert!(
            dbg_labels.iter().any(|l| l == required),
            "missing '{required}' in {dbg_labels:?}"
        );
    }
    view.palette_query = ">Collab:".to_owned();
    let collab_labels: Vec<String> = view
        .filtered_palette_entries()
        .into_iter()
        .map(|(l, _, _)| l)
        .collect();
    for required in ["Collab: Copy P2P Invite", "Collab: Add P2P Peer"] {
        assert!(
            collab_labels.iter().any(|l| l == required),
            "missing '{required}' in {collab_labels:?}"
        );
    }

    // 4. TV kiosk remains strictly read-only for all new DAP and Collab P2P actions.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    for cmd in [
        "debug: continue",
        "debug: pause",
        "debug: step over",
        "debug: step into",
        "debug: step out",
        "debug: stop",
        "collab: copy p2p invite",
        "collab: add p2p peer",
    ] {
        assert!(
            matches!(
                kiosk.execute_palette_action(cmd),
                Err(SurfaceError::TvKioskReadOnly)
            ),
            "expected TvKioskReadOnly for '{cmd}'"
        );
    }
}

#[test]
fn zed_phase22_lsp_actions_populate_overlays_and_enforce_kiosk() {
    let dir = std::env::temp_dir().join(format!("srx-zed-phase22-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(
        dir.join("lib.rs"),
        "fn compute_delta_hash() -> u64 {   \n    42\n}\nfn caller() {\n    compute_delta_hash();\n}\n",
    )
    .unwrap_or_else(|e| panic!("write lib.rs: {e}"));

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open lib.rs: {e}"));

    // 1. All 8 new LSP actions appear in the Cmd+K palette.
    view.palette_query = ">LSP:".to_owned();
    let labels: Vec<String> = view
        .filtered_palette_entries()
        .into_iter()
        .map(|(l, _, _)| l)
        .collect();
    for required in [
        "LSP: Start Language Server",
        "LSP: Hover",
        "LSP: Go to Definition",
        "LSP: Trigger Completion",
        "LSP: Refresh Diagnostics",
        "LSP: Code Actions",
        "LSP: Document Symbols",
        "LSP: Format Document",
        "LSP: Dismiss Popups",
    ] {
        assert!(
            labels.iter().any(|l| l == required),
            "missing '{required}' in {labels:?}"
        );
    }

    // 2. Position cursor on `compute_delta_hash` call at line 4, col 6.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 4;
        doc.cursor_col = 6;
        doc.sync_cursor_state_from_line_col();
    }
    view.execute_palette_action("lsp: hover")
        .unwrap_or_else(|e| panic!("hover: {e}"));
    assert!(
        view.shell
            .ide()
            .lsp_overlay
            .hover_card
            .as_deref()
            .is_some_and(|c| c.contains("compute_delta_hash"))
    );
    view.execute_palette_action("lsp: completion")
        .unwrap_or_else(|e| panic!("completion: {e}"));
    assert!(
        view.shell
            .ide()
            .lsp_overlay
            .completions
            .iter()
            .any(|c| c.label == "compute_delta_hash")
    );
    view.execute_palette_action("lsp: document symbols")
        .unwrap_or_else(|e| panic!("doc symbols: {e}"));
    assert!(
        view.shell
            .ide()
            .lsp_overlay
            .doc_symbols
            .iter()
            .any(|s| s.name == "compute_delta_hash" && s.line == 0)
    );
    view.execute_palette_action("lsp: goto definition")
        .unwrap_or_else(|e| panic!("goto def: {e}"));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(0)
    );
    view.execute_palette_action("lsp: format document")
        .unwrap_or_else(|e| panic!("format: {e}"));
    let line0 = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.buffer.line_utf8(0))
        .unwrap_or_default();
    assert!(!line0.trim_end_matches('\n').ends_with(' '));
    view.execute_palette_action("lsp: dismiss popups")
        .unwrap_or_else(|e| panic!("dismiss: {e}"));
    assert!(view.shell.ide().lsp_overlay.hover_card.is_none());
    assert!(view.shell.ide().lsp_overlay.completions.is_empty());

    // 3. TV kiosk stays strictly read-only for mutating LSP actions, allows read-only hover/symbols/dismiss.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk
        .open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("kiosk open: {e}"));
    for cmd in [
        "lsp: start server",
        "lsp: code actions",
        "lsp: format document",
    ] {
        assert!(
            matches!(
                kiosk.execute_palette_action(cmd),
                Err(SurfaceError::TvKioskReadOnly)
            ),
            "expected TvKioskReadOnly for '{cmd}'"
        );
    }
    assert!(kiosk.execute_palette_action("lsp: hover").is_ok());
    assert!(
        kiosk
            .execute_palette_action("lsp: document symbols")
            .is_ok()
    );
    assert!(kiosk.execute_palette_action("lsp: dismiss popups").is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn prangri_live_pointer_capture_deadzone_modal_abort_and_focus_modality() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let _ = view.handle_key_input_full("x", Some("x"), false, false, false, false);
    assert_eq!(view.shell.focus_modality, srx_kit::FocusModality::Keyboard);

    view.begin_resize(
        crate::gpui::splits::ResizeHandle::Rail,
        point(px(248.0), px(100.0)),
    );
    assert_eq!(view.shell.focus_modality, srx_kit::FocusModality::Pointer);
    assert!(!view.update_resize(point(px(250.0), px(101.0))));
    assert!(view.update_resize(point(px(300.0), px(100.0))));
    assert!(view.shell.pointer_capture.is_dragging());

    view.open_approval_capsule();
    assert!(view.active_resize.is_none());
    assert!(!view.shell.pointer_capture.is_dragging());
    assert!(
        view.shell
            .pointer_capture
            .modal_cooldown_until_ms()
            .is_some()
    );

    view.minimize_approval_capsule();
    assert!(
        view.shell
            .pointer_capture
            .modal_cooldown_until_ms()
            .is_none()
    );
}

#[test]
fn prangri_live_escape_cancels_ime_preedit_before_closing_overlays() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.palette_open = true;
    view.ime_state.preedit = Some(srx_editor::ImePreedit {
        anchor: srx_editor::CharOffset(0),
        text: "あ".to_owned(),
        cursor_range: None,
    });
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.ime_state.preedit.is_none());
    assert!(view.palette_open);
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(!view.palette_open);

    view.settings_open = true;
    view.ime_state.preedit = Some(srx_editor::ImePreedit {
        anchor: srx_editor::CharOffset(0),
        text: "い".to_owned(),
        cursor_range: None,
    });
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.ime_state.preedit.is_none());
    assert!(view.settings_open);
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(!view.settings_open);
}

#[test]
fn gpui_sublime_wave5j_chords_navigation_brackets_case_transpose_sort_and_autopair() {
    let dir = std::env::temp_dir().join(format!("srx-ui-sublime-w5j-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("main.rs"), "zeta\nalpha\nbeta\nalpha\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.keymap_preset = srx_kit::KeymapPreset::Sublime;
    assert!(view.open_workspace_file("main.rs").is_ok());
    view.active_input = InputTarget::EditorCanvas;

    let buf_text = |v: &SharbhDesktopView| {
        v.workspace
            .active_doc
            .as_ref()
            .map(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    };
    let set_buf = |v: &mut SharbhDesktopView, text: &str, caret: u64| {
        if let Some(doc) = v.workspace.active_doc.as_mut() {
            assert!(
                doc.replace_byte_range(
                    srx_editor::ByteOffset(0)..doc.buffer.len_bytes(),
                    text,
                    false,
                )
                .is_ok()
            );
            doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
                srx_editor::CharOffset(caret),
            ));
            doc.sync_cursor_line_col_from_state();
        }
    };

    // F9 sorts lines ascending; palette reverses and deduplicates.
    assert!(view.handle_key_input_full("f9", None, false, false, false, false));
    assert_eq!(buf_text(&view), "alpha\nalpha\nbeta\nzeta\n");
    assert!(view.execute_palette_action("editor: unique lines").is_ok());
    assert_eq!(buf_text(&view), "alpha\nbeta\nzeta\n");
    assert!(view.execute_palette_action("editor: reverse lines").is_ok());
    assert_eq!(buf_text(&view), "zeta\nbeta\nalpha\n");

    // Primary+K Primary+U / Primary+L / Primary+K / Primary+Backspace / Primary+B.
    set_buf(&mut view, "hello world\n", 1);
    assert!(view.handle_key_input_full("k", None, false, true, false, false));
    assert!(view.handle_key_input_full("u", None, false, true, false, false));
    assert_eq!(buf_text(&view), "HELLO world\n");

    assert!(view.handle_key_input_full("k", None, false, true, false, false));
    assert!(view.handle_key_input_full("l", None, false, true, false, false));
    assert_eq!(buf_text(&view), "hello world\n");

    set_buf(&mut view, "hello world\n", 5);
    assert!(view.handle_key_input_full("k", None, false, true, false, false));
    assert!(view.handle_key_input_full("k", None, false, true, false, false));
    assert_eq!(buf_text(&view), "hello\n");

    set_buf(&mut view, "hello world\n", 6);
    assert!(view.handle_key_input_full("k", None, false, true, false, false));
    assert!(view.handle_key_input_full("backspace", None, false, true, false, false));
    assert_eq!(buf_text(&view), "world\n");

    let prev_sidebar = view.sidebar_collapsed;
    assert!(view.handle_key_input_full("k", None, false, true, false, false));
    assert!(view.handle_key_input_full("b", None, false, true, false, false));
    assert_ne!(view.sidebar_collapsed, prev_sidebar);

    // Primary+K Primary+D skips the last-added match (8..11) and jumps to 16..19.
    set_buf(&mut view, "foo bar foo baz foo", 1);
    assert!(view.handle_key_input_full("d", None, false, true, false, false));
    assert!(view.handle_key_input_full("d", None, false, true, false, false));
    assert!(view.handle_key_input_full("k", None, false, true, false, false));
    assert!(view.handle_key_input_full("d", None, false, true, false, false));
    let sels_after_skip: Option<Vec<(srx_editor::CharOffset, srx_editor::CharOffset)>> = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| d.cursors.selections.iter().map(|s| s.ordered()).collect());
    assert_eq!(
        sels_after_skip,
        Some(vec![
            (srx_editor::CharOffset(0), srx_editor::CharOffset(3)),
            (srx_editor::CharOffset(16), srx_editor::CharOffset(19)),
        ])
    );

    // Primary+L expands selection to line repeatedly.
    set_buf(&mut view, "one\ntwo\nthree\n", 1);
    assert!(view.handle_key_input_full("l", None, false, true, false, false));
    assert!(view.handle_key_input_full("l", None, false, true, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].ordered()),
        Some((srx_editor::CharOffset(0), srx_editor::CharOffset(8)))
    );

    // Ctrl+Shift+Down adds vertical multi-cursor and types across both lines.
    set_buf(&mut view, "aa\nbb\n", 1);
    assert!(view.handle_key_input_full("down", None, true, false, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(2)
    );
    assert!(view.handle_key_input_full("x", Some("x"), false, false, false, false));
    assert_eq!(buf_text(&view), "axa\nbxb\n");

    // Alt+Right / Alt+Shift+Right word navigation and selection.
    set_buf(&mut view, "foo bar", 0);
    assert!(view.handle_key_input_full("right", None, false, false, true, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].ordered()),
        Some((srx_editor::CharOffset(0), srx_editor::CharOffset(3)))
    );
    assert!(view.handle_key_input_full("right", None, false, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].head),
        Some(srx_editor::CharOffset(7))
    );

    // Ctrl+M jumps to matching bracket; Ctrl+Shift+M expands selection in two steps.
    set_buf(&mut view, "fn f(a, b) {}", 4);
    assert!(view.handle_key_input_full("m", None, true, false, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].head),
        Some(srx_editor::CharOffset(9))
    );
    set_buf(&mut view, "fn f(a, b) {}", 6);
    assert!(view.handle_key_input_full("m", None, true, false, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].ordered()),
        Some((srx_editor::CharOffset(5), srx_editor::CharOffset(9)))
    );
    assert!(view.handle_key_input_full("m", None, true, false, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].ordered()),
        Some((srx_editor::CharOffset(4), srx_editor::CharOffset(10)))
    );

    // Ctrl+T transposes characters around caret and swaps two selections.
    set_buf(&mut view, "ab cd", 1);
    assert!(view.handle_key_input_full("t", None, true, false, false, false));
    assert_eq!(buf_text(&view), "ba cd");
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState {
            primary: 0,
            selections: vec![
                srx_editor::CursorSelection {
                    anchor: srx_editor::CharOffset(0),
                    head: srx_editor::CharOffset(2),
                    preferred_col: None,
                },
                srx_editor::CursorSelection {
                    anchor: srx_editor::CharOffset(3),
                    head: srx_editor::CharOffset(5),
                    preferred_col: None,
                },
            ],
        };
    }
    assert!(view.handle_key_input_full("t", None, true, false, false, false));
    assert_eq!(buf_text(&view), "cd ba");

    // Auto-pair insert, overtype, smart backspace, contraction guard, and selection wrap.
    set_buf(&mut view, "", 0);
    assert!(view.handle_key_input_full("(", Some("("), false, false, false, false));
    assert_eq!(buf_text(&view), "()");
    assert!(view.handle_key_input_full("backspace", None, false, false, false, false));
    assert_eq!(buf_text(&view), "");
    assert!(view.handle_key_input_full("(", Some("("), false, false, false, false));
    assert!(view.handle_key_input_full(")", Some(")"), false, false, false, false));
    assert_eq!(buf_text(&view), "()");
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].head),
        Some(srx_editor::CharOffset(2))
    );

    set_buf(&mut view, "don", 3);
    assert!(view.handle_key_input_full("'", Some("'"), false, false, false, false));
    assert!(view.handle_key_input_full("t", Some("t"), false, false, false, false));
    assert_eq!(buf_text(&view), "don't");

    set_buf(&mut view, "hi", 0);
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(2),
            preferred_col: None,
        });
    }
    assert!(view.handle_key_input_full("\"", Some("\""), false, false, false, false));
    assert_eq!(buf_text(&view), "\"hi\"");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase23_apply_lsp_text_edits_and_uri_confinement() {
    let dir = std::env::temp_dir().join(format!("srx-ui-phase23-edits-{}", std::process::id(),));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(dir.join("src")).is_ok());
    assert!(
        std::fs::write(
            dir.join("src/lib.rs"),
            "fn alpha() {}\nlet emoji = \"😀!\";\n"
        )
        .is_ok()
    );

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("src/lib.rs").is_ok());

    // Apply reverse-ordered edits including UTF-16 offset after surrogate-pair emoji (`😀` = 2 UTF-16 units).
    let edits = [
        srx_proto::LspTextEditDto {
            range: srx_proto::LspRangeDto {
                start: srx_proto::LspPosDto {
                    line: 0,
                    character: 3,
                },
                end: srx_proto::LspPosDto {
                    line: 0,
                    character: 8,
                },
            },
            new_text: "beta".to_owned(),
        },
        srx_proto::LspTextEditDto {
            range: srx_proto::LspRangeDto {
                start: srx_proto::LspPosDto {
                    line: 1,
                    character: 15,
                },
                end: srx_proto::LspPosDto {
                    line: 1,
                    character: 16,
                },
            },
            new_text: "?".to_owned(),
        },
    ];
    let applied = view.workspace.active_doc.as_mut().map_or(0, |doc| {
        crate::gpui::actions::apply_lsp_text_edits(doc, &edits)
    });
    assert_eq!(applied, 2);
    let updated = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    assert_eq!(updated, "fn beta() {}\nlet emoji = \"😀?\";\n");
    assert!(view.workspace.active_doc.as_ref().is_some_and(|d| d.dirty));

    let valid_uri = format!("file://{}/src/lib.rs", dir.display());
    assert_eq!(
        crate::gpui::actions::rel_path_from_workspace_file_uri(&dir, &valid_uri),
        Some("src/lib.rs".to_owned())
    );
    assert!(
        crate::gpui::actions::rel_path_from_workspace_file_uri(&dir, "file:///etc/passwd")
            .is_none()
    );
    assert!(
        crate::gpui::actions::rel_path_from_workspace_file_uri(
            &dir,
            &format!("file://{}/src/../Cargo.toml", dir.display())
        )
        .is_none()
    );
    assert!(
        crate::gpui::actions::rel_path_from_workspace_file_uri(
            &dir,
            &format!("file://{}/src/\u{202e}lib.rs", dir.display())
        )
        .is_none()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase23_lsp_advanced_actions_and_completion_accept() {
    let dir = std::env::temp_dir().join(format!("srx-ui-phase23-lsp-{}", std::process::id(),));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(
        std::fs::write(
            dir.join("main.rs"),
            "fn compute_hash(seed: u64) -> u64 { seed }\nfn run() {\n    let count = 42;\n    let _ = compute_hash(count);\n    comp\n}\n"
        )
        .is_ok()
    );

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 3;
        doc.cursor_col = 15;
        doc.sync_cursor_state_from_line_col();
    }
    assert!(view.execute_palette_action("lsp: references").is_ok());
    assert_eq!(view.shell.ide().lsp_overlay.doc_symbols.len(), 2);
    assert!(
        view.shell
            .ide()
            .lsp_overlay
            .doc_symbols
            .iter()
            .all(|s| s.kind == "reference")
    );

    view.editor_line_buf = "compute_fast_hash".to_owned();
    assert!(view.execute_palette_action("lsp: rename").is_ok());
    assert_eq!(view.shell.ide().lsp_overlay.rename_preview.len(), 2);
    assert_eq!(
        view.shell.ide().lsp_overlay.rename_preview[0].new_text,
        "compute_fast_hash"
    );

    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 3;
        doc.cursor_col = 27;
        doc.sync_cursor_state_from_line_col();
    }
    assert!(view.execute_palette_action("lsp: signature help").is_ok());
    assert!(
        view.shell
            .ide()
            .lsp_overlay
            .signature_help
            .as_deref()
            .is_some_and(|s| s.contains("fn compute_hash(seed: u64) -> u64"))
    );

    assert!(view.execute_palette_action("lsp: inlay hints").is_ok());
    assert!(
        view.shell
            .ide()
            .lsp_overlay
            .inlay_hints
            .iter()
            .any(|h| h.label == ": i64")
    );

    // Move to `comp` on line 4, trigger completion, press Down + Enter to accept into buffer.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 4;
        doc.cursor_col = 8;
        doc.sync_cursor_state_from_line_col();
    }
    assert!(view.execute_palette_action("lsp: completion").is_ok());
    assert!(view.shell.ide().lsp_overlay.completions.len() >= 2);
    assert_eq!(view.shell.ide().lsp_overlay.completion_cursor, 0);
    assert!(view.handle_key_input_full("down", None, false, false, false, false));
    assert_eq!(view.shell.ide().lsp_overlay.completion_cursor, 1);
    assert!(view.handle_key_input_full("up", None, false, false, false, false));
    assert_eq!(view.shell.ide().lsp_overlay.completion_cursor, 0);
    assert!(view.handle_key_input_full("enter", None, false, false, false, false));
    assert!(view.shell.ide().lsp_overlay.completions.is_empty());
    let line4 = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.buffer.line_utf8(4))
        .unwrap_or_default();
    assert!(
        line4.contains("compute_hash"),
        "expected completion inserted into line 4, got {line4:?}"
    );

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("main.rs").is_ok());
    for cmd in ["lsp: rename", "lsp: accept completion"] {
        assert!(matches!(
            kiosk.execute_palette_action(cmd),
            Err(SurfaceError::TvKioskReadOnly)
        ));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase23_ide_lsp_and_dap_keybindings() {
    let dir = std::env::temp_dir().join(format!("srx-ui-phase23-keys-{}", std::process::id(),));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(
        std::fs::write(
            dir.join("app.rs"),
            "fn target() {}   \nfn caller() {\n    target();\n}\n"
        )
        .is_ok()
    );

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("app.rs").is_ok());
    view.active_input = InputTarget::EditorCanvas;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 2;
        doc.cursor_col = 6;
        doc.sync_cursor_state_from_line_col();
    }

    assert!(view.handle_key_input_full("f12", None, false, false, false, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(0)
    );
    assert!(view.handle_key_input_full("f12", None, false, false, true, false));
    assert!(
        view.shell
            .ide()
            .lsp_overlay
            .doc_symbols
            .iter()
            .any(|s| s.kind == "reference")
    );
    assert!(view.handle_key_input_full("space", None, true, false, false, false));
    assert!(!view.shell.ide().lsp_overlay.completions.is_empty());
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.shell.ide().lsp_overlay.completions.is_empty());

    assert!(view.handle_key_input_full("f", None, false, false, true, true));
    let l0 = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.buffer.line_utf8(0))
        .unwrap_or_default();
    assert!(!l0.trim_end_matches('\n').ends_with(' '));

    assert!(view.handle_key_input_full(".", None, false, true, false, false));
    assert!(view.handle_key_input_full("o", None, false, true, true, false));

    // Shift+F11 toggles distraction-free when DAP is inactive.
    assert!(!view.zed_dap.active);
    let was_df = view.distraction_free;
    assert!(view.handle_key_input_full("f11", None, false, false, true, false));
    assert_ne!(view.distraction_free, was_df);

    // F9 toggles breakpoint outside Sublime keymap; F5/F6/F10/F11/Shift+F11/Shift+F5 drive DAP when active.
    assert!(view.handle_key_input_full("f9", None, false, false, false, false));
    assert!(!view.zed_dap.breakpoints().is_empty());
    view.zed_dap.active = true;
    assert!(view.handle_key_input_full("f5", None, false, false, false, false));
    assert!(view.handle_key_input_full("f6", None, false, false, false, false));
    assert!(view.handle_key_input_full("f10", None, false, false, false, false));
    assert!(view.handle_key_input_full("f11", None, false, false, false, false));
    let df_before_step_out = view.distraction_free;
    assert!(view.handle_key_input_full("f11", None, false, false, true, false));
    assert_eq!(view.distraction_free, df_before_step_out);
    assert!(view.handle_key_input_full("f5", None, false, false, true, false));
    assert!(!view.zed_dap.active);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase24_lsp_annotations_rev_debug_evaluate_and_remote_machine_sync() {
    let dir = std::env::temp_dir().join(format!("srx-ui-phase24-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("lib.rs"), "fn demo() {\n    let count = 7;\n}\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("lib.rs").is_ok());

    let rev0 = crate::gpui::code::compute_annotations_rev(&view, "lib.rs");
    view.shell
        .ide_mut()
        .lsp_overlay
        .set_diagnostics(vec![crate::ide::LspOverlayDiagnostic {
            path: "lib.rs".to_owned(),
            line: 1,
            character: 4,
            severity: 1,
            code: Some("E001".to_owned()),
            message: "sample error".to_owned(),
        }]);
    let rev1 = crate::gpui::code::compute_annotations_rev(&view, "lib.rs");
    assert_ne!(rev0, rev1);
    view.shell
        .ide_mut()
        .lsp_overlay
        .set_inlay_hints(vec![crate::ide::LspOverlayInlayHint {
            line: 1,
            character: 13,
            label: ": i64".to_owned(),
        }]);
    let rev2 = crate::gpui::code::compute_annotations_rev(&view, "lib.rs");
    assert_ne!(rev1, rev2);

    // Debug evaluate deduplicates watch entries, blocks mutating/sensitive expressions, and rejects kiosk.
    view.editor_line_buf = "count + 1".to_owned();
    assert!(view.execute_palette_action("debug: evaluate").is_ok());
    assert!(view.execute_palette_action("debug: evaluate").is_ok());
    assert_eq!(view.zed_dap.watch().len(), 1);
    assert_eq!(
        view.zed_dap.watch()[0].last_value.as_deref(),
        Some("(session idle)")
    );
    assert!(!view.zed_dap.console().is_empty());

    view.editor_line_buf = "std::fs::remove_file(\"a\")".to_owned();
    assert!(view.execute_palette_action("debug: evaluate").is_err());
    view.editor_line_buf = "secret_token".to_owned();
    assert!(view.execute_palette_action("debug: evaluate").is_err());

    assert!(view.execute_palette_action("debug: refresh stack").is_ok());

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.editor_line_buf = "count".to_owned();
    assert!(matches!(
        kiosk.execute_palette_action("debug: evaluate"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    // Remote machine sync maps transports, deduplicates, and preserves connection state.
    let existing = crate::zed_runtime::RemoteSessionEntry {
        id: "m-ssh".to_owned(),
        label: "old-name".to_owned(),
        kind: crate::zed_runtime::RemoteTargetKind::Ssh,
        transport: "ssh".to_owned(),
        trusted: false,
        connected: false,
        forwarded_ports: vec![8080],
    };
    assert!(view.zed_remote.connect(existing, false).is_ok());
    let records = vec![
        srx_proto::MachineRecord {
            machine_id: "m-ssh".to_owned(),
            label: "prod-ssh".to_owned(),
            transport: "ssh".to_owned(),
            host: "10.0.0.2".to_owned(),
            user: Some("dev".to_owned()),
            verified: true,
        },
        srx_proto::MachineRecord {
            machine_id: "m-wsl".to_owned(),
            label: "ubuntu-wsl".to_owned(),
            transport: "vsock".to_owned(),
            host: "vsock://2".to_owned(),
            user: None,
            verified: true,
        },
        srx_proto::MachineRecord {
            machine_id: "m-dc".to_owned(),
            label: "app-devc".to_owned(),
            transport: "devcontainer".to_owned(),
            host: "docker://app".to_owned(),
            user: None,
            verified: false,
        },
    ];
    let total = view.zed_remote.sync_from_machines(&records);
    assert_eq!(total, 3);
    let ssh = view.zed_remote.sessions().iter().find(|s| s.id == "m-ssh");
    assert!(ssh.is_some_and(|s| s.connected && s.trusted && s.label == "prod-ssh"));
    let wsl = view.zed_remote.sessions().iter().find(|s| s.id == "m-wsl");
    assert!(wsl.is_some_and(|s| s.kind == crate::zed_runtime::RemoteTargetKind::Wsl2Vsock));
    let dc = view.zed_remote.sessions().iter().find(|s| s.id == "m-dc");
    assert!(dc.is_some_and(|s| s.kind == crate::zed_runtime::RemoteTargetKind::DevContainer));
    assert!(view.execute_palette_action("remote: list").is_ok());
    assert!(view.inspector_open);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_sublime_wave5k_copy_cut_paste_history_find_replace_and_goto() {
    let dir = std::env::temp_dir().join(format!("srx-ui-sublime-w5k-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("main.rs"), "alpha\nbeta\ngamma\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.keymap_preset = srx_kit::KeymapPreset::Sublime;
    assert!(view.open_workspace_file("main.rs").is_ok());
    view.active_input = InputTarget::EditorCanvas;

    let buf_text = |v: &SharbhDesktopView| {
        v.workspace
            .active_doc
            .as_ref()
            .map(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    };
    let set_buf = |v: &mut SharbhDesktopView, text: &str, caret: u64| {
        if let Some(doc) = v.workspace.active_doc.as_mut() {
            assert!(
                doc.replace_byte_range(
                    srx_editor::ByteOffset(0)..doc.buffer.len_bytes(),
                    text,
                    false,
                )
                .is_ok()
            );
            doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
                srx_editor::CharOffset(caret),
            ));
            doc.sync_cursor_line_col_from_state();
        }
    };

    // Whole-line cut/paste with empty caret.
    set_buf(&mut view, "alpha\nbeta\ngamma\n", 8);
    assert!(view.handle_key_input_full("x", None, false, true, false, false));
    assert_eq!(buf_text(&view), "alpha\ngamma\n");
    assert!(view.handle_key_input_full("v", None, false, true, false, false));
    assert_eq!(buf_text(&view), "alpha\nbeta\ngamma\n");

    // Primary+K Primary+V pastes from history; secret payloads are omitted from history.
    set_buf(&mut view, "keep\n", 0);
    assert!(view.handle_key_input_full("c", None, false, true, false, false));
    let before_secret = view.editor_clipboard_history.len();
    let fake_secret = format!("sk-{}{}", "a1b2c3d4e5f6g7h8i9j0", "k1l2m3n4o5p6q7r8s9t0");
    set_buf(&mut view, &fake_secret, 0);
    assert!(view.handle_key_input_full("c", None, false, true, false, false));
    assert_eq!(view.editor_clipboard_history.len(), before_secret);
    set_buf(&mut view, "here\n", 0);
    assert!(view.handle_key_input_full("k", None, false, true, false, false));
    assert!(view.handle_key_input_full("v", None, false, true, false, false));
    assert_eq!(buf_text(&view), "keep\nhere\n");

    // Multi-cursor copy/cut/paste.
    set_buf(&mut view, "aa bb cc", 0);
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState {
            primary: 0,
            selections: vec![
                srx_editor::CursorSelection {
                    anchor: srx_editor::CharOffset(0),
                    head: srx_editor::CharOffset(2),
                    preferred_col: None,
                },
                srx_editor::CursorSelection {
                    anchor: srx_editor::CharOffset(6),
                    head: srx_editor::CharOffset(8),
                    preferred_col: None,
                },
            ],
        };
    }
    assert!(view.handle_key_input_full("x", None, false, true, false, false));
    assert_eq!(buf_text(&view), " bb ");
    assert!(view.handle_key_input_full("v", None, false, true, false, false));
    assert_eq!(buf_text(&view), "aa bb cc");

    // Primary+H opens Replace, Tab toggles Find <-> Replace, preserve-case & Replace All + Undo.
    set_buf(&mut view, "Foo bar foo BAZ foobar", 0);
    assert!(view.handle_key_input_full("h", None, false, true, false, false));
    assert_eq!(view.active_input, InputTarget::EditorReplace);
    assert!(view.handle_key_input_full("tab", None, false, false, false, false));
    assert_eq!(view.active_input, InputTarget::EditorFind);
    assert!(view.handle_key_input_full("tab", None, false, false, false, false));
    assert_eq!(view.active_input, InputTarget::EditorReplace);

    // macOS Cmd+Alt+F opens Replace; plain Cmd+F still opens Find.
    view.active_input = InputTarget::None;
    assert!(view.handle_key_input_full("f", Some("f"), false, true, false, true));
    assert_eq!(view.active_input, InputTarget::EditorReplace);
    view.active_input = InputTarget::None;
    assert!(view.handle_key_input_full("f", Some("f"), false, true, false, false));
    assert_eq!(view.active_input, InputTarget::EditorFind);
    view.active_input = InputTarget::EditorReplace;

    view.editor_find_buf = "foo".to_owned();
    view.editor_replace_buf = "qux".to_owned();
    view.editor_find_whole_word = true;
    view.editor_replace_preserve_case = true;
    assert_eq!(view.replace_all_in_active_doc().unwrap_or(0), 2);
    assert_eq!(buf_text(&view), "Qux bar qux BAZ foobar");
    assert!(view.execute_palette_action("editor: undo").is_ok());
    assert_eq!(buf_text(&view), "Foo bar foo BAZ foobar");

    // Regex Replace Next & Replace All.
    view.editor_find_whole_word = false;
    view.editor_find_regex = true;
    view.editor_find_buf = r"(\w+)=(\d+)".to_owned();
    view.editor_replace_buf = "$1:$2".to_owned();
    set_buf(&mut view, "a=1 b=2", 0);
    assert!(view.replace_next_in_active_doc().unwrap_or(false));
    assert_eq!(buf_text(&view), "a:1 b=2");
    assert_eq!(view.replace_all_in_active_doc().unwrap_or(0), 1);
    assert_eq!(buf_text(&view), "a:1 b:2");

    // Primary+R seeds '@' Goto Symbol; Ctrl+G seeds ':' Goto Line.
    assert!(view.handle_key_input_full("r", None, false, true, false, false));
    assert_eq!(view.active_input, InputTarget::QuickOpen);
    assert_eq!(view.workspace.quick_open_query, "@");
    assert!(view.handle_key_input_full("g", None, true, false, false, false));
    assert_eq!(view.active_input, InputTarget::QuickOpen);
    assert_eq!(view.workspace.quick_open_query, ":");

    // TV kiosk rejects Cut, Paste, Paste-from-History, and Replace.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("main.rs").is_ok());
    kiosk.editor_find_buf = "alpha".to_owned();
    kiosk.editor_replace_buf = "omega".to_owned();
    assert!(matches!(
        kiosk.cut_editor_selection(),
        Err(srx_kit::SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.paste_editor_clipboard(Some("x")),
        Err(srx_kit::SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.paste_from_clipboard_history(),
        Err(srx_kit::SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.replace_all_in_active_doc(),
        Err(srx_kit::SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase25_code_action_apply_repl_trust_and_collab_follow_jump() {
    let dir = std::env::temp_dir().join(format!("srx-ui-phase25-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("main.rs"), "fn main() {}   \n").is_ok());
    assert!(std::fs::write(dir.join("other.rs"), "fn one() {}\nfn two() {}\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    // 1. Offline code action detects trailing whitespace and applies cleanly.
    assert!(view.execute_palette_action("lsp: code actions").is_ok());
    assert_eq!(view.shell.ide().lsp_overlay.code_actions.len(), 1);
    assert!(
        view.execute_palette_action("lsp: apply code action")
            .is_ok()
    );
    let l0 = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.buffer.line_utf8(0))
        .unwrap_or_default();
    assert_eq!(l0, "fn main() {}\n");
    assert!(view.shell.ide().lsp_overlay.code_actions.is_empty());

    // 2. Code action targeting outside workspace root is refused.
    view.shell.ide_mut().lsp_overlay.code_actions = vec![crate::ide::LspOverlayCodeAction {
        title: "Evil".to_owned(),
        kind: Some("quickfix".to_owned()),
        is_preferred: true,
        edits: vec![srx_proto::LspFileEditsDto {
            uri: "file:///etc/passwd".to_owned(),
            edits: vec![],
        }],
    }];
    assert!(view.apply_lsp_code_action(0).is_err());

    // 3. REPL grant trust flips trust state; TV kiosk rejects mutating actions.
    assert!(matches!(
        view.zed_repl.trust,
        crate::zed_runtime::ReplTrustState::Untrusted
    ));
    assert!(view.execute_palette_action("repl: grant trust").is_ok());
    assert!(matches!(
        view.zed_repl.trust,
        crate::zed_runtime::ReplTrustState::Trusted { .. }
    ));

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(matches!(
        kiosk.execute_palette_action("repl: grant trust"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.execute_palette_action("lsp: apply code action"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    // 4. Collab follow jumps across workspace files both on toggle and subsequent cursor sync.
    let peer_node = [0xabu8; 32];
    let _ = view.apply_collab_peer_cursors(vec![srx_proto::CollabPeerCursorDto {
        node_id: peer_node,
        device_label: "peer-a".to_owned(),
        doc_id: "other.rs".to_owned(),
        line: 2,
        col: 1,
        updated_lamport: 1,
    }]);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("main.rs")
    );
    assert!(view.execute_palette_action("collab: toggle follow").is_ok());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("other.rs")
    );
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(1)
    );
    let _ = view.apply_collab_peer_cursors(vec![srx_proto::CollabPeerCursorDto {
        node_id: peer_node,
        device_label: "peer-a".to_owned(),
        doc_id: "main.rs".to_owned(),
        line: 1,
        col: 1,
        updated_lamport: 2,
    }]);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("main.rs")
    );
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(0)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_sublime_wave5l_indentation_eol_whitespace_word_wrap_and_bundle_settings()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5l-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("main.rs"),
        "\tfn main() {   \n\t\tlet x = 1;\t\n\t}",
    )?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("main.rs")?;

    // Detected hard tabs on open.
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(crate::workspace::EditorDocument::indentation_label)
            .as_deref(),
        Some("Tabs: 4")
    );

    // Alt+Z toggles word wrap.
    assert!(!view.word_wrap);
    assert!(view.handle_key_input_full("z", None, false, false, false, true));
    assert!(view.word_wrap);
    assert!(
        view.execute_palette_action("view: toggle word wrap")
            .is_ok()
    );
    assert!(!view.word_wrap);

    // Live Sublime [settings] bundle application.
    let mut settings = std::collections::BTreeMap::new();
    settings.insert("tab_size".to_owned(), serde_json::json!(2));
    settings.insert(
        "translate_tabs_to_spaces".to_owned(),
        serde_json::json!(true),
    );
    settings.insert("word_wrap".to_owned(), serde_json::json!("auto"));
    settings.insert(
        "trim_trailing_white_space_on_save".to_owned(),
        serde_json::json!(true),
    );
    settings.insert(
        "ensure_newline_at_eof_on_save".to_owned(),
        serde_json::json!(true),
    );
    let rendered = srx_kit::render_imported_sublime_bundle_toml(&[], &settings, &[], &[]);
    assert_eq!(view.load_sublime_bundle_toml(&rendered)?, 0);
    assert!(view.word_wrap);
    assert_eq!(view.default_tab_size, 2);
    assert!(view.default_use_spaces);
    assert!(view.trim_trailing_whitespace_on_save);
    assert!(view.ensure_newline_at_eof_on_save);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(crate::workspace::EditorDocument::indentation_label)
            .as_deref(),
        Some("Spaces: 2")
    );

    // Convert tabs -> spaces (using tab_size=2), switch to CRLF, and save with hygiene hooks.
    assert_eq!(view.convert_active_indentation(true)?, 3);
    assert_eq!(
        view.toggle_active_line_ending()?,
        srx_editor::LineEnding::Crlf
    );
    let _ = view.save_active_document()?;
    let saved = std::fs::read(dir.join("main.rs"))?;
    assert_eq!(saved, b"  fn main() {\r\n    let x = 1;\r\n  }\r\n");

    // Palette command dispatch for sidebar and hygiene.
    let prev_sidebar = view.sidebar_collapsed;
    assert!(view.dispatch_sublime_command_id("view.toggle_sidebar")?);
    assert_ne!(view.sidebar_collapsed, prev_sidebar);

    // TV kiosk rejects mutating Wave 5L operations.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(matches!(
        kiosk.convert_active_indentation(true),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.toggle_active_line_ending(),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.trim_active_trailing_whitespace(),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.ensure_active_final_newline(),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn workbench_tab_strip_gestures_hot_zone_and_dormant_chat_stream_pipeline() {
    use crate::daemon::{BackendDriver, MockEchoBackendDriver};

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    // Orientation and auto-hide toggles sync UserSurfaceConfig and TabStripState.
    assert_eq!(
        view.tab_strip.orientation,
        srx_kit::TabStripOrientation::Vertical
    );
    view.toggle_tab_strip_orientation();
    assert_eq!(
        view.tab_strip.orientation,
        srx_kit::TabStripOrientation::Horizontal
    );
    assert_eq!(
        view.workbench_surface_cfg.tabs_orientation,
        srx_kit::TabStripOrientation::Horizontal
    );
    assert!(view.workbench_surface_cfg.tabs_auto_hide);
    view.toggle_tab_strip_auto_hide();
    assert!(!view.workbench_surface_cfg.tabs_auto_hide);
    view.toggle_tab_strip_auto_hide();
    assert!(view.workbench_surface_cfg.tabs_auto_hide);

    // 2-finger swipe respects gestures_enabled, capsule lock, and kiosk TV.
    view.workbench_surface_cfg.gestures_enabled = false;
    assert_eq!(
        view.apply_tab_strip_scroll(40.0, 2.0),
        srx_kit::SwipeDecision::Ignore
    );
    view.workbench_surface_cfg.gestures_enabled = true;
    assert_eq!(
        view.apply_tab_strip_scroll(40.0, 2.0),
        srx_kit::SwipeDecision::Reveal
    );
    assert!(view.tab_strip.revealed);

    view.approval_capsule_open = true;
    assert_eq!(
        view.apply_tab_strip_scroll(-40.0, 2.0),
        srx_kit::SwipeDecision::Ignore
    );
    assert!(view.tab_strip.revealed);
    view.approval_capsule_open = false;
    assert_eq!(
        view.apply_tab_strip_scroll(-40.0, 2.0),
        srx_kit::SwipeDecision::Dismiss
    );
    assert!(!view.tab_strip.revealed);

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.toggle_tab_strip_orientation();
    assert_eq!(
        kiosk.tab_strip.orientation,
        srx_kit::TabStripOrientation::Vertical
    );
    assert_eq!(
        kiosk.apply_tab_strip_scroll(40.0, 2.0),
        srx_kit::SwipeDecision::Ignore
    );

    // End-to-end MockEchoBackendDriver -> ChatStreamCoordinator -> IncrementalMarkdownDoc.
    let coord = view.chat_stream.clone();
    let driver = MockEchoBackendDriver::new();
    driver
        .subscribe_events(
            0,
            Box::new(move |ev| {
                let _ = coord.push_event(ev, 100);
            }),
            None,
        )
        .unwrap_or_else(|e| panic!("subscribe: {e}"));
    let _ = driver
        .start_turn(&srx_proto::ChatPromptReq {
            session_id: "s-1".to_owned(),
            prompt: "check Result<Vec<T>, E> && a < b".to_owned(),
            delivery: srx_proto::InboxDeliveryMode::Steer,
            agent_mode: "build".to_owned(),
            model_id: None,
            attachments: Vec::new(),
            btw: false,
        })
        .unwrap_or_else(|e| panic!("start_turn: {e}"));
    let batch = view.drain_chat_stream_into_timeline();
    assert!(!batch.events.is_empty());
    assert!(view.chat_timeline.block_count() > 0);

    // Composer preserves generics verbatim and respects IME Enter guard.
    assert!(
        !view
            .chat_composer_model
            .insert_text("Result<Vec<T>, E>")
            .unwrap_or(true)
    );
    assert_eq!(view.chat_composer_model.text(), "Result<Vec<T>, E>");
    view.chat_composer_model.set_ime_active(true);
    assert!(
        !view
            .chat_composer_model
            .should_submit_on_enter(false, false)
    );

    // ChromeLayoutSolver invariants at 768 px, 1280 px, and 200% Dynamic Type.
    let narrow = srx_kit::ChromeLayoutSolver::solve(srx_kit::ChromeLayoutInput {
        viewport_width_px: 768.0,
        rail_width_px: 248.0,
        fixed_right_chrome_px: 380.0,
        dynamic_type_scale: 1.0,
        is_macos: true,
        is_fullscreen: false,
        main_stage_is_split: false,
        tab_count: 5,
        orientation: srx_kit::TabStripOrientation::Horizontal,
        visibility: srx_kit::TabStripVisibility::Pinned,
    });
    assert!(narrow.collapsed_to_pill);
    assert_eq!(narrow.drag_corridor_px, srx_kit::MIN_DRAG_CORRIDOR_PX);

    let scaled = srx_kit::ChromeLayoutSolver::solve(srx_kit::ChromeLayoutInput {
        viewport_width_px: 1280.0,
        rail_width_px: 248.0,
        fixed_right_chrome_px: 308.0,
        dynamic_type_scale: 2.0,
        is_macos: true,
        is_fullscreen: true,
        main_stage_is_split: false,
        tab_count: 4,
        orientation: srx_kit::TabStripOrientation::Horizontal,
        visibility: srx_kit::TabStripVisibility::AutoHide,
    });
    assert_eq!(scaled.top_bar_height_px, 80.0);
    assert!(!scaled.top_hot_zone_enabled);
}

#[test]
fn zed_phase26_multifile_workspace_edits_and_workspace_symbols() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p26-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(dir.join(".githooks"));
    let _ = std::fs::write(dir.join("main.rs"), "fn alpha_entry() {}\n");
    let _ = std::fs::write(dir.join("lib.rs"), "pub fn beta_helper() {}\n");
    let _ = std::fs::write(dir.join(".githooks/pre-commit"), "#!/bin/sh\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    // 1. Multi-file workspace edit modifies active file and loads unopened file into open_docs.
    let main_uri = format!("file://{}/main.rs", dir.display());
    let lib_uri = format!("file://{}/lib.rs", dir.display());
    let (edits, files_touched) = view
        .apply_lsp_workspace_edits(vec![
            srx_proto::LspFileEditsDto {
                uri: main_uri.clone(),
                edits: vec![srx_proto::LspTextEditDto {
                    range: srx_proto::LspRangeDto {
                        start: srx_proto::LspPosDto {
                            line: 0,
                            character: 3,
                        },
                        end: srx_proto::LspPosDto {
                            line: 0,
                            character: 14,
                        },
                    },
                    new_text: "alpha_renamed".to_owned(),
                }],
            },
            srx_proto::LspFileEditsDto {
                uri: lib_uri.clone(),
                edits: vec![srx_proto::LspTextEditDto {
                    range: srx_proto::LspRangeDto {
                        start: srx_proto::LspPosDto {
                            line: 0,
                            character: 7,
                        },
                        end: srx_proto::LspPosDto {
                            line: 0,
                            character: 18,
                        },
                    },
                    new_text: "beta_renamed".to_owned(),
                }],
            },
        ])
        .unwrap_or_else(|e| panic!("multi-file edit failed: {e}"));
    assert_eq!(edits, 2);
    assert_eq!(files_touched, 2);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("fn alpha_renamed() {}\n")
    );
    let lib_doc = view
        .workspace
        .open_docs
        .get("lib.rs")
        .unwrap_or_else(|| panic!("expected lib.rs to be loaded into open_docs"));
    assert!(lib_doc.dirty);
    assert_eq!(
        lib_doc.buffer.line_utf8(0).as_deref(),
        Some("pub fn beta_renamed() {}\n")
    );

    // 2. Fail-closed validation rejects protected path and outside-root URI with zero mutations.
    let hook_uri = format!("file://{}/.githooks/pre-commit", dir.display());
    for bad_uri in [hook_uri, "file:///etc/passwd".to_owned()] {
        let res = view.apply_lsp_workspace_edits(vec![
            srx_proto::LspFileEditsDto {
                uri: main_uri.clone(),
                edits: vec![srx_proto::LspTextEditDto {
                    range: srx_proto::LspRangeDto {
                        start: srx_proto::LspPosDto {
                            line: 0,
                            character: 0,
                        },
                        end: srx_proto::LspPosDto {
                            line: 0,
                            character: 2,
                        },
                    },
                    new_text: "XX".to_owned(),
                }],
            },
            srx_proto::LspFileEditsDto {
                uri: bad_uri,
                edits: vec![],
            },
        ]);
        assert!(res.is_err());
        assert_eq!(
            view.workspace
                .active_doc
                .as_ref()
                .and_then(|d| d.buffer.line_utf8(0))
                .as_deref(),
            Some("fn alpha_renamed() {}\n")
        );
    }

    // 3. TV kiosk mode blocks workspace edits.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(matches!(
        kiosk.apply_lsp_workspace_edits(vec![]),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    // 4. Workspace symbols scans active + unopened workspace files and honors Cmd+Alt+O filter query.
    let _ = std::fs::write(dir.join("extra.rs"), "pub struct GammaWidget;\n");
    assert!(!view.outline_visible);
    view.editor_line_buf.clear();
    assert!(
        view.execute_palette_action("lsp: workspace symbols")
            .is_ok()
    );
    assert!(view.outline_visible);
    let all_names: Vec<&str> = view
        .shell
        .ide()
        .lsp_overlay
        .workspace_symbols
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert!(all_names.contains(&"alpha_renamed"));
    assert!(all_names.contains(&"beta_renamed"));
    assert!(all_names.contains(&"GammaWidget"));

    view.outline_visible = false;
    view.editor_line_buf = "gamma".to_owned();
    assert!(view.handle_key_input_full("o", Some("o"), false, true, false, true));
    assert!(view.outline_visible);
    let filtered: Vec<&str> = view
        .shell
        .ide()
        .lsp_overlay
        .workspace_symbols
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(filtered, vec!["GammaWidget"]);
    assert_eq!(
        view.shell
            .ide()
            .lsp_overlay
            .doc_symbols
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["GammaWidget"]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tab_switches_keep_unsaved_edits_in_the_desktop_view() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-unsaved-tabs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("a.rs"), "fn a() {}\n")?;
    std::fs::write(dir.join("b.rs"), "fn b() {}\n")?;
    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    let draft = |view: &SharbhDesktopView| {
        view.workspace.active_doc.as_ref().is_some_and(|d| {
            d.rel_path == "a.rs"
                && d.dirty
                && d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .is_ok_and(|text| text == "// draft\nfn a() {}\n")
        })
    };
    view.open_workspace_file("a.rs")?;
    view.open_workspace_file("b.rs")?;
    view.open_workspace_file("a.rs")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.insert_text_at_cursor("// draft\n", false)?;
    }
    assert!(draft(&view));

    // Tab shortcuts, next and previous tab, and a click on the active tab all keep the edits.
    view.select_tab_by_index(1)?;
    assert!(view.workspace.has_unsaved_edits("a.rs"));
    assert!(!view.workspace.has_unsaved_edits("b.rs"));
    view.select_tab_by_index(0)?;
    assert!(draft(&view));
    for action in ["editor: next tab", "editor: prev tab"] {
        view.execute_palette_action(action)?;
        assert!(!draft(&view));
        view.execute_palette_action(action)?;
        assert!(draft(&view), "edits lost after {action}");
    }
    view.open_workspace_file("a.rs")?;
    assert!(draft(&view));

    // When a tab closes, the view opens its neighbor. The neighbor keeps its edits.
    view.select_tab_by_index(1)?;
    view.close_editor_tab("b.rs");
    assert!(draft(&view));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave5m_tab_history_folds_and_project_macro_imports()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5m-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("a.rs"),
        "fn outer() {\n    if true {\n        let x = 1;\n    }\n}\n",
    )?;
    std::fs::write(dir.join("b.rs"), "fn b() {}\n")?;
    std::fs::write(dir.join("c.rs"), "fn c() {}\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("a.rs")?;
    view.open_workspace_file("b.rs")?;
    view.open_workspace_file("c.rs")?;
    assert_eq!(view.open_tabs, vec!["a.rs", "b.rs", "c.rs"]);

    // Move tab left, close tab, reopen with Primary+Shift+T, close others.
    assert!(view.move_active_tab(-1));
    assert_eq!(view.open_tabs, vec!["a.rs", "c.rs", "b.rs"]);
    view.close_editor_tab("c.rs");
    assert_eq!(view.open_tabs, vec!["a.rs", "b.rs"]);
    assert!(view.handle_key_input_full("t", None, false, true, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("c.rs")
    );
    assert_eq!(view.close_other_tabs(), 2);
    assert_eq!(view.open_tabs, vec!["c.rs"]);

    // Fold level 2, fold/unfold current block via Cmd+Alt+[ / Cmd+Alt+].
    view.open_workspace_file("a.rs")?;
    assert_eq!(view.fold_level(2)?, 1);
    view.select_editor_line(2)?;
    assert_eq!(view.unfold_current()?, Some(true));
    assert!(view.handle_key_input_full("[", None, false, true, false, true));
    assert_eq!(view.fold_current()?, Some(false));
    assert!(view.handle_key_input_full("]", None, false, true, false, true));
    assert_eq!(view.unfold_current()?, Some(false));

    // Passive .sublime-project import ignores build_systems and applies settings live.
    let proj = r#"{
        "folders": [{ "path": "src" }, { "path": "../escape" }],
        "build_systems": [{ "cmd": ["sh", "-c", "evil"] }],
        "settings": { "tab_size": 2, "translate_tabs_to_spaces": true, "word_wrap": "auto" }
    }"#;
    let (folders, proj_report) = view.import_sublime_project_text(proj, false)?;
    assert_eq!(folders, vec!["src"]);
    assert!(
        proj_report
            .skipped_commands
            .iter()
            .any(|s| s == "build_systems")
    );
    assert_eq!(proj_report.rejected_paths, vec!["../escape"]);
    assert!(view.word_wrap);
    assert_eq!(view.default_tab_size, 2);

    // Passive .sublime-macro import loads allowlisted steps and skips unknown ones.
    let mac = r#"[
        { "command": "insert", "args": { "characters": "hi" } },
        { "command": "run_shell_command" }
    ]"#;
    let mac_report = view.import_sublime_macro_text(mac, "wave5m")?;
    assert_eq!(mac_report.skipped_commands, vec!["run_shell_command"]);
    assert!(view.play_last_macro()? >= 1);

    // TV kiosk refuses project and macro imports.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(matches!(
        kiosk.import_sublime_project_text(proj, false),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.import_sublime_macro_text(mac, "wave5m"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn workbench_live_timeline_toggle_palette_shortcuts_and_backend_state() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(view.shell.layout.mode, WorkspaceMode::ThreadFirst);
    assert_eq!(
        view.tab_strip.orientation,
        srx_kit::TabStripOrientation::Vertical
    );

    // Palette actions toggle orientation and auto-hide cleanly.
    assert!(
        view.execute_palette_action("view: toggle tab strip orientation")
            .is_ok()
    );
    assert_eq!(
        view.tab_strip.orientation,
        srx_kit::TabStripOrientation::Horizontal
    );
    // The pure-canvas default auto-hides the tab strip, so one toggle pins it.
    assert_eq!(
        view.tab_strip.visibility,
        srx_kit::TabStripVisibility::AutoHide
    );
    assert!(
        view.execute_palette_action("view: toggle tab strip auto-hide")
            .is_ok()
    );
    assert_eq!(
        view.tab_strip.visibility,
        srx_kit::TabStripVisibility::Pinned
    );

    // Sidebar toggle syncs tab_strip reveal state in ThreadFirst mode.
    let before_revealed = view.tab_strip.revealed;
    assert!(view.execute_palette_action("view: toggle sidebar").is_ok());
    assert_ne!(view.tab_strip.revealed, before_revealed);

    // Timeline blocks and collapsible rows toggle deterministically.
    let think_id = view.chat_timeline.push_thinking("Thinking", "step 1");
    let tool_id = view.chat_timeline.push_tool_output("Tool c1", "ok");
    view.chat_timeline
        .push_delta("# Title\n\n```rs\nlet x = 1;\n```\n");
    view.chat_timeline.seal_turn();
    assert!(view.chat_timeline.block_count() >= 4);
    assert!(view.chat_timeline.toggle_row(think_id));
    assert!(view.chat_timeline.toggle_row(tool_id));

    // Composer paste chip removal, streaming toggle, and backend selection work.
    let huge = "line of output\n".repeat(400);
    let collapsed = view
        .chat_composer_model
        .insert_text(&huge)
        .unwrap_or_else(|e| panic!("insert_text: {e}"));
    assert!(collapsed);
    assert_eq!(view.chat_composer_model.chips().len(), 1);
    let chip_id = view.chat_composer_model.chips()[0].id;
    assert!(view.chat_composer_model.remove_chip(chip_id));
    assert!(view.chat_composer_model.chips().is_empty());

    assert!(!view.chat_composer_model.is_streaming());
    view.chat_composer_model.set_streaming(true);
    assert!(view.chat_composer_model.is_streaming());
    view.chat_composer_model.set_streaming(false);

    view.chat_backends.push(srx_proto::ChatBackendEntry {
        profile_id: "local".to_owned(),
        label: "Local".to_owned(),
        provider_id: "ollama".to_owned(),
        trust_tier: srx_proto::BackendTrustTier::NativeLocal,
        available: true,
        models: vec!["qwen".to_owned()],
        keyring_ref: None,
        detail: None,
    });
    view.selected_backend_id = Some("local".to_owned());
    assert_eq!(view.selected_backend_id.as_deref(), Some("local"));
}

#[test]
fn zed_phase27_project_search_multibuffer_replace_and_kiosk_guard() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p27a-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(dir.join(".githooks"));
    let _ = std::fs::write(dir.join("main.rs"), "fn needle_one() { needle_one(); }\n");
    let _ = std::fs::write(dir.join("util.rs"), "pub fn call() { needle_one(); }\n");
    let _ = std::fs::write(dir.join(".githooks/pre-commit"), "echo needle_one\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.sidebar_collapsed = true;
    assert!(view.open_workspace_file("main.rs").is_ok());
    assert!(view.execute_palette_action("search: project").is_ok());
    assert!(!view.sidebar_collapsed);
    assert_eq!(view.active_input, InputTarget::WorkspaceSearch);

    view.workspace.workspace_search_query = "needle_one".to_owned();
    assert_eq!(view.run_workspace_search(), Ok(3));
    assert!(
        view.workspace
            .workspace_search_matches
            .iter()
            .all(|m| m.rel_path != ".githooks/pre-commit")
    );

    view.editor_replace_buf = "target_two".to_owned();
    assert!(
        view.execute_palette_action("search: replace all in project")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("fn target_two() { target_two(); }\n")
    );
    assert!(view.workspace.active_doc.as_ref().is_some_and(|d| d.dirty));
    let util_doc = view
        .workspace
        .open_docs
        .get("util.rs")
        .unwrap_or_else(|| panic!("expected util.rs loaded into open_docs"));
    assert!(util_doc.dirty);
    assert_eq!(
        util_doc.buffer.line_utf8(0).as_deref(),
        Some("pub fn call() { target_two(); }\n")
    );
    assert_eq!(
        std::fs::read_to_string(dir.join(".githooks/pre-commit")).unwrap_or_default(),
        "echo needle_one\n"
    );

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.workspace.workspace_search_query = "needle_one".to_owned();
    kiosk.editor_replace_buf = "target_two".to_owned();
    assert!(matches!(
        kiosk.execute_palette_action("search: replace all in project"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn project_replace_preserve_case_toggle_governs_project_replace_ff159() {
    // FF-159: the visible preserve-case toggle must govern the project Replace All, not only the
    // in-file Replace All. With the toggle OFF the project replace writes the replacement verbatim.
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-ff159-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("main.rs"), "fn NEEDLE() { NEEDLE(); }\n");

    // Toggle OFF: the upper-case match must become the verbatim lower-case replacement.
    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());
    view.workspace.workspace_search_query = "needle".to_owned();
    view.workspace.workspace_search_case_sensitive = false;
    assert_eq!(view.run_workspace_search(), Ok(2));
    view.editor_replace_buf = "widget".to_owned();
    view.editor_replace_preserve_case = false;
    assert!(
        view.execute_palette_action("search: replace all in project")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("fn widget() { widget(); }\n")
    );

    // Toggle ON (default): the upper-case match keeps its upper-case style.
    let mut view2 = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view2.open_workspace_file("main.rs").is_ok());
    view2.workspace.workspace_search_query = "needle".to_owned();
    view2.workspace.workspace_search_case_sensitive = false;
    assert_eq!(view2.run_workspace_search(), Ok(2));
    view2.editor_replace_buf = "widget".to_owned();
    view2.editor_replace_preserve_case = true;
    assert!(
        view2
            .execute_palette_action("search: replace all in project")
            .is_ok()
    );
    assert_eq!(
        view2
            .workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("fn WIDGET() { WIDGET(); }\n")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase27_lsp_rename_preview_apply_and_wasi_extensions() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p27b-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(dir.join(".githooks"));
    let _ = std::fs::write(dir.join("main.rs"), "fn old_sym() { old_sym(); }\n");
    let _ = std::fs::write(dir.join("other.rs"), "pub fn call() { old_sym(); }\n");
    let _ = std::fs::write(dir.join(".githooks/pre-commit"), "echo old_sym\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    // 1. Offline lsp: rename populates preview; lsp: apply rename applies whole-word edits and clears.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
        doc.cursor_col = 4;
    }
    view.editor_line_buf = "new_sym".to_owned();
    assert!(view.execute_palette_action("lsp: rename").is_ok());
    assert!(!view.shell.ide().lsp_overlay.rename_preview.is_empty());
    assert!(view.execute_palette_action("lsp: apply rename").is_ok());
    assert!(view.shell.ide().lsp_overlay.rename_preview.is_empty());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("fn new_sym() { new_sym(); }\n")
    );
    assert!(view.workspace.active_doc.as_ref().is_some_and(|d| d.dirty));

    // 2. Multi-file rename preview applies across active + unopened file into open_docs.
    view.shell.ide_mut().lsp_overlay.rename_preview = vec![
        crate::ide::LspRenamePreviewEntry {
            path: "main.rs".to_owned(),
            line: 0,
            old_text: "new_sym".to_owned(),
            new_text: "final_sym".to_owned(),
        },
        crate::ide::LspRenamePreviewEntry {
            path: "other.rs".to_owned(),
            line: 0,
            old_text: "old_sym".to_owned(),
            new_text: "final_sym".to_owned(),
        },
    ];
    assert!(view.apply_lsp_rename_preview().is_ok());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("fn final_sym() { final_sym(); }\n")
    );
    let other_doc = view
        .workspace
        .open_docs
        .get("other.rs")
        .unwrap_or_else(|| panic!("expected other.rs loaded into open_docs"));
    assert!(other_doc.dirty);
    assert_eq!(
        other_doc.buffer.line_utf8(0).as_deref(),
        Some("pub fn call() { final_sym(); }\n")
    );

    // 3. Protected path in rename preview fails closed with zero mutations.
    view.shell.ide_mut().lsp_overlay.rename_preview = vec![
        crate::ide::LspRenamePreviewEntry {
            path: "main.rs".to_owned(),
            line: 0,
            old_text: "final_sym".to_owned(),
            new_text: "bad_sym".to_owned(),
        },
        crate::ide::LspRenamePreviewEntry {
            path: ".githooks/pre-commit".to_owned(),
            line: 0,
            old_text: "old_sym".to_owned(),
            new_text: "bad_sym".to_owned(),
        },
    ];
    assert!(view.apply_lsp_rename_preview().is_err());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("fn final_sym() { final_sym(); }\n")
    );

    // 4. WASI 0.3 extension actions work end-to-end and reject invisible chars + TV kiosk mode.
    view.editor_line_buf = "rust-analyzer@0.3.1".to_owned();
    assert!(view.execute_palette_action("extensions: install").is_ok());
    assert_eq!(view.zed_extensions.extensions().len(), 1);
    assert_eq!(view.zed_extensions.extensions()[0].id, "rust-analyzer");
    assert_eq!(view.zed_extensions.extensions()[0].version, "0.3.1");
    assert!(view.zed_extensions.extensions()[0].enabled);

    // Targeted toggle reads the extension id from the line buffer, not the install spec.
    view.editor_line_buf = "rust-analyzer".to_owned();
    assert!(view.execute_palette_action("extensions: toggle").is_ok());
    assert!(!view.zed_extensions.extensions()[0].enabled);

    view.editor_line_buf = "bad\u{202E}ext@0.3.0".to_owned();
    assert!(view.execute_palette_action("extensions: install").is_err());

    view.editor_line_buf = "rust-analyzer".to_owned();
    assert!(view.execute_palette_action("extensions: uninstall").is_ok());
    assert!(view.zed_extensions.extensions().is_empty());

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(matches!(
        kiosk.execute_palette_action("extensions: install"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.execute_palette_action("lsp: apply rename"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn workbench_wave3_surface_config_persistence_streaming_cancel_and_live_drain() {
    let dir = std::env::temp_dir().join(format!("srx-wb-w3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let cfg_path = dir.join("config.toml");

    // 1. UserSurfaceConfig persistence round-trips orientation and auto-hide across view instances.
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.attach_user_surface_config_path(cfg_path.clone());
    assert_eq!(
        view.tab_strip.orientation,
        srx_kit::TabStripOrientation::Vertical
    );
    assert!(view.workbench_surface_cfg.tabs_auto_hide);
    view.toggle_tab_strip_orientation();
    view.toggle_tab_strip_auto_hide();

    let mut restored = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    restored.attach_user_surface_config_path(cfg_path.clone());
    assert_eq!(
        restored.tab_strip.orientation,
        srx_kit::TabStripOrientation::Horizontal
    );
    assert_eq!(
        restored.tab_strip.visibility,
        srx_kit::TabStripVisibility::Pinned
    );

    // 2. drain_daemon_worker_responses drains chat_events_rx even with no DaemonWorker attached.
    let (tx, rx) = std::sync::mpsc::channel::<srx_proto::ChatStreamEvent>();
    view.chat_events_rx = Some(rx);
    tx.send(srx_proto::ChatStreamEvent {
        seq: 1,
        session_id: "s1".to_owned(),
        turn_id: "t1".to_owned(),
        trust_tier: srx_proto::BackendTrustTier::NativeLocal,
        kind: srx_proto::ChatStreamEventKind::TextDelta {
            text: "# Hi\n".to_owned(),
        },
    })
    .unwrap_or_else(|e| panic!("send delta: {e}"));
    assert!(view.drain_daemon_worker_responses() >= 1);
    assert!(view.chat_composer_model.is_streaming());
    assert!(view.chat_timeline.block_count() >= 1);

    tx.send(srx_proto::ChatStreamEvent {
        seq: 2,
        session_id: "s1".to_owned(),
        turn_id: "t1".to_owned(),
        trust_tier: srx_proto::BackendTrustTier::NativeLocal,
        kind: srx_proto::ChatStreamEventKind::TurnCompleted {
            tokens_in: 1,
            tokens_out: 2,
            ttft_ms: 3,
        },
    })
    .unwrap_or_else(|e| panic!("send done: {e}"));
    assert!(view.drain_daemon_worker_responses() >= 1);
    assert!(!view.chat_composer_model.is_streaming());

    // 3. cancel_active_chat_turn_live stops streaming and seals the active Markdown block.
    view.chat_composer_model.set_streaming(true);
    view.chat_timeline.push_delta("partial output");
    view.cancel_active_chat_turn_live();
    assert!(!view.chat_composer_model.is_streaming());
    assert!(view.chat_timeline.block_count() >= 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_sublime_wave5n_nav_history_subword_switch_header_and_replace_in_files()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5n-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::create_dir_all(dir.join("include"))?;
    std::fs::write(dir.join("src/engine.cpp"), "HTTPServer_fooBar old_tok\n")?;
    std::fs::write(dir.join("include/engine.hpp"), "int old_tok();\n")?;
    std::fs::write(dir.join("src/app.rs"), "fn main() {}\n")?;
    std::fs::write(dir.join("src/app_test.rs"), "fn t() {}\n")?;
    std::fs::write(dir.join(".env"), "KEY=old_tok\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/engine.cpp")?;
    view.open_workspace_file("src/app.rs")?;

    // Jump Back (Ctrl+-) and Jump Forward (Ctrl+Shift+-).
    assert!(view.handle_key_input_full("-", None, true, false, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/engine.cpp")
    );
    assert!(view.handle_key_input_full("-", None, true, false, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/app.rs")
    );

    // Switch Header / Source (Alt+O) on Rust test pair and C++ header/source pair.
    assert!(view.handle_key_input_full("o", None, false, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/app_test.rs")
    );
    view.open_workspace_file("src/engine.cpp")?;
    assert!(view.handle_key_input_full("o", None, false, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("include/engine.hpp")
    );

    // Subword navigation (Ctrl+Alt+Right / Shift / Left) inside EditorCanvas.
    view.open_workspace_file("src/engine.cpp")?;
    view.active_input = InputTarget::EditorCanvas;
    assert!(view.handle_key_input_full("right", None, true, false, false, true));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_col),
        Some(4)
    );
    assert!(view.handle_key_input_full("right", None, true, false, true, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].head.0),
        Some(10)
    );
    assert!(view.handle_key_input_full("left", None, true, false, false, true));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_col),
        Some(4)
    );

    // Workspace replace-in-files updates non-sensitive files atomically and skips `.env`.
    let (files_mod, count) = view.replace_in_workspace_files("old_tok", "new_tok")?;
    assert_eq!(files_mod, 2);
    assert_eq!(count, 2);
    assert!(std::fs::read_to_string(dir.join("src/engine.cpp"))?.contains("new_tok"));
    assert!(std::fs::read_to_string(dir.join("include/engine.hpp"))?.contains("new_tok"));
    assert_eq!(std::fs::read_to_string(dir.join(".env"))?, "KEY=old_tok\n");

    // Secret replacement blocked.
    let secret = format!("ghp_{}{}", "1234567890abcdef", "1234567890abcdef1234");
    assert!(matches!(
        view.replace_in_workspace_files("new_tok", &secret),
        Err(SurfaceError::SecretBlocked)
    ));

    // TV kiosk refuses replace-in-files.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(matches!(
        kiosk.replace_in_workspace_files("new_tok", "x"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase28_inline_assistant_start_regenerate_accept_and_kiosk_guard() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p28a-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("main.rs"), "fn demo() {}   \n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());
    let ops_before = view.zed_delta.ops().len();

    // Start scrubs secrets in prompt and creates gen 1 draft on active line.
    view.editor_line_buf = "Add comment sk-test-secret-123".to_owned();
    assert!(
        view.execute_palette_action("editor: inline assistant start")
            .is_ok()
    );
    let d1 = view
        .zed_inline
        .draft()
        .unwrap_or_else(|| panic!("expected active draft"));
    assert_eq!(d1.generation, 1);
    assert!(!d1.prompt.contains("sk-test-secret-123"));
    assert!(d1.prompt.contains("[REDACTED:SRX]"));
    let p1 = d1.proposed_text.clone();
    assert!(p1.starts_with("/// "));

    // Regenerate advances generation and updates proposed_text.
    assert!(
        view.execute_palette_action("editor: inline assistant regenerate")
            .is_ok()
    );
    let d2 = view
        .zed_inline
        .draft()
        .unwrap_or_else(|| panic!("expected regenerated draft"));
    assert_eq!(d2.generation, 2);
    assert_ne!(d2.proposed_text, p1);
    assert!(d2.proposed_text.contains("(v2)"));
    let expected = d2.proposed_text.clone();

    // Accept applies transform, marks dirty, records zed_delta op, and clears draft.
    assert!(
        view.execute_palette_action("editor: inline assistant accept")
            .is_ok()
    );
    assert!(view.zed_inline.draft().is_none());
    assert!(view.workspace.active_doc.as_ref().is_some_and(|d| d.dirty));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some(expected.as_str())
    );
    assert!(view.zed_delta.ops().len() > ops_before);

    // TV kiosk refuses start, regenerate, and accept.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("main.rs").is_ok());
    assert!(matches!(
        kiosk.execute_palette_action("editor: inline assistant start"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.execute_palette_action("editor: inline assistant regenerate"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.execute_palette_action("editor: inline assistant accept"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase28_repl_remote_and_delta_workbench_controls() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p28b-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("main.rs"), "fn main() {}\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    // 1. REPL lifecycle: trust -> run cell -> interrupt -> restart.
    assert!(view.execute_palette_action("repl: grant trust").is_ok());
    assert!(view.execute_palette_action("repl: run cell").is_ok());
    assert_eq!(view.zed_repl.cells().len(), 1);
    assert!(view.execute_palette_action("repl: interrupt").is_ok());
    assert!(view.zed_repl.interrupted);
    assert!(view.execute_palette_action("repl: restart").is_ok());
    assert!(!view.zed_repl.interrupted);
    assert!(view.zed_repl.cells().is_empty());
    assert!(view.zed_repl.session_id.is_none());

    // 2. Remote lifecycle: connect -> forward port (3000 ok, 0 rejected) -> disconnect.
    assert!(view.execute_palette_action("remote: connect").is_ok());
    assert_eq!(view.zed_remote.sessions().len(), 1);
    assert!(view.zed_remote.sessions()[0].connected);
    view.editor_line_buf = "3000".to_owned();
    assert!(view.execute_palette_action("remote: forward port").is_ok());
    assert_eq!(view.zed_remote.sessions()[0].forwarded_ports, vec![3000]);
    view.editor_line_buf = "0".to_owned();
    assert!(view.execute_palette_action("remote: forward port").is_err());
    assert!(view.execute_palette_action("remote: disconnect").is_ok());
    assert!(!view.zed_remote.sessions()[0].connected);

    // 3. Delta provenance: fork -> switch -> share link.
    let wt_before = view.zed_delta.worktrees().len();
    assert!(view.execute_palette_action("delta: fork worktree").is_ok());
    assert!(view.zed_delta.worktrees().len() > wt_before);
    assert!(
        view.execute_palette_action("delta: switch worktree")
            .is_ok()
    );
    assert!(
        view.execute_palette_action("delta: share thread link")
            .is_ok()
    );

    // 4. TV kiosk blocks all mutating REPL, Remote, and Delta controls.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    for act in [
        "repl: interrupt",
        "repl: restart",
        "remote: connect",
        "remote: disconnect",
        "remote: forward port",
        "delta: fork worktree",
    ] {
        assert!(
            matches!(
                kiosk.execute_palette_action(act),
                Err(SurfaceError::TvKioskReadOnly)
            ),
            "expected TV kiosk refusal for {act}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn workbench_wave4_multiline_shift_enter_smart_paste_and_model_selection() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(view.focus_input(InputTarget::ChatComposer).is_ok());

    // 1. Shift+Enter inserts a newline without submitting.
    view.oc.chat_composer.input = "line1".to_owned();
    assert!(view.handle_key_input_full("enter", None, false, false, true, false));
    view.oc.chat_composer.input.push_str("line2");
    assert_eq!(view.oc.chat_composer.input, "line1\nline2");

    // 2. Smart plain-text paste preserves angle brackets and strips ANSI escapes.
    view.oc.chat_composer.input.clear();
    view.chat_composer_model.clear();
    let inline = view
        .paste_into_chat_composer("Vec<T> && a < b && \x1b[31mred\x1b[0m")
        .unwrap_or_else(|e| panic!("inline paste: {e}"));
    assert!(!inline);
    assert_eq!(view.oc.chat_composer.input, "Vec<T> && a < b && red");

    // 3. Large paste collapses into a chip without mutating inline text.
    let huge = "log line\n".repeat(600);
    let collapsed = view
        .paste_into_chat_composer(&huge)
        .unwrap_or_else(|e| panic!("huge paste: {e}"));
    assert!(collapsed);
    assert_eq!(view.chat_composer_model.chips().len(), 1);
    assert_eq!(view.oc.chat_composer.input, "Vec<T> && a < b && red");

    // TV kiosk refuses composer paste fail-closed.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert!(matches!(
        kiosk.paste_into_chat_composer("hello"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    // 4. selected_chat_model_id resolves models[0] and falls back to profile_id.
    view.chat_backends.push(srx_proto::ChatBackendEntry {
        profile_id: "local-ollama".to_owned(),
        label: "Ollama".to_owned(),
        provider_id: "ollama".to_owned(),
        trust_tier: srx_proto::BackendTrustTier::NativeLocal,
        available: true,
        models: vec!["qwen2.5-coder".to_owned()],
        keyring_ref: None,
        detail: None,
    });
    view.chat_backends.push(srx_proto::ChatBackendEntry {
        profile_id: "cloud-default".to_owned(),
        label: "Cloud".to_owned(),
        provider_id: "openai".to_owned(),
        trust_tier: srx_proto::BackendTrustTier::NativeCloudProxy,
        available: true,
        models: Vec::new(),
        keyring_ref: None,
        detail: None,
    });
    view.selected_backend_id = Some("local-ollama".to_owned());
    assert_eq!(
        view.selected_chat_model_id().as_deref(),
        Some("qwen2.5-coder")
    );
    view.selected_backend_id = Some("cloud-default".to_owned());
    assert_eq!(
        view.selected_chat_model_id().as_deref(),
        Some("cloud-default")
    );

    // 5. Submitting with an attached chip clears chips.
    view.submit_chat_composer_live();
    assert!(view.chat_composer_model.chips().is_empty());
}

#[test]
fn gpui_sublime_wave5o_block_comment_expansion_file_lifecycle_and_viewport()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5o-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    let mut lines =
        String::from("fn a() {\n    let s = \"hello \\\"world\\\"\";\n    let y = 2;\n}\n");
    for i in 0..40 {
        lines.push_str(&format!("// line {i}\n"));
    }
    std::fs::write(dir.join("src/a.rs"), &lines)?;
    std::fs::write(dir.join("src/b.rs"), "pub fn b() {}\n")?;
    std::fs::write(dir.join("src/secret.rs"), "pub fn s() {}\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/a.rs")?;
    view.active_input = InputTarget::EditorCanvas;

    // 1. Block comment toggle via Primary+Alt+/ wraps and unwraps.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(8),
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("/", None, true, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("/* fn a() { */\n")
    );
    assert!(view.handle_key_input_full("/", None, true, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("fn a() {\n")
    );

    // 2. Escape-aware quote expansion (Primary+Alt+') selects inside then including quotes.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(24),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("'", None, true, false, false, true));
    let doc_ref = view
        .workspace
        .active_doc
        .as_ref()
        .ok_or("missing active doc")?;
    let (qs, qe) = doc_ref.cursors.selections[0].ordered();
    assert_eq!(
        doc_ref
            .buffer
            .slice_utf8(doc_ref.buffer.char_to_byte(qs)?..doc_ref.buffer.char_to_byte(qe)?)?,
        "hello \\\"world\\\""
    );
    assert!(view.handle_key_input_full("'", None, true, false, false, true));
    let doc_ref = view
        .workspace
        .active_doc
        .as_ref()
        .ok_or("missing active doc")?;
    let (qs2, qe2) = doc_ref.cursors.selections[0].ordered();
    assert_eq!(
        doc_ref
            .buffer
            .slice_utf8(doc_ref.buffer.char_to_byte(qs2)?..doc_ref.buffer.char_to_byte(qe2)?)?,
        "\"hello \\\"world\\\"\""
    );

    // 3. Indentation expansion (Primary+Alt+J).
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(15),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("j", None, true, false, false, true));
    let doc_ref = view
        .workspace
        .active_doc
        .as_ref()
        .ok_or("missing active doc")?;
    let (is, ie) = doc_ref.cursors.selections[0].ordered();
    assert_eq!(
        doc_ref
            .buffer
            .slice_utf8(doc_ref.buffer.char_to_byte(is)?..doc_ref.buffer.char_to_byte(ie)?)?,
        "    let s = \"hello \\\"world\\\"\";\n    let y = 2;\n"
    );

    // 4. File: Copy Relative Path and Copy File Path.
    assert!(
        view.execute_palette_action("file: copy relative path")
            .is_ok()
    );
    assert_eq!(
        view.editor_clipboard_history
            .last()
            .map(|p| p.text.as_str()),
        Some("src/a.rs")
    );
    assert!(view.execute_palette_action("file: copy path").is_ok());
    assert!(
        view.editor_clipboard_history
            .last()
            .is_some_and(|p| p.text.ends_with("src/a.rs") && p.text.len() > "src/a.rs".len())
    );

    // 5. Scroll line down/up (Ctrl+Alt+Down/Up) and center cursor (Primary+K C).
    assert!(view.handle_key_input_full("down", None, true, false, false, true));
    assert_eq!(view.workspace.editor_scroll_line, 1);
    assert!(view.handle_key_input_full("up", None, true, false, false, true));
    assert_eq!(view.workspace.editor_scroll_line, 0);
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 30;
    }
    assert!(view.handle_key_input_full("k", None, true, false, false, false));
    assert!(view.handle_key_input_full("c", None, false, false, false, false));
    assert_eq!(view.workspace.editor_scroll_line, 18);

    // 6. Save All saves clean dirty docs, skips secret-bearing docs, and Revert restores original.
    view.open_workspace_file("src/b.rs")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.buffer = srx_editor::RopeBuffer::from_str("pub fn b_updated() {}\n");
        doc.dirty = true;
    }
    view.workspace.sync_active_doc_into_map();
    view.open_workspace_file("src/secret.rs")?;
    let secret = format!("ghp_{}{}", "1234567890abcdef", "1234567890abcdef1234");
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.buffer = srx_editor::RopeBuffer::from_str(&format!("const T: &str = \"{secret}\";\n"));
        doc.dirty = true;
    }
    view.workspace.sync_active_doc_into_map();
    assert!(view.handle_key_input_full("s", None, true, false, false, true));
    assert_eq!(
        std::fs::read_to_string(dir.join("src/b.rs"))?,
        "pub fn b_updated() {}\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("src/secret.rs"))?,
        "pub fn s() {}\n"
    );
    assert!(view.workspace.active_doc.as_ref().is_some_and(|d| d.dirty));

    assert!(view.execute_palette_action("file: revert").is_ok());
    assert!(view.workspace.active_doc.as_ref().is_some_and(|d| !d.dirty));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("pub fn s() {}\n")
    );

    // 7. Close All Tabs (Primary+K W) and reopen via Primary+Shift+T.
    assert!(view.open_tabs.len() >= 2);
    assert!(view.handle_key_input_full("k", None, true, false, false, false));
    assert!(view.handle_key_input_full("w", None, false, false, false, false));
    assert!(view.open_tabs.is_empty());
    assert!(view.workspace.active_doc.is_none());
    assert!(view.handle_key_input_full("t", None, true, false, true, false));
    assert_eq!(view.open_tabs.len(), 1);

    // 8. TV kiosk blocks save all.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(matches!(
        kiosk.save_all_documents(),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase29_lsp_call_and_type_hierarchy_across_workspace() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p29a-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(
        dir.join("main.rs"),
        "pub fn compute_score(x: i32) -> i32 {\n    helper_step(x)\n}\nfn helper_step(v: i32) -> i32 { v }\npub trait Renderer {}\n",
    );
    let _ = std::fs::write(
        dir.join("caller.rs"),
        "pub fn entry() -> i32 {\n    compute_score(42)\n}\nstruct MetalRenderer;\nimpl Renderer for MetalRenderer {}\n",
    );

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    // 1. Call hierarchy on compute_score finds definition, caller, and callee.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
        doc.cursor_col = 10;
    }
    assert!(view.execute_palette_action("lsp: call hierarchy").is_ok());
    assert!(view.outline_visible);
    let calls = &view.shell.ide().lsp_overlay.call_hierarchy;
    assert!(calls.iter().any(|n| n.name == "compute_score"
        && n.depth == 0
        && n.detail.as_deref() == Some("definition")));
    assert!(
        calls
            .iter()
            .any(|n| n.name == "helper_step" && n.detail.as_deref() == Some("callee"))
    );
    assert!(calls.iter().any(|n| n.path == "caller.rs"
        && n.name == "entry"
        && n.detail.as_deref() == Some("caller")));
    assert!(!view.shell.ide().lsp_overlay.doc_symbols.is_empty());

    // 2. Type hierarchy on Renderer finds trait definition and cross-file implementor.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 4;
        doc.cursor_col = 12;
    }
    assert!(view.execute_palette_action("lsp: type hierarchy").is_ok());
    assert!(view.outline_visible);
    let types = &view.shell.ide().lsp_overlay.type_hierarchy;
    assert!(
        types
            .iter()
            .any(|n| n.name == "Renderer" && n.depth == 0 && n.detail.as_deref() == Some("type"))
    );
    assert!(types.iter().any(|n| n.path == "caller.rs"
        && n.name == "MetalRenderer"
        && n.detail.as_deref() == Some("implementor")));

    // 3. Dismiss popups clears both hierarchies.
    assert!(view.execute_palette_action("lsp: dismiss popups").is_ok());
    assert!(view.shell.ide().lsp_overlay.call_hierarchy.is_empty());
    assert!(view.shell.ide().lsp_overlay.type_hierarchy.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase29_collab_peer_follow_jump_and_voice_deafen() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p29b-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("main.rs"), "fn main() {}\n");
    let _ = std::fs::write(dir.join("lib.rs"), "pub fn a() {}\npub fn b() {}\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    assert!(
        view.zed_collab
            .upsert_peer_presence(crate::zed_collab::UiPeerPresence {
                peer_id: "peer-a".to_owned(),
                display_name: "Alice".to_owned(),
                doc_path: "main.rs".to_owned(),
                line: 1,
                col: 1,
                muted: false,
                deafened: false,
            })
            .is_ok()
    );
    assert!(
        view.zed_collab
            .upsert_peer_presence(crate::zed_collab::UiPeerPresence {
                peer_id: "peer-b".to_owned(),
                display_name: "Bob".to_owned(),
                doc_path: "lib.rs".to_owned(),
                line: 2,
                col: 1,
                muted: true,
                deafened: false,
            })
            .is_ok()
    );

    assert!(view.follow_and_jump_to_peer("peer-b").is_ok());
    assert_eq!(view.zed_collab.following_peer.as_deref(), Some("peer-b"));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("lib.rs")
    );
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(1)
    );
    assert!(view.follow_and_jump_to_peer("missing-peer").is_err());

    assert!(!view.zed_collab.local_muted);
    assert!(!view.zed_collab.local_deafened);
    assert!(view.execute_palette_action("collab: toggle mute").is_ok());
    assert!(view.zed_collab.local_muted);
    assert!(view.execute_palette_action("collab: toggle deafen").is_ok());
    assert!(view.zed_collab.local_deafened);

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(matches!(
        kiosk.execute_palette_action("collab: toggle mute"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.execute_palette_action("collab: toggle deafen"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn workbench_wave5_onboarding_error_recovery_secret_gate_and_trust_tiers() {
    // 1. trust_tier_label maps every BackendTrustTier variant.
    assert_eq!(
        crate::gpui_app::trust_tier_label(srx_proto::BackendTrustTier::NativeLocal),
        "Local"
    );
    assert_eq!(
        crate::gpui_app::trust_tier_label(srx_proto::BackendTrustTier::NativeCloudProxy),
        "Cloud"
    );
    assert_eq!(
        crate::gpui_app::trust_tier_label(srx_proto::BackendTrustTier::InteropByoAcp),
        "Interop / BYO"
    );

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(view.chat_egress_tier, srx_proto::EgressTier::AirgapLocal);
    assert!(view.last_chat_error.is_none());

    // 2. TurnFailed preserves partial streamed Markdown text, stops streaming, and sets error banner.
    view.chat_stream.push_event(
        srx_proto::ChatStreamEvent {
            seq: 1,
            session_id: "s-1".to_owned(),
            turn_id: "turn-7".to_owned(),
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            kind: srx_proto::ChatStreamEventKind::TextDelta {
                text: "partial answer".to_owned(),
            },
        },
        0,
    );
    view.chat_stream.push_event(
        srx_proto::ChatStreamEvent {
            seq: 2,
            session_id: "s-1".to_owned(),
            turn_id: "turn-7".to_owned(),
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            kind: srx_proto::ChatStreamEventKind::TurnFailed {
                code: srx_proto::ChatErrorCode::LocalOffline,
                message: "Ollama not reachable".to_owned(),
            },
        },
        50,
    );
    let _ = view.drain_chat_stream_into_timeline();
    assert!(!view.chat_composer_model.is_streaming());
    assert!(view.chat_timeline.block_count() >= 1);
    let banner = view
        .last_chat_error
        .as_ref()
        .unwrap_or_else(|| panic!("expected error banner"));
    assert_eq!(banner.code, srx_proto::ChatErrorCode::LocalOffline);
    assert_eq!(banner.turn_id.as_deref(), Some("turn-7"));
    assert!(!banner.allow_local_secret_override);

    // 3. Recovery actions clear last_chat_error and cycle backends / open settings as specified.
    view.chat_backends = vec![
        srx_proto::ChatBackendEntry {
            profile_id: "local-a".to_owned(),
            label: "Local A".to_owned(),
            provider_id: "ollama".to_owned(),
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            available: true,
            models: vec!["qwen".to_owned()],
            keyring_ref: None,
            detail: None,
        },
        srx_proto::ChatBackendEntry {
            profile_id: "cloud-b".to_owned(),
            label: "Cloud B".to_owned(),
            provider_id: "openai".to_owned(),
            trust_tier: srx_proto::BackendTrustTier::NativeCloudProxy,
            available: true,
            models: vec!["gpt".to_owned()],
            keyring_ref: None,
            detail: None,
        },
    ];
    view.selected_backend_id = Some("local-a".to_owned());
    view.execute_chat_error_recovery(srx_proto::ChatErrorCode::LocalOffline);
    assert!(view.last_chat_error.is_none());
    assert!(view.status_message.contains("Probing local loopback"));

    view.execute_chat_error_recovery(srx_proto::ChatErrorCode::LocalOom);
    assert_eq!(view.selected_backend_id.as_deref(), Some("cloud-b"));

    view.execute_chat_error_recovery(srx_proto::ChatErrorCode::PolicyBlocked);
    assert_eq!(view.selected_backend_id.as_deref(), Some("local-a"));

    view.execute_chat_error_recovery(srx_proto::ChatErrorCode::StreamReset);
    assert!(view.status_message.contains("Reloaded active session"));

    view.execute_chat_error_recovery(srx_proto::ChatErrorCode::AirgapDenied);
    assert!(view.settings_open);
    view.settings_open = false;

    // 4. Submit-time secret gate under AirgapLocal preserves draft and permits one-shot local override.
    let secret = "AKIAIOSFODNN7EXAMPLE";
    view.selected_backend_id = Some("local-a".to_owned());
    view.chat_egress_tier = srx_proto::EgressTier::AirgapLocal;
    view.oc.chat_composer.input = secret.to_owned();
    view.submit_chat_composer_live();
    assert_eq!(view.oc.chat_composer.input, secret);
    let err = view
        .last_chat_error
        .as_ref()
        .unwrap_or_else(|| panic!("expected secret block banner"));
    assert_eq!(err.code, srx_proto::ChatErrorCode::PolicyBlocked);
    assert!(err.allow_local_secret_override);

    view.pending_secret_override = true;
    view.submit_chat_composer_live();
    assert!(!view.pending_secret_override);
    assert!(view.last_chat_error.is_none());

    // 5. Under Cloud backend, secret override is strictly forbidden even if forced true.
    view.selected_backend_id = Some("cloud-b".to_owned());
    view.oc.chat_composer.input = secret.to_owned();
    view.pending_secret_override = true;
    view.submit_chat_composer_live();
    assert_eq!(view.oc.chat_composer.input, secret);
    let cloud_err = view
        .last_chat_error
        .as_ref()
        .unwrap_or_else(|| panic!("expected cloud secret block banner"));
    assert_eq!(cloud_err.code, srx_proto::ChatErrorCode::PolicyBlocked);
    assert!(!cloud_err.allow_local_secret_override);
}

#[test]
fn zed_phase30_lsp_diagnostics_navigation_f8_and_prediction_next_line() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p30a-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("a.rs"), "fn alpha() {\n    let x = 1;\n}\n");
    let _ = std::fs::write(dir.join("b.rs"), "fn beta() {\n    let y = 2;\n}\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("a.rs").is_ok());

    // 1. Multi-file diagnostics navigation via F8 / Shift+F8 wraps deterministically.
    view.shell.ide_mut().lsp_overlay.set_diagnostics(vec![
        crate::ide::LspOverlayDiagnostic {
            path: "b.rs".to_owned(),
            line: 1,
            character: 4,
            severity: 2,
            code: None,
            message: "unused y".to_owned(),
        },
        crate::ide::LspOverlayDiagnostic {
            path: "a.rs".to_owned(),
            line: 1,
            character: 4,
            severity: 1,
            code: Some("E0001".to_owned()),
            message: "bad x".to_owned(),
        },
    ]);
    assert!(view.handle_key_input_full("f8", None, false, false, false, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| (
            d.rel_path.as_str(),
            d.cursor_line,
            d.cursor_col
        )),
        Some(("a.rs", 1, 4))
    );
    assert!(view.status_message.contains("[error] a.rs:2 bad x"));

    assert!(view.handle_key_input_full("f8", None, false, false, false, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| (
            d.rel_path.as_str(),
            d.cursor_line,
            d.cursor_col
        )),
        Some(("b.rs", 1, 4))
    );
    assert!(view.status_message.contains("[warn] b.rs:2 unused y"));

    // Forward wrap back to a.rs:2.
    assert!(view.handle_key_input_full("f8", None, false, false, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| (d.rel_path.as_str(), d.cursor_line)),
        Some(("a.rs", 1))
    );

    // Shift+F8 wraps backward to b.rs:2.
    assert!(view.handle_key_input_full("f8", None, false, false, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| (d.rel_path.as_str(), d.cursor_line)),
        Some(("b.rs", 1))
    );

    // Read-only navigation works in TV kiosk mode.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk
        .shell
        .ide_mut()
        .lsp_overlay
        .set_diagnostics(vec![crate::ide::LspOverlayDiagnostic {
            path: "a.rs".to_owned(),
            line: 1,
            character: 4,
            severity: 1,
            code: None,
            message: "kiosk diag".to_owned(),
        }]);
    assert!(kiosk.jump_to_lsp_diagnostic(true).is_ok());
    assert_eq!(
        kiosk
            .workspace
            .active_doc
            .as_ref()
            .map(|d| (d.rel_path.as_str(), d.cursor_line)),
        Some(("a.rs", 1))
    );

    // 2. Edit Prediction Alt+Down accepts only the first line, marks dirty,
    //    records a Delta op, and disengages Collab follow mode.
    assert!(view.open_workspace_file("a.rs").is_ok());
    let rev = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| d.buffer.rev())
        .unwrap_or_default();
    let _prop_id = view.zed_prediction.propose(
        rev,
        "a.rs",
        0,
        "let first = 1;\nlet second = 2;\n",
        "test-multiline",
    );
    assert!(view.zed_prediction.active().is_some());
    view.zed_collab.following_peer = Some("peer-a".to_owned());
    let ops_before = view.zed_delta.ops().len();
    view.active_input = InputTarget::EditorCanvas;

    assert!(view.handle_key_input_full("down", None, false, false, false, true));
    assert!(view.workspace.active_doc.as_ref().is_some_and(|d| d.dirty));
    assert!(view.zed_collab.following_peer.is_none());
    assert!(view.zed_delta.ops().len() > ops_before);
    let remaining = view.zed_prediction.active().map(|p| p.replacement.as_str());
    assert_eq!(remaining, Some("let second = 2;\n"));

    assert!(matches!(
        kiosk.execute_palette_action("prediction: accept next line"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase30_delta_worktree_comment_resolve_and_collab_channels() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p30b-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("lib.rs"), "pub fn run() {}\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("lib.rs").is_ok());

    // 1. Custom comment body stored & cleared; resolve removes from open comments; second resolve fails.
    view.editor_line_buf = "Check edge case".to_owned();
    assert!(view.execute_palette_action("delta: add comment").is_ok());
    assert!(view.editor_line_buf.is_empty());
    let open = view.zed_delta.open_comments_for_active_thread();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].body, "Check edge case");
    let cid = open[0].id;

    assert!(
        view.execute_palette_action("delta: resolve comment")
            .is_ok()
    );
    assert!(view.zed_delta.open_comments_for_active_thread().is_empty());
    assert!(
        view.execute_palette_action("delta: resolve comment")
            .is_err()
    );
    assert!(view.resolve_delta_comment_by_id(cid + 999).is_err());

    // 2. Direct Delta worktree switch & unknown ID rejection.
    let wt_id = view
        .zed_delta
        .fork_virtual_worktree("alt-wt", false)
        .unwrap_or_else(|e| panic!("fork failed: {e}"));
    assert!(view.switch_delta_worktree_by_id(&wt_id).is_ok());
    assert_eq!(view.zed_delta.active_worktree_id, wt_id);
    assert!(view.switch_delta_worktree_by_id("missing-wt").is_err());

    // 3. Collab channel create, BiDi rejection, and switch cycling.
    view.editor_line_buf = "Design Review".to_owned();
    assert!(
        view.execute_palette_action("collab: create channel")
            .is_ok()
    );
    assert!(view.editor_line_buf.is_empty());
    assert_eq!(
        view.zed_collab.active_channel_id.as_deref(),
        Some("designreview")
    );
    view.editor_line_buf = "Release Notes".to_owned();
    assert!(
        view.execute_palette_action("collab: create channel")
            .is_ok()
    );
    assert_eq!(
        view.zed_collab.active_channel_id.as_deref(),
        Some("releasenotes")
    );
    assert!(
        view.execute_palette_action("collab: switch channel")
            .is_ok()
    );
    assert_eq!(
        view.zed_collab.active_channel_id.as_deref(),
        Some("designreview")
    );

    // BiDi invisible character rejected by create_channel.
    view.editor_line_buf = "bad\u{202E}name".to_owned();
    assert!(
        view.execute_palette_action("collab: create channel")
            .is_err()
    );

    // 4. TV kiosk blocks all mutating Delta and Collab channel actions.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(matches!(
        kiosk.execute_palette_action("delta: add comment"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.execute_palette_action("delta: resolve comment"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.switch_delta_worktree_by_id(&wt_id),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.execute_palette_action("collab: create channel"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_sublime_wave5p_delete_word_slurp_find_bookmarks_and_column_select()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5p-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("src/p.rs"),
        "alpha beta gamma\nHTTPServer_fooBar\nneedle one\nneedle two\n",
    )?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/p.rs")?;
    view.active_input = InputTarget::EditorCanvas;

    // 1. Delete word left (Alt+Backspace) and delete word right (Alt+Delete).
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(10),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("backspace", None, false, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("alpha  gamma\n")
    );
    assert!(view.handle_key_input_full("delete", None, false, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("alpha \n")
    );

    // 2. Delete subword left/right (Ctrl+Alt+Backspace / Ctrl+Alt+Delete).
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(17),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("backspace", None, true, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(1))
            .as_deref(),
        Some("HTTP_fooBar\n")
    );
    assert!(view.handle_key_input_full("delete", None, true, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(1))
            .as_deref(),
        Some("HTTPBar\n")
    );

    // 3. Use Selection for Find (Primary+E), Replace (Primary+Shift+E), Quick Find (Primary+Alt+G).
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 2;
        doc.cursor_col = 2;
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(17),
        ));
    }
    assert!(view.handle_key_input_full("e", None, true, false, false, false));
    assert_eq!(view.editor_find_buf, "needle");
    assert!(view.handle_key_input_full("e", None, true, false, true, false));
    assert_eq!(view.editor_replace_buf, "needle");
    assert!(view.handle_key_input_full("g", None, true, false, false, true));
    assert_eq!(view.editor_find_buf, "needle");

    // Secret blocked on use_selection_for_replace.
    let secret = format!("ghp_{}{}", "1234567890abcdef", "1234567890abcdef1234");
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.buffer = srx_editor::RopeBuffer::from_str(&secret);
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(secret.len() as u64),
            preferred_col: None,
        });
    }
    assert!(matches!(
        view.use_selection_for_replace(),
        Err(SurfaceError::SecretBlocked)
    ));

    // 4. Select All Bookmarks (Alt+F2) turns bookmarks into multi-cursor carets.
    assert!(view.execute_palette_action("file: revert").is_ok());
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 2;
        doc.cursor_col = 0;
    }
    assert!(view.toggle_bookmark()?);
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 3;
        doc.cursor_col = 0;
    }
    assert!(view.toggle_bookmark()?);
    assert!(view.handle_key_input_full("f2", None, false, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(2)
    );

    // 5. Column Box Select creates one selection per spanned line.
    assert_eq!(view.column_box_select(2, 3, 0, 6)?, 2);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(2)
    );

    // 6. TV kiosk refuses delete_word.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/p.rs")?;
    assert!(matches!(
        kiosk.delete_word(false, false),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn workbench_wave6_terminal_focus_return_cas_spill_and_approval_popover() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    // 1. ThreadFirst: opening and closing terminal restores ChatComposer focus.
    view.shell.layout.mode = WorkspaceMode::ThreadFirst;
    view.active_input = InputTarget::ChatComposer;
    view.toggle_terminal_drawer();
    assert!(view.terminal_drawer_open);
    assert_eq!(view.active_input, InputTarget::TerminalLive);
    view.toggle_terminal_drawer();
    assert!(!view.terminal_drawer_open);
    assert_eq!(view.active_input, InputTarget::ChatComposer);

    // 2. IdeFull: opening and closing terminal restores EditorCanvas focus.
    view.shell.layout.mode = WorkspaceMode::IdeFull;
    view.active_input = InputTarget::EditorCanvas;
    view.toggle_terminal_drawer();
    assert_eq!(view.active_input, InputTarget::TerminalLive);
    view.toggle_terminal_drawer();
    assert_eq!(view.active_input, InputTarget::EditorCanvas);

    // 3. Spilled ToolCallOutput retains cas_digest and total_bytes in chat_timeline.
    view.chat_stream.push_event(
        srx_proto::ChatStreamEvent {
            seq: 1,
            session_id: "s-cas".to_owned(),
            turn_id: "t-cas".to_owned(),
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            kind: srx_proto::ChatStreamEventKind::ToolCallOutput {
                call_id: "call-1".to_owned(),
                inline_output: None,
                cas_digest: Some("blake3:abcdef1234567890".to_owned()),
                total_bytes: 8_192,
            },
        },
        0,
    );
    let _ = view.drain_chat_stream_into_timeline();
    match view.chat_timeline.block_at(0) {
        Some(crate::gpui::markdown::MarkdownBlock::ToolRow {
            cas_digest,
            total_bytes,
            ..
        }) => {
            assert_eq!(cas_digest.as_deref(), Some("blake3:abcdef1234567890"));
            assert_eq!(*total_bytes, 8_192);
        }
        other => panic!("expected ToolRow, got {other:?}"),
    }

    // 4. approval_beacon_popover_open clears on close_overlays() and open_approval_capsule().
    view.approval_beacon_popover_open = true;
    view.close_overlays();
    assert!(!view.approval_beacon_popover_open);

    view.approval_beacon_popover_open = true;
    view.open_approval_capsule();
    assert!(!view.approval_beacon_popover_open);
    assert!(view.approval_capsule_open);
}

#[test]
fn gpui_sublime_wave5q_tab_index_cleanup_invert_paragraph_numbers_and_ci_sort()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5q-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("src/one.rs"),
        "banana\nApple\ncherry\n\npara two\n",
    )?;
    std::fs::write(dir.join("src/two.rs"), "a\nb\nc\n")?;
    std::fs::write(dir.join("src/three.rs"), "pub fn three() {}\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/one.rs")?;
    view.open_workspace_file("src/two.rs")?;
    view.open_workspace_file("src/three.rs")?;
    assert_eq!(view.open_tabs.len(), 3);

    // 1. Primary+1, Primary+2, Primary+9 tab switching.
    assert!(view.handle_key_input_full("1", None, true, false, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/one.rs")
    );
    assert!(view.handle_key_input_full("2", None, true, false, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/two.rs")
    );
    assert!(view.handle_key_input_full("9", None, true, false, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/three.rs")
    );

    // 2. Close tabs to the right & reopen via Primary+Shift+T.
    assert!(view.handle_key_input_full("1", None, true, false, false, false));
    assert_eq!(view.close_tabs_to_right(), 2);
    assert_eq!(view.open_tabs, vec!["src/one.rs"]);
    assert!(view.handle_key_input_full("t", None, true, false, true, false));
    assert_eq!(view.open_tabs.len(), 2);

    // 3. Close unmodified tabs keeps dirty tab open.
    view.open_workspace_file("src/one.rs")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.dirty = true;
    }
    view.workspace.sync_active_doc_into_map();
    assert_eq!(view.close_unmodified_tabs(), 1);
    assert_eq!(view.open_tabs, vec!["src/one.rs"]);

    // 4. Paragraph expansion, invert selection, CI sort, descending sort.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(2),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(
        view.execute_palette_action("editor: expand selection to paragraph")
            .is_ok()
    );
    let doc_ref = view
        .workspace
        .active_doc
        .as_ref()
        .ok_or("missing active doc")?;
    let (ps, pe) = doc_ref.cursors.selections[0].ordered();
    assert_eq!(
        doc_ref
            .buffer
            .slice_utf8(doc_ref.buffer.char_to_byte(ps)?..doc_ref.buffer.char_to_byte(pe)?)?,
        "banana\nApple\ncherry\n"
    );

    assert!(
        view.execute_palette_action("editor: invert selection")
            .is_ok()
    );
    let doc_ref = view
        .workspace
        .active_doc
        .as_ref()
        .ok_or("missing active doc")?;
    let (is, ie) = doc_ref.cursors.selections[0].ordered();
    assert_eq!(
        doc_ref
            .buffer
            .slice_utf8(doc_ref.buffer.char_to_byte(is)?..doc_ref.buffer.char_to_byte(ie)?)?,
        "\npara two\n"
    );

    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(20),
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
    }
    assert!(
        view.execute_palette_action("editor: sort lines case insensitive")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("Apple\n")
    );
    assert!(
        view.execute_palette_action("editor: sort lines descending")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("cherry\n")
    );

    // 5. Insert sequential numbers across multi-cursor carets.
    view.open_workspace_file("src/two.rs")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let mut c = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(0),
        ));
        c.add_cursor(srx_editor::CursorSelection::caret(srx_editor::CharOffset(
            2,
        )));
        c.add_cursor(srx_editor::CursorSelection::caret(srx_editor::CharOffset(
            4,
        )));
        doc.cursors = c;
    }
    assert!(
        view.execute_palette_action("editor: insert line numbers")
            .is_ok()
    );
    let doc_ref = view
        .workspace
        .active_doc
        .as_ref()
        .ok_or("missing active doc")?;
    assert_eq!(
        doc_ref
            .buffer
            .slice_utf8(srx_editor::ByteOffset(0)..doc_ref.buffer.len_bytes())?,
        "1a\n2b\n3c\n"
    );

    // 6. TV kiosk blocks insert_sequence.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/two.rs")?;
    assert!(matches!(
        kiosk.insert_sequence(1, 1),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase31_git_quick_diff_hunk_navigation_and_revert() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p31a-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let base = "line1\nline2\nline3\nline4\nline5\n";
    let modified = "line1\nLINE2_MOD\nline3\nline4\nline5\nline6_added\n";
    let _ = std::fs::write(dir.join("demo.rs"), modified);

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("demo.rs").is_ok());

    let mut buf = crate::ide::IdeBufferSession::new("demo.rs", modified);
    buf.update_quick_diff(base);
    view.shell
        .ide_mut()
        .buffers
        .insert("demo.rs".to_owned(), buf);

    // 1. F7 / Alt+F5 advance across hunks and wrap; Shift+F7 / Shift+Alt+F5 step back.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
    }
    assert!(view.handle_key_input_full("f7", None, false, false, false, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(1)
    );
    assert!(view.handle_key_input_full("f5", None, false, false, false, true));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(5)
    );
    // Wrap forward to hunk 1 (line 2 -> index 1).
    assert!(view.handle_key_input_full("f7", None, false, false, false, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(1)
    );
    // Shift+F7 wraps backward to hunk 2 (line 6 -> index 5).
    assert!(view.handle_key_input_full("f7", None, false, false, true, false));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(5)
    );
    // Shift+Alt+F5 steps back to hunk 1 (line 2 -> index 1).
    assert!(view.handle_key_input_full("f5", None, false, false, true, true));
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(1)
    );

    // 2. Reverting hunk 1 restores only line2 and keeps line6_added intact.
    let ops_before = view.zed_delta.ops().len();
    assert!(
        view.execute_palette_action("editor: revert git hunk")
            .is_ok()
    );
    let text_after = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert_eq!(
        text_after,
        "line1\nline2\nline3\nline4\nline5\nline6_added\n"
    );
    assert!(view.zed_delta.ops().len() > ops_before);
    assert_eq!(
        view.shell
            .ide()
            .buffers
            .get("demo.rs")
            .map(|b| b.quick_diff.hunk_start_lines()),
        Some(vec![6])
    );

    // 3. Pure deletion hunk restores deleted lines cleanly.
    let mut del_buf = crate::ide::IdeBufferSession::new("del.rs", "a\nc\n");
    del_buf.update_quick_diff("a\nb\nc\n");
    let restored = del_buf.revert_hunk_at_line("a\nc\n", 2);
    assert_eq!(restored.as_deref(), Some("a\nb\nc\n"));
    assert!(del_buf.quick_diff.marks().is_empty());

    // 4. TV kiosk permits read-only jump_to_git_hunk but blocks revert.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("demo.rs").is_ok());
    let mut kbuf = crate::ide::IdeBufferSession::new("demo.rs", modified);
    kbuf.update_quick_diff(base);
    kiosk
        .shell
        .ide_mut()
        .buffers
        .insert("demo.rs".to_owned(), kbuf);
    assert!(kiosk.jump_to_git_hunk(true).is_ok());
    assert!(matches!(
        kiosk.execute_palette_action("editor: revert git hunk"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase31_prediction_default_id_mode_toggle_and_agent_panel_policy() {
    // 1. EditPredictionController::default() starts next_id at 1 (never sentinel 0).
    let mut default_pred = crate::zed_ai::EditPredictionController::default();
    let buf = srx_editor::RopeBuffer::from_str("fn main() {}\n");
    assert_eq!(
        default_pred.propose(buf.rev(), "main.rs", 0, "// doc\n", "test"),
        1
    );

    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p31b-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("main.rs"), "fn main() {}\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    // 2. Toggle EditPredictionMode Subtle <-> Eager.
    assert_eq!(
        view.zed_prediction.mode,
        crate::zed_ai::EditPredictionMode::Subtle
    );
    assert!(
        view.execute_palette_action("prediction: toggle mode")
            .is_ok()
    );
    assert_eq!(
        view.zed_prediction.mode,
        crate::zed_ai::EditPredictionMode::Eager
    );
    assert!(
        view.execute_palette_action("prediction: toggle mode")
            .is_ok()
    );
    assert_eq!(
        view.zed_prediction.mode,
        crate::zed_ai::EditPredictionMode::Subtle
    );

    // 3. Cycling profile keeps oc.agent_profile and zed_agent.profile synced across Write/Ask/Minimal.
    assert_eq!(
        view.zed_agent.profile,
        crate::zed_ai::AgentProfileKind::Write
    );
    assert_eq!(
        view.authorize_zed_agent_tool("edit_file", true).ok(),
        Some(srx_policy::PolicyVerdict::Permit)
    );

    assert!(view.execute_palette_action("agent: cycle profile").is_ok());
    assert_eq!(view.oc.agent_profile, crate::zed_ai::AgentProfileKind::Ask);
    assert_eq!(view.zed_agent.profile, crate::zed_ai::AgentProfileKind::Ask);
    assert_eq!(
        view.authorize_zed_agent_tool("edit_file", true).ok(),
        Some(srx_policy::PolicyVerdict::Forbid {
            rule_id: "profile-ask-read-only".to_owned(),
        })
    );
    assert_eq!(
        view.authorize_zed_agent_tool("read_file", false).ok(),
        Some(srx_policy::PolicyVerdict::Permit)
    );

    assert!(view.execute_palette_action("agent: cycle profile").is_ok());
    assert_eq!(
        view.oc.agent_profile,
        crate::zed_ai::AgentProfileKind::Minimal
    );
    assert_eq!(
        view.zed_agent.profile,
        crate::zed_ai::AgentProfileKind::Minimal
    );
    assert_eq!(
        view.authorize_zed_agent_tool("read_file", false).ok(),
        Some(srx_policy::PolicyVerdict::Forbid {
            rule_id: "profile-minimal-no-tools".to_owned(),
        })
    );

    // Cycle back to Write.
    assert!(view.execute_palette_action("agent: cycle profile").is_ok());
    assert_eq!(
        view.zed_agent.profile,
        crate::zed_ai::AgentProfileKind::Write
    );

    // 4. Append transcript note attaches ContextMention::File and clears editor_line_buf.
    view.editor_line_buf = "Audit error handling".to_owned();
    assert!(view.execute_palette_action("agent: append note").is_ok());
    assert!(view.editor_line_buf.is_empty());
    assert_eq!(view.zed_agent.transcript().len(), 1);
    assert!(
        view.zed_agent.transcript()[0]
            .mentions
            .contains(&crate::zed_ai::ContextMention::File("main.rs".to_owned()))
    );

    // A note is redacted before it reaches the transcript, on both entry points.
    let secret = format!("ghp_{}{}", "1234567890abcdef", "1234567890abcdef1234");
    view.editor_line_buf = secret.clone();
    assert!(view.execute_palette_action("agent: append note").is_ok());
    assert!(
        view.execute_palette_action(&format!("agent: note:{secret}"))
            .is_ok()
    );
    let notes: Vec<&str> = view
        .zed_agent
        .transcript()
        .iter()
        .skip(1)
        .map(|m| m.text.as_str())
        .collect();
    assert_eq!(notes, ["[REDACTED:SRX]", "[REDACTED:SRX]"]);
    assert_eq!(
        view.authorize_zed_agent_tool("edit_file", true).ok(),
        Some(srx_policy::PolicyVerdict::Permit)
    );

    // Unscrubbed secret in transcript forbids tool calls.
    assert!(
        view.zed_agent
            .push_message("user", secret, Vec::new(), false)
            .is_ok()
    );
    assert_eq!(
        view.authorize_zed_agent_tool("edit_file", true).ok(),
        Some(srx_policy::PolicyVerdict::Forbid {
            rule_id: "agent-unscrubbed-secret".to_owned(),
        })
    );
    assert!(
        view.execute_palette_action("agent: check tool policy")
            .is_ok()
    );
    assert!(view.status_message.contains("agent-unscrubbed-secret"));

    // 5. TV kiosk blocks toggle mode, append note, and check tool policy.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(matches!(
        kiosk.execute_palette_action("prediction: toggle mode"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.execute_palette_action("agent: append note"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.execute_palette_action("agent: check tool policy"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase32_local_history_snapshot_restore_and_task_debug_launchers() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p32a-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("note.rs"), "fn v1() {}\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("note.rs").is_ok());

    // 1. Initial snapshot via New buffer is deduplicated on unchanged content.
    assert!(
        view.execute_palette_action("history: record snapshot")
            .is_ok()
    );
    assert!(view.status_message.contains("unchanged"));

    // Edit buffer and record custom-labeled snapshot.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.buffer = srx_editor::RopeBuffer::from_str("fn v2() {}\n");
        doc.dirty = true;
    }
    view.editor_line_buf = "after-v2".to_owned();
    assert!(
        view.execute_palette_action("history: record snapshot")
            .is_ok()
    );
    assert!(view.editor_line_buf.is_empty());
    assert_eq!(
        view.shell
            .ide()
            .buffers
            .get("note.rs")
            .map(|b| b.local_history.len()),
        Some(2)
    );

    // Restore latest different snapshot brings back v1, records Delta op, unfollows peer.
    view.zed_collab.following_peer = Some("peer-x".to_owned());
    let ops_before = view.zed_delta.ops().len();
    assert!(
        view.execute_palette_action("history: restore latest")
            .is_ok()
    );
    let restored_text = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert_eq!(restored_text, "fn v1() {}\n");
    assert!(view.zed_collab.following_peer.is_none());
    assert!(view.zed_delta.ops().len() > ops_before);
    assert!(view.restore_local_history_snapshot(9999).is_err());

    // 2. Per-task and per-debug config launchers enforce trust and exact label.
    view.zed_delta
        .tasks
        .push(crate::zed_delta::UiZedTaskRecord {
            label: "build-fast".to_owned(),
            command: "cargo".to_owned(),
            args: vec!["check".to_owned()],
            requires_trust: true,
        });
    view.zed_delta.debug_configs.push(srx_kit::ZedDebugConfig {
        label: "debug-bin".to_owned(),
        adapter: "lldb".to_owned(),
        request: srx_kit::ZedDebugRequest::Launch,
        program: Some("target/debug/app".to_owned()),
        args: Vec::new(),
        cwd: None,
        env: std::collections::BTreeMap::new(),
        build_task: None,
        stop_on_entry: false,
        requires_workspace_trust: true,
    });
    assert!(view.run_zed_task_by_label("build-fast").is_err());
    assert!(view.start_zed_debug_by_label("debug-bin").is_err());

    assert!(view.zed_delta.grant_workspace_trust(false).is_ok());
    assert!(view.run_zed_task_by_label("build-fast").is_ok());
    assert_eq!(
        view.zed_delta.last_task_label.as_deref(),
        Some("build-fast")
    );
    assert!(view.start_zed_debug_by_label("debug-bin").is_ok());
    assert_eq!(
        view.zed_delta.last_debug_label.as_deref(),
        Some("debug-bin")
    );
    assert!(view.run_zed_task_by_label("missing-task").is_err());
    assert!(view.start_zed_debug_by_label("missing-debug").is_err());

    // 3. TV kiosk blocks snapshot record/restore and task/debug launchers.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("note.rs").is_ok());
    assert!(matches!(
        kiosk.execute_palette_action("history: record snapshot"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.execute_palette_action("history: restore latest"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.run_zed_task_by_label("build-fast"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.start_zed_debug_by_label("debug-bin"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase32_merge_conflict_navigation_and_kiosk_read_only() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p32b-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);

    let base = "h1\nline_a\nmid1\nmid2\nline_b\ntail\n";
    let ours = "h1\nours_a\nmid1\nmid2\nours_b\ntail\n";
    let theirs = "h1\ntheirs_a\nmid1\nmid2\ntheirs_b\ntail\n";
    let merge = srx_editor::compute_three_way_merge(base, ours, theirs);
    let materialized = merge.materialize("ours", "theirs");
    let _ = std::fs::write(dir.join("m.rs"), &materialized);

    let marker_lines: Vec<usize> = materialized
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| line.starts_with("<<<<<<<").then_some(idx))
        .collect();
    assert_eq!(marker_lines.len(), 2);

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("m.rs").is_ok());

    let mut buf = crate::ide::IdeBufferSession::new("m.rs", &materialized);
    buf.merge_doc = Some(merge);
    let detected = buf.unresolved_conflict_lines();
    assert_eq!(detected.len(), 2);
    assert_eq!(detected[0].1, marker_lines[0]);
    assert_eq!(detected[1].1, marker_lines[1]);
    let first_cid = detected[0].0;
    view.shell.ide_mut().buffers.insert("m.rs".to_owned(), buf);

    // Next / Prev conflict navigation wraps across both conflicts.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
    }
    assert!(view.execute_palette_action("editor: next conflict").is_ok());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(marker_lines[0])
    );
    assert!(view.execute_palette_action("editor: next conflict").is_ok());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(marker_lines[1])
    );
    assert!(view.execute_palette_action("editor: next conflict").is_ok());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(marker_lines[0])
    );
    assert!(view.execute_palette_action("editor: prev conflict").is_ok());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(marker_lines[1])
    );

    // Resolving conflict 1 leaves only conflict 2.
    assert!(
        view.resolve_active_merge_conflict(first_cid, srx_editor::MergeResolution::Ours)
            .ok()
            == Some(true)
    );
    assert_eq!(
        view.shell
            .ide()
            .buffers
            .get("m.rs")
            .map(|b| b.unresolved_conflict_lines().len()),
        Some(1)
    );

    // Raw marker fallback works when merge_doc is None.
    if let Some(b) = view.shell.ide_mut().buffers.get_mut("m.rs") {
        b.merge_doc = None;
    }
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
    }
    assert!(view.jump_to_merge_conflict(true).is_ok());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(marker_lines[0])
    );

    // TV kiosk allows read-only jump_to_merge_conflict but rejects resolution.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("m.rs").is_ok());
    assert!(kiosk.jump_to_merge_conflict(true).is_ok());
    assert!(matches!(
        kiosk.execute_palette_action("editor: resolve conflict ours"),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_sublime_wave5r_marks_paste_indent_tags_cases_remove_empty_and_close_left()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5r-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/one.rs"), "hello world")?;
    std::fs::write(dir.join("src/two.html"), "<div><p>hi</p></div>")?;
    std::fs::write(
        dir.join("src/three.rs"),
        "HTTPServer\n   \n\nfn a() {\nlet x=1;\n}\n",
    )?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/one.rs")?;
    view.open_workspace_file("src/two.html")?;
    view.open_workspace_file("src/three.rs")?;
    view.active_input = InputTarget::EditorCanvas;

    // 1. Marks: Primary+K Space -> move -> Primary+K A -> Primary+K X -> delete_to_mark -> clear.
    view.open_workspace_file("src/one.rs")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(2),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("k", None, true, false, false, false));
    assert!(view.handle_key_input_full(" ", None, false, false, false, false));
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(7),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("k", None, true, false, false, false));
    assert!(view.handle_key_input_full("a", None, false, false, false, false));
    let doc_ref = view.workspace.active_doc.as_ref().ok_or("missing doc")?;
    assert_eq!(
        doc_ref.cursors.selections[0].anchor,
        srx_editor::CharOffset(2)
    );
    assert_eq!(
        doc_ref.cursors.selections[0].head,
        srx_editor::CharOffset(7)
    );
    assert!(view.handle_key_input_full("k", None, true, false, false, false));
    assert!(view.handle_key_input_full("x", None, false, false, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].head),
        Some(srx_editor::CharOffset(2))
    );
    assert!(
        view.execute_palette_action("editor: delete to mark")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("heorld")
    );
    assert!(view.handle_key_input_full("k", None, true, false, false, false));
    assert!(view.handle_key_input_full("space", None, false, false, false, false));
    assert!(view.handle_key_input_full("k", None, true, false, false, false));
    assert!(view.handle_key_input_full("g", None, false, false, false, false));
    assert!(
        view.workspace
            .active_doc
            .as_ref()
            .is_some_and(|d| d.session.marks.is_empty())
    );

    // 2. Paste and indent (Primary+Shift+V) + secret blocking.
    view.editor_clipboard = Some(srx_editor::CopyCutPayload {
        text: "  a\n    b".to_owned(),
        whole_line: false,
    });
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.buffer = srx_editor::RopeBuffer::from_str("{\n    \n}");
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(6),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("v", None, true, false, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("{\n    a\n      b\n}")
    );
    let secret = format!("ghp_{}{}", "1234567890abcdef", "1234567890abcdef1234");
    assert!(
        view.paste_and_indent_editor_clipboard(Some(&secret))
            .is_err()
    );

    // 3. Tag expand (Primary+Shift+A) & close tag (Alt+.).
    view.open_workspace_file("src/two.html")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(9),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("a", None, true, false, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].ordered()),
        Some((srx_editor::CharOffset(8), srx_editor::CharOffset(10)))
    );
    assert!(view.handle_key_input_full("a", None, true, false, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].ordered()),
        Some((srx_editor::CharOffset(5), srx_editor::CharOffset(14)))
    );
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.buffer = srx_editor::RopeBuffer::from_str("<section><br>");
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            doc.buffer.len_chars(),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full(".", None, false, false, false, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("<section><br></section>")
    );

    // 4. Extended case conversions, remove empty lines, and 2-space reindent.
    view.open_workspace_file("src/three.rs")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(10),
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.execute_palette_action("editor: snake case").is_ok());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("http_server\n")
    );
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(11),
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.execute_palette_action("editor: camel case").is_ok());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("httpServer\n")
    );
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(10),
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.execute_palette_action("editor: pascal case").is_ok());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("HttpServer\n")
    );
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(10),
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.execute_palette_action("editor: kebab case").is_ok());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.buffer.line_utf8(0))
            .as_deref(),
        Some("http-server\n")
    );
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(0),
        ));
        doc.set_indentation(true, 2);
        doc.sync_cursor_line_col_from_state();
    }
    assert!(
        view.execute_palette_action("editor: remove empty lines")
            .is_ok()
    );
    assert!(view.execute_palette_action("editor: reindent").is_ok());
    let cleaned = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert_eq!(cleaned, "http-server\nfn a() {\n  let x=1;\n}\n");

    // 5. Close tabs to the left.
    assert_eq!(view.open_tabs.len(), 3);
    assert!(
        view.execute_palette_action("editor: close tabs to left")
            .is_ok()
    );
    assert_eq!(view.open_tabs, vec!["src/three.rs"]);

    // 6. TV kiosk blocks paste_and_indent, close_tag, and delete_to_mark.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/one.rs")?;
    assert!(matches!(
        kiosk.paste_and_indent_editor_clipboard(Some("x")),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.close_tag(),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.delete_to_mark(),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave5s_wrap_tag_flip_align_natural_number_and_rulers()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5s-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/one.html"), "hello")?;
    std::fs::write(dir.join("src/two.txt"), "a = 1\nlonger = 2")?;
    std::fs::write(dir.join("src/three.txt"), "item100\nitem2\nitem10\n")?;
    std::fs::write(dir.join("src/four.txt"), "x = -1, p = 009, d = a-5")?;
    std::fs::write(
        dir.join("src/wrap.txt"),
        "one two three four five six seven eight nine ten eleven twelve",
    )?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.active_input = InputTarget::EditorCanvas;

    // 1. Alt+Shift+W wraps selection with <p>...</p> and typing "div" renames both tags.
    view.open_workspace_file("src/one.html")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(5),
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.handle_key_input_full("w", None, false, false, true, true));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("<p>hello</p>")
    );
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.insert_text_at_cursor("div", false)?;
    }
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("<div>hello</div>")
    );

    // 2. Flip selection swaps anchor and head.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(1),
            head: srx_editor::CharOffset(4),
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
    }
    assert!(
        view.execute_palette_action("editor: flip selection")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| (d.cursors.selections[0].anchor, d.cursors.selections[0].head)),
        Some((srx_editor::CharOffset(4), srx_editor::CharOffset(1)))
    );

    // 3. Align cursors pads uneven multi-line cursors.
    view.open_workspace_file("src/two.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let mut c = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(2),
        ));
        c.add_cursor(srx_editor::CursorSelection::caret(srx_editor::CharOffset(
            13,
        )));
        doc.cursors = c;
    }
    assert!(view.execute_palette_action("editor: align cursors").is_ok());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("a      = 1\nlonger = 2")
    );

    // 4. Natural sort and collapse blank lines.
    view.open_workspace_file("src/three.txt")?;
    assert!(
        view.execute_palette_action("editor: sort lines natural")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("item2\nitem10\nitem100\n")
    );
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.buffer = srx_editor::RopeBuffer::from_str("a\n\n   \n\nb\n");
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(0),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(
        view.execute_palette_action("editor: collapse blank lines")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("a\n\nb\n")
    );

    // 5. Increment and decrement numbers.
    view.open_workspace_file("src/four.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let mut c = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(5),
        ));
        c.add_cursor(srx_editor::CursorSelection::caret(srx_editor::CharOffset(
            14,
        )));
        c.add_cursor(srx_editor::CursorSelection::caret(srx_editor::CharOffset(
            24,
        )));
        doc.cursors = c;
    }
    assert!(
        view.execute_palette_action("editor: increment number")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("x = 0, p = 010, d = a-6")
    );
    assert!(
        view.execute_palette_action("editor: decrement number")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("x = -1, p = 009, d = a-5")
    );

    // 6. Sublime project rulers drive Alt+Q wrap_paragraph width.
    let proj = r#"{ "settings": { "rulers": [40] } }"#;
    assert!(view.import_sublime_project_text(proj, false).is_ok());
    assert_eq!(view.rulers, vec![40]);
    view.open_workspace_file("src/wrap.txt")?;
    view.active_input = InputTarget::EditorCanvas;
    assert!(view.handle_key_input_full("q", None, false, false, false, true));
    let wrapped = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert!(wrapped.contains('\n'));
    assert!(wrapped.lines().all(|l| l.chars().count() <= 40));
    assert!(view.execute_palette_action("view: ruler 100").is_ok());
    assert_eq!(view.rulers, vec![100]);
    assert!(view.execute_palette_action("view: ruler off").is_ok());
    assert!(view.rulers.is_empty());

    // 7. TV kiosk blocks wrap_with_tag, align_cursors, and increment_number.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/one.html")?;
    assert!(matches!(
        kiosk.wrap_with_tag("p"),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.align_cursors(),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.increment_number(1),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase33_split_pane_focus_cycling_and_primary_k_arrows() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p33a-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("a.rs"), "pub fn a() {}\n");
    let _ = std::fs::write(dir.join("b.rs"), "pub fn b() {}\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("a.rs").is_ok());

    // 1. Split right & down -> 3 panes; attach b.rs tab to pane 2.
    assert!(
        view.execute_palette_action("workspace: split right")
            .is_ok()
    );
    let p2 = view.workspace.splits.focused_pane_id;
    if let Some(pane) = view.workspace.splits.focused_pane_mut() {
        pane.tabs.push(srx_kit::EditorTabItem {
            id: 42,
            rel_path: "b.rs".to_owned(),
            title: "b.rs".to_owned(),
            dirty: false,
            pinned: false,
            preview: false,
            is_multibuffer: false,
        });
        pane.active_tab = pane.tabs.len().saturating_sub(1);
    }
    assert!(view.execute_palette_action("workspace: split down").is_ok());
    assert_eq!(view.workspace.splits.root.pane_count(), 3);
    let mut ids = Vec::new();
    view.workspace.splits.root.leaf_ids(&mut ids);
    assert_eq!(ids.len(), 3);

    // 2. Palette focus next/prev cycles across all 3 panes and wraps.
    let start_id = view.workspace.splits.focused_pane_id;
    assert!(
        view.execute_palette_action("workspace: focus next pane")
            .is_ok()
    );
    let second_id = view.workspace.splits.focused_pane_id;
    assert_ne!(second_id, start_id);
    assert!(
        view.execute_palette_action("workspace: focus next pane")
            .is_ok()
    );
    let third_id = view.workspace.splits.focused_pane_id;
    assert!(third_id != start_id && third_id != second_id);
    assert!(
        view.execute_palette_action("workspace: focus next pane")
            .is_ok()
    );
    assert_eq!(view.workspace.splits.focused_pane_id, start_id);

    // Focusing pane p2 switches active_doc to b.rs.
    while view.workspace.splits.focused_pane_id != p2 {
        assert!(
            view.execute_palette_action("workspace: focus next pane")
                .is_ok()
        );
    }
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("b.rs")
    );

    // 3. Primary+K followed by Right/Left cycles panes cleanly.
    view.active_input = InputTarget::EditorCanvas;
    let before_chord = view.workspace.splits.focused_pane_id;
    assert!(view.handle_key_input_full("k", None, true, false, false, false));
    assert!(view.handle_key_input_full("right", None, false, false, false, false));
    assert_ne!(view.workspace.splits.focused_pane_id, before_chord);

    assert!(view.handle_key_input_full("k", None, true, false, false, false));
    assert!(view.handle_key_input_full("left", None, false, false, false, false));
    assert_eq!(view.workspace.splits.focused_pane_id, before_chord);

    // 4. TV kiosk permits read-only focus_split_pane_delta.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    let _ = kiosk
        .workspace
        .splits
        .split_pane(srx_kit::PaneSplitAxis::Horizontal);
    let kp1 = kiosk.workspace.splits.focused_pane_id;
    assert!(kiosk.focus_split_pane_delta(true).is_ok());
    assert_ne!(kiosk.workspace.splits.focused_pane_id, kp1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase33_multi_diff_toggle_file_timeline_and_scm_graph_filter() {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-zed-p33b-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("main.rs"), "pub fn main() {}\n");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    // 1. Multi-file diff toggle switches SingleFile <-> MultiFile and updates selected_files.
    assert_eq!(
        view.shell.ide().multi_diff.layout,
        crate::ide::DiffViewLayout::SingleFile
    );
    assert!(
        view.execute_palette_action("diff: toggle multi-file")
            .is_ok()
    );
    assert_eq!(
        view.shell.ide().multi_diff.layout,
        crate::ide::DiffViewLayout::MultiFile
    );
    assert!(
        view.execute_palette_action("diff: toggle multi-file")
            .is_ok()
    );
    assert_eq!(
        view.shell.ide().multi_diff.layout,
        crate::ide::DiffViewLayout::SingleFile
    );
    assert_eq!(view.shell.ide().multi_diff.selected_files, vec!["main.rs"]);

    // 2. Unified file timeline merges zed_delta ops and local history snapshots.
    let _ = view.zed_delta.record_edit_op(
        crate::zed_delta::UiDeltaAuthor::Human("local-peer".to_owned()),
        "main.rs",
        1,
        1,
        0,
        "Initial tweak",
        false,
    );
    assert!(view.execute_palette_action("timeline: refresh").is_ok());
    let entries = view.shell.ide().timeline.entries();
    assert!(entries.len() >= 2);
    assert!(
        entries
            .iter()
            .any(|e| e.source == crate::ide::TimelineSource::GitCommit)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.source == crate::ide::TimelineSource::LocalHistory)
    );

    // 3. SCM commit graph filtering via editor_line_buf and clearing when empty.
    view.shell.ide_mut().scm_graph.set_commits(vec![
        crate::ide::ScmGraphCommit {
            oid: "aaa111".to_owned(),
            parents: vec!["bbb222".to_owned()],
            refs: vec!["HEAD".to_owned()],
            author: "Alice".to_owned(),
            short_message: "feat: add parser".to_owned(),
            lane: 0,
        },
        crate::ide::ScmGraphCommit {
            oid: "bbb222".to_owned(),
            parents: Vec::new(),
            refs: vec!["main".to_owned()],
            author: "Bob".to_owned(),
            short_message: "fix: clippy".to_owned(),
            lane: 0,
        },
    ]);
    view.editor_line_buf = "parser".to_owned();
    assert!(view.execute_palette_action("scm: filter graph").is_ok());
    assert_eq!(view.shell.ide().scm_graph.visible_commits().len(), 1);
    view.editor_line_buf.clear();
    assert!(view.execute_palette_action("scm: filter graph").is_ok());
    assert_eq!(view.shell.ide().scm_graph.visible_commits().len(), 2);

    // 4. All three are read-only view/filter operations safe on TV kiosk.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("main.rs").is_ok());
    assert!(
        kiosk
            .execute_palette_action("diff: toggle multi-file")
            .is_ok()
    );
    assert!(kiosk.execute_palette_action("timeline: refresh").is_ok());
    assert!(kiosk.execute_palette_action("scm: filter graph").is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_sublime_wave5t_arithmetic_unwrap_sort_length_trim_pop_cursor_and_copy()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5t-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/demo.rs"), "(12 + 30) / 2")?;
    std::fs::write(
        dir.join("src/para.txt"),
        "one two\nthree   four\n\nfive\nsix\n",
    )?;
    std::fs::write(dir.join("src/len.txt"), "bb\na\nccc\naa\n")?;
    std::fs::write(dir.join("src/trim.txt"), "  alpha\n\tbeta\ngamma\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/demo.rs")?;

    // 1. Evaluate inline arithmetic expression and multi-cursor formula.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: doc.buffer.len_chars(),
            preferred_col: None,
        });
        doc.sync_cursor_line_col_from_state();
    }
    assert!(
        view.execute_palette_action("editor: evaluate arithmetic")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("21")
    );
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.buffer = srx_editor::RopeBuffer::from_str("10\n20\n30");
        let mut c = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(0),
            head: srx_editor::CharOffset(2),
            preferred_col: None,
        });
        c.add_cursor(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(3),
            head: srx_editor::CharOffset(5),
            preferred_col: None,
        });
        c.add_cursor(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(6),
            head: srx_editor::CharOffset(8),
            preferred_col: None,
        });
        doc.cursors = c;
    }
    assert!(view.evaluate_arithmetic(Some("x * 2 + i"))?);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("20\n41\n62")
    );

    // 2. Pop last cursor drops secondary cursor cleanly.
    assert!(
        view.execute_palette_action("editor: pop last cursor")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(2)
    );

    // 3. Copy file name and relative path.
    assert_eq!(view.copy_active_file_name()?, "demo.rs");
    assert_eq!(view.copy_active_file_path(true)?, "src/demo.rs");

    // 4. Unwrap paragraph, sort by length, trim leading whitespace.
    view.open_workspace_file("src/para.txt")?;
    assert!(
        view.execute_palette_action("editor: unwrap paragraph")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("one two three four\n\nfive six\n")
    );
    view.open_workspace_file("src/len.txt")?;
    assert!(
        view.execute_palette_action("editor: sort lines by length")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("a\naa\nbb\nccc\n")
    );
    view.open_workspace_file("src/trim.txt")?;
    assert!(
        view.execute_palette_action("editor: trim leading whitespace")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d
                .buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok())
            .as_deref(),
        Some("alpha\nbeta\ngamma\n")
    );

    // 5. TV kiosk blocks evaluate_arithmetic and trim_leading_whitespace.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/demo.rs")?;
    assert!(matches!(
        kiosk.evaluate_arithmetic(None),
        Err(SurfaceError::TvKioskReadOnly)
    ));
    assert!(matches!(
        kiosk.trim_leading_whitespace(),
        Err(SurfaceError::TvKioskReadOnly)
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase34_snippet_tab_trigger_and_named_lookup() {
    let dir = std::env::temp_dir().join(format!("srx-zed-phase34-snip-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("main.rs"), "log\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());
    view.imported_sublime_snippets.clear();
    view.zed_delta.snippets.add(srx_kit::ZedSnippetEntry {
        name: "Rust Function".to_owned(),
        prefixes: vec!["fn".to_owned()],
        body: "fn ${1:name}() {\n    $0\n}".to_owned(),
        description: Some("Function stub".to_owned()),
    });
    view.zed_delta.snippets.add(srx_kit::ZedSnippetEntry {
        name: "Trace Info".to_owned(),
        prefixes: vec!["log".to_owned()],
        body: "tracing::info!(\"${1:msg}\");".to_owned(),
        description: Some("Info log".to_owned()),
    });

    // Cursor immediately after "log" trigger expands Zed snippet on Tab and records Delta op.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.move_cursor_col(3);
    }
    let ops_before = view.zed_delta.ops().len();
    assert_eq!(view.try_expand_sublime_snippet_at_cursor(), Ok(true));
    let text = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert!(text.contains("tracing::info!(\"msg\");"), "got: {text}");
    assert!(
        !text.starts_with("log"),
        "trigger should be replaced: {text}"
    );
    assert!(view.zed_delta.ops().len() > ops_before);

    // Named/prefix lookup inserts the second/specified snippet instead of always `.first()`.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.move_cursor_line(1);
        doc.move_cursor_line_boundary(false, false);
    }
    assert!(
        view.execute_palette_action("editor: insert snippet:fn")
            .is_ok()
    );
    let text2 = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert!(text2.contains("fn name()"), "got: {text2}");

    // Case-insensitive name lookup works, unknown and control chars fail.
    assert!(view.insert_zed_snippet_by_query(Some("trace info")).is_ok());
    assert!(
        view.execute_palette_action("editor: insert snippet:missing")
            .is_err()
    );
    assert!(
        view.insert_zed_snippet_by_query(Some("bad\x07name"))
            .is_err()
    );

    // TV kiosk mode rejects snippet expansion and insertion.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("main.rs").is_ok());
    assert_eq!(
        kiosk.try_expand_sublime_snippet_at_cursor(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.insert_zed_snippet_by_query(Some("fn")),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase34_named_layouts_save_restore_delete() {
    let dir = std::env::temp_dir().join(format!("srx-zed-phase34-layouts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    // Save layout A: focus mode (sidebars/bottom closed, centered enabled).
    view.sidebar_collapsed = true;
    view.inspector_open = false;
    view.terminal_drawer_open = false;
    view.centered_layout_enabled = true;
    assert!(view.execute_palette_action("layout: save:focus").is_ok());

    // Save layout B: debug mode (sidebars/bottom open on DebugConsole, centered disabled).
    view.sidebar_collapsed = false;
    view.inspector_open = true;
    view.terminal_drawer_open = true;
    view.bottom_drawer_tab = srx_kit::BottomPanelTab::DebugConsole;
    view.centered_layout_enabled = false;
    assert!(view.execute_palette_action("layout: save:debug").is_ok());

    // Restore focus layout and verify all 5 live fields + IdeWorkbenchController sync.
    assert!(view.execute_palette_action("layout: restore:focus").is_ok());
    assert!(view.sidebar_collapsed);
    assert!(!view.inspector_open);
    assert!(!view.terminal_drawer_open);
    assert!(view.centered_layout_enabled);
    assert!(!view.shell.ide().secondary_sidebar.visible);
    assert!(!view.shell.ide().bottom_panel.visible);
    assert!(view.shell.ide().centered_layout.enabled);

    // Restore debug layout and verify bottom panel tab too.
    assert!(view.execute_palette_action("layout: restore:debug").is_ok());
    assert!(!view.sidebar_collapsed);
    assert!(view.inspector_open);
    assert!(view.terminal_drawer_open);
    assert_eq!(
        view.bottom_drawer_tab,
        srx_kit::BottomPanelTab::DebugConsole
    );
    assert!(!view.centered_layout_enabled);
    assert!(view.shell.ide().secondary_sidebar.visible);
    assert!(view.shell.ide().bottom_panel.visible);
    assert_eq!(
        view.shell.ide().bottom_panel.active_tab,
        srx_kit::BottomPanelTab::DebugConsole
    );
    assert!(!view.shell.ide().centered_layout.enabled);

    // Delete focus layout; subsequent restore fails.
    assert!(view.execute_palette_action("layout: delete:focus").is_ok());
    assert!(
        view.execute_palette_action("layout: restore:focus")
            .is_err()
    );

    // Reject control chars in layout name and reject mutations in TV kiosk mode.
    assert!(view.save_named_layout(Some("bad\x07layout")).is_err());
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(
        kiosk.save_named_layout(Some("tv")),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.restore_named_layout(Some("tv")),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.delete_named_layout(Some("tv")),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase35_dap_watch_breakpoint_and_console_controls() {
    let dir = std::env::temp_dir().join(format!("srx-zed-phase35-dap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("main.rs"), "line1\nline2\nline3\nline4\nline5\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("main.rs").is_ok());

    let bp1 = view
        .zed_dap
        .add_breakpoint(
            "main.rs",
            2,
            crate::zed_runtime::DapBreakpointKind::Line,
            false,
        )
        .unwrap_or(0);
    let bp2 = view
        .zed_dap
        .add_breakpoint(
            "main.rs",
            4,
            crate::zed_runtime::DapBreakpointKind::Line,
            false,
        )
        .unwrap_or(0);
    assert!(bp1 > 0 && bp2 > 0);

    // Jump to breakpoint #2 places cursor at 0-based line 3.
    assert!(
        view.execute_palette_action(&format!("debug: jump breakpoint:{bp2}"))
            .is_ok()
    );
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(3)
    );

    // Toggle, remove, and clear breakpoints.
    assert_eq!(view.toggle_dap_breakpoint_by_id(bp1), Ok(false));
    assert!(
        view.execute_palette_action(&format!("debug: remove breakpoint:{bp1}"))
            .is_ok()
    );
    assert_eq!(view.zed_dap.breakpoints().len(), 1);
    assert!(
        view.execute_palette_action("debug: clear breakpoints")
            .is_ok()
    );
    assert!(view.zed_dap.breakpoints().is_empty());

    // Add/evaluate and remove watch expression.
    assert!(view.evaluate_dap_watch("count").is_ok());
    assert_eq!(view.zed_dap.watch().len(), 1);
    assert!(
        view.execute_palette_action("debug: remove watch:count")
            .is_ok()
    );
    assert!(view.zed_dap.watch().is_empty());
    assert!(
        view.execute_palette_action("debug: remove watch:count")
            .is_err()
    );

    // Clear console.
    view.zed_dap.push_console_line("hello debug");
    assert!(!view.zed_dap.console().is_empty());
    assert!(view.execute_palette_action("debug: clear console").is_ok());
    assert!(view.zed_dap.console().is_empty());

    // TV kiosk allows read-only breakpoint jump, blocks mutations.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("main.rs").is_ok());
    let kbp = kiosk
        .zed_dap
        .add_breakpoint(
            "main.rs",
            3,
            crate::zed_runtime::DapBreakpointKind::Line,
            false,
        )
        .unwrap_or(0);
    assert!(kiosk.jump_to_dap_breakpoint(kbp).is_ok());
    assert_eq!(
        kiosk.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(2)
    );
    assert_eq!(
        kiosk.toggle_dap_breakpoint_by_id(kbp),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.remove_dap_breakpoint(kbp),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.evaluate_dap_watch("count"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("debug: clear breakpoints"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("debug: clear console"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zed_phase35_repl_cell_navigation_clear_and_revoke_trust() {
    let dir = std::env::temp_dir().join(format!("srx-zed-phase35-repl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    let script = "# %% Setup\nlet x = 1;\n# %% Compute\nlet y = x + 2;\n// %% Plot\ny\n";
    assert!(std::fs::write(dir.join("cells.rs"), script).is_ok());

    let ranges = crate::zed_runtime::list_repl_cell_ranges(script);
    assert_eq!(ranges.len(), 3);
    assert_eq!(ranges[0].start_line_0based, 0);
    assert_eq!(ranges[0].title, "Setup");
    assert_eq!(ranges[1].start_line_0based, 2);
    assert_eq!(ranges[1].title, "Compute");
    assert_eq!(ranges[2].start_line_0based, 4);
    assert_eq!(ranges[2].title, "Plot");

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("cells.rs").is_ok());
    // Forward cell navigation wraps cleanly: 0 -> 2 -> 4 -> 0.
    assert_eq!(view.jump_to_repl_cell(true), Ok(3));
    assert_eq!(view.jump_to_repl_cell(true), Ok(5));
    assert_eq!(view.jump_to_repl_cell(true), Ok(1));
    // Backward wraps to last cell: 0 -> 4.
    assert_eq!(view.jump_to_repl_cell(false), Ok(5));

    // Grant trust, queue cell, clear outputs keeps trust intact.
    assert!(view.execute_palette_action("repl: grant trust").is_ok());
    assert!(view.execute_palette_action("repl: run cell").is_ok());
    assert_eq!(view.zed_repl.cells().len(), 1);
    assert!(view.execute_palette_action("repl: clear outputs").is_ok());
    assert!(view.zed_repl.cells().is_empty());
    assert!(matches!(
        view.zed_repl.trust,
        crate::zed_runtime::ReplTrustState::Trusted { .. }
    ));

    // Revoke trust resets trust state and blocks run cell.
    assert!(view.execute_palette_action("repl: revoke trust").is_ok());
    assert_eq!(
        view.zed_repl.trust,
        crate::zed_runtime::ReplTrustState::Untrusted
    );
    assert!(view.execute_palette_action("repl: run cell").is_err());

    // TV kiosk permits read-only cell navigation, rejects clear/revoke mutations.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("cells.rs").is_ok());
    assert_eq!(kiosk.jump_to_repl_cell(true), Ok(3));
    assert_eq!(
        kiosk.execute_palette_action("repl: clear outputs"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("repl: revoke trust"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_sublime_wave5u_shuffle_word_brackets_codecs_and_kiosk()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5u-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/wave5u.txt"), "alpha\nbeta\ngamma\ndelta\n")?;
    std::fs::write(dir.join("src/codec.txt"), "café & <x>")?;
    std::fs::write(dir.join("src/bad.txt"), "%%%")?;
    std::fs::write(dir.join("src/word.txt"), "foo (hello_world) bar")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    // 1. Shuffle lines via palette.
    view.open_workspace_file("src/wave5u.txt")?;
    assert!(view.execute_palette_action("editor: shuffle lines").is_ok());
    let shuffled = active_text(&view);
    assert_ne!(shuffled, "alpha\nbeta\ngamma\ndelta\n");
    let mut lines: Vec<&str> = shuffled.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines, vec!["alpha", "beta", "delta", "gamma"]);

    let select_all = |v: &mut SharbhDesktopView| {
        if let Some(doc) = v.workspace.active_doc.as_mut() {
            doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: doc.buffer.len_chars(),
                preferred_col: None,
            });
            doc.sync_cursor_line_col_from_state();
        }
    };

    // 2. Base64, URL, HTML round-trip via palette.
    view.open_workspace_file("src/codec.txt")?;
    select_all(&mut view);
    assert!(view.execute_palette_action("editor: encode base64").is_ok());
    assert_ne!(active_text(&view), "café & <x>");
    select_all(&mut view);
    assert!(view.execute_palette_action("editor: decode base64").is_ok());
    assert_eq!(active_text(&view), "café & <x>");

    select_all(&mut view);
    assert!(view.execute_palette_action("editor: url encode").is_ok());
    select_all(&mut view);
    assert!(view.execute_palette_action("editor: url decode").is_ok());
    assert_eq!(active_text(&view), "café & <x>");

    select_all(&mut view);
    assert!(view.execute_palette_action("editor: html encode").is_ok());
    assert_eq!(active_text(&view), "café &amp; &lt;x&gt;");
    select_all(&mut view);
    assert!(view.execute_palette_action("editor: html decode").is_ok());
    assert_eq!(active_text(&view), "café & <x>");

    // 3. Invalid Base64 decode leaves text unchanged.
    view.open_workspace_file("src/bad.txt")?;
    select_all(&mut view);
    assert!(!view.transform_text_codec(srx_editor::TextCodecOp::Base64Decode)?);
    assert_eq!(active_text(&view), "%%%");

    // 4. Expand selection to word and brackets via Sublime command dispatch.
    view.open_workspace_file("src/word.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(8),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.dispatch_sublime_command_id("editor.expand_selection_to_word")?);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].ordered())
            .map(|(a, b)| (a.0, b.0)),
        Some((5, 16))
    );
    assert!(view.dispatch_sublime_command_id("editor.expand_selection_to_brackets")?);

    // 5. TV kiosk blocks mutations.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/wave5u.txt")?;
    assert_eq!(
        kiosk.transform_text_codec(srx_editor::TextCodecOp::Base64Encode),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.sort_lines(srx_editor::LinePermuteOp::Shuffle),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave5v_cases_json_word_count_and_core_dispatch()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5v-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/case.txt"), "httpServer")?;
    std::fs::write(dir.join("src/json.txt"), "hi \"q\"\n")?;
    std::fs::write(dir.join("src/wc.txt"), "one two\nthree four")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/case.txt")?;
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(
        view.execute_palette_action("editor: screaming snake case")
            .is_ok()
    );
    assert_eq!(active_text(&view), "HTTP_SERVER");
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(view.execute_palette_action("editor: dot case").is_ok());
    assert_eq!(active_text(&view), "http.server");

    view.open_workspace_file("src/json.txt")?;
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(view.execute_palette_action("editor: json escape").is_ok());
    assert_eq!(active_text(&view), "hi \\\"q\\\"\\n");
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(view.execute_palette_action("editor: json unescape").is_ok());
    assert_eq!(active_text(&view), "hi \"q\"\n");

    view.open_workspace_file("src/wc.txt")?;
    assert!(view.execute_palette_action("editor: word count").is_ok());
    assert_eq!(
        view.status_message,
        "Document: 4 words, 18 chars, 2 lines, 18 bytes"
    );

    assert!(view.dispatch_sublime_command_id("editor.add_cursor_below")?);
    assert!(view.dispatch_sublime_command_id("editor.collapse_cursors")?);
    assert!(view.dispatch_sublime_command_id("editor.clear_bookmarks")?);
    assert!(view.dispatch_sublime_command_id("editor.insert_line_after")?);
    assert!(view.dispatch_sublime_command_id("editor.undo")?);
    assert!(view.dispatch_sublime_command_id("editor.redo")?);
    assert!(view.dispatch_sublime_command_id("editor.word_count")?);

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/wc.txt")?;
    assert_eq!(kiosk.word_count_active_doc()?.words, 4);
    assert_eq!(
        kiosk.transform_text_codec(srx_editor::TextCodecOp::JsonEscape),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.transform_case(srx_editor::CaseTransform::ScreamingSnake),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase36_test_explorer_discover_filter_jump_and_run() {
    let dir = std::env::temp_dir().join(format!("srx-zed-phase36-tests-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    let src = "#[test]\nfn test_alpha() {\n    assert_eq!(1, 1);\n}\n\n#[test]\nfn test_beta() {\n    assert_eq!(2, 2);\n}\n";
    assert!(std::fs::write(dir.join("sample.rs"), src).is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(view.open_workspace_file("sample.rs").is_ok());
    assert!(view.execute_palette_action("tests: discover").is_ok());
    assert_eq!(view.shell.subsystems().tests.visible_cases().len(), 2);

    // Mark test_beta as Failed and verify filtering + jump.
    let beta_id = "sample.rs::test_beta";
    view.shell
        .subsystems_mut()
        .tests
        .upsert_case(srx_editor::TestCaseNode {
            id: beta_id.to_owned(),
            suite: "sample".to_owned(),
            name: "test_beta".to_owned(),
            file_path: "sample.rs".to_owned(),
            line: 7,
            status: srx_editor::TestCaseStatus::Failed,
            duration_ms: 12,
        });
    assert!(view.execute_palette_action("tests: filter failed").is_ok());
    assert_eq!(view.shell.subsystems().tests.visible_cases().len(), 1);
    assert!(view.execute_palette_action("tests: filter all").is_ok());
    assert_eq!(view.shell.subsystems().tests.visible_cases().len(), 2);
    assert!(
        view.execute_palette_action(&format!("tests: jump:{beta_id}"))
            .is_ok()
    );
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(6)
    );

    // Running fails closed until workspace is trusted, then succeeds.
    assert!(
        view.execute_palette_action(&format!("tests: run:{beta_id}"))
            .is_err()
    );
    assert!(view.execute_palette_action("tests: run all").is_err());
    assert!(view.zed_delta.grant_workspace_trust(false).is_ok());
    assert!(
        view.execute_palette_action(&format!("tests: run:{beta_id}"))
            .is_ok()
    );
    assert!(view.execute_palette_action("tests: run failed").is_ok());
    assert!(view.execute_palette_action("tests: run all").is_ok());

    // TV kiosk allows discover and jump, blocks run.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.open_workspace_file("sample.rs").is_ok());
    assert!(kiosk.execute_palette_action("tests: discover").is_ok());
    assert!(
        kiosk
            .execute_palette_action(&format!("tests: jump:{beta_id}"))
            .is_ok()
    );
    assert_eq!(
        kiosk.execute_palette_action(&format!("tests: run:{beta_id}")),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("tests: run all"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn minimal_phase2_canvas_default_postures_zone0_pierce_and_dormant() {
    let dir = std::env::temp_dir().join(format!("srx-minimal-p2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let cfg_path = dir.join("config.toml");

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.attach_user_surface_config_path(cfg_path.clone());

    // Default posture is pure-canvas at Dormant0Hz with hidden bars.
    assert_eq!(
        view.workbench_surface_cfg.chrome_posture,
        srx_kit::ChromePosture::Canvas
    );
    assert!(view.workbench_surface_cfg.tabs_auto_hide);
    assert!(view.workbench_surface_cfg.status_bar_auto_hide);
    assert_eq!(
        view.tab_strip.visibility,
        srx_kit::TabStripVisibility::AutoHide
    );
    let policy = view.resolved_chrome_policy();
    assert_eq!(policy.effective_posture, srx_kit::ChromePosture::Canvas);
    assert!(policy.mask.hide_top_bar);
    assert!(policy.mask.hide_status_bar);
    assert!(!policy.zone0_pierced);
    assert_eq!(view.active_pacing_tier(), PacingTier::Dormant0Hz);

    // Status-bar peek toggles without mutating persisted surface config.
    assert!(!view.status_bar_peek_open);
    view.toggle_status_bar_peek();
    assert!(view.status_bar_peek_open);
    assert!(view.workbench_surface_cfg.status_bar_auto_hide);
    view.toggle_status_bar_peek();
    assert!(!view.status_bar_peek_open);

    // Posture changes round-trip cleanly through config.toml.
    assert_eq!(
        view.set_chrome_posture(srx_kit::ChromePosture::Quiet),
        Ok(srx_kit::ChromePosture::Quiet)
    );
    assert_eq!(
        view.resolved_chrome_policy().effective_posture,
        srx_kit::ChromePosture::Quiet
    );
    assert!(!view.workbench_surface_cfg.tabs_auto_hide);
    assert!(!view.workbench_surface_cfg.status_bar_auto_hide);

    assert_eq!(
        view.set_chrome_posture(srx_kit::ChromePosture::Pinned),
        Ok(srx_kit::ChromePosture::Pinned)
    );
    let mut reloaded = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    reloaded.attach_user_surface_config_path(cfg_path.clone());
    assert_eq!(
        reloaded.workbench_surface_cfg.chrome_posture,
        srx_kit::ChromePosture::Pinned
    );
    assert!(!reloaded.workbench_surface_cfg.status_bar_auto_hide);

    // Switch back to Canvas and verify Zone-0 conditions pierce unconditionally.
    assert_eq!(
        view.set_chrome_posture(srx_kit::ChromePosture::Canvas),
        Ok(srx_kit::ChromePosture::Canvas)
    );
    let mut live = view.shell.live_state().clone();
    live.pending_approval_count = 1;
    view.apply_daemon_snapshot(live.clone());
    assert!(view.resolved_chrome_policy().zone0_pierced);

    live.pending_approval_count = 0;
    view.apply_daemon_snapshot(live);
    view.approval_capsule_open = true;
    assert!(view.resolved_chrome_policy().zone0_pierced);
    view.approval_capsule_open = false;

    view.chat_egress_tier = srx_proto::EgressTier::InternetRelay;
    assert!(view.resolved_chrome_policy().zone0_pierced);
    assert_ne!(
        view.resolved_chrome_policy().pin_reasons
            & srx_kit::Zone0PinReason::CloudEgressActive.bit(),
        0
    );

    // Distraction-Free toggles via ZenModeState canvas override.
    assert!(view.toggle_distraction_free().unwrap_or(false));
    assert!(view.distraction_free);
    assert!(!view.toggle_distraction_free().unwrap_or(true));
    assert!(!view.distraction_free);

    // TV kiosk locks out ChromePosture mutations and status-bar peek.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.set_chrome_posture(srx_kit::ChromePosture::Pinned),
        Err(SurfaceError::TvKioskReadOnly)
    );
    kiosk.toggle_status_bar_peek();
    assert!(!kiosk.status_bar_peek_open);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gpui_sublime_wave5w_rot13_hex_reverse_dups_quotes_whitespace_and_bookmarks()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5w-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/codec.txt"), "Hello")?;
    std::fs::write(dir.join("src/lines.txt"), "Foo\nbar\nfoo\nbar\nbaz\n")?;
    std::fs::write(dir.join("src/q.txt"), "let s = \"hi\";")?;
    std::fs::write(dir.join("src/ws.txt"), "  a   \tb\n")?;
    std::fs::write(dir.join("src/bm.txt"), "l0\nl1\nl2\nl3")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/codec.txt")?;
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(view.execute_palette_action("editor: rot13").is_ok());
    assert_eq!(active_text(&view), "Uryyb");
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(view.execute_palette_action("editor: hex encode").is_ok());
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(view.execute_palette_action("editor: hex decode").is_ok());
    assert_eq!(active_text(&view), "Uryyb");
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(view.execute_palette_action("editor: reverse chars").is_ok());
    assert_eq!(active_text(&view), "byyrU");

    view.open_workspace_file("src/lines.txt")?;
    assert!(
        view.execute_palette_action("editor: unique lines case insensitive")
            .is_ok()
    );
    assert_eq!(active_text(&view), "Foo\nbar\nbaz\n");
    assert!(view.execute_palette_action("file: revert").is_ok());
    assert!(
        view.execute_palette_action("editor: keep duplicate lines")
            .is_ok()
    );
    assert_eq!(active_text(&view), "bar\n");

    view.open_workspace_file("src/q.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(10),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.execute_palette_action("editor: cycle quotes").is_ok());
    assert_eq!(active_text(&view), "let s = 'hi';");

    view.open_workspace_file("src/ws.txt")?;
    assert!(
        view.execute_palette_action("editor: collapse whitespace")
            .is_ok()
    );
    assert_eq!(active_text(&view), "  a b\n");

    view.open_workspace_file("src/bm.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let b1 = doc.buffer.line_byte_range(1).ok_or("line 1 missing")?.start;
        let b3 = doc.buffer.line_byte_range(3).ok_or("line 3 missing")?.start;
        let _ = doc.session.bookmarks.toggle(b1);
        let _ = doc.session.bookmarks.toggle(b3);
    }
    assert!(
        view.execute_palette_action("editor: invert bookmarks")
            .is_ok()
    );
    assert!(
        view.execute_palette_action("editor: delete bookmarked lines")
            .is_ok()
    );
    assert_eq!(active_text(&view), "l1\nl3");

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/q.txt")?;
    assert_eq!(kiosk.cycle_quotes(), Err(SurfaceError::TvKioskReadOnly));
    assert_eq!(
        kiosk.collapse_whitespace(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.delete_bookmarked_lines(),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave5x_cases_sorts_unwrap_toggle_selections_bookmarks_and_bol_eol()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5x-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/case.txt"), "myCool_name")?;
    std::fs::write(dir.join("src/len.txt"), "a\nbbb\ncc\n")?;
    std::fs::write(dir.join("src/num.txt"), "10 x\nalpha\n-2 y\n3 z\n")?;
    std::fs::write(dir.join("src/adj.txt"), "a\na\nb\na\na\n")?;
    std::fs::write(dir.join("src/wrap.txt"), "(hello)")?;
    std::fs::write(dir.join("src/tog.txt"), "enabled")?;
    std::fs::write(dir.join("src/sels.txt"), "cherry a bb")?;
    std::fs::write(dir.join("src/bm.txt"), "l0\nl1\nl2\nl3")?;
    std::fs::write(dir.join("src/bol.txt"), "abcdef")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/case.txt")?;
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(
        view.execute_palette_action("editor: convert to path case")
            .is_ok()
    );
    assert_eq!(active_text(&view), "my/cool/name");
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(
        view.execute_palette_action("editor: convert to sentence case")
            .is_ok()
    );
    assert_eq!(active_text(&view), "My cool name");
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(
        view.execute_palette_action("editor: convert to train case")
            .is_ok()
    );
    assert_eq!(active_text(&view), "My-Cool-Name");

    view.open_workspace_file("src/len.txt")?;
    assert!(
        view.execute_palette_action("editor: sort lines by length descending")
            .is_ok()
    );
    assert_eq!(active_text(&view), "bbb\ncc\na\n");

    view.open_workspace_file("src/num.txt")?;
    assert!(
        view.execute_palette_action("editor: sort lines numeric")
            .is_ok()
    );
    assert_eq!(active_text(&view), "-2 y\n3 z\n10 x\nalpha\n");

    view.open_workspace_file("src/adj.txt")?;
    assert!(
        view.execute_palette_action("editor: unique adjacent lines")
            .is_ok()
    );
    assert_eq!(active_text(&view), "a\nb\na\n");

    view.open_workspace_file("src/wrap.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(3),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(
        view.execute_palette_action("editor: unwrap delimiters")
            .is_ok()
    );
    assert_eq!(active_text(&view), "hello");

    view.open_workspace_file("src/tog.txt")?;
    assert!(view.execute_palette_action("editor: toggle word").is_ok());
    assert_eq!(active_text(&view), "disabled");

    view.open_workspace_file("src/sels.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState {
            primary: 0,
            selections: vec![
                srx_editor::CursorSelection {
                    anchor: srx_editor::CharOffset(0),
                    head: srx_editor::CharOffset(6),
                    preferred_col: None,
                },
                srx_editor::CursorSelection {
                    anchor: srx_editor::CharOffset(7),
                    head: srx_editor::CharOffset(8),
                    preferred_col: None,
                },
                srx_editor::CursorSelection {
                    anchor: srx_editor::CharOffset(9),
                    head: srx_editor::CharOffset(11),
                    preferred_col: None,
                },
            ],
        };
        doc.sync_cursor_line_col_from_state();
    }
    assert!(
        view.execute_palette_action("editor: sort selections")
            .is_ok()
    );
    assert_eq!(active_text(&view), "a bb cherry");
    assert!(
        view.execute_palette_action("editor: reverse selections")
            .is_ok()
    );
    assert_eq!(active_text(&view), "cherry bb a");

    view.open_workspace_file("src/bm.txt")?;
    assert_eq!(view.delete_unbookmarked_lines()?, 0);
    assert_eq!(active_text(&view), "l0\nl1\nl2\nl3");
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let b0 = doc.buffer.line_byte_range(0).ok_or("line 0 missing")?.start;
        let b2 = doc.buffer.line_byte_range(2).ok_or("line 2 missing")?.start;
        let _ = doc.session.bookmarks.toggle(b0);
        let _ = doc.session.bookmarks.toggle(b2);
    }
    assert!(
        view.execute_palette_action("editor: delete unbookmarked lines")
            .is_ok()
    );
    assert_eq!(active_text(&view), "l0\nl2");

    view.open_workspace_file("src/bol.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(
            srx_editor::CharOffset(3),
        ));
        doc.sync_cursor_line_col_from_state();
    }
    assert!(view.dispatch_sublime_command_id("editor.delete_to_bol")?);
    assert_eq!(active_text(&view), "def");
    assert!(view.dispatch_sublime_command_id("editor.delete_to_eol")?);
    assert_eq!(active_text(&view), "");

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/wrap.txt")?;
    assert_eq!(
        kiosk.unwrap_delimiters(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(kiosk.toggle_word(), Err(SurfaceError::TvKioskReadOnly));
    assert_eq!(
        kiosk.sort_selections(false),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.delete_unbookmarked_lines(),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase37_remote_targeted_connect_port_lifecycle_and_remove() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    assert!(
        view.execute_palette_action("remote: connect:ssh:prod-1")
            .is_ok()
    );
    assert!(
        view.execute_palette_action("remote: connect:wsl:ubuntu")
            .is_ok()
    );
    assert_eq!(view.zed_remote.sessions().len(), 2);
    let wsl = view.zed_remote.sessions().iter().find(|s| s.id == "ubuntu");
    assert_eq!(
        wsl.map(|s| (s.kind, s.transport.as_str())),
        Some((crate::zed_runtime::RemoteTargetKind::Wsl2Vsock, "vsock"))
    );

    // DevContainer fails closed until workspace trust is granted.
    assert!(
        view.execute_palette_action("remote: connect:devcontainer:devbox")
            .is_err()
    );
    assert!(view.zed_delta.grant_workspace_trust(false).is_ok());
    assert!(
        view.execute_palette_action("remote: connect:devcontainer:devbox")
            .is_ok()
    );

    // Forward and unforward port on targeted session.
    assert!(
        view.execute_palette_action("remote: forward:prod-1:3000")
            .is_ok()
    );
    assert_eq!(
        view.zed_remote
            .sessions()
            .iter()
            .find(|s| s.id == "prod-1")
            .map(|s| s.forwarded_ports.clone()),
        Some(vec![3000])
    );
    assert!(
        view.execute_palette_action("remote: unforward:prod-1:3000")
            .is_ok()
    );
    assert!(
        view.execute_palette_action("remote: unforward:prod-1:3000")
            .is_err()
    );

    // Disconnect and remove targeted session.
    assert!(
        view.execute_palette_action("remote: disconnect:prod-1")
            .is_ok()
    );
    assert!(view.execute_palette_action("remote: remove:prod-1").is_ok());
    assert!(view.zed_remote.sessions().iter().all(|s| s.id != "prod-1"));

    // TV kiosk rejects all mutating remote actions.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.execute_palette_action("remote: connect:ssh:tv"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("remote: disconnect:tv"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("remote: forward:tv:3000"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("remote: unforward:tv:3000"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("remote: remove:tv"),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn zed_phase37_wasi_extensions_targeted_and_bulk_controls() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    assert!(
        view.execute_palette_action("extensions: install:rust-analyzer@0.3.2")
            .is_ok()
    );
    assert!(
        view.execute_palette_action("extensions: install:harper-ls@0.2.0")
            .is_ok()
    );
    assert_eq!(view.zed_extensions.extensions().len(), 2);

    // Toggle only harper-ls.
    assert!(
        view.execute_palette_action("extensions: toggle:harper-ls")
            .is_ok()
    );
    assert!(
        view.zed_extensions
            .extensions()
            .iter()
            .find(|e| e.id == "rust-analyzer")
            .is_some_and(|e| e.enabled)
    );
    assert!(
        view.zed_extensions
            .extensions()
            .iter()
            .find(|e| e.id == "harper-ls")
            .is_some_and(|e| !e.enabled)
    );

    // Bulk disable/enable all.
    assert!(
        view.execute_palette_action("extensions: disable all")
            .is_ok()
    );
    assert!(view.zed_extensions.extensions().iter().all(|e| !e.enabled));
    assert!(
        view.execute_palette_action("extensions: enable all")
            .is_ok()
    );
    assert!(view.zed_extensions.extensions().iter().all(|e| e.enabled));

    // Targeted uninstall and unknown ID rejection.
    assert!(
        view.execute_palette_action("extensions: uninstall:rust-analyzer")
            .is_ok()
    );
    assert_eq!(view.zed_extensions.extensions().len(), 1);
    assert_eq!(view.zed_extensions.extensions()[0].id, "harper-ls");
    assert!(
        view.execute_palette_action("extensions: toggle:missing")
            .is_err()
    );
    assert!(
        view.execute_palette_action("extensions: uninstall:missing")
            .is_err()
    );

    // TV kiosk rejects all WASI mutations.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.execute_palette_action("extensions: install:harper-ls@0.2.0"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("extensions: toggle:harper-ls"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("extensions: uninstall:harper-ls"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("extensions: enable all"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("extensions: disable all"),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn zed_phase38_collab_channel_peer_screenshare_and_relay_lifecycle() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    // Self-hosted relay configuration allows valid URLs and rejects proprietary clouds.
    assert!(
        view.execute_palette_action("collab: set relay:https://relay.internal.example/v1")
            .is_ok()
    );
    assert!(
        view.execute_palette_action("collab: set relay:https://zed.dev/ws")
            .is_err()
    );
    assert!(
        view.execute_palette_action("collab: set relay:https://delta.dev/ws")
            .is_err()
    );

    // Channel create, select, delete shifts active channel cleanly.
    assert!(
        view.execute_palette_action("collab: create channel:Backend")
            .is_ok()
    );
    assert!(
        view.execute_palette_action("collab: create channel:Release")
            .is_ok()
    );
    assert!(
        view.execute_palette_action("collab: select channel:backend")
            .is_ok()
    );
    assert_eq!(
        view.zed_collab.active_channel_id.as_deref(),
        Some("backend")
    );
    assert!(
        view.execute_palette_action("collab: delete channel:backend")
            .is_ok()
    );
    assert_eq!(
        view.zed_collab.active_channel_id.as_deref(),
        Some("release")
    );

    // Peer follow and removal clears following_peer.
    assert!(
        view.zed_collab
            .upsert_peer_presence(crate::zed_collab::UiPeerPresence {
                peer_id: "peer-a".to_owned(),
                display_name: "Alice".to_owned(),
                doc_path: "src/main.rs".to_owned(),
                line: 1,
                col: 1,
                muted: false,
                deafened: false,
            })
            .is_ok()
    );
    assert!(view.execute_palette_action("collab: follow:peer-a").is_ok());
    assert_eq!(view.zed_collab.following_peer.as_deref(), Some("peer-a"));
    assert!(
        view.execute_palette_action("collab: remove peer:peer-a")
            .is_ok()
    );
    assert_eq!(view.zed_collab.following_peer, None);

    // Screen share requires an active call and toggles cleanly.
    assert!(
        view.execute_palette_action("collab: toggle screen share")
            .is_err()
    );
    assert!(view.zed_collab.join_call(false).is_ok());
    assert!(
        view.execute_palette_action("collab: toggle screen share")
            .is_ok()
    );
    assert!(view.zed_collab.screen_share_active);
    assert!(
        view.execute_palette_action("collab: toggle screen share")
            .is_ok()
    );
    assert!(!view.zed_collab.screen_share_active);

    // TV kiosk rejects mutating collab actions.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.execute_palette_action("collab: set relay:https://relay.internal.example/v1"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("collab: delete channel:release"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("collab: remove peer:peer-a"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("collab: toggle screen share"),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn zed_phase38_delta_worktree_delete_comment_reopen_rewind_and_trust_revoke() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    // Trust grant and revoke stay synchronized between ZedDeltaWorkbench and shell.
    assert!(view.zed_delta.grant_workspace_trust(false).is_ok());
    view.shell.set_workspace_trusted(true);
    assert!(view.zed_delta.workspace_trusted);
    assert!(view.shell.workspace_trusted());
    assert!(view.execute_palette_action("zed: revoke trust").is_ok());
    assert!(!view.zed_delta.workspace_trusted);
    assert!(!view.shell.workspace_trusted());

    // Fork named worktree, rewind to op #0, refuse deleting vwt-main, delete active fork.
    assert!(
        view.execute_palette_action("delta: fork:exp-branch")
            .is_ok()
    );
    let forked_id = view.zed_delta.active_worktree_id.clone();
    assert_ne!(forked_id, "vwt-main");
    assert!(view.execute_palette_action("delta: rewind:0").is_ok());
    assert!(view.execute_palette_action("delta: rewind:999999").is_err());
    assert!(
        view.execute_palette_action("delta: rewind:not-a-num")
            .is_err()
    );
    assert!(
        view.execute_palette_action("delta: delete worktree:vwt-main")
            .is_err()
    );
    assert!(
        view.execute_palette_action(&format!("delta: delete worktree:{forked_id}"))
            .is_ok()
    );
    assert_eq!(view.zed_delta.active_worktree_id, "vwt-main");

    // Review comment resolve and reopen cycle via dynamic palette actions.
    let cid = view
        .zed_delta
        .add_comment("src/main.rs", 1, "alice", "check error path", false)
        .unwrap_or(0);
    assert!(cid > 0);
    assert_eq!(view.zed_delta.open_comments_for_active_thread().len(), 1);
    assert!(
        view.execute_palette_action(&format!("delta: resolve:{cid}"))
            .is_ok()
    );
    assert_eq!(view.zed_delta.open_comments_for_active_thread().len(), 0);
    assert!(
        view.execute_palette_action(&format!("delta: reopen:{cid}"))
            .is_ok()
    );
    assert_eq!(view.zed_delta.open_comments_for_active_thread().len(), 1);

    // TV kiosk rejects all mutating Slice 38B actions.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.execute_palette_action("zed: revoke trust"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("delta: fork:exp"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("delta: delete worktree:vwt-2"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("delta: rewind:0"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("delta: reopen:1"),
        Err(SurfaceError::TvKioskReadOnly)
    );
}

#[test]
fn gpui_sublime_wave5y_json_unicode_ansi_lines_suffix_align_and_copy_bookmarks()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5y-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/data.json"), "{\"b\":1,\"a\":2}")?;
    std::fs::write(dir.join("src/uni.txt"), "caf\u{00E9} \u{1F600}")?;
    std::fs::write(dir.join("src/ansi.txt"), "\x1b[32mok\x1b[0m")?;
    std::fs::write(dir.join("src/lines.txt"), "  alpha  \n  100px  \n")?;
    std::fs::write(dir.join("src/suf.txt"), "x = 1\ny = 2,\n")?;
    std::fs::write(dir.join("src/eq.txt"), "a = 1\nlong_key = 2\n")?;
    std::fs::write(dir.join("src/col.txt"), "x: i32\nlong_name: String\n")?;
    std::fs::write(dir.join("src/bm.txt"), "l0\nl1\nl2\n")?;
    std::fs::write(dir.join("src/sec.txt"), "sk-1234567890abcdefghijklmnop\n")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/data.json")?;
    assert!(
        view.execute_palette_action("editor: json sort keys")
            .is_ok()
    );
    assert_eq!(active_text(&view), "{\n  \"a\": 2,\n  \"b\": 1\n}");
    assert!(view.execute_palette_action("editor: json minify").is_ok());
    assert_eq!(active_text(&view), "{\"a\":2,\"b\":1}");
    assert!(view.execute_palette_action("editor: json pretty").is_ok());
    assert!(active_text(&view).contains("\n  \"a\": 2"));

    view.open_workspace_file("src/uni.txt")?;
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(
        view.execute_palette_action("editor: unicode escape")
            .is_ok()
    );
    assert_eq!(active_text(&view), "caf\\u00E9 \\uD83D\\uDE00");
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(
        view.execute_palette_action("editor: unicode unescape")
            .is_ok()
    );
    assert_eq!(active_text(&view), "caf\u{00E9} \u{1F600}");

    view.open_workspace_file("src/ansi.txt")?;
    assert!(view.execute_palette_action("editor: strip ansi").is_ok());
    assert_eq!(active_text(&view), "ok");

    view.open_workspace_file("src/lines.txt")?;
    assert!(view.execute_palette_action("editor: trim lines").is_ok());
    assert_eq!(active_text(&view), "alpha\n100px\n");
    assert!(view.execute_palette_action("editor: number lines").is_ok());
    assert_eq!(active_text(&view), "1. alpha\n2. 100px\n");
    assert!(
        view.execute_palette_action("editor: strip line numbers")
            .is_ok()
    );
    assert_eq!(active_text(&view), "alpha\n100px\n");

    view.open_workspace_file("src/suf.txt")?;
    assert!(view.execute_palette_action("editor: select all").is_ok());
    assert!(
        view.execute_palette_action("editor: toggle trailing comma")
            .is_ok()
    );
    assert_eq!(active_text(&view), "x = 1,\ny = 2\n");
    assert!(
        view.execute_palette_action("editor: toggle trailing semicolon")
            .is_ok()
    );
    assert_eq!(active_text(&view), "x = 1,;\ny = 2;\n");

    view.open_workspace_file("src/eq.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.align_on_equals")?);
    assert_eq!(active_text(&view), "a        = 1\nlong_key = 2\n");

    view.open_workspace_file("src/col.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.align_on_colon")?);
    assert_eq!(active_text(&view), "x        : i32\nlong_name: String\n");

    view.open_workspace_file("src/bm.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let b0 = doc.buffer.line_byte_range(0).ok_or("line 0 missing")?.start;
        let b2 = doc.buffer.line_byte_range(2).ok_or("line 2 missing")?.start;
        let _ = doc.session.bookmarks.toggle(b0);
        let _ = doc.session.bookmarks.toggle(b2);
    }
    assert!(
        view.execute_palette_action("editor: copy bookmarked lines")
            .is_ok()
    );
    assert_eq!(
        view.editor_clipboard.as_ref().map(|c| c.text.as_str()),
        Some("l0\nl2")
    );

    view.open_workspace_file("src/sec.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let b0 = doc.buffer.line_byte_range(0).ok_or("line 0 missing")?.start;
        let _ = doc.session.bookmarks.toggle(b0);
    }
    assert_eq!(
        view.copy_bookmarked_lines(),
        Err(SurfaceError::SecretBlocked)
    );

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/eq.txt")?;
    assert_eq!(
        kiosk.toggle_line_suffix(','),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.align_on_delimiter('='),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn minimal_canvas_turn0_hint_chip_visibility_dismiss_and_kiosk_guard() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let _ = view.set_chrome_posture(srx_kit::ChromePosture::Canvas);
    let policy = view.resolved_chrome_policy();
    assert!(view.should_show_canvas_turn0_hint(&policy, false));
    assert!(!view.should_show_canvas_turn0_hint(&policy, true));

    // Pinned posture hides the turn-0 hint chip.
    let _ = view.set_chrome_posture(srx_kit::ChromePosture::Pinned);
    let pinned_policy = view.resolved_chrome_policy();
    assert!(!view.should_show_canvas_turn0_hint(&pinned_policy, false));

    // Discovering Alt+S retires the turn-0 hint permanently.
    let _ = view.set_chrome_posture(srx_kit::ChromePosture::Canvas);
    let canvas_policy = view.resolved_chrome_policy();
    view.toggle_status_bar_peek();
    assert!(view.canvas_hint_dismissed);
    assert!(!view.should_show_canvas_turn0_hint(&canvas_policy, false));
    view.toggle_status_bar_peek();
    assert!(!view.should_show_canvas_turn0_hint(&canvas_policy, false));

    // Explicit dismiss hides hint permanently.
    let mut fresh = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let _ = fresh.set_chrome_posture(srx_kit::ChromePosture::Canvas);
    let fresh_policy = fresh.resolved_chrome_policy();
    assert!(fresh.should_show_canvas_turn0_hint(&fresh_policy, false));
    fresh.dismiss_canvas_turn0_hint();
    assert!(!fresh.should_show_canvas_turn0_hint(&fresh_policy, false));

    // First chat turn hides hint even if not manually dismissed.
    let mut turn1 = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let _ = turn1.set_chrome_posture(srx_kit::ChromePosture::Canvas);
    let turn1_policy = turn1.resolved_chrome_policy();
    assert!(turn1.should_show_canvas_turn0_hint(&turn1_policy, false));
    turn1.chat_timeline.push_delta("turn 1");
    assert!(!turn1.should_show_canvas_turn0_hint(&turn1_policy, false));

    // TV kiosk never displays the turn-0 hint chip.
    let kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    let kiosk_policy = kiosk.resolved_chrome_policy();
    assert!(!kiosk.should_show_canvas_turn0_hint(&kiosk_policy, false));
}

#[test]
fn gpui_sublime_wave5z_quote_join_split_codecs_selections_brackets_and_cut_bookmarks()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave5z-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/lines.txt"), "alpha\nbeta\n")?;
    std::fs::write(dir.join("src/lines_single.txt"), "alpha\nbeta\n")?;
    std::fs::write(dir.join("src/slug.txt"), "Hello, World! v2")?;
    std::fs::write(dir.join("src/regex.txt"), "a.b+(c)?")?;
    std::fs::write(dir.join("src/b64.txt"), "foo+bar/baz=")?;
    std::fs::write(dir.join("src/sel.txt"), " foo  bar  foo ")?;
    std::fs::write(dir.join("src/br.txt"), "fn(a)")?;
    std::fs::write(dir.join("src/bm.txt"), "l0\nl1\nl2\n")?;
    std::fs::write(
        dir.join("src/sec.txt"),
        "sk-1234567890abcdefghijklmnop\nkeep\n",
    )?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/lines.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.quote_lines_double")?);
    assert_eq!(active_text(&view), "\"alpha\"\n\"beta\"\n");
    assert!(view.dispatch_sublime_command_id("editor.join_lines_comma")?);
    assert_eq!(active_text(&view), "\"alpha\", \"beta\"\n");
    assert!(view.dispatch_sublime_command_id("editor.split_lines_on_comma")?);
    assert_eq!(active_text(&view), "\"alpha\"\n\"beta\"\n");

    // `open_file` keeps unsaved edits, so re-opening `lines.txt` would still hold the double
    // quotes from above. Use a fresh file so this step single-quotes plain lines, as intended.
    view.open_workspace_file("src/lines_single.txt")?;
    assert!(
        view.execute_palette_action("editor: quote lines single")
            .is_ok()
    );
    assert_eq!(active_text(&view), "'alpha'\n'beta'\n");

    view.open_workspace_file("src/slug.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.slugify")?);
    assert_eq!(active_text(&view), "hello-world-v2");
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.blake3_hash")?);
    assert_eq!(active_text(&view).len(), 64);

    view.open_workspace_file("src/regex.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.execute_palette_action("editor: regex escape").is_ok());
    assert_eq!(active_text(&view), r"a\.b\+\(c\)\?");

    view.open_workspace_file("src/b64.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.encode_base64url")?);
    let enc = active_text(&view);
    assert!(!enc.contains('=') && !enc.contains('+') && !enc.contains('/'));
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.decode_base64url")?);
    assert_eq!(active_text(&view), "foo+bar/baz=");

    view.open_workspace_file("src/sel.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(5),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(5),
                head: srx_editor::CharOffset(10),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(10),
                head: srx_editor::CharOffset(15),
                preferred_col: None,
            },
        ];
        doc.cursors.primary = 0;
    }
    assert_eq!(view.trim_selections()?, 3);
    assert_eq!(view.unique_selections()?, 1);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(2)
    );

    view.open_workspace_file("src/br.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(3),
            head: srx_editor::CharOffset(4),
            preferred_col: None,
        }];
    }
    assert!(view.dispatch_sublime_command_id("editor.cycle_brackets")?);
    assert_eq!(active_text(&view), "fn[a]");
    assert!(
        view.execute_palette_action("editor: cycle brackets")
            .is_ok()
    );
    assert_eq!(active_text(&view), "fn{a}");
    assert!(view.dispatch_sublime_command_id("editor.cycle_brackets")?);
    assert_eq!(active_text(&view), "fn(a)");

    view.open_workspace_file("src/bm.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let b1 = doc.buffer.line_byte_range(1).ok_or("line 1 missing")?.start;
        let _ = doc.session.bookmarks.toggle(b1);
    }
    assert_eq!(view.cut_bookmarked_lines()?, 1);
    assert_eq!(active_text(&view), "l0\nl2\n");
    assert_eq!(
        view.editor_clipboard.as_ref().map(|c| c.text.as_str()),
        Some("l1")
    );

    view.open_workspace_file("src/sec.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        let b0 = doc.buffer.line_byte_range(0).ok_or("line 0 missing")?.start;
        let _ = doc.session.bookmarks.toggle(b0);
    }
    assert_eq!(
        view.cut_bookmarked_lines(),
        Err(SurfaceError::SecretBlocked)
    );
    assert!(active_text(&view).contains("sk-1234567890"));

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/br.txt")?;
    assert_eq!(kiosk.cycle_brackets(), Err(SurfaceError::TvKioskReadOnly));
    assert_eq!(
        kiosk.cut_bookmarked_lines(),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave6a_unquote_split_markdown_codecs_drop_rotate_and_wrap()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave6a-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/q.txt"), "\"a\\\"b\"\n'c'\n")?;
    std::fs::write(dir.join("src/ws.txt"), "one  two\tthree\n")?;
    std::fs::write(dir.join("src/md.txt"), "alpha\nbeta\n")?;
    std::fs::write(dir.join("src/sh.txt"), "it's ok")?;
    std::fs::write(dir.join("src/html.txt"), "<b title=\"1>2\">hi</b>!")?;
    std::fs::write(dir.join("src/nws.txt"), "  a\t\t b\n c  ")?;
    std::fs::write(dir.join("src/qs.txt"), "?b=2&a=hi")?;
    std::fs::write(dir.join("src/rot.txt"), "one two three")?;
    std::fs::write(dir.join("src/wrap.txt"), "foo")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/q.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.unquote_lines")?);
    assert_eq!(active_text(&view), "a\"b\nc\n");

    view.open_workspace_file("src/ws.txt")?;
    assert!(
        view.execute_palette_action("editor: split lines on whitespace")
            .is_ok()
    );
    assert_eq!(active_text(&view), "one\ntwo\nthree\n");

    view.open_workspace_file("src/md.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.toggle_bullet_list")?);
    assert_eq!(active_text(&view), "- alpha\n- beta\n");
    assert!(view.dispatch_sublime_command_id("editor.toggle_bullet_list")?);
    assert_eq!(active_text(&view), "alpha\nbeta\n");
    assert!(view.dispatch_sublime_command_id("editor.toggle_todo_checkbox")?);
    assert_eq!(active_text(&view), "- [ ] alpha\n- [ ] beta\n");
    assert!(view.dispatch_sublime_command_id("editor.toggle_todo_checkbox")?);
    assert_eq!(active_text(&view), "- [x] alpha\n- [x] beta\n");
    assert!(view.dispatch_sublime_command_id("editor.toggle_todo_checkbox")?);
    assert_eq!(active_text(&view), "alpha\nbeta\n");

    view.open_workspace_file("src/sh.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.shell_quote")?);
    assert_eq!(active_text(&view), "'it'\\''s ok'");

    view.open_workspace_file("src/html.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.strip_html_tags")?);
    assert_eq!(active_text(&view), "hi!");

    view.open_workspace_file("src/nws.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.normalize_whitespace")?);
    assert_eq!(active_text(&view), "a b c");

    view.open_workspace_file("src/qs.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.query_string_to_json")?);
    assert!(active_text(&view).contains("\"a\": \"hi\""));
    assert!(view.dispatch_sublime_command_id("editor.json_to_query_string")?);
    assert_eq!(active_text(&view), "a=hi&b=2");

    view.open_workspace_file("src/rot.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(0),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(3),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(4),
                head: srx_editor::CharOffset(7),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(8),
                head: srx_editor::CharOffset(13),
                preferred_col: None,
            },
        ];
        doc.cursors.primary = 0;
    }
    assert_eq!(view.drop_empty_selections(), 1);
    assert!(view.dispatch_sublime_command_id("editor.rotate_selections_forward")?);
    assert_eq!(active_text(&view), "three one two");
    assert!(view.dispatch_sublime_command_id("editor.rotate_selections_backward")?);
    assert_eq!(active_text(&view), "one two three");

    view.open_workspace_file("src/wrap.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.wrap_with_parens")?);
    assert_eq!(active_text(&view), "(foo)");
    assert!(
        view.execute_palette_action("editor: wrap with brackets")
            .is_ok()
    );
    assert_eq!(active_text(&view), "([foo])");
    assert!(view.dispatch_sublime_command_id("editor.wrap_with_braces")?);
    assert_eq!(active_text(&view), "([{foo}])");
    assert!(view.dispatch_sublime_command_id("editor.wrap_with_backticks")?);
    assert_eq!(active_text(&view), "([{`foo`}])");

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/rot.txt")?;
    assert_eq!(
        kiosk.rotate_selections(true),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.wrap_selections('(', ')'),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

// ---------------------------------------------------------------------------
// FIX 3 (task/fix-lsp-stale-text): LSP position-dependent requests must send
// the current buffer text first, in order, and must not apply a reply after
// the text or active file changed. A content-sensitive mock daemon records the
// text it last received and computes its format edit (a marker at end-of-doc)
// from THAT text, so a stale server view lands the edit in the wrong place.
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn eod_edit(text: &str, tag: &str) -> srx_proto::LspTextEditDto {
    // End-of-document position computed from the text the mock server holds, so a stale view
    // places the edit in the wrong spot of the live buffer.
    let last_line = text.split('\n').count().saturating_sub(1);
    let last_col: usize = text
        .split('\n')
        .next_back()
        .unwrap_or("")
        .chars()
        .map(char::len_utf16)
        .sum();
    let pos = srx_proto::LspPosDto {
        line: u32::try_from(last_line).unwrap_or(u32::MAX),
        character: u32::try_from(last_col).unwrap_or(u32::MAX),
    };
    srx_proto::LspTextEditDto {
        range: srx_proto::LspRangeDto {
            start: pos,
            end: pos,
        },
        new_text: format!("/*{tag} len={}*/", text.len()),
    }
}

#[cfg(unix)]
struct MockDaemon {
    docs: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
    /// While > 0, the next didOpen/didChange is rejected and not stored, to model a failed sync.
    fail_syncs: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Every didOpen and didChange the server received, in order, with its version. Lets a test
    /// check that a document is opened once and that its versions strictly increase.
    log: std::sync::Arc<std::sync::Mutex<Vec<MockSyncMsg>>>,
}

#[cfg(unix)]
#[derive(Clone)]
struct MockSyncMsg {
    kind: &'static str, // "open" or "change"
    uri: String,
    version: i32,
}

/// Returns `true` and decrements when the counter is above zero, to consume one forced failure.
#[cfg(unix)]
fn take_forced_failure(counter: &std::sync::atomic::AtomicUsize) -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    let mut n = counter.load(SeqCst);
    while n > 0 {
        match counter.compare_exchange_weak(n, n - 1, SeqCst, SeqCst) {
            Ok(_) => return true,
            Err(cur) => n = cur,
        }
    }
    false
}

#[cfg(unix)]
fn spawn_fmt_mock_daemon(state_dir: std::path::PathBuf) -> MockDaemon {
    use srx_proto::{
        CMD_LSP_CODE_ACTIONS, CMD_LSP_DID_CHANGE, CMD_LSP_DID_OPEN, CMD_LSP_FORMAT, CMD_LSP_RENAME,
        CMD_LSP_START, FrameFlags, KIND_CLIENT_HELLO, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope,
        ServerHello, SocketPlane, StreamSeqTracker, read_wire_frame, write_wire_frame,
    };
    let docs: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let fail_syncs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let log: std::sync::Arc<std::sync::Mutex<Vec<MockSyncMsg>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    // Last version the server accepted per open document, to enforce strictly increasing versions.
    let versions: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, i32>>> =
        std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let sock_path = state_dir.join("client.sock");
    let _ = std::fs::remove_file(&sock_path);
    let listener = std::os::unix::net::UnixListener::bind(&sock_path)
        .unwrap_or_else(|e| panic!("bind mock daemon socket: {e}"));
    let docs_ret = std::sync::Arc::clone(&docs);
    let fail_ret = std::sync::Arc::clone(&fail_syncs);
    let log_ret = std::sync::Arc::clone(&log);
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let docs = std::sync::Arc::clone(&docs);
            let fail_syncs = std::sync::Arc::clone(&fail_syncs);
            let log = std::sync::Arc::clone(&log);
            let versions = std::sync::Arc::clone(&versions);
            std::thread::spawn(move || {
                let mut stream = conn;
                let mut recv_seq = StreamSeqTracker::new();
                let Ok((_h, hello)) = read_wire_frame(&mut stream, true, &mut recv_seq) else {
                    return;
                };
                if hello.kind != KIND_CLIENT_HELLO {
                    return;
                }
                let sh = ServerHello {
                    negotiated: ProtoVersion::CURRENT,
                    daemon_nonce: [3u8; 32],
                    requires_reconnect_mac: false,
                    session_caps: 0,
                };
                let sh_bytes = postcard::to_allocvec(&sh).unwrap_or_default();
                let sh_env = RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: KIND_SERVER_HELLO,
                    body_bytes: sh_bytes,
                    ext_bytes: Vec::new(),
                };
                if write_wire_frame(
                    &mut stream,
                    SocketPlane::Client,
                    FrameFlags::empty(),
                    0,
                    &sh_env,
                    true,
                )
                .is_err()
                {
                    return;
                }
                if read_wire_frame(&mut stream, true, &mut recv_seq).is_err() {
                    return;
                }
                let mut send_seq = 1u64;
                while let Ok((_hdr, env)) = read_wire_frame(&mut stream, false, &mut recv_seq) {
                    let body: Vec<u8> = match env.kind {
                        CMD_LSP_START => {
                            let language_id =
                                serde_json::from_slice::<srx_proto::LspStartReq>(&env.body_bytes)
                                    .map(|r| r.language_id)
                                    .unwrap_or_else(|_| "rust".to_owned());
                            let resp = srx_proto::LspStartResp {
                                language_id,
                                hover: true,
                                definition: true,
                                completion: true,
                                formatting: true,
                                pull_diagnostics: false,
                            };
                            serde_json::to_vec(&resp).unwrap_or_default()
                        }
                        CMD_LSP_DID_OPEN => {
                            let ack = serde_json::to_vec(&srx_proto::LspAckResp { ok: true })
                                .unwrap_or_default();
                            if take_forced_failure(&fail_syncs) {
                                b"null".to_vec() // invalid LspAckResp -> client sees Err
                            } else if let Ok(req) =
                                serde_json::from_slice::<srx_proto::LspDidOpenReq>(&env.body_bytes)
                            {
                                log.lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .push(MockSyncMsg {
                                        kind: "open",
                                        uri: req.uri.clone(),
                                        version: req.version,
                                    });
                                let already_open = docs
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .contains_key(&req.uri);
                                if already_open {
                                    // The LSP spec forbids a second didOpen for an open document
                                    // (rust-analyzer errors). Refuse it.
                                    b"null".to_vec()
                                } else {
                                    docs.lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .insert(req.uri.clone(), req.text);
                                    versions
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .insert(req.uri, req.version);
                                    ack
                                }
                            } else {
                                ack
                            }
                        }
                        CMD_LSP_DID_CHANGE => {
                            let ack = serde_json::to_vec(&srx_proto::LspAckResp { ok: true })
                                .unwrap_or_default();
                            if take_forced_failure(&fail_syncs) {
                                b"null".to_vec() // invalid LspAckResp -> client sees Err
                            } else if let Ok(req) = serde_json::from_slice::<
                                srx_proto::LspDidChangeReq,
                            >(&env.body_bytes)
                            {
                                log.lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .push(MockSyncMsg {
                                        kind: "change",
                                        uri: req.uri.clone(),
                                        version: req.version,
                                    });
                                let is_open = docs
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .contains_key(&req.uri);
                                if !is_open {
                                    // A restarted server no longer holds the file; srx-index
                                    // forwards the didChange without reopening, so the text lands
                                    // nowhere until a fresh didOpen arrives. Ack, store nothing.
                                    ack
                                } else {
                                    let last = versions
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .get(&req.uri)
                                        .copied()
                                        .unwrap_or(0);
                                    if req.version <= last {
                                        // didChange versions must strictly increase. Refuse a
                                        // stale or repeated version.
                                        b"null".to_vec()
                                    } else {
                                        docs.lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                                            .insert(req.uri.clone(), req.text);
                                        versions
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                                            .insert(req.uri, req.version);
                                        ack
                                    }
                                }
                            } else {
                                ack
                            }
                        }
                        CMD_LSP_FORMAT => {
                            let uri =
                                serde_json::from_slice::<srx_proto::LspFormatReq>(&env.body_bytes)
                                    .map(|r| r.uri)
                                    .unwrap_or_default();
                            let text = docs
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get(&uri)
                                .cloned()
                                .unwrap_or_default();
                            let resp = srx_proto::LspFormatResp {
                                edits: vec![eod_edit(&text, "FMT_END")],
                            };
                            serde_json::to_vec(&resp).unwrap_or_default()
                        }
                        CMD_LSP_RENAME => {
                            let new_name =
                                serde_json::from_slice::<srx_proto::LspRenameReq>(&env.body_bytes)
                                    .map(|r| r.new_name)
                                    .unwrap_or_default();
                            // The control case ("NOOP") returns no edits, like a server with
                            // nothing to rename. Otherwise rename every document the server holds,
                            // each from ITS stored text, so a stale view misplaces the edit.
                            let files: Vec<srx_proto::LspFileEditsDto> =
                                if new_name.contains("NOOP") {
                                    Vec::new()
                                } else {
                                    let snap: Vec<(String, String)> = docs
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .iter()
                                        .map(|(k, v)| (k.clone(), v.clone()))
                                        .collect();
                                    snap.into_iter()
                                        .map(|(uri, text)| srx_proto::LspFileEditsDto {
                                            uri,
                                            edits: vec![eod_edit(&text, "RENAME")],
                                        })
                                        .collect()
                                };
                            let resp = srx_proto::LspRenameResp { files };
                            serde_json::to_vec(&resp).unwrap_or_default()
                        }
                        CMD_LSP_CODE_ACTIONS => {
                            let uri = serde_json::from_slice::<srx_proto::LspCodeActionsReq>(
                                &env.body_bytes,
                            )
                            .map(|r| r.uri)
                            .unwrap_or_default();
                            let text = docs
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get(&uri)
                                .cloned()
                                .unwrap_or_default();
                            let resp = srx_proto::LspCodeActionsResp {
                                actions: vec![srx_proto::LspCodeActionDto {
                                    title: "Insert end marker".to_owned(),
                                    kind: Some("refactor".to_owned()),
                                    is_preferred: true,
                                    edits: vec![srx_proto::LspFileEditsDto {
                                        uri,
                                        edits: vec![eod_edit(&text, "CA")],
                                    }],
                                }],
                            };
                            serde_json::to_vec(&resp).unwrap_or_default()
                        }
                        _ => b"{}".to_vec(),
                    };
                    let reply = RpcEnvelope {
                        proto_version: ProtoVersion::CURRENT,
                        kind: env.kind,
                        body_bytes: body,
                        ext_bytes: Vec::new(),
                    };
                    if write_wire_frame(
                        &mut stream,
                        SocketPlane::Client,
                        FrameFlags::RESPONSE,
                        send_seq,
                        &reply,
                        false,
                    )
                    .is_err()
                    {
                        break;
                    }
                    send_seq = send_seq.saturating_add(1);
                }
            });
        }
    });
    MockDaemon {
        docs: docs_ret,
        fail_syncs: fail_ret,
        log: log_ret,
    }
}

#[cfg(unix)]
fn lsp_active_full_text(view: &SharbhDesktopView) -> String {
    view.workspace
        .active_doc
        .as_ref()
        .map(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .unwrap_or_default()
        })
        .unwrap_or_default()
}

#[cfg(unix)]
fn lsp_start_mock_server(view: &mut SharbhDesktopView) {
    view.execute_palette_action("lsp: start server")
        .unwrap_or_else(|e| panic!("lsp start: {e}"));
    for _ in 0..400 {
        view.drain_daemon_worker_responses();
        if view.active_lsp_languages.contains("rust") {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("mock LSP server did not start: {}", view.status_message);
}

#[cfg(unix)]
#[test]
fn lsp_format_after_paste_desyncs_server_text_and_misplaces_edit() {
    let dir = std::env::temp_dir().join(format!("srx-lsp-stale-paste-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    let state = dir.join("state");
    std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    std::fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    std::fs::write(ws.join("lib.rs"), "LINE0\nLINE1\n").unwrap_or_else(|e| panic!("write: {e}"));
    let _mock = spawn_fmt_mock_daemon(state.clone());

    let mut view = SharbhDesktopView::with_workspace_deferred(
        Some(state.clone()),
        Some(ws.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open: {e}"));
    lsp_start_mock_server(&mut view); // server now holds T0 = "LINE0\nLINE1\n" (len 12)

    // Paste "ZZZZ\n" at the start -> T1 = "ZZZZ\nLINE0\nLINE1\n" (len 17). Paste sends NO didChange.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
        doc.cursor_col = 0;
        doc.sync_cursor_state_from_line_col();
    }
    view.paste_editor_clipboard(Some("ZZZZ\n"))
        .unwrap_or_else(|e| panic!("paste: {e}"));
    assert_eq!(lsp_active_full_text(&view), "ZZZZ\nLINE0\nLINE1\n");

    view.execute_palette_action("lsp: format document")
        .unwrap_or_else(|e| panic!("format: {e}"));
    let mut applied = false;
    for _ in 0..400 {
        view.drain_daemon_worker_responses();
        if lsp_active_full_text(&view).contains("FMT_END") {
            applied = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let result = lsp_active_full_text(&view);
    assert!(
        applied,
        "format edit never applied: {}",
        view.status_message
    );
    // CORRECT (post-fix) behaviour: the server was told the current text (len 17) before the
    // request, so the end-of-document marker lands at the true end of the current buffer.
    assert!(
        result.contains("len=17"),
        "LSP server formatted STALE text; expected current length 17, got: {result:?}"
    );
    assert!(
        result.trim_end().ends_with("/*FMT_END len=17*/"),
        "format marker landed in the WRONG place (stale positions), got: {result:?}"
    );
}

#[cfg(unix)]
#[test]
fn lsp_format_after_newline_desyncs_server_text_and_misplaces_edit() {
    let dir = std::env::temp_dir().join(format!("srx-lsp-stale-nl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    let state = dir.join("state");
    std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    std::fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    std::fs::write(ws.join("lib.rs"), "LINE0\nLINE1\n").unwrap_or_else(|e| panic!("write: {e}"));
    let _mock = spawn_fmt_mock_daemon(state.clone());

    let mut view = SharbhDesktopView::with_workspace_deferred(
        Some(state.clone()),
        Some(ws.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open: {e}"));
    lsp_start_mock_server(&mut view); // server holds T0 (len 12)

    // Insert a line at the start (newline edit) -> no didChange sent.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
        doc.cursor_col = 0;
        doc.sync_cursor_state_from_line_col();
    }
    view.insert_line(true)
        .unwrap_or_else(|e| panic!("insert_line: {e}"));
    let t1_len = lsp_active_full_text(&view).len();

    view.execute_palette_action("lsp: format document")
        .unwrap_or_else(|e| panic!("format: {e}"));
    let mut applied = false;
    for _ in 0..400 {
        view.drain_daemon_worker_responses();
        if lsp_active_full_text(&view).contains("FMT_END") {
            applied = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let result = lsp_active_full_text(&view);
    assert!(
        applied,
        "format edit never applied: {}",
        view.status_message
    );
    assert!(
        result.contains(&format!("len={t1_len}")),
        "LSP server formatted STALE text; expected current length {t1_len}, got: {result:?}"
    );
    assert!(
        result.trim_end().ends_with("*/"),
        "format marker landed in the WRONG place (stale positions), got: {result:?}"
    );
}

#[cfg(unix)]
#[test]
fn lsp_format_reply_dropped_when_buffer_changed_since_request() {
    let dir = std::env::temp_dir().join(format!("srx-lsp-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    let state = dir.join("state");
    std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    std::fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    std::fs::write(ws.join("lib.rs"), "LINE0\nLINE1\n").unwrap_or_else(|e| panic!("write: {e}"));
    let _mock = spawn_fmt_mock_daemon(state.clone());

    let mut view = SharbhDesktopView::with_workspace_deferred(
        Some(state.clone()),
        Some(ws.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open: {e}"));
    lsp_start_mock_server(&mut view);

    // Dispatch format, then change the buffer BEFORE the reply is applied.
    view.execute_palette_action("lsp: format document")
        .unwrap_or_else(|e| panic!("format: {e}"));
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
        doc.cursor_col = 0;
        doc.sync_cursor_state_from_line_col();
    }
    view.paste_editor_clipboard(Some("LATE\n"))
        .unwrap_or_else(|e| panic!("paste: {e}"));

    for _ in 0..200 {
        view.drain_daemon_worker_responses();
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let result = lsp_active_full_text(&view);
    assert!(
        !result.contains("FMT_END"),
        "stale format reply was applied after the buffer changed since the request: {result:?}"
    );
}

// ---------------------------------------------------------------------------
// FIX 3 (extension): rename and code actions also write the buffer through
// server-computed positions. They must sync the current text of every open
// document first, in order, and must not apply a reply after any touched
// document changed. The content-sensitive mock places its edit at the end of
// the text it holds, so a stale view misplaces the edit.
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn lsp_doc_text(view: &SharbhDesktopView, rel: &str) -> String {
    if let Some(d) = view
        .workspace
        .active_doc
        .as_ref()
        .filter(|d| d.rel_path == rel)
    {
        return d
            .buffer
            .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
            .unwrap_or_default();
    }
    view.workspace
        .open_docs
        .get(rel)
        .map(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .unwrap_or_default()
        })
        .unwrap_or_default()
}

#[cfg(unix)]
fn lsp_set_cursor(view: &mut SharbhDesktopView, line: usize, col: usize) {
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = line;
        doc.cursor_col = col;
        doc.sync_cursor_state_from_line_col();
    }
}

#[cfg(unix)]
fn drain_until<F: Fn(&SharbhDesktopView) -> bool>(view: &mut SharbhDesktopView, done: F) {
    for _ in 0..400 {
        view.drain_daemon_worker_responses();
        if done(view) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(unix)]
fn rename_settled(view: &SharbhDesktopView) -> bool {
    let s = &view.status_message;
    s.starts_with("Prepared")
        || s.contains("rename blocked")
        || s.contains("rename failed")
        || s.contains("rename skipped")
        || s.contains("rename not started")
}

#[cfg(unix)]
fn lsp_fix3_view(tag: &str) -> (SharbhDesktopView, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("srx-lsp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    let state = dir.join("state");
    std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    std::fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    std::fs::write(ws.join("lib.rs"), "LINE0\nLINE1\n").unwrap_or_else(|e| panic!("write: {e}"));
    std::fs::write(ws.join("mod.rs"), "M0\nM1\n").unwrap_or_else(|e| panic!("write: {e}"));
    let view = SharbhDesktopView::with_workspace_deferred(
        Some(state),
        Some(ws),
        false,
        ThemeId::SharbhDark,
        false,
    );
    (view, dir)
}

#[cfg(unix)]
#[test]
fn lsp_rename_after_paste_desyncs_server_text_and_misplaces_edit() {
    let (mut view, dir) = lsp_fix3_view("rename-paste");
    let _mock = spawn_fmt_mock_daemon(dir.join("state"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open: {e}"));
    lsp_start_mock_server(&mut view); // server holds lib.rs T0 (len 12)

    lsp_set_cursor(&mut view, 0, 0);
    view.paste_editor_clipboard(Some("ZZZZ\n"))
        .unwrap_or_else(|e| panic!("paste: {e}")); // lib.rs -> len 17, no didChange
    view.workspace.sync_active_doc_into_map();
    lsp_set_cursor(&mut view, 1, 0); // on LINE0

    view.execute_palette_action("lsp: rename")
        .unwrap_or_else(|e| panic!("rename: {e}"));
    drain_until(&mut view, rename_settled);
    let result = lsp_doc_text(&view, "lib.rs");
    // CORRECT (post-fix): the server was told the current text (len 17) first, so the marker
    // lands at the true end of the current buffer.
    assert!(
        result.contains("len=17"),
        "rename used STALE server text; expected current length 17, got: {result:?} (status {})",
        view.status_message
    );
    assert!(
        result.trim_end().ends_with("/*RENAME len=17*/"),
        "rename edit landed in the WRONG place (stale positions), got: {result:?}"
    );
}

#[cfg(unix)]
#[test]
fn lsp_rename_syncs_other_open_unsaved_file_before_request() {
    let (mut view, dir) = lsp_fix3_view("rename-2files");
    let _mock = spawn_fmt_mock_daemon(dir.join("state"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open lib: {e}"));
    lsp_start_mock_server(&mut view);
    view.open_workspace_file("mod.rs")
        .unwrap_or_else(|e| panic!("open mod: {e}")); // active = mod.rs, server holds M T0 (len 6)

    lsp_set_cursor(&mut view, 0, 0);
    view.paste_editor_clipboard(Some("ZZZZ\n"))
        .unwrap_or_else(|e| panic!("paste: {e}")); // mod.rs -> "ZZZZ\nM0\nM1\n" (len 11), no didChange
    view.workspace.sync_active_doc_into_map();
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("reopen lib: {e}")); // active = lib.rs, mod.rs (edited) now open
    lsp_set_cursor(&mut view, 0, 0);

    view.execute_palette_action("lsp: rename")
        .unwrap_or_else(|e| panic!("rename: {e}"));
    drain_until(&mut view, rename_settled);
    // The second, non-active, unsaved file must be synced before the request, so its rename edit
    // lands at the true end of its CURRENT text (len 11), not the stale didOpen text (len 6).
    let md = lsp_doc_text(&view, "mod.rs");
    assert!(
        md.contains("len=11"),
        "the other open file was NOT synced; server used stale text, got: {md:?} (status {})",
        view.status_message
    );
    assert!(
        md.trim_end().ends_with("/*RENAME len=11*/"),
        "rename edit for the other open file landed in the WRONG place, got: {md:?}"
    );
}

#[cfg(unix)]
#[test]
fn lsp_rename_applies_nothing_when_a_touched_file_changed_since_request() {
    let (mut view, dir) = lsp_fix3_view("rename-guard");
    let _mock = spawn_fmt_mock_daemon(dir.join("state"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open lib: {e}"));
    lsp_start_mock_server(&mut view);
    view.open_workspace_file("mod.rs")
        .unwrap_or_else(|e| panic!("open mod: {e}"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("reopen lib: {e}")); // both files open and in sync
    lsp_set_cursor(&mut view, 0, 0);

    view.execute_palette_action("lsp: rename")
        .unwrap_or_else(|e| panic!("rename: {e}"));
    // Change a touched document AFTER the request was sent, BEFORE the reply is applied.
    lsp_set_cursor(&mut view, 0, 0);
    view.paste_editor_clipboard(Some("LATE\n"))
        .unwrap_or_else(|e| panic!("paste: {e}"));
    view.workspace.sync_active_doc_into_map();
    drain_until(&mut view, rename_settled);

    // All or nothing: a rename in half of the files is worse than none.
    let lib = lsp_doc_text(&view, "lib.rs");
    let md = lsp_doc_text(&view, "mod.rs");
    assert!(
        !lib.contains("RENAME") && !md.contains("RENAME"),
        "stale rename reply was applied after a touched file changed (lib {lib:?}, mod {md:?}); status {}",
        view.status_message
    );
}

#[cfg(unix)]
#[test]
fn lsp_code_action_refused_when_buffer_changed_since_load() {
    let (mut view, dir) = lsp_fix3_view("codeaction-guard");
    let _mock = spawn_fmt_mock_daemon(dir.join("state"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open: {e}"));
    lsp_start_mock_server(&mut view);
    lsp_set_cursor(&mut view, 0, 0);

    view.execute_palette_action("lsp: code actions")
        .unwrap_or_else(|e| panic!("code actions: {e}"));
    drain_until(&mut view, |v| !v.status_message.starts_with("Querying"));
    assert!(
        view.status_message.starts_with("Loaded"),
        "code actions did not load: {}",
        view.status_message
    );

    // Edit the buffer after the actions loaded, then pick one.
    lsp_set_cursor(&mut view, 0, 0);
    view.paste_editor_clipboard(Some("LATE\n"))
        .unwrap_or_else(|e| panic!("paste: {e}"));
    view.workspace.sync_active_doc_into_map();
    let _ = view.execute_palette_action("lsp: apply code action");

    let result = lsp_doc_text(&view, "lib.rs");
    assert!(
        !result.contains("CA"),
        "a stale code action was applied after the buffer changed: {result:?} (status {})",
        view.status_message
    );
}

#[cfg(unix)]
#[test]
fn lsp_rename_without_edits_applies_nothing_control() {
    // Control: a request that yields no edits behaves the same before and after the fix.
    let (mut view, dir) = lsp_fix3_view("rename-noop");
    let _mock = spawn_fmt_mock_daemon(dir.join("state"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open: {e}"));
    lsp_start_mock_server(&mut view);
    lsp_set_cursor(&mut view, 0, 0);
    view.editor_line_buf = "NOOP".to_owned(); // mock returns no rename edits for this name

    view.execute_palette_action("lsp: rename")
        .unwrap_or_else(|e| panic!("rename: {e}"));
    drain_until(&mut view, rename_settled);

    let result = lsp_doc_text(&view, "lib.rs");
    assert_eq!(
        result, "LINE0\nLINE1\n",
        "a no-edit rename changed the buffer; status {}",
        view.status_message
    );
    assert!(
        !result.contains("RENAME"),
        "a no-edit rename inserted a marker: {result:?}"
    );
}

#[cfg(unix)]
#[test]
fn lsp_rename_resends_text_after_a_failed_sync() {
    use std::sync::atomic::Ordering;
    // A sync that fails (send error, full queue, silent didChange failure) must not count the
    // document as synced. The next rename has to send the current text again.
    let (mut view, dir) = lsp_fix3_view("rename-failsync");
    let mock = spawn_fmt_mock_daemon(dir.join("state"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open: {e}"));
    lsp_start_mock_server(&mut view); // server holds lib.rs T0 (len 12)

    lsp_set_cursor(&mut view, 0, 0);
    view.paste_editor_clipboard(Some("ZZZZ\n"))
        .unwrap_or_else(|e| panic!("paste: {e}")); // lib.rs -> len 17, no didChange
    view.workspace.sync_active_doc_into_map();

    // First rename: force the sync to fail. Nothing renames, and lib.rs must stay "not yet synced".
    mock.fail_syncs.store(1, Ordering::SeqCst);
    view.execute_palette_action("lsp: rename")
        .unwrap_or_else(|e| panic!("rename 1: {e}"));
    drain_until(&mut view, rename_settled);
    let after_fail = lsp_doc_text(&view, "lib.rs");
    assert!(
        !after_fail.contains("RENAME"),
        "a rename was applied even though the sync failed: {after_fail:?} (status {})",
        view.status_message
    );

    // Second rename: the sync works now. The current text (len 17) must reach the server again,
    // not be skipped because the failed send pretended the server already held it.
    view.execute_palette_action("lsp: rename")
        .unwrap_or_else(|e| panic!("rename 2: {e}"));
    drain_until(&mut view, |v| v.status_message.starts_with("Prepared"));
    let result = lsp_doc_text(&view, "lib.rs");
    assert!(
        result.contains("len=17"),
        "the second rename used STALE server text; expected current length 17, got: {result:?} (status {})",
        view.status_message
    );
    assert!(
        result.trim_end().ends_with("/*RENAME len=17*/"),
        "the re-sent rename edit landed in the WRONG place, got: {result:?}"
    );
}

#[cfg(unix)]
#[test]
fn lsp_code_action_refused_after_close_reopen_with_other_text_at_same_revision() {
    // A buffer revision is not an identity of the text. A file closed and opened again starts its
    // revision over, so a revision-based guard sees "unchanged" even when the text is different.
    // The hash-based guard must still refuse the stale, server-computed edit.
    let (mut view, dir) = lsp_fix3_view("codeaction-reopen");
    let ws = dir.join("ws");
    let _mock = spawn_fmt_mock_daemon(dir.join("state"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open: {e}"));
    lsp_start_mock_server(&mut view);
    lsp_set_cursor(&mut view, 0, 0);

    // Load code actions against T0. The guard records the text of lib.rs as it is now.
    view.execute_palette_action("lsp: code actions")
        .unwrap_or_else(|e| panic!("code actions: {e}"));
    drain_until(&mut view, |v| !v.status_message.starts_with("Querying"));
    assert!(
        view.status_message.starts_with("Loaded"),
        "code actions did not load: {}",
        view.status_message
    );

    // Close lib.rs and open it again from disk with DIFFERENT text of the same length. A fresh
    // buffer restarts its revision, so the reopened text shares the revision the guard captured.
    view.workspace.active_doc = None;
    view.workspace.open_docs.remove("lib.rs");
    std::fs::write(ws.join("lib.rs"), "OTHER\nTEXT!\n").unwrap_or_else(|e| panic!("rewrite: {e}"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("reopen: {e}"));
    assert_eq!(
        lsp_doc_text(&view, "lib.rs"),
        "OTHER\nTEXT!\n",
        "reopen did not load the new text"
    );

    // Pick the preferred action. The text differs from when the actions loaded, so the stale edit
    // must be refused, not applied against the new text.
    let _ = view.execute_palette_action("lsp: apply code action");
    let result = lsp_doc_text(&view, "lib.rs");
    assert!(
        !result.contains("CA"),
        "a stale code action was applied after close and reopen at the same revision: {result:?} (status {})",
        view.status_message
    );
}

#[cfg(unix)]
#[test]
fn lsp_rename_resends_open_files_after_server_restart() {
    // A restarted server knows nothing. The known-document map must be cleared on start, so the
    // next rename re-sends the full text of every open file, including non-active ones.
    let (mut view, dir) = lsp_fix3_view("rename-restart");
    let mock = spawn_fmt_mock_daemon(dir.join("state"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open lib: {e}"));
    lsp_start_mock_server(&mut view);
    view.open_workspace_file("mod.rs")
        .unwrap_or_else(|e| panic!("open mod: {e}"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("reopen lib: {e}")); // both open and synced, active = lib.rs
    // Wait until both opens actually reach the server (its own map holds them), so clearing it
    // models a restart deterministically and does not race an in-flight didOpen.
    drain_until(&mut view, |_v| {
        let held = mock
            .docs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.keys().any(|k| k.ends_with("/lib.rs")) && held.keys().any(|k| k.ends_with("/mod.rs"))
    });

    // Restart: a brand-new server holds nothing. Clear its text, then start it again.
    mock.docs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    view.execute_palette_action("lsp: start server")
        .unwrap_or_else(|e| panic!("restart: {e}"));
    // The start re-opens the active file only. mod.rs must leave the known map, so a rename
    // re-sends it. Wait for the restart reply to clear stale known state.
    drain_until(&mut view, |_| {
        mock.docs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .any(|k| k.ends_with("/lib.rs"))
    });

    lsp_set_cursor(&mut view, 0, 0);
    view.execute_palette_action("lsp: rename")
        .unwrap_or_else(|e| panic!("rename: {e}"));
    drain_until(&mut view, |v| v.status_message.starts_with("Prepared"));

    // The non-active open file must be re-sent, so the restarted server renames it from its true
    // current text (len 6), not from nothing.
    let md = lsp_doc_text(&view, "mod.rs");
    assert!(
        md.contains("len=6"),
        "the non-active open file was NOT re-sent after restart; got: {md:?} (status {})",
        view.status_message
    );
    assert!(
        md.trim_end().ends_with("/*RENAME len=6*/"),
        "rename edit for the re-sent file landed in the WRONG place, got: {md:?}"
    );
}

#[cfg(unix)]
fn mock_sync_count(mock: &MockDaemon, suffix: &str, kind: Option<&str>) -> usize {
    mock.log
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|m| m.uri.ends_with(suffix) && kind.is_none_or(|k| m.kind == k))
        .count()
}

#[cfg(unix)]
fn mock_versions(mock: &MockDaemon, suffix: &str) -> Vec<i32> {
    mock.log
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|m| m.uri.ends_with(suffix))
        .map(|m| m.version)
        .collect()
}

#[cfg(unix)]
#[test]
fn lsp_two_quick_edits_build_strictly_increasing_versions() {
    // Two edits built before the first reply is drained must each take the next version. The
    // version comes from a build-time counter, not from state updated only in the reply.
    let (mut view, dir) = lsp_fix3_view("quick-edits");
    let mock = spawn_fmt_mock_daemon(dir.join("state"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open: {e}"));
    lsp_start_mock_server(&mut view); // didOpen lib.rs, drained

    view.lsp_sync_active_doc();
    view.lsp_sync_active_doc();
    drain_until(&mut view, |_| mock_sync_count(&mock, "/lib.rs", None) >= 3);

    let versions = mock_versions(&mock, "/lib.rs");
    assert!(
        versions.len() >= 3,
        "expected didOpen and two didChange for lib.rs, got {versions:?}"
    );
    assert!(
        versions.windows(2).all(|w| w[1] > w[0]),
        "lib.rs sync versions must strictly increase, got {versions:?}"
    );
}

#[cfg(unix)]
#[test]
fn lsp_open_then_type_before_drain_sends_one_did_open() {
    // A file opened and typed in before any reply is drained must reach the server as one didOpen
    // then a didChange, never two didOpen. The didOpen/didChange choice is made at send time.
    let (mut view, dir) = lsp_fix3_view("open-then-type");
    let mock = spawn_fmt_mock_daemon(dir.join("state"));
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open lib: {e}"));
    lsp_start_mock_server(&mut view);

    view.open_workspace_file("mod.rs")
        .unwrap_or_else(|e| panic!("open mod: {e}")); // one sync (open)
    view.lsp_sync_active_doc(); // a second sync (type) before draining either
    drain_until(&mut view, |_| mock_sync_count(&mock, "/mod.rs", None) >= 2);

    assert_eq!(
        mock_sync_count(&mock, "/mod.rs", Some("open")),
        1,
        "mod.rs must be opened exactly once; a second didOpen is a protocol error"
    );
}

#[cfg(unix)]
#[test]
fn lsp_start_second_language_does_not_reopen_first() {
    // Starting a server for one language must not disturb the open documents of another. Only the
    // started language is cleared, so the first language's files are not opened again.
    let (mut view, dir) = lsp_fix3_view("two-languages");
    let ws = dir.join("ws");
    std::fs::write(ws.join("s.py"), "print(1)\n").unwrap_or_else(|e| panic!("write py: {e}"));
    let mock = spawn_fmt_mock_daemon(dir.join("state"));

    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("open lib: {e}"));
    lsp_start_mock_server(&mut view); // rust server; didOpen lib.rs

    view.open_workspace_file("s.py")
        .unwrap_or_else(|e| panic!("open py: {e}"));
    view.execute_palette_action("lsp: start server")
        .unwrap_or_else(|e| panic!("start py: {e}"));
    drain_until(&mut view, |v| v.active_lsp_languages.contains("python"));

    // Switch back to the rust file and sync it. It is still open on the rust server.
    view.open_workspace_file("lib.rs")
        .unwrap_or_else(|e| panic!("reopen lib: {e}"));
    view.lsp_sync_active_doc();
    drain_until(&mut view, |_| mock_sync_count(&mock, "/lib.rs", None) >= 2);

    assert_eq!(
        mock_sync_count(&mock, "/lib.rs", Some("open")),
        1,
        "starting another language reopened the first language's document"
    );
}

#[test]
fn palette_lists_every_matching_file_when_many_commands_match() {
    let dir = std::env::temp_dir().join(format!("srx-ui-palette-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(dir.join("src/editor")).is_ok());
    assert!(std::fs::write(dir.join("editor.rs"), "fn a() {}\n").is_ok());
    assert!(std::fs::write(dir.join("editor_test.rs"), "fn b() {}\n").is_ok());
    assert!(std::fs::write(dir.join("src/editor/mod.rs"), "fn c() {}\n").is_ok());

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_palette();
    view.palette_query = "editor".to_owned();
    let entries = view.filtered_palette_entries();
    // More than 18 command labels contain "editor", so commands alone fill the old shared cap.
    assert!(
        entries
            .iter()
            .filter(|(_, hint, _)| hint != "Open File")
            .count()
            >= 18
    );
    assert_eq!(
        entries
            .iter()
            .filter(|(_, hint, _)| hint == "Open File")
            .count(),
        3
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ui_event_frames_drive_palette_summon_deep_link_confirm_and_kiosk_guard() {
    use srx_proto::{DaemonEventFrame, DeepLinkDispatchResp, DeepLinkTarget, LinkActionMode};

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(!view.canvas_hint_dismissed);

    // 1. palette_summon opens palette, strips BiDi/control chars, and retires turn-0 hint.
    let summon_frame = DaemonEventFrame {
        seq: 1,
        topic: "ui".to_owned(),
        payload_json: r#"{"kind":"palette_summon","query":"review\u202e\ndiff"}"#.to_owned(),
    };
    assert_eq!(
        view.apply_ui_event_frames(std::slice::from_ref(&summon_frame)),
        1
    );
    assert!(view.palette_open);
    assert_eq!(view.palette_query, "reviewdiff");
    assert!(view.canvas_hint_dismissed);

    // 2. StagePrompt fills composer without auto-submit; StagePalette prefills palette.
    let stage_prompt = DeepLinkDispatchResp {
        mode: LinkActionMode::Stage,
        action: Some(DeepLinkTarget::StagePrompt {
            query: "summarize PR".to_owned(),
        }),
        approval_id: None,
        challenge_blake3: None,
        deny_reason: None,
    };
    let stage_palette = DeepLinkDispatchResp {
        mode: LinkActionMode::Stage,
        action: Some(DeepLinkTarget::StagePalette {
            query: "open settings".to_owned(),
        }),
        approval_id: None,
        challenge_blake3: None,
        deny_reason: None,
    };
    let stage_frames = [
        DaemonEventFrame {
            seq: 2,
            topic: "ui".to_owned(),
            payload_json: serde_json::json!({
                "kind": "deep_link",
                "dispatch": &stage_prompt,
            })
            .to_string(),
        },
        DaemonEventFrame {
            seq: 3,
            topic: "ui".to_owned(),
            payload_json: serde_json::json!({
                "kind": "deep_link",
                "dispatch": &stage_palette,
            })
            .to_string(),
        },
    ];
    assert_eq!(view.apply_ui_event_frames(&stage_frames), 2);
    assert_eq!(view.oc.composer_text, "summarize PR");
    assert_eq!(view.palette_query, "open settings");

    // 3. Confirm JoinThread stages pending_thread_join with 500 ms dwell and Alt+A minimize.
    let confirm_resp = DeepLinkDispatchResp {
        mode: LinkActionMode::Confirm,
        action: Some(DeepLinkTarget::JoinThread {
            thread_id: "room-42".to_owned(),
            relay_url: "https://relay.example.com".to_owned(),
        }),
        approval_id: Some("apr-42".to_owned()),
        challenge_blake3: Some([9u8; 32]),
        deny_reason: None,
    };
    let confirm_frame = DaemonEventFrame {
        seq: 4,
        topic: "ui".to_owned(),
        payload_json: serde_json::json!({
            "kind": "deep_link",
            "dispatch": &confirm_resp,
        })
        .to_string(),
    };
    assert_eq!(view.apply_ui_event_frames(&[confirm_frame]), 1);
    let pending = view
        .pending_thread_join
        .as_ref()
        .unwrap_or_else(|| panic!("expected pending_thread_join"));
    assert_eq!(pending.thread_id, "room-42");
    assert_eq!(pending.approval_id.as_deref(), Some("apr-42"));
    assert_eq!(pending.challenge_blake3, Some([9u8; 32]));
    assert!(!pending.minimized);
    assert!(view.confirm_pending_thread_join(499).is_err());
    view.toggle_minimize_pending_thread_join();
    assert!(
        view.pending_thread_join
            .as_ref()
            .is_some_and(|p| p.minimized)
    );

    // 4. TV kiosk ignores palette_summon (INV-SURF-10).
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    let _ = kiosk.apply_ui_event_frames(&[summon_frame]);
    assert!(!kiosk.palette_open);
    assert!(kiosk.palette_query.is_empty());
}

#[test]
fn gpui_sublime_wave6b_sorts_backtick_join_radix_ascii_csv_and_cursor_bounds()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave6b-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/s1.txt"), "b\nA\nc\n")?;
    std::fs::write(dir.join("src/s2.txt"), "item2\nitem100\nitem10\n")?;
    std::fs::write(dir.join("src/bt.txt"), "a\nb\n")?;
    std::fs::write(dir.join("src/js.txt"), " one\n\n two \n")?;
    std::fs::write(dir.join("src/dec.txt"), "255")?;
    std::fs::write(dir.join("src/neg.txt"), "-16")?;
    std::fs::write(dir.join("src/bin.txt"), "10")?;
    std::fs::write(dir.join("src/af.txt"), "caf\u{00E9} \u{2014} ok\u{2026}")?;
    std::fs::write(dir.join("src/csv.txt"), "a, \"b\"")?;
    std::fs::write(dir.join("src/cur.txt"), "hello world")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/s1.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.sort_lines_desc_case_insensitive")?);
    assert_eq!(active_text(&view), "c\nb\nA\n");

    view.open_workspace_file("src/s2.txt")?;
    assert!(
        view.execute_palette_action("editor: sort lines natural desc")
            .is_ok()
    );
    assert_eq!(active_text(&view), "item100\nitem10\nitem2\n");

    view.open_workspace_file("src/bt.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.quote_lines_backtick")?);
    assert_eq!(active_text(&view), "`a`\n`b`\n");

    view.open_workspace_file("src/js.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.join_lines_space")?);
    assert_eq!(active_text(&view), "one two\n");

    view.open_workspace_file("src/dec.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.dec_to_hex")?);
    assert_eq!(active_text(&view), "0xff");
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.hex_to_dec")?);
    assert_eq!(active_text(&view), "255");

    view.open_workspace_file("src/neg.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.dec_to_hex")?);
    assert_eq!(active_text(&view), "-0x10");

    view.open_workspace_file("src/bin.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.dec_to_bin")?);
    assert_eq!(active_text(&view), "0b1010");
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.bin_to_dec")?);
    assert_eq!(active_text(&view), "10");

    view.open_workspace_file("src/af.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.ascii_fold")?);
    assert_eq!(active_text(&view), "cafe - ok...");

    view.open_workspace_file("src/csv.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.execute_palette_action("editor: csv escape").is_ok());
    assert_eq!(active_text(&view), "\"a, \"\"b\"\"\"");

    view.open_workspace_file("src/cur.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(5),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(6),
                head: srx_editor::CharOffset(11),
                preferred_col: None,
            },
        ];
        doc.cursors.primary = 0;
    }
    assert_eq!(view.shrink_selections(), 2);
    assert_eq!(view.expand_selections(), 2);
    assert!(view.dispatch_sublime_command_id("editor.keep_last_cursor")?);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].ordered()),
        Some((srx_editor::CharOffset(6), srx_editor::CharOffset(11)))
    );

    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(6),
                head: srx_editor::CharOffset(11),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(5),
                preferred_col: None,
            },
        ];
    }
    assert!(view.dispatch_sublime_command_id("editor.keep_first_cursor")?);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].ordered()),
        Some((srx_editor::CharOffset(0), srx_editor::CharOffset(5)))
    );

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/bt.txt")?;
    assert_eq!(
        kiosk.sort_lines(srx_editor::LinePermuteOp::QuoteLinesBacktick),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.transform_text_codec(srx_editor::TextCodecOp::AsciiFold),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert!(!kiosk.keep_first_cursor());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave6c_sorts_unique_tab_csv_oct_sql_punct_and_line_select_dup()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave6c-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/s1.txt"), "2 a\n10 b\n1 c\n")?;
    std::fs::write(dir.join("src/s2.txt"), "one two three\na\nx y\n")?;
    std::fs::write(dir.join("src/uq.txt"), "a\nb\na\nc\nb\n")?;
    std::fs::write(dir.join("src/jt.txt"), " one\n\n two \n")?;
    std::fs::write(dir.join("src/csv.txt"), "\"a, \"\"b\"\"\"")?;
    std::fs::write(dir.join("src/oct.txt"), "64")?;
    std::fs::write(dir.join("src/sql.txt"), "O'Reilly")?;
    std::fs::write(dir.join("src/p.txt"), "hi, world! (ok?)")?;
    std::fs::write(dir.join("src/ln.txt"), "  alpha  ")?;
    std::fs::write(dir.join("src/dup.txt"), "ab cd")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/s1.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.sort_lines_numeric_desc")?);
    assert_eq!(active_text(&view), "10 b\n2 a\n1 c\n");

    view.open_workspace_file("src/s2.txt")?;
    assert!(
        view.execute_palette_action("editor: sort lines by word count")
            .is_ok()
    );
    assert_eq!(active_text(&view), "a\nx y\none two three\n");

    view.open_workspace_file("src/uq.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.keep_unique_only")?);
    assert_eq!(active_text(&view), "c\n");

    view.open_workspace_file("src/jt.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.join_lines_tab")?);
    assert_eq!(active_text(&view), "one\ttwo\n");

    view.open_workspace_file("src/csv.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.csv_unescape")?);
    assert_eq!(active_text(&view), "a, \"b\"");

    view.open_workspace_file("src/oct.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.dec_to_oct")?);
    assert_eq!(active_text(&view), "0o100");
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.oct_to_dec")?);
    assert_eq!(active_text(&view), "64");

    view.open_workspace_file("src/sql.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.sql_escape")?);
    assert_eq!(active_text(&view), "'O''Reilly'");
    assert!(view.select_all_in_active_doc());
    assert!(view.execute_palette_action("editor: sql unescape").is_ok());
    assert_eq!(active_text(&view), "O'Reilly");

    view.open_workspace_file("src/p.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.strip_punctuation")?);
    assert_eq!(active_text(&view), "hi world ok");

    view.open_workspace_file("src/ln.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.select_line_contents")?);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections[0].ordered()),
        Some((srx_editor::CharOffset(2), srx_editor::CharOffset(9)))
    );
    assert!(view.dispatch_sublime_command_id("editor.select_to_bol")?);
    assert!(view.dispatch_sublime_command_id("editor.select_to_eol")?);

    view.open_workspace_file("src/dup.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(2),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(3),
                head: srx_editor::CharOffset(5),
                preferred_col: None,
            },
        ];
    }
    assert_eq!(view.duplicate_selections()?, 2);
    assert_eq!(active_text(&view), "abab cdcd");

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/ln.txt")?;
    assert!(kiosk.select_line_contents().is_ok());
    assert!(kiosk.select_to_line_boundary(true).is_ok());
    assert_eq!(
        kiosk.duplicate_selections(),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase39_agent_profile_mentions_transcript_and_inline_prompt_lifecycle()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::zed_ai::{AgentProfileKind, ContextMention, parse_context_mentions};

    let parsed = parse_context_mentions(
        "Check @file:src/main.rs, @symbol:run; @diagnostics @diff @rules:ste100 \
         @file:src/main.rs @file:../etc/passwd @symbol:bad\x07tok @rules:ok\u{200B}bad",
    );
    assert_eq!(
        parsed,
        vec![
            ContextMention::File("src/main.rs".to_owned()),
            ContextMention::Symbol("run".to_owned()),
            ContextMention::Diagnostics,
            ContextMention::Diff,
            ContextMention::Rules("ste100".to_owned()),
        ]
    );

    let dir = std::env::temp_dir().join(format!("srx-gpui-zed-p39-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/lib.rs"), "pub fn alpha() {}\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/lib.rs")?;

    // Profile switching stays synced across zed_agent and oc and enforces tool boundaries.
    assert!(
        view.execute_palette_action("agent: set profile:ask")
            .is_ok()
    );
    assert_eq!(view.zed_agent.profile, AgentProfileKind::Ask);
    assert_eq!(view.oc.agent_profile, AgentProfileKind::Ask);
    assert!(matches!(
        view.authorize_zed_agent_tool("edit_file", true)?,
        srx_policy::PolicyVerdict::Forbid { .. }
    ));

    assert!(
        view.execute_palette_action("agent: set profile:minimal")
            .is_ok()
    );
    assert_eq!(view.zed_agent.profile, AgentProfileKind::Minimal);
    assert_eq!(view.oc.agent_profile, AgentProfileKind::Minimal);
    assert!(matches!(
        view.authorize_zed_agent_tool("read_file", false)?,
        srx_policy::PolicyVerdict::Forbid { .. }
    ));

    assert!(
        view.execute_palette_action("agent: set profile:write")
            .is_ok()
    );
    assert_eq!(view.zed_agent.profile, AgentProfileKind::Write);
    assert_eq!(view.oc.agent_profile, AgentProfileKind::Write);
    assert!(
        view.execute_palette_action("agent: set profile:unknown")
            .is_err()
    );

    // Note parsing stores mentions and clear transcript empties the ring.
    assert!(
        view.execute_palette_action("agent: note:Check @diff @diagnostics @file:src/lib.rs")
            .is_ok()
    );
    assert_eq!(view.zed_agent.transcript().len(), 1);
    let msg = view
        .zed_agent
        .transcript()
        .front()
        .ok_or("missing agent transcript entry")?;
    assert!(msg.mentions.contains(&ContextMention::Diff));
    assert!(msg.mentions.contains(&ContextMention::Diagnostics));
    assert!(
        msg.mentions
            .contains(&ContextMention::File("src/lib.rs".to_owned()))
    );
    assert!(
        view.execute_palette_action("agent: clear transcript")
            .is_ok()
    );
    assert!(view.zed_agent.transcript().is_empty());

    // Inline Assistant dynamic prompt starts gen 1, regenerates to gen 2, and accepts.
    assert!(
        view.execute_palette_action("editor: inline assistant:Extract helper")
            .is_ok()
    );
    let d1 = view.zed_inline.draft().ok_or("missing inline draft")?;
    assert_eq!(d1.prompt, "Extract helper");
    assert_eq!(d1.generation, 1);
    assert!(
        view.execute_palette_action("editor: inline assistant regenerate")
            .is_ok()
    );
    assert_eq!(view.zed_inline.draft().map(|d| d.generation), Some(2));
    assert!(
        view.execute_palette_action("editor: inline assistant accept")
            .is_ok()
    );
    assert!(view.zed_inline.draft().is_none());

    // TV kiosk denies all mutating Slice 39A actions.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(
        kiosk.execute_palette_action("agent: set profile:ask"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("agent: note:test"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("agent: clear transcript"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("editor: inline assistant:refactor"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// An undo after each kind of assisted edit restores the text that the user typed before it.
#[test]
fn undo_after_assisted_edits_restores_the_typed_text() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-assisted-undo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("a.rs"), "one  \ntwo\n")?;
    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("a.rs")?;
    let text = |view: &SharbhDesktopView| {
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.insert_text_at_cursor("pri", false)?;
    }
    let typed = "prione  \ntwo\n";
    assert_eq!(text(&view), typed);

    let undo = |view: &mut SharbhDesktopView| -> Result<bool, SurfaceError> {
        view.workspace
            .active_doc
            .as_mut()
            .map_or(Ok(false), |doc| doc.undo(false))
    };

    // 1. A completion replaces the word before the cursor.
    view.shell
        .ide_mut()
        .lsp_overlay
        .set_completions(vec![crate::ide::LspOverlayCompletion {
            label: "println".to_owned(),
            insert_text: "println!(\"\")".to_owned(),
            detail: None,
        }]);
    view.execute_palette_action("lsp: accept completion")?;
    assert_eq!(text(&view), "println!(\"\")one  \ntwo\n");
    assert!(undo(&mut view)?);
    assert_eq!(text(&view), typed);

    // 2. The formatter removes the trailing spaces.
    view.execute_palette_action("lsp: format document")?;
    assert_eq!(text(&view), "prione\ntwo\n");
    assert!(undo(&mut view)?);
    assert_eq!(text(&view), typed);

    // 3. A language server edit, as in a rename or a code action.
    let edit = srx_proto::LspTextEditDto {
        range: srx_proto::LspRangeDto {
            start: srx_proto::LspPosDto {
                line: 0,
                character: 0,
            },
            end: srx_proto::LspPosDto {
                line: 1,
                character: 3,
            },
        },
        new_text: "renamed".to_owned(),
    };
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        assert_eq!(crate::gpui::actions::apply_lsp_text_edits(doc, &[edit]), 1);
    }
    assert_eq!(text(&view), "renamed\n");
    assert!(undo(&mut view)?);
    assert_eq!(text(&view), typed);

    // The typed text itself is still one undo step away from the file on disk.
    assert!(undo(&mut view)?);
    assert_eq!(text(&view), "one  \ntwo\n");
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase40_delta_ops_timeline_and_resolved_comment_reopen_lifecycle()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::zed_delta::UiDeltaAuthor;

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    // Record 2 causal ops and verify newest-first timeline + non-destructive rewind.
    let author = UiDeltaAuthor::Human("alice".to_owned());
    let op1 = view.zed_delta.record_edit_op(
        author.clone(),
        "src/main.rs",
        1,
        2,
        1,
        "first edit",
        false,
    )?;
    let op2 =
        view.zed_delta
            .record_edit_op(author, "src/main.rs", 3, 5, 2, "second edit", false)?;
    let recent: Vec<u64> = view
        .zed_delta
        .recent_ops_for_active_thread(4)
        .into_iter()
        .map(|o| o.op_id)
        .collect();
    assert_eq!(recent, vec![op2, op1]);

    assert!(
        view.execute_palette_action(&format!("delta: rewind:{op1}"))
            .is_ok()
    );
    assert_eq!(
        view.zed_delta
            .worktrees()
            .get(&view.zed_delta.active_worktree_id)
            .map(|wt| wt.head_op_id),
        Some(op1)
    );
    assert_eq!(view.zed_delta.ops().len(), 2);

    // Reopening when no comments are resolved fails cleanly.
    assert!(
        view.execute_palette_action("delta: reopen latest comment")
            .is_err()
    );

    // Resolve moves comment to resolved list; reopen latest restores it to open list.
    let _cid = view
        .zed_delta
        .add_comment("src/main.rs", 2, "alice", "check bounds", false)?;
    assert_eq!(view.zed_delta.open_comments_for_active_thread().len(), 1);
    assert_eq!(
        view.zed_delta.resolved_comments_for_active_thread().len(),
        0
    );
    assert!(
        view.execute_palette_action("delta: resolve comment")
            .is_ok()
    );
    assert_eq!(view.zed_delta.open_comments_for_active_thread().len(), 0);
    assert_eq!(
        view.zed_delta.resolved_comments_for_active_thread().len(),
        1
    );
    assert!(
        view.execute_palette_action("delta: reopen latest comment")
            .is_ok()
    );
    assert_eq!(view.zed_delta.open_comments_for_active_thread().len(), 1);
    assert_eq!(
        view.zed_delta.resolved_comments_for_active_thread().len(),
        0
    );

    // TV kiosk refuses mutating reopen action.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.execute_palette_action("delta: reopen latest comment"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    Ok(())
}

#[test]
fn zed_phase42_editor_settings_cycles_and_targeted_task_debug_palette()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_kit::{ZedAutosave, ZedFormatOnSave, ZedShowWhitespaces, ZedSoftWrap};

    let dir = std::env::temp_dir().join(format!("srx-gpui-zed-p42-{}", std::process::id()));
    let zed_dir = dir.join(".zed");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&zed_dir)?;
    std::fs::write(
        zed_dir.join("tasks.json"),
        r#"[{"label":"Build","command":"cargo","args":["build"]}]"#,
    )?;
    std::fs::write(
        zed_dir.join("debug.json"),
        r#"[{"label":"Debug App","adapter":"CodeLLDB","request":"launch","program":"target/debug/app"}]"#,
    )?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    // Full settings cycles return to initial defaults.
    for expected in [
        ZedSoftWrap::EditorWidth,
        ZedSoftWrap::PreferredLineLength,
        ZedSoftWrap::Bounded,
        ZedSoftWrap::None,
    ] {
        assert!(view.execute_palette_action("zed: cycle soft wrap").is_ok());
        assert_eq!(view.zed_delta.settings.soft_wrap, expected);
    }
    for expected in [
        ZedAutosave::OnFocusChange,
        ZedAutosave::OnWindowChange,
        ZedAutosave::AfterDelayMs(1_000),
        ZedAutosave::Off,
    ] {
        assert!(view.execute_palette_action("zed: cycle autosave").is_ok());
        assert_eq!(view.zed_delta.settings.autosave, expected);
    }
    for expected in [
        ZedFormatOnSave::LanguageServer,
        ZedFormatOnSave::Prettier,
        ZedFormatOnSave::Off,
        ZedFormatOnSave::On,
    ] {
        assert!(
            view.execute_palette_action("zed: cycle format on save")
                .is_ok()
        );
        assert_eq!(view.zed_delta.settings.format_on_save, expected);
    }
    for expected in [
        ZedShowWhitespaces::Trailing,
        ZedShowWhitespaces::Boundary,
        ZedShowWhitespaces::All,
        ZedShowWhitespaces::None,
        ZedShowWhitespaces::Selection,
    ] {
        assert!(
            view.execute_palette_action("zed: cycle show whitespaces")
                .is_ok()
        );
        assert_eq!(view.zed_delta.settings.show_whitespaces, expected);
    }

    // Tab size validates integer range 1..=16.
    assert!(view.execute_palette_action("zed: tab size:2").is_ok());
    assert_eq!(view.zed_delta.settings.tab_size, 2);
    assert!(view.execute_palette_action("zed: tab size:0").is_err());
    assert!(view.execute_palette_action("zed: tab size:32").is_err());
    assert!(view.execute_palette_action("zed: tab size:bad").is_err());

    // Targeted task/debugger launch enforces trust and exact label lookup.
    assert!(view.execute_palette_action("task: spawn:Build").is_err());
    assert!(
        view.execute_palette_action("debugger: start:Debug App")
            .is_err()
    );
    view.zed_delta.grant_workspace_trust(false)?;
    assert!(view.execute_palette_action("task: spawn:Build").is_ok());
    assert!(
        view.execute_palette_action("debugger: start:Debug App")
            .is_ok()
    );
    assert!(view.execute_palette_action("task: spawn:Missing").is_err());
    assert!(
        view.execute_palette_action("debugger: start:Missing")
            .is_err()
    );

    // TV kiosk rejects all mutating Slice 42A actions.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    for cmd in [
        "zed: cycle soft wrap",
        "zed: cycle autosave",
        "zed: cycle format on save",
        "zed: cycle show whitespaces",
        "zed: tab size:2",
        "task: spawn:Build",
        "debugger: start:Debug App",
    ] {
        assert_eq!(
            kiosk.execute_palette_action(cmd),
            Err(SurfaceError::TvKioskReadOnly),
            "expected kiosk refusal for {cmd}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase43_remaining_editor_settings_and_targeted_local_history()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_editor::TextBuffer as _;
    use srx_kit::{ZedCursorShape, ZedLineHeight};

    let dir = std::env::temp_dir().join(format!("srx-gpui-zed-p43-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/main.rs"), "fn main() { println!(\"v1\"); }\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/main.rs")?;

    // Cursor shape and line height cycles return to defaults.
    for expected in [
        ZedCursorShape::Block,
        ZedCursorShape::Underline,
        ZedCursorShape::Hollow,
        ZedCursorShape::Bar,
    ] {
        assert!(
            view.execute_palette_action("zed: cycle cursor shape")
                .is_ok()
        );
        assert_eq!(view.zed_delta.settings.cursor_shape, expected);
    }
    for expected in [
        ZedLineHeight::Standard,
        ZedLineHeight::CustomHundredths(180),
        ZedLineHeight::Comfortable,
    ] {
        assert!(
            view.execute_palette_action("zed: cycle line height")
                .is_ok()
        );
        assert_eq!(view.zed_delta.settings.buffer_line_height, expected);
    }

    // Boolean editor toggles flip cleanly.
    let hard_tabs0 = view.zed_delta.settings.hard_tabs;
    assert!(view.execute_palette_action("zed: toggle hard tabs").is_ok());
    assert_eq!(view.zed_delta.settings.hard_tabs, !hard_tabs0);

    let gutter0 = view.zed_delta.settings.git_gutter;
    assert!(
        view.execute_palette_action("zed: toggle git gutter")
            .is_ok()
    );
    assert_eq!(view.zed_delta.settings.git_gutter, !gutter0);

    let guides0 = view.zed_delta.settings.indent_guides_enabled;
    assert!(
        view.execute_palette_action("zed: toggle indent guides")
            .is_ok()
    );
    assert_eq!(view.zed_delta.settings.indent_guides_enabled, !guides0);

    let hints0 = view.zed_delta.settings.inlay_hints_enabled;
    assert!(
        view.execute_palette_action("zed: toggle inlay hints")
            .is_ok()
    );
    assert_eq!(view.zed_delta.settings.inlay_hints_enabled, !hints0);

    // Font size validates range 8..=36.
    assert!(view.execute_palette_action("zed: font size:16").is_ok());
    assert_eq!(view.zed_delta.settings.buffer_font_size, 16);
    assert!(view.execute_palette_action("zed: font size:7").is_err());
    assert!(view.execute_palette_action("zed: font size:37").is_err());
    assert!(view.execute_palette_action("zed: font size:abc").is_err());

    // Local history named snapshot + targeted restore round-trips buffer text.
    assert!(
        view.execute_palette_action("history: snapshot:baseline")
            .is_ok()
    );
    let snap_id = view
        .shell
        .ide()
        .buffers
        .get("src/main.rs")
        .and_then(|b| b.local_history.list().last().map(|s| s.id))
        .ok_or("missing local history snapshot")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.buffer = srx_editor::RopeBuffer::from_str("fn main() { /* edited */ }\n");
        doc.refresh_derived();
    }
    assert!(
        view.execute_palette_action(&format!("history: restore:{snap_id}"))
            .is_ok()
    );
    let restored = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert_eq!(restored, "fn main() { println!(\"v1\"); }\n");
    assert!(
        view.execute_palette_action("history: restore:999999")
            .is_err()
    );
    assert!(
        view.execute_palette_action("history: restore:nope")
            .is_err()
    );

    // TV kiosk denies all 9 new mutating Slice 43A actions.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/main.rs")?;
    for cmd in [
        "zed: cycle cursor shape",
        "zed: cycle line height",
        "zed: toggle hard tabs",
        "zed: toggle git gutter",
        "zed: toggle indent guides",
        "zed: toggle inlay hints",
        "zed: font size:16",
        "history: snapshot:kiosk",
        "history: restore:1",
    ] {
        assert_eq!(
            kiosk.execute_palette_action(cmd),
            Err(SurfaceError::TvKioskReadOnly),
            "expected kiosk refusal for {cmd}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave6d_word_desc_semicolon_blockquote_xml_digits_md_and_doc_edge_cursors()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave6d-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/wd.txt"), "a\none two three\nx y\np q\n")?;
    std::fs::write(dir.join("src/sc.txt"), "a; b; ; c\n")?;
    std::fs::write(dir.join("src/bq.txt"), "  alpha\n\n  beta\n")?;
    std::fs::write(dir.join("src/xml.txt"), "<a b=\"1\" c='2'>&</a>")?;
    std::fs::write(dir.join("src/dg.txt"), "ab12cd34")?;
    std::fs::write(dir.join("src/kd.txt"), "ab12cd34")?;
    std::fs::write(dir.join("src/rw.txt"), "one two three\nfour five")?;
    std::fs::write(
        dir.join("src/md.txt"),
        "## **Bold** *it* `code` [link](https://example.com) snake_case",
    )?;
    std::fs::write(dir.join("src/doc.txt"), "hello world")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/wd.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.sort_lines_by_word_count_desc")?);
    assert_eq!(active_text(&view), "one two three\nx y\np q\na\n");

    view.open_workspace_file("src/sc.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.split_lines_on_semicolon")?);
    assert_eq!(active_text(&view), "a\nb\nc\n");
    assert!(
        view.execute_palette_action("editor: join lines with semicolon")
            .is_ok()
    );
    assert_eq!(active_text(&view), "a; b; c\n");

    view.open_workspace_file("src/bq.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.toggle_blockquote")?);
    assert_eq!(active_text(&view), "  > alpha\n\n  > beta\n");
    assert!(
        view.execute_palette_action("editor: toggle markdown blockquote")
            .is_ok()
    );
    assert_eq!(active_text(&view), "  alpha\n\n  beta\n");

    view.open_workspace_file("src/xml.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.xml_escape")?);
    assert_eq!(
        active_text(&view),
        "&lt;a b=&quot;1&quot; c=&apos;2&apos;&gt;&amp;&lt;/a&gt;"
    );
    assert!(view.select_all_in_active_doc());
    assert!(view.execute_palette_action("editor: xml unescape").is_ok());
    assert_eq!(active_text(&view), "<a b=\"1\" c='2'>&</a>");

    view.open_workspace_file("src/dg.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.strip_digits")?);
    assert_eq!(active_text(&view), "abcd");

    view.open_workspace_file("src/kd.txt")?;
    assert!(
        view.execute_palette_action("editor: keep digits only")
            .is_ok()
    );
    assert_eq!(active_text(&view), "1234");

    view.open_workspace_file("src/rw.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.reverse_words")?);
    assert_eq!(active_text(&view), "three two one\nfive four");

    view.open_workspace_file("src/md.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.strip_markdown")?);
    assert_eq!(active_text(&view), "Bold it code link snake_case");

    view.open_workspace_file("src/doc.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = vec![srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(3),
            head: srx_editor::CharOffset(6),
            preferred_col: None,
        }];
    }
    assert!(view.dispatch_sublime_command_id("editor.select_to_bof")?);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| (d.cursors.selections[0].anchor, d.cursors.selections[0].head)),
        Some((srx_editor::CharOffset(3), srx_editor::CharOffset(0)))
    );
    assert!(view.dispatch_sublime_command_id("editor.select_to_eof")?);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| (d.cursors.selections[0].anchor, d.cursors.selections[0].head)),
        Some((srx_editor::CharOffset(3), srx_editor::CharOffset(11)))
    );

    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(4),
                head: srx_editor::CharOffset(1),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(6),
                head: srx_editor::CharOffset(10),
                preferred_col: None,
            },
        ];
    }
    assert!(view.dispatch_sublime_command_id("editor.collapse_selections_to_start")?);
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| (
            d.cursors.selections.len(),
            d.cursors.selections[0].ordered(),
            d.cursors.selections[1].ordered()
        )),
        Some((
            2,
            (srx_editor::CharOffset(1), srx_editor::CharOffset(1)),
            (srx_editor::CharOffset(6), srx_editor::CharOffset(6))
        ))
    );
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(4),
                head: srx_editor::CharOffset(1),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(6),
                head: srx_editor::CharOffset(10),
                preferred_col: None,
            },
        ];
    }
    assert!(
        view.execute_palette_action("editor: collapse selections to end")
            .is_ok()
    );
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| (
            d.cursors.selections[0].ordered(),
            d.cursors.selections[1].ordered()
        )),
        Some((
            (srx_editor::CharOffset(4), srx_editor::CharOffset(4)),
            (srx_editor::CharOffset(10), srx_editor::CharOffset(10))
        ))
    );

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/doc.txt")?;
    assert!(kiosk.select_to_doc_boundary(true).is_ok());
    assert!(kiosk.collapse_selections_to_edge(false).is_ok());
    assert_eq!(
        kiosk.execute_palette_action("editor: strip digits"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.dispatch_sublime_command_id("editor.toggle_blockquote"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase44_antigravity_preview_browser_media_pdf_and_delta_url()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::media::MediaStreamRegistry;
    use crate::subsystems::PreviewSurfaceMode;

    let mut view = SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);

    // Browser URL navigation accepts public HTTPS and `<branch>-<hash>.localhost` previews.
    view.execute_palette_action("preview: open url:https://example.com")?;
    assert_eq!(view.preview_mode, PreviewSurfaceMode::Browser);
    assert!(
        view.shell
            .subsystems()
            .simple_browser
            .current_url
            .as_deref()
            .is_some_and(|u| u.starts_with("https://example.com"))
    );
    view.execute_palette_action("preview: open url:http://feat-a1b2c3.localhost:8080")?;
    assert_eq!(view.preview_mode, PreviewSurfaceMode::Browser);
    assert!(
        view.shell
            .subsystems()
            .simple_browser
            .current_url
            .as_deref()
            .is_some_and(|u| u.contains("feat-a1b2c3.localhost:8080"))
    );

    // Rejected browser URLs fail closed before mutating preview_mode.
    view.execute_palette_action("preview: visual pdf")?;
    assert_eq!(view.preview_mode, PreviewSurfaceMode::Pdf);
    for bad in [
        "preview: open url:",
        "preview: open url:http://127.0.0.1:8080",
        "preview: open url:javascript:alert(1)",
        "preview: open url:file:///etc/passwd",
        "preview: open url:http://169.254.169.254/latest/meta-data",
    ] {
        assert!(
            view.execute_palette_action(bad).is_err(),
            "expected err for {bad}"
        );
        assert_eq!(view.preview_mode, PreviewSurfaceMode::Pdf);
    }

    // Embedded Delta preview enforces `<branch>-<hash>.localhost` PreviewUrlGuard.
    view.execute_palette_action("delta: preview url:http://feat-a1b2c3.localhost:3000")?;
    assert!(view.zed_delta.embedded_preview_open);
    assert!(
        view.zed_delta
            .embedded_preview_url
            .as_deref()
            .is_some_and(|u| u.contains("feat-a1b2c3.localhost:3000"))
    );
    for bad in [
        "delta: preview url:",
        "delta: preview url:http://127.0.0.1:3000",
        "delta: preview url:https://example.com",
        "delta: preview url:javascript:alert(1)",
    ] {
        assert!(
            view.execute_palette_action(bad).is_err(),
            "expected err for {bad}"
        );
    }

    // Media carousel empty state + next/prev wraparound.
    view.execute_palette_action("preview: media prev")?;
    assert_eq!(view.status_message, "Media carousel empty.");
    let mut registry = MediaStreamRegistry::new([0x33u8; 32]);
    view.shell.subsystems_mut().media_carousel.add_item(
        &mut registry,
        "one.png",
        "assets/one.png",
        "image/png",
        128,
        9_999_999,
    )?;
    view.shell.subsystems_mut().media_carousel.add_item(
        &mut registry,
        "two.png",
        "assets/two.png",
        "image/png",
        256,
        9_999_999,
    )?;
    view.execute_palette_action("preview: media next")?;
    assert_eq!(
        view.shell
            .subsystems()
            .media_carousel
            .active()
            .map(|i| i.label.as_str()),
        Some("two.png")
    );
    view.execute_palette_action("preview: media prev")?;
    assert_eq!(
        view.shell
            .subsystems()
            .media_carousel
            .active()
            .map(|i| i.label.as_str()),
        Some("one.png")
    );
    view.execute_palette_action("preview: media prev")?;
    assert_eq!(
        view.shell
            .subsystems()
            .media_carousel
            .active()
            .map(|i| i.label.as_str()),
        Some("two.png")
    );

    // Visual PDF goto page clamping + zoom reset.
    view.shell.subsystems_mut().pdf_viewer.open("guide.pdf", 5);
    view.execute_palette_action("preview: pdf goto:3")?;
    assert_eq!(view.shell.subsystems().pdf_viewer.current_page, 3);
    view.execute_palette_action("preview: pdf goto:99")?;
    assert_eq!(view.shell.subsystems().pdf_viewer.current_page, 5);
    assert!(view.execute_palette_action("preview: pdf goto:0").is_err());
    assert!(
        view.execute_palette_action("preview: pdf goto:abc")
            .is_err()
    );
    view.execute_palette_action("preview: pdf zoom in")?;
    assert_eq!(view.shell.subsystems().pdf_viewer.zoom_pct, 125);
    view.execute_palette_action("preview: pdf reset zoom")?;
    assert_eq!(view.shell.subsystems().pdf_viewer.zoom_pct, 100);

    // TV kiosk denies mutating preview controls.
    let mut kiosk = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
    for cmd in [
        "preview: media prev",
        "preview: open url:https://example.com",
        "delta: preview url:http://feat-a1b2c3.localhost:3000",
    ] {
        assert_eq!(
            kiosk.execute_palette_action(cmd),
            Err(SurfaceError::TvKioskReadOnly),
            "expected kiosk refusal for {cmd}"
        );
    }

    Ok(())
}

#[test]
fn zed_phase44_targeted_lsp_code_action_and_named_rename() -> Result<(), Box<dyn std::error::Error>>
{
    use srx_editor::TextBuffer as _;

    let dir = std::env::temp_dir().join(format!("srx-gpui-zed-p44b-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    let initial = "fn old_name() -> i32 { old_name() }\n";
    std::fs::write(dir.join("src/main.rs"), initial)?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/main.rs")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 0;
        doc.cursor_col = 4; // inside `old_name`
    }

    // Populate two distinct code actions: index 0 preferred, index 1 non-preferred.
    let uri = format!("file://{}/src/main.rs", dir.display());
    let zero_pos = srx_proto::LspPosDto {
        line: 0,
        character: 0,
    };
    view.shell.ide_mut().lsp_overlay.code_actions = vec![
        crate::ide::LspOverlayCodeAction {
            title: "Preferred action".to_owned(),
            kind: Some("quickfix".to_owned()),
            is_preferred: true,
            edits: vec![srx_proto::LspFileEditsDto {
                uri: uri.clone(),
                edits: vec![srx_proto::LspTextEditDto {
                    range: srx_proto::LspRangeDto {
                        start: zero_pos,
                        end: zero_pos,
                    },
                    new_text: "// action0\n".to_owned(),
                }],
            }],
        },
        crate::ide::LspOverlayCodeAction {
            title: "Secondary action".to_owned(),
            kind: Some("refactor".to_owned()),
            is_preferred: false,
            edits: vec![srx_proto::LspFileEditsDto {
                uri,
                edits: vec![srx_proto::LspTextEditDto {
                    range: srx_proto::LspRangeDto {
                        start: zero_pos,
                        end: zero_pos,
                    },
                    new_text: "// action1\n".to_owned(),
                }],
            }],
        },
    ];

    assert!(
        view.execute_palette_action("lsp: apply code action:9")
            .is_err()
    );
    assert!(
        view.execute_palette_action("lsp: apply code action:abc")
            .is_err()
    );
    view.execute_palette_action("lsp: apply code action:1")?;
    let after_action = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert!(after_action.starts_with("// action1\n"));
    assert!(!after_action.contains("// action0"));

    // Move cursor to `old_name` on line 1 after the inserted comment.
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursor_line = 1;
        doc.cursor_col = 4;
    }

    // Named rename validates identifier and prepares + applies rename preview.
    assert!(view.execute_palette_action("lsp: rename:").is_err());
    assert!(view.execute_palette_action("lsp: rename:bad-name").is_err());
    assert!(view.execute_palette_action("lsp: rename:old_name").is_err());
    view.execute_palette_action("lsp: rename:better_name")?;
    assert!(
        !view.shell.ide().lsp_overlay.rename_preview.is_empty(),
        "expected rename preview entries"
    );
    assert!(
        view.shell
            .ide()
            .lsp_overlay
            .rename_preview
            .iter()
            .all(|e| e.new_text == "better_name")
    );
    view.execute_palette_action("lsp: apply rename")?;
    let after_rename = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert!(after_rename.contains("fn better_name() -> i32 { better_name() }"));
    assert!(
        view.execute_palette_action("lsp: rename:better_name")
            .is_err()
    );

    // TV kiosk refuses both targeted LSP actions.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/main.rs")?;
    for cmd in ["lsp: apply code action:0", "lsp: rename:kiosk_name"] {
        assert_eq!(
            kiosk.execute_palette_action(cmd),
            Err(SurfaceError::TvKioskReadOnly),
            "expected kiosk refusal for {cmd}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn browser_selection_waits_in_the_composer_tagged_untrusted() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let sel = srx_proto::BrowserSelectionPayload {
        profile: "default".to_owned(),
        origin: "https://example.test".to_owned(),
        frame_epoch: 1,
        element_handle: "@e1".to_owned(),
        role: "button".to_owned(),
        text_snippet: "Buy now".to_owned(),
        screenshot_digest_hex: None,
        trust_rank: srx_proto::TrustRank::UntrustedExternal,
    };

    view.attach_browser_selection(&sel);
    assert_eq!(view.chat_composer_model.chips().len(), 1);
    assert_eq!(
        view.chat_composer_model.chips()[0].payload,
        sel.chat_context()
    );
    assert!(
        view.oc
            .chat_messages
            .last()
            .is_some_and(|m| srx_proto::contains_untrusted_web(m))
    );

    // A slash command neither carries nor drops the waiting page content.
    view.oc.chat_composer.input = "/themes".to_owned();
    view.submit_chat_composer_live();
    assert_eq!(view.chat_composer_model.chips().len(), 1);

    view.oc.chat_composer.input = "what is this".to_owned();
    view.submit_chat_composer_live();
    assert!(
        view.last_submitted_prompt
            .as_deref()
            .is_some_and(|p| p.starts_with("what is this") && p.contains(&sel.chat_context()))
    );
    assert!(view.chat_composer_model.chips().is_empty());

    // The daemon did not take a prompt: the typed text returns to the box, the frame to its chip.
    view.oc_send_prompt(format!("what is this\n\n{}", sel.chat_context()), false);
    assert_eq!(view.oc.chat_composer.input, "what is this");
    assert_eq!(view.chat_composer_model.chips().len(), 1);
    assert_eq!(
        view.chat_composer_model.chips()[0].payload,
        sel.chat_context()
    );

    // A draft that waited for another session returns the same way.
    view.chat_composer_model.clear();
    view.oc.chat_composer.input.clear();
    view.oc.pending_prompt_drafts.insert(
        "other-session".to_owned(),
        format!("and this\n\n{}", sel.chat_context()),
    );
    view.oc_switch_session("other-session".to_owned());
    assert_eq!(view.oc.chat_composer.input, "and this");
    assert_eq!(view.chat_composer_model.chips().len(), 1);
}

#[test]
fn browser_selection_with_a_secret_does_not_jam_the_composer() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let secret = format!("sk-proj-{}", "a1B2".repeat(12));
    view.attach_browser_selection(&srx_proto::BrowserSelectionPayload {
        profile: "default".to_owned(),
        origin: "https://example.test".to_owned(),
        frame_epoch: 1,
        element_handle: "@e1".to_owned(),
        role: "text".to_owned(),
        text_snippet: format!("key {secret}"),
        screenshot_digest_hex: None,
        trust_rank: srx_proto::TrustRank::UntrustedExternal,
    });

    view.oc.chat_composer.input = "what is this".to_owned();
    view.submit_chat_composer_live();

    assert!(
        view.chat_composer_model.chips().is_empty(),
        "status: {}",
        view.status_message
    );
    assert!(
        view.last_submitted_prompt
            .as_deref()
            .is_some_and(|p| srx_proto::contains_untrusted_web(p) && !p.contains(&secret))
    );
}

#[test]
fn gpui_sublime_wave6e_pipe_last_word_trim_edge_c_rot47_ascii_spaces_rev_wrap_drop()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave6e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/p.txt"), "a | b | | c\n")?;
    std::fs::write(dir.join("src/lw.txt"), "z Beta\na alpha\nm Gamma\n")?;
    std::fs::write(dir.join("src/te.txt"), "\n  \none\n\ntwo\n  \n")?;
    std::fs::write(dir.join("src/cs.txt"), "a\"b\nc")?;
    std::fs::write(dir.join("src/r47.txt"), "Hello, 123!")?;
    std::fs::write(dir.join("src/na.txt"), "café résumé!")?;
    std::fs::write(dir.join("src/sp.txt"), "a   \t b\nc\t\td")?;
    std::fs::write(dir.join("src/rc.txt"), "abc\n123")?;
    std::fs::write(dir.join("src/wdq.txt"), "hi")?;
    std::fs::write(dir.join("src/wsq.txt"), "hi")?;
    std::fs::write(dir.join("src/wab.txt"), "hi")?;
    std::fs::write(dir.join("src/dc.txt"), "ab cd ef")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/p.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.split_lines_on_pipe")?);
    assert_eq!(active_text(&view), "a\nb\nc\n");
    assert!(
        view.execute_palette_action("editor: join lines with pipe")
            .is_ok()
    );
    assert_eq!(active_text(&view), "a | b | c\n");

    view.open_workspace_file("src/lw.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.sort_lines_by_last_word")?);
    assert_eq!(active_text(&view), "a alpha\nz Beta\nm Gamma\n");

    view.open_workspace_file("src/te.txt")?;
    assert!(
        view.execute_palette_action("editor: trim leading and trailing blank lines")
            .is_ok()
    );
    assert_eq!(active_text(&view), "one\n\ntwo\n");

    view.open_workspace_file("src/cs.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.c_string_escape")?);
    assert_eq!(active_text(&view), "a\\\"b\\nc");
    assert!(view.select_all_in_active_doc());
    assert!(
        view.execute_palette_action("editor: unescape c string")
            .is_ok()
    );
    assert_eq!(active_text(&view), "a\"b\nc");

    view.open_workspace_file("src/r47.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.rot47")?);
    assert_ne!(active_text(&view), "Hello, 123!");
    assert!(view.select_all_in_active_doc());
    assert!(view.execute_palette_action("editor: rot47").is_ok());
    assert_eq!(active_text(&view), "Hello, 123!");

    view.open_workspace_file("src/na.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.strip_non_ascii")?);
    assert_eq!(active_text(&view), "caf rsum!");

    view.open_workspace_file("src/sp.txt")?;
    assert!(
        view.execute_palette_action("editor: collapse spaces per line")
            .is_ok()
    );
    assert_eq!(active_text(&view), "a b\nc d");

    view.open_workspace_file("src/rc.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.reverse_chars_per_line")?);
    assert_eq!(active_text(&view), "cba\n321");

    view.open_workspace_file("src/wdq.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.wrap_with_double_quotes")?);
    assert_eq!(active_text(&view), "\"hi\"");

    view.open_workspace_file("src/wsq.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(
        view.execute_palette_action("editor: wrap with single quotes")
            .is_ok()
    );
    assert_eq!(active_text(&view), "'hi'");

    view.open_workspace_file("src/wab.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.wrap_with_angle_brackets")?);
    assert_eq!(active_text(&view), "<hi>");

    view.open_workspace_file("src/dc.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = vec![
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(0),
                head: srx_editor::CharOffset(2),
                preferred_col: None,
            },
            srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(3),
                head: srx_editor::CharOffset(5),
                preferred_col: None,
            },
        ];
    }
    assert!(view.dispatch_sublime_command_id("editor.drop_first_cursor")?);
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| (
            d.cursors.selections.len(),
            d.cursors.selections[0].ordered()
        )),
        Some((1, (srx_editor::CharOffset(3), srx_editor::CharOffset(5))))
    );

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/dc.txt")?;
    assert!(kiosk.drop_first_cursor().is_ok());
    assert_eq!(
        kiosk.dispatch_sublime_command_id("editor.wrap_with_double_quotes"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("editor: strip non-ascii characters"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.dispatch_sublime_command_id("editor.split_lines_on_pipe"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn approval_decide_req_and_status_carry_session_scope_note() {
    let digest = [7u8; 32];
    let req = crate::gpui::rpc::build_approval_decide_req(
        "ap-sess".to_owned(),
        true,
        Some("allow_for_session".to_owned()),
        Some(digest),
    );
    assert_eq!(req.approval_id, "ap-sess");
    assert!(req.allow);
    assert_eq!(req.actor, "desktop-user");
    assert_eq!(req.note.as_deref(), Some("allow_for_session"));
    assert_eq!(req.payload_blake3, Some(digest));

    assert_eq!(
        crate::gpui::rpc::approval_decision_status_message(
            "ap-sess",
            true,
            Some("allow_for_session")
        ),
        "Approved ap-sess for session."
    );
    assert_eq!(
        crate::gpui::rpc::approval_decision_status_message("ap-1", true, None),
        "Approved ap-1."
    );
    assert_eq!(
        crate::gpui::rpc::approval_decision_status_message("ap-1", false, None),
        "Denied ap-1."
    );
}

#[test]
fn approval_capsule_s_key_routes_session_approval_and_blocks_in_kiosk_tv() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    let rec = srx_proto::PendingApprovalRecord {
        id: "ap-s".to_owned(),
        session_id: Some("s-1".to_owned()),
        title: "Run tests".to_owned(),
        scope: "exec".to_owned(),
        status: "pending".to_owned(),
        created_ns: 1,
        decided_ns: None,
        thread_id: None,
        action_digest: None,
        action_risk: Some("Non-Reversible".to_owned()),
        payload_blake3: None,
        assurance_ext: None,
    };
    let mut live = view.shell.live_state().clone();
    live.approvals = vec![rec];
    live.pending_approval_count = 1;
    view.shell.set_live_state_for_test(live);
    view.open_approval_capsule();
    view.status_message = crate::gpui::capsule::APPROVAL_ESC_MICRO_HINT.to_owned();

    // Non-Reversible 500 ms dwell applies to session-scoped approval as well.
    let dwell_err = view
        .decide_approval_with_note(
            "ap-s".to_owned(),
            true,
            Some("allow_for_session".to_owned()),
        )
        .err()
        .unwrap_or_else(|| panic!("expected 500 ms dwell error"));
    assert!(dwell_err.to_string().contains("500 ms safety dwell"));

    assert!(view.handle_key_input_with_modifiers("s", Some("s"), false, false, false));
    assert_ne!(
        view.status_message,
        crate::gpui::capsule::APPROVAL_ESC_MICRO_HINT
    );
    assert!(view.approval_capsule_open);

    // TV kiosk mode rejects mutating session-scoped approval requests.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    let kiosk_err = kiosk
        .decide_approval_with_note(
            "ap-s".to_owned(),
            true,
            Some("allow_for_session".to_owned()),
        )
        .err()
        .unwrap_or_else(|| panic!("expected TvKioskReadOnly"));
    assert!(matches!(kiosk_err, SurfaceError::TvKioskReadOnly));
}

#[test]
fn orca_gpui_worktree_and_run_helpers_enforce_kiosk_and_fail_fast_validation() {
    let mut kiosk = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.update_worktree_card_state("wt-1".to_owned(), srx_proto::WorktreeCardState::InReview),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.start_run(Some("run-1".to_owned())),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.update_run_status("r1".to_owned(), "stopped"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.create_quick_worktree(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.create_quick_worktree_cow(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.commit_selected_worktree("feat: ok".to_owned()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.push_selected_worktree("origin".to_owned()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.draft_selected_worktree_pr(),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let mut desk = SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);
    assert!(matches!(
        desk.update_worktree_card_state("   ".to_owned(), srx_proto::WorktreeCardState::InProgress),
        Err(SurfaceError::Platform(msg)) if msg.contains("worktree id cannot be empty")
    ));
    assert!(matches!(
        desk.start_run(Some("   ".to_owned())),
        Err(SurfaceError::Platform(msg)) if msg.contains("run name cannot be empty")
    ));
    assert!(matches!(
        desk.update_run_status("  ".to_owned(), "stopped"),
        Err(SurfaceError::Platform(msg)) if msg.contains("run id cannot be empty")
    ));
    assert!(matches!(
        desk.update_run_status("r1".to_owned(), "bogus"),
        Err(SurfaceError::Platform(msg)) if msg.contains("invalid run status")
    ));
    assert!(matches!(
        desk.commit_selected_worktree("   ".to_owned()),
        Err(SurfaceError::Platform(msg)) if msg.contains("commit message cannot be empty")
    ));

    // Worktree scope switches workspace root, rescans files, picks scoped PTY and chat session.
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let base = std::env::temp_dir().join(format!("srx-ui-wt-scope-{}-{stamp}", std::process::id()));
    let main_dir = base.join("main-repo");
    let wt_dir = base.join("wt-alpha");
    let _ = std::fs::create_dir_all(&main_dir);
    let _ = std::fs::create_dir_all(&wt_dir);
    let _ = std::fs::write(main_dir.join("main.rs"), "fn main() {}\n");
    let _ = std::fs::write(wt_dir.join("alpha.rs"), "fn alpha() {}\n");

    let mut scoped_view = SharbhDesktopView::with_workspace(
        None,
        Some(main_dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(
        scoped_view.primary_workspace_root.as_deref(),
        Some(main_dir.as_path())
    );
    assert!(
        scoped_view
            .workspace
            .files
            .iter()
            .any(|f| f.rel_path == "main.rs")
    );
    let mut wt_live = scoped_view.shell.live_state().clone();
    wt_live.worktrees.push(srx_proto::WorktreeRecord {
        id: "wt-1".to_owned(),
        slug: "wt-alpha".to_owned(),
        branch: "task/alpha".to_owned(),
        path: wt_dir.to_string_lossy().into_owned(),
        base_ref: "main".to_owned(),
        card_state: srx_proto::WorktreeCardState::Todo,
        created_ns: 1,
        updated_ns: 1,
    });
    wt_live.sessions.push(srx_proto::LiveSessionInfo {
        session_id: "pty-main".to_owned(),
        worktree_id: None,
        cwd: main_dir.to_string_lossy().into_owned(),
        program: "/bin/sh".to_owned(),
        pid: 100,
        cols: 80,
        rows: 24,
        last_seq: 0,
        alive: true,
        exit_code: None,
        created_ns: 1,
    });
    wt_live.sessions.push(srx_proto::LiveSessionInfo {
        session_id: "pty-wt1".to_owned(),
        worktree_id: Some("wt-1".to_owned()),
        cwd: wt_dir.to_string_lossy().into_owned(),
        program: "/bin/sh".to_owned(),
        pid: 101,
        cols: 80,
        rows: 24,
        last_seq: 0,
        alive: true,
        exit_code: None,
        created_ns: 2,
    });
    scoped_view.shell.set_live_state_for_test(wt_live);
    scoped_view.oc.sessions.push(srx_proto::ChatSessionRecord {
        session_id: "chat-wt1".to_owned(),
        parent_session_id: None,
        repo_id: "repo".to_owned(),
        title: "Alpha chat".to_owned(),
        agent_mode: "Build".to_owned(),
        autonomy_mode: "PairXp".to_owned(),
        sandbox_tier: "Tier2OsSandbox".to_owned(),
        egress_tier: "AirgapLocal".to_owned(),
        tainted: false,
        archived: false,
        created_ns: 1,
        updated_ns: 1,
        worktree_id: Some("wt-1".to_owned()),
        terminal_session_id: None,
        browser_profile_id: None,
    });
    let (scoped_ptys, hidden_ptys) = crate::gpui::pty::scoped_terminal_sessions(
        &scoped_view.shell.live_state().sessions,
        Some("wt-1"),
    );
    assert_eq!(scoped_ptys.len(), 1);
    assert_eq!(scoped_ptys[0].session_id, "pty-wt1");
    assert_eq!(hidden_ptys, 1);

    scoped_view.select_worktree("wt-1".to_owned());
    assert_eq!(
        scoped_view.workspace.root.as_deref(),
        Some(wt_dir.as_path())
    );
    assert!(
        scoped_view
            .workspace
            .files
            .iter()
            .any(|f| f.rel_path == "alpha.rs")
    );
    assert_eq!(scoped_view.selected_session.as_deref(), Some("pty-wt1"));
    assert_eq!(
        scoped_view.oc.active_session_id.as_deref(),
        Some("chat-wt1")
    );
    scoped_view.clear_selected_worktree();
    assert_eq!(scoped_view.selected_worktree, None);
    assert_eq!(
        scoped_view.workspace.root.as_deref(),
        Some(main_dir.as_path())
    );
    assert!(
        scoped_view
            .workspace
            .files
            .iter()
            .any(|f| f.rel_path == "main.rs")
    );
    assert_eq!(
        SharbhDesktopView::next_worktree_card_state(srx_proto::WorktreeCardState::Todo),
        srx_proto::WorktreeCardState::InProgress
    );
    assert_eq!(
        SharbhDesktopView::next_worktree_card_state(srx_proto::WorktreeCardState::InProgress),
        srx_proto::WorktreeCardState::InReview
    );
    assert_eq!(
        SharbhDesktopView::next_worktree_card_state(srx_proto::WorktreeCardState::InReview),
        srx_proto::WorktreeCardState::Completed
    );
    assert_eq!(
        SharbhDesktopView::next_worktree_card_state(srx_proto::WorktreeCardState::Completed),
        srx_proto::WorktreeCardState::Todo
    );
    assert_eq!(
        kiosk.spawn_worktree_terminal("wt-1".to_owned()),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.remove_selected_worktree(false),
        Err(SurfaceError::TvKioskReadOnly)
    );
    let _ = std::fs::remove_dir_all(&base);

    let live = DesktopLiveState {
        egress_tier: Some(srx_proto::EgressTier::LanVpnMesh),
        ..DesktopLiveState::default()
    };
    desk.shell.set_live_state_for_test(live);
    for bad_remote in ["", "   ", "--delete", "origin bad", "origin\nline"] {
        assert!(matches!(
            desk.push_selected_worktree(bad_remote.to_owned()),
            Err(SurfaceError::Platform(msg)) if msg.contains("invalid git remote name")
        ));
    }
}

#[test]
fn zed_phase45_antigravity_internal_tools_processes_output_plugins_workspace_profiles()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::subsystems::{OutputLogLevel, PluginListEntry, UiProcessEntry};

    let mut view = SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);

    // Processes: protect daemon PIDs, validate input, terminate workers.
    view.shell
        .subsystems_mut()
        .processes
        .upsert(UiProcessEntry {
            pid: 100,
            name: "srxd".to_owned(),
            kind: "daemon".to_owned(),
            protected_daemon: true,
            rss_kib: 12_000,
        })?;
    view.shell
        .subsystems_mut()
        .processes
        .upsert(UiProcessEntry {
            pid: 200,
            name: "worker-1".to_owned(),
            kind: "worker".to_owned(),
            protected_daemon: false,
            rss_kib: 4_000,
        })?;
    for bad in [
        "processes: terminate:100",
        "processes: terminate:0",
        "processes: terminate:abc",
        "processes: terminate:999",
    ] {
        assert!(
            view.execute_palette_action(bad).is_err(),
            "expected err: {bad}"
        );
    }
    view.execute_palette_action("processes: terminate:200")?;
    let pids: Vec<u32> = view
        .shell
        .subsystems()
        .processes
        .processes
        .iter()
        .map(|p| p.pid)
        .collect();
    assert_eq!(pids, vec![100]);

    // Output channels: select, cycle log level, clear active channel only.
    view.shell
        .subsystems_mut()
        .output
        .append("Sharbh", OutputLogLevel::Trace, "trace msg");
    view.shell
        .subsystems_mut()
        .output
        .append("Sharbh", OutputLogLevel::Error, "error msg");
    view.shell
        .subsystems_mut()
        .output
        .append("LSP", OutputLogLevel::Info, "lsp ready");
    view.execute_palette_action("output: select:LSP")?;
    assert_eq!(view.shell.subsystems().output.active_channel, "LSP");
    assert!(
        view.execute_palette_action("output: select:Missing")
            .is_err()
    );
    for expected in [
        OutputLogLevel::Info,
        OutputLogLevel::Warn,
        OutputLogLevel::Error,
        OutputLogLevel::Trace,
    ] {
        view.execute_palette_action("output: cycle level")?;
        assert_eq!(view.shell.subsystems().output.min_level, expected);
    }
    view.execute_palette_action("output: clear")?;
    assert!(
        view.shell
            .subsystems()
            .output
            .channels
            .get("LSP")
            .is_some_and(Vec::is_empty)
    );
    assert_eq!(
        view.shell
            .subsystems()
            .output
            .channels
            .get("Sharbh")
            .map(Vec::len),
        Some(2)
    );

    // Plugins: require signature verification before install/enable; toggle/uninstall.
    view.shell
        .subsystems_mut()
        .plugins
        .register(PluginListEntry {
            plugin_id: "acme.lint".to_owned(),
            display_name: "Acme Lint".to_owned(),
            version: "1.0.0".to_owned(),
            signature_verified: true,
            installed: false,
            enabled: false,
            capabilities: vec!["fs.read".to_owned()],
            max_fuel: 1_000_000,
            max_memory_bytes: 8 * 1024 * 1024,
        })?;
    view.shell
        .subsystems_mut()
        .plugins
        .register(PluginListEntry {
            plugin_id: "evil.unsigned".to_owned(),
            display_name: "Unsigned".to_owned(),
            version: "0.1.0".to_owned(),
            signature_verified: false,
            installed: false,
            enabled: false,
            capabilities: vec![],
            max_fuel: 100_000,
            max_memory_bytes: 1024 * 1024,
        })?;
    assert!(
        view.execute_palette_action("plugins: install:evil.unsigned")
            .is_err()
    );
    view.execute_palette_action("plugins: install:acme.lint")?;
    view.execute_palette_action("plugins: disable:acme.lint")?;
    let disabled = view
        .shell
        .subsystems()
        .plugins
        .visible_plugins()
        .into_iter()
        .find(|p| p.plugin_id == "acme.lint")
        .map(|p| (p.installed, p.enabled));
    assert_eq!(disabled, Some((true, false)));
    view.execute_palette_action("plugins: enable:acme.lint")?;
    let enabled = view
        .shell
        .subsystems()
        .plugins
        .visible_plugins()
        .into_iter()
        .find(|p| p.plugin_id == "acme.lint")
        .map(|p| (p.installed, p.enabled));
    assert_eq!(enabled, Some((true, true)));
    view.execute_palette_action("plugins: uninstall:acme.lint")?;
    let uninstalled = view
        .shell
        .subsystems()
        .plugins
        .visible_plugins()
        .into_iter()
        .find(|p| p.plugin_id == "acme.lint")
        .map(|p| (p.installed, p.enabled));
    assert_eq!(uninstalled, Some((false, false)));
    assert!(
        view.execute_palette_action("plugins: uninstall:nonexistent")
            .is_err()
    );

    // Multi-root workspace, profile switch, and test watch toggle.
    view.execute_palette_action("workspace: add root:crates/srx-ui")?;
    assert!(
        view.shell
            .subsystems()
            .workspace_trust
            .roots
            .contains(&"crates/srx-ui".to_owned())
    );
    assert!(
        view.execute_palette_action("workspace: add root:../etc")
            .is_err()
    );
    assert!(view.execute_palette_action("workspace: add root:").is_err());

    view.execute_palette_action("profile: switch:Review")?;
    assert_eq!(
        view.shell.subsystems().workspace_trust.active_profile,
        "Review"
    );
    assert!(
        view.execute_palette_action("profile: switch:NoSuchProfile")
            .is_err()
    );

    let watch0 = view.shell.subsystems().tests.continuous_watch;
    view.execute_palette_action("tests: toggle watch")?;
    assert_eq!(view.shell.subsystems().tests.continuous_watch, !watch0);
    view.execute_palette_action("tests: toggle watch")?;
    assert_eq!(view.shell.subsystems().tests.continuous_watch, watch0);

    // TV kiosk refuses all mutating Slice 45A actions.
    let mut kiosk = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
    for cmd in [
        "tests: toggle watch",
        "output: clear",
        "processes: terminate:200",
        "plugins: install:acme.lint",
        "plugins: enable:acme.lint",
        "plugins: disable:acme.lint",
        "plugins: uninstall:acme.lint",
        "workspace: add root:crates/srx-ui",
        "profile: switch:Review",
    ] {
        assert_eq!(
            kiosk.execute_palette_action(cmd),
            Err(SurfaceError::TvKioskReadOnly),
            "expected kiosk refusal for {cmd}"
        );
    }

    Ok(())
}

#[test]
fn zed_phase46_marketplace_notebook_and_debug_console() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-zed-p46-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let ipynb = r##"{
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": { "kernelspec": { "name": "python3", "display_name": "Python 3" } },
        "cells": [
            { "cell_type": "markdown", "source": ["# Heading\n"] },
            { "cell_type": "code", "source": ["print(1)\n"], "outputs": [] }
        ]
    }"##;
    std::fs::write(dir.join("analysis.ipynb"), ipynb)?;
    std::fs::write(dir.join("notes.txt"), "plain text")?;
    std::fs::write(dir.join("bad.ipynb"), "{not valid json")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    // Marketplace search, tap, shard, invalid tap rejection, clear.
    view.execute_palette_action("marketplace: search:rust")?;
    assert_eq!(view.shell.subsystems().marketplace.query, "rust");
    view.execute_palette_action("marketplace: tap:core-tap")?;
    assert_eq!(
        view.shell.subsystems().marketplace.selected_tap.as_deref(),
        Some("core-tap")
    );
    view.execute_palette_action("marketplace: shard:shard-01")?;
    assert_eq!(
        view.shell
            .subsystems()
            .marketplace
            .selected_shard
            .as_deref(),
        Some("shard-01")
    );
    assert!(
        view.execute_palette_action("marketplace: tap:../bad")
            .is_err()
    );
    view.execute_palette_action("marketplace: clear search")?;
    assert!(view.shell.subsystems().marketplace.query.is_empty());
    assert_eq!(view.shell.subsystems().marketplace.selected_tap, None);
    assert_eq!(view.shell.subsystems().marketplace.selected_shard, None);

    // Read-only notebook open/close and confinement validation.
    view.execute_palette_action("notebook: open:analysis.ipynb")?;
    assert!(view.shell.subsystems().notebook.document.is_some());
    assert_eq!(view.shell.subsystems().notebook.outline.len(), 2);
    assert_eq!(
        view.shell.subsystems().notebook.selected_kernel.as_deref(),
        Some("python3")
    );
    view.execute_palette_action("notebook: close")?;
    assert!(view.shell.subsystems().notebook.document.is_none());
    assert!(view.shell.subsystems().notebook.outline.is_empty());
    for bad in [
        "notebook: open:../escape.ipynb",
        "notebook: open:notes.txt",
        "notebook: open:bad.ipynb",
    ] {
        assert!(
            view.execute_palette_action(bad).is_err(),
            "expected err: {bad}"
        );
    }

    // Debug console append, empty refusal, and clear.
    view.execute_palette_action("debug: console:print x")?;
    assert_eq!(view.shell.subsystems().debug.console_lines.len(), 1);
    assert!(view.execute_palette_action("debug: console:").is_err());
    view.execute_palette_action("debug: clear console")?;
    assert!(view.shell.subsystems().debug.console_lines.is_empty());

    // TV kiosk denies mutating Slice 46A actions.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    for cmd in [
        "debug: console:x",
        "debug: clear console",
        "notebook: open:analysis.ipynb",
        "notebook: close",
    ] {
        assert_eq!(
            kiosk.execute_palette_action(cmd),
            Err(SurfaceError::TvKioskReadOnly),
            "expected kiosk refusal for {cmd}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave6f_last_word_desc_tab_numbered_ext_radix_filter_sort_words_align_alt()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-wave6f-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/lwd.txt"), "z Beta\na alpha\nm Gamma\n")?;
    std::fs::write(dir.join("src/tb.txt"), "a\t b\t\tc\n")?;
    std::fs::write(dir.join("src/nl.txt"), "  alpha\n\n  beta\n")?;
    std::fs::write(
        dir.join("src/ex.txt"),
        "Makefile\nsrc/main.rs\nweb/app.css\nCargo.toml\n",
    )?;
    std::fs::write(dir.join("src/hx.txt"), "0x0a")?;
    std::fs::write(dir.join("src/cc.txt"), "a\x07b\x1bc\te\n")?;
    std::fs::write(dir.join("src/kl.txt"), "a1-b2! c")?;
    std::fs::write(dir.join("src/ka.txt"), "a1-b2! c")?;
    std::fs::write(dir.join("src/sw.txt"), "pear Apple banana\n2 1")?;
    std::fs::write(dir.join("src/ap.txt"), "a | 1\nlong | 2\n")?;
    std::fs::write(dir.join("src/ac.txt"), "a, 1\nlong, 2\n")?;
    std::fs::write(dir.join("src/cur.txt"), "aa bb cc dd")?;

    let active_text = |v: &SharbhDesktopView| -> String {
        v.workspace
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/lwd.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.sort_lines_by_last_word_desc")?);
    assert_eq!(active_text(&view), "m Gamma\nz Beta\na alpha\n");

    view.open_workspace_file("src/tb.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.split_lines_on_tab")?);
    assert_eq!(active_text(&view), "a\nb\nc\n");

    view.open_workspace_file("src/nl.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.toggle_numbered_list")?);
    assert_eq!(active_text(&view), "  1. alpha\n\n  2. beta\n");
    assert!(
        view.execute_palette_action("editor: toggle markdown numbered list")
            .is_ok()
    );
    assert_eq!(active_text(&view), "  alpha\n\n  beta\n");

    view.open_workspace_file("src/ex.txt")?;
    assert!(
        view.execute_palette_action("editor: sort lines by file extension")
            .is_ok()
    );
    assert_eq!(
        active_text(&view),
        "web/app.css\nsrc/main.rs\nCargo.toml\nMakefile\n"
    );

    view.open_workspace_file("src/hx.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.hex_to_bin")?);
    assert_eq!(active_text(&view), "0b1010");
    assert!(view.select_all_in_active_doc());
    assert!(view.execute_palette_action("editor: binary to hex").is_ok());
    assert_eq!(active_text(&view), "0xa");

    view.open_workspace_file("src/cc.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.strip_control_chars")?);
    assert_eq!(active_text(&view), "abc\te\n");

    view.open_workspace_file("src/kl.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.keep_letters_only")?);
    assert_eq!(active_text(&view), "abc");

    view.open_workspace_file("src/ka.txt")?;
    assert!(
        view.execute_palette_action("editor: keep alphanumeric only")
            .is_ok()
    );
    assert_eq!(active_text(&view), "a1b2c");

    view.open_workspace_file("src/sw.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.sort_words_per_line")?);
    assert_eq!(active_text(&view), "Apple banana pear\n1 2");

    view.open_workspace_file("src/ap.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.align_on_pipe")?);
    assert_eq!(active_text(&view), "a    | 1\nlong | 2\n");

    view.open_workspace_file("src/ac.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(
        view.execute_palette_action("editor: align lines on comma")
            .is_ok()
    );
    assert_eq!(active_text(&view), "a   , 1\nlong, 2\n");

    view.open_workspace_file("src/cur.txt")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors.selections = (0..4)
            .map(|i| srx_editor::CursorSelection {
                anchor: srx_editor::CharOffset(i * 3),
                head: srx_editor::CharOffset(i * 3 + 2),
                preferred_col: None,
            })
            .collect();
    }
    assert!(view.dispatch_sublime_command_id("editor.keep_even_cursors")?);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(2)
    );
    assert!(
        view.execute_palette_action("editor: keep odd cursors")
            .is_ok()
    );
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| (
            d.cursors.selections.len(),
            d.cursors.selections[0].ordered()
        )),
        Some((1, (srx_editor::CharOffset(6), srx_editor::CharOffset(8))))
    );

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/cur.txt")?;
    assert!(kiosk.keep_alternating_cursors(false).is_ok());
    assert_eq!(
        kiosk.dispatch_sublime_command_id("editor.align_on_pipe"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.dispatch_sublime_command_id("editor.toggle_numbered_list"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("editor: keep alphanumeric only"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase47_targeted_debug_watch_breakpoint_and_project_search()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-zed-p47-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn alpha_target() -> i32 { 42 }\n",
    )?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    // Watch add + empty refusal.
    view.execute_palette_action("debug: add watch:alpha_target")?;
    assert!(
        view.zed_dap
            .watch()
            .iter()
            .any(|w| w.expression == "alpha_target")
    );
    assert!(view.execute_palette_action("debug: add watch:").is_err());

    // Breakpoint add is idempotent and validates path/line.
    view.execute_palette_action("debug: add breakpoint:src/lib.rs:1")?;
    view.execute_palette_action("debug: add breakpoint:src/lib.rs:1")?;
    assert_eq!(view.zed_dap.breakpoints().len(), 1);
    assert_eq!(view.shell.subsystems().debug.breakpoints.len(), 1);
    for bad in [
        "debug: add breakpoint:src/lib.rs:0",
        "debug: add breakpoint:../escape.rs:1",
        "debug: add breakpoint:bad",
    ] {
        assert!(
            view.execute_palette_action(bad).is_err(),
            "expected err: {bad}"
        );
    }

    // Targeted project search and clear.
    view.execute_palette_action("search: project:alpha_target")?;
    assert_eq!(view.workspace.workspace_search_query, "alpha_target");
    assert!(!view.workspace.workspace_search_matches.is_empty());
    assert!(view.execute_palette_action("search: project:").is_err());
    view.execute_palette_action("search: clear")?;
    assert!(view.workspace.workspace_search_query.is_empty());
    assert!(view.workspace.workspace_search_matches.is_empty());

    // TV kiosk refuses mutating debug actions.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    for cmd in ["debug: add watch:x", "debug: add breakpoint:src/lib.rs:1"] {
        assert_eq!(
            kiosk.execute_palette_action(cmd),
            Err(SurfaceError::TvKioskReadOnly),
            "expected kiosk refusal for {cmd}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave6g_ext_desc_colon_double_space_radix_words_split_and_suffixes()
-> Result<(), SurfaceError> {
    let dir = std::env::temp_dir().join(format!(
        "sharbh_gpui_sublime_wave6g_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let src = dir.join("src");
    std::fs::create_dir_all(&src).map_err(|e| SurfaceError::Platform(e.to_string()))?;
    for (name, body) in [
        ("exd.txt", "a.md\nMakefile\nb.rs\nc.js\n"),
        ("col.txt", "alpha: beta : gamma\n"),
        ("ds.txt", "a\nb\nc\n"),
        ("rad.txt", "0o12"),
        ("uw.txt", "a b a c b\nx y x"),
        ("swd.txt", "pear Apple banana\n1 2"),
        ("wsplit.txt", "foo, bar_baz  qux\n"),
        ("csplit.txt", "abc"),
        ("suf.txt", "one\ntwo\n"),
    ] {
        std::fs::write(src.join(name), body).map_err(|e| SurfaceError::Platform(e.to_string()))?;
    }

    let active_text = |v: &SharbhDesktopView| {
        v.workspace
            .active_doc
            .as_ref()
            .map(|d| {
                d.buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    };

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    view.open_workspace_file("src/exd.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.sort_lines_by_extension_desc")?);
    assert_eq!(active_text(&view), "b.rs\na.md\nc.js\nMakefile\n");

    view.open_workspace_file("src/col.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.split_lines_on_colon")?);
    assert_eq!(active_text(&view), "alpha\nbeta\ngamma\n");
    assert!(view.dispatch_sublime_command_id("editor.join_lines_colon")?);
    assert_eq!(active_text(&view), "alpha: beta: gamma\n");

    view.open_workspace_file("src/ds.txt")?;
    assert!(
        view.execute_palette_action("editor: double space lines")
            .is_ok()
    );
    assert_eq!(active_text(&view), "a\n\nb\n\nc\n");

    view.open_workspace_file("src/rad.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.oct_to_hex")?);
    assert_eq!(active_text(&view), "0xa");
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.hex_to_oct")?);
    assert_eq!(active_text(&view), "0o12");
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.oct_to_bin")?);
    assert_eq!(active_text(&view), "0b1010");
    assert!(view.select_all_in_active_doc());
    assert!(
        view.execute_palette_action("editor: binary to octal")
            .is_ok()
    );
    assert_eq!(active_text(&view), "0o12");

    view.open_workspace_file("src/uw.txt")?;
    assert!(view.dispatch_sublime_command_id("editor.unique_words_per_line")?);
    assert_eq!(active_text(&view), "a b c\nx y");

    view.open_workspace_file("src/swd.txt")?;
    assert!(
        view.execute_palette_action("editor: sort words per line descending")
            .is_ok()
    );
    assert_eq!(active_text(&view), "pear banana Apple\n2 1");

    view.open_workspace_file("src/wsplit.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.split_selections_into_words")?);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(3)
    );

    view.open_workspace_file("src/csplit.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(
        view.execute_palette_action("editor: split selections into characters")
            .is_ok()
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(3)
    );

    view.open_workspace_file("src/suf.txt")?;
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.toggle_trailing_colon")?);
    assert_eq!(active_text(&view), "one:\ntwo:\n");
    assert!(view.select_all_in_active_doc());
    assert!(view.dispatch_sublime_command_id("editor.toggle_trailing_colon")?);
    assert_eq!(active_text(&view), "one\ntwo\n");
    assert!(view.select_all_in_active_doc());
    assert!(
        view.execute_palette_action("editor: toggle trailing period")
            .is_ok()
    );
    assert_eq!(active_text(&view), "one.\ntwo.\n");

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/wsplit.txt")?;
    assert!(kiosk.select_all_in_active_doc());
    assert!(kiosk.split_selections_into_words().is_ok());
    kiosk.open_workspace_file("src/csplit.txt")?;
    assert!(kiosk.select_all_in_active_doc());
    assert!(kiosk.split_selections_into_chars().is_ok());
    assert_eq!(
        kiosk.dispatch_sublime_command_id("editor.toggle_trailing_colon"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.dispatch_sublime_command_id("editor.double_space_lines"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("editor: unique words per line"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gfx_m1_pause_chip_and_reopen_required_preserve_session_ids() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.selected_session = Some("sess-live-42".to_owned());
    view.selected_worktree = Some("wt-main".to_owned());

    // ThreadFirst Canvas mode hides StatusBar (0 px) while pause chip stays routable.
    let policy = view.resolved_chrome_policy();
    assert!(policy.mask.hide_status_bar);
    assert_eq!(view.shell.fx_pause_chip_label(), None);

    // LLM yield pressure surfaces explicit "FX: Paused · LLM" label.
    let _ = view.shell.apply_ui_pressure_push(
        srx_proto::UiPressurePush {
            seq: 1,
            pressure: srx_proto::PressureLevel::Elevated,
            psi_some_avg10_bps: 700,
            available_bytes: 2 * 1024 * 1024 * 1024,
            llm_active: true,
            vram_budget_bytes: None,
            vram_usage_bytes: None,
        },
        1_000,
    );
    assert_eq!(view.shell.fx_pause_chip_label(), Some("FX: Paused · LLM"));
    assert_eq!(view.shell.morph_status_chip(false), "FX: Paused · LLM");

    // Crossing 100 <-> < 100 marks reopen required on macOS and snapshots live srxd session IDs.
    view.apply_chrome_opacity_change(Some(85));
    if cfg!(target_os = "macos") {
        assert!(view.shell.chrome_opacity_reopen_required);
        assert_eq!(view.shell.chrome_opacity_effective_pct, 85);
    } else {
        assert!(!view.shell.chrome_opacity_reopen_required);
        assert_eq!(view.shell.chrome_opacity_effective_pct, 100);
    }
    let snap = view.window_reopen_session_snapshot();
    assert_eq!(snap.selected_session.as_deref(), Some("sess-live-42"));
    assert_eq!(snap.selected_worktree.as_deref(), Some("wt-main"));
    assert_eq!(snap.chrome_opacity_requested_pct, Some(85));

    // Reopen backdrop resolution enforces safe_graphics, OrgMdm 100%, theme, kiosk, and OS locks.
    let mut locked = snap.clone();
    locked.safe_graphics = true;
    assert_eq!(
        resolve_reopen_effective_backdrop(&locked, "macos"),
        srx_kit::BackdropMode::Opaque
    );
    let mut mdm_100 = snap.clone();
    mdm_100.org_mdm_min_opacity_pct = Some(100);
    assert_eq!(
        resolve_reopen_effective_backdrop(&mdm_100, "macos"),
        srx_kit::BackdropMode::Opaque
    );
    let mut shunya = snap.clone();
    shunya.theme_id = ThemeId::ShunyaDark;
    assert_eq!(
        resolve_reopen_effective_backdrop(&shunya, "macos"),
        srx_kit::BackdropMode::Opaque
    );
    let mut hc = snap.clone();
    hc.theme_id = ThemeId::HcDark;
    assert_eq!(
        resolve_reopen_effective_backdrop(&hc, "macos"),
        srx_kit::BackdropMode::Opaque
    );
    assert_eq!(
        resolve_reopen_effective_backdrop(&snap, "linux"),
        srx_kit::BackdropMode::Opaque
    );
    assert_eq!(
        resolve_reopen_effective_backdrop(&snap, "windows"),
        srx_kit::BackdropMode::Opaque
    );
    let mut mdm_90 = snap;
    mdm_90.chrome_opacity_requested_pct = Some(60);
    mdm_90.org_mdm_min_opacity_pct = Some(90);
    assert_eq!(
        resolve_reopen_effective_backdrop(&mdm_90, "macos"),
        srx_kit::BackdropMode::Vibrancy
    );

    // Default (requested = None, Auto) resolves to 80% Vibrancy on macOS when unlocked.
    let mut default_mac = mdm_90;
    default_mac.chrome_opacity_requested_pct = None;
    default_mac.org_mdm_min_opacity_pct = None;
    default_mac.backdrop_mode = srx_kit::BackdropMode::Auto;
    assert_eq!(
        resolve_reopen_effective_backdrop(&default_mac, "macos"),
        srx_kit::BackdropMode::Vibrancy
    );

    // Explicit BackdropMode::Opaque with requested = None stays Opaque on macOS.
    let mut opaque_mac = default_mac;
    opaque_mac.backdrop_mode = srx_kit::BackdropMode::Opaque;
    assert_eq!(
        resolve_reopen_effective_backdrop(&opaque_mac, "macos"),
        srx_kit::BackdropMode::Opaque
    );
}

#[test]
fn zed_phase48_inline_editor_canvas_click_selection_and_multicursor()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_editor::TextBuffer as _;

    let dir = std::env::temp_dir().join(format!("srx-gpui-zed-p48a-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/main.rs"), "fn alpha() {}\nfn beta() {}\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/main.rs")?;

    // Single click focuses EditorCanvas directly (not the EditorLine bar) and types inline.
    view.click_editor_canvas(0, 3, 1, false, false)?;
    assert_eq!(view.active_input, InputTarget::EditorCanvas);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| (d.cursor_line, d.cursor_col)),
        Some((0, 3))
    );
    assert!(view.handle_key_input_full("x", Some("x"), false, false, false, false));
    let after_type = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert!(after_type.starts_with("fn xalpha()"));

    // Shift+Click extends primary selection.
    view.click_editor_canvas(0, 3, 1, false, false)?;
    view.click_editor_canvas(0, 9, 1, true, false)?;
    let sel = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing primary selection")?;
    let (s, e) = sel.ordered();
    assert_eq!((s.0, e.0), (3, 9));

    // Alt+Click adds a second cursor and typing inserts at both cursors simultaneously.
    view.click_editor_canvas(0, 0, 1, false, false)?;
    view.click_editor_canvas(1, 0, 1, false, true)?;
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(2)
    );
    assert!(view.handle_key_input_full("!", Some("!"), false, false, false, false));
    let after_multi = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert!(after_multi.starts_with("!fn xalpha()"));
    assert!(after_multi.contains("\n!fn beta()"));

    // Double-click selects word; triple-click selects full line.
    view.click_editor_canvas(1, 5, 2, false, false)?;
    let word_sel = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing word selection")?;
    assert!(!word_sel.is_empty());
    view.click_editor_canvas(1, 2, 3, false, false)?;
    let line_sel = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing line selection")?;
    let (ls, le) = line_sel.ordered();
    assert!(le.0 > ls.0);

    // TV kiosk allows read-only selection without activating EditorCanvas input.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/main.rs")?;
    kiosk.active_input = InputTarget::None;
    kiosk.click_editor_canvas(0, 2, 1, false, false)?;
    assert_eq!(kiosk.active_input, InputTarget::None);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase48_inline_caret_selection_highlights_whitespace_and_metrics() {
    use crate::gpui::code::{
        compute_editor_line_metrics, leading_indent_guide_cols, line_selections_and_carets,
        overlay_selection_highlights, render_visible_whitespace_and_remap,
    };
    use gpui::HighlightStyle;
    use srx_editor::{CharOffset, CursorSelection};
    use srx_kit::{ZedLineHeight, ZedShowWhitespaces};

    // Font metrics clamp font size to 8..=36 and scale row height by ZedLineHeight.
    let (f_min, h_min, w_min) = compute_editor_line_metrics(4, ZedLineHeight::Standard);
    assert_eq!(f_min, 8.0);
    assert!(h_min >= 12.0 && w_min >= 5.0);
    let (f_max, h_comf, _) = compute_editor_line_metrics(60, ZedLineHeight::Comfortable);
    assert_eq!(f_max, 36.0);
    let (_, h_custom, _) = compute_editor_line_metrics(14, ZedLineHeight::CustomHundredths(180));
    assert_eq!(h_custom, (14.0_f32 * 1.8).round());
    assert!(h_comf > h_custom);

    // Line selections and multi-cursor carets.
    let sels = vec![
        CursorSelection::caret(CharOffset(12)),
        CursorSelection {
            anchor: CharOffset(14),
            head: CharOffset(18),
            preferred_col: None,
        },
        CursorSelection {
            anchor: CharOffset(5),
            head: CharOffset(13),
            preferred_col: None,
        },
    ];
    let (ranges, carets) = line_selections_and_carets(10, "let x = 42;", &sels);
    assert_eq!(carets, vec![2, 3, 8]);
    assert_eq!(ranges, vec![0..3, 4..8]);

    // Selection highlight overlay preserves syntax foreground and stays sorted non-overlapping.
    let fg = gpui::hsla(0.5, 0.5, 0.5, 1.0);
    let sel_bg = gpui::hsla(0.6, 0.6, 0.2, 0.5);
    let base = vec![(
        0..6,
        HighlightStyle {
            color: Some(fg),
            ..HighlightStyle::default()
        },
    )];
    let merged = overlay_selection_highlights(base, std::slice::from_ref(&(2..8)), sel_bg);
    assert_eq!(merged.len(), 3);
    assert_eq!(merged[0].0, 0..2);
    assert_eq!(merged[0].1.color, Some(fg));
    assert_eq!(merged[0].1.background_color, None);
    assert_eq!(merged[1].0, 2..6);
    assert_eq!(merged[1].1.color, Some(fg));
    assert_eq!(merged[1].1.background_color, Some(sel_bg));
    assert_eq!(merged[2].0, 6..8);
    assert_eq!(merged[2].1.background_color, Some(sel_bg));

    // Visible whitespace expansion keeps remapped highlight byte ranges on UTF-8 boundaries.
    let sample = "  a\tb ";
    let hl = vec![(
        2..3,
        HighlightStyle {
            color: Some(fg),
            ..HighlightStyle::default()
        },
    )];
    let (none_txt, none_hl) =
        render_visible_whitespace_and_remap(sample, ZedShowWhitespaces::None, &[], hl.clone());
    assert_eq!(none_txt, sample);
    assert_eq!(none_hl[0].0, 2..3);

    let (all_txt, all_hl) =
        render_visible_whitespace_and_remap(sample, ZedShowWhitespaces::All, &[], hl.clone());
    assert_eq!(all_txt, "··a→b·");
    assert_eq!(&all_txt[all_hl[0].0.clone()], "a");

    let (trail_txt, _) =
        render_visible_whitespace_and_remap(sample, ZedShowWhitespaces::Trailing, &[], hl.clone());
    assert_eq!(trail_txt, "  a\tb·");

    let (bound_txt, _) =
        render_visible_whitespace_and_remap(sample, ZedShowWhitespaces::Boundary, &[], hl.clone());
    assert_eq!(bound_txt, "··a\tb·");

    let (sel_txt, sel_hl) = render_visible_whitespace_and_remap(
        sample,
        ZedShowWhitespaces::Selection,
        std::slice::from_ref(&(2..5)),
        hl,
    );
    assert_eq!(sel_txt, "  a→b ");
    assert_eq!(&sel_txt[sel_hl[0].0.clone()], "a");

    // Leading indent guides for spaces and tabs.
    assert_eq!(leading_indent_guide_cols("        let x = 1;", 4), vec![4]);
    assert_eq!(leading_indent_guide_cols("\t\t\tfoo", 4), vec![4, 8]);
    assert!(leading_indent_guide_cols("  let x = 1;", 4).is_empty());
}

#[test]
fn stage4_cross_os_window_controls_and_fullscreen_anchor() {
    use srx_kit::{WindowChromePlatform, WindowDecorationMode};

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.win_chrome_fallback = srx_sys::hardware::WindowsChromeFallback::default();

    // macOS auto-hides traffic lights and fullscreen reveal anchor at rest; hover wakes them.
    let mac_win_rest = view.resolved_window_controls(
        WindowChromePlatform::MacOs,
        WindowDecorationMode::Server,
        false,
        false,
    );
    assert!(!mac_win_rest.reserve_macos_traffic_lights);
    assert!(!mac_win_rest.show_macos_fullscreen_reveal_anchor);
    let mac_fs_rest = view.resolved_window_controls(
        WindowChromePlatform::MacOs,
        WindowDecorationMode::Server,
        true,
        false,
    );
    assert!(!mac_fs_rest.reserve_macos_traffic_lights);
    assert!(!mac_fs_rest.show_macos_fullscreen_reveal_anchor);

    view.caption_zone_hovered = true;
    let mac_win_hover = view.resolved_window_controls(
        WindowChromePlatform::MacOs,
        WindowDecorationMode::Server,
        false,
        false,
    );
    assert!(mac_win_hover.reserve_macos_traffic_lights);
    assert!(!mac_win_hover.show_macos_fullscreen_reveal_anchor);
    let mac_fs_hover = view.resolved_window_controls(
        WindowChromePlatform::MacOs,
        WindowDecorationMode::Server,
        true,
        false,
    );
    assert!(!mac_fs_hover.reserve_macos_traffic_lights);
    assert!(mac_fs_hover.show_macos_fullscreen_reveal_anchor);
    view.caption_zone_hovered = false;

    // Clicking the macOS fullscreen reveal anchor reveals AutoHide strip or opens MorphPopover.
    view.tab_strip.visibility = srx_kit::TabStripVisibility::AutoHide;
    view.tab_strip.revealed = false;
    view.toggle_fullscreen_reveal_anchor();
    assert!(view.tab_strip.revealed);
    view.toggle_fullscreen_reveal_anchor();
    assert!(!view.tab_strip.revealed);

    // Windows auto-hides Min/Max/Close at rest in Canvas; hover/slate/HC wake all three.
    let win_rest = view.resolved_window_controls(
        WindowChromePlatform::Windows,
        WindowDecorationMode::Server,
        false,
        false,
    );
    assert!(!win_rest.show_min_button && !win_rest.show_max_button && !win_rest.show_close_button);
    assert!(win_rest.windows_zero_ms_caption_wake && !win_rest.windows_resting_low_chroma_max);

    view.caption_zone_hovered = true;
    let win_hover = view.resolved_window_controls(
        WindowChromePlatform::Windows,
        WindowDecorationMode::Server,
        false,
        false,
    );
    assert!(win_hover.show_min_button && win_hover.show_max_button && win_hover.show_close_button);
    assert!(!win_hover.windows_resting_low_chroma_max);
    view.caption_zone_hovered = false;

    view.win_chrome_fallback.slate_mode = true;
    let win_slate = view.resolved_window_controls(
        WindowChromePlatform::Windows,
        WindowDecorationMode::Server,
        false,
        false,
    );
    assert!(win_slate.show_min_button && win_slate.show_max_button && win_slate.show_close_button);
    view.win_chrome_fallback.slate_mode = false;

    view.win_chrome_fallback.high_contrast = true;
    let win_hc = view.resolved_window_controls(
        WindowChromePlatform::Windows,
        WindowDecorationMode::Server,
        false,
        false,
    );
    assert!(win_hc.show_min_button && win_hc.show_max_button && win_hc.show_close_button);

    // Linux tiling Server stays hidden even on hover; CSD auto-hides at rest and wakes on hover.
    view.win_chrome_fallback.high_contrast = false;
    view.caption_zone_hovered = true;
    let linux_srv = view.resolved_window_controls(
        WindowChromePlatform::Linux,
        WindowDecorationMode::Server,
        false,
        false,
    );
    assert!(
        !linux_srv.show_min_button && !linux_srv.show_max_button && !linux_srv.show_close_button
    );
    view.caption_zone_hovered = false;
    let linux_csd_rest = view.resolved_window_controls(
        WindowChromePlatform::Linux,
        WindowDecorationMode::Client,
        false,
        false,
    );
    assert!(
        !linux_csd_rest.show_min_button
            && !linux_csd_rest.show_max_button
            && !linux_csd_rest.show_close_button
    );
    view.caption_zone_hovered = true;
    let linux_csd = view.resolved_window_controls(
        WindowChromePlatform::Linux,
        WindowDecorationMode::Client,
        false,
        false,
    );
    assert!(linux_csd.show_min_button && linux_csd.show_max_button && linux_csd.show_close_button);
}

#[test]
fn rscode_phase1_editor_canvas_drag_selection_gutter_and_round_hit_testing()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::gpui::code::estimate_clicked_editor_col;

    // 1. Midpoint rounding & invalid metric safety.
    assert_eq!(estimate_clicked_editor_col(100.0, 100.0, 8.0), 0);
    assert_eq!(estimate_clicked_editor_col(103.9, 100.0, 8.0), 0);
    assert_eq!(estimate_clicked_editor_col(104.1, 100.0, 8.0), 1);
    assert_eq!(estimate_clicked_editor_col(112.0, 100.0, 8.0), 2);
    assert_eq!(estimate_clicked_editor_col(50.0, 100.0, 8.0), 0);
    assert_eq!(estimate_clicked_editor_col(f32::NAN, 100.0, 8.0), 0);
    assert_eq!(estimate_clicked_editor_col(120.0, 100.0, 0.0), 0);

    let dir = std::env::temp_dir().join(format!("srx-gpui-rscode-p1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("src/main.rs"),
        "fn alpha() {}\nfn beta() {}\nfn gamma() {}\n",
    )?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/main.rs")?;

    // 2. Character drag forward across two lines, then finish_editor_drag stops further drags.
    view.click_editor_canvas(0, 3, 1, false, false)?;
    assert!(view.drag_editor_canvas(1, 7)?);
    let sel_fwd = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing forward drag selection")?;
    let (fs, fe) = sel_fwd.ordered();
    assert_eq!((fs.0, fe.0), (3, 21));
    assert!(view.finish_editor_drag());
    assert!(!view.drag_editor_canvas(2, 5)?);

    // Character drag backward across two lines.
    view.click_editor_canvas(1, 7, 1, false, false)?;
    assert!(view.drag_editor_canvas(0, 3)?);
    let sel_bwd = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing backward drag selection")?;
    assert_eq!((sel_bwd.anchor.0, sel_bwd.head.0), (21, 3));
    assert!(view.finish_editor_drag());

    // Direct typing replaces dragged selection inline.
    assert!(view.handle_key_input_full("Z", Some("Z"), false, false, false, false));
    let replaced = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| {
            d.buffer
                .slice_utf8(srx_editor::ByteOffset(0)..d.buffer.len_bytes())
                .ok()
        })
        .unwrap_or_default();
    assert!(replaced.starts_with("fn Z() {}"), "got: {replaced}");

    // Open a clean file for word/line/gutter checks (src/main.rs stays dirty in memory).
    std::fs::write(
        dir.join("src/words.rs"),
        "fn alpha() {}\nfn beta() {}\nfn gamma() {}\n",
    )?;
    view.open_workspace_file("src/words.rs")?;

    // 3. Double-click word drag forward and backward preserves initial anchor word.
    view.click_editor_canvas(0, 5, 2, false, false)?;
    assert!(view.drag_editor_canvas(1, 4)?);
    let w_fwd = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing word fwd drag")?;
    let (wfs, wfe) = w_fwd.ordered();
    assert_eq!((wfs.0, wfe.0), (3, 21));
    assert!(view.finish_editor_drag());

    view.click_editor_canvas(1, 4, 2, false, false)?;
    assert!(view.drag_editor_canvas(0, 5)?);
    let w_bwd = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing word bwd drag")?;
    assert_eq!((w_bwd.anchor.0, w_bwd.head.0), (21, 3));
    assert!(view.finish_editor_drag());

    // 4. Gutter line click, line drag, and Shift+Click line extension.
    view.click_editor_gutter_line(0, false)?;
    assert_eq!(view.active_input, InputTarget::EditorCanvas);
    assert!(view.drag_editor_canvas(1, 0)?);
    let g_drag = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing gutter drag")?;
    let (gs, ge) = g_drag.ordered();
    assert_eq!((gs.0, ge.0), (0, 26));
    assert!(view.finish_editor_drag());

    view.click_editor_gutter_line(0, false)?;
    view.click_editor_gutter_line(2, true)?;
    let g_shift = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing gutter shift select")?;
    let (ss, se) = g_shift.ordered();
    assert_eq!((ss.0, se.0), (0, 40));
    assert!(view.finish_editor_drag());

    // 5. Clicking below last line jumps caret to end of last line (Shift extends).
    view.click_editor_canvas_end(false)?;
    let end_sel = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing canvas end caret")?;
    assert!(end_sel.is_empty());
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(3)
    );
    view.click_editor_canvas(0, 0, 1, false, false)?;
    assert!(view.finish_editor_drag());
    view.click_editor_canvas_end(true)?;
    let end_ext = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing canvas end extend")?;
    assert_eq!(end_ext.anchor.0, 0);
    assert!(end_ext.head.0 >= 40);

    // 6. TV kiosk stays read-only on gutter click and drag.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/main.rs")?;
    kiosk.active_input = InputTarget::None;
    kiosk.click_editor_gutter_line(1, false)?;
    let _ = kiosk.drag_editor_canvas(2, 0)?;
    assert!(kiosk.finish_editor_drag());
    assert_eq!(kiosk.active_input, InputTarget::None);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave7a_live_canvas_find_minimap_goto_anything_and_status()
-> Result<(), SurfaceError> {
    use crate::gpui::chrome::{format_cursor_status_label, syntax_display_name};
    use crate::gpui::code::{compute_minimap_buckets, line_find_match_ranges};

    let dir = std::env::temp_dir().join(format!(
        "sharbh_gpui_sublime_wave7a_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let src = dir.join("src");
    std::fs::create_dir_all(&src).map_err(|e| SurfaceError::Platform(e.to_string()))?;
    std::fs::write(
        src.join("alpha.rs"),
        "pub fn alpha_one() {\n    let needle = 1;\n    let x = \"αβγ 🚀\";\n}\npub fn beta_two() {}\n",
    )
    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
    std::fs::write(src.join("beta.ts"), "export function helper() {}\n")
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/alpha.rs")?;

    // 1. select_editor_line keeps doc.cursors synchronized.
    view.select_editor_line(1)?;
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(1)
    );
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(1)
    );

    // 2. click_editor_canvas with alt=true adds a secondary cursor and toggles it off.
    view.click_editor_canvas(0, 0, 1, false, false)?;
    assert_eq!(view.active_input, InputTarget::EditorCanvas);
    view.click_editor_canvas(1, 0, 1, false, true)?;
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(2)
    );
    view.click_editor_canvas(1, 0, 1, false, true)?;
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(1)
    );

    // 3. line_find_match_ranges handles ASCII, multi-byte UTF-8, and cross-line ranges safely.
    let utf8_line = "let x = \"αβγ 🚀\";";
    let needle_start = utf8_line.find("αβγ").unwrap_or(0) as u64;
    let needle_end = needle_start + "αβγ 🚀".len() as u64;
    let matches = vec![srx_editor::SearchMatch {
        range: srx_editor::ByteOffset(10 + needle_start)..srx_editor::ByteOffset(10 + needle_end),
        line: 3,
        preview: utf8_line.to_owned(),
    }];
    let ranges = line_find_match_ranges(10, utf8_line, &matches);
    assert_eq!(ranges.len(), 1);
    assert_eq!(&utf8_line[ranges[0].clone()], "αβγ 🚀");
    let mid_char = vec![srx_editor::SearchMatch {
        range: srx_editor::ByteOffset(10 + needle_start + 1)
            ..srx_editor::ByteOffset(10 + needle_end + 10),
        line: 3,
        preview: utf8_line.to_owned(),
    }];
    let safe_ranges = line_find_match_ranges(10, utf8_line, &mid_char);
    assert_eq!(safe_ranges.len(), 1);
    assert!(utf8_line.is_char_boundary(safe_ranges[0].start));
    assert!(utf8_line.is_char_boundary(safe_ranges[0].end));

    // 4. compute_minimap_buckets captures indent, density, cursor, match, bookmark, and viewport.
    let _ = view.search_active_document("needle");
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.toggle_bookmark_line(2);
        let buckets = compute_minimap_buckets(doc, 0, 2, 72);
        assert_eq!(buckets.len(), doc.line_count());
        assert!(buckets[0].in_viewport);
        assert!(!buckets[4].in_viewport);
        assert!(buckets[1].indent_frac > buckets[0].indent_frac);
        assert!(buckets[1].has_match);
        assert!(buckets[2].has_bookmark);
        assert!(buckets[0].has_cursor);
    }

    // 5. Goto Anything modes + Up/Down selection navigation.
    view.set_quick_open_query(String::new());
    view.active_input = InputTarget::QuickOpen;
    let file_items = view.goto_anything_items(10);
    assert!(file_items.len() >= 2);
    assert!(view.handle_key_input("down", None, false, false));
    assert_eq!(view.quick_open_selected, 1);
    assert!(view.handle_key_input("up", None, false, false));
    assert_eq!(view.quick_open_selected, 0);
    assert!(view.handle_key_input("down", None, false, false));
    assert_eq!(view.quick_open_selected, 1);
    assert!(view.handle_key_input("enter", None, false, false));
    assert_eq!(view.active_input, InputTarget::None);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/beta.ts")
    );

    view.open_workspace_file("src/alpha.rs")?;
    view.open_goto_symbol();
    view.set_quick_open_query("@beta".to_owned());
    let sym_items = view.goto_anything_items(10);
    assert_eq!(sym_items.len(), 1);
    assert_eq!(sym_items[0].hint, "L5");
    view.execute_goto_anything_index(0, true)?;
    assert_eq!(view.active_input, InputTarget::EditorCanvas);
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(4)
    );

    view.open_goto_line();
    view.set_quick_open_query(":2:5".to_owned());
    let line_items = view.goto_anything_items(5);
    assert_eq!(line_items.len(), 1);
    assert_eq!(line_items[0].hint, "L2:C5");
    view.execute_goto_anything_index(0, true)?;
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| (d.cursor_line, d.cursor_col)),
        Some((1, 4))
    );

    view.set_quick_open_query("#needle".to_owned());
    let hash_items = view.goto_anything_items(5);
    assert_eq!(hash_items.len(), 1);
    assert_eq!(hash_items[0].hint, "L2");

    // 6. Status bar helpers reflect syntax, multi-cursor count, and selected char count.
    assert_eq!(syntax_display_name("src/alpha.rs"), "Rust");
    assert_eq!(syntax_display_name("src/beta.ts"), "TypeScript");
    assert_eq!(syntax_display_name("Makefile"), "Plain Text");
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState {
            selections: vec![
                srx_editor::CursorSelection {
                    anchor: srx_editor::CharOffset(0),
                    head: srx_editor::CharOffset(3),
                    preferred_col: None,
                },
                srx_editor::CursorSelection {
                    anchor: srx_editor::CharOffset(7),
                    head: srx_editor::CharOffset(9),
                    preferred_col: None,
                },
            ],
            primary: 0,
        };
        let label = format_cursor_status_label(doc, "Sublime");
        assert!(label.contains("(2 cursors)"));
        assert!(label.contains("(5 sel)"));
        assert!(label.contains("Sublime"));
    }

    // 7. EditorCanvas Tab on selection indents and Shift+Tab unindents.
    view.click_editor_canvas(0, 0, 3, false, false)?;
    assert!(view.handle_key_input_full("tab", None, false, false, false, false));
    assert!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.visible_lines(0, 1).into_iter().next())
            .is_some_and(|(_, t)| t.starts_with("    pub fn"))
    );
    assert!(view.handle_key_input_full("tab", None, false, false, true, false));
    assert!(
        view.workspace
            .active_doc
            .as_ref()
            .and_then(|d| d.visible_lines(0, 1).into_iter().next())
            .is_some_and(|(_, t)| t.starts_with("pub fn"))
    );

    // 8. TV kiosk stays read-only.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/alpha.rs")?;
    kiosk.click_editor_canvas(1, 0, 1, false, false)?;
    assert_eq!(kiosk.active_input, InputTarget::None);
    assert_eq!(
        kiosk.convert_active_indentation(false),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.toggle_active_line_ending(),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn rscode_phase2_multi_pane_split_editor_groups_tabs_and_kiosk_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-rscode-p2-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("a.rs"), "pub fn a() {\n    let x = 1;\n}\n")?;
    std::fs::write(
        dir.join("b.rs"),
        "pub fn b() {\n    let y = 2;\n    let z = y + 1;\n}\n",
    )?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("a.rs")?;
    let p1 = view.workspace.splits.focused_pane_id;
    assert_eq!(view.workspace.splits.root.pane_count(), 1);
    assert_eq!(view.shell.ide().grid.groups().len(), 1);

    // 1. Cmd+Shift+\ splits right and mirrors IdeController::grid; unshifted Cmd+\ cycles dock.
    assert!(view.handle_key_input_full("\\", Some("\\"), false, true, true, false));
    let p2 = view.workspace.splits.focused_pane_id;
    assert_ne!(p2, p1);
    assert_eq!(view.workspace.splits.root.pane_count(), 2);
    assert_eq!(view.shell.ide().grid.groups().len(), 2);
    let ide_g2 = view.shell.ide().grid.active_group_id();
    assert_ne!(ide_g2, srx_kit::EditorGroupId(1));

    let before_dock = view.terminal_drawer_open;
    assert!(view.handle_key_input_full("\\", Some("\\"), false, true, false, false));
    assert_ne!(view.terminal_drawer_open, before_dock);
    assert_eq!(view.workspace.splits.root.pane_count(), 2);

    // 2. Open b.rs into pane 2 (active_doc + active IDE group receive b.rs).
    view.open_tab_in_split_pane(p2, "b.rs")?;
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("b.rs")
    );
    assert_eq!(
        view.workspace
            .splits
            .root
            .find_pane(p1)
            .and_then(|p| p.active())
            .map(|t| t.rel_path.as_str()),
        Some("a.rs")
    );
    assert_eq!(
        view.workspace
            .splits
            .root
            .find_pane(p2)
            .and_then(|p| p.active())
            .map(|t| t.rel_path.as_str()),
        Some("b.rs")
    );
    assert_eq!(
        view.shell.ide().grid.active_tab().map(|t| t.path.as_str()),
        Some("b.rs")
    );

    // 3. Focus switching syncs active_doc; focus_split_pane_at_line places caret.
    view.focus_split_pane(p1)?;
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("a.rs")
    );
    view.focus_split_pane_at_line(p2, 2)?;
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("b.rs")
    );
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(2)
    );
    assert_eq!(view.active_input, InputTarget::EditorCanvas);

    // 4. Closing all tabs in pane 2 auto-collapses back to pane 1 and records closed_tabs.
    view.close_tab_in_split_pane(p2, "a.rs")?;
    assert_eq!(view.workspace.splits.root.pane_count(), 2);
    view.close_tab_in_split_pane(p2, "b.rs")?;
    assert_eq!(view.workspace.splits.root.pane_count(), 1);
    assert_eq!(view.workspace.splits.focused_pane_id, p1);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("a.rs")
    );
    assert!(view.closed_tabs.iter().any(|p| p == "b.rs"));

    // 5. Split down, zoom toggle, close split pane, and cannot close last pane.
    let p_down = view.split_editor_pane(srx_kit::PaneSplitAxis::Vertical)?;
    assert_eq!(view.workspace.splits.root.pane_count(), 2);
    assert_eq!(view.workspace.splits.toggle_zoom(), Some(p_down));
    assert_eq!(view.workspace.splits.toggle_zoom(), None);
    assert!(view.close_split_pane(p_down)?);
    assert_eq!(view.workspace.splits.root.pane_count(), 1);
    assert!(!view.close_split_pane(p1)?);

    // 6. TV kiosk blocks mutating split/close actions but allows read-only focus.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("a.rs")?;
    assert_eq!(
        kiosk.split_editor_pane(srx_kit::PaneSplitAxis::Horizontal),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.close_split_pane(kiosk.workspace.splits.focused_pane_id),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.close_tab_in_split_pane(kiosk.workspace.splits.focused_pane_id, "a.rs"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("workspace: split right"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert!(!kiosk.handle_key_input_full("\\", Some("\\"), false, true, true, false));
    assert_eq!(kiosk.workspace.splits.root.pane_count(), 1);

    let kp2 = kiosk
        .workspace
        .splits
        .split_pane(srx_kit::PaneSplitAxis::Horizontal)
        .ok_or("kiosk seed split failed")?;
    kiosk.active_input = InputTarget::None;
    kiosk.focus_split_pane(kp2)?;
    kiosk.focus_split_pane_at_line(kp2, 1)?;
    assert_eq!(kiosk.active_input, InputTarget::None);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn transient_status_toast_respects_ttl_escape_and_safety_capsule_priority() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);

    // Boot Frame 0 never pops a transient toast for the initial status line.
    assert_eq!(view.active_status_toast(0, true), None);

    // Updating status_message arms the 3 s TTL window.
    view.status_message = "Keymap set to Vim.".to_owned();
    view.sync_status_toast(100);
    assert_eq!(
        view.active_status_toast(100, true),
        Some("Keymap set to Vim.")
    );
    assert_eq!(
        view.active_status_toast(100 + SharbhDesktopView::STATUS_TOAST_TTL_MS - 1, true),
        Some("Keymap set to Vim.")
    );
    assert_eq!(
        view.active_status_toast(100 + SharbhDesktopView::STATUS_TOAST_TTL_MS, true),
        None
    );

    // Status bar visible or SafetyCapsule open suppresses toast.
    assert_eq!(view.active_status_toast(200, false), None);
    view.approval_capsule_open = true;
    assert_eq!(view.active_status_toast(200, true), None);
    view.approval_capsule_open = false;
    assert_eq!(
        view.active_status_toast(200, true),
        Some("Keymap set to Vim.")
    );

    // Explicit dismiss clears the toast until status_message changes again.
    assert!(view.dismiss_status_toast());
    assert_eq!(view.active_status_toast(200, true), None);
    view.sync_status_toast(250);
    assert_eq!(view.active_status_toast(250, true), None);
}

#[test]
fn zed_phase49_editor_drag_select_and_cmd_click_goto_definition()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-gpui-zed-p49a-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("src/main.rs"),
        "fn helper() -> i32 { 1 }\nfn caller() -> i32 { helper() }\n",
    )?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/main.rs")?;

    // Drag selection preserves anchor across lines and stops after finish_editor_drag.
    view.click_editor_canvas(0, 3, 1, false, false)?;
    assert!(view.editor_dragging);
    assert!(view.drag_editor_canvas(1, 5)?);
    let sel = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing dragged selection")?;
    let (s, e) = sel.ordered();
    assert_eq!(s.0, 3);
    assert!(e.0 > 25);
    assert!(view.finish_editor_drag());
    assert!(!view.editor_dragging);
    assert!(!view.drag_editor_canvas(0, 0)?);
    let after_end = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.cursors.selections.first().copied())
        .ok_or("missing selection after drag end")?;
    assert_eq!(after_end, sel);

    // Cmd/Ctrl+Click on `helper` call site jumps to local `fn helper` on line 0.
    view.cmd_click_editor_canvas(1, 22)?;
    assert!(!view.editor_dragging);
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(0)
    );

    // TV kiosk allows read-only drag selection without activating EditorCanvas input.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/main.rs")?;
    kiosk.active_input = InputTarget::None;
    kiosk.click_editor_canvas(0, 1, 1, false, false)?;
    let _ = kiosk.drag_editor_canvas(0, 6)?;
    let _ = kiosk.finish_editor_drag();
    assert_eq!(kiosk.active_input, InputTarget::None);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase49_font_zoom_and_tab_cycle_shortcuts() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-zed-p49-zoom-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/a.rs"), "pub fn a() {}\n")?;
    std::fs::write(dir.join("src/b.rs"), "pub fn b() {}\n")?;
    std::fs::write(dir.join("src/c.rs"), "pub fn c() {}\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(view.zed_delta.settings.buffer_font_size, 13);

    // Cmd+= zooms in, Cmd+- zooms out, Cmd+0 resets to default (13pt).
    assert!(view.handle_key_input_full("=", None, false, true, false, false));
    assert_eq!(view.zed_delta.settings.buffer_font_size, 14);
    assert!(view.handle_key_input_full("-", None, false, true, false, false));
    assert_eq!(view.zed_delta.settings.buffer_font_size, 13);
    assert!(view.handle_key_input_full("-", None, false, true, false, false));
    assert_eq!(view.zed_delta.settings.buffer_font_size, 12);
    assert!(view.handle_key_input_full("0", None, false, true, false, false));
    assert_eq!(view.zed_delta.settings.buffer_font_size, 13);

    // Ctrl+- must NOT zoom out (preserves jump_back()).
    let _ = view.handle_key_input_full("-", None, true, false, false, false);
    assert_eq!(view.zed_delta.settings.buffer_font_size, 13);

    // Palette actions work on desktop.
    view.execute_palette_action("zed: zoom in")?;
    assert_eq!(view.zed_delta.settings.buffer_font_size, 14);
    view.execute_palette_action("zed: zoom out")?;
    assert_eq!(view.zed_delta.settings.buffer_font_size, 13);
    view.execute_palette_action("zed: zoom in")?;
    view.execute_palette_action("zed: reset zoom")?;
    assert_eq!(view.zed_delta.settings.buffer_font_size, 13);

    // Cmd+Shift+] and Cmd+Shift+[ cycle 3 tabs with wraparound.
    view.open_workspace_file("src/a.rs")?;
    view.open_workspace_file("src/b.rs")?;
    view.open_workspace_file("src/c.rs")?;
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/c.rs")
    );
    assert!(view.handle_key_input_full("]", None, false, true, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/a.rs")
    );
    assert!(view.handle_key_input_full("]", None, false, true, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/b.rs")
    );
    assert!(view.handle_key_input_full("[", None, false, true, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/a.rs")
    );
    assert!(view.handle_key_input_full("[", None, false, true, true, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/c.rs")
    );

    // TV kiosk refuses palette zoom mutations.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.execute_palette_action("zed: zoom in").is_err());
    assert!(kiosk.execute_palette_action("zed: zoom out").is_err());
    assert!(kiosk.execute_palette_action("zed: reset zoom").is_err());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn desktop_load_active_session_diff_reads_cuj1_patch_restore_points_and_rejects_symlinks()
-> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir().join(format!(
        "srx-ui-session-diff-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let sid = "sess_ui_alpha-1";
    let cuj1_dir = base.join("cuj1").join(sid);
    let rp_dir = base.join("restore-points");
    std::fs::create_dir_all(&cuj1_dir)?;
    std::fs::create_dir_all(&rp_dir)?;

    let patch_diff = "\
diff --git a/src/main.rs b/src/main.rs
--- a/src/main.rs
+++ b/src/main.rs
@@ -1,1 +1,1 @@
-fn a() {}
+fn b() {}
";
    let rp1 = "\
diff --git a/src/one.rs b/src/one.rs
--- a/src/one.rs
+++ b/src/one.rs
@@ -1,1 +1,1 @@
-let x = 1;
+let x = 2;
";
    let rp2 = "\
diff --git a/src/two.rs b/src/two.rs
--- a/src/two.rs
+++ b/src/two.rs
@@ -1,1 +1,1 @@
-let y = 1;
+let y = 2;
";
    std::fs::write(cuj1_dir.join("patch.diff"), patch_diff)?;
    std::fs::write(rp_dir.join(format!("{sid}-001.diff")), rp1)?;
    std::fs::write(rp_dir.join(format!("{sid}-002.diff")), rp2)?;
    std::fs::write(rp_dir.join("other-001.diff"), patch_diff)?;

    let mut view = SharbhDesktopView::new(Some(base.clone()), false, ThemeId::SharbhDark, false);
    view.oc.active_session_id = Some(sid.to_owned());

    let last_count = view.load_active_session_diff()?;
    assert_eq!(last_count, 1);
    assert_eq!(view.shell.diff_review.hunks[0].path, "src/main.rs");

    assert_eq!(
        view.toggle_diff_scope(),
        DiffScopeMode::CumulativeUnreviewed
    );
    assert_eq!(view.status_message, "Diff scope: All Unreviewed.");
    let paths: Vec<&str> = view
        .shell
        .diff_review
        .hunks
        .iter()
        .map(|h| h.path.as_str())
        .collect();
    assert!(paths.contains(&"src/one.rs"));
    assert!(paths.contains(&"src/two.rs"));
    assert_eq!(paths.len(), 2);

    // Unsafe session IDs and symlinks must be refused.
    let escape_target = base.join("escape.diff");
    std::fs::write(&escape_target, patch_diff)?;
    assert!(
        crate::gpui::diff::read_cuj1_session_diff_bytes(
            &base,
            "../escape",
            DiffScopeMode::LastTurnOnly
        )
        .is_none()
    );
    #[cfg(unix)]
    {
        let sym_sid = "sess_ui_sym";
        let sym_dir = base.join("cuj1").join(sym_sid);
        std::fs::create_dir_all(&sym_dir)?;
        std::os::unix::fs::symlink(&escape_target, sym_dir.join("patch.diff"))?;
        std::os::unix::fs::symlink(&escape_target, rp_dir.join(format!("{sym_sid}-001.diff")))?;
        assert!(
            crate::gpui::diff::read_cuj1_session_diff_bytes(
                &base,
                sym_sid,
                DiffScopeMode::LastTurnOnly
            )
            .is_none()
        );
        assert!(
            crate::gpui::diff::read_cuj1_session_diff_bytes(
                &base,
                sym_sid,
                DiffScopeMode::CumulativeUnreviewed
            )
            .is_none()
        );
    }

    // Empty session with no worktrees clears stale hunks and returns Ok(0).
    view.oc.active_session_id = Some("sess_empty".to_owned());
    let empty_count = view.load_active_session_diff()?;
    assert_eq!(empty_count, 0);
    assert!(view.shell.diff_review.hunks.is_empty());
    assert!(!view.diff_truncated);

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn desktop_diff_slash_command_opens_review_drawer_and_hydrates_session_diff()
-> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir().join(format!(
        "srx-ui-slash-diff-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let sid = "sess_slash_diff";
    let cuj1_dir = base.join("cuj1").join(sid);
    std::fs::create_dir_all(&cuj1_dir)?;
    std::fs::write(
        cuj1_dir.join("patch.diff"),
        "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,1 +1,1 @@
-pub fn old() {}
+pub fn new() {}
",
    )?;

    let mut view = SharbhDesktopView::new(Some(base.clone()), false, ThemeId::SharbhDark, false);
    view.oc.active_session_id = Some(sid.to_owned());
    view.oc.chat_composer.input = "/diff".to_owned();
    view.submit_chat_composer_live();

    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Review);
    assert_eq!(view.review_sub_tab, ReviewSubTab::Diff);
    assert_eq!(view.shell.diff_review.hunks.len(), 1);
    assert_eq!(view.shell.diff_review.hunks[0].path, "src/lib.rs");

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn rscode_phase3_activity_bar_virtualized_explorer_and_file_crud()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-rscode-p3-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir)?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    // 1. Activity Bar switching uncollapses rail and focuses Search input outside kiosk.
    view.sidebar_collapsed = true;
    for item in ActivityBarView::ALL {
        view.set_activity_bar_view(item);
        assert_eq!(view.activity_bar_view, item);
        assert!(!view.sidebar_collapsed);
        if item == ActivityBarView::Search {
            assert_eq!(view.active_input, InputTarget::WorkspaceSearch);
        }
    }

    // 2. Uncapped Explorer tree handles >128 files and renders empty dirs in sorted order.
    let many_paths: Vec<String> = (0..300).map(|i| format!("pkg/f{i:03}.rs")).collect();
    let rows = crate::gpui::rail::build_explorer_tree_rows(&many_paths, &BTreeSet::new(), false);
    assert_eq!(rows.len(), 301);
    let mut extra_dirs = BTreeSet::new();
    extra_dirs.insert("aaa_empty".to_owned());
    let with_empty = crate::gpui::rail::build_explorer_tree_rows_with_dirs(
        &many_paths[..2],
        &extra_dirs,
        &BTreeSet::new(),
        false,
    );
    assert_eq!(with_empty[0].path, "aaa_empty");
    assert!(with_empty[0].is_dir);

    // 3. Inline CRUD flow: create folder -> create file -> rename -> delete.
    view.begin_explorer_new_folder(None)?;
    assert_eq!(view.active_input, InputTarget::ExplorerInline);
    view.explorer_inline_buf = "nested/sub".to_owned();
    view.commit_explorer_inline()?;
    assert!(dir.join("nested/sub").is_dir());
    assert!(view.explorer_empty_dirs.contains("nested/sub"));
    assert_eq!(view.active_input, InputTarget::None);

    view.begin_explorer_new_file(Some("nested/sub"))?;
    view.explorer_inline_buf = "hello.rs".to_owned();
    view.commit_explorer_inline()?;
    assert!(dir.join("nested/sub/hello.rs").is_file());
    assert!(!view.explorer_empty_dirs.contains("nested/sub"));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("nested/sub/hello.rs")
    );
    assert!(view.open_tabs.iter().any(|p| p == "nested/sub/hello.rs"));

    view.begin_explorer_rename("nested/sub/hello.rs", false)?;
    view.explorer_inline_buf = "world.rs".to_owned();
    view.commit_explorer_inline()?;
    assert!(!dir.join("nested/sub/hello.rs").exists());
    assert!(dir.join("nested/sub/world.rs").is_file());
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("nested/sub/world.rs")
    );
    assert!(view.open_tabs.iter().any(|p| p == "nested/sub/world.rs"));

    view.request_explorer_delete("nested/sub/world.rs", false)?;
    view.commit_explorer_inline()?;
    assert!(!dir.join("nested/sub/world.rs").exists());
    assert!(!view.open_tabs.iter().any(|p| p == "nested/sub/world.rs"));
    assert!(view.workspace.active_doc.is_none());

    // 4. Security guards reject traversal, absolute paths, and sensitive segments.
    assert!(view.explorer_create_file("../escape.rs").is_err());
    assert!(view.explorer_create_file("/etc/passwd").is_err());
    assert!(view.explorer_create_file(".git/config").is_err());
    assert!(view.explorer_create_folder("../bad_dir").is_err());

    // 5. TV kiosk denies all mutating CRUD operations while permitting read-only Activity Bar switch.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.active_input = InputTarget::None;
    kiosk.set_activity_bar_view(ActivityBarView::Search);
    assert_eq!(kiosk.activity_bar_view, ActivityBarView::Search);
    assert_eq!(kiosk.active_input, InputTarget::None);
    assert_eq!(
        kiosk.begin_explorer_new_file(None),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.begin_explorer_new_folder(None),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.begin_explorer_rename("nested", true),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.request_explorer_delete("nested", true),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.explorer_create_file("k.rs"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.explorer_create_folder("kdir"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.explorer_rename_path("nested", "nested2"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.explorer_delete_path("nested"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn gpui_sublime_wave7b_live_find_search_as_you_type_find_all_and_close() -> Result<(), SurfaceError>
{
    let dir = std::env::temp_dir().join(format!(
        "sharbh_gpui_sublime_wave7b_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let src = dir.join("src");
    std::fs::create_dir_all(&src).map_err(|e| SurfaceError::Platform(e.to_string()))?;
    std::fs::write(
        src.join("find.rs"),
        "let foo = 1;\nlet foobar = 2;\nlet foo = 3;\n",
    )
    .map_err(|e| SurfaceError::Platform(e.to_string()))?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/find.rs")?;

    // 1. Cmd+F auto-seeds from a single-line selection and immediately highlights matches.
    view.click_editor_canvas(0, 4, 2, false, false)?;
    assert!(view.handle_key_input_full("f", Some("f"), false, true, false, false));
    assert_eq!(view.active_input, InputTarget::EditorFind);
    assert_eq!(view.editor_find_buf, "foo");
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.search_matches.len()),
        Some(3)
    );
    assert_eq!(view.format_find_match_counter(), "1/3");

    // 2. Search-as-you-type narrows on typing and widens on backspace.
    assert!(view.handle_key_input_full("b", Some("b"), false, false, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.search_matches.len()),
        Some(1)
    );
    assert!(view.handle_key_input_full("backspace", None, false, false, false, false));
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.search_matches.len()),
        Some(3)
    );

    // 3. Shift+Enter steps backward and Enter steps forward.
    assert!(view.handle_key_input_full("enter", None, false, false, false, false));
    assert!(view.handle_key_input_full("enter", None, false, false, true, false));

    // 4. Alt+Enter selects all Find matches as multi-cursors and focuses EditorCanvas.
    assert!(view.handle_key_input_full("enter", None, false, false, false, true));
    assert_eq!(view.active_input, InputTarget::EditorCanvas);
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.cursors.selections.len()),
        Some(3)
    );

    // 5. close_editor_find clears query/matches and keeps focus on EditorCanvas.
    view.close_editor_find();
    assert!(view.editor_find_buf.is_empty());
    assert_eq!(view.format_find_match_counter(), "0 hits");
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.search_matches.len()),
        Some(0)
    );
    assert_eq!(view.active_input, InputTarget::EditorCanvas);

    // 6. TV kiosk stays read-only on close_editor_find.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/find.rs")?;
    kiosk.open_editor_find();
    kiosk.close_editor_find();
    assert_eq!(kiosk.active_input, InputTarget::None);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase50_context_menu_tab_editor_and_file_tree_workflows()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::gpui::context_menu::{
        ContextMenuTarget, build_context_menu_items, clamp_context_menu_origin,
    };

    // Viewport clamping keeps popup inside bounds.
    let (cx_pos, cy_pos) = clamp_context_menu_origin(990.0, 790.0, 1000, 800, 9);
    assert!(cx_pos <= 1000.0 - 232.0 - 8.0);
    assert!(cy_pos < 790.0);

    let dir = std::env::temp_dir().join(format!("srx-zed-p50-ctx-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("src/a.rs"),
        "fn helper() {}\nfn run() { helper(); }\n",
    )?;
    std::fs::write(dir.join("src/b.rs"), "pub fn b() {}\n")?;
    std::fs::write(dir.join("src/c.rs"), "pub fn c() {}\n")?;
    std::fs::write(dir.join("src/d.rs"), "pub fn d() {}\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/a.rs")?;
    view.open_workspace_file("src/b.rs")?;
    view.open_workspace_file("src/c.rs")?;
    view.open_workspace_file("src/d.rs")?;

    // EditorTab right-click: keyboard navigation and Escape dismiss.
    assert!(view.open_context_menu(
        ContextMenuTarget::EditorTab {
            rel_path: "src/b.rs".to_owned(),
            pane_id: None,
        },
        120.0,
        40.0,
    ));
    assert!(view.handle_key_input_full("down", None, false, false, false, false));
    assert_eq!(view.context_menu.as_ref().map(|m| m.selected), Some(1));
    assert!(view.handle_key_input_full("up", None, false, false, false, false));
    assert_eq!(view.context_menu.as_ref().map(|m| m.selected), Some(0));
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.context_menu.is_none());

    // Close Tabs to the Right relative to src/b.rs closes c.rs and d.rs.
    assert!(view.open_context_menu(
        ContextMenuTarget::EditorTab {
            rel_path: "src/b.rs".to_owned(),
            pane_id: None,
        },
        120.0,
        40.0,
    ));
    let right_idx = view
        .context_menu
        .as_ref()
        .and_then(|m| {
            m.items
                .iter()
                .position(|it| it.action_id == "ctx: close right tabs")
        })
        .ok_or("missing close right tabs item")?;
    view.execute_context_menu_item(right_idx)?;
    assert_eq!(view.open_tabs, vec!["src/a.rs", "src/b.rs"]);

    // Close Saved Tabs keeps dirty src/b.rs open while closing clean src/a.rs.
    view.open_workspace_file("src/b.rs")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.dirty = true;
    }
    assert!(view.open_context_menu(
        ContextMenuTarget::EditorTab {
            rel_path: "src/b.rs".to_owned(),
            pane_id: None,
        },
        120.0,
        40.0,
    ));
    let saved_idx = view
        .context_menu
        .as_ref()
        .and_then(|m| {
            m.items
                .iter()
                .position(|it| it.action_id == "editor: close unmodified tabs")
        })
        .ok_or("missing close saved tabs item")?;
    view.execute_context_menu_item(saved_idx)?;
    assert_eq!(view.open_tabs, vec!["src/b.rs"]);

    // Copy relative path via EditorTab context menu pushes clipboard history.
    assert!(view.open_context_menu(
        ContextMenuTarget::EditorTab {
            rel_path: "src/b.rs".to_owned(),
            pane_id: None,
        },
        120.0,
        40.0,
    ));
    let copy_idx = view
        .context_menu
        .as_ref()
        .and_then(|m| {
            m.items
                .iter()
                .position(|it| it.action_id == "ctx: copy relative path")
        })
        .ok_or("missing copy relative path item")?;
    view.execute_context_menu_item(copy_idx)?;
    assert!(view.status_message.contains("Copied path src/b.rs"));

    // Close Other Tabs keeps target tab.
    view.open_workspace_file("src/a.rs")?;
    assert!(view.open_context_menu(
        ContextMenuTarget::EditorTab {
            rel_path: "src/a.rs".to_owned(),
            pane_id: None,
        },
        120.0,
        40.0,
    ));
    let other_idx = view
        .context_menu
        .as_ref()
        .and_then(|m| {
            m.items
                .iter()
                .position(|it| it.action_id == "ctx: close other tabs")
        })
        .ok_or("missing close other tabs item")?;
    view.execute_context_menu_item(other_idx)?;
    assert_eq!(view.open_tabs, vec!["src/a.rs"]);

    // EditorCanvas right-click Go to Definition jumps to `fn helper` on line 0.
    assert!(view.open_context_menu(
        ContextMenuTarget::EditorCanvas {
            rel_path: "src/a.rs".to_owned(),
            line_idx: 1,
            col: 12,
        },
        240.0,
        160.0,
    ));
    let goto_idx = view
        .context_menu
        .as_ref()
        .and_then(|m| {
            m.items
                .iter()
                .position(|it| it.action_id == "lsp: goto definition")
        })
        .ok_or("missing goto definition item")?;
    view.execute_context_menu_item(goto_idx)?;
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(0)
    );

    // FileTreeRow right-click Open File and Open in Split Right.
    assert!(view.open_context_menu(
        ContextMenuTarget::FileTreeRow {
            rel_path: "src/c.rs".to_owned(),
            is_dir: false,
        },
        60.0,
        140.0,
    ));
    let open_idx = view
        .context_menu
        .as_ref()
        .and_then(|m| {
            m.items
                .iter()
                .position(|it| it.action_id == "ctx: open file")
        })
        .ok_or("missing open file item")?;
    view.execute_context_menu_item(open_idx)?;
    assert_eq!(
        view.workspace
            .active_doc
            .as_ref()
            .map(|d| d.rel_path.as_str()),
        Some("src/c.rs")
    );
    assert!(view.open_context_menu(
        ContextMenuTarget::FileTreeRow {
            rel_path: "src/d.rs".to_owned(),
            is_dir: false,
        },
        60.0,
        160.0,
    ));
    let split_idx = view
        .context_menu
        .as_ref()
        .and_then(|m| {
            m.items
                .iter()
                .position(|it| it.action_id == "ctx: open split right")
        })
        .ok_or("missing open split right item")?;
    view.execute_context_menu_item(split_idx)?;
    assert_eq!(view.workspace.splits.root.pane_count(), 2);

    // TV kiosk filters mutating items and rejects mutating helpers.
    let kiosk_items = build_context_menu_items(
        &ContextMenuTarget::EditorTab {
            rel_path: "src/a.rs".to_owned(),
            pane_id: None,
        },
        true,
    );
    assert!(!kiosk_items.is_empty());
    assert!(kiosk_items.iter().all(|it| !it.mutating));
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(
        kiosk.close_tabs_to_right_for("src/a.rs"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.close_other_tabs_for("src/a.rs"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase50_interactive_breadcrumb_segment_navigation() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = std::env::temp_dir().join(format!("srx-zed-p50-crumb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/demo/src"))?;
    std::fs::write(dir.join("crates/demo/src/lib.rs"), "pub fn demo() {}\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("crates/demo/src/lib.rs")?;

    // Directory segments pre-filter Quick Open.
    view.click_editor_breadcrumb(0)?;
    assert_eq!(view.active_input, InputTarget::QuickOpen);
    assert_eq!(view.workspace.quick_open_query, "crates/");

    view.click_editor_breadcrumb(2)?;
    assert_eq!(view.active_input, InputTarget::QuickOpen);
    assert_eq!(view.workspace.quick_open_query, "crates/demo/src/");

    // Leaf segment opens Goto Symbol (`@` query in Quick Open).
    view.click_editor_breadcrumb(3)?;
    assert_eq!(view.active_input, InputTarget::QuickOpen);
    assert_eq!(view.workspace.quick_open_query, "@");

    // Out-of-bounds segment returns Err.
    assert!(view.click_editor_breadcrumb(9).is_err());

    // TV kiosk allows read-only breadcrumb navigation.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("crates/demo/src/lib.rs")?;
    kiosk.click_editor_breadcrumb(1)?;
    assert_eq!(kiosk.workspace.quick_open_query, "crates/demo/");

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn os_window_appearance_follows_system_mode_and_respects_pins() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert_eq!(
        view.zed_delta.settings.theme.mode,
        srx_kit::ZedThemeMode::System
    );
    assert!(view.apply_os_window_appearance(false));
    assert_eq!(view.shell.theme_ref().slug(), "sharbh-light");
    assert!(!view.os_prefers_dark);

    // Pinned mode ignores OS polarity flips.
    view.theme_polarity_pinned = true;
    assert!(!view.apply_os_window_appearance(true));
    assert_eq!(view.shell.theme_ref().slug(), "sharbh-light");

    // Unpinned switches back to dark.
    view.theme_polarity_pinned = false;
    assert!(view.apply_os_window_appearance(true));
    assert_eq!(view.shell.theme_ref().slug(), "sharbh-dark");

    // High-contrast themes are never overridden.
    view.shell.set_theme(ThemeId::HcDark, false);
    assert!(!view.apply_os_window_appearance(false));
    assert_eq!(view.shell.theme_ref().slug(), "hc-dark");
}

#[test]
fn session_read_v2_ignores_stale_duplicate_seq_and_ime_dedup_works() {
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.selected_session = Some("sess-dedup".to_owned());
    let first = srx_proto::SessionReadV2Resp {
        session_id: "sess-dedup".to_owned(),
        generation: 1,
        next_seq: 5,
        oldest_available_seq: 0,
        truncated: false,
        data_utf8: "hello".to_owned(),
        alive: true,
        exit_code: None,
    };
    assert!(view.apply_session_read_v2_result("sess-dedup".to_owned(), first.clone()));
    let after_first = view.active_session_text();
    assert!(after_first.contains("hello"));

    // Duplicate same-seq response must not re-feed "hello".
    let _ = view.apply_session_read_v2_result("sess-dedup".to_owned(), first);
    let after_dup = view.active_session_text();
    assert_eq!(after_dup.matches("hello").count(), 1);

    // IME dedup consumes matching char commit once within window.
    view.record_terminal_ime_dedup("l");
    assert!(view.consume_terminal_ime_dedup(Some("l")));
    assert!(!view.consume_terminal_ime_dedup(Some("l")));
}

#[test]
fn terminal_alt_keystroke_encodes_meta_sequences() {
    assert_eq!(
        crate::terminal::encode_keystroke_with_alt("b", None, false, true, false).as_deref(),
        Some("\x1bb")
    );
    assert_eq!(
        crate::terminal::encode_keystroke_with_alt("f", None, false, true, false).as_deref(),
        Some("\x1bf")
    );
    assert_eq!(
        crate::terminal::encode_keystroke_with_alt("left", None, false, true, false).as_deref(),
        Some("\x1bb")
    );
    assert_eq!(
        crate::terminal::encode_keystroke_with_alt("right", None, false, true, false).as_deref(),
        Some("\x1bf")
    );
}

#[test]
fn settings_sync_scope_badges_and_tv_kiosk_surface_guard() {
    use srx_kit::{SettingsSection, setting_sync_scope, sync_scope_badge};
    use srx_proto::ConfigSyncScope;

    assert_eq!(
        setting_sync_scope(SettingsSection::Preferences, "Theme"),
        ConfigSyncScope::AppearanceWallboard
    );
    assert_eq!(
        sync_scope_badge(ConfigSyncScope::AppearanceWallboard),
        "Sync: Wallboard (Vault 0)"
    );
    assert_eq!(
        setting_sync_scope(SettingsSection::Agent, "Prompt Delivery Mode"),
        ConfigSyncScope::Workspace
    );
    assert_eq!(
        sync_scope_badge(ConfigSyncScope::Workspace),
        "Sync: Workspace (Vault 1)"
    );
    assert_eq!(
        setting_sync_scope(SettingsSection::Agent, "Terminal Sandbox"),
        ConfigSyncScope::LocalOnly
    );
    assert_eq!(sync_scope_badge(ConfigSyncScope::LocalOnly), "Local Only");
    assert_eq!(
        setting_sync_scope(SettingsSection::Agent, "Permission Preset"),
        ConfigSyncScope::SensitiveVault
    );
    assert_eq!(
        sync_scope_badge(ConfigSyncScope::SensitiveVault),
        "Sensitive Vault (ADR-0027)"
    );

    let desk = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(desk.can_sync_config_key_on_current_surface("surface.theme", true));
    assert!(desk.can_sync_config_key_on_current_surface("agent.followup_mode", true));
    assert!(!desk.can_sync_config_key_on_current_surface("sandbox.tier", false));
    assert!(!desk.can_sync_config_key_on_current_surface("secrets.token", false));

    let tv = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert!(tv.can_sync_config_key_on_current_surface("surface.theme", false));
    assert!(!tv.can_sync_config_key_on_current_surface("surface.theme", true));
    assert!(!tv.can_sync_config_key_on_current_surface("agent.followup_mode", false));
    assert!(!tv.can_sync_config_key_on_current_surface("sandbox.tier", false));
    assert!(!tv.can_sync_config_key_on_current_surface("secrets.token", false));
}

#[test]
fn desktop_init_slash_command_builds_prompt_and_respects_kiosk_and_offline() {
    let base = crate::gpui::opencode::build_desktop_init_agents_md_prompt("");
    assert!(base.contains("AGENTS.md"));
    assert!(!base.contains("Additional focus:"));

    let focused = crate::gpui::opencode::build_desktop_init_agents_md_prompt("focus on gpui");
    assert!(focused.contains("AGENTS.md"));
    assert!(focused.contains("Additional focus: focus on gpui"));

    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    kiosk.oc.chat_composer.input = "/init".to_owned();
    kiosk.submit_chat_composer_live();
    assert_eq!(kiosk.status_message, "TV Kiosk is read-only.");

    let mut offline = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    offline.oc.chat_composer.input = "/init".to_owned();
    offline.submit_chat_composer_live();
    assert_eq!(
        offline.status_message,
        "Offline: connect with --state-dir to run /init."
    );
}

#[test]
fn wave42_desktop_roam_activity_bar_inputs_and_chat_mode_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let mut view = SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);

    // 1. Switching to ActivityBarView::Roam uncollapses rail.
    view.sidebar_collapsed = true;
    view.set_activity_bar_view(ActivityBarView::Roam);
    assert_eq!(view.activity_bar_view, ActivityBarView::Roam);
    assert!(!view.sidebar_collapsed);

    // 2. Typing into RoamPlaceDraft creates & selects the typed Place and clears the draft.
    view.focus_input(InputTarget::RoamPlaceDraft)?;
    view.roam.place_draft = "Wave 42 Place".to_owned();
    let created_place = view.roam_submit_place_draft()?;
    assert_eq!(view.roam.workspace.active_place_id, created_place);
    assert_eq!(view.roam.active_place_title(), "Wave 42 Place");
    assert!(view.roam.place_draft.is_empty());
    assert_eq!(view.active_input, InputTarget::None);

    // 3. Typing into RoamThingDraft adds an Instructions Thing with JSON body.
    view.focus_input(InputTarget::RoamThingDraft)?;
    view.roam.thing_draft = "Use pure Rust".to_owned();
    let _tid = view.roam_submit_thing_draft(srx_proto::RoamThingKind::Instructions)?;
    assert!(view.roam.thing_draft.is_empty());
    let eff = view.roam.effective_things_for_active_place();
    assert!(eff.iter().any(|rt| rt.thing.title == "Use pure Rust"
        && rt.thing.kind == srx_proto::RoamThingKind::Instructions
        && rt.thing.payload_json.contains("Use pure Rust")));

    // 4. Composer chat mode cycles Auto -> People -> Agent -> Auto and updates settings model.
    assert_eq!(
        view.roam_cycle_chat_mode()?,
        srx_proto::RoamChatMode::People
    );
    assert_eq!(view.settings_desk.model.roam_chat_mode_default, "people");
    assert_eq!(view.roam_cycle_chat_mode()?, srx_proto::RoamChatMode::Agent);
    assert_eq!(view.settings_desk.model.roam_chat_mode_default, "agent");
    assert_eq!(view.roam_cycle_chat_mode()?, srx_proto::RoamChatMode::Auto);
    assert_eq!(view.settings_desk.model.roam_chat_mode_default, "auto");

    // 5. TV kiosk denies mutating Roam inputs/actions while allowing read-only view and search.
    let mut kiosk = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
    kiosk.set_activity_bar_view(ActivityBarView::Roam);
    assert_eq!(kiosk.activity_bar_view, ActivityBarView::Roam);
    assert_eq!(
        kiosk.focus_input(InputTarget::RoamPlaceDraft),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.focus_input(InputTarget::RoamThingDraft),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.focus_input(InputTarget::RoamHandoffDraft),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert!(kiosk.focus_input(InputTarget::RoamSearchQuery).is_ok());
    assert_eq!(
        kiosk.roam_cycle_chat_mode(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    kiosk.roam.place_draft = "Denied".to_owned();
    assert_eq!(
        kiosk.roam_submit_place_draft(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    Ok(())
}

#[test]
fn wave45_desktop_roam_main_stage_panels_canvas_inbox_and_plugins()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::roam::{RoamMainApp, RoamStagePanel};

    let mut view = SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);

    // 1. Opening Roam panels activates MainStageOverlay::Roam and syncs main_app.
    view.roam_open_stage_panel(RoamStagePanel::Home);
    assert_eq!(view.active_stage_overlay, Some(MainStageOverlay::Roam));
    assert_eq!(view.roam.stage_panel, RoamStagePanel::Home);
    assert_eq!(view.roam.main_app, RoamMainApp::Home);

    view.roam_open_stage_panel(RoamStagePanel::Canvas);
    assert_eq!(view.roam.stage_panel, RoamStagePanel::Canvas);
    assert_eq!(view.roam.main_app, RoamMainApp::Canvas);

    view.roam_open_stage_panel(RoamStagePanel::Widgets);
    assert_eq!(view.roam.stage_panel, RoamStagePanel::Widgets);
    assert_eq!(view.roam.main_app, RoamMainApp::Widgets);

    for p in [
        RoamStagePanel::Inbox,
        RoamStagePanel::StepsInfo,
        RoamStagePanel::Plugins,
        RoamStagePanel::Docs,
    ] {
        view.roam_open_stage_panel(p);
        assert_eq!(view.roam.stage_panel, p);
        assert_eq!(view.active_stage_overlay, Some(MainStageOverlay::Roam));
    }

    // 2. Switching to Coding closes MainStageOverlay::Roam and restores coding workbench.
    view.roam_open_coding_workbench();
    assert_eq!(view.roam.main_app, RoamMainApp::Coding);
    assert_eq!(view.active_stage_overlay, None);

    // 3. Canvas draft submit & undo work locally when offline.
    view.focus_input(InputTarget::RoamCanvasDraft)?;
    view.roam.canvas_draft = "Architecture box".to_owned();
    assert_eq!(view.roam_submit_canvas_draft()?, 1);
    assert!(view.roam.canvas_draft.is_empty());
    assert_eq!(view.active_input, InputTarget::None);
    assert_eq!(view.roam_undo_canvas_live()?, 0);

    // 4. Inbox respond & plugin toggle (required plugins refused off).
    view.roam.workspace.inbox.push(srx_proto::RoamInboxItemDto {
        request_id: "req-w45".to_owned(),
        session_id: "s1".to_owned(),
        place_id: "global".to_owned(),
        kind: srx_proto::RoamRequestKind::Question,
        title: "Ship Wave 45?".to_owned(),
        detail_json: String::new(),
        status: "pending".to_owned(),
        created_ns: 0,
        resolved_ns: None,
    });
    view.roam_respond_inbox_live("req-w45", "submitted")?;
    assert_eq!(view.roam.workspace.inbox[0].status, "submitted");

    let required_name = view
        .roam
        .plugins
        .iter()
        .find(|p| p.required)
        .map(|p| p.name.clone());
    if let Some(req_p) = required_name {
        assert!(view.roam_toggle_plugin_live(&req_p, false).is_err());
    }
    let opt_name = view
        .roam
        .plugins
        .iter()
        .find(|p| !p.required)
        .map(|p| p.name.clone());
    if let Some(opt_p) = opt_name {
        let was_enabled = view
            .roam
            .plugins
            .iter()
            .find(|p| p.name == opt_p)
            .map(|p| p.enabled)
            .unwrap_or(false);
        view.roam_toggle_plugin_live(&opt_p, !was_enabled)?;
        let now_enabled = view
            .roam
            .plugins
            .iter()
            .find(|p| p.name == opt_p)
            .map(|p| p.enabled)
            .unwrap_or(was_enabled);
        assert_eq!(now_enabled, !was_enabled);
    }

    // 5. TV kiosk refuses all mutating Roam main-stage actions.
    let mut kiosk = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.focus_input(InputTarget::RoamCanvasDraft),
        Err(SurfaceError::TvKioskReadOnly)
    );
    kiosk.roam.canvas_draft = "nope".to_owned();
    assert_eq!(
        kiosk.roam_submit_canvas_draft(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.roam_undo_canvas_live(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.roam_respond_inbox_live("r1", "submitted"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.roam_toggle_plugin_live("demo", true),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.roam_apply_plugins_live(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    Ok(())
}

#[test]
fn wave48_desktop_roam_invites_roles_and_onboarding_guards()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::roam::RoamStagePanel;

    let mut view = SharbhDesktopView::with_workspace(None, None, false, ThemeId::SharbhDark, false);
    view.roam_open_stage_panel(RoamStagePanel::Invites);
    assert_eq!(view.roam.stage_panel, RoamStagePanel::Invites);

    // Blank principal rejected on both redeem and set editor.
    let slug = view.roam_create_invite_live()?;
    assert_eq!(view.roam.workspace.invites.len(), 1);
    assert!(view.roam_redeem_invite_live(&slug).is_err());
    assert!(view.roam_set_editor_role_live().is_err());

    // Valid principal redeems and sets editor (clearing draft).
    view.focus_input(InputTarget::RoamPrincipalDraft)?;
    view.roam.principal_draft = "alice".to_owned();
    view.roam_redeem_invite_live(&slug)?;
    assert_eq!(view.roam.workspace.invites[0].used_count, 1);
    view.roam_set_editor_role_live()?;
    assert!(view.roam.principal_draft.is_empty());

    // Revoke marks invite revoked.
    let inv_id = view.roam.workspace.invites[0].invite_id.clone();
    view.roam_revoke_invite_live(&inv_id)?;
    assert!(view.roam.workspace.invites[0].revoked_ns.is_some());

    // Onboarding complete & reset.
    let pct = view.roam_complete_onboarding_step_live()?;
    assert!(pct > 0);
    view.roam_reset_onboarding_live()?;
    assert_eq!(view.roam.workspace.onboarding_percent(), 0);

    // TV kiosk refuses all mutating invite/role/onboarding actions.
    let mut kiosk = SharbhDesktopView::with_workspace(None, None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.focus_input(InputTarget::RoamPrincipalDraft),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.roam_create_invite_live(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.roam_redeem_invite_live(&slug),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.roam_revoke_invite_live(&inv_id),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.roam_set_editor_role_live(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.roam_complete_onboarding_step_live(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.roam_reset_onboarding_live(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    Ok(())
}

#[test]
fn rscode_phase4_quick_access_commands_lsp_hover_and_live_git_scm()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!(
        "srx-ui-rscode-p4-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(dir.join("src"))?;
    let init_git = |args: &[&str]| -> Result<(), Box<dyn std::error::Error>> {
        let out = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(())
    };
    init_git(&["init", "-b", "main"])?;
    init_git(&["config", "user.name", "Sharbh Test"])?;
    init_git(&["config", "user.email", "test@example.com"])?;
    init_git(&["config", "commit.gpgsign", "false"])?;
    init_git(&["config", "core.hooksPath", "/dev/null"])?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );

    // 1. Quick Access `>` command mode executes palette commands.
    let before_wrap = view.word_wrap;
    view.workspace.quick_open_query = ">Toggle Word Wrap".to_owned();
    view.active_input = InputTarget::QuickOpen;
    let items = view.goto_anything_items(16);
    assert!(!items.is_empty());
    assert!(matches!(
        items[0].action,
        crate::gpui::editor::GotoAnythingAction::Command { .. }
    ));
    view.submit_quick_open()?;
    assert_ne!(view.word_wrap, before_wrap);
    assert_eq!(view.active_input, InputTarget::None);

    // 2. Escape dismisses standalone LSP hover_card / signature_help.
    view.shell.ide_mut().lsp_overlay.completions.clear();
    view.shell.ide_mut().lsp_overlay.hover_card = Some("fn demo()".to_owned());
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.shell.ide().lsp_overlay.hover_card.is_none());

    view.shell.ide_mut().lsp_overlay.signature_help = Some("demo(x: u32)".to_owned());
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.shell.ide().lsp_overlay.signature_help.is_none());

    // 3. Pure porcelain-v1 -z parser covers branch, staged, unstaged, dual MM, and untracked.
    let sample = b"## main...origin/main\0M  a.rs\0 M b.rs\0MM c.rs\0?? my file.rs\0";
    let (branch, staged, unstaged) = crate::gpui::scm::parse_git_porcelain_v1_z(sample);
    assert_eq!(branch, "main");
    assert_eq!(staged.len(), 2);
    assert_eq!(unstaged.len(), 3);
    assert!(
        unstaged
            .iter()
            .any(|f| f.path == "my file.rs" && f.untracked)
    );
    assert!(staged.iter().any(|f| f.path == "c.rs" && f.staged));
    assert!(unstaged.iter().any(|f| f.path == "c.rs" && !f.staged));

    // 4. Live Git SCM end-to-end: untracked -> stage -> unstage -> stage all -> commit -> diff -> discard.
    std::fs::write(dir.join("src/lib.rs"), "pub fn init() {}\n")?;
    view.open_workspace_file("src/lib.rs")?;
    view.active_input = InputTarget::EditorCanvas;
    assert!(view.handle_key_input_full("k", None, true, false, false, false));
    assert!(view.handle_key_input_full("i", None, false, false, false, false));
    view.scm_refresh()?;
    assert_eq!(view.scm.branch, "main");
    assert!(
        view.scm
            .unstaged
            .iter()
            .any(|f| f.path == "src/lib.rs" && f.untracked)
    );

    view.scm_stage_file("src/lib.rs")?;
    assert!(view.scm.staged.iter().any(|f| f.path == "src/lib.rs"));
    view.scm_unstage_file("src/lib.rs")?;
    assert!(view.scm.unstaged.iter().any(|f| f.path == "src/lib.rs"));

    view.scm_stage_all()?;
    assert!(view.scm_commit_staged().is_err());
    view.scm.commit_message = "feat: init".to_owned();
    let _ = view.scm_commit_staged()?;
    assert!(view.scm.commit_message.is_empty());
    assert!(view.scm.staged.is_empty());
    assert!(
        view.shell
            .ide()
            .scm_graph
            .visible_commits()
            .iter()
            .any(|c| c.short_message == "feat: init")
    );

    std::fs::write(dir.join("src/lib.rs"), "pub fn init() { let _ = 1; }\n")?;
    view.scm_refresh()?;
    view.scm_open_file_diff("src/lib.rs", false, false)?;
    assert!(view.inspector_open);
    assert_eq!(view.active_drawer_tool, srx_kit::ToolId::Review);
    assert_eq!(view.review_sub_tab, ReviewSubTab::Diff);
    assert!(!view.shell.diff_review.hunks.is_empty());

    view.scm_discard_file("src/lib.rs", false)?;
    assert!(view.scm.unstaged.is_empty());
    assert_eq!(
        std::fs::read_to_string(dir.join("src/lib.rs"))?,
        "pub fn init() {}\n"
    );

    // 5. Security and TV kiosk guards.
    assert!(view.scm_stage_file("../escape.rs").is_err());
    assert!(view.scm_discard_file(".git/config", false).is_err());

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(kiosk.scm_refresh().is_ok());
    assert_eq!(
        kiosk.scm_stage_file("src/lib.rs"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.scm_unstage_file("src/lib.rs"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(kiosk.scm_stage_all(), Err(SurfaceError::TvKioskReadOnly));
    assert_eq!(kiosk.scm_unstage_all(), Err(SurfaceError::TvKioskReadOnly));
    assert_eq!(
        kiosk.scm_discard_file("src/lib.rs", false),
        Err(SurfaceError::TvKioskReadOnly)
    );
    kiosk.scm.commit_message = "blocked".to_owned();
    assert_eq!(
        kiosk.scm_commit_staged(),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase51_matching_bracket_and_word_occurrence_highlights()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::gpui::code::{
        active_occurrence_needle, compute_matching_bracket_pair_bytes,
        line_bracket_highlight_ranges, line_word_occurrence_ranges,
    };

    let dir = std::env::temp_dir().join(format!("srx-zed-p51-hl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    let src = "fn demo() {\n    let alpha_val = 1;\n    let alpha_val_two = alpha_val + 2;\n}\n";
    std::fs::write(dir.join("src/main.rs"), src)?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/main.rs")?;

    // Caret directly on `{` (line 0, col 10) matches closing `}` on line 3.
    view.click_editor_canvas(0, 10, 1, false, false)?;
    let doc = view.workspace.active_doc.as_ref().ok_or("missing doc")?;
    let pair = compute_matching_bracket_pair_bytes(doc);
    let open_off = src.find('{').ok_or("missing open")? as u64;
    let close_off = src.find('}').ok_or("missing close")? as u64;
    assert_eq!(pair, Some((open_off, close_off)));
    assert_eq!(
        line_bracket_highlight_ranges(0, "fn demo() {", pair),
        vec![10..11]
    );

    // Caret immediately after `}` (line 3, col 1) matches opening `{`.
    view.click_editor_canvas(3, 1, 1, false, false)?;
    let doc = view.workspace.active_doc.as_ref().ok_or("missing doc")?;
    assert_eq!(
        compute_matching_bracket_pair_bytes(doc),
        Some((close_off, open_off))
    );

    // Caret inside `alpha_val` matches whole word only, excluding `alpha_val_two`.
    view.click_editor_canvas(1, 10, 1, false, false)?;
    let doc = view.workspace.active_doc.as_ref().ok_or("missing doc")?;
    let needle = active_occurrence_needle(doc).ok_or("missing needle")?;
    assert_eq!(needle, "alpha_val");
    assert_eq!(
        line_word_occurrence_ranges("    let alpha_val_two = alpha_val + 2;", &needle),
        vec![24..33]
    );

    // Multi-line selection yields no occurrence needle.
    view.click_editor_canvas(0, 0, 1, false, false)?;
    view.click_editor_canvas(1, 5, 1, true, false)?;
    let doc = view.workspace.active_doc.as_ref().ok_or("missing doc")?;
    assert_eq!(active_occurrence_needle(doc), None);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase51_inline_git_hunk_diff_preview_and_toggle() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-zed-p51-hunk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    let base = "line1\nold_line\nline3\n";
    let modified = "line1\nnew_line\nline3\n";
    std::fs::write(dir.join("src/demo.rs"), modified)?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/demo.rs")?;
    {
        let mut buf = crate::ide::IdeBufferSession::new("src/demo.rs", modified);
        buf.update_quick_diff(base);
        view.shell
            .ide_mut()
            .buffers
            .insert("src/demo.rs".to_owned(), buf);
    }

    // Clicking gutter line 2 opens preview with exact deleted/added lines.
    assert!(view.toggle_inline_hunk_diff(Some(2))?);
    let preview = view
        .inline_hunk_preview
        .as_ref()
        .ok_or("missing hunk preview")?;
    assert_eq!(preview.anchor_line_1based, 2);
    assert_eq!(preview.deleted_lines, vec!["old_line"]);
    assert_eq!(preview.added_lines, vec!["new_line"]);

    // Second toggle on same hunk closes it.
    assert!(!view.toggle_inline_hunk_diff(Some(2))?);
    assert!(view.inline_hunk_preview.is_none());

    // Palette action opens at cursor line and Escape dismisses it.
    view.click_editor_canvas(1, 0, 1, false, false)?;
    view.execute_palette_action("editor: toggle hunk diff")?;
    assert!(view.inline_hunk_preview.is_some());
    assert!(view.handle_key_input_full("escape", None, false, false, false, false));
    assert!(view.inline_hunk_preview.is_none());

    // TV kiosk allows read-only preview while blocking revert.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_file("src/demo.rs")?;
    {
        let mut kbuf = crate::ide::IdeBufferSession::new("src/demo.rs", modified);
        kbuf.update_quick_diff(base);
        kiosk
            .shell
            .ide_mut()
            .buffers
            .insert("src/demo.rs".to_owned(), kbuf);
    }
    assert!(kiosk.toggle_inline_hunk_diff(Some(2))?);
    assert!(kiosk.inline_hunk_preview.is_some());
    assert_eq!(
        kiosk.execute_palette_action("editor: revert git hunk"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn desktop_custom_command_template_expands_respects_precedence_symlinks_kiosk_and_offline()
-> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir().join(format!(
        "srx-ui-cmds-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let srx_cmds = base.join(".srx").join("commands");
    let oc_cmds = base.join(".opencode").join("commands");
    std::fs::create_dir_all(&srx_cmds)?;
    std::fs::create_dir_all(&oc_cmds)?;

    std::fs::write(
        srx_cmds.join("review-pr.md"),
        "---\ndescription: Review PR\nagent: plan\n---\nInspect $1 ($ARGUMENTS).",
    )?;
    std::fs::write(oc_cmds.join("review-pr.md"), "Old body.")?;
    std::fs::write(srx_cmds.join("init.md"), "Must not shadow reserved.")?;

    let escape = base.join("escape.md");
    std::fs::write(&escape, "Escaped.")?;
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(&escape, srx_cmds.join("sym.md"));

    let tpl = crate::gpui::opencode::resolve_desktop_workspace_command(&base, "review-pr")
        .ok_or("resolve review-pr")?;
    assert_eq!(tpl.description, "Review PR");
    assert_eq!(tpl.agent.as_deref(), Some("Plan"));
    assert_eq!(
        crate::gpui::opencode::expand_desktop_command_template(&tpl.body, "foo bar"),
        "Inspect foo (foo bar)."
    );
    assert!(crate::gpui::opencode::resolve_desktop_workspace_command(&base, "init").is_none());
    #[cfg(unix)]
    assert!(crate::gpui::opencode::resolve_desktop_workspace_command(&base, "sym").is_none());

    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(base.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.oc.chat_composer.input = "/review-pr foo".to_owned();
    kiosk.submit_chat_composer_live();
    assert_eq!(kiosk.status_message, "TV Kiosk is read-only.");

    let mut offline = SharbhDesktopView::with_workspace(
        None,
        Some(base.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    offline.oc.chat_composer.input = "/review-pr foo".to_owned();
    offline.submit_chat_composer_live();
    assert_eq!(
        offline.status_message,
        "Offline: connect with --state-dir to run /review-pr."
    );

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn rscode_phase5_status_branch_problems_jump_debug_testing_and_shortcuts()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-rscode-p5-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn alpha() -> i32 {\n    42\n}\n\n#[test]\nfn sample_pass() {}\n\n#[test]\nfn sample_fail() {}\n",
    )?;

    // 1. read_git_head_branch handles missing .git, branch ref, detached SHA, and worktree gitdir.
    assert_eq!(crate::gpui::scm::read_git_head_branch(&dir), None);
    let git_dir = dir.join(".git");
    std::fs::create_dir_all(&git_dir)?;
    std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/feat/rscode-p5\n")?;
    assert_eq!(
        crate::gpui::scm::read_git_head_branch(&dir),
        Some("feat/rscode-p5".to_owned())
    );
    std::fs::write(
        git_dir.join("HEAD"),
        "0123456789abcdef0123456789abcdef01234567\n",
    )?;
    assert_eq!(
        crate::gpui::scm::read_git_head_branch(&dir),
        Some("@0123456".to_owned())
    );
    let wt_dir = dir.join("wt");
    let wt_git = dir.join("wt-git");
    std::fs::create_dir_all(&wt_dir)?;
    std::fs::create_dir_all(&wt_git)?;
    std::fs::write(wt_git.join("HEAD"), "ref: refs/heads/main\n")?;
    std::fs::write(wt_dir.join(".git"), "gitdir: ../wt-git\n")?;
    assert_eq!(
        crate::gpui::scm::read_git_head_branch(&wt_dir),
        Some("main".to_owned())
    );

    // 2. with_workspace pre-populates scm.branch from .git/HEAD without spawning git.
    std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/develop\n")?;
    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert_eq!(view.scm.branch, "develop");

    // 3. open_workspace_location opens file, sets line+col, clamps col, and focuses EditorCanvas.
    view.open_workspace_location("src/lib.rs", 1, 5)?;
    let doc = view
        .workspace
        .active_doc
        .as_ref()
        .ok_or("expected active doc")?;
    assert_eq!(doc.rel_path, "src/lib.rs");
    assert_eq!(doc.cursor_line, 1);
    assert_eq!(doc.cursor_col, 5);
    assert_eq!(view.active_input, InputTarget::EditorCanvas);

    // TV kiosk allows read-only location jump without entering mutating input target.
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    kiosk.open_workspace_location("src/lib.rs", 1, 4)?;
    let kdoc = kiosk
        .workspace
        .active_doc
        .as_ref()
        .ok_or("expected kiosk active doc")?;
    assert_eq!(kdoc.cursor_line, 1);
    assert_eq!(kdoc.cursor_col, 4);
    assert_eq!(kiosk.active_input, InputTarget::None);

    // 4. Switching to Testing auto-discovers Rust tests; filters and kiosk guards work.
    view.set_activity_bar_view(ActivityBarView::Testing);
    let discovered = view.shell.subsystems().tests.visible_cases();
    assert!(discovered.iter().any(|c| c.name == "sample_pass"));
    assert!(discovered.iter().any(|c| c.name == "sample_fail"));
    let sample_fail_id = discovered
        .iter()
        .find(|c| c.name == "sample_fail")
        .map(|c| c.id.clone())
        .ok_or("missing sample_fail")?;
    let sample_fail_line = discovered
        .iter()
        .find(|c| c.name == "sample_fail")
        .map(|c| c.line)
        .ok_or("missing sample_fail line")?;
    if let Some(mut node) = view
        .shell
        .subsystems()
        .tests
        .find_case(&sample_fail_id)
        .cloned()
    {
        node.status = srx_editor::TestCaseStatus::Failed;
        view.shell.subsystems_mut().tests.upsert_case(node);
    }
    view.execute_palette_action("tests: filter failed")?;
    assert_eq!(view.shell.subsystems().tests.visible_cases().len(), 1);
    view.execute_palette_action("tests: filter all")?;
    assert!(view.shell.subsystems().tests.visible_cases().len() >= 2);
    view.open_workspace_location("src/lib.rs", sample_fail_line.saturating_sub(1) as usize, 0)?;
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(sample_fail_line.saturating_sub(1) as usize)
    );
    kiosk.set_activity_bar_view(ActivityBarView::Testing);
    assert_eq!(
        kiosk.run_tests_batch(false),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.run_test_case_by_id(&sample_fail_id),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("output: clear"),
        Err(SurfaceError::TvKioskReadOnly)
    );

    // 5. DAP breakpoints add/remove, call stack jump, and TV kiosk guard.
    let bp_id = view.zed_dap.add_breakpoint(
        "src/lib.rs",
        2,
        crate::zed_runtime::DapBreakpointKind::Line,
        false,
    )?;
    assert_eq!(view.zed_dap.breakpoints().len(), 1);
    view.zed_dap
        .call_stack
        .push(crate::zed_runtime::DapStackFrame {
            id: 1,
            name: "alpha".to_owned(),
            rel_path: "src/lib.rs".to_owned(),
            line_1based: 2,
        });
    let frame_path = view.zed_dap.call_stack[0].rel_path.clone();
    let frame_line = view.zed_dap.call_stack[0].line_1based;
    view.open_workspace_location(&frame_path, frame_line.saturating_sub(1), 0)?;
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.cursor_line),
        Some(1)
    );
    let _ = view.zed_dap.remove_breakpoint(bp_id, false)?;
    assert!(view.zed_dap.breakpoints().is_empty());
    assert_eq!(
        kiosk.zed_dap.add_breakpoint(
            "src/lib.rs",
            2,
            crate::zed_runtime::DapBreakpointKind::Line,
            true,
        ),
        Err(SurfaceError::TvKioskReadOnly)
    );

    // 6. Shortcuts Primary+Shift+F/Y/X and Quick Access `> Sidebar: Testing`.
    view.sidebar_collapsed = true;
    assert!(view.handle_key_input_full("f", None, true, false, true, false));
    assert_eq!(view.activity_bar_view, ActivityBarView::Search);
    assert!(!view.sidebar_collapsed);
    assert_eq!(view.active_input, InputTarget::WorkspaceSearch);

    view.active_input = InputTarget::None;
    view.terminal_drawer_open = false;
    assert!(view.handle_key_input_full("y", None, true, false, true, false));
    assert!(view.terminal_drawer_open);
    assert_eq!(
        view.bottom_drawer_tab,
        srx_kit::BottomPanelTab::DebugConsole
    );

    view.sidebar_collapsed = true;
    assert!(view.handle_key_input_full("x", None, true, false, true, false));
    assert_eq!(view.activity_bar_view, ActivityBarView::Extensions);
    assert!(!view.sidebar_collapsed);

    view.workspace.quick_open_query = "> Sidebar: Testing".to_owned();
    let items = view.goto_anything_items(16);
    assert!(!items.is_empty());
    view.execute_goto_anything_index(0, false)?;
    assert_eq!(view.activity_bar_view, ActivityBarView::Testing);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn worktree_prefer_main_repo_persists_across_snapshot_and_syncs_scope() {
    let base = std::env::temp_dir().join(format!(
        "srx-ui-wt-scope-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let main_repo = base.join("main");
    let wt_dir = base.join("wt-1");
    std::fs::create_dir_all(&main_repo).ok();
    std::fs::create_dir_all(&wt_dir).ok();

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(main_repo.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    assert!(!view.prefer_main_repo);

    let snap = crate::DesktopLiveState {
        connected: true,
        worktrees: vec![srx_proto::WorktreeRecord {
            id: "wt-1".to_owned(),
            slug: "wt-1".to_owned(),
            branch: "task/wt-1".to_owned(),
            path: wt_dir.to_string_lossy().into_owned(),
            base_ref: "HEAD".to_owned(),
            card_state: srx_proto::WorktreeCardState::InProgress,
            created_ns: 1,
            updated_ns: 1,
        }],
        ..crate::DesktopLiveState::default()
    };

    // Initial snapshot auto-selects first_wt AND updates workspace.root.
    view.apply_daemon_snapshot(snap.clone());
    assert_eq!(view.selected_worktree.as_deref(), Some("wt-1"));
    assert_eq!(view.workspace.root.as_deref(), Some(wt_dir.as_path()));

    // Explicit Main Repo choice persists across refresh ticks.
    view.clear_selected_worktree();
    assert!(view.prefer_main_repo);
    assert_eq!(view.selected_worktree, None);
    assert_eq!(view.workspace.root.as_deref(), Some(main_repo.as_path()));

    view.apply_daemon_snapshot(snap.clone());
    assert!(view.prefer_main_repo);
    assert_eq!(view.selected_worktree, None);
    assert_eq!(view.workspace.root.as_deref(), Some(main_repo.as_path()));

    // Selecting a worktree clears prefer_main_repo and restores worktree scope.
    view.select_worktree("wt-1".to_owned());
    assert!(!view.prefer_main_repo);
    assert_eq!(view.selected_worktree.as_deref(), Some("wt-1"));
    assert_eq!(view.workspace.root.as_deref(), Some(wt_dir.as_path()));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn gpui_sublime_wave7d_workspace_search_seed_replace_in_files_and_clear()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "sharbh_gpui_sublime_wave7d_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("src/a.rs"), "fn needle_7d() {}\n")?;
    std::fs::write(dir.join("src/b.rs"), "let x = needle_7d();\n")?;

    let mut view = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        false,
        ThemeId::SharbhDark,
        false,
    );
    view.open_workspace_file("src/a.rs")?;
    if let Some(doc) = view.workspace.active_doc.as_mut() {
        doc.cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection {
            anchor: srx_editor::CharOffset(3),
            head: srx_editor::CharOffset(12),
            preferred_col: None,
        });
    }
    view.sidebar_collapsed = true;

    // Cmd/Ctrl+Shift+F reveals sidebar, activates Search view, seeds selection, and searches.
    assert!(view.handle_key_input_full("f", None, true, false, true, false));
    assert!(!view.sidebar_collapsed);
    assert_eq!(view.activity_bar_view, ActivityBarView::Search);
    assert_eq!(view.active_input, InputTarget::WorkspaceSearch);
    assert_eq!(view.workspace.workspace_search_query, "needle_7d");
    assert_eq!(view.workspace.workspace_search_matches.len(), 2);

    // Cmd/Ctrl+Shift+H opens Replace in Files focusing EditorReplace.
    assert!(view.handle_key_input_full("h", None, true, false, true, false));
    assert_eq!(view.active_input, InputTarget::EditorReplace);

    // clear_workspace_search wipes query, hits, and WorkspaceSearch focus.
    view.active_input = InputTarget::WorkspaceSearch;
    view.clear_workspace_search();
    assert!(view.workspace.workspace_search_query.is_empty());
    assert!(view.workspace.workspace_search_matches.is_empty());
    assert_eq!(view.active_input, InputTarget::None);

    // Kiosk TV stays read-only on Cmd/Ctrl+Shift+H (blocked by INV-SURF-10 and helper guard).
    let mut kiosk = SharbhDesktopView::with_workspace(
        None,
        Some(dir.clone()),
        true,
        ThemeId::SharbhDark,
        false,
    );
    assert!(!kiosk.handle_key_input_full("h", None, true, false, true, false));
    assert_ne!(kiosk.active_input, InputTarget::EditorReplace);
    kiosk.open_workspace_search(true);
    assert_eq!(kiosk.active_input, InputTarget::WorkspaceSearch);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_phase53_default_zed_delta_layout_places_file_tree_on_right()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::gpui::splits::ResizeHandle;

    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(view.project_panel_on_right());
    assert_eq!(
        view.zed_delta.settings.project_panel_dock,
        srx_kit::ZedDockPosition::Right
    );
    assert_eq!(
        view.zed_delta.settings.agent_panel_dock,
        srx_kit::ZedDockPosition::Left
    );

    // Right-docked file tree grows when dragging left; left-docked inspector grows dragging right.
    let start_rail = view.rail_width_px;
    view.begin_resize(ResizeHandle::Rail, point(px(900.0), px(100.0)));
    assert!(view.update_resize(point(px(850.0), px(100.0))));
    assert!((view.rail_width_px - (start_rail + 50.0)).abs() < 0.01);
    assert!(view.finish_resize());

    let start_insp = view.inspector_width_px;
    view.begin_resize(ResizeHandle::Inspector, point(px(300.0), px(100.0)));
    assert!(view.update_resize(point(px(360.0), px(100.0))));
    assert!((view.inspector_width_px - (start_insp + 60.0)).abs() < 0.01);
    assert!(view.finish_resize());

    // Toggling dock flips file tree to Left and mirrors resize direction.
    view.execute_palette_action("zed: toggle project panel dock")?;
    assert!(!view.project_panel_on_right());
    assert_eq!(
        view.zed_delta.settings.project_panel_dock,
        srx_kit::ZedDockPosition::Left
    );
    assert_eq!(
        view.zed_delta.settings.agent_panel_dock,
        srx_kit::ZedDockPosition::Right
    );
    let left_rail = view.rail_width_px;
    view.begin_resize(ResizeHandle::Rail, point(px(300.0), px(100.0)));
    assert!(view.update_resize(point(px(340.0), px(100.0))));
    assert!((view.rail_width_px - (left_rail + 40.0)).abs() < 0.01);
    assert!(view.finish_resize());

    // Toggle back restores default Right dock.
    view.execute_palette_action("zed: toggle project panel dock")?;
    assert!(view.project_panel_on_right());

    // Passive Zed JSONC settings honor project_panel.dock and agent.dock.
    let imported = srx_kit::import_zed_settings_jsonc(
        r#"{ "project_panel": { "dock": "left" }, "agent": { "dock": "right" } }"#,
        srx_kit::SettingScope::UserGlobal,
    )?;
    assert_eq!(
        imported.settings.project_panel_dock,
        srx_kit::ZedDockPosition::Left
    );
    assert_eq!(
        imported.settings.agent_panel_dock,
        srx_kit::ZedDockPosition::Right
    );
    let imported_default =
        srx_kit::import_zed_settings_jsonc("{}", srx_kit::SettingScope::UserGlobal)?;
    assert_eq!(
        imported_default.settings.project_panel_dock,
        srx_kit::ZedDockPosition::Right
    );

    // TV kiosk refuses dock mutation.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.execute_palette_action("zed: toggle project panel dock"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    Ok(())
}

#[test]
fn zed_phase52_wavy_diagnostic_squiggles_and_hard_tabs()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::gpui::code::{line_diagnostic_underline_range, overlay_diagnostic_underline};
    use crate::gpui::tokens::hsla8;
    use gpui::HighlightStyle;

    // Underline span trims leading/trailing whitespace and stays UTF-8 safe.
    assert_eq!(
        line_diagnostic_underline_range("    let x = \"hé\";  \n"),
        Some(4..18)
    );
    assert_eq!(line_diagnostic_underline_range("   \t  \n"), None);

    // Overlay preserves syntax color and sets wavy underline strictly inside span.
    let err_color = hsla8(srx_icons::theme::Rgba8 {
        r: 255,
        g: 80,
        b: 80,
        a: 255,
    });
    let kw_color = hsla8(srx_icons::theme::Rgba8 {
        r: 120,
        g: 180,
        b: 255,
        a: 255,
    });
    let base = vec![(
        0..6,
        HighlightStyle {
            color: Some(kw_color),
            ..HighlightStyle::default()
        },
    )];
    let out = overlay_diagnostic_underline(base, Some(2..8), err_color);
    assert_eq!(out.len(), 3);
    assert_eq!(out[0].0, 0..2);
    assert!(out[0].1.underline.is_none());
    assert_eq!(out[0].1.color, Some(kw_color));
    assert_eq!(out[1].0, 2..6);
    assert_eq!(out[1].1.color, Some(kw_color));
    assert!(out[1].1.underline.is_some_and(|u| u.wavy));
    assert_eq!(out[2].0, 6..8);
    assert!(out[2].1.underline.is_some_and(|u| u.wavy));

    // Tab respects hard_tabs = false (spaces) vs true (literal tab).
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    view.new_untitled_editor_tab()?;
    view.zed_delta.settings.tab_size = 2;
    view.zed_delta.settings.hard_tabs = false;
    assert!(view.handle_key_input_full("tab", None, false, false, false, false));
    let line_spaces = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.visible_lines(0, 1).into_iter().next().map(|(_, t)| t))
        .unwrap_or_default();
    assert_eq!(line_spaces, "  ");

    view.zed_delta.settings.hard_tabs = true;
    assert!(view.handle_key_input_full("tab", None, false, false, false, false));
    let line_tab = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.visible_lines(0, 1).into_iter().next().map(|(_, t)| t))
        .unwrap_or_default();
    assert_eq!(line_tab, "  \t");
    Ok(())
}

#[test]
fn zed_phase52_new_untitled_buffer_shortcut_and_kiosk_guard()
-> Result<(), Box<dyn std::error::Error>> {
    // Works even with workspace.root == None.
    let mut view = SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false);
    assert!(view.workspace.root.is_none());

    assert!(view.handle_key_input_full("n", None, false, true, false, false));
    assert_eq!(view.active_input, InputTarget::EditorCanvas);
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.rel_path.as_str()),
        Some("untitled-1")
    );
    assert!(view.handle_key_input_full("a", Some("a"), false, false, false, false));
    let typed = view
        .workspace
        .active_doc
        .as_ref()
        .and_then(|d| d.visible_lines(0, 1).into_iter().next().map(|(_, t)| t))
        .unwrap_or_default();
    assert_eq!(typed, "a");

    // Palette action opens a second untitled tab alongside untitled-1.
    view.execute_palette_action("workspace: new file")?;
    assert_eq!(
        view.workspace.active_doc.as_ref().map(|d| d.rel_path.as_str()),
        Some("untitled-2")
    );
    assert_eq!(view.open_tabs, vec!["untitled-1", "untitled-2"]);

    // TV kiosk refuses untitled buffer creation.
    let mut kiosk = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
    assert_eq!(
        kiosk.new_untitled_editor_tab(),
        Err(SurfaceError::TvKioskReadOnly)
    );
    assert_eq!(
        kiosk.execute_palette_action("workspace: new file"),
        Err(SurfaceError::TvKioskReadOnly)
    );
    Ok(())
}
