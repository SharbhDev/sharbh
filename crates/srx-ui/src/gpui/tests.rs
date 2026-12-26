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

    view.toggle_inspector(Some(InspectorTab::Approvals));
    assert!(view.inspector_open);
    assert_eq!(view.inspector_tab, InspectorTab::Approvals);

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
    assert_eq!(view.inspector_tab, InspectorTab::Media);

    view.open_workspace_file("doc.pdf")
        .unwrap_or_else(|e| panic!("open doc.pdf: {e}"));
    assert_eq!(view.active_stage_overlay, None);
    assert!(view.inspector_open);
    assert_eq!(view.inspector_tab, InspectorTab::Media);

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
    view.ide_assist
        .ide_completion
        .propose_inline(srx_proto::ByteOffset(16), 0, "/*a*/ /*b*/", rev);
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
                .slice_utf8(srx_proto::ByteOffset(0)..d.buffer.len_bytes())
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
fn workbench_layout_persists_resizes_and_hides_legacy_aux_by_default() {
    use crate::gpui::splits::ResizeHandle;

    let dir = std::env::temp_dir().join(format!("srx-ui-layout-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());

    let mut view = SharbhDesktopView::new(Some(dir.clone()), false, ThemeId::SharbhDark, false);
    assert_eq!(view.rail_width_px, DEFAULT_RAIL_WIDTH_PX);
    assert_eq!(view.inspector_width_px, DEFAULT_INSPECTOR_WIDTH_PX);
    assert_eq!(view.split_ratio, DEFAULT_SPLIT_RATIO);

    view.begin_resize(ResizeHandle::Rail, point(px(248.0), px(100.0)));
    assert!(view.update_resize(point(px(900.0), px(100.0))));
    assert_eq!(view.rail_width_px, MAX_RAIL_WIDTH_PX);
    assert!(view.finish_resize());

    view.begin_resize(ResizeHandle::Inspector, point(px(1000.0), px(100.0)));
    assert!(view.update_resize(point(px(900.0), px(100.0))));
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
    view.toggle_inspector(Some(InspectorTab::Diff));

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
    assert_eq!(reloaded.inspector_tab, InspectorTab::Diff);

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
    kiosk.toggle_inspector(Some(InspectorTab::Plan));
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
    assert_eq!(view.inspector_tab, InspectorTab::Plugins);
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
    assert_eq!(view.settings_desk.filtered_settings().len(), 1);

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

    // Remote list opens Agents inspector tab and reports session counts.
    assert!(view.execute_palette_action("remote: list").is_ok());
    assert!(view.inspector_open);
    assert_eq!(view.inspector_tab, InspectorTab::Agents);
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
    for (tab, expected) in [
        (InspectorTab::Debug, "debug"),
        (InspectorTab::Tests, "tests"),
        (InspectorTab::Notebooks, "notebooks"),
        (InspectorTab::Plugins, "plugins"),
    ] {
        view.toggle_inspector(Some(tab));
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
    assert_eq!(view.inspector_tab, InspectorTab::Diff);

    assert!(view.open_ref_uri("srx-ref://tool/browser").is_ok());
    assert_eq!(view.inspector_tab, InspectorTab::Browser);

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
    assert_eq!(view.inspector_tab, InspectorTab::Diff);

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
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "Marketplace: Browse Verified Hub Catalog");

    view.inspector_open = false;
    view.inspector_tab = InspectorTab::Approvals;
    view.execute_palette_index(0);
    assert!(view.inspector_open);
    assert_eq!(view.inspector_tab, InspectorTab::Plugins);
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
    view.archive_active_thread()
        .unwrap_or_else(|e| panic!("archive: {e}"));
    assert_eq!(view.oc.threads[0].status, srx_proto::ThreadStatus::Archived);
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

    // Boot defaults to F2 Flat; Home -> Auto, Right -> F0, Left -> Auto, "2" -> F2, "a" -> Auto, "b" -> Vibrancy.
    assert!(!view.shell.morph_slider.auto);
    assert_eq!(
        view.shell.morph_slider.preferred_profile,
        Some(srx_proto::FidelityProfile::Flat)
    );
    assert!(view.handle_key_input_full("home", None, false, false, false, false));
    assert!(view.shell.morph_slider.auto);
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
    assert_eq!(
        resolve_native_window_background(
            srx_kit::BackdropMode::Auto,
            144_000,
            None,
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
        WindowBackgroundAppearance::Blurred
    );
    assert_eq!(
        resolve_native_window_background(
            srx_kit::BackdropMode::Auto,
            240_000,
            Some(srx_proto::FidelityProfile::Layered),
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
    assert!(!view.terminal_drawer_open);
    assert!(!view.shell.morph_slider.auto);
    assert_eq!(
        view.shell.morph_slider.preferred_profile,
        Some(srx_proto::FidelityProfile::Flat)
    );
    assert_eq!(view.shell.morph_slider.level_pct, 0);
    assert_eq!(
        view.shell.morph_slider.active_profile,
        srx_proto::FidelityProfile::Flat
    );
    assert_eq!(
        view.shell.active_effect_intent().profile,
        srx_proto::FidelityProfile::Flat
    );
    assert_eq!(
        resolve_native_window_background(
            srx_kit::BackdropMode::Auto,
            120_000,
            None,
            false,
            ThemeId::SharbhDark,
            true,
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
    assert_eq!(view.inspector_tab, InspectorTab::Diff);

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
    view.toggle_inspector(Some(InspectorTab::Diff));
    view.toggle_inspector(Some(InspectorTab::Plan));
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

    // BlockStack mounts inside InspectorTab (ToolDrawer).
    view.inspector_open = true;
    view.inspector_tab = InspectorTab::BlockStack;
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
    assert_eq!(view.inspector_tab, InspectorTab::Diff);
    assert!(view.open_tool(srx_kit::ToolId::Terminal).is_ok());
    assert!(view.inspector_open);
    assert!(view.terminal_drawer_open);

    // Remaining tools route to their canonical surfaces.
    assert!(view.open_tool(srx_kit::ToolId::OpenFile).is_ok());
    assert_eq!(view.active_stage_overlay, None);
    assert_eq!(view.active_input, InputTarget::QuickOpen);

    assert!(view.open_tool(srx_kit::ToolId::Browser).is_ok());
    assert!(view.inspector_open);
    assert_eq!(view.inspector_tab, InspectorTab::Browser);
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
    assert_eq!(view.inspector_tab, InspectorTab::Media);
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
    assert_eq!(view.inspector_tab, InspectorTab::BlockStack);
    assert_eq!(
        view.current_drawer_tool(),
        Some(srx_kit::ToolId::BlockStack)
    );
    assert_eq!(view.active_stage_overlay, None);

    assert!(view.open_tool(srx_kit::ToolId::Plugins).is_ok());
    assert_eq!(view.inspector_tab, InspectorTab::Plugins);

    assert!(view.open_tool(srx_kit::ToolId::BackgroundTasks).is_ok());
    assert_eq!(view.inspector_tab, InspectorTab::Agents);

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
                range: srx_proto::ByteOffset(0)..srx_proto::ByteOffset(0),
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
                .slice_utf8(srx_proto::ByteOffset(0)..d.buffer.len_bytes())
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

    // Valid link stages without auto-joining; confirm requires >= 500 ms dwell.
    view.open_thread_deep_link(link, 1_000, EgressTier::InternetRelay)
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
    // Pressing Escape cancels the staged join cleanly.
    assert!(view.handle_key_input("escape", None, false, false));
    assert!(view.pending_thread_join.is_none());
    assert!(!view.zed_collab.in_call);

    // Re-stage and verify dwell API contract.
    view.open_thread_deep_link(link, 1_500, EgressTier::InternetRelay)
        .unwrap_or_else(|e| panic!("re-open_thread_deep_link failed: {e}"));
    assert!(view.confirm_pending_thread_join(499).is_err());
    assert!(!view.zed_collab.in_call);
    view.confirm_pending_thread_join(500)
        .unwrap_or_else(|e| panic!("confirm_pending_thread_join failed: {e}"));
    assert!(view.zed_collab.in_call);
    assert!(view.pending_thread_join.is_none());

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
    assert_eq!(notice.trigger, "429_rate_limit");
    assert!(!notice.dismissed);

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
